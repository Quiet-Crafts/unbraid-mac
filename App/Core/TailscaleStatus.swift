import Foundation

/// Tailscale's own state (its backend state), named once so every place that shows it says the same thing. Not a
/// reachability measurement: "connected" means Tailscale says it runs.
nonisolated enum TailscaleStatus: Equatable, Sendable {
    case connected, signInNeeded, awaitingApproval, starting, stopped, unknown

    /// Nil when Tailscale hasn't reported yet.
    init?(_ backendState: String?) {
        guard let backendState else { return nil }
        switch backendState {
        case "Running": self = .connected
        case "NeedsLogin": self = .signInNeeded
        case "NeedsMachineAuth": self = .awaitingApproval
        case "Starting", "NoState": self = .starting
        case "Stopped": self = .stopped
        default: self = .unknown
        }
    }
}

/// Presentation and copy checks for the currently visible, in-memory device directory.
nonisolated struct TailnetDevices {
    typealias Device = EngineWire.Devices.Device

    struct Session: Equatable, Sendable {
        let epoch: Int
        let devices: EngineWire.Devices
    }

    struct HomeShortcut: Equatable {
        let watch: Int
        let identity: Int
        let directory: Int
        let phase: Snapshot.Phase
        let routed: Bool
        let status: TailscaleStatus?
        let shown: TailscaleStatus?

        func peerCount(in session: Session?) -> Int? {
            guard phase == .on, routed, status == .connected, shown == .connected,
                  session?.epoch == directory else { return nil }
            return TailnetDevices.homePeerCount(session)
        }

        @discardableResult
        func open(current: Self?, show: () -> Void) -> Bool {
            guard self == current else { return false }
            show()
            return true
        }
    }

    struct Access {
        let signedIn: Bool
        let setupKnown: Bool
        let erasing: Bool
        let configured: Bool
        let enrolled: Bool
        let routed: Bool
        let phase: Snapshot.Phase
        let status: TailscaleStatus?

        var eligible: Bool {
            guard signedIn, setupKnown, !erasing else { return false }
            return configured || enrolled || (routed && phase == .on &&
                (status == .connected || status == .signInNeeded || status == .awaitingApproval))
        }

        func homeShortcut(enabled: Bool, competingAction: Bool, shown: TailscaleStatus?, watch: Int, identity: Int,
                          slot: TsDeviceSlot) -> HomeShortcut? {
            guard enabled, !competingAction, eligible,
                  status != .signInNeeded, status != .awaitingApproval,
                  shown != .signInNeeded, shown != .awaitingApproval else { return nil }
            return .init(watch: watch, identity: identity, directory: slot.presentationEpoch,
                         phase: phase, routed: routed, status: status, shown: shown)
        }

        func session(_ slot: TsDeviceSlot) -> Session? {
            guard eligible, routed, phase == .on, status == .connected, let devices = slot.devices else { return nil }
            return .init(epoch: slot.presentationEpoch, devices: devices)
        }
    }

    enum GroupKey: Hashable {
        case owner(String), other

        var label: String {
            switch self {
            case .owner(let label): label
            case .other: "Other devices"
            }
        }
    }

    struct Reference: Hashable, Identifiable {
        let id: String
        let group: GroupKey?
    }

    enum Field: String, CaseIterable {
        case dns = "MagicDNS name", ipv4 = "IPv4", ipv6 = "IPv6"

        func value(in device: Device) -> String? {
            let value: String?
            switch self {
            case .dns: value = device.dns
            case .ipv4: value = device.ipv4
            case .ipv6: value = device.ipv6
            }
            guard let value, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
            return value
        }
    }

    struct Copy: Equatable {
        let epoch: Int
        let reference: Reference
        let field: Field
        let value: String

        @discardableResult
        func perform(current: Session?, write: (String) -> Bool) -> Bool {
            guard let current, current.epoch == epoch,
                  let item = TailnetDevices.entries(current.devices, only: reference.id).rows[reference.id], item.reference == reference,
                  field.value(in: item.device) == value else { return false }
            return write(value)
        }
    }

    struct Row: Identifiable {
        let reference: Reference
        let device: Device
        fileprivate let terms: [String]
        var id: Reference { reference }
    }

    struct Group: Identifiable {
        let id: GroupKey
        let rows: [Row]
    }

    enum Results: Equatable {
        case unavailable, empty, unverified, noResults, peers

        init(directory: TailnetDevices?, matching: Int) {
            guard let directory else { self = .unavailable; return }
            if directory.count == 0 { self = directory.hasConflicts ? .unverified : .empty }
            else if matching == 0 { self = .noResults }
            else { self = .peers }
        }
    }

    let epoch: Int
    let thisMac: Row?
    let groups: [Group]
    let count: Int
    let hasConflicts: Bool
    private let byID: [String: Row]

    init(_ session: Session) {
        epoch = session.epoch
        let entries = Self.entries(session.devices)
        let index = entries.rows
        hasConflicts = entries.hasConflicts
        let local = session.devices.me.flatMap { index[$0.id] }
        byID = index
        thisMac = local
        let grouped = Dictionary(grouping: index.values.compactMap { row in
            row.reference.group.map { ($0, row) }
        }, by: \.0)
        groups = grouped.map { key, values in
            Group(id: key, rows: values.map(\.1).sorted { a, b in
                if a.device.online != b.device.online { return a.device.online }
                let aName = a.device.name.lowercased(), bName = b.device.name.lowercased()
                return aName == bName ? a.device.id < b.device.id : aName < bName
            })
        }.sorted { a, b in
            if a.id == .other { return false }
            if b.id == .other { return true }
            return a.rows.count == b.rows.count ? a.id.label < b.id.label : a.rows.count > b.rows.count
        }
        count = index.count - (local == nil ? 0 : 1)
    }

    func row(_ reference: Reference) -> Row? {
        guard let row = byID[reference.id], row.reference == reference else { return nil }
        return row
    }

    func matching(_ query: String) -> [Group] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !term.isEmpty else { return groups }
        return groups.compactMap { group in
            let rows = group.rows.filter { $0.terms.contains { $0.contains(term) } }
            return rows.isEmpty ? nil : Group(id: group.id, rows: rows)
        }
    }

    static func row(_ reference: Reference, in session: Session) -> Row? {
        guard let row = entries(session.devices, only: reference.id).rows[reference.id],
              row.reference == reference else { return nil }
        return row
    }

    /// Counts only the current listed directory, without sorting rows or building search terms.
    static func homePeerCount(_ session: Session?) -> Int? {
        guard let listed = session?.devices, let me = listed.me else { return nil }
        let index = entries(listed, searchTerms: false)
        guard !index.hasConflicts, index.rows[me.id] != nil else { return nil }
        return index.rows.count - 1
    }

    private static func entries(_ directory: EngineWire.Devices, only id: String? = nil, searchTerms: Bool = true)
        -> (rows: [String: Row], hasConflicts: Bool) {
        var rows: [String: Row] = [:]
        var conflicts = Set<String>()
        func add(_ device: Device, group: GroupKey?) {
            guard id == nil || id == device.id,
                  !device.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  !conflicts.contains(device.id) else { return }
            let reference = Reference(id: device.id, group: group)
            if let previous = rows[device.id] {
                if previous.reference != reference || previous.device != device {
                    rows[device.id] = nil
                    conflicts.insert(device.id)
                }
                return
            }
            let terms = searchTerms ? ([device.name] + Field.allCases.compactMap { $0.value(in: device) }).map { $0.lowercased() } : []
            rows[device.id] = Row(reference: reference, device: device, terms: terms)
        }
        if let me = directory.me { add(me, group: nil) }
        for owner in directory.owners {
            let label = owner.label?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let group: GroupKey = label.isEmpty ? .other : .owner(label)
            for device in owner.devices where device.id != directory.me?.id { add(device, group: group) }
        }
        return (rows, !conflicts.isEmpty)
    }

    static func seen(_ lastSeen: Int64, now: Date) -> String? {
        guard lastSeen > 0 else { return nil }
        let elapsed = max(0, now.timeIntervalSince1970 - Double(lastSeen))
        if elapsed < 120 { return "Seen just now" }
        if elapsed < 3_600 { return "Seen \(Int(elapsed / 60)) min ago" }
        if elapsed < 172_800 { return "Seen \(Int(elapsed / 3_600)) h ago" }
        return "Seen \(Int(elapsed / 86_400)) days ago"
    }
}
