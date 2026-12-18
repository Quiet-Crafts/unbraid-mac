import Observation
import SwiftUI

// The unit-test target hosts the details view without the app shell.
#if !UNBRAID_TESTS
struct AllAppsContent: View {
    private enum Pane: Hashable { case apps, devices }
    @State private var pane = Pane.apps
    @State private var appQuery = ""
    @State private var restoreAppsFocus = false
    private let model = AppModel.shared

    private var onAllApps: Bool { Presentation.shared.page == nil || Presentation.shared.page == .apps(nil) }
    private var showingDevices: Bool { pane == .devices && model.vpn.tsDeviceAccess.eligible }

    var body: some View {
        Group {
            if showingDevices {
                VStack(spacing: 0) {
                    PageHeader(title: "Devices", subtitle: "Tailscale devices") { selector }
                    DevicesView(session: model.vpn.tsDeviceSession,
                                unavailable: DevicesView.waiting(phase: model.vpn.state.phase, status: model.vpn.tsStatus?.state),
                                isConnected: { model.vpn.state.phase == .on }) {
                        guard showingDevices, onAllApps else { return nil }
                        return model.vpn.tsDeviceSession
                    }
                }
            } else {
                AppsView(route: nil, allAppsSearch: $appQuery, allAppsSearchFocus: $restoreAppsFocus,
                         allAppsSelector: model.vpn.tsDeviceAccess.eligible ? AnyView(selector) : nil,
                         showHomeDevices: { shortcut in
                             guard onAllApps, !showingDevices else { return }
                             shortcut.open(current: model.vpn.tsHomeDevicesShortcut) { pane = .devices }
                         })
            }
        }
        .onChange(of: Presentation.shared.widgetAppsReset) { _, _ in pane = .apps }
        .onChange(of: model.vpn.tsDeviceAccess.eligible) { _, eligible in
            if !eligible { pane = .apps }
        }
        .onChange(of: showingDevices) { _, showing in
            if showing { restoreAppsFocus = true }
        }
    }

    private var selector: some View {
        Picker("All Apps view", selection: $pane) {
            Text("Apps").tag(Pane.apps)
            Text("Devices").tag(Pane.devices)
        }
        .labelsHidden()
        .pickerStyle(.segmented)
        .controlSize(.small)
        .frame(width: 142)
    }
}

/// The feed is borrowed for this view. Query, selection and copy feedback belong to one directory epoch.
struct DevicesView: View {
    let session: TailnetDevices.Session?
    let unavailable: String
    let isConnected: () -> Bool
    let current: () -> TailnetDevices.Session?
    @State private var directory: TailnetDevices?

    var body: some View {
        Group {
            if let session {
                let shown = directory.flatMap { $0.epoch == session.epoch ? $0 : nil } ?? TailnetDevices(session)
                DeviceList(directory: shown, current: current, isConnected: isConnected)
                    .id(session.epoch)
            } else {
                ContentUnavailableView(unavailable, systemImage: "network")
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onChange(of: session, initial: true) { _, snapshot in directory = snapshot.map(TailnetDevices.init) }
    }

    static func waiting(phase: Snapshot.Phase, status: String?) -> String {
        switch phase {
        case .off: return "Connect to load devices"
        case .paused: return "Resume unbraid to load devices"
        case .connecting: return "Waiting for Tailscale"
        case .on:
            switch TailscaleStatus(status) {
            case .signInNeeded: return "Sign in to Tailscale in Settings"
            case .awaitingApproval: return "Waiting for device approval"
            case .starting, .connected: return "Waiting for devices"
            default: return "Tailscale devices are unavailable"
            }
        }
    }
}

private struct DeviceList: View {
    let directory: TailnetDevices
    let current: () -> TailnetDevices.Session?
    let isConnected: () -> Bool
    @State private var query = ""
    @State private var selection: TailnetDevices.Reference?

    var body: some View {
        let groups = directory.matching(query)
        let matching = groups.reduce(0) { $0 + $1.rows.count }
        TimelineView(.periodic(from: .now, by: 60)) { time in
            VStack(alignment: .leading, spacing: 10) {
                if let local = directory.thisMac {
                    VStack(alignment: .leading, spacing: 5) {
                        heading("This Mac")
                        row(local, now: time.date)
                    }
                }
                HStack(spacing: 12) {
                    SearchField(text: $query, prompt: "Search devices")
                        .frame(maxWidth: 320)
                    Spacer(minLength: 0)
                    if directory.count > 0 || !directory.hasConflicts {
                        Text(matching == directory.count
                             ? "\(directory.count) other \(directory.count == 1 ? "device" : "devices")"
                             : "\(matching) of \(directory.count) other devices")
                            .font(.caption).foregroundStyle(Ink.dim)
                            .accessibilityIdentifier("device-peer-count")
                    }
                }
                switch TailnetDevices.Results(directory: directory, matching: matching) {
                case .empty: ContentUnavailableView("No other devices", systemImage: "network")
                case .unverified: ContentUnavailableView("Couldn't verify the devices", systemImage: "network")
                case .noResults: ContentUnavailableView.search(text: query)
                case .peers:
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 7) {
                            ForEach(groups) { group in
                                heading("\(group.id.label) · \(group.rows.count)")
                                ForEach(group.rows) { row($0, now: time.date) }
                            }
                        }
                        .padding(.bottom, 12)
                    }
                case .unavailable: EmptyView()
                }
            }
            .padding(.horizontal, 22)
            .padding(.top, 6)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .sheet(item: $selection) { reference in
            DeviceDetails(reference: reference, epoch: directory.epoch, current: current, isConnected: isConnected)
        }
        .onChange(of: selection.map { directory.row($0) == nil } ?? false) { _, gone in
            if gone { selection = nil }
        }
    }

    private func heading(_ title: String) -> some View {
        Text(title).font(.subheadline.weight(.semibold))
            .accessibilityAddTraits(.isHeader)
    }

    private func row(_ row: TailnetDevices.Row, now: Date) -> some View {
        let online = row.reference.group == nil || row.device.online
        return Button {
            guard let live = current(), live.epoch == directory.epoch,
                  TailnetDevices.row(row.reference, in: live) != nil else { return }
            selection = row.reference
        } label: {
            HStack(spacing: 10) {
                Circle()
                    .fill(online ? Ink.connected : .clear)
                    .overlay { Circle().strokeBorder(online ? .clear : Ink.dim, lineWidth: 1.5) }
                    .frame(width: 8, height: 8)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(row.device.name.isEmpty ? "Unknown device" : row.device.name).fontWeight(.medium)
                    Text(deviceStatus(row.device, online: online, now: now))
                        .font(.caption).foregroundStyle(Ink.dim)
                }
                Spacer(minLength: 8)
                if let address = row.device.ipv4 {
                    Text(address).font(.system(.caption, design: .monospaced))
                        .foregroundStyle(Ink.dim).lineLimit(1)
                }
                Image(systemName: "chevron.right").foregroundStyle(Ink.dim).accessibilityHidden(true)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(Palette.surface, in: .rect(cornerRadius: 8))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
    }
}

#endif

struct DeviceDetails: View {
    struct RenameSetup {
        let readName: () -> String?
        let context: () -> TsLogin.KeyEditorContext?
        let confirmed: () -> Bool
        let write: (String?) -> Void
    }

    private struct RenameRequest: Identifiable {
        let id = UUID()
        let setup: RenameSetup
        let context: TsLogin.KeyEditorContext
        let token: TsLogin.DeviceNameEditor.Token
    }

    let reference: TailnetDevices.Reference
    let epoch: Int
    let current: () -> TailnetDevices.Session?
    /// Tests can supply the inputs directly. The app builds them only when the Ping gate is open.
    var ping: PingSetup? = nil
    var rename: RenameSetup? = nil
    var isConnected: () -> Bool = { true }
    @Environment(\.dismiss) private var dismiss
    @State private var visible = false
    @State private var copied: TailnetDevices.Copy?
    @State private var pingBridge: PingBridge?
    @State private var nameEditor = TsLogin.DeviceNameEditor()
    @State private var renameRequest: RenameRequest?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let session = current(), session.epoch == epoch,
               let device = TailnetDevices.row(reference, in: session)?.device {
                HStack(spacing: 8) {
                    Text(device.name.isEmpty ? "Unknown device" : device.name).font(.title2.weight(.semibold))
                    if reference.group == nil, renameSetup != nil {
                        Button(action: openRename) {
                            Image(systemName: "pencil")
                        }
                        .accessibilityLabel("Rename This Mac")
                        .help("Rename This Mac")
                    }
                }
                Text(deviceStatus(device, online: reference.group == nil || device.online, now: .now))
                    .foregroundStyle(Palette.dim)
                if !TailnetDevices.Field.allCases.contains(where: { $0.value(in: device) != nil }) {
                    Text("No addresses available").foregroundStyle(Palette.dim)
                }
                ForEach(TailnetDevices.Field.allCases, id: \.self) { field in
                    if let value = field.value(in: device) {
                        let request = TailnetDevices.Copy(epoch: epoch, reference: reference, field: field, value: value)
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(field.rawValue).font(.caption).foregroundStyle(Palette.dim)
                                Text(value).font(.system(.body, design: .monospaced))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer(minLength: 12)
                            Button(copied == request ? "Copied" : "Copy") {
                                guard visible else { return }
                                if request.perform(current: current(), write: { text in
                                    let item = NSPasteboardItem()
                                    guard item.setString(text, forType: .string) else { return false }
                                    let pasteboard = NSPasteboard.general
                                    pasteboard.clearContents()
                                    return pasteboard.writeObjects([item])
                                }) { copied = request }
                            }
                            .accessibilityLabel(copied == request ? "\(field.rawValue) copied" : "Copy \(field.rawValue)")
                        }
                    }
                }
                let target = TsPingText.Target(name: device.name, ipv4: device.ipv4, isThisMac: reference.group == nil)
                if let setup = ping ?? productionPing(for: target) {
                    PingRow(setup: setup, target: target, isConnected: isConnected, bridge: $pingBridge)
                        .onChange(of: target.address) { _, _ in closePing() }
                        .onDisappear { closePing() }
                }
            } else {
                Text("Device unavailable")
            }
            Button("Done") {
                visible = false
                closePing()
                dismiss()
            }
            .keyboardShortcut(.defaultAction)
            .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(22)
        .frame(width: 430)
        .onAppear { visible = true }
        .onDisappear {
            visible = false
            closePing()
            nameEditor.invalidate()
        }
        .sheet(item: $renameRequest, onDismiss: { nameEditor.invalidate() }) { request in
            DeviceNameSheet(editor: nameEditor, token: request.token, openedIn: request.context,
                            readName: request.setup.readName, live: request.setup.context,
                            confirmed: { isCurrentMac && request.setup.confirmed() },
                            write: request.setup.write, onClose: { renameRequest = nil })
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willHideNotification)) { _ in
            stopPing()
        }
    }

    private var isCurrentMac: Bool {
        guard visible, reference.group == nil, let session = current(), session.epoch == epoch else { return false }
        return TailnetDevices.row(reference, in: session) != nil
    }

    private func openRename() {
        guard isCurrentMac, let setup = renameSetup, let context = setup.context() else { return }
        renameRequest = RenameRequest(setup: setup, context: context, token: nameEditor.offer(for: context))
    }

    private var renameSetup: RenameSetup? {
        if let rename { return rename }
        #if UNBRAID_TESTS
        return nil
        #else
        let model = AppModel.shared
        guard let engine = model.vpn.profileSwitchEngine else { return nil }
        // The sealed engine configuration already supports the hostname field. Require the same applied engine at save.
        return RenameSetup(readName: { model.store.setup.localTailscaleName },
                           context: { model.tailscaleKeyEditorContext },
                           confirmed: { model.vpn.profileSwitchEngine == engine },
                           write: { name in model.store.update { $0.localTailscaleName = name } })
        #endif
    }

    private func closePing() {
        stopPing()
        pingBridge = nil
    }

    private func stopPing() {
        pingBridge?.stop(isConnected() ? .closed : .vpnStopped)
    }

    static func pingIdentity(current: @escaping () -> TailnetDevices.Session?, epoch: Int,
                             reference: TailnetDevices.Reference, address: String) -> () -> Bool {
        {
            guard let session = current(), session.epoch == epoch,
                  let device = TailnetDevices.row(reference, in: session)?.device else { return false }
            return device.ipv4?.trimmingCharacters(in: .whitespacesAndNewlines) == address
        }
    }

    private func productionPing(for target: TsPingText.Target) -> PingSetup? {
        #if UNBRAID_TESTS
        nil
        #else
        PingSetup.gated {
            guard !target.isThisMac, let address = target.address else { return nil }
            let matches = Self.pingIdentity(current: current, epoch: epoch, reference: reference, address: address)
            let transport = XPCPingTransport(target: .init(peer: reference.id, address: address)) {
                [isConnected] in isConnected() && matches()
            }
            return PingSetup(transport: transport, clock: ContinuousTsPingClock(), connected: isConnected())
        }
        #endif
    }
}

/// The transport and deadline clock for the inline Ping row.
@MainActor
struct PingSetup {
    let transport: any TsPingTransport
    let clock: any TsPingClock
    /// Whether unbraid is connected: disconnected, the row stays and its button does nothing.
    var connected = true

    static let production = true

    static func gated(offered: Bool = production, make: () -> Self?) -> Self? {
        guard offered else { return nil }
        return make()
    }
}

/// The Ping row of the details sheet: one button, the replies it collected (one line each, so one VoiceOver item each)
/// and the one line under them. Every word is `TsPingText`'s; this only draws it and starts or stops the ping.
private struct PingRow: View {
    let setup: PingSetup
    let target: TsPingText.Target
    let isConnected: () -> Bool
    @Binding var bridge: PingBridge?

    private var row: TsPingText.Row? {
        TsPingText.row(target, attempt: bridge?.attempt, available: true, connected: setup.connected)
    }

    var body: some View {
        Group {
            if let row {
                let stopping = bridge?.attempt?.running == true
                VStack(alignment: .leading, spacing: 6) {
                    Button(row.title) { act(row, stopping: stopping) }
                        .disabled(!row.enabled)
                        .accessibilityLabel(row.voiceOver)
                    ForEach(Array(row.replies.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(Palette.dim)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let note = row.note ?? row.idleHint {
                        Text(note)
                            .font(.caption)
                            .foregroundStyle(Palette.dim)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .onChange(of: setup.connected) { _, connected in
            if !connected { bridge?.stop(.vpnStopped) }
        }
    }

    /// The one button: it stops the ping it started, and otherwise pings the address the sheet already shows.
    private func act(_ row: TsPingText.Row, stopping: Bool) {
        guard row.enabled, let address = target.address else { return }
        let bridge = self.bridge ?? PingBridge(transport: setup.transport, clock: setup.clock, isConnected: isConnected,
                                               announceReply: { AccessibilityNotification.Announcement($0).post() })
        self.bridge = bridge
        bridge.activate(peer: target.label, address: address, stopping: stopping)
    }
}

/// Keeps the row showing what the pinger holds: a reply, the deadline and the close one of them asks for all arrive
/// after the tap, so each one is followed by a fresh read of the attempt. It opens and closes no session itself —
/// `TsPing.Pinger` does, on this actor, exactly as D-5a built it.
@MainActor @Observable
final class PingBridge {
    private let pinger: TsPing.Pinger
    private let clock: any TsPingClock
    private let announceReply: (String) -> Void
    private var nextActivation: ContinuousClock.Instant?
    /// The attempt running now, or the one that ended last; nil before the first ping. What the row reads.
    private(set) var attempt: TsPing.Attempt?

    init(transport: any TsPingTransport, clock: any TsPingClock, isConnected: @escaping () -> Bool = { true },
         announceReply: @escaping (String) -> Void = { _ in }) {
        self.clock = clock
        self.announceReply = announceReply
        let inputs = Inputs(transport: transport, clock: clock)
        pinger = TsPing.Pinger(transport: inputs, clock: inputs, isConnected: isConnected)
        inputs.bridge = self
    }

    func activate(peer: String, address: String, stopping: Bool) {
        // A queued click on the previous label can arrive before SwiftUI redraws the button.
        guard stopping == (attempt?.running == true) else { return }
        let now = clock.now
        if let nextActivation, now < nextActivation { return }
        if stopping {
            stop()
        } else {
            nextActivation = now + .seconds(NSEvent.doubleClickInterval)
            ping(peer: peer, address: address)
        }
    }

    func ping(peer: String, address: String) {
        pinger.ping(peer: peer, address: address)
        read()
    }

    func stop(_ ending: TsPing.Ending = .closed) {
        pinger.stop(ending)
        read()
    }

    private func read() { attempt = pinger.attempt }

    /// The pinger owns its inputs. Their weak reference lets the sheet release the bridge when it closes.
    private final class Inputs: TsPingTransport, TsPingClock {
        private let transport: any TsPingTransport
        private let clock: any TsPingClock
        weak var bridge: PingBridge?

        init(transport: any TsPingTransport, clock: any TsPingClock) {
            self.transport = transport
            self.clock = clock
        }

        func open(_ address: String, reply: @escaping @MainActor (TsPing.Reply) -> Void,
                  end: @escaping @MainActor (TsPing.StreamEnd) -> Void) throws -> any TsPingSession {
            try transport.open(address, reply: { [weak bridge] value in
                let before = bridge?.pinger.attempt?.replies.count ?? 0
                reply(value)
                if let bridge {
                    bridge.read()
                    if case .answer = value, (bridge.attempt?.replies.count ?? 0) > before {
                        bridge.announceReply(TsPingText.say(value))
                    }
                }
            }, end: { [weak bridge] in
                end($0)
                bridge?.read()
            })
        }

        var now: ContinuousClock.Instant { clock.now }

        func after(_ delay: Duration, _ work: @escaping @MainActor () -> Void) -> any TsPingTick {
            clock.after(delay) { [weak bridge] in
                work()
                bridge?.read()
            }
        }

        func soon(_ work: @escaping @MainActor () -> Void) {
            clock.soon(work)
        }
    }
}

private func deviceStatus(_ device: TailnetDevices.Device, online: Bool, now: Date) -> String {
    [online ? "Online" : "Offline", online ? nil : TailnetDevices.seen(device.lastSeen, now: now),
     device.os.isEmpty ? nil : device.os, device.exitOption ? "Exit node" : nil]
        .compactMap { $0 }.joined(separator: " · ")
}
