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
    private var netbird: NetbirdDirectory?
    @State private var directory: TailnetDevices?

    init(session: TailnetDevices.Session?, unavailable: String, isConnected: @escaping () -> Bool,
         current: @escaping () -> TailnetDevices.Session?) {
        self.session = session
        self.unavailable = unavailable
        self.isConnected = isConnected
        self.current = current
    }

    init(netbird: NbStatus.Directory?, unavailable: String, connect: (() -> Void)?) {
        session = nil
        self.unavailable = unavailable
        isConnected = { false }
        current = { nil }
        self.netbird = NetbirdDirectory(directory: netbird, unavailable: unavailable, connect: connect)
    }

    var body: some View {
        Group {
            if let netbird {
                netbird
            } else if let session {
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
    /// The row files are being dragged over.
    @State private var targeted: String?
    private let files = FilesControl.shared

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
        let online = row.device.expired != true && (row.reference.group == nil || row.device.online)
        let button = Button {
            _ = open(row)
        } label: {
            DeviceRow(device: row.device, online: online, now: now, dropping: targeted == row.reference.id)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        let takes = FileSend.canSend(choice: files.choice, connected: isConnected(), thisMac: row.reference.group == nil,
                                     online: row.device.online, receives: row.device.canReceiveFiles)
        return Group {
            if takes {
                button.dropDestination(for: URL.self) { urls, _ in
                    let chosen = urls.filter(\.isFileURL)
                    // The sheet shows the progress, or why nothing went.
                    guard !chosen.isEmpty, open(row) else { return false }
                    files.send(chosen, to: row.reference.id, device: row.device.name)
                    return true
                } isTargeted: { over in
                    if over { targeted = row.reference.id } else if targeted == row.reference.id { targeted = nil }
                }
            } else {
                button
            }
        }
    }

    private func open(_ row: TailnetDevices.Row) -> Bool {
        guard let live = current(), live.epoch == directory.epoch,
              TailnetDevices.row(row.reference, in: live) != nil else { return false }
        selection = row.reference
        return true
    }
}

struct NetbirdDevicesPage: View {
    private let model = AppModel.shared

    var body: some View {
        let vpn = model.vpn, phase = vpn.state.phase, status = vpn.state.runState.netbird
        let page = NbTexts.Page(setup: model.setup, on: phase == .on, status: status)
        VStack(spacing: 0) {
            PageHeader(title: NbTexts.devices, subtitle: NbTexts.title) { EmptyView() }
            DevicesView(netbird: page.showDevices ? status?.directory() : nil,
                        unavailable: NbTexts.deviceWait(ready: page.signedIn, phase: phase, status),
                        connect: page.signedIn && NbTexts.canConnectDevices(phase) ? { model.connect() } : nil)
        }.pageGround()
    }
}

private struct NetbirdDirectory: View {
    private enum Selection: Hashable, Identifiable {
        case thisMac, peer(String)
        var id: Self { self }
    }

    let directory: NbStatus.Directory?
    let unavailable: String
    let connect: (() -> Void)?
    @State private var query = ""
    @State private var selection: Selection?

    var body: some View {
        Group {
            if let directory {
                let peers = directory.peers.filter { NbTexts.matches($0, query: query) }
                VStack(alignment: .leading, spacing: 10) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(NbTexts.thisMac).font(.subheadline.weight(.semibold)).accessibilityAddTraits(.isHeader)
                        row(directory.device, selection: .thisMac)
                    }
                    HStack(spacing: 12) {
                        SearchField(text: $query, prompt: NbTexts.searchDevices).frame(maxWidth: 320)
                        Spacer(minLength: 0)
                        Text(NbTexts.peerCount(peers.count, total: directory.peers.count)).font(.caption).foregroundStyle(Ink.dim)
                    }
                    if directory.peers.isEmpty {
                        ContentUnavailableView(NbTexts.noDevices, systemImage: "network")
                    } else if peers.isEmpty {
                        ContentUnavailableView.search(text: query)
                    } else {
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 7) {
                                ForEach(peers, id: \.ip) { peer in row(peer, selection: .peer(peer.ip ?? peer.id)) }
                            }.padding(.bottom, 12)
                        }
                    }
                }.padding(.horizontal, 22).padding(.top, 6)
            } else {
                VStack {
                    ContentUnavailableView(unavailable, systemImage: "network")
                    if let connect { Button(NbTexts.connect, action: connect).contentButton(prominent: true) }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .safeAreaInset(edge: .bottom) {
            if directory != nil {
                Text(NbTexts.devicesNote).font(.caption).foregroundStyle(Ink.dim)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 22).padding(.vertical, 10)
            }
        }
        .sheet(item: $selection) { selected in
            SheetFrame(title: device(selected).map(NbTexts.peerName) ?? NbTexts.deviceUnavailable, width: 460) {
                if let device = device(selected) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(device.status).foregroundStyle(Ink.dim)
                        ForEach(NbTexts.details(device), id: \.title) { field in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(field.title).font(.caption).foregroundStyle(Ink.dim)
                                Text(field.caption).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                            }.accessibilityElement(children: .combine)
                        }
                        if NbTexts.details(device).isEmpty { Text(NbTexts.noAddresses).foregroundStyle(Ink.dim) }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, Layout.gutter).padding(.bottom, 18)
                }
            } actions: {
                Button(NbTexts.close) { selection = nil }.contentButton().keyboardShortcut(.cancelAction)
            }
        }
        .onChange(of: directory) { _, _ in if let selection, device(selection) == nil { self.selection = nil } }
    }

    private func row(_ device: NbStatus.Device, selection: Selection) -> some View {
        Button { self.selection = selection } label: {
            DeviceRowLabel(name: NbTexts.peerName(device), detail: device.status, address: device.ip ?? device.ipv6, connected: device.online)
        }.buttonStyle(.plain).accessibilityElement(children: .combine)
    }

    private func device(_ selection: Selection) -> NbStatus.Device? {
        switch selection {
        case .thisMac: directory?.device
        case .peer(let id): directory?.peers.first { ($0.ip ?? $0.id) == id }
        }
    }
}

#endif

/// One device in the list.
struct DeviceRow: View {
    let device: TailnetDevices.Device
    let online: Bool
    let now: Date
    /// Files are being dragged over a device that can take them now.
    var dropping = false

    var body: some View {
        DeviceRowLabel(name: device.name.isEmpty ? "Unknown device" : device.name,
                       detail: dropping ? "Drop to send" : TailnetDevices.state(device, online: online, now: now),
                       address: device.ipv4, connected: online, dropping: dropping)
    }
}

private struct DeviceRowLabel: View {
    let name: String
    let detail: String
    let address: String?
    let connected: Bool
    var dropping = false

    var body: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(connected ? Ink.connected : .clear)
                .overlay { Circle().strokeBorder(connected ? .clear : Ink.dim, lineWidth: 1.5) }
                .frame(width: 8, height: 8)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(name).fontWeight(.medium)
                Text(detail).font(.caption).foregroundStyle(Ink.dim)
            }
            Spacer(minLength: 8)
            if let address {
                Text(address).font(.system(.caption, design: .monospaced))
                    .foregroundStyle(Ink.dim).lineLimit(1)
            }
            Image(systemName: "chevron.right").foregroundStyle(Ink.dim).accessibilityHidden(true)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background {
            RoundedRectangle(cornerRadius: 8).fill(Palette.surface)
            if dropping { RoundedRectangle(cornerRadius: 8).fill(Ink.accentText.opacity(0.14)) }
        }
        .overlay { if dropping { RoundedRectangle(cornerRadius: 8).strokeBorder(Ink.accentText, lineWidth: 2) } }
        .contentShape(.rect)
    }
}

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
    /// Tests supply what the sheet shows about files; the app builds it from the one send.
    var files: FileSend.Sheet? = nil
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
                Text(TailnetDevices.state(device, online: reference.group == nil || device.online, now: .now))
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
                let files = reference.group == nil ? nil : sheetFiles(for: device)
                if let setup = ping ?? productionPing(for: target) {
                    PingRow(setup: setup, target: target, files: files, isConnected: isConnected, bridge: $pingBridge)
                        .onChange(of: target.address) { _, _ in closePing() }
                        .onDisappear { closePing() }
                } else if let files {
                    FileSendButton(files: files)
                }
                if let files {
                    FileSendStatus(files: files)
                        .onAppear(perform: files.appear)
                        .onDisappear(perform: files.disappear)
                }
            } else {
                Text("Device unavailable")
            }
            Button(closeTitle, action: close)
                .keyboardShortcut(.defaultAction)
            .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(22)
        .frame(width: 430)
        // Escape closes the sheet; it never cancels a send.
        .onExitCommand(perform: close)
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

    private func close() {
        visible = false
        closePing()
        dismiss()
    }

    /// "Close" while it sends: closing doesn't stop it.
    private var closeTitle: String {
        guard reference.group != nil, let session = current(),
              let device = TailnetDevices.row(reference, in: session)?.device,
              sheetFiles(for: device)?.sending == true else { return "Done" }
        return "Close"
    }

    private func sheetFiles(for device: TailnetDevices.Device) -> FileSend.Sheet? {
        if let files { return files }
        #if UNBRAID_TESTS
        return nil
        #else
        let control = FilesControl.shared
        let (peer, name) = (reference.id, device.name)
        var sheet = FileSend.Sheet(board: control.board, peer: peer,
                                   canSend: FileSend.canSend(choice: control.choice, connected: isConnected(), thisMac: false,
                                                             online: device.online, receives: device.canReceiveFiles),
                                   choose: { control.choose(for: peer, device: name) }, cancel: { control.cancelSend() })
        sheet.appear = { control.watch(peer) }
        sheet.disappear = { control.unwatch(peer) }
        return sheet
        #endif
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
    var files: FileSend.Sheet? = nil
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
                    HStack(spacing: 8) {
                        if let files { FileSendButton(files: files) }
                        Button(row.title) { act(row, stopping: stopping) }
                            .disabled(!row.enabled)
                            .accessibilityLabel(row.voiceOver)
                    }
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
            } else if let files {
                FileSendButton(files: files)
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
