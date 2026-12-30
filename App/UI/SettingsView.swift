import ServiceManagement
import SwiftUI

// The Settings window (⌘,): a sidebar of panes (General, Providers, Home access, Tailscale, Protection, Statistics,
// About), each a page of rows built from the shared SettingsPage and SettingsRow, and the sheets they open. Also
// `Site`, the unbraid.app addresses the app links to.

private enum Pane: Int, CaseIterable, Identifiable {
    case general = 5, providers = 0, home = 6, tailscale = 1, netbird = 7, protection = 2, statistics = 3, about = 4
    var id: Int { rawValue }
    var available: Bool { self != .netbird || Setup.netbirdSupported }
    var title: String {
        switch self {
        case .general: "General"
        case .providers: "Providers"
        case .home: "Home access"
        case .tailscale: "Tailscale"
        case .netbird: NbTexts.title
        case .protection: "Protection"
        case .statistics: "Statistics"
        case .about: "About"
        }
    }
    var color: Color {
        switch self {
        case .general, .about: IconTile.Tile.gray
        case .providers: IconTile.Tile.blue
        case .home: IconTile.Tile.green
        case .tailscale: IconTile.Tile.indigo
        case .netbird: IconTile.Tile.teal
        case .protection: IconTile.Tile.red
        case .statistics: IconTile.Tile.purple
        }
    }
    var symbol: String {
        switch self {
        case .general: "gearshape.fill"
        case .providers: "server.rack"
        case .home: "house.fill"
        case .tailscale: "circle.grid.3x3.fill"
        case .netbird: NbTexts.symbol
        case .protection: "shield.fill"
        case .statistics: "chart.bar.fill"
        case .about: "info.circle.fill"
        }
    }
}

struct SettingsView: View {
    static func openTailscale() {
        Presentation.shared.settingsTab = Pane.tailscale.rawValue
        AppDelegate.openSettingsWindow()
    }

    static func openNetbird() {
        guard Setup.netbirdSupported else { return }
        Presentation.shared.settingsTab = Pane.netbird.rawValue
        AppDelegate.openSettingsWindow()
    }

    /// Opens where it was left. A setting's own link (`settingsTab`) goes first.
    @State private var navigation = SettingsNavigation(pane: (UserDefaults.standard.object(forKey: SettingsView.paneKey) as? Int)
        .flatMap { Pane(rawValue: $0) }.flatMap { $0.available ? $0 : nil } ?? .general)
    private var pane: Pane? {
        get { navigation.pane }
        nonmutating set { navigation.pane = newValue }
    }
    private static let paneKey = "settingsPane"
    @State private var windowID: ObjectIdentifier?
    var body: some View {
        NavigationSplitView {
            List(selection: Binding(get: { pane }, set: { chosen in
                if let chosen, chosen != pane { Presentation.shared.clearSlowKeySettings() }
                pane = chosen
            })) {
                Section { row(.general) }
                Section {
                    row(.providers); row(.home); row(.tailscale)
                    if Setup.netbirdSupported { row(.netbird) }
                }
                Section { row(.protection); row(.statistics) }
                Section { row(.about) }
            }.listStyle(.sidebar).tint(Ink.accent).sidebarGround()
                .toolbar(removing: .sidebarToggle).navigationSplitViewColumnWidth(min: 200, ideal: 200, max: 200)
        } detail: {
            let selected = pane ?? .general
            NavigationStack(path: $navigation.path) {
                Group {
                    switch selected {
                    case .general: GeneralTab()
                    case .providers: ConnectionsTab(path: $navigation.path, showTailscale: { pane = .tailscale }, showNetbird: { pane = .netbird })
                    case .home: HomeTab()
                    case .tailscale: TailscaleTab()
                    case .netbird: if Setup.netbirdSupported { NetbirdTab() }
                    case .protection: ProtectionTab()
                    case .statistics: StatisticsTab()
                    case .about: AboutTab()
                    }
                }.navigationTitle(selected.title)
                .navigationDestination(for: String.self) { id in
                    // The entry row is gated. Keep the page open if the last saved rule is deleted there.
                    if Setup.netbirdSupported, id == NbTexts.localNamesRoute {
                        LocalNamesRoute(pane: .home, path: $navigation.path, titleOverride: NbTexts.title) { pane = .home }
                    } else if let from = LocalNamesEntryText.pane(route: id) {
                        LocalNamesRoute(pane: from, path: $navigation.path) { pane = .home }
                    } else if let provider = Providers.get(id) { ProviderDetail(provider: provider, path: $navigation.path) }
                }
            }
        }
        .onChange(of: pane) { _, new in
            navigation.path.removeAll()
            if let new { UserDefaults.standard.set(new.rawValue, forKey: Self.paneKey) }
        }
        .toolbar(removing: .title)
        .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
        .frame(width: 860, height: 600)
        .backupSheets()
        .onChange(of: Presentation.shared.settingsTab, initial: true) { _, target in
            if let target {
                Presentation.shared.clearSlowKeySettings()
                if let value = Pane(rawValue: target), value.available { navigation.open(value) }
                Presentation.shared.settingsTab = nil
            }
        }
        .onChange(of: Presentation.shared.slowKeySettings, initial: true) { _, opening in
            if let opening, Presentation.shared.takeSlowKeySettings(opening) { navigation.open(.tailscale) }
        }
        .background {
            if Setup.netbirdSupported { WindowProbe { windowID = ObjectIdentifier($0) } }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { note in
            if Setup.netbirdSupported, let window = note.object as? NSWindow, ObjectIdentifier(window) == windowID {
                AppModel.shared.cancelNetbirdSignIn()
            }
        }
        .onDisappear {
            Presentation.shared.clearSlowKeySettings()
            if Setup.netbirdSupported { AppModel.shared.cancelNetbirdSignIn() }
        }
        #if DEBUG
        .onReceive(NotificationCenter.default.publisher(for: DebugHooks.settingsNote)) {
            if let value = $0.object as? Int, let target = Pane(rawValue: value), target.available { navigation.open(target) }
        }
        .task {
            guard PerfHost.active, getenv("UNBRAID_PERF_MULLVAD") != nil else { return }
            pane = .providers
            try? await Task.sleep(for: .milliseconds(200))
            navigation.path = ["mullvad"]
        }
        #endif
    }
    private func row(_ pane: Pane) -> some View {
        Label { Text(pane.title) } icon: { IconTile(symbol: pane.symbol, color: pane.color, size: 20) }.tag(pane)
    }
}

private struct SettingsTileKey: EnvironmentKey {
    static let defaultValue = IconTile.Tile.gray
}

private extension EnvironmentValues {
    var settingsTile: Color {
        get { self[SettingsTileKey.self] }
        set { self[SettingsTileKey.self] = newValue }
    }
}

struct SettingsPage<Content: View, Actions: View>: View {
    let title: String, subtitle: String
    var tile: Color = IconTile.Tile.gray
    @ViewBuilder var content: Content
    @ViewBuilder var actions: Actions
    var body: some View {
        VStack(spacing: 0) {
            PageHeader(title: title, subtitle: subtitle) { actions }
            Form { content }.formStyle(.grouped).scrollContentBackground(.hidden).environment(\.settingsTile, tile)
        }.pageGround()
    }
}

extension SettingsPage where Actions == EmptyView {
    init(title: String, subtitle: String, tile: Color = IconTile.Tile.gray, @ViewBuilder content: () -> Content) {
        self.init(title: title, subtitle: subtitle, tile: tile, content: content, actions: { EmptyView() })
    }
}

struct SettingsRow<Accessory: View, Below: View>: View {
    let title: String
    var caption: String? = nil
    var symbol: String
    var tile: Color? = nil
    var mark: String? = nil
    var status: ProviderStatus? = nil
    var captionDot: Color? = nil
    var route: Route? = nil
    /// Long captions (the source offer) may need every line.
    var captionLines: Int? = 2
    @Environment(\.settingsTile) private var paneTile
    @ViewBuilder var accessory: Accessory
    @ViewBuilder var below: Below
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                Group {
                    if let route { RouteBadge(route: route) }
                    else if let mark { IconTile(text: mark, color: IconTile.Tile.gray, size: 24) }
                    else { IconTile(symbol: symbol, color: tile ?? paneTile, size: 24) }
                }.frame(width: Measure.rowIcon, height: Measure.rowIcon).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(.system(size: 13))
                    if let status { ProviderStatusLine(status: status) }
                    else if let caption {
                        HStack(spacing: 5) {
                            if let captionDot { StatusDot(color: captionDot) }
                            Text(caption).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(captionLines).help(caption)
                        }
                    }
                }.frame(minWidth: 160, alignment: .leading).layoutPriority(1).accessibilityElement(children: .combine)
                Spacer(minLength: 8)
                // A button keeps its whole title; the caption wraps instead.
                accessory.fixedSize()
            }
            if Below.self != EmptyView.self {
                below.padding(.leading, Measure.rowIcon + 12).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        // A row used as a button answers a click anywhere across it, not only on its text.
        .frame(minHeight: Measure.listRow).contentShape(.rect)
    }
}

extension SettingsRow where Below == EmptyView {
    init(title: String, caption: String? = nil, symbol: String, tile: Color? = nil, mark: String? = nil,
         status: ProviderStatus? = nil, captionDot: Color? = nil, route: Route? = nil, captionLines: Int? = 2,
         @ViewBuilder accessory: () -> Accessory) {
        self.init(title: title, caption: caption, symbol: symbol, tile: tile, mark: mark, status: status,
                  captionDot: captionDot, route: route, captionLines: captionLines, accessory: accessory, below: { EmptyView() })
    }
}

private extension AppModel {
    func pref(_ key: WritableKeyPath<Prefs, Bool>) -> Binding<Bool> {
        Binding(get: { self.setup.prefs[keyPath: key] }, set: { v in self.setPrefs { $0[keyPath: key] = v } })
    }
    /// A running tunnel keeps the profile it started with; some options only reach it on the next connect.
    var tunnelUp: Bool { vpn.state.phase == .on || vpn.state.phase == .paused }
    /// What changing a profile option does now: connected, the VPN restarts at once (a moment without it).
    var appliesLater: String { vpn.state.phase == .on ? "Changing this restarts the VPN: for a moment apps may use your normal connection." : "Applies when you resume." }
}

// MARK: - General

private struct GeneralTab: View {
    private let model = AppModel.shared
    @AppStorage(Transparency.pageKey) private var pageClearness = 0.0
    @AppStorage(Transparency.sidebarKey) private var sidebarSolidity = 0.0
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        let ext = model.vpn.tunnel.ext
        let allowed = Transparency.allowed(reduceTransparency: reduceTransparency, contrast: contrast)
        let pagePercent = Int((Transparency.bounded(pageClearness) * 100).rounded())
        let sidebarPercent = Int((Transparency.bounded(sidebarSolidity) * 100).rounded())
        SettingsPage(title: "General", subtitle: "Appearance, transparency, startup and backup") {
            if let n = model.notice { Section { NoticeRow(text: n) } }
            Section { AppearanceTiles() } header: { Text("Appearance") } footer: { Text("System follows the Mac's light and dark setting.") }
            Section {
                TransparencyTiles(allowed: allowed)
                SettingsRow(title: "Page background", caption: pagePercent == 0 ? "Solid" : "See-through \(pagePercent)%", symbol: "rectangle.on.rectangle") {
                    EmptyView()
                } below: {
                    Slider(value: $pageClearness, in: 0...1) { Text("Page background") } minimumValueLabel: { end("Solid") } maximumValueLabel: { end("See-through") } ticks: { SliderTick(0); SliderTick(0.5); SliderTick(1) }
                        .labelsHidden().accessibilityValue("\(pagePercent) percent").disabled(!allowed)
                }
                SettingsRow(title: "Sidebar", caption: sidebarPercent == 0 ? (scheme == .dark ? "Same as the page" : "System glass") : "Solid \(sidebarPercent)%", symbol: "sidebar.left") {
                    EmptyView()
                } below: {
                    Slider(value: $sidebarSolidity, in: 0...1) { Text("Sidebar") } minimumValueLabel: { end(scheme == .dark ? "Page" : "Glass") } maximumValueLabel: { end("Solid") } ticks: { SliderTick(0); SliderTick(0.5); SliderTick(1) }
                        .labelsHidden().accessibilityValue("\(sidebarPercent) percent").disabled(!allowed)
                }
                SettingsRow(title: "Liquid Glass", caption: "How clear the glass is: set in System Settings", symbol: "drop", tile: IconTile.Tile.teal) {
                    Button("Open Appearance Settings…") {
                        if let u = URL(string: "x-apple.systempreferences:com.apple.Appearance-Settings.extension") { NSWorkspace.shared.open(u) }
                    }.contentButton()
                }
            } header: { Text("Transparency") } footer: {
                Text(allowed ? "The page never goes so clear that text is hard to read, and cards stay solid. Reduce Transparency and Increase Contrast in Accessibility turn this off." : "Off while Reduce Transparency or Increase Contrast is on in Accessibility. Cards, lists and text stay solid.")
            }
            Section {
                LoginItemToggle()
                SettingsRow(title: "Network extension", caption: extensionStatus(ext).0, symbol: "puzzlepiece.extension", captionDot: extensionStatus(ext).1) {
                    Button("Open Login Items…") {
                        if let u = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") { NSWorkspace.shared.open(u) }
                    }.contentButton().help("Open Login Items & Extensions…")
                } below: {
                    if case .failed = ext { Button("Try Again") { model.vpn.tunnel.installExtension() }.contentButton() }
                }
            } header: { Text("Startup") } footer: { Text("macOS asks once to allow the extension. It runs the tunnel for every app.") }
            BackupSection()
        }
    }
    /// A slider's end label: small and quiet, one width for both sliders so their tracks line up.
    private func end(_ text: String) -> some View {
        Text(text).font(.system(size: 11)).foregroundStyle(Ink.dim).lineLimit(1).fixedSize().frame(width: 76)
    }
    private func extensionStatus(_ ext: TunnelControl.Extension) -> (String, Color) {
        switch ext {
        case .ready: ("Active", Ink.successText)
        case .installing, .unknown: ("Checking", Ink.off)
        case .needsApproval: ("Needs approval", Ink.warningText)
        case .needsRestart: ("Restart your Mac to finish installing", Ink.warningText)
        case .failed(let why): (why, Ink.failedText)
        }
    }
}

/// Back Up Settings and Restore Settings; neither while the setup on show is a stand-in for one that couldn't be read.
private struct BackupSection: View {
    private let model = AppModel.shared
    var body: some View {
        let held = model.store.setupStandIn
        let caption = model.store.setupReadBlock == .unsupportedDNSRules ? BackupTexts.unsupportedStandIn : BackupTexts.standIn
        Section {
            Button { BackupFlow.shared.startSave() } label: {
                SettingsRow(title: "Back Up Settings…", caption: held ? caption : nil, symbol: "externaldrive") { EmptyView() }
            }.buttonStyle(.plain).disabled(held)
            Button { BackupFlow.shared.chooseFile() } label: {
                SettingsRow(title: "Restore Settings…", caption: held ? caption : nil, symbol: "clock.arrow.circlepath") { EmptyView() }
            }.buttonStyle(.plain).disabled(held)
        } header: { Text("Backup") } footer: { Text(BackupTexts.footer) }
    }
}

struct SubToggle: View {
    let title: String, sub: String
    var symbol: String = "switch.2"
    var captionLines: Int?
    @Binding var isOn: Bool
    init(_ title: String, _ sub: String, symbol: String = "switch.2", captionLines: Int? = 2, isOn: Binding<Bool>) {
        self.title = title; self.sub = sub; self.symbol = symbol; self.captionLines = captionLines; _isOn = isOn
    }
    var body: some View {
        SettingsRow(title: title, caption: sub, symbol: symbol, captionLines: captionLines) {
            Toggle("", isOn: $isOn).rowSwitch().accessibilityLabel(title).accessibilityHint(sub)
        }
    }
}

struct ErrorLine: View {
    let text: String
    var body: some View { Label(text, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Ink.failedText) }
}

// MARK: - Connections

private struct ConnectionsTab: View {
    private let model = AppModel.shared
    @State private var adding = false
    @State private var addingProxy = false
    @Binding var path: [String]
    let showTailscale: () -> Void
    let showNetbird: () -> Void
    @State private var importer = Importer()
    @State private var erasing = false
    @State private var now = Date.now

    var body: some View {
        let s = model.setup
        let signed = Providers.all.filter { model.accounts[$0.id] != nil }
        let own = s.servers.count + s.proxyServers.count
        SettingsPage(title: "Providers", subtitle: "\(signed.count) provider\(signed.count == 1 ? "" : "s") · \(own) server\(own == 1 ? "" : "s") of your own", tile: IconTile.Tile.blue) {
            if let n = model.notice { Section { NoticeRow(text: n) } }
            Section("Signed in") {
                ForEach(signed, id: \.id) { p in
                    NavigationLink(value: p.id) {
                        SettingsRow(title: p.name, symbol: "person", mark: String(p.name.prefix(1)), status: status(p, s)) {
                            // The navigation link draws its own chevron.
                            EmptyView()
                        }
                    }
                }
                if signed.isEmpty {
                    SettingsRow(title: "No provider yet", caption: "Add one with Add Provider…", symbol: "person") { EmptyView() }
                }
            }
            Section {
                Button(action: showTailscale) {
                    SettingsRow(title: "Tailscale", caption: "Use Tailscale or your own Headscale server", symbol: "circle.grid.3x3") {
                        Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
                    }
                }.buttonStyle(.plain)
                if Setup.netbirdSupported {
                    Button(action: showNetbird) {
                        SettingsRow(title: NbTexts.title, caption: NbTexts.providerCaption, symbol: NbTexts.symbol, tile: IconTile.Tile.teal) {
                            Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
                        }
                    }.buttonStyle(.plain)
                }
            }
            Section("My Servers") {
                ForEach(s.servers) { ServerRow(server: $0) { importer.refill($0) } }
                ForEach(s.proxyServers, id: \.item) { ProxyServerRow(proxy: $0) }
                Button { importer.file() } label: {
                    SettingsRow(title: "Import WireGuard or OpenVPN File…", symbol: "doc") { EmptyView() }
                }.buttonStyle(.plain)
                Button { importer.shadowsocks() } label: {
                    SettingsRow(title: "Add Shadowsocks Link…", symbol: "link") { EmptyView() }
                }.buttonStyle(.plain)
                Button { addingProxy = true } label: {
                    SettingsRow(title: "Add Proxy Server…", symbol: "network") { EmptyView() }
                }.buttonStyle(.plain)
                if let e = importer.error { ErrorLine(text: e) }
            }
            Section {
                ForEach(Providers.imports, id: \.id) { g in
                    SettingsRow(title: g.name, caption: g.note.map { g.where + "\n" + $0 } ?? g.where, symbol: "person", mark: String(g.name.prefix(1))) {
                        if let u = URL(string: g.url) { SwiftUI.Link("Download Config", destination: u).contentButton().controlSize(.small) }
                        Button("Import File…") { importer.file(g.openVpn ? .ovpn : .wg, prefix: g.name) }.contentButton().controlSize(.small)
                    }
                }
            } header: { Text("Providers without an app here") } footer: { Text("Download a config from the provider, then import it.") }
            // The one action that forgets the setup: signing out of a single provider keeps it.
            Section {
                Button(role: .destructive) { erasing = true } label: {
                    SettingsRow(title: "Sign Out of Everything…", symbol: "rectangle.portrait.and.arrow.right", tile: IconTile.Tile.red) { EmptyView() }
                }.buttonStyle(.plain).foregroundStyle(Ink.failedText)
            } header: { Text("Sign out") } footer: { Text("Signs out of every provider and Tailscale, and forgets routes, app choices, your servers and the Home WireGuard on this Mac.") }
        }
        actions: { Button("Add Provider…") { adding = true }.contentButton() }
        .confirmationDialog("Sign out of everything?", isPresented: $erasing, titleVisibility: .visible) {
            Button("Sign Out of Everything", role: .destructive) { Task { await model.signOutAll() } }
        } message: { Text("You'll be back at sign-in with nothing set up.") }
        .task {
            while !Task.isCancelled {
                now = .now
                try? await Task.sleep(for: .seconds(5))
            }
        }
        .sheet(isPresented: $adding) { SignInView(first: false) }
        // A proxy server lives on a route (it has no saved-server copy), so one added here is a new route; only the user
        // makes it the default.
        .sheet(isPresented: $addingProxy) {
            ProxySheet(note: "Adding a server also creates a route for it.") { model.addProxy("", $0, keepDefault: true) }
        }
        // Saved servers made here are not routes yet: they are picked for a route in Routes.
        .importFlow(importer, target: nil)
    }

    private func status(_ p: any Provider, _ s: Setup) -> ProviderStatus {
        let used = s.routes.contains { !$0.imported && $0.loc.provider == p.id }
        let active = s.activeRoutes.filter { !$0.imported && $0.loc.provider == p.id }
        let v = model.vpn.state
        let messages = active.compactMap { v.blocked[$0.id] }
        let connected = v.phase == .on && !active.isEmpty && active.allSatisfy { route in
            v.servers[route.id] != nil && model.vpn.running?.route(route.id)?.loc == route.loc
        }
        return ProviderStatus.reduce(name: p.name, used: used,
                                     refused: messages.contains { $0 == "\(p.name) refused this Mac. Sign in again" },
                                     settingUp: ProviderStatus.settingUp(signedIn: model.signedInAt[p.id], seconds: p.keySetup, now: now),
                                     blocked: !messages.isEmpty,
                                     listFresh: ProviderStatus.listFresh(model.store.countriesFresh(p.id), failed: model.catalogFailures.contains(p.id)), connected: connected,
                                     dropping: active.first(where: { v.dropping.contains($0.id) }).map { Limits.dropping($0.name, p.name, p.id == "mullvad" || p.id == "ivpn" ? "device" : "connection", noFixedCap: Limits.noFixedCap(p.id)) },
                                     oldList: p.listSource == nil ? nil : ProviderStatus.oldList(model.catalogDates[p.id], now: now),
                                     removed: messages.contains { $0 == "\(p.name) no longer has this Mac. Sign in again." })
    }

}

private func statusColor(_ tone: StatusTone) -> Color {
    switch tone {
    case .good: Ink.successText
    case .warn: Ink.warningText
    case .bad: Ink.failedText
    case .idle: .secondary
    }
}

/// A saved server: its kind and use, with rename and remove.
private struct ServerRow: View {
    let server: OwnServer
    /// Restored without its keys: import its config again.
    let refill: (OwnServer) -> Void
    private let model = AppModel.shared
    @State private var renaming = false
    @State private var removing = false
    @State private var name = ""

    var body: some View {
        let n = model.setup.routes.filter { $0.own == server.id }.count
        let use = "\(server.kind) · " + (n == 0 ? "not in use" : "used by \(n) route\(n == 1 ? "" : "s")")
        SettingsRow(title: server.name, caption: server.keyless ? "\(BackupTexts.needsConfig) · \(use)" : use, symbol: "server.rack", mark: server.code,
                    captionDot: server.keyless ? Ink.warningText : nil) {
            if server.keyless { Button("Add Its Config Again…") { refill(server) }.contentButton() }
            Menu {
                if server.keyless { Button("Add Its Config Again…") { refill(server) } }
                Button("Rename…") { name = server.name; renaming = true }
                Button("Remove…", role: .destructive) { removing = true }
            } label: { Image(systemName: "ellipsis").foregroundStyle(.secondary).frame(width: 28, height: 28).contentShape(.rect) }
                .menuStyle(.button).buttonStyle(.borderless).menuIndicator(.hidden).tint(.secondary).help("Server actions")
                .accessibilityLabel("Actions for \(server.name)")
        }
        .alert("Rename", isPresented: $renaming) {
            TextField("Name", text: $name, prompt: Text("e.g. Home VPS"))
            Button("Save") { model.renameServer(server.id, name) }.disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Remove \(server.name)?", isPresented: $removing, titleVisibility: .visible) {
            Button("Remove", role: .destructive) { model.removeServer(server.id) }
        } message: {
            Text(model.setup.serverRemovalText(server.id))
        }
    }
}

/// A proxy server in My Servers, laid out as `ServerRow`: it lives on its routes, so Remove takes them with it.
private struct ProxyServerRow: View {
    let proxy: Socks5Profile
    private let model = AppModel.shared
    @State private var renaming = false
    @State private var removing = false
    @State private var name = ""
    @State private var enteringPassword = false

    var body: some View {
        let needsPassword = model.setup.proxyNeedsPassword(proxy.item)
        SettingsRow(title: proxy.name, caption: model.setup.proxyUse(proxy), symbol: "server.rack", mark: "S5",
                    captionDot: needsPassword ? Ink.warningText : nil, captionLines: needsPassword ? nil : 2) {
            if needsPassword, proxy.username != nil { enterPassword.contentButton() }
            Menu {
                if needsPassword, proxy.username != nil { enterPassword }
                Button("Rename…") { name = proxy.name; renaming = true }
                Button("Remove…", role: .destructive) { removing = true }
            } label: { Image(systemName: "ellipsis").foregroundStyle(.secondary).frame(width: 28, height: 28).contentShape(.rect) }
                .menuStyle(.button).buttonStyle(.borderless).menuIndicator(.hidden).tint(.secondary).help("Server actions")
                .accessibilityLabel("Actions for \(proxy.name)")
        }
        .alert("Rename", isPresented: $renaming) {
            TextField("Name", text: $name, prompt: Text("e.g. Office"))
            Button("Save") { model.renameProxy(proxy.item, name) }.disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Remove \(proxy.name)?", isPresented: $removing, titleVisibility: .visible) {
            Button("Remove", role: .destructive) { model.removeProxy(proxy.item) }
        } message: {
            Text(model.setup.proxyRemovalText(proxy.item))
        }
        .sheet(isPresented: $enteringPassword) {
            if let username = proxy.username {
                ProxyPasswordSheet(name: proxy.name, username: username, destination: proxy.endpoint) { model.giveProxyPassword(proxy, $0) }
            }
        }
    }

    private var enterPassword: some View {
        Button("Enter Password…") { enteringPassword = true }
            .accessibilityLabel("Enter password for \(proxy.name), \(proxy.endpoint)")
    }
}

private struct HomeTab: View {
    private let model = AppModel.shared
    var body: some View {
        let home = model.setup.home
        SettingsPage(title: "Home access", subtitle: "This network: \(model.setup.prefs.lan ? "On" : "Off") · Tailscale: \(home.tailscale ? "On" : "Off") · WireGuard: \(home.wg == nil ? "Not set up" : "On")", tile: IconTile.Tile.green) {
            LocalAccess()
        }
    }
}

/// LAN, home through Tailscale or a WireGuard tunnel, and the home subnets.
private struct LocalAccess: View {
    private let model = AppModel.shared
    @State private var editing = false

    var body: some View {
        let h = model.setup.home
        Section {
            SettingsRow(title: "Reach devices on this network", caption: "Printers, network drives and your router stay reachable from every app", symbol: "wifi") {
                Toggle("", isOn: model.pref(\.lan)).rowSwitch().accessibilityLabel("Reach devices on this network")
            }
        } header: { Text("This network") } footer: {
            Text("Blocked apps too, unless the kill switch covers your home network."
                 + (model.tunnelUp && model.setup.prefs.killLevel == .off ? " " + model.appliesLater : ""))
        }
        Section {
            SubToggle("Home through Tailscale", (h.subnets.isEmpty ? "Your Tailscale devices" : "Your Tailscale devices and \(h.subnets.joined(separator: ", "))") + " from every app except blocked apps", symbol: "house",
                      isOn: Binding(get: { h.tailscale }, set: { v in model.setHome { $0.tailscale = v } }))
                .disabled(model.needsAccountSelection || model.accountChange != nil || model.store.tsAccountsHeld)
            SettingsRow(title: "Home subnets through Tailscale", caption: (h.subnets.isEmpty ? "None" : h.subnets.joined(separator: ", ")) + " · a WireGuard tunnel uses its own config's ranges", symbol: "network") {
                Button("Edit…") { editing = true }.contentButton()
                    .disabled(model.needsAccountSelection || model.accountChange != nil)
            }
            if Setup.netbirdSupported {
                let phase = model.vpn.state.phase
                let netbird = NbTexts.Page(setup: model.setup, on: phase == .on, status: model.vpn.state.runState.netbird)
                Button(action: SettingsView.openNetbird) {
                    SettingsRow(title: NbTexts.homeAccess, caption: netbird.overview, symbol: NbTexts.symbol, tile: IconTile.Tile.teal) {
                        Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
                    }
                }.buttonStyle(.plain)
            }
            HomeWireGuardRow()
            if h.wg != nil { PauseWifiRows() }
            LocalNamesEntryRow(pane: .home, gate: LocalNamesGate.production)
        } header: { Text("From anywhere") } footer: {
            Text(model.tunnelUp ? model.appliesLater + " A WireGuard tunnel can connect to your router (e.g. a FRITZ!Box)."
                 : "A WireGuard tunnel can connect to your router (e.g. a FRITZ!Box).")
        }
        .sheet(isPresented: $editing) { SubnetsEditor() }
    }
}

private struct HomeWireGuardRow: View {
    private let model = AppModel.shared
    @State private var picking = false
    @State private var error: String?
    @State private var removing: WgPeer?

    var body: some View {
        let wg = model.setup.home.wg
        VStack(alignment: .leading, spacing: 4) {
            SettingsRow(title: "Home WireGuard tunnel", caption: wg.map { "\($0.name) · \($0.endpoint)" } ?? "Not set up · import your router's .conf", symbol: "network") {
                Button(wg == nil ? "Import…" : "Replace…") { error = nil; picking = true }.contentButton()
                if let wg { Button("Remove", role: .destructive) { removing = wg }.contentButton() }
            }
            if let error { ErrorLine(text: error) }
        }
        .confirmationDialog("Remove home WireGuard tunnel?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible, presenting: removing) { peer in
            Button("Remove", role: .destructive) { model.setHome { if $0.wg == peer { $0.wg = nil } } }
        } message: { _ in Text("You'll need to import the config again to use it.") }
        .fileImporter(isPresented: $picking, allowedContentTypes: Importer.types) { r in
            guard case .success(let url) = r else { return }
            switch readConfig(url) {
            case .success(let text): error = model.importHomeWireGuard(text)
            case .failure(let f): error = f.errorDescription
            }
        }
    }
}

/// "Pause on trusted Wi-Fi", under the tunnel it pauses. Off, nothing is read or asked.
private struct PauseWifiRows: View {
    private let model = AppModel.shared
    private let wifi = WifiNames.shared
    @State private var typing = false
    @State private var typed = ""

    var body: some View {
        let home = model.setup.home, on = home.pauseOnWifi == true, peer = home.wg?.publicKey
        let names = model.store.networks.trusted(for: peer)
        SettingsRow(title: "Pause on trusted Wi-Fi", caption: caption(on), symbol: "house") {
            Toggle("", isOn: Binding(get: { on }, set: { v in
                model.setHome { $0.pauseOnWifi = v ? true : nil }
                if v, wifi.access == .notAsked { wifi.allow() }
            })).rowSwitch().accessibilityLabel("Pause on trusted Wi-Fi")
        }
        if on {
            let actions = WifiNetwork.nameActions(current: wifi.current, readable: wifi.access == .allowed, saved: names, purpose: .trust)
            if wifi.access != .allowed {
                SettingsRow(title: wifi.access == .off ? "Location is switched off" : "Can't read the Wi-Fi name",
                            caption: "Allow Location for unbraid. Until then the Home tunnel stays on.", symbol: "exclamationmark.triangle.fill") {
                    Button(wifi.access == .notAsked ? "Allow Location…" : "Open System Settings") { wifi.allow() }.contentButton()
                }
            }
            ForEach(names, id: \.self) { name in
                SettingsRow(title: name, caption: model.trustedWifi.pausedOn == name ? "Home tunnel paused on this Wi-Fi" : "Trusted", symbol: "wifi") {
                    Button("Remove") { model.store.updateNetworks { $0.distrust(wifi: name) } }.contentButton().accessibilityLabel("Stop trusting \(name)")
                }
            }
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    Button("Trust the Wi-Fi I'm on Now") { if let n = wifi.current?.name { trust(n) } }.contentButton().disabled(actions.currentDisabled)
                    Button("Type a Wi-Fi Name…") { typed = ""; typing = true }.contentButton().disabled(actions.manualDisabled)
                }
                if let why = actions.reason { Text(why).font(.system(size: 12)).foregroundStyle(.secondary) }
                Text("Only Wi-Fi protected by WPA2 or newer counts, and the name must match exactly. Someone who knows a Wi-Fi's password can copy its name and make unbraid pause the Home tunnel there too. The names stay on this Mac and are never in backups.")
                    .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .alert("Type a Wi-Fi Name", isPresented: $typing) {
                TextField("Name", text: $typed)
                Button("Trust") { trust(typed) }.disabled(NetworkRules.wifiName(typed) == nil)
                Button("Cancel", role: .cancel) {}
            } message: { Text("The name must match exactly, capitals and spaces included.") }
        }
    }

    private func caption(_ on: Bool) -> String {
        guard on else { return "On Wi-Fi you choose, unbraid reaches home devices directly. macOS counts Wi-Fi names as location, so this asks for Location." }
        return switch model.trustedWifi.state {
        case .paused(let n) where model.trustedWifi.pausedOn == n: "Home tunnel paused · on \(n). The rest of the VPN stays on."
        case .insecure: "This Wi-Fi isn't secure enough: the Home tunnel stays on."
        case .notOnWifi: "Not on Wi-Fi: the Home tunnel stays on."
        case .notConnected: "Kept for when you connect."
        default: "Home devices are reached directly on trusted Wi-Fi. The rest of the VPN stays on."
        }
    }

    private func trust(_ name: String) {
        guard let peer = model.setup.home.wg?.publicKey else { return }
        model.store.updateNetworks { _ = $0.trust(wifi: name, peer: peer) }
    }
}

private struct SubnetsEditor: View {
    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    private var list: [String] { text.split(whereSeparator: { ", \t\n".contains($0) }).map(String.init) }
    /// Private IPv4 ranges in CIDR notation only; the engine sends these through Tailscale.
    private var valid: Bool { list.allSatisfy { $0.contains("/") && Compiler.isPrivate($0) } }

    var body: some View {
        FormSheet(title: "Home Subnets") {
            Section {
                TextField("Subnets", text: $text, prompt: Text("192.168.1.0/24"))
                if !valid { ErrorLine(text: "Use a private range such as 192.168.1.0/24") }
            } footer: { Text("Separate several with commas.") }
        } actions: {
            Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            Button("Save") { model.setHome { $0.subnets = list.compactMap(Compiler.canonical).reduce(into: []) { if !$0.contains($1) { $0.append($1) } } }; dismiss() }.keyboardShortcut(.defaultAction).contentButton(prominent: true).disabled(!valid)
        }
        .onAppear { text = model.setup.home.subnets.joined(separator: ", ") }
    }
}

/// One signed-in provider: what uses it, its options, and sign-out last.

private struct ProtonDirectorySettings: View {
    let status: ProtonSetup.Status
    let signIn: () -> Void
    let disconnect: () -> Void
    @State private var confirmDisconnect = false

    var body: some View {
        switch status {
        case .idle, .ended:
            Button(action: signIn) {
                SettingsRow(title: "Sign In for Proton's Server List",
                            caption: status == .ended ? "Your Proton session ended" : "WireGuard key imported",
                            symbol: "person.badge.key") { EmptyView() }
            }.buttonStyle(.plain)
        case .loading, .ready, .unavailable, .disconnecting:
            SettingsRow(title: "Proton's server list", caption: caption, symbol: "server.rack") {
                Button("Disconnect Server List") { confirmDisconnect = true }
                    .contentButton().disabled(status == .disconnecting)
            }
            .confirmationDialog("Disconnect Proton's server list?", isPresented: $confirmDisconnect) {
                Button("Disconnect Server List", role: .destructive, action: disconnect)
            } message: {
                Text("Your apps stay assigned to their routes. Sign in again to use Proton's server list.")
            }
        }
    }

    private var caption: String {
        switch status {
        case .loading: "Loading locations…"
        case .unavailable: "Couldn't get Proton's server list. Retry in the location picker."
        case .disconnecting: "Disconnecting…"
        default: "Refreshes automatically, including after a restart"
        }
    }
}

private struct ProviderDetail: View {
    let provider: any Provider
    private let model = AppModel.shared
    @Binding var path: [String]
    @State private var confirming = false
    @State private var protonFlow: ProtonSignInFlow?
    @State private var protonCatalogueTurnOff: (choice: AppModel.ProtonCataloguePreference, message: String)?
    @State private var plan: String?
    @State private var device: String?
    @State private var facts: String?
    @State private var deviceCount: Int?
    /// What the provider counts in use for the account, every app's (AirVPN, with an API key).
    @State private var inUse: Int?
    @State private var listDate: Int64?
    @State private var revoked = false
    @State private var limit: Limit?
    @State private var editingLimit = false
    @State private var limitText = ""
    /// The option whose "Another…" number is being typed (IVPN's port).
    @State private var typing: ProviderOption?
    @State private var typedText = ""
    @State private var runningLinks: [String: Link] = [:]
    @State private var runningSetup: Setup?
    #if DEBUG
    @State private var advanced = PerfHost.active && ProcessInfo.processInfo.environment["UNBRAID_PERF_MULLVAD"] == "expanded"
    #else
    @State private var advanced = false
    #endif
    @State private var options: [ProviderOption] = []

    var body: some View {
        let s = model.setup
        let id = provider.id
        let routes = s.routes.filter { !$0.imported && $0.loc.provider == id }
        let renewal = NewKeyMenu.enabled && !revoked
            ? NewKeyMenu(provider: id, name: provider.name, account: model.accounts[id], store: model.store)
            : nil
        let live = model.vpn.state.phase == .on ? model.vpn.state.servers : [:]
        VStack(alignment: .leading, spacing: 0) {
        Button { if !path.isEmpty { path.removeLast() } } label: {
            Label("Providers", systemImage: "chevron.left").font(.system(size: 13)).foregroundStyle(Ink.accentText)
        }
        .buttonStyle(.borderless).keyboardShortcut("[", modifiers: .command).accessibilityLabel("Back to Providers")
        .padding(.horizontal, Layout.gutter).padding(.top, Layout.header)
        SettingsPage(title: provider.name, subtitle: revoked ? "Device removed. Sign in again" : "Signed in · \(routes.count) route\(routes.count == 1 ? "" : "s")", tile: IconTile.Tile.blue) {
                if id == "ivpn", let blob = model.accounts[id], let account = try? Ivpn.account(blob), let created = account.createdAt {
                    TimelineView(.periodic(from: .now, by: 5)) { context in
                        if ProviderStatus.keySettingUp(created: created, now: context.date, seconds: provider.keySetup) {
                            Text("IVPN is setting up your key. Its routes can take a minute to work.").foregroundStyle(.secondary)
                        }
                    }
                }
                // Set when a key is registered: an account from before it existed gets it with its next new key.
                let quantum = model.accounts[id].flatMap { provider.quantumSafe($0) }
                if revoked || plan != nil || quantum != nil {
                    Section("Account") {
                        if revoked { SettingsRow(title: "Status", caption: "Device removed. Sign in again", symbol: "person") { EmptyView() } }
                        if let plan { SettingsRow(title: "Plan", caption: plan, symbol: "creditcard") { EmptyView() } }
                        if let quantum {
                            SettingsRow(title: "Quantum-safe connection", caption: quantum ? "On · recorded traffic stays safe from future quantum computers" : "Not yet · sign in again to get it", symbol: "lock") { EmptyView() }
                        }
                    }
                }
                if let limit {
                    let links = runningLinks.filter { route, _ in s.route(route)?.loc == runningSetup?.route(route)?.loc }
                    // With the provider's own count, unbraid's share is what runs now: none while the VPN is off.
                    let planned = limit.perTunnel ? Limits.tunnels(s, id, links: links) : 1
                    let n = limit.perTunnel && inUse != nil ? (model.vpn.state.phase == .on ? Limits.running(s, id, links: links) : 0) : planned
                    Section("Limit") {
                        SettingsRow(title: limit.unit == "device" ? "Devices" : "Connections", caption: Limits.line(provider.name, Limits.effective(limit, s.opt(id, "limit")), limit.unit, n, all: deviceCount ?? inUse, noFixedCap: limit.noFixedCap), symbol: "number") {
                            Button("Edit Limit…") { limitText = s.opt(id, "limit") ?? ""; editingLimit = true }.contentButton()
                        }
                    }
                }
                if provider.listSource != nil { serverList(id) }
                if let device {
                    Section("This Mac") {
                        SettingsRow(title: "This Mac", caption: device, symbol: "desktopcomputer") {
                            if let url = provider.deviceURL.flatMap(URL.init(string:)) { SwiftUI.Link("Open the \(provider.name) Client Area", destination: url).contentButton() }
                        }
                    }
                }
                Section("\(provider.name) settings") {
                    if let protection = provider.protection {
                        SubToggle(protection.label, providerProtectionAvailable(s.prefs.effectiveFilter) ? (["mullvad", "pia"].contains(id) ? "Ads, trackers and malware" : "Blocks ads and trackers") : "Off while unbraid’s filter is on for VPN routes",
                                  isOn: Binding(get: { s.opt(id, "protect") == "on" }, set: { model.setOpt(id, "protect", $0 ? "on" : "off") }))
                            .disabled(!providerProtectionAvailable(s.prefs.effectiveFilter))
                    } else {
                        SettingsRow(title: "\(provider.name) blocking", caption: provider.blockingNote, symbol: "shield") {
                            if let url = provider.blockingUrl.flatMap(URL.init(string:)) { SwiftUI.Link("Open the \(provider.name) Client Area", destination: url).contentButton() }
                        }
                    }
                    ForEach((provider.commonOptions + options).filter { !$0.advanced && $0.key != "protect" }, id: \.key) { option in
                        optionRow(option, s)
                    }
                }
                if let (note, address) = provider.configHelp, let url = URL(string: address) {
                    Section("In your \(provider.name) account") {
                        SettingsRow(title: "In your \(provider.name) account", caption: note, symbol: "person") { SwiftUI.Link("Open the Client Area", destination: url).contentButton() }
                    }
                }
                if !routes.isEmpty {
                    Section("Used by") {
                        ForEach(routes) { r in
                            let apps = s.apps.values.filter { $0 == r.id }.count
                            SettingsRow(title: r.name, caption: ([s.defaultRoute == r.id ? "Default route" : "\(apps) app\(apps == 1 ? "" : "s")"] + [live[r.id].flatMap(r.serverLine)].compactMap { $0 }).joined(separator: " · "), symbol: "point.topleft.down.curvedto.point.bottomright.up", route: r) { EmptyView() }
                        }
                    }
                }
                Section {
                    DisclosureGroup(isExpanded: $advanced) {
                        if let (message, url) = provider.configHelp, let link = URL(string: url) { SwiftUI.Link(message, destination: link).contentButton() }
                        ForEach((provider.commonOptions + options).filter { $0.advanced && $0.key != "limit" }, id: \.key) { option in
                            let filterOff = id == "mullvad" && ["adult", "gambling", "social"].contains(option.key) && !providerProtectionAvailable(s.prefs.effectiveFilter)
                            optionRow(option, s).disabled(filterOff)
                                .help(filterOff ? "Off while unbraid's filter is on for VPN routes" : option.help)
                        }
                        if let renewal { renewal }
                        if let facts { SettingsRow(title: "Set in your config", caption: facts.isEmpty ? "Not known" : facts, symbol: "doc.text") { EmptyView() } }
                        if let help = provider.configHelp, let url = URL(string: help.1) { SwiftUI.Link(help.0, destination: url).contentButton() }
                    } label: {
                        let changed = (provider.commonOptions + options).filter { $0.advanced && $0.key != "limit" && (s.opt(id, $0.key) ?? $0.defaultValue) != $0.defaultValue }
                        let captions = changed.map { "\($0.label): \(optionValue($0, s))" } + [renewal?.text?.summary].compactMap { $0 }
                        SettingsRow(title: "Advanced settings", caption: captions.isEmpty ? nil : captions.joined(separator: " · "), symbol: "gearshape") { EmptyView() }
                            .accessibilityElement(children: .combine)
                    }
                } header: { Text("Advanced settings") }
                Section {
                    Button(role: .destructive) { confirming = true } label: {
                        SettingsRow(title: "Sign Out of \(provider.name)…", symbol: "rectangle.portrait.and.arrow.right", tile: IconTile.Tile.red) { EmptyView() }
                    }.buttonStyle(.plain).foregroundStyle(Ink.failedText).disabled(!model.canChangeAccount)
                } header: { Text("Sign out") } footer: { Text(signOutNote(s, routes.count)) }
        }
        }
        // The back button sits on the page's ground too, not on the window's default background.
        .background(Ink.ground)
        .navigationBarBackButtonHidden(true)
        .onExitCommand { if !path.isEmpty { path.removeLast() } }
        .task(id: model.vpn.running) {
            let running = model.vpn.running
            let record = model.vpn.state.phase == .on ? await Running.load() : nil
            if running == model.vpn.running, record?.setup == running, record?.accounts == Running.fingerprints(model.accounts), model.vpn.state.phase == .on {
                runningSetup = record?.setup; runningLinks = (record?.links ?? [:]).filter { id, link in model.vpn.state.servers[id] == link.server }
            } else { runningSetup = nil; runningLinks = [:] }
        }
        // Asked apart from the rest, so a slow answer doesn't hold back the device's own line.
        .task(id: model.accounts[id]) {
            guard model.accounts[id] != nil else { return }
            inUse = await model.countInUse(id)
        }
        .task(id: model.accounts[id]) {
            guard let account = model.accounts[id] else { return }
            plan = try? await provider.plan(account)
            device = try? await provider.device(account)
            limit = try? await provider.limit(account)
            options = (try? await provider.options(account)) ?? provider.linkOptions
            facts = try? await provider.facts(account)
            deviceCount = try? await provider.deviceCount(account)
            listDate = try? await provider.listDate(account)
            revoked = (try? await provider.revoked(account)) ?? false
        }
        .sheet(item: Binding(get: { typing.map { TypedOption(option: $0) } }, set: { typing = $0?.option })) { t in
            let ranges = t.option.custom.map { "\($0.lowerBound)–\($0.upperBound)" }.joined(separator: " or ")
            FormSheet(title: "Another Port", width: 400) {
                Section {
                    TextField("UDP port", text: $typedText, prompt: Text(ranges))
                } footer: {
                    Text("Any UDP port \(provider.name)'s servers answer on: \(ranges). For networks that block the listed ones.")
                }
            } actions: {
                Button("Cancel", role: .cancel) { typing = nil }.keyboardShortcut(.cancelAction)
                Button("Save") { model.setOpt(provider.id, t.option.key, Int(typedText).map(String.init) ?? typedText, offered: t.option); typing = nil }
                    .keyboardShortcut(.defaultAction).contentButton(prominent: true)
                    .disabled(!t.option.allows(typed: typedText))
            }
        }
        .sheet(isPresented: $editingLimit) {
            let warns = Limits.noFixedCap(id)
            FormSheet(title: warns ? "Connection warning" : "Connection Limit", width: 400) {
                Section {
                    TextField(warns ? "Connections" : "Your plan's limit", text: $limitText, prompt: Text("1–999"))
                } footer: {
                    if warns { Text("Choose how many connections to use at once. unbraid warns before you go over that number. Leave empty for no warning.") }
                }
            } actions: {
                Button("Cancel", role: .cancel) { editingLimit = false }.keyboardShortcut(.cancelAction)
                Button("Save") { model.setOpt(id, "limit", limitText); editingLimit = false }
                    .keyboardShortcut(.defaultAction).contentButton(prominent: true)
                    .disabled(!limitText.isEmpty && !(Int(limitText).map { (1...999).contains($0) } ?? false))
            }
        }
        .protonSignInSheet($protonFlow)
        .alert(ProtonThirdPartyListText.turnOffTitle, isPresented: Binding(
            get: { protonCatalogueTurnOff != nil },
            set: { if !$0 { protonCatalogueTurnOff = nil } }
        ), presenting: protonCatalogueTurnOff) { pending in
            Button(ProtonThirdPartyListText.turnOffButton, role: .destructive) {
                Task { await model.setProtonCatalogue(pending.choice, on: false) }
            }
            Button(ProtonThirdPartyListText.cancelButton, role: .cancel) {}
        } message: { pending in
            Text(pending.message)
        }
        .confirmationDialog("Sign out of \(provider.name)?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Sign Out", role: .destructive) { model.signOut(id); path.removeAll() }
        } message: { Text("Its routes and app choices stay on this Mac for when you sign in to \(provider.name) again.") }
        // Signed out elsewhere (sign out of everything): nothing left to show.
        .onChange(of: model.accounts[id] == nil, initial: true) { _, gone in if gone { path.removeAll() } }
    }

    @ViewBuilder private func serverList(_ id: String) -> some View {
        let published = model.catalogDates[id].map(ProviderStatus.publishedOn)
        if let row = ProtonThirdPartyListText.readOnlyRow(protonAvailable: model.protonSetup(id) != nil,
                                                         published: published) {
            Section(ProtonThirdPartyListText.sectionTitle) {
                SettingsRow(title: row.title, caption: row.caption, symbol: "server.rack") { EmptyView() }
            }
        } else if let proton = model.protonSetup(id) {
            let signIn = ProtonDirectorySettings(status: proton.status, signIn: {
                guard let flow = model.protonSignIn(id) else { return }
                protonFlow = flow
            }, disconnect: {
                Task { await model.disconnectProtonDirectory(id) }
            })
            if let choice = model.protonCataloguePreference(id) {
                ProtonThirdPartyListSection(useThirdParty: Binding(get: { choice.isOn }, set: { on in
                    guard on != choice.isOn else { return }
                    if let message = ProtonThirdPartyListText.confirmationMessage(turningOn: on, impact: choice.optOut) {
                        protonCatalogueTurnOff = (choice, message)
                    } else {
                        Task { await model.setProtonCatalogue(choice, on: on) }
                    }
                })) {
                    signIn
                }
            } else {
                Section(ProtonThirdPartyListText.sectionTitle) { signIn }
            }
        }
    }

    /// Under Mullvad's Disguise: the tunnel runs over one Shadowsocks entry, so the port and junk packets don't apply.
    static let shadowsocksNote = "While it is on, Port and Junk packets don't apply. If the chosen Shadowsocks entry stops answering, the route waits and tries again; it never falls back to a plain tunnel"
    /// The picker's tag for "Another…": never a value an option saves.
    private static let another = "\u{0}another"
    private struct TypedOption: Identifiable { var option: ProviderOption; var id: String { option.key } }

    @ViewBuilder private func optionRow(_ option: ProviderOption, _ s: Setup) -> some View {
        switch option.kind {
        case .choice(let choices):
            let current = s.opt(provider.id, option.key) ?? option.defaultValue
            // A typed value the list doesn't name shows as its own row, and "Another…" opens the field to type one.
            let typed = option.custom.isEmpty || choices.contains { $0.value == current } ? nil : current
            SettingsRow(title: option.label, symbol: "slider.horizontal.3") {
                Picker(option.label, selection: Binding(get: { current }, set: { value in
                    if value == Self.another { typedText = typed ?? ""; typing = option } else { model.setOpt(provider.id, option.key, value, offered: option) }
                })) {
                    ForEach(choices, id: \.value) { Text($0.label).tag($0.value) }
                    if let typed { Text("UDP \(typed)").tag(typed) }
                    if !option.custom.isEmpty { Text("Another Port…").tag(Self.another) }
                }.labelsHidden().help(option.help)
            }
        case .number:
            SettingsRow(title: option.label, symbol: "slider.horizontal.3") { EmptyView() } below: {
                TextField(option.label, text: Binding(get: { s.opt(provider.id, option.key) ?? "" }, set: { model.setOpt(provider.id, option.key, $0, offered: option) })).labelsHidden().accessibilityLabel(option.label)
            }
        case .toggle:
            // Mullvad's Shadowsocks disguise only: what it takes over and what happens when its entry goes quiet.
            let note = provider.disguiseMode == .shadowsocks && option.key == "disguise" ? Self.shadowsocksNote : nil
            SettingsRow(title: option.label, caption: note, symbol: "slider.horizontal.3") {
                Toggle("", isOn: Binding(get: { s.opt(provider.id, option.key) == "on" }, set: { model.setOpt(provider.id, option.key, $0 ? "on" : "off", offered: option) })).rowSwitch().accessibilityLabel(option.label)
            }
        }
    }

    private func optionValue(_ option: ProviderOption, _ setup: Setup) -> String {
        let value = setup.opt(provider.id, option.key) ?? option.defaultValue
        if case .choice(let choices) = option.kind { return choices.first { $0.value == value }?.label ?? (option.custom.isEmpty ? value : "UDP \(value)") }
        return value
    }

    private func signOutNote(_ s: Setup, _ used: Int) -> String {
        if model.accounts.count == 1 && s.servers.isEmpty && !s.routes.contains(where: \.imported) && !s.tailscale && !s.netbird && s.home.wg == nil {
            return "It's your only connection: the VPN stops and you'll be back at sign-in. Its routes and app choices are kept for when you sign in to it again; importing a server or choosing Tailscale only replaces them"
        }
        return used == 0 ? "No route uses it" : "Connecting fails until its \(used) route\(used == 1 ? " gets" : "s get") another connection, \(used == 1 ? "its" : "their") apps move, or you sign in again"
    }
}

// MARK: - Tailscale

private struct TailscaleTab: View {
    private struct AuthKeyTarget: Identifiable {
        let id = UUID()
        let context: TsLogin.KeyEditorContext
    }

    private enum BrowserProgress: Equatable {
        case idle, ended(UUID), ready(UUID, String)
    }

    private let model = AppModel.shared
    private let browserSetup = TailscaleBrowserSetup(enabled: TailscaleBrowserSetup.production)
    @State private var browserConfirmation: TailscaleBrowserRequest?
    @State private var server = false
    @State private var authKey: AuthKeyTarget?
    @State private var accountQuestion: AccountQuestion?
    @State private var removing: String?

    var body: some View {
        let s = model.setup
        let v = model.vpn.state
        let backend = v.phase == .on && s.tailscale ? TailscaleStatus(v.tsState) : nil
        let link = v.tsLoginUrl.map { TsLogin.check($0, controlUrl: s.home.tsControlUrl) }
        let enrolled = s.home.tsEnrolled != nil
        let browser = TsLogin.browserAction(phase: v.phase, enabled: s.tailscale, status: backend, link: link,
                                            enrolled: enrolled, signInNeededAtPause: model.tsSignInNeededAtPause)
        let method = enrolled ? s.home.tsMethod : nil
        let access = Binding(get: { s.home.tailscale }, set: { on in model.setHome { $0.tailscale = on } })
        let summary = tailnetStatus(s, v: v, backend: backend)
        let nodes = v.tsExitNodes.sorted { ($0.online ? 0 : 1, $0.name) < ($1.online ? 0 : 1, $1.name) }
        let domain = Sites.tailnet(of: s) ?? "no tailnet domain"
        let subtitle = v.phase == .paused ? domain : "\(nodes.count) exit node\(nodes.count == 1 ? "" : "s") · \(domain)"
        SettingsPage(title: "Tailscale", subtitle: subtitle, tile: IconTile.Tile.indigo) {
            if let n = model.notice { Section { NoticeRow(text: n) } }
            accountSection
            Section {
                SubToggle("Reach your tailnet", summary, symbol: "circle.grid.3x3", isOn: access)
                    .disabled(model.accountChange != nil || model.needsAccountSelection || model.store.tsAccountsHeld)
                    .accessibilityRepresentation {
                        Toggle("Reach your tailnet", isOn: access).accessibilityLabel("Reach your tailnet. \(summary)")
                    }
            }
            Section {
                SettingsRow(title: "Server", caption: TsLogin.serverLabel(s.home), symbol: "server.rack") {
                    Button("Change…") {
                        model.cancelTailscaleBrowserSetup()
                        server = true
                    }.contentButton().accessibilityLabel("Change Tailscale server")
                        .disabled(!model.canChangeAccount || model.needsAccountSelection)
                }
            } footer: {
                Text("Using your own server? Set it here first. Both ways to sign in work with Tailscale and with your own server.")
            }
            if model.accountChange == nil && !model.needsAccountSelection && (browser != nil || method != nil) {
                Section {
                    if let browser {
                        if let offer = model.vpn.tsSlowKeyOffer {
                            TailscaleWaitChoices(offer: offer, inSettings: true)
                        }
                        switch browserSetup.presentation(browser, hasSavedKey: s.home.tsAuthKey != nil, waiting: model.browserAttempt != nil) {
                        case .legacy:
                            browserRow(browser, s: s, v: v, backend: backend, link: link)
                        case .offer(let keepKey):
                            SettingsRow(title: "Sign in with your browser", symbol: "person") {
                                VStack(alignment: .trailing, spacing: 8) {
                                    VStack(alignment: .trailing, spacing: 4) {
                                        Button(TailscaleBrowserSetup.buttonTitle) {
                                            model.startTailscaleBrowserSetup(browserSetup)
                                        }
                                        .contentButton()
                                        .disabled(!model.canStartTailscaleBrowserSetup(browserSetup))
                                        Text(TailscaleBrowserSetup.warning).font(.caption).foregroundStyle(.secondary)
                                    }
                                    if let keepKey { startWithSavedKey(keepKey) }
                                }
                            }
                        case .waiting:
                            SettingsRow(title: "Sign in with your browser", caption: TailscaleBrowserSetup.waitingText,
                                        symbol: "person") { EmptyView() }
                        }
                        if s.home.tsEnrolled == nil || backend == .signInNeeded {
                            Button {
                                if let context = model.tailscaleKeyEditorContext { authKey = AuthKeyTarget(context: context) }
                            } label: {
                                SettingsRow(title: "Use an auth key…",
                                            caption: v.phase == .paused ? "Resume unbraid before saving a key."
                                                : v.phase == .off && s.home.tsAuthKey != nil ? "Key saved for the next connection." : nil,
                                            symbol: "key") {
                                    Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
                                }
                            }.buttonStyle(.plain).disabled(model.tailscaleKeyEditorContext == nil)
                        }
                    }
                    if let method {
                        SettingsRow(title: backend == .connected ? "Signed in" : "Last sign-in", caption: method.caption, symbol: "person") { EmptyView() }
                    }
                }
            }
            Group {
                InboundSection(signedIn: enrolled || backend == .connected, reach: s.home.tailscale)
                FilesSection(signedIn: enrolled || backend == .connected, reach: s.home.tailscale,
                             exitNode: s.tailscale && !s.home.tailscale)
                ExitNodeSection(signedIn: enrolled || backend == .connected, reach: s.home.tailscale)
                ServeSection(signedIn: enrolled || backend == .connected, reach: s.home.tailscale)
                    .id(s.home.tsAccount)
            }.disabled(model.accountChange != nil || model.needsAccountSelection || model.changingSharing)
            if (s.tailscale && model.store.tsSuffixOffered != nil) || Sites.tailnet(of: s) != nil {
                Section {
                    if s.tailscale, let offered = model.store.tsSuffixOffered {
                        SettingsRow(title: "Tailnet domain “\(offered)”", caption: "Your control server names your tailnet’s devices under this domain.", symbol: "network") {
                            Button("Use") { model.store.acceptTsSuffix(offered) }.contentButton()
                        }
                    }
                    // The domain as kept, whether Tailscale runs or not: websites under it can't take a rule either way.
                    if let domain = Sites.tailnet(of: s) {
                        let own = Compiler.officialTs(s.home) && Compiler.tsSuffixIsTailscales(domain)
                        let dns = s.home.tailscale ? "lookups of names under it go to your tailnet" : s.tailscale ? "while Reach your tailnet is off, names under it get no answer by default" : "while Tailscale is off, names under it are looked up as any other"
                        SettingsRow(title: "Tailnet domain “\(domain)”", caption: (own ? "Tailscale’s own: " : "You accepted it: ") + dns + ". Names under it can’t be given a new website rule.", symbol: "network") {
                            if !Compiler.officialTs(s.home) || !Compiler.tsSuffixIsTailscales(domain) { Button("Remove…") { removing = domain }.contentButton() }
                        }
                    }
                } header: { Text("Tailnet") } footer: {
                    if s.tailscale, model.store.tsSuffixOffered != nil {
                        Text("Once used, every app’s lookups of names under it go to your tailnet while you reach it. Use it only if the domain is your tailnet’s.")
                    }
                }
            }
            if LocalNamesGate.production.isOffered(on: .tailscale, homeThroughTailscale: s.home.tailscale) {
                Section {
                    LocalNamesEntryRow(pane: .tailscale, gate: LocalNamesGate.production)
                }
            }
            if s.tailscale && (backend == .connected || !nodes.isEmpty) {
                Section {
                    if nodes.isEmpty {
                        SettingsRow(title: "No exit nodes available", symbol: "server.rack") { EmptyView() }
                    }
                    ForEach(nodes, id: \.ip) { n in
                        let used = s.routes.filter { n.isExit($0.tsExit) }.count
                        SettingsRow(title: n.name, caption: n.online ? "Online" : "Offline", symbol: "server.rack", captionDot: n.online ? Ink.successText : Ink.off) {
                            Text(used == 0 ? "Not used" : "Used by \(used) route\(used == 1 ? "" : "s")").foregroundStyle(.secondary)
                        }
                    }
                } header: { Text("Exit nodes") } footer: {
                    Text("Pick an exit node for a route in Routes. Reaching your home network through Tailscale is under Home access.")
                }
            }
            if let account = model.currentAccount, !model.addingAccount {
                Section {
                    Button(role: .destructive) { accountQuestion = .signOut(account) } label: {
                        SettingsRow(title: "Sign Out of Tailscale…", symbol: "rectangle.portrait.and.arrow.right", tile: IconTile.Tile.red) { EmptyView() }
                    }.buttonStyle(.plain).foregroundStyle(Ink.failedText).disabled(!model.canChangeAccount)
                } header: { Text("Sign out") } footer: { Text("Its exit routes are removed; their apps follow the default route.") }
            }
        }
        .confirmationDialog("Stop using “\(removing ?? "")”?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), titleVisibility: .visible, presenting: removing) { domain in
            Button("Remove", role: .destructive) { model.store.removeTsSuffix(domain) }
        } message: { _ in Text("Names of your tailnet’s devices under this domain may stop working until you use it again.") }
        .sheet(isPresented: $server) { ControlServerSheet() }
        .sheet(item: $authKey) { TailscaleAuthKeySheet(openedFor: $0.context) }
        .alert(questionTitle, isPresented: Binding(get: { accountQuestion != nil }, set: { if !$0 { accountQuestion = nil } }),
               presenting: accountQuestion) { question in
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            switch question {
            case .add: Button("Continue") { model.addAccount() }
            case .use(let next): Button("Switch") { model.switchAccount(next) }
            case .signOut(let old):
                Button("Sign Out", role: .destructive) { model.signOutTailscale(old) }.disabled(!model.canChangeAccount)
            }
        } message: { Text(questionMessage($0)) }
        .onChange(of: additionURL, initial: true) { _, url in
            if let url { browserConfirmation = TailscaleBrowserRequest.openOrAsk(url, model: model) }
        }
        .confirmTailscaleBrowser($browserConfirmation, model: model)
        .onChange(of: browserProgress(v: v, link: link)) { _, progress in
            switch progress {
            case .idle: break
            case .ended(let id): model.settleTailscaleBrowserSetup(id)
            case .ready(let id, let raw):
                guard let url = model.claimTailscaleBrowserSetup(id, link: raw) else { return }
                browserConfirmation = TailscaleBrowserRequest.openOrAsk(url, model: model, attempt: id)
            }
        }
        .onChange(of: v.phase) { _, phase in
            if phase == .off || phase == .paused { model.cancelTailscaleBrowserSetup() }
        }
        .onChange(of: model.browserAttempt?.id) { _, id in
            if let request = browserConfirmation, request.attempt != id { browserConfirmation = nil }
        }
        .onDisappear {
            model.cancelTailscaleBrowserSetup()
            browserConfirmation = nil
        }
    }

    private enum AccountQuestion { case add, use(TsAccount), signOut(TsAccount) }

    private var additionURL: String? {
        guard model.addingAccount, let raw = model.vpn.state.tsLoginUrl,
              model.vpn.browserOpenContext(for: raw) != nil else { return nil }
        return raw
    }

    private var confirmed: String? {
        guard model.vpn.state.phase == .on, model.vpn.tsStatus?.state == "Running",
              model.vpn.running?.currentTsID == model.setup.currentTsID, !model.addingAccount else { return nil }
        return model.setup.currentTsID
    }

    private var accountSection: some View {
        let current = model.currentAccount
        let accounts = model.knownAccounts
        return Section {
            SettingsRow(title: "Tailscale account", symbol: "person.crop.circle") {
                Menu {
                    ForEach(accounts) { account in
                        Button { if account.id != current?.id { accountQuestion = .use(account) } } label: {
                            let name = account.label + (account.expired ? " · Sign in again" : "")
                            if account.id == confirmed { Label(name, systemImage: "checkmark") }
                            else { Text(name) }
                        }
                    }
                    Divider()
                    Button("Add Account…") { accountQuestion = .add }
                        .disabled(accounts.count >= 8 || model.vpn.state.phase == .paused)
                } label: {
                    Text(current?.label ?? "Tailscale account").lineLimit(1).truncationMode(.middle)
                }.frame(maxWidth: 265).disabled(!model.canChangeAccount)
            }
            HStack {
                Text(accountStatus).foregroundStyle(.secondary)
                Spacer()
                accountAction
            }.contentButton()
        } header: { Text("Account") } footer: {
            VStack(alignment: .leading, spacing: 6) {
                if confirmed != nil, signInEnd != nil { Text(SignInEnd.footer) }
                Text("Each account keeps its own exit node, app routes through that node and home networks.")
            }
        }
    }

    private var signInEnd: String? { SignInEnd.line(model.vpn.tsDevices?.signInEnds) }

    private var accountStatus: String {
        if model.signingOutTailscale { return "Signing out…" }
        if model.failedSignOut != nil { return "Couldn't sign out of \(model.signOutLabel). Check your connection and try again." }
        if model.retryAccount != nil {
            if let id = confirmed, let old = model.currentAccount, old.id == id {
                return "Couldn't switch. You're still connected to \(old.label)."
            }
            return "Couldn't switch. Try again."
        }
        if let message = model.accountMessage { return message }
        if let out = model.vpn.signInBrowser { return "\(out.name) uses your regular connection until you are signed in." }
        if model.addingAccount, additionURL != nil { return "Finish signing in in your browser." }
        if let change = model.accountChange { return "Connecting to \(change.next.label)…" }
        guard let account = model.currentAccount else {
            if model.knownAccounts.isEmpty, model.vpn.state.phase == .paused { return "Resume unbraid to sign in." }
            return model.knownAccounts.isEmpty ? "Sign in to use Tailscale." : "Choose an account to connect."
        }
        if confirmed != nil { return ["Connected", signInEnd].compactMap { $0 }.joined(separator: " · ") }
        if model.vpn.state.phase == .paused { return "Resume unbraid to connect." }
        if model.vpn.state.phase == .off { return "Turn on unbraid to connect." }
        if TailscaleStatus(model.vpn.state.tsState) == .awaitingApproval { return TsLogin.approvalText(model.setup.home) }
        if account.expired { return "Your sign-in expired." }
        if !model.setup.tailscale { return account.known ? "Signed in. Nothing uses it now." : "Sign in to use Tailscale." }
        if model.vpn.state.tsLoginUrl != nil { return "Sign in to use Tailscale." }
        return "Connecting to \(account.label)…"
    }

    @ViewBuilder private var accountAction: some View {
        if model.failedSignOut != nil { Button("Try Again") { model.retrySignOut() }.disabled(!model.canChangeAccount) }
        else if model.retryAdding { Button("Try Again") { model.addAccount() }.disabled(!model.canChangeAccount || model.vpn.state.phase == .paused) }
        else if let retry = model.retryAccount { Button("Try Again") { model.switchAccount(retry) }.disabled(!model.canChangeAccount) }
        else if model.addingAccount { Button("Cancel") { model.cancelAccountAddition() } }
        else if model.knownAccounts.isEmpty { Button("Sign In…") { model.addAccount() }.disabled(!model.canChangeAccount || model.vpn.state.phase == .paused) }
        else if let raw = model.vpn.state.tsLoginUrl, confirmed == nil, model.accountChange == nil {
            TailscaleSignIn(url: raw, title: model.currentAccount?.expired == true ? "Sign In Again…" : "Sign In…")
        }
    }

    private var questionTitle: String {
        switch accountQuestion {
        case .add: "Add a Tailscale account?"
        case .use(let next): "Switch to \(next.label)?"
        case .signOut(let old): model.knownAccounts.count == 1 ? "Sign out of your last Tailscale account?" : "Sign out of \(old.label)?"
        case nil: ""
        }
    }

    private func questionMessage(_ question: AccountQuestion) -> String {
        var lines: [String] = []
        let old = model.currentAccount
        let on = model.vpn.state.phase == .on
        var adding = false
        var after = model.setup
        switch question {
        case .add:
            adding = true
            lines.append("Sign in in your browser.")
            if let old, on { lines.append("\(old.label) disconnects while you sign in. Cancel brings it back.") }
            var outgoing = old ?? TsAccount(id: "")
            after.useAccount(TsAccount(id: "new"), settingAside: &outgoing)
        case .use(let next):
            if on { lines.append("unbraid will reconnect. Current Tailscale connections will close.") }
            var outgoing = old ?? TsAccount(id: "")
            after.useAccount(next, settingAside: &outgoing)
        case .signOut:
            lines.append("This removes its exit node, routes through that node, home networks and saved shares from this Mac.")
            after.dropTailscale()
        }
        let affected = model.setup.apps.keys.sorted().filter { app in
            model.setup.apps[app].flatMap { model.setup.route($0)?.tsExit } != nil && after.apps[app] == nil
        }
        let destination = after.defaultRoute == DIRECT ? "your regular connection" : after.label(after.defaultRoute)
        if !affected.isEmpty {
            let names = affected.prefix(3).map { model.appName($0) }.joined(separator: ", ")
            let more = affected.count > 3 ? " and \(affected.count - 3) more" : ""
            lines.append("\(names)\(more) will use \(destination).")
        }
        if model.setup.route(model.setup.defaultRoute)?.tsExit != nil, after.route(after.defaultRoute)?.tsExit == nil {
            lines.append("Apps without a route of their own will use \(destination).")
        }
        let exits = Set(model.setup.routes.filter { $0.tsExit != nil }.map(\.id)), gone = exits.subtracting(after.routes.map(\.id))
        lines += [model.setup.otherDefaults(exits, left: after), SiteEdits.losing(model.setup.removedSiteCount(gone))].compactMap { $0 }
        if case .signOut = question {
            lines.append(model.knownAccounts.count == 1 ? "Tailscale will stay off until you sign in again."
                         : "Tailscale will stay off until you choose another account.")
        } else if let old, InboundControl.shared.choice || InboundControl.shared.sharing || FilesControl.shared.choice ||
                    ExitNodeControl.shared.choice || !LocalNetworksControl.shared.choice.isEmpty {
            lines.append(adding ? "Sharing will stop, and stays off." : "Sharing will stop. Your settings for \(old.label) will be saved.")
        }
        return lines.joined(separator: "\n\n")
    }

    private func browserProgress(v: VpnState, link: TsLogin.Result?) -> BrowserProgress {
        guard let attempt = model.browserAttempt else { return .idle }
        guard model.browserSetupIsCurrent(attempt.id, claimed: attempt.claimed) else { return .ended(attempt.id) }
        guard !attempt.claimed else { return .idle }
        guard let raw = v.tsLoginUrl, let link, link.verdict != .refuse, attempt.isFresh(raw),
              TailscaleBrowserRequest.canOpen(model), model.vpn.browserOpenContext(for: raw) != nil else { return .idle }
        return .ready(attempt.id, raw)
    }

    private func tailnetStatus(_ s: Setup, v: VpnState, backend: TailscaleStatus?) -> String {
        let status: String
        switch backend {
        case .awaitingApproval: status = TsLogin.approvalText(s.home)
        case .connected: status = "Connected"
        case .signInNeeded: status = "Sign-in needed"
        case .stopped: status = "Stopped"
        case .starting, .unknown, nil:
            if v.phase == .paused {
                status = v.pausedUntil.map { "Paused · resumes at \($0.formatted(date: .omitted, time: .shortened))" } ?? "Paused"
            } else {
                status = v.phase == .on || v.phase == .connecting ? "Connecting" : "Connects with unbraid"
            }
        }
        if s.home.tailscale { return status }
        if s.tailscale { return "Off · Your exit-node route uses Tailscale · \(status)" }
        return "Off · From every app when turned on"
    }

    private func startWithSavedKey(_ action: TsLogin.BrowserAction) -> some View {
        let title = action == .turnOn ? "Turn On unbraid" : action == .resume ? "Resume unbraid" : "Turn On Tailnet Access"
        return Button(title) { model.startTailscaleSignIn(.keepSavedKey) }.contentButton()
    }

    @ViewBuilder private func browserRow(_ action: TsLogin.BrowserAction, s: Setup, v: VpnState, backend: TailscaleStatus?, link: TsLogin.Result?) -> some View {
        switch action {
        case .turnOn, .resume, .enable:
            SettingsRow(title: "Sign in with your browser",
                        caption: s.tailscale ? "The sign-in page will be offered here." : "This turns on Reach your tailnet.",
                        symbol: "person") {
                startWithSavedKey(action)
            }
        case .open:
            if let url = v.tsLoginUrl {
                let caption = [link?.host, backend == .signInNeeded && s.home.tsAuthKey != nil ? "The auth key hasn’t signed this Mac in." : nil]
                    .compactMap { $0 }.joined(separator: "\n")
                SettingsRow(title: "Sign in with your browser", caption: caption, symbol: "person") {
                    TailscaleSignIn(url: url).contentButton()
                }
            }
        case .invalidLink:
            SettingsRow(title: "Sign in with your browser", caption: "The server sent an invalid sign-in link.", symbol: "person") { EmptyView() }
        case .wait:
            let caption = backend == .signInNeeded && s.home.tsAuthKey != nil
                ? "Still needs sign-in. Check your auth key or wait for the browser link."
                : "Waiting for a sign-in link."
            SettingsRow(title: "Sign in with your browser", caption: caption, symbol: "person") { EmptyView() }
        }
    }
}

// MARK: - Local names

private func localNamesDNS(_ setup: Setup, model: AppModel) -> (report: TsDns?, effective: [DnsRules.EffectiveRule], hasDefaultTunnel: Bool) {
    let report = (setup.home.tsDns ?? model.vpn.tailnetDNSEmptyRead).flatMap {
        TsDns.sameServer(configured: setup.home.tsControlUrl, reported: $0.controlURL) ? $0 : nil
    }
    let activeReport = setup.home.tailscale && setup.prefs.tailnetDns ? report : nil
    let hasDefaultTunnel = activeReport != nil && model.vpn.hasDefaultLocalNamesTunnel(for: setup.defaultRoute)
    let effective = DnsRules.effective(manual: setup.prefs.dnsRules, tailnet: activeReport,
                                      acceptedSuffix: Compiler.tsSuffix(model.store.tsSuffix),
                                      hasDefaultTunnel: hasDefaultTunnel)
    return (report, effective, hasDefaultTunnel)
}

/// the "Local names" row, at the end of Home access › From anywhere and on the Tailscale pane.
struct LocalNamesEntryRow: View {
    private let model = AppModel.shared
    let pane: LocalNamesEntryText.Pane
    let gate: LocalNamesGate
    var netbird = false

    var body: some View {
        let s = model.setup
        let v = model.vpn.state
        let status = v.phase == .on && s.tailscale ? TailscaleStatus(v.tsState) : nil
        if netbird || gate.isOffered(on: pane, homeThroughTailscale: s.home.tailscale, homeThroughWireGuard: s.home.wg != nil,
                          hasSavedRules: !s.prefs.dnsRules.isEmpty) {
            let dns = localNamesDNS(s, model: model)
            let entry = LocalNamesEntryText(pane: pane, rules: s.prefs.dnsRules, setup: s, phase: v.phase,
                                            tailscaleStatus: status, effective: dns.effective, useTailnetRules: s.prefs.tailnetDns)
            let caption = entry.caption
            NavigationLink(value: netbird ? NbTexts.localNamesRoute : entry.route) {
                SettingsRow(title: entry.title, caption: gate.showsManualRules ? caption : nil,
                            symbol: "list.dash", captionLines: netbird ? nil : 2) { EmptyView() }
            }
            .accessibilityLabel(gate.showsManualRules ? "\(entry.title), \(caption)" : entry.title)
        }
    }
}

/// The switch uses the saved preference and the rows use the saved report with the current DNS policy.
private struct LocalNamesRoute: View {
    private let model = AppModel.shared
    let pane: LocalNamesEntryText.Pane
    @Binding var path: [String]
    var titleOverride: String? = nil
    let showHome: () -> Void

    var body: some View {
        let s = model.setup
        let v = model.vpn.state
        let status = v.phase == .on && s.home.tailscale ? TailscaleStatus(v.tsState) : nil
        let dns = localNamesDNS(s, model: model)
        let signInWanted = v.phase == .paused ? model.tsSignInNeededAtPause :
            status == .awaitingApproval || TsLogin.signInRequired(status, hasLoginURL: v.tsLoginUrl != nil)
        LocalNamesPage(setup: s, phase: v.phase, tailscaleStatus: status, report: dns.report, effective: dns.effective,
                       hasDefaultTunnel: dns.hasDefaultTunnel, signInWanted: signInWanted,
                       rules: Binding(get: { model.setup.prefs.dnsRules },
                                      set: { rules in model.setPrefs { $0.dnsRules = rules } }),
                       useTailnetRules: Binding(get: { model.setup.prefs.tailnetDns },
                                                set: { enabled in model.setPrefs { $0.tailnetDns = enabled } }),
                       backTitle: titleOverride ?? pane.title,
                       onBack: { if !path.isEmpty { path.removeLast() } },
                       onHome: { path.removeAll(); showHome() })
        .navigationBarBackButtonHidden(true)
    }
}

/// The same form and controls for editing a provider's server or saving a key.
struct CapturedSettingsEditor<Content: View>: View {
    let title: String
    let action: String
    let disabled: Bool
    let cancel: () -> Void
    let save: () -> Void
    @ViewBuilder let content: Content

    var body: some View {
        FormSheet(title: title, width: 460) { content } actions: {
            Button("Cancel", role: .cancel, action: cancel).keyboardShortcut(.cancelAction)
            Button(action, action: save).keyboardShortcut(.defaultAction).contentButton(prominent: true).disabled(disabled)
        }.background(CaptureExclusion())
    }
}

/// A self-hosted Headscale: HTTPS only. Blank uses Tailscale.
private struct ControlServerSheet: View {
    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    @State private var url = ""
    @State private var openedFor: TsLogin.KeyEditorContext?

    private var trimmed: String { url.trimmingCharacters(in: .whitespacesAndNewlines) }
    /// Saved as the engine gets it ("HTTPS://Example.com" becomes "https://example.com"): the compiler checks the same way.
    private var valid: Bool {
        TsLogin.canSaveControlUrl(trimmed) || (url == model.setup.home.tsControlUrl && TsLogin.controlUrl(trimmed) != nil)
    }
    /// Another server would leave this one's exit routes pointing at nodes it hasn't got: refused until they are gone.
    private var refused: Bool { model.setup.refusesTailscaleServerChange(to: TsLogin.controlUrl(trimmed)) }
    private var paused: Bool { model.vpn.state.phase == .paused }

    private var pendingKeyLossWarning: String? {
        let vpn = model.vpn
        return TsLogin.pendingKeyLossWarning(url, setup: model.setup,
                                             currentSheet: openedFor != nil && model.tailscaleKeyEditorContext == openedFor,
                                             setupSaved: model.store.widgetSetupReady && !model.store.unsaved,
                                             phase: vpn.state.phase, routesTailscale: vpn.routing?.tailscale,
                                             runningHome: vpn.running?.home, latest: TailscaleStatus(vpn.tsStatus?.state),
                                             shown: TailscaleStatus(vpn.state.tsState))
    }

    var body: some View {
        CapturedSettingsEditor(title: "Server", action: "Save", disabled: !valid || refused || paused, cancel: { dismiss() }, save: {
            let u = TsLogin.controlUrl(trimmed)
            Task { await model.setTailscaleServer(u, authKey: nil) }
            dismiss()
        }) {
            Section {
                TextField("Server URL", text: $url, prompt: Text("https://headscale.example.com"))
                if !valid { ErrorLine(text: "Use a full https:// address") }
                else if refused { ErrorLine(text: Setup.refusedServerChange) }
                else if paused { Text("Resume unbraid before changing the server.").foregroundStyle(.secondary) }
                else if let pendingKeyLossWarning {
                    Text(pendingKeyLossWarning)
                }
            } footer: {
                Text("Leave this blank to use Tailscale. Changing the server gives this Mac a new identity and signs it out of the current tailnet when unbraid is on.")
            }
        }
        .onAppear {
            url = model.setup.home.tsControlUrl ?? ""
            openedFor = model.tailscaleKeyEditorContext
        }
    }
}

private struct TailscaleAuthKeySheet: View {
    let openedFor: TsLogin.KeyEditorContext
    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    @State private var key = ""
    @State private var error: String?
    @State private var submitted = false

    private var server: String? { openedFor.server }

    var body: some View {
        let s = model.setup
        let home = Home(tsControlUrl: server)
        let paused = model.vpn.state.phase == .paused
        let queued = model.vpn.state.phase == .off
        let invalidServer = server.map { TsLogin.controlUrl($0) == nil } ?? false
        CapturedSettingsEditor(title: "Sign in with an auth key", action: "Save Key",
                               disabled: submitted || invalidServer || paused || key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                               cancel: { dismiss() }, save: saveKey) {
            Section {
                Text(TsLogin.serverLabel(home))
                SecretField("Auth key", text: $key)
                if let error { ErrorLine(text: error) }
                if invalidServer { ErrorLine(text: "Enter a full https:// address in Server first.") }
                else if paused { Text("Resume unbraid before saving a key.").foregroundStyle(.secondary) }
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    if model.vpn.state.phase == .on || model.vpn.state.phase == .connecting {
                        Text("Saving a different key disconnects the VPN and tries to sign this Mac out of Tailscale.")
                    }
                    if queued { Text("The key will be used the next time unbraid connects.") }
                    if !s.tailscale { Text("Saving a key turns on Reach your tailnet.") }
                    Text(Compiler.officialTs(home) ? "Get a key in the Tailscale admin console under Settings, Keys."
                        : "Ask your server administrator for an auth key.")
                    Text("For a personal Mac, use a key without tags and leave Ephemeral off. If sign-in stalls, try your browser.")
                }
            }
        }
        .onDisappear { key = "" }
    }

    private func saveKey() {
        if let refusal = TsLogin.authKeyServerError(openedFor: server, current: model.setup.home.tsControlUrl) {
            error = refusal
            return
        }
        guard !submitted else { return }
        guard model.tailscaleKeyEditorContext == openedFor else {
            error = "Sign-in changed. Close this sheet and open it again."
            return
        }
        submitted = true
        let pasted = key
        Task { await model.setTailscaleServer(server, authKey: pasted, openedFor: openedFor) }
        dismiss()
    }
}

// MARK: - Protection

/// What each kill switch level does, in plain words, as the code does it. Home-network reach depends on "Reach devices
/// on this network". Only the first level lets traffic skip the VPN while it is connected.
private func killNote(_ level: KillLevel, lan: Bool) -> String {
    let direct = " Apps set to Direct still use your normal connection, and nothing is covered while unbraid is disconnected."
    switch level {
    case .off:
        return "Apps that pick Wi-Fi or Ethernet themselves can skip the VPN, even while it is connected"
            + (lan ? ", and so can traffic to your home network" : "") + ". While a VPN reconnects, any app may use your normal connection."
    case .internet:
        return "Apps only go out the way you chose for them: while a VPN reconnects, its apps wait instead of using your normal connection." + direct
            + (lan ? " Devices on your home network stay reachable from every app, blocked apps included; AirPlay and other discovery may not work." : "")
    case .home:
        return "While a VPN reconnects, its apps wait instead of using your normal connection, and blocked apps can't reach your home network either"
            + (lan ? "; other apps still can. AirPlay and other discovery on your home network may not work." : ".") + direct
    }
}

private struct ProtectionTab: View {
    private let model = AppModel.shared
    @State private var dns = ""

    var body: some View {
        let s = model.setup
        let filter = s.prefs.effectiveFilter
        let saved = filter.value
        let level = s.prefs.killLevel == .off ? "Off" : s.prefs.killLevel == .internet ? "Internet" : "Internet and home network"
        let chosenName = filter.id == "own" ? "Your own server" : FilterServer.presets.first(where: { $0.id == filter.id })?.name ?? "None"
        // A filter that is chosen but not set up, or applied nowhere, filters nothing: the header says so.
        let working = filter.server != nil && (filter.routes || filter.direct || filter.directApps || filter.apps.values.contains(true))
        let filterName = filter.id == nil || working ? chosenName : chosenName + " (not used yet)"
        SettingsPage(title: "Protection", subtitle: "Kill switch: \(level) · Filter: \(filterName)", tile: IconTile.Tile.red) {
            if let n = model.notice { Section { NoticeRow(text: n) } }
            Section {
                let blocked = s.apps.values.contains(BLOCK)
                // While paused, a tunnel kept for blocked apps takes a new level at once; with none blocked it waits for Resume.
                // With a home network reached through a tunnel, the pause keeps blocked apps off it, so Internet waits for Resume.
                let remoteHome = s.home.wg != nil || (s.home.tailscale && !s.home.subnets.isEmpty)
                // Only turning it on or off changes the VPN's profile (and restarts it); the two levels are one profile.
                let restart = model.vpn.state.phase == .paused && blocked
                    ? (remoteHome ? "Internet and home network applies now. Internet applies when you resume: until then blocked apps stay off your home network." : "Applies now.")
                    : model.vpn.state.phase == .on ? "Turning this on or off restarts the VPN: for a moment apps may use your normal connection. Switching between Internet and Internet and home network doesn't."
                    : model.tunnelUp ? model.appliesLater : ""
                SettingsRow(title: "Block traffic outside the VPN", caption: killNote(s.prefs.killLevel, lan: s.prefs.lan) + s.proxyKillNote + (blocked ? " It stays on while any app is blocked." : "") + (restart.isEmpty ? "" : " " + restart), symbol: "shield", captionLines: nil) {
                    // A menu, like the filter's: three segments with these labels are wider than the card and pushed
                    // the whole page sideways.
                    Picker("Block traffic outside the VPN", selection: Binding(get: { s.prefs.killLevel }, set: { v in model.setPrefs { $0.killLevel = v } })) {
                        Text("Off").tag(KillLevel.off).selectionDisabled(blocked)
                        Text("Internet").tag(KillLevel.internet)
                        Text("Internet and home network").tag(KillLevel.home)
                    }.labelsHidden().accessibilityLabel("Block traffic outside the VPN")
                }
                SubToggle("Connect on demand", "macOS brings the VPN back after sleep, network changes and restarts.", symbol: "arrow.clockwise",
                          isOn: Binding(get: { model.setup.prefs.alwaysOn }, set: { v in
                              model.setPrefs { $0.alwaysOn = v }; model.vpn.onDemandChanged(v)
                          }))
                if s.prefs.alwaysOn, model.vpn.tunnel.onDemandUnavailable {
                    ErrorLine(text: "Unavailable: the VPN couldn't save its configuration. unbraid tries again with the next change.")
                }
            } header: { Text("Kill switch") }

            Section {
                let choice = s.prefs.directPing ? "When Direct is the default, even apps on a VPN can ping from your real address."
                    : "Turn this on to let apps on a VPN ping from your real address when Direct is the default."
                let note = choice + " Names may be looked up outside the VPN. Ping stays blocked while an app is on Block."
                SettingsRow(title: "Ping over your normal connection", caption: note, symbol: "waveform.path.ecg", captionLines: nil) {
                    Toggle("Ping over your normal connection", isOn: model.pref(\.directPing))
                        .rowSwitch().accessibilityHint(note)
                }
            }

            Section {
                SettingsRow(title: "unbraid's filter", symbol: "line.3.horizontal.decrease.circle") {
                Picker("unbraid's filter", selection: Binding(get: { filter.id ?? "" }, set: { id in
                    model.setPrefs { p in
                        let before = p.filter.id
                        p.filter.id = id.isEmpty ? nil : id
                        // A value typed for another server (a NextDNS profile) means nothing to this one.
                        if p.filter.id != before { p.filter.value = "" }
                        // Choosing a filter applies it to VPN routes, so it filters something at once; the switches
                        // below fine-tune where.
                        if before == nil, p.filter.id != nil, !(p.filter.routes || p.filter.direct || p.filter.directApps || p.filter.apps.values.contains(true)) { p.filter.routes = true }
                        p.customDns = []
                    }
                })) {
                    Text("None").tag("")
                    ForEach(FilterServer.presets, id: \.id) { Text("\($0.name) · \($0.blocks)").tag($0.id) }
                    Text("Your own server").tag("own")
                }.labelsHidden()
                }
                if filter.id == "nextdns" || filter.id == "own" {
                    SettingsRow(title: filter.id == "nextdns" ? "NextDNS profile ID" : "Your own server", symbol: "server.rack") { EmptyView() } below: {
                        HStack {
                        TextField(filter.id == "nextdns" ? "NextDNS profile ID" : "Your own server", text: Binding(get: { dns }, set: {
                            dns = $0
                            Presentation.shared.settingsProtectionDraft = $0 != saved
                        })).labelsHidden().onSubmit(save)
                        Button("Save", action: save).contentButton().disabled(dns == saved || !validDns)
                        }
                    }
                    if !dns.isEmpty && !validDns { ErrorLine(text: filter.id == "nextdns" ? "Enter a profile ID of 1 to 32 letters or numbers" : "Enter an https:// or tls:// address, or one IPv4 address") }
                    if filter.id == "own" && FilterServer.ipv4(dns.trimmingCharacters(in: .whitespacesAndNewlines)) {
                        Text("Not encrypted").font(.caption).foregroundStyle(.secondary)
                    }
                    // The saved server, not what is being typed: this is how lookups go now.
                    if dns == saved, let reach = Compiler.ownDnsReach(s) { Text(reach).font(.caption).foregroundStyle(.secondary) }
                }
            } header: { Text("Filter") } footer: {
                Text("A filter blocks ads, trackers or adult sites by refusing to look up their addresses. With Direct as the default route, a few of macOS's own lookups may skip the filter. Your own server on your tailnet or home tunnel is reached through it.")
            }
            if filter.id != nil {
                Section {
                    SettingsRow(title: "Apps on VPN routes", symbol: "network") {
                        Toggle("", isOn: Binding(get: { filter.routes }, set: { v in model.setPrefs { $0.filter.routes = v; $0.customDns = [] } })).rowSwitch().accessibilityLabel("Apps on VPN routes")
                    }
                    SettingsRow(title: "Apps on Direct", symbol: "arrow.right") {
                        Toggle("", isOn: Binding(get: { filter.direct }, set: { v in model.setPrefs { $0.filter.direct = v; $0.customDns = [] } })).rowSwitch().accessibilityLabel("Apps on Direct")
                    }
                    SettingsRow(title: "Apps set to Direct", symbol: "app") {
                        Picker("Apps set to Direct", selection: Binding(get: { filter.directApps }, set: { v in model.setPrefs { $0.filter.directApps = v; $0.customDns = [] } })) {
                            Text("Not filtered").tag(false)
                            Text("Use this filter").tag(true)
                        }.labelsHidden()
                    }
                } header: { Text("Where it applies") } footer: {
                    Text("Apps on VPN routes ask the filter through their VPN. Apps on Direct ask it over your normal connection.")
                }
            }
        }
        .onAppear { dns = saved; Presentation.shared.settingsProtectionDraft = false }
        .onChange(of: filter.id) { dns = model.setup.prefs.effectiveFilter.value; Presentation.shared.settingsProtectionDraft = false }
        .onChange(of: saved) { Presentation.shared.settingsProtectionDraft = dns != saved }
        .onDisappear { Presentation.shared.settingsProtectionDraft = false }
    }

    private var validDns: Bool {
        let f = model.setup.prefs.effectiveFilter
        return Filter(id: f.id, value: dns).server != nil
    }

    private func save() {
        guard validDns else { return }
        model.setPrefs { $0.filter.value = dns.trimmingCharacters(in: .whitespacesAndNewlines); $0.customDns = [] }
    }
}

/// Open at login, read live: the user can also change it in System Settings.
private struct LoginItemToggle: View {
    @State private var status = SMAppService.mainApp.status
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            SubToggle("Open at login", status == .requiresApproval ? "Waiting for approval in System Settings › Login Items"
                      : "unbraid lives in the menu bar and protects from login", symbol: "power",
                      isOn: Binding(get: { status == .enabled || status == .requiresApproval }, set: { set($0) }))
            if let error { ErrorLine(text: error) }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in status = SMAppService.mainApp.status }
    }

    private func set(_ on: Bool) {
        LoginItem.shared.settingsChanged()
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            error = nil
        } catch let e { error = "Couldn't change this: \(e.localizedDescription)" }
        status = SMAppService.mainApp.status
    }
}

// MARK: - Statistics

private struct StatisticsTab: View {
    @AppStorage("menuBarRates") private var menuRates = false
    private let model = AppModel.shared
    @State private var consent = false
    @State private var deleting = false
    @State private var size: Int64 = 0

    var body: some View {
        let on = model.setup.prefs.stats
        let amount = Units.bytes(size)
        let facts = on ? (size > 0 ? "Recording · \(amount) on this Mac" : "Recording") : (size > 0 ? "Off · \(amount) saved" : "Off")
        SettingsPage(title: "Statistics", subtitle: facts, tile: IconTile.Tile.purple) {
            if let n = model.notice { Section { NoticeRow(text: n) } }
            Section {
                SubToggle("Record usage statistics", "Only on this Mac, never uploaded. Turning it off keeps what's saved.", symbol: "chart.bar",
                          isOn: Binding(get: { on }, set: { if $0 { consent = true } else { model.setStats(false) } }))
                let explanation = on
                    ? "Shows download and upload speeds in bits per second for all traffic unbraid sees, Direct included."
                    : menuRates ? "Speeds will appear again when you turn usage statistics back on."
                    : "Turn on usage statistics to show download and upload speeds."
                SettingsRow(title: "Show speeds in the menu bar", caption: explanation, symbol: "arrow.up.arrow.down", captionLines: nil) {
                    Toggle("Show speeds in the menu bar", isOn: Binding(get: { on && menuRates }, set: { menuRates = $0 }))
                        .rowSwitch().disabled(!on).accessibilityHint(explanation)
                }
                SettingsRow(title: "Saved history", caption: "Hourly for 9 days, daily for about 13 months", symbol: "clock") {
                    Text(amount).monospacedDigit().foregroundStyle(.secondary)
                }
            } header: { Text("Recording") } footer: { Text("Apps (by identifier), tools you added (by full path) and other programs (by location on this Mac, home folder as ~), routes, the VPN server used each day, bytes, times, when the VPN was on or paused, and speeds. Speed tests also save the server or node address when available. M-Lab sees your public IP address. Other programs in temporary or cache folders, and traffic macOS does not attribute to a program, are grouped as \"Other programs\". unbraid also counts how much data goes to the websites you gave a route of their own. Nothing else about where you browse is recorded.") }
            Section {
                SubToggle("Test all routes at once", "Adds \u{201C}All\u{201D} to the Speed Test page: test 2 to 10 routes together.", symbol: "speedometer",
                          isOn: Binding(get: { model.setup.prefs.testAllRoutes }, set: { value in model.setPrefs { $0.testAllRoutes = value } }))
            } header: { Text("Speed test") }
            if size > 0 {
                Section {
                    Button(role: .destructive) { deleting = true } label: {
                        SettingsRow(title: "Delete Saved History…", symbol: "trash", tile: IconTile.Tile.red) { EmptyView() }
                    }.buttonStyle(.plain).foregroundStyle(Ink.failedText)
                } header: { Text("Delete") } footer: { Text("All recorded data, sessions and speed tests are erased from this Mac.") }
            }
        }
        .task { size = Stats.shared.size() }
        // The writer flushes a moment after a change: read the size once it has.
        .onChange(of: on) { Task { try? await Task.sleep(for: .milliseconds(800)); size = Stats.shared.size() } }
        .sheet(isPresented: $consent) {
            ConsentSheet(title: Text("Keep statistics?").font(.title2.bold()), rows: [
                ("desktopcomputer", "Statistics stay on this Mac. They are never uploaded."),
                ("clock", "Kept as hourly sums for today and the previous 8 days, daily sums for about 13 months, when the VPN was on or paused for 400 days, and your last 100 speed-test runs (routes tested together count as one) for up to 400 days."),
                ("nosign", "Only apps (by identifier), tools you added (by full path) and other programs (by their location on this Mac, with your home folder shown as ~), routes, the VPN server used each day, bytes, times, when the VPN was on or paused, and speeds. Speed tests also save the server or node address when available. M-Lab sees your public IP address. Other programs in temporary or cache folders, and traffic macOS does not attribute to a program, are grouped as \"Other programs\". unbraid also counts how much data goes to the websites you gave a route of their own. Nothing else about where you browse is recorded."),
                ("trash", "Turn off or delete everything in Settings at any time."),
            ], action: "Turn On", accept: { model.setStats(true) }) {}
        }
        .alert("Delete statistics?", isPresented: $deleting) {
            Button("Delete Statistics", role: .destructive) { Task { await Stats.shared.delete(); size = Stats.shared.size() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All recorded data, sessions and speed tests are erased from this Mac. This can't be undone." + (on ? " Recording stays on." : ""))
        }
    }
}

// MARK: - About

private struct AboutTab: View {
    private let model = AppModel.shared
    @State private var licences = false

    private let credits = [
        ("sing-box 1.14.7", "GPL-3.0-or-later · nekohasekai (SagerNet). The VPN engine, with unbraid's patches, including its OpenVPN module"),
        ("Tailscale", "BSD-3-Clause · Tailscale Inc. and contributors"),
        ("wireguard-go", "MIT · WireGuard LLC"),
        ("gVisor", "Apache-2.0 · The gVisor Authors"),
        ("Go and its modules", "GPL-3.0, LGPL-3.0, MPL-2.0, Apache-2.0, BSD, MIT, ISC, Unlicense and CC0, each listed in the full texts"),
        ("Big Shoulders Display", "SIL Open Font License 1.1 · its project authors"),
        ("Material Symbols", "Apache-2.0 · Google. The route mark, adapted from alt_route"),
        ("gluetun", "MIT · Quentin McGaw. Server lists, and the ExpressVPN profile"),
        ("PIA manual-connections", "MIT · Private Internet Access, Inc."),
        ("Measurement Lab (M-Lab)", "Speed-test servers, used under M-Lab's acceptable use policy"),
    ]

    var body: some View {
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        SettingsPage(title: "About", subtitle: "Version \(version) (\(build))") {
            if let n = model.notice { Section { NoticeRow(text: n) } }
            Section {
                VStack(spacing: 6) {
                    Wordmark(size: 48)
                    Text("© 2026 the unbraid authors · GNU GPL v3.0 or later").font(.callout).foregroundStyle(.secondary)
                    Text("Free to use, share and change. No warranty.").font(.callout).foregroundStyle(.secondary)
                    HStack {
                        Button("All Licence Texts") { licences = true }.contentButton()
                        CopyDiagnosticsButton().contentButton()
                    }
                }.frame(maxWidth: .infinity).padding(.vertical, 8)
            }
            UpdatesSection()
            Section("Links") {
                LinkRow("Website", "unbraid.app", Site.home, symbol: "globe")
                LinkRow("Support unbraid", "Made by one person. A donation keeps it going.", Site.donate, symbol: "heart")
                LinkRow("Contact", Site.email, Site.contact, symbol: "envelope")
                if let source = Site.source {
                    LinkRow("Source code", source.replacingOccurrences(of: "https://", with: ""), source, symbol: "chevron.left.forwardslash.chevron.right")
                } else {
                    LinkRow("Source code", "The complete source of this version, with the patched engine and the build scripts, is free on the download page: unbraid-\(version)-\(build)-source.tar.gz", Site.download, symbol: "chevron.left.forwardslash.chevron.right")
                }
                LinkRow("Privacy policy", "unbraid.app/privacy", Site.privacy, symbol: "lock")
                LinkRow("Terms of use", "unbraid.app/terms", Site.terms, symbol: "doc.text")
            }
            Section("Privacy") {
                Text("No analytics, no ads, no accounts with us and no servers of our own that we send data to. Provider logins, keys and your setup are stored on this Mac, encrypted with keys kept in the Keychain.")
                Text("Windows where you paste keys or sign in ask macOS to keep them out of screen sharing and captures. macOS may not always honour this.")
                Text(Disclosure.text).font(.callout).foregroundStyle(.secondary)
            }
            Section("Built with") {
                ForEach(credits, id: \.0) { name, sub in
                    SettingsRow(title: name, caption: sub, symbol: "shippingbox") { EmptyView() }
                }
            }
        }
        .sheet(isPresented: $licences) { LicencesSheet() }
    }
}

/// unbraid.app pages, at their canonical trailing-slash addresses (the bare ones answer with a 301).
enum Site {
    static let home = "https://unbraid.app/"
    static let guides = "https://unbraid.app/guides/"
    static let donate = "https://unbraid.app/donate/"
    static let providers = "https://unbraid.app/providers/#need-a-vpn"
    static let contact = "https://unbraid.app/contact/"
    static let privacy = "https://unbraid.app/privacy/"
    static let terms = "https://unbraid.app/terms/"
    /// Where each release's DMG and its complete source archive are published.
    static let download = "https://unbraid.app/download/"
    static let email = "info@unbraid.app"
    /// The Mac app's public repository, shown in About. Nil would point that row to the source archive published
    /// beside each release's download instead.
    static let source: String? = "https://github.com/Quiet-Crafts/unbraid-mac"
}

/// The update check's switch, what it last found, Check Now and, when a newer release is out, Download.
private struct UpdatesSection: View {
    private let updates = Updates.shared

    var body: some View {
        Section {
            SubToggle("Check for updates", UpdateText.setting, symbol: "arrow.down.circle", captionLines: nil,
                      isOn: Binding(get: { updates.state.enabled }, set: { updates.setEnabled($0) }))
            SettingsRow(title: title, caption: caption, symbol: "shippingbox") {
                HStack {
                    if updates.newer != nil { Button("Download…") { UpdateText.openReleasePage() }.contentButton(prominent: true) }
                    Button("Check Now") { Task { await updates.checkNow() } }.contentButton().disabled(updates.checking)
                }
            }
        } header: { Text("Updates") } footer: {
            Text("unbraid never updates itself: download the new version and drag it over this one in Applications. Your setup stays.")
        }
    }

    private var title: String {
        if let newer = updates.newer { return "Version \(newer) is out" }
        if updates.lastManual == .current || updates.state.latest != nil { return "You have the latest version" }
        return "Version \(updates.installed?.description ?? "")"
    }

    private var caption: String {
        if updates.checking { return "Checking…" }
        if updates.lastManual == .failed { return "Couldn't reach unbraid.app. Try again later." }
        guard let last = updates.state.lastAttempt else { return "Not checked yet" }
        let when = last.formatted(.relative(presentation: .named))
        return updates.state.failed ? "Last tried \(when)" : "Last checked \(when)"
    }
}

private struct LinkRow: View {
    let title: String, sub: String, url: String, symbol: String
    init(_ title: String, _ sub: String, _ url: String, symbol: String) { self.title = title; self.sub = sub; self.url = url; self.symbol = symbol }
    var body: some View {
        if let u = URL(string: url) {
            SwiftUI.Link(destination: u) {
                SettingsRow(title: title, caption: sub, symbol: symbol, captionLines: nil) {
                    Image(systemName: "arrow.up.right").foregroundStyle(.tertiary).accessibilityHidden(true)
                }.contentShape(.rect)
            }.buttonStyle(.plain)
        }
    }
}

nonisolated private struct Notice: Identifiable, Sendable {
    let id: Int
    let title: String
    let body: String
}

/// The bundled licence texts: one block per notice, headed by its first line.
private struct LicencesSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var notices: [Notice]?

    var body: some View {
        SheetFrame(title: "Licences", width: SheetWidth.browser) {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 14) {
                    Text("NordVPN, Mullvad, Proton VPN, Surfshark, ExpressVPN, Private Internet Access, IVPN, Windscribe, AirVPN, Tailscale, WireGuard, sing-box and M-Lab are names or trademarks of their owners, used only to say what unbraid works with. unbraid is independent: none of them made, endorse or support it. Your provider accounts stay under their own terms. \"WireGuard\" and the \"WireGuard\" logo are registered trademarks of Jason A. Donenfeld.")
                        .font(.caption).foregroundStyle(.secondary)
                    if let notices {
                        if notices.isEmpty { Text("The licence texts are not bundled with this build.").foregroundStyle(.secondary) }
                        ForEach(notices) { n in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(n.title).font(.headline)
                                Text(n.body).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    } else { ProgressView().frame(maxWidth: .infinity) }
                }
                .padding(16).textSelection(.enabled)
            }
        } actions: {
            Button("Done") { dismiss() }.contentButton(prominent: true).keyboardShortcut(.defaultAction)
        }
        .onExitCommand { dismiss() }
        .frame(height: 520)
        // About 200 KB of text: read and reflowed off the main thread.
        .task { notices = await Task.detached { Self.load() }.value }
    }

    nonisolated private static func load() -> [Notice] {
        guard let url = Bundle.main.url(forResource: "notices", withExtension: "txt"), let all = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        // Licence files are hard-wrapped near 80 columns: join each paragraph's lines, keeping list items apart.
        let wrapped = #"[ \t]*(?<!\n)\n(?!\n|[ \t]*([*•-]|\d+[.)]|\([a-z0-9]+\))\s)[ \t]*"#
        return all.components(separatedBy: "\n=== ").enumerated().map { i, n in
            let text = n.hasPrefix("=== ") ? String(n.dropFirst(4)) : n
            let title = text.prefix { $0 != "\n" }
            let body = text.dropFirst(title.count).trimmingCharacters(in: .whitespacesAndNewlines)
            return Notice(id: i, title: String(title), body: body.replacingOccurrences(of: wrapped, with: " ", options: .regularExpression))
        }
    }
}

/// A provider's status in Connections: its coloured dot and words, read as one by VoiceOver.
private struct ProviderStatusLine: View {
    let status: ProviderStatus
    var body: some View {
        HStack(spacing: 5) {
            Circle().fill(statusColor(status.tone)).frame(width: 7, height: 7).accessibilityHidden(true)
            Text(status.text).font(.caption).foregroundStyle(.secondary)
        }.accessibilityElement(children: .combine).accessibilityLabel(status.text)
    }
}
