import SwiftUI
import UniformTypeIdentifiers

/// What unbraid reads and where traffic goes, said before anything is set up and again under Settings › About.
enum Disclosure {
    static let text = """
        unbraid creates a VPN on this Mac to route each app through the exit you chose. It reads the list of installed apps only on this Mac, to let you assign them. Traffic goes to the exits you chose: VPN providers, your own servers or Tailscale. Apps set to Direct and your local network, if allowed, use your normal connection.

        unbraid has no servers of its own that it sends data to, and no analytics. Its optional DNS filters contact dns.adguard-dns.com, family.adguard-dns.com, security.cloudflare-dns.com, family.cloudflare-dns.com, dns.nextdns.io or dns.quad9.net, or your own server. It contacts your VPN providers, DNS servers, Tailscale if you use it, and GitHub for some server lists. The update check is on unless you turn it off in Settings › About: after you accept the terms, it asks unbraid.app for the newest version number about once a day, or an hour later after a check that got no answer. Check Now and Help › Check for Updates… ask too, even with automatic checks off. unbraid.app, hosted on Cloudflare, sees your IP address and the time. unbraid's own requests to your providers and to unbraid.app use your normal connection, not the VPN. To check that a VPN still works, it asks Google or Cloudflare through that VPN, never over your normal connection. To show an exit address, it asks www.cloudflare.com or one.one.one.one through that exit while its page or the menu bar is open. With Direct as the default route, some lookups made through macOS, but not addresses, use your network’s DNS.

        AirVPN API-key sign-in sends your API key in a header to airvpn.org/api/ to list, add, rename and remove devices, read the generator config and your account information, including how many connections are open. When you ask on a route's Stats page, it also asks airvpn.org for how a server did, naming that server. IVPN sends your two-factor code or captcha answer to api.ivpn.net with your sign-in when required. Mullvad uses api.mullvad.net to read your account details and list, register, check and remove devices.
        """
}

/// First run (no Close, wordmark and pitch) or the same choices in a sheet: pick a provider and sign in, import a
/// server of your own, or use Tailscale only.
struct SignInView: View {
    var first: Bool
    /// Opened from the location picker: a server imported here is only saved, and the picker (which comes back) lists it.
    var saveOnly = false
    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    @State private var choice: String?
    @State private var importer = Importer()

    var body: some View {
        NavigationStack {
            list
                .navigationDestination(item: $choice) { id in
                    if let p = Providers.get(id) { ProviderForm(provider: p, first: first) { dismiss() } }
                }
        }
        // A saved server also becomes the first route. First run needs no dismissal: signedIn flips and RootView swaps.
        .importFlow(importer, target: saveOnly ? nil : "") { if !first { dismiss() } }
        .frame(width: first ? nil : 520, height: first ? nil : 540)
        .background(CaptureExclusion())
        // A backup picked here as a config is restored over this sheet; on first run the window shows it.
        .modifier(SheetBackups(on: !first))
    }

    private var list: some View {
        let providers = Providers.all.filter { model.accounts[$0.id] == nil }
        return VStack(alignment: .leading, spacing: 0) {
            if first {
                VStack(alignment: .leading, spacing: 6) {
                    Wordmark(size: 64)
                    Text("Every app, its own exit.").font(.title3).foregroundStyle(Ink.dim)
                }
                .accessibilityElement(children: .combine)
                .padding(.horizontal, Layout.gutter * 2).padding(.top, Layout.gutter)
            }
            Form {
                if model.store.newerSetup || model.notice != nil || (model.store.unsaved && !model.store.unsavedDismissed) {
                    Section {
                        if model.store.newerSetup { NewerSetupRow() }
                        if let n = model.notice { NoticeRow(text: n) }
                        // A failed sign-out would return after restart unless the change is saved.
                        if model.store.unsaved && !model.store.unsavedDismissed { UnsavedRow() }
                    }
                }
                Section {
                    ForEach(providers, id: \.id) { p in
                        row(p.name, p.fields.map(\.label).joined(separator: " · "), initial: String(p.name.prefix(1)), chevron: true) { choice = p.id }
                    }
                } header: { Text("VPN providers") } footer: {
                    VStack(alignment: .leading, spacing: 6) {
                        // For someone with no account yet; the page marks which links may earn a commission.
                        VStack(alignment: .leading, spacing: 2) {
                            if let u = URL(string: Site.providers) {
                                SwiftUI.Link(destination: u) { Label { Text("Need a VPN account?") } icon: { Image(systemName: "arrow.up.right") } .labelStyle(NeedVpnLabel()) }
                                    .buttonStyle(.link).font(.system(size: 12))
                            }
                            Text("Opens unbraid.app. Links marked Affiliate link may earn us a commission if you subscribe.")
                                .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                        // A new Mac can start from the setup of another one.
                        if first { Button("Restore Settings…") { BackupFlow.shared.chooseFile() }.buttonStyle(.link).font(.system(size: 12)) }
                    }
                }
                Section {
                    row("Import WireGuard or OpenVPN File…", ".conf or .ovpn, from any provider or your own server", symbol: "doc") { importer.file() }
                    row("Add Shadowsocks Link…", "Paste an ss:// access key", symbol: "link") { importer.shadowsocks() }
                    if first {
                        row("Use Tailscale Only", "No VPN provider, just your tailnet", symbol: "circle.grid.3x3", color: IconTile.Tile.indigo) { model.useTailscaleOnly() }
                    }
                } header: {
                    Text("My Servers")
                } footer: {
                    if let e = importer.error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Ink.failedText) }
                }
            }
            .formStyle(.grouped).scrollContentBackground(.hidden)
        }
        .frame(maxWidth: first ? 640 : nil).frame(maxWidth: .infinity)
        .modifier(WelcomeGround(first: first))
        .navigationTitle(first ? "Welcome to unbraid" : "Add a Provider")
        .toolbar { if !first { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } } }
    }

    private func row(_ title: String, _ sub: String, initial: String? = nil, symbol: String? = nil,
                     color: Color = IconTile.Tile.blue, chevron: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                if let initial { IconTile(text: initial, color: IconTile.Tile.gray, size: Measure.rowIcon) }
                else if let symbol { IconTile(symbol: symbol, color: color, size: Measure.rowIcon) }
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(.system(size: 13)).lineLimit(1)
                    Text(sub).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
                }
                Spacer(minLength: 8)
                if chevron { Image(systemName: "chevron.right").font(.system(size: 11, weight: .semibold)).foregroundStyle(.tertiary) }
            }
            .frame(maxWidth: .infinity, minHeight: Measure.listRow, alignment: .leading).contentShape(.rect)
        }
        .buttonStyle(.plain).help("\(title)\n\(sub)").accessibilityLabel("\(title), \(sub)")
    }
}

/// The link's words, then a small external-link symbol.
private struct NeedVpnLabel: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 3) { configuration.title; configuration.icon.font(.system(size: 9, weight: .semibold)).accessibilityHidden(true) }
    }
}

private struct SheetBackups: ViewModifier {
    let on: Bool
    @ViewBuilder func body(content: Content) -> some View {
        if on { content.backupSheets() } else { content }
    }
}

private struct WelcomeGround: ViewModifier {
    let first: Bool
    @ViewBuilder func body(content: Content) -> some View {
        if first { content.pageGround() } else { content.background(Ink.ground) }
    }
}

/// The where-to-find-it pages the providers' help text names.
private let keyPages = [
    "nord": "https://my.nordaccount.com/", "mullvad": "https://mullvad.net/account", "proton": "https://account.protonvpn.com/",
    "proton-free": "https://account.protonvpn.com/", "surfshark": "https://my.surfshark.com/",
    "expressvpn": "https://www.expressvpn.com/setup#manual", "windscribe": "https://windscribe.com/", "airvpn": "https://airvpn.org/apisettings/",
]

/// One provider's fields, its help and Sign In. Typed values live only in this view's state and go with it.
private struct ProviderForm: View {
    let provider: any Provider
    let first: Bool
    let done: () -> Void
    private let model = AppModel.shared
    @State private var values: [String: String] = [:]
    @State private var pastedQR: (key: String, value: String, changeCount: Int)?
    @State private var scan: Task<Void, Never>?
    @State private var picking = false
    @State private var revealedFiles: Set<String> = []
    /// The field the file is for; kept apart from `picking`, which the picker resets before it reports.
    @State private var fileField: Field?
    /// Asked before IVPN-style "sign out the other devices" goes ahead.
    @State private var confirmingSlots = false

    private var busy: Bool { model.signing.contains(provider.id) }
    private var ready: Bool { (provider.fields + [model.challenges[provider.id]?.field].compactMap { $0 }).allSatisfy { !(values[$0.key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } }

    var body: some View {
        let id = provider.id
        Form {
            Section {
                ForEach(provider.fields, id: \.key) { f in field(f) }
            } header: { Text("Enter your details") }
            if let challenge = model.challenges[id] {
                Section {
                    Text(challenge.message)
                    if let data = challenge.image, let image = NSImage(data: data) { Image(nsImage: image).resizable().scaledToFit().frame(maxHeight: 150) }
                    field(challenge.field)
                    Button("Cancel") { clearPastedSecrets(); model.closeProviderForm(id); values[challenge.field.key] = nil }
                }
            }
            if let e = model.formError[id] {
                Section {
                    Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Ink.failedText)
                    if let url = model.formErrorURL[id].flatMap(URL.init(string:)) {
                        SwiftUI.Link("Open the \(provider.name) Client Area", destination: url)
                    }
                    // Every device slot is taken and the provider can free one by signing the others out: offered here,
                    // and asked again before it happens.
                    if model.slotsFull[id] != nil, !busy {
                        Button("Sign out your other devices") { confirmingSlots = true }
                        Text("\(provider.name) signs out every other device on this account, then this Mac signs in. You are asked first.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Section {
                Text("\(provider.help) Stored encrypted on this Mac.").foregroundStyle(.secondary)
                if let u = keyPages[id].flatMap(URL.init(string:)) { SwiftUI.Link("Where to Find It", destination: u) }
            }
        }
        .formStyle(.grouped).scrollContentBackground(.hidden).background(Ink.ground)
        .navigationTitle(provider.name)
        .confirmationDialog("Sign out your other \(provider.name) devices?", isPresented: $confirmingSlots, titleVisibility: .visible) {
            if let full = model.slotsFull[id] { Button("Sign Out the Others", role: .destructive) { submit(extra: full.retry) } }
        } message: { Text(model.slotsFull[id]?.confirm ?? "") }
        .toolbar {
            // Escape leaves the whole sheet from here too, not only from the list behind.
            if !first { ToolbarItem(placement: .cancellationAction) { Button("Cancel", action: done) } }
            ToolbarItem(placement: .confirmationAction) {
                Button { submit() } label: {
                    if busy { ProgressView().controlSize(.small).accessibilityLabel("Working") } else { Text("Sign In") }
                }
                .buttonStyle(.glassProminent).tint(Ink.accent).prominentForeground().keyboardShortcut(.defaultAction).disabled(!ready || busy)
            }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: Importer.types) { r in
            guard let f = fileField, case .success(let url) = r else { return }
            switch readConfig(url) {
            case .success(let text): values[f.key] = text; model.formError[id] = nil
            case .failure(let e): model.formError[id] = e.errorDescription
            }
        }
        // A finished sign-in closes a sheet; on first run RootView swaps to the app by itself.
        .onChange(of: model.accounts[id] != nil) { _, signedIn in if signedIn && !first { done() } }
        // Leaving the form discards what was typed (secrets) and its error.
        .onDisappear { clearPastedSecrets(); values = [:]; revealedFiles = []; scan?.cancel(); model.closeProviderForm(id) }
    }

    /// A secret pasted into the form and then abandoned must not stay on the clipboard.
    private func clearPastedSecrets() {
        let fields = provider.fields + [model.challenges[provider.id]?.field].compactMap { $0 }
        for f in fields where f.secret { if let v = values[f.key], !v.isEmpty { model.clearClipboardIf(v) } }
        // A pasted QR image is cleared too, if the clipboard still holds that paste.
        if let qr = pastedQR, values[qr.key] == qr.value, NSPasteboard.general.changeCount == qr.changeCount { NSPasteboard.general.clearContents() }
    }

    @ViewBuilder private func field(_ f: Field) -> some View {
        let text = Binding(get: { values[f.key] ?? "" }, set: {
            values[f.key] = $0; model.formError[provider.id] = nil; model.slotsFull[provider.id] = nil
            if let challenge = model.challenges[provider.id], f.key != challenge.field.key { model.closeProviderForm(provider.id); values[challenge.field.key] = nil }
        })
        let prompt = Text(f.hint.isEmpty ? f.label : f.hint)
        if f.file {
            // Configs contain private keys. Paste/load keeps every line without revealing them.
            let reveal = !f.secret || revealedFiles.contains(f.key)
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(f.label)
                    Spacer()
                    if f.secret {
                        Button { if reveal { revealedFiles.remove(f.key) } else { revealedFiles.insert(f.key) } } label: {
                            Image(systemName: reveal ? "eye.slash" : "eye")
                        }
                        .buttonStyle(.quiet).help("\(reveal ? "Hide" : "Show") \(f.label)")
                        .accessibilityLabel("\(reveal ? "Hide" : "Show") \(f.label)")
                    }
                }
                if reveal {
                    TextEditor(text: text).font(.system(.callout, design: .monospaced)).frame(height: 96)
                        .overlay(alignment: .topLeading) { if text.wrappedValue.isEmpty { prompt.foregroundStyle(.tertiary).padding(6).allowsHitTesting(false) } }
                        .scrollContentBackground(.hidden).background(Ink.surface, in: .rect(cornerRadius: Corner.mark))
                        .accessibilityLabel(f.label)
                } else {
                    HStack {
                        Text(text.wrappedValue.isEmpty ? "Paste or choose a config file" : "Config hidden").foregroundStyle(.secondary)
                        Spacer()
                        Button("Paste") { if let value = NSPasteboard.general.string(forType: .string) { text.wrappedValue = value } }
                    }
                }
                HStack {
                    Text(text.wrappedValue.contains("\n") ? "Config file loaded" : "Or load the downloaded file").font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Choose File…") { fileField = f; picking = true }
                }
            }
        } else if f.qr {
            VStack(alignment: .leading) {
                SecretField(f.label, text: text, prompt: prompt).onSubmit { submit() }
                HStack {
                    Button("Choose a Picture…") {
                        let panel = NSOpenPanel(); panel.allowedContentTypes = [.image]; panel.allowsMultipleSelection = false
                        if panel.runModal() == .OK, let url = panel.url { readQR(file: url, into: f.key) }
                    }
                    Button("Paste Image") {
                        let board = NSPasteboard.general
                        // Read on the main actor (the pasteboard has no size query); a huge raw image is refused only once it is in memory.
                        let kinds: [NSPasteboard.PasteboardType] = [.png, .tiff, .init("public.jpeg"), .init("public.heic")]
                        if let data = kinds.lazy.compactMap({ board.data(forType: $0) }).first { readQR(data: data, into: f.key, changeCount: board.changeCount) }
                    }
                }
            }.onDrop(of: [.image, .fileURL], isTargeted: nil) { providers in
                guard let item = providers.first else { return false }
                let type = item.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) ? UTType.fileURL.identifier : UTType.image.identifier
                _ = item.loadDataRepresentation(forTypeIdentifier: type) { data, _ in
                    guard let data else { return }
                    Task { @MainActor in
                        if type == UTType.fileURL.identifier { if let url = URL(dataRepresentation: data, relativeTo: nil) { readQR(file: url, into: f.key) } }
                        else { readQR(data: data, into: f.key) }
                    }
                }
                return true
            }
        } else if f.secret {
            SecretField(f.label, text: text, prompt: prompt).onSubmit { submit() }
        } else {
            TextField(f.label, text: text, prompt: prompt).onSubmit { submit() }
        }
    }

    /// Reads the code off the main thread; a picture over the size limits is refused before it is decoded.
    private func readQR(data: Data? = nil, file: URL? = nil, into key: String, changeCount: Int? = nil) {
        scan?.cancel()  // only the latest scan may fill the field
        scan = Task { @MainActor in
            let outcome = await QR.read(data: data, file: file)
            guard !Task.isCancelled else { return }
            guard case .found(let value) = outcome else {
                model.formError[provider.id] = outcome == .tooLarge ? "That picture is too large to read. Use a screenshot of the QR code instead." : "No QR code found in the picture"
                return
            }
            // A scanned account replaces what was typed: a challenge asked for the other one goes, as when typing.
            if let challenge = model.challenges[provider.id], key != challenge.field.key { model.closeProviderForm(provider.id); values[challenge.field.key] = nil }
            values[key] = value
            pastedQR = changeCount.map { (key, value, $0) }
            model.formError[provider.id] = nil
            model.slotsFull[provider.id] = nil
        }
    }

    private func submit(extra: [String: String] = [:]) {
        guard ready, !busy else { return }
        let input = values
        if let key = model.challenges[provider.id]?.field.key { values[key] = nil }
        let formVersion = model.providerFormVersion(provider.id)
        let count = pastedQR.flatMap { input[$0.key] == $0.value ? $0.changeCount : nil }
        Task { await model.signIn(provider, input, formVersion: formVersion, clipboardImageChangeCount: count, extra: extra) }
    }
}

/// `model.notice` with a Dismiss: one line per message, each a success or a warning by itself.
struct NoticeRow: View {
    private let model = AppModel.shared
    let text: String
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(BackupTexts.lines(text), id: \.text) { line in
                    Label(line.text, systemImage: line.good ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(line.good ? Ink.successText : Ink.failedText)
                }
            }
            Spacer()
            Button("Dismiss") { model.notice = nil }
        }
    }
}

/// Saved settings that this build cannot use. The original is kept if the user chooses to start fresh.
struct NewerSetupRow: View {
    private let model = AppModel.shared
    @State private var confirming = false
    @State private var choice: Choice?
    @State private var failed = false
    @State private var unsupportedCopy = false

    private enum Choice {
        case newer(format: Int)
        case unsupported(Store.UnsupportedSetupReset)
    }

    var body: some View {
        let unsupported = model.store.setupReadBlock == .unsupportedDNSRules
        let changed = model.store.unsupportedSetupChanged
        let newerTitle = "These settings were saved by a newer unbraid"
        let announcement = changed ? UnsupportedSetupTexts.changed
            : unsupported ? UnsupportedSetupTexts.announcement : newerTitle
        HStack(alignment: .firstTextBaseline) {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    if unsupported {
                        Text(UnsupportedSetupTexts.title).fontWeight(.semibold)
                        if changed {
                            Text(UnsupportedSetupTexts.changed).fixedSize(horizontal: false, vertical: true)
                        } else {
                            Text(UnsupportedSetupTexts.explanation).fixedSize(horizontal: false, vertical: true)
                            Text(UnsupportedSetupTexts.consequence).fixedSize(horizontal: false, vertical: true)
                        }
                    } else {
                        Text("These settings were saved by a newer unbraid").fontWeight(.semibold)
                        Text("Update unbraid to use them, or start fresh. Starting fresh removes your routes, app choices and profiles on this Mac; your provider sign-ins stay.")
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Ink.failedText) }
            Spacer(minLength: 8)
            HStack {
                if !unsupported {
                    Button("Download…") { if let url = URL(string: Site.download) { NSWorkspace.shared.open(url) } }
                }
                Button("Start Fresh…", role: .destructive) {
                    if unsupported {
                        guard let request = model.store.unsupportedSetupReset else { return }
                        choice = .unsupported(request)
                    } else {
                        guard case .newer(let format)? = model.store.setupReadBlock else { return }
                        choice = .newer(format: format)
                    }
                    confirming = true
                }.disabled(unsupported && model.store.unsupportedSetupReset == nil)
            }.fixedSize()
        }
        .accessibilityElement(children: .contain)
        .onAppear { announce(announcement) }
        .onChange(of: announcement) { _, value in announce(value) }
        .alert("Start fresh?", isPresented: $confirming, presenting: choice) { choice in
            switch choice {
            case .newer(let format):
                Button("Start Fresh", role: .destructive) {
                    guard model.store.setupReadBlock == .newer(format: format) else { return }
                    unsupportedCopy = false
                    failed = !model.store.startFresh()
                }
                Button("Cancel", role: .cancel) {}
            case .unsupported(let request):
                Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
                Button("Start Fresh", role: .destructive) {
                    switch model.store.startFresh(unsupported: request) {
                    case .changed: break
                    case .started: model.vpn.dismissUnsupportedSetupError()
                    case .copyFailed:
                        unsupportedCopy = true
                        failed = true
                    }
                }
            }
        } message: { choice in
            switch choice {
            case .newer:
                Text("Your routes, app choices and profiles on this Mac are replaced by a new setup. Your provider sign-ins stay. A copy of the newer settings is kept, but this unbraid can't read it.")
            case .unsupported:
                Text(UnsupportedSetupTexts.confirmation)
            }
        }
        .alert("Nothing was changed", isPresented: $failed) {
            Button("OK", role: .cancel) {}
        } message: {
            if unsupportedCopy {
                Text(UnsupportedSetupTexts.copyFailed)
            } else {
                Text("unbraid couldn't keep a copy of the newer settings, so it left them as they are. Check that your disk has room, then try again.")
            }
        }
    }

    private func announce(_ text: String) {
        AccessibilityNotification.Announcement(text).post()
    }
}

struct UnsavedRow: View {
    private let model = AppModel.shared
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Label("Changes couldn't be saved and would be lost when unbraid restarts.", systemImage: "externaldrive.badge.exclamationmark")
                .foregroundStyle(Ink.failedText)
            Spacer()
            Button("Retry Save") { model.store.retrySave() }
            Button("Dismiss") { model.store.unsavedDismissed = true }
        }
    }
}
