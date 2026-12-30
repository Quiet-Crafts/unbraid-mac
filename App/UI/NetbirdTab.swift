import SwiftUI

struct NetbirdTab: View {
    private enum Sheet: String, Identifiable {
        case browser, key, server, name
        var id: Self { self }
    }

    private let model = AppModel.shared
    @State private var sheet: Sheet?
    @State private var keyAfterBrowser = false
    @State private var signOut = false
    @State private var returnFocus: Sheet?
    @FocusState private var focus: Sheet?
    @AccessibilityFocusState private var accessibleFocus: Sheet?
    @FocusState private var reachFocus: Bool
    @AccessibilityFocusState private var accessibleReachFocus: Bool

    var body: some View {
        let setup = model.setup, home = setup.home, vpn = model.vpn
        let phase = vpn.state.phase
        let status = vpn.state.runState.netbird
        let text = NbTexts.Page(setup: setup, on: phase == .on, status: status)
        let waiting = model.netbirdSignIn.state.map { $0.error == nil } ?? false
        let editable = model.canChangeAccount && !model.netbirdSignIn.signingOut
        let domains = text.signedIn ? DnsRules.netbirdSuffixChoices(status?.domain, home: home, tailnet: model.store.tsSuffix) : []
        let approved = DnsRules.netbirdSuffixChoices(nil, home: home).first
        SettingsPage(title: NbTexts.title, subtitle: text.overview, tile: IconTile.Tile.teal) {
            if let notice = model.notice { Section { NoticeRow(text: notice) } }
            if text.showReach {
                Section {
                    SubToggle(NbTexts.reach, text.reachCaption, symbol: NbTexts.symbol, captionLines: nil,
                              isOn: Binding(get: { model.setup.home.netbird }, set: { on in
                        model.setHome { $0.netbird = on }
                    })).disabled(!editable).focused($reachFocus).accessibilityFocused($accessibleReachFocus)
                }
            }
            Section {
                if waiting {
                    if sheet == nil {
                        SettingsRow(title: NbTexts.signInTitle, symbol: "person") {
                            Button(NbTexts.signIn) { present(.browser) }.contentButton()
                                .focused($focus, equals: .browser).accessibilityFocused($accessibleFocus, equals: .browser)
                        }
                    }
                } else {
                    if let account = text.account {
                        SettingsRow(title: account.title, caption: account.caption, symbol: "person.badge.key", captionLines: nil) { EmptyView() }
                    }
                    if text.showEditors { editors(text, editable: editable) }
                    if text.showDevices {
                        NavigationLink {
                            NetbirdDevicesPage()
                        } label: {
                            SettingsRow(title: NbTexts.devices, caption: NbTexts.devices(status?.directory(), on: phase == .on),
                                        symbol: "desktopcomputer") { EmptyView() }
                        }
                    }
                }
                if text.showLocalNames { LocalNamesEntryRow(pane: .home, gate: .production, netbird: true) }
            } footer: { Text(text.footer).fixedSize(horizontal: false, vertical: true) }
            if !domains.isEmpty {
                Section(NbTexts.deviceNames) {
                    ForEach(domains, id: \.self) { domain in
                        let row = NbTexts.domain(domain, enabled: approved == domain, reach: home.netbird)
                        SubToggle(row.title, row.caption, symbol: "network", captionLines: nil,
                                  isOn: Binding(get: { approved == domain }, set: { on in
                            model.setHome {
                                if on { $0.nbSuffixAllowed = domain }
                                else if DnsRules.netbirdSuffixChoices(nil, home: $0).first == domain { $0.nbSuffixAllowed = nil }
                            }
                        })).disabled(!editable)
                    }
                }
            }
            if let nodes = status?.exitNodes, !nodes.isEmpty {
                Section(NbTexts.exitNodes) {
                    ForEach(nodes, id: \.id) { node in
                        SettingsRow(title: node.label, caption: NbTexts.exitCaption(node, routes: setup.routes), symbol: "arrow.up.right.circle",
                                    captionDot: node.online ? Ink.connected : Ink.off) { EmptyView() }
                    }
                }
            }
            if text.showSignOut {
                Section {
                    Button(role: .destructive) {
                        if text.confirmSignOut { signOut = true } else { leave() }
                    } label: {
                        SettingsRow(title: text.signOutRow.title, caption: text.signOutRow.caption, symbol: "rectangle.portrait.and.arrow.right",
                                    tile: IconTile.Tile.red, captionLines: nil) { EmptyView() }
                            .foregroundStyle(Ink.failedText)
                    }.buttonStyle(.plain).disabled(!editable || text.signOutRefusal != nil)
                }
            }
        }
        .alert(NbTexts.signOutQuestion, isPresented: $signOut) {
            Button(NbTexts.cancel, role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button(NbTexts.signOut, role: .destructive, action: leave)
        } message: { Text(NbTexts.signOutWarning) }
        .sheet(item: $sheet, onDismiss: sheetClosed) { target in
            switch target {
            case .browser:
                NetbirdBrowserSheet(useKey: text.showKey ? { keyAfterBrowser = true; sheet = nil } : nil,
                                    onClose: { sheet = nil })
            case .key: NetbirdKeySheet(opened: NbTexts.EditContext(home))
            case .server: NetbirdServerSheet(home: home)
            case .name: NetbirdNameSheet(home: home)
            }
        }
        .onChange(of: model.netbirdSignIn.state) { _, state in
            if state == nil, sheet == .browser, !keyAfterBrowser { sheet = nil }
        }
    }

    @ViewBuilder private func editors(_ text: NbTexts.Page, editable: Bool) -> some View {
        SettingsRow(title: NbTexts.server, caption: NbTexts.serverName(text.setup.home.nbManagementUrl), symbol: "server.rack") {
            if NbTexts.canEdit(text.setup.home) {
                Button(NbTexts.change) { present(.server) }.contentButton().accessibilityLabel(NbTexts.changeServer)
                    .focused($focus, equals: .server).accessibilityFocused($accessibleFocus, equals: .server).disabled(!editable)
            }
        }
        let browser = text.browserRow(error: model.netbirdSignIn.state?.error)
        SettingsRow(title: browser.title, caption: browser.caption, symbol: "person", captionLines: nil) {
            Button(NbTexts.signIn) {
                present(.browser)
                model.startNetbirdSignIn()
            }.contentButton().accessibilityLabel(browser.title)
                .focused($focus, equals: .browser).accessibilityFocused($accessibleFocus, equals: .browser).disabled(!editable)
        }
        if text.showKey {
            Button { present(.key) } label: {
                SettingsRow(title: text.key.title, caption: text.key.caption, symbol: "key") {
                    Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
                }
            }.buttonStyle(.plain).focused($focus, equals: .key).accessibilityFocused($accessibleFocus, equals: .key).disabled(!editable)
        }
        if NbTexts.canEdit(text.setup.home) {
            SettingsRow(title: NbTexts.macName, caption: text.name, symbol: "desktopcomputer", captionLines: nil) {
                Button(NbTexts.change) { present(.name) }.contentButton().accessibilityLabel(NbTexts.changeName)
                    .focused($focus, equals: .name).accessibilityFocused($accessibleFocus, equals: .name).disabled(!editable)
            }
        }
    }

    private func present(_ target: Sheet) { returnFocus = target; sheet = target }
    private func leave() { Task { await model.signOutNetbird() } }

    private func sheetClosed() {
        if keyAfterBrowser {
            keyAfterBrowser = false
            present(.key)
        } else {
            let vpn = model.vpn
            let text = NbTexts.Page(setup: model.setup, on: vpn.state.phase == .on, status: vpn.state.runState.netbird)
            if text.showEditors || model.netbirdSignIn.state.map({ $0.error == nil }) == true {
                focus = returnFocus
                accessibleFocus = returnFocus
            } else if text.showReach {
                reachFocus = true
                accessibleReachFocus = true
            }
        }
    }
}

private struct NetbirdBrowserSheet: View {
    private enum Question: Equatable {
        case trust(String), invalid, direct(String)
        var title: String {
            switch self {
            case .trust: NbTexts.trustQuestion
            case .invalid: NbTexts.invalidLinkTitle
            case .direct(let browser): NbTexts.directQuestion(browser)
            }
        }
        var message: String {
            switch self {
            case .trust(let host): NbTexts.trustMessage(host)
            case .invalid: NbTexts.invalidLinkMessage
            case .direct: NbTexts.directMessage
            }
        }
    }

    private let model = AppModel.shared
    let useKey: (() -> Void)?
    let onClose: () -> Void
    @State private var question: Question?
    @State private var checkedPage: URL?
    @State private var offeredBrowser: String?
    @State private var alertTask: Task<Void, Never>?

    var body: some View {
        let state = model.netbirdSignIn.state
        let stage = NbTexts.BrowserStage(page: state?.page, opened: state?.opened == true, code: state?.code ?? "",
                                        browserOut: state?.browserOut == true, error: state?.error)
        FormSheet(title: NbTexts.signInTitle, width: 460) {
            Section {
                switch stage {
                case .goingToServer:
                    SettingsRow(title: NbTexts.signingIn, caption: NbTexts.serverName(model.setup.home.nbManagementUrl), symbol: NbTexts.symbol) {
                        ProgressView().controlSize(.small)
                    }
                case .waiting(let caption):
                    SettingsRow(title: NbTexts.waitingForBrowser, caption: caption, symbol: "person", captionLines: nil) { EmptyView() }
                case .code(let code, let note):
                    VStack(alignment: .leading, spacing: 8) {
                        Text(NbTexts.signInCode).font(.caption.weight(.semibold)).foregroundStyle(Ink.dim)
                        Text(code).font(.system(size: 30, design: .monospaced)).tracking(2).textSelection(.enabled)
                            .accessibilityLabel(NbTexts.codeSpeech(code)).speechSpellsOutCharacters()
                        Text(note).font(.caption).foregroundStyle(Ink.dim).fixedSize(horizontal: false, vertical: true)
                    }
                case .failed(let error):
                    ErrorLine(text: error).fixedSize(horizontal: false, vertical: true)
                    if let useKey, NbTexts.offersKey(after: error) { Button(NbTexts.useKey, action: useKey).contentButton() }
                }
            }
        } actions: {
            if case .failed = stage {
                Button(NbTexts.close, role: .cancel, action: onClose).keyboardShortcut(.cancelAction)
                Button(NbTexts.browserAction) { model.startNetbirdSignIn() }
                    .contentButton(prominent: true).keyboardShortcut(.defaultAction).disabled(!model.canChangeAccount)
            } else {
                Button(NbTexts.cancelSignIn, role: .cancel, action: cancel).keyboardShortcut(.cancelAction)
                if state?.opened == true {
                    Button(NbTexts.openAgain) { model.netbirdSignIn.openPage() }
                        .contentButton(prominent: true).keyboardShortcut(.defaultAction)
                }
            }
        }
        .onChange(of: state, initial: true) { _, state in see(state) }
        .onDisappear { alertTask?.cancel() }
        .alert(question?.title ?? "", isPresented: Binding(get: { question != nil }, set: { if !$0 { question = nil } }), presenting: question) { question in
            switch question {
            case .invalid:
                Button(NbTexts.ok, action: cancel).keyboardShortcut(.defaultAction)
            case .trust:
                Button(NbTexts.cancel, role: .cancel, action: cancel).keyboardShortcut(.defaultAction)
                Button(NbTexts.open) { acceptLink() }
            case .direct(let browser):
                Button(NbTexts.cancel, role: .cancel, action: cancel).keyboardShortcut(.defaultAction)
                Button(NbTexts.allow) {
                    if model.netbirdSignIn.state?.askBrowser == browser { model.netbirdSignIn.letBrowserOut() }
                }
            }
        } message: { question in Text(question.message) }
    }

    private func cancel() { model.cancelNetbirdSignIn(); onClose() }

    private func acceptLink() {
        let page = checkedPage
        guard model.netbirdSignIn.state?.page == page, page != nil else { return }
        question = nil
        alertTask?.cancel()
        alertTask = Task { @MainActor in
            await Task.yield()
            guard !Task.isCancelled, let state = model.netbirdSignIn.state, state.page == page else { return }
            if let browser = state.askBrowser {
                offeredBrowser = browser
                question = .direct(browser)
            } else if !state.opened {
                model.netbirdSignIn.openPage()
            }
        }
    }

    private func see(_ state: NetbirdSignIn.State?) {
        if let error = state?.error {
            AccessibilityNotification.Announcement(error).post()
            if error == NbTexts.invalidLinkMessage { question = .invalid }
        }
        if let page = state?.page, page != checkedPage {
            checkedPage = page
            // Asked and opened before this sheet was closed and shown again.
            if state?.opened == true { return }
            switch NbTexts.checkLink(page.absoluteString, server: model.setup.home.nbManagementUrl) {
            case .refuse: question = .invalid; return
            case .ask(let host): question = .trust(host); return
            case .open:
                if state?.opened != true, state?.askBrowser == nil { model.netbirdSignIn.openPage() }
            }
        } else if state?.page == nil { checkedPage = nil }
        if let browser = state?.askBrowser, offeredBrowser != browser, question == nil {
            offeredBrowser = browser
            question = .direct(browser)
        } else if state?.askBrowser == nil { offeredBrowser = nil }
    }
}

private struct NetbirdKeySheet: View {
    @State private var opened: NbTexts.EditContext
    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focused: Bool
    @State private var key = ""
    @State private var error: String?
    @State private var submitted = false

    init(opened: NbTexts.EditContext) { _opened = State(initialValue: opened) }

    var body: some View {
        let words = NbTexts.keySheet(model.setup, on: model.vpn.state.phase == .on)
        CapturedSettingsEditor(title: NbTexts.keyTitle, action: words.action, disabled: submitted || NbTexts.setupKey(key) == nil,
                               cancel: { dismiss() }, save: {
            guard !submitted else { return }
            error = model.saveNetbirdKey(key, opened: opened)
            if error == nil { submitted = true; key = ""; dismiss() }
        }) {
            Section {
                Text(words.intro).fixedSize(horizontal: false, vertical: true)
                SecureField(NbTexts.keyLabel, text: $key, prompt: Text(NbTexts.keyPrompt)).focused($focused)
                if let error { ErrorLine(text: error).fixedSize(horizontal: false, vertical: true) }
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    Text(words.detail)
                    Text(NbTexts.keyFooter)
                }.fixedSize(horizontal: false, vertical: true)
            }
        }
        .onAppear { focused = true }
        .onDisappear { key = "" }
        .onChange(of: error) { _, error in if let error { AccessibilityNotification.Announcement(error).post() } }
    }
}

private struct NetbirdServerSheet: View {
    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    @State private var own: Bool
    @State private var address: String
    @State private var opened: NbTexts.EditContext
    @State private var error: String?

    init(home: Home) {
        let own = NbTexts.serverChanges(home.nbManagementUrl, nil)
        _own = State(initialValue: own)
        _address = State(initialValue: own ? home.nbManagementUrl ?? "" : "")
        _opened = State(initialValue: NbTexts.EditContext(home))
    }

    var body: some View {
        let server = own ? NbSignIn.server(address) : nil
        let valid = !own || server != nil
        let change = NbTexts.ServerChange(next: server, setup: model.setup)
        let problem = error ?? (valid ? change.refusal : address.isEmpty ? nil : NbTexts.invalidServer)
        CapturedSettingsEditor(title: NbTexts.server, action: NbTexts.save, disabled: !valid || change.refusal != nil,
                               cancel: { dismiss() }, save: {
            guard valid else { return }
            error = model.changeNetbirdServer(server, opened: opened)
            if error == nil { dismiss() }
        }) {
            Section {
                Text(NbTexts.serverIntro)
                Picker(NbTexts.server, selection: $own) {
                    option(NbTexts.title, NbTexts.official).tag(false)
                    option(NbTexts.ownServer, NbTexts.ownServerCaption).tag(true)
                }.pickerStyle(.radioGroup).labelsHidden()
                if own {
                    TextField(NbTexts.serverAddress, text: $address, prompt: Text(NbTexts.serverPrompt))
                        .disableAutocorrection(true)
                    if valid || address.isEmpty { Text(NbTexts.serverHint).font(.caption).foregroundStyle(Ink.dim) }
                }
                if let problem { ErrorLine(text: problem).fixedSize(horizontal: false, vertical: true) }
                if valid && change.forgetsKey { Text(NbTexts.forgetKey).foregroundStyle(Ink.warningText).fixedSize(horizontal: false, vertical: true) }
                if valid && change.dropsRoutes { Text(NbTexts.dropRoutes).foregroundStyle(Ink.warningText).fixedSize(horizontal: false, vertical: true) }
            }
        }
        .onChange(of: problem) { _, problem in if let problem { AccessibilityNotification.Announcement(problem).post() } }
        .onChange(of: own) { _, _ in error = nil }
        .onChange(of: address) { _, _ in error = nil }
    }

    private func option(_ title: String, _ caption: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
            Text(caption).font(.caption).foregroundStyle(Ink.dim)
        }
    }
}

private struct NetbirdNameSheet: View {
    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    @State private var opened: NbTexts.EditContext
    @State private var saved: String?
    @State private var name: String
    @State private var error: String?

    init(home: Home) {
        _opened = State(initialValue: NbTexts.EditContext(home))
        _saved = State(initialValue: home.nbHost)
        _name = State(initialValue: home.nbHost ?? "")
    }

    var body: some View {
        let valid = NbTexts.deviceName(name)
        let invalid = valid == nil && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        SheetFrame(title: NbTexts.macName, width: 460) {
            DeviceNameField(label: NbTexts.nameLabel, placeholder: NbTexts.namePrompt, typed: $name,
                            hint: invalid ? NbTexts.nameHint : NbTexts.nameNote, invalid: invalid, error: error)
        } actions: {
            if saved != nil { Button(NbTexts.nameReset) { save(nil) }.contentButton() }
            Button(NbTexts.cancel, role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            Button(NbTexts.save) { if let valid { save(valid) } }
                .contentButton(prominent: true).keyboardShortcut(.defaultAction).disabled(!NbTexts.canSaveDeviceName(name, original: saved))
        }
        .onChange(of: error ?? (invalid ? NbTexts.nameHint : nil)) { _, message in
            if let message { AccessibilityNotification.Announcement(message).post() }
        }
    }

    private func save(_ name: String?) {
        var applied = false
        if model.canChangeAccount {
            model.setHome { home in
                guard !model.store.setupStandIn, opened.matches(home), home.nbHost == saved, NbTexts.canEdit(home) else { return }
                home.nbHost = name
                applied = true
            }
        }
        if applied { dismiss() } else { error = NbTexts.editorExpired }
    }
}
