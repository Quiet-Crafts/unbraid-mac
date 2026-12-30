import SwiftUI

/// Both sign-in surfaces apply the same control-server trust check and confirmation.
struct TailscaleSignIn: View {
    let url: String
    var title = "Open Sign-In Page"
    private let model = AppModel.shared
    @State private var ask: TailscaleBrowserRequest?

    var body: some View {
        Button(title) {
            guard model.vpn.browserOpenContext(for: url) != nil else { return }
            if model.setup.home.tsAuthKey != nil {
                model.startTailscaleSignIn(.browser)
                return
            }
            ask = TailscaleBrowserRequest.openOrAsk(url, model: model)
        }
        .disabled(model.vpn.browserOpenContext(for: url) == nil ||
                  (model.setup.home.tsAuthKey == nil && !TailscaleBrowserRequest.canOpen(model)))
        .confirmTailscaleBrowser($ask, model: model)
    }
}

struct TailscaleBrowserRequest {
    let link: TsLogin.Result
    let context: TsLogin.BrowserOpen
    let raw: String
    let attempt: UUID?
    /// The browser the link would open in, when it can't load it: its route is the exit that waits for this sign-in.
    var cutOff: SignInBrowser? = nil

    static func canOpen(_ model: AppModel) -> Bool {
        TsLogin.canOpenBrowserLink(saved: model.setup.home, running: model.vpn.running?.home)
    }

    static func openOrAsk(_ raw: String, model: AppModel, attempt: UUID? = nil) -> Self? {
        guard let context = model.vpn.browserOpenContext(for: raw) else {
            if let attempt { model.cancelTailscaleBrowserSetup(attempt) }
            return nil
        }
        let link = TsLogin.check(raw, controlUrl: model.setup.home.tsControlUrl)
        var request = Self(link: link, context: context, raw: raw, attempt: attempt)
        if link.verdict != .refuse, let browser = SignInBrowser.current(), model.vpn.cutsOff(browser.rule) {
            model.holdTailscaleBrowserSetup(attempt)
            request.cutOff = browser
            return request
        }
        switch link.verdict {
        case .open: request.open(model)
        case .ask: return request
        case .refuse:
            model.notice = "The sign-in link from the control server wasn't opened: it isn't a web address."
            request.cancel(model)
        }
        return nil
    }

    func open(_ model: AppModel) {
        guard attempt.map({ model.browserSetupIsCurrent($0, claimed: true) }) ?? true,
              Self.canOpen(model),
              let target = TsLogin.browserTarget(link, raw: raw, openedFor: context, current: model.vpn.browserOpenContext(for: raw),
                                                control: model.setup.home.tsControlUrl), NSWorkspace.shared.open(target) else {
            cancel(model)
            return
        }
        if let attempt { model.finishTailscaleBrowserSetup(attempt) }
        model.vpn.openedTailscaleBrowser(context, url: raw)
    }

    /// Its person said yes: once the browser is out, the new link is opened as any other. Returns what it still asks.
    func letOut(_ browser: SignInBrowser, _ model: AppModel) async -> Self? {
        // Another browser was chosen while the question stood: asked again, about that one.
        if SignInBrowser.current()?.rule.app != browser.rule.app { return Self.openOrAsk(raw, model: model, attempt: attempt) }
        guard let url = await model.vpn.letOut(browser.name, browser.rule) else {
            // Signed in meanwhile some other way: no page is needed.
            if TailscaleStatus(model.vpn.state.tsState) == .connected { return nil }
            model.notice = "The sign-in page didn't open. \(browser.name) is back on its route. Try again."
            cancel(model)
            return nil
        }
        // While an account is added, Settings opens each new link itself.
        return model.addingAccount ? nil : Self.openOrAsk(url, model: model, attempt: attempt)
    }

    func cancel(_ model: AppModel, failed: Bool = true) {
        model.vpn.putBrowserBack()
        if let attempt { model.cancelTailscaleBrowserSetup(attempt) }
        else if model.addingAccount, model.vpn.browserOpenContext(for: raw) == context { model.cancelAccountAddition(failed: failed) }
    }
}

/// The browser macOS opens web pages in.
struct SignInBrowser {
    let name: String
    let rule: Compiler.Browser

    @MainActor static func current() -> Self? {
        guard let page = URL(string: "https://login.tailscale.com"), let app = NSWorkspace.shared.urlForApplication(toOpen: page),
              let id = Bundle(url: app)?.bundleIdentifier else { return nil }
        let patterns = AppCatalog.shared.patterns(for: [id])[id] ?? AppPaths.bundle([app.path])
        guard !patterns.isEmpty else { return nil }
        let name = AppCatalog.shared.apps.first { $0.id == id }?.name ?? app.deletingPathExtension().lastPathComponent
        return .init(name: name, rule: .init(app: id, patterns: patterns))
    }
}

extension View {
    func confirmTailscaleBrowser(_ ask: Binding<TailscaleBrowserRequest?>, model: AppModel) -> some View {
        alert(ask.wrappedValue?.cutOff.map { "Let \($0.name) connect directly?" } ?? "Open sign-in link?",
              isPresented: Binding(get: { ask.wrappedValue != nil }, set: { if !$0 { ask.wrappedValue = nil } }),
              presenting: ask.wrappedValue) { request in
            if let browser = request.cutOff {
                Button("Cancel", role: .cancel) { request.cancel(model, failed: false) }.keyboardShortcut(.defaultAction)
                Button("Allow") { Task { ask.wrappedValue = await request.letOut(browser, model) } }
            } else {
                Button("Open") { request.open(model) }
                Button("Cancel", role: .cancel) { request.cancel(model, failed: false) }
            }
        } message: { request in
            if let browser = request.cutOff {
                Text("""
                    \(browser.name) goes through your Tailscale exit, which doesn't work until you sign in, so it can't open the sign-in page.

                    All of \(browser.name), open tabs too, uses your regular connection until you are signed in, for \(LetOut.limit / 60) minutes at most. \
                    Websites see your own IP address meanwhile.
                    """)
            } else {
                Text("Tailscale's control server sent a link to \(request.link.host ?? "another site"). Open it only if you trust that server.")
            }
        }
    }
}

struct TailscaleWaitChoices: View {
    let offer: TsLogin.KeyWait.Offer
    let inSettings: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(TsLogin.KeyWait.slow).fixedSize(horizontal: false, vertical: true)
            if inSettings {
                Text("You can use another key below.").foregroundStyle(.secondary)
                keepWaiting
            } else {
                ViewThatFits(in: .horizontal) {
                    HStack { keepWaiting; settings("Use another key in Tailscale Settings") }
                    VStack(alignment: .leading, spacing: 6) {
                        Text("You can use another key in Tailscale Settings.").foregroundStyle(.secondary)
                        keepWaiting
                        settings("Open Tailscale Settings")
                    }
                }
            }
        }
        .font(.caption)
    }

    private var keepWaiting: some View {
        Button("Keep waiting") { AppModel.shared.vpn.keepWaitingForTailscaleKey(offer) }.contentButton()
    }

    private func settings(_ title: String) -> some View {
        Button(title) { Presentation.shared.showSlowKeySettings(offer) }.contentButton()
    }
}
