import SwiftUI

/// Both sign-in surfaces apply the same control-server trust check and confirmation.
struct TailscaleSignIn: View {
    let url: String
    private let model = AppModel.shared
    @State private var ask: TailscaleBrowserRequest?

    var body: some View {
        Button("Open Sign-In Page") {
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

    static func canOpen(_ model: AppModel) -> Bool {
        TsLogin.canOpenBrowserLink(saved: model.setup.home, running: model.vpn.running?.home)
    }

    static func openOrAsk(_ raw: String, model: AppModel, attempt: UUID? = nil) -> Self? {
        guard let context = model.vpn.browserOpenContext(for: raw) else {
            if let attempt { model.cancelTailscaleBrowserSetup(attempt) }
            return nil
        }
        let link = TsLogin.check(raw, controlUrl: model.setup.home.tsControlUrl)
        let request = Self(link: link, context: context, raw: raw, attempt: attempt)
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

    func cancel(_ model: AppModel) {
        if let attempt { model.cancelTailscaleBrowserSetup(attempt) }
    }
}

extension View {
    func confirmTailscaleBrowser(_ ask: Binding<TailscaleBrowserRequest?>, model: AppModel) -> some View {
        alert("Open sign-in link?", isPresented: Binding(get: { ask.wrappedValue != nil }, set: { if !$0 { ask.wrappedValue = nil } }),
              presenting: ask.wrappedValue) { request in
            Button("Open") { request.open(model) }
            Button("Cancel", role: .cancel) { request.cancel(model) }
        } message: { request in
            Text("Tailscale's control server sent a link to \(request.link.host ?? "another site"). Open it only if you trust that server.")
        }
    }
}

struct TailscaleWaitChoices: View {
    let offer: TsLogin.KeyWait.Offer
    let inSettings: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Tailscale sign-in is taking longer than usual.")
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
