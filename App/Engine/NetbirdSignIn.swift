import AppKit
import Foundation
import Observation

/// Owned by the app so closing a sheet cannot interrupt the browser sign-in.
@MainActor @Observable final class NetbirdSignIn {
    static let shared = NetbirdSignIn()

    struct State: Equatable {
        var page: URL?
        var code = ""
        var opened = false
        /// The browser's name while the page waits for the person's word on letting it connect directly (`letBrowserOut`).
        var askBrowser: String?
        /// The browser connects directly until this sign-in ends.
        var browserOut = false
        var error: String?
    }

    nonisolated private struct Attempt: Sendable {
        let id = UUID()
        let began: Home
        let server: String
        let key: String
    }

    private(set) var state: State?
    private(set) var signingOut = false
    @ObservationIgnored private var attempt: Attempt?
    @ObservationIgnored private var stream: EngineLink.Stream?
    @ObservationIgnored private var deadline: Task<Void, Never>?
    /// The extension's hold on the hosts let out: closed without a word, it takes them back itself (`LetOut`).
    @ObservationIgnored private var wayOut: EngineLink.Held?
    @ObservationIgnored private var opening: Task<Void, Never>?
    @ObservationIgnored private var askedBrowser: Compiler.Browser?
    @ObservationIgnored private(set) var browserRule: Compiler.Browser?
    @ObservationIgnored private let store = Store.shared
    @ObservationIgnored private lazy var changes = ChangeObserver(read: { [weak self] in
        _ = self?.store.setup
    }, reconcile: { [weak self] in self?.accountChanged() })

    func start(allowed: Bool) {
        guard attempt == nil else { return }
        if let error = NbSignIn.startRefusal(allowed: allowed, signingOut: signingOut, wipePending: store.extensionWipePending) {
            state = State(error: error)
            return
        }
        store.reloadHeld()
        guard !store.setupStandIn else { state = State(error: NbSignIn.unavailable); return }
        let home = store.setup.home, url = home.nbManagementUrl ?? NbSignIn.cloud
        guard let server = NbSignIn.server(url) else { state = State(error: NbSignIn.refusedServer(url)); return }
        let run = Attempt(began: home, server: server, key: home.nbPrivateKey ?? WgKeys.generate().privateKey)
        attempt = run
        state = State()
        changes.start()
        let id = run.id, hostname = home.nbHost ?? "unbraid"
        let events = Events { [weak self] event in Task { @MainActor in self?.receive(event, from: run) } }
        stream = EngineLink.subscribe(events, lost: { [weak self] in
            Task { @MainActor in self?.failed(NbSignIn.unavailable, from: id) }
        }) { proxy, reply in
            if proxy.startNetbirdSignIn?(server, privateKey: run.key, hostname: hostname, reply: reply) == nil { reply(false) }
        }
        deadline = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(600)) } catch { return }
            self?.failed(NbSignIn.said(.expired), from: id)
        }
    }

    func cancel() { complete(nil, cancel: true) }

    /// The person's yes to `State.askBrowser`.
    func letBrowserOut() {
        guard state?.askBrowser != nil, let page = state?.page, let askedBrowser else { return }
        if let browser = Self.browser(for: page), Connection.shared.netbirdCutsOff(browser.rule) {
            guard browser.rule == askedBrowser else {
                self.askedBrowser = browser.rule
                state?.askBrowser = browser.name
                return
            }
            browserRule = browser.rule
        }
        self.askedBrowser = nil
        state?.askBrowser = nil
        openPage()
    }

    private static func browser(for page: URL) -> (name: String, rule: Compiler.Browser)? {
        guard let app = NSWorkspace.shared.urlForApplication(toOpen: page), let id = Bundle(url: app)?.bundleIdentifier else { return nil }
        let catalog = AppCatalog.shared
        let patterns = catalog.patterns(for: [id])[id] ?? AppPaths.bundle([app.path])
        guard !patterns.isEmpty else { return nil }
        let name = catalog.apps.first { $0.id == id }?.name ?? app.deletingPathExtension().lastPathComponent
        return (name, .init(app: id, patterns: patterns))
    }

    private func accountChanged() {
        guard let attempt, store.setupStandIn || !NbSignIn.same(attempt.began, store.setup.home) else { return }
        cancel()
    }

    /// Asked by the sign-in sheet only, after it checked the address; also reopens the page. The compiler uses the host for the sign-in exception.
    func openPage() {
        guard let run = attempt, state?.askBrowser == nil, let url = state?.page, let host = url.host?.lowercased() else { return }
        guard !store.setupStandIn, NbSignIn.same(run.began, store.setup.home) else { return cancel() }
        opening?.cancel()
        opening = Task { [weak self] in
            guard let self else { return }
            let vpn = Connection.shared, limit = ContinuousClock.now + .seconds(15)
            @MainActor func current() -> Bool { !Task.isCancelled && attempt?.id == run.id && !store.setupStandIn && NbSignIn.same(run.began, store.setup.home) }
            while current(), ContinuousClock.now < limit {
                let browser = Self.browser(for: url)
                let cutOff = browser.map { vpn.netbirdCutsOff($0.rule) } == true
                if let browser, cutOff, browserRule != browser.rule {
                    askedBrowser = browser.rule
                    state?.askBrowser = browser.name
                    return
                }
                let app = cutOff ? browserRule?.app : nil
                let ready = NbSignIn.pageReady(phase: vpn.state.phase, running: vpn.running, host: host)
                    && (cutOff ? vpn.netbirdLetsOut(browserRule) : vpn.running?.home.nbSignInApp == nil)
                if ready {
                    guard NSWorkspace.shared.open(url) else { break }
                    state?.browserOut = app != nil
                    state?.opened = true
                    return
                }
                // Obtain the same extension hold used for Tailscale before installing either exception.
                if NbSignIn.cutOff(phase: vpn.state.phase, running: vpn.running),
                   store.setup.home.nbSignInHost != host || store.setup.home.nbSignInApp != app {
                    guard await holdWayOut(), current() else { break }
                    store.update { $0.home = NbSignIn.wayOut(run.began, $0.home, host: host, app: app) }
                }
                do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
            }
            if current() { failed(NbSignIn.said(.other), from: run.id) }
        }
    }

    private func holdWayOut() async -> Bool {
        if wayOut != nil { return true }
        let link = EngineLink.Held(), id = attempt?.id
        guard await link.ask({ $0.letOut(reply: $1) }) == true, let id, attempt?.id == id, wayOut == nil else { link.close(); return wayOut != nil }
        wayOut = link
        return true
    }

    /// The app's own rules go first; what takes longer is left to the extension.
    private func endWayOut() {
        guard let link = wayOut else { return }
        wayOut = nil
        Task {
            let vpn = Connection.shared
            let late = Task {
                if (try? await Task.sleep(for: .seconds(20))) != nil { link.close() }
            }
            defer { late.cancel(); link.close() }
            for _ in 0..<20 {
                guard vpn.state.phase == .on, vpn.running?.home.nbSignInHost != nil || vpn.running?.home.nbSignInApp != nil else { break }
                await vpn.withdrawNetbirdWayOut()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private func receive(_ event: NetbirdSignInWire, from run: Attempt) {
        let id = run.id
        guard attempt?.id == id else {
            if event == .finished(true), run.began.nbPrivateKey == nil, store.setup.home.nbPrivateKey != run.key {
                Task { _ = await Self.tellServer(run.server, key: run.key) }
            }
            return
        }
        switch event {
        case .page(let url, let code):
            guard let page = NbSignIn.page(url) else { return failed(NbTexts.invalidLinkMessage, from: id) }
            guard !store.setupStandIn, NbSignIn.same(run.began, store.setup.home) else { return cancel() }
            // The sheet opens it, once the person trusts its address (`NbTexts.checkLink`).
            state = State(page: page, code: code)
        case .finished(false):
            failed(NbSignIn.said(.other), from: id)
        case .failed(let reason):
            failed(NbSignIn.said(reason), from: id)
        case .finished(true):
            let at = Int64(Date().timeIntervalSince1970)
            var kept = false
            if !store.setupStandIn {
                store.update { s in
                    kept = NbSignIn.same(run.began, s.home)
                    if kept { s = NbSignIn.preparingFirstSetup(s, noProviders: !store.isHeld && store.accounts.isEmpty) }
                    s.home = NbSignIn.signedIn(run.began, s.home, key: run.key, at: at)
                }
            }
            complete(nil)
            if !kept, run.began.nbPrivateKey == nil {
                Task { _ = await Self.tellServer(run.server, key: run.key) }
            }
        }
    }

    private func failed(_ error: String, from id: UUID) {
        guard attempt?.id == id else { return }
        complete(State(error: error), cancel: true)
    }

    private func complete(_ next: State?, cancel: Bool = false) {
        let began = attempt?.began
        attempt = nil
        if began != nil { changes.stop() }
        opening?.cancel(); opening = nil
        askedBrowser = nil; browserRule = nil
        if cancel { stream?.tell { _ = $0.cancelNetbirdSignIn?(reply: {}) } }
        stream?.close(); stream = nil
        deadline?.cancel(); deadline = nil
        state = next
        if began != nil, !store.setupStandIn, store.setup.home.nbSignInHost != nil || store.setup.home.nbSignInApp != nil {
            store.update { $0.home = NbSignIn.wayOut(began, $0.home, host: nil) }
        }
        endWayOut()
    }

    func signOut() async -> String? {
        guard !signingOut else { return nil }
        store.reloadHeld()
        guard !store.setupStandIn else { return NbSignIn.unavailable }
        if let refusal = NbSignIn.signOutRefusal(store.setup) { return refusal }
        signingOut = true
        Connection.shared.refreshNetbirdWatch()
        defer { signingOut = false; Connection.shared.refreshNetbirdWatch() }
        cancel()
        let was = store.setup.home
        let result = await Self.removeDevice(was)
        store.reloadHeld()
        guard !store.setupStandIn else { return NbSignIn.unavailable }
        var warning: String?
        store.update { warning = NbSignIn.finishSignOut(&$0, was: was, result: result) }
        return warning
    }

    nonisolated static func removeDevice(_ home: Home) async -> Bool? {
        guard let url = home.nbManagementUrl, let key = home.nbPrivateKey else { return true }
        guard let server = NbSignIn.server(url), NetbirdRequest.validKey(key) else { return false }
        return await tellServer(server, key: key)
    }

    private nonisolated static func tellServer(_ server: String, key: String) async -> Bool? {
        let result: Bool?? = await EngineLink.call(timeout: 10) { proxy, reply in
            if proxy.netbirdSignOut?(server, privateKey: key, reply: { reply($0) }) == nil { reply(nil) }
        }
        return result ?? nil
    }

    nonisolated private final class Events: NSObject, EngineEventsProtocol, @unchecked Sendable {
        let receive: @Sendable (NetbirdSignInWire) -> Void
        init(_ receive: @escaping @Sendable (NetbirdSignInWire) -> Void) { self.receive = receive }
        func connectionEvents(_ data: Data) {}
        func status() {}
        func logs(_ lines: [String]) {}
        func tailscale(_ data: Data) {}
        func lost() {}
        func netbirdSignIn(_ data: Data) {
            if let event = try? JSONDecoder().decode(NetbirdSignInWire.self, from: data) { receive(event) }
        }
    }
}
