import Foundation

/// Tailscale sign-in links come from the control server, so a malicious or compromised one could send any URL: a custom
/// scheme into another app, or a phishing page. Only an HTTPS link to the control server itself (or to Tailscale's own
/// servers when none is set) opens straight away; another web address is shown first; anything else never opens.
nonisolated enum TsLogin {
    enum Verdict: Sendable { case open, ask, refuse }
    enum Method: String, Codable, Sendable {
        case browser, key

        var caption: String {
            switch self {
            case .browser: "With your browser"
            case .key: "With an auth key"
            }
        }
    }

    /// One pending-key issuance in this app process, copied into a fresh compiler input and never encoded.
    struct PendingKeyProof: Equatable, Sendable {
        private let generation = UUID()
        private let key: String
        private let controller: Data?
        private let account: String?

        init?(_ home: Home) {
            guard home.tsEnrolled == nil, let key = home.tsAuthKey, !key.isEmpty else { return nil }
            self.key = Running.fingerprint(key)
            account = home.tsAccount
            self.controller = home.tsControlUrl.map { Data($0.utf8) }
        }

        func matches(_ home: Home) -> Bool {
            account == home.tsAccount && home.tsEnrolled == nil && home.tsAuthKey.map(Running.fingerprint) == key &&
                home.tsControlUrl.map { Data($0.utf8) } == controller
        }
    }

    /// A presentation-only record of a key admitted by a confirmed live apply.
    struct KeyWait {
        static let slow = "Sign-in hasn't finished. The key may have expired or been used already. If it is new, check your connection and the server address."
        struct Owner: Equatable {
            let identity: Int
            let controller: Data?
            var keyFingerprint: String? = nil

            func matches(_ home: Home) -> Bool {
                guard let keyFingerprint, let key = home.tsAuthKey, home.tsEnrolled == nil else { return false }
                return keyFingerprint == Running.fingerprint(key) && controller == home.tsControlUrl.map { Data($0.utf8) }
            }
        }

        struct Submission: Equatable {
            let id = UUID()
            let owner: Owner
        }

        struct Session: Equatable {
            let owner: Owner
            let operation: Int
            let engine: String
            let watch: Int
        }

        struct Handoff: Equatable {
            fileprivate let id = UUID()
            fileprivate let predecessor: Session
            fileprivate let transaction: UUID
        }

        /// One request produced by a browser URL changing the routing of an admitted key attempt.
        struct RoutingReload<Revision: Equatable> {
            let event = UUID()
            let session: Session
            let issuance: UUID
            let previous: Revision
            let target: Revision
            private(set) var flight: UUID?
            private var installing = false
            private var finished = false

            init(session: Session, issuance: UUID, previous: Revision, target: Revision) {
                self.session = session; self.issuance = issuance; self.previous = previous; self.target = target
            }

            /// Only the current reload flight can claim; a racing reconciliation may prepare the same event.
            mutating func prepare(_ flight: UUID, in session: Session?, issuance: UUID?, previous: Revision, target: Revision) {
                guard !installing, !finished, session == self.session, issuance == self.issuance,
                      previous == self.previous, target == self.target else { return }
                self.flight = flight
            }

            mutating func claim(_ flight: UUID, in session: Session?, issuance: UUID?) -> UUID? {
                guard !installing, !finished, self.flight == flight, session == self.session, issuance == self.issuance else { return nil }
                installing = true
                return event
            }

            mutating func confirm(_ flight: UUID, event: UUID, owner: Owner?, operation: Int, issuance: UUID?, revision: Revision) -> Bool {
                guard installing, !finished, self.flight == flight, self.event == event else { return false }
                finished = true
                return owner == session.owner && operation == session.operation && issuance == self.issuance && revision == target
            }
        }

        struct Offer: Equatable, Identifiable {
            let id: UUID
            let submission: UUID
        }

        private struct Window {
            let id = UUID()
            let deadline: ContinuousClock.Instant
        }

        private var pending: Submission?
        private var submission: Submission?
        private var session: Session?
        private var handoff: Handoff?
        private var window: Window?
        private var dismissed = false

        /// A local app action selected a concrete candidate. It will still need a confirmed, effective apply.
        mutating func select(owner: Owner) -> Submission {
            clear()
            let requested = Submission(owner: owner)
            pending = requested
            return requested
        }

        func selected(_ submitted: Submission) -> Bool { pending == submitted }

        static func observesSavedReconnect(identity: Int?, current: Int, erased: Bool) -> Bool {
            erased && identity == current
        }

        mutating func abandon(_ submitted: Submission) {
            if pending == submitted { pending = nil }
        }

        /// The caller has just confirmed this exact submission in the engine, associated with this watch.
        mutating func admit(_ submitted: Submission, in confirmed: Session) {
            guard pending == submitted, submitted.owner == confirmed.owner, !confirmed.engine.isEmpty else { return }
            pending = nil
            submission = submitted
            session = confirmed
        }

        /// A known app-owned reconfiguration or watch restart. Previous timestamps and actions expire here.
        mutating func suspend(in confirmed: Session, transaction: UUID) -> Handoff? {
            guard session == confirmed else { return nil }
            let next = Handoff(predecessor: confirmed, transaction: transaction)
            handoff = next
            session = nil
            window = nil
            return next
        }

        /// Resume only when the caller can prove what took over. An old callback cannot clear a successor.
        mutating func resume(_ ticket: Handoff, transaction: UUID, in confirmed: Session) {
            guard handoff == ticket, ticket.transaction == transaction else { return }
            handoff = nil
            guard confirmed.owner == ticket.predecessor.owner, confirmed.operation == ticket.predecessor.operation,
                  confirmed.watch != ticket.predecessor.watch, !confirmed.engine.isEmpty else { clear(); return }
            session = confirmed
        }

        /// An old callback has no effect, even when it reports success or approval.
        mutating func observe(_ status: TailscaleStatus?, in confirmed: Session, at now: ContinuousClock.Instant) -> ContinuousClock.Instant? {
            guard confirmed == session else { return nil }
            switch status {
            case .connected, .stopped:
                clear()
            case .signInNeeded:
                guard window == nil, !dismissed else { return nil }
                let deadline = now + .seconds(20)
                window = Window(deadline: deadline)
                return deadline
            default:
                window = nil
            }
            return nil
        }

        func offer(in confirmed: Session, at now: ContinuousClock.Instant) -> Offer? {
            guard confirmed == session, let submission, let window, !dismissed, window.deadline <= now else { return nil }
            return Offer(id: window.id, submission: submission.id)
        }

        mutating func keepWaiting(_ shown: Offer, in confirmed: Session, at now: ContinuousClock.Instant) {
            guard offer(in: confirmed, at: now) == shown else { return }
            dismissed = true
            window = nil
        }

        /// Called at the exact explicit browser action, since a reported URL alone has no authority.
        mutating func chooseBrowser(in confirmed: Session) {
            if session == confirmed || handoff?.predecessor == confirmed { clear() }
        }

        func tracks(_ confirmed: Session) -> Bool { session == confirmed }
        var issuance: UUID? { submission?.id }

        mutating func cancelHandoff(transaction: UUID) {
            if handoff?.transaction == transaction { closeObservation() }
        }

        mutating func closeObservation() {
            submission = nil; session = nil; handoff = nil; window = nil; dismissed = false
        }

        mutating func clear() { self = KeyWait() }
    }

    /// The credential context shown before a user independently opens the key editor.
    struct KeyEditorContext: Equatable {
        let server: String?
        let identity: Int
        let operation: Int
    }

    /// Dormant. Keep one editor per owner, call it within the owner's isolation, and pass the live context at each fence.
    /// Invalidate when an identity operation starts, so returning to the same server and name cannot revive an earlier edit.
    final class DeviceNameEditor {
        struct Token: Equatable {
            fileprivate let id = UUID()
            fileprivate let owner: KeyEditorContext

            fileprivate func matches(_ current: KeyEditorContext?) -> Bool {
                guard let current else { return false }
                return owner.identity == current.identity && owner.operation == current.operation &&
                    TsLogin.sameServer(owner.server, current.server)
            }
        }

        enum Change { case rename(String), reset }

        struct Save: Equatable {
            fileprivate let token: Token
            fileprivate let previous: String
            let hostname: String

            fileprivate init(token: Token, previous: String, hostname: String) {
                self.token = token; self.previous = previous; self.hostname = hostname
            }
        }

        private enum State {
            case offered(Token), opened(Token, String), saving(Save)
        }

        private var state: State?

        func offer(for owner: KeyEditorContext) -> Token {
            let token = Token(owner: owner)
            state = .offered(token)
            return token
        }

        func open(_ token: Token, current: KeyEditorContext?, hostname: String) -> Bool {
            guard case .offered(token) = state else { return false }
            state = nil
            guard token.matches(current) else { return false }
            state = .opened(token, hostname)
            return true
        }

        func beginSave(_ token: Token, change: Change, current: KeyEditorContext?, hostname: String) -> Save? {
            guard case .opened(token, let previous) = state else { return nil }
            state = nil
            guard token.matches(current), previous == hostname else { return nil }
            let proposed: String? = switch change {
            case .rename(let raw): TsLogin.deviceName(raw)
            case .reset: "unbraid"
            }
            guard let proposed, proposed != previous else { return nil }
            let save = Save(token: token, previous: previous, hostname: proposed)
            state = .saving(save)
            return save
        }

        /// The caller must establish compatibility and obtain confirmation separately. The local write is synchronous.
        func completeSave(_ save: Save, confirmed: Bool, current: KeyEditorContext?, hostname: String,
                          write: (String?) -> Void) -> Bool {
            guard case .saving(save) = state else { return false }
            state = nil
            guard confirmed, save.token.matches(current), save.previous == hostname else { return false }
            write(save.hostname == "unbraid" ? nil : save.hostname)
            return true
        }

        func invalidate() { state = nil }
    }

    /// One actual offer from the current status watch; identical link text can be offered again later.
    struct BrowserOpen: Equatable {
        let challenge: UUID
        let identity: Int
        let operation: Int
        let watch: Int
    }

    static func canShowKeySettings(_ offer: KeyWait.Offer, current: KeyWait.Offer?, canNavigate: Bool) -> Bool {
        canNavigate && current == offer
    }

    static func browserTarget(_ accepted: Result, raw: String, openedFor context: BrowserOpen,
                              current: BrowserOpen?, control: String?) -> URL? {
        guard current == context, accepted.verdict != .refuse, check(raw, controlUrl: control) == accepted else { return nil }
        return accepted.url.flatMap(URL.init(string:))
    }

    enum SignInChoice {
        case keepSavedKey, browser
    }

    static func prepareSignIn(_ choice: SignInChoice, in setup: inout Setup) {
        if !setup.tailscale { setup.home.tailscale = true }
        if choice == .browser { setup.home.tsAuthKey = nil }
    }

    /// Once the key is forgotten, wait for the engine to offer a link without it.
    static func canOpenBrowserLink(saved: Home, running: Home?) -> Bool {
        saved.tsAccount == running?.tsAccount && saved.tsAuthKey == nil && (running?.tsAuthKey == nil || running?.tsEnrolled != nil)
    }

    enum BrowserAction: Equatable {
        case turnOn, resume, enable, wait, open, invalidLink
    }

    /// `url` is the cleaned link to launch (lowercase scheme, no surrounding space); nil when refused.
    struct Result: Equatable, Sendable {
        var verdict: Verdict
        var url: String?
        var host: String?
    }

    private static let tailscaleControl: Set = ["controlplane.tailscale.com", "login.tailscale.com"]

    static func signInRequired(_ status: TailscaleStatus?, hasLoginURL: Bool) -> Bool {
        status == .signInNeeded || hasLoginURL
    }

    static func browserAction(phase: Snapshot.Phase, enabled: Bool, status: TailscaleStatus?, link: Result?, enrolled: Bool = false,
                              signInNeededAtPause: Bool = false) -> BrowserAction? {
        switch phase {
        case .off: return .turnOn
        case .paused: return enrolled && !signInNeededAtPause ? nil : .resume
        case .connecting: return .wait
        case .on:
            guard enabled else { return .enable }
            guard status != .connected, status != .awaitingApproval else { return nil }
            guard let link else { return .wait }
            return link.verdict == .refuse ? .invalidLink : .open
        }
    }

    static func serverLabel(_ home: Home) -> String {
        guard let raw = home.tsControlUrl else { return "Tailscale (default)" }
        guard let address = controlUrl(raw), let parts = URLComponents(string: address),
              let host = parts.encodedHost else { return "Invalid server address" }
        return parts.port.map { "\(host):\($0)" } ?? host
    }

    static func approvalText(_ home: Home) -> String {
        Compiler.officialTs(home) ? "Waiting for approval in the Tailscale admin console"
            : "Waiting for your administrator to approve this Mac"
    }

    /// A restored node can predate method tracking. For a new node, a browser challenge takes precedence
    /// over a key still on file (for example, when the key was rejected and the user's browser completed sign-in).
    static func enrolmentMethod(restored: Bool, browserOffered: Bool, usedKey: Bool) -> Method? {
        guard !restored else { return nil }
        if browserOffered { return .browser }
        return usedKey ? .key : nil
    }

    static func pending(authURL: String?, backend: String?, was: Bool) -> Bool {
        if backend == "Running" { return false }
        if let authURL, !authURL.isEmpty { return true }
        return was
    }

    static func check(_ url: String, controlUrl: String?) -> Result {
        let refuse = Result(verdict: .refuse, url: nil, host: nil)
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        // `encodedHost` is the punycode form. A host written with non-ASCII letters fails closed (its punycode form
        // works): no look-alike letters. Nor a percent escape (outside an IPv6 literal's zone), which decodes to a
        // delimiter (\ / @ #) elsewhere.
        guard let u = URLComponents(string: trimmed), let scheme = u.scheme, scheme.lowercased() == "https",
              let host = normalized(u.encodedHost), !host.isEmpty, host.hasPrefix("[") || !host.contains("%"), u.user == nil, u.password == nil,
              trimmed.dropFirst(scheme.count + 3).prefix(while: { !"/?#".contains($0) }).allSatisfy(\.isASCII) else { return refuse }
        if let port = u.port, !(1...65535).contains(port) { return refuse }
        let clean = "https" + trimmed.dropFirst(scheme.count)
        // Trust Tailscale's hosts with the default control server, and only the configured HTTPS origin with a custom one.
        let custom = controlUrl?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        let trusted = custom.map { raw in
            guard let address = Self.controlUrl(raw), let control = URLComponents(string: address),
                  let controlHost = normalized(control.encodedHost), !controlHost.isEmpty else { return false }
            if tailscaleControl.contains(controlHost) { return isTailscale(host) }
            // Compare origins: the endpoints can have different paths, and an omitted HTTPS port means 443.
            return sameServer("https://\(host):\(u.port ?? 443)", "https://\(controlHost):\(control.port ?? 443)")
        } ?? isTailscale(host)
        let destination = u.port.map { "\(host):\($0)" } ?? host
        return Result(verdict: trusted ? .open : .ask, url: clean, host: destination)
    }

    /// Validate new input; legacy saved URLs still go through controlUrl as before.
    static func canSaveControlUrl(_ trimmed: String) -> Bool {
        if trimmed.isEmpty { return true }
        guard let parts = URLComponents(string: trimmed), parts.percentEncodedQuery == nil, parts.percentEncodedFragment == nil else { return false }
        return controlUrl(trimmed) != nil
    }

    /// A Headscale control server as it is saved and given to the engine: https only (in any case as typed), a host, no
    /// login in it, a valid port; scheme and host lowercased, the rest as typed. Nil if it isn't one.
    static func controlUrl(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var c = URLComponents(string: trimmed), c.scheme?.lowercased() == "https", let host = c.encodedHost, !host.isEmpty, host.hasPrefix("[") || !host.contains("%"),
              c.user == nil, c.password == nil, c.port.map({ (1...65535).contains($0) }) ?? true else { return nil }
        c.scheme = "https"
        c.encodedHost = host.lowercased()
        return c.string
    }

    /// Two control-server addresses naming the same server, however spelled: as the engine is given them (`controlUrl`),
    /// one trailing "/" ignored, no address meaning Tailscale's own control server. The one comparison a saved server is
    /// refused a change by (`Setup.refusesTailscaleServerChange`) and keeps its auth key by.
    static func sameServer(_ a: String?, _ b: String?) -> Bool {
        func saved(_ s: String?) -> String {
            guard let s, let clean = (controlUrl(s) ?? s).nilIfEmpty else { return TsEnrolment.tailscaleControl }
            return clean
        }
        return TsEnrolment.sameControl(saved(a), saved(b))
    }

    /// Predicts the existing server edit's effect on a saved, never-enrolled key. This has no save authority.
    static func pendingKeyLossWarning(_ raw: String, setup: Setup, currentSheet: Bool, setupSaved: Bool,
                                      phase: Snapshot.Phase, routesTailscale: Bool?, runningHome: Home?,
                                      latest: TailscaleStatus?, shown: TailscaleStatus?) -> String? {
        let home = setup.home
        guard currentSheet, setupSaved, home.tsMethod == nil, home.tsEnrolled == nil,
              let key = home.tsAuthKey, !key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              home.tsControlUrl.map({ controlUrl($0) != nil }) ?? true,
              latest != .connected, latest != .awaitingApproval,
              shown != .connected, shown != .awaitingApproval else { return nil }

        switch phase {
        case .paused, .connecting: return nil
        case .off: break
        case .on:
            guard let routesTailscale else { return nil }
            if routesTailscale {
                guard latest == .signInNeeded, shown == .signInNeeded, let runningHome,
                      runningHome.tsEnrolled == nil, runningHome.tsMethod == nil,
                      runningHome.tsAuthKey?.utf8.elementsEqual(key.utf8) == true,
                      sameServer(home.tsControlUrl, runningHome.tsControlUrl) else { return nil }
            }
        }

        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let url = controlUrl(trimmed)
        guard canSaveControlUrl(trimmed), !setup.refusesTailscaleServerChange(to: url),
              let updated = change(url: home.tsControlUrl, key: key, to: url, authKey: nil), updated.key == nil else { return nil }
        return "Changing the server forgets the key you saved."
    }

    static func authKeyServerError(openedFor: String?, current: String?) -> String? {
        sameServer(openedFor, current) ? nil : "The server changed; open this again."
    }

    /// What a control-server change saves, or nil when nothing changes. The same server (however it is spelled) keeps
    /// its auth key unless a new one is given; another server never inherits it.
    static func change(url old: String?, key oldKey: String?, to url: String?, authKey: String?) -> (url: String?, key: String?)? {
        let pasted = authKey?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard pasted != "" else { return nil }
        let same = sameServer(old, url)
        let key = pasted ?? (same ? oldKey : nil)
        guard !same || key != oldKey else { return nil }
        return (url, key)
    }

    static func deviceName(_ raw: String) -> String? {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.wholeMatch(of: /[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?/) == nil ? nil : name
    }

    static func normalized(_ host: String?) -> String? {
        host.map { h in
            var h = h.lowercased()
            while h.hasSuffix(".") { h.removeLast() }
            return h
        }
    }

    private static func isTailscale(_ host: String) -> Bool { host == "tailscale.com" || host.hasSuffix(".tailscale.com") }
}

/// Settings-only browser setup. Keep off until it is accepted for release.
nonisolated struct TailscaleBrowserSetup {
    /// Off by design (owner, 17 Dec 2026): Open Sign-In Page covers browser sign-in; no silent VPN start. Dormant.
    static let production = false
    static let buttonTitle = "Sign In with Browser"
    static let warning = "Forgets the saved auth key."
    static let waitingText = "Getting the sign-in page…"

    let enabled: Bool

    enum Presentation: Equatable {
        case legacy(TsLogin.BrowserAction?)
        case offer(keepKey: TsLogin.BrowserAction?)
        case waiting
    }

    func presentation(_ action: TsLogin.BrowserAction?, hasSavedKey: Bool, waiting: Bool) -> Presentation {
        guard enabled, let action else { return .legacy(action) }
        if waiting { return .waiting }
        guard hasSavedKey else { return .legacy(action) }
        switch action {
        case .turnOn, .resume, .enable: return .offer(keepKey: action)
        case .wait, .open, .invalidLink: return .offer(keepKey: nil)
        }
    }

    func choice(hasSavedKey: Bool, phase: Snapshot.Phase, held: Bool = false, standIn: Bool = false,
                wipePending: Bool = false, signingOut: Bool = false) -> TsLogin.SignInChoice? {
        // Resuming can clear a pause and its traffic blocks. Leave that to the explicit Resume action.
        guard enabled, hasSavedKey, !held, !standIn, !wipePending, !signingOut,
              phase == .off || phase == .on else { return nil }
        return .browser
    }

    static func prepare(in setup: inout Setup) {
        setup.home.tailscale = true
        TsLogin.prepareSignIn(.browser, in: &setup)
    }

    struct Rollback {
        let stopVPN: Bool
        let enabledHomeAccess: Bool

        init(phase: Snapshot.Phase, hadHomeAccess: Bool) {
            stopVPN = phase == .off
            enabledHomeAccess = !hadHomeAccess
        }

        func restoreAccess(in setup: inout Setup) {
            if enabledHomeAccess { setup.home.tailscale = false }
        }
    }

    /// Tracks which sign-in is still current and which effects it owns if cancelled.
    struct Attempt {
        let id = UUID()
        let identity: Int
        let operation: Int
        let rollback: Rollback
        private let previous: Data?
        private(set) var claimed = false
        private var vpnGeneration: Int?

        init(previous: String?, identity: Int, operation: Int, rollback: Rollback) {
            self.previous = previous.map { Data($0.utf8) }
            self.identity = identity
            self.operation = operation
            self.rollback = rollback
        }

        static func take(from pending: inout Attempt?, matching id: UUID?) -> Attempt? {
            guard let attempt = pending, id == nil || attempt.id == id else { return nil }
            pending = nil
            return attempt
        }

        mutating func beginVPNStart(after generation: Int) -> Bool {
            guard rollback.stopVPN, vpnGeneration == nil else { return false }
            vpnGeneration = generation + 1
            return true
        }

        func isCurrent(identity: Int, operation: Int, enabled: Bool, hasSavedKey: Bool, status: TailscaleStatus?,
                       signingOut: Bool = false, pausePending: Bool = false, claimed: Bool = false) -> Bool {
            guard !signingOut, !pausePending, identity == self.identity, enabled, !hasSavedKey,
                  status != .connected, status != .awaitingApproval else { return false }
            return claimed ? canOpenClaim(operation: operation) : !self.claimed && operation == self.operation
        }

        func shouldFinish(operation: Int, enabled: Bool, hasSavedKey: Bool, storeReady: Bool,
                          status: TailscaleStatus?) -> Bool {
            // Enrollment can replace the saved identity. The operation must still be the one that began sign-in.
            operation == self.operation && enabled && !hasSavedKey && storeReady &&
                (status == .connected || status == .awaitingApproval)
        }

        func shouldRestoreAccess(identity: Int, enabled: Bool) -> Bool {
            rollback.enabledHomeAccess && enabled && identity == self.identity
        }

        func shouldStopVPN(generation: Int, phase: Snapshot.Phase, pausePending: Bool) -> Bool {
            vpnGeneration == generation && phase != .paused && !pausePending
        }

        func isFresh(_ link: String) -> Bool {
            Data(link.utf8) != previous
        }

        mutating func claim(_ link: String, ready: Bool, operation: Int) -> String? {
            guard !claimed, ready, operation == self.operation, isFresh(link) else { return nil }
            claimed = true
            return link
        }

        func canOpenClaim(operation: Int) -> Bool {
            claimed && operation == self.operation
        }
    }
}

nonisolated extension TsLogin {
    /// The browser its person let connect directly to open the sign-in page: its own route is a Tailscale exit, which
    /// has no way out before the sign-in.
    struct SignInBrowser: Equatable, Sendable {
        /// Seconds Tailscale may take to give a link once the browser is out.
        static let linkWait: TimeInterval = 40

        let name: String
        let rule: Compiler.Browser
        /// The account that signs in.
        let account: String?
        /// The person's yes.
        let since: Date

        /// Whether it still connects directly: until the sign-in is done or waits for an administrator, the VPN or the
        /// browser's exit is off, or `LetOut.limit` has passed. A clock set back ends it too.
        func stands(_ s: Setup, phase: Snapshot.Phase, status: TailscaleStatus?, now: Date) -> Bool {
            let age = now.timeIntervalSince(since)
            guard age >= 0, age < TimeInterval(LetOut.limit), s.home.tsAccount == account, Compiler.signInExit(s, rule.app) != nil,
                  phase == .on || phase == .connecting else { return false }
            return status != .connected && status != .awaitingApproval
        }
    }
}

// A browser sign-in link, bound to the sign-in session that produced it. Dormant: no caller yet.
nonisolated extension TsLogin {
    /// A link a browser sign-in handed out, with the session it belongs to. Opening it later is allowed only while that
    /// same session is still the current one; a link from an earlier session is never opened. It carries no request to
    /// erase a saved key or the enrolled identity: whoever opens it can only open it.
    struct BrowserSignInGrant: Equatable, Sendable {
        /// What the grant is checked against: the sign-in session now in force.
        struct Session: Equatable, Sendable {
            let id: UUID
            let tsGeneration: Int
            let enrollmentLabel: String?
            /// The user chose "resume" for this very session, so a changed enrollment label no longer matters.
            let explicitResume: Bool

            init(id: UUID, tsGeneration: Int, enrollmentLabel: String?, explicitResume: Bool = false) {
                self.id = id; self.tsGeneration = tsGeneration
                self.enrollmentLabel = enrollmentLabel; self.explicitResume = explicitResume
            }
        }

        let sessionID: UUID
        let tsGeneration: Int
        let enrollmentLabel: String?
        let link: String

        init(session: Session, link: String) {
            sessionID = session.id; tsGeneration = session.tsGeneration
            enrollmentLabel = session.enrollmentLabel; self.link = link
        }

        /// Same session and same Tailscale generation, and either the same enrollment label or an explicit resume.
        func isCurrent(for session: Session) -> Bool {
            guard sessionID == session.id, tsGeneration == session.tsGeneration else { return false }
            return session.explicitResume || enrollmentLabel == session.enrollmentLabel
        }

        /// Never: a grant opens a link and nothing else.
        var requestsKeyErase: Bool { false }
    }
}
