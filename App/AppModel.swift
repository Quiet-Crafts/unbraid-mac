import Accessibility
import AppKit
import Observation

/// Everything the screens do to the setup, in one place. Thin: state lives in Store and Connection.
@Observable
final class AppModel {
    static let shared = AppModel()

    let store = Store.shared
    let vpn = Connection.shared
    let apps = AppCatalog.shared

    var setup: Setup { store.setup }
    var accounts: [String: String] { store.accounts }
    /// Server catalogue per provider id.
    private(set) var countries: [String: [Country]] = [:]
    private(set) var catalogDates: [String: Int64] = [:]
    private(set) var catalogFailures: Set<String> = []
    private(set) var signedInAt: [String: Date] = [:]
    /// Provider ids with a sign-in in flight, and the last error per provider.
    private(set) var signing: Set<String> = []
    /// An exit's page asked the Speed Test page to test that exit: its Stats id and name (`SpeedTestView` takes it).
    struct SpeedTestRequest: Equatable { var exit: String; var name: String }
    var speedTestRequest: SpeedTestRequest?
    var formError: [String: String] = [:]
    var formErrorURL: [String: String] = [:]
    /// A provider that can free a device slot by signing out the account's other devices, once the user agrees.
    var slotsFull: [String: SlotsFull] = [:]
    var challenges: [String: Challenge] = [:]
    private var forms = SignInForms()

    func providerFormVersion(_ id: String) -> Int { forms.version(id) }

    #if DEBUG
    func acceptDisclosureForPerf() { disclosure = false; refreshApps() }
    func refreshAppsForPerf() { refreshApps(changed: true) }
    /// The test copy's made-up server lists: it never asks a provider for one.
    func seedCountriesForPerf(_ provider: String, _ list: [Country]) { countries[provider] = list }
    #endif

    func closeProviderForm(_ id: String) {
        forms.close(id)
        refusedSecrets.removeValue(forKey: id)?.forEach { clearClipboardIf($0) }
        formError[id] = nil
        formErrorURL[id] = nil
        slotsFull[id] = nil
        challenges[id] = nil
    }
    /// Something sign-out couldn't finish and the user must do by hand; shown in Settings.
    var notice: String?
    var disclosure = false
    private var connectAfterDisclosure = false
    private var refreshing: Set<String> = []
    @ObservationIgnored private var rescans = Rescans()
    @ObservationIgnored private var appsSoon: Task<Void, Never>?
    @ObservationIgnored private var retries = Retries()
    /// The scan a bundle the last one couldn't read is waiting for.
    @ObservationIgnored private var retry: (due: Date, task: Task<Void, Never>)?
    @ObservationIgnored private var running: NSKeyValueObservation?
    /// Bumped by Sign Out of Everything: a sign-in still waiting on its provider is then dropped, not stored.
    @ObservationIgnored private var signOutEpoch = 0
    /// Bumped by every sign-out or Tailscale server change: one still waiting on the VPN gives way to a newer one
    /// instead of writing its old values back after it.
    @ObservationIgnored private var identityEpoch = 0
    @ObservationIgnored private var signingOutAll = false
    @ObservationIgnored private var signOutAllTask: Task<Void, Never>?
    @ObservationIgnored private var signOutAllLocalWork: SignOutAllLocalWork<[AirCleanup.Record]>?
    /// The last account went while another sign-in was under way: the reset waits for its outcome.
    @ObservationIgnored private var resetWaiting = false
    /// Releases started (provider and digest of the account blob): a second caller waits for the first's outcome.
    @ObservationIgnored private var releases: [String: Task<Bool, Never>] = [:]
    /// Accounts (their blobs) whose sign-out is under way.
    @ObservationIgnored private var signingOut: Set<String> = []
    @ObservationIgnored private var signOutTasks: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var tailscaleSignOutTask: Task<Void, Never>?
    /// The secrets of a sign-in attempt that didn't succeed, per provider: taken off the clipboard when the form closes.
    @ObservationIgnored private var refusedSecrets: [String: [String]] = [:]

    /// Signed in to at least one provider, or holding something else to route through (Home WireGuard included).
    var signedIn: Bool { setup.hasExit(signedIn: !accounts.isEmpty) }

    var widgetRouteUnavailable: Bool {
        !signedIn || disclosure || limitAsk != nil || switchingProfile != nil || setup.pendingSwitch != nil ||
            store.setupStandIn || store.extensionWipePending || store.tourPending || signingOutAll || !signingOut.isEmpty
    }

    private init() {
        for p in Providers.all { countries[p.id] = store.countries(p.id); catalogDates[p.id] = store.catalogDate(p.id) }
        // The bundled lists are hashed and parsed once, on first use: done here off the main thread, so a first use on it
        // at launch (taking over a running tunnel) rarely waits for that. Best effort.
        Task.detached(priority: .utility) { _ = try? Catalog.Source.proton.pinned(); _ = try? Catalog.Source.express.pinned() }
        disclosure = !store.disclosed || !store.termsAccepted
        let lost = store.setup.blockedForLostRoute
        if lost > 0 { warn("\(lost) app\(lost == 1 ? " was" : "s were") blocked because their route could not be read. Choose a route for them.") }
        NotificationCenter.default.addObserver(forName: AirVpn.cleanupRefused, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { AppModel.shared.warn("AirVPN didn't accept the API key for a device unbraid added. Remove it in the AirVPN Client Area.") }
        }
        retryAirCleanup()
        if ProtonSetup.production {
            for id in ["proton", "proton-free"] { prepareProton(id) }
            // Held at launch (the keychain wouldn't open yet): the saved sessions' lists start loading the moment it does,
            // before a takeover reads the accounts (`ProtonDirectory.vouchesRecorded`).
            store.heldReloaded = { [weak self] in for id in ["proton", "proton-free"] { self?.prepareProton(id) } }
        }
        refreshApps()
        watchProfileSwitch()
        autoSwitch.start(self)
        NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            // Also where a setup saved with apps blocked and no kill switch gets its question, once, when the user is here.
            MainActor.assumeIsolated { AppModel.shared.store.reloadHeld(); AppModel.shared.refreshApps(); AppModel.shared.askBlockScope() }
        }
        // A menu bar app can go days without being activated. A routed app started from a copy its patterns miss
        // (agents and background apps included, which launch notifications leave out), an app installed, removed or
        // moved, or a disk mounted or ejected, is picked up when it happens.
        // Not isolated to the main actor: the list changes on the main run loop, but KVO calls on whichever thread made a
        // change, so this mustn't trap if one ever comes from elsewhere. Only plain values cross to main, in order.
        running = NSWorkspace.shared.observe(\.runningApplications, options: [.new]) { @Sendable _, change in
            let started = (change.newValue ?? []).compactMap { a in a.bundleIdentifier.flatMap { id in a.bundleURL.map { (id, $0, a.executableURL) } } }
            DispatchQueue.main.async { MainActor.assumeIsolated { for (id, url, exe) in started { AppModel.shared.launched(id, url, exe) } } }
        }
        for name in [NSWorkspace.didMountNotification, NSWorkspace.didUnmountNotification] {
            NSWorkspace.shared.notificationCenter.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { AppModel.shared.appsChanged() }
            }
        }
        apps.onChange = { AppModel.shared.appsChanged() }
        // What providers say other apps hold, for the warning before a change that would go over a limit: asked now, and again
        // before the half hour it is trusted for runs out.
        Task {
            while !Task.isCancelled {
                Limits.forgetExcept(Set(accounts.keys))
                for id in accounts.keys.sorted() { await countInUse(id) }
                try? await Task.sleep(for: .seconds(1500))
            }
        }
        // A menu bar app can stay open for days; check the daily catalogue cache each hour.
        Task {
            while !Task.isCancelled {
                for id in accounts.keys where !store.countriesFresh(id) { refreshCountries(id) }
                try? await Task.sleep(for: .seconds(3600))
            }
        }
    }

    // MARK: Providers

    /// Signs in with `input` as typed (secrets are never trimmed). The outcome lands in `formError` or `accounts`.
    func signIn(_ provider: any Provider, _ input: [String: String], formVersion: Int? = nil, clipboardImageChangeCount: Int? = nil,
                  extra: [String: String] = [:]) async {
        let id = provider.id
        let formVersion = formVersion ?? forms.version(id)
        func showError(_ error: String?, url: String? = nil) {
            if forms.version(id) == formVersion { formError[id] = error; formErrorURL[id] = url }
        }
        guard !signing.contains(id) else { return }
        // Sign Out of Everything lists the accounts as it starts: one added meanwhile would be deleted but never released.
        if signingOutAll { showError("Signing out of everything. Try again in a moment."); return }
        // The keychain wouldn't open at launch, so what shows is a stand-in that the real accounts replace once it does:
        // a sign-in now would register a device slot and then be lost without being released. The real accounts come
        // first if the keychain answers now, so one already signed in is found below.
        store.reloadHeld()
        if store.isHeld {
            showError("unbraid can't read its keychain right now, so this sign-in couldn't be saved. Unlock the keychain, then try again.")
            return
        }
        if accounts[id] != nil { showError("Already signed in to \(provider.name)"); return }
        showError(nil)
        if forms.version(id) == formVersion { slotsFull[id] = nil }
        signing.insert(id)
        defer {
            signing.remove(id)
            if resetWaiting, signing.isEmpty { resetWaiting = false; resetIfEmpty() }
        }
        let typed = Dictionary(uniqueKeysWithValues: provider.fields.map { f in
            (f.key, f.secret ? input[f.key] ?? "" : (input[f.key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines))
        })
        // A challenge (captcha, second step) belongs to the account it was asked for: another account's sign-in starts over.
        if let challenge = challenges[id], !challenge.fits(typed) { challenges[id] = nil }
        do {
            var clean = typed
            if let challenge = challenges[id] {
                clean.merge(challenge.state) { _, new in new }
                clean[challenge.field.key] = challengeAnswer(challenge.field, input[challenge.field.key] ?? "")
            }
            // What a `SlotsFull` asked to add, after the user agreed to it.
            clean.merge(extra) { _, new in new }
            let epoch = signOutEpoch
            var blob = try await provider.signIn(clean)
            if ProtonSetup.production, provider is any ProtonPlan {
                blob = try ProtonCatalogueFlag.prepare(blob, existing: false) ?? blob
            }
            // Sign Out of Everything ran meanwhile: this session is released, never stored behind it, and the user is told.
            guard epoch == signOutEpoch else {
                let undone = "You signed out of everything while signing in to \(provider.name), so that sign-in was undone. Sign in again to use it."
                showError(undone)
                warn(undone)
                if !(await release(provider, blob)) { unreleased([provider.name], device: deviceName(provider.id, blob)) }
                return
            }
            challenges[id] = nil
            guard forms.version(id) == formVersion else {
                if !(await release(provider, blob)) { unreleased([provider.name], device: deviceName(provider.id, blob)) }
                return
            }
            store.afterSave("accounts") { [weak self] in
                input.values.forEach { self?.clearClipboardIf($0) }
                if let count = clipboardImageChangeCount, NSPasteboard.general.changeCount == count { NSPasteboard.general.clearContents() }
            }
            store.account(id, blob)
            signedInAt[id] = .now
            releases[releaseKey(id, blob)] = nil
            vpn.forgetRefusal(id)
            // Proton's lists know this account from now on (Gluetun's list in the picker included), not after a relaunch.
            if provider is any ProtonPlan { prepareProton(id) }
            // First provider on a fresh install: point the default route at it. A default whose provider is signed out, or
            // being signed out right now (its sign-out waits on the VPN), moves to this one.
            let leaving = { (p: String) in self.accounts[p].map { self.signingOut.contains($0) } ?? true }
            store.update { s in
                if s.routes.isEmpty { s.routes = [Route(id: "main", loc: Location(provider: id))]; s.defaultRoute = "main" }
                else if let d = s.route(s.defaultRoute), !d.imported, leaving(d.loc.provider),
                        let i = s.routes.firstIndex(where: { $0.id == d.id }) { s.routes[i].loc = Location(provider: id) }
            }
            refreshCountries(id)
            Task { await countInUse(id) }
        } catch let challenge as Challenge {
            // Only for the form and account it was asked for: a reply to an earlier one is dropped.
            if forms.version(id) == formVersion { var c = challenge; c.asked = typed; challenges[id] = c }
            refuseSecrets(provider, input)
        } catch {
            if forms.version(id) == formVersion {
                challenges[id] = nil
                if let full = error as? SlotsFull { slotsFull[id] = full }
            } else if error is SessionLeftOpen {
                // The form was closed meanwhile, so its error will never show: the app's notice says the slot is still held.
                warn(signInFailure(error, provider.name))
            }
            refuseSecrets(provider, input)
            showError(signInFailure(error, provider.name), url: (error as? AuthError)?.url ?? (error as? SlotsFull)?.url)
        }
    }

    /// A sign-in that didn't go through: its secrets come off the clipboard now, and again when the form closes, if the
    /// user copies one back meanwhile.
    private func refuseSecrets(_ provider: any Provider, _ input: [String: String]) {
        let secrets = provider.fields.filter(\.secret).compactMap { input[$0.key] }
        secrets.forEach { clearClipboardIf($0) }
        refusedSecrets[provider.id] = secrets
    }

    /// Forgets one provider's account; routes and app choices stay (its routes wait for a sign-in). The last way out:
    /// the VPN stops first, so the running engine isn't torn down with a "sign in again" alert.
    /// The last way out also erases the extension's sealed copy, which still holds this account's keys.
    func signOut(_ provider: String) {
        // A second click while the first waits on the VPN does nothing.
        let proton = protonSetup(provider)
        guard let blob = accounts[provider], signingOut.insert(blob).inserted else { return }
        proton?.clearChoiceAccount()
        store.beginAccountSignOut(provider)
        Presentation.shared.cancelWidgetRoute()
        let epoch = signOutEpoch
        routeEdits.clearProfiles()
        store.update { $0.profileSalt = UUID().uuidString }
        nextLimitAsk()
        vpn.endTesting()
        // The extension's sealed copy drops this provider's account, connected or not. Owed before the account goes, so
        // no quit in between leaves its credentials sealed.
        vpn.forgetSealed(provider)
        let last = signing.isEmpty && !setup.hasExit(signedIn: accounts.keys.contains { $0 != provider })
        // Recorded before any wait, so a quit meanwhile still erases before the next start.
        if last { vpn.requestErase() }
        signOutTasks[blob] = Task {
            defer { signingOut.remove(blob); signOutTasks[blob] = nil }
            if let proton { await clearProtonDirectory(provider, blob: blob, setup: proton) }
            if last { await vpn.disconnect() }
            // Only the account this sign-out was for: one signed in again meanwhile stays.
            if accounts[provider] == blob { store.account(provider, nil); Limits.forgetExcept(Set(accounts.keys)) }
            // Released alongside the extension's erase (which can take a minute), not after it.
            let released = Task {
                guard let p = Providers.get(provider) else { return true }
                return await release(p, blob, rememberFailure: epoch == signOutEpoch && !signingOutAll)
            }
            resetIfEmpty()
            if !(await released.value) {
                unreleased([Providers.get(provider)?.name ?? provider], device: deviceName(provider, blob))
                if provider == "airvpn" {
                    Task { try? await Task.sleep(for: .seconds(60)); retryAirCleanup() }
                }
            }
        }
    }

    /// Full sign-out owns the VPN stop and local deletion. Quit can give up waiting for the tailnet reply.
    /// A Sign Out of Everything is under way (its local work: VPN stop and deletion).
    var signingOutEverything: Bool { signOutAllLocalWork != nil }

    func settleSignOutAllForQuit() async -> Bool {
        guard let signOutAllLocalWork else { return false }
        await signOutAllLocalWork.settleForQuit()
        return true
    }

    /// Quitting: allow remaining sign-outs and provider releases to finish within the caller's deadline.
    func settleSignOuts() async {
        for task in Array(signOutTasks.values) { await task.value }
        await tailscaleSignOutTask?.value
        await signOutAllTask?.value
    }

    /// Signs out of everything and forgets every route: back to the first-run screen. The app's own credentials go
    /// whatever happens; the extension's copy goes as soon as it answers.
    func signOutAll() async {
        guard !signingOutAll else { return }
        // Held files come back first (`heldReloaded` may start a Proton session): every account they hold is signed out.
        store.reloadHeld()
        let protonAccounts = ["proton", "proton-free"].compactMap { id -> (String, String, ProtonSetup)? in
            guard let proton = protonSetup(id), let blob = accounts[id] else { return nil }
            return (id, blob, proton)
        }
        Presentation.shared.cancelWidgetRoute()
        routeEdits.clear()
        store.update { $0.profileSalt = UUID().uuidString }
        nextLimitAsk()
        vpn.endTesting()
        cancelTailscaleBrowserSetup()
        // Recorded before any wait: a quit or crash from here on still erases the extension's copy before the next start.
        vpn.requestErase()
        signOutEpoch += 1
        identityEpoch += 1
        signingOutAll = true
        if ProtonSetup.production {
            ProtonSetup.paid.clearChoiceAccount()
            ProtonSetup.free.clearChoiceAccount()
        }
        (Providers.get("mullvad") as? Mullvad)?.discardPendingRelease()
        let all = accounts
        for id in all.keys { store.beginAccountSignOut(id) }
        store.beginForgetAll()
        // First, before any wait: the Proton server-list key has no launch-time cleanup, so a quit or crash during the
        // waits below must not leave its refresh token behind.
        let protonClear = Task { for (id, blob, proton) in protonAccounts { await clearProtonDirectory(id, blob: blob, setup: proton) } }
        let local = SignOutAllLocalWork(
            leaveTailnet: { await self.leaveTailnet() },
            stop: { await self.vpn.disconnect() },
            forget: { await self.forgetSignOutAll() }
        )
        signOutAllLocalWork = local
        let task = Task {
            defer {
                signingOutAll = false
                signOutAllTask = nil
                signOutAllLocalWork = nil
            }
            let (loggedOut, airOwed) = await local.result.value
            tailscaleLeft(loggedOut)
            await finishSignOutAll(all, protonClear: protonClear, airOwed: airOwed)
        }
        signOutAllTask = task
        await task.value
    }

    private func forgetSignOutAll() async -> [AirCleanup.Record] {
        // Devices AirVPN added for unbraid whose removal is still owed: read before the files go (the record holds the
        // API key that removes them, so it is deleted with the other credentials), then removed with the releases.
        let airOwed = (try? await AirCleanup.shared.beginForgetting()) ?? []
        if !(await store.forgetAll()) {
            warn("Some of unbraid's files or saved passwords couldn't be deleted. Files are deleted the next time unbraid opens; a proxy server password may stay in the keychain.")
        }
        store.forgetNodeTest()
        return airOwed
    }

    private func finishSignOutAll(_ all: [String: String], protonClear: Task<Void, Never>,
                                  airOwed: [AirCleanup.Record]) async {
        // Device slots are released now, not after the extension's erase, which can take a minute when it doesn't
        // answer: the sessions exist only in memory by now, and a quit meanwhile would lose them for good.
        let releases = Task {
            await protonClear.value
            var failed: [String] = []
            for (id, blob) in all { if let p = Providers.get(id), !(await release(p, blob)) { failed.append(p.name) } }
            if !airOwed.isEmpty, !(await AirVpn().removeOwed(airOwed)), !failed.contains("AirVPN") { failed.append("AirVPN") }
            return failed
        }
        // The erase answers every sealed-copy drop a sign-out still owed (`Connection.erasePending` settles them).
        _ = await eraseExtension()
        let failed = await AirCleanup.shared.finishReleases(releases.value)
        if !failed.isEmpty { unreleased(failed) }
    }

    func protonSetup(_ provider: String) -> ProtonSetup? {
        guard ProtonSetup.production, !signingOutAll,
              let account = accounts[provider], !signingOut.contains(account) else { return nil }
        switch provider {
        case "proton": return .paid
        case "proton-free": return .free
        default: return nil
        }
    }

    private func protonSessionID(_ provider: String, blob: String) -> UUID? {
        (try? (Providers.get(provider) as? any ProtonPlan)?.keyAccount(blob))?.protonSessionID
    }

    private func prepareProton(_ provider: String) {
        guard let proton = protonSetup(provider), let blob = accounts[provider], !store.isHeld else { return }
        if let updated = try? ProtonCatalogueFlag.prepare(blob, existing: true) {
            // The same login: a VPN still running from before keeps its account (`Running.relabel`).
            Running.relabel(provider, from: blob, to: updated)
            store.account(provider, updated)
        }
        if let blob = accounts[provider], let id = protonSessionID(provider, blob: blob) { proton.start(for: id) }
    }

    func protonSignIn(_ provider: String) -> ProtonSignInFlow? {
        prepareProton(provider)
        guard let proton = protonSetup(provider), let blob = accounts[provider], !store.isHeld,
              let id = protonSessionID(provider, blob: blob) else { return nil }
        return proton.signIn(for: id) { [weak self] in
            self?.protonSetup(provider) != nil && self?.accounts[provider] == blob && self?.store.isHeld == false
        }
    }

    func disconnectProtonDirectory(_ provider: String) async {
        guard let proton = protonSetup(provider), let blob = accounts[provider] else { return }
        await clearProtonDirectory(provider, blob: blob, setup: proton)
    }

    struct ProtonCataloguePreference: Equatable {
        fileprivate let provider: String
        fileprivate let accountFingerprint: String
        let isOn: Bool
        let optOut: ProtonCatalogueImpact
        let stopsCurrentConnection: Bool
    }

    /// Read before offering a switch. Pass this same value back after any confirmation.
    func protonCataloguePreference(_ provider: String) -> ProtonCataloguePreference? {
        guard let proton = protonSetup(provider), !store.setupStandIn, let blob = accounts[provider],
              let plan = Providers.get(provider) as? any ProtonPlan, let account = try? plan.keyAccount(blob)
        else { return nil }
        let isOn = account.protonCatalogue == true
        let running = vpn.running
        let hasProtonList = account.protonSessionID.flatMap { proton.directory.catalogue(for: $0) } != nil
        let impact = ProtonCatalogueImpact(saved: setup, running: running, provider: provider,
                                           account: account.protonSessionID, hasProtonList: hasProtonList)
        let stops = running?.activeRoutes.contains { route in
            !route.imported && route.loc.provider == provider && vpn.state.servers[route.id] != nil
        } ?? false
        return ProtonCataloguePreference(provider: provider, accountFingerprint: Running.fingerprint(blob),
                                         isOn: isOn, optOut: impact, stopsCurrentConnection: stops)
    }

    @discardableResult
    func setProtonCatalogue(_ choice: ProtonCataloguePreference, on: Bool) async -> Bool {
        guard ProtonSetup.production else { return false }
        store.reloadHeld()
        let provider = choice.provider
        guard protonCataloguePreference(provider) == choice, let blob = accounts[provider] else {
            warn("The Proton account or affected routes changed. Review the server list setting again.")
            return false
        }
        do {
            let replacement = try ProtonCatalogueFlag.replacement(blob, expecting: choice.accountFingerprint, on: on)
            // Store keeps an unsaved change in memory. An explicit retry should still await the account write.
            guard replacement != nil || store.unsaved else { return true }
            let updated = replacement ?? blob
            // The extension also has a sealed copy that can start with the app closed.
            if !on, replacement != nil { vpn.forgetSealed(provider) }
            // Connection observes the account write and applies the same revocation fence as account replacement.
            let saved = await withCheckedContinuation { continuation in
                store.account(provider, updated) { continuation.resume(returning: $0) }
            }
            guard accounts[provider] == updated else { return false }
            if saved, on { refreshCountries(provider) }
            if !saved { warn("Couldn't save the Proton server list setting. Try again.") }
            return saved
        } catch {
            warn("Couldn't change the Proton server list setting. Try again.")
            return false
        }
    }

    private func clearProtonDirectory(_ provider: String, blob: String, setup: ProtonSetup?) async {
        guard let setup, let account = protonSessionID(provider, blob: blob) else { return }
        do { try await setup.disconnect(for: account) }
        catch { warn("Couldn't remove the saved Proton server-list session. Try disconnecting the server list again.") }
    }

    func protonRouteWarning(_ route: Route) -> String? {
        guard !route.imported, route.loc.group == nil, let proton = protonSetup(route.loc.provider),
              let blob = accounts[route.loc.provider] else { return nil }
        let thirdParty = ProtonCatalogueFlag.enabled(blob)
        let firstPartyReady = protonSessionID(route.loc.provider, blob: blob).map {
            proton.catalogue?.authenticated.scope.account == $0
        } == true
        let source = proton.sourceText(thirdParty: thirdParty)?.source ?? .firstParty
        return ProtonSourceText.routeWarning(location: route.loc, selection: nil, accountSource: source,
                                             current: nil, listing: nil, listReady: thirdParty || firstPartyReady)
    }

    func refreshCountries(_ provider: String) {
        #if DEBUG
        if PerfHost.active { return }
        #endif
        guard !refreshing.contains(provider), let p = Providers.get(provider), let acc = accounts[provider] else { return }
        if ProtonSetup.production, p is any ProtonPlan, !ProtonCatalogueFlag.enabled(acc) { return }
        refreshing.insert(provider)
        let opts = setup.opts[provider] ?? [:]
        Task {
            defer {
                refreshing.remove(provider)
                // A new sign-in or new options asked for a refresh while this one ran (signed out: the call does nothing).
                if (setup.opts[provider] ?? [:]) != opts || accounts[provider] != acc { refreshCountries(provider) }
            }
            do {
                let result = try await p.freshCountries(acc, opts: opts)
                guard accounts[provider] == acc, (setup.opts[provider] ?? [:]) == opts else { return }
                if result.failed { catalogFailures.insert(provider) } else { catalogFailures.remove(provider) }
                catalogDates[provider] = result.published
                // From a kept or bundled list only: shown, but not cached as today's, so the next hourly check tries again.
                if result.live { store.countries(provider, result.countries, published: result.published) }
                countries[provider] = result.countries
            } catch {
                guard accounts[provider] == acc, !(error is CancellationError) else { return }
                catalogFailures.insert(provider)
            }
        }
    }

    private var groupCache: [String: Set<String>] = [:]

    /// Countries offering a Nord specialty group; nil if unknown (offline).
    func nordGroupCountries(_ group: String) async -> Set<String>? {
        if let c = groupCache[group] { return c }
        let c = try? await Nord.groupCountries(group)
        groupCache[group] = c
        return c
    }

    // MARK: Connection

    func connect(observeKey: Bool = false) {
        // Sign Out of Everything is taking the setup apart: nothing starts from it meanwhile.
        guard !signingOutAll else { return }
        // Nothing set up yet (the stored setup is a placeholder): ⌘K, the panel and the widget all lead to setting up.
        guard signedIn else { AppDelegate.openMain(); return }
        guard store.disclosed && store.termsAccepted else {
            connectAfterDisclosure = true
            requestDisclosure()
            return
        }
        let key = observeKey ? vpn.selectKeyWait() : nil
        Task { await vpn.connect(observeKey: key) }
    }

    func requestDisclosure() { disclosure = true; AppDelegate.openMain() }

    func acceptDisclosure() {
        if !store.disclosed { store.tourPending = true }
        store.disclosed = true
        store.termsAccepted = true
        disclosure = false
        refreshApps()
        let pending = connectAfterDisclosure
        connectAfterDisclosure = false
        if pending { connect(observeKey: false) }
    }

    func cancelDisclosure() { disclosure = false; connectAfterDisclosure = false }

    func disconnect() { Task { await vpn.disconnect() } }
    private(set) var tsSignInNeededAtPause = false

    func pause(_ minutes: Int) {
        Task {
            let state = vpn.state
            guard state.phase == .on else { return }
            // Pausing closes the Tailscale watch and clears its live status and login URL.
            tsSignInNeededAtPause = TsLogin.signInRequired(TailscaleStatus(state.tsState), hasLoginURL: state.tsLoginUrl != nil)
            await vpn.pause(minutes: minutes)
        }
    }

    @ObservationIgnored private var routeEdits = RouteEdits()
    @ObservationIgnored private var limitQueue: [LimitAsk] = []

    @ObservationIgnored private var moveReplays = MoveReplays()

    final class LimitAsk {
        let valid: () -> Bool
        let text: String
        let server: String?
        private let accept: () -> Void
        private let sharing: (() -> Void)?
        private let cancel: () -> Void
        private let refresh: () -> Void
        private var answered = false

        init(valid: @escaping () -> Bool, text: String, server: String?, confirm: @escaping () -> Void,
             share: (() -> Void)?, refresh: @escaping () -> Void, cancel: @escaping () -> Void) {
            self.valid = valid; self.text = text; self.server = server; accept = confirm; sharing = share; self.cancel = cancel; self.refresh = refresh
        }
        var confirm: () -> Void { { guard !self.answered else { return }; self.answered = true; self.accept() } }
        var share: (() -> Void)? { sharing.map { action in { guard !self.answered else { return }; self.answered = true; action() } } }
        func dismiss() { if !answered { answered = true; cancel() } }
        func invalidate() { if !answered { answered = true; refresh() } }
    }
    var limitAsk: LimitAsk? {
        didSet {
            if let ask = limitAsk { AccessibilityNotification.Announcement("Over your plan's limit. " + ask.text).post() }
            else {
                let previous = oldValue
                Task { @MainActor [weak self] in previous?.dismiss(); self?.nextLimitAsk() }
            }
        }
    }

    private func nextLimitAsk() {
        if let ask = limitAsk, !ask.valid() { ask.invalidate(); limitAsk = nil }
        while limitAsk == nil, !limitQueue.isEmpty {
            let ask = limitQueue.removeFirst()
            if ask.valid() { limitAsk = ask; AppDelegate.openMain() }
            else { ask.invalidate() }
        }
    }

    /// Runs a setup change against the current setup, including after a question has been answered.
    private func guarded(_ change: @escaping (inout Setup) -> Void, targets: Set<RouteEdits.Target>,
                         after: @escaping (Setup, Setup) -> Void = { _, _ in }, valid: @escaping () -> Bool = { true },
                         finished: @escaping (Bool) -> Void = { _ in }) {
        let ticket = routeEdits.begin(targets)
        nextLimitAsk()
        checkLimit(change, ticket: ticket, after: after, accepted: nil, valid: valid, finished: finished)
    }

    private func checkLimit(_ change: @escaping (inout Setup) -> Void, ticket: RouteEdits.Ticket,
                            after: @escaping (Setup, Setup) -> Void, accepted: Limits.Over?, valid: @escaping () -> Bool,
                            finished: @escaping (Bool) -> Void = { _ in }) {
        Task { @MainActor in
            var waiting = false
            var applied = false
            defer { if !waiting { routeEdits.finish(ticket); finished(applied) } }
            guard routeEdits.contains(ticket), valid() else { return }
            let record = vpn.state.phase == .on ? await Running.load() : nil
            guard routeEdits.contains(ticket), valid() else { return }
            store.reloadHeld()
            guard !store.setupStandIn else { return }
            let old = setup
            let currentAccounts = accounts
            let targets = routeEdits.targets(ticket)
            let new = Store.edited(old, change)
            guard valid() else { return }
            var limits: [String: Limit] = [:]
            for p in Set(new.activeRoutes.filter { !$0.imported }.map { $0.loc.provider }) {
                if let account = currentAccounts[p], let provider = Providers.get(p), let limit = try? await provider.limit(account) {
                    limits[p] = limit
                }
                guard routeEdits.contains(ticket), valid() else { return }
            }
            // An asynchronous account lookup or record read may have raced another edit.
            guard routeEdits.contains(ticket), valid() else { return }
            guard old == setup, old.profileSalt == setup.profileSalt, currentAccounts == accounts, targets == routeEdits.targets(ticket) else {
                waiting = true
                checkLimit(change, ticket: ticket, after: after, accepted: nil, valid: valid, finished: finished); return
            }
            let live = vpn.state.phase == .on && record?.setup == vpn.running && record?.accounts == Running.fingerprints(accounts) ? record : nil
            let currentServers = vpn.state.servers
            func usable(_ s: Setup) -> [String: Link] {
                guard let live else { return [:] }
                return live.links.filter { id, link in s.route(id)?.loc == live.setup.route(id)?.loc && currentServers[id] == link.server }
            }
            let over = Limits.over(old, new, oldLinks: usable(old), newLinks: usable(new), others: { Limits.others($0, account: currentAccounts[$0]) }) { limits[$0] }
            if let over, over != accepted {
                let name = Providers.get(over.provider)?.name ?? over.provider
                // Judged on the setup the change would make: a Via it brings in keeps the offer away. The click and the
                // queued change ask the same question of the same proposal (`stillShareable`), so a Via the change takes
                // away can't cancel an offer either.
                let candidate = live.flatMap { Limits.shareAnchor(old, running: $0.setup, servers: vpn.state.servers, provider: over.provider, proposed: new) }
                let anchor = candidate?.0
                let server = candidate?.1
                waiting = true
                limitQueue.append(LimitAsk(valid: { [weak self] in self?.routeEdits.targets(ticket) == targets && valid() }, text: Limits.warning(name, over.limit, over.unit, over.count, others: over.others), server: server?.name,
                    confirm: { [weak self] in self?.checkLimit(change, ticket: ticket, after: after, accepted: over, valid: valid, finished: finished) },
                    share: anchor.flatMap { a in server.map { sv in { [weak self] in
                        var handed = false
                        defer { if !handed { self?.routeEdits.finish(ticket); finished(false) } }
                        guard let self, self.vpn.state.phase == .on else { return }
                        // Judged as the offer was, on the change it would make to today's setup: a Via the change takes
                        // away leaves the offer good, one it brings in doesn't.
                        let proposed = Store.edited(self.setup, change)
                        guard Limits.stillShareable(self.setup, running: self.vpn.running, servers: self.vpn.state.servers,
                                                    provider: over.provider, anchor: a, server: sv, proposed: proposed) else { return }
                        let locations = Set(proposed.activeRoutes.filter { !$0.imported && $0.loc.provider == over.provider }.map { RouteEdits.Target.location($0.id) })
                        guard self.routeEdits.include(locations, in: ticket) else { return }
                        handed = true
                        self.checkLimit({ s in
                            change(&s)
                            let active = Set(s.activeRoutes.map(\.id))
                            for i in s.routes.indices where active.contains(s.routes[i].id) && !s.routes[i].imported && s.routes[i].loc.provider == over.provider {
                                var loc = a.loc; loc.pinned = sv; s.routes[i].loc = loc
                            }
                        }, ticket: ticket, after: after, accepted: nil, valid: { [weak self] in
                            guard let self, valid() else { return false }
                            // `change` is the pending change from before the pin: judged on that, never on the pin.
                            let proposed = Store.edited(self.setup, change)
                            return self.vpn.state.phase == .on && self.accounts[over.provider] == currentAccounts[over.provider]
                                && Limits.stillShareable(self.setup, running: self.vpn.running, servers: self.vpn.state.servers,
                                                         provider: over.provider, anchor: a, server: sv, proposed: proposed)
                        }, finished: finished)
                    } } }, refresh: { [weak self] in
                        self?.checkLimit(change, ticket: ticket, after: after, accepted: nil, valid: valid, finished: finished)
                    }, cancel: { [weak self] in self?.routeEdits.finish(ticket); finished(false) }))
                nextLimitAsk()
                return
            }
            store.update { $0 = new }
            applied = true
            after(old, setup)
        }
    }

    var profileGeneration: String {
        guard !store.setupStandIn else { return "" }
        return ProfileGeneration.value(setup, accounts: accounts)
    }

    var switchingProfile: String?
    var refusedProfile: String?
    private var profileSwitchID = UUID()

    /// `wanted`: for a switch nobody clicked (by network): asked again right before the change is made, after any
    /// check it waited on, so one whose reason is gone (the rule, the network, the connection) isn't made.
    /// `finished`: whether the switch was made, for the switch by network.
    func switchProfile(_ name: String, connectIfOff: Bool = false, offeredGeneration: String? = nil, wanted: (@MainActor () -> Bool)? = nil,
                       finished: ((Bool) -> Void)? = nil) {
        guard setup.profiles.contains(where: { $0.name == name }) else { finished?(false); return }
        autoSwitch.pickedByHand()
        // Any request still waiting (one by network included) is superseded, even by choosing the profile in use.
        let id = UUID()
        profileSwitchID = id
        if setup.profile == name {
            if connectIfOff && vpn.state.phase != .on { connect(observeKey: false) }
            finished?(false)
            return
        }
        refusedProfile = nil
        var changesProfile = true
        guarded({ [weak self] s in
            let running = self?.vpn.state.phase == .on && self?.vpn.state.runState.standIn == RunState.StandIn.none ? self?.vpn.running : nil
            let engine = running == nil ? nil : self?.vpn.profileSwitchEngine
            changesProfile = s.beginProfileSwitch(name, id: id, running: running, engine: engine)
        }, targets: [.profile], after: { [weak self] _, _ in
            self?.forgetMoves()
            guard let self, self.profileSwitchID == id, self.setup.pendingSwitch?.id == id else { return }
            if self.vpn.state.phase != .on, connectIfOff { self.connect(observeKey: false) }
        }, valid: { [weak self] in
            guard let self, self.profileSwitchID == id, changesProfile, wanted?() ?? true else { return false }
            return offeredGeneration == nil || self.profileGeneration == offeredGeneration
        }, finished: finished ?? { _ in })
    }

    /// Edit › Undo and Redo of app and website moves name the profile they were made in: once another is in use (a
    /// switch, by hand or by network, or one rolled back), they are dropped, so none lands on a profile it wasn't made in.
    private func forgetMoves() {
        MoveHistory.generation += 1
        for w in NSApp.windows { w.undoManager?.removeAllActions() }
    }

    /// Switches profile by network while connected (Profiles › Switch by Itself).
    let autoSwitch = AutoSwitchWatch()

    @ObservationIgnored private var profileWatcher: ChangeObserver?
    @ObservationIgnored private var lastProfileError: String?
    @ObservationIgnored private var lastProfileBlocked: [String: String] = [:]
    @ObservationIgnored private var lastProfileNotice: String?

    /// Follows a switch saved before a quit as well as one made in this session, without idle polling.
    private func watchProfileSwitch() {
        profileWatcher = ChangeObserver(read: { [weak self] in
            guard let self else { return }
            _ = self.setup
            _ = self.store.unsaved
            _ = self.vpn.state
            _ = self.vpn.tunnel.status
            _ = self.vpn.tunnel.statusLoaded
            _ = self.vpn.profileSwitchEngine
            _ = self.notice
        }, reconcile: { @MainActor [weak self] in self?.resolveProfileSwitch() })
        profileWatcher?.start()
    }

    private func resolveProfileSwitch() {
        let state = vpn.state
        if state.phase == .on { store.nudge { Nudges.connectedDay($0, now: .now) } }
        if let error = state.error, error != lastProfileError { AccessibilityNotification.Announcement(error).post() }
        for id in state.blocked.keys.sorted() where state.blocked[id] != lastProfileBlocked[id] {
            if let reason = state.blocked[id] {
                let name = (state.runState.appliedSetup ?? setup).label(id)
                AccessibilityNotification.Announcement("Apps on \(name) are blocked: \(reason)").post()
            }
        }
        if let notice, notice != lastProfileNotice { AccessibilityNotification.Announcement(notice).post() }
        lastProfileError = state.error; lastProfileBlocked = state.blocked; lastProfileNotice = notice
        guard !store.setupStandIn, let pending = setup.pendingSwitch else { switchingProfile = nil; return }
        let status = vpn.tunnel.status
        let stopped = vpn.tunnel.statusLoaded && (status == .disconnected || status == .invalid)
            && state.phase != .connecting && state.phase != .on
        let decision = pending.decide(current: setup, running: vpn.profileSwitchEngine != nil ? state.runState.appliedSetup : nil,
            refused: state.runState.refusedSetup, standIn: state.runState.standIn, stopped: stopped)
        switchingProfile = decision == .waiting && state.phase == .on ? pending.target : nil
        switch decision {
        case .waiting: break
        case .applied, .stopped, .superseded:
            if decision == .applied || decision == .stopped {
                AccessibilityNotification.Announcement("Switched to \(pending.target)").post()
            }
            store.update { if $0.pendingSwitch?.id == pending.id { $0.pendingSwitch = nil } }
        case .refused:
            guard state.runState.standIn == .none, let ran = state.runState.appliedSetup else { return }
            store.update { s in
                guard s.pendingSwitch?.id == pending.id else { return }
                pending.rollback(&s, fallback: ran)
                s.pendingSwitch = nil
            }
            forgetMoves()
            refusedProfile = pending.target
            AccessibilityNotification.Announcement("Couldn't switch to \(pending.target). \(setup.profile ?? "Your previous setup") is still in use.").post()
        }
    }

    // MARK: Routes

    /// Adds a route for `loc` (or reuses one already exiting there) and returns its id.
    @discardableResult
    func addRoute(_ loc: Location) -> String {
        if let r = setup.routes.first(where: { !$0.imported && $0.loc.ident == loc.ident }) { return r.id }
        let id = newId("r", taken: setup.routes.map(\.id))
        store.update { $0.routes.append(Route(id: id, loc: loc, hue: $0.nextHue)) }
        return id
    }

    /// Points route `id` at a provider location, dropping any imported source it had.
    /// `filter`, when given, is set in the same change (`.some(nil)` = as set for the provider in Settings): nothing
    /// changes if the limit question is answered with Cancel. `completion` says whether the change was made.
    /// The route keeps its Via (the entry stays whatever the exit is); `via`, when given, sets it in the same change.
    func setLocation(_ id: String, _ loc: Location, filter: Bool?? = nil, via: ViaChoice? = nil, completion: @escaping (Bool) -> Void = { _ in }) {
        guarded({ s in
            guard let i = s.routes.firstIndex(where: { $0.id == id }) else { return }
            let r = s.routes[i]
            s.routes[i] = r.changingLocation(to: loc)
            if let filter { s.routes[i].filter = filter }
            if let via { (s.routes[i].via, s.routes[i].viaNative) = via.applied(to: r) }
        }, targets: [.location(id)], finished: completion)
    }

    /// Route `id` goes through route `entry` first (`native`: as one tunnel, by the provider's own multi-hop), or straight
    /// to its server when `entry` is nil.
    func setVia(_ id: String, _ entry: String?, native: Bool = false) {
        guarded({ s in
            guard let i = s.routes.firstIndex(where: { $0.id == id }) else { return }
            (s.routes[i].via, s.routes[i].viaNative) = (entry, entry != nil && native)
        }, targets: [.location(id)])
    }

    func renameRoute(_ id: String, _ name: String) {
        guard id != DIRECT, id != BLOCK, let route = setup.route(id) else { return }
        if let own = route.own { renameServer(own, name); return }
        // A proxy server is renamed everywhere it is used, as a saved server is, so My Servers names it the same.
        if let item = route.socks5?.item { renameProxy(item, name); return }
        edit(id) { $0.rename(name) }
    }

    func removeRoute(_ id: String) { store.update { $0.removeRoute(id) } }

    func setDefault(_ id: String) {
        guarded({ s in
            guard id == DIRECT || s.route(id) != nil else { return }
            s.defaultRoute = id
        }, targets: [.defaultRoute])
    }

    /// The app that runs route `id`'s proxy on this Mac (`Setup.setProxyApp`); with `makeDefault` the route becomes the
    /// default in the same change.
    func setProxyApp(_ id: String, _ app: String, makeDefault: Bool) {
        guarded({ $0.setProxyApp(id, app, makeDefault: makeDefault) }, targets: makeDefault ? [.location(id), .defaultRoute] : [.location(id)])
    }

    /// `routeId` nil: the app follows the default. Any route, the default included, is the app's own choice, which a
    /// later change of the default never moves.
    func assign(_ app: String, _ routeId: String?) {
        #if DEBUG
        Log.info("assign", detail: "\(app) -> \(routeId ?? "default")") // traces unexpected changes while testing
        #endif
        guarded({ s in
            guard routeId == nil || routeId == DIRECT || routeId == BLOCK || s.route(routeId!) != nil else { return }
            s.apps[app] = routeId
            s.requireKillSwitchForBlocks()
        }, targets: [.app(app)], after: { [weak self] old, _ in
            self?.apps.reassigned([app])
            self?.askBlockScope(old.apps.values.contains(BLOCK))
        })
    }

    func addRouteForApp(_ app: String, _ loc: Location) {
        guarded({ s in
            let id = self.newId("r", taken: s.routes.map(\.id))
            let route = s.routes.first(where: { !$0.imported && $0.loc.ident == loc.ident })?.id ?? id
            if s.route(route) == nil { s.routes.append(Route(id: route, loc: loc, hue: s.nextHue)) }
            s.apps[app] = route
            s.requireKillSwitchForBlocks()
        }, targets: [.app(app)], after: { [weak self] _, _ in self?.apps.reassigned([app]) })
    }

    /// Block needs the kill switch (an app could otherwise bind to Wi-Fi itself and get round it). The first app blocked
    /// without it, or before the user has chosen its reach, asks: Internet, or Internet and home network. The window
    /// hosting the question opens if the block came from the menu bar panel; the choice is remembered once made.
    func askBlockScope(_ blockedBefore: Bool = false) {
        // The kill switch is already on (Internet) with any block: the question only offers the home level on top.
        guard !blockedBefore, setup.apps.values.contains(BLOCK), setup.prefs.killLevel != .home,
              !UserDefaults.standard.bool(forKey: Self.blockScopeAsked) else { return }
        Presentation.shared.blockScope = true
        AppDelegate.openMain()
    }

    /// The answer to the first-block question.
    func chooseBlockScope(_ level: KillLevel) {
        UserDefaults.standard.set(true, forKey: Self.blockScopeAsked)
        setPrefs { $0.killLevel = level }
    }

    static let blockScopeAsked = "blockScopeAsked"

    /// Moves apps to a route (nil = follow the default) in one change that Edit > Undo takes back, and Redo repeats.
    func move(_ apps: [String], to routeId: String?, undo: UndoManager?, completion: @escaping (Bool) -> Void = { _ in }) {
        let keys = Array(Set(apps))
        guard !keys.isEmpty else { completion(false); return }
        let change = Dictionary(uniqueKeysWithValues: keys.map { ($0, routeId) })
        let name = keys.count == 1 ? "Move App" : "Move \(keys.count) Apps"
        apply(change, after: { [weak self, weak undo] before, after, keys in
            guard let self, let undo, before.apps != after.apps else { return }
            _ = MoveHistory(before: AppMove.assignments(keys, in: before), after: AppMove.assignments(keys, in: after),
                undo: undo, name: name, submit: { [weak self] change, completed in
                    guard let self else { completed(false); return }; self.replay(change, completed: completed)
                })
        }, finished: completion)
    }

    /// Checks the remaining apps before saving them. The undo snapshot comes from the actual commit.
    private func apply(_ change: AppMove.Assignments, after: @escaping (Setup, Setup, [String]) -> Void, finished: @escaping (Bool) -> Void = { _ in }) {
        let ticket = routeEdits.begin(Set(change.keys.map { .app($0) }), move: true)
        nextLimitAsk()
        checkLimit({ [self] in AppMove.apply(routeEdits.remaining(change, in: ticket), to: &$0) }, ticket: ticket, after: { [weak self] old, new in
            guard let self else { return }
            let keys = Array(self.routeEdits.remaining(change, in: ticket).keys)
            self.apps.reassigned(keys)
            self.askBlockScope(old.apps.values.contains(BLOCK))
            after(old, new, keys)
        }, accepted: nil, valid: { true }, finished: finished)
    }

    private func replay(_ change: AppMove.Assignments, completed: @escaping (Bool) -> Void) {
        let ticket = routeEdits.begin(Set(change.keys.map { .app($0) }), preserving: moveReplays.tickets)
        nextLimitAsk()
        moveReplays.append(ticket) { [weak self] finished in
            guard let self else { completed(false); finished(); return }
            self.checkLimit({ [self] in AppMove.apply(routeEdits.remaining(change, in: ticket), to: &$0) }, ticket: ticket, after: { [weak self] old, _ in
                guard let self else { return }
                self.apps.reassigned(Array(self.routeEdits.remaining(change, in: ticket).keys))
                self.askBlockScope(old.apps.values.contains(BLOCK))
            }, accepted: nil, valid: { true }, finished: { applied in completed(applied); finished() })
        }
    }

    // MARK: Websites

    /// Adds a website (an address and every address under it) on a route, Direct or Blocked: one change Edit > Undo
    /// takes back, checked against the plan's limit like an app move. Returns why it can't be added, in the sheet's
    /// words, or nil when it goes ahead.
    @discardableResult
    func addSite(_ raw: String, to routeId: String, undo: UndoManager?, completion: @escaping (Bool) -> Void = { _ in }) -> String? {
        switch SiteEdits.check(raw, in: setup.sites, tailnet: Sites.tailnet(of: setup)) {
        case .empty: return "That isn't a website address"
        case .refused(let why): return why
        case .valid(let name):
            guard routeId == DIRECT || routeId == BLOCK || setup.route(routeId) != nil else { return "That route is gone" }
            changeSites([name: routeId], name: "Add Website", typed: raw, undo: undo, finished: completion)
            return nil
        }
    }

    /// Moves websites to a route, Direct or Blocked, in one undoable change.
    func moveSites(_ sites: [String], to routeId: String, undo: UndoManager?, completion: @escaping (Bool) -> Void = { _ in }) {
        // A name on the own network or in a Tailscale network can't be given another rule (only removed): said as Add
        // Website says it.
        let tailnet = Sites.tailnet(of: setup)
        for site in Set(sites).sorted() where setup.sites[site] != nil && setup.sites[site] != routeId {
            if let kind = Sites.ownNetwork(site, tailnet: tailnet) { warn(kind.refusal(site)) }
        }
        let keys = Set(sites).filter { setup.sites[$0] != nil && setup.sites[$0] != routeId && Sites.ownNetwork($0, tailnet: tailnet) == nil }
        guard !keys.isEmpty else { completion(false); return }
        changeSites(Dictionary(uniqueKeysWithValues: keys.map { ($0, routeId) }), name: keys.count == 1 ? "Move Website" : "Move \(keys.count) Websites", undo: undo, finished: completion)
    }

    /// Takes websites' rules away (they follow their apps again), in one undoable change.
    func removeSites(_ sites: [String], undo: UndoManager?) {
        let keys = Set(sites).filter { setup.sites[$0] != nil }
        guard !keys.isEmpty else { return }
        changeSites(Dictionary(uniqueKeysWithValues: keys.map { ($0, String?.none) }), name: keys.count == 1 ? "Remove Website" : "Remove \(keys.count) Websites", undo: undo)
    }

    /// As `apply` for apps: a website on a route not in use yet activates it, so the plan's limit is asked about first.
    /// `typed`: an Add's address as typed, validated again in full against the setup the change is committed to.
    private func changeSites(_ change: SiteEdits.Assignments, name: String, typed: String? = nil, undo: UndoManager?, finished: @escaping (Bool) -> Void = { _ in }) {
        let ticket = routeEdits.begin(Set(change.keys.map { .site($0) }), move: true)
        nextLimitAsk()
        let valid = { [weak self] () -> Bool in
            guard let self else { return false }
            let remaining = self.routeEdits.remainingSites(change, in: ticket)
            return self.sitesAllowed(remaining, typed: remaining.isEmpty ? nil : typed, faithful: false)
        }
        checkLimit({ [self] in SiteEdits.apply(routeEdits.remainingSites(change, in: ticket), to: &$0) }, ticket: ticket, after: { [weak self, weak undo] old, new in
            guard let self, let undo, old.sites != new.sites else { return }
            let keys = Array(self.routeEdits.remainingSites(change, in: ticket).keys)
            _ = MoveHistory(before: SiteEdits.assignments(keys, in: old), after: SiteEdits.assignments(keys, in: new),
                undo: undo, name: name, submit: { [weak self] change, completed in
                    guard let self else { completed(false); return }; self.replaySites(change, completed: completed)
                })
        }, accepted: nil, valid: valid, finished: finished)
    }

    /// Whether a website change still holds against the setup as it is now (`SiteEdits.refusal`); if not, says why, so
    /// the change fails as refused instead of passing as made.
    private func sitesAllowed(_ change: SiteEdits.Assignments, typed: String?, faithful: Bool) -> Bool {
        guard let why = SiteEdits.refusal(change, in: setup, typed: typed, faithful: faithful) else { return true }
        warn(why)
        return false
    }

    private func replaySites(_ change: SiteEdits.Assignments, completed: @escaping (Bool) -> Void) {
        let ticket = routeEdits.begin(Set(change.keys.map { .site($0) }), preserving: moveReplays.tickets)
        nextLimitAsk()
        moveReplays.append(ticket) { [weak self] finished in
            guard let self else { completed(false); finished(); return }
            // Undo and Redo put back exactly what was there, a rule on an own-network name included (a restored Block).
            self.checkLimit({ [self] in SiteEdits.apply(routeEdits.remainingSites(change, in: ticket), to: &$0, faithful: true) }, ticket: ticket,
                after: { _, _ in }, accepted: nil,
                valid: { [weak self] in self?.sitesAllowed(self?.routeEdits.remainingSites(change, in: ticket) ?? [:], typed: nil, faithful: true) ?? false },
                finished: { applied in completed(applied); finished() })
        }
    }

    func setFilter(_ id: String, _ on: Bool?) { edit(id) { $0.filter = on } }
    /// An own server's internet check, as the user chose it (no longer following its config). Nothing the engine runs
    /// changes: the connection's health checks read it from the running setup once that has taken the edit.
    func setCheckInternet(_ id: String, _ on: Bool) { edit(id) { if $0.imported && $0.tsExit == nil { $0.checkInternet = on } } }

    func setOpt(_ provider: String, _ key: String, _ value: String, offered: ProviderOption? = nil) {
        guard let option = offered ?? Providers.get(provider)?.option(key), option.key == key, option.accepts(value) else { return }
        store.update { $0.opts[provider, default: [:]][key] = value }
        if option.affectsCountries { refreshCountries(provider) }
    }

    func toggleFavorite(_ loc: Location) {
        store.update { s in
            // Matched by identity, so favourites saved with older ids are found (and dropped) too.
            let key = loc.favKey
            if s.favorites.contains(where: { $0.favKey == key }) { s.favorites.removeAll { $0.favKey == key } }
            else {
                var saved = key
                saved.pinned = loc.pinned
                s.favorites.append(saved)
            }
        }
    }

    func setPrefs(_ f: (inout Prefs) -> Void) { store.update { f(&$0.prefs) } }
    func setHome(_ f: (inout Home) -> Void) { store.update { f(&$0.home) } }

    /// Statistics on or off; while off nothing is recorded.
    func setStats(_ on: Bool) { setPrefs { $0.stats = on } }

    private func edit(_ id: String, _ f: (inout Route) -> Void) {
        store.update { s in if let i = s.routes.firstIndex(where: { $0.id == id }) { f(&s.routes[i]) } }
    }

    // MARK: Own servers

    /// Saves one of the user's own servers; with a target ("" new route, "app:<key>" or a route id) that route uses it too.
    func importServer(_ target: String?, _ server: OwnServer, secrets: [String] = []) {
        var s = server
        s.id = newId("s", taken: setup.servers.map(\.id))
        store.update { $0.servers.append(s) }
        if let target { useServer(target, s) }
        if !secrets.isEmpty { clearClipboardAfterSave(secrets) }
    }

    /// Saves a proxy server added in its sheet: its password into the keychain, then route `target` through it
    /// (`Setup.useProxy`), then the pasted link off the clipboard once the setup is written. Nil when saved; otherwise
    /// why not, and nothing changed.
    func addProxy(_ target: String, _ p: PendingProxy, keepDefault: Bool = false) -> String? {
        if let password = p.password, !Socks5Secrets.set(p.profile.item, password) { return "Couldn't save the password in Keychain. Try again." }
        useProxy(target, p.profile, keepDefault: keepDefault)
        if !p.secrets.isEmpty { clearClipboardAfterSave(p.secrets) }
        return nil
    }

    /// Route `target` exits through a saved proxy server `p` (its password already kept); returns the route id.
    @discardableResult
    func useProxy(_ target: String, _ p: Socks5Profile, keepDefault: Bool = false) -> String {
        let fresh = newId("r", taken: setup.routes.map(\.id))
        let signedIn = Set(accounts.keys)
        var id = fresh
        store.update { s in id = s.useProxy(target, p, id: fresh, signedIn: signedIn, keepDefault: keepDefault) }
        return id
    }

    /// Route `target` exits through saved server `s`; returns the route id.
    @discardableResult
    func useServer(_ target: String, _ s: OwnServer, via: ViaChoice? = nil) -> String {
        let before = setup.route(target)
        return addImported(target) {
            $0.wg = s.wg; $0.ovpn = s.ovpn; $0.ss = s.ss; $0.own = s.id
            // An own server has no provider multi-hop: a choice made here is two tunnels.
            if let via { ($0.via, $0.viaNative) = before.map { via.applied(to: $0, native: false) } ?? (via.entry, false) }
        }
    }

    /// Renames a saved server and every route using it.
    func renameServer(_ id: String, _ name: String) {
        let n = String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(40))
        guard !n.isEmpty else { return }
        store.update { s in
            for i in s.servers.indices where s.servers[i].id == id { s.servers[i].wg?.name = n; s.servers[i].ovpn?.name = n; s.servers[i].ss?.name = n }
            for i in s.routes.indices where s.routes[i].own == id { s.routes[i].wg?.name = n; s.routes[i].ovpn?.name = n; s.routes[i].ss?.name = n }
        }
    }

    /// Removes a saved server and the routes using it; their apps follow the default route.
    func removeServer(_ id: String) {
        store.update { $0.removeServer(id) }
        resetIfEmpty()
    }

    func renameProxy(_ item: String, _ name: String) { store.update { $0.renameProxy(item, name) } }

    /// Removes a proxy server and the routes using it, as `removeServer` does.
    func removeProxy(_ item: String) {
        store.update { $0.removeProxy(item) }
        resetIfEmpty()
    }

    /// Gives an imported source to a route and returns its id: see `Setup.addImported`, which also decides whether the
    /// new route becomes the default.
    @discardableResult
    func addImported(_ target: String, _ source: (inout Route) -> Void) -> String {
        let fresh = newId("r", taken: setup.routes.map(\.id))
        let signedIn = Set(accounts.keys)
        var id = fresh
        store.update { s in id = s.addImported(target, id: fresh, signedIn: signedIn, source) }
        return id
    }

    /// Tailscale runs one exit node at a time: an existing exit route is retargeted instead of adding another. True if
    /// one was. `ip` is the node's tailnet address; `name` is only for display.
    @discardableResult
    func addTsExit(_ target: String, ip: String, name: String?) -> Bool {
        let old = setup.routes.first { $0.tsExit != nil }
        store.update { s in for i in s.routes.indices where s.routes[i].tsExit != nil { s.routes[i].tsExit = ip; s.routes[i].tsName = name } }
        if let t = setup.route(target), t.tsExit == nil { addImported(target) { $0.tsExit = ip; $0.tsName = name } }
        else if let old { if target.hasPrefix("app:") { assign(String(target.dropFirst(4)), old.id) } }
        else { addImported(target) { $0.tsExit = ip; $0.tsName = name } }
        return old != nil
    }

    /// Skips providers: Tailscale becomes the only network feature.
    func useTailscaleOnly() {
        let noProviders = accounts.isEmpty
        store.update { $0.useTailscaleOnly(noProviders: noProviders) }
    }

    // MARK: Tailscale

    private(set) var browserAttempt: TailscaleBrowserSetup.Attempt?
    @ObservationIgnored private var browserSetupTimeout: Task<Void, Never>?
    private var browserSetupStop: Task<Void, Never>?
    private var tailscaleIdentityChange: Int?

    func startTailscaleSignIn(_ choice: TsLogin.SignInChoice) {
        guard !signingOutAll, vpn.state.phase != .connecting else { return }
        vpn.endKeyWait()
        if choice == .browser || !setup.tailscale {
            store.update { TsLogin.prepareSignIn(choice, in: &$0) }
        }
        if vpn.state.phase != .on { connect(observeKey: false) }
    }

    func canStartTailscaleBrowserSetup(_ feature: TailscaleBrowserSetup) -> Bool {
        guard feature.enabled, browserAttempt == nil, browserSetupStop == nil, store.pause == nil,
              vpn.state.phase == .on || (store.disclosed && store.termsAccepted) else { return false }
        return feature.choice(hasSavedKey: setup.home.tsAuthKey != nil, phase: vpn.state.phase,
                              held: store.isHeld, standIn: store.setupStandIn, wipePending: store.extensionWipePending,
                              signingOut: signingOutAll || tailscaleIdentityChange != nil) != nil
    }

    func startTailscaleBrowserSetup(_ feature: TailscaleBrowserSetup) {
        guard canStartTailscaleBrowserSetup(feature) else { return }
        let previous = vpn.state.tsLoginUrl
        let rollback = TailscaleBrowserSetup.Rollback(phase: vpn.state.phase, hadHomeAccess: setup.home.tailscale)
        vpn.endKeyWait()
        store.update { TailscaleBrowserSetup.prepare(in: &$0) }
        let attempt = TailscaleBrowserSetup.Attempt(previous: previous, identity: store.tailscaleTimerIdentity,
                                                    operation: identityEpoch, rollback: rollback)
        browserAttempt = attempt
        if rollback.stopVPN {
            let generation = browserSetupVPNGeneration
            Task {
                // Connect claims the next generation on this actor before its first wait. The checks here
                // also exclude the stand-in setup that Connect can refuse before it claims a generation.
                guard browserSetupIsCurrent(attempt.id), vpn.state.phase == .off, store.pause == nil,
                      browserSetupVPNGeneration == generation,
                      browserAttempt?.beginVPNStart(after: generation) == true else { return }
                await vpn.connect()
            }
        }
        browserSetupTimeout = Task {
            do { try await Task.sleep(for: .seconds(45)) } catch { return }
            settleTailscaleBrowserSetup(attempt.id)
        }
    }

    func browserSetupIsCurrent(_ id: UUID, claimed: Bool = false) -> Bool {
        guard let attempt = browserAttempt, attempt.id == id,
              !store.isHeld, !store.setupStandIn, !store.extensionWipePending else { return false }
        return attempt.isCurrent(identity: store.tailscaleTimerIdentity, operation: identityEpoch,
                                 enabled: setup.home.tailscale, hasSavedKey: setup.home.tsAuthKey != nil,
                                 status: browserSetupStatus, signingOut: signingOutAll,
                                 pausePending: store.pause != nil || vpn.state.phase == .paused, claimed: claimed)
    }

    func claimTailscaleBrowserSetup(_ id: UUID, link: String) -> String? {
        let ready = browserSetupIsCurrent(id) && vpn.browserOpenContext(for: link) != nil
        return browserAttempt?.claim(link, ready: ready, operation: identityEpoch)
    }

    private var browserSetupStatus: TailscaleStatus? {
        vpn.state.phase == .on && store.pause == nil ? TailscaleStatus(vpn.state.tsState) : nil
    }

    // The operation generation changes across Connect, Disconnect and Pause. Reloads within a run can
    // change the other two parts of engineEpoch without giving the run to another operation.
    private var browserSetupVPNGeneration: Int { vpn.engineEpoch[0] }

    func settleTailscaleBrowserSetup(_ id: UUID) {
        guard let attempt = browserAttempt, attempt.id == id else { return }
        if attempt.shouldFinish(operation: identityEpoch, enabled: setup.home.tailscale,
                                hasSavedKey: setup.home.tsAuthKey != nil,
                                storeReady: !store.isHeld && !store.setupStandIn && !store.extensionWipePending,
                                status: browserSetupStatus) {
            finishTailscaleBrowserSetup(id)
        } else {
            cancelTailscaleBrowserSetup(id)
        }
    }

    private func takeTailscaleBrowserSetup(_ id: UUID?) -> TailscaleBrowserSetup.Attempt? {
        // Avoid publishing a change for an old callback or an already ended attempt.
        var pending = browserAttempt
        guard let attempt = TailscaleBrowserSetup.Attempt.take(from: &pending, matching: id) else { return nil }
        browserAttempt = pending
        browserSetupTimeout?.cancel()
        browserSetupTimeout = nil
        return attempt
    }

    func finishTailscaleBrowserSetup(_ id: UUID) {
        _ = takeTailscaleBrowserSetup(id)
    }

    func cancelTailscaleBrowserSetup(_ id: UUID? = nil) {
        guard let attempt = takeTailscaleBrowserSetup(id) else { return }
        if attempt.shouldRestoreAccess(identity: store.tailscaleTimerIdentity, enabled: setup.home.tailscale),
           !store.isHeld, !store.setupStandIn, !store.extensionWipePending {
            store.update {
                guard attempt.identity == store.tailscaleTimerIdentity else { return }
                attempt.rollback.restoreAccess(in: &$0)
            }
        }
        func ownsRun() -> Bool {
            attempt.shouldStopVPN(generation: browserSetupVPNGeneration, phase: vpn.state.phase, pausePending: store.pause != nil)
        }
        if ownsRun() {
            browserSetupStop = Task {
                defer { browserSetupStop = nil }
                if ownsRun() {
                    await vpn.disconnect()
                }
            }
        }
    }

    private func beginTailscaleIdentityChange() -> Int {
        cancelTailscaleBrowserSetup()
        identityEpoch += 1
        tailscaleIdentityChange = identityEpoch
        return identityEpoch
    }

    private func finishTailscaleIdentityChange(_ epoch: Int) {
        if tailscaleIdentityChange == epoch { tailscaleIdentityChange = nil }
    }

    var tailscaleKeyEditorContext: TsLogin.KeyEditorContext? {
        guard !signingOutAll, !store.setupStandIn, !store.extensionWipePending, vpn.state.phase != .paused else { return nil }
        return .init(server: setup.home.tsControlUrl, identity: store.tailscaleTimerIdentity, operation: identityEpoch)
    }

    /// A new control server or auth key means a new node: the old one logs out of its tailnet if it can (the engine must
    /// be running for that). An unrelated engine can keep running. `url` is normalised (`TsLogin.controlUrl`).
    func setTailscaleServer(_ url: String?, authKey: String?, openedFor editor: TsLogin.KeyEditorContext? = nil) async {
        guard !signingOutAll, vpn.state.phase != .paused else { return }
        if let editor {
            guard !Task.isCancelled, tailscaleKeyEditorContext == editor else { return }
        }
        // A key is for the server the sheet showed, even if another edit landed before its task ran.
        if authKey != nil, !TsLogin.sameServer(setup.home.tsControlUrl, url) { return }
        if setup.refusesTailscaleServerChange(to: url) { warn(Setup.refusedServerChange); return }
        guard let (url, key) = TsLogin.change(url: setup.home.tsControlUrl, key: setup.home.tsAuthKey, to: url, authKey: authKey)
        else { return }
        let epoch = beginTailscaleIdentityChange()
        defer { finishTailscaleIdentityChange(epoch) }
        if let stop = browserSetupStop { await stop.value }
        guard epoch == identityEpoch, !signingOutAll else { return }
        if authKey == nil, vpn.state.phase == .on {
            let old = setup.home
            func usesTailscale() -> Bool? { vpn.routing?.tailscale ?? vpn.running?.tailscale }
            func current() -> Bool {
                identityEpoch == epoch && !signingOutAll && !store.extensionWipePending && !store.isHeld &&
                    setup.home == old && vpn.state.phase != .paused && !Task.isCancelled
            }
            // Coordinate with reloads. Only the extension can prove that neither the live nor sealed
            // configuration uses the old identity. Remove it before saving the new server, even on quit.
            let result = await vpn.steady { _ -> TailscaleServerChange.Outcome? in
                if self.vpn.state.phase == .paused { return .superseded }
                if self.store.extensionWipePending || self.store.isHeld { return nil }
                return await TailscaleServerChange.whileUnused(
                    phase: { self.vpn.state.phase }, usesTailscale: usesTailscale,
                    isCurrent: current,
                    refuses: { self.setup.refusesTailscaleServerChange(to: url) },
                    erase: {
                        return await self.vpn.tunnel.resetUnusedIdentity {
                            current() && !self.setup.refusesTailscaleServerChange(to: url) &&
                                self.vpn.state.phase == .on && usesTailscale() == false
                        }
                    },
                    apply: {
                        var applied = false
                        self.store.update { s in
                            guard s.home == old else { return }
                            applied = s.applyTailscaleCredentials(url: url, key: nil, pastedKey: false)
                        }
                        if applied {
                            self.vpn.clearTailscaleDevices()
                            self.store.tsSuffix = nil
                            self.store.forgetNodeTest()
                        }
                        return applied
                    })
            }
            guard let outcome = result, identityEpoch == epoch, !signingOutAll else { return }
            switch outcome {
            case nil: break
            case .refused:
                warn(Setup.refusedServerChange)
                return
            case .identityUnavailable:
                if vpn.state.phase == .paused { return }
                if vpn.state.phase == .on, usesTailscale() == false {
                    warn(Setup.serverChangeNeedsVPNOff)
                    return
                }
            case .applied, .superseded: return
            }
        }
        await changeTailscale(to: (url, key), pastedKey: authKey, epoch: epoch)
    }

    /// Turns Tailscale off, drops its exit routes (their apps follow the default) and logs this Mac out of the tailnet.
    func signOutTailscale() {
        guard !signingOutAll else { return }
        let epoch = beginTailscaleIdentityChange()
        // Kept so a quit lets it finish (bounded by the caller): the VPN stop and the old exit routes aren't skipped.
        tailscaleSignOutTask = Task {
            defer { finishTailscaleIdentityChange(epoch) }
            if let stop = browserSetupStop { await stop.value }
            guard epoch == identityEpoch, !signingOutAll else { return }
            await changeTailscale(to: nil, epoch: epoch)
        }
    }

    private func changeTailscale(to credentials: (url: String?, key: String?)?, pastedKey: String? = nil, epoch: Int) async {
        Presentation.shared.cancelWidgetRoute()
        // Recorded before any wait: a quit from here on still erases the old identity before the next start.
        vpn.requestErase()
        if credentials == nil { store.clearTailscaleSignOutCredentials() }
        let reconnect = vpn.state.phase == .on || vpn.state.phase == .connecting
        let loggedOut = await leaveTailnet()
        var savedKeyIdentity: Int?
        if let credentials {
            let outcome = await TailscaleServerChange.afterLogout(
                isCurrent: { epoch == self.identityEpoch },
                refuses: { self.setup.refusesTailscaleServerChange(to: credentials.url) },
                stop: { await self.vpn.disconnect() },
                apply: {
                    var applied = false
                    self.store.update { s in
                        applied = s.applyTailscaleCredentials(url: credentials.url, key: credentials.key, pastedKey: pastedKey != nil)
                    }
                    if applied, pastedKey != nil { savedKeyIdentity = self.store.tailscaleCredentialIdentity }
                    return applied
                },
                reconnect: {
                    if reconnect { await self.vpn.connect() }
                }
            )
            guard epoch == identityEpoch else { return }
            if outcome == .refused { warn(Setup.refusedServerChange) }
            guard outcome == .applied else { return }
            tailscaleLeft(loggedOut)
            store.tsSuffix = nil
            store.forgetNodeTest()
            if let pastedKey { clearClipboardAfterSave([pastedKey]) }
        } else {
            // A newer identity operation can take over during logout or disconnect.
            guard epoch == identityEpoch else { return }
            await vpn.disconnect()
            guard epoch == identityEpoch else { return }
            // Routing stays in place until the VPN has stopped.
            store.update { $0.dropTailscale() }
            store.tsSuffix = nil
            store.forgetNodeTest()
            tailscaleLeft(loggedOut)
        }
        // The old node's identity: erased now, or before the VPN next starts, so the new server never sees it.
        let erased = await eraseExtension()
        if reconnect, credentials != nil || signedIn, epoch == identityEpoch {
            let observes = TsLogin.KeyWait.observesSavedReconnect(identity: savedKeyIdentity, current: store.tailscaleCredentialIdentity,
                                                            erased: erased == .erased)
            let key = observes ? vpn.selectKeyWait() : nil
            await vpn.connect(observeKey: key)
        }
        if credentials == nil { resetIfEmpty(erase: false) }
    }

    func importHomeWireGuard(_ text: String) -> String? {
        do {
            var p = try WgConf.parse(text, name: "Home")
            p.allowedIps = p.allowedIps.compactMap(Compiler.canonical)
            setHome { $0.wg = p }
            clearClipboardAfterSave([text])
            return nil
        } catch { return (error as? Fail)?.errorDescription ?? "Not a WireGuard config" }
    }

    // MARK: Helpers

    /// Activation can come many times a minute (the menu bar panel, ⌘Tab): a rescan every 30 s at most is enough.
    /// - Parameter changed: a folder, a disk or a launch said something changed: rescan even if one ran moments ago.
    private func refreshApps(changed: Bool = false) {
        guard store.disclosed, rescans.start(changed: changed, now: .now) else { return }
        Task {
            dropUninstalled(await apps.load())
            scanAgain(retries.scanned(apps.pending, now: .now))
            if rescans.finished() { refreshApps(changed: true) }
        }
    }

    /// A bundle being copied in raises no further event once its folder entry is there: scanned again at `due`.
    private func scanAgain(_ due: Date?) {
        guard due != retry?.due else { return }
        retry?.task.cancel()
        retry = due.map { due in
            (due, Task {
                // Cancelled: a later scan set another time (or none). Not run now.
                do { try await Task.sleep(for: .seconds(max(0, due.timeIntervalSinceNow))) } catch { return }
                guard !Task.isCancelled else { return }
                retry = nil
                refreshApps(changed: true)
            })
        }
    }

    /// Changes come in bursts (an installer, a disk image opening): one rescan shortly after the first, not one each.
    private func appsChanged() {
        guard appsSoon == nil else { return }
        appsSoon = Task {
            try? await Task.sleep(for: .seconds(rescans.delay(now: .now)))
            appsSoon = nil
            refreshApps(changed: true)
        }
    }

    /// A routed app's start from a copy its patterns miss, and any app's start at a place a routed app is remembered at
    /// (it has taken that place), rescan: the rest cost a dictionary lookup or two.
    private func launched(_ id: String, _ bundle: URL, _ executable: URL?) {
        let displaced = apps.started(id, bundle: bundle)
        let routed = setup.apps[id] != nil && apps.launched(id, bundle: bundle, executable: executable)
        if displaced || routed { appsChanged() }
    }

    /// With Tailscale set up, the node leaves its tailnet (only possible while the engine runs it). Nil = not asked;
    /// false = couldn't, so the device lingers in the admin console. An exit route no app uses counts too: the engine
    /// then runs no Tailscale, but the identity stays.
    private func leaveTailnet() async -> Bool? {
        guard setup.tailscaleConfigured else { return nil }
        guard vpn.state.phase == .on else { return false }
        return await EngineLink.call(timeout: 15) { $0.tailscaleLogout(Compiler.tsTag, reply: $1) } ?? false
    }

    /// The extension's copy of the setup and its Tailscale identity; the app's own are already gone.
    @discardableResult
    private func eraseExtension(while still: (() -> Bool)? = nil) async -> Connection.EraseOutcome {
        let outcome = await vpn.eraseExtension(while: still)
        if outcome == .failed {
            warn("unbraid's network extension didn't answer, so the copy of your setup it keeps isn't erased yet. unbraid erases it before it starts another connection.")
        }
        return outcome
    }

    private func tailscaleLeft(_ loggedOut: Bool?) {
        if loggedOut == false { warn("Couldn't log this Mac out of its tailnet (that needs the VPN on). If it was signed in, remove it in the tailnet's admin console.") }
    }

    /// Releases what a sign-in registered, once: a provider sign-out that ran while Sign Out of Everything waited on the
    /// VPN has already released that session, and a second release would fail and warn for nothing.
    /// Claimed before the first wait, so of two overlapping releases only the first calls the provider and warns; the
    /// other waits for its outcome.
    private func release(_ p: any Provider, _ blob: String, rememberFailure: Bool = false) async -> Bool {
        let digest = releaseKey(p.id, blob)
        if let running = releases[digest] { _ = await running.value; return true }
        let mullvad = p as? Mullvad
        let generation = rememberFailure ? mullvad?.releaseGeneration : nil
        let task = Task {
            if let mullvad { return await mullvad.signOut(blob, rememberingAt: generation) }
            return await p.signOut(blob)
        }
        releases[digest] = task
        return await task.value
    }

    /// Remembered per session, not per account: one stored again by a sign-in (a provider whose sign-in gives the same
    /// session twice) is forgotten then, so its next sign-out releases it again.
    private func releaseKey(_ provider: String, _ blob: String) -> String { provider + ":" + Running.fingerprint(blob) }

    /// The name a provider gave this Mac's device, when it names them at random (Mullvad): the one to remove by hand.
    private func deviceName(_ provider: String, _ blob: String) -> String? {
        provider == "mullvad" ? (try? Mullvad.account(blob))?.deviceName.flatMap { $0.isEmpty ? nil : $0 } : nil
    }

    private func unreleased(_ names: [String], device: String? = nil) {
        let list = names.joined(separator: ", ")
        let which = device.map { " The device is named \($0)." } ?? ""
        warn("Couldn't release this Mac's device slot at \(list). Remove it in your \(list) account\(names.count > 1 ? "s" : "").\(which)")
    }

    // MARK: Connections other apps hold

    /// Separate tunnels unbraid runs now to `provider`: those with a link installed, none while the VPN is off. Nil when
    /// the running record can't be read to tell.
    private func ownTunnels(_ provider: String) async -> Int? {
        guard vpn.state.phase == .on, let running = vpn.running else { return 0 }
        guard let record = await Running.load(), record.setup == running else { return nil }
        let servers = vpn.state.servers
        return Limits.running(running, provider, links: record.links.filter { servers[$0.key] == $0.value.server })
    }

    /// What the provider counts in use for this account, every app's (nil where it doesn't say), kept for the warning before
    /// a change. Dropped when unbraid's own tunnels changed while it was asked: the figure is then about neither.
    @discardableResult
    func countInUse(_ id: String) async -> Int? {
        guard let account = accounts[id], let provider = Providers.get(id) else { return nil }
        guard let own = await ownTunnels(id) else { return nil }
        // The account is looked at again right before it is used: a sign-out meanwhile sends nothing.
        guard accounts[id] == account else { return nil }
        let all = (try? await provider.inUse(account)) ?? nil
        let after = await ownTunnels(id)
        guard accounts[id] == account else { return nil }
        Limits.counted(id, account: account, all: all, own: own, ownAfter: after ?? -1)
        return all
    }

    private func retryAirCleanup() {
        guard !store.isHeld, !signingOutAll else { return }
        var active: Set<AirCleanup.Record> = []
        if let blob = accounts["airvpn"], let account = try? AirVpn().keyAccount(blob), account.ownDevice == true,
           let key = account.apiKey, let id = account.deviceId { active.insert(.init(key: key, id: id)) }
        Task.detached(priority: .utility) { await AirVpn().retryCleanup(excluding: active) }
    }

    private func warn(_ text: String) { notice = [notice, text].compactMap { $0 }.joined(separator: "\n") }

    /// Nothing left to route through: the VPN stops, the extension's sealed copy (which holds the keys just signed out
    /// of) is erased, and the first-run screen shows. The setup stays (routes, app choices, Home WireGuard) for the next
    /// sign-in; only Sign Out of Everything forgets it. However it got empty: the last sign-out, two at once, a removed
    /// server, a sign-in that was waited for and failed.
    /// A sign-in under way is never cancelled by another provider's sign-out: the stop waits for it, and only happens if
    /// it fails too.
    private func resetIfEmpty(erase: Bool = true) {
        let nothing = { [weak self] () -> Bool in
            guard let self, !self.signedIn else { return false }
            guard self.signing.isEmpty else { self.resetWaiting = true; return false }
            return true
        }
        guard nothing() else { return }
        // Checked again when it runs, and once more when the VPN's queue is ours: a sign-in may have started in between.
        // Something set up and started meanwhile keeps its connection; the erase then waits for the next start, which
        // does it first.
        Task {
            guard nothing() else { return }
            // Recorded before any wait (a quit still erases before the next start), and only once the reset is going
            // ahead: the request makes a connect under way give way, and nothing would take over its state otherwise.
            if erase {
                Presentation.shared.cancelWidgetRoute()
                vpn.requestErase()
            }
            await store.forgetBadCopies()
            if erase { await eraseExtension(while: nothing) } else { await vpn.disconnect(while: nothing) }
        }
    }

    /// An uninstalled app must not keep its route (and a tunnel) alive for good: `gone` are those missing long enough,
    /// with the route they had (never Block; see `AppPresence`). One moved meanwhile keeps its new route.
    private func dropUninstalled(_ gone: [String: String]) {
        guard gone.contains(where: { setup.apps[$0.key] == $0.value }) else { return }
        store.update { s in
            for (id, route) in gone where route != BLOCK && s.apps[id] == route { s.apps[id] = nil }
        }
    }

    private func clearClipboardAfterSave(_ secrets: [String]) {
        store.afterSave("setup") { [weak self] in secrets.forEach { self?.clearClipboardIf($0) } }
        store.confirmSetup { _ in }
    }

    /// Don't leave a secret on the clipboard for the next app to read: cleared only if the clip is exactly `secret`.
    func clearClipboardIf(_ secret: String) {
        let pb = NSPasteboard.general
        if clipboardContains(pb.string(forType: .string), secret: secret) { pb.clearContents() }
    }

    /// An app as statistics name it: its catalogue name, "unbraid", "Unknown app" (the engine didn't say), a program's
    /// file name (a path: tools and programs outside any app), or a removed app's last identifier component
    /// ("com.example.sync-tool" becomes "sync-tool").
    func appName(_ key: String) -> String {
        key == "?" ? "Unknown app" : key == Bundle.main.bundleIdentifier ? "unbraid" : apps.app(key)?.name ?? String(key.split(separator: ".").last ?? "")
    }

    private func newId(_ prefix: String, taken: [String]) -> String {
        while true {
            let id = prefix + UUID().uuidString.prefix(8).lowercased()
            if !taken.contains(id) { return id }
        }
    }
}

// MARK: - Backup

extension AppModel {
    /// Replaces this Mac's setup with a backup's (`Backup.plan`), worked out again from the setup at that moment, as one
    /// change through the same checks as any other; the engine follows it as it follows any change. Not undoable, and
    /// moves waiting on Undo are dropped: they name the setup it replaces.
    /// [held]: this Mac's proxy items with a password (`Socks5Secrets.held`), as the restore sheet worked its plan out with.
    func restoreBackup(_ content: Backup.Content, keepPrevious: Bool, held: Set<String>) {
        let now = Date.now
        // Every route either setup has, and with the profile every assignment: no edit still under way lands on top.
        let targets = Set([RouteEdits.Target.profile, .defaultRoute] + (setup.routes + content.setup.routes).map { .location($0.id) })
        // Proxy server passwords first, under the new items the backup's routes name (`Backup.read`), but none for a
        // proxy that keeps this Mac's item and password (`Backup.keptItems`). One the keychain didn't take leaves its route
        // waiting for it, and the restore says so; so does one left unwritten that this Mac's setup, changed meanwhile, uses.
        let written = Backup.passwords(content, onto: setup, held: held)
        let rejected = Set(written.filter { !Socks5Secrets.set($0.key, $0.value) }.map(\.key))
        let unwritten = Set(content.passwords.keys).subtracting(written.keys)
        guarded({ s in s = Backup.waiting(Backup.plan(onto: s, from: content, keepPrevious: keepPrevious, now: now, held: held, judge: false).setup,
                                          for: rejected.union(unwritten)) },
                targets: targets, after: { [weak self] _, new in
            let missing = rejected.union(unwritten.filter { item in new.routes.contains { $0.socks5?.item == item } })
            // Apps the backup routes that this Mac has never seen keep their choice a while (`AppPresence.restoreGrace`).
            UserDefaults.standard.set(now, forKey: AppPresence.restoredKey)
            MoveHistory.generation += 1
            for w in NSApp.windows { w.undoManager?.removeAllActions() }
            guard let self else { return }
            refusedProfile = nil
            autoSwitch.replaced()
            if missing.isEmpty { notice = [notice, BackupTexts.restoredNotice(signedIn: signedIn)].compactMap { $0 }.joined(separator: "\n") }
            else { warn("The backup was restored, but the keychain didn't keep \(missing.count) proxy server password(s). The apps on those routes are blocked until you enter them again.") }
        }, finished: { [weak self] applied in
            guard !applied, let self else { return }
            warn("The backup wasn't restored. Nothing changed.")
            // The passwords written go too, unless an earlier restore of the same backup uses them.
            for item in written.keys where !setup.routes.contains(where: { $0.socks5?.item == item }) { Socks5Secrets.set(item, nil) }
        })
    }

    /// Give a restored proxy its password before releasing any of the routes sharing its Keychain item.
    func giveProxyPassword(_ proxy: Socks5Profile, _ password: String) -> String? {
        guard !password.isEmpty else { return "Enter the password for this username." }
        store.reloadHeld()
        guard !store.setupStandIn, setup.proxyNeedsPassword(proxy.item) else { return "This proxy no longer needs a password here." }
        if let error = setup.writeProxyPassword(proxy, password, write: { Socks5Secrets.set(proxy.item, $0) }) { return error }
        store.update { $0.giveProxyPassword(proxy.item) }
        clearClipboardAfterSave([password])
        return nil
    }

    /// Gives own server `id`, restored without its keys, the config just imported (`Setup.refilled`), which unblocks its
    /// routes. Nil when done; otherwise why not.
    func refillServer(_ id: String, _ server: OwnServer, secrets: [String] = []) -> String? {
        guard let old = setup.servers.first(where: { $0.id == id }), old.keyless else { return "This server already has its config" }
        guard old.kind == server.kind else { return BackupTexts.wrongKind(server.kind, needs: old.kind) }
        guard setup.refilled(id, with: server) != nil else { return "Couldn't read that config" }
        store.update { s in if let r = s.refilled(id, with: server) { s = r } }
        if !secrets.isEmpty { clearClipboardAfterSave(secrets) }
        return nil
    }
}
