import Foundation

/// When the profile for the network the Mac is on is decided, as a plain state machine the watcher feeds. What it
/// follows:
///
/// - The Mac stays on one network until it has been offline for more than a moment while awake, or reaches a network
///   through another interface or IPv4 router (an arrival). Sleep is not a change by itself: after a wake the network
///   is read again and compared.
/// - On the same network nothing switches, except for a new rule for it or a profile picked by hand. Its routers
///   coming and going within what a remembered network holds keep it that network.
/// - A network that gives no acceptable reading within `AutoSwitch.unrecognisedAfter` (20 s) counts as one unbraid can't
///   recognise (the profile for any other network): one wait, for every case.
/// - A remembered network read after that (a router that answered late) is a decision like any other: its rule's
///   profile, unless a profile was picked by hand on this network since it was reached.
/// - A decision is made once per network and the profile its rule names, only while connected and not busy, once the
///   network has lasted `AutoSwitch.settle`; one the app couldn't make (`unapplied`) is owed again.
/// - A profile picked by hand belongs to the network the Mac is on at that moment (known, still being read, or
///   unrecognised) and holds until the Mac leaves it or comes back after more than a moment offline; no later reading
///   of that network replaces it, only a new rule for it. Picked offline, it is for no network.
///
/// - A Wi-Fi with a profile of its own by name (`NetworkRules.wifiKey`) goes by that name instead of its router, and
///   needs no router reading. The name may arrive after the network: that redoes what was decided by itself, never a
///   profile picked by hand. A move from one named Wi-Fi to another is a new network for a pick.
///
/// Kept in memory only: after a restart the first connect decides again. Times are on the continuous clock.
nonisolated struct AutoSwitchRun: Equatable, Sendable {
    typealias Instant = ContinuousClock.Instant

    /// What the watcher knows of the network: offline (no usable Wi-Fi or cable), or reached through `place` (the
    /// interface and its IPv4 router, the only thing that tells networks without a fingerprint apart), with its
    /// routers' fingerprints or still without.
    enum Reading: Equatable, Sendable {
        case offline
        case reading(place: String = "")
        case mark(String, place: String = "")

        var place: String? {
            switch self { case .offline: nil; case .reading(let p), .mark(_, let p): p }
        }
    }

    enum Event: Equatable, Sendable {
        case network(Reading)
        /// The Wi-Fi the Mac is on, as far as its name can be read; nil on a cable, without a name or without permission.
        /// Sent with the network reading it belongs to, after it.
        case wifi(WifiNetwork?)
        /// The Mac is going to sleep (true) or woke (false).
        case sleep(Bool)
        case connected(Bool)
        case rules(NetworkRules, renaming: ProfileRename? = nil)
        /// The names of the saved profiles, sent before the rules: they tell a rename from a rule set to another profile.
        case profiles([String])
        /// A profile was chosen by hand (the menu bar, the window, Control Center, Shortcuts).
        case pickedByHand
        /// The whole setup was replaced (a restore): what was decided or waiting is retired, and the rule for this network is
        /// followed again from the start.
        case replaced
        /// The switch asked for decision `generation` wasn't made (the connection or the network changed meanwhile).
        case unapplied(Int)
        /// Nothing may be decided now: a profile switch is still pending, or the setup is a stand-in.
        case busy(Bool)
        /// The time asked for has passed.
        case timer
    }

    struct ProfileRename: Equatable, Sendable {
        let old: String
        let new: String
    }

    enum Action: Equatable, Sendable {
        /// No timer is needed.
        case nothing
        /// Look again at that moment (the timer, replacing any other).
        case wait(Instant)
        /// Decide now on network `mark`; `acted` is what was decided on before, for `AutoSwitch.decide`.
        case decide(mark: String, acted: AutoSwitch.Acted?)
    }

    private(set) var reading = Reading.offline
    private(set) var wifi: WifiNetwork?
    private(set) var connected = false
    private(set) var rules: NetworkRules
    private(set) var busy = false
    private(set) var profiles: [String] = []
    /// Since when the network, the connection and the profile for this network have been as they are.
    private(set) var since: Instant
    /// Since when this network has been read without an acceptable reading, and how long it may last.
    private(set) var waiting: Instant
    /// Where the Mac is: its interface and the last IPv4 router seen on it on this network (a router not known yet
    /// never stands in for a different one).
    struct Place: Equatable, Sendable {
        var interface: String
        var router: String?
        /// Whether a reading at `p` may be this place.
        func admits(_ p: String) -> Bool {
            let (i, r) = Self.split(p)
            return i == interface && (r == nil || router == nil || r == router)
        }
        static func split(_ p: String) -> (String, String?) {
            let parts = p.split(separator: "|", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            let r = parts.count > 1 && !parts[1].isEmpty ? parts[1] : nil
            return (parts.first ?? "", r)
        }
    }
    private(set) var place: Place?
    /// While offline: when the Mac went, and whether it slept since.
    private(set) var offlineAt: Instant?
    private(set) var slept = false
    /// The Mac went to sleep while online: the next reading is compared, not taken as an arrival.
    private(set) var asleep = false
    /// This network has given an acceptable reading since it was reached.
    private(set) var read = false
    /// The remembered network a fresh reading on this network named on its own: a reading that two remembered networks
    /// would fit (a shared router, the other away) stays this one. Needs a reading again after more than a moment
    /// offline.
    private(set) var resolved: String?
    /// What was last decided on for this network (nil after an arrival: nothing yet).
    private(set) var acted: AutoSwitch.Acted?
    private var retryOnProfiles = false
    /// Counts decisions and hand picks: a report of a switch not made is about the decision it names only.
    private(set) var generation = 0
    /// A profile was picked by hand on this network: nothing is decided here until the Mac leaves it.
    private(set) var picked = false
    /// The Wi-Fi name the pick was made under, once one is known: another name is another network for it.
    private var pickedName: String?

    init(rules: NetworkRules, now: Instant = .now) { self.rules = rules; since = now; waiting = now }

    /// The network decisions are about: a remembered network by its own name (the one a fresh reading here named, while
    /// its routers come and go), else the reading, `AutoSwitch.unrecognised` once a reading has waited too long; nil
    /// while offline or still waiting.
    func here(at now: Instant) -> String? {
        if reading != .offline, let key = rules.wifiKey(wifi) { return key }
        return router(at: now)
    }

    /// `here` by the router alone: what the window marks as the network you're on.
    func router(at now: Instant) -> String? {
        switch reading {
        case .offline: nil
        case .mark(let m, _): rules.identity(m, preferring: resolved)
        case .reading: now >= waiting + AutoSwitch.unrecognisedAfter ? AutoSwitch.unrecognised : nil
        }
    }

    mutating func handle(_ event: Event, now: Instant = .now) -> Action { handle([event], now: now) }

    mutating func refused(_ g: Int) {
        if g == generation, acted != nil, !picked { retryOnProfiles = true }
    }

    static func hasSavedProfile(_ setup: Setup) -> Bool {
        setup.profiles.contains { $0.name == setup.profile }
    }

    func wantsSwitch(_ name: String, on mark: String, generation: Int, storedRules: NetworkRules,
                     setup: Setup, now: Instant = .now) -> Bool {
        // A rules edit can change the network's identity before the watcher sees it.
        self.generation == generation && rules.switchesAs(storedRules) && here(at: now) == mark && rules.profile(on: mark) == name
            && Self.hasSavedProfile(setup)
    }

    /// Save a copy and report whether it replaced a saved selection.
    static func saveAs(_ name: String, in setup: inout Setup) -> Bool {
        let previous = setup.profile
        let wasSaved = hasSavedProfile(setup)
        setup.saveAs(name)
        return wasSaved && setup.profile != previous
    }

    /// Cancel an owed retry before the profile list changes. The caller records the hand pick in the same update.
    mutating func prepareSaveAsPick(waitingForSwitch: Bool) -> Bool {
        guard waitingForSwitch || retryOnProfiles else { return false }
        retryOnProfiles = false
        return true
    }

    /// Several things that changed together, taken in before anything is decided: a switch never starts on a state
    /// half taken in (connected, but not yet seen as busy).
    mutating func handle(_ events: [Event], now: Instant = .now) -> Action {
        for event in events {
            switch event {
            case .network(let r): network(r, now)
            case .sleep(let s):
                asleep = s
                if s, offlineAt != nil { slept = true }
            case .connected(let c): if c != connected { connected = c; since = now }
            case .rules(let r, let rename):
                if let rename {
                    // Compare any other edits with the rules as they would be after the rename alone.
                    rules.renamed(rename.old, to: rename.new)
                    if acted?.profile == rename.old { acted?.profile = rename.new }
                }
                // Trusting a Wi-Fi for "Pause on trusted Wi-Fi" is no rule for profiles.
                guard !r.switchesAs(rules) else { rules = r; break }
                // A rename of the profile what was decided names: the decision follows the new name.
                if let a = acted, let old = a.profile, let new = r.profile(on: a.mark), old != new,
                   !profiles.contains(old), profiles.contains(new) {
                    var renamed = rules
                    renamed.renamed(old, to: new)
                    if renamed == r { acted?.profile = new; rules = r; break }
                }
                // Otherwise only a new profile for this network is a change here, and it applies over a hand pick
                // (while the network is still being read, any change might be one).
                if let here = here(at: now) {
                    // By the rules as they will be: a name given or taken away may change what this network goes by.
                    let there = reading == .offline ? nil : r.wifiKey(wifi)
                    let next = there ?? (rules.wifiKey(wifi) == nil ? here : router(at: now) ?? here)
                    if r.profile(on: next) != rules.profile(on: here) { since = now; picked = false }
                } else { picked = false }
                rules = r
            case .wifi(let w):
                guard w != wifi else { break }
                let before = rules.wifiKey(wifi), after = rules.wifiKey(w)
                wifi = w
                // Another name than the pick's ends the pick, with a rule of its own or without (also after a short gap
                // offline).
                if rules.byName, let name = w?.name {
                    if let at = pickedName, !at.utf8.elementsEqual(name.utf8) {
                        picked = false; pickedName = name; since = now
                    } else if after != nil { pickedName = name }
                }
                if before != after { since = now }
            case .pickedByHand:
                retryOnProfiles = false
                generation += 1
                picked = reading != .offline
                pickedName = wifi?.name
                if let here = here(at: now) { acted = AutoSwitch.Acted(mark: here, rules: rules) }
            case .replaced:
                retryOnProfiles = false
                generation += 1
                acted = nil
                picked = false
                since = now
            case .unapplied(let g):
                // Owed again, after the settle time, unless something newer was decided or picked meanwhile.
                if g == generation, acted != nil { acted = nil; retryOnProfiles = false; since = now }
            case .busy(let b): busy = b
            case .profiles(let p):
                if p != profiles, retryOnProfiles { acted = nil; retryOnProfiles = false }
                profiles = p
            case .timer: break
            }
        }
        return next(now)
    }

    /// A reading (see the type's principles): the same network or an arrival, and how long a missing reading may wait.
    private mutating func network(_ r: Reading, _ now: Instant) {
        guard r != reading else { return }
        let before = reading
        // Still waiting on the same network, only its router address now known: the same wait goes on.
        if case .reading = before, case .reading(let p) = r, let at = place, at.admits(p) {
            reading = r
            if let router = Place.split(p).1 { place?.router = router }
            return
        }
        reading = r
        since = now
        guard let p = r.place else {
            wifi = nil
            if before != .offline { offlineAt = now; slept = asleep }
            return
        }
        // A network decided on by its routers is compared by them after any time offline; one without is left by it.
        let identified = acted.map { $0.mark != AutoSwitch.unrecognised } ?? false
        let gap = offlineAt.map { now - $0 }
        let moment = gap.map { $0 <= AutoSwitch.blip } ?? true
        let same = place.map { $0.admits(p) && (moment || slept || asleep || identified) } ?? false
        offlineAt = nil; slept = false
        let (interface, router) = Place.split(p)
        if !same {
            retryOnProfiles = false
            acted = nil; picked = false; pickedName = nil; read = false; resolved = nil; wifi = nil
            place = Place(interface: interface, router: router)
        } else if let router { place?.router = router }
        // Back after more than a moment: what was decided stays to compare with, but which remembered network this is
        // takes a fresh reading.
        if !moment { resolved = nil; read = false; picked = false }
        switch r {
        case .mark(let m, _):
            read = true
            // The network this one is already resolved as stays while the reading fits it.
            if let n = rules.network(m, preferring: resolved) { resolved = n.id }
            // Taken for a network unbraid couldn't recognise, and its routers answer at last for none remembered: the
            // same network still, by its own reading now.
            let id = rules.identity(m, preferring: resolved)
            if same, case .reading = before, acted?.mark == AutoSwitch.unrecognised, !rules.known.contains(where: { $0.id == id }) { acted?.mark = id }
        // The one wait for an acceptable reading.
        case .reading: waiting = now
        case .offline: break
        }
    }


    private mutating func next(_ now: Instant) -> Action {
        guard connected, !rules.isEmpty else { return .nothing }
        let due: Instant
        switch reading {
        case .offline: return .nothing
        case .mark: due = since + AutoSwitch.settle
        // A Wi-Fi with its own rule needs no router to be told by.
        case .reading: due = rules.wifiKey(wifi) != nil ? since + AutoSwitch.settle : max(since + AutoSwitch.settle, waiting + AutoSwitch.unrecognisedAfter)
        }
        if now < due { return .wait(due) }
        // Decided once it settles (`busy(false)` comes back here).
        guard !busy, let here = here(at: now) else { return .nothing }
        // A hand pick holds on this network, whatever its reading turns out to be: what is known of it is noted, nothing
        // is decided.
        if picked { acted = AutoSwitch.Acted(mark: here, rules: rules); return .nothing }
        // What was decided here was not a remembered network: this network read again without an answer is still it.
        // (A decision made by a Wi-Fi's name says nothing about the routers, so it never counts as that.)
        if here == AutoSwitch.unrecognised, let a = acted, !NetworkRules.isName(a.mark), !rules.known.contains(where: { $0.id == a.mark }),
           a.profile == rules.profile(on: here) { return .nothing }
        let decided = AutoSwitch.Acted(mark: here, rules: rules), was = acted
        acted = decided
        guard was != decided else { return .nothing }
        retryOnProfiles = false
        generation += 1
        return .decide(mark: here, acted: was)
    }
}

extension AutoSwitchRun {
    /// Whether the setup after a switch needs more connections than a provider allows, counted against what other apps hold (where the provider says) and nothing of unbraid's own in use:
    /// a switch the app would ask about (its limit question) is never started by itself, where no one is there to answer.
    static func over(_ next: Setup, others: (String) -> Int = { _ in 0 }, limits: (String) -> Limit?) -> Bool {
        Limits.over(Setup(routes: [], defaultRoute: DIRECT), next, others: others, limits: limits) != nil
    }
}
