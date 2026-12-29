import Foundation
import CryptoKit

// The pure half of local statistics: day and hour numbers, roll-up sums, reconciling the engine's
// per-connection events, the live window, the read model the Stats views draw, and number formatting. No I/O and no
// libbox, so all of it is unit tested (Tests/StatsMathTests.swift). Stats.kt and StatsScreen.kt's View, ported.

// MARK: - Plain values

/// Bytes sent and received.
nonisolated struct Traffic: Hashable, Sendable {
    var up: Int64 = 0
    var down: Int64 = 0
    var total: Int64 { up + down }
    static func + (a: Traffic, b: Traffic) -> Traffic { Traffic(up: a.up + b.up, down: a.down + b.down) }
}

/// The busiest second per day and exit, download and upload apart (bits/s and when, in ms).
nonisolated struct Peak: Hashable, Sendable {
    var down: Int64 = 0
    var downAt: Int64 = 0
    var up: Int64 = 0
    var upAt: Int64 = 0
}

/// One saved speed test: speeds in bits/s, `idle` is the ping in ms.
nonisolated struct TestResult: Hashable, Sendable {
    var at: Int64
    var exit: String
    var via: String
    var server: String
    var ip: String
    var down: Int64
    var up: Int64
    var idle: Int
    var busyDown = 0
    var busyUp = 0
    var grp: Int64? = nil
    var n = 0
}

/// A stretch of protected or paused time, in ms.
nonisolated struct Span: Hashable, Sendable {
    var start: Int64
    var end: Int64
    var paused: Bool
}

/// An exit's label as it was when used, kept so history survives renames and removed routes.
nonisolated struct StoredExit: Hashable, Sendable {
    var id: String
    var code: String
    var name: String
    var hue: Int
    var via: String
}

/// An exit as the views show it: the route's current look if it still exists, else the label it had when used.
nonisolated struct ExitInfo: Hashable, Sendable, Identifiable {
    /// Which colour to draw it in: a route's hue, or one of the neutral tones (route colours mean exits only).
    enum Tone: Hashable, Sendable { case route(Int), neutral, direct, faint }
    var id: String
    var code: String
    /// The exit's base label; `name` adds "(older data)" when it is an earlier path.
    var title: String
    var via: String
    var tone: Tone
    var viaMark = false
    var older = false
    /// A standalone pin whose provider shares one host name across servers.
    var sharedPin = false
    /// A stored label, not a current route: each test still names the server it measured.
    var storedOnly = false

    init(id: String, code: String, name: String, via: String, tone: Tone, viaMark: Bool = false) {
        self.init(id: id, code: code, title: name, via: via, tone: tone, viaMark: viaMark)
    }

    init(id: String, code: String, title: String, via: String, tone: Tone, viaMark: Bool = false,
         older: Bool = false, sharedPin: Bool = false, storedOnly: Bool = false) {
        self.id = id; self.code = code; self.title = title; self.via = via; self.tone = tone
        self.viaMark = viaMark; self.older = older; self.sharedPin = sharedPin; self.storedOnly = storedOnly
    }

    var name: String { label(title) }
    /// Standalone pins can share a history ID. Only a test of the same server belongs on today's pin.
    func otherPin(_ t: TestResult) -> Bool { sharedPin && !t.server.isEmpty && t.server != title }
    /// A stored exit keeps only its last label. Each test still has the server it measured.
    func forTest(_ t: TestResult) -> ExitInfo {
        if otherPin(t) || (storedOnly && !t.server.isEmpty && StatsMath.sharedHostNames.contains(t.via)) {
            var c = self; c.title = t.server; return c
        }
        return self
    }
    func label(_ server: String) -> String { older ? "\(server) (older data)" : server }

    static func == (a: ExitInfo, b: ExitInfo) -> Bool {
        a.id == b.id && a.code == b.code && a.name == b.name && a.via == b.via && a.tone == b.tone && a.viaMark == b.viaMark
            && a.sharedPin == b.sharedPin && a.storedOnly == b.storedOnly // they decide how a test is named
    }
    func hash(into h: inout Hasher) {
        h.combine(id); h.combine(code); h.combine(name); h.combine(via); h.combine(tone); h.combine(viaMark); h.combine(sharedPin); h.combine(storedOnly)
    }
}

nonisolated struct ExitBytes: Hashable, Sendable { var exit: String; var bytes: Traffic }
nonisolated struct AppBytes: Hashable, Sendable { var app: String; var exit: String; var bytes: Int64 }
nonisolated struct ServerBytes: Hashable, Sendable { var name: String; var bytes: Int64 }

/// The last 60 one-second samples of download per exit (bits/s), plus the current totals; only while watched.
nonisolated struct Live: Hashable, Sendable {
    var down: [String: [Float]] = [:]
    var downNow: Int64 = 0
    var upNow: Int64 = 0
    /// Download through Direct, for its page's graph. Kept apart from `down`, so the totals and the per-exit charts
    /// stay about the exits.
    var direct: [Float] = []
    /// Direct right now (bits/s), for the menu bar's figures, which count all traffic unbraid sees.
    var directDownNow: Int64 = 0
    var directUpNow: Int64 = 0
    /// Captured before waiting in the statistics mailbox. A replay or reset isn't a live zero.
    var sampledAt: ContinuousClock.Instant?

    struct Session: Hashable, Sendable {
        let connected: Date
        let id = UUID()
    }
    private(set) var session: Session?
    private(set) var generation: Int?

    mutating func stamp(_ session: Session?, generation: Int, received: ContinuousClock.Instant?) {
        self.session = session
        self.generation = generation
        sampledAt = received
    }

    func belongs(to current: Session?, connected: Date, generation: Int) -> Bool {
        session?.connected == connected && session == current && self.generation == generation
    }
}

nonisolated struct MenuRates: Equatable, Sendable {
    static let expiry: Duration = .seconds(3)
    let down: String
    let up: String

    static func active(phase: Snapshot.Phase, recording: Bool, enabled: Bool) -> Bool {
        enabled && recording && phase == .on
    }

    init?(_ live: Live, since: ContinuousClock.Instant, now: ContinuousClock.Instant) {
        guard let sample = live.sampledAt, sample >= since, sample <= now,
              sample.duration(to: now) < Self.expiry else { return nil }
        guard live.downNow >= 0, live.upNow >= 0 else { return nil }
        // All traffic unbraid sees, Direct included (as a system meter shows it): what the exits carry plus Direct.
        down = Self.text(live.downNow + live.directDownNow)
        up = Self.text(live.upNow + live.directUpNow)
    }

    // Leave room for standard status controls on smaller screens and beside the camera housing.
    static func fits(available: CGFloat) -> Bool { available >= 360 }

    var accessible: String { "Download \(Self.spoken(down)), upload \(Self.spoken(up))" }

    static func spoken(_ value: String) -> String {
        if value == "<1 kb/s" { return "less than 1 kilobit per second" }
        if value == "999+ Gb/s" { return "over 999 gigabits per second" }
        return value.replacingOccurrences(of: "kb/s", with: "kilobits per second")
            .replacingOccurrences(of: "Mb/s", with: "megabits per second")
            .replacingOccurrences(of: "Gb/s", with: "gigabits per second")
    }

    /// The same decimal bits per second as the open panel, with a bounded width for the menu bar.
    static func text(_ bits: Int64) -> String {
        if bits >= 1_000_000_000_000 { return "999+ Gb/s" }
        if bits >= 999_500_000 { return Units.mbps(Double(bits) / 1000) + " Gb/s" }
        if bits > 0 && bits < 1_000 { return "<1 kb/s" }
        let (amount, unit) = Units.rateParts(Double(max(0, bits)))
        return amount + (unit == "Mbps" ? " Mb/s" : " kb/s")
    }
}

nonisolated enum Period: Int, CaseIterable, Sendable {
    case day, week, month
    var label: String { ["Day", "Week", "Month"][rawValue] }

    /// The first and last day number (see `StatsMath.dayOf`) of the period that contains `today`; weeks start on Monday.
    func range(today: Int64) -> (from: Int64, to: Int64) {
        switch self {
        case .day: return (today, today)
        case .week: let monday = today - Int64(StatsMath.weekday(today)); return (monday, monday + 6)
        case .month:
            let c = StatsMath.civil(today)
            let first = today - Int64(c.d - 1)
            return (first, first + Int64(StatsMath.monthLength(c.y, c.m)) - 1)
        }
    }
}

/// What the hub and the sections read for one period (StatsScreen.kt's View), loaded off the main thread.
nonisolated struct StatsView: Sendable, Equatable {
    /// First and last day number of the period.
    var from: Int64
    var to: Int64
    var exits: [String: ExitInfo]
    /// Largest first.
    var byExit: [ExitBytes]
    var total: Traffic
    /// Bars of the usage chart (24 hours, or one per day) and their labels.
    var columns: [[String: Traffic]]
    var labels: [String]
    /// The bar for now.
    var selected: Int
    var apps: [AppBytes]
    /// The period's busiest seconds per exit.
    var peaks: [String: Peak]
    /// Download peaks by day number and exit.
    var dailyPeaks: [Int64: [String: Int64]]
    /// Each exit's fastest speed test in the period (by download).
    var tests: [String: TestResult]
    /// Exits with a speed test anywhere in retained history.
    var testedExits: Set<String>
    /// Hours protected per day: this week's seven days, and the last 13 weeks (91 days from `heatStart`; -1 = future).
    var week: [Float]
    var weekMs: Int64
    var heat: [Float]
    /// Day number of the heat map's first day (a Monday).
    var heatStart: Int64

    /// An exit's best speed test in the period.
    func fastestDown(_ exit: String) -> Int64 { tests[exit]?.down ?? 0 }

    /// The five busiest apps on an exit and the remaining apps.
    func appLane(_ exit: String) -> (top: [AppBytes], rest: [AppBytes]) {
        let rows = apps.filter { $0.exit == exit && $0.bytes > 0 }.sorted {
            $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.app < $1.app
        }
        return (Array(rows.prefix(5)), Array(rows.dropFirst(5)))
    }

    /// Bytes per provider, largest first.
    func byProvider() -> [(name: String, bytes: Int64)] {
        var sums: [String: Int64] = [:]
        for e in byExit { sums[StatsMath.providerOf(e.exit, exits[e.exit]), default: 0] += e.bytes.total }
        return sums.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }.map { ($0.key, $0.value) }
    }
}

/// Where `StatsMath.view` reads from: the stats file, in production.
nonisolated struct StatsSource {
    var exits: () -> [String: StoredExit]
    var perDay: (_ from: Int64, _ to: Int64) -> [Int64: [String: Traffic]]
    var perHour: (_ day: Int64) -> [Int64: [String: Traffic]]
    var apps: (_ from: Int64, _ to: Int64) -> [AppBytes]
    var peaks: (_ from: Int64, _ to: Int64) -> [(day: Int64, exit: String, peak: Peak)]
    var tests: () -> [TestResult]
    var spans: (_ fromMs: Int64, _ toMs: Int64) -> [Span]
}

// MARK: - Calendar, formatting, attribution

nonisolated enum StatsMath {
    /// The exit a speed test's traffic counts to (`StatsContext.testExit`): a test of a Tailscale exit node counts to the
    /// node only once the switch to it landed (`switchedOn`, the engine it landed on) and while that engine still runs
    /// (`engine`), never before the switch nor from an engine that restarted since; any other exit counts as tested.
    static func testExit(_ exit: String?, switchedOn: [Int]?, engine: [Int]) -> String? {
        guard let exit else { return nil }
        guard exit.hasPrefix(tsNode) else { return exit }
        return switchedOn == engine ? exit : nil
    }

    static let hour: Int64 = 3_600_000
    /// Exit id of the home network (Tailscale and the home WireGuard).
    static let home = "home"
    /// Exit ids of Tailscale exit nodes tested without a route: this and the node's tailnet IP.
    static let tsNode = "ts:"
    static let testsKept = 100
    static let sharedHostNames: Set<String> = Set(Providers.all.filter { LinkPicker.sharedHost($0.id) }.map { Providers.short($0.id) })

    /// A tunnel's usual probe name, with the route too when two routes use the same tunnel.
    static func combinedProbeUser(_ tag: String, _ exit: String, _ tags: [String: String]) -> String {
        tags.values.filter { $0 == tag }.count > 1 ? "\(tag)/\(exit)" : tag
    }

    /// The exit a probe connection carries: a shared tunnel names its route in the probe user, else the running test's
    /// single leg on that tunnel says which. Nil when two legs share the tunnel without a route in the user.
    static func testExitOn(_ tag: String?, user: String = "", testExit: String?, testTag: String?, testTags: [String: String]) -> String? {
        if let tag, !user.isEmpty, user.hasPrefix("\(tag)/") { return String(user.dropFirst(tag.count + 1)) }
        guard let tag else { return nil }
        return testTags[tag] ?? (tag == testTag ? testExit : nil)
    }

    /// The exit ordinary traffic through `tag` counts to while a Tailscale node test has moved the shared tunnel to the
    /// tested node. Only on Tailscale's tunnel; a route test doesn't move it. Home addresses and rules stay home in `exitOf`.
    static func nodeExitOn(_ tag: String?, testExit: String?) -> String? {
        guard let testExit, testExit.hasPrefix(tsNode), tag == Compiler.tsTag else { return nil }
        return testExit
    }

    /// Earliest time a replay may count from: never before recording began. Allows two seconds of overlap and keeps the
    /// earliest gap across retries until a replay lands.
    static func replayFrom(recordingStart: Int64, lastHeard: Int64, pending: Int64) -> Int64 {
        max(min(pending, lastHeard - 2_000), recordingStart)
    }

    /// The earliest time a subscription counts connections from: a fresh recording from when it was turned on (a
    /// download that began before the first snapshot keeps its opening bytes), a resubscription from the gap since it
    /// last heard (never before recording began).
    static func startCountFrom(recordingStart: Int64, lastHeard: Int64, pending: Int64, resubscribe: Bool) -> Int64 {
        resubscribe ? replayFrom(recordingStart: recordingStart, lastHeard: lastHeard, pending: pending) : recordingStart
    }

    static func combinedSelection(selected: Int, available: Int) -> (canStart: Bool, message: String?) {
        if available < 2 { return (false, "Two exits are needed to compare.") }
        if selected == 0 { return (false, "Select 2 more exits to start.") }
        if selected == 1 { return (false, "Select 1 more exit to start.") }
        if selected > 10 { return (false, "\(selected) selected. Deselect \(selected - 10) to start.") }
        return (true, nil)
    }

    /// What carried a route, for its history's label: the source, and an OpenVPN or Automatic protocol, whose history is apart
    /// ("AirVPN · OpenVPN TCP"). A route's own server shows its kind alone.
    static func via(_ r: Route) -> String {
        let protocolName = r.imported ? nil : ["openvpn_udp": "OpenVPN", "openvpn_tcp": "OpenVPN TCP", AutoProtocol.key: "Automatic"][r.loc.proto ?? ""]
        return [r.source, protocolName].compactMap { $0 }.joined(separator: " · ")
    }

    /// Identifies the carrier without keeping credentials in the statistics file.
    static func idOf(_ route: Route, setup: Setup? = nil) -> String {
        let l = route.loc
        var parts: [String]
        if let wg = route.wg { parts = ["wg", wg.endpoint, wg.publicKey] }
        else if let ov = route.ovpn {
            parts = ["ovpn"] + ovpnServers(ov.config)
        } else if let ss = route.ss { parts = ["ss", ss.server, String(ss.port)] }
        else if let ts = route.tsExit { parts = ["ts", ts] }
        else if let nb = route.nbExit { parts = ["nb", nb] }
        else { parts = [l.provider, l.countryCode ?? "", l.countryId.map(String.init) ?? "", l.cityId.map(String.init) ?? "", l.city ?? "", l.region ?? "", l.group ?? "", l.proto ?? "", l.pinned?.host ?? ""] }
        if route.via != nil || route.viaNative {
            parts += ["via", route.via ?? "", route.viaNative ? "1" : "0"]
            let entry = setup?.route(route.via)
            if let entry { parts.append(idOf(entry)) }
            // Servers sharing one host name are told apart by name, on either hop. Only those: every other history, and
            // a single hop's, keeps its id.
            func server(_ hop: Route?) -> String? {
                guard let hop, !hop.imported, let pin = hop.loc.pinned, LinkPicker.sharedHost(hop.loc.provider) else { return nil }
                return pin.name
            }
            if let name = server(entry) { parts += ["entry", name] }
            if let name = server(route) { parts += ["exit", name] }
        }
        let digest = SHA256.hash(data: Data(parts.joined(separator: "\u{0}").utf8))
        return route.id + "@" + digest.prefix(5).map { String(format: "%02x", $0) }.joined()
    }

    /// The server directives outside inline blocks, including the default port and protocol.
    static func ovpnServers(_ config: String) -> [String] {
        var block: String?, remotes: [String] = [], port: String?, proto: String?
        for raw in config.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if let open = block { if line == "</\(open)>" { block = nil }; continue }
            if line.hasPrefix("<"), line.hasSuffix(">"), !line.hasPrefix("</") {
                block = String(line.dropFirst().dropLast()); continue
            }
            var words: [String] = [], word = "", quote: Character?, escaped = false, active = false
            for c in line {
                if escaped { word.append(c); escaped = false; active = true; continue }
                if c == "\\" { escaped = true; active = true; continue }
                if let q = quote { if c == q { quote = nil } else { word.append(c) }; continue }
                if c == "\"" || c == "'" { quote = c; active = true; continue }
                if c.isWhitespace { if active { words.append(word); word = ""; active = false }; continue }
                if !active && (c == "#" || c == ";") { break }
                word.append(c); active = true
            }
            if active { words.append(word) }
            guard let first = words.first else { continue }
            let key = first.hasPrefix("--") ? String(first.dropFirst(2)) : first
            let args = Array(words.dropFirst())
            switch key {
            case "remote": remotes.append(args.joined(separator: " "))
            case "port", "rport": port = args.first
            case "proto": proto = args.first
            default: break
            }
        }
        return remotes + [port, proto].compactMap { $0 }
    }

    static func idOf(_ id: String, setup: Setup) -> String { setup.route(id).map { idOf($0, setup: setup) } ?? id }
    static func legacy(_ id: String) -> Bool { !id.contains("@") && id != home && id != DIRECT && !id.hasPrefix(tsNode) }
    static func routeId(_ id: String) -> String { String(id.split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false)[0]) }
    /// What the Speed Test page tests for a Stats exit (`idOf`): a Tailscale node as it is, a route by the running
    /// configuration's route with that identity; nil when it isn't running, so it is never swapped for another exit.
    static func speedTestExit(_ id: String, running: Setup) -> String? {
        if id.hasPrefix(tsNode) { return id }
        return matchingRoute(id, setup: running)?.id
    }

    static func matchingRoute(_ id: String, setup: Setup) -> Route? {
        setup.routes.first { idOf($0, setup: setup) == id }
    }

    static func historyRuns(_ rows: [TestResult]) -> [TestResult] {
        rows.filter { $0.grp == nil || $0.exit == "all" }
    }

    static func bestSingleTest(_ rows: [TestResult]) -> TestResult? {
        rows.lazy.filter { $0.grp == nil }.max { $0.down < $1.down }
    }

    static func historyLegs(_ run: TestResult, rows: [TestResult]) -> [TestResult] {
        guard run.exit == "all", let group = run.grp else { return [] }
        return rows.filter { $0.grp == group && $0.exit != "all" }
    }

    static let testMigration = ["ALTER TABLE test ADD COLUMN grp INTEGER", "ALTER TABLE test ADD COLUMN n INTEGER NOT NULL DEFAULT 0"]

    static func pruneCommands(now: Int64, today: Int64) -> [(String, [Int64])] {
        [
            ("DELETE FROM hourly WHERE h < ?", [(today - 8) * 24]),
            ("DELETE FROM daily WHERE d < ?", [today - 400]),
            ("DELETE FROM server WHERE d < ?", [today - 400]),
            ("DELETE FROM peak", []),
            ("DELETE FROM span WHERE start < ?", [now - 400 * 24 * hour]),
            ("DELETE FROM test WHERE COALESCE(grp, at) NOT IN (SELECT COALESCE(grp, at) FROM test GROUP BY COALESCE(grp, at) HAVING MAX(at) >= ? ORDER BY MAX(at) DESC LIMIT \(testsKept))", [now - 400 * 24 * hour]),
            ("DELETE FROM exit WHERE id NOT IN (SELECT exit FROM hourly UNION SELECT exit FROM daily UNION SELECT exit FROM server UNION SELECT exit FROM test WHERE exit IS NOT NULL)", []),
        ]
    }

    /// Saves tests at the first free time from the supplied start; a combined run keeps its offsets and group id.
    static func placeTests(_ tests: [TestResult], taken: Set<Int64>) -> [TestResult] {
        guard let first = tests.first else { return [] }
        var start = first.at
        while tests.indices.contains(where: { taken.contains(start + Int64($0)) }) { start += 1 }
        return tests.enumerated().map { i, t in
            var placed = t
            placed.at = start + Int64(i)
            if placed.grp != nil { placed.grp = start }
            return placed
        }
    }

    /// Local hour and day numbers, so "today" and "Monday" match the Mac's calendar.
    static func hourOf(_ ms: Int64, tz: TimeZone = .current) -> Int64 {
        (ms + Int64(tz.secondsFromGMT(for: Date(timeIntervalSince1970: Double(ms) / 1000))) * 1000) / hour
    }
    static func dayOf(_ ms: Int64, tz: TimeZone = .current) -> Int64 {
        let h = hourOf(ms, tz: tz)
        return h >= 0 ? h / 24 : -((-h + 23) / 24)
    }

    /// Civil date of a day number (days since 1970-01-01) and back; Howard Hinnant's algorithms.
    static func civil(_ day: Int64) -> (y: Int, m: Int, d: Int) {
        let z = day + 719_468
        let era = (z >= 0 ? z : z - 146_096) / 146_097
        let doe = z - era * 146_097
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let m = mp < 10 ? mp + 3 : mp - 9
        return (Int(yoe + era * 400 + (m <= 2 ? 1 : 0)), Int(m), Int(doy - (153 * mp + 2) / 5 + 1))
    }
    static func epochDay(_ y: Int, _ m: Int, _ d: Int) -> Int64 {
        let y = Int64(m <= 2 ? y - 1 : y)
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let doy = (153 * Int64(m > 2 ? m - 3 : m + 9) + 2) / 5 + Int64(d) - 1
        return era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
    }
    /// 0 = Monday … 6 = Sunday (1970-01-01 was a Thursday).
    static func weekday(_ day: Int64) -> Int { Int((((day + 3) % 7) + 7) % 7) }
    static func monthLength(_ y: Int, _ m: Int) -> Int {
        Int(epochDay(m == 12 ? y + 1 : y, m == 12 ? 1 : m + 1, 1) - epochDay(y, m, 1))
    }

    /// Local midnight of a day number, in ms (23 or 25 h days included: ask for the next day's start for the end).
    static func dayStartMs(_ day: Int64, tz: TimeZone = .current) -> Int64 {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = tz
        let c = civil(day)
        guard let noon = cal.date(from: DateComponents(year: c.y, month: c.m, day: c.d, hour: 12)) else { return day * 86_400_000 }
        return Int64(cal.startOfDay(for: noon).timeIntervalSince1970 * 1000)
    }
    static func date(ofDay day: Int64, tz: TimeZone = .current) -> Date { Date(timeIntervalSince1970: Double(dayStartMs(day, tz: tz)) / 1000) }

    /// Narrow weekday names, Monday first.
    static func dayNames(_ locale: Locale = .current) -> [String] {
        var cal = Calendar(identifier: .gregorian)
        cal.locale = locale
        let s = cal.veryShortStandaloneWeekdaySymbols
        return (0..<7).map { s[($0 + 1) % 7] }
    }

    // MARK: Formatting

    /// Java's `%.nf` rounds half up; C's does not.
    private static func fixed(_ x: Double, _ decimals: Int) -> String {
        let k = pow(10.0, Double(decimals))
        return String(format: "%.\(decimals)f", (x * k).rounded(.toNearestOrAwayFromZero) / k)
    }

    /// A byte count as a number and its unit: 1.2 GB, 340 MB, 12 kB.
    static func bytes(_ b: Int64) -> (String, String) {
        switch Double(b) {
        case 1e9...: (fixed(Double(b) / 1e9, 1), "GB")
        case 1e6...: (fixed(Double(b) / 1e6, 0), "MB")
        default: (fixed(Double(b) / 1e3, 0), "kB")
        }
    }
    static func bytesText(_ b: Int64) -> String { let t = bytes(b); return "\(t.0) \(t.1)" }

    /// A live speed: kbps under 1 Mbps so small transfers don't read as zero.
    static func rate(_ bps: Int64) -> (String, String) {
        if bps >= 1_000_000 { return (mbps(bps), "Mbps") }
        if bps >= 100 { let s = fixed(Double(bps) / 1e3, 0); return (s == "0" ? "0.1" : s, "kbps") }
        return ("0", "kbps")
    }
    static func mbps(_ bps: Int64) -> String {
        let x = Double(bps) / 1e6
        return x < 100 ? fixed(x, 1) : String(Int(x))
    }
    /// 3 h 20 m, or 45 m under an hour.
    static func hm(_ ms: Int64) -> String { let m = ms / 60_000; return m >= 60 ? "\(m / 60) h \(m % 60) m" : "\(m) m" }
    static func hmParts(_ ms: Int64) -> [(String, String)] {
        let m = ms / 60_000
        return m >= 60 ? [("\(m / 60)", "h"), ("\(m % 60)", "m")] : [("\(m)", "m")]
    }

    /// Under the day's count of pauses.
    static func pausesLabel(_ count: Int, ms: Int64) -> String {
        count == 0 ? "pauses" : "\(count == 1 ? "pause" : "pauses") · \(hm(ms))"
    }
    static func withOthers(_ n: Int) -> String { "with \(max(0, n - 1)) \(n == 2 ? "other" : "others")" }
    static func otherApps(_ n: Int) -> String { "\(n) other \(n == 1 ? "app" : "apps")" }

    /// The last reading and the peak of the last minute (samples in bits/s, one a second), even after the route has gone quiet.
    static func liveSummary(_ samples: [Float]) -> String {
        let peak = samples.max() ?? 0, ago = samples.count - 1 - (samples.firstIndex(of: peak) ?? samples.count - 1)
        return "Now \(Units.rate(Double(samples.last ?? 0))) · peak \(Units.rate(Double(peak)))" + (ago > 0 && peak > 0 ? " \(ago) s ago" : "")
    }

    /// The timeline's five labels: 00:00, 06:00, 12:00, 18:00 and the next midnight on the local clock, which are not
    /// a quarter of the day apart when the clock changes.
    static func journalTicks(_ day: Int64, tz: TimeZone = .current) -> [Int64] {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = tz
        let c = civil(day)
        return stride(from: 0, through: 24, by: 6).map { hour in
            cal.date(from: DateComponents(year: c.y, month: c.m, day: c.d, hour: hour)).map { Int64($0.timeIntervalSince1970 * 1000) } ?? dayStartMs(day, tz: tz)
        }
    }

    static let noSoloTest = "No test of this route alone in this period."
    /// The route speeds card when no route has a speed of its own: a run of all routes together is only in History.
    static func speedsNote(_ speeds: [Int64]) -> String? {
        speeds.allSatisfy { $0 == 0 } ? "No single-route tests this period. Tests of all routes together are in History." : nil
    }

    /// What 20 seconds of the run may use: each route's fastest solo test of the period `from`...`to` (day numbers),
    /// 500 Mbps each way where it has none.
    static func meteredEstimate(_ tests: [TestResult?], from: Int64, to: Int64, tz: TimeZone = .current, locale: Locale = .current) -> String {
        let missing = tests.count { $0 == nil }
        let bps = tests.reduce(Int64(0)) { $0 + ($1.map { $0.down + $0.up } ?? 1_000_000_000) }
        let f = DateFormatter()
        f.locale = locale
        f.timeZone = tz
        f.dateFormat = "d MMM"
        let first = f.string(from: date(ofDay: from, tz: tz))
        let dates = from == to ? first : "\(first)–\(f.string(from: date(ofDay: to, tz: tz)))"
        let assumed = "Assuming 500 Mbps each way for \(missing) \(missing == 1 ? "route" : "routes")"
        let basis = missing == 0 ? "Based on each route's fastest solo test (\(dates))"
            : missing == tests.count ? "No solo tests (\(dates)). \(assumed)"
            : "Based on the fastest solo tests (\(dates)). \(assumed) without one"
        return "About \(String(format: "%.1f", Double(bps) * 10 / 8 / 1e9)) GB in 20 seconds on this metered connection. \(basis)."
    }

    /// The overline of the hub: "TODAY · 20 OCT", or the week's or month's first and last day: "19–25 OCT", and
    /// "27 OCT – 2 NOV" for a week across two months.
    static func rangeLabel(_ p: Period, today: Int64, tz: TimeZone = .current, locale: Locale = .current) -> String {
        let f = DateFormatter()
        f.locale = locale
        f.timeZone = tz
        f.dateFormat = "d MMM"
        let (a, b) = p.range(today: today)
        let last = f.string(from: date(ofDay: b, tz: tz))
        switch p {
        case .day: return "Today · \(f.string(from: date(ofDay: today, tz: tz)))".uppercased()
        default:
            if civil(a).m != civil(b).m { return "\(f.string(from: date(ofDay: a, tz: tz))) – \(last)".uppercased() }
            return "\(civil(a).d)–\(last)".uppercased()
        }
    }

    /// The label an exit is stored under: its route as edited (a rename wins) or the home network as set up now, else
    /// the label captured when its traffic was counted (the route was removed since), else the one already stored (a
    /// route removed from the edited setup but still running keeps its last name), else the route the engine still runs,
    /// else the home network or a Tailscale node (its name while it is listed). Nil for anything else (Direct, Block, an
    /// unknown id).
    static func exitLabel(_ id: String, setup: Setup, running: Setup, tsNames: [String: String], captured: StoredExit?,
                          stored: StoredExit? = nil) -> StoredExit? {
        if let known = capturedLabel(id, setup: setup, tsNames: tsNames) { return known }
        if let captured { return captured }
        if let stored { return stored }
        if let r = matchingRoute(id, setup: running) { return StoredExit(id: id, code: r.code, name: r.choiceName, hue: r.hue, via: via(r)) }
        if id == home { return StoredExit(id: id, code: "HM", name: "Home network", hue: 3, via: homeVia(setup.home)) }
        if id.hasPrefix(tsNode) { return StoredExit(id: id, code: "TS", name: String(id.dropFirst(tsNode.count)), hue: -1, via: "Tailscale") }
        return nil
    }

    /// How the home network is reached, as set up now (not Tailscale when it is only used as an exit node).
    static func homeVia(_ home: Home) -> String {
        [home.tailscale ? "Tailscale" : nil, home.netbird && home.netbirdReady ? "NetBird" : nil, home.wg != nil ? "WireGuard" : nil]
            .compactMap { $0 }.joined(separator: " & ")
    }

    /// What to capture when an exit's traffic is counted: only what the user set up, the route as edited, the home
    /// network while it is set up (how it is reached now: a stored label must not keep Tailscale after a switch to
    /// WireGuard; once removed, the last one stands; a Tailscale exit node used by a route is not how home is reached)
    /// or a listed Tailscale node. Never the running setup's copy, which may still carry a name the user changed.
    static func capturedLabel(_ id: String, setup: Setup, tsNames: [String: String]) -> StoredExit? {
        // As every menu names it: two routes with one name (a custom name, a country) are told apart.
        if let r = matchingRoute(id, setup: setup) { return StoredExit(id: id, code: r.code, name: setup.label(r.id), hue: r.hue, via: via(r)) }
        if id == home {
            let via = homeVia(setup.home)
            return via.isEmpty ? nil : StoredExit(id: id, code: "HM", name: "Home network", hue: 3, via: via)
        }
        if id.hasPrefix(tsNode), let name = tsNames[id] { return StoredExit(id: id, code: "TS", name: name, hue: -1, via: "Tailscale") }
        return nil
    }

    /// Who carried an exit's data: its provider's name, "My Servers" for imported configs (only their protocol is
    /// known), Tailscale, or the home network. Drawn in neutral tones: route colours mean exits only.
    static func providerOf(_ id: String, _ ex: ExitInfo?) -> String {
        if id == DIRECT { return "Direct, no VPN" }
        if id == home { return "Home network" }
        // The label may end in the protocol ("AirVPN · OpenVPN TCP"): the provider is what comes first.
        guard let ex, let via = ex.via.components(separatedBy: " · ").first, !via.isEmpty else { return "Other" }
        if ["WireGuard", "OpenVPN", "Shadowsocks"].contains(via) { return "My Servers" }
        return Providers.all.first { Providers.short($0.id) == via }?.name ?? via
    }

    // MARK: Attribution

    /// The tunnel tag says which tunnel; when routes share it, the app's (or website's) own route among them says which
    /// route.
    static func exitOf(tag: String?, app: String, setup: Setup, tags: [String: String],
                       ruled: Bool = false, byAddress: Bool = false, viaExit: Bool = false, tested: String? = nil) -> String {
        // A network's rule may ask its server through the default route: that route carries the name, not the home.
        let defaultRouted = viaExit && tag != nil && tag == tags[setup.defaultRoute]
        let isRuled = ruled && !defaultRouted
        if let tested, !isRuled, !byAddress { return tested }
        guard let tag, tag != "direct" else { return DIRECT }
        // NetBird's networks share its endpoint with a NetBird exit, as the home network shares Tailscale's.
        let mesh = tag == Compiler.tsTag || tag == Compiler.nbTag
        if tag == "home-wg" || ((isRuled || byAddress) && mesh) { return home }
        let candidates = tags.filter { $0.value == tag }.keys.sorted()
        if candidates.isEmpty { return mesh ? home : tag.hasPrefix("r-") ? String(tag.dropFirst(2)) : tag }
        // The running setup's assignment, not one still being edited.
        let own = defaultRouted ? setup.defaultRoute : (site(app).map { setup.sites[$0] ?? setup.defaultRoute } ?? setup.routeOf(app))
        return candidates.contains(own) ? own : mesh ? home : candidates[0]
    }

    /// A website with a route of its own is counted in an app's place under this, then its address ("site:example.com"),
    /// as the Android app records it. Only the rule's address: the extension never sends the name that was looked up.
    static let sitePrefix = "site:"

    /// The key a website's traffic is counted under; nil for anything that isn't an address as a rule keeps it.
    static func siteKey(_ address: String?) -> String? {
        guard let address, Sites.isClean(address) else { return nil }
        return sitePrefix + address
    }

    /// The website's address when `key` is a website's, else nil: an app or program key never is one.
    static func site(_ key: String) -> String? { key.hasPrefix(sitePrefix) ? String(key.dropFirst(sitePrefix.count)) : nil }

    /// The key a connection's traffic is counted under: the app's own (its speed tests and checks), else the website rule
    /// it matched, whichever app opened it, else the program that opened it (`program`, given its path).
    static func key(of e: Ledger.Ev, own: String, program: (String) -> String) -> String {
        if e.own || e.probe != nil { return own }
        if !e.ruled, let site = siteKey(e.site) { return site }
        return program(e.path)
    }

    /// Whether a network's own rules are in use that may ask their server through the default route's tunnel.
    static func mayAskDefaultTunnel(_ s: Setup) -> Bool {
        s.prefs.tailnetDns && s.home.tsDns?.withRoutes != nil
            || s.prefs.netbirdDns && s.home.netbird && s.home.nbDns.contains { !$0.servers.isEmpty }
    }

    /// The running setup's DNS policy projected to just the data the extension needs for Stats.
    static func countedRules(_ setup: Setup, hasDefaultTunnel: Bool = false) -> EngineWire.StatsRules {
        let home = setup.home
        let suffix = Compiler.trustedStoredSuffix(home)
        let tailnet = home.tailscale && setup.prefs.tailnetDns && ConfigVet.tailnetDNSEnabled
            ? home.tsDns.flatMap { TsDns.sameServer(configured: home.tsControlUrl, reported: $0.controlURL) ? $0 : nil }
            : nil
        let effective = DnsRules.effective(manual: setup.prefs.dnsRules, tailnet: tailnet, acceptedSuffix: suffix,
                                           hasDefaultTunnel: hasDefaultTunnel)
        // NetBird's own rules count too. A record for one name alone is left out: an ending would take the names under it.
        let reported = DnsRules.netbirdResolverRules(setup, manual: setup.prefs.dnsRules, tailnet: effective.filter {
            if case .manual = $0.action { return false }
            return true
        }, carved: nil, hasDefaultTunnel: hasDefaultTunnel).filter { $0.record != .exact }
        // Sent without rules too: a named Tailscale peer inside NetBird's range is told by them (`tailnetOverlap`).
        let overlap = home.tailscale && home.netbird && home.netbirdReady
        let domains = home.tailscale ? Compiler.tailnetDomains(home, suffix: suffix) : []
        // A server NetBird named is its network's rule, not one the person wrote.
        let network = reported.map { rule in
            if case .manual = rule.action { return DnsRules.EffectiveRule(names: rule.names, action: .tailnetResolver, excluding: rule.excluding, record: rule.record) }
            return rule
        }
        let all = effective + network
        guard !all.isEmpty else { return overlap ? .init(tailnetDomains: domains) : .init() }
        let entries = all.map { rule -> EngineWire.StatsRules.Entry in
            let (kind, via): (EngineWire.DnsRuleMatch.Kind?, String?) = switch rule.action {
            case .manual(let saved):
                (saved.via == .netbird
                    ? (home.netbird && home.netbirdReady && !home.nbRefused && Compiler.isPrivate(saved.server) ? .manual : nil)
                    : LocalNamesText.reaches(saved.server, via: saved.via, setup: setup) ? .manual : nil, nil)
            case .tailnetResolver, .tailnet:
                (.tailnet, nil)
            case .defaultTunnel(let server):
                ConfigVet.previewOutsideResolver(server) ? (.tailnet, "exit") : (nil, nil)
            case .refuse:
                (nil, nil)
            }
            return .init(ending: rule.names, kind: kind, excluding: rule.excluding, via: via)
        }
        return .init(tailnetDomains: domains, entries: entries)
    }

    /// The websites whose traffic the extension counts apart for `setup` (what the engine runs): those that carry
    /// traffic, so not Block, as rules keep them and never more than a profile holds.
    /// A rule that isn't applied (`Sites.applied`) is left out: its name's traffic stays its app's.
    static func countedSites(_ setup: Setup) -> [String] {
        Array(Sites.applied(setup).filter { $0.value != BLOCK }.keys.sorted().prefix(SiteMatch.max))
    }

    /// Bytes per website address, from totals per app key (`Stats.appTotals`).
    static func siteTotals(_ totals: [String: Int64]) -> [String: Int64] {
        totals.reduce(into: [:]) { out, t in if let a = site(t.key) { out[a, default: 0] += t.value } }
    }

    /// The row for programs that run from temporary or cache folders (a build's executable, an npx or updater helper):
    /// each run starts from a new folder, so they are counted together rather than as a new row each time.
    static let otherPrograms = "?other"

    /// The key a process's traffic is counted under: the listed app or added tool that holds it, else the app bundle it
    /// sits in, else its own path (a program outside any app, such as ssh or a background service of macOS, named after
    /// its file), with the home folder written as "~" so the account's name isn't kept, else `otherPrograms` for a
    /// program in a temporary or cache folder, else "?" when the engine didn't say.
    static func ownerKey(path: String, bundles: [(prefix: String, id: String)], tools: Set<String>, toolPatterns: [String: [String]] = [:], home: String = NSHomeDirectory(), bundleId: (String) -> String?) -> String {
        // A bundle that calls itself "site:…" is no website: it is counted by its location instead.
        if let k = appKey(path: path, bundles: bundles, tools: tools, toolPatterns: toolPatterns) ?? outerApp(path).flatMap(bundleId), site(k) == nil { return k }
        guard path.hasPrefix("/") else { return "?" }
        let h = home.hasSuffix("/") ? String(home.dropLast()) : home
        let volatile = ["/private/var/folders/", "/var/folders/", "/private/tmp/", "/tmp/", "/private/var/tmp/", "/var/tmp/"]
            + (h.count > 1 ? [h + "/Library/Caches/", h + "/.cache/", h + "/.npm/"] : [])
        if volatile.contains(where: { path.hasPrefix($0) }) { return otherPrograms }
        if h.count > 1, path.hasPrefix(h + "/") { return "~" + path.dropFirst(h.count) }
        return path
    }

    /// The path of the outermost app bundle a process lives in ("/Applications/Foo.app" for a helper deep inside it).
    static func outerApp(_ path: String) -> String? {
        guard let r = path.range(of: ".app/") else { return path.hasSuffix(".app") ? path : nil }
        return String(path[..<r.lowerBound]) + ".app"
    }

    /// The app key (bundle identifier, or the path of a tool the user added) for the process at `path`: the listed app
    /// whose bundle contains it (longest match), a tool the user routes, else nil. A tool reached through a link
    /// (Homebrew's bin/curl, a /usr/bin shim) runs from the file the link points to, so a process also belongs to the
    /// tool whose routing patterns (`toolPatterns`, as the engine matches them) hold its path; the longest key wins.
    static func appKey(path: String, bundles: [(prefix: String, id: String)], tools: Set<String>, toolPatterns: [String: [String]] = [:]) -> String? {
        if path.isEmpty { return nil }
        if tools.contains(path) { return path }
        if let t = tools.filter({ toolPatterns[$0].map { AppPaths.matches($0, path) } ?? false }).max(by: { $0.count != $1.count ? $0.count < $1.count : $0 > $1 }) { return t }
        var best: (prefix: String, id: String)?
        for b in bundles where path == b.prefix || path.hasPrefix(b.prefix + "/") {
            if best == nil || b.prefix.count > best!.prefix.count { best = b }
        }
        return best?.id
    }

    // MARK: Reading

    /// One program recorded as "~/bin/tool" (not routed) and as "/Users/<name>/bin/tool" (routed, or from before "~" was
    /// used) is one row: merged by the full path (the identity routing keeps), then shown again with the home folder as
    /// "~", so the account's name isn't displayed. Tools in `routed` keep their full path, which finds them in the app list.
    static func sameTools(_ rows: [AppBytes], home: String, routed: Set<String> = []) -> [AppBytes] {
        let h = home.hasSuffix("/") ? String(home.dropLast()) : home
        guard h.count > 1, rows.contains(where: { $0.app.hasPrefix("~/") || $0.app.hasPrefix(h + "/") }) else { return rows }
        var sums: [AppBytes] = [], at: [String: Int] = [:]
        for r in rows {
            let full = r.app.hasPrefix("~/") ? h + r.app.dropFirst() : r.app
            let app = full.hasPrefix(h + "/") && !routed.contains(full) ? "~" + full.dropFirst(h.count) : full
            let k = app + "\u{0}" + r.exit
            if let i = at[k] { sums[i].bytes += r.bytes } else { at[k] = sums.count; sums.append(AppBytes(app: app, exit: r.exit, bytes: r.bytes)) }
        }
        return sums.sorted { $0.bytes > $1.bytes }
    }

    /// The exits statistics show: today's routes (edited and running), a stored label for the rest, and Direct.
    static func statsExits(setup: Setup, running: Setup? = nil, stored: [String: StoredExit]) -> [String: ExitInfo] {
        var current: [String: Route] = [:]
        for s in [setup, running].compactMap({ $0 }) {
            for r in s.routes { current[idOf(r, setup: s)] = r }
        }
        let named = Set(current.values.map { "\($0.id)\u{0}\($0.choiceName)" })
        var exits: [String: ExitInfo] = [:]
        for id in Set(stored.keys).union(current.keys).union([DIRECT]) {
            if let r = current[id] {
                exits[id] = ExitInfo(id: id, code: r.code, title: r.choiceName, via: via(r), tone: .route(r.hue), viaMark: r.viaMark,
                                     sharedPin: !r.imported && r.via == nil && r.loc.pinned != nil && LinkPicker.sharedHost(r.loc.provider))
            } else if id == DIRECT {
                exits[id] = ExitInfo(id: id, code: "··", title: "Direct", via: "outside the VPN", tone: .direct)
            } else if id == home, let h = capturedLabel(id, setup: setup, tsNames: [:]) {
                exits[id] = ExitInfo(id: id, code: h.code, title: h.name, via: h.via, tone: .route(h.hue))
            } else if let s = stored[id] {
                let old = legacy(id)
                // An earlier path under the name the route still has would read as the current one, also after Via is cleared.
                let older = old || named.contains("\(routeId(id))\u{0}\(s.name)")
                // Only the old exit-only fallback "Tailscale" is dropped; a real Home label (WireGuard, or both) stands.
                let viaText = old ? "Unknown (older data)" : (id == home && setup.tailscale && !setup.home.tailscale && s.via == "Tailscale" ? homeVia(setup.home) : s.via)
                exits[id] = ExitInfo(id: id, code: s.code, title: s.name, via: viaText,
                                     tone: s.hue < 0 ? .neutral : .route(s.hue), older: older, storedOnly: true)
            } else {
                exits[id] = ExitInfo(id: id, code: "?", title: id, via: "", tone: .faint)
            }
        }
        return exits
    }

    /// Everything a period shows, from `source`. `now` fixes "today" and the current hour (StatsScreen.kt `load`).
    static func view(_ p: Period, now: Date, tz: TimeZone = .current, locale: Locale = .current, homeFolder: String = NSHomeDirectory(), setup: Setup,
                     running: Setup? = nil, source: StatsSource) -> StatsView {
        let nowMs = Int64(now.timeIntervalSince1970 * 1000)
        let today = dayOf(nowMs, tz: tz)
        let (from, to) = p.range(today: today)
        let stored = source.exits()
        let exits = statsExits(setup: setup, running: running, stored: stored)
        let days = source.perDay(from, to)
        var byExit: [String: Traffic] = [:]
        for m in days.values { for (e, v) in m { byExit[e, default: Traffic()] = byExit[e, default: Traffic()] + v } }
        let columns: [[String: Traffic]]
        let labels: [String]
        if p == .day {
            let hours = source.perHour(from)
            columns = (0..<24).map { hours[Int64($0)] ?? [:] }
            labels = (0..<24).map { $0 % 6 == 0 ? String(format: "%02d", $0) : "" }
        } else {
            let names = dayNames(locale)
            columns = (from...to).map { days[$0] ?? [:] }
            labels = (from...to).map { d in p == .week ? names[weekday(d)] : civil(d).d % 7 == 1 ? "\(civil(d).d)" : "" }
        }
        // The period's busiest seconds per exit, download and upload each at its own best.
        var peaks: [String: Peak] = [:]
        var daily: [Int64: [String: Int64]] = [:]
        for (d, e, v) in source.peaks(from, to) {
            if let b = peaks[e] {
                peaks[e] = Peak(down: max(b.down, v.down), downAt: v.down > b.down ? v.downAt : b.downAt, up: max(b.up, v.up), upAt: v.up > b.up ? v.upAt : b.upAt)
            } else { peaks[e] = v }
            daily[d, default: [:]][e] = v.down
        }
        let a = dayStartMs(from, tz: tz), b = dayStartMs(to + 1, tz: tz)
        var tests: [String: TestResult] = [:]
        let retainedTests = source.tests().filter { $0.exit != "all" }
        // Solo tests only: a leg of a combined run shared the line, and is shown in History.
        for t in retainedTests where t.grp == nil && t.at >= a && t.at < b {
            if exits[t.exit]?.otherPin(t) == true { continue }
            if let k = tests[t.exit], k.down >= t.down { continue }
            tests[t.exit] = t
        }
        // Hours protected per day, the last 13 weeks ending this Sunday; this week's days for the hub.
        let heatStart = today - Int64(weekday(today)) - 84
        let spans = source.spans(dayStartMs(heatStart, tz: tz), dayStartMs(today + 1, tz: tz)).filter { !$0.paused }
        let heat: [Float] = (0..<91).map { i in
            let d = heatStart + Int64(i)
            if d > today { return -1 }
            let s = dayStartMs(d, tz: tz), e = dayStartMs(d + 1, tz: tz)
            return Float(spans.reduce(Int64(0)) { $0 + max(0, min($1.end, e) - max($1.start, s)) }) / 3_600_000
        }
        let week = Array(heat.suffix(7))
        let hourNow = Int(((hourOf(nowMs, tz: tz) % 24) + 24) % 24)
        return StatsView(
            from: from, to: to, exits: exits,
            byExit: byExit.sorted { $0.value.total != $1.value.total ? $0.value.total > $1.value.total : $0.key < $1.key }.map { ExitBytes(exit: $0.key, bytes: $0.value) },
            total: byExit.values.reduce(Traffic(), +), columns: columns, labels: labels,
            selected: p == .day ? hourNow : Int(today - from),
            apps: sameTools(source.apps(from, to), home: homeFolder, routed: Set(setup.apps.keys)), peaks: peaks, dailyPeaks: daily, tests: tests,
            testedExits: Set(retainedTests.map(\.exit)),
            week: week, weekMs: Int64(week.filter { $0 > 0 }.reduce(0, +) * 3_600_000), heat: heat, heatStart: heatStart)
    }
}

// MARK: - Roll-up sums

/// Bytes accepted but not yet written: per hour and exit, per day, app and exit, per day, exit and server, plus the
/// Written in one transaction every ~25 s.
nonisolated struct Pending {
    struct Sum: Hashable { var up: Int64 = 0; var down: Int64 = 0 }
    struct HourKey: Hashable { var h: Int64; var exit: String }
    struct DayKey: Hashable { var d: Int64; var app: String; var exit: String }
    struct ServerKey: Hashable { var d: Int64; var exit: String; var name: String }

    var hourly: [HourKey: Sum] = [:]
    var daily: [DayKey: Sum] = [:]
    var servers: [ServerKey: Int64] = [:]
    /// Each exit's label when its traffic was first counted here, in case its route is gone by the time it is written.
    var labels: [String: StoredExit] = [:]

    var isEmpty: Bool { hourly.isEmpty && daily.isEmpty }
    /// The exits these sums name, for labelling.
    var exits: [String] {
        Array(Set(daily.keys.map(\.exit)).union(hourly.keys.map(\.exit)).union(servers.keys.map(\.exit))).sorted()
    }

    mutating func add(now: Int64, app: String, exit: String, server: String?, up: Int64, down: Int64, tz: TimeZone = .current) {
        if up <= 0 && down <= 0 { return }
        let hk = HourKey(h: StatsMath.hourOf(now, tz: tz), exit: exit)
        hourly[hk, default: Sum()].up += up
        hourly[hk, default: Sum()].down += down
        let d = StatsMath.dayOf(now, tz: tz)
        let dk = DayKey(d: d, app: app, exit: exit)
        daily[dk, default: Sum()].up += up
        daily[dk, default: Sum()].down += down
        if let server { servers[ServerKey(d: d, exit: exit, name: server), default: 0] += up + down }
    }

    mutating func clear() { self = Pending() }
}

// MARK: - Reconciling the engine's events

/// The engine's connection events, reconciled per connection id. New and Closed carry a connection's cumulative totals,
/// Update the change since the last one; a reset replays active and recent connections, which must not count twice.
/// A connection's app, exit and server are fixed when it is first seen (Stats.kt `Collector.apply`).
nonisolated struct Ledger {
    enum Kind: Sendable { case new, update, closed }
    struct Ev: Sendable {
        var kind: Kind
        var id: String
        var total: Traffic?
        var delta: Traffic
        /// Path of the owning process; empty when the engine doesn't know it.
        var path: String
        /// The outbound tag the connection left through.
        var tag: String?
        var closed: Bool
        /// When it began, in ms.
        var created: Int64
        /// Opened through the app's own probe inbound.
        var own: Bool
        /// The probe inbound's user name: a tunnel tag, or tag/route on a shared tunnel.
        var probe: String? = nil
        /// The website rule's address the extension matched it to (`EngineWire.Connection.site`).
        var site: String? = nil
        /// Whether a placed local DNS rule matched. Its ending is unnecessary for the sums.
        var ruled = false
        /// Whether the engine's rule matched by address (`ip_cidr`).
        var byAddress = false
        /// Whether the local DNS rule asks its server through the default route.
        var viaExit = false
    }
    struct Conn { var app: String; var exit: String; var server: String?; var up: Int64 = 0; var down: Int64 = 0 }
    /// What an event adds to the sums.
    struct Counted: Equatable, Sendable { var app: String; var exit: String; var server: String?; var up: Int64; var down: Int64; var kind: Kind; var created: Int64 = 0 }

    /// Connections counted up to their close: a replay lists recently closed ones again, and they mustn't count twice.
    struct Recent {
        private var ids = Set<String>()
        private var order: [String] = []
        private var head = 0
        func contains(_ id: String) -> Bool { ids.contains(id) }
        /// Returns the id dropped to keep the memory bounded, if any.
        @discardableResult mutating func add(_ id: String) -> String? {
            guard ids.insert(id).inserted else { return nil }
            order.append(id)
            var gone: String?
            if ids.count > 4096 { gone = order[head]; ids.remove(order[head]); head += 1 }
            if head > 8192 { order.removeFirst(head); head = 0 }
            return gone
        }
        var count: Int { ids.count }
    }

    var seen: [String: Conn] = [:]
    var done = Recent()
    /// Counted totals of connections retired by a close without totals: a later full close or replay counts only what
    /// followed, and never counts twice.
    private var retired: [String: Conn] = [:]
    /// Connections first seen in a replay are counted in full if they began after this (a resubscription gap), else baselined.
    var countFrom = Int64.max
    /// When this subscription began (ms).
    var startedAt: Int64 = 0

    mutating func clear() { seen = [:]; done = Recent(); retired = [:] }

    /// Marks an id closed and drops its baseline when the closed memory forgets it.
    private mutating func markDone(_ id: String) {
        if let gone = done.add(id) { retired[gone] = nil }
    }

    /// `open` gives a new connection its app, exit and server. Returns what to add to the sums, and whether the batch
    /// held live updates (a traffic batch).
    mutating func apply(_ events: [Ev], reset: Bool, open: (Ev) -> Conn) -> (counted: [Counted], batch: Bool) {
        var out: [Counted] = []
        var replayed = Set<String>()
        var batch = false
        for e in events {
            var up: Int64, down: Int64
            var c: Conn
            switch e.kind {
            case .new:
                guard let t = e.total else { continue }
                replayed.insert(e.id)
                if let known = seen[e.id] {
                    // Replayed and already counted: add only what it did while we weren't listening.
                    up = max(t.up - known.up, 0); down = max(t.down - known.down, 0); c = known
                    if e.closed { seen[e.id] = nil; markDone(e.id) } else { seen[e.id]?.up = t.up; seen[e.id]?.down = t.down }
                } else if let base = retired[e.id] {
                    // Retired by a close without totals: a later full total adds only what followed the counted baseline.
                    retired[e.id] = nil
                    up = max(t.up - base.up, 0); down = max(t.down - base.down, 0)
                    if !e.closed { var s = base; s.up = t.up; s.down = t.down; seen[e.id] = s }
                    c = base
                } else {
                    if done.contains(e.id) { continue }
                    // Unknown in a replay: born during a resubscription gap → count it; open since before recording → baseline.
                    let fresh = !reset || e.created >= countFrom
                    if e.closed && !fresh { continue }
                    c = open(e)
                    c.up = t.up; c.down = t.down
                    if e.closed { markDone(e.id) } else { seen[e.id] = c }
                    if !fresh { continue }
                    up = t.up; down = t.down
                }
            case .update:
                batch = true
                guard var s = seen[e.id] else { continue }
                up = e.delta.up; down = e.delta.down
                s.up += up; s.down += down
                seen[e.id] = s
                c = s
            case .closed:
                let known = seen.removeValue(forKey: e.id)
                if known == nil, let base = retired[e.id] {
                    guard let t = e.total else { continue }
                    retired[e.id] = nil
                    c = base
                    up = max(t.up - base.up, 0); down = max(t.down - base.down, 0)
                } else {
                    // The engine's event queue can drop a New: a connection born while listening still counts in full.
                    if known == nil && (done.contains(e.id) || e.created < startedAt) { continue }
                    markDone(e.id)
                    // Even a close without totals retires the connection, keeping what was counted as the baseline.
                    guard let t = e.total else { if let known { retired[e.id] = known }; continue }
                    c = known ?? open(e)
                    up = max(t.up - c.up, 0); down = max(t.down - c.down, 0)
                }
            }
            out.append(Counted(app: c.app, exit: c.exit, server: c.server, up: up, down: down, kind: e.kind, created: e.created))
        }
        // After a reload the old engine's connections never close: a full replay says which ones still exist.
        if reset { seen = seen.filter { replayed.contains($0.key) }; countFrom = .max }
        return (out, batch)
    }

    /// New may already carry the entire transfer. Only take it if it began within this subscription's last second.
    /// Direct goes in too: Live keeps its own Direct series apart from the exits.
    static func liveEvent(kind: Kind, created: Int64, startedAt: Int64, now: Int64, reset: Bool, exit: String) -> Bool {
        !reset && (kind != .new || (created >= startedAt && now - created >= 0 && now - created <= 1_000))
    }
}

// MARK: - The live window

/// What flowed in the second being collected. The engine sends one traffic batch per second with that second's
/// bytes, so a batch is one sample whenever it arrives.
nonisolated struct LiveWindow {
    private var window: [String: Int64] = [:]
    private var upBy: [String: Int64] = [:]
    private var up: Int64 = 0
    private var closing: [String: Int64] = [:]
    private var closingUp: Int64 = 0
    private var direct: Int64 = 0
    private var directUp: Int64 = 0

    mutating func update(exit: String, up: Int64, down: Int64) {
        if exit == DIRECT { direct += down; directUp += up; return }
        window[exit, default: 0] += down; upBy[exit, default: 0] += up; self.up += up
    }
    mutating func close(exit: String, up: Int64, down: Int64) {
        if exit == DIRECT { direct += down; directUp += up; return }
        closing[exit, default: 0] += down; closingUp += up
    }

    /// Closes the window into a new `Live`, filling quiet seconds and updating the headline.
    mutating func sample(prev: Live, seconds: Int, active: Set<String> = []) -> Live {
        let s = Int64(max(seconds, 1))
        let n = min(Int(s), 60)
        var down: [String: [Float]] = [:]
        for k in Set(prev.down.keys).union(window.keys).union(closing.keys) {
            let bps = (window[k] ?? 0) * 8 / s
            let upBps = (upBy[k] ?? 0) * 8 / s
            let shown = bps + (closing[k] ?? 0) * 8 / s
            down[k] = Array((prev.down[k] ?? [Float](repeating: 0, count: 60)).dropFirst(n)) + [Float](repeating: Float(shown), count: n)
            // Retired exits disappear only after their history drains; keep upload-only and configured exits.
            if !active.contains(k), upBps == 0, down[k]?.allSatisfy({ $0 == 0 }) == true { down[k] = nil }
        }
        let direct = Array((prev.direct.isEmpty ? [Float](repeating: 0, count: 60) : prev.direct).dropFirst(n))
            + [Float](repeating: Float(self.direct * 8 / s), count: n)
        let live = Live(down: down, downNow: Int64(down.values.reduce(0.0) { $0 + Double($1.last ?? 0) }), upNow: (up + closingUp) * 8 / s,
                        direct: direct, directDownNow: self.direct * 8 / s, directUpNow: directUp * 8 / s)
        self = LiveWindow()
        return live
    }
}
