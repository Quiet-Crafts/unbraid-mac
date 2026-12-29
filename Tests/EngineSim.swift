import Foundation
import Network
import XCTest

/// The engine the app ships, run unprivileged on what `Compiler` makes of a real setup, with this Mac's own hosts stood
/// in for. It is the closest thing to an Android-style emulator a Mac has: real traffic through the real engine, in a
/// temporary folder, touching nothing — no tun, no extension, no VPN, nothing outside loopback. What it cannot cover is
/// written down in `tools/engine-sim/README.md`.
///
/// What it does with the compiled config (the memory note of 2026-11-17, plus one step this machine demanded):
/// - every VPN endpoint becomes a `direct` outbound with the same tag and a `connect_timeout`, so a route still leaves
///   by "its own" outbound and the log says which;
/// - the tun and its rule matchers become loopback inbounds, and the tunnel ingress refusals are dropped;
/// - the engine cannot name the process behind a connection here (it logs `failed to search process: process not found`
///   for loopback traffic), so each app key gets its own loopback inbound pair — TCP for its connections, UDP for its own
///   lookups — and every `process_path_regex` rule is rewritten, in its own place, to the engine's `inbound` matcher;
/// - supported DNS servers use local responders, and the fake address pool uses loopback;
/// - the compiler's local-network ranges (`Compiler.lan`, `Compiler.lan6`) are stood in as one loopback address of this
///   Mac's, so a "LAN" connection takes the rule the config wrote for the local network and reaches nothing else;
/// - everything the traffic reaches is a listener this test started, so a connection that gets there proves the route.
final class EngineSim {
    /// The traffic whose program the engine can't name: what the tun carries when the process lookup fails. It stands in
    /// for mDNSResponder's lookups too, which the compiler lets follow the default route (`Compiler.systemResolver`).
    static let unowned = "no-app"
    /// unbraid's own traffic (`Compiler.Input.selfPattern`), which the config sends Direct.
    static let itself = "self"

    /// A stand-in's two loopback ports.
    struct Channel: Equatable { var tcp = 0, dns = 0 }

    /// One connection or lookup as the engine logged it.
    struct Went: Equatable {
        /// The stand-in it came from: an app key, `itself`, or `unowned`.
        var from = ""
        /// Its destination as the engine wrote it, or the name a lookup asked for.
        var to = ""
        /// The name the engine recovered from a fake address on this connection.
        var domain = ""
        /// The tag of the outbound that took it, empty when none did.
        var outbound = ""
        /// The rule that refused it, empty when none did.
        var refusedBy = ""
        /// Which DNS server answered a lookup: its tag, or `REFUSED`/`NOERROR`.
        var server = ""
        /// Whether this record is a lookup (a `dns: exchange`) rather than a connection.
        var looked = false
        /// Where it went, in a phrase for a failure message.
        var went: String { refusedBy.isEmpty ? (outbound.isEmpty ? "nowhere" : outbound) : "refused" }
        /// The one-line description tests print when they fail.
        var described: String { "from \(from.isEmpty ? "?" : from) to \(to) → \(refusedBy.isEmpty ? outbound : "refused by \(refusedBy)")" }
    }

    let dir: URL
    /// The host the traffic reaches: an HTTP server on loopback that answers "ok" and counts who got there.
    let target: Target
    private let log: URL
    private let process: Process
    private let written: FileHandle
    private let channels: [String: Channel]
    /// Inbound tag → the stand-in it stands for.
    private let names: [String: String]
    /// The config's own `dns.final`: the server a lookup goes to when no rule claims it (the engine logs no match then).
    private let dnsFinal: String
    /// Kept alive for as long as the run: their listeners answer the config's DNS servers.
    private let responders: [Responder]
    private(set) var stopped = false

    /// The bindings the transform needs, worked out before anything runs: pure, so a test can hold it to its promises.
    struct Bindings: Equatable {
        var channels: [String: Channel] = [:]
        var responders: [String: Int] = [:]
        var patterns: [String: String] = [:]
        var cidrStandIns: [String: [String]] = [:]

        /// The local network as this Mac can stand in for it: every private, link-local and multicast range the compiler
        /// names becomes this one loopback address, so the owner's router and his devices are never dialled and the route
        /// the config wrote for his local network is still the route the connection takes. Not `127.0.0.1`, which is what
        /// `resolve` turns a fake address into (the target listens there) and which no local-network rule may claim.
        static let lanAddress = "127.0.0.9"
        static let lanCidr = lanAddress + "/32"
        private static let localCidrs = Set(Compiler.lan + Compiler.lan6)

        /// `list` with every local-network range replaced by the loopback stand-in, in place and without duplicates.
        static func cidrs(_ list: [String], standIns: [String: [String]] = [:]) -> [String] {
            var out: [String] = []
            for cidr in list {
                for stood in standIns[cidr] ?? [localCidrs.contains(cidr) ? lanCidr : cidr] {
                    if !out.contains(stood) { out.append(stood) }
                }
            }
            return out
        }

        /// The compiled config as this user's engine can run it. Throws rather than quietly leaving a matcher out.
        func runnable(_ compiled: [String: Any]) throws -> [String: Any] {
            var c = compiled
            c["log"] = ["level": "debug", "timestamp": false]
            // The tunnels: a direct outbound under the route's own tag, so its rules, DNS detours and `final` still name it.
            let endpoints = (c["endpoints"] as? [[String: Any]]) ?? []
            let tunnels = Set(endpoints.compactMap { $0["tag"] as? String })
            if !tunnels.isEmpty {
                var outbounds = (c["outbounds"] as? [[String: Any]]) ?? []
                for tag in tunnels.sorted() { outbounds.append(["type": "direct", "tag": tag, "connect_timeout": "2s"]) }
                c["outbounds"] = outbounds
                c.removeValue(forKey: "endpoints")
            }
            // The tun: one loopback pair per stand-in, a mixed inbound for connections and a direct UDP one for lookups.
            var inbounds: [[String: Any]] = []
            for (name, channel) in channels.sorted(by: { $0.key < $1.key }) {
                inbounds.append(["type": "mixed", "tag": Self.inbound(name), "listen": "127.0.0.1", "listen_port": channel.tcp])
                inbounds.append(["type": "direct", "tag": Self.lookup(name), "listen": "127.0.0.1", "listen_port": channel.dns,
                                 "network": "udp", "override_address": "127.0.0.53", "override_port": 53])
            }
            c["inbounds"] = inbounds
            // Every name the config asks is answered here, by a responder of its own, so no lookup leaves this Mac.
            guard var dns = c["dns"] as? [String: Any] else { throw Fail("the config has no dns module") }
            var servers = (dns["servers"] as? [[String: Any]]) ?? []
            for (index, server) in servers.enumerated() {
                let tag = server["tag"] as? String ?? ""
                switch server["type"] as? String {
                case "fakeip":
                    var stood = server
                    stood["inet4_range"] = "127.64.0.0/10"
                    servers[index] = stood
                case "hosts": continue
                case "udp", "local":
                    guard let port = responders[tag] else { throw Fail("no stand-in resolver for \(tag)") }
                    var stood: [String: Any] = ["type": "udp", "tag": tag, "server": "127.0.0.1", "server_port": port]
                    if let detour = server["detour"] { stood["detour"] = detour }
                    servers[index] = stood
                case let other: throw Fail("a DNS server the simulator doesn't stand in for: \(other ?? "none") (\(tag))")
                }
            }
            dns["servers"] = servers
            dns["rules"] = try rules((dns["rules"] as? [[String: Any]]) ?? [], tunnels: tunnels)
            c["dns"] = dns
            guard var route = c["route"] as? [String: Any] else { throw Fail("the config has no route module") }
            route["rules"] = try rules((route["rules"] as? [[String: Any]]) ?? [], tunnels: tunnels)
            c["route"] = route
            return c
        }

        /// App and tun matchers use their loopback inbounds, and the tunnel inbounds' own rules are dropped.
        /// A local-network destination matcher is stood in as loopback. A pattern no app owns stops the transform.
        private func rules(_ list: [[String: Any]], tunnels: Set<String>) throws -> [[String: Any]] {
            var out: [[String: Any]] = []
            for rule in list {
                if let named = rule["inbound"] as? [String], !named.isEmpty, named.allSatisfy({ tunnels.contains($0) }),
                   Set(rule.keys).isSubset(of: ["inbound", "action", "rcode", "no_drop"]) { continue }
                var r = rule
                if let cidrs = rule["ip_cidr"] { r["ip_cidr"] = Self.cidrs(strings(cidrs), standIns: cidrStandIns) }
                if rule["process_path_regex"] != nil {
                    var tags: [String] = []
                    for pattern in strings(rule["process_path_regex"]) { tags += try stand(for: pattern) }
                    r["inbound"] = Array(Set(tags)).sorted()
                    r.removeValue(forKey: "process_path_regex")
                } else {
                    let inbounds = strings(rule["inbound"])
                    if inbounds.contains("tun") {
                        let standIns = channels.keys.sorted().flatMap(Self.stands)
                        r["inbound"] = inbounds.flatMap { $0 == "tun" ? standIns : [$0] }
                    }
                }
                if rule["type"] as? String == "logical" {
                    r["rules"] = try rules((rule["rules"] as? [[String: Any]]) ?? [], tunnels: tunnels)
                }
                out.append(r)
            }
            return out
        }

        /// The stand-in inbounds that stand for `pattern`: both of the key's own (its connections and its lookups), or every
        /// one that stands for a program for "`.`" (the compiler's "any program at all", which makes an ownerless refusal
        /// possible).
        private func stand(for pattern: String) throws -> [String] {
            if pattern == "." { return channels.keys.filter { $0 != EngineSim.unowned }.sorted().flatMap(Self.stands) }
            guard let name = patterns[pattern] else { throw Fail("the transform found a process pattern no app owns: \(pattern)") }
            return Self.stands(name)
        }

        private static func stands(_ name: String) -> [String] { [inbound(name), lookup(name)] }

        private func strings(_ value: Any?) -> [String] {
            (value as? [String]) ?? ((value as? String).map { [$0] } ?? [])
        }

        static func inbound(_ name: String) -> String { "in-\(name)" }
        static func lookup(_ name: String) -> String { "in-dns-\(name)" }
    }

    // MARK: - Starting one

    /// A run of the engine on the config `Compiler` makes from `input`.
    static func start(_ input: Compiler.Input) throws -> EngineSim { try start(config: try Compiler.compile(input), input: input) }

    /// A run of the engine on any config built from `input` — `denyAll`, `staleFallback`, a pause's — whose app keys are
    /// the input's.
    static func start(config: String, input: Compiler.Input, cidrStandIns: [String: [String]] = [:],
                      responderOverrides: [String: Responder] = [:]) throws -> EngineSim {
        guard let engine = try ProviderFixtures.engine() else { throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh") }
        let object = try json(config)
        let names = channelNames(input), tags = try resolverTags(config)
        var refused: Error?
        // A port free when it was probed can be taken before the engine binds it: fresh ports, and three tries at it.
        for _ in 0..<3 {
            var ports = freePorts(names.count * 2)
            guard ports.count == names.count * 2 else { throw Fail("no ports free for \(names.count * 2) loopback inbounds") }
            var bindings = Bindings(patterns: patterns(of: input), cidrStandIns: cidrStandIns)
            for name in names { bindings.channels[name] = Channel(tcp: ports.removeFirst(), dns: ports.removeFirst()) }
            var responders: [Responder] = []
            for tag in tags {
                let responder = try responderOverrides[tag] ?? Responder(tag: tag)
                bindings.responders[tag] = try responder.listening()
                responders.append(responder)
            }
            let target = try Target()
            do {
                return try launch(engine, config: jsonText(bindings.runnable(object)),
                                  bindings: bindings, target: target, responders: responders)
            } catch {
                guard taken(error) else { throw error }
                refused = error
            }
        }
        throw refused ?? Fail("the engine didn't start")
    }

    /// Run a loopback fixture as written, keeping its real endpoints and outbounds.
    static func startUnmodified(_ config: [String: Any], engine: URL, target: Target) throws -> EngineSim {
        try launch(engine, config: jsonText(config), bindings: Bindings(), target: target, responders: [])
    }

    private static func launch(_ engine: URL, config: String, bindings: Bindings, target: Target,
                               responders: [Responder]) throws -> EngineSim {
        let dir = FileManager.default.temporaryDirectory.appending(path: "unbraid-engine-sim-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        do {
            return try EngineSim(engine: engine, config: config, dir: dir,
                                 bindings: bindings, target: target, responders: responders)
        } catch {
            try? FileManager.default.removeItem(at: dir)
            throw error
        }
    }

    /// Whether an engine that didn't come up stopped because a loopback port it was given was taken in the meantime.
    private static func taken(_ error: Error) -> Bool { "\(error)".contains("address already in use") }

    private init(engine: URL, config: String, dir: URL, bindings: Bindings, target: Target, responders: [Responder]) throws {
        self.dir = dir
        self.target = target
        self.responders = responders
        channels = bindings.channels
        dnsFinal = ((try EngineSim.json(config)["dns"] as? [String: Any])?["final"] as? String) ?? ""
        var names: [String: String] = [:]
        for name in bindings.channels.keys { names[Bindings.inbound(name)] = name; names[Bindings.lookup(name)] = name }
        self.names = names
        let configFile = dir.appending(path: "config.json"), logFile = dir.appending(path: "engine.log")
        try Data(config.utf8).write(to: configFile)
        FileManager.default.createFile(atPath: logFile.path, contents: nil)
        log = logFile
        written = try FileHandle(forWritingTo: logFile)
        process = Process()
        process.executableURL = engine
        process.arguments = ["run", "-D", dir.path, "-c", configFile.path]
        process.standardOutput = written
        process.standardError = written
        try process.run()
        do { try EngineSim.waitForStart(logFile, process) } catch { stop(); throw error }
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        if process.isRunning { process.terminate(); EngineSim.reap(process) }
        try? written.close()
        try? FileManager.default.removeItem(at: dir)
    }

    /// Waits up to `seconds` for a signalled process to go, then kills it outright and reaps it: a wedged engine or a
    /// hung `curl` must never hang the suite.
    @discardableResult
    static func reap(_ process: Process, seconds: Double = 3) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while process.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.02) }
        let exited = !process.isRunning
        if !exited { kill(process.processIdentifier, SIGKILL) }
        process.waitUntilExit()
        return exited
    }

    deinit { stop() }

    private static func waitForStart(_ log: URL, _ process: Process) throws {
        var text = ""
        for _ in 0..<400 {
            text = (try? String(contentsOf: log, encoding: .utf8)) ?? ""
            if text.contains("sing-box started") { return }
            if !process.isRunning { throw Fail("the engine stopped before it started:\n\(tail(text))") }
            Thread.sleep(forTimeInterval: 0.025)
        }
        throw Fail("the engine didn't start in 10 s:\n\(tail(text))")
    }

    // MARK: - Sending traffic

    /// A connection the way an app makes it: `host` on `port`, from the app `key` (or `unowned` for traffic with no
    /// program). `address` stands in for a name, as the app's own lookup answered it — the name it dialled is what the
    /// engine's rules match. Returns the engine's record and the answer's HTTP code (`000`: nothing came back).
    @discardableResult
    func connect(_ host: String, port: Int? = nil, as key: String = EngineSim.unowned, address: String? = nil,
                 seconds: Int = 2) throws -> (went: Went, code: String) {
        let port = port ?? target.port
        let mark = logText().count
        var arguments = ["-s", "-m", "\(seconds)", "-o", "/dev/null", "-w", "%{http_code}",
                         "-x", "socks5://127.0.0.1:\(try channel(key).tcp)"]
        if let address { arguments += ["--resolve", "\(host):\(port):\(address)"] }
        arguments.append("http://\(host.contains(":") ? "[\(host)]" : host):\(port)/")
        let (_, out) = EngineSim.command("/usr/bin/curl", arguments)
        return (try sent(mark, lookup: false), out.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// A lookup the way an app makes it: through its own stand-in, so the engine decides which server answers it.
    @discardableResult
    func lookup(_ name: String, _ type: String = "A", as key: String = EngineSim.unowned) throws -> (went: Went, answer: String) {
        let mark = logText().count
        let out = try dig(name, type, as: key, output: ["+short"])
        return (try sent(mark, lookup: true), out.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "\"", with: ""))
    }

    /// Read the actual reply code so a timeout or an empty successful answer cannot count as a refusal.
    func lookupStatus(_ name: String, _ type: String = "A", as key: String = EngineSim.unowned) throws -> String {
        let out = try dig(name, type, as: key, output: ["+noall", "+comments"])
        guard let status = out.firstMatch(of: /status: ([A-Z0-9]+),/)?.1 else {
            throw Fail("no DNS response code for \(name):\n\(out)")
        }
        return String(status)
    }

    private func dig(_ name: String, _ type: String, as key: String, output: [String]) throws -> String {
        let (_, result) = EngineSim.command("/usr/bin/dig", output + ["+nosearch", "+time=2", "+tries=1",
                                                                      "@127.0.0.1", "-p", "\(try channel(key).dns)", name, type])
        return result
    }

    /// The stand-in address the engine answered for `name`, as an app's lookup would get it (the fake pool's).
    func standIn(_ name: String, as key: String = EngineSim.unowned) throws -> String {
        let answer = try lookup(name, "A", as: key).answer
        guard !answer.isEmpty else { throw Fail("no stand-in address for \(name):\n\(EngineSim.tail(logText()))") }
        return answer
    }

    private func channel(_ key: String) throws -> Channel {
        guard let channel = channels[key] else { throw Fail("no stand-in for \(key): the input has no such app key") }
        return channel
    }

    /// What the engine logged for the traffic sent since `mark`, waiting for the connection's own lines to arrive.
    private func sent(_ mark: Int, lookup: Bool) throws -> Went {
        if let record = Self.waitForTraffic(lookup: lookup, records: { groups(after: mark) }) { return record }
        throw Fail("the engine logged no \(lookup ? "lookup" : "connection") for the traffic it was sent:\n\(EngineSim.tail(logText()))")
    }

    static func waitForTraffic(lookup: Bool, now: () -> ContinuousClock.Instant = { ContinuousClock.now },
                               pause: () -> Void = { Thread.sleep(forTimeInterval: 0.04) },
                               records: () -> [Went]) -> Went? {
        // Under suite load the route decision can arrive after curl or dig exits. Give its log line time to appear.
        let deadline = now() + .seconds(12)
        while true {
            // A lookup refused before DNS sees it has only a routing refusal in the log.
            if let record = records().last(where: { !$0.refusedBy.isEmpty || (lookup ? $0.looked : !$0.outbound.isEmpty) }) {
                return record
            }
            guard now() < deadline else { return nil }
            pause()
        }
    }

    // MARK: - Reading the engine's log

    /// The log so far, without the terminal colours the engine writes.
    func logText() -> String {
        guard !stopped, let data = try? Data(contentsOf: log) else { return "" }
        return String(decoding: data, as: UTF8.self).replacingOccurrences(of: "\u{1B}\\[[0-9;]*m", with: "", options: .regularExpression)
    }

    /// The log after `mark` as one record per connection or lookup: the engine's own id groups the lines about one.
    private func groups(after mark: Int) -> [Went] {
        var order: [String] = [], by: [String: Went] = [:]
        for line in logText().dropFirst(mark).split(separator: "\n") {
            let text = String(line)
            guard let id = text.firstMatch(of: /\[\s*(\d+)\s+[\d.]+m?s\]/)?.1 else { continue }
            let key = String(id)
            var went = by[key] ?? Went()
            if by[key] == nil { order.append(key) }
            if let m = text.firstMatch(of: /inbound\/[\w-]+\[([^\]]+)\]: inbound (?:packet )?connection to (.*)$/) {
                went.from = names[String(m.1)] ?? String(m.1); went.to = String(m.2)
            } else if let m = text.firstMatch(of: /router: found fakeip domain: (\S+)$/) {
                went.domain = String(m.1)
            } else if let m = text.firstMatch(of: /outbound\/[\w-]+\[([^\]]+)\]: outbound (?:packet )?connection/) {
                went.outbound = String(m.1)
            } else if let m = text.firstMatch(of: /router: match\[\d+\] (.*) => reject/) {
                went.refusedBy = String(m.1)
            } else if let m = text.firstMatch(of: /dns: match\[\d+\] (.*) => \w+\(([^)]*)\)/) {
                let rule = String(m.1), chosen = String(m.2)
                if let stood = rule.firstMatch(of: /inbound=(\S+)/) { went.from = names[String(stood.1)] ?? String(stood.1) }
                // "fake,rewrite-ttl=1" carries a note after the tag: the server's tag is the first word.
                went.server = chosen.split(separator: ",").first.map(String.init) ?? chosen
            } else if let m = text.firstMatch(of: /dns: exchange (\S+) IN \w+/) {
                // No rule matched a lookup: the engine logs no `match` for it and answers with the config's `final`.
                went.to = String(m.1); went.looked = true
                if went.server.isEmpty { went.server = dnsFinal }
            }
            by[key] = went
        }
        return order.compactMap { by[$0] }
    }

    // MARK: - The plan a run is made of

    /// Every stand-in this run needs: one per app key in the input, unbraid itself, and the traffic with no program.
    static func channelNames(_ input: Compiler.Input) -> [String] {
        Array(Set(input.apps.keys).union([itself, unowned])).sorted()
    }

    /// Which process pattern stands for which stand-in: each app key's own, unbraid's, and the system resolver's (whose
    /// lookups the compiler lets follow the default route, as the unowned stand-in does).
    static func patterns(of input: Compiler.Input) -> [String: String] {
        var patterns: [String: String] = [Compiler.systemResolver: unowned]
        for (key, list) in input.apps.sorted(by: { $0.key < $1.key }) {
            for pattern in list { patterns[pattern] = patterns[pattern] ?? key }
        }
        patterns[input.selfPattern] = itself
        return patterns
    }

    /// The tags of the DNS servers the config names that need a stand-in (all but the fake pool and hosts entries).
    static func resolverTags(_ config: String) throws -> [String] {
        let dns = try json(config)["dns"] as? [String: Any] ?? [:]
        let servers = (dns["servers"] as? [[String: Any]]) ?? []
        return servers.filter { ["udp", "local"].contains($0["type"] as? String ?? "") }.compactMap { $0["tag"] as? String }.sorted()
    }

    static func json(_ text: String) throws -> [String: Any] {
        guard let object = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
            throw Fail("not a JSON object: \(text.prefix(200))")
        }
        return object
    }

    static func jsonText(_ object: [String: Any]) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), as: UTF8.self)
    }

    /// `count` loopback ports free for both TCP and UDP, from a random start.
    static func freePorts(_ count: Int) -> [Int] {
        var ports: [Int] = []
        var candidate = Int.random(in: 20_000..<50_000)
        for _ in 0..<20_000 where ports.count < count {
            if isFree(candidate) { ports.append(candidate) }
            candidate = candidate >= 60_000 ? 20_000 : candidate + 1
        }
        return ports
    }

    private static func isFree(_ port: Int) -> Bool {
        for (type, proto) in [(SOCK_STREAM, IPPROTO_TCP), (SOCK_DGRAM, IPPROTO_UDP)] {
            let fd = socket(AF_INET, type, proto)
            guard fd >= 0 else { return false }
            defer { close(fd) }
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = in_port_t(UInt16(port).bigEndian)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let bound = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            if bound != 0 { return false }
        }
        return true
    }

    /// A short command's exit status and output; it is stopped at 8 s and killed 3 s after (the traffic can hang, the
    /// engine never does).
    static func command(_ path: String, _ arguments: [String]) -> (Int32, String) {
        let process = Process(), out = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardOutput = out
        process.standardError = out
        guard (try? process.run()) != nil else { return (-1, "") }
        let deadline = Date().addingTimeInterval(8)
        while process.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.02) }
        if process.isRunning { process.terminate(); reap(process) }
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
    }

    static func tail(_ text: String, lines: Int = 24) -> String {
        text.split(separator: "\n", omittingEmptySubsequences: false).suffix(lines).joined(separator: "\n")
    }

    // MARK: - The hosts the traffic reaches

    /// An HTTP host on loopback: what a connection that got through the engine reaches.
    final class Target: @unchecked Sendable {
        private let listener: NWListener
        private let counter = Counter()
        let port: Int

        convenience init() throws { try self.init(requestPrefix: nil) }

        /// Match the HTTP request line before replying when a test needs to verify upload as well as download.
        init(requestPrefix: String?) throws {
            let expected = requestPrefix.map { Data($0.utf8) }
            let parameters = NWParameters.tcp
            parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            listener = try NWListener(using: parameters)
            let counter = self.counter
            listener.newConnectionHandler = { connection in
                connection.start(queue: .global())
                let reply: @Sendable () -> Void = {
                    counter.bump()
                    connection.send(content: Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".utf8),
                                    completion: .contentProcessed { _ in connection.cancel() })
                }
                if let expected {
                    connection.receive(minimumIncompleteLength: expected.count, maximumLength: expected.count) { data, _, _, _ in
                        guard data == expected else { connection.cancel(); return }
                        reply()
                    }
                } else {
                    reply()
                }
            }
            listener.start(queue: .global())
            var ready = 0
            for _ in 0..<200 {
                if let port = listener.port?.rawValue, port != 0 { ready = Int(port); break }
                Thread.sleep(forTimeInterval: 0.02)
            }
            guard ready != 0 else { throw Fail("the local target found no port") }
            port = ready
        }

        /// How many connections reached it.
        var hits: Int { counter.value }

        deinit { listener.cancel() }
    }

    /// A SOCKS proxy that dials nothing: it notes each address it is asked for and refuses, so a dialer goes on to the
    /// next one. Standing for an outbound, it shows every address the engine would have dialled on that path.
    final class Recorder: @unchecked Sendable {
        private let listener: NWListener
        private final class Asked: @unchecked Sendable {
            private let lock = NSLock()
            private var list: [String] = []
            var all: [String] { lock.withLock { list } }
            func add(_ host: String) { lock.withLock { list.append(host) } }
        }
        private let seen = Asked()
        private(set) var port = 0
        var asked: [String] { seen.all }

        init() throws {
            let parameters = NWParameters.tcp
            parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            listener = try NWListener(using: parameters)
            listener.newConnectionHandler = { [seen] c in
                c.start(queue: .global())
                @Sendable func read(_ n: Int, _ then: @escaping @Sendable ([UInt8]) -> Void) {
                    c.receive(minimumIncompleteLength: n, maximumLength: n) { data, _, _, _ in
                        guard let data, data.count == n else { return c.cancel() }
                        then(Array(data))
                    }
                }
                read(2) { hello in
                    read(Int(hello[1])) { _ in
                        c.send(content: Data([5, 0]), completion: .contentProcessed { _ in })
                        read(4) { head in
                            @Sendable func took(_ host: String) {
                                seen.add(host)
                                c.send(content: Data([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]), completion: .contentProcessed { _ in c.cancel() })
                            }
                            switch head[3] {
                            case 1: read(6) { took($0.prefix(4).map(String.init).joined(separator: ".")) }
                            case 3: read(1) { n in read(Int(n[0]) + 2) { took(String(decoding: $0.dropLast(2), as: UTF8.self)) } }
                            default: read(18) { _ in took("ipv6") }
                            }
                        }
                    }
                }
            }
            listener.start(queue: .global())
            for _ in 0..<200 where port == 0 {
                port = Int(listener.port?.rawValue ?? 0)
                if port == 0 { Thread.sleep(forTimeInterval: 0.02) }
            }
            guard port != 0 else { throw Fail("the recorder found no port") }
        }

        deinit { listener.cancel() }
    }

    /// A resolver standing in for one the config names: names answer with this Mac's loopback, TXT with its own tag, so a
    /// test can tell which resolver answered.
    final class Responder: @unchecked Sendable {
        let tag: String
        private let listener: NWListener
        private let counter = Counter()
        var received: Int { counter.value }
        private(set) var port = 0

        init(tag: String, answerAddress: String = "127.0.0.1") throws {
            self.tag = tag
            let parameters = NWParameters.udp
            parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            listener = try NWListener(using: parameters)
            let txt = "resolver-\(tag)"
            listener.newConnectionHandler = { [counter] connection in
                connection.start(queue: .global())
                func pump() {
                    connection.receiveMessage { data, _, _, _ in
                        if let data {
                            counter.bump()
                            if let reply = Responder.reply(to: Array(data), address: answerAddress, txt: txt) {
                                connection.send(content: Data(reply), completion: .contentProcessed { _ in })
                            }
                        }
                        pump()
                    }
                }
                pump()
            }
            listener.start(queue: .global())
        }

        func listening() throws -> Int {
            for _ in 0..<200 {
                if let ready = listener.port?.rawValue, ready != 0 { port = Int(ready); return port }
                Thread.sleep(forTimeInterval: 0.02)
            }
            throw Fail("the stand-in resolver for \(tag) found no port")
        }

        deinit { listener.cancel() }

        /// The answer to one query: an address for A, this resolver's tag for TXT, an empty answer for anything else.
        static func reply(to query: [UInt8], address: String, txt: String) -> [UInt8]? {
            guard query.count >= 13, query[4] == 0, query[5] == 1 else { return nil }
            var labels = 12
            while labels < query.count, query[labels] != 0 { labels += Int(query[labels]) + 1 }
            guard labels + 5 <= query.count else { return nil }
            let end = labels + 5, type = Int(query[labels + 1]) << 8 | Int(query[labels + 2])
            // `address` may list several, comma separated: an A query gets one record each, in that order.
            let records: [[UInt8]] = switch type {
            case 1: address.split(separator: ",").map { $0.split(separator: ".").compactMap { UInt8($0) } }.filter { $0.count == 4 }
            case 16: [[UInt8(txt.utf8.count)] + Array(txt.utf8)]
            default: []
            }
            var out: [UInt8] = [query[0], query[1], 0x81, 0x80, 0, 1, 0, UInt8(records.count), 0, 0, 0, 0]
            out += query[12..<end]
            for data in records {
                out += [0xC0, 0x0C, 0, UInt8(type), 0, 1, 0, 0, 0, 60, UInt8(data.count >> 8), UInt8(data.count & 0xFF)]
                out += data
            }
            return out
        }
    }

    /// A count that listeners on their own queues can raise.
    final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        func bump() { lock.withLock { count += 1 } }
        var value: Int { lock.withLock { count } }
    }
}
