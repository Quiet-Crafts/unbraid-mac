import Network
import XCTest

/// The engine's first-match walk over a compiled config, independent of the app's own reading (`RestoreTraffic`): a
/// lookup of a name (made through the system resolver, so with no program) and where a TCP connection to port 443 from
/// a program then goes. A field or action it doesn't know fails the test, so it never guesses.
struct EngineWalk {
    let dns: [[String: Any]], route: [[String: Any]], dnsFinal: String, routeFinal: String
    /// Every outbound, endpoint and DNS server tag the config defines.
    let tags: Set<String>, servers: Set<String>

    init(_ config: String) throws {
        let o = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any])
        let d = try XCTUnwrap(o["dns"] as? [String: Any]), r = try XCTUnwrap(o["route"] as? [String: Any])
        dns = (d["rules"] as? [[String: Any]]) ?? []; route = (r["rules"] as? [[String: Any]]) ?? []
        dnsFinal = d["final"] as? String ?? ""; routeFinal = r["final"] as? String ?? ""
        func tagsOf(_ v: Any?) -> [String] { ((v as? [[String: Any]]) ?? []).compactMap { $0["tag"] as? String } }
        tags = Set(tagsOf(o["outbounds"]) + tagsOf(o["endpoints"]))
        servers = Set(tagsOf(d["servers"]))
    }

    static let fake = "198.18.0.5", publicAddress = "203.0.113.80"

    private static func strings(_ v: Any?) -> [String] { (v as? [String]) ?? ((v as? String).map { [$0] } ?? []) }

    /// The address's bytes (4 or 16), nil if it is neither.
    private static func bytes(_ ip: String) -> [UInt8]? {
        if let a = IPv4Address(ip) { return Array(a.rawValue) }
        if let a = IPv6Address(ip) { return Array(a.rawValue) }
        return nil
    }

    /// Whether `ip` is inside `cidr`, for either family: a plain address is a host route. A different family never matches.
    static func inCidr(_ ip: String, _ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
        guard let net = bytes(parts[0]), let addr = bytes(ip), net.count == addr.count else { return false }
        guard let bits = parts.count == 2 ? Int(parts[1]) : net.count * 8, (0...net.count * 8).contains(bits) else { return false }
        for i in 0..<net.count {
            let take = min(8, max(0, bits - i * 8))
            let mask = take == 0 ? 0 : UInt8(truncatingIfNeeded: 0xFF << (8 - take))
            if net[i] & mask != addr[i] & mask { return false }
        }
        return true
    }

    struct DNSAnswer {
        let rcode: String
        let addresses: [String]

        fileprivate var hasAddress: Bool {
            rcode == "NOERROR" && addresses.contains { EngineWalk.bytes($0) != nil }
        }
    }

    private struct DNSMatch {
        let answer: DNSAnswer?
        let inbound: String
    }

    /// Whether `r` matches.
    private func matches(_ r: [String: Any], process: String?, name: String?, ip: String?, qtype: String?, network: String = "tcp", port: Int = 443, dns: DNSMatch? = nil) -> Bool {
        var hit = true
        if r["domain"] != nil || r["domain_suffix"] != nil {
            let exact = Self.strings(r["domain"]).contains { $0 == name }
            let suffix = Self.strings(r["domain_suffix"]).contains { s in
                name.map { n in s.hasPrefix(".") ? n.hasSuffix(s) : (n == s || n.hasSuffix("." + s)) } == true
            }
            hit = name != nil && (exact || suffix)
        }
        for (k, v) in r {
            switch k {
            case "action", "outbound", "server", "no_drop", "rewrite_ttl", "rcode", "invert", "mode", "domain", "domain_suffix": continue
            case "type": XCTAssertEqual(v as? String, "logical")
            case "rules":
                let subs = ((v as? [[String: Any]]) ?? []).map { matches($0, process: process, name: name, ip: ip, qtype: qtype, network: network, port: port, dns: dns) }
                hit = hit && (r["mode"] as? String == "or" ? subs.contains(true) : subs.allSatisfy { $0 })
            case "inbound": hit = hit && Self.strings(v).contains(dns?.inbound ?? "tun")
            case "auth_user", "protocol": hit = false
            case "query_type": hit = hit && qtype.map { Self.strings(v).contains($0) } == true
            case "ip_version": hit = hit && (ip.flatMap(Self.bytes).map { $0.count == ((v as? Int) == 6 ? 16 : 4) } ?? ((v as? Int) == 4))
            case "network": hit = hit && Self.strings(v).contains(network)
            case "disable_cache", "disable_optimistic_cache":
                let manualResolve = k == "disable_optimistic_cache" && r["action"] as? String == "resolve"
                guard (dns != nil || manualResolve), v as? Bool == true else { XCTFail("unsupported DNS field \(k)"); return false }
            case "match_response", "ip_accept_any":
                guard let dns, v as? Bool == true else { XCTFail("unsupported DNS field \(k)"); return false }
                let hasEvidence = k == "match_response" ? dns.answer != nil : dns.answer?.hasAddress == true
                hit = hit && hasEvidence
            case "strategy":
                guard dns == nil, r["action"] as? String == "resolve", v as? String == "ipv4_only" else {
                    XCTFail("unsupported resolve strategy"); return false
                }
            case "port": hit = hit && network != "icmp" && ((v as? [Int])?.contains(port) ?? ((v as? Int) == port))
            case "ip_cidr":
                let addresses = dns?.answer?.addresses ?? [ip].compactMap { $0 }
                hit = hit && addresses.contains { ip in Self.strings(v).contains { Self.inCidr(ip, $0) } }
            case "process_path_regex":
                hit = hit && process.map { p in
                    Self.strings(v).contains { (try? NSRegularExpression(pattern: $0))?.firstMatch(in: p, range: NSRange(p.startIndex..., in: p)) != nil }
                } == true
            default: XCTFail("unknown field \(k)"); return false
            }
        }
        return hit != (r["invert"] as? Bool == true)
    }

    /// Who answers a `qtype` lookup of `name`: "server:<tag>" or "rcode:<code>".
    func lookup(_ name: String, _ qtype: String) -> String {
        lookup(name, qtype) { _, _, _ in nil }
    }

    /// Evaluation has evidence only when the fixture supplies this query's answer.
    func lookup(_ name: String, _ qtype: String, process: String? = nil, inbound: String = "tun",
                answering: (String, String, String) -> DNSAnswer?) -> String {
        var answer: DNSAnswer?
        var result: String?
        for rule in dns {
            let action = rule["action"] as? String ?? "route"
            // Keep checking rule fields even once a terminal rule decides the result.
            let hit = matches(rule, process: process, name: name, ip: nil, qtype: qtype, dns: DNSMatch(answer: answer, inbound: inbound))
            switch action {
            case "evaluate", "respond", "route", "reject", "predefined": break
            default: XCTFail("unknown DNS action \(action)"); continue
            }
            guard result == nil, hit else { continue }
            switch action {
            case "evaluate":
                let server = rule["server"] as? String ?? ""
                guard servers.contains(server) else { XCTFail("unknown evaluation server \(server)"); continue }
                answer = answering(server, name, qtype)
            case "respond":
                guard let answer else { XCTFail("respond without a matching evaluated answer"); continue }
                result = "rcode:\(answer.rcode)"
            case "reject":
                result = "rcode:REFUSED"
            case "predefined":
                result = "rcode:\(rule["rcode"] as? String ?? "")"
            default:
                result = "server:\(rule["server"] as? String ?? "")"
            }
        }
        return result ?? "server:\(dnsFinal)"
    }

    /// The first rule matching a literal packet without a sniffed protocol.
    func firstLiteralRouteAction(_ process: String?, ip: String, network: String, port: Int) -> String? {
        route.first { matches($0, process: process, name: nil, ip: ip, qtype: nil, network: network, port: port) }
            .map { $0["action"] as? String ?? "route" }
    }

    /// Where a connection goes: "exit:<tag> via <resolver>" or "reject".
    func connect(_ process: String?, name: String?, ip: String, network: String = "tcp", port: Int = 443) -> String {
        var ip = ip, resolver = "-"
        for r in route where matches(r, process: process, name: name, ip: ip, qtype: nil, network: network, port: port) {
            if let o = r["outbound"] as? String { return "exit:\(o) via \(resolver)" }
            switch r["action"] as? String {
            case "reject": return "reject"
            case "resolve": resolver = r["server"] as? String ?? "-"; if name != nil { ip = Self.publicAddress }
            case "sniff", "route-options", "hijack-dns": continue
            default: XCTFail("unknown action \(String(describing: r["action"]))"); return "?"
            }
        }
        return "exit:\(routeFinal) via \(resolver)"
    }

    /// Where a connection to `name` (a fake address) goes once a resolve answers it with `answer`, and the addresses it
    /// then dials: "exit:<tag> <address,…>" or "reject". An address rule matches when any address is covered; one that
    /// picks an outbound by its own `ip_cidr` alone dials only the addresses it covers (the engine's address-rule patch).
    func dial(_ process: String?, name: String, answer: [String], network: String = "tcp",
              onResolve: (String?) -> Void = { _ in }) -> String {
        var addresses = [Self.fake], resolved = false
        for r in route {
            let candidates: [String?] = addresses.isEmpty ? [nil] : addresses.map(Optional.some)
            guard candidates.contains(where: { matches(r, process: process, name: name, ip: $0, qtype: nil, network: network) }) else { continue }
            if let o = r["outbound"] as? String {
                let cidrs = Self.strings(r["ip_cidr"])
                if resolved, !cidrs.isEmpty, r["invert"] == nil, r["type"] == nil, r["domain"] == nil, r["domain_suffix"] == nil, addresses.count > 1 {
                    let covered = addresses.filter { a in cidrs.contains { Self.inCidr(a, $0) } }
                    if !covered.isEmpty { addresses = covered }
                }
                return "exit:\(o) \(addresses.joined(separator: ","))"
            }
            switch r["action"] as? String {
            case "reject": return "reject"
            case "resolve":
                onResolve(r["server"] as? String)
                addresses = answer
                resolved = true
            case "sniff", "route-options", "hijack-dns": continue
            default: XCTFail("unknown action \(String(describing: r["action"]))"); return "?"
            }
        }
        return "exit:\(routeFinal) \(addresses.joined(separator: ","))"
    }

    /// The whole outcome for `name` from `process`: its A and TXT answers and where the connection goes.
    func outcome(_ process: String?, _ name: String) -> String {
        let a = lookup(name, "A"), txt = lookup(name, "TXT")
        let conn = a == "server:fake" ? connect(process, name: name, ip: Self.fake)
            : a.hasPrefix("server:") ? connect(process, name: nil, ip: Self.publicAddress) : "none"
        return "A=\(a) TXT=\(txt) \(conn)"
    }
}
