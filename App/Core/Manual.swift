import Foundation
import Security

/// Manually configured servers: OpenVPN (.ovpn) and Shadowsocks (ss:// links) → sing-box JSON.
nonisolated enum Manual {
    private static let maxOvpn = 256 * 1024
    private static let defaultCiphers = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]
    private static let digests = words("SHA1 SHA224 SHA256 SHA384 SHA512")
    private static let tlsVersions = words("1.0 1.1 1.2 1.3")
    private static let profiles = words("legacy preferred insecure suiteb")
    private static let maxSsLink = 8 * 1024
    private static let maxSsUserinfo = 1024
    private static let maxSsName = 128
    private static let maxHost = 253

    nonisolated(unsafe) private static let pem = /-----BEGIN ([A-Za-z0-9 ]+)-----[\s\S]*?-----END \1-----/
    /// The only key a <tls-crypt-v2> block takes. Its label has hyphens, which `pem` doesn't match.
    nonisolated(unsafe) private static let cryptV2 = /-----BEGIN (OpenVPN tls-crypt-v2 client key)-----[\s\S]*?-----END \1-----/
    nonisolated(unsafe) private static let cipher = /AES-(128|192|256)-(CBC|GCM)|CHACHA20-POLY1305|(CAMELLIA|ARIA)-(128|192|256)-CBC/

    private static func words(_ s: String) -> Set<String> { Set(s.split(separator: " ").map(String.init)) }

    /// The TLS 1.2 suites sing-openvpn's `tls.cipher` accepts, by OpenSSL and by IANA name.
    private static let tlsCiphers = words(
        "RC4-SHA DES-CBC3-SHA AES128-SHA AES256-SHA AES128-SHA256 AES128-GCM-SHA256 AES256-GCM-SHA384 "
            + "ECDHE-ECDSA-AES128-SHA ECDHE-ECDSA-AES256-SHA ECDHE-ECDSA-RC4-SHA ECDHE-RSA-RC4-SHA ECDHE-RSA-DES-CBC3-SHA "
            + "ECDHE-RSA-AES128-SHA ECDHE-RSA-AES256-SHA ECDHE-ECDSA-AES128-SHA256 ECDHE-RSA-AES128-SHA256 "
            + "ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-RSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-RSA-AES256-GCM-SHA384 "
            + "ECDHE-ECDSA-CHACHA20-POLY1305 ECDHE-RSA-CHACHA20-POLY1305 "
            + "TLS_RSA_WITH_RC4_128_SHA TLS_RSA_WITH_3DES_EDE_CBC_SHA TLS_RSA_WITH_AES_128_CBC_SHA TLS_RSA_WITH_AES_256_CBC_SHA "
            + "TLS_RSA_WITH_AES_128_CBC_SHA256 TLS_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_AES_256_GCM_SHA384 "
            + "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA TLS_ECDHE_ECDSA_WITH_RC4_128_SHA "
            + "TLS_ECDHE_RSA_WITH_RC4_128_SHA TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA "
            + "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 "
            + "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 "
            + "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")

    private static let used = words(
        "client tls-client pull remote remote-random port rport proto dev dev-type ca cert key "
            + "tls-auth tls-crypt tls-crypt-v2 key-direction auth-user-pass auth-retry cipher data-ciphers ncp-ciphers "
            + "data-ciphers-fallback ncp-disable auth remote-cert-tls remote-cert-eku remote-cert-ku ns-cert-type "
            + "verify-x509-name tls-version-min tls-version-max tls-cert-profile comp-lzo compress allow-compression "
            + "mssfix fragment tun-mtu reneg-sec reneg-bytes reneg-pkts ping ping-restart keepalive tls-timeout "
            + "hand-window explicit-exit-notify replay-window peer-fingerprint key-method tls-cipher pull-filter compat-mode block-ipv6 "
            + "dhcp-option dns route-nopull extra-certs")

    /// Directives that only affect the host OS, routing, logging or scripts; sing-box decides routing itself, scripts never run.
    private static let ignored = words(
        "nobind persist-key persist-tun persist-local-ip persist-remote-ip resolv-retry verb mute mute-replay-warnings "
            + "connect-retry connect-retry-max connect-timeout server-poll-timeout auth-nocache fast-io float sndbuf rcvbuf "
            + "socket-flags tcp-nodelay tcp-queue-limit txqueuelen user group daemon log log-append syslog status "
            + "suppress-timestamps script-security up down up-restart down-pre route-up route-pre-down ipchange setenv "
            + "setenv-safe route route-ipv6 route-gateway route-metric route-delay route-method route-noexec "
            + "redirect-gateway redirect-private block-outside-dns dhcp-renew dhcp-release register-dns "
            + "ifconfig-noexec ifconfig-nowarn push-peer-info disable-occ ignore-unknown-option remote-random-hostname "
            + "tls-exit ping-exit ping-timer-rem inactive lport local bind topology "
            + "tun-ipv6 mlock mtu-disc mtu-test link-mtu tun-mtu-extra dev-node ip-win32 win-sys keysize "
            + "x509-username-field opt-verify allow-pull-fqdn tran-window auth-token show-ciphers "
            + "windows-driver disable-dco max-routes route-ipv6-gateway comp-noadapt mark nice passtos "
            + "http-proxy-retry socks-proxy-retry writepid status-version up-delay echo allow-recursive-routing allow-nonadmin "
            + "cd chroot tmp-dir machine-readable-output errors-to-stderr show-net-up hash-size bcast-buffers setcon preresolve")

    /// Options OpenVPN knows and unbraid can't follow, which check the server, protect the connection or choose where it
    /// goes: refused even where the file says to ignore what isn't known (`ignore-unknown-option`).
    private static let neverIgnored = words(
        "verify-hash tls-verify tls-groups ecdh-curve x509-track proto-force no-replay client-nat ifconfig-ipv6 bind-dev "
            + "remap-usr1 tun-mtu-max key-derivation force-tls-key-material-export session-timeout http-proxy-override ip-remote-hint "
            + "protocol-flags max-packet-size engine providers pkcs11-id pkcs11-providers config")

    /// Every TLS 1.3 suite the engine offers. It can't be told to offer fewer, so a file that names them all asks for
    /// what it does anyway.
    private static let tls13Suites = words("TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256")

    private static let rejected = [
        "pkcs12": "PKCS#12 bundles aren't supported; use a .ovpn with inline <ca>, <cert> and <key> blocks",
        "secret": "Static-key (secret) profiles aren't supported",
        "mode": "Only client profiles are supported",
        "tls-server": "Only client profiles are supported",
        "server": "Only client profiles are supported",
        "http-proxy": "OpenVPN over an HTTP proxy isn't supported",
        "socks-proxy": "OpenVPN over a SOCKS proxy isn't supported",
        "plugin": "OpenVPN plugins aren't supported",
        "crl-verify": "crl-verify isn't supported",
        "static-challenge": "Interactive (2FA) logins aren't supported",
        "auth-user-pass-verify": "Only client profiles are supported",
        "ifconfig": "Static tunnel addresses aren't supported",
        "askpass": "Encrypted private keys aren't supported",
        "capath": "capath isn't supported; embed the CA in a <ca> block",
        "cryptoapicert": "Windows certificate store isn't supported",
        "management": "Management interface isn't supported",
        "tls-ciphersuites": "tls-ciphersuites (a TLS 1.3 cipher restriction) can't be enforced; remove it from the profile",
    ]

    private static let blockNames = words("ca cert key tls-auth tls-crypt tls-crypt-v2 dh extra-certs auth-user-pass peer-fingerprint")
    private static let pullActions = words("accept ignore reject")
    private static let serverEku: Set = ["serverauth", "tls web server authentication", "1.3.6.1.5.5.7.3.1"]
    private static let clientEku: Set = ["clientauth", "tls web client authentication", "1.3.6.1.5.5.7.3.2"]

    /// `seq` keeps every directive in file order, for options where a later one overrides an earlier one of another name.
    private struct Cfg {
        var d: [String: [[String]]] = [:]
        var keys: [String] = []
        var blocks: [String: String] = [:]
        var blockKeys: [String] = []
        var seq: [(String, [String])] = []

        func has(_ k: String) -> Bool { d[k] != nil }
        /// Where an option or <block> first stands: an error says the line, never the file's own text.
        var lines: [String: Int] = [:]
        func at(_ k: String) -> String { lines[k].map { " at line \($0)" } ?? "" }
        func arg(_ k: String, _ i: Int = 0) -> String? { d[k]?.last.flatMap { $0.indices.contains(i) ? $0[i] : nil } }
        func last(_ k: String...) -> (String, [String])? { seq.last { k.contains($0.0) } }
    }

    /// The server fingerprints a file names; a block of them may hold comments.
    private static func fingerprints(_ c: Cfg) -> [String] {
        (c.d["peer-fingerprint"] ?? []).compactMap(\.first)
            + lines(c.blocks["peer-fingerprint"] ?? "").map(trim).filter { !$0.isEmpty && !$0.hasPrefix("#") && !$0.hasPrefix(";") }
    }

    private static func req(_ ok: Bool, _ message: @autoclosure () -> String) throws { if !ok { throw Fail(message()) } }
    private static func trim(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }
    /// `s` cut to what a name may be: at most the 40 characters an import gives a name (`Importer`, `AppModel`), and
    /// never past `maxSsName` of the units that guard counts — a country flag is one character and four of them. Both
    /// limits are met at a character boundary, so the cut name is one the label check below takes.
    private static func fitName(_ s: String) -> String {
        var out = ""
        guard Backup.shows(s) else { return "" }
        for c in Backup.visible(s).trimmingCharacters(in: .whitespacesAndNewlines).prefix(40) {
            let next = out + String(c)
            if next.utf16.count > maxSsName { break }
            out = next
        }
        return out.trimmingCharacters(in: .whitespacesAndNewlines)
    }
    /// A name as typed or taken from a file, cut to 40 characters, with no space left where it was cut.
    static func cleanName(_ raw: String) -> String { fitName(raw) }
    /// Kotlin's `lines()`: keeps empty lines, splits on \n, \r\n and \r.
    private static func lines(_ s: String) -> [String] { s.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init) }

    /// The words of a line as OpenVPN splits them (options.c, `parse_line`): a quote counts only at the start of a word and
    /// its end ends the word; a backslash quotes the next character, except inside single quotes.
    private static func tokens(_ line: String) -> [String] {
        var out: [String] = []
        let cs = Array(line)
        var i = 0
        while true {
            while i < cs.count, cs[i].isWhitespace { i += 1 }
            guard i < cs.count, cs[i] != "#", cs[i] != ";" else { return out }
            let quote: Character? = cs[i] == "\"" || cs[i] == "'" ? cs[i] : nil
            if quote != nil { i += 1 }
            var word = ""
            while i < cs.count, quote.map({ cs[i] != $0 }) ?? !cs[i].isWhitespace {
                if cs[i] == "\\", quote != "'", i + 1 < cs.count { i += 1 }
                word.append(cs[i])
                i += 1
            }
            i += 1
            out.append(word)
        }
    }

    /// The server a <connection> block names, as a `remote` line. With such blocks OpenVPN tries those servers and no other
    /// `remote`. Each has its own port and protocol, or those the file gave before it; anything else in one would hold for
    /// that server alone, which can't be done.
    private static func server(_ block: String, in c: Cfg) throws -> [String] {
        let b = try read(block)
        for k in b.keys {
            if let why = rejected[k] { throw Fail(why) }
            try req(words("remote proto port rport").contains(k) || ignored.contains(k), "A <connection> block with other options than remote, port and proto isn't supported")
        }
        guard b.blockKeys.isEmpty, let remotes = b.d["remote"], remotes.count == 1, let a = remotes.first, let host = a.first else { throw Fail("Invalid <connection> block") }
        return [host, a.count > 1 ? a[1] : (b.last("port", "rport") ?? c.last("port", "rport"))?.1.first ?? "1194",
                a.count > 2 ? a[2] : b.arg("proto") ?? c.arg("proto") ?? "udp"]
    }

    private static func read(_ text: String) throws -> Cfg {
        var c = Cfg()
        var open: String?, openedAt = 0
        var buf = ""
        var servers: [[String]] = []
        for (i, raw) in lines(text.hasPrefix("\u{FEFF}") ? String(text.dropFirst()) : text).enumerated() {
            let line = trim(raw)
            if let o = open {
                // OpenVPN reads no further than the tag: a comment may follow it.
                if line.hasPrefix("</\(o)>") {
                    if o == "connection" { servers.append(try server(buf, in: c)) } else if c.blocks.updateValue(buf, forKey: o) == nil { c.blockKeys.append(o) }
                    buf = ""; open = nil
                } else { buf += (o == "auth-user-pass" ? raw : line) + "\n" }
                continue
            }
            let t = tokens(line)
            guard let first = t.first else { continue }
            if t.count == 1 && first.hasPrefix("<") && first.hasSuffix(">") && !first.hasPrefix("</") { open = String(first.dropFirst().dropLast()); openedAt = i + 1; c.lines[first] = c.lines[first] ?? i + 1; continue }
            let name = first.hasPrefix("--") ? String(first.dropFirst(2)) : first
            if c.d[name] == nil { c.keys.append(name); c.lines[name] = i + 1 }
            let args = Array(t.dropFirst())
            c.d[name, default: []].append(args)
            c.seq.append((name, args))
        }
        if open != nil { throw Fail("Unterminated block at line \(openedAt)") }
        if !servers.isEmpty {
            c.d["remote"] = servers
            if !c.keys.contains("remote") { c.keys.append("remote") }
        }
        return c
    }

    private static func pems(_ name: String, _ block: String) throws -> String {
        try req(block.firstMatch(of: /-----BEGIN ENCRYPTED|(?m)^\s*Proc-Type:/) == nil, "Encrypted private keys aren't supported")
        let found = block.matches(of: name == "tls-crypt-v2" ? cryptV2 : pem).map { lines(String($0.output.0)).map(trim).joined(separator: "\n") }
        try req(!found.isEmpty, "The <\(name)> block is empty or malformed")
        return found.joined(separator: "\n")
    }

    private static func network(_ s: String) throws -> String {
        var n = s.lowercased()
        if n.hasSuffix("-client") { n.removeLast(7) }
        try req(words("udp udp4 udp6 tcp tcp4 tcp6").contains(n), "Unsupported protocol (use udp or tcp)")
        return n
    }

    private static func seconds(_ k: String, _ v: String?) throws -> String {
        guard let n = v.flatMap({ Int($0) }), n >= 0 else { throw Fail("Invalid \(k) value") }
        return "\(n)s"
    }

    /// `optional`: a list may mark a cipher with "?", which drops it where it isn't supported.
    private static func ciphers(_ k: String, _ v: String, optional: Bool = false) throws -> [String] {
        let why = "Unsupported cipher in \(k) (use AES-GCM, ChaCha20 or an AES/Camellia/ARIA CBC cipher)"
        let found = try v.uppercased().split(separator: ":").compactMap { entry -> String? in
            let marked = optional && entry.hasPrefix("?")
            let name = String(marked ? entry.dropFirst() : entry)
            let known = name.wholeMatch(of: cipher) != nil
            try req(known || marked, why)
            return known ? name : nil
        }
        return found
    }

    // Older versions saved these profiles. Keep them readable in backups and check them when picking a route.
    private static func problem(_ c: Cfg) -> String? { c.arg("fragment", 1) == "mtu" ? "The mtu option on a fragment line isn't supported." : nil }

    static func ovpnProblem(_ p: OvpnProfile) -> String? { (try? read(p.config)).flatMap { problem($0) } }

    /// Validates a .ovpn and keeps it with its login. Throws Fail with a readable reason.
    static func parseOvpn(_ text: String, name: String, username: String, password: String) throws -> OvpnProfile {
        let p = OvpnProfile(name: name, config: text, username: username, password: password)
        _ = try build("check", p, importing: true)
        return p
    }

    struct WarningConfirmation {
        private(set) var warning: String?
        mutating func allows(_ next: String?) -> Bool {
            guard let next else { warning = nil; return true }
            guard warning != next else { return true }
            warning = next
            return false
        }
        mutating func clear() { warning = nil }
    }

    private static let risk = " Someone between you and this server may be able to read or change your traffic. Import it only if the server can't be updated."

    static func weakness(_ p: OvpnProfile) throws -> String? {
        let c = try read(p.config)
        var issues: [String] = []
        if ["1.0", "1.1"].contains(c.arg("tls-version-min") ?? "") { issues.append("allows TLS 1.0 or 1.1") }
        if (c.arg("tls-cipher") ?? "").split(separator: ":").contains(where: { $0.contains("RC4") || $0.contains("3DES") || $0.contains("DES-CBC3") }) {
            issues.append("allows the broken RC4 or 3DES ciphers")
        }
        if c.arg("tls-cert-profile") == "insecure" { issues.append("accepts weak server certificates (tls-cert-profile insecure)") }
        let role = c.last("remote-cert-eku", "remote-cert-tls").map { key, args in
            args.count == 1 && (key == "remote-cert-tls" ? args[0].lowercased() == "server" : serverEku.contains(args[0].lowercased()))
        } ?? false
        let fingerprint = !fingerprints(c).isEmpty
        if !role && c.arg("ns-cert-type") != "server" && (c.arg("verify-x509-name") ?? "").isEmpty && !fingerprint {
            issues.append("doesn't check that it reaches the right server (no remote-cert-tls server, verify-x509-name or peer-fingerprint)")
        }
        return issues.isEmpty ? nil : "This config \(issues.joined(separator: ", "))." + risk
    }

    /// What an import must confirm before saving: server details that changed from the saved copy and weak security.
    static func importNotice(saved: OwnServer?, next: OwnServer) -> String? {
        func address(_ p: SsProfile) -> String { p.server.contains(":") ? "[\(p.server)]:\(p.port)" : "\(p.server):\(p.port)" }
        var change: String?
        if let saved, let old = saved.wg, let new = next.wg {
            let key = old.publicKey != new.publicKey
            if key || old.endpoint != new.endpoint {
                let what = !key ? "address" : old.endpoint == new.endpoint ? "public key" : "address and public key"
                change = "The WireGuard \(what) changed for “\(Backup.label(saved.name, or: "this server"))”.\n"
                    + "Saved: \(Backup.label(old.endpoint, or: "unknown", 300))\nNew: \(new.endpoint)"
                    + (key ? "\nSaved public key: \(Backup.label(old.publicKey, or: "unknown", 64))\nNew public key: \(new.publicKey)" : "")
            }
        } else if let saved, let old = saved.ss, let new = next.ss, address(old) != address(new) {
            change = "The Shadowsocks address changed for “\(Backup.label(saved.name, or: "this server"))”.\n"
                + "Saved: \(Backup.safe(address(old), 261))\nNew: \(address(new))"
        } else if let saved, saved.ovpn != nil, let new = next.ovpn {
            var seen = Set<String>()
            let hosts = ovpnHosts(new).filter { seen.insert($0).inserted }
                .map { Backup.label($0, or: "unknown", 253) }.joined(separator: ", ")
            change = "The backup kept only the OpenVPN name “\(Backup.label(saved.name, or: "this server"))”. Check the address before importing.\nNew: \(hosts)"
        }
        var weak: String?
        if let o = next.ovpn { weak = (try? weakness(o)) ?? nil } else if let s = next.ss { weak = weakness(s) }
        let parts = [change, weak.map { "Weak security: \($0)" }].compactMap { $0 }
        return parts.isEmpty ? nil : parts.joined(separator: "\n\n")
    }

    static func weakness(_ p: SsProfile) -> String? {
        p.method.contains("gcm") || p.method.contains("poly1305") ? nil : "\(p.method) has no integrity check." + risk
    }

    /// A sing-box `openvpn-client` endpoint for `p`.
    static func ovpnEndpoint(_ tag: String, _ p: OvpnProfile) throws -> J { try build(tag, p, importing: false) }

    /// The host of every `remote` line of `p`, as the engine is given them; empty when it won't read.
    static func ovpnHosts(_ p: OvpnProfile) -> [String] {
        guard let c = try? read(p.config) else { return [] }
        return (c.d["remote"] ?? []).map { $0.first ?? "" }
    }

    struct OvpnDns: Equatable {
        let fallback: String?
        let noPull: Bool
    }

    /// The tunnel has room for one plain IPv4 fallback. Numbered servers take precedence in priority order.
    static func ovpnDns(_ p: OvpnProfile) -> OvpnDns {
        guard let c = try? read(p.config) else { return OvpnDns(fallback: nil, noPull: false) }
        func ipv4(_ s: String) -> Bool { !s.contains("/") && s == s.trimmingCharacters(in: .whitespacesAndNewlines) && FilterServer.ipv4(s) }
        var groups: [Int: [[String]]] = [:]
        for a in c.d["dns"] ?? [] where a.count >= 4 && a[0] == "server" && Int(a[1]) != nil {
            groups[Int(a[1])!, default: []].append(a)
        }
        var fallback: String?
        for key in groups.keys.sorted() {
            let group = groups[key]!
            // Only general, plain UDP groups that don't require validation can serve as the fallback.
            let plain = group.allSatisfy { a in
                switch a[2] {
                case "address": return true
                case "transport": return a.count == 4 && a[3] == "plain"
                case "dnssec": return a.count == 4 && ["no", "optional"].contains(a[3].lowercased())
                default: return false
                }
            }
            guard plain else { continue }
            let found = group.filter { $0[2] == "address" }.flatMap { $0.dropFirst(3) }
                .map { $0.hasSuffix(":53") ? String($0.dropLast(3)) : $0 }
                .first(where: ipv4)
            if let found { fallback = found; break }
        }
        if fallback == nil {
            fallback = (c.d["dhcp-option"] ?? []).lazy.compactMap { a in
                a.first == "DNS" && a.count > 1 && ipv4(a[1]) ? a[1] : nil
            }.first
        }
        return OvpnDns(fallback: fallback, noPull: c.has("route-nopull"))
    }

    /// The login to use: what was typed wins; otherwise the profile's inline `<auth-user-pass>` block (username line, password line).
    private static func login(_ p: OvpnProfile, _ inline: String?) -> (String, String) {
        let l = lines(inline ?? "").filter { !trim($0).isEmpty }
        // The file may hold the username alone; its password goes only with its own username.
        let user = p.username.allSatisfy(\.isWhitespace) ? l.first.map(trim) ?? "" : p.username
        return (user, p.password.isEmpty && l.count >= 2 && user == trim(l[0]) ? l[1] : p.password)
    }

    private static func build(_ tag: String, _ p: OvpnProfile, importing: Bool) throws -> J {
        try req(p.config.utf16.count <= maxOvpn, "That file is too large for an OpenVPN config")
        let c = try read(p.config)
        let skipped = Set((c.d["ignore-unknown-option"] ?? []).joined().map { $0.hasPrefix("--") ? String($0.dropFirst(2)) : $0 }).subtracting(neverIgnored)
        for k in c.keys {
            if k == "tls-ciphersuites", let v = c.arg(k), tls13Suites.isSubset(of: v.split(separator: ":").map(String.init)) { continue }
            if let why = rejected[k] { throw Fail(why) }
            try req(used.contains(k) || ignored.contains(k) || skipped.contains(k), "Unsupported OpenVPN option\(c.at(k))")
        }
        for k in c.blockKeys {
            if let why = rejected[k] { throw Fail(why) }
            try req(blockNames.contains(k) || skipped.contains(k), "Unsupported OpenVPN block\(c.at("<\(k)>"))")
        }
        try req(c.has("client") || (c.has("tls-client") && c.has("pull")), "Not a client profile (no 'client' line)")
        let dev = c.arg("dev"), devType = c.arg("dev-type")
        try req(devType.map { $0 == "tun" } ?? (dev?.hasPrefix("tun") == true), "Only tun (layer 3) profiles are supported")
        try req(c.arg("key-method") == nil || c.arg("key-method") == "2", "Unsupported key-method")

        var defaultPort = 1194
        if let v = c.last("port", "rport")?.1.first {
            guard let n = Int(v) else { throw Fail("Invalid port") }
            defaultPort = n
        }
        let defaultNet = try network(c.arg("proto") ?? "udp")
        var remotes: [(host: String, port: Int, net: String)] = []
        for a in c.d["remote"] ?? [] {
            let host = a.first ?? ""
            try req(!trim(host).isEmpty, "Empty remote host")
            // An older saved profile must still build alongside the other routes.
            if importing { try req(host.caseInsensitiveCompare("YOUR_SERVER_IP") != .orderedSame, "Replace YOUR_SERVER_IP in the file with your NAS address or DDNS name") }
            var port = defaultPort
            if a.count > 1 {
                guard let n = Int(a[1]) else { throw Fail("Invalid remote port") }
                port = n
            }
            try req((1...65535).contains(port), "Remote port out of range")
            let net = try a.count > 2 ? network(a[2]) : defaultNet
            remotes.append((host, port, net))
        }
        try req(!remotes.isEmpty, "The profile has no 'remote' server")

        try req(!c.has("ca") || c.blocks["ca"] != nil, "The CA must be inline (<ca> block), not a file path")
        for k in ["cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2"] {
            try req(!c.has(k) || c.blocks[k] != nil, "\(k) must be inline (<\(k)> block), not a file path")
        }
        let fingerprints = Self.fingerprints(c)
        try req(c.blocks["ca"] != nil || !fingerprints.isEmpty, "The profile has no <ca> block")
        try req((c.blocks["cert"] != nil) == (c.blocks["key"] != nil), "The profile needs both <cert> and <key>, or neither")
        let wraps = ["tls-auth", "tls-crypt", "tls-crypt-v2"].filter { c.blocks[$0] != nil }
        try req(wraps.count <= 1, "Use only one of tls-auth, tls-crypt and tls-crypt-v2")

        try req(c.blocks["extra-certs"] == nil || c.blocks["cert"] != nil, "<extra-certs> needs a <cert> block")

        let needsLogin = c.has("auth-user-pass") || c.blocks["auth-user-pass"] != nil
        let (user, pass) = login(p, c.blocks["auth-user-pass"])
        try req(!needsLogin || (!trim(user).isEmpty && !pass.isEmpty), "This profile needs a username and password")

        var compat = 0
        if let v = c.arg("compat-mode") {
            guard let m = v.wholeMatch(of: /([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/) else { throw Fail("Invalid compat-mode") }
            compat = Int(m.1)! * 10000 + Int(m.2)! * 100 + Int(m.3)!
        }
        let before24 = compat > 0 && compat < 20400
        let before25 = compat > 0 && compat < 20500
        func single(_ k: String, _ a: [String]) throws -> String {
            let l = try ciphers(k, a.first ?? "")
            guard l.count == 1 else { throw Fail("Invalid \(k) value") }
            return l[0]
        }
        // OpenVPN stores `cipher` and `data-ciphers-fallback` in one slot, so whichever comes last names the cipher.
        var named: String?
        // OpenVPN 2.6 doesn't use a lone `cipher` at all, so one the engine doesn't have refuses the file only where it would.
        let cipherCounts = before25 || c.has("data-ciphers-fallback") || c.has("ncp-disable")
        for (k, a) in c.seq where k == "cipher" || k == "data-ciphers-fallback" { named = cipherCounts ? try single(k, a) : try? single(k, a) }
        let explicit = try (c.arg("data-ciphers") ?? c.arg("ncp-ciphers")).map { try ciphers("data-ciphers", $0, optional: true) }
        if importing, let why = problem(c) { throw Fail(why) }
        var pinned: [String]?
        if c.has("ncp-disable") {
            guard let cip = c.arg("cipher") else { throw Fail("ncp-disable needs a cipher line") }
            pinned = [try single("cipher", [cip])]
        }
        try req(!before24 || named != nil, "compat-mode below 2.4.0 needs a cipher line (the old BF-CBC default isn't supported)")
        // OpenVPN 2.6 negotiates only from data-ciphers; a lone `cipher` is the fallback only for compat-mode < 2.4.0 or data-ciphers-fallback.
        let fallback = pinned?[0] ?? (c.has("data-ciphers-fallback") || before24 ? named : nil)
        let base = explicit ?? defaultCiphers
        var dataCiphers = pinned
        if dataCiphers == nil {
            let l = before25 && named != nil && !base.contains(named!) ? base + [named!] : base
            try req(!l.isEmpty, "Unsupported cipher in data-ciphers (use AES-GCM, ChaCha20 or an AES/Camellia/ARIA CBC cipher)")
            dataCiphers = explicit != nil || l != defaultCiphers ? l : nil
        }
        // OpenVPN also takes IANA names with dashes ("TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384"); the engine knows the
        // underscore form.
        // The list is what the client offers, in order: one the engine doesn't have is left out, as OpenSSL does.
        // "DEFAULT" names no list of its own, and a level of 0 or 1 only asks for less than the engine does anyway.
        let tlsCipher = c.arg("tls-cipher").flatMap { v -> String? in
            // Each of these leaves the engine's own suites as they are. Any other rule, or a group of suites, can't be followed.
            let names = v.split(separator: ":").map(String.init).filter { !words("!aNULL !eNULL !NULL !EXP !LOW @SECLEVEL=0 @SECLEVEL=1").contains($0) }
            if names == ["DEFAULT"] { return nil }
            guard names.allSatisfy({ $0.wholeMatch(of: /[A-Z][A-Z0-9]*([-_][A-Za-z0-9]+)+/) != nil }) else { return "" }
            return names.map { $0.hasPrefix("TLS-") && $0.contains("-WITH-") ? $0.replacingOccurrences(of: "-", with: "_") : $0 }
                .filter(tlsCiphers.contains).joined(separator: ":")
        }
        if tlsCipher == "" { throw Fail("Unsupported tls-cipher (only the TLS 1.2 suites sing-box implements, by OpenSSL or IANA name)") }
        // OpenSSL also takes "SHA-256" and "SHA2-256".
        let auth = c.arg("auth")?.uppercased().replacing(/^SHA2?-(?=[0-9])/, with: "SHA")
        if let auth { try req(digests.contains(auth), "Unsupported auth digest") }

        var lzo: String?
        if c.has("comp-lzo") {
            let v = (c.arg("comp-lzo") ?? "adaptive").lowercased()
            try req(words("yes no adaptive asym").contains(v), "Unsupported comp-lzo value")
            lzo = v == "adaptive" && c.last("comp-lzo", "comp-noadapt")?.0 == "comp-noadapt" ? "yes" : v
        }
        var compress: String?
        if c.has("compress") {
            let v = (c.arg("compress") ?? "stub").lowercased()
            try req(words("stub stub-v2 lz4 lz4-v2 lzo migrate").contains(v), "Unsupported compression")
            // `compress lzo` is `comp-lzo yes` by its newer name.
            if v == "lzo" { lzo = "yes" } else { compress = v }
        }
        let compressing = (lzo != nil && lzo != "no") || compress?.hasPrefix("lz4") == true
        let allow = c.arg("allow-compression")
        if let allow { try req(words("no asym yes").contains(allow), "Invalid allow-compression") }
        try req(!compressing || allow != "no", "allow-compression no conflicts with the compression in this profile")

        let tcp = remotes.contains { $0.net.hasPrefix("tcp") }
        var fragment: Int?
        if let f = c.arg("fragment") {
            guard let n = Int(f), n >= 68 else { throw Fail("Invalid fragment value") }
            fragment = n
        }
        try req(fragment == nil || !tcp, "fragment only works over UDP")
        var mtu: Int?
        if let m = c.arg("tun-mtu") {
            guard let n = Int(m), (576...9000).contains(n) else { throw Fail("Invalid tun-mtu value") }
            mtu = n
        }

        var o: [String: J] = ["type": "openvpn-client", "tag": .s(tag)]
        if remotes.count == 1 {
            o["server"] = .s(remotes[0].host); o["server_port"] = .i(remotes[0].port); o["network"] = .s(remotes[0].net)
        } else {
            o["servers"] = .a(remotes.map { .o(["server": .s($0.host), "server_port": .i($0.port), "network": .s($0.net)]) })
            if c.has("remote-random") { o["remote_random"] = true }
        }
        if needsLogin { o["username"] = .s(user); o["password"] = .s(pass) }
        if let r = c.arg("auth-retry") {
            try req(words("none nointeract interact").contains(r), "Invalid auth-retry")
            // There is no prompt for a replacement login during a connection.
            o["auth_retry"] = .s(r == "interact" ? "none" : r)
        }

        var tls: [String: J] = [:]
        if let a = c.d["verify-x509-name"]?.last {
            guard let name = a.first else { throw Fail("Invalid verify-x509-name") }
            let type = a.count > 1 ? a[1] : "subject"
            try req(words("subject name name-prefix").contains(type), "Invalid verify-x509-name type")
            if let fields = c.d["x509-username-field"]?.last {
                try req(type == "subject" || (fields.count == 1 && fields[0].lowercased() == "cn"),
                        "verify-x509-name with this x509-username-field isn't supported: only the certificate's CN can be checked")
            }
            tls["server_name"] = .s(name); tls["server_name_type"] = .s(type)
        }
        if let ca = c.blocks["ca"] { tls["certificate"] = .s(try pems("ca", ca)) }
        // A client certificate chain is the leaf followed by its intermediates, which is how <extra-certs> is meant.
        if let cert = c.blocks["cert"] {
            let chain = [try pems("cert", cert)] + (try c.blocks["extra-certs"].map { [try pems("extra-certs", $0)] } ?? [])
            tls["client_certificate"] = .s(chain.joined(separator: "\n"))
        }
        if let key = c.blocks["key"] { tls["client_key"] = .s(try pems("key", key)) }
        if !fingerprints.isEmpty {
            tls["peer_fingerprint"] = .strings(try fingerprints.map { f in
                let h = f.replacingOccurrences(of: ":", with: "").lowercased()
                try req(h.wholeMatch(of: /[0-9a-f]{64}/) != nil, "Invalid peer-fingerprint")
                return h
            })
        }
        let ku = c.d["remote-cert-ku"]?.last
        if let ku, !ku.isEmpty {
            for v in ku { try req(v.wholeMatch(of: /(0x)?[0-9a-fA-F]+/) != nil, "Invalid remote-cert-ku value") }
            tls["remote_certificate_ku"] = .strings(ku)
        }
        // The last of remote-cert-tls / remote-cert-eku sets the EKU; remote-cert-tls and a bare remote-cert-ku also require a KU extension.
        let kuEmpty = ku?.isEmpty ?? true
        let eku = c.last("remote-cert-eku", "remote-cert-tls")
        if let (k, a) = eku {
            guard a.count == 1 else { throw Fail("Invalid \(k)") }
            let v = a[0]
            let needsKu = (ku != nil && ku!.isEmpty) || c.has("remote-cert-tls")
            let shorthand: String? = k == "remote-cert-tls" ? v : {
                let l = v.lowercased()
                guard needsKu && kuEmpty else { return nil }
                return serverEku.contains(l) ? "server" : clientEku.contains(l) ? "client" : nil
            }()
            if let shorthand {
                try req(shorthand == "server" || shorthand == "client", "Invalid remote-cert-tls")
                tls["remote_certificate_tls"] = .s(shorthand)
            } else if needsKu && kuEmpty {
                throw Fail("This remote-cert-eku can't be combined with remote-cert-tls or a bare remote-cert-ku (which require a key-usage extension); list the key usages (remote-cert-ku a0 88) or drop one")
            } else { tls["remote_certificate_eku"] = .s(v) }
        }
        // Alone, a bare remote-cert-ku only demands that a key-usage extension exist: no engine field says that.
        if let ku, ku.isEmpty, eku == nil {
            throw Fail("A bare remote-cert-ku isn't supported on its own; list the key usages (remote-cert-ku a0 88) or add remote-cert-tls server")
        }
        if let v = c.arg("ns-cert-type") {
            try req(v == "server" || v == "client", "Invalid ns-cert-type")
            tls["ns_certificate_type"] = .s(v)
        }
        if let v = c.arg("tls-version-min") { try req(tlsVersions.contains(v), "Invalid tls-version-min"); tls["version_min"] = .s(v) }
        if let v = c.arg("tls-version-max") { try req(tlsVersions.contains(v), "Invalid tls-version-max"); tls["version_max"] = .s(v) }
        if let v = tlsCipher { tls["cipher"] = .s(v) }
        if let v = c.arg("tls-cert-profile") { try req(profiles.contains(v), "Unsupported tls-cert-profile"); tls["certificate_profile"] = .s(v) }
        if let w = wraps.first {
            var wrap: [String: J] = ["type": .s(w.replacingOccurrences(of: "-", with: "_")), "key": .s(try pems(w, c.blocks[w]!))]
            if w == "tls-auth", let dir = c.arg("tls-auth", 1).flatMap({ $0 != "[inline]" ? $0 : nil }) ?? c.arg("key-direction") {
                switch dir {
                case "0": wrap["direction"] = "server"
                case "1": wrap["direction"] = "client"
                default: throw Fail("Invalid key-direction")
                }
            }
            tls["control_wrap"] = .o(wrap)
        }
        o["tls"] = .o(tls)

        o["data_ciphers"] = dataCiphers.map(J.strings)
        o["data_ciphers_fallback"] = fallback.map(J.s)
        o["auth"] = auth.map(J.s)
        o["compression_lzo"] = lzo.map(J.s)
        o["compression"] = compress.map(J.s)
        if compressing || allow == "yes" || allow == "asym" { o["allow_compression"] = "asym" }
        if let a = c.d["mssfix"]?.last {
            var n: Int?
            if let v = a.first {
                guard let x = Int(v), x >= 0 else { throw Fail("Invalid mssfix value") }
                n = x
            }
            if n == 0 { o["mss_fix_disabled"] = true } else if let n {
                o["mss_fix"] = .i(n)
                if a.count > 1 { try req(a[1] == "mtu" || a[1] == "fixed", "Invalid mssfix mode"); o["mss_fix_mode"] = .s(a[1]) }
            }
        }
        o["fragment"] = fragment.map(J.i)
        o["mtu"] = mtu.map(J.i)
        if let v = c.arg("reneg-sec") {
            if Int(v) == 0 { o["renegotiate_disabled"] = true } else { o["renegotiate_interval"] = .s(try seconds("reneg-sec", v)) }
        }
        if let v = c.arg("reneg-bytes") {
            guard let n = Int(v), n >= 0 else { throw Fail("Invalid reneg-bytes") }
            o["renegotiate_bytes"] = .i(n)
        }
        if let v = c.arg("reneg-pkts") {
            guard let n = Int(v), n >= 0 else { throw Fail("Invalid reneg-pkts") }
            o["renegotiate_packets"] = .i(n)
        }
        let ka = c.d["keepalive"]?.last
        if let v = c.arg("ping") ?? ka?.first, v != "0" { o["ping_interval"] = .s(try seconds("ping", v)) }
        if let v = c.arg("ping-restart") ?? (ka.flatMap { $0.count > 1 ? $0[1] : nil }) {
            if Int(v) == 0 { o["ping_restart_disabled"] = true } else { o["ping_restart"] = .s(try seconds("ping-restart", v)) }
        }
        if let v = c.arg("tls-timeout") { o["tls_timeout"] = .s(try seconds("tls-timeout", v)) }
        if let v = c.arg("hand-window") { o["handshake_window"] = .s(try seconds("hand-window", v)) }
        if c.has("explicit-exit-notify") {
            guard let n = Int(c.arg("explicit-exit-notify") ?? "1"), n >= 0 else { throw Fail("Invalid explicit-exit-notify") }
            // The engine sends them a second apart while it stops, and nothing else stops until it's done.
            o["explicit_exit_notify"] = .i(min(n, 5))
        }
        // The profile's own setting stands; one a server pushes is ignored (it could ask for hours of them).
        var filters: [J] = [["action": "ignore", "text": "explicit-exit-notify"]]
        if c.has("block-ipv6") { o["block_ipv6"] = true }
        if let w = c.arg("replay-window") {
            guard let n = Int(w), (1...65536).contains(n) else { throw Fail("Invalid replay-window") }
            o["replay_window"] = .i(n)
            if let t = c.arg("replay-window", 1) { o["replay_window_time"] = .s(try seconds("replay-window", t)) }
        }
        // First, so a profile's own "accept" can't undo it: the first matching filter decides.
        if let own = c.d["pull-filter"] {
            filters += try own.map { a in
                try req(a.count == 2 && pullActions.contains(a[0]) && !a[1].isEmpty, "Invalid pull-filter: expected accept, ignore or reject and one text")
                return .o(["action": .s(a[0]), "text": .s(a[1])])
            }
        }
        o["pull_filters"] = .a(filters)
        o["route_no_pull"] = true
        return .o(o)
    }

    private static let ssMethods = words(
        "2022-blake3-aes-128-gcm 2022-blake3-aes-256-gcm 2022-blake3-chacha20-poly1305 "
            + "aes-128-gcm aes-192-gcm aes-256-gcm chacha20-ietf-poly1305 xchacha20-ietf-poly1305 "
            + "aes-128-ctr aes-192-ctr aes-256-ctr aes-128-cfb aes-192-cfb aes-256-cfb rc4-md5 chacha20-ietf xchacha20")
    /// The names Xray and older apps write for the same ciphers.
    private static let ssOtherNames = [
        "chacha20-poly1305": "chacha20-ietf-poly1305", "aead_chacha20_poly1305": "chacha20-ietf-poly1305",
        "xchacha20-poly1305": "xchacha20-ietf-poly1305", "aead_xchacha20_poly1305": "xchacha20-ietf-poly1305",
        "aead_aes_128_gcm": "aes-128-gcm", "aead_aes_256_gcm": "aes-256-gcm",
    ]
    private static let ssPlugins = ["obfs-local": "obfs-local", "simple-obfs": "obfs-local", "v2ray-plugin": "v2ray-plugin"]

    private static func unpercent(_ s: String) throws -> String {
        guard let r = s.replacingOccurrences(of: "+", with: "%2B").removingPercentEncoding else { throw Fail("The link has a malformed %-escape") }
        return r
    }

    private static func b64(_ s: String) -> String? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.hasSuffix("=") { t.removeLast() }
        t += String(repeating: "=", count: (4 - t.count % 4) % 4)
        return Data(base64Encoded: t).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Parses a SIP002 (`ss://base64(method:password)@host:port/?plugin=…#name`, or with plain userinfo) or legacy `ss://base64(method:password@host:port)#name` link.
    static func parseSs(_ link: String, name: String = "") throws -> SsProfile {
        var p = try readSs(link.filter { !$0.isNewline }, name: name)
        if let why = ssModeProblem(p) ?? ssOptionProblem(p) { throw Fail(why) }
        p.password = try ssKey(p.method, p.password)
        try req("\(p.method):\(p.password)".utf16.count <= maxSsUserinfo, "The link's credentials are too long")
        return p
    }

    /// A 2022 method's password is one or more Base64 keys of a fixed size, joined by ":". A wrong one would stop the
    /// engine from starting at all. Shadowsocks servers also take keys without the padding; the engine needs it.
    private static func ssKey(_ method: String, _ password: String) throws -> String {
        guard method.hasPrefix("2022-") else { return password }
        let size = method == "2022-blake3-aes-128-gcm" ? 16 : 32
        let keys = password.split(separator: ":", omittingEmptySubsequences: false).map { k in
            k.count % 4 == 0 ? String(k) : k + String(repeating: "=", count: 4 - k.count % 4)
        }
        try req(keys.allSatisfy { Data(base64Encoded: $0)?.count == size }, "The key in this link isn't a valid \(method) key")
        try req(keys.count == 1 || method != "2022-blake3-chacha20-poly1305", "\(method) takes one key only")
        return keys.joined(separator: ":")
    }

    /// Plugin options the engine refuses, which would stop it from starting.
    private static func ssOptionProblem(_ p: SsProfile) -> String? {
        guard let opts = p.pluginOpts else { return nil }
        var parts: [(String, String?)] = [], key: String?, part = "", escaped = false
        for c in opts.unicodeScalars.map(Character.init) {
            if escaped { part.append(c); escaped = false }
            else if c == "\\" { escaped = true }
            else if c == "=" && key == nil { key = part; part = "" }
            else if c == ";" { parts.append((key ?? part, key == nil ? nil : part)); key = nil; part = "" }
            else { part.append(c) }
        }
        let bad = "The link's plugin options can't be read"
        if key != nil || !part.isEmpty { parts.append((key ?? part, key == nil ? nil : part)) }
        if escaped || parts.contains(where: { $0.0.isEmpty }) { return bad }
        func first(_ k: String) -> String? { parts.first { $0.0 == k }.map { $0.1 ?? "1" } }
        if p.plugin == "obfs-local", let v = first("obfs"), v != "http", v != "tls" { return "Unsupported obfs mode (use http or tls)" }
        guard p.plugin == "v2ray-plugin" else { return nil }
        if let v = first("mux"), Int(v) == nil { return bad }
        if let v = first("path"), v.removingPercentEncoding == nil { return bad }
        if let v = first("certRaw"), Data(base64Encoded: v, options: .ignoreUnknownCharacters).flatMap({ SecCertificateCreateWithData(nil, $0 as CFData) }) == nil {
            return "The link's certRaw= isn't a certificate"
        }
        return nil
    }

    /// Distinguish a server link in `s` from a web address.
    static func hasLink(_ s: String) -> Bool {
        let lower = s.lowercased()
        var search = lower.startIndex..<lower.endIndex
        while let r = lower.range(of: "://", range: search) {
            let before = lower[..<r.lowerBound]
            if !(before.hasSuffix("http") || before.hasSuffix("https")) { return true }
            search = r.upperBound..<lower.endIndex
        }
        return false
    }

    // Older backups may contain modes the picker has to block. Keep those servers readable.
    static func readSs(_ link: String, name: String = "") throws -> SsProfile {
        try req(link.utf16.count <= maxSsLink, "That link is too long to be a Shadowsocks key")
        let s = trim(link)
        try req(!s.lowercased().hasPrefix("ssconf://"), "Dynamic ssconf:// keys aren't supported; use the ss:// key")
        try req(s.lowercased().hasPrefix("ss://"), "Not a Shadowsocks link (expected ss://…)")
        let rest = String(s.dropFirst(5))
        // A fragment longer than a name may be is the provider's label, not a name someone chose: it is cut to what a
        // name may be (`fitName`, as `Importer` and `AppModel` cut one) instead of refusing the link, and the name the
        // import is given replaces it after this.
        // A name with a stray "%" is shown as it is written.
        let decodedTag = trim((try? unpercent(rest.after("#"))) ?? rest.after("#"))
        try req(!hasLink(rest) && !hasLink(decodedTag), "Paste one Shadowsocks link at a time")
        let tag = fitName(decodedTag)
        let noFrag = rest.before("#")
        let query = noFrag.after("?")
        var body = noFrag.before("?")
        while body.hasSuffix("/") { body.removeLast() }

        let userinfo: String, hostPort: String
        if body.contains("@") {
            let u = try unpercent(body.beforeLast("@"))
            if u.contains(":") { userinfo = u } else if let d = b64(u) { userinfo = d } else { throw Fail("Can't decode the link's credentials") }
            hostPort = body.afterLast("@")
        } else {
            guard let decoded = b64(try unpercent(body)) else { throw Fail("Can't decode the link") }
            try req(decoded.contains("@"), "The link has no server address")
            userinfo = decoded.beforeLast("@")
            hostPort = decoded.afterLast("@")
        }
        try req(userinfo.utf16.count <= maxSsUserinfo, "The link's credentials are too long")
        try req(userinfo.contains(":"), "The link has no method or password")
        let written = userinfo.before(":").lowercased()
        let method = ssOtherNames[written] ?? written
        let password = userinfo.after(":")
        try req(ssMethods.contains(method), "Unsupported Shadowsocks cipher")
        try req(!password.isEmpty, "The link has an empty password")

        let host: String, portText: String
        if hostPort.hasPrefix("[") {
            let tail = hostPort.after("]")
            try req(tail.hasPrefix(":"), "The link has an invalid port")
            host = hostPort.after("[").before("]")
            portText = String(tail.dropFirst())
        } else {
            host = hostPort.beforeLast(":")
            portText = hostPort.afterLast(":", missing: "")
        }
        try req(!trim(host).isEmpty && !host.contains { $0.isWhitespace || $0 == "/" }, "The link has no server host")
        try req(host.utf16.count <= maxHost, "The link's server host is too long")
        guard let port = Int(portText), (1...65535).contains(port) else { throw Fail("The link has an invalid port") }

        var params: [String: String] = [:]
        for kv in query.split(separator: "&") {
            let key = try unpercent(String(kv.before("=")))
            let value = try unpercent(String(kv.after("=")))
            switch key.lowercased() {
            case "type": try req(["", "tcp", "raw"].contains(value.lowercased()), "Unsupported Shadowsocks transport type. Use TCP or raw")
            case "security": try req(["", "none"].contains(value.lowercased()), "This Shadowsocks security setting isn't supported")
            case "uot": try req(["false", "0", "off", "no"].contains(value.lowercased()), "UDP over TCP (uot) isn't supported for Shadowsocks links")
            default: break
            }
            params[key] = value
        }
        try req(params["prefix"] == nil, "Outline connection prefixes aren't supported")
        let spec = params["plugin"].flatMap { trim($0).isEmpty ? nil : $0 }
        let pluginName = try spec.map { s in
            let n = s.before(";")
            guard let p = ssPlugins[n] else { throw Fail("Unsupported Shadowsocks plugin (only obfs-local and v2ray-plugin)") }
            return p
        }
        let label = [name, tag].first { !trim($0).isEmpty } ?? host
        try req(label.utf16.count <= maxSsName || label == host, "The server name is too long (at most \(maxSsName) characters)")
        let opts = spec.map { $0.after(";") }.flatMap { $0.isEmpty ? nil : $0 }
        // v2ray-plugin's cert= names a file on the device, which the engine would read: only an inline certificate is taken.
        if let opts { try req(!ssReadsAFile(opts), "The plugin's cert= option reads a file on this Mac; paste the certificate as certRaw= instead") }
        return SsProfile(name: label, server: host, port: port, method: method, password: password, plugin: pluginName, pluginOpts: opts)
    }

    /// Whether `opts` names a file for the plugin to read (`cert=`), which the engine would open on this Mac: only an
    /// inline certificate (`certRaw=`) is taken. SIP003 escapes with backslashes; they're dropped first so "c\ert="
    /// can't slip past.
    private static func ssReadsAFile(_ opts: String) -> Bool {
        opts.replacingOccurrences(of: "\\", with: "").split(separator: ";", omittingEmptySubsequences: false).contains { trim($0.before("=")).lowercased() == "cert" }
    }

    /// SIP003 takes the first mode and treats a backslash as quoting the next character.
    static func ssModeProblem(_ p: SsProfile) -> String? {
        guard p.plugin == "v2ray-plugin", let opts = p.pluginOpts else { return nil }
        var part = ""
        var key: String?
        var escaped = false
        for c in opts + ";" {
            if escaped { part.append(c); escaped = false }
            else if c == "\\" { escaped = true }
            else if c == "=" && key == nil { key = part; part = "" }
            else if c == ";" {
                if (key ?? part) == "mode" { return key != nil && part == "websocket" ? nil : "Use WebSocket mode for v2ray-plugin" }
                key = nil; part = ""
            } else { part.append(c) }
        }
        return nil
    }

    /// Whether `p` is a Shadowsocks server `parseSs` would read back as itself, judged field by field instead of by
    /// writing it out as a link and reading it again: a profile with an inline certificate writes as a link past
    /// `maxSsLink`, and a round trip would refuse a backup that restores as it saved. Every check here is one `parseSs`
    /// makes, so a file can't hold what an import never makes. An older backup's v2ray-plugin mode is kept readable and
    /// blocked when its route is picked (`ssModeProblem`).
    static func ssIsSane(_ p: SsProfile) -> Bool {
        (1...65535).contains(p.port) && ssMethods.contains(p.method) && !p.password.isEmpty
            && ("\(p.method):\(p.password)").utf16.count <= maxSsUserinfo
            && !p.server.isEmpty && p.server.utf16.count <= maxHost && !p.server.contains { $0.isWhitespace || $0 == "/" }
            && (p.name.utf16.count <= maxSsName || p.name == p.server)
            && (p.plugin.map { ssPlugins.values.contains($0) } ?? true)
            && (p.plugin != nil || p.pluginOpts == nil)
            && (p.pluginOpts.map { !$0.isEmpty && !ssReadsAFile($0) } ?? true)
    }

    /// `p` as a SIP002 link that `parseSs(_:name:)` reads as `p` again (given its name). Exports and imports use this;
    /// a saved server is checked by its fields (`ssIsSane`), because a long inline certificate passes the 8 KiB a link
    /// may be. Everything outside the unreserved characters is %-escaped, credentials in
    /// Base64url, so no value can reach another part of the link.
    static func ssLink(_ p: SsProfile) -> String {
        let plain = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        func pct(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: plain) ?? "" }
        let user = Data("\(p.method):\(p.password)".utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let host = p.server.contains(":") ? "[\(p.server)]" : p.server
        let plugin = p.plugin.map { "/?plugin=" + pct($0 + (p.pluginOpts.map { ";" + $0 } ?? "")) } ?? ""
        return "ss://\(user)@\(host):\(p.port)\(plugin)#\(pct(p.name))"
    }

    /// A sing-box `shadowsocks` outbound for `p`.
    static func ssOutbound(_ tag: String, _ p: SsProfile) -> J {
        var o: [String: J] = ["type": "shadowsocks", "tag": .s(tag), "server": .s(p.server), "server_port": .i(p.port), "method": .s(p.method), "password": .s(p.password)]
        o["plugin"] = p.plugin.map(J.s)
        o["plugin_opts"] = p.pluginOpts.map(J.s)
        return .o(o)
    }
}

/// Kotlin-style substring helpers: the whole string (or `missing`) when the delimiter is absent.
private nonisolated extension StringProtocol {
    func before(_ c: Character) -> String { firstIndex(of: c).map { String(self[..<$0]) } ?? String(self) }
    func after(_ c: Character, missing: String = "") -> String { firstIndex(of: c).map { String(self[index(after: $0)...]) } ?? missing }
    func beforeLast(_ c: Character) -> String { lastIndex(of: c).map { String(self[..<$0]) } ?? String(self) }
    func afterLast(_ c: Character, missing: String? = nil) -> String { lastIndex(of: c).map { String(self[index(after: $0)...]) } ?? missing ?? String(self) }
}

/// A proxy server as the user enters it (the Add Proxy Server sheet): what is typed, the errors beside the fields, the
/// line under them and the profile it saves. A remote proxy is added in two steps, as a weak import is: the first Add
/// Server shows "Add Anyway", and a change to the address or port asks again.
nonisolated struct ProxyForm: Equatable {
    static let remoteWarning = "unbraid can't verify this proxy. SOCKS5 doesn't encrypt the connection to it. Someone on the network could see where your apps connect and read your proxy login."

    var address = "" { didSet { if address != oldValue { accepted = false } } }
    var port = "1080" { didSet { if port != oldValue { accepted = false } } }
    var username = ""
    var password = ""
    var name = ""
    /// Add was tried: from then on the errors show beside their fields.
    private(set) var tried = false
    /// The remote warning was accepted with Add Server; the next Add is "Add Anyway".
    private(set) var accepted = false
    /// The link that filled the fields, cleared from the clipboard once the server is saved.
    private(set) var link: String?
    /// The last paste was a socks5 link that can't be read (`fill`); Address kept what it had.
    private(set) var linkRefused = false

    /// A `socks5://[user[:pass]@]host[:port]` link (or `socks5h://`, `socks://`) typed or pasted into Address fills every field
    /// from it, so the password never stays in Address. False, with nothing changed, for anything else.
    mutating func fill(link text: String) -> Bool {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let scheme = t.range(of: "^socks(5h?)?://", options: [.regularExpression, .caseInsensitive]) else { return false }
        // The authority ends at the first /, ? or #; a login is read only from it, and one with a second @ is refused.
        var rest = t[scheme.upperBound...]
        // v2rayN's socks:// has the login in Base64, older ones the login and server together.
        var decoded = ""
        if t[scheme].lowercased() == "socks://" {
            func plain(_ s: Substring) -> String? {
                var b = (s.removingPercentEncoding ?? String(s)).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
                while b.hasSuffix("=") { b.removeLast() }
                return Data(base64Encoded: b + String(repeating: "=", count: (4 - b.count % 4) % 4)).flatMap { String(data: $0, encoding: .utf8) }
            }
            func escaped(_ s: Substring) -> String { s.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "" }
            // Base64 may hold a "/" of its own, so this comes before the path is cut.
            let body = rest.prefix { $0 != "?" && $0 != "#" }
            if let at = body.lastIndex(of: "@") {
                if !body[..<at].contains(":"), let login = plain(body[..<at]), let colon = login.firstIndex(of: ":") {
                    decoded = escaped(login[..<colon]) + ":" + escaped(login[login.index(after: colon)...]) + body[at...]
                }
            } else if !body.contains(":"), let whole = plain(body), let at = whole.lastIndex(of: "@"), let colon = whole[..<at].firstIndex(of: ":") {
                decoded = escaped(whole[..<colon]) + ":" + escaped(whole[whole.index(after: colon)..<at]) + whole[at...]
            }
            if !decoded.isEmpty { rest = decoded[...] }
        }
        if let end = rest.firstIndex(where: { "/?#".contains($0) }) { rest = rest[..<end] }
        guard rest.filter({ $0 == "@" }).count <= 1 else { return false }
        var user = "", pass = ""
        if let at = rest.firstIndex(of: "@") {
            let login = rest[..<at].split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map { $0.removingPercentEncoding ?? String($0) }
            (user, pass) = (login[0], login.count > 1 ? login[1] : "")
            rest = rest[rest.index(after: at)...]
        }
        var host = String(rest), port: String?
        if rest.hasPrefix("["), let close = rest.firstIndex(of: "]") {
            host = String(rest[rest.index(after: rest.startIndex)..<close])
            if rest[rest.index(after: close)...].hasPrefix(":") { port = String(rest[rest.index(close, offsetBy: 2)...]) }
        } else if rest.filter({ $0 == ":" }).count == 1, let colon = rest.firstIndex(of: ":") {
            (host, port) = (String(rest[..<colon]), String(rest[rest.index(after: colon)...]))
        }
        address = host
        // A link without a port means SOCKS5's standard one, never the port of a server pasted before.
        self.port = port.flatMap { $0.isEmpty ? nil : $0 } ?? "1080"
        (username, password, link) = (user, pass, t)
        return true
    }

    var host: String {
        let h = address.trimmingCharacters(in: .whitespacesAndNewlines)
        return h.hasPrefix("[") && h.hasSuffix("]") ? String(h.dropFirst().dropLast()) : h
    }
    private var portNumber: Int? { Int(port.trimmingCharacters(in: .whitespaces)).flatMap { (1...65535).contains($0) ? $0 : nil } }
    private var login: String? { username.isEmpty ? nil : username }
    /// The host as the saved profile checks it (`Socks5Profile.valid`): an IPv4 or IPv6 address or a host name.
    private var hostValid: Bool { Socks5Profile(name: "x", host: host, port: 1, item: UUID().uuidString).valid }
    /// The form and the saved proxy use the same local-host classification.
    var onThisMac: Bool { Socks5Profile.isLocalHost(host) }
    /// A proxy elsewhere on the network: the warning shows and Add takes two steps.
    var remote: Bool { hostValid && !onThisMac }

    var hostError: String? {
        linkRefused ? "Couldn't read that link. Fill in the fields instead." : tried && !hostValid ? "Enter a host name or IP address." : nil
    }
    var portError: String? { tried && portNumber == nil ? "Enter a port from 1 to 65535." : nil }
    var usernameError: String? { tried && username.utf8.count > 255 ? "Enter a username of up to 255 characters." : nil }
    /// A SOCKS5 login carries a password of at least one character.
    var passwordError: String? { !tried || login == nil ? nil : password.isEmpty ? "Enter the password for this username." : password.utf8.count > 255 ? "Enter a password of up to 255 bytes (UTF-8)." : nil }

    var displayName: String {
        let n = Manual.cleanName(name)
        return !n.isEmpty ? n : onThisMac ? "Proxy on this Mac" : String(host.prefix(40))
    }
    /// The sheet's status line: "SOCKS5 · proxy.example.net · Port 1080", "SOCKS5 · This Mac · Port 1080".
    var status: String {
        ["SOCKS5", onThisMac ? "This Mac" : host.isEmpty ? nil : host, portNumber.map { "Port \($0)" }].compactMap { $0 }.joined(separator: " · ")
    }
    var primaryTitle: String { accepted ? "Add Anyway" : "Add Server" }
    /// Beside a password that will be kept: SOCKS5 sends one only with a username.
    var passwordNote: String? { login != nil && !password.isEmpty ? "Saved in Keychain when you add the server." : nil }

    /// Address edited to [new], before the field shows it. Address never shows a value with `://` or `@`: such text is
    /// read as a whole socks5 link that fills every field (Address then holds its host), or Address is cleared and says
    /// the link couldn't be read. Either way a password in it never shows.
    mutating func setAddress(_ new: String) {
        linkRefused = false
        guard new.contains("://") || new.contains("@") else { address = new; return }
        if !fill(link: new) { address = ""; linkRefused = true }
    }

    /// Add pressed: the proxy to save, or nil while a field is wrong or a remote proxy waits for Add Anyway.
    mutating func add() -> PendingProxy? {
        tried = true
        guard let port = portNumber, hostError == nil, usernameError == nil, passwordError == nil else { return nil }
        if remote && !accepted { accepted = true; return nil }
        let profile = Socks5Profile(name: displayName, host: host, port: port, username: login, item: UUID().uuidString)
        guard profile.valid else { return nil }
        return PendingProxy(profile: profile, password: login == nil ? nil : password, secrets: [link, login == nil ? nil : password].compactMap { $0 })
    }
}

/// A proxy server added in the sheet, not saved yet: its profile, its password for the keychain, and the text to clear
/// from the clipboard once it is saved.
nonisolated struct PendingProxy: Hashable {
    var profile: Socks5Profile
    var password: String?
    var secrets: [String] = []
}

nonisolated extension Setup {
    /// Said beside the kill switch once a proxy server is a route: a proxy is no VPN, so it isn't covered by a
    /// reconnect wait. One that doesn't answer blocks its apps, and the proxy app on this Mac keeps your normal connection.
    var proxyKillNote: String {
        routes.contains { $0.socks5 != nil }
            ? " If a proxy stops responding, unbraid blocks connections from apps routed through it. If your default route uses a proxy on this Mac, the app you chose to run the proxy uses your normal connection."
            : ""
    }

    /// The user's proxy servers: they live on routes, and routes made from one share its keychain item, so each is
    /// listed once, in route order.
    var proxyServers: [Socks5Profile] {
        var seen = Set<String>()
        return routes.compactMap(\.socks5).filter { seen.insert($0.item).inserted }
    }

    /// The routes using proxy server [item].
    func proxyRoutes(_ item: String) -> [Route] { routes.filter { $0.socks5?.item == item } }

    func proxyNeedsPassword(_ item: String) -> Bool {
        proxyRoutes(item).contains { $0.keyless && $0.socks5?.username != nil }
    }

    /// A proxy server's caption in My Servers, with the password warning if any of its routes is waiting.
    func proxyUse(_ x: Socks5Profile) -> String {
        let n = proxyRoutes(x.item).count
        let caption = proxyNeedsPassword(x.item) ? "Password needed · \(x.endpoint)" : x.caption
        return "\(caption) · " + (n == 0 ? "not in use" : "used by \(n) route\(n == 1 ? "" : "s")")
    }

    /// A shared item may hold this password only when every route sends it to the same server and login.
    func proxyRoutesMatchLogin(_ proxy: Socks5Profile) -> Bool {
        guard let username = proxy.username else { return false }
        return proxyRoutes(proxy.item).allSatisfy { route in
            guard let saved = route.socks5, let login = saved.username else { return false }
            return saved.host.utf8.elementsEqual(proxy.host.utf8) && saved.port == proxy.port
                && login.utf8.elementsEqual(username.utf8)
        }
    }

    /// Write a repaired password only when every route sharing it uses the same server and login.
    func writeProxyPassword(_ proxy: Socks5Profile, _ password: String, write: (String) -> Bool) -> String? {
        guard password.utf8.count <= 255 else { return "Enter a password of up to 255 bytes (UTF-8)." }
        guard proxyRoutesMatchLogin(proxy) else { return "The routes sharing this proxy have different server or login details." }
        guard write(password) else { return "Couldn't save the password to this Mac's Keychain. Try again." }
        return nil
    }

    /// Mark every route sharing the proxy item ready to use its password, after the Keychain write.
    mutating func giveProxyPassword(_ item: String) {
        let ids = Set(proxyRoutes(item).map(\.id))
        for i in routes.indices where ids.contains(routes[i].id) { routes[i].keyless = false }
    }

    /// Renames proxy server [item] on every route using it.
    mutating func renameProxy(_ item: String, _ name: String) {
        let n = Manual.cleanName(name)
        guard !n.isEmpty else { return }
        for i in routes.indices where routes[i].socks5?.item == item { routes[i].socks5?.name = n }
    }

    /// Proxy server [item] goes with the routes using it, as a saved server does (`removeServer`); their apps follow the
    /// default. Its password stays in the keychain until Sign Out of Everything.
    mutating func removeProxy(_ item: String) {
        let gone = Set(proxyRoutes(item).map(\.id))
        routes.removeAll { gone.contains($0.id) }
        if gone.contains(defaultRoute) { defaultRoute = nextDefault }
        apps = apps.filter { !gone.contains($0.value) }
    }

    /// Route [target] ("" a new route, "app:<key>", or a route id) exits through proxy server [p], as `addImported` does.
    /// [keepDefault]: the default stays as it was (Direct if it was a route that went), even on a setup that had nothing
    /// usable: a proxy added in Settings is only made the default by the user.
    @discardableResult
    mutating func useProxy(_ target: String, _ p: Socks5Profile, id: String, signedIn: Set<String>, keepDefault: Bool = false) -> String {
        let before = defaultRoute
        let waiting = proxyNeedsPassword(p.item)
        let made = addImported(target, id: id, signedIn: signedIn) {
            $0.socks5 = p
            $0.keyless = waiting
        }
        // A proxy on this Mac becomes the default only through Make Default, which first asks which app runs it.
        let keep = keepDefault || p.onThisMac && p.proxyApp == nil
        if keep, defaultRoute == made, before != made { defaultRoute = route(before) != nil ? before : DIRECT }
        return made
    }

    /// Making route [id] the default first asks "Which app runs this proxy?": a proxy on this Mac with no proxy app yet,
    /// which the compiler refuses as the default until it has one.
    func asksProxyApp(_ id: String) -> Bool { route(id)?.socks5.map { $0.onThisMac && $0.proxyApp == nil } ?? false }

    /// [app] (a bundle id or a tool's path) runs route [id]'s proxy, so it goes Direct; with [makeDefault] the route
    /// becomes the default too. Nothing changes for a route that isn't a proxy.
    mutating func setProxyApp(_ id: String, _ app: String, makeDefault: Bool) {
        guard let i = routes.firstIndex(where: { $0.id == id }), routes[i].socks5 != nil else { return }
        routes[i].socks5?.proxyApp = app
        if makeDefault { defaultRoute = id }
    }
}

nonisolated extension Route {
    /// The place an own server's route shows in its header: its kind alone ("Shadowsocks", "SOCKS5"), never a provider's
    /// city or "Fastest". Nil for a provider route.
    var ownPlace: String? { ownPlace(netbirdSupported: Setup.netbirdSupported) }

    func ownPlace(netbirdSupported: Bool) -> String? {
        wg != nil ? "WireGuard" : ovpn != nil ? "OpenVPN" : ss != nil ? "Shadowsocks" : socks5 != nil ? "SOCKS5" : tsExit != nil ? "Tailscale exit" : netbirdSupported && nbExit != nil ? NbPicker.subtitle : nil
    }

    /// What tells this route apart from another of the same name in menus: the address an imported route reaches (a
    /// proxy's host and port, a WireGuard or Shadowsocks server, a named Tailscale exit), its kind where it has none to
    /// show, or a provider route's location. A provider route named for its country adds its city, group or provider.
    /// An imported route's `loc` is the default one, no provider's.
    var nameDetail: String? {
        if let x = socks5 { return x.endpoint }
        if Setup.netbirdSupported, let nbExit { return NbPicker.label(nbExit) }
        let address = wg.map { w in String(w.endpoint[..<(w.endpoint.lastIndex(of: ":") ?? w.endpoint.endIndex)]) } ?? ss?.server ?? (tsName != nil ? tsExit : nil)
        if imported { return address.map(Self.shown).flatMap { $0.isEmpty ? nil : $0 } ?? ownPlace }
        if customName != nil {
            // Where it comes out: the server or city, else the country, and a server group (Nord's P2P, say) when set.
            let group = nordGroups.first { $0.key != nil && $0.key == loc.group }?.label
            return [loc.pinName ?? loc.city ?? originalName, group].compactMap { $0 }.joined(separator: " · ")
        }
        // A Proton route's group is the server list it came from (an internal tag), never something to show.
        let group = loc.group.flatMap { ProtonSourceIdentity.Source(rawValue: $0) == nil ? $0 : nil }
        return loc.pinCity ?? loc.city ?? group ?? Providers.get(loc.provider)?.name
    }

    /// The server [s] this route runs on, as the route's header and the menu bar name it: its name and, where the
    /// provider publishes it, its load ("nl1256 · 9% load"). For an imported route the address it reaches, never a load,
    /// and nothing where that is empty or its name already. None for an OpenVPN route: its server is its profile's name.
    func serverLine(_ s: Server) -> String? {
        if imported {
            guard ovpn == nil else { return nil }
            let address = socks5?.endpoint ?? Self.shown(s.host)
            return address.isEmpty || address == self.name ? nil : address
        }
        let name = loc.provider == "nord" ? String(s.host.split(separator: ".").first ?? "") : s.name
        return [name, s.load >= 0 && Providers.get(loc.provider)?.hasLoad == true ? "\(s.load)% load" : nil].compactMap { $0 }.joined(separator: " · ")
    }

    /// A host as a label shows it: an IPv6 address in brackets, once; anything else as it is.
    private static func shown(_ host: String) -> String {
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        var v6 = in6_addr()
        return inet_pton(AF_INET6, bare, &v6) == 1 ? "[\(bare)]" : host
    }
}

nonisolated extension Setup {
    /// Names for a route id in menus and labels.
    func label(_ id: String) -> String {
        if id == DIRECT { return "Direct" }
        if id == BLOCK { return "Blocked" }
        guard let r = route(id) else { return "Removed route" }
        let name = r.choiceName
        let matches = routes.filter { $0.id != id && $0.choiceName == name }
        // A route named like Direct or Blocked never reads as them in a menu.
        let reserved = [label(DIRECT), label(BLOCK)].contains { $0.caseInsensitiveCompare(name) == .orderedSame }
        guard !matches.isEmpty || reserved, let detail = r.nameDetail else { return name }
        let label = r.loc.pinCity != nil && name == detail ? name : "\(name) · \(detail)"
        // A custom name can also be used for several routes into the same place.
        guard r.customName != nil, !r.imported else { return label }
        let samePlace = matches.filter { $0.nameDetail == detail }
        guard !samePlace.isEmpty else { return label }
        let qualified = "\(label) · \(r.source)"
        return samePlace.contains { $0.source == r.source } ? "\(qualified) · \(r.id)" : qualified
    }
}

nonisolated extension Socks5Profile {
    /// "SOCKS5 · proxy.example.net:1080", "SOCKS5 · [::1]:1080".
    var caption: String { "SOCKS5 · \(endpoint)" }
    /// "proxy.example.net:1080", "[::1]:1080".
    var endpoint: String { "\(host.contains(":") ? "[\(host)]" : host):\(port)" }
}
