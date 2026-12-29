import CryptoKit
import Foundation
#if canImport(ICU)
import ICU
#endif

/// Websites with a route of their own (`Setup.sites`): how an address is written, and how many a profile holds.
nonisolated enum Sites {
    static let max = SiteMatch.max
    /// How many a saved setup may hold when read (see `Setup.readable`).
    static let readMax = 4 * max

    /// The address in `raw` as a rule keeps it, from what people type or paste ("https://www.Example.com/page" →
    /// "example.com"): the name alone, lower case, without "www." (unless what is left is a shared ending), international
    /// names in their ASCII form. A rule covers the name and every name under it. Nil when it names no website: no dot,
    /// an IP address, or characters no name has. What a new one may be is `refusal`'s to say.
    static func clean(_ raw: String) -> String? { if case .name(let name, _) = read(raw) { name } else { nil } }

    /// Whether `name` is written as a saved rule must be: lower-case ASCII labels of letters, digits and hyphens, two or
    /// more, at most 253 bytes, the last not a number. Syntax only, never the list of shared endings, so every saved and
    /// restored rule reads the same whether that list is sound or not.
    static func isClean(_ name: String) -> Bool {
        guard SiteMatch.isName(name), let dot = name.utf8.lastIndex(of: 46) else { return false }
        let last = name[name.index(after: dot)...]
        return !(last.allSatisfy(\.isNumber) || (last.hasPrefix("0x") && last.dropFirst(2).allSatisfy(\.isHexDigit)))
    }

    /// Why `raw` can't be added as a website, in the Add Website sheet's words; nil when it can. Beyond what `clean`
    /// refuses: names on the own network or in a Tailscale network (`ownNetwork`), and names that are, or sit above,
    /// endings many websites share. `tailnet`: the tailnet's own domain, as the user accepted it (`tailnet(of:)`).
    /// `list`: the shared endings, the bundled list unless a test gives another (nil: missing or damaged).
    static func refusal(_ raw: String, tailnet: String?, list: Endings? = Sites.list) -> String? {
        switch read(raw) {
        case .refused(let why): return why
        case .name(let name, let full):
            // The whole name as typed first: "www.example.org" when that is the tailnet's domain must not be saved as the
            // public example.org above it.
            for n in full == name ? [name] : [full, name] { if let kind = ownNetwork(n, tailnet: tailnet) { return kind.refusal(n) } }
            guard let list else { return damaged }
            return list.shared(name) ? "\(name) ends many websites' names: add one website under it" : nil
        }
    }

    /// Names on the own network or in a Tailscale network: their devices, private-network names, this Mac, the
    /// internet's own infrastructure and Tailscale's names, so a website rule never applies to one, whatever is running.
    enum Own: Equatable, Sendable {
        case device, privateName, thisMac, address, infrastructure, tailscale, netbird

        /// What the name is, in a sentence the refusal and the row both use.
        func sentence(_ name: String) -> String {
            switch self {
            case .device: "\(name) is a device on your own network, which Reach devices on this network in Settings › Home access looks after"
            case .privateName: "\(name) is a name for private networks, which unbraid leaves to them"
            case .thisMac: "\(name) is this Mac itself, which apps reach without unbraid"
            case .address: "\(name) is a lookup of an address, not a website"
            case .infrastructure: "\(name) is part of the internet's own infrastructure, not a website"
            case .netbird: "\(name) belongs to the NetBird network"
            case .tailscale: "\(name) belongs to a Tailscale network, which Settings › Tailscale looks after"
            }
        }

        /// Add Website's refusal.
        func refusal(_ name: String) -> String { sentence(name) + ", so it can't take a website rule" }
    }

    /// Which kind of own-network name `name` is, or nil: `.local`, `.lan`, `home.arpa`, `fritz.box`, `.internal`,
    /// `localhost`, `arpa`, all of `ts.net`, and the tailnet's own domain (`tailnet`). The same set in every setup: only
    /// the domain the user accepted is read, never which of Tailscale's switches are on.
    /// The tailnet's own domain comes first: a name under it is the tailnet's, whatever it ends in ("nas.corp.lan").
    static func ownNetwork(_ name: String, tailnet: String?) -> Own? {
        if under(name, "ts.net") || Compiler.tsSuffix(tailnet).map({ under(name, $0) }) == true { return .tailscale }
        if Compiler.localNames.contains(where: { under(name, $0) }) { return .device }
        if under(name, "internal") { return .privateName }
        if under(name, "localhost") { return .thisMac }
        if under(name, "in-addr.arpa") || under(name, "ip6.arpa") { return .address }
        if under(name, "arpa") { return .infrastructure }
        return nil
    }

    /// The tailnet's own domain, as the user accepted it and the setup keeps it, whether Tailscale runs or not: what
    /// own-network names are judged by everywhere.
    /// `s` with the tailnet domain `current` holds (accepted or not, confirmed or not), the rest as it was: an older
    /// setup run again judges its websites as the saved one does.
    static func withDomain(_ s: Setup, of current: Setup) -> Setup {
        var s = s
        s.home.tsSuffix = current.home.tsSuffix
        s.home.tsSuffixConfirmed = current.home.tsSuffixConfirmed
        return s
    }
    static func tailnet(of setup: Setup) -> String? { Compiler.tsSuffix(Compiler.trustedStoredSuffix(setup.home)) }

    /// The websites whose rules apply: a block always, a route or Direct unless its name is on the own network or in a
    /// Tailscale network (a backup or the Android app may hold one). The compiler writes rules for these only, and the
    /// routes that run, statistics, every count, the widgets and the rows go by the same.
    static func applied(_ setup: Setup, tailnet: String?) -> [String: String] {
        setup.sites.filter { isClean($0.key) && ($0.value == BLOCK
            || ownNetwork($0.key, tailnet: tailnet) == nil && !DnsRules.netbirdAnswers($0.key, setup.home)) }
    }

    /// `applied` with `setup`'s own accepted domain.
    static func applied(_ setup: Setup) -> [String: String] { applied(setup, tailnet: tailnet(of: setup)) }

    /// Why `setup`'s saved rule for `name` doesn't apply, in the same words as Add Website's refusal; nil when it does.
    static func notApplied(_ name: String, in setup: Setup, nbReport: [TsDns.Route]? = nil,
                           netbirdSupported: Bool = Setup.netbirdSupported) -> String? {
        guard let route = setup.sites[name], route != BLOCK else { return nil }
        let tailnet = tailnet(of: setup)
        let domains = Compiler.tailnetDomains(setup.home, suffix: tailnet)
        if netbirdSupported, DnsRules.netbirdAnswersFirst(name, setup.home, tailnet: domains) {
            return "Not applied: NetBird answers this name while Reach your NetBird network is on"
        }
        if let kind = ownNetwork(name, tailnet: tailnet) { return "Not applied: " + kind.sentence(name) }
        guard netbirdSupported, let record = netbirdRecord(name, in: setup, report: nbReport) else { return nil }
        if record.action == .refuse {
            return "Not applied: this name is refused until you sign in to NetBird again. Only the names under it take the route"
        }
        return "Not applied: NetBird answers this name itself while Reach your NetBird network is on, so only the names under it take the route"
    }

    static func statusNote(in setup: Setup, hasUnapplied: Bool, nbReport: [TsDns.Route]?) -> String {
        if Setup.netbirdSupported, setup.home.netbird {
            let records = netbirdRecords(in: setup, report: nbReport)
            if setup.sites.contains(where: { name, route in
                route != BLOCK && (DnsRules.netbirdAnswers(name, setup.home) || records.contains { matchesNetbirdRecord($0, name: name) })
            }) {
                return " A rule for a device on your own network or a Tailscale or NetBird name is not applied: the settings for those look after them."
            }
        }
        return hasUnapplied ? " A rule for a device on your own network or a Tailscale name is not applied: the settings for those look after them." : ""
    }

    private static func netbirdRecord(_ name: String, in setup: Setup, report: [TsDns.Route]?) -> DnsRules.EffectiveRule? {
        netbirdRecords(in: setup, report: report).first { matchesNetbirdRecord($0, name: name) }
    }

    private static func netbirdRecords(in setup: Setup, report: [TsDns.Route]?) -> [DnsRules.EffectiveRule] {
        guard setup.home.netbird, setup.home.netbirdReady, setup.prefs.netbirdDns else { return [] }
        var s = setup
        if let report { s.home.nbDns = report }
        guard s.home.nbDns.contains(where: { $0.servers.isEmpty }) else { return [] }
        let tailnet = s.home.tailscale && s.prefs.tailnetDns ? s.home.tsDns : nil
        let suffix = Sites.tailnet(of: s)
        let carved = Compiler.tsSuffix(tailnet?.magicDNSSuffix).flatMap { value in
            Compiler.tailnetDomains(s.home, suffix: suffix).contains(value) ? nil : value
        }
        let effective = DnsRules.effective(manual: [], tailnet: tailnet, acceptedSuffix: suffix)
        return DnsRules.netbirdResolverRules(s, manual: s.prefs.dnsRules, tailnet: effective, carved: carved, hasDefaultTunnel: false)
            .filter { $0.record != nil }
    }

    private static func matchesNetbirdRecord(_ rule: DnsRules.EffectiveRule, name: String) -> Bool {
        switch rule.record {
        case .exact: name == rule.names
        case .wildcard: name != rule.names && under(name, rule.names)
        case nil: false
        }
    }

    enum InactiveReason: Equatable, Sendable {
        case dnsRule(ending: String)
        case ownNetwork(Own)
    }

    /// One reason for a saved website rule. The supplied rules define the DNS scope for this comparison.
    static func inactiveReason(_ name: String, in setup: Setup, rules: [DnsRule]) -> InactiveReason? {
        guard let route = setup.sites[name], route != BLOCK else { return nil }
        let tailnet = tailnet(of: setup)
        let domains = Compiler.tailnetDomains(setup.home, suffix: tailnet)
        if DnsRules.netbirdAnswersFirst(name, setup.home, tailnet: domains) { return .ownNetwork(.netbird) }
        if setup.home.tailscale, domains.contains(where: { under(name, $0) }) { return .ownNetwork(.tailscale) }
        if let rule = DnsRules.covering(name, rules: rules) { return .dnsRule(ending: rule.names) }
        return ownNetwork(name, tailnet: tailnet).map(InactiveReason.ownNetwork)
    }

    struct RowText {
        let reason: String?
        let aside: String?
        let tooltip: String
        let accessibility: String
    }

    /// The website name cell keeps its short status on screen and gives the reason on hover and to VoiceOver. `rules`
    /// are this Mac's local DNS rules when the caller has them: the table supplies none today, so what it says now stays
    /// exactly as it is.
    static func rowText(_ id: String, name: String, route: String, in setup: Setup, rules: [DnsRule] = [],
                        nbReport: [TsDns.Route]? = nil, netbirdSupported: Bool = Setup.netbirdSupported) -> RowText {
        // a name one of this Mac's local rules matches is said as a match, in the Apps table route
        // cell's own words (`LocalNamesWording`), and never as a rule or a server that answered: nothing here has seen a
        // lookup answered, so the rule's ending is not named either.
        let dnsReason: String? = if !rules.isEmpty, case .dnsRule = inactiveReason(id, in: setup, rules: rules) {
            LocalNamesWording.ruleMatches
        } else {
            nil
        }
        let inactive = dnsReason ?? notApplied(id, in: setup, nbReport: nbReport, netbirdSupported: netbirdSupported)
        let limit = limited(id, in: setup)
        let aside = inactive != nil ? "Not applied" : limit != nil ? "Partly blocked" : nil
        let reason = inactive ?? limit
        return RowText(reason: reason, aside: aside,
                       tooltip: [name, reason].compactMap { $0 }.joined(separator: "\n"),
                       accessibility: [name, route, dnsReason ?? aside].compactMap { $0 }.joined(separator: ", "))
    }

    /// What `setup`'s block of `name` can't stop, or nil: `.local` names are answered by the devices themselves and
    /// `localhost` ones by this Mac, so apps reach them without unbraid. A lookup or connection that does pass unbraid is
    /// still refused.
    static func limited(_ name: String, in setup: Setup) -> String? {
        guard setup.sites[name] == BLOCK else { return nil }
        if under(name, "local") { return "Blocked only where it passes unbraid: the devices on your network answer .local names themselves" }
        if under(name, "localhost") { return "Blocked only where it passes unbraid: apps reach this Mac's own names without it" }
        return nil
    }

    /// How many of `sites` (`setup`'s own or a saved profile's) don't apply (see `applied`).
    static func notAppliedCount(_ sites: [String: String], in setup: Setup) -> Int {
        var s = setup
        s.sites = sites
        return sites.count - applied(s).count
    }

    /// Whether `setup`'s rule for `name` applies (see `applied`).
    static func isApplied(_ name: String, in setup: Setup) -> Bool {
        guard let route = setup.sites[name], isClean(name) else { return false }
        return route == BLOCK || ownNetwork(name, tailnet: tailnet(of: setup)) == nil && !DnsRules.netbirdAnswers(name, setup.home)
    }

    /// The websites blocked in `before` that `after` opens, whole or in part: no longer blocked itself, or a name under
    /// it given a route or Direct of its own there (the most specific rule wins, Block included). A name under it that
    /// was open before already opens nothing new.
    /// Given websites alone, judged without a tailnet domain; `opened(_:_:)` with the setups judges them as the app does.
    static func opened(_ before: [String: String], _ after: [String: String]) -> [String] {
        opened(Setup(routes: [], defaultRoute: DIRECT, apps: [:], sites: before), Setup(routes: [], defaultRoute: DIRECT, apps: [:], sites: after))
    }

    static func opened(_ before: Setup, _ after: Setup) -> [String] {
        func gets(_ name: String, _ rules: [String: String]) -> String? { rules.filter { under(name, $0.key) }.max { $0.key.count < $1.key.count }?.value }
        let was = applied(before), now = applied(after)
        let holes = now.filter { $0.value != BLOCK && gets($0.key, was) == BLOCK }.keys
        return before.sites.filter { b in b.value == BLOCK && (gets(b.key, now) != BLOCK || holes.contains { under($0, b.key) }) }.keys.sorted()
    }

    /// Whether `name` is `suffix` or a name under it.
    static func under(_ name: String, _ suffix: String) -> Bool {
        let more = name.utf8.count - suffix.utf8.count
        guard more >= 0, name.utf8.dropFirst(more).elementsEqual(suffix.utf8) else { return false }
        return more == 0 || name.utf8.prefix(more).last == 46
    }

    /// A name as a rule keeps it, and the whole name as typed (before "www." went); or why there is none.
    private enum Read { case name(String, full: String), refused(String) }

    /// The longest text read as an address: longer is refused whole, never cut into another address.
    static let paste = 2000

    private static func read(_ raw: String) -> Read {
        if raw.count > paste { return .refused("That is too long for an address: paste the link alone") }
        // Read as a browser reads a web address: tabs and line breaks anywhere are dropped and a backslash is a slash,
        // so "example.com\\@evil.com" opens example.com (the rest is its path), and is saved as that.
        let typed = raw.trimmingCharacters(in: .whitespacesAndNewlines).filter { !"\t\n\r".contains($0) }.replacingOccurrences(of: "\\", with: "/")
        var host = typed[...]
        if let scheme = host.prefixMatch(of: /[A-Za-z][A-Za-z0-9+.\-]*:\/+/) { host = host[scheme.range.upperBound...] }
        // The host ends where the path, query or fragment starts; only an "@" before that ends a user name.
        for end in ["/", "?", "#"] { if let r = host.range(of: end) { host = host[..<r.lowerBound] } }
        if let at = host.range(of: "@", options: .backwards) { host = host[at.upperBound...] }
        // An IPv6 address, bracketed in a link or bare: two colons or more, or a bracket.
        if host.hasPrefix("[") || host.filter({ $0 == ":" }).count > 1 { return .refused(address) }
        // A port as a browser takes it: digits only, at most 65535 (leading zeros and none at all are fine); anything
        // else makes the link one no browser opens.
        if let colon = host.range(of: ":") {
            let port = host[colon.upperBound...]
            guard port.allSatisfy({ $0.isASCII && $0.isNumber }), port.drop(while: { $0 == "0" }).count <= 5,
                  Int(port).map({ $0 <= 65535 }) ?? port.isEmpty else { return .refused(notAName) }
            host = host[..<colon.lowerBound]
        }
        guard var name = ascii(String(host).trimmingCharacters(in: CharacterSet(charactersIn: "."))) else { return .refused(notAName) }
        let full = name
        // Every leading "www." goes while a name is left, so what is kept reads back as itself.
        // A leading "www." stays when what is left would be a shared ending: www.gob.mx is a website, gob.mx all of Mexico's.
        while name.hasPrefix("www."), name.dropFirst(4).contains("."), !shared(String(name.dropFirst(4))) { name.removeFirst(4) }
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        // A last label that reads as a number (digits, or 0x and hex digits) makes it an IP address to a browser, which
        // connects to it without a lookup: nothing a rule could match, and nothing a name ends in.
        let last = labels[labels.count - 1]
        if last.allSatisfy(\.isNumber) || (last.hasPrefix("0x") && last.dropFirst(2).allSatisfy(\.isHexDigit)) {
            return .refused(labels.count > 1 && !last.isEmpty ? address : notAName)
        }
        guard name.utf8.count <= 253, labels.allSatisfy({ SiteMatch.label($0.utf8) }) else { return .refused(notAName) }
        guard labels.count >= 2 else {
            return .refused(ownNetwork(name, tailnet: nil).map { $0.refusal(name) } ?? "Add the whole name, such as \(name).com")
        }
        return .name(name, full: full)
    }

    private static let notAName = "That isn't a website address"
    private static let address = "An IP address can't have a rule: add the website's name"
    /// Whether `name` is itself an ending many unrelated websites share ("co.uk"), the base of one ("sch.uk", above
    /// every "*.sch.uk"), or above one ("nordland.no"): a rule would cover them all. By the bundled list, and without a
    /// sound list by the platforms alone.
    /// Whether many unrelated websites share the ending `name`, a last label ("bank") included, or that can't be told.
    static func shares(_ name: String) -> Bool { name.contains(".") ? list == nil || shared(name) : list?.oneLabel.contains(name) ?? true }

    static func shared(_ name: String) -> Bool { list?.shared(name) ?? (platforms.contains(name) || platformAncestors.contains(name)) }

    /// The shared endings: the Public Suffix List's ICANN section as `Resources/shared_suffixes.txt` holds it (its
    /// wildcard and exception rules included), and hosting platforms where everyone gets a name of their own (the list's
    /// private section, kept short).
    struct Endings: Sendable {
        let rules: Set<String>
        /// The last label of every rule of the whole list ("com", "bank", "ck" from "*.ck"), on one line of the file.
        let oneLabel: Set<String>
        /// Every name of two or more labels above a listed ending ("nordland.no" above "bo.nordland.no", "amazonaws.com"
        /// above "s3.amazonaws.com"): a rule for one would cover all the websites under the endings below it.
        let ancestors: Set<String>

        /// The list in `data`, or nil when it isn't the one this build ships (missing, cut short or changed).
        init?(_ data: Data?) {
            guard let data, SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == Sites.suffixesDigest,
                  let text = String(data: data, encoding: .utf8) else { return nil }
            rules = Set(text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("#") })
            let mark = "# ONE LABEL: "
            oneLabel = Set(text.split(separator: "\n").first { $0.hasPrefix(mark) }.map { $0.dropFirst(mark.count).split(separator: " ").map(String.init) } ?? [])
            ancestors = Sites.ancestors(of: Array(rules.filter { !$0.hasPrefix("!") }) + Array(Sites.platforms))
        }

        func shared(_ name: String) -> Bool {
            if Sites.platforms.contains(name) { return true }
            let parent = name.split(separator: ".", maxSplits: 1).dropFirst().first.map(String.init) ?? ""
            return rules.contains(name) || rules.contains("*." + name) || rules.contains("*." + parent) && !rules.contains("!" + name)
                || ancestors.contains(name)
        }
    }

    private static func ancestors(of rules: [String]) -> Set<String> {
        var out = Set<String>()
        for rule in rules {
            let labels = (rule.hasPrefix("*.") ? String(rule.dropFirst(2)) : rule).split(separator: ".")
            for k in stride(from: labels.count - 1, through: 2, by: -1) { out.insert(labels.suffix(k).joined(separator: ".")) }
        }
        return out
    }

    private static let platformAncestors = ancestors(of: Array(platforms))

    /// The bundled list, read once; nil when it isn't the one this build ships: Add Website then takes no new website
    /// (`damaged`), rather than one a sound list would refuse. Saved rules never depend on it (`isClean`).
    static var list: Endings? { listInTest ?? bundled }
    private static let bundled = Endings(Bundle(for: BundleToken.self).url(forResource: "shared_suffixes", withExtension: "txt").flatMap { try? Data(contentsOf: $0) })
    /// Tests only: the list as a missing or damaged file leaves it (`.some(nil)`), for the code they run within.
    @TaskLocal static var listInTest: Endings?? = nil

    /// The bundled list's rules.
    static var suffixes: Set<String>? { list?.rules }

    /// SHA-256 of `Resources/shared_suffixes.txt` as shipped.
    static let suffixesDigest = "348e329df8e96c9d27aa22d456279cbfa0511a5ae70ebeaf9245f84aa2aee648"

    /// Why no website can be added while the list is unsound.
    static let damaged = "unbraid's list of shared name endings is damaged, so no website can be added: install unbraid again"

    private final class BundleToken {}

    private static let platforms: Set = ["github.io", "gitlab.io", "blogspot.com", "herokuapp.com", "appspot.com", "netlify.app",
                                         "vercel.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
                                         "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "ts.net"]

    /// `sites`, most specific first (a name under another comes before it), as runs that share a route: the route's id
    /// and its addresses. The engine takes the first rule that matches, so a longer name must come before a shorter one
    /// that covers it.
    static func runs(_ sites: [String: String]) -> [(id: String, names: [String])] {
        let ordered = sites.map { (depth: -$0.key.utf8.count { $0 == 46 }, id: $0.value, site: $0.key) }.sorted { $0 < $1 }
        var runs: [(id: String, names: [String])] = []
        for (_, id, site) in ordered {
            if runs.last?.id == id { runs[runs.count - 1].names.append(site) } else { runs.append((id, [site])) }
        }
        return runs
    }

    /// `name` as people read it: an international name in its own letters with its xn-- form beside it, so a name
    /// whose letters only look like others' always shows what it is ("bücher.de (xn--bcher-kva.de)"). Only a decoding
    /// that writes back to `name` itself; anything else stays in its ASCII form.
    /// A long pair shows the xn-- form first, so a cut row still shows what the name is (the whole pair is the cell's
    /// tooltip); `asciiFirst` always does, for a table column whose width can cut either.
    static func shown(_ name: String, asciiFirst: Bool = false) -> String {
        guard let d = decoded(name) else { return name }
        return asciiFirst || d.count + name.count > 50 ? "\(name) (\(d))" : "\(d) (\(name))"
    }

    /// What a search of the list matches `name` by: its xn-- form and its own letters.
    static func readings(_ name: String) -> [String] { [name] + [decoded(name)].compactMap { $0 } }

    /// `name`'s labels in their own letters, when that writes back to `name` itself (nil for any other).
    private static func decoded(_ name: String) -> String? {
        guard name.contains("xn--") else { return nil }
        let decoded = name.split(separator: ".", omittingEmptySubsequences: false).map { l in
            l.hasPrefix("xn--") ? Punycode.decode(l.dropFirst(4)).flatMap { $0.isEmpty ? nil : $0 } ?? String(l) : String(l)
        }.joined(separator: ".")
        return decoded != name && ascii(decoded) == name ? decoded : nil
    }

    /// A label of a name: letters, digits and hyphens, neither first nor last a hyphen, at most 63.
    /// `host` in lower case, an international name in its ASCII (punycode) form; nil when it can't be one.
    private static func ascii(_ host: String) -> String? {
        let lower = host.lowercased()
        if lower.utf8.allSatisfy({ $0 < 128 }) { return lower }
        // Foundation writes an international host in its ASCII form; anything it can't is no name.
        var parts = URLComponents()
        parts.scheme = "https"
        parts.host = lower
        guard let encoded = parts.encodedHost?.lowercased(), !encoded.isEmpty, encoded.utf8.allSatisfy({ $0 < 128 }), !encoded.contains("%") else { return nil }
        return encoded
    }
}

/// Punycode (RFC 3492) decoding, for showing an international name's label in its own letters. Foundation encodes
/// hosts but gives nothing back to read them.
nonisolated enum Punycode {
    static func decode(_ s: Substring) -> String? {
        let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700
        var out: [Unicode.Scalar] = []
        var input = Array(s.unicodeScalars)
        if let dash = input.lastIndex(of: "-") {
            out = Array(input[..<dash])
            guard out.allSatisfy(\.isASCII) else { return nil }
            input = Array(input[(dash + 1)...])
        }
        func digit(_ c: Unicode.Scalar) -> Int? {
            switch c.value {
            case 48...57: Int(c.value) - 22
            case 65...90: Int(c.value) - 65
            case 97...122: Int(c.value) - 97
            default: nil
            }
        }
        func adapt(_ delta: Int, _ count: Int, _ first: Bool) -> Int {
            var d = first ? delta / damp : delta / 2
            d += d / count
            var k = 0
            while d > ((base - tMin) * tMax) / 2 { d /= base - tMin; k += base }
            return k + (base - tMin + 1) * d / (d + skew)
        }
        var n = 128, i = 0, bias = 72, pos = 0
        while pos < input.count {
            let old = i
            var w = 1, k = base
            while true {
                guard pos < input.count, let d = digit(input[pos]) else { return nil }
                pos += 1
                let (m, o1) = d.multipliedReportingOverflow(by: w)
                let (sum, o2) = i.addingReportingOverflow(m)
                guard !o1, !o2 else { return nil }
                i = sum
                let t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias
                if d < t { break }
                let (nw, o3) = w.multipliedReportingOverflow(by: base - t)
                guard !o3 else { return nil }
                w = nw; k += base
            }
            bias = adapt(i - old, out.count + 1, old == 0)
            // Checked before it is added: a crafted label can carry an increment near Int.max.
            let step = i / (out.count + 1)
            guard step <= 0x10FFFF - n else { return nil }
            n += step
            i %= out.count + 1
            guard let scalar = Unicode.Scalar(UInt32(n)) else { return nil }
            out.insert(scalar, at: i)
            i += 1
        }
        return String(String.UnicodeScalarView(out))
    }
}

// MARK: - Manual local DNS rules

/// A manually configured DNS suffix and its single resolver and tunnel.
nonisolated struct DnsRule: Codable, Hashable, Sendable {
    enum Via: String, Codable, Hashable, Sendable {
        case tailscale = "ts"
        case netbird = "nb"
        case wireGuard = "wg"
    }

    let names: String
    let server: String
    let via: Via
}

/// Validates the spelling of a manual DNS rule without choosing a route or contacting its resolver.
nonisolated enum DnsRules {
    static let max = 32
    private static let stops: Set<Unicode.Scalar> = [".", "\u{3002}", "\u{FF0E}", "\u{FF61}"]
    private static let publicEndings: Set<String> = [
        "com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "app", "dev", "xyz", "online", "site", "shop",
        "store", "cloud", "tech", "blog", "me", "io", "ai",
    ]

    enum Reserved: Equatable, Sendable { case root, localhost, tailnet, reverse }

    /// The rule with the longest matching saved ending. Its tunnel's eligibility is decided separately.
    static func covering(_ host: String, rules: [DnsRule]) -> DnsRule? {
        guard let ending = SiteMatch.match(host, rules.map(\.names)) else { return nil }
        return rules.first { $0.names == ending }
    }

    /// The spelling stored as a suffix, including single labels such as lan.
    static func canonical(_ raw: String) -> String? {
        var bare = trimmed(raw)
        if let stop = bare.unicodeScalars.last, stops.contains(stop) { bare.unicodeScalars.removeLast() }
        let separated = String(bare.unicodeScalars.map { stops.contains($0) ? "." : Character($0) })
        if separated.utf8.allSatisfy({ $0 < 128 }) {
            let ascii = separated.lowercased()
            return validASCIIName(ascii) ? ascii : nil
        }
        #if canImport(ICU)
        guard let ascii = internationalName(separated), validASCIIName(ascii) else { return nil }
        return ascii
        #else
        return nil
        #endif
    }

    /// Exclusions for names as canonical writes them. Keep these separate from a broad public suffix warning.
    static func refusal(_ names: String) -> Reserved? {
        if names.isEmpty || names == "." { return .root }
        if Sites.under(names, "localhost") { return .localhost }
        if Sites.under(names, "ts.net") { return .tailnet }
        if Sites.under(names, "arpa"), !Sites.under(names, "home.arpa") { return .reverse }
        return nil
    }

    static func publicEnding(_ names: String) -> Bool {
        publicEndings.contains(names) || (names.utf8.count == 2 && names.utf8.allSatisfy { (97...122).contains($0) })
    }

    /// One IPv4 address, with no port, subnet, or alternate spelling.
    static func server(_ raw: String) -> String? {
        let address = trimmed(raw)
        let fields = address.split(separator: ".", omittingEmptySubsequences: false)
        guard fields.count == 4, fields.allSatisfy({ octet in
            (1...3).contains(octet.utf8.count) && octet.utf8.allSatisfy { (48...57).contains($0) }
                && UInt8(octet).map { String($0) == octet } == true
        }), let first = fields.first.flatMap({ UInt8($0) }),
              first != 0, first != 127, !(224...239).contains(first),
              address != "100.100.100.100", address != "255.255.255.255" else { return nil }
        return address
    }

    /// Saved rules must already be canonical, bounded and unique. Nothing is repaired or dropped here.
    static func validStored(_ rules: [DnsRule]) -> Bool {
        rules.count <= max && Set(rules.map(\.names)).count == rules.count && rules.allSatisfy {
            validASCIIName($0.names) && refusal($0.names) == nil && server($0.server) == $0.server
        }
    }

    private static func validASCIIName(_ name: String) -> Bool {
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        return name.utf8.count <= 253 && !labels.isEmpty && labels.allSatisfy(validLabel)
    }

    private static func validLabel(_ label: Substring) -> Bool {
        func alnum(_ byte: UInt8) -> Bool { (97...122).contains(byte) || (48...57).contains(byte) }
        let bytes = label.utf8
        guard (1...63).contains(bytes.count), let first = bytes.first, let last = bytes.last else { return false }
        return alnum(first) && alnum(last) && bytes.allSatisfy { alnum($0) || $0 == 45 }
    }

    private static func trimmed(_ raw: String) -> String {
        // Kotlin trim includes Java's separator controls, and does not trim NEL or zero-width space.
        var whitespace = CharacterSet.whitespacesAndNewlines
        whitespace.remove(charactersIn: "\u{0085}\u{200B}")
        whitespace.insert(charactersIn: "\u{001C}\u{001D}\u{001E}\u{001F}")
        return raw.trimmingCharacters(in: whitespace)
    }

    #if canImport(ICU)
    private static func internationalName(_ name: String) -> String? {
        // Check the typed scalars before platform case mapping can turn a newly assigned letter into an older one.
        var age = [UInt8](repeating: 0, count: 4)
        for scalar in name.unicodeScalars where !scalar.isASCII {
            u_charAge(UChar32(scalar.value), &age)
            guard age[0] > 0, age[0] < 15 || (age[0] == 15 && age[1] == 0) else { return nil }
        }
        // Java IDN uses IDNA2003. The newer algorithm can direct the same typed suffix to a different DNS name.
        let input = Array(name.lowercased().utf16)
        guard let length = Int32(exactly: input.count) else { return nil }
        var result = [UInt16](repeating: 0, count: 254)
        var status = U_ZERO_ERROR
        let capacity = Int32(result.count)
        let written = uidna_IDNToASCII(input, length, &result, capacity, 0, nil, &status)
        guard status.rawValue <= U_ZERO_ERROR.rawValue, (1...253).contains(written) else { return nil }
        return String(decoding: result.prefix(Int(written)), as: UTF16.self)
    }
    #endif
}
