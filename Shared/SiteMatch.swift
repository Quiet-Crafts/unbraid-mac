import Foundation

/// Which website rule a connection belongs to. Shared by the app and the tunnel extension: statistics count a routed
/// website's traffic under the rule's own address, matched where the engine runs, so no other name ever leaves it.
nonisolated enum SiteMatch {
    /// The most websites a profile holds, and the longest list the extension takes.
    static let max = 5_000

    /// The website among `sites` that `host` belongs to (the name itself or one under it), the most specific one: an
    /// element of `sites`, never `host`.
    static func match(_ host: String, _ sites: Set<String>) -> String? { nearest(host, where: sites.contains) }
    static func match(_ host: String, _ sites: some Collection<String>) -> String? { match(host, Set(sites)) }

    /// `host` or the closest name above it that is in a list, as `listed` says: one question per label of `host`, however
    /// long the list is.
    static func nearest(_ host: String, where listed: (String) -> Bool) -> String? {
        var h = host.lowercased()[...]
        while h.hasSuffix(".") { h = h.dropLast() }
        while !h.isEmpty {
            let name = String(h)
            if listed(name) { return name }
            guard let dot = h.firstIndex(of: ".") else { return nil }
            h = h[h.index(after: dot)...]
        }
        return nil
    }

    enum Attribution: Equatable, Sendable {
        case dnsRule(ending: String)
        case website(String)
    }

    /// An answering DNS rule takes precedence over a website. Nil leaves the traffic with the app that opened it.
    static func attribution(_ host: String, sites: some Collection<String>,
                            ruleEndings: some Collection<String>) -> Attribution? {
        if let ending = match(host, ruleEndings) { return .dnsRule(ending: ending) }
        return match(host, sites).map(Attribution.website)
    }

    /// The name a connection goes to, as the engine's own rules read it: the name the engine found for it (sniffed, or
    /// mapped back from an address) when there is one, else its destination when that is a name. A connection to a
    /// stand-in address is the second kind: the engine puts the name it answered in the destination and leaves the
    /// first empty. `destination` is "host:port", or "[address]:port" for IPv6; an address gives nothing to match.
    static func name(domain: String, destination: String) -> String {
        if !domain.isEmpty { return domain }
        guard !destination.hasPrefix("["), let colon = destination.lastIndex(of: ":") else { return destination.hasPrefix("[") ? "" : destination }
        return String(destination[..<colon])
    }

    /// `list` when it can be the websites of a setup: at most `max`, each a name of ASCII lower-case letters, digits,
    /// hyphens and dots, at most 253 bytes, of two or more labels of 1 to 63 that neither start nor end with a hyphen.
    /// Nil otherwise: the extension takes the list as data from another process, and refuses rather than repairs it.
    static func accepted(_ list: [String]) -> [String]? {
        list.count <= max && list.allSatisfy(isName) ? list : nil
    }

    /// Whether `name` is written as `accepted` says.
    static func isName(_ name: String) -> Bool {
        guard name.utf8.count <= 253 else { return false }
        let labels = name.utf8.split(separator: 46, omittingEmptySubsequences: false)
        return labels.count >= 2 && labels.allSatisfy(label)
    }

    static func label(_ l: Substring.UTF8View) -> Bool {
        func alnum(_ c: UInt8) -> Bool { (c >= 97 && c <= 122) || (c >= 48 && c <= 57) }
        guard (1...63).contains(l.count), let first = l.first, let last = l.last else { return false }
        return alnum(first) && alnum(last) && l.allSatisfy { alnum($0) || $0 == 45 }
    }
}
