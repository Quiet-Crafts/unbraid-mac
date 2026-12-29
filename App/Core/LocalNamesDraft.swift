import Foundation

/// The Local names editor's model, without the editor (dormant: nothing calls it, and it writes nothing): the draft of one
/// rule's name ending and resolver, and the list a change makes of the saved rules (`Prefs.dnsRules`). Ported from
/// Android's `ui/LocalNames.kt` (`namesError`, `saveError`, `ruleReady`, `homeTunnels`, `NAME_TYPED`, `SERVER_TYPED`); the
/// words its sheets use stay in these comments, as every answer here is an enum, for a view to say in its own time.
/// A draft only says whether a rule may be stored (`DnsRules`, E-1b). Which server ends up answering a name, and which
/// rules a save writes, are the compiler's (`Compiler.manualDNSPreview`), which also refuses a rule whose own tunnel
/// cannot carry its address.
nonisolated enum LocalNamesDraft {
    /// As many characters a sheet takes for a name (Android's `NAME_TYPED`): two more than a name can have (a final dot is
    /// dropped), so a pasted name is never cut into a shape that happens to be valid. Too long is refused by
    /// `name(_:in:editing:)`, not shortened.
    static let nameTyped = 255
    /// The same for a resolver's address (Android's `SERVER_TYPED`).
    static let serverTyped = 40

    /// The tunnels this setup has to answer local names with, in the order the sheets offer them (Android's
    /// `homeTunnels`). Empty: no rule can be added until one is set up.
    static func tunnels(_ setup: Setup, netbirdSupported: Bool = Setup.netbirdSupported) -> [DnsRule.Via] {
        [setup.home.tailscale ? .tailscale : nil,
         netbirdSupported && setup.home.netbird && setup.home.netbirdReady ? .netbird : nil,
         setup.home.wg != nil ? .wireGuard : nil].compactMap { $0 }
    }

    /// Android's `isBlank()`, which is Kotlin's `Char.isWhitespace` (Java's `isWhitespace` or `isSpaceChar`): the same set
    /// `DnsRules.trimmed` trims, so what a name keeps at its ends is what a blank field here is made of.
    private static func isBlank(_ raw: String) -> Bool {
        var blank = CharacterSet.whitespacesAndNewlines
        blank.remove(charactersIn: "\u{0085}\u{200B}")
        blank.insert(charactersIn: "\u{001C}\u{001D}\u{001E}\u{001F}")
        return raw.unicodeScalars.allSatisfy(blank.contains)
    }

    // MARK: - A rule's fields

    /// Why a name ending can't have a rule, in the names field's words.
    enum NameRefusal: Equatable {
        /// "Use a name ending like lan or home.arpa": not a name as `DnsRules.canonical` writes one.
        case spelling
        /// "A rule for every name there is can't be made", "This Mac's own names are never looked up", "Your tailnet's
        /// names are answered through Tailscale already", "A name under arpa is a lookup of an address, not a name a rule
        /// answers" (`DnsRules.refusal`, whose `.root` no single field can reach: an empty one is `.empty`).
        case reserved(DnsRules.Reserved)
        /// "You already have a rule for lan. Edit that one instead."
        case duplicate(String)
    }

    /// What the names field holds: nothing typed yet, a name to save as `DnsRules.canonical` writes it, or why it can't
    /// be saved. `editing`: the rule being changed, whose own names are not a duplicate of itself.
    enum Name: Equatable { case empty, usable(String), refused(NameRefusal) }

    /// Android's `namesError`, as a value.
    static func name(_ raw: String, in setup: Setup, editing: String? = nil) -> Name {
        if isBlank(raw) { return .empty }
        guard let names = DnsRules.canonical(raw) else { return .refused(.spelling) }
        if let why = DnsRules.refusal(names) { return .refused(.reserved(why)) }
        if setup.prefs.dnsRules.contains(where: { $0.names == names && $0.names != editing }) { return .refused(.duplicate(names)) }
        return .usable(names)
    }

    /// The warning a single public ending gets beside the field, which never stands in the way of a save (Android's
    /// `publicEnding`): "Every name ending in .com would be answered by this server. Use a longer ending, such as
    /// example.com, unless that is what you want." Only one label that is a public ending warns; a name under another
    /// ending, and the home's own endings, say nothing. Nil while there is no name yet.
    enum Warning: Equatable { case publicEnding(String) }

    static func warning(_ raw: String) -> Warning? {
        guard let names = DnsRules.canonical(raw), DnsRules.publicEnding(names) else { return nil }
        return .publicEnding(names)
    }

    /// Why an address can't be saved yet, in the address field's words.
    enum ServerRefusal: Equatable {
        /// "Use an address like 192.168.1.1": not one IPv4 address as `DnsRules.server` writes it (no port, subnet or
        /// other spelling; never Tailscale's own resolver, 0/8, 127/8, multicast or broadcast).
        case spelling
        /// "Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard." For the home
        /// tunnel: "Can't be reached through Home WireGuard. Use a server on your home network." The address's own tunnel
        /// is the one picked, not another that happens to cover it, and it has to be one this setup has at all.
        case unreachable(DnsRule.Via)
    }

    /// What the address field holds: nothing typed yet, an address to save as `DnsRules.server` writes it, or why not.
    enum Server: Equatable { case empty, usable(String), refused(ServerRefusal) }

    /// Android's `serverError`, as a value. `before`: the rule as it is saved, whose own address and tunnel are not
    /// checked again, so a rule whose tunnel or server stopped working can still be renamed. Any other change is checked
    /// like a new rule's. Nothing is claimed about the address while the names field has no name to answer.
    static func server(_ raw: String, name rawName: String, via: DnsRule.Via, in setup: Setup, before: DnsRule? = nil,
                       netbirdSupported: Bool = Setup.netbirdSupported) -> Server {
        if isBlank(raw) { return .empty }
        guard let address = DnsRules.server(raw) else { return .refused(.spelling) }
        if let before, address == before.server, via == before.via { return .usable(address) }
        guard DnsRules.canonical(rawName) != nil else { return .usable(address) }
        return tunnels(setup, netbirdSupported: netbirdSupported).contains(via) ? .usable(address) : .refused(.unreachable(via))
    }

    /// Whether a sheet can be saved: a name a rule may have, an address to answer it, and neither field refused
    /// (Android's `ruleReady`). `editing` and `before` are the rule being changed, as in `name` and `server`.
    static func ready(_ rawName: String, _ rawServer: String, via: DnsRule.Via, in setup: Setup,
                      editing: String? = nil, before: DnsRule? = nil) -> Bool {
        guard case .usable = name(rawName, in: setup, editing: editing),
              case .usable = server(rawServer, name: rawName, via: via, in: setup, before: before) else { return false }
        return true
    }

    // MARK: - The list a change makes

    /// Why a rule can't be added, changed or moved into the saved rules: a field's own refusal where a sheet says it
    /// there, or the list's.
    enum Refusal: Equatable {
        case name(NameRefusal)
        case server(ServerRefusal)
        /// "You can keep up to 32 rules." A change that replaces a rule keeps the list the same length, so a full list
        /// still changes its own rules.
        case full
        /// The rule being changed, moved or removed is no longer saved (deleted elsewhere, a restore meanwhile).
        case gone
    }

    /// What a change does: the rules it makes, or why nothing changes. A refused change leaves the list exactly as it was.
    enum Change: Equatable { case changed([DnsRule]), refused(Refusal) }

    /// Why `rule` isn't one a setup may hold, by the predicates `DnsRules.validStored` uses and none of its repair, so
    /// the list never takes a rule a save would refuse.
    static func shape(_ rule: DnsRule) -> Refusal? {
        guard DnsRules.canonical(rule.names) == rule.names else { return .name(.spelling) }
        if let why = DnsRules.refusal(rule.names) { return .name(.reserved(why)) }
        return DnsRules.server(rule.server) == rule.server ? nil : .server(.spelling)
    }

    /// The rules with `rule` last (Android's Add sheet): refused for its fields, for an ending a saved rule answers
    /// already, and for a full list. Android's `saveError`, which a sheet checks again when it saves.
    static func added(_ rule: DnsRule, to rules: [DnsRule]) -> Change {
        if let why = shape(rule) { return .refused(why) }
        if rules.contains(where: { $0.names == rule.names }) { return .refused(.name(.duplicate(rule.names))) }
        guard rules.count < DnsRules.max else { return .refused(.full) }
        return .changed(rules + [rule])
    }

    /// The rules with `before` replaced by `after`, where `before` stood (Android's Edit sheet). Another rule answering
    /// `after`'s names refuses it; the list keeps its length, so being full is no reason to refuse.
    static func replaced(_ before: DnsRule, with after: DnsRule, in rules: [DnsRule]) -> Change {
        guard let at = rules.firstIndex(of: before) else { return .refused(.gone) }
        if let why = shape(after) { return .refused(why) }
        if rules.contains(where: { $0.names == after.names && $0.names != before.names }) { return .refused(.name(.duplicate(after.names))) }
        var out = rules
        out[at] = after
        return .changed(out)
    }

    /// The rules without `rule` (Android's Delete), the others as they were.
    static func removed(_ rule: DnsRule, from rules: [DnsRule]) -> Change {
        guard let at = rules.firstIndex(of: rule) else { return .refused(.gone) }
        var out = rules
        out.remove(at: at)
        return .changed(out)
    }

    /// The rules with `rule` at `index`, counted from 0, the rest keeping their order. The order is the page's own: which
    /// rule answers a name is the longest ending's, which the compiler works out itself (`orderedManualRules`). An index
    /// past either end stops at that end.
    static func moved(_ rule: DnsRule, to index: Int, in rules: [DnsRule]) -> Change {
        guard let at = rules.firstIndex(of: rule) else { return .refused(.gone) }
        var out = rules
        out.remove(at: at)
        out.insert(rule, at: min(max(index, 0), out.count))
        return .changed(out)
    }
}
