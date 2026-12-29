import Foundation

nonisolated enum LocalNetworks {
    static let limit = 16
    enum Kind: String, Codable { case wifi, ethernet, other }
    struct Chosen: Codable, Equatable { var range, mark: String; var kind: Kind }
    struct Selection: Codable, Equatable { var salt: String; var chosen: [Chosen] }
    struct Seen: Equatable { var interface, range: String; var mark: String? }
    struct Row: Codable, Equatable {
        var range: String
        var interface: String?
        var kind: Kind?
        var here, recognisable, chosen: Bool
    }
    struct State: Codable, Equatable { var range: String; var here, approved: Bool }

    /// A store restart has no keys. During a load (or with no connected rows), any eligible interface can affect the list.
    static func shouldReload(changedKeys: [String], showing rows: [Row]?) -> Bool {
        guard !changedKeys.isEmpty else { return true }
        let shown = Set(rows?.compactMap { $0.here ? $0.interface : nil } ?? [])
        return changedKeys.contains { key in
            let parts = key.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 5, parts[0] == "State:", parts[1] == "Network", parts[2] == "Interface",
                  ["Link", "IPv4", "AirPort"].contains(parts[4]) else { return false }
            let name = parts[3], number = name.dropFirst(2)
            // These are the interfaces the extension can offer; in particular, ignore VPN tunnels (utun).
            return name.hasPrefix("en") && !number.isEmpty && number.allSatisfy(\.isNumber)
                && (shown.isEmpty || shown.contains(String(name)))
        }
    }

    static func savedTicks(in rows: [Row], editing: Bool) -> [String: Kind] {
        var ticks: [String: Kind] = [:]
        if editing {
            for row in rows where row.chosen { ticks[row.range] = row.kind ?? .other }
        }
        return ticks
    }

    /// [rows] with every network [newer] has come to recognise on the same connection. Nothing else moves on this retry.
    static func recognised(_ rows: [Row], in newer: [Row]) -> [Row] {
        rows.map { row in
            guard !row.recognisable, let now = newer.first(where: { $0.range == row.range && $0.interface == row.interface }),
                  now.here, now.recognisable else { return row }
            var row = row
            row.recognisable = true
            return row
        }
    }

    private static func address(_ text: String) -> UInt32? {
        var a = in_addr()
        guard inet_pton(AF_INET, text, &a) == 1 else { return nil }
        return UInt32(bigEndian: a.s_addr)
    }

    private static func block(_ range: String) -> ClosedRange<UInt32>? {
        let parts = range.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let ip = address(String(parts[0])), let bits = Int(parts[1]), (8...30).contains(bits),
              range == text(ip, bits) else { return nil }
        let hosts = UInt32.max >> bits
        guard ip & hosts == 0 else { return nil }
        let end = ip | hosts
        guard (ip >> 24 == 10 || (ip >> 20 == 0xac1 && bits >= 12) || (ip >> 16 == 0xc0a8 && bits >= 16)),
              !(ip...end).overlaps(0xac130000...0xac130003) else { return nil }
        return ip...end
    }

    private static func text(_ ip: UInt32, _ bits: Int) -> String {
        [24, 16, 8, 0].map { String((ip >> $0) & 255) }.joined(separator: ".") + "/\(bits)"
    }

    static func valid(_ range: String) -> Bool { block(range) != nil }

    static func validList(_ ranges: [String]) -> Bool {
        guard (1...limit).contains(ranges.count), ranges == ranges.sorted() else { return false }
        var blocks: [ClosedRange<UInt32>] = []
        for range in ranges {
            guard let b = block(range), !blocks.contains(where: { $0.overlaps(b) }) else { return false }
            blocks.append(b)
        }
        return true
    }

    static func range(address ip: String, mask: String) -> String? {
        guard let a = address(ip), let m = address(mask), m == UInt32.max << m.trailingZeroBitCount else { return nil }
        let result = text(a & m, m.nonzeroBitCount)
        return valid(result) ? result : nil
    }

    static func members(_ mark: String) -> Set<Substring> { Set(mark.split(separator: ",")) }

    /// What this Mac is on that holds addresses of [range]: the engine sends to whichever interface has the address.
    private static func holding(_ range: String, _ seen: [Seen]) -> [Seen] {
        guard let own = block(range) else { return [] }
        return seen.filter { block($0.range)?.overlaps(own) == true }
    }

    /// A range alone never names a network. Every interface that holds its addresses must show routers of the chosen network and no other
    /// (as in `NetworkRules`): a strange one beside them, or none known yet, and it isn't here.
    static func here(_ chosen: [Chosen], _ seen: [Seen]) -> [String] {
        chosen.compactMap { c in
            let holding = holding(c.range, seen), known = members(c.mark)
            guard holding.contains(where: { $0.range == c.range }) else { return nil }
            return holding.allSatisfy { let now = members($0.mark ?? ""); return !now.isEmpty && now.isSubset(of: known) } ? c.range : nil
        }
    }

    /// Loss takes one reading. A new switch needs two equal readings of that network.
    static func switches(_ chosen: [Chosen], compiled: [String], open: [String], previous: [Seen], now: [Seen]) -> [String] {
        let present = here(chosen, now)
        return compiled.filter { range in
            present.contains(range) && (open.contains(range) || holding(range, now) == holding(range, previous))
        }
    }

    /// Seconds until the next reading, after [count] of them since the last change; nil when there is nothing to wait for. Two more always
    /// follow the first: the router of the network just left may still be known for a moment. [waiting]: a switch needs its second reading.
    /// [missing]: a chosen range is here and its router hasn't answered yet.
    static func again(after count: Int, waiting: Bool, missing: Bool) -> Int? {
        if waiting && count < 10 { return 1 }
        if count < 3 { return count }
        let later = [3, 3, 10, 15, 15, 30]
        return missing && count - 3 < later.count ? later[count - 3] : nil
    }

    /// Editing away from home keeps the original routers, even if this network has the same range.
    static func select(_ wanted: [String: Kind], keeping old: [Chosen], seen: [Seen]) -> [Chosen]? {
        let ranges = wanted.keys.sorted()
        guard validList(ranges) else { return nil }
        var chosen: [Chosen] = []
        for range in ranges {
            if let saved = old.first(where: { $0.range == range }) { chosen.append(saved); continue }
            // On two interfaces at once one may know more of its routers than the other.
            let marks = seen.filter { $0.range == range }.compactMap(\.mark)
            guard let c = marks.map({ Chosen(range: range, mark: $0, kind: wanted[range] ?? .other) }).first(where: { here([$0], seen) == [range] })
            else { return nil }
            chosen.append(c)
        }
        return chosen
    }

    static func rows(_ chosen: [Chosen], _ seen: [Seen]) -> [Row] {
        let present = here(chosen, seen)
        return seen.map { s in
            let saved = chosen.first { $0.range == s.range }
            let selected = present.contains(s.range)
            let known = selected || (saved == nil && select([s.range: .other], keeping: [], seen: seen) != nil)
            return Row(range: s.range, interface: s.interface, kind: selected ? saved?.kind : nil,
                       here: true, recognisable: known, chosen: selected)
        } + chosen.filter { !present.contains($0.range) }.map {
            Row(range: $0.range, interface: nil, kind: $0.kind, here: false, recognisable: true, chosen: true)
        }
    }
}
