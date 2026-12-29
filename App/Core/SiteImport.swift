import Foundation

/// A list of websites to block, as people paste it or keep it in a file: one name on each line, or the lines of a hosts
/// file. Reads what Android's Import list reads, with the same words.
nonisolated enum SiteImport {
    /// The largest list read: as many websites as a profile holds, as a hosts file writes them, with comments.
    static let maxSize = 512 << 10
    static let tooLargeText = "This list is too large. The limit is 512 KB."
    static let profileChanged = "The profile changed. Reopen Import List to start again."
    static let refused = "Couldn't add these websites. Close the list and try again."
    /// Said once the sheet has closed.
    static let changedMeanwhile = "The list wasn't added, because your websites or profile changed at the same moment. Import it again."
    static let hint = "Paste a list or open a text file. Hosts-file lines work too."

    struct Skipped: Equatable, Sendable {
        let line: Int
        let text: String
        let reason: String
        /// The sheet's line for it, a long text cut short.
        var shown: String { "Line \(line): \(text.count <= 40 ? text : text.prefix(39) + "…") · \(reason)" }
    }

    /// What importing a text would do. Every name counts once, written as Add Website saves it.
    struct Preview: Equatable, Sendable {
        /// Not in the profile yet: these get blocked.
        var names: Set<String> = []
        /// In the profile already, on whatever route: left alone.
        var listed: Set<String> = []
        var skipped: [Skipped] = []

        var action: String { "\(Snapshot.websites(names.count)) will be blocked" }
        var rest: String {
            (listed.isEmpty ? "" : " · \(Units.number(listed.count)) already listed") + (skipped.isEmpty ? "" : " · \(Units.number(skipped.count)) skipped")
        }
        var button: String { names.isEmpty ? "Block Websites" : names.count == 1 ? "Block 1 Website" : "Block \(Units.number(names.count)) Websites" }

        /// Why the list can't be added to a profile that holds `count` websites: whole or not at all.
        func problem(_ count: Int) -> String? {
            let room = max(0, Sites.max - count)
            return names.count <= room ? nil : "You can add \(Snapshot.websites(room)). Shorten the list or remove websites first."
        }
    }

    static func tooLarge(_ text: String) -> Bool { text.utf8.count > maxSize }

    /// The addresses a hosts file gives to a name it blocks.
    private static let blocking: Set<Substring> = ["0.0.0.0", "127.0.0.1", "::1", "::", "0:0:0:0:0:0:0:1", "0:0:0:0:0:0:0:0"]

    /// Nil when the text is too large. `sites`: the profile's websites; `tailnet`: as for `Sites.refusal`.
    static func parse(_ text: String, sites: [String: String], tailnet: String?) -> Preview? {
        guard !tooLarge(text) else { return nil }
        var out = Preview()
        let lines = (text.hasPrefix("\u{FEFF}") ? text.dropFirst() : text[...]).split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        for (index, raw) in lines.enumerated() {
            if index % 100 == 0, Task.isCancelled { return nil }
            let line = trimmed(withoutComment(raw))
            guard !line.isEmpty, !line.hasPrefix("!") else { continue }
            let parts = line.split(whereSeparator: \.isWhitespace)
            let names = parts.count == 1 ? parts : blocking.contains(parts[0]) ? Array(parts.dropFirst()) : [line]
            for name in names {
                if name.hasPrefix("#") { break } // a comment after a filter
                if let why = refusal(String(name), tailnet: tailnet) {
                    out.skipped.append(Skipped(line: index + 1, text: String(name), reason: why))
                } else if let clean = Sites.clean(String(name)) {
                    if sites[clean] != nil { out.listed.insert(clean) } else { out.names.insert(clean) }
                } else {
                    out.skipped.append(Skipped(line: index + 1, text: String(name), reason: "Invalid name"))
                }
            }
        }
        return out
    }

    /// `parse` away from the window; stops when its task is cancelled.
    @concurrent static func read(_ text: String, sites: [String: String], tailnet: String?) async -> Preview? {
        parse(text, sites: sites, tailnet: tailnet)
    }

    /// A chosen file's text, read away from the window: it may be on a slow disk.
    @concurrent static func text(of file: URL) async throws -> String {
        try ConfigFile.read(file, cap: maxSize, tooLarge: tooLargeText)
    }

    /// Ad blockers' own filters aren't names: `#` starts a comment, but not in "example.com##.banner".
    private static func withoutComment(_ line: Substring) -> Substring {
        guard let hash = line.firstIndex(of: "#") else { return line }
        if hash > line.startIndex, !line[line.index(before: hash)].isWhitespace {
            // "##", "#@#", "#?#", "#$#" and the like, down to "#@$?#" and "#%#".
            if line[hash...].dropFirst().drop(while: { "@?$%".contains($0) }).hasPrefix("#") { return line }
        }
        return line[..<hash]
    }

    private static func trimmed(_ s: Substring) -> Substring {
        let start = s.drop(while: \.isWhitespace)
        return start.lastIndex { !$0.isWhitespace }.map { start[...$0] } ?? ""
    }

    private static func refusal(_ name: String, tailnet: String?) -> String? {
        if name.contains(where: { "*^$#".contains($0) }) || name.contains("||") || name.contains("@@") { return "Unsupported filter" }
        if name.contains(where: \.isWhitespace) { return "Expected a name or a blocking address" }
        guard let why = Sites.refusal(name, tailnet: tailnet) else { return nil }
        if Sites.ownNetwork(name.lowercased(), tailnet: tailnet) != nil { return "A name on this Mac or your own network" }
        // Only the reason: the advice after it is for someone typing one address.
        return [": ", ". "].reduce(why) { text, end in text.range(of: end).map { String(text[..<$0.lowerBound]) } ?? text }
    }

    /// The change that blocks `names` in `setup`, or nil when the preview is out of date: a name listed since, or no room.
    static func change(_ names: Set<String>, in setup: Setup) -> SiteEdits.Assignments? {
        guard !names.isEmpty, names.count <= Sites.max - setup.sites.count, names.allSatisfy({ setup.sites[$0] == nil }) else { return nil }
        return Dictionary(uniqueKeysWithValues: names.map { ($0, BLOCK) })
    }
}
