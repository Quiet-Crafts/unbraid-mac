import Darwin
import Foundation

/// The words and rules of the backup and restore sheets, so the views only draw them; and saving a backup file.
nonisolated enum BackupTexts {
    static let saved = "Backup saved."
    /// The file is where the user put it, but the folder around it couldn't be synced, so its reaching the drive is
    /// unconfirmed: `save` answers whether the folder was synced, and this is said instead of a plain "Backup saved."
    static let savedUnconfirmed = "The backup was written, but unbraid couldn't confirm it reached the drive."
    static let restored = "Settings restored."
    /// Notices that report something done rather than something wrong.
    static func isGood(_ notice: String) -> Bool { notice == saved || notice == restored || notice == restoredSignIn }
    /// The messages a notice holds (they are added one per line), each said once and judged on its own, so a success
    /// added beside a warning, or twice, still reads as one.
    static func lines(_ notice: String) -> [(text: String, good: Bool)] {
        var seen = Set<String>()
        return notice.split(separator: "\n").map(String.init).filter { seen.insert($0).inserted }.map { ($0, isGood($0)) }
    }
    static let restoredSignIn = "Settings restored. Sign in to your providers to use their routes."

    static let footer = "A backup is one file, locked with a passphrase you choose. Provider sign-ins, your Tailscale sign-in and statistics are never in it."
    static let standIn = "Not available while your settings are held for the keychain or were saved by a newer unbraid"
    static let unsupportedStandIn = "Not available while unbraid can’t use its settings."
    static let never = "Never in the file: provider sign-ins, your Tailscale sign-in, statistics. On another Mac, you sign in again after a restore."
    static let unrecoverable = "unbraid can't recover a forgotten passphrase"
    static let keysTitle = "Include server keys and passwords"
    static let keysOff = "Off: your own servers are saved without their keys and wait for their config after a restore."
    static let keysOn = "On: anyone with the file and its passphrase can use your own servers."
    /// The limit is the backup's: its profiles replace this Mac's, so deleting one here makes no room.
    static let keepUnavailable = "No room to keep it: this backup already has \(Setup.maxProfiles) profiles. Restore without keeping it."
    static let keepTooBig = "No room to keep it: this backup's routes and your own together are more than unbraid keeps (\(Backup.maxRoutes) routes, \(Backup.maxServers) own servers). Restore without keeping it."
    static let keepCaption = "It keeps your routes and your app and website choices, not your settings. You can switch back to it from Profiles."
    static let needsConfig = "Needs its config again"

    /// The save sheet's line under its title.
    static func saveFacts(_ s: Setup, keys: Bool, wifi: Backup.Wifi? = nil) -> String {
        var summary = Backup.Summary(Backup.contents(s, keys: keys))
        summary.wifiNames = wifi?.names.count ?? 0
        return "One file, locked with a passphrase you choose. " + Backup.holds(summary)
    }

    /// Why "Save Backup…" can't be clicked yet, and what to say about it.
    struct SaveCheck: Equatable {
        var ready: Bool
        /// Shown under the fields; nil while there is nothing to say yet.
        var problem: String?
    }

    /// The shortest passphrase a backup is saved with. Only saving asks for it: a file made elsewhere with a shorter one
    /// still opens.
    static let minLength = 8

    /// Both fields filled and the same. A mismatch is said once the second is as long as the first, so typing it isn't
    /// interrupted. With keys in the file, a passphrase not rated hard is refused. Shorter than `minLength` is
    /// said once the second field is being typed.
    static func saveCheck(_ passphrase: String, _ again: String, keys: Bool) -> SaveCheck {
        // Server keys only under a passphrase rated hard: fair is too easy for what anyone with the file could then use.
        if keys, !passphrase.isEmpty, Backup.strength(passphrase) != .hard {
            return SaveCheck(ready: false, problem: "Choose a passphrase that is harder to guess to include keys")
        }
        guard !passphrase.isEmpty, !again.isEmpty else { return SaveCheck(ready: false) }
        if passphrase.count < minLength { return SaveCheck(ready: false, problem: "A passphrase needs at least \(minLength) characters") }
        if again != passphrase {
            return SaveCheck(ready: false, problem: again.count >= passphrase.count ? "The passphrases don't match" : nil)
        }
        return SaveCheck(ready: true)
    }

    /// How many of the strength meter's three segments are lit.
    static func segments(_ s: Backup.Strength) -> Int { switch s { case .easy: 1; case .fair: 2; case .hard: 3 } }

    /// "unbraid-backup-2026-11-17-0930.unbraidbackup", by this Mac's calendar and clock (as Android names it), so a
    /// second backup the same day gets a name of its own.
    static func fileName(_ date: Date, calendar: Calendar = .current) -> String {
        let c = calendar.dateComponents([.year, .month, .day, .hour, .minute], from: date)
        return String(format: "unbraid-backup-%04d-%02d-%02d-%02d%02d.", c.year ?? 0, c.month ?? 0, c.day ?? 0, c.hour ?? 0, c.minute ?? 0) + BackupFile.fileExtension
    }

    /// Why a file won't open, in a plain sentence.
    static func openFailure(_ f: BackupFile.Failure) -> String {
        switch f {
        case .tooLarge: "This file is too large to be an unbraid backup"
        case .notABackup: "That isn't an unbraid backup"
        case .newer: "This backup was made by a newer unbraid. Update unbraid to open it."
        case .damaged: "This backup is damaged and can't be opened"
        case .wrongPassphrase: "That passphrase doesn't open this backup"
        case .memory: "There isn't enough memory to open this backup. Quit some apps and try again."
        }
    }

    /// Why a backup couldn't be saved. Never the system's own message: it may name paths.
    static func saveFailure(_ error: Error) -> String {
        if let e = error as? BackupFile.Unrestorable {
            // Too large is the one refusal with a remedy: what to remove, in the save's own voice, never the restore's.
            if e.tooBig { return tooBig }
            return "Nothing was saved: a backup of this setup couldn't be restored later. \(e.why)"
        }
        return switch error as? BackupFile.Failure {
        case .tooLarge: "This setup is too large for a backup"
        case .memory: "There isn't enough memory to lock the backup. Quit some apps and try again."
        default: "The backup couldn't be saved there. Choose another folder and try again."
        }
    }
    /// A setup holding more than a backup may, said with what to do about it.
    static let tooBig = "This setup is too large for a backup: unbraid keeps at most \(Backup.maxRoutes) routes and \(Backup.maxServers) own servers. Remove some, then try again."

    /// The restore sheet's facts line: "<file> · saved 17 Nov 2026 with unbraid 1.2.0".
    static func restoreFacts(file: String, _ c: Backup.Content, locale: Locale = .current, timeZone: TimeZone = .current) -> String {
        var style = Date.FormatStyle(date: .abbreviated, time: .omitted, locale: locale)
        style.timeZone = timeZone
        return "\(file) · saved \(c.created.formatted(style)) with unbraid" + (c.app.isEmpty ? "" : " \(c.app)")
    }

    /// How many Wi-Fi assignments change, without showing their names.
    static func restoresWifi(_ wifi: Backup.Wifi?, replacing current: NetworkRules) -> String? {
        guard let wifi else { return nil }
        func count(_ n: Int) -> String { "\(n) assignment\(n == 1 ? "" : "s")" }
        var removed = 0, replaced = 0
        for (name, profile) in current.onWifi {
            if let i = wifi.names.index(forKey: name), wifi.names[i].key.utf8.elementsEqual(name.utf8) {
                if wifi.names[i].value != profile { replaced += 1 }
            } else { removed += 1 }
        }
        let incoming = wifi.names.isEmpty ? "no assignments" : count(wifi.names.count)
        var text = "Switch profiles by Wi-Fi name will be \(wifi.on ? "on" : "off"), with \(incoming)."
        if removed > 0 { text += " This removes \(count(removed)) on this Mac." }
        if replaced > 0 { text += " This replaces \(count(replaced)) on this Mac." }
        return text
    }

    /// The switch Restore waits for when the backup holds a server the import would warn about (`Plan.weak`).
    /// An acceptance, not a choice: these servers come with the backup either way, and Restore waits until it is on.
    static let weakTitle = "Accept weak security to restore"
    static func weakCaption(_ weak: [String]) -> String {
        (weak + ["Someone between you and \(weak.count == 1 ? "this server" : "these servers") may be able to read or change the traffic. Restore waits until you accept it."])
            .joined(separator: "\n")
    }

    /// The keep switch's title, with the name the plan would give the kept profile.
    static func keepTitle(_ name: String?) -> String { "Keep my current setup as the profile \"\(name ?? Backup.previous)\"" }

    /// Settings changes in the summary card, from the setup the restore will apply.
    static func restoreWarnings(_ current: Setup, _ next: Setup, skipped: Backup.SkippedSites, keptRoutes: [String: String]) -> [String] {
        var warnings: [String] = []
        if skipped.ruleCount > 0 {
            var endings = Array(skipped.endings.sorted().prefix(3))
            let more = skipped.endings.count - endings.count
            if more > 0 { endings.append("\(more) more") }
            let list = endings.dropLast().joined(separator: ", ") + (endings.count > 1 ? " and " : "") + (endings.last ?? "")
            let rules = skipped.ruleCount == 1 ? "1 website rule" : "\(skipped.ruleCount) website rules"
            let shared = skipped.endings.count == 1 ? "a shared ending" : "\(skipped.endings.count) shared endings"
            var note = "Restore will skip \(rules) for \(shared) (\(list))."
            if skipped.blocked {
                note += " An omitted rule blocked a shared ending in the backup. To block a specific site, add a Block rule for that site after restoring."
            }
            warnings.append(note)
        }
        if !current.prefs.directPing && next.prefs.directPing {
            warnings.append("This restore allows ping over your normal connection when Direct is the default. The server sees your real address. Names may be looked up outside the VPN.")
        }
        if let note = filterChange(current.prefs.effectiveFilter.server, next.prefs.effectiveFilter.server) { warnings.append(note) }
        if current.home.wg == nil, let home = next.home.wg {
            let address = displayEndpoint(home.endpoint).map { " at \($0)" } ?? ""
            warnings.append("This restore adds a Home WireGuard tunnel\(address).")
        }
        if current.disguiseMode("mullvad") == .shadowsocks, next.disguiseMode("mullvad") == nil,
           current.routes.contains(where: { route in
               guard !route.imported, route.loc.provider == "mullvad", let kept = next.route(keptRoutes[route.id] ?? route.id) else { return false }
               return !kept.imported && kept.loc.provider == "mullvad"
           }) {
            warnings.append("Mullvad Disguise turns off.")
        }
        warnings += RestoreTraffic.ruleChanges(from: current.prefs.dnsRules, to: next.prefs.dnsRules).map(ruleChangeNote)
        if current.prefs.tailnetDns != next.prefs.tailnetDns {
            let change = next.prefs.tailnetDns ? "on" : "off"
            warnings.append("This restore turns \(change) Use your tailnet's rules.")
        }
        return warnings
    }

    private static func filterChange(_ old: FilterServer?, _ new: FilterServer?) -> String? {
        guard let new else { return nil } // Turning it off belongs with the other protection notes.
        if let old, old.id == new.id, old.address == new.address, old.tls == new.tls, old.path == new.path, old.port == new.port { return nil }
        let name: String
        switch new.id {
        case "nextdns": name = "\(new.name) profile \(new.path?.dropFirst() ?? "")"
        case "own": name = new.address // A custom DoH path can contain a private token.
        default: name = new.name
        }
        return old == nil ? "This restore adds \(name) as your DNS filter." : "Your DNS filter changes to \(name)."
    }

    /// Some older configs read any text before the port. Show only a hostname or IP address.
    private static func displayEndpoint(_ endpoint: String) -> String? {
        guard WgConf.validEndpoint(endpoint), let colon = endpoint.lastIndex(of: ":"),
              let port = UInt16(endpoint[endpoint.index(after: colon)...]) else { return nil }
        let host = endpoint[..<colon]
        if host.hasPrefix("[") {
            var ip = in6_addr()
            guard inet_pton(AF_INET6, String(host.dropFirst().dropLast()), &ip) == 1 else { return nil }
        } else {
            guard host.utf8.count <= 253,
                  host.wholeMatch(of: /[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?/) != nil else { return nil }
        }
        return "\(host):\(port)"
    }

    enum TailscaleSignIn { case done, none, ended }

    /// What else the restore does, each said only when it is true.
    /// [tailscale]: this Mac's own sign-in, which a restore never brings.
    static func restoreNotes(_ plan: Backup.Plan, accounts: [String: String], tailscale: TailscaleSignIn = .done, tunnelUp: Bool,
                             includeSummaryWarnings: Bool = true, comparison: RestoreComparison? = nil) -> [String] {
        var notes = includeSummaryWarnings ? plan.summaryWarnings : []
        let names = plan.needConfig.map { "\"\($0)\"" }
        if !names.isEmpty {
            let list = names.count < 2 ? names.joined() : names.dropLast().joined(separator: ", ") + " and " + names.last!
            notes.append(names.count == 1 ? "\(list) needs its config again before its apps can connect."
                                          : "\(list) need their config again before their apps can connect.")
        }
        let proxies = plan.setup.proxyServers.filter { plan.setup.proxyNeedsPassword($0.item) }.map { "\"\($0.name)\"" }
        if !proxies.isEmpty {
            let password = proxies.count == 1 ? "its password" : "their passwords"
            notes.append("To use \(proxies.joined(separator: ", ")), enter \(password) in Settings › Providers › My Servers.")
        }
        if plan.setup.routes.contains(where: { !$0.imported && accounts[$0.loc.provider] == nil }) {
            notes.append("Routes on a provider you aren't signed in to stay blocked until you sign in.")
        }
        let exit = plan.setup.routes.contains { $0.tsExit != nil }
        if tailscale != .done, exit || plan.setup.prefs.dnsRules.contains(where: { $0.via == .tailscale }) {
            let (why, again) = tailscale == .ended ? ("The Tailscale sign-in on this Mac has ended.", " again") : ("This Mac isn't signed in to Tailscale.", "")
            let what = exit ? "Routes through a Tailscale exit have no internet" : "What goes through Tailscale is blocked"
            notes.append("\(why) \(what) until you sign in\(again) under Settings › Tailscale.")
        }
        let nbExit = plan.setup.routes.contains { $0.nbExit != nil }
        let nbRules = plan.setup.prefs.dnsRules.contains { $0.via == .netbird }
        if !plan.setup.home.netbirdReady, nbExit || nbRules {
            let what = nbExit ? "Routes through a NetBird exit have no internet" : "What goes through NetBird is blocked"
            notes.append("\(what) until you sign in on this Mac.")
        }
        if nbRules, !plan.setup.home.netbird {
            notes.append("NetBird Local names rules need “Reach your NetBird network” turned on.")
        }
        if plan.dropsHome { notes.append("The Home WireGuard tunnel on this Mac is removed: this backup has none.") }
        notes += plan.weakens
        // A detailed comparison can add these lines when the summary card isn't supplying them.
        if let comparison, !comparison.ruleChanges.isEmpty {
            notes += comparison.ruleChanges.map(ruleChangeNote).filter { !notes.contains($0) }
            if !comparison.incomplete.isEmpty {
                notes.append("unbraid couldn't check every route. Some traffic may take a different route after restoring.")
            }
        }
        if tunnelUp {
            notes.append(plan.protectionChanges ? "The kill switch or Connect on Demand setting changes, so the VPN restarts." : "The VPN reconnects for a moment.")
        }
        return notes
    }

    /// Android RestoreTraffic.kt, ruleChanges: one counted sentence per group, using its full list of endings.
    /// A rule that changed says where it points now, and never that a server answered a name, which
    /// nothing here has seen.
    private static func ruleChangeNote(_ change: RestoreComparison.RuleChange) -> String {
        let endings: [String]
        let action: String
        switch change {
        case .added(let names):
            endings = names
            action = "added for "
        case .removed(let names):
            endings = names
            action = "removed: "
        case .changed(let names):
            endings = names
            action = "changed to another server or another tunnel: "
        }
        let list = endings.dropLast().joined(separator: ", ") + (endings.count > 1 ? " and " : "") + (endings.last ?? "")
        let count = endings.count
        return "\(count) DNS \(count == 1 ? "rule" : "rules") \(action)\(list)."
    }

    /// The notice once restored: on the sign-in page (nothing to connect through yet) it says what comes next.
    static func restoredNotice(signedIn: Bool) -> String { signedIn ? restored : restoredSignIn }

    /// A config of another kind than the server waits for.
    static func wrongKind(_ got: String, needs: String) -> String { "That is \(a(got)) config; this server needs \(a(needs)) one" }
    private static func a(_ kind: String) -> String { ("AEIOU".contains(kind.prefix(1)) ? "an " : "a ") + kind }

    /// Why a backup file the user opened isn't taken.
    static let refusedForTerms = "Accept the Terms of Use first, then open the backup again."
    static let refusedForStandIn = "A backup can't be restored while your settings are held for the keychain or were saved by a newer unbraid."
    static let refusedBusy = "Close the open sheet first, then try again."
    static let unreadable = "That file couldn't be read"
}

nonisolated extension Backup {
    /// Why a chosen file can't go on to the restore sheet, as the passphrase sheet says it.
    struct Refusal: Error, Equatable {
        var message: String
        /// The field is cleared for another try.
        var wrongPassphrase = false
    }

    /// Backup `file` opened with `passphrase` and read whole (`read`). The plaintext is cleared before this returns.
    /// Slow (the key derivation): never on the main actor.
    static func unlock(_ file: Data, passphrase: String) -> Result<Content, Refusal> {
        do {
            var plain = try BackupFile.open(file, passphrase: passphrase)
            defer { plain.withUnsafeMutableBytes { if let p = $0.baseAddress { _ = memset_s(p, $0.count, 0, $0.count) } } }
            return .success(try read(plain))
        } catch let f as BackupFile.Failure {
            return .failure(Refusal(message: BackupTexts.openFailure(f), wrongPassphrase: f == .wrongPassphrase))
        } catch let f as Failure {
            return .failure(Refusal(message: f.message))
        } catch {
            return .failure(Refusal(message: BackupTexts.openFailure(.damaged)))
        }
    }
}

nonisolated extension BackupFile {
    /// `setup` as a backup sealed under `passphrase`, written to `url`. The plaintext never touches the disk and is
    /// cleared once sealed. Answers whether the folder was synced too (`write`): `false` is a file that is there, whose
    /// reaching the drive is unconfirmed. Slow (the key derivation): never on the main actor.
    /// [passwords]: proxy server passwords by keychain item; nil reads this Mac's (`Socks5Secrets`), with keys only.
    @discardableResult
    static func save(_ setup: Setup, app: String, keys: Bool, passphrase: String, to url: URL, now: Date = .now, passwords: [String: String]? = nil, wifi: Backup.Wifi? = nil) throws -> Bool {
        var plain = Backup.export(setup, app: app, created: now, keys: keys, passwords: passwords ?? (keys ? Socks5Secrets.passwords(setup) : [:]), wifi: wifi)
        defer { plain.withUnsafeMutableBytes { if let p = $0.baseAddress { _ = memset_s(p, $0.count, 0, $0.count) } } }
        guard plain.count <= maxSize else { throw Failure.tooLarge }
        // Read back before anything is written: a backup that couldn't be restored is said now, while the setup is
        // still here to mend, not on the day it is needed.
        do { _ = try Backup.read(plain) }
        catch Backup.Failure.tooBig { throw Unrestorable(why: Backup.Failure.tooBig.message, tooBig: true) }
        catch { throw Unrestorable(why: (error as? Backup.Failure)?.message ?? "") }
        return try write(try seal(plain, passphrase: passphrase), to: url)
    }

    /// A setup whose backup could not be restored (see `save`), with what the restore would say; `tooBig` marks the one
    /// refusal with a remedy (too many routes or own servers), which the save sheet says in its own words.
    struct Unrestorable: Error, Equatable { var why: String; var tooBig = false }

    /// Writes `data` to `url` in one step: a file only the user can read, made beside it and moved into place, so a
    /// failure never leaves half a backup or replaces a good one with nothing. The new file and the folder around it are
    /// flushed to the drive before it is called saved: a backup that only reached the drive's cache is not one
    /// (`Sealed.write` does the same for the files behind it, and is left alone here). Answers whether the folder was
    /// synced: `false` is the file in place and its reaching the drive unconfirmed.
    @discardableResult
    static func write(_ data: Data, to url: URL, fullSync: (Int32) -> Int32 = { fcntl($0, F_FULLFSYNC) },
                      sync: (Int32) -> Int32 = Darwin.fsync) throws -> Bool {
        // A short name of its own: one made from the chosen name could be longer than a file name may be.
        let temp = url.deletingLastPathComponent().appending(path: ".unbraid-\(UUID().uuidString).tmp")
        guard FileManager.default.createFile(atPath: temp.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        do { try flush(temp) } catch { try? FileManager.default.removeItem(at: temp); throw error }
        if rename(temp.path, url.path) != 0 {
            try? FileManager.default.removeItem(at: temp)
            throw CocoaError(.fileWriteUnknown)
        }
        return flushFolder(of: url, fullSync: fullSync, sync: sync)
    }

    /// `url` on the drive itself. F_FULLFSYNC, because fsync alone leaves the data in the drive's cache.
    private static func flush(_ url: URL) throws {
        let handle = try FileHandle(forWritingTo: url)
        guard fcntl(handle.fileDescriptor, F_FULLFSYNC) == 0 || fsync(handle.fileDescriptor) == 0 else {
            try? handle.close()
            throw CocoaError(.fileWriteUnknown)
        }
        try handle.close()
    }

    /// The rename is the commit: the backup is in place, so a folder that can't be synced is logged, not a failure
    /// (reporting one would have the user looking for a file that is there). It is not a plain "Backup saved." either:
    /// the answer says whether the folder was synced, and the sheet says the file was written but unconfirmed.
    private static func flushFolder(of url: URL, fullSync: (Int32) -> Int32, sync: (Int32) -> Int32) -> Bool {
        let fd = Darwin.open(url.deletingLastPathComponent().path, O_RDONLY)
        let synced = fd >= 0 && fullSync(fd) == 0
        if !synced {
            if fd >= 0 { _ = sync(fd) }
            // The file's name is the user's, not a fact about what the code did: private in the log.
            Log.error("backup: folder full sync unconfirmed", detail: url.lastPathComponent)
        }
        if fd >= 0 { Darwin.close(fd) }
        return synced
    }

    /// Reads a file the user chose as a backup: refused before reading it all when larger than a backup can be, or when
    /// it doesn't start like one.
    static func readChosen(_ url: URL) throws -> Data {
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        if size > maxSize { throw Failure.tooLarge }
        let data = try Data(contentsOf: url)
        if data.count > maxSize { throw Failure.tooLarge }
        if !looksLikeBackup(data) { throw Failure.notABackup }
        return data
    }

    /// Whether the file at `url` starts like a backup; reads its first bytes only.
    static func looksLikeBackup(at url: URL) -> Bool {
        guard let h = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? h.close() }
        return looksLikeBackup((try? h.read(upToCount: 15)) ?? Data())
    }
}
