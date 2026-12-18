import Darwin
import Foundation

/// Created devices stay recorded even when sign-in or sign-out cannot finish.
actor AirCleanup {
    struct Record: Codable, Hashable, Sendable {
        var key: String
        var id: String
        var accountFingerprint: String { Running.fingerprint(key.lowercased()) }

        func sameDevice(as other: Record) -> Bool {
            id == other.id && key.caseInsensitiveCompare(other.key) == .orderedSame
        }
    }
    static let shared = AirCleanup(vault: Sealed(dir: URL.applicationSupportDirectory.appending(path: "unbraid")))
    private let vault: Sealed
    private let file = "airvpn-devices.bin"
    private var inUse: Set<Record> = []
    struct Claim: Sendable, Equatable {
        let item: Record
        fileprivate let token = UUID()
    }
    private var retrying: [Record: Claim] = [:]
    private struct Hold {
        let item: Record
        var receiptBacked: Bool
    }
    private var renewals: [UUID: Hold] = [:]
    private var sent: Set<Record> = []
    private var joined: Set<Record> = []
    private var joinFailed = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var forgetting = false
    private var forgettingRotation: Rotation = .none
    init(vault: Sealed) { self.vault = vault }
    func records() throws -> [Record] {
        let keyed = vault.keyAvailable
        do {
            guard let data = try vault.open(file) else {
                if forgetting && !missing(file) { throw Fail("Couldn't read AirVPN device cleanup") }
                return []
            }
            return try JSONDecoder().decode([Record].self, from: data)
        } catch {
            guard keyed, !forgetting else { throw error }
            let source = vault.dir.appending(path: file)
            let bad = vault.dir.appending(path: "\(file).bad")
            if FileManager.default.fileExists(atPath: bad.path) { try FileManager.default.removeItem(at: bad) }
            try FileManager.default.moveItem(at: source, to: bad)
            Log.error("AirVPN: damaged cleanup journal saved")
            return []
        }
    }
    func add(_ item: Record) throws {
        guard !forgetting else { throw Fail("Signing out of everything") }
        var all = try records()
        if !all.contains(item) { all.append(item) }
        try save(all)
        inUse.insert(item)
    }
    func remove(_ item: Record) throws {
        if forgetting { inUse.remove(item); return }
        let all = try records()
        if all.contains(item) { try save(all.filter { $0 != item }) }
        inUse.remove(item)
    }
    private func overlaps(_ item: Record, _ other: Record) -> Bool {
        item.id == other.id || item.key.caseInsensitiveCompare(other.key) == .orderedSame
    }

    /// Hold before writing a pending change. The same device can appear under a replacement key.
    func reserveRenewal(_ item: Record, receiptBacked: Bool = false) -> Claim? {
        guard !forgetting, !item.id.isEmpty, !item.key.isEmpty,
              !retrying.keys.contains(where: { overlaps(item, $0) }),
              !renewals.values.contains(where: { overlaps(item, $0.item) }) else { return nil }
        let claim = Claim(item: item)
        renewals[claim.token] = Hold(item: item, receiptBacked: receiptBacked)
        return claim
    }

    func ownsRenewal(_ claim: Claim) -> Bool { renewals[claim.token]?.item == claim.item }

    func recordedRenewal(_ claim: Claim) -> Bool {
        guard ownsRenewal(claim) else { return false }
        renewals[claim.token]?.receiptBacked = true
        return true
    }

    @discardableResult
    func releaseRenewal(_ claim: Claim) -> Bool {
        guard ownsRenewal(claim) else { return false }
        renewals[claim.token] = nil
        return true
    }

    private enum Rotation {
        case none, unreadable
        case device(id: String, account: String?)

        func protects(_ item: Record) -> Bool {
            switch self {
            case .none: return false
            case .unreadable: return true
            case .device(let id, let account): return item.id == id && (account == nil || account == item.accountFingerprint)
            }
        }
    }

    private func rotation() -> Rotation {
        func owned(_ blob: String) -> Record? {
            guard let account = try? JSONDecoder().decode(KeyAccount.self, from: Data(blob.utf8)),
                  account.ownDevice == true, let key = account.apiKey, let id = account.deviceId else { return nil }
            return Record(key: key, id: id)
        }
        switch KeyRenewal.read(.airvpn, in: vault) {
        case .missing: return .none
        case .unavailable: return .unreadable
        case .pending(let receipt):
            if let replacement = receipt.replacement {
                guard let item = owned(replacement) else { return .unreadable }
                return .device(id: item.id, account: item.accountFingerprint)
            }
            guard let pending = try? JSONDecoder().decode(RenewalRun.AirPending.self, from: receipt.payload),
                  !pending.deviceID.isEmpty else { return .unreadable }
            if let account = pending.accountFingerprint {
                return .device(id: pending.deviceID, account: account)
            }
            // Older payloads recorded only the device ID. Verify the saved account if it is still available.
            if let bytes = try? vault.open("accounts.bin"),
               let blob = (try? JSONDecoder().decode([String: String].self, from: bytes))?["airvpn"],
               receipt.matchesAccount(Running.fingerprint(blob)), let item = owned(blob), item.id == pending.deviceID {
                return .device(id: item.id, account: item.accountFingerprint)
            }
            return .device(id: pending.deviceID, account: nil)
        }
    }

    private func protectsRetry(_ item: Record, _ rotation: Rotation) -> Bool {
        if rotation.protects(item) { return true }
        guard case .none = rotation else { return false }
        // A hold before the first receipt arbitrates with queued cleanup. Once backed
        // by a receipt, the receipt itself decides protection, including after unlink.
        return renewals.values.contains { !$0.receiptBacked && overlaps(item, $0.item) }
    }

    private func missing(_ name: String) -> Bool {
        var info = stat()
        return lstat(vault.dir.appending(path: name).path, &info) != 0 && errno == ENOENT
    }

    func owed(excluding: Set<Record>) throws -> [Claim] {
        guard !forgetting else { return [] }
        let rotation = rotation()
        var items: [Claim] = []
        for item in try records() where !inUse.contains(item) && retrying[item] == nil && !excluding.contains(item) {
            guard !protectsRetry(item, rotation) else { continue }
            let claim = Claim(item: item)
            retrying[item] = claim
            items.append(claim)
        }
        return items
    }

    func start(_ claim: Claim) -> Bool {
        let item = claim.item
        guard retrying[item] == claim, !sent.contains(item) else { return false }
        guard !forgetting, !protectsRetry(item, rotation()), !inUse.contains(item), !Task.isCancelled else {
            retrying[item] = nil
            return false
        }
        sent.insert(item)
        return true
    }

    /// On full sign-out, the caller deleting the journal takes unsent work. Anything already
    /// being removed reports to that sign-out instead of touching the next account's journal.
    func complete(_ claim: Claim, removed: Bool, refused: Bool) throws -> Bool {
        let item = claim.item
        guard retrying[item] == claim, sent.remove(item) != nil else { return false }
        retrying[item] = nil
        if forgetting {
            if !removed { joinFailed = true }
            if sent.isEmpty {
                let ready = waiters
                waiters.removeAll()
                for waiter in ready { waiter.resume() }
            }
            return false
        }
        guard !inUse.contains(item), removed || refused else { return false }
        try remove(item)
        return true
    }

    func release(_ item: Record) { inUse.remove(item) }
    func beginForgetting() throws -> [Record] {
        forgetting = true
        forgettingRotation = rotation()
        renewals.removeAll()
        joined = sent
        // Full sign-out deletes damaged copies too. Report any releases they cannot confirm.
        joinFailed = !missing(file + ".bad")
        retrying = retrying.filter { sent.contains($0.key) }
        do { return try records().filter { !joined.contains($0) } }
        catch { joinFailed = true; throw error }
    }

    /// Single sign-out may already be awaiting the provider when full sign-out takes the list.
    /// Replace a queued retry, but never start a second removal for an outstanding send.
    func startSignOut(_ item: Record) throws -> Claim? {
        guard !sent.contains(item), try claimRelease(item) else { return nil }
        // A pre-receipt rotation must recheck its hold before sending. A hold whose
        // receipt has already been retired can finish reporting its result.
        renewals = renewals.filter { $0.value.receiptBacked || !$0.value.item.sameDevice(as: item) }
        let claim = Claim(item: item)
        retrying[item] = claim
        sent.insert(item)
        return claim
    }

    func finishSignOut(_ claim: Claim, removed: Bool, refused: Bool) throws -> Bool {
        guard retrying[claim.item] == claim, sent.contains(claim.item) else { return false }
        inUse.remove(claim.item)
        _ = try complete(claim, removed: removed, refused: refused)
        return removed
    }

    /// An owned device can also be listed in the cleanup file. A failed release must
    /// be reported once, never sent a second time from the other list.
    func claimRelease(_ item: Record) throws -> Bool {
        guard !forgettingRotation.protects(item), !rotation().protects(item) else {
            if forgetting { joinFailed = true }
            throw Fail("AirVPN device has an unresolved rotation")
        }
        return !forgetting || joined.insert(item).inserted
    }

    @discardableResult
    func resumeWrites() async -> Bool {
        guard forgetting else { return false }
        if !sent.isEmpty { await withCheckedContinuation { waiters.append($0) } }
        joined.removeAll()
        forgettingRotation = .none
        forgetting = false
        return !joinFailed
    }

    func finishReleases(_ failed: [String]) async -> [String] {
        let confirmed = await resumeWrites()
        return confirmed || failed.contains("AirVPN") ? failed : failed + ["AirVPN"]
    }

    private func save(_ all: [Record]) throws {
        guard vault.write(file, try JSONEncoder().encode(all)) else { throw Fail("Couldn't save AirVPN device cleanup") }
    }
}
