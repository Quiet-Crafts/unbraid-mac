import Darwin
import Dispatch
import Foundation
import OpenDirectory
import Synchronization

/// A read-only observation. The caller supplies an OS-authenticated UID and must validate the current
/// connection and operation again when consuming the result. Directory reads cannot prove atomic identity.
nonisolated final class RenewalOwnerObserver: Sendable {
    enum Match: Equatable, Sendable {
        case uid(String)
        case generatedUID(String)
    }

    struct Record: Sendable {
        let localNodes: [String]
        let uids: [String]
        let generatedUIDs: [String]
    }

    typealias Lookup = @Sendable (Match, () -> Bool) throws -> [Record]
    typealias Reply = @Sendable (RenewalLedger.Owner?) -> Void

    private static let localNode = "/Local/Default"
    static let local = RenewalOwnerObserver(lookup: RenewalOwnerObserver.localRecords)

    private let queue: DispatchQueue
    private let occupied = Mutex(false)
    private let lookup: Lookup

    init(queue: DispatchQueue = DispatchQueue(label: "app.unbraid.renewal-owner", qos: .utility),
         lookup: @escaping Lookup) {
        self.queue = queue
        self.lookup = lookup
    }

    /// Use the shared observer for local requests. Busy returns false without enqueuing a lookup or reply.
    /// A stalled directory call keeps the slot until it returns, even if the request has expired.
    @discardableResult
    func start(uid: uid_t, deadline: DispatchTime, stillCurrent: @escaping @Sendable () -> Bool,
               reply: @escaping Reply) -> Bool {
        guard deadline > .now(), stillCurrent(), occupied.withLock({ busy in
            guard !busy else { return false }
            busy = true
            return true
        }) else { return false }

        let delivery = Delivery(reply)
        let current: @Sendable () -> Bool = { deadline > .now() && stillCurrent() }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: deadline) { [weak delivery] in
            delivery?.finish(nil)
        }
        queue.async { [self] in
            let owner = Self.observe(uid: uid, stillCurrent: current, lookup: lookup)
            occupied.withLock { $0 = false }
            delivery.finish(current() ? owner : nil)
        }
        return true
    }

    private final class Delivery: Sendable {
        private let pending: Mutex<Reply?>

        init(_ reply: @escaping Reply) { pending = Mutex(reply) }

        func finish(_ owner: RenewalLedger.Owner?) {
            let reply = pending.withLock {
                let reply = $0
                $0 = nil
                return reply
            }
            reply?(owner)
        }
    }

    /// An expired or superseded observation never attempts a second lookup or returns a positive result.
    static func observe(uid: uid_t, stillCurrent: @escaping @Sendable () -> Bool,
                        lookup: Lookup) -> RenewalLedger.Owner? {
        guard uid != .max, stillCurrent() else { return nil }
        let decimal = String(uid)
        guard let forward = try? lookup(.uid(decimal), stillCurrent), stillCurrent(),
              let first = identity(forward, decimal: decimal), stillCurrent() else { return nil }
        guard let reverse = try? lookup(.generatedUID(first.raw), stillCurrent), stillCurrent(),
              let second = identity(reverse, decimal: decimal), first.id == second.id,
              stillCurrent() else { return nil }
        return RenewalLedger.Owner(uid: uid, incarnation: first.id)
    }

    private static func identity(_ records: [Record], decimal: String) -> (raw: String, id: UUID)? {
        guard records.count == 1, let record = records.first,
              record.localNodes == [localNode], record.uids == [decimal],
              record.generatedUIDs.count == 1, let raw = record.generatedUIDs.first,
              let id = UUID(uuidString: raw) else { return nil }
        let canonical = id.uuidString
        guard raw == canonical || raw == canonical.lowercased() else { return nil }
        // Darwin membership can return compatibility UUIDs instead of an actual directory GUID.
        guard canonical != "00000000-0000-0000-0000-000000000000",
              !canonical.hasPrefix("FFFFEEEE-DDDD-CCCC-BBBB-AAAA"),
              !canonical.hasPrefix("AAAABBBB-CCCC-DDDD-EEEE-FFFF") else { return nil }
        return (raw, id)
    }

    private static func localRecords(_ match: Match, stillCurrent: () -> Bool) throws -> [Record] {
        guard stillCurrent() else { return [] }
        let node = try ODNode(session: ODSession.default(), name: localNode)
        guard stillCurrent(), node.nodeName == localNode else { return [] }
        let nodeLocation = kODAttributeTypeMetaNodeLocation
        let uid = kODAttributeTypeUniqueID
        let guid = kODAttributeTypeGUID
        let attribute: String
        let value: String
        switch match {
        case let .uid(decimal): (attribute, value) = (uid, decimal)
        case let .generatedUID(raw): (attribute, value) = (guid, raw)
        }
        let query = try ODQuery(node: node, forRecordTypes: kODRecordTypeUsers, attribute: attribute,
                                matchType: ODMatchType(kODMatchEqualTo), queryValues: value,
                                returnAttributes: [nodeLocation, uid, guid], maximumResults: 2)
        guard stillCurrent(), let records = try query.resultsAllowingPartial(false) as? [ODRecord],
              stillCurrent(), records.count == 1,
              let record = records.first, record.recordType == kODRecordTypeUsers,
              let locations = try record.values(forAttribute: nodeLocation) as? [String], stillCurrent(),
              let uids = try record.values(forAttribute: uid) as? [String], stillCurrent(),
              let guids = try record.values(forAttribute: guid) as? [String], stillCurrent() else { return [] }
        return [Record(localNodes: locations, uids: uids, generatedUIDs: guids)]
    }
}
