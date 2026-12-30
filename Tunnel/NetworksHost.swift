import Foundation
@preconcurrency import Libbox
import Synchronization

/// Only the extension sees routers. A saved range says what may be shared, never where this Mac is.
enum NetworksHost {
    private static let choices = Taildrop.Choices(read: { try PacketTunnelProvider.vault.open($0) },
                                                  write: { PacketTunnelProvider.vault.write($0, $1) },
                                                  name: { "networks-\($0)" })

    private static func selection(_ uid: uid_t) -> LocalNetworks.Selection? {
        guard case .on(let record) = choices.state(uid) else { return nil }
        return record.networks
    }

    static func allowed(_ uid: uid_t) -> [String] { selection(uid)?.chosen.map(\.range) ?? [] }

    /// The networks to choose from, for the app.
    static func rows(_ uid: uid_t) -> [String: String] {
        let saved = selection(uid)
        let rows = LocalNetworks.rows(saved?.chosen ?? [], seen(saved?.salt ?? UUID().uuidString))
        guard let data = try? JSONEncoder().encode(rows) else { return [:] }
        return ["rows": String(decoding: data, as: UTF8.self)]
    }

    static func set(_ uid: uid_t, _ wanted: [String: String], at: UInt64) -> Bool {
        let kinds = wanted.compactMapValues(LocalNetworks.Kind.init(rawValue:))
        // Read before the choice's lock, for which an Off would wait.
        let salt = selection(uid)?.salt ?? UUID().uuidString, seen = seen(salt)
        guard kinds.count == wanted.count, choices.turnOn(uid, at: at, change: { record in
            guard record.networks == nil || record.networks?.salt == salt,
                  let next = LocalNetworks.select(kinds, keeping: record.networks?.chosen ?? [], seen: seen) else { return false }
            record.networks = .init(salt: salt, chosen: next)
            return true
        }) else { return false }
        if watch.withLock({ $0.owner == uid }) { changed() } else { rearm(uid) }
        return true
    }

    @discardableResult
    static func turnOff(_ uid: uid_t, at: UInt64 = DispatchTime.now().uptimeNanoseconds) -> Bool {
        guard let gone = choices.off(uid, at: at, close: {
            if let owner = PacketTunnelProvider.owner, owner != uid { return }
            close()
        }, delete: {}) else {
            rearm(uid)
            return true
        }
        return gone
    }

    /// Only for the user whose engine runs: another one's choice says nothing about it.
    private static func rearm(_ uid: uid_t) {
        if PacketTunnelProvider.owner == uid { PacketTunnelProvider.armNetworks() }
    }

    static func noting(_ uid: uid_t, identity: String) {
        if !choices.noting(uid, identity: identity) { turnOff(uid) }
    }

    private struct Watch {
        var compiled: Int?
        var ranges: [String] = []
        var owner: uid_t?
        var open: [String] = []
        var pending: Task<Void, Never>?
        let gate = Taildrop.Gate { if !$0 { _ = LibboxSetTailnetForwardRoutes("") } }
    }
    private static let watch = Mutex(Watch())

    static func close() {
        watch.withLock { w in
            w.pending?.cancel()
            w.owner = nil
            w.open = []
            w.gate.close()
        }
    }

    static func started(_ engine: Int, run: String) {
        let ranges = ConfigVet.sharesNetworks(run)
        watch.withLock { $0.compiled = engine; $0.ranges = ranges }
    }

    static func arm(owner: uid_t?, engine: Int?) {
        // Read outside the lock: an Off never waits for the disk. One that lands in between has moved the gate on.
        let ticket = watch.withLock { $0.gate.ticket() }
        let choice = owner.map { choices.state($0) } ?? .off
        let armed = watch.withLock { w in
            guard w.gate.ticket() == ticket, w.owner == nil, !w.ranges.isEmpty,
                  Taildrop.mayOpen(owner: owner, engine: engine, compiled: w.compiled, choice: choice) else { return false }
            w.owner = owner
            return true
        }
        if armed { changed() }
    }

    /// Nil while the choice can't be read: that isn't an Off.
    static func states(_ uid: uid_t) -> [LocalNetworks.State]? {
        if case .unknown = choices.state(uid) { return nil }
        let open = watch.withLock { $0.owner == uid ? $0.open : [] }
        let approved = LibboxTailnetApprovedRoutes().split(separator: ",").map(String.init)
        return allowed(uid).map { .init(range: $0, here: open.contains($0), approved: approved.contains($0)) }
    }

    /// The Mac falls asleep: nothing is known about where it wakes up. `changed` reads anew then, before the engine goes on.
    static func sleep() {
        watch.withLock { w in
            w.pending?.cancel()
            w.open = []
            w.gate.close()
        }
    }

    /// Keep switches that still match. A new path cancels even a reading already in progress.
    static func changed() {
        let ticket = watch.withLock { w -> Int? in
            guard w.owner != nil else { return nil }
            w.pending?.cancel()
            return w.gate.renew()
        }
        if let ticket { read(ticket, previous: [], count: 1) }
    }

    private static func read(_ ticket: Int, previous: [LocalNetworks.Seen], count: Int) {
        guard let uid = watch.withLock({ $0.owner }) else { return }
        guard let saved = selection(uid) else {
            watch.withLock { w in
                guard w.gate.ticket() == ticket else { return }
                w.open = []
                w.gate.close()
                TailscaleWatch.refresh()
            }
            return
        }
        let now = seen(saved.salt)
        let here = LocalNetworks.here(saved.chosen, now)
        watch.withLock { w in
            guard w.gate.open(ticket) else { return }
            let present = w.ranges.filter(here.contains)
            let next = LocalNetworks.switches(saved.chosen, compiled: w.ranges, open: w.open, previous: previous, now: now)
            if next != w.open {
                w.open = LibboxSetTailnetForwardRoutes(next.joined(separator: ",")) ? next : []
                TailscaleWatch.refresh()
            }
            // The range is here and its network isn't recognised: a strange one, or one whose routers haven't all answered yet.
            let missing = now.contains { w.ranges.contains($0.range) && !here.contains($0.range) }
            guard let delay = LocalNetworks.again(after: count, waiting: next != present, missing: missing) else { w.pending = nil; return }
            w.pending = Task {
                do { try await Task.sleep(for: .seconds(delay)) } catch { return }
                read(ticket, previous: now, count: count + 1)
            }
        }
    }

    private static func seen(_ salt: String) -> [LocalNetworks.Seen] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return [] }
        defer { freeifaddrs(first) }
        func ip(_ a: UnsafeMutablePointer<sockaddr>) -> String {
            let address = UnsafeRawPointer(a).loadUnaligned(as: sockaddr_in.self).sin_addr
            return withUnsafeBytes(of: address) { $0.map(String.init).joined(separator: ".") }
        }
        let flags = UInt32(IFF_UP | IFF_RUNNING)
        var result: [LocalNetworks.Seen] = []
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let i = p.pointee, name = String(cString: i.ifa_name)
            guard name.hasPrefix("en"), !name.dropFirst(2).isEmpty, name.dropFirst(2).allSatisfy(\.isNumber),
                  i.ifa_flags & flags == flags, let a = i.ifa_addr, a.pointee.sa_family == AF_INET,
                  let mask = i.ifa_netmask, let range = LocalNetworks.range(address: ip(a), mask: ip(mask)) else { continue }
            result.append(.init(interface: name, range: range, mark: mark(salt, name)))
        }
        return result
    }

    /// Every router the interface has, by IPv6 and by IPv4: a network stays itself while one of the two is still on its way.
    private static func mark(_ salt: String, _ name: String) -> String? {
        var routers = NetworkMark.routers6(on: name, routes: NetworkMark.table(AF_INET6, RTF_GATEWAY)).map { "v6 " + $0 }
        if let gateway = NetworkMark.gateway(on: name, routes: NetworkMark.routes()) {
            if let hardware = NetworkMark.neighbour(gateway, on: name, neighbours: NetworkMark.table(AF_INET, RTF_LLINFO)) {
                routers.append("mac " + hardware)
            } else { ask(gateway, on: name) }
        }
        return routers.isEmpty ? nil : NetworkMark.reading(routers.map { NetworkMark.mark(salt: salt, router: $0) })
    }

    /// macOS learns a router's hardware address only by sending it something, which on a second interface (Wi-Fi beside a cable)
    /// may never happen: one empty datagram to a port nobody uses. The answer is there at the next reading.
    private static func ask(_ gateway: String, on name: String) {
        var to = sockaddr_in(), index = if_nametoindex(name)
        to.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        to.sin_family = sa_family_t(AF_INET)
        to.sin_port = in_port_t(9).bigEndian
        guard index != 0, inet_pton(AF_INET, gateway, &to.sin_addr) == 1 else { return }
        let s = socket(AF_INET, SOCK_DGRAM, 0)
        guard s >= 0 else { return }
        defer { Darwin.close(s) }
        guard fcntl(s, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(s, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0 else { return }
        _ = withUnsafePointer(to: &to) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(s, nil, 0, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
    }
}
