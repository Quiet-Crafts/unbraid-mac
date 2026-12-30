import CFNetwork
import CryptoKit
import Foundation

/// Curve25519 key pairs in WireGuard's base64 form, for providers that register our own public key.
nonisolated enum WgKeys {
    struct Keys: Equatable {
        let privateKey: String
        let publicKey: String
    }

    static func generate() -> Keys {
        var raw = [UInt8](Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        raw[0] &= 248
        raw[31] = (raw[31] & 127) | 64
        let key = (try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)) ?? Curve25519.KeyAgreement.PrivateKey()
        return Keys(privateKey: key.rawRepresentation.base64EncodedString(), publicKey: key.publicKey.rawRepresentation.base64EncodedString())
    }
}

/// Not private: a test checks that it keeps refusing redirects.
nonisolated let rawSession: URLSession = {
    let c = URLSessionConfiguration.ephemeral
    c.timeoutIntervalForRequest = 15
    // A server that trickles bytes can't hold a sign-in open for ever.
    c.timeoutIntervalForResource = 60
    c.httpCookieStorage = nil
    c.urlCache = nil
    return URLSession(configuration: c, delegate: Http.NoRedirect(), delegateQueue: nil)
}()

/// POSTs JSON and returns status + body without throwing on 4xx: Mullvad and IVPN report why a sign-in failed in the
/// error body, which [Http] discards. A URLError therefore means no HTTP status was seen.
@concurrent nonisolated func postJSONRaw(_ url: String, _ body: String, headers: [String: String] = [:]) async throws -> (Int, Data) {
    #if DEBUG
    try PerfFake.offline()
    #endif
    guard let u = URL(string: url), u.scheme == "https" else { throw Fail("HTTPS only") }
    var r = URLRequest(url: u)
    r.httpMethod = "POST"
    r.setValue("application/json", forHTTPHeaderField: "Accept")
    r.setValue("application/json", forHTTPHeaderField: "Content-Type")
    headers.forEach { r.setValue($1, forHTTPHeaderField: $0) }
    r.httpBody = Data(body.utf8)
    // As `Http.once` does: a request that names a host other than the one it dials is checked against that name.
    let (bytes, response) = try await rawSession.bytes(for: r, delegate: Http.naming(headers, u))
    // Stop at 1 MiB while reading, as Http does, rather than reading everything and cutting it afterwards.
    var data = Data()
    for try await b in bytes {
        data.append(b)
        if data.count > 1 << 20 { throw Fail("Response too large") }
    }
    return ((response as? HTTPURLResponse)?.statusCode ?? 0, data)
}

/// Mullvad over WireGuard. Account blob: account number, WireGuard private key, assigned tunnel address and device id.
///
/// Sign-in follows mullvad-api (github.com/mullvad/mullvadvpn-app): `POST auth/v1/token {account_number}` gives an
/// `access_token`; `POST accounts/v1/devices {pubkey, hijack_dns}` with `Authorization: Bearer` returns 201 with the
/// device `id` and `ipv4_address`. One device (one of the account's 5) serves every relay.
/// Server list: `GET /public/relays/wireguard/v2`, or `GET /app/v1/relays` for Shadowsocks ingress.
/// Port 51820 and DNS 10.64.0.1 as in Mullvad's own mullvad-wg.sh.
/// Sign-out frees the slot: `DELETE accounts/v1/devices/{id}` (204) with a fresh token. A device reply lost in transit
/// would orphan a slot, so any failure on the POST but a refusal is reconciled by listing `GET accounts/v1/devices` and adopting
/// the entry with our public key.
/// Unverified: the HTTP status codes that go with INVALID_ACCOUNT / MAX_DEVICES_REACHED are matched on the body only
/// (INVALID_ACCOUNT arrives as 400, observed); no real account was available, so token and device calls were not run.
nonisolated struct Mullvad: Provider {
    /// Whether the options Mullvad's country list depends on differ.
    static func countriesChanged(_ before: Setup, _ after: Setup) -> Bool {
        ["owned", "disguise"].contains { (before.opt("mullvad", $0) ?? "off") != (after.opt("mullvad", $0) ?? "off") }
    }

    let deviceURL: String? = "https://mullvad.net/account/devices"
    struct Account: Codable, Hashable {
        var account: String
        var privateKey: String
        var ipv4Address: String
        var deviceId: String
        var deviceName: String? = nil
    }

    private struct TokenReply: Decodable {
        let accessToken: String
        var expiry: String?
        enum CodingKeys: String, CodingKey { case accessToken = "access_token", expiry }
    }

    struct DeviceReply: Decodable {
        let id: String
        var pubkey: String?
        var name: String?
        let ipv4Address: String
        enum CodingKeys: String, CodingKey { case id, pubkey, name, ipv4Address = "ipv4_address" }
    }

    /// A registration reply read for its id alone: the address beside it may be one this Mac can't use.
    private struct IdReply: Decodable { var id: String = "" }

    struct Loc: Decodable, Hashable {
        let country: String
        let city: String
    }

    struct Relay: Decodable, Hashable {
        let hostname: String
        let location: String
        var active = true
        let ip: String
        let publicKey: String
        var inCountry = true
        var weight = 0
        var owned = false
        var ssExtra: [String] = []
        enum CodingKeys: String, CodingKey {
            case hostname, location, active, ip = "ipv4_addr_in", publicKey = "public_key"
            case inCountry = "include_in_country", weight, owned, ssExtra = "shadowsocks_extra_addr_in"
        }
    }

    struct Wireguard: Decodable {
        var relays: [Relay] = []
        var ssRanges: [[Int]] = []
    }

    struct RelayList: Decodable {
        var locations: [String: Loc] = [:]
        var wireguard = Wireguard()
        /// Active relays whose location is known, at a public address.
        var listed: [Relay] { wireguard.relays.filter { $0.active && locations[$0.location] != nil && Catalog.Entry.publicIPv4($0.ip) } }
        /// Those with a WireGuard key: the ones picked.
        var usable: [Relay] { listed.filter { validWgKey($0.publicKey) } }
    }

    struct SsIngress: Hashable, Sendable {
        let ip: String
        let port: Int
    }

    /// The one Shadowsocks address rule, shared with the saved hop and the extension's check (`ConfigVet.ssServer`).
    static func ssAddress(_ ip: String) -> Bool { ConfigVet.ssServer(ip) }

    static func dedicatedIngress(_ relay: Relay) -> [String] {
        var seen = Set<String>()
        return relay.ssExtra.filter { $0 != relay.ip && ssAddress($0) && seen.insert($0).inserted }
    }

    /// Valid inclusive ranges in ascending order, with overlaps and adjacency merged.
    private static func ssPortRanges(_ list: RelayList) -> [ClosedRange<Int>] {
        let valid = list.wireguard.ssRanges.compactMap { pair -> ClosedRange<Int>? in
            guard pair.count == 2, pair[0] >= 1, pair[0] <= pair[1], pair[1] <= 65535 else { return nil }
            return pair[0]...pair[1]
        }.sorted { $0.lowerBound < $1.lowerBound }
        var merged: [ClosedRange<Int>] = []
        for range in valid {
            if let last = merged.last, range.lowerBound <= last.upperBound + 1 {
                merged[merged.count - 1] = last.lowerBound...max(last.upperBound, range.upperBound)
            } else {
                merged.append(range)
            }
        }
        return merged
    }

    /// Android's relay port selection uses the unsigned IEEE CRC32 of the hostname's UTF-8 bytes.
    private static func ssHostnameCRC(_ hostname: String) -> UInt32 {
        var crc = UInt32.max
        for byte in hostname.utf8 {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                crc = (crc >> 1) ^ (crc & 1 == 0 ? 0 : 0xEDB8_8320)
            }
        }
        return ~crc
    }

    static func ssIngress(_ relay: Relay, _ list: RelayList) -> [SsIngress] {
        ssIngress(relay, ranges: ssPortRanges(list))
    }

    private static func ssIngress(_ relay: Relay, ranges: [ClosedRange<Int>]) -> [SsIngress] {
        let dedicated = dedicatedIngress(relay)
        // A primary address requires an advertised port. Dedicated addresses also accept UDP 443 without one.
        guard !ranges.isEmpty else { return dedicated.map { SsIngress(ip: $0, port: 443) } }
        let addresses = dedicated.isEmpty && ssAddress(relay.ip) ? [relay.ip] : dedicated
        let count = ranges.reduce(0) { $0 + $1.count }
        var index = Int(ssHostnameCRC(relay.hostname) % UInt32(count))
        for range in ranges {
            if index < range.count { return addresses.map { SsIngress(ip: $0, port: range.lowerBound + index) } }
            index -= range.count
        }
        return []
    }

    /// Resolve a candidate row for the already installed relay. If the catalogue no longer identifies
    /// that exact relay unambiguously, there is no same-relay retry.
    static func ssRetryCandidates(for server: Server, in list: RelayList) -> [SsIngress] {
        let matches = list.wireguard.relays.filter {
            $0.hostname == server.host && $0.ip == server.ip && $0.publicKey == server.publicKey
        }
        guard matches.count == 1, let relay = matches.first else { return [] }
        return ssRetryCandidates(relay, list)
    }

    /// Possible alternate ingresses for the exact selected catalogue relay, starting with today's primary.
    static func ssRetryCandidates(_ relay: Relay, _ list: RelayList) -> [SsIngress] {
        guard list.usable.contains(relay) else { return [] }
        let limit = 8
        let ranges = ssPortRanges(list)
        let ingress = ssIngress(relay, ranges: ranges)
        guard let first = ingress.first else { return [] }
        var ports = [first.port]
        if ranges.isEmpty {
            ports += tunnelPorts.filter { $0 != first.port }
        } else {
            // Advertised ports above the primary first, then wrap to the start.
            collect: for window in [(first.port + 1)..<65536, 1..<first.port] {
                for range in ranges {
                    let start = max(range.lowerBound, window.lowerBound)
                    let end = min(range.upperBound + 1, window.upperBound)
                    guard start < end else { continue }
                    ports.append(contentsOf: (start..<end).prefix(limit - ports.count))
                    if ports.count == limit { break collect }
                }
            }
        }

        // Address and port choices are unique. Each pass over addresses shifts the port by one.
        let count = min(limit, min(limit, ingress.count) * ports.count)
        return (0..<count).map { attempt in
            let address = attempt % ingress.count
            let round = attempt / ingress.count
            return SsIngress(ip: ingress[address].ip, port: ports[(address + round) % ports.count])
        }
    }

    /// A malformed optional array member leaves the other members decodable.
    fileprivate struct CatalogueMember<Value: Decodable>: Decodable {
        let value: Value?
        init(from decoder: Decoder) { value = try? Value(from: decoder) }
    }

    private static let api = "https://api.mullvad.net"
    /// The name the API's certificate is issued for, and the name a request is addressed to at the fallback address.
    private static let apiName = "api.mullvad.net"
    /// Mullvad's production API address for when that name doesn't answer (`mullvad-api-constants`, as Android 485d131).
    /// Its edge serves `api.mullvad.net`'s certificate to it, checked against the name, and answers 421 to a request
    /// that names anything else.
    private static let apiAddress = "45.83.223.196"
    private static let dns = "10.64.0.1"
    private static let port = 51820
    private static let tunnelPorts = [port, 53, 123, 4500]

    let id = "mullvad"
    let disguiseMode: DisguiseMode? = .shadowsocks
    let name = "Mullvad"
    let fields = [Field(key: "account", label: "Account number", hint: "16 digits")]
    let help = "Your 16-digit account number: shown when you created the account, and at mullvad.net/account after logging in. Each account has 5 device slots; unbraid uses one."

    @concurrent func signIn(_ input: [String: String]) async throws -> String {
        let n = (input["account"] ?? "").filter { !$0.isWhitespace && $0 != "-" }
        guard n.wholeMatch(of: /[0-9]{16}/) != nil else { throw Fail("A Mullvad account number has 16 digits") }
        let token = try await accessToken(n, fresh: true).token
        let keys = WgKeys.generate()
        func register() async throws -> (Int, Data) {
            try await Self.retried("/accounts/v1/devices", bearer(token)) { url, h in
                try await post(url, #"{"pubkey":"\#(keys.publicKey)","hijack_dns":false}"#, h)
            }
        }
        var reply: (Int, Data)?
        let blob: String
        do {
            var r = try await register()
            if r.0 != 201, Self.deviceLimit(r.1), await retryPendingRelease(n, token, keeping: nil) {
                r = try await register()
            }
            reply = r
            blob = try Self.device(r, n, keys.privateKey)
        } catch let e as AuthError {
            throw e
        } catch {
            // Lost in transit, too large, or not as expected: Mullvad may have registered the device all the same.
            guard let adopted = await adopted(token, n, keys) else {
                // A reply that arrived with a 201 says Mullvad made this device, even when its body can't be read and the
                // device list can't hand it back: the slot may be taken, so say so and point at the device page. A body
                // that named the device still lets this Mac give the slot back rather than strand it (09cdf0d).
                guard let r = reply, r.0 == 201 else { throw error }
                if let id = Self.made(r), await release(id, token) { throw error }
                throw AuthError("Mullvad took this device but its reply couldn't be used. Check its devices on mullvad.net, then try again",
                                url: deviceURL)
            }
            blob = adopted
        }
        if let current = try? Self.account(blob) {
            _ = await retryPendingRelease(current.account, token, keeping: current.deviceId)
        }
        return blob
    }

    private final class PendingRelease: @unchecked Sendable {
        let lock = NSLock()
        var generation = 0
        var device: (account: String, id: String)?
        var tasks: [UUID: Task<Bool, Never>] = [:]
    }
    private let pendingRelease = PendingRelease()

    var releaseGeneration: Int { pendingRelease.lock.withLock { pendingRelease.generation } }

    func discardPendingRelease() {
        let tasks = pendingRelease.lock.withLock {
            pendingRelease.generation += 1
            pendingRelease.device = nil
            let tasks = pendingRelease.tasks
            pendingRelease.tasks.removeAll()
            return tasks
        }
        for task in tasks.values { task.cancel() }
    }

    @concurrent func signOut(_ account: String) async -> Bool {
        await signOut(account, rememberingAt: releaseGeneration)
    }

    @concurrent func signOut(_ account: String, rememberingAt generation: Int?) async -> Bool {
        guard let a = try? Self.account(account) else { return false }
        defer { Self.tokens.forget(a.account) }
        let released: Bool
        do {
            let reply = try await Self.retried("/auth/v1/token", [:]) { url, h in
                try await post(url, #"{"account_number":"\#(a.account)"}"#, h)
            }
            // An account Mullvad no longer knows has no device slot left to free.
            if Self.accountGone(reply) { return true }
            released = await release(a.deviceId, try Self.token(reply))
        } catch { released = Self.released(despite: error) }
        if !released, let generation {
            pendingRelease.lock.withLock {
                if generation == pendingRelease.generation { pendingRelease.device = (a.account, a.deviceId) }
            }
        }
        return released
    }

    /// With no current device, registration is at the limit and only the recorded device can be released.
    private func retryPendingRelease(_ account: String, _ token: String, keeping currentDevice: String?) async -> Bool {
        let (old, generation) = pendingRelease.lock.withLock { (pendingRelease.device, pendingRelease.generation) }
        guard let old, old.account == account, !old.id.isEmpty else { return false }
        // Called under the lock: a later sign-out or discard owns any replacement record.
        func stillPending() -> Bool {
            generation == pendingRelease.generation && pendingRelease.device?.account == old.account && pendingRelease.device?.id == old.id
        }
        if let currentDevice {
            guard !currentDevice.isEmpty else { return false }
            if currentDevice == old.id {
                pendingRelease.lock.withLock { if stillPending() { pendingRelease.device = nil } }
                return false
            }
            guard let data = try? await Self.retried("/accounts/v1/devices", bearer(token), { try await get($0, $1, true) }),
                  let devices = try? JSON.decode([DeviceReply].self, data, "Mullvad"),
                  devices.contains(where: { $0.id == currentDevice }) else { return false }
            if !devices.contains(where: { $0.id == old.id }) {
                pendingRelease.lock.withLock { if stillPending() { pendingRelease.device = nil } }
                return false
            }
        }
        let id = UUID()
        let cleanup = pendingRelease.lock.withLock { () -> Task<Bool, Never>? in
            guard stillPending(), pendingRelease.tasks.isEmpty, !Task.isCancelled else { return nil }
            let task = Task { await release(old.id, token) }
            pendingRelease.tasks[id] = task
            return task
        }
        guard let cleanup else { return false }
        let released = await withTaskCancellationHandler {
            await cleanup.value
        } onCancel: {
            cleanup.cancel()
        }
        return pendingRelease.lock.withLock {
            pendingRelease.tasks[id] = nil
            guard released, stillPending() else { return false }
            pendingRelease.device = nil
            return !Task.isCancelled
        }
    }

    /// The token call's own answer to an account number Mullvad doesn't have (deleted, or expired and purged).
    static func accountGone(_ reply: (Int, Data)) -> Bool {
        reply.0 == 400 && String(decoding: reply.1, as: UTF8.self).contains("INVALID_ACCOUNT")
    }

    /// No such device (404): it was already removed, on mullvad.net or by another sign-out, so the slot is free.
    static func released(despite error: Error) -> Bool { (error as? Http.Status)?.code == 404 }

    private func bearer(_ token: String) -> [String: String] { ["Authorization": "Bearer \(token)"] }

    /// Where one API request goes: the name, or the fallback address with the name still in `Host`, so the certificate
    /// is checked against it and Mullvad's edge routes it as it does for the name.
    static func place(_ path: String, byAddress: Bool, _ headers: [String: String]) -> (url: String, headers: [String: String]) {
        guard byAddress else { return ("\(api)\(path)", headers) }
        return ("https://\(apiAddress)\(path)", headers.merging(["Host": apiName]) { current, _ in current })
    }

    /// A request that never reached Mullvad at all: the name didn't resolve, nothing answered, or TLS refused. Never an
    /// HTTP status or timeout. Only callers that can safely replay a request opt into retrying a timeout.
    static func unreached(_ error: Error) -> Bool {
        guard let e = error as? URLError else { return false }
        switch e.code {
        case .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost, .secureConnectionFailed, .serverCertificateUntrusted,
             .serverCertificateHasBadDate, .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot: return true
        default: return false
        }
    }

    private static func systemUsesProxy(_ url: URL) -> Bool {
        guard let system = CFNetworkCopySystemProxySettings()?.takeRetainedValue() else { return true }
        let sessionSettings = [Http.session, rawSession].compactMap { $0.configuration.connectionProxyDictionary }
        return ([system] + sessionSettings.map { $0 as CFDictionary }).contains { settings in
            // PAC and auto-discovery can pick a proxy. Only an explicit direct result permits an address fallback.
            if ((settings as NSDictionary)[kCFNetworkProxiesProxyAutoDiscoveryEnable] as? NSNumber)?.boolValue == true { return true }
            let proxies = CFNetworkCopyProxiesForURL(url as CFURL, settings).takeRetainedValue() as? [[String: Any]]
            guard let proxies, !proxies.isEmpty else { return true }
            return proxies.contains { ($0[kCFProxyTypeKey as String] as? String) != kCFProxyTypeNone as String }
        }
    }

    /// Uses the fallback address only if the hostname can be reached directly under the current proxy settings.
    /// The transport that last worked is tried first while it is fresh, so a blocked network pays the failing attempt
    /// once rather than on every request (L04-4).
    static func retried<T>(_ path: String, _ headers: [String: String],
                           retryTimeout: Bool = false, usesProxy: (URL) -> Bool = systemUsesProxy,
                           _ call: (String, [String: String]) async throws -> T) async throws -> T {
        let named = place(path, byAddress: false, headers)
        guard let url = URL(string: named.url), !usesProxy(url) else {
            return try await call(named.url, named.headers)
        }
        let addressFirst = transport.fresh()
        let first = addressFirst ? place(path, byAddress: true, headers) : named
        do { return try await call(first.url, first.headers) } catch {
            let code = (error as? URLError)?.code
            if addressFirst, let code, code != .cancelled { transport.forget() }
            guard unreached(error) || (retryTimeout && code == .timedOut) else { throw error }
            guard addressFirst || !usesProxy(url) else { throw error }
            let second = addressFirst ? named : place(path, byAddress: true, headers)
            let value = try await call(second.url, second.headers)
            // The address answered where the name didn't: lead with it while it stays fresh. Never extended by a request
            // that began at the address, so a network that recovers gets its name back within five minutes.
            if !addressFirst { transport.keep() }
            return value
        }
    }

    /// Which transport last worked here, so a network that blocks the name pays it once (Android `e863406`). Memory
    /// only, five minutes (Android's `apiHintAge`): by then a network that recovered gets its name back.
    final class TransportMemory: @unchecked Sendable {
        private let lock = NSLock()
        private var at: Date?
        static let life: TimeInterval = 300
        /// Whether the fallback answered recently enough to be tried first.
        func fresh(now: Date = Date()) -> Bool {
            lock.lock(); defer { lock.unlock() }
            return at.map { now.timeIntervalSince($0) < Self.life } ?? false
        }
        func keep(now: Date = Date()) { lock.lock(); at = now; lock.unlock() }
        func forget() { lock.lock(); at = nil; lock.unlock() }
    }
    static let transport = TransportMemory()

    /// Not private: tests replace the network calls.
    var post: @Sendable (_ url: String, _ body: String, _ headers: [String: String]) async throws -> (Int, Data) = { try await postJSONRaw($0, $1, headers: $2) }
    var get: @Sendable (_ url: String, _ headers: [String: String], _ credentials: Bool) async throws -> Data = { try await Http.get($0, headers: $1, credentials: $2) }
    /// The DELETE that gives a device slot back. Not private, for the same reason.
    var remove: @Sendable (_ url: String, _ headers: [String: String]) async throws -> Data = { try await Http.delete($0, headers: $1, credentials: true) }

    /// Access tokens last a while: one is kept per account until shortly before it expires, so a visit to the provider
    /// page doesn't ask for a new one on every line. `fresh` asks for a new one regardless (sign-in, revocation check).
    private func accessToken(_ account: String, fresh: Bool = false) async throws -> (token: String, cached: Bool) {
        if !fresh, let t = Self.tokens.token(account) { return (t, true) }
        let reply = try await Self.retried("/auth/v1/token", [:]) { url, h in
            try await post(url, #"{"account_number":"\#(account)"}"#, h)
        }
        let (token, expires) = try Self.session(reply)
        if let expires { Self.tokens.keep(token, until: expires, account) }
        return (token, false)
    }

    /// Runs `call` with a token; a kept token Mullvad refuses is dropped and replaced once.
    private func authed<T>(_ account: String, _ call: (String) async throws -> T) async throws -> T {
        let (token, cached) = try await accessToken(account)
        do { return try await call(token) } catch is AuthError where cached {
            Self.tokens.forget(account)
            return try await call(try await accessToken(account, fresh: true).token)
        }
    }

    final class TokenCache: @unchecked Sendable {
        private let lock = NSLock()
        private var kept: [String: (token: String, until: Date)] = [:]
        func token(_ account: String, now: Date = Date()) -> String? {
            lock.lock(); defer { lock.unlock() }
            guard let k = kept[account], k.until > now else { return nil }
            return k.token
        }
        func keep(_ token: String, until: Date, _ account: String, now: Date = Date()) {
            // A minute short of the real end, so a token isn't used as it runs out.
            let end = until.addingTimeInterval(-60)
            lock.lock(); defer { lock.unlock() }
            if end > now { kept[account] = (token, end) } else { kept[account] = nil }
        }
        func forget(_ account: String) { lock.lock(); kept[account] = nil; lock.unlock() }
    }
    static let tokens = TokenCache()

    /// The device Mullvad registered for `keys` although its reply never arrived, if the account lists one.
    private func adopted(_ token: String, _ account: String, _ keys: WgKeys.Keys) async -> String? {
        guard let list = try? await Self.retried("/accounts/v1/devices", bearer(token)) { try await get($0, $1, true) },
              let d = try? Self.ours(list, keys) else { return nil }
        if let blob = try? Self.blob(account, keys.privateKey, d) { return blob }
        // Registered, but with an address that can't be used: give the slot back rather than strand it.
        _ = try? await Self.retried("/accounts/v1/devices/\(Http.enc(d.id))", bearer(token)) { try await Http.delete($0, headers: $1, credentials: true) }
        return nil
    }

    /// The device a registration reply named: a 201 whose reply can't be used still says what it made.
    static func made(_ reply: (Int, Data)) -> String? {
        guard reply.0 == 201, let id = try? JSON.decode(IdReply.self, reply.1, "Mullvad").id, !id.isEmpty else { return nil }
        return id
    }

    /// Gives back the slot a device this sign-in made takes: true once Mullvad freed it or it was gone already (a 404,
    /// the rule sign-out's release uses too). Never a device `adopted` matched by public key: that one is in use.
    private func release(_ id: String, _ token: String) async -> Bool {
        do {
            _ = try await Self.retried("/accounts/v1/devices/\(Http.enc(id))", bearer(token)) { url, headers in
                try Task.checkCancellation()
                return try await remove(url, headers)
            }
            return true
        } catch { return Self.released(despite: error) }
    }

    private static func ours(_ list: Data, _ keys: WgKeys.Keys) throws -> DeviceReply? {
        try JSON.decode([DeviceReply].self, list, "Mullvad").first { $0.pubkey == keys.publicKey }
    }

    static func adopt(_ list: Data, _ account: String, _ keys: WgKeys.Keys) throws -> String? {
        try ours(list, keys).map { try blob(account, keys.privateKey, $0) }
    }

    static func token(_ reply: (Int, Data)) throws -> String { try session(reply).token }

    /// The access token and, when the reply says, when it expires.
    static func session(_ reply: (Int, Data)) throws -> (token: String, expires: Date?) {
        let (code, body) = reply
        if code == 400 && String(decoding: body, as: UTF8.self).contains("INVALID_ACCOUNT") || code == 401 {
            throw AuthError("Mullvad doesn't recognise that account number")
        }
        // Only a 429 is passed on as a status: a 404 here is the token endpoint's, not "this device is gone" (`revoked`).
        if code == 429 { throw Http.Status(code: code) }
        guard (200..<300).contains(code) else { throw Fail("Mullvad answered with an error (HTTP \(code)). Try again later.") }
        let r = try JSON.decode(TokenReply.self, body, "Mullvad")
        return (r.accessToken, r.expiry.flatMap(parseDate))
    }

    private static func parseDate(_ value: String) -> Date? {
        let parser = ISO8601DateFormatter()
        if let d = parser.date(from: value) { return d }
        parser.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return parser.date(from: value)
    }

    private static func deviceLimit(_ body: Data) -> Bool {
        String(decoding: body, as: UTF8.self).contains("MAX_DEVICES_REACHED")
    }

    static func device(_ reply: (Int, Data), _ account: String, _ privateKey: String) throws -> String {
        let (code, body) = reply
        if deviceLimit(body) {
            throw AuthError(Limits.full("Mullvad", 5, "device"), url: "https://mullvad.net/account/devices")
        }
        if code == 401 || code == 403 { throw AuthError("Mullvad refused the device registration") }
        guard code == 201 else { throw Http.Status(code: code) }
        return try blob(account, privateKey, try JSON.decode(DeviceReply.self, body, "Mullvad"))
    }

    private static func blob(_ account: String, _ privateKey: String, _ d: DeviceReply) throws -> String {
        // It becomes the tunnel's own address: four plain numbers, or the reply isn't one to trust.
        guard Catalog.Entry.octets(String(d.ipv4Address.prefix { $0 != "/" })) != nil else { throw Fail("Unexpected reply from Mullvad") }
        return JSON.encode(Account(account: account, privateKey: privateKey, ipv4Address: d.ipv4Address, deviceId: d.id, deviceName: d.name))
    }

    static func account(_ blob: String) throws -> Account { try JSON.decode(Account.self, Data(blob.utf8), "Mullvad") }


    @concurrent func device(_ account: String) async throws -> String? {
        let a = try Self.account(account)
        let list = try? await devices(a)
        let name = list?.first(where: { $0.id == a.deviceId })?.name ?? a.deviceName ?? ""
        let display = name.split(separator: " ").map { $0.capitalized }.joined(separator: " ")
        return "Its own device\(display.isEmpty ? "" : ", \(display)"), removed when you sign out"
    }

    @concurrent func deviceCount(_ account: String) async throws -> Int? { try await devices(Self.account(account)).count }

    private func devices(_ account: Account) async throws -> [DeviceReply] {
        try await authed(account.account) { token in
            try JSON.decode([DeviceReply].self, try await Self.retried("/accounts/v1/devices", bearer(token)) { try await get($0, $1, true) }, "Mullvad")
        }
    }

    @concurrent func revoked(_ account: String) async throws -> Bool {
        do {
            let a = try Self.account(account)
            // A new token each time: a kept one that had gone bad must not hide a removed device.
            let reply = try await Self.retried("/auth/v1/token", [:]) { url, h in
                try await post(url, #"{"account_number":"\#(a.account)"}"#, h)
            }
            // The account Mullvad no longer has took its device with it. Neither says anything about the device: a 401
            // among them is the request not being authorised (a proxy, a captive portal, a body stripped on the way),
            // not this Mac being removed, so it answers false and the session goes on (Android a2bd373/7f9d6ec).
            if Self.accountGone(reply) { return true }
            guard let t = try? Self.session(reply) else { return false }
            // Kept for the provider page, as `accessToken(fresh: true)` did: one token request per check.
            if let expires = t.expires { Self.tokens.keep(t.token, until: expires, a.account) }
            // Without `credentials` a 401 here stays a plain status (a filter or hiccup, the device is still there);
            // only a 404 for the device means it is gone.
            _ = try await Self.retried("/accounts/v1/devices/\(Http.enc(a.deviceId))", bearer(t.token)) { try await get($0, $1, false) }
            return false
        } catch is CancellationError { throw CancellationError() }
        catch { return Self.revoked(despite: error) }
    }

    /// Gone only when Mullvad says so: a 404 for the device. A 401 to one of these requests, from either call, is a
    /// request that wasn't authorised, not a device that was removed.
    static func revoked(despite error: Error) -> Bool { (error as? Http.Status)?.code == 404 }

    static func expiry(_ data: Data, now: Date = Date()) throws -> String? {
        struct Reply: Decodable { var expiry: String? }
        guard let value = try JSON.decode(Reply.self, data, "Mullvad").expiry else { return nil }
        let parser = ISO8601DateFormatter()
        let date = parser.date(from: value) ?? {
            parser.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            return parser.date(from: value)
        }()
        guard let date else { return nil }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "d MMM yyyy"
        return "\(date > now ? "Paid until" : "Ended on") \(formatter.string(from: date))"
    }

    @concurrent func plan(_ account: String) async throws -> String? {
        let a = try Self.account(account)
        return try Self.expiry(try await authed(a.account) { token in
            try await Self.retried("/accounts/v1/accounts/me", bearer(token)) { try await get($0, $1, true) }
        })
    }

    @concurrent func countries(_ account: String) async throws -> [Country] { Self.countries(try await fetch()) }

    /// A pinned server is looked up in the fresh list so a changed IP or key is picked up; if the list is unreachable the pinned values are used.
    @concurrent func connect(_ loc: Location, _ account: String) async throws -> Link {
        let list: RelayList? = try await relays(.wireguard, for: loc.pinned, needed: loc.pinned == nil)
        return try Self.link(list, loc, try Self.account(account))
    }

    @concurrent func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] {
        let l = try await fetch()
        return l.match(loc).sorted { $0.weight != $1.weight ? $0.weight > $1.weight : $0.hostname < $1.hostname }.prefix(limit).map { Self.server($0, l) }
    }

    /// Whether the page's Disguise is on in Shadowsocks mode: then only relays with a usable ingress are offered or picked.
    private static func shadowsocks(_ opts: [String: String]) -> Bool { Setup.disguiseMode("mullvad", opts: opts) == .shadowsocks }

    @concurrent func freshCountries(_ account: String, opts: [String: String]) async throws -> (countries: [Country], live: Bool, published: Int64?, failed: Bool) {
        let path = CataloguePath(opts)
        return (Self.countries(try await fetch(path), ownedOnly: opts["owned"] == "on", disguise: Self.shadowsocks(opts)), true, nil, false)
    }

    @concurrent func connect(_ loc: Location, _ account: String, opts: [String: String]) async throws -> Link {
        let path = CataloguePath(opts)
        let disguise = Self.shadowsocks(opts)
        // A pinned server's ingress comes only from a list read now: when it can't be read this is an outage (the picker's
        // saved tunnel stands in if it carries a valid hop), never a plain tunnel from the saved values.
        let list = try await relays(path, for: loc.pinned, needed: loc.pinned == nil || disguise)
        return try Self.link(list, loc, try Self.account(account), ownedOnly: opts["owned"] == "on", disguise: disguise)
    }

    @concurrent func servers(_ loc: Location, _ account: String, limit: Int, opts: [String: String]) async throws -> [Server] {
        let path = CataloguePath(opts)
        let l = try await fetch(path)
        return l.match(loc, ownedOnly: opts["owned"] == "on", disguise: Self.shadowsocks(opts)).sorted { $0.weight != $1.weight ? $0.weight > $1.weight : $0.hostname < $1.hostname }.prefix(limit).map { Self.server($0, l) }
    }

    private enum CataloguePath: String {
        case wireguard = "/public/relays/wireguard/v2"
        case app = "/app/v1/relays"

        init(_ opts: [String: String]) {
            switch opts["disguise"] {
            case "on", "shadowsocks": self = .app
            default: self = .wireguard
            }
        }
    }

    /// Fixture override for a decoded catalogue.
    var catalogue: (@Sendable () async throws -> RelayList)?
    var catalogueUsesProxy: @Sendable (URL) -> Bool = systemUsesProxy

    private func catalogue(_ path: CataloguePath) async throws -> RelayList {
        if let catalogue { return try await catalogue() }
        let body = try await Self.retried(path.rawValue, [:], retryTimeout: true, usesProxy: catalogueUsesProxy) {
            try await get($0, $1, false)
        }
        return try Self.parse(body)
    }

    /// The list for a connect; nil when it can't be read and `pin`'s saved values may stand in. A relay last seen
    /// offline stays offline through an outage: neither those values nor a cached tunnel would work.
    private func relays(_ path: CataloguePath, for pin: Server?, needed: Bool) async throws -> RelayList? {
        do { return try await fetch(path) } catch {
            if let pin, Self.owned.isInactive(pin.host) { throw Self.offline(pin) }
            guard !needed else { throw error }
            return nil
        }
    }

    private static func offline(_ p: Server) -> Unsupported { Unsupported("\(p.name) is offline. Trying again soon") }

    private func fetch(_ path: CataloguePath = .wireguard) async throws -> RelayList {
        let list = try await catalogue(path)
        Self.owned.set(Set(list.usable.filter(\.owned).map { Self.ownedKey($0.hostname, $0.ip, $0.publicKey) }),
                       inactive: Set(list.wireguard.relays.filter { !$0.active }.map(\.hostname)))
        return list
    }

    /// The relays Mullvad owns (host name, address, key) as the last list read said, wherever it was read; nil until one is.
    static let owned = OwnedRelays()
    private static func ownedKey(_ host: String, _ ip: String, _ key: String) -> String { "\(host)|\(ip)|\(key)" }

    /// With "owned servers only" on, a kept tunnel suits only a server the last list confirmed Mullvad owns; before any
    /// list was read this launch it is kept as before (turning the option on re-picks anyway), so an unreachable API at
    /// launch never drops a tunnel the previous pick chose for its owned server.
    func suits(_ server: Server, opts: [String: String]) -> Bool {
        opts["owned"] != "on" || Self.owned.contains(Self.ownedKey(server.host, server.ip, server.publicKey)) ?? true
    }

    final class OwnedRelays: @unchecked Sendable {
        private let lock = NSLock()
        private var keys: Set<String>?
        private var inactive: Set<String> = []
        func set(_ new: Set<String>, inactive off: Set<String> = []) { lock.lock(); keys = new; inactive = off; lock.unlock() }
        func isInactive(_ host: String) -> Bool { lock.lock(); defer { lock.unlock() }; return inactive.contains(host) }
        /// Whether the last list read says Mullvad owns `key`'s relay; nil before any list was read.
        func contains(_ key: String) -> Bool? { lock.lock(); defer { lock.unlock() }; return keys.map { $0.contains(key) } }
        func reset() { lock.lock(); keys = nil; inactive = []; lock.unlock() }
    }

    static func parse(_ body: Data) throws -> RelayList { try JSON.decode(RelayList.self, body, "Mullvad") }

    static func countries(_ l: RelayList, ownedOnly: Bool = false, disguise: Bool = false) -> [Country] {
        let groups = Dictionary(grouping: l.usable.filter { (!ownedOnly || $0.owned) && (!disguise || !ssIngress($0, l).isEmpty) }) { String($0.location.prefix { $0 != "-" }) }
            .sorted { (l.locations[$0.value[0].location]!.country, $0.key) < (l.locations[$1.value[0].location]!.country, $1.key) }
        return groups.map { cc, rs in
            var seen = Set<String>()
            let cities = rs.map(\.location).filter { seen.insert($0).inserted }.map { ($0, l.locations[$0]!.city) }.sorted { ($0.1, $0.0) < ($1.1, $1.0) }
            return Country(id: stableId(cc), name: l.locations[rs[0].location]!.country, code: cc.uppercased(), serverCount: rs.count,
                           cities: cities.map { City(id: stableId($0), name: $1, key: $0) })
        }
    }

    static func link(_ l: RelayList?, _ loc: Location, _ a: Account, ownedOnly: Bool = false, disguise: Bool = false) throws -> Link {
        var rng = SystemRandomNumberGenerator()
        return try link(l, loc, a, using: &rng, ownedOnly: ownedOnly, disguise: disguise)
    }

    /// With `disguise` (Shadowsocks mode) the link carries the relay's first ingress as its hop, and only a relay that has
    /// one is picked. A readable list that shows a pinned relay without one is a refusal (`Unsupported`), not an outage.
    static func link<G: RandomNumberGenerator>(_ l: RelayList?, _ loc: Location, _ a: Account, using rng: inout G, ownedOnly: Bool = false, disguise: Bool = false) throws -> Link {
        let sv: Server
        var relay: Relay?
        if let p = loc.pinned {
            if let l {
                (sv, relay) = try current(l, p, disguise: disguise)
            } else if disguise {
                throw Fail("\(p.name) can't be reached right now")
            } else {
                sv = p
            }
        } else {
            guard let l, case let rs = l.match(loc, ownedOnly: ownedOnly), !rs.isEmpty else { throw Fail("No active Mullvad server for \(loc.label)") }
            let eligible = disguise ? l.match(loc, ownedOnly: ownedOnly, disguise: true) : rs
            if eligible.isEmpty { throw Unsupported("No Mullvad server for \(loc.label) can be reached through Shadowsocks right now") }
            // Dedicated ingress first, then the usual weighted pick among what is left.
            let preferred = disguise ? eligible.filter { !dedicatedIngress($0).isEmpty }.nonEmpty ?? eligible : eligible
            let chosen = pick(preferred, &rng)
            sv = server(chosen, l)
            relay = chosen
        }
        // Whichever path: a public address, never a pin or list entry that would dial a LAN or nothing.
        guard Catalog.Entry.publicIPv4(sv.ip) else { throw Fail("\(sv.name) can't be reached right now") }
        var peer = WgPeer(name: sv.name, privateKey: a.privateKey, address: [String(a.ipv4Address.prefix { $0 != "/" }) + "/32"], publicKey: sv.publicKey,
                          endpoint: "\(sv.ip):\(port)", allowedIps: ["0.0.0.0/0"], dns: [dns])
        if disguise {
            guard let relay, let l, let first = ssIngress(relay, l).first else {
                throw Unsupported("\(sv.name) can't be reached through Shadowsocks right now. Pick another server, or turn Disguise off on the Mullvad page")
            }
            peer.ss = SsHop(server: first.ip, port: first.port, method: ssMethod, password: ssPassword)
        }
        return .wg(sv, peer, ports: tunnelPorts)
    }

    /// Mullvad's Shadowsocks hop: the cipher and password its ingress servers take, as its own apps use.
    private static let ssMethod = "aes-256-gcm"
    private static let ssPassword = "mullvad"

    /// `p` as the fresh list has it, found by host name (an address can move to another relay), with its relay. An empty list proves nothing: the pin
    /// stands (and with `disguise`, which needs the list's ingress, that is an outage).
    private static func current(_ l: RelayList, _ p: Server, disguise: Bool) throws -> (Server, Relay?) {
        // An offline relay can come back, so it isn't gone. Matched by host name.
        if !l.listed.contains(where: { $0.hostname == p.host }), l.wireguard.relays.contains(where: { $0.hostname == p.host && !$0.active }) { throw offline(p) }
        if l.listed.isEmpty {
            if disguise { throw Fail("\(p.name) can't be reached right now") }
            return (p, nil)
        }
        guard let r = l.listed.first(where: { $0.hostname == p.host }) else {
            throw Catalog.Gone(provider: "Mullvad", server: p.name)
        }
        if r.publicKey.allSatisfy(\.isWhitespace) { throw Catalog.UnusableKey(server: p.name) }
        // A nonblank malformed key can be a transient list problem.
        guard validWgKey(r.publicKey) else { throw Fail("\(p.name) can't be reached right now") }
        return (server(r, l), r)
    }

    /// Mullvad's `weight` is a selection weight (higher = preferred), not a load; the app picks weighted at random.
    private static func pick<G: RandomNumberGenerator>(_ rs: [Relay], _ rng: inout G) -> Relay {
        // Bounded, so no list (however odd its numbers) can overflow the sum.
        let weights = rs.map { Int64(min(max($0.weight, 0), maxWeight)) }
        let total = weights.reduce(0, +)
        if total <= 0 { return rs.randomElement(using: &rng)! }
        var t = Int64.random(in: 0..<total, using: &rng)
        return zip(rs, weights).first { t -= $1; return t < 0 }!.0
    }

    private static let maxWeight = 1_000_000

    private static func server(_ r: Relay, _ l: RelayList) -> Server {
        Server(name: r.hostname, host: r.hostname, ip: r.ip, publicKey: r.publicKey, load: 0, city: l.locations[r.location]?.city ?? "")
    }
}

private extension Array {
    nonisolated var nonEmpty: [Element]? { isEmpty ? nil : self }
}

extension Mullvad.RelayList {
    /// Relays for `loc`: a city if `Location.region` is set, else its country; `include_in_country = false` relays only by city.
    nonisolated func match(_ loc: Location, ownedOnly: Bool = false, disguise: Bool = false) -> [Mullvad.Relay] {
        usable.filter { r in
            if ownedOnly && !r.owned { return false }
            if disguise && Mullvad.ssIngress(r, self).isEmpty { return false }
            if let region = loc.region { return r.location == region }
            if let cc = loc.countryCode { return r.inCountry && r.location.prefix { $0 != "-" }.caseInsensitiveCompare(cc) == .orderedSame }
            if let country = loc.country { return r.inCountry && locations[r.location]?.country == country }
            return r.inCountry
        }
    }
}

extension KeyedDecodingContainer {
    /// A true/false field: `absent` when it isn't there (or is null), `wrong` when it is there but isn't a boolean, so a
    /// list that changes its shape doesn't make a relay look available.
    nonisolated func flag(_ key: Key, absent: Bool, wrong: Bool) -> Bool {
        guard contains(key), (try? decodeNil(forKey: key)) != true else { return absent }
        return (try? decode(Bool.self, forKey: key)) ?? wrong
    }
}

nonisolated extension Mullvad.Relay {
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        self.init(hostname: try c.decode(String.self, forKey: .hostname), location: try c.decode(String.self, forKey: .location), active: c.flag(.active, absent: true, wrong: false),
                  ip: try c.decode(String.self, forKey: .ip), publicKey: try c.decodeIfPresent(String.self, forKey: .publicKey) ?? "",
                  inCountry: c.flag(.inCountry, absent: true, wrong: false), weight: c(.weight, 0), owned: c(.owned, false),
                  ssExtra: c(.ssExtra, [Mullvad.CatalogueMember<String>]()).compactMap(\.value))
    }
}

nonisolated extension Mullvad.Wireguard {
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        relays = c(.relays, [])
        ssRanges = c(.ssRanges, [Mullvad.CatalogueMember<[Int]>]()).compactMap(\.value).filter { $0.count == 2 }
    }
    enum CodingKeys: String, CodingKey { case relays, ssRanges = "shadowsocks_port_ranges" }
}

nonisolated extension Mullvad.RelayList {
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        locations = c(.locations, [:]); wireguard = c(.wireguard, Mullvad.Wireguard())
    }
    enum CodingKeys: String, CodingKey { case locations, wireguard }
}
