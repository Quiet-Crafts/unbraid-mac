import CoreFoundation
import Foundation

/// Offline Proton account exchange. The caller supplies both dependencies and owns any copies it makes.
/// The transport receives one request at a time and must return the original status without following redirects.
nonisolated struct ProtonAuth: Sendable {
    enum Endpoint: String, Sendable {
        case info = "/auth/info"
        case signIn = "/auth"
        case verifyCode = "/auth/2fa"
        case refresh = "/auth/v4/refresh"
        case end = "/auth/v4"
        case plan = "/vpn/v2"
        case logicals = "/vpn/v1/logicals?WithIpV6=1"

        var method: String {
            switch self {
            case .plan, .logicals: "GET"
            case .end: "DELETE"
            default: "POST"
            }
        }
    }

    struct Request: Sendable, CustomStringConvertible, CustomReflectable {
        let endpoint: Endpoint
        let headers: [String: String]
        let fields: [String: String]

        var description: String { "ProtonAuth.Request(\(endpoint))" }
        var customMirror: Mirror { Mirror(self, children: ["endpoint": endpoint]) }
    }

    struct Response: Sendable, CustomStringConvertible, CustomReflectable {
        let status: Int
        let body: Data

        var description: String { "ProtonAuth.Response(\(status))" }
        var customMirror: Mirror { Mirror(self, children: ["status": status]) }
    }

    struct Challenge: Sendable, CustomStringConvertible, CustomReflectable {
        let version: Int
        let username: String
        let salt: String
        let modulus: String
        let serverEphemeral: String
        let srpSession: String

        var description: String { "ProtonAuth.Challenge(\(version))" }
        var customMirror: Mirror { Mirror(self, children: ["version": version]) }
    }

    struct Proof: Sendable, CustomStringConvertible, CustomReflectable {
        let clientEphemeral: String
        let clientProof: String
        let expectedServerProof: String

        var description: String { "ProtonAuth.Proof" }
        var customMirror: Mirror { Mirror(self, children: [:]) }
    }

    enum Failure: Error, Equatable, Sendable {
        case invalidCredentials, proofFailed, unverifiedServer, humanVerification
        case unsupportedSecondFactor, codeRequired, codeUnavailable
        case missingVPNScope, missingRefreshToken, sessionExpired, sessionEnded
        case wrongSource, catalogueRefused, unexpectedReply, transportFailed, rateLimited
        case httpStatus(Int)
    }

    enum CodeIssue: Equatable, Sendable {
        case invalidFormat, rejected, temporarilyUnavailable
    }

    typealias Transport = @Sendable (Request) async throws -> Response
    /// The password buffer is borrowed for this synchronous invocation only.
    typealias ProofProvider = @Sendable (Challenge, UnsafeRawBufferPointer) throws -> Proof
    /// Return the next code or throw CancellationError to abandon the exchange.
    typealias CodeProvider = (CodeIssue?) async throws -> String

    private let transport: Transport
    private let proof: ProofProvider

    init(transport: @escaping Transport, proof: @escaping ProofProvider) {
        self.transport = transport
        self.proof = proof
    }

    /// The session can only be used inside this call. In particular it cannot be copied or returned by the callback.
    /// The supplied password buffer is overwritten before authentication continues or sign-in fails.
    func withSession<Result>(username: String, password: inout [UInt8], code: CodeProvider? = nil,
                             use: (inout Session) async throws -> Result) async throws -> Result {
        var session = Session(auth: self, credential: try await authenticate(username: username, password: &password, code: code))
        if Task.isCancelled {
            try? await session.revokeAfterAbandoning()
            throw CancellationError()
        }
        let result = try await use(&session)
        try Task.checkCancellation()
        return result
    }

    private func authenticate(username: String, password: inout [UInt8], code: CodeProvider?) async throws -> Credential {
        defer { Self.wipe(&password) }
        try Task.checkCancellation()
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !user.isEmpty, !password.isEmpty else { throw Failure.invalidCredentials }

        let reply = try await send(.info, fields: ["Username": user], refuse: Self.signInRefusal)
        guard let version = Self.number(reply["Version"]),
              let salt = Self.challengeField(reply["Salt"]), let modulus = Self.challengeField(reply["Modulus"]),
              let ephemeral = Self.challengeField(reply["ServerEphemeral"]),
              let session = Self.challengeField(reply["SRPSession"]) else { throw Failure.unexpectedReply }
        let challenge = Challenge(version: version, username: reply["Username"] as? String ?? "", salt: salt,
                                  modulus: modulus, serverEphemeral: ephemeral, srpSession: session)
        let result = try makeProof(challenge, password: &password)
        let authenticated = try await send(.signIn, fields: [
            "Username": user, "ClientEphemeral": result.clientEphemeral, "ClientProof": result.clientProof,
            "SRPSession": challenge.srpSession
        ], refuse: Self.signInRefusal)
        guard let serverProof = authenticated["ServerProof"] as? String,
              Self.matchesProof(result.expectedServerProof, serverProof) else { throw Failure.unverifiedServer }

        let factor = try Self.secondFactors(authenticated)
        let credential = try Self.credential(authenticated)
        if factor & 1 != 0, let code {
            do {
                return try await completeSecondFactor(credential, code: code)
            } catch let error where error is CancellationError || (error as? Failure) == .codeUnavailable {
                // Revocation must reach the transport even if the sign-in task has been cancelled.
                _ = await Task.detached { try? await discard(credential) }.value
                throw error
            }
        }
        if factor != 0 {
            try await discard(credential)
            throw factor & 1 == 0 ? Failure.unsupportedSecondFactor : Failure.codeRequired
        }
        return try await authorize(credential, reply: authenticated)
    }

    func makeProof(_ challenge: Challenge, password: inout [UInt8]) throws -> Proof {
        defer { Self.wipe(&password) }
        do {
            try Task.checkCancellation()
            let result = try password.withUnsafeBytes { try proof(challenge, $0) }
            try Task.checkCancellation()
            guard [result.clientEphemeral, result.clientProof, result.expectedServerProof].allSatisfy({
                !$0.isEmpty && Data(base64Encoded: $0) != nil
            }) else { throw Failure.proofFailed }
            return result
        } catch {
            try Self.checkCancellation(error)
            throw Failure.proofFailed
        }
    }

    private static func wipe(_ password: inout [UInt8]) {
        _ = password.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
    }

    private static func matchesProof(_ expected: String, _ received: String) -> Bool {
        guard expected.utf8.count == received.utf8.count else { return false }
        var difference: UInt8 = 0
        for (lhs, rhs) in zip(expected.utf8, received.utf8) { difference |= lhs ^ rhs }
        return difference == 0
    }

    private static func secondFactors(_ reply: [String: Any]) throws -> Int {
        var factors = 0
        for field in ["TwoFactor", "2FA"] {
            guard let value = reply[field] else { continue }
            let enabled = if let object = value as? [String: Any] {
                number(object["Enabled"])
            } else {
                number(value)
            }
            guard let enabled, enabled >= 0 else { throw Failure.unexpectedReply }
            factors |= enabled
        }
        return factors
    }

    private func completeSecondFactor(_ pending: Credential, code: CodeProvider) async throws -> Credential {
        var issue: CodeIssue?
        while true {
            try Task.checkCancellation()
            let digits: String
            do {
                digits = try await code(issue).trimmingCharacters(in: .whitespacesAndNewlines)
            } catch {
                try Self.checkCancellation(error)
                throw Failure.codeUnavailable
            }
            try Task.checkCancellation()
            guard digits.utf8.count == 6, digits.utf8.allSatisfy({ (48...57).contains($0) }) else {
                issue = .invalidFormat
                continue
            }
            do {
                let reply = try await send(.verifyCode, credential: pending, fields: ["TwoFactorCode": digits]) {
                    switch $0 {
                    case 9001: Failure.humanVerification
                    case 8002: CodeRefusal(issue: .rejected)
                    default: CodeRefusal(issue: .temporarilyUnavailable)
                    }
                }
                let upgraded = try Self.credential(reply, fallback: pending)
                guard upgraded.uid == pending.uid else { throw Failure.unexpectedReply }
                return try await authorize(upgraded, reply: reply)
            } catch Failure.transportFailed, Failure.httpStatus(503), Failure.rateLimited {
                issue = .temporarilyUnavailable
            } catch let refusal as CodeRefusal {
                issue = refusal.issue
            }
        }
    }

    private struct CodeRefusal: Error {
        let issue: CodeIssue
    }

    struct Credential: Codable, Equatable, Sendable, CustomStringConvertible, CustomReflectable {
        let uid: String
        let access: String
        let refresh: String?

        var description: String { "ProtonAuth.Credential" }
        var customMirror: Mirror { Mirror(self, children: [:]) }

        var isStorable: Bool {
            guard let refresh else { return false }
            return [uid, access, refresh].allSatisfy {
                !$0.isEmpty && $0.utf8.allSatisfy { (33...126).contains($0) }
            }
        }

        var headers: [String: String] { ["Authorization": "Bearer " + access, "x-pm-uid": uid] }
    }

    private static func credential(_ reply: [String: Any], fallback: Credential? = nil) throws -> Credential {
        func token(_ key: String, or fallback: String?) throws -> String? {
            guard let value = reply[key] else { return fallback }
            guard let token = value as? String else { throw Failure.unexpectedReply }
            if key == "RefreshToken", token.isEmpty { return nil }
            guard !token.isEmpty, token.utf8.allSatisfy({ (33...126).contains($0) }) else {
                throw Failure.unexpectedReply
            }
            return token
        }
        guard let uid = try token("UID", or: fallback?.uid),
              let access = try token("AccessToken", or: fallback?.access) else { throw Failure.unexpectedReply }
        return Credential(uid: uid, access: access, refresh: try token("RefreshToken", or: fallback?.refresh))
    }

    private func authorize(_ credential: Credential, reply: [String: Any]) async throws -> Credential {
        let scopes = if let declared = reply["Scopes"] {
            declared as? [String] ?? []
        } else {
            (reply["Scope"] as? String ?? "").split(separator: " ").map(String.init)
        }
        guard scopes.contains("vpn") else {
            try await discard(credential)
            throw Failure.missingVPNScope
        }
        return credential
    }

    private func discard(_ credential: Credential) async throws {
        do { _ = try await send(.end, credential: credential) { _ in Failure.sessionEnded } }
        catch { try Self.checkCancellation(error) }
    }

    func renewStored(_ credential: Credential) async throws -> Credential {
        var session = Session(auth: self, credential: credential)
        try await session.renew()
        return try session.credentialForStorage()
    }

    func catalogueStored(_ credential: Credential, scope: ProtonSourceIdentity.Scope) async throws -> Catalogue {
        try await catalogue(credential: credential, scope: scope)
    }

    func revokeStored(_ credential: Credential) async throws {
        var session = Session(auth: self, credential: credential)
        try await session.end()
    }

    struct Session: ~Copyable {
        private let auth: ProtonAuth
        private var credential: Credential?

        fileprivate init(auth: ProtonAuth, credential: Credential) {
            self.auth = auth
            self.credential = credential
        }

        borrowing func save(to store: ProtonSession, for account: UUID) throws {
            try store.save(credentialForStorage(), for: account)
        }

        fileprivate borrowing func credentialForStorage() throws -> Credential {
            guard let credential else { throw Failure.sessionEnded }
            return credential
        }

        mutating func renew() async throws {
            guard let current = credential else { throw Failure.sessionEnded }
            guard let refresh = current.refresh else { throw Failure.missingRefreshToken }
            let reply = try await auth.send(.refresh, credential: current, fields: [
                "UID": current.uid, "RefreshToken": refresh, "ResponseType": "token",
                "GrantType": "refresh_token", "RedirectURI": "https://vpn-api.proton.me", "State": UUID().uuidString
            ]) { $0 == 9001 ? Failure.humanVerification : Failure.sessionEnded }
            let replacement = try ProtonAuth.credential(reply)
            guard replacement.uid == current.uid, replacement.refresh != nil else { throw Failure.unexpectedReply }
            // The server may have rotated the previous token, so a failed scope check ends local access too.
            credential = nil
            credential = try await auth.authorize(replacement, reply: reply)
        }

        mutating func end() async throws {
            guard let current = credential else { return }
            credential = nil
            _ = try await auth.send(.end, credential: current) { _ in Failure.sessionEnded }
        }

        mutating func revokeAfterAbandoning() async throws {
            guard let current = credential else { return }
            credential = nil
            try await Task.detached { [auth] in try await auth.revokeStored(current) }.value
        }

        borrowing func catalogue(scope: ProtonSourceIdentity.Scope) async throws -> Catalogue {
            guard let credential else { throw Failure.sessionEnded }
            guard scope.source == .firstParty else { throw Failure.wrongSource }
            return try await auth.catalogue(credential: credential, scope: scope)
        }
    }

    struct Catalogue: Sendable {
        let scope: ProtonSourceIdentity.Scope
        let entries: [Catalog.Entry]
        let maxTier: Int

        /// This checks the source evidence only. Ordinary trust and freshness checks still apply to a chosen server.
        func accepts(_ selection: ProtonSourceIdentity.Selection, accountSource: ProtonSourceIdentity.Source?,
                     provenance: ProtonSourceIdentity.Provenance?) -> Bool {
            selection.scope == scope &&
                ProtonSourceIdentity.usable(selection: selection, accountSource: accountSource, provenance: provenance) == .usable
        }
    }

    private func catalogue(credential: Credential, scope: ProtonSourceIdentity.Scope) async throws -> Catalogue {
        let plan = try await send(.plan, credential: credential) { _ in Failure.catalogueRefused }
        guard let vpn = plan["VPN"] as? [String: Any], let tier = Self.number(vpn["MaxTier"]), tier >= 0 else {
            throw Failure.unexpectedReply
        }
        let response = try await send(.logicals, credential: credential) { _ in Failure.catalogueRefused }
        guard let rows = response["LogicalServers"] as? [Any] else { throw Failure.unexpectedReply }
        let entries = Set(rows.flatMap { Self.peers($0, maxTier: scope.plan == .free ? 0 : tier) }).sorted {
            ($0.place, $0.serverName ?? "", $0.hostname, $0.ips[0], $0.wgpubkey ?? "", $0.load) <
                ($1.place, $1.serverName ?? "", $1.hostname, $1.ips[0], $1.wgpubkey ?? "", $1.load)
        }
        try Task.checkCancellation()
        return Catalogue(scope: scope, entries: entries, maxTier: tier)
    }

    private static let countryCodes = Set(Locale.Region.isoRegions.map(\.identifier))

    private static func peers(_ value: Any, maxTier: Int) -> [Catalog.Entry] {
        guard let row = value as? [String: Any], number(row["Status"]) == 1,
              (number(row["Features"]) ?? 0) & 3 == 0,
              nonblank(row["VPNGatewayID"]) == nil, nonblank(row["OrganizationID"]) == nil,
              let tier = number(row["Tier"]), (0...maxTier).contains(tier),
              let name = nonblank(row["Name"]), let code = nonblank(row["ExitCountry"]),
              let country = country(code), let peers = row["Servers"] as? [Any] else { return [] }
        return peers.compactMap { peer in
            guard let peer = peer as? [String: Any], number(peer["Status"]) == 1,
                  let host = nonblank(peer["Domain"]),
                  let key = nonblank(peer["X25519PublicKey"]), validWgKey(key) else { return nil }
            let protocols = peer["EntryPerProtocol"] as? [String: Any]
            let wireGuard = protocols?["WireGuardUDP"] as? [String: Any]
            let ip = wireGuard?["IPv4"] ?? peer["EntryIP"]
            guard let ip = ip as? String, Catalog.Entry.publicIPv4(ip) else { return nil }
            return Catalog.Entry(vpn: "wireguard", country: country, city: nonblank(row["City"]), serverName: name,
                                 hostname: host, wgpubkey: key, ips: [ip], udp: true, free: tier == 0,
                                 load: number(row["Load"]) ?? -1)
        }
    }

    private static func country(_ code: String) -> String? {
        let upper = code.uppercased()
        let iso = upper == "UK" ? "GB" : upper
        guard iso.utf8.count == 2, countryCodes.contains(iso) else { return nil }
        return Locale(identifier: "en").localizedString(forRegionCode: iso)
    }

    private func send(_ endpoint: Endpoint, credential: Credential? = nil, fields: [String: String] = [:],
                      refuse: (Int) -> any Error) async throws -> [String: Any] {
        try Task.checkCancellation()
        let response: Response
        do {
            response = try await transport(Request(endpoint: endpoint, headers: credential?.headers ?? [:], fields: fields))
        } catch {
            try Self.checkCancellation(error)
            throw Failure.transportFailed
        }
        try Task.checkCancellation()
        let status = response.status
        if status == 401, credential != nil, endpoint != .verifyCode { throw Failure.sessionExpired }
        if status == 429 { throw Failure.rateLimited }
        if status == 204, endpoint == .end { return [:] }
        let success = (200..<300).contains(status)
        guard success || (400..<500).contains(status) else { throw Failure.httpStatus(status) }
        guard response.body.count <= 12 * 1024 * 1024,
              let reply = (try? JSONSerialization.jsonObject(with: response.body)) as? [String: Any],
              let code = Self.number(reply["Code"]) else {
            throw success ? Failure.unexpectedReply : Failure.httpStatus(status)
        }
        guard code == 1000 else { throw refuse(code) }
        guard success else { throw Failure.httpStatus(status) }
        try Task.checkCancellation()
        return reply
    }

    private static func checkCancellation(_ error: any Error) throws {
        try Task.checkCancellation()
        if error is CancellationError || (error as? URLError)?.code == .cancelled { throw CancellationError() }
    }

    private static func signInRefusal(_ code: Int) -> Failure {
        code == 9001 ? .humanVerification : .invalidCredentials
    }

    private static func number(_ value: Any?) -> Int? {
        if let string = value as? String { return Int(string) }
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
        return number as? Int
    }

    private static func challengeField(_ value: Any?) -> String? {
        // Preserve the challenge exactly as received, including whitespace in the signed modulus.
        nonblank(value) == nil ? nil : value as? String
    }

    private static func nonblank(_ value: Any?) -> String? {
        guard let string = value as? String else { return nil }
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
