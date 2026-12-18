import Foundation
import XCTest

final class ProtonAuthTests: XCTestCase {
    private typealias Auth = ProtonAuth

    func testSignInUsesChallengeAndWipesPassword() async throws {
        let auth = client { request in
            switch request.endpoint {
            case .info:
                XCTAssertTrue(request.fields == ["Username": "fixture-user"])
                XCTAssertTrue(request.headers.isEmpty)
                return Self.info
            case .signIn:
                XCTAssertTrue(request.fields == [
                    "Username": "fixture-user", "ClientEphemeral": "AQ==",
                    "ClientProof": "Ag==", "SRPSession": "fixture-challenge"
                ])
                XCTAssertTrue(request.headers.isEmpty)
                return Self.signedIn
            default: throw Auth.Failure.unexpectedReply
            }
        }
        var password: [UInt8] = [1, 2, 3]
        let result = try await auth.withSession(username: " fixture-user ", password: &password) { _ in true }
        XCTAssertTrue(result)
        XCTAssertEqual(password, [0, 0, 0])
    }

    func testPasswordIsWipedWhenProofGenerationReturns() throws {
        let challenge = Auth.Challenge(version: 4, username: "fixture-normalized", salt: "fixture-salt",
                                       modulus: "fixture-modulus", serverEphemeral: "fixture-ephemeral",
                                       srpSession: "fixture-challenge")
        let auth = client(transport: { _ in
            XCTFail("Proof generation used the transport")
            return Self.info
        }, proof: { _, password in
            XCTAssertTrue(password.elementsEqual([1, 2, 3]))
            return Self.proof
        })
        var password: [UInt8] = [1, 2, 3]
        _ = try auth.makeProof(challenge, password: &password)
        XCTAssertEqual(password, [0, 0, 0])
    }

    func testTransportUsesExpectedPathsAndMethods() async throws {
        let tape = Tape([Self.info, Self.login(["TwoFactor": 1]), Self.ok(["Scope": "vpn"]),
                         Self.signedIn, Self.ok(["VPN": ["MaxTier": 0]]),
                         Self.ok(["LogicalServers": []]), Self.ended])
        var password: [UInt8] = [1]
        try await client(transport: { try await tape.send($0) }).withSession(
            username: "fixture-user", password: &password, code: { _ in "123456" }
        ) { session in
            try await session.renew()
            _ = try await session.catalogue(scope: Self.scope(.free))
            try await session.end()
        }
        let endpoints = await tape.endpoints
        XCTAssertEqual(endpoints.map(\.rawValue), [
            "/auth/info", "/auth", "/auth/2fa", "/auth/v4/refresh", "/vpn/v2", "/vpn/v1/logicals?WithIpV6=1", "/auth/v4"
        ])
        XCTAssertEqual(endpoints.map(\.method), ["POST", "POST", "POST", "POST", "GET", "GET", "DELETE"])
    }

    func testInvalidInputAndMalformedChallengeStopBeforeProof() async {
        let requests = Tape([Self.challengeInfo(version: true), Self.ok(["Version": 4])])
        let auth = client(transport: { try await requests.send($0) }, proof: { _, _ in
            XCTFail("Proof called without a complete challenge")
            return Self.proof
        })
        await fails(.invalidCredentials, auth, username: " ")
        await fails(.unexpectedReply, auth)
        await fails(.unexpectedReply, auth)
        let seen = await requests.endpoints
        XCTAssertEqual(seen, [.info, .info])
    }

    func testProofFailureAndMalformedProofDoNotSendAuthentication() async {
        let providers: [Auth.ProofProvider] = [
            { _, _ in throw URLError(.badServerResponse) },
            { _, _ in .init(clientEphemeral: "!", clientProof: "Ag==", expectedServerProof: "Aw==") }
        ]
        for proof in providers {
            let tape = Tape([Self.info])
            await fails(.proofFailed, client(transport: { try await tape.send($0) }, proof: proof))
            let seen = await tape.endpoints
            XCTAssertEqual(seen, [.info])
        }
    }

    func testUnverifiedServerProofAndMalformedTokensNeverAuthorize() async {
        let cases: [(Auth.Response, Auth.Failure)] = [
            (Self.ok(["ServerProof": "BA==", "AccessToken": "fixture-token"]), .unverifiedServer),
            (Self.ok(["AccessToken": "fixture-token"]), .unverifiedServer),
            (Self.login(["AccessToken": " "]), .unexpectedReply),
            (Self.login(["2FA": ["Enabled": true]]), .unexpectedReply)
        ]
        for (reply, expected) in cases {
            let tape = Tape([Self.info, reply])
            await fails(expected, client(transport: { try await tape.send($0) }))
            let seen = await tape.endpoints
            XCTAssertEqual(seen, [.info, .signIn])
        }
    }

    func testCredentialRefusalAndHumanVerificationRemainDistinct() async {
        for (code, expected): (Int, Auth.Failure) in [(8002, .invalidCredentials), (9001, .humanVerification)] {
            let reply = Self.reply(422, ["Code": code, "Error": "fixture-untrusted-text"])
            for responses in [[reply], [Self.info, reply]] {
                let tape = Tape(responses)
                await fails(expected, client(transport: { try await tape.send($0) }))
                let count = await tape.endpoints.count
                XCTAssertEqual(count, responses.count)
            }
        }
    }

    func testHTTPFailuresAndMalformedRepliesNeverAuthorize() async {
        let cases: [(Auth.Response, Auth.Failure)] = [
            (Self.reply(429, ["Code": 9001]), .rateLimited),
            (Self.reply(307, ["Code": 1000]), .httpStatus(307)),
            (Self.reply(503, ["Code": 1000]), .httpStatus(503)),
            (Self.reply(403, ["Code": 1000]), .httpStatus(403)),
            (Self.reply(400, [:]), .httpStatus(400)),
            (.init(status: 200, body: Data("fixture-untrusted-text".utf8)), .unexpectedReply),
            (Self.reply(200, ["Code": true]), .unexpectedReply)
        ]
        for (response, failure) in cases {
            await fails(failure, client { _ in response })
        }
        await fails(.transportFailed, client { _ in throw URLError(.badServerResponse) })
    }

    func testOversizedValidJSONIsRejectedBeforeProof() async {
        let limit = 12 * 1024 * 1024
        var body = Self.info.body
        body.append(Data(repeating: 0x20, count: limit - body.count + 1))
        let response = Auth.Response(status: 200, body: body)
        let tape = Tape([response, Self.signedIn])
        let auth = client(transport: { try await tape.send($0) }, proof: { _, _ in
            XCTFail("An oversized challenge reached proof generation")
            return Self.proof
        })
        await fails(.unexpectedReply, auth)
        let seen = await tape.endpoints
        XCTAssertEqual(seen, [.info])
    }

    func testTwoFactorRetriesOnlyWithValidatedCodesAndUpgradesToken() async throws {
        for declaration: [String: Any] in [
            ["TwoFactor": 1], ["2FA": ["Enabled": 1]], ["TwoFactor": ["Enabled": 3]]
        ] {
            let pending = Self.login(declaration)
            let tape = Tape([Self.info, pending, Self.reply(401, ["Code": 8002]),
                             Self.ok(["Scopes": ["vpn"], "AccessToken": "fixture-upgraded"]), Self.ended])
            var password: [UInt8] = [1, 2, 3]
            var issues: [Auth.CodeIssue?] = []
            let codes = ["１２３４５６", " 012345 ", "123456"]
            try await client(transport: { try await tape.send($0) }).withSession(username: "fixture-user", password: &password, code: { issue in
                issues.append(issue)
                return codes[issues.count - 1]
            }) { session in
                try await session.end()
            }
            XCTAssertEqual(issues, [nil, .invalidFormat, .rejected])
            let requests = await tape.requests
            XCTAssertEqual(requests.map(\.endpoint), [.info, .signIn, .verifyCode, .verifyCode, .end])
            XCTAssertTrue(requests[2].fields == ["TwoFactorCode": "012345"])
            XCTAssertTrue(requests[2].headers["Authorization"] == "Bearer fixture-access")
            XCTAssertTrue(requests[4].headers["Authorization"] == "Bearer fixture-upgraded")
        }
    }

    func testTwoFactorTemporaryRefusalCanRetryWithoutReplacingRestrictedToken() async throws {
        let tape = Tape([Self.info, Self.login(["TwoFactor": 1]), Self.reply(422, ["Code": 8010]),
                         Self.ok(["Scope": "vpn"]), Self.ended])
        var password: [UInt8] = [1]
        var issues: [Auth.CodeIssue?] = []
        try await client(transport: { try await tape.send($0) }).withSession(username: "fixture-user", password: &password, code: { issue in
            issues.append(issue)
            return "123456"
        }) { session in
            try await session.end()
        }
        XCTAssertEqual(issues, [nil, .temporarilyUnavailable])
        let headers = await tape.requests.suffix(3).map(\.headers)
        XCTAssertTrue(headers.allSatisfy { $0["Authorization"] == "Bearer fixture-access" })
    }

    func testTwoFactorTransportFailureRetriesWithPendingCredential() async throws {
        let tape = Tape([Self.info, Self.login(["TwoFactor": 1]), nil, Self.ok(["Scope": "vpn"]), Self.ended])
        var password: [UInt8] = [1]
        var issues: [Auth.CodeIssue?] = []
        try await client(transport: { try await tape.send($0) }).withSession(
            username: "fixture-user", password: &password, code: { issue in
                issues.append(issue)
                return "123456"
            }
        ) { session in
            try await session.end()
        }
        XCTAssertEqual(issues, [nil, .temporarilyUnavailable])
        let requests = await tape.requests
        XCTAssertEqual(requests.map(\.endpoint), [.info, .signIn, .verifyCode, .verifyCode, .end])
        XCTAssertTrue(requests.filter { $0.endpoint == .verifyCode }.allSatisfy {
            $0.headers["Authorization"] == "Bearer fixture-access" && $0.headers["x-pm-uid"] == "fixture-uid"
        })
    }

    func testTwoFactorHTTPFailuresRetryWithPendingCredential() async throws {
        for status in [503, 429] {
            let tape = Tape([Self.info, Self.login(["TwoFactor": 1]), Self.reply(status, [:]),
                             Self.ok(["Scope": "vpn"]), Self.ended])
            var password: [UInt8] = [1]
            var issues: [Auth.CodeIssue?] = []
            do {
                try await client(transport: { try await tape.send($0) }).withSession(
                    username: "fixture-user", password: &password, code: { issue in
                        issues.append(issue)
                        guard issues.count <= 2 else { throw Auth.Failure.unexpectedReply }
                        return issues.count == 1 ? "123456" : "654321"
                    }
                ) { session in
                    try await session.end()
                }
            } catch {
                XCTFail("HTTP \(status) ended two-factor authentication: \(error)")
                continue
            }
            XCTAssertEqual(issues, [nil, .temporarilyUnavailable])
            let requests = await tape.requests
            XCTAssertEqual(requests.map(\.endpoint), [.info, .signIn, .verifyCode, .verifyCode, .end])
            let attempts = requests.filter { $0.endpoint == .verifyCode }
            XCTAssertEqual(attempts.map { $0.fields["TwoFactorCode"] }, ["123456", "654321"])
            XCTAssertTrue(attempts.allSatisfy {
                $0.headers["Authorization"] == "Bearer fixture-access" && $0.headers["x-pm-uid"] == "fixture-uid"
            })
        }
    }

    func testAbandonedCodePromptRevokesPendingCredential() async {
        let tape = Tape([Self.info, Self.login(["TwoFactor": 1]), nil])
        await fails(.codeUnavailable, client(transport: { try await tape.send($0) }), code: { _ in
            throw URLError(.resourceUnavailable)
        })
        let requests = await tape.requests
        XCTAssertEqual(requests.map(\.endpoint), [.info, .signIn, .end])
        XCTAssertTrue(requests.last?.headers["Authorization"] == "Bearer fixture-access")
        XCTAssertTrue(requests.last?.headers["x-pm-uid"] == "fixture-uid")
    }

    func testCancelledCodePromptRevokesPendingCredential() async throws {
        let pause = Pause()
        let tape = Tape([Self.info, Self.login(["TwoFactor": 1]), Self.ended])
        let auth = client(transport: { try await tape.send($0) })
        let task = Task {
            var password: [UInt8] = [1]
            do {
                try await auth.withSession(username: "fixture-user", password: &password, code: { _ in
                    await pause.hold()
                    try Task.checkCancellation()
                    return "123456"
                }) { _ in
                    XCTFail("Cancelled prompt exposed a session")
                }
                XCTFail("Cancellation was ignored")
            } catch is CancellationError {
                XCTAssertEqual(password, [0])
            }
        }
        await pause.waitUntilHeld()
        task.cancel()
        await pause.release()
        try await task.value

        let requests = await tape.requests
        XCTAssertEqual(requests.map(\.endpoint), [.info, .signIn, .end])
        XCTAssertTrue(requests.last?.headers["Authorization"] == "Bearer fixture-access")
        XCTAssertTrue(requests.last?.headers["x-pm-uid"] == "fixture-uid")
    }

    func testTwoFactorHumanCheckAndChangedUIDDoNotAuthorize() async {
        let cases: [(Auth.Response, Auth.Failure)] = [
            (Self.reply(422, ["Code": 9001]), .humanVerification),
            (Self.ok(["UID": "fixture-other", "Scope": "vpn"]), .unexpectedReply)
        ]
        for (reply, failure) in cases {
            let tape = Tape([Self.info, Self.login(["TwoFactor": 1]), reply])
            await fails(failure, client(transport: { try await tape.send($0) }), code: { _ in "123456" })
            let seen = await tape.endpoints
            XCTAssertEqual(seen, [.info, .signIn, .verifyCode])
        }
    }

    func testUnsupportedFactorAndMissingVPNScopeRevokeTheirToken() async {
        for (fields, failure): ([String: Any], Auth.Failure) in [
            (["TwoFactor": 2], .unsupportedSecondFactor), (["Scope": "vpn-extra"], .missingVPNScope),
            (["Scopes": [12, "not-vpn"]], .missingVPNScope), (["TwoFactor": 1], .codeRequired)
        ] {
            let tape = Tape([Self.info, Self.login(fields), Self.ended])
            await fails(failure, client(transport: { try await tape.send($0) }))
            let requests = await tape.requests
            XCTAssertEqual(requests.map(\.endpoint), [.info, .signIn, .end])
            XCTAssertTrue(requests.last?.headers["Authorization"] == "Bearer fixture-access")
        }
    }

    func testExpiredSessionRefreshesAndUsesRotatedTokensToEnd() async throws {
        let renewed = Self.ok(["UID": "fixture-uid", "AccessToken": "fixture-rotated",
                               "RefreshToken": "fixture-rotated-refresh", "Scopes": ["vpn"]])
        let renewedAgain = Self.ok(["UID": "fixture-uid", "AccessToken": "fixture-rotated-again",
                                    "RefreshToken": "fixture-rotated-again-refresh", "Scopes": ["vpn"]])
        let tape = Tape([Self.info, Self.signedIn, Self.reply(401, ["Code": 9001]),
                         renewed, renewedAgain, Self.ended])
        var password: [UInt8] = [1]
        try await client(transport: { try await tape.send($0) }).withSession(username: "fixture-user", password: &password) { session in
            do {
                _ = try await session.catalogue(scope: Self.scope(.paid))
                XCTFail("Expired token provided a catalogue")
            } catch let error as Auth.Failure { XCTAssertEqual(error, .sessionExpired) }
            try await session.renew()
            try await session.renew()
            try await session.end()
            try await session.end()
            do {
                try await session.renew()
                XCTFail("Ended session renewed")
            } catch let error as Auth.Failure { XCTAssertEqual(error, .sessionEnded) }
        }
        let requests = await tape.requests
        XCTAssertEqual(requests.map(\.endpoint), [.info, .signIn, .plan, .refresh, .refresh, .end])
        XCTAssertTrue(requests[3].fields["RefreshToken"] == "fixture-refresh")
        XCTAssertTrue(requests[3].fields["UID"] == "fixture-uid")
        XCTAssertTrue(requests[3].fields["GrantType"] == "refresh_token")
        XCTAssertTrue(requests[3].fields["ResponseType"] == "token")
        XCTAssertTrue(requests[3].fields["RedirectURI"] == "https://vpn-api.proton.me")
        XCTAssertNotNil(requests[3].fields["State"].flatMap(UUID.init(uuidString:)))
        XCTAssertTrue(requests[4].fields["RefreshToken"] == "fixture-rotated-refresh")
        XCTAssertNotNil(requests[4].fields["State"].flatMap(UUID.init(uuidString:)))
        XCTAssertTrue(requests[4].fields["State"] != requests[3].fields["State"])
        XCTAssertTrue(requests[5].headers["Authorization"] == "Bearer fixture-rotated-again")
        XCTAssertTrue(requests[5].headers["x-pm-uid"] == "fixture-uid")
    }

    func testRefreshRefusalAndWrongUIDDoNotReplaceCredentials() async throws {
        let tape = Tape([Self.info, Self.signedIn, Self.reply(422, ["Code": 8002]),
                         Self.ok(["UID": "fixture-other", "AccessToken": "fixture-other-token",
                                  "RefreshToken": "fixture-other-refresh", "Scope": "vpn"]), Self.ended])
        var password: [UInt8] = [1]
        try await client(transport: { try await tape.send($0) }).withSession(username: "fixture-user", password: &password) { session in
            for expected: Auth.Failure in [.sessionEnded, .unexpectedReply] {
                do {
                    try await session.renew()
                    XCTFail("Refused refresh succeeded")
                } catch let error as Auth.Failure { XCTAssertEqual(error, expected) }
            }
            try await session.end()
        }
        let requests = await tape.requests
        XCTAssertEqual(requests.map(\.endpoint), [.info, .signIn, .refresh, .refresh, .end])
        XCTAssertTrue(requests[4].headers["Authorization"] == "Bearer fixture-access")
    }

    func testMissingRefreshTokenAndFailedEndStillClearLocalSession() async throws {
        let tape = Tape([Self.info, Self.login(["RefreshToken": ""]), Self.reply(503, [:])])
        var password: [UInt8] = [1]
        try await client(transport: { try await tape.send($0) }).withSession(username: "fixture-user", password: &password) { session in
            do {
                try await session.renew()
                XCTFail("Missing refresh token was used")
            } catch let error as Auth.Failure { XCTAssertEqual(error, .missingRefreshToken) }
            do {
                try await session.end()
                XCTFail("A failed revocation reported success")
            } catch let error as Auth.Failure { XCTAssertEqual(error, .httpStatus(503)) }
            try await session.end()
            do {
                _ = try await session.catalogue(scope: Self.scope(.free))
                XCTFail("The old local session survived sign-out")
            } catch let error as Auth.Failure { XCTAssertEqual(error, .sessionEnded) }
        }
        let seen = await tape.endpoints
        XCTAssertEqual(seen, [.info, .signIn, .end])
    }

    func testCatalogueFiltersPerPlanAndPerPeerAndAppliesSourceGate() async throws {
        let rows: [[String: Any]] = [
            Self.logical("GB#1", tier: 0, peers: [Self.peer("free.invalid"), Self.peer("free.invalid"),
                Self.peer("private.invalid", ip: "10.0.0.1"), Self.peer("bad-key.invalid", key: "!"),
                Self.peer("offline.invalid", status: 0), Self.peer("no-mixing.invalid", ip: "10.0.0.2", preferred: "::1")]),
            Self.logical("GB#2", tier: 1, peers: [Self.peer("paid.invalid", ip: "10.0.0.2", preferred: "192.0.2.2")]),
            Self.logical("GB#3", tier: 2), Self.logical("GB#4", tier: nil),
            Self.logical("GB#5", tier: 0, extra: ["Features": 1]), Self.logical("GB#6", tier: 0, extra: ["Features": 2]),
            Self.logical("GB#7", tier: 0, extra: ["OrganizationID": "fixture"]),
            Self.logical("GB#8", tier: 0, extra: ["VPNGatewayID": "fixture"]),
            Self.logical("GB#9", tier: 0, extra: ["ExitCountry": "ZZ"]),
            Self.logical("GB#10", tier: 0, extra: ["Status": 0])
        ]
        let plan = Self.ok(["VPN": ["MaxTier": 1]])
        let logicals = Self.ok(["LogicalServers": rows])
        let tape = Tape([Self.info, Self.signedIn, plan, logicals, plan, logicals])
        var password: [UInt8] = [1]
        try await client(transport: { try await tape.send($0) }).withSession(username: "fixture-user", password: &password) { session in
            let freeScope = Self.scope(.free)
            let paidScope = Self.scope(.paid)
            let free = try await session.catalogue(scope: freeScope)
            let paid = try await session.catalogue(scope: paidScope)
            XCTAssertEqual(free.entries.map(\.hostname), ["free.invalid"])
            XCTAssertEqual(paid.entries.map(\.hostname), ["free.invalid", "paid.invalid"])
            XCTAssertEqual(paid.entries.map(\.ipv4), ["192.0.2.1", "192.0.2.2"])
            XCTAssertEqual(paid.entries.map(\.country), ["United Kingdom", "United Kingdom"])
            XCTAssertEqual(paid.entries.map(\.free), [true, false])
            let selection = try XCTUnwrap(ProtonSourceIdentity.Selection(
                scope: paidScope, provenance: .explicit(.firstParty), group: UUID(), place: UUID()
            ))
            XCTAssertTrue(paid.accepts(selection, accountSource: .firstParty, provenance: .explicit(.firstParty)))
            XCTAssertFalse(paid.accepts(selection, accountSource: .thirdParty, provenance: .explicit(.firstParty)))
            XCTAssertFalse(paid.accepts(selection, accountSource: .firstParty, provenance: .legacyAndroidUntagged))
            XCTAssertFalse(free.accepts(selection, accountSource: .firstParty, provenance: .explicit(.firstParty)))
        }
    }

    func testCatalogueRejectsWrongSourceMissingTierAndMalformedList() async throws {
        let tape = Tape([Self.info, Self.signedIn, Self.ok(["VPN": [:]]),
                         Self.ok(["VPN": ["MaxTier": 0]]), Self.ok([:]),
                         Self.reply(422, ["Code": 8002])])
        var password: [UInt8] = [1]
        try await client(transport: { try await tape.send($0) }).withSession(username: "fixture-user", password: &password) { session in
            for (scope, expected): (ProtonSourceIdentity.Scope, Auth.Failure) in [
                (Self.scope(.free, source: .thirdParty), .wrongSource),
                (Self.scope(.free), .unexpectedReply),
                (Self.scope(.free), .unexpectedReply),
                (Self.scope(.free), .catalogueRefused)
            ] {
                do {
                    _ = try await session.catalogue(scope: scope)
                    XCTFail("Unexpected catalogue")
                } catch let error as Auth.Failure { XCTAssertEqual(error, expected) }
            }
        }
        let seen = await tape.endpoints
        XCTAssertEqual(seen, [.info, .signIn, .plan, .plan, .logicals, .plan])
    }

    func testCancelledSignInDiscardsLateTokensAndWipesPassword() async throws {
        let pause = Pause()
        let auth = client { request in
            if request.endpoint == .info { return Self.info }
            await pause.hold()
            return Self.signedIn
        }
        let task = Task {
            var password: [UInt8] = [1, 2, 3]
            do {
                try await auth.withSession(username: "fixture-user", password: &password) { _ in
                    XCTFail("Cancelled sign-in exposed the late session")
                }
                XCTFail("Cancellation was ignored")
            } catch is CancellationError {
                XCTAssertEqual(password, [0, 0, 0])
            }
        }
        await pause.waitUntilHeld()
        task.cancel()
        await pause.release()
        try await task.value
    }

    func testCancelledSecondFactorAndRefreshDiscardLateReplies() async throws {
        for endpoint: Auth.Endpoint in [.verifyCode, .refresh] {
            let pause = Pause()
            let tape = Tape([Self.info, endpoint == .verifyCode ? Self.login(["TwoFactor": 1]) : Self.signedIn])
            let auth = client { request in
                if request.endpoint == endpoint {
                    await pause.hold()
                    return Self.signedIn
                }
                return try await tape.send(request)
            }
            let task = Task {
                var password: [UInt8] = [1]
                do {
                    try await auth.withSession(username: "fixture-user", password: &password, code: { _ in "123456" }) { session in
                        XCTAssertEqual(endpoint, .refresh)
                        try await session.renew()
                        XCTFail("Cancelled refresh completed")
                    }
                    XCTFail("Cancellation was ignored")
                } catch is CancellationError { XCTAssertEqual(password, [0]) }
            }
            await pause.waitUntilHeld()
            task.cancel()
            await pause.release()
            try await task.value
        }
    }

    func testTransportPayloadAndProofAreRedactedFromDiagnostics() async throws {
        let tape = Tape([Self.info, Self.signedIn, Self.ended])
        let auth = client { request in
            let response = try await tape.send(request)
            if request.endpoint == .end {
                XCTAssertTrue(request.headers["Authorization"] == "Bearer fixture-access")
            }
            for description in [String(reflecting: request), String(reflecting: response),
                                String(reflecting: Mirror(reflecting: request).children.map(\.value)),
                                String(reflecting: Mirror(reflecting: response).children.map(\.value))] {
                XCTAssertFalse(description.contains("fixture-"))
                XCTAssertFalse(description.localizedCaseInsensitiveContains("Authorization"))
            }
            return response
        }
        var password: [UInt8] = [1]
        try await auth.withSession(username: "fixture-user", password: &password) { session in
            try await session.end()
        }
        let seen = await tape.endpoints
        XCTAssertEqual(seen, [.info, .signIn, .end])
        XCTAssertFalse(String(reflecting: Self.proof).contains("Aw=="))
    }

    private actor Pause {
        private var blocked: CheckedContinuation<Void, Never>?
        private var observer: CheckedContinuation<Void, Never>?

        func hold() async {
            await withCheckedContinuation {
                blocked = $0
                observer?.resume()
                observer = nil
            }
        }

        func waitUntilHeld() async {
            if blocked == nil { await withCheckedContinuation { observer = $0 } }
        }

        func release() {
            blocked?.resume()
            blocked = nil
        }
    }

    private actor Tape {
        private var responses: [Auth.Response?]
        private(set) var requests: [Auth.Request] = []
        var endpoints: [Auth.Endpoint] { requests.map(\.endpoint) }

        init(_ responses: [Auth.Response]) { self.responses = responses.map(Optional.some) }

        init(_ responses: [Auth.Response?]) { self.responses = responses }

        func send(_ request: Auth.Request) throws -> Auth.Response {
            requests.append(request)
            guard !responses.isEmpty else { throw Auth.Failure.unexpectedReply }
            guard let response = responses.removeFirst() else { throw URLError(.timedOut) }
            return response
        }
    }

    private func fails(_ expected: Auth.Failure, _ auth: Auth, username: String = "fixture-user",
                       code: Auth.CodeProvider? = nil, file: StaticString = #filePath, line: UInt = #line) async {
        var password: [UInt8] = [1, 2, 3]
        do {
            try await auth.withSession(username: username, password: &password, code: code) { _ in
                XCTFail("Unexpected authorization", file: file, line: line)
            }
            XCTFail("Expected failure", file: file, line: line)
        } catch let error as Auth.Failure {
            XCTAssertEqual(error, expected, file: file, line: line)
        } catch {
            XCTFail("Unexpected error type", file: file, line: line)
        }
        XCTAssertEqual(password, [0, 0, 0], file: file, line: line)
    }

    private func client(transport: @escaping Auth.Transport) -> Auth {
        client(transport: transport, proof: { challenge, password in
            XCTAssertEqual(challenge.version, 4)
            XCTAssertTrue(challenge.username == "fixture-normalized")
            XCTAssertTrue(challenge.salt == "fixture-salt")
            XCTAssertTrue(challenge.modulus == "fixture-modulus\n")
            XCTAssertTrue(challenge.serverEphemeral == "fixture-ephemeral")
            XCTAssertTrue(password.first == 1)
            return Self.proof
        })
    }

    private func client(transport: @escaping Auth.Transport, proof: @escaping Auth.ProofProvider) -> Auth {
        Auth(transport: transport, proof: proof)
    }

    private static let proof = Auth.Proof(clientEphemeral: "AQ==", clientProof: "Ag==", expectedServerProof: "Aw==")
    private static let info = challengeInfo(version: 4)
    private static let signedIn = login()
    private static let ended = Auth.Response(status: 204, body: Data())

    private static func challengeInfo(version: Any) -> Auth.Response {
        ok(["Version": version, "Username": "fixture-normalized", "Salt": "fixture-salt",
            "Modulus": "fixture-modulus\n", "ServerEphemeral": "fixture-ephemeral",
            "SRPSession": "fixture-challenge"])
    }

    private static func login(_ fields: [String: Any] = [:]) -> Auth.Response {
        ok(["UID": "fixture-uid", "AccessToken": "fixture-access", "RefreshToken": "fixture-refresh",
            "Scope": "vpn", "ServerProof": "Aw=="].merging(fields) { _, override in override })
    }

    private static func ok(_ fields: [String: Any]) -> Auth.Response {
        reply(200, fields.merging(["Code": 1000]) { original, _ in original })
    }

    private static func reply(_ status: Int, _ fields: [String: Any]) -> Auth.Response {
        Auth.Response(status: status, body: try! JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]))
    }

    private static func scope(_ plan: ProtonSourceIdentity.Plan, source: ProtonSourceIdentity.Source = .firstParty)
        -> ProtonSourceIdentity.Scope {
        .init(account: UUID(), plan: plan, source: source, sourceIncarnation: UUID())
    }

    private static func logical(_ name: String, tier: Int?, peers: [[String: Any]] = [peer("ignored.invalid")],
                                extra: [String: Any] = [:]) -> [String: Any] {
        var row: [String: Any] = ["Name": name, "Status": 1, "ExitCountry": "UK", "City": "Fixture City",
                                  "Load": 10, "Servers": peers]
        row["Tier"] = tier
        return row.merging(extra) { _, override in override }
    }

    private static func peer(_ host: String, ip: String = "192.0.2.1",
                             key: String = Data(repeating: 1, count: 32).base64EncodedString(),
                             status: Int = 1, preferred: String? = nil) -> [String: Any] {
        var peer: [String: Any] = ["Status": status, "Domain": host, "EntryIP": ip, "X25519PublicKey": key]
        if let preferred { peer["EntryPerProtocol"] = ["WireGuardUDP": ["IPv4": preferred]] }
        return peer
    }
}
