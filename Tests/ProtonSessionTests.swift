import Foundation
import Security
import Synchronization
import XCTest

final class ProtonSessionTests: XCTestCase {
    func testSessionRoundTripAndWrongAccountRefusal() throws {
        let vault = Self.fixtureStore()
        let owner = UUID()
        let otherOwner = UUID()
        try vault.save(Self.credential(), for: owner)
        XCTAssertEqual(try vault.load(for: owner)?.uid, "fixture-uid")
        XCTAssertThrowsError(try vault.load(for: otherOwner)) { Self.assertWrongAccount($0) }
        XCTAssertThrowsError(try vault.save(Self.credential(), for: otherOwner)) { Self.assertWrongAccount($0) }
        XCTAssertThrowsError(try vault.save(Self.credential(uid: "other-uid"), for: owner)) { Self.assertWrongAccount($0) }
        XCTAssertThrowsError(try vault.delete(for: otherOwner)) { Self.assertWrongAccount($0) }
        XCTAssertNotNil(try vault.delete(for: owner))
        XCTAssertNil(try vault.load(for: owner))
        XCTAssertNil(try vault.delete(for: owner))
    }

    func testExplicitDeleteClearsCorruptRecord() throws {
        let vault = Self.fixtureStore(initialData: Data("broken record".utf8))
        let owner = UUID()
        XCTAssertThrowsError(try vault.load(for: owner)) {
            XCTAssertEqual($0 as? ProtonSession.Failure, .invalidSession)
        }
        XCTAssertNil(try vault.delete(clearing: owner))
        XCTAssertNil(try vault.load(for: owner))
        try vault.save(Self.credential(), for: owner)
        XCTAssertTrue(try vault.load(for: owner) == Self.credential())
    }

    func testExplicitDeleteClearsOtherAccountRecord() throws {
        let vault = Self.fixtureStore()
        let owner = UUID()
        let newOwner = UUID()
        try vault.save(Self.credential(), for: owner)
        XCTAssertThrowsError(try vault.save(Self.credential(), for: newOwner)) { Self.assertWrongAccount($0) }
        XCTAssertTrue(try vault.load(for: owner) == Self.credential())
        XCTAssertNil(try vault.delete(clearing: newOwner))
        XCTAssertNil(try vault.load(for: owner))
        try vault.save(Self.credential(), for: newOwner)
        XCTAssertTrue(try vault.load(for: newOwner) == Self.credential())
    }

    func testStartupRefreshPersistsRotationAndBacksOff() async throws {
        let writes = Mutex(0)
        let vault = Self.fixtureStore(beforeWrite: {
            let count = writes.withLock { count in
                count += 1
                return count
            }
            if count == 2 { throw ProtonSession.Failure.unavailable(errSecInteractionNotAllowed) }
        })
        let owner = UUID()
        try vault.save(Self.credential(), for: owner)
        let attempts = Mutex(0)
        let delays = Mutex<[Duration]>([])
        let reachedPeriodic = expectation(description: "successful refresh schedules periodic work")
        let scheduler = ProtonRefresh(store: vault, auth: Self.client { request in
            XCTAssertEqual(request.endpoint, .refresh)
            let attempt = attempts.withLock { count in
                count += 1
                return count
            }
            if attempt <= 2 { throw URLError(.notConnectedToInternet) }
            return Self.rotated
        }, sleep: { delay in
            let count = delays.withLock { values in
                values.append(delay)
                return values.count
            }
            if count == 4 {
                reachedPeriodic.fulfill()
                throw CancellationError()
            }
        })
        await scheduler.start(for: owner)
        await fulfillment(of: [reachedPeriodic], timeout: 5)
        XCTAssertEqual(attempts.withLock { $0 }, 3)
        XCTAssertEqual(delays.withLock { $0 }, [.seconds(30), .seconds(60), .seconds(120), .seconds(1800)])
        XCTAssertTrue(try vault.load(for: owner)?.refresh == "fixture-new-refresh")
    }

    func testExpiredRefreshDeletesStoredCredential() async throws {
        try await assertDeadRefreshClearsSlot(.init(status: 401, body: Data()))
    }

    func testEndedRefreshDeletesStoredCredential() async throws {
        try await assertDeadRefreshClearsSlot(.init(status: 422, body: Data(#"{"Code":8002}"#.utf8)))
    }

    private func assertDeadRefreshClearsSlot(_ reply: ProtonAuth.Response) async throws {
        let removed = expectation(description: "dead credential removed")
        let vault = Self.fixtureStore(afterRemove: { removed.fulfill() })
        let owner = UUID()
        try vault.save(Self.credential(), for: owner)
        let scheduler = ProtonRefresh(store: vault, auth: Self.client { request in
            XCTAssertEqual(request.endpoint, .refresh)
            return reply
        }, sleep: { _ in
            XCTFail("A dead session must stop refreshing")
            throw CancellationError()
        })
        await scheduler.start(for: owner)
        await fulfillment(of: [removed], timeout: 2)
        XCTAssertNil(try vault.load(for: owner))
    }

    func testRefreshRevokesRotationWhenSlotChanges() async throws {
        let vault = Self.fixtureStore()
        let owner = UUID()
        let replacement = ProtonAuth.Credential(uid: "fixture-uid", access: "fixture-replacement-access",
                                                refresh: "fixture-replacement-refresh")
        try vault.save(Self.credential(), for: owner)
        let revoked = expectation(description: "discarded rotation revoked")
        let scheduler = ProtonRefresh(store: vault, auth: Self.client { request in
            if request.endpoint == .refresh {
                try vault.save(replacement, for: owner)
                return Self.rotated
            }
            XCTAssertEqual(request.endpoint, .end)
            XCTAssertTrue(request.headers["Authorization"] == "Bearer fixture-new-access")
            revoked.fulfill()
            return .init(status: 204, body: Data())
        }, sleep: { _ in
            XCTFail("A changed session must stop refreshing")
            throw CancellationError()
        })
        await scheduler.start(for: owner)
        await fulfillment(of: [revoked], timeout: 2)
        XCTAssertTrue(try vault.load(for: owner) == replacement)
    }

    func testSignOutKeepsImportedConfigAndRevokesRotatedToken() async throws {
        let vault = Self.fixtureStore()
        let owner = UUID()
        try vault.save(Self.credential(), for: owner)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let configFile = directory.appendingPathComponent("imported.conf")
        let importedConfig = Data("[Interface]\n# synthetic test configuration\n".utf8)
        try importedConfig.write(to: configFile)
        let began = expectation(description: "renewal started")
        let gate = AsyncStream<Void>.makeStream()
        let requests = Mutex<[ProtonAuth.Endpoint]>([])
        let scheduler = ProtonRefresh(store: vault, auth: Self.client { request in
            requests.withLock { $0.append(request.endpoint) }
            if request.endpoint == .refresh {
                began.fulfill()
                for await _ in gate.stream { break }
                return Self.rotated
            }
            XCTAssertEqual(request.endpoint, .end)
            XCTAssertTrue(request.headers["Authorization"] == "Bearer fixture-new-access")
            XCTAssertNil(try vault.load(for: owner))
            throw URLError(.notConnectedToInternet)
        })
        await scheduler.start(for: owner)
        await fulfillment(of: [began], timeout: 5)
        async let signOut: Void = scheduler.signOut(for: owner)
        gate.continuation.yield(())
        gate.continuation.finish()
        try await signOut
        XCTAssertNil(try vault.load(for: owner))
        XCTAssertEqual(requests.withLock { $0 }, [.refresh, .end])
        XCTAssertEqual(try Data(contentsOf: configFile), importedConfig)
    }

    func testTransportSendsOnlyToProtonAndPreservesStatus() async throws {
        let transport = Self.transport()
        let input = ProtonAuth.Request(endpoint: .refresh, headers: [
            "Authorization": "Bearer fixture-access", "x-pm-uid": "fixture-uid"
        ], fields: ["GrantType": "refresh_token"])
        let request = try ProtonAuth.urlRequest(for: input, version: "fixture")
        XCTAssertEqual(request.httpBody, Data(#"{"GrantType":"refresh_token"}"#.utf8))
        let response = try await transport(input)
        XCTAssertEqual(response.status, 429)
        XCTAssertEqual(response.body, Data("fixture reply".utf8))
        let logicals = try await transport(.init(endpoint: .logicals, headers: [:], fields: [:]))
        XCTAssertEqual(logicals.status, 200)
    }

    func testTransportRefusesRedirect() async throws {
        let response = try await Self.transport()(.init(endpoint: .end, headers: [
            "Authorization": "Bearer fixture-access"
        ], fields: [:]))
        XCTAssertEqual(response.status, 307)
    }

    private static func fixtureStore(initialData: Data? = nil,
                                     beforeWrite: @escaping @Sendable () throws -> Void = {},
                                     afterRemove: @escaping @Sendable () -> Void = {}) -> ProtonSession {
        let data = Mutex(initialData)
        return ProtonSession(storage: .init(read: { data.withLock { $0 } },
                                           write: { value in
                                               try beforeWrite()
                                               data.withLock { $0 = value }
                                           },
                                           remove: {
                                               data.withLock { $0 = nil }
                                               afterRemove()
                                           }))
    }

    private static func credential(uid: String = "fixture-uid") -> ProtonAuth.Credential {
        .init(uid: uid, access: "fixture-access", refresh: "fixture-refresh")
    }

    private static func assertWrongAccount(_ error: Error) {
        XCTAssertEqual(error as? ProtonSession.Failure, .wrongAccount)
    }

    private static func client(transport: @escaping ProtonAuth.Transport) -> ProtonAuth {
        ProtonAuth(transport: transport, proof: { _, _ in throw ProtonAuth.Failure.proofFailed })
    }

    private static var rotated: ProtonAuth.Response {
        .init(status: 200, body: Data("""
        {"Code":1000,"UID":"fixture-uid","AccessToken":"fixture-new-access","RefreshToken":"fixture-new-refresh","Scopes":["vpn"]}
        """.utf8))
    }

    private static func transport() -> ProtonAuth.Transport {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [Stub.self]
        return ProtonAuth.urlSessionTransport(configuration: configuration, version: "fixture")
    }

    private final class Stub: URLProtocol, @unchecked Sendable {
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func stopLoading() {}

        override func startLoading() {
            guard let url = request.url, url.scheme == "https", url.host == "vpn-api.proton.me",
                  let client else {
                XCTFail("Request escaped the Proton origin")
                client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL))
                return
            }
            XCTAssertEqual(request.value(forHTTPHeaderField: "x-pm-appversion"), "external-vpn-unbraid@fixture")
            switch url.path {
            case "/auth/v4/refresh":
                XCTAssertEqual(request.httpMethod, "POST")
                XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/json")
                XCTAssertTrue(request.value(forHTTPHeaderField: "Authorization") == "Bearer fixture-access")
                XCTAssertTrue(request.value(forHTTPHeaderField: "x-pm-uid") == "fixture-uid")
                respond(429, body: Data("fixture reply".utf8))
            case "/vpn/v1/logicals":
                XCTAssertEqual(url.query, "WithIpV6=1")
                XCTAssertEqual(request.httpMethod, "GET")
                XCTAssertNil(request.httpBody)
                respond(200)
            case "/auth/v4":
                XCTAssertEqual(request.httpMethod, "DELETE")
                let location = URL(string: "https://redirect.invalid/")!
                let response = HTTPURLResponse(url: url, statusCode: 307, httpVersion: nil,
                                               headerFields: ["Location": location.absoluteString])!
                client.urlProtocol(self, wasRedirectedTo: URLRequest(url: location), redirectResponse: response)
                client.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
                client.urlProtocolDidFinishLoading(self)
            default:
                XCTFail("Unexpected request")
                respond(500)
            }
        }

        private func respond(_ status: Int, body: Data = Data()) {
            let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        }
    }
}
