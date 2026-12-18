import Foundation
import XCTest

final class ProtonCatalogueTests: XCTestCase {
    private typealias Auth = ProtonAuth

    func testPaidCatalogueUsesAuthenticatedPlanAndKeepsValidPeersPaired() async throws {
        let tape = Tape()
        let account = UUID()
        let incarnation = UUID()
        let catalogue = try await withSession(tape) { session in
            try await Proton().firstPartyCatalogue(
                session: session, account: account, sourceIncarnation: incarnation
            )
        }

        XCTAssertEqual(catalogue.authenticated.scope, .init(
            account: account, plan: .paid, source: .firstParty, sourceIncarnation: incarnation
        ))
        XCTAssertEqual(catalogue.initialLocation, Location(provider: "proton", group: "protonDirect"))
        let entries = catalogue.authenticated.entries
        XCTAssertEqual(entries.map(\.hostname), ["free.invalid", "paid-a.invalid", "paid-b.invalid"])
        XCTAssertEqual(entries.map(\.ipv4), ["192.0.2.1", "192.0.2.2", "192.0.2.3"])
        XCTAssertEqual(entries.compactMap(\.wgpubkey), [Self.key(1), Self.key(2), Self.key(3)])
        let endpoints = await tape.endpoints
        XCTAssertEqual(endpoints, [.info, .signIn, .plan, .logicals])
    }

    func testFreeCatalogueUsesOnlyTierZeroAndTagsFirstPartyLocation() async throws {
        let tape = Tape()
        let catalogue = try await withSession(tape) { session in
            try await ProtonFree().firstPartyCatalogue(
                session: session, account: UUID(), sourceIncarnation: UUID()
            )
        }

        XCTAssertEqual(catalogue.authenticated.scope.plan, .free)
        XCTAssertEqual(catalogue.authenticated.entries.map(\.hostname), ["free.invalid"])
        XCTAssertEqual(catalogue.countries.map(\.name), ["United Kingdom"])
        XCTAssertEqual(catalogue.initialLocation, Location(provider: "proton-free", group: "protonDirect"))
        XCTAssertEqual(ProtonSourceIdentity.provenance(tag: catalogue.initialLocation.group, savedOn: .mac),
                       .explicit(.firstParty))
    }

    func testMalformedPlanStopsBeforeRequestingLogicals() async throws {
        let tape = Tape(plan: #"{"Code":1000,"VPN":{"MaxTier":-1}}"#)
        do {
            _ = try await withSession(tape) { session in
                try await Proton().firstPartyCatalogue(
                    session: session, account: UUID(), sourceIncarnation: UUID()
                )
            }
            XCTFail("Invalid plan provided a catalogue")
        } catch let error as Auth.Failure {
            XCTAssertEqual(error, .unexpectedReply)
        }
        let endpoints = await tape.endpoints
        XCTAssertEqual(endpoints, [.info, .signIn, .plan])
    }

    private func withSession<Result>(
        _ tape: Tape, use: (inout Auth.Session) async throws -> Result
    ) async throws -> Result {
        let auth = Auth(transport: { try await tape.send($0) }, proof: { _, _ in
            .init(clientEphemeral: "AQ==", clientProof: "Ag==", expectedServerProof: "Aw==")
        })
        var password: [UInt8] = [1]
        return try await auth.withSession(username: "fixture-user", password: &password, use: use)
    }

    private actor Tape {
        private let plan: String
        private(set) var endpoints: [Auth.Endpoint] = []

        init(plan: String = #"{"Code":1000,"VPN":{"MaxTier":1}}"#) {
            self.plan = plan
        }

        func send(_ request: Auth.Request) throws -> Auth.Response {
            endpoints.append(request.endpoint)
            let json: String
            switch request.endpoint {
            case .info:
                json = #"{"Code":1000,"Version":4,"Username":"fixture-user","Salt":"fixture-salt","Modulus":"fixture-modulus","ServerEphemeral":"fixture-ephemeral","SRPSession":"fixture-challenge"}"#
            case .signIn:
                json = #"{"Code":1000,"UID":"fixture-uid","AccessToken":"fixture-access","Scope":"vpn","ServerProof":"Aw=="}"#
            case .plan, .logicals:
                XCTAssertTrue(request.headers["Authorization"] == "Bearer fixture-access")
                XCTAssertTrue(request.headers["x-pm-uid"] == "fixture-uid")
                json = request.endpoint == .plan ? plan : ProtonCatalogueTests.logicals
            default:
                throw Auth.Failure.unexpectedReply
            }
            return .init(status: 200, body: Data(json.utf8))
        }
    }

    private static let logicals = """
        {"Code":1000,"LogicalServers":[
          {"Name":"GB#1","Status":1,"ExitCountry":"UK","Tier":0,"Servers":[\(peer("free", key: 1))]},
          {"Name":"GB#2","Status":1,"ExitCountry":"GB","Tier":1,"Servers":[
            \(peer("paid-a", key: 2, ip: "10.0.0.1", wireGuardIP: "192.0.2.2")),
            \(peer("paid-b", key: 3)),\(peer("paid-b", key: 3)),
            \(peer("offline", key: 4, status: 0)),\(peer("private", key: 4, ip: "10.0.0.1")),
            \(peer("bad-key")),\(peer("bad-ip", key: 4, wireGuardIP: "::1"))]},
          {"Name":"GB#3","Status":1,"ExitCountry":"GB","Tier":2,"Servers":[\(peer("tier", key: 4))]},
          {"Name":"GB#4","Status":1,"ExitCountry":"GB","Tier":0,"Features":1,"Servers":[\(peer("secure-core", key: 4))]},
          {"Name":"GB#5","Status":1,"ExitCountry":"GB","Tier":0,"Features":2,"Servers":[\(peer("tor", key: 4))]},
          {"Name":"GB#6","Status":1,"ExitCountry":"GB","Tier":0,"VPNGatewayID":"fixture","Servers":[\(peer("gateway", key: 4))]},
          {"Name":"GB#7","Status":0,"ExitCountry":"GB","Tier":0,"Servers":[\(peer("offline-logical", key: 4))]}
        ]}
        """

    private static func key(_ byte: UInt8) -> String {
        Data(repeating: byte, count: 32).base64EncodedString()
    }

    private static func peer(_ name: String, key byte: UInt8? = nil, status: Int = 1,
                             ip: String? = nil, wireGuardIP: String? = nil) -> String {
        let address = ip ?? "192.0.2.\(byte ?? 4)"
        let publicKey = byte.map(key) ?? "invalid"
        let preferred = wireGuardIP.map { #","EntryPerProtocol":{"WireGuardUDP":{"IPv4":"\#($0)"}}"# } ?? ""
        return #"{"Domain":"\#(name).invalid","Status":\#(status),"X25519PublicKey":"\#(publicKey)","EntryIP":"\#(address)"\#(preferred)}"#
    }
}
