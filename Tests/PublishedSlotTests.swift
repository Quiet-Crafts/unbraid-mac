import CryptoKit
import XCTest

final class PublishedSlotTests: XCTestCase {
    func testStraySlotDoesNotSupplyALink() throws {
        let vault = vault()
        let slots = PublishedSlot(vault: vault)
        let record = record()
        let selected = try XCTUnwrap(slots.write(record))
        XCTAssertNil(slots.read(nil, current: { nil }))

        let missing = PublishedSlot.Selection(nonce: selected.nonce, digest: Data(repeating: 0, count: 32),
                                              groupDigest: selected.groupDigest)
        XCTAssertNil(slots.read(missing, current: { missing }))
        let malformed = PublishedSlot.Selection(nonce: selected.nonce, digest: Data(), groupDigest: selected.groupDigest)
        XCTAssertNil(slots.read(malformed, current: { malformed }))
        let found = try XCTUnwrap(slots.read(selected, current: { selected }))
        XCTAssertTrue(found.running.links == record.running.links)
    }

    func testMismatchedDigestDoesNotSupplyALink() throws {
        let vault = vault()
        let slots = PublishedSlot(vault: vault)
        let original = record()
        let expected = try XCTUnwrap(slots.write(original))
        let other = try XCTUnwrap(slots.write(record(port: 51901, nonce: original.nonce)))
        let otherBytes = try Data(contentsOf: url(other, in: vault))
        try otherBytes.write(to: url(expected, in: vault))

        XCTAssertNil(slots.read(expected, current: { expected }))
        XCTAssertNotNil(slots.read(other, current: { other }))
        let wrongProof = PublishedSlot.Selection(nonce: other.nonce, digest: other.digest,
                                               groupDigest: Data(repeating: 0, count: 32))
        XCTAssertNil(slots.read(wrongProof, current: { wrongProof }))
    }

    func testStaleCacheAndSupersededSelectionDoNotSupplyALink() throws {
        let vault = vault()
        let slots = PublishedSlot(vault: vault)
        let oldRecord = record()
        let old = try XCTUnwrap(slots.write(oldRecord))
        let selected = try XCTUnwrap(slots.write(record(port: 51901)))
        let route = try XCTUnwrap(oldRecord.running.setup.routes.first)
        let staleLink = try XCTUnwrap(oldRecord.running.links[route.id])
        let key = LinkPicker.cacheKey(route, account: "fixture-account")
        XCTAssertTrue(vault.write("links.bin", try JSONEncoder().encode([key: staleLink])))
        XCTAssertNil(slots.read(old, current: { selected }))

        var readings = 0
        XCTAssertNil(slots.read(old, current: {
            readings += 1
            return readings == 1 ? old : selected
        }))
        XCTAssertEqual(readings, 2)
        try FileManager.default.removeItem(at: url(selected, in: vault))
        XCTAssertNil(slots.read(selected, current: { selected }))
    }

    func testSlotCannotBeRewritten() throws {
        let vault = vault()
        let slots = PublishedSlot(vault: vault)
        let original = record()
        let selected = try XCTUnwrap(slots.write(original))
        let file = url(selected, in: vault)
        let first = try Data(contentsOf: file)

        XCTAssertNil(slots.write(original))
        XCTAssertTrue(try Data(contentsOf: file) == first)
        XCTAssertNotNil(slots.read(selected, current: { selected }))
    }

    func testSyncFailureDoesNotReturnASelection() {
        let slots = PublishedSlot(vault: vault(sync: { false }))
        XCTAssertNil(slots.write(record()))
    }

    private func vault(sync: (@Sendable () -> Bool)? = nil) -> Sealed {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        addTeardownBlock { try FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        return Sealed(dir: directory, sync: sync, key: { key })
    }

    private func url(_ selected: PublishedSlot.Selection, in vault: Sealed) -> URL {
        let digest = selected.digest.map { String(format: "%02x", $0) }.joined()
        return vault.dir.appending(path: "published-\(digest).bin")
    }

    private func record(port: Int = 51900, nonce: UUID = UUID()) -> PublishedSlot.Record {
        var setup = Setup()
        let location = Location(provider: "mullvad", countryCode: "SE")
        setup.routes = [Route(id: "first", loc: location), Route(id: "alias", loc: location)]
        setup.defaultRoute = "first"
        setup.apps = ["example.app": "alias"]
        setup.opts = ["mullvad": ["disguise": "on"]]
        let server = Server(name: "relay", host: "relay.example", ip: "192.0.2.1", publicKey: "fixture", load: 0)
        let peer = WgPeer(name: "relay", privateKey: "fixture", address: [], publicKey: "fixture", endpoint: "127.0.0.1:51820",
                          allowedIps: [], ss: SsHop(server: "5.6.7.8", port: port, method: "aes-256-gcm", password: "fixture"))
        let link = Link.wg(server, peer)
        return .init(nonce: nonce, groupDigest: Data(SHA256.hash(data: Data("fixture group".utf8))),
                     running: .init(setup: setup, links: ["first": link, "alias": link],
                                    accounts: Running.fingerprints(["mullvad": "fixture-account"])))
    }
}
