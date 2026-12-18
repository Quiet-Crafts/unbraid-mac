import CryptoKit
import Foundation
import XCTest

final class InstalledSetupTests: XCTestCase {
    private let aliases: Set<String> = ["primary", "alias"]
    private let owner: uid_t = 501
    private let block = 3

    func testEffectiveRuntimeMatchesAfterTransforms() throws {
        let input = fixture()
        let proof = try Compiler.compileWithInstalledManifest(input)
        let checked = try ConfigVet.check(proof.config)
        let runtime = try self.runtime(checked)
        let tag = try XCTUnwrap(Compiler.routing(input).tags["primary"])
        XCTAssertTrue(proof.config.utf8.elementsEqual(try Compiler.compile(input).utf8))
        XCTAssertEqual(Set(try XCTUnwrap(proof.manifest.groups[tag]).keys), aliases)
        XCTAssertFalse(runtime.utf8.elementsEqual(checked.utf8))
        XCTAssertTrue(verify(proof.manifest, checked, runtime))
        let unsuppressed = try ConfigVet.owned(ConfigVet.fakeBlock(checked, block), by: owner)
        XCTAssertTrue(verify(proof.manifest, checked, unsuppressed))
    }

    func testEffectiveRuntimeAcceptsMixedCaseLogOverride() throws {
        let compiled = try Compiler.compileWithInstalledManifest(fixture())
        let mixedCase = try editing(compiled.config) { root in
            root["LoG"] = try XCTUnwrap(root.removeValue(forKey: "log"))
        }
        let checked = try ConfigVet.check(mixedCase)
        let evidence = try ConfigVet.installedWireEvidence(checked)
        let proof = InstalledManifest(groups: compiled.manifest.groups, blocked: compiled.manifest.blocked,
                                      checkedDigest: .init(checked), wire: evidence.transports,
                                      retryInvariant: evidence.retryInvariant)
        let runtime = try self.runtime(checked)
        XCTAssertTrue(checked.contains("\"LoG\""))
        XCTAssertFalse(runtime.contains("\"LoG\""))
        XCTAssertTrue(verify(proof, checked, runtime))
    }

    func testRejectsMissingAliasOrBlockedMember() throws {
        let input = fixture()
        let proof = try Compiler.compileWithInstalledManifest(input)
        let checked = try ConfigVet.check(proof.config)
        let runtime = try self.runtime(checked)
        let tag = try XCTUnwrap(Compiler.routing(input).tags["primary"])
        var groups = proof.manifest.groups
        groups[tag]?["alias"] = nil
        let omitted = InstalledManifest(groups: groups, blocked: proof.manifest.blocked,
                                        checkedDigest: proof.manifest.checkedDigest, wire: proof.manifest.wire,
                                        retryInvariant: proof.manifest.retryInvariant)
        XCTAssertFalse(verify(omitted, checked, runtime, expected: proof.manifest))
        XCTAssertFalse(verify(proof.manifest, checked, runtime, routes: ["primary"]))

        var blocked = input
        blocked.blocked.insert("alias")
        let refusal = try Compiler.compileWithInstalledManifest(blocked)
        let blockedChecked = try ConfigVet.check(refusal.config)
        XCTAssertTrue(refusal.manifest.blocked.contains("alias"))
        XCTAssertFalse(verify(refusal.manifest, blockedChecked, try self.runtime(blockedChecked)))
        XCTAssertTrue(verify(refusal.manifest, blockedChecked, try self.runtime(blockedChecked), routes: ["primary"]))
    }

    func testCheckedBytesMustMatchExactly() throws {
        let proof = try Compiler.compileWithInstalledManifest(fixture())
        let checked = try ConfigVet.check(proof.config)
        XCTAssertFalse(verify(proof.manifest, checked + "\n", try runtime(checked)))
    }

    func testExactGroupWithBlockedMemberIsRefused() throws {
        let compiled = try Compiler.compileWithInstalledManifest(fixture())
        let manifest = compiled.manifest
        let checked = try ConfigVet.check(compiled.config)
        let runtime = try self.runtime(checked)
        let tag = try XCTUnwrap(manifest.groupTag(for: aliases))
        let blocked = InstalledManifest(groups: manifest.groups, blocked: ["alias"],
                                        checkedDigest: manifest.checkedDigest, wire: manifest.wire,
                                        retryInvariant: manifest.retryInvariant)
        XCTAssertEqual(Set(try XCTUnwrap(blocked.groups[tag]).keys), aliases)
        XCTAssertTrue(verify(manifest, checked, runtime))
        XCTAssertTrue(verify(blocked, checked, runtime, routes: ["plain"]))
        XCTAssertFalse(verify(blocked, checked, runtime))
    }

    func testGroupWithoutAWireEndpointIsRefused() throws {
        let compiled = try Compiler.compileWithInstalledManifest(fixture())
        let manifest = compiled.manifest
        let checked = try ConfigVet.check(compiled.config)
        let runtime = try self.runtime(checked)
        let tag = try XCTUnwrap(manifest.groupTag(for: aliases))
        var groups = manifest.groups
        groups["r-missing"] = try XCTUnwrap(groups.removeValue(forKey: tag))
        let missing = InstalledManifest(groups: groups, blocked: manifest.blocked,
                                        checkedDigest: manifest.checkedDigest, wire: manifest.wire,
                                        retryInvariant: manifest.retryInvariant)
        XCTAssertEqual(missing.groupTag(for: aliases), "r-missing")
        XCTAssertNil(missing.wire["r-missing"])
        XCTAssertEqual(try ConfigVet.installedWireEvidence(runtime).transports, missing.wire)
        XCTAssertTrue(verify(manifest, checked, runtime))
        XCTAssertFalse(verify(missing, checked, runtime))
    }

    func testOnlyTheSelectedHopMayChange() throws {
        let input = fixture()
        let original = try Compiler.compileWithInstalledManifest(input).manifest
        var retry = input
        try editPeers(&retry) { $0.ss?.port += 1 }
        let moved = try Compiler.compileWithInstalledManifest(retry)
        let checked = try ConfigVet.check(moved.config)
        XCTAssertTrue(original.permitsShadowsocksRetry(to: moved.manifest, routes: aliases))
        XCTAssertTrue(verify(moved.manifest, checked, try runtime(checked)))
        XCTAssertFalse(verify(original, checked, try runtime(checked), expected: moved.manifest))
        XCTAssertFalse(original.permitsShadowsocksRetry(to: moved.manifest, routes: ["alias"]))
        XCTAssertFalse(original.permitsShadowsocksRetry(to: original, routes: aliases))

        var changed = retry
        try editPeers(&changed) { $0.ss?.password += "-different" }
        XCTAssertFalse(original.permitsShadowsocksRetry(to: try Compiler.compileWithInstalledManifest(changed).manifest, routes: aliases))
        changed = retry
        changed.setup.opts["nord"] = ["junk": "off"]
        XCTAssertFalse(original.permitsShadowsocksRetry(to: try Compiler.compileWithInstalledManifest(changed).manifest, routes: aliases))
        changed = retry
        for id in aliases {
            guard case .wg(var relay, let peer, let ports, let entries) = try XCTUnwrap(changed.links[id]) else {
                return XCTFail("Expected a WireGuard fixture")
            }
            relay.name = "another-relay"
            changed.links[id] = .wg(relay, peer, ports: ports, entries: entries)
        }
        XCTAssertFalse(original.permitsShadowsocksRetry(to: try Compiler.compileWithInstalledManifest(changed).manifest, routes: aliases))
        changed = retry
        changed.blocked.insert("alias")
        XCTAssertFalse(original.permitsShadowsocksRetry(to: try Compiler.compileWithInstalledManifest(changed).manifest, routes: aliases))
    }

    func testAddressRetryRequiresTheOtherShadowsocksHopToStayPut() throws {
        var input = fixture(secondHop: true)
        let original = try Compiler.compileWithInstalledManifest(input).manifest
        let tag = try XCTUnwrap(original.groupTag(for: aliases))
        let otherTag = try XCTUnwrap(original.groupTag(for: ["plain"]))
        let hop = Compiler.ssTag(tag)
        let otherHop = Compiler.ssTag(otherTag)

        try editPeers(&input) { $0.ss?.server = "11.0.0.3" }
        let singleMove = try Compiler.compileWithInstalledManifest(input).manifest
        XCTAssertTrue(original.permitsShadowsocksRetry(to: singleMove, routes: aliases))

        try editPeers(&input, routes: ["plain"]) { $0.ss?.server = "11.0.0.4" }
        let bothMoved = try Compiler.compileWithInstalledManifest(input).manifest
        XCTAssertEqual(original.groups, bothMoved.groups)
        XCTAssertEqual(original.blocked, bothMoved.blocked)
        XCTAssertEqual(original.retryInvariant, bothMoved.retryInvariant)
        XCTAssertEqual(Set(original.wire.keys), Set(bothMoved.wire.keys))
        XCTAssertEqual(Set(original.wire.keys.filter { original.wire[$0] != bothMoved.wire[$0] }), [hop, otherHop])
        XCTAssertFalse(original.permitsShadowsocksRetry(to: bothMoved, routes: aliases))
    }

    func testWireDigestsDependOnTheKey() throws {
        let compiled = try Compiler.compileWithInstalledManifest(fixture())
        let checked = try ConfigVet.check(compiled.config)
        let original = compiled.manifest
        let route = try XCTUnwrap(original.groupTag(for: aliases))
        let hop = Compiler.ssTag(route)
        let key = SymmetricKey(size: .bits256)

        func manifest(using key: SymmetricKey) throws -> InstalledManifest {
            let evidence = try ConfigVet.installedWireEvidence(checked, key: key)
            return InstalledManifest(groups: original.groups, blocked: original.blocked,
                                     checkedDigest: original.checkedDigest, wire: evidence.transports,
                                     retryInvariant: original.retryInvariant)
        }

        let first = try manifest(using: key)
        let sameKey = try manifest(using: key)
        let otherKey = try manifest(using: SymmetricKey(size: .bits256))
        XCTAssertNotNil(first.wire[hop])
        XCTAssertEqual(first.wire[hop], sameKey.wire[hop])
        XCTAssertNotEqual(first.wire[hop], otherKey.wire[hop])
        XCTAssertEqual(first, sameKey)
        XCTAssertNotEqual(first, otherKey)
    }

    func testPeerDigestCoversCompilerOnlyFields() throws {
        let input = fixture()
        let original = try Compiler.compileWithInstalledManifest(input)
        var changed = input
        try editPeers(&changed) { $0.hopPort = 12345 }
        let proof = try Compiler.compileWithInstalledManifest(changed)
        XCTAssertEqual(proof.manifest.checkedDigest, original.manifest.checkedDigest)
        XCTAssertNotEqual(proof.manifest.groups, original.manifest.groups)
        let checked = try ConfigVet.check(proof.config)
        XCTAssertFalse(verify(proof.manifest, checked, try runtime(checked), expected: original.manifest))
    }

    func testRuntimeCannotChangeWireGuardOrShadowsocks() throws {
        let proof = try Compiler.compileWithInstalledManifest(fixture())
        let checked = try ConfigVet.check(proof.config)
        let runtime = try self.runtime(checked)
        for field in ["detour", "peers", "junk", "method", "password"] {
            let altered = try editing(runtime) { root in
                let section = ["method", "password"].contains(field) ? "outbounds" : "endpoints"
                let tag = section == "outbounds" ? "ss-r-primary" : field == "junk" ? "r-plain" : "r-primary"
                var items = try XCTUnwrap(root[section] as? [[String: Any]])
                let index = try XCTUnwrap(items.firstIndex { $0["tag"] as? String == tag })
                switch field {
                case "detour": items[index][field] = nil
                case "peers":
                    var peers = try XCTUnwrap(items[index][field] as? [[String: Any]])
                    peers[0]["address"] = "127.0.0.2"
                    items[index][field] = peers
                case "junk": items[index][field] = 1
                case "method": items[index][field] = "aes-128-gcm"
                default: items[index][field] = "another-fixture-password"
                }
                root[section] = items
            }
            XCTAssertNotEqual(try ConfigVet.installedWireEvidence(altered).transports, proof.manifest.wire, field)
            XCTAssertFalse(verify(proof.manifest, checked, altered), field)
        }
    }

    func testRuntimeCannotRemoveOrAddTransport() throws {
        let proof = try Compiler.compileWithInstalledManifest(fixture())
        let checked = try ConfigVet.check(proof.config)
        let runtime = try self.runtime(checked)
        for change in ["remove", "extra", "duplicate"] {
            let altered = try editing(runtime) { root in
                var endpoints = try XCTUnwrap(root["endpoints"] as? [[String: Any]])
                let index = try XCTUnwrap(endpoints.firstIndex { $0["tag"] as? String == "r-primary" })
                var endpoint = endpoints[index]
                switch change {
                case "remove": endpoints.remove(at: index)
                case "extra": endpoint["tag"] = "r-extra"; endpoints.append(endpoint)
                default: endpoint["tag"] = "R-PRIMARY"; endpoints.append(endpoint)
                }
                root["endpoints"] = endpoints
            }
            XCTAssertFalse(verify(proof.manifest, checked, altered), change)
        }
    }

    func testRuntimeCannotChangeRoutingPolicy() throws {
        let proof = try Compiler.compileWithInstalledManifest(fixture())
        let checked = try ConfigVet.check(proof.config)
        let altered = try editing(runtime(checked)) { root in
            var route = try XCTUnwrap(root["route"] as? [String: Any])
            route["final"] = "direct"
            root["route"] = route
        }
        XCTAssertFalse(verify(proof.manifest, checked, altered))
    }

    private func verify(_ proof: InstalledManifest, _ checked: String, _ runtime: String,
                        expected: InstalledManifest? = nil, routes: Set<String>? = nil) -> Bool {
        ConfigVet.verifyInstalled(proof, expected: expected ?? proof, checked: checked, runtime: runtime,
                                  routes: routes ?? aliases, owner: owner, fakeBlock: block)
    }

    private func runtime(_ checked: String) throws -> String {
        try EngineOutput().prepare(ConfigVet.owned(ConfigVet.fakeBlock(checked, block), by: owner))
    }

    private func editing(_ config: String, _ update: (inout [String: Any]) throws -> Void) throws -> String {
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any])
        try update(&root)
        return String(decoding: try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys]), as: UTF8.self)
    }

    private func editPeers(_ input: inout Compiler.Input, routes: Set<String>? = nil,
                           _ update: (inout WgPeer) -> Void) throws {
        for id in routes ?? aliases {
            guard case .wg(let relay, var peer, let ports, let entries) = try XCTUnwrap(input.links[id]) else {
                return XCTFail("Expected a WireGuard fixture")
            }
            update(&peer)
            input.links[id] = .wg(relay, peer, ports: ports, entries: entries)
        }
    }

    private func fixture(secondHop: Bool = false) -> Compiler.Input {
        let mullvad = Location(provider: "mullvad")
        var setup = Setup(routes: [Route(id: "primary", loc: mullvad), Route(id: "alias", loc: mullvad),
                                   Route(id: "plain", loc: secondHop ? mullvad : Location(provider: "nord"))], defaultRoute: "primary",
                          apps: ["test.alias": "alias", "test.plain": "plain"], home: Home(tailscale: true))
        setup.opts = ["mullvad": ["disguise": "on"], "nord": ["junk": "on"]]
        let relay = Server(name: "relay", host: "relay.example.com", ip: "192.0.2.1",
                           publicKey: Data(repeating: 1, count: 32).base64EncodedString(), load: 0)
        let key = Data(repeating: 2, count: 32).base64EncodedString()
        var peer = Nord.peer(relay, key)
        peer.ss = SsHop(server: "11.0.0.1", port: 8388, method: "aes-256-gcm", password: "fixture-password")
        var plain = relay
        plain.ip = "192.0.2.2"
        var otherPeer = Nord.peer(plain, key)
        if secondHop {
            otherPeer.ss = peer.ss
            otherPeer.ss?.server = "11.0.0.2"
        }
        return Compiler.Input(setup: setup, links: ["primary": .wg(relay, peer), "alias": .wg(relay, peer),
                                                    "plain": .wg(plain, otherPeer)],
                              apps: ["test.alias": ["^alias$"], "test.plain": ["^plain$"]], selfPattern: "^self$")
    }
}

extension InstalledSetupTests {
    private struct Service: InstallStampService {
        func startOrReload(_ config: String) throws {}
        func stop() throws {}
    }

    func testRotationInvalidatesCheckAtSameRevision() throws {
        let config = "same configuration"
        let revision = Staging.revision(config)
        let stamps = InstallStampRecorder()
        try stamps.startOrReload(config, on: Service())
        let initial = InstalledSetupWire.reply(stamp: stamps.current, revision: revision)
        let check = try XCTUnwrap(InstalledSetup(reply: initial))
        XCTAssertTrue(check.matches(initial))

        try stamps.startOrReload(config, on: Service())
        let rotated = InstalledSetupWire.reply(stamp: stamps.current, revision: revision)
        XCTAssertNotNil(InstalledSetup(reply: rotated))
        XCTAssertFalse(check.matches(rotated))
    }

    func testForeignProcessSessionCannotQualify() throws {
        let config = "same configuration"
        let revision = Staging.revision(config)
        let process = InstallStampRecorder()
        let replacementProcess = InstallStampRecorder()
        try process.startOrReload(config, on: Service())
        try replacementProcess.startOrReload(config, on: Service())
        let first = try XCTUnwrap(process.current)
        let replacement = try XCTUnwrap(replacementProcess.current)
        XCTAssertEqual(first.starts, replacement.starts)
        let check = try XCTUnwrap(InstalledSetup(reply: InstalledSetupWire.reply(stamp: first, revision: revision)))
        XCTAssertFalse(check.matches(InstalledSetupWire.reply(stamp: replacement, revision: revision)))
    }

    func testLegacyAbsentAndMalformedRepliesCannotQualify() throws {
        let revision = Staging.revision("configuration")
        let stamp = InstallStamp(processSession: UUID(), starts: 1)
        let valid = InstalledSetupWire.reply(stamp: stamp, revision: revision)
        let check = try XCTUnwrap(InstalledSetup(reply: valid))
        let noStamp = InstalledSetupWire.reply(stamp: nil, revision: revision)
        let noRevision = InstalledSetupWire.reply(stamp: stamp, revision: nil)
        XCTAssertEqual(noStamp, ["version": "1"])
        XCTAssertEqual(noRevision, noStamp)
        let unqualified: [[String: String]?] = [nil, [:], ["running": revision], noStamp, noRevision]
        for reply in unqualified {
            XCTAssertNil(InstalledSetup(reply: reply))
            XCTAssertFalse(check.matches(reply))
        }
        for (field, invalid) in [("version", "2"), ("processSession", "invalid"), ("starts", "0"),
                                 ("starts", "18446744073709551616"), ("revision", "invalid")] {
            var malformed = valid
            malformed[field] = invalid
            XCTAssertNil(InstalledSetup(reply: malformed), field)
            XCTAssertFalse(check.matches(malformed), field)
            malformed[field] = nil
            XCTAssertNil(InstalledSetup(reply: malformed), field)
        }
    }

    func testRevisionMustMatchIncludingSearchDomain() throws {
        let config = "same configuration"
        let stamp = InstallStamp(processSession: UUID(), starts: 1)
        let initial = InstalledSetupWire.reply(stamp: stamp, revision: Staging.revision(config))
        let check = try XCTUnwrap(InstalledSetup(reply: initial))
        let changed = InstalledSetupWire.reply(stamp: stamp, revision: Staging.revision(config, search: "example.com"))
        XCTAssertNotNil(InstalledSetup(reply: changed))
        XCTAssertFalse(check.matches(changed))
    }
}
