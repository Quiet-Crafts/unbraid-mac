import Foundation
import XCTest

/// Live bug (17 Dec, Proton-on build 261217215146): turning Gluetun's list off rewrote the Proton account (the choice is
/// saved in it), so the whole VPN went down as if the account had been signed out ("An account in use was signed out"),
/// instead of only the route that needs that list. The first launch that adds the choice and the server-list session
/// to an older Proton account would do the same to a VPN still running from before.
final class ProtonBookkeepingLoginTests: XCTestCase {
    private func imported(_ key: String = ProviderFixtures.priv) throws -> String {
        try Proton().parseKey(["key": ProviderFixtures.conf(endpoint: "1.1.1.1:51999").replacingOccurrences(of: ProviderFixtures.priv, with: key)])
    }

    func testGluetunListOffAndOnIsTheSameLogin() throws {
        let legacy = try imported()
        let on = try XCTUnwrap(ProtonCatalogueFlag.prepare(legacy, existing: true))
        let off = try XCTUnwrap(ProtonCatalogueFlag.replacement(on, expecting: Running.fingerprint(on), on: false))
        XCTAssertNotEqual(on, off)
        XCTAssertTrue(Running.sameLogin("proton", on, off))
        XCTAssertTrue(Running.sameLogin("proton", off, on))
        // The first launch with Proton's lists adds the choice and a session ID.
        XCTAssertTrue(Running.sameLogin("proton", legacy, on))
        // Contents, not text: the same account written with its facts in another order.
        var facts = try JSONDecoder().decode(KeyAccount.self, from: Data(on.utf8))
        facts.facts = ["NetShield": "1", "VPN Accelerator": "on", "Moderate NAT": "off", "NAT-PMP (Port Forwarding)": "off"]
        let a = String(decoding: try JSONEncoder().encode(facts), as: UTF8.self)
        let reordered = try JSONSerialization.data(withJSONObject: try JSONSerialization.jsonObject(with: Data(a.utf8)),
                                                   options: [.sortedKeys])
        XCTAssertTrue(Running.sameLogin("proton", a, String(decoding: reordered, as: UTF8.self)))
    }

    func testAnotherKeyIsStillAnotherLogin() throws {
        let mine = try XCTUnwrap(ProtonCatalogueFlag.prepare(try imported(), existing: true))
        let other = try XCTUnwrap(ProtonCatalogueFlag.prepare(try imported("b3RoZXItdGVzdC1wcml2YXRlLWtleS0wMDAwMDAwMDA="), existing: true))
        XCTAssertFalse(Running.sameLogin("proton", mine, other))
        var changed = try JSONDecoder().decode(KeyAccount.self, from: Data(mine.utf8))
        changed.port = 51821
        XCTAssertFalse(Running.sameLogin("proton", mine, String(decoding: try JSONEncoder().encode(changed), as: UTF8.self)))
        // Signed in to Proton's list again: another session.
        var resigned = try JSONDecoder().decode(KeyAccount.self, from: Data(mine.utf8))
        resigned.protonSessionID = UUID()
        XCTAssertFalse(Running.sameLogin("proton", mine, String(decoding: try JSONEncoder().encode(resigned), as: UTF8.self)))
        // Only Proton's accounts: another key provider's (AirVPN renewal fields, say) only as saved.
        XCTAssertFalse(Running.sameLogin("surfshark", mine, try XCTUnwrap(ProtonCatalogueFlag.replacement(mine, expecting: Running.fingerprint(mine), on: false))))
        // Accounts that aren't key accounts compare as saved.
        XCTAssertTrue(Running.sameLogin("nord", "{\"token\":\"a\"}", "{\"token\":\"a\"}"))
        XCTAssertFalse(Running.sameLogin("proton", "A", "B"))
    }

    /// Turning Gluetun's list off still ends what runs (nothing may keep a server from that list), but as what it is:
    /// no sign-out, and connected again at once without the list (`Connection.revokeAccounts`).
    func testTurningGluetunOffIsAListChangeNotASignOut() throws {
        let on = try XCTUnwrap(ProtonCatalogueFlag.prepare(try imported(), existing: true))
        let off = try XCTUnwrap(ProtonCatalogueFlag.replacement(on, expecting: Running.fingerprint(on), on: false))
        let italy = Route(id: "it", loc: Location(provider: "proton", countryCode: "IT"))
        let us = Route(id: "us", loc: Location(provider: "nord", countryCode: "US"))
        let s = Setup(routes: [italy, us], defaultRoute: us.id, apps: ["com.apple.Safari": italy.id])
        let linked: Set<String> = [italy.id, us.id]
        let applied = ["proton": on, "nord": "N"]
        XCTAssertEqual(Lifecycle.signOutChange(running: s, linked: linked, applied: applied, accounts: ["proton": off, "nord": "N"]),
                       .teardown)
        XCTAssertTrue(Lifecycle.listChoiceOnly(applied: applied, accounts: ["proton": off, "nord": "N"]))
        // A replaced key, a sign-out, or a list change together with another account's: a sign-out as before.
        let other = try XCTUnwrap(ProtonCatalogueFlag.prepare(try imported("b3RoZXItdGVzdC1wcml2YXRlLWtleS0wMDAwMDAwMDA="), existing: true))
        XCTAssertFalse(Lifecycle.listChoiceOnly(applied: applied, accounts: ["proton": other, "nord": "N"]))
        XCTAssertFalse(Lifecycle.listChoiceOnly(applied: applied, accounts: ["nord": "N"]))
        XCTAssertFalse(Lifecycle.listChoiceOnly(applied: applied, accounts: ["proton": off]))
        XCTAssertFalse(Lifecycle.listChoiceOnly(applied: applied, accounts: ["proton": off, "nord": "M"]))
        XCTAssertFalse(Lifecycle.listChoiceOnly(applied: applied, accounts: applied))
        XCTAssertFalse(Lifecycle.listChoiceOnly(applied: nil, accounts: ["proton": off, "nord": "N"]))
        // The same account, only its text in another order: no list change (nothing to reconnect for).
        let reordered = try JSONSerialization.data(withJSONObject: try JSONSerialization.jsonObject(with: Data(on.utf8)),
                                                   options: [.sortedKeys])
        let sorted = String(decoding: reordered, as: UTF8.self)
        if sorted != on {
            XCTAssertFalse(Lifecycle.listChoiceOnly(applied: applied, accounts: ["proton": sorted, "nord": "N"]))
        }
    }

    /// Turning Gluetun's list on withdraws no server: what runs keeps running (no stop, no reconnect).
    func testTurningGluetunOnChangesNothingThatRuns() throws {
        let on = try XCTUnwrap(ProtonCatalogueFlag.prepare(try imported(), existing: true))
        let off = try XCTUnwrap(ProtonCatalogueFlag.replacement(on, expecting: Running.fingerprint(on), on: false))
        let italy = Route(id: "it", loc: Location(provider: "proton", countryCode: "IT"))
        let us = Route(id: "us", loc: Location(provider: "nord", countryCode: "US"))
        let s = Setup(routes: [italy, us], defaultRoute: us.id, apps: ["com.apple.Safari": italy.id])
        let linked: Set<String> = [italy.id, us.id]
        XCTAssertTrue(Running.listTurnedOn("proton", off, on))
        XCTAssertFalse(Running.listTurnedOn("proton", on, off))
        XCTAssertEqual(Lifecycle.signOutChange(running: s, linked: linked, applied: ["proton": off, "nord": "N"], accounts: ["proton": on, "nord": "N"]),
                       .unchanged)
        XCTAssertFalse(Lifecycle.revokes(running: s, linked: linked, applied: ["proton": off, "nord": "N"], accounts: ["proton": on, "nord": "N"]))
        // Off still ends what runs, and another key still is another account.
        XCTAssertEqual(Lifecycle.signOutChange(running: s, linked: linked, applied: ["proton": on, "nord": "N"], accounts: ["proton": off, "nord": "N"]),
                       .teardown)
        let other = try XCTUnwrap(ProtonCatalogueFlag.prepare(try imported("b3RoZXItdGVzdC1wcml2YXRlLWtleS0wMDAwMDAwMDA="), existing: true))
        XCTAssertFalse(Running.listTurnedOn("proton", off, other))
        // A new server-list session at the same time is no plain list change.
        var resigned = try JSONDecoder().decode(KeyAccount.self, from: Data(on.utf8))
        resigned.protonSessionID = UUID()
        XCTAssertFalse(Running.listTurnedOn("proton", off, String(decoding: try JSONEncoder().encode(resigned), as: UTF8.self)))
    }

    func testTheRecordFollowsARewriteOfTheSameLogin() throws {
        let legacy = try imported()
        let prepared = try XCTUnwrap(ProtonCatalogueFlag.prepare(legacy, existing: true))
        let italy = Route(id: "it", loc: Location(provider: "proton", countryCode: "IT"))
        let s = Setup(routes: [italy], defaultRoute: italy.id)
        let record = Running.State(setup: s, links: [:], accounts: ["proton": Running.fingerprint(legacy), "nord": "fp-n"])
        let relabeled = try XCTUnwrap(Running.relabeling(record, provider: "proton", from: Running.fingerprint(legacy),
                                                         to: Running.fingerprint(prepared)))
        XCTAssertEqual(relabeled.accounts, ["proton": Running.fingerprint(prepared), "nord": "fp-n"])
        // A takeover reading it then finds the account it ran with.
        XCTAssertEqual(Lifecycle.provenance((s, [italy.id], relabeled.accounts), accounts: ["proton": prepared],
                                            fingerprint: Running.fingerprint), .same)
        XCTAssertEqual(Lifecycle.provenance((s, [italy.id], record.accounts), accounts: ["proton": prepared],
                                            fingerprint: Running.fingerprint), .replaced, "without the relabel")
        // Another account's record, or an older one without fingerprints, is left alone.
        XCTAssertNil(Running.relabeling(record, provider: "proton", from: "fp-other", to: Running.fingerprint(prepared)))
        XCTAssertNil(Running.relabeling(Running.State(setup: s, links: [:], accounts: nil), provider: "proton",
                                        from: Running.fingerprint(legacy), to: Running.fingerprint(prepared)))
    }
}
