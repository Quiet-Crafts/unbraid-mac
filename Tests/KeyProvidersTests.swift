import XCTest
import Synchronization

final class KeyProvidersTests: XCTestCase {
    private typealias F = ProviderFixtures

    @MainActor
    func testProtonAccountSignOutClearsChoiceBeforeNextAccount() async throws {
        let setup = protonSetupForChoiceTest(read: { nil })
        let first = protonIdentity(1)
        let next = protonIdentity(2)
        XCTAssertNotNil(setup.signIn(for: first) { true })
        XCTAssertEqual(rememberedProtonChoice(in: setup), first)

        setup.clearChoiceAccount()
        XCTAssertNil(rememberedProtonChoice(in: setup))
        try await setup.disconnect(for: first)
        XCTAssertNil(rememberedProtonChoice(in: setup))

        setup.start(for: next)
        XCTAssertEqual(rememberedProtonChoice(in: setup), next)
    }

    @MainActor
    func testProtonAccountSignOutLeavesChoiceClearedWhenSessionRemovalFails() async {
        let failure = ProtonSession.Failure.unavailable(-1)
        let setup = protonSetupForChoiceTest(read: { Data("invalid session record".utf8) }, remove: { throw failure })
        let account = protonIdentity(1)
        setup.start(for: account)
        XCTAssertEqual(rememberedProtonChoice(in: setup), account)

        setup.clearChoiceAccount()
        do {
            try await setup.disconnect(for: account)
            XCTFail("Expected the session storage error")
        } catch {
            XCTAssertEqual(error as? ProtonSession.Failure, failure)
        }

        XCTAssertNil(rememberedProtonChoice(in: setup))
    }

    @MainActor
    func testProtonDirectoryDisconnectKeepsAccountForLaterChoices() async throws {
        let setup = protonSetupForChoiceTest(read: { nil })
        let account = protonIdentity(1)
        setup.start(for: account)
        XCTAssertEqual(rememberedProtonChoice(in: setup), account)

        try await setup.disconnect(for: account)

        XCTAssertEqual(rememberedProtonChoice(in: setup), account)
    }

    @MainActor
    private func protonSetupForChoiceTest(read: @escaping @Sendable () -> Data?,
                                         remove: @escaping @Sendable () throws -> Void = {}) -> ProtonSetup {
        let auth = ProtonAuth(transport: { _ in
            XCTFail("Choice cleanup must not make a network request without a saved session")
            throw CancellationError()
        }, proof: { _, _ in throw CancellationError() })
        let store = ProtonSession(storage: .init(read: read, write: { _ in }, remove: remove))
        return ProtonSetup(enabled: true, plan: Proton(), auth: auth, store: store, directory: ProtonDirectory())
    }

    @MainActor
    private func rememberedProtonChoice(in setup: ProtonSetup) -> UUID? {
        // Inspect only the private UUID so the test can run with the production gate closed.
        Mirror(reflecting: setup).descendant("choiceAccount") as? UUID
    }

    func testSavedProtonChoiceRequiresMatchingEvidence() throws {
        typealias Policy = ProtonSourceIdentity
        let account = protonIdentity(1)
        let source = Policy.Saved(group: "protonDirect", source: .firstParty, plan: .paid, account: account)
        let place = Location(provider: "proton", group: "protonDirect", protonChoice: source)
        XCTAssertEqual(Policy.savedChoice(place, account: account), source)
        XCTAssertNil(Policy.savedChoice(place, account: protonIdentity(2)))

        var changed = place
        changed.provider = "proton-free"
        XCTAssertNil(Policy.savedChoice(changed, account: account))
        changed = place
        changed.group = nil
        XCTAssertNil(Policy.savedChoice(changed, account: account))
        changed.group = "NL-FREE#1"
        XCTAssertNil(Policy.savedChoice(changed, account: account))
        changed = place
        changed.protonChoice?.group = nil
        XCTAssertNil(Policy.savedChoice(changed, account: account))
        changed = place
        changed.group = "protonCatalogue"
        changed.protonChoice = .init(group: "protonCatalogue", source: .thirdParty, plan: .paid, account: account)
        XCTAssertNotEqual(place.favKey, changed.favKey)

        changed = place
        changed.pinned = Server(name: "NL-FREE#1", host: "peer.example", ip: "", publicKey: "", load: -1,
                               protonChoice: .init(group: "protonDirect", source: .firstParty, plan: .paid,
                                                   account: protonIdentity(2)))
        XCTAssertNil(Policy.savedChoice(changed, account: account))
        changed.pinned?.protonChoice = nil
        XCTAssertNil(Policy.savedChoice(changed, account: account))
        changed.pinned?.protonChoice = source
        XCTAssertEqual(Policy.savedChoice(changed, account: account), source)
    }

    func testPublishedProtonRefreshInvalidatesProofAndKeepsFavourite() throws {
        typealias Policy = ProtonSourceIdentity
        let account = protonIdentity(1)
        let scope = Policy.Scope(account: account, plan: .paid, source: .firstParty, sourceIncarnation: protonIdentity(2))
        let peer = try XCTUnwrap(F.catalog("protonvpn").first { $0.serverName == "DE#187" })
        let initial = ProtonCatalogue(authenticated: .init(scope: scope, entries: [peer], maxTier: 2), provider: "proton")
        var saved = ProtonSetup.location(initial.initialLocation, source: .firstParty, account: account)
        var pin = try Catalog.server(peer)
        pin.protonChoice = saved.protonChoice
        saved.pinned = pin
        let dir = ProtonDirectory()
        dir.publish(initial)
        let cached = try XCTUnwrap(dir.catalogue(for: account)?.servers(for: saved, limit: 1, forLink: true).first)
        XCTAssertTrue(dir.vouches(for: cached))
        XCTAssertNil(dir.catalogue(for: protonIdentity(3)))

        let refreshed = ProtonCatalogue(authenticated: initial.authenticated, provider: "proton")
        dir.publish(refreshed)
        XCTAssertFalse(dir.vouches(for: cached))
        let decoded = try JSONDecoder().decode(Location.self, from: JSONEncoder().encode(saved))
        XCTAssertEqual(decoded, saved)
        let current = try XCTUnwrap(dir.catalogue(for: account)?.servers(for: decoded, limit: 1, forLink: true).first)
        XCTAssertEqual(current.name, pin.name)
        XCTAssertTrue(dir.vouches(for: current))

        dir.publish(ProtonCatalogue(authenticated: .init(scope: scope, entries: [], maxTier: 2), provider: "proton"))
        XCTAssertEqual(dir.catalogue(for: account)?.servers(for: decoded, limit: 1), [])
        XCTAssertFalse(dir.vouches(for: current))
    }

    func testProtonSourceIdentity() throws {
        typealias Policy = ProtonSourceIdentity
        let tags: [(String, Policy.Source)] = [
            ("protonConfigured", .configured), ("protonDirect", .firstParty), ("protonCatalogue", .thirdParty)
        ]
        let mac = Policy.provenance(tag: nil, savedOn: .mac)
        let android = Policy.provenance(tag: nil, savedOn: .android)
        XCTAssertEqual(mac, .legacyMacSnapshot)
        XCTAssertEqual(android, .legacyAndroidUntagged)
        XCTAssertNotEqual(mac, android)
        for platform in [Policy.Platform.mac, .android] {
            XCTAssertNil(Policy.provenance(tag: "", savedOn: platform))
            XCTAssertNil(Policy.provenance(tag: "unrecognizedSource", savedOn: platform))
            for (tag, source) in tags {
                let provenance = Policy.provenance(tag: tag, savedOn: platform)
                XCTAssertEqual(provenance, .explicit(source))
                for plan in [Policy.Plan.free, .paid] {
                    let scope = Policy.Scope(account: protonIdentity(1), plan: plan, source: source,
                                             sourceIncarnation: protonIdentity(2))
                    let group = protonIdentity(3)
                    let place = protonIdentity(4)
                    let choice = try XCTUnwrap(Policy.Selection(scope: scope, provenance: provenance, group: group, place: place))
                    let fresh = Policy.Freshness(scope: scope, session: protonIdentity(5), listRevision: protonIdentity(6))
                    let listing = Policy.Listing(freshness: fresh, choices: [choice])
                    XCTAssertEqual(Policy.revalidate(choice, current: fresh, listing: listing)?.selection, choice)
                    XCTAssertNil(Policy.Selection(scope: scope, provenance: provenance, group: nil, place: place))
                    XCTAssertNil(Policy.Selection(scope: scope, provenance: mac, group: group, place: place))
                    XCTAssertNil(Policy.Selection(scope: scope, provenance: android, group: group, place: place))
                    XCTAssertNil(Policy.Selection(scope: scope, provenance: nil, group: group, place: place))
                }
            }
        }
    }

    func testProtonSourceIdentityRequiresUniqueExactGroupAndScope() throws {
        typealias Policy = ProtonSourceIdentity
        let account = protonIdentity(1)
        let sourceID = protonIdentity(2)
        let place = protonIdentity(3)
        let group = protonIdentity(4)
        let scope = Policy.Scope(account: account, plan: .free, source: .firstParty, sourceIncarnation: sourceID)
        let wanted = try XCTUnwrap(Policy.Selection(scope: scope, provenance: .explicit(.firstParty), group: group, place: place))
        let otherGroup = try XCTUnwrap(Policy.Selection(scope: scope, provenance: .explicit(.firstParty),
                                                        group: protonIdentity(5), place: place))
        let otherPlace = try XCTUnwrap(Policy.Selection(scope: scope, provenance: .explicit(.firstParty),
                                                        group: group, place: protonIdentity(10)))
        XCTAssertNotEqual(wanted, otherGroup, "Two groups can display the same place")
        XCTAssertNotEqual(wanted, otherPlace)
        let current = Policy.Freshness(scope: scope, session: protonIdentity(6), listRevision: protonIdentity(7))
        let complete = Policy.Listing(freshness: current, choices: [otherGroup, otherPlace, wanted])
        XCTAssertEqual(Policy.revalidate(wanted, current: current, listing: complete)?.selection, wanted)
        XCTAssertNil(Policy.revalidate(wanted, current: current, listing: .init(freshness: current, choices: [otherGroup])))
        XCTAssertNil(Policy.revalidate(wanted, current: current, listing: .init(freshness: current, choices: [otherPlace])))
        XCTAssertNil(Policy.revalidate(wanted, current: current, listing: .init(freshness: current, choices: [wanted, wanted])))
        XCTAssertNil(Policy.Selection(scope: scope, provenance: .explicit(.configured), group: group, place: place))

        let replacements: [Policy.Scope] = [
            .init(account: protonIdentity(8), plan: .free, source: .firstParty, sourceIncarnation: sourceID),
            .init(account: account, plan: .free, source: .firstParty, sourceIncarnation: protonIdentity(9)),
            .init(account: account, plan: .paid, source: .firstParty, sourceIncarnation: sourceID),
            .init(account: account, plan: .free, source: .thirdParty, sourceIncarnation: sourceID)
        ]
        for changed in replacements {
            let samePlace = try XCTUnwrap(Policy.Selection(scope: changed, provenance: .explicit(changed.source),
                                                           group: group, place: place))
            let fresh = Policy.Freshness(scope: changed, session: current.session, listRevision: current.listRevision)
            let listing = Policy.Listing(freshness: fresh, choices: [samePlace])
            XCTAssertNotEqual(wanted, samePlace)
            XCTAssertNil(Policy.revalidate(wanted, current: fresh, listing: listing))
            let staleEntry = Policy.Listing(freshness: fresh, choices: [wanted])
            XCTAssertNil(Policy.revalidate(wanted, current: fresh, listing: staleEntry))
            XCTAssertEqual(Policy.revalidate(samePlace, current: fresh, listing: listing)?.selection, samePlace)
        }
    }

    func testProtonSourceIdentityRefreshRetainsFavouriteAndRejectsOldCache() throws {
        typealias Policy = ProtonSourceIdentity
        let scope = Policy.Scope(account: protonIdentity(1), plan: .paid, source: .firstParty, sourceIncarnation: protonIdentity(2))
        let favourite = try XCTUnwrap(Policy.Selection(scope: scope, provenance: .explicit(.firstParty),
                                                       group: protonIdentity(3), place: protonIdentity(4)))
        let original = Policy.Freshness(scope: scope, session: protonIdentity(5), listRevision: protonIdentity(6))
        let refreshed = Policy.Freshness(scope: scope, session: original.session, listRevision: protonIdentity(7))
        let signedInAgain = Policy.Freshness(scope: scope, session: protonIdentity(8), listRevision: refreshed.listRevision)
        let first = Policy.Listing(freshness: original, choices: [favourite])
        let updated = Policy.Listing(freshness: refreshed, choices: [favourite])
        let newSession = Policy.Listing(freshness: signedInAgain, choices: [favourite])
        let oldCache = try XCTUnwrap(Policy.revalidate(favourite, current: original, listing: first))
        let refreshedCache = try XCTUnwrap(Policy.revalidate(favourite, current: refreshed, listing: updated))
        let newCache = try XCTUnwrap(Policy.revalidate(favourite, current: signedInAgain, listing: newSession))
        XCTAssertEqual(oldCache.selection, refreshedCache.selection)
        XCTAssertEqual(refreshedCache.selection, newCache.selection)
        XCTAssertNotEqual(oldCache, refreshedCache)
        XCTAssertNotEqual(refreshedCache, newCache)
        XCTAssertNil(Policy.revalidate(favourite, current: refreshed, listing: first))
        XCTAssertNil(Policy.revalidate(favourite, current: signedInAgain, listing: updated))
        XCTAssertNil(Policy.revalidate(favourite, current: nil, listing: newSession))
        XCTAssertNil(Policy.revalidate(favourite, current: signedInAgain, listing: nil))
    }

    /// A configured favourite saved before a group was recorded stays ungrouped. Proton spells display names like
    /// groups ("NL-FREE#1", "Secure Core CH-NL"), so each name is fed to both places a caller could read one: the
    /// saved tag, and a group spelled out of the name. Neither is evidence, and every record keeps what it was given.
    func testConfiguredFavouriteWithoutGroupIsNotGroupedAndNeverInventsOne() throws {
        typealias Policy = ProtonSourceIdentity
        let names = ["NL-FREE#1", "Secure Core CH-NL", "CH-IS#4", "NL#12", "nl-free#1", "SE-STOCKHOLM"]
        let provedGroup = protonIdentity(20)
        let place = protonIdentity(21)
        let session = protonIdentity(22)
        let revision = protonIdentity(23)

        /// The step a caller takes with a saved record: read its tag for provenance, and hand the model the group
        /// it holds. A display name can only arrive as that tag, or as a group spelled from it.
        func select(_ scope: Policy.Scope, tag: String?, group: UUID?,
                    on platform: Policy.Platform = .mac) -> Policy.Selection? {
            Policy.Selection(scope: scope, provenance: Policy.provenance(tag: tag, savedOn: platform),
                             group: group, place: place)
        }

        for name in names {
            let spelled = groupSpelled(from: name)
            XCTAssertNotEqual(spelled, provedGroup, "\(name) spells a group of its own")
            XCTAssertNotEqual(spelled, place, "\(name) spells a group, not the place")
            for platform in [Policy.Platform.mac, .android] {
                XCTAssertNil(Policy.provenance(tag: name, savedOn: platform), "\(name) is a server name, not a source tag")
            }
            for plan in [Policy.Plan.free, .paid] {
                let scope = Policy.Scope(account: protonIdentity(1), plan: plan, source: .configured,
                                         sourceIncarnation: protonIdentity(2))
                // Every stored field is the one the record holds: swapping two would describe another identity.
                let evidenced = try XCTUnwrap(select(scope, tag: "protonConfigured", group: provedGroup),
                                              "A recorded group selects the \(name) favourite")
                XCTAssertEqual(evidenced.scope, scope)
                XCTAssertEqual(evidenced.group, provedGroup, "The group beside \(name) stays the group")
                XCTAssertEqual(evidenced.place, place, "The place beside \(name) stays the place")

                // Without a recorded group the favourite stays ungrouped, whatever its name spells. A saved record
                // whose tag slot holds the display name supplies no provenance either.
                XCTAssertNil(select(scope, tag: "protonConfigured", group: nil), "\(name) has no recorded group")
                XCTAssertNil(select(scope, tag: name, group: nil), "\(name) is not a group")
                for platform in [Policy.Platform.mac, .android] {
                    XCTAssertNil(select(scope, tag: name, group: provedGroup, on: platform),
                                 "\(name) is not provenance")
                }

                // A group spelled from the name, or taken from the place, is a different identity: a fallback that
                // invented one could never pass for the record's own.
                let guessed = try XCTUnwrap(select(scope, tag: "protonConfigured", group: spelled))
                XCTAssertEqual(guessed.scope, scope)
                XCTAssertEqual(guessed.group, spelled, "The group spelled from \(name) stays what it was given")
                XCTAssertEqual(guessed.place, place, "The group spelled from \(name) never becomes the place")
                XCTAssertNotEqual(guessed, evidenced, "A group spelled from \(name) is not the recorded one")
                let fromPlace = try XCTUnwrap(select(scope, tag: "protonConfigured", group: place))
                XCTAssertEqual(fromPlace.group, place)
                XCTAssertEqual(fromPlace.place, place)
                XCTAssertNotEqual(fromPlace, evidenced)

                let fresh = Policy.Freshness(scope: scope, session: session, listRevision: revision)
                let listing = Policy.Listing(freshness: fresh, choices: [evidenced])
                XCTAssertEqual(Policy.revalidate(evidenced, current: fresh, listing: listing)?.selection, evidenced)
                XCTAssertNil(Policy.revalidate(guessed, current: fresh, listing: listing),
                             "A group guessed from \(name) finds no server in the record's listing")

                // Nor does an untagged route or a restored legacy pin supply the group.
                let untagged: [Policy.Provenance?] = [nil, .legacyMacSnapshot, .legacyAndroidUntagged]
                for provenance in untagged {
                    XCTAssertNil(Policy.Selection(scope: scope, provenance: provenance, group: provedGroup, place: place))
                }
            }
            let otherSource = Policy.Scope(account: protonIdentity(1), plan: .free, source: .firstParty,
                                          sourceIncarnation: protonIdentity(2))
            XCTAssertNil(select(otherSource, tag: "protonConfigured", group: provedGroup),
                         "Another source's provenance never groups a configured favourite")
        }
    }

    /// The model defines no canonicalisation: a tag differing only by surrounding whitespace or case is unrecognised,
    /// and a pin from one account, plan, source and incarnation pair never answers another pair's listing.
    func testSourceIdentityRejectsWhitespaceAndCrossPairScopes() throws {
        typealias Policy = ProtonSourceIdentity
        let tags: [(String, Policy.Source)] = [
            ("protonConfigured", .configured), ("protonDirect", .firstParty), ("protonCatalogue", .thirdParty)
        ]
        for (tag, _) in tags {
            let variants = [" \(tag)", "\(tag) ", "\t\(tag)", "\n\(tag)", "\(tag)\n", tag.uppercased(), tag.lowercased(),
                            tag.prefix(1).uppercased() + tag.dropFirst()]
            for variant in variants {
                XCTAssertNotEqual(variant, tag, "The variant has to differ from the tag it imitates")
                for platform in [Policy.Platform.mac, .android] {
                    XCTAssertNil(Policy.provenance(tag: variant, savedOn: platform),
                                 "\(variant.debugDescription) is neither trimmed nor case-folded into \(tag)")
                }
            }
        }

        let plans: [Policy.Plan] = [.free, .paid]
        let sources: [Policy.Source] = [.configured, .firstParty, .thirdParty]
        var scopes: [Policy.Scope] = []
        for account in [protonIdentity(1), protonIdentity(2)] {
            for plan in plans {
                for source in sources {
                    for incarnation in [protonIdentity(3), protonIdentity(4)] {
                        scopes.append(Policy.Scope(account: account, plan: plan, source: source, sourceIncarnation: incarnation))
                    }
                }
            }
        }
        let group = protonIdentity(5)
        let place = protonIdentity(6)
        let session = protonIdentity(7)
        let revision = protonIdentity(8)
        let pins = scopes.map { scope in
            Policy.Selection(scope: scope, provenance: .explicit(scope.source), group: group, place: place)
        }
        XCTAssertEqual(Set(pins.compactMap { $0 }).count, scopes.count, "Every pair is its own identity")
        for (index, scope) in scopes.enumerated() {
            let pin = try XCTUnwrap(pins[index], "A proven group enters the grouped path")
            let current = Policy.Freshness(scope: scope, session: session, listRevision: revision)
            XCTAssertEqual(Policy.revalidate(pin, current: current, listing: .init(freshness: current, choices: [pin]))?.selection, pin)
            for (otherIndex, other) in scopes.enumerated() where otherIndex != index {
                XCTAssertNotEqual(pin, pins[otherIndex], "Pair \(index) and pair \(otherIndex) are different identities")
                let otherFresh = Policy.Freshness(scope: other, session: session, listRevision: revision)
                let otherPin = try XCTUnwrap(pins[otherIndex], "A proven group enters pair \(otherIndex)'s grouped path")
                let otherOnly = Policy.Listing(freshness: otherFresh, choices: [otherPin])
                let both = Policy.Listing(freshness: otherFresh, choices: [pin, otherPin])
                XCTAssertNil(Policy.revalidate(pin, current: otherFresh, listing: otherOnly),
                             "Pair \(otherIndex)'s server never answers pair \(index)'s pin")
                XCTAssertNil(Policy.revalidate(pin, current: otherFresh, listing: both))
            }
        }
    }

    func testProtonRouteRequiresTheSelectedSource() throws {
        typealias Policy = ProtonSourceIdentity
        let sources: [Policy.Source] = [.configured, .firstParty, .thirdParty]
        for plan in [Policy.Plan.free, .paid] {
            for candidate in sources {
                let selection = try protonSelection(candidate, plan: plan)
                for accountSource in sources {
                    let expected: Policy.Usability = candidate == accountSource
                        ? .usable : .blockedUntilReselected(.sourceMismatch)
                    XCTAssertEqual(Policy.usable(selection: selection, accountSource: accountSource,
                                                  provenance: .explicit(candidate)), expected,
                                   "\(plan): \(candidate) route under \(accountSource) account")
                }
            }
        }
    }

    func testProtonViaEntryRequiresItsOwnSelectedSource() throws {
        typealias Policy = ProtonSourceIdentity
        let exit = try protonSelection(.firstParty, plan: .paid)
        let entry = try protonSelection(.thirdParty, plan: .paid)
        XCTAssertEqual(Policy.usable(selection: exit, accountSource: .firstParty, provenance: .explicit(.firstParty)), .usable)
        XCTAssertEqual(Policy.usable(selection: entry, accountSource: .firstParty, provenance: .explicit(.thirdParty)),
                       .blockedUntilReselected(.sourceMismatch))
        XCTAssertEqual(Policy.usable(selection: entry, accountSource: .thirdParty, provenance: .explicit(.thirdParty)), .usable)
    }

    func testProtonLegacyMacSnapshotStaysUsableOnlyOnItsOwnSource() throws {
        typealias Policy = ProtonSourceIdentity
        let unmarked = Policy.provenance(tag: nil, savedOn: .mac)
        XCTAssertEqual(Policy.usable(selection: nil, accountSource: .thirdParty, provenance: unmarked), .usable)
        for other in [Policy.Source.firstParty, .configured] {
            XCTAssertEqual(Policy.usable(selection: nil, accountSource: other, provenance: unmarked),
                           .blockedUntilReselected(.sourceMismatch))
        }
        let grouped = try protonSelection(.thirdParty, plan: .paid)
        XCTAssertEqual(Policy.usable(selection: grouped, accountSource: .thirdParty, provenance: unmarked),
                       .blockedUntilReselected(.sourceMismatch))
    }

    func testProtonRestoredAndroidUntaggedChoiceNeedsReselection() throws {
        typealias Policy = ProtonSourceIdentity
        let unmarked = Policy.provenance(tag: nil, savedOn: .android)
        for source in [Policy.Source.configured, .firstParty, .thirdParty] {
            XCTAssertEqual(Policy.usable(selection: nil, accountSource: source, provenance: unmarked),
                           .blockedUntilReselected(.legacyAndroidUntagged))
        }
        let reselected = try protonSelection(.firstParty, plan: .free)
        XCTAssertEqual(Policy.usable(selection: reselected, accountSource: .firstParty,
                                     provenance: Policy.provenance(tag: "protonDirect", savedOn: .android)), .usable)
        XCTAssertEqual(Policy.usable(selection: reselected, accountSource: .firstParty, provenance: unmarked),
                       .blockedUntilReselected(.legacyAndroidUntagged))
    }

    func testProtonSourceGateBlocksMissingOrContradictoryEvidence() throws {
        typealias Policy = ProtonSourceIdentity
        let direct = try protonSelection(.firstParty, plan: .free)
        XCTAssertEqual(Policy.usable(selection: direct, accountSource: nil, provenance: .explicit(.firstParty)),
                       .blockedUntilReselected(.unknownAccountSource))
        XCTAssertEqual(Policy.usable(selection: nil, accountSource: nil, provenance: .legacyMacSnapshot),
                       .blockedUntilReselected(.unknownAccountSource))
        for platform in [Policy.Platform.mac, .android] {
            let unknown = Policy.provenance(tag: "unrecognizedSource", savedOn: platform)
            XCTAssertEqual(Policy.usable(selection: direct, accountSource: .firstParty, provenance: unknown),
                           .blockedUntilReselected(.unknownProvenance))
            XCTAssertEqual(Policy.usable(selection: nil, accountSource: .thirdParty, provenance: unknown),
                           .blockedUntilReselected(.unknownProvenance))
        }
        XCTAssertEqual(Policy.usable(selection: nil, accountSource: .firstParty, provenance: .explicit(.firstParty)),
                       .blockedUntilReselected(.missingSelection))
        XCTAssertEqual(Policy.usable(selection: direct, accountSource: .thirdParty, provenance: .explicit(.thirdParty)),
                       .blockedUntilReselected(.sourceMismatch))
        XCTAssertEqual(Policy.usable(selection: direct, accountSource: .firstParty, provenance: .explicit(.thirdParty)),
                       .blockedUntilReselected(.sourceMismatch))
    }

    func testProtonLocationGateUsesSavedGroupAndSelectedSource() throws {
        typealias Policy = ProtonSourceIdentity
        let tags: [(String, Policy.Source)] = [
            ("protonCatalogue", .thirdParty), ("protonDirect", .firstParty), ("protonConfigured", .configured)
        ]
        for (provider, plan) in [("proton", Policy.Plan.paid), ("proton-free", .free)] {
            for (tag, source) in tags {
                let route = Route(id: "exit", loc: Location(provider: provider, group: tag))
                let selection = try protonSelection(source, plan: plan)
                let listing = protonListing(selection)
                for (_, selectedSource) in tags {
                    let expected: Policy.Usability = selectedSource == source
                        ? .usable : .blockedUntilReselected(.sourceMismatch)
                    XCTAssertEqual(Policy.usable(location: route.loc, selection: selection, accountSource: selectedSource,
                                                 current: listing.freshness, listing: listing), expected)
                }
                let otherPlan = try protonSelection(source, plan: plan == .free ? .paid : .free)
                let otherListing = protonListing(otherPlan)
                XCTAssertEqual(Policy.usable(location: route.loc, selection: otherPlan, accountSource: source,
                                             current: otherListing.freshness, listing: otherListing),
                               .blockedUntilReselected(.providerPlanMismatch))
                var otherProvider = route.loc
                otherProvider.provider = "nord"
                XCTAssertEqual(Policy.usable(location: otherProvider, selection: selection, accountSource: source,
                                             current: listing.freshness, listing: listing),
                               .blockedUntilReselected(.providerPlanMismatch))
            }
        }
    }

    func testProtonLocationGateChecksViaEntryIndependently() throws {
        typealias Policy = ProtonSourceIdentity
        let entry = Route(id: "entry", loc: Location(provider: "proton-free", group: "protonCatalogue"))
        let exit = Route(id: "exit", loc: Location(provider: "proton", group: "protonDirect"), via: entry.id)
        let setup = Setup(routes: [entry, exit], defaultRoute: exit.id)
        let via = try XCTUnwrap(setup.route(try XCTUnwrap(exit.via)))
        let direct = try protonSelection(.firstParty, plan: .paid)
        let catalogue = try protonSelection(.thirdParty, plan: .free)
        let exitList = protonListing(direct)
        let entryList = protonListing(catalogue)
        XCTAssertEqual(Policy.usable(location: exit.loc, selection: direct, accountSource: .firstParty,
                                     current: exitList.freshness, listing: exitList), .usable)
        XCTAssertEqual(Policy.usable(location: via.loc, selection: catalogue, accountSource: .firstParty,
                                     current: entryList.freshness, listing: entryList),
                       .blockedUntilReselected(.sourceMismatch))
        XCTAssertEqual(Policy.usable(location: via.loc, selection: catalogue, accountSource: .thirdParty,
                                     current: entryList.freshness, listing: entryList), .usable)
    }

    func testProtonLocationGateRejectsStaleOrAmbiguousEvidence() throws {
        typealias Policy = ProtonSourceIdentity
        var location = Location(provider: "proton", country: "protonDirect", group: "protonDirect")
        let selection = try protonSelection(.firstParty, plan: .paid)
        let fresh = protonListing(selection).freshness
        let stale = Policy.Freshness(scope: fresh.scope, session: fresh.session, listRevision: protonIdentity(22))
        let otherPlace = try XCTUnwrap(Policy.Selection(scope: fresh.scope, provenance: .explicit(.firstParty),
                                                        group: selection.group, place: protonIdentity(23)))
        for listing: Policy.Listing? in [nil, .init(freshness: stale, choices: [selection]),
                                         .init(freshness: fresh, choices: [otherPlace]),
                                         .init(freshness: fresh, choices: [selection, selection])] {
            XCTAssertEqual(Policy.usable(location: location, selection: selection, accountSource: .firstParty,
                                         current: fresh, listing: listing), .blockedUntilReselected(.unverifiedSelection))
        }
        let listing = protonListing(selection)
        XCTAssertEqual(Policy.usable(location: location, selection: selection, accountSource: .firstParty,
                                     current: nil, listing: listing), .blockedUntilReselected(.unverifiedSelection))
        XCTAssertEqual(Policy.usable(location: location, selection: selection, accountSource: nil,
                                     current: fresh, listing: listing), .blockedUntilReselected(.unknownAccountSource))
        for tag in ["", "protonDirect ", "NL-FREE#1"] {
            location.group = tag
            XCTAssertEqual(Policy.usable(location: location, selection: selection, accountSource: .firstParty,
                                         current: fresh, listing: listing), .blockedUntilReselected(.unknownProvenance))
        }
    }

    func testProtonLocationGateKeepsUntaggedMacRoutesWhileCatalogueIsSelected() {
        typealias Policy = ProtonSourceIdentity
        for provider in ["proton", "proton-free"] {
            let location = Location(provider: provider)
            XCTAssertEqual(Policy.usable(location: location, selection: nil, accountSource: .thirdParty,
                                         current: nil, listing: nil), .usable)
            for source in [Policy.Source.firstParty, .configured] {
                XCTAssertEqual(Policy.usable(location: location, selection: nil, accountSource: source,
                                             current: nil, listing: nil), .blockedUntilReselected(.sourceMismatch))
            }
        }
        XCTAssertEqual(Policy.usable(location: Location(provider: "nord"), selection: nil, accountSource: .thirdParty,
                                     current: nil, listing: nil), .blockedUntilReselected(.providerPlanMismatch))
    }

    func testProtonLocationGateAfterFormat8BackupRoundTrip() throws {
        typealias Policy = ProtonSourceIdentity
        let tags: [(String, Policy.Source)] = [
            ("protonCatalogue", .thirdParty), ("protonDirect", .firstParty), ("protonConfigured", .configured)
        ]
        let routes = tags.map { tag, _ in Route(id: tag, loc: Location(provider: "proton", group: tag)) }
        let setup = Setup(routes: routes, defaultRoute: routes[0].id, opts: ["mullvad": ["disguise": "on"]])
        let data = Backup.export(setup, app: "1.4.9", created: Date(timeIntervalSince1970: 0), keys: false)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Setup.format, 8)
        XCTAssertEqual((json["mac"] as? [String: Any])?["version"] as? Int, 8)
        let restored = try Backup.read(data).setup
        for (tag, source) in tags {
            let location = try XCTUnwrap(restored.route(tag)?.loc)
            XCTAssertEqual(location.group, tag)
            XCTAssertEqual(Policy.usable(location: location, selection: nil, accountSource: source,
                                         current: nil, listing: nil), .blockedUntilReselected(.missingSelection))
            let selection = try protonSelection(source, plan: .paid)
            let listing = protonListing(selection)
            XCTAssertEqual(Policy.usable(location: location, selection: selection, accountSource: source,
                                         current: listing.freshness, listing: listing), .usable)
        }
    }

    private func protonListing(_ selection: ProtonSourceIdentity.Selection) -> ProtonSourceIdentity.Listing {
        let freshness = ProtonSourceIdentity.Freshness(scope: selection.scope, session: protonIdentity(20),
                                                       listRevision: protonIdentity(21))
        return .init(freshness: freshness, choices: [selection])
    }

    private func protonSelection(_ source: ProtonSourceIdentity.Source, plan: ProtonSourceIdentity.Plan) throws
        -> ProtonSourceIdentity.Selection {
        let scope = ProtonSourceIdentity.Scope(account: protonIdentity(1), plan: plan, source: source,
                                               sourceIncarnation: protonIdentity(2))
        return try XCTUnwrap(ProtonSourceIdentity.Selection(scope: scope, provenance: .explicit(source),
                                                            group: protonIdentity(3), place: protonIdentity(4)))
    }

    private func protonIdentity(_ last: UInt8) -> UUID {
        UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last))
    }

    /// The group identity a caller would spell out of a display name: one per name, and apart from the recorded
    /// identities above, which all start with a zero byte.
    private func groupSpelled(from name: String) -> UUID {
        var b = [UInt8](repeating: 0, count: 16)
        for (index, byte) in name.utf8.prefix(16).enumerated() { b[index] = byte }
        b[0] = 0xFF
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                           b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }

    func testProtonDropsSecureCoreAndTor() throws {
        let raw = try F.catalog("protonvpn")
        let kept = Proton().filtered(raw)
        XCTAssertTrue(raw.contains { ($0.serverName ?? "").contains(/^(CH|IS|SE)-[A-Z]{2}#/) })
        XCTAssertFalse(kept.isEmpty)
        XCTAssertLessThan(kept.count, raw.count)
        XCTAssertFalse(kept.contains { ($0.serverName ?? "").contains(/^(CH|IS|SE)-[A-Z]{2}#/) || ($0.serverName ?? "").hasSuffix("-TOR") })
        XCTAssertTrue(Catalog.countries(kept).allSatisfy { F.iso.contains($0.code) && $0.serverCount > 0 })
    }

    func testProtonBareKeyConnectsToCountryAndCity() async throws {
        let p = F.proton()
        let a = try await F.signed(p)
        let entries = try p.filtered(F.catalog("protonvpn"))
        let l = try F.wg(await p.link(Location(provider: p.id, countryCode: "DE", country: "Germany"), a) { entries })
        XCTAssertTrue(entries.filter { $0.place == "Germany" }.compactMap(\.ipv4).contains(l.server.ip))
        XCTAssertEqual(l.server.publicKey, l.peer.publicKey)
        XCTAssertEqual(l.peer.address, ["10.2.0.2/32"])
        XCTAssertEqual(l.peer.dns, ["10.2.0.1"])
        XCTAssertEqual(l.peer.endpoint, "\(l.server.ip):51820")
        XCTAssertEqual(l.peer.allowedIps, ["0.0.0.0/0"])
        XCTAssertNil(l.peer.presharedKey)
        XCTAssertEqual(l.peer.privateKey, F.priv)
        let byCode = try F.wg(await p.link(Location(provider: p.id, countryCode: "DE"), a) { entries })
        XCTAssertEqual(byCode.server.country, "DE")
        let city = try F.cityLoc(p.id, entries)
        let lc = try F.wg(await p.link(city, a) { entries })
        XCTAssertEqual(lc.server.city, city.region)
        XCTAssertTrue(entries.contains { $0.ipv4 == lc.server.ip && $0.place == city.country })
    }

    func testProtonFreeOffersOnlyFreeServers() async throws {
        let raw = try F.catalog("protonvpn").map { var e = $0; if e.place == "Austria" { e.free = true }; return e }
        let p = F.protonFree()
        let free = p.filtered(raw)
        XCTAssertFalse(free.isEmpty)
        XCTAssertTrue(free.allSatisfy { $0.free && $0.place == "Austria" })
        XCTAssertTrue(Set(Proton().filtered(raw)).isSuperset(of: free))
        XCTAssertTrue(Proton().filtered(raw).contains { !$0.free })
        XCTAssertEqual(Catalog.countries(free).map(\.name), ["Austria"])
        XCTAssertEqual(p.id, "proton-free"); XCTAssertEqual(p.name, "Proton VPN Free")
        XCTAssertEqual(Proton().id, "proton"); XCTAssertTrue(p.help.contains("free-vpn/server"))
        let a = try await F.signed(p)
        let l = try F.wg(await p.link(Location(provider: p.id, countryCode: "AT"), a) { free })
        XCTAssertEqual(l.server.country, "AT")
        await F.rejects("No Proton VPN Free server for Germany") {
            _ = try await p.link(Location(provider: p.id, country: "Germany"), a) { free }
        }
    }

    func testProtonConfOverridesDefaults() async throws {
        let a = try await F.signed(Proton(), F.conf("10.2.0.2/32, 2a07:b944::2:2/128", extra: "MTU = 1400"))
        XCTAssertEqual(a.privateKey, F.priv); XCTAssertEqual(a.address, ["10.2.0.2/32"])
        XCTAssertEqual(a.dns, ["10.2.0.1"]); XCTAssertEqual(a.mtu, 1400)
        let b = try await F.signed(Proton(), F.conf("10.3.0.2/32", dns: "10.3.0.1"))
        XCTAssertEqual(b.address, ["10.3.0.2/32"]); XCTAssertEqual(b.dns, ["10.3.0.1"]); XCTAssertEqual(b.mtu, 1420)
    }

    func testProtonPinnedServerNeedsNoList() async throws {
        let p = F.proton()
        let entries = try p.filtered(F.catalog("protonvpn"))
        let a = try await F.signed(p)
        let sv = try await p.link(Location(provider: p.id, country: "Germany"), a) { entries }.server
        let l = try F.wg(await p.link(Location(provider: p.id, pinned: sv), a) { throw Fail("offline") })
        XCTAssertEqual(l.server, sv)
        XCTAssertEqual(l.peer.endpoint, "\(sv.ip):51820")
    }

    func testBadKeysAreRejected() async {
        for p: any KeyProvider in [Proton(), ProtonFree(), F.surfshark(), F.air()] {
            for bad in ["", "hello", String(repeating: "a", count: 64), String(F.priv.dropLast()),
                        "!" + F.priv.dropFirst(), F.conf().replacingOccurrences(of: F.priv, with: "short"),
                        F.conf().replacingOccurrences(of: "[Peer]", with: "")] {
                await F.rejects { _ = try await p.signIn(["key": bad]) }
            }
        }
    }

    func testSurfsharkLiveListHasCountriesKeysAndNoIps() throws {
        let entries = try Surfshark.parse(Fixture.data("surfshark_clusters.json"))
        XCTAssertFalse(entries.isEmpty)
        XCTAssertTrue(entries.allSatisfy { $0.ips.isEmpty && $0.hostname.hasSuffix(".prod.surfshark.com") && $0.wgpubkey?.count == 44 })
        let cs = Catalog.countries(entries)
        XCTAssertTrue(cs.contains { $0.name == "Netherlands" && $0.code == "NL" && $0.cities.contains { $0.name == "Amsterdam" } })
        XCTAssertTrue(cs.allSatisfy { F.iso.contains($0.code) })
    }

    func testSurfsharkUsesCatalogueForChosenHost() async throws {
        let entries = try Surfshark.parse(Fixture.data("surfshark_clusters.json"))
        let cat = try F.catalog("surfshark")
        var p = F.surfshark()
        p.catalogue = { cat }
        let a = try await F.signed(p)
        let l = try F.wg(await p.link(Location(provider: p.id, country: "Netherlands"), a) { entries })
        XCTAssertTrue(cat.contains { $0.hostname == l.server.host && $0.ips.contains(l.server.ip) })
        XCTAssertEqual(l.peer.endpoint, "\(l.server.ip):51820")
        XCTAssertEqual(l.peer.address, ["10.14.0.2/16"])
        XCTAssertEqual(l.peer.dns, ["162.252.172.57", "149.154.159.92"])
        XCTAssertEqual(l.peer.mtu, 1280)
        XCTAssertEqual(l.peer.publicKey, entries.first { $0.hostname == l.server.host }?.wgpubkey)
        let byCode = try await p.link(Location(provider: p.id, countryCode: "DE"), a) { entries }
        XCTAssertEqual(byCode.server.country, "DE")
        let city = try F.cityLoc(p.id, entries)
        let lc = try await p.link(city, a) { entries }
        XCTAssertEqual(lc.server.city, city.region)
    }

    func testSurfsharkFallsBackToSameLocationWithoutStaticIps() async throws {
        let entries = try Surfshark.parse(Fixture.data("surfshark_clusters.json"))
        let cat = try F.catalog("surfshark") + [Catalog.Entry(vpn: "wireguard", country: "Germany", city: "Frankfurt",
                    hostname: "de-fra-st001.prod.surfshark.com", wgpubkey: F.key, ips: ["5.5.5.5"])]
        var p = F.surfshark()
        p.catalogue = { cat }
        let a = try await F.signed(p)
        let l = try F.wg(await p.link(Location(provider: p.id, country: "Germany"), a) { entries })
        XCTAssertTrue(Surfshark.fallback(cat).filter { $0.place == "Germany" }.flatMap(\.ips).contains(l.server.ip))
        XCTAssertEqual(l.server.country, "DE"); XCTAssertNotEqual(l.server.ip, "5.5.5.5")
        let city = try F.cityLoc(p.id, Surfshark.fallback(cat))
        let lc = try await p.link(city, a) { entries }
        XCTAssertEqual(lc.server.city, city.region); XCTAssertEqual(lc.server.country, city.countryCode)
    }

    func testSurfsharkSkipsHostsWithoutCatalogueAddresses() async throws {
        let entries = try Surfshark.parse(Fixture.data("surfshark_clusters.json"))
        let wanted = try XCTUnwrap(entries.last { $0.place == "Germany" })
        var p = F.surfshark()
        p.catalogue = { [Catalog.Entry(hostname: wanted.hostname, ips: ["198.51.100.9"])] }
        let a = try await F.signed(p)
        let l = try F.wg(await p.link(Location(provider: p.id, country: "Germany"), a) { entries })
        XCTAssertEqual(l.peer.endpoint, "198.51.100.9:51820")
        var q = F.surfshark()
        q.catalogue = { throw Fail("offline") }
        await F.rejects("No Surfshark server for Germany") {
            _ = try await q.link(Location(provider: q.id, country: "Germany"), a) { entries }
        }
    }

    func testSurfsharkCatalogueFallbackHasIpsAndNoStaticServers() async throws {
        let raw = try F.catalog("surfshark") + [Catalog.Entry(vpn: "wireguard", country: "Germany",
                    hostname: "de-fra-st001.prod.surfshark.com", wgpubkey: F.key, ips: ["5.5.5.5"])]
        let kept = Surfshark.fallback(raw)
        XCTAssertEqual(kept, raw.filter { !$0.hostname.contains(/-st\d+\./) })
        var p = F.surfshark()
        p.catalogue = { XCTFail("Addresses already present"); return [] }
        let a = try await F.signed(p)
        let l = try F.wg(await p.link(Location(provider: p.id, country: "Netherlands"), a) { kept })
        XCTAssertTrue(kept.filter { $0.place == "Netherlands" }.flatMap(\.ips).contains(l.server.ip))
        XCTAssertTrue(l.peer.endpoint.hasSuffix(":51820"))
    }

    func testSurfsharkConfIsUsedAsPasted() async throws {
        let p = F.surfshark()
        let a = try await F.signed(p, F.conf("10.14.0.2/16", dns: "162.252.172.57, 149.154.159.92", endpoint: "nl-ams.prod.surfshark.com:51820"))
        XCTAssertEqual(a.address, ["10.14.0.2/16"]); XCTAssertEqual(a.dns, p.defaultDns)
        XCTAssertEqual(a.port, 51820); XCTAssertEqual(a.mtu, 1280); XCTAssertNil(a.presharedKey)
        let b = try await F.signed(p, F.conf("10.64.222.21/16", dns: "1.1.1.1"))
        XCTAssertEqual(b.address, ["10.64.222.21/16"]); XCTAssertEqual(b.dns, ["1.1.1.1"])
    }

    func testAirvpnLiveListUsesHealthyIpv4Entries() throws {
        let entries = try AirVpn.parse(Fixture.data("airvpn_status.json"), serverKey: F.key)
        XCTAssertFalse(entries.isEmpty)
        XCTAssertTrue(entries.allSatisfy { $0.vpn == "wireguard" && $0.ips.count == 1 && $0.ipv4 != nil && $0.wgpubkey == F.key && $0.hostname.hasSuffix(".vpn.airdns.org") })
        let cs = Catalog.countries(entries)
        XCTAssertTrue(cs.contains { $0.name == "Netherlands" && $0.code == "NL" })
        XCTAssertTrue(cs.allSatisfy { F.iso.contains($0.code) })
        XCTAssertFalse(entries.compactMap(\.city).contains { $0.contains(",") })
        // `error` servers refuse connections and are left out; `warning` ones work and stay.
        let body = #"{"servers":[{"country_name":"Austria","country_code":"at","ip_v4_in1":"1.2.3.4","health":"error"},{"country_name":"Austria","country_code":"at","ip_v4_in1":"1.2.3.5","health":"ok"},{"country_name":"Austria","country_code":"at","ip_v4_in1":"1.2.3.6","health":"warning"}]}"#
        XCTAssertEqual(try AirVpn.parse(F.data(body), serverKey: F.key).flatMap(\.ips), ["1.2.3.5", "1.2.3.6"])
        // The second address is dialled as the "Entry address" option: a first one that isn't public never stands with it.
        for first in ["10.1.2.3", "entry.example", "1.2.3"] {
            let two = #"{"servers":[{"country_name":"Austria","country_code":"at","ip_v4_in1":"\#(first)","ip_v4_in3":"1.2.3.6","health":"ok"}]}"#
            XCTAssertEqual(try AirVpn.parse(F.data(two), serverKey: F.key).flatMap(\.ips), ["1.2.3.6"], first)
        }
    }

    func testAirvpnNeedsWholeConfAndPresharedKey() async throws {
        let p = F.air()
        await F.rejects("AirVPN needs the whole downloaded .conf file: it holds this device's address and preshared key") {
            _ = try await p.signIn(["key": F.priv])
        }
        await F.rejects("That AirVPN config has no PresharedKey line") { _ = try await p.signIn(["key": F.conf()]) }
        let a = try await F.signed(p, F.airConf)
        XCTAssertEqual(a.address, ["10.164.20.6/32"]); XCTAssertEqual(a.presharedKey, F.psk)
        XCTAssertEqual(a.publicKey, F.key); XCTAssertEqual(a.port, 1637); XCTAssertEqual(a.dns, ["10.128.0.1"])
    }

    func testAirvpnConnectsWithPresharedKeyOnPort1637() async throws {
        let p = F.air()
        let a = try await F.signed(p, F.airConf)
        let entries = try AirVpn.parse(Fixture.data("airvpn_status.json"), serverKey: F.key)
        let l = try F.wg(await p.link(Location(provider: p.id, country: "Netherlands"), a) { entries })
        XCTAssertTrue(entries.filter { $0.place == "Netherlands" }.compactMap(\.ipv4).contains(l.server.ip))
        XCTAssertEqual(l.peer.endpoint, "\(l.server.ip):1637")
        XCTAssertEqual(l.peer.presharedKey, F.psk); XCTAssertEqual(l.peer.publicKey, F.key)
        XCTAssertEqual(l.peer.address, ["10.164.20.6/32"]); XCTAssertEqual(l.peer.dns, ["10.128.0.1"])
        let byCode = try await p.link(Location(provider: p.id, countryCode: "NL"), a) { entries }
        XCTAssertEqual(byCode.server.country, "NL")
        let city = try F.cityLoc(p.id, entries)
        let lc = try await p.link(city, a) { entries }
        XCTAssertEqual(lc.server.city, city.region)
    }

    func testAirvpnCatalogueLinkUsesAccountKey() async throws {
        let p = F.air()
        let entries = try F.catalog("airvpn")
        let a = try await F.signed(p, F.airConf)
        let l = try F.wg(await p.link(Location(provider: p.id, country: "Germany"), a) { entries })
        XCTAssertEqual(l.peer.publicKey, F.key)
        XCTAssertTrue(l.peer.endpoint.hasSuffix(":1637"))
    }

    func testSingBoxAcceptsEveryLink() async throws {
        var surf = F.surfshark()
        surf.catalogue = { try F.catalog("surfshark") }
        let inputs: [(any KeyProvider, [Catalog.Entry], String, String)] = [
            (F.proton(), try Proton().filtered(F.catalog("protonvpn")), F.priv, "Germany"),
            (surf, try Surfshark.parse(Fixture.data("surfshark_clusters.json")), F.priv, "Netherlands"),
            (F.air(), try AirVpn.parse(Fixture.data("airvpn_status.json"), serverKey: F.key), F.airConf, "Germany"),
        ]
        for (p, entries, text, country) in inputs {
            let a = try await F.signed(p, text)
            for loc in [Location(provider: p.id, country: country), try F.cityLoc(p.id, entries)] {
                let l = try F.wg(await p.link(loc, a) { entries })
                try F.check(F.wgEndpoint(l.peer))
            }
        }
    }
}

extension KeyProvidersTests {
    func testProtonConfigFactsAndOldAccount() async throws {
        let p = Proton()
        let conf = "# VPN Accelerator = on\n# NetShield = 2\n# Moderate NAT = off\n# NAT-PMP (Port Forwarding) = off\n# Secret = ignored\n" + ProviderFixtures.conf()
        let blob = try await p.signIn(["key": conf])
        let facts = try await p.facts(blob)
        XCTAssertEqual(facts, "VPN Accelerator on · NetShield malware, ads and trackers · Moderate NAT off · Port forwarding off")
        let bare = try await p.signIn(["key": ProviderFixtures.priv])
        // The line copied from the file, with its name.
        for line in ["PrivateKey = \(ProviderFixtures.priv)", " privatekey=\(ProviderFixtures.priv)\n"] {
            let same = try await p.signIn(["key": line])
            XCTAssertEqual(same, bare)
        }
        let unknown = try await p.facts(bare)
        XCTAssertEqual(unknown, "Not known")
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(blob.utf8)) as? [String: Any])
        object.removeValue(forKey: "facts")
        let old = String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        let oldFacts = try await p.facts(old)
        XCTAssertEqual(oldFacts, "Not known")
    }
}

extension KeyProvidersTests {
    func testSurfsharkFixtureHostsAreUnique() throws {
        let entries = try Surfshark.parse(Fixture.data("surfshark_clusters.json"))
        XCTAssertEqual(Set(entries.map(\.hostname)).count, entries.count)
    }
}

extension KeyProvidersTests {
    /// A Proton account blob as today's app writes it: no `protonCatalogue` key at all.
    private var legacyProtonBlob: String {
        #"{"privateKey":"\#(ProviderFixtures.priv)","address":["10.2.0.2/32"],"dns":["10.2.0.1"],"port":51820,"mtu":1420,"publicKey":"\#(ProviderFixtures.key)","facts":{"NetShield":"2"}}"#
    }

    private func protonBlob(flag: Bool) -> String {
        #"{"privateKey":"\#(ProviderFixtures.priv)","address":["10.2.0.2/32"],"dns":["10.2.0.1"],"port":51820,"mtu":1420,"publicKey":"\#(ProviderFixtures.key)","facts":{"NetShield":"2"},"protonCatalogue":\#(flag)}"#
    }

    func testProtonBlobFromTodayHasNoFlagAndComesUpUnset() async throws {
        // A sign-in must not write a permission nobody gave: today's blob gains no key, so its bytes are what they were.
        let signedIn = try await Proton().signIn(["key": ProviderFixtures.conf()])
        let written = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(signedIn.utf8)) as? [String: Any])
        XCTAssertNil(written["protonCatalogue"])
        for blob in [signedIn, legacyProtonBlob] {
            let account = try Proton().keyAccount(blob)
            XCTAssertNil(account.protonCatalogue)
            XCTAssertEqual(try ProtonCatalogueFlag.state(blob), .unset)
            XCTAssertFalse(ProtonCatalogueFlag.enabled(blob))
        }
        // The older blob still decodes, field for field, with the new field absent.
        let account = try Proton().keyAccount(legacyProtonBlob)
        XCTAssertEqual(account.privateKey, ProviderFixtures.priv)
        XCTAssertEqual(account.address, ["10.2.0.2/32"])
        XCTAssertEqual(account.dns, ["10.2.0.1"])
        XCTAssertEqual(account.port, 51820)
        XCTAssertEqual(account.mtu, 1420)
        XCTAssertEqual(account.publicKey, ProviderFixtures.key)
        XCTAssertEqual(account.facts, ["NetShield": "2"])
    }

    func testAnExplicitFlagIsWhatTheListFollowsAndAnUnreadableBlobIsOff() throws {
        XCTAssertEqual(try ProtonCatalogueFlag.state(protonBlob(flag: true)), .on)
        XCTAssertTrue(ProtonCatalogueFlag.enabled(protonBlob(flag: true)))
        XCTAssertEqual(try ProtonCatalogueFlag.state(protonBlob(flag: false)), .off)
        XCTAssertFalse(ProtonCatalogueFlag.enabled(protonBlob(flag: false)))
        // Signed out (no blob), not an account, or an account missing its key: never the third-party list.
        for blob in ["", "not an account", "{}", #"{"privateKey":"\#(ProviderFixtures.priv)}"#] {
            XCTAssertFalse(ProtonCatalogueFlag.enabled(blob), blob)
            XCTAssertThrowsError(try ProtonCatalogueFlag.state(blob), blob)
        }
        // The permission is no tunnel setting: the same account with the flag moved dials the same tunnel.
        var on = try Proton().keyAccount(protonBlob(flag: true))
        on.protonCatalogue = nil
        var off = try Proton().keyAccount(protonBlob(flag: false))
        off.protonCatalogue = nil
        XCTAssertEqual(on, off)
    }

    func testUpgradeWritesTheThirdPartyListOnOnceForAnExistingProtonAccount() throws {
        for provider in ["proton", "proton-free"] {
            let upgraded = try XCTUnwrap(ProtonCatalogueFlag.upgraded(legacyProtonBlob, provider: provider), provider)
            XCTAssertEqual(try ProtonCatalogueFlag.state(upgraded), .on)
            XCTAssertTrue(ProtonCatalogueFlag.enabled(upgraded))
            // Nothing but the flag moved: no address, port, key or fact is rewritten.
            var written = try Proton().keyAccount(upgraded)
            written.protonCatalogue = nil
            XCTAssertEqual(written, try Proton().keyAccount(legacyProtonBlob))
            // Written once: a second pass has nothing to do.
            XCTAssertNil(try ProtonCatalogueFlag.upgraded(upgraded, provider: provider))
        }
    }

    func testUpgradeKeepsTheChoiceAnAccountAlreadyCarriesAndLeavesOtherProvidersAlone() throws {
        for flag in [true, false] {
            let blob = protonBlob(flag: flag)
            XCTAssertNil(try ProtonCatalogueFlag.upgraded(blob, provider: "proton"))
            XCTAssertEqual(try ProtonCatalogueFlag.state(blob), flag ? .on : .off)
        }
        for provider in ["airvpn", "nord", "mullvad", ""] {
            XCTAssertNil(try ProtonCatalogueFlag.upgraded(legacyProtonBlob, provider: provider), provider)
        }
    }

    func testUpgradeRefusesToRewriteABlobItCannotRead() async {
        for blob in ["", "not an account", "{}", #"{"privateKey":"\#(ProviderFixtures.priv)}"#] {
            await F.rejects { _ = try ProtonCatalogueFlag.upgraded(blob, provider: "proton") }
        }
    }

    func testProtonCatalogueChoiceChangesOnlyTheFlag() throws {
        let before = try XCTUnwrap(ProtonCatalogueFlag.prepare(legacyProtonBlob, existing: true))
        let off = try XCTUnwrap(ProtonCatalogueFlag.replacement(before, expecting: Running.fingerprint(before), on: false))
        var expected = try Proton().keyAccount(before)
        expected.protonCatalogue = false
        XCTAssertTrue(try Proton().keyAccount(off) == expected)
        XCTAssertEqual(try ProtonCatalogueFlag.state(off), .off)
        XCTAssertNil(try ProtonCatalogueFlag.upgraded(off, provider: "proton"))
        XCTAssertNil(try ProtonCatalogueFlag.replacement(off, expecting: Running.fingerprint(off), on: false))

        let on = try XCTUnwrap(ProtonCatalogueFlag.replacement(off, expecting: Running.fingerprint(off), on: true))
        XCTAssertTrue(try Proton().keyAccount(on) == Proton().keyAccount(before))
    }

    func testProtonCatalogueChoiceRejectsStaleOrUnreadableAccount() throws {
        let earlier = try XCTUnwrap(ProtonCatalogueFlag.prepare(legacyProtonBlob, existing: true))
        let replacement = try XCTUnwrap(ProtonCatalogueFlag.prepare(legacyProtonBlob, existing: true))
        XCTAssertThrowsError(try ProtonCatalogueFlag.replacement(replacement, expecting: Running.fingerprint(earlier), on: false))
        let unreadable = "{}"
        XCTAssertThrowsError(try ProtonCatalogueFlag.replacement(unreadable, expecting: Running.fingerprint(unreadable), on: true))
    }

    func testProtonCatalogueOptOutNamesRoutesAndActiveViaUsers() throws {
        // Android ProtonLegacyTest.recoveryBlocksRevokedProtonAndItsViaExit, with Mac source evidence.
        let account = protonIdentity(1)
        let place = Location(provider: "proton", countryCode: "DE", country: "Germany")
        let listed = ProtonSetup.location(place, source: .thirdParty, account: account)
        let direct = ProtonSetup.location(place, source: .firstParty, account: account)
        let configured = ProtonSetup.location(Location(provider: "proton"), source: .configured, account: account)
        let setup = Setup(routes: [
            Route(id: "entry", loc: listed),
            Route(id: "via", loc: Location(provider: "nord", country: "Norway"), via: "entry"),
            Route(id: "configured", loc: configured),
            Route(id: "other", loc: Location(provider: "nord"), via: "configured"),
            Route(id: "legacy", loc: Location(provider: "proton", countryCode: "NO", country: "Norway")),
            Route(id: "direct", loc: direct),
            Route(id: "free", loc: Location(provider: "proton-free", country: "Japan")),
            Route(id: "imported", loc: listed, wg: try WgConf.parse(F.conf(), name: "Imported")),
            Route(id: "inactive-via", loc: Location(provider: "nord"), via: "entry"),
        ], defaultRoute: "via", apps: ["app.other": "other"])
        let impact = ProtonCatalogueImpact(saved: setup, running: nil, provider: "proton",
                                           account: account, hasProtonList: true)
        XCTAssertEqual(impact.routes.map(\.id), ["entry", "legacy"])
        XCTAssertEqual(impact.routes.map(\.name), [setup.label("entry"), setup.label("legacy")])
        XCTAssertEqual(impact.viaUsers.map(\.id), ["via"])
        XCTAssertEqual(impact.viaUsers.map(\.entry), ["entry"])
        XCTAssertEqual(impact.viaUsers.map(\.name), [setup.label("via")])
        XCTAssertEqual(impact.fallback, .protonsList)
        var edited = setup
        edited.routes.removeAll { $0.id == "entry" }
        let running = ProtonCatalogueImpact(saved: edited, running: setup, provider: "proton",
                                            account: account, hasProtonList: false)
        XCTAssertEqual(Set(running.routes.map(\.id)), ["entry", "legacy"])
        XCTAssertEqual(running.viaUsers.map(\.id), ["via"])
        XCTAssertEqual(running.fallback, .wireGuardFile)
    }
}
