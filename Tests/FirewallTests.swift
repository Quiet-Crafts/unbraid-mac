import XCTest

/// With the kill switch on, the macOS firewall doesn't see a connection that a device makes to an app here: unbraid refuses
/// what the firewall does.
final class FirewallTests: XCTestCase {
    private let on = "Firewall is enabled. (State = 1) \n", some = "Firewall has block all state set to disabled. \n"
    private let list = """
        Total number of apps = 3\u{20}

        1 : /Applications/Open.app\u{20}
                     (Allow incoming connections)\u{20}

        2 : /Applications/Shut Up : 2.app\u{20}
                     (Block incoming connections)\u{20}

        3 : /opt/homebrew/bin/shut\u{20}
                     (Block incoming connections)\u{20}

        """

    func testReadsTheList() {
        XCTAssertEqual(Firewall.parse(state: on, all: some, list: list), Firewall(blocked: ["/Applications/Shut Up : 2.app", "/opt/homebrew/bin/shut"]))
        XCTAssertEqual(Firewall.parse(state: on, all: some, list: "Total number of apps = 0 \n"), Firewall())
        XCTAssertEqual(Firewall.parse(state: "Firewall is disabled. (State = 0)", all: some, list: list), Firewall(), "Off, it refuses nobody")
        let everything = Firewall(everything: true)
        XCTAssertEqual(Firewall.parse(state: on, all: "Firewall has block all state set to enabled. ", list: list), everything)
        XCTAssertEqual(Firewall.parse(state: "Firewall is blocking all non-essential incoming connections. (State = 2)", all: some, list: list), everything)
    }

    /// Words it doesn't know must not pass for "nothing is blocked".
    func testAnythingElseIsUnknown() {
        XCTAssertNil(Firewall.parse(state: "", all: some, list: list))
        XCTAssertNil(Firewall.parse(state: on, all: "", list: list))
        XCTAssertNil(Firewall.parse(state: on, all: some, list: ""))
        XCTAssertNil(Firewall.parse(state: on, all: some, list: list.replacingOccurrences(of: "= 3", with: "= 4")), "One is missing")
        XCTAssertNil(Firewall.parse(state: on, all: some, list: list.replacingOccurrences(of: "(Block", with: "(Limit")))
        XCTAssertNil(Firewall.parse(state: on, all: some, list: list.replacingOccurrences(of: "2 : ", with: "x : ")))
    }

    func testThisMacsOwnAnswersAreUnderstood() async {
        let now = await Firewall.read()
        XCTAssertNotNil(now)
    }

    func testAProgramBehindALink() throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let link = folder.appending(path: "ls").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/bin/ls")
        XCTAssertEqual(Firewall.realPlace(link), "/bin/ls")
        XCTAssertNil(Firewall.realPlace("/bin/ls"))
        let accent = folder.appending(path: "cafe\u{301}").path // e and its accent apart, as an old disk keeps it
        try Data().write(to: URL(fileURLWithPath: accent))
        let real = try XCTUnwrap(realpath(accent, nil)), place = String(cString: real), other = place.precomposedStringWithCanonicalMapping
        free(real)
        XCTAssertFalse(place.utf8.elementsEqual(other.utf8))
        XCTAssertEqual(Firewall.realPlace(other).map { Array($0.utf8) }, Array(place.utf8), "Spelled in another way, the same file")
        XCTAssertNil(Firewall.realPlace("/bin/no such program"))
    }

    func testWhatItRefusesIsNotReachable() throws {
        let policy = Inbound.Policy(byDefault: true, refuse: [Compiler.pattern(forPath: "/Applications/Refused.app")], allow: [])
        func reached(_ firewall: Firewall, _ policy: Inbound.Policy) throws -> [String] {
            let rules = try XCTUnwrap(Inbound.Rules(policy.refusing(firewall)))
            return ["/Applications/Open.app/Contents/MacOS/x", "/Applications/Shut.app/Contents/Helper.app/Contents/MacOS/y",
                    "/Applications/Refused.app/Contents/MacOS/z", "/opt/homebrew/bin/shut", "/opt/homebrew/bin/shutter", "/Library/Tools/Shut.xpc/Contents/MacOS/s"].filter(rules.reachable)
        }
        let firewall = Firewall(blocked: ["/Applications/Shut.app", "/opt/homebrew/bin/shut", "/Library/Tools/Shut.xpc"])
        XCTAssertEqual(try reached(Firewall(), policy).count, 5, "An open firewall changes nothing")
        XCTAssertEqual(try reached(firewall, policy), ["/Applications/Open.app/Contents/MacOS/x", "/opt/homebrew/bin/shutter"])
        XCTAssertEqual(try reached(Firewall(everything: true), policy), [])
        let allowed = Inbound.Policy(byDefault: false, refuse: [], allow: [Compiler.pattern(forPath: "/Applications/Shut.app"), Compiler.pattern(forPath: "/Applications/Open.app")])
        XCTAssertEqual(try reached(firewall, allowed), ["/Applications/Open.app/Contents/MacOS/x"], "Also an app with a route of its own")
        XCTAssertEqual(try reached(Firewall(everything: true), allowed), [])
    }

    /// The services macOS runs for everybody are let in by the choice alone: the firewall still has the last word.
    func testTheFirewallRefusesMacsOwnServicesToo() throws {
        let policy = Inbound.Policy(byDefault: true, refuse: [], allow: [])
        func reached(_ firewall: Firewall) throws -> [Int32: Inbound.Answer] {
            // As the control does it: the choice goes on what the firewall left.
            var left = policy.refusing(firewall)
            left.sharing = true
            let rules = try XCTUnwrap(Inbound.Rules(left))
            func answer(_ port: Int32) -> Inbound.Answer {
                Inbound.answer(ipProtocol: 6, local: "100.64.0.1", port: port, owner: 501, rules: rules) {
                    Inbound.Listener(id: 9, path: "/sbin/launchd", uid: 0)
                }
            }
            return [22, 445, 5900].reduce(into: [:]) { $0[$1] = answer($1) }
        }
        XCTAssertEqual(try reached(Firewall()), [22: .program(9), 445: .program(9), 5900: .program(9)], "An open firewall changes nothing")
        XCTAssertEqual(try reached(Firewall(everything: true)), [22: .refused, 445: .refused, 5900: .refused], "Block all incoming connections")
        XCTAssertEqual(try reached(Firewall(blocked: ["/usr/sbin/smbd"])), [22: .program(9), 445: .refused, 5900: .program(9)])
        XCTAssertFalse(policy.refusing(Firewall()).reachesAnyService, "Without the choice")
    }
}
