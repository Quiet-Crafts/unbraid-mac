import XCTest

/// Profiles by Wi-Fi name in backups: in when there are any, never silently lost, router fingerprints never in.
final class WifiBackupTests: XCTestCase {
    private var setup: Setup {
        var s = Setup()
        _ = AutoSwitchRun.saveAs("Work", in: &s)
        return s
    }
    private var rules: NetworkRules {
        var r = NetworkRules(salt: "kept-salt")
        r.remember("aaaa", name: "Home network", profile: "Work")
        r.byName = true
        r.assign(wifi: "Home Wi-Fi", profile: "Work")
        return r
    }
    private func export(_ wifi: Backup.Wifi?) -> Data {
        Backup.export(setup, app: "1.0.0", created: Date(timeIntervalSince1970: 1_000), keys: false, wifi: wifi)
    }
    private func object(_ data: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }
    private func names(_ r: NetworkRules) -> [String] { setup.profiles.map(\.name) }

    func testOffWithNoNamesIsTheFileAsBefore() throws {
        var off = rules; off.byName = false; off.onWifi = [:]
        XCTAssertNil(Backup.Wifi(off, profiles: names(off)))
        XCTAssertEqual(export(Backup.Wifi(off, profiles: names(off))), export(nil))
        let o = try object(export(nil))
        XCTAssertEqual(o["format"] as? Int, 1)
        XCTAssertNil(o["wifi"])
    }

    func testNamesGoInAsFormat2AndRoutersStayOut() throws {
        let data = export(Backup.Wifi(rules, profiles: names(rules)))
        let o = try object(data)
        XCTAssertEqual(o["format"] as? Int, 2, "a build that reads only 1 refuses it")
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains("aaaa")); XCTAssertFalse(text.contains("kept-salt"))
        let c = try Backup.read(data)
        XCTAssertEqual(c.wifi?.names, ["Home Wi-Fi": "Work"])
        XCTAssertEqual(c.wifi?.on, true)
        XCTAssertEqual(c.summary.wifiNames, 1)
        XCTAssertTrue(Backup.inBackup(c.summary).contains("profiles for 1 Wi-Fi network by name"))
        XCTAssertFalse(Backup.inBackup(c.summary).contains("Home Wi-Fi"), "counts only")
        XCTAssertEqual(BackupTexts.restoresWifi(c.wifi, replacing: NetworkRules()),
                       "Switch profiles by Wi-Fi name will be on, with 1 assignment.")
        XCTAssertTrue(BackupTexts.saveFacts(setup, keys: false, wifi: c.wifi).contains("Includes the profiles of 1 Wi-Fi network, by name."))
    }

    func testRestoreReplacesNamesAndKeepsRouters() {
        var mine = NetworkRules(salt: "mine")
        mine.remember("bbbb", name: "Office", profile: "Work")
        mine.assign(wifi: "Old", profile: "Work")
        mine.restore(Backup.Wifi(rules, profiles: names(rules))!)
        XCTAssertEqual(mine.onWifi, ["Home Wi-Fi": "Work"]); XCTAssertTrue(mine.byName)
        XCTAssertEqual(mine.salt, "mine"); XCTAssertEqual(mine.known.map(\.id), ["bbbb"])
    }

    func testAnOldBackupSaysNothingAboutNames() throws {
        let wifi = try Backup.read(export(nil)).wifi
        var mine = rules
        XCTAssertNil(BackupTexts.restoresWifi(wifi, replacing: mine))
        mine.restore(wifi)
        mine.tidy(profiles: ["Home"])
        XCTAssertEqual(mine.onWifi, rules.onWifi)
        XCTAssertTrue(mine.byName)
        XCTAssertTrue(mine.forSwitching(profiles: ["Home"]).onWifi.isEmpty)
        XCTAssertEqual(mine.forSwitching(profiles: ["Work"]).onWifi, rules.onWifi)
    }

    func testAnEmptyWifiSectionPreviewsClearingTheLocalAssignment() throws {
        var empty = rules; empty.onWifi = [:]
        let wifi = try Backup.read(export(Backup.Wifi(empty, profiles: names(empty)))).wifi
        XCTAssertEqual(wifi?.on, true)
        var mine = rules
        XCTAssertEqual(BackupTexts.restoresWifi(wifi, replacing: mine),
                       "Switch profiles by Wi-Fi name will be on, with no assignments. This removes 1 assignment on this Mac.")
        mine.restore(wifi)
        XCTAssertTrue(mine.onWifi.isEmpty)
        XCTAssertTrue(mine.byName)
    }

    func testWifiPreviewCountsChangedAssignmentsAndShowsOff() {
        var mine = rules
        mine.onWifi["Other Wi-Fi"] = "Work"
        var incoming = Backup.Wifi(rules, profiles: names(rules))!
        incoming.on = false
        incoming.names["Home Wi-Fi"] = "Home"
        XCTAssertEqual(BackupTexts.restoresWifi(incoming, replacing: mine),
                       "Switch profiles by Wi-Fi name will be off, with 1 assignment. This removes 1 assignment on this Mac. This replaces 1 assignment on this Mac.")
    }

    func testDamagedNamesAreRefused() throws {
        let good = try object(export(Backup.Wifi(rules, profiles: names(rules))))
        for bad: [String: Any] in [["on": true, "names": ["": "Work"]], ["on": true, "names": ["Home Wi-Fi": "Gone"]],
                                   ["on": true, "names": [String(repeating: "x", count: 33): "Work"]],
                                   ["on": true, "names": Dictionary(uniqueKeysWithValues: (0...NetworkRules.maxWifi).map { ("n\($0)", "Work") })]] {
            var o = good; o["wifi"] = bad
            XCTAssertThrowsError(try Backup.read(JSONSerialization.data(withJSONObject: o)), "\(bad)")
        }
        var o = good; o["format"] = 1
        XCTAssertThrowsError(try Backup.read(JSONSerialization.data(withJSONObject: o)), "names in a file an older build would read")
        o = good; o["format"] = 3
        XCTAssertThrowsError(try Backup.read(JSONSerialization.data(withJSONObject: o)))
    }
}
