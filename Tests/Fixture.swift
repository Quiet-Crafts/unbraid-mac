import Foundation

// Baseline display behavior for the hostless tests. A production overload with the
// exact arguments wins once available, so bite can run the same assertions on the base.
nonisolated extension AppsSort {
    @_disfavoredOverload
    static func proxyOverrideRoutes(_ input: Compiler.Input?, in saved: Setup, only routeID: String? = nil,
                                    baseline: Void = ()) -> [String: String] { [:] }
}

nonisolated extension StatsMath {
    @_disfavoredOverload
    static func combinedSelection(selected: Int, available: Int, baseline: Void = ()) -> (canStart: Bool, message: String?) {
        ((2...10).contains(selected), nil)
    }
}

/// Test fixtures copied from the Android project (Tests/Fixtures).
final class Fixture {
    static func data(_ name: String) -> Data {
        let url = Bundle(for: Fixture.self).resourceURL!.appending(path: "Fixtures/\(name)")
        return (try? Data(contentsOf: url)) ?? Data()
    }
    static func text(_ name: String) -> String { String(decoding: data(name), as: UTF8.self) }
}
