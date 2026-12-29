import Foundation

/// A row of the apps list.
nonisolated struct Row: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let routeName: String
    let week: Int64
    var proxyName: String? = nil
}

/// How the list is sorted: a column and a direction, names breaking ties, so apps with no data stay in A to Z order.
nonisolated struct AppsSort: Equatable {
    enum Key: String { case name, route, week }
    struct Term: Equatable {
        var key: Key
        var ascending: Bool
    }
    /// The columns clicked, latest first: the earlier ones order what the latest leaves tied.
    var terms = [Term(key: .week, ascending: false)]

    /// Proxy apps whose effective Direct route differs from their saved route.
    static func proxyOverrideRoutes(_ input: Compiler.Input?, in saved: Setup, only routeID: String? = nil) -> [String: String] {
        guard let input else { return [:] }
        let blocked = input.blocked.union(Compiler.waitingProxies(input))
        var overrides: [String: String] = [:]
        for route in input.setup.activeRoutes(tailnet: input.websiteDomain) where !blocked.contains(route.id) {
            guard routeID == nil || route.id == routeID,
                  let app = route.socks5?.proxyApp, overrides[app] == nil,
                  input.apps[app]?.isEmpty == false else { continue }
            let savedRoute = saved.routeOf(app)
            guard savedRoute == BLOCK || saved.route(savedRoute) != nil else { continue }
            overrides[app] = route.name
        }
        return overrides
    }

    func inOrder(_ a: Row, _ b: Row) -> Bool {
        for term in terms {
            let order: ComparisonResult
            switch term.key {
            case .name: order = a.name.localizedStandardCompare(b.name)
            case .route: order = a.routeName.localizedStandardCompare(b.routeName)
            case .week: order = a.week == b.week ? .orderedSame : a.week < b.week ? .orderedAscending : .orderedDescending
            }
            if order != .orderedSame { return order == (term.ascending ? .orderedAscending : .orderedDescending) }
        }
        return a.name.localizedStandardCompare(b.name) == .orderedAscending
    }
}

nonisolated extension Row {
    /// Where the one row that got another route went, in a list ordered by route first: the list keeps it in sight.
    /// Nil for anything else that changes a list: another search or order, several rows at once, or a route renamed
    /// (its old name is gone from the list and from [routes], the names there are now).
    static func moved(from old: [Row], to new: [Row], sort: AppsSort, was: AppsSort, routes: Set<String>) -> Int? {
        guard sort == was, sort.terms.first?.key == .route, old.count == new.count else { return nil }
        let before = Dictionary(old.map { ($0.id, $0.routeName) }, uniquingKeysWith: { a, _ in a })
        guard new.allSatisfy({ before[$0.id] != nil }) else { return nil }
        let changed = new.indices.filter { before[new[$0].id] != new[$0].routeName }
        guard changed.count == 1, let at = changed.first, let left = before[new[at].id], routes.contains(left),
              old.indices.contains(at), old[at].id != new[at].id else { return nil }
        return at
    }
}

/// What the apps search matches.
nonisolated enum AppSearch {
    /// A name always matches; the identifier only for a command-line tool, whose path the row shows. An app's
    /// identifier is not shown, so "app" must not list every com.apple app.
    static func matches(name: String, id: String, query q: String) -> Bool {
        q.isEmpty || name.localizedStandardContains(q) || (id.hasPrefix("/") && id.localizedStandardContains(q))
    }
}
