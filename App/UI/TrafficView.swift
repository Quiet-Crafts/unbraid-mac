import Charts
import SwiftUI

/// What went through the VPN: the period's total, data per day or hour by exit, each exit's share, the apps that sent it,
/// the last minute live, and each exit's speeds. Android's Overview, App flows, Usage by provider and Tunnels, on one page.
/// An app's or program's row name. A program outside any app is kept by its location on this Mac, with the home folder
/// written "~": its row is named by its file name, and the key "?" (programs in temporary or cache folders, which change
/// on every run) reads "Other programs".
private func programName(_ key: String) -> String {
    // "?other" is the key the statistics give programs run from temporary or cache folders.
    if key == "?" || key == "?other" { return "Other programs" }
    if key.hasPrefix("~/") { return URL(fileURLWithPath: key).lastPathComponent }
    return AppModel.shared.appName(key)
}

/// A row as VoiceOver reads it: "example.com, website, 412 MB" for a website counted in an app's place, so it is never
/// taken for an app.
private func spoken(_ key: String, _ bytes: Int64) -> String {
    "\(programName(key)), \(StatsMath.site(key) != nil ? "website, " : "")\(Units.bytes(bytes))"
}

/// A location key (a program outside any app): an absolute path or one under the home folder.
private func isLocation(_ key: String) -> Bool { key.hasPrefix("/") || key.hasPrefix("~/") }

/// A location as shown: the home folder written `~`, so the account name never appears on screen.
private func shownLocation(_ key: String) -> String {
    let home = NSHomeDirectory()
    return key.hasPrefix(home + "/") ? "~" + key.dropFirst(home.count) : key
}

struct TrafficView: View {
    private let model = AppModel.shared
    @Environment(\.navigate) private var navigate
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.displayScale) private var scale
    @State private var feed = StatsFeed()
    @State private var only: String?
    @State private var all = false
    @State private var detail: String?
    @State private var sort = Sort.data
    @State private var column: String?
    @State private var ascending = false
    private enum Sort: String, CaseIterable { case app = "App", exit = "Route", data = "Data" }

    var body: some View {
        StatsPage(feed: feed, title: "Traffic", subtitle: { v in
            "Traffic through unbraid · " + range(v)
        }, content: content)
        .sheet(item: Binding(get: { detail.map { PickerTarget(id: $0) } }, set: { detail = $0?.id })) { t in
            if let v = feed.view { ExitDetail(v: v, exit: t.id, period: feed.period) }
        }
    }

    private func range(_ v: StatsView) -> String {
        let formatter = DateIntervalFormatter()
        formatter.locale = .current
        formatter.timeZone = .current
        formatter.dateTemplate = "d MMMM"
        return formatter.string(from: StatsMath.date(ofDay: v.from), to: StatsMath.date(ofDay: v.to))
    }

    private func content(_ v: StatsView) -> some View {
        let exits = v.byExit.filter { $0.exit != DIRECT && $0.bytes.total > 0 }
        let total = max(1, exits.reduce(0) { $0 + $1.bytes.total })
        let markWidth = Slash.columnWidth(for: exits) { v.exits[$0.exit]?.viaMark == true }
        return ScrollView {
            VStack(alignment: .leading, spacing: Layout.gap) {
                summary(v, all: v.byExit.filter { $0.bytes.total > 0 }, exits: exits, total: total)
                if exits.filter({ Double($0.bytes.total) / Double(total) >= 0.005 }).count > 1 { RouteSplit(v: v, exits: exits, total: total) }
                UsageCard(v: v, selected: $column)
                if !exits.isEmpty {
                    Card {
                        Text("Routes · Direct traffic not shown").overline()
                        ForEach(exits, id: \.exit) { e in
                            ExitRow(v: v, exit: e.exit, bytes: e.bytes.total, share: Double(e.bytes.total) / Double(total), biggest: exits.first?.bytes.total ?? 1,
                                    selected: only == e.exit, markWidth: markWidth) {
                                filter(e.exit)
                            } info: { detail = e.exit }
                            if e.exit != exits.last?.exit { Hairline() }
                        }
                    }
                    apps(v)
                }
                LiveCard(v: v)
                if !v.byExit.isEmpty { providers(v) }
                tunnels(v)
            }
            .pageContent()
        }
    }

    /// The period's one big number, then the facts beside it, set like a measurement: down, up, the busiest exit.
    /// The totals count everything that went through unbraid; the busiest route and its share count VPN routes only,
    /// the same total as the route bar and the Routes card, so one route never shows two shares.
    private func summary(_ v: StatsView, all: [ExitBytes], exits: [ExitBytes], total: Int64) -> some View {
        let traffic = all.reduce(Traffic()) { $0 + $1.bytes }
        let t = Units.byteParts(traffic.total)
        let busiest = exits.max { $0.bytes.total < $1.bytes.total }
        return Grid(alignment: .leading, horizontalSpacing: 0, verticalSpacing: 4) {
            GridRow {
                Text(feed.period == .day ? "Today" : "This \(feed.period.label.lowercased())").overline().padding(.trailing, 28)
                summaryCell { Text("Down").overline() }
                summaryCell { Text("Up").overline() }
                if busiest != nil { summaryCell { Text("Busiest route").overline() } }
            }
            GridRow(alignment: .firstTextBaseline) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(t.0).font(.heroNumeral)
                    Text(t.1).font(.system(size: 13, design: .monospaced)).foregroundStyle(Ink.dim)
                }
                .accessibilityElement(children: .combine)
                .padding(.trailing, 28)
                summaryCell { Figure(value: Units.byteParts(traffic.down).0, unit: Units.byteParts(traffic.down).1).lineLimit(1) }
                summaryCell { Figure(value: Units.byteParts(traffic.up).0, unit: Units.byteParts(traffic.up).1).lineLimit(1) }
                if let b = busiest {
                    summaryCell {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Slash(color: v.exits[b.exit]?.color ?? Ink.dim, height: 18, via: v.exits[b.exit]?.viaMark == true)
                            Text(v.exits[b.exit]?.name ?? "Removed route")
                        }.font(.system(size: 20, weight: .semibold)).lineLimit(1)
                    }
                }
            }
            GridRow {
                Text(" ").hidden()
                summaryCell { Text(" ") }
                summaryCell { Text(" ") }
                if let b = busiest {
                    summaryCell {
                        Text("\(Units.bytes(b.bytes.total)) · \((Double(b.bytes.total) / Double(total)).formatted(.percent.precision(.fractionLength(0))))")
                    }
                }
            }.font(.system(size: 12, design: .monospaced)).foregroundStyle(Ink.dim)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func summaryCell<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        content().padding(.horizontal, 20)
            .overlay(alignment: .leading) { Rectangle().fill(Ink.separator).frame(width: 1 / scale) }
    }

    private func tunnels(_ v: StatsView) -> some View {
        func speed(_ id: String) -> Int64 { v.tests[id]?.down ?? 0 }
        func name(_ id: String) -> String {
            if let t = v.tests[id], let ex = v.exits[id]?.forTest(t) { return ex.name }
            return v.exits[id]?.name ?? model.setup.route(id)?.choiceName ?? id
        }
        let ids = Set(model.vpn.tags.keys.map { StatsMath.idOf($0, setup: model.setup) }).union(v.tests.keys).union(v.byExit.map(\.exit)).filter { $0 != DIRECT }.sorted {
            speed($0) != speed($1) ? speed($0) > speed($1) : name($0) < name($1)
        }
        let markWidth = Slash.columnWidth(for: ids) { v.exits[$0]?.viaMark == true }
        return Card {
            Text("Route speeds").overline()
            if let note = StatsMath.speedsNote(ids.map(speed)) { Text(note).foregroundStyle(Ink.dim) }
            ForEach(ids, id: \.self) { id in
                HStack(spacing: 12) {
                    RouteDot(color: v.exits[id]?.color ?? .gray, via: v.exits[id]?.viaMark == true, columnWidth: markWidth)
                    Button(name(id)) { detail = id }.buttonStyle(.plain)
                    Spacer()
                    VStack(alignment: .trailing, spacing: 8) {
                        if let t = v.tests[id] { Text("Test ↓\(Units.mbps(Double(t.down))) ↑\(Units.mbps(Double(t.up))) Mbps") }
                        if v.tests[id] == nil { Text("–").foregroundStyle(Ink.dim) }
                    }
                    .font(.system(size: 12, design: .monospaced))
                    Button { detail = id } label: { Image(systemName: "info.circle").frame(width: 28, height: 28) }
                        .buttonStyle(.quiet).help("Route Details").accessibilityLabel("Details for \(name(id))")
                }
            }
            Text("Speed-test results: download (↓) and upload (↑).")
                .font(.system(size: 12)).foregroundStyle(Ink.dim)
            Button("Speed Test") { navigate(.speed) }.contentButton().controlSize(.small)
        }
    }

    private func providers(_ v: StatsView) -> some View {
        let rows = v.byProvider()
        let sum = max(1, rows.reduce(0) { $0 + $1.bytes })
        return Card {
            Text("By provider").overline()
            Text("Data that passes through unbraid. Apps set to Direct can skip it and are not counted when they do. Apps that follow a Direct default route are counted when they pass through unbraid.")
                .font(.system(size: 12)).foregroundStyle(Ink.dim)
            ForEach(rows, id: \.name) { r in
                VStack(spacing: 8) {
                    HStack(spacing: 12) {
                        Text(r.name); Spacer()
                        Text(Units.bytes(r.bytes)).foregroundStyle(Ink.dim)
                        Text((Double(r.bytes) / Double(sum)).formatted(.percent.precision(.fractionLength(0))))
                            .frame(width: 64, alignment: .trailing)
                    }
                    GeometryReader { g in
                        Rectangle().fill(Ink.high)
                        Rectangle().fill(Ink.dim).frame(width: g.size.width * Double(r.bytes) / Double(sum))
                    }.frame(height: 4).accessibilityHidden(true)
                }.font(.system(size: 12, design: .monospaced))
            }
        }
    }

    private func filter(_ exit: String) {
        withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.18)) { only = only == exit ? nil : exit; all = false }
    }

    private func apps(_ v: StatsView) -> some View {
        let rows = v.apps.filter { $0.exit != DIRECT && (only == nil || $0.exit == only) }.sorted { a, b in
            if a == b { return false }
            let first: Bool
            switch sort {
            case .app: first = (programName(a.app), a.exit, a.app) < (programName(b.app), b.exit, b.app)
            case .exit: first = (v.exits[a.exit]?.name ?? a.exit, a.app) < (v.exits[b.exit]?.name ?? b.exit, b.app)
            case .data: first = a.bytes != b.bytes ? a.bytes < b.bytes : (a.app, a.exit) < (b.app, b.exit)
            }
            return ascending ? first : !first
        }
        // Two programs outside apps can share a file name (two "python3"): the folder then tells them apart.
        let shown = rows.prefix(all ? rows.count : 12)
        let names = Dictionary(grouping: shown, by: { programName($0.app) }).filter { Set($0.value.map(\.app)).count > 1 }.keys
        // Websites with a route of their own are counted in their own rows: the card says it lists them too.
        let sites = v.apps.contains { StatsMath.site($0.app) != nil }
        return Card {
            HStack(spacing: 12) {
                Text(sites ? "Apps and Websites" : "Apps").overline(); Spacer()
                GlassMenu(glass: false) {
                    Button("All Routes") { only = nil; all = false }
                    ForEach(v.byExit.filter { $0.exit != DIRECT }, id: \.exit) { e in
                        Button(v.exits[e.exit]?.name ?? "Removed route") { only = e.exit; all = false }
                    }
                } label: { Text(only.flatMap { v.exits[$0]?.name } ?? "All Routes") }
                .accessibilityLabel("Filter apps by route")
            }
            let markWidth = Slash.columnWidth(for: shown) { v.exits[$0.exit]?.viaMark == true }
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 0) {
                GridRow {
                    sortButton(.app, sites ? "App or Website" : nil).frame(maxWidth: .infinity, alignment: .leading)
                    sortButton(.exit).frame(minWidth: 128, maxWidth: .infinity, alignment: .leading)
                    sortButton(.data).frame(width: 108, alignment: .trailing)
                }.padding(.bottom, 12)
                ForEach(shown, id: \.self) { a in
                    Hairline().gridCellColumns(3)
                    GridRow {
                        HStack(spacing: 12) {
                            AppIconView(app: model.apps.app(a.app), size: Measure.tableIcon)
                            Text(programName(a.app)).lineLimit(1)
                            if isLocation(a.app), names.contains(programName(a.app)) {
                                Text((shownLocation(a.app) as NSString).deletingLastPathComponent).lineLimit(1).truncationMode(.head)
                                    .font(.system(size: 12)).foregroundStyle(Ink.dim)
                            }
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityLabel(override: StatsMath.site(a.app) != nil ? spoken(a.app, a.bytes) : nil)
                        .accessibilityValue(isLocation(a.app) ? shownLocation(a.app) : "")
                        .help(isLocation(a.app) ? shownLocation(a.app) : "")
                        .frame(maxWidth: .infinity, minHeight: Measure.tableRow, alignment: .leading).layoutPriority(-1)
                        Button { filter(a.exit) } label: {
                            HStack(spacing: 8) {
                                RouteDot(color: v.exits[a.exit]?.color ?? Ink.dim, via: v.exits[a.exit]?.viaMark == true, columnWidth: markWidth)
                                Text(v.exits[a.exit]?.name ?? "Removed route").lineLimit(1)
                            }.fixedSize(horizontal: true, vertical: false).frame(minWidth: 128, maxWidth: .infinity, alignment: .leading)
                        }.buttonStyle(.plain).help("Show only this route")
                        Text(Units.bytes(a.bytes)).font(.system(size: 12, design: .monospaced))
                            .frame(width: 108, alignment: .trailing)
                            .accessibilityHidden(StatsMath.site(a.app) != nil) // already read with the website's name
                    }
                }
            }
            if rows.isEmpty { Text("No apps sent data through this route in this period.").foregroundStyle(Ink.dim) }
            if rows.count > 12 {
                Button(all ? "Show Fewer" : "Show All \(rows.count)") {
                    withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.18)) { all.toggle() }
                }.contentButton().controlSize(.small)
            }
        }
    }

    private func sortButton(_ column: Sort, _ title: String? = nil) -> some View {
        Button {
            if sort == column { ascending.toggle() } else { sort = column; ascending = column != .data }
        } label: {
            HStack(spacing: 4) {
                Text(title ?? column.rawValue)
                if sort == column { Image(systemName: ascending ? "chevron.up" : "chevron.down") }
            }.font(.system(size: 12, weight: .medium)).foregroundStyle(Ink.dim)
        }.buttonStyle(.plain).accessibilityLabel("Sort by \(title ?? column.rawValue)")
            .accessibilityValue(sort == column ? (ascending ? "Ascending" : "Descending") : "Not sorted")
    }
}

/// Exit selection, measured speeds and details remain reachable beside the ribbon stage.
private struct ExitRow: View {
    let v: StatsView
    let exit: String
    let bytes: Int64
    let share: Double
    let biggest: Int64
    let selected: Bool
    let markWidth: CGFloat?
    let tap: () -> Void
    let info: () -> Void
    private func laneLabel(_ name: String?, _ top: [AppBytes], _ rest: Int, _ restBytes: Int64) -> String {
        let apps = top.map { spoken($0.app, $0.bytes) }.joined(separator: ", ")
        let more = rest == 0 ? "" : ", \(StatsMath.otherApps(rest)), \(Units.bytes(restBytes))"
        let test = v.tests[exit].map { "Speed test: \(Units.mbps(Double($0.down))) megabits per second down, \(Units.mbps(Double($0.up))) up. " } ?? ""
        return "Filter by \(name ?? "Route"), \(Units.bytes(bytes)). " + test + apps + more
    }

    /// "3 apps", or "3 apps and 1 website" when websites with a route of their own sent data too.
    private func senders(_ rows: [AppBytes]) -> String {
        let sites = rows.filter { StatsMath.site($0.app) != nil }.count, apps = rows.count - sites
        let a = "\(apps) app\(apps == 1 ? "" : "s")"
        return sites == 0 ? a : apps == 0 ? "\(sites) website\(sites == 1 ? "" : "s")" : "\(a) and \(sites) website\(sites == 1 ? "" : "s")"
    }

    var body: some View {
        let ex = v.exits[exit]
        let lane = v.appLane(exit)
        let restBytes = lane.rest.reduce(Int64(0)) { $0 + $1.bytes }
        return HStack(spacing: 12) {
            Button(action: tap) {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 6) {
                            RouteDot(color: ex?.color ?? Ink.dim, via: ex?.viaMark == true, columnWidth: markWidth)
                            Text(ex?.name ?? "Removed route").font(.system(size: 13, weight: .semibold))
                            // The filter in use shows by a mark, not by a shade alone.
                            if selected { Image(systemName: "checkmark").font(.system(size: 11, weight: .bold)).foregroundStyle(Ink.accentText) }
                        }
                        Text([ex?.via, "\(senders(v.apps.filter { $0.exit == exit })) sent data"].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " · ")).font(.system(size: 12)).foregroundStyle(Ink.dim)
                        LaneBar(top: lane.top, rest: lane.rest, bytes: bytes, biggest: biggest, color: ex?.color ?? Ink.dim)
                    }
                    Spacer(minLength: 0)
                    VStack(alignment: .trailing, spacing: 8) {
                        Text("\(Units.bytes(bytes)) · \(share.formatted(.percent.precision(.fractionLength(0))))")
                        if let t = v.tests[exit] { Text("Test ↓\(Units.mbps(Double(t.down))) ↑\(Units.mbps(Double(t.up))) Mbps").foregroundStyle(Ink.dim) }
                    }.font(.system(size: 12, design: .monospaced))
                }.contentShape(.rect)
            }.buttonStyle(.plain)
                .accessibilityLabel(laneLabel(ex?.name, lane.top, lane.rest.count, restBytes))
                .accessibilityAddTraits(selected ? .isSelected : [])
            Button(action: info) { Label("Route Details", systemImage: "info.circle").labelStyle(.iconOnly).frame(width: 28, height: 28) }
                .buttonStyle(.quiet).help("Details for \(ex?.name ?? "this route")")
                .accessibilityLabel("Details for \(ex?.name ?? "this route")")
        }
        .padding(.vertical, 8).padding(.horizontal, 8).background(selected ? Ink.high : .clear, in: .rect(cornerRadius: Corner.inner, style: .continuous))
    }
}

private struct LaneBar: View {
    let top: [AppBytes]
    let rest: [AppBytes]
    let bytes: Int64
    let biggest: Int64
    let color: Color

    var body: some View {
        let restBytes = rest.reduce(Int64(0)) { $0 + $1.bytes }
        let segments = top.map(\.bytes) + (restBytes > 0 ? [restBytes] : [])
        let total = max(1, segments.reduce(0, +))
        if !segments.isEmpty {
            GeometryReader { g in
                let width = g.size.width * CGFloat(bytes) / CGFloat(max(1, biggest))
                let room = max(0, width - CGFloat(segments.count - 1) * 2)
                HStack(spacing: 2) {
                    ForEach(Array(segments.enumerated()), id: \.offset) { i, value in
                        Rectangle().fill(color.opacity(i < top.count ? 0.95 - Double(i) * 0.12 : 0.25))
                            .frame(width: room * CGFloat(value) / CGFloat(total))
                    }
                }.clipShape(Capsule())
            }.frame(height: 14).accessibilityHidden(true)
            // The longest line that fits: names that don't fit move from the end into the "+N apps" count, which is never cut.
            ViewThatFits(in: .horizontal) {
                ForEach(Array(stride(from: top.count, through: 0, by: -1)), id: \.self) { shown in
                    line(shown, restBytes: restBytes)
                }
            }.font(.system(size: 12))
        }
    }

    private func line(_ shown: Int, restBytes: Int64) -> some View {
        let hidden = rest.count + top.count - shown
        let hiddenBytes = restBytes + top.dropFirst(shown).reduce(Int64(0)) { $0 + $1.bytes }
        return HStack(spacing: 12) {
            ForEach(top.prefix(shown), id: \.self) { a in
                Text(programName(a.app) + " " + Units.bytes(a.bytes)).fixedSize()
            }
            if hidden > 0 {
                Text("+\(hidden) \(hidden == 1 ? "app" : "apps") \(Units.bytes(hiddenBytes))").foregroundStyle(Ink.dim).fixedSize()
            }
        }
    }
}

/// One exit in depth: its fastest speed test and how its data split across servers.
private struct ExitDetail: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.navigate) private var navigate
    let v: StatsView
    let exit: String
    let period: Period
    @State private var servers: [ServerBytes] = []
    /// The provider's own measurements of the route's main server, asked for only by the click: it names the server to the provider.
    @State private var asked: String?
    @State private var quality: Quality?
    @State private var answered = false

    /// The provider of today's route with this Stats id (an id carries a digest of what carried it, so a route changed since has none).
    private var provider: (any Provider)? {
        let model = AppModel.shared
        let route = StatsMath.matchingRoute(exit, setup: model.setup)
            ?? model.vpn.running.flatMap { StatsMath.matchingRoute(exit, setup: $0) }
        guard let route, !route.imported, let p = Providers.get(route.loc.provider), p.reportsQuality else { return nil }
        return p
    }

    var body: some View {
        let test = v.tests[exit]
        let ex = v.exits[exit].map { e in test.map { e.forTest($0) } ?? e }
        let top = servers.first?.name
        SheetFrame(title: ex?.name ?? "Route", subtitle: [ex?.via, period.label].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " · "), width: SheetWidth.form) {
            VStack(alignment: .leading, spacing: 16) {
                Card {
                    Text("Speed test download").overline()
                    Figure(value: test.map { Units.mbps(Double($0.down)) } ?? "–", unit: "Mbps")
                    Text(test.map { "↑ \(Units.mbps(Double($0.up))) Mbps upload" } ?? StatsMath.noSoloTest)
                        .font(.system(size: 12)).foregroundStyle(Ink.dim)
                    if let test, !test.server.isEmpty {
                        Text(ex?.label(test.server) ?? test.server).font(.system(size: 12)).foregroundStyle(Ink.dim)
                    }
                }
                Card {
                    Text("Servers · share of this route's data").overline()
                    let sum = max(1, servers.reduce(0) { $0 + $1.bytes })
                    if servers.isEmpty { Text("No data in this period yet.").foregroundStyle(Ink.dim) }
                    ForEach(servers, id: \.name) { s in
                        HStack(spacing: 12) { Text(s.name).monospaced(); Spacer(); Text("\(Int(100 * s.bytes / sum))%").monospacedDigit().foregroundStyle(Ink.dim) }
                    }
                }
                if let provider, let top {
                    Card {
                        if asked != top {
                            Text("\(provider.name) publishes how each of its servers did. Asking sends the name \(top) to \(provider.name), from this Mac's own connection.")
                                .font(.system(size: 12)).foregroundStyle(Ink.dim)
                            Button("Ask \(provider.name) about \(top)") { asked = top; answered = false; quality = nil }.contentButton()
                        } else if !answered {
                            Text("Asking \(provider.name)…").foregroundStyle(Ink.dim)
                        } else if let q = quality {
                            Text("\(top) as \(provider.name) measured it · last \(q.days) days").overline()
                            QualityChart(title: "Delay · ms", values: q.delay, color: ex?.color ?? Ink.accent)
                            QualityChart(title: "Packet loss · %", values: q.loss, color: Ink.failedText)
                            Text(q.line)
                        } else {
                            Text("\(provider.name) didn't say how \(top) did. Try again later.").foregroundStyle(Ink.dim)
                            Button("Ask Again") { asked = nil }.contentButton()
                        }
                    }
                }
            }.padding(.horizontal, Layout.gutter).padding(.bottom, Layout.gap)
        } actions: {
            Button("Speed Test") {
                AppModel.shared.speedTestRequest = .init(exit: exit, name: ex?.name ?? exit)
                dismiss(); navigate(.speed)
            }.contentButton()
            Button("Done") { dismiss() }.contentButton(prominent: true).keyboardShortcut(.defaultAction)
        }
        .onExitCommand { dismiss() }
        .font(.system(size: 13)).monospacedDigit()
        .task { servers = await Stats.shared.servers(exit: exit, from: v.from, to: v.to) } // epoch days
        .task(id: asked) {
            guard let name = asked, let provider else { return }
            let found = await provider.quality(name)
            // Only for the server it was asked about: the page may have moved on meanwhile.
            guard asked == name else { return }
            quality = found; answered = true
        }
    }
}

/// One series of a provider's measurements as a line; a missing sample is a gap, not zero.
private struct QualityChart: View {
    let title: String
    let values: [Float]
    let color: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.system(size: 12)).foregroundStyle(Ink.dim)
            Chart(Array(values.enumerated()), id: \.offset) { i, value in
                if !value.isNaN { LineMark(x: .value("Hour", i), y: .value(title, value)).foregroundStyle(color) }
            }
            .chartXAxis(.hidden).chartYScale(domain: 0...(max(values.filter { !$0.isNaN }.max() ?? 1, 0.1) * 1.1))
            .frame(height: 48)
            .accessibilityLabel(title)
        }
    }
}

/// The period's traffic as one bar split by route, each part in its colour with its slash and share below.
private struct RouteSplit: View {
    let v: StatsView
    let exits: [ExitBytes]
    let total: Int64

    var body: some View {
        // Routes under half a percent would be slivers: they stay in the Routes card below, not in the split.
        let parts = exits.filter { Double($0.bytes.total) / Double(total) >= 0.005 }.sorted { $0.bytes.total > $1.bytes.total }
        let shown = max(1, parts.reduce(0) { $0 + $1.bytes.total })
        VStack(alignment: .leading, spacing: 8) {
            GeometryReader { g in
                let room = max(0, g.size.width - CGFloat(parts.count - 1) * 2)
                HStack(spacing: 2) {
                    ForEach(parts, id: \.exit) { e in
                        Capsule().fill(v.exits[e.exit]?.color ?? Ink.dim).frame(width: room * CGFloat(e.bytes.total) / CGFloat(shown))
                    }
                }
            }
            .frame(height: 8)
            // One line when the routes fit, else one per line: names are never cut to "Uni…".
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 16) { legend(parts) }
                VStack(alignment: .leading, spacing: 4) {
                    legend(parts, markWidth: Slash.columnWidth(for: parts) { v.exits[$0.exit]?.viaMark == true })
                }
            }
            .font(.system(size: 12)).lineLimit(1)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Traffic by route: " + parts.map { "\(v.exits[$0.exit]?.name ?? "Removed route") \((Double($0.bytes.total) / Double(total)).formatted(.percent.precision(.fractionLength(0))))" }.joined(separator: ", "))
    }

    private func legend(_ parts: [ExitBytes], markWidth: CGFloat? = nil) -> some View {
        ForEach(parts, id: \.exit) { e in
            HStack(spacing: 6) {
                RouteDot(color: v.exits[e.exit]?.color ?? Ink.dim, via: v.exits[e.exit]?.viaMark == true, columnWidth: markWidth)
                Text(v.exits[e.exit]?.name ?? "Removed route").fixedSize()
                Text((Double(e.bytes.total) / Double(total)).formatted(.percent.precision(.fractionLength(0))))
                    .font(.system(size: 12, design: .monospaced)).foregroundStyle(Ink.dim)
            }
        }
    }
}

private extension View {
    /// `label` in place of the one made from the view's children, only when there is one.
    @ViewBuilder func accessibilityLabel(override label: String?) -> some View {
        if let label { accessibilityLabel(label) } else { self }
    }
}
