import AppKit
import SwiftUI

// Settings › About › Copy Diagnostics: gathers the report (versions, the extension's state, the setup's shape, and
// the last failure, stop and refusal) and puts it on the clipboard, masked by DiagnosticsReport (App/Core).

extension DiagnosticsReport {
    /// The report as things stand: asks the extension whether this build's copy answers (3 s at most).
    static func collect() async -> DiagnosticsReport {
        let m = AppModel.shared
        let s = m.setup, t = m.vpn.tunnel
        let info = Bundle.main.infoDictionary
        var providers: [String] = []
        var imported = 0
        for r in s.activeRoutes {
            if let kind = Diagnostics.routeKind(r) { providers.append(kind) } else { imported += 1 }
        }
        let ext: String = switch t.ext {
        case .unknown: "unknown"
        case .installing: "installing"
        case .needsApproval: "needs approval"
        case .needsRestart: "needs restart"
        case .ready: "ready"
        case .failed: "failed"
        }
        // The extension's XPC service is named after its build, so an answer means this build's extension runs.
        let answers = await EngineLink.call(timeout: 3) { $0.revisions(reply: $1) } != nil
        let home = Diagnostics.homeKinds(s).joined(separator: " & ")
        let values = Diagnostics.netbirdValues(s) + (m.vpn.running.map(Diagnostics.netbirdValues) ?? [])
        var rejection = Diagnostics.lastRejection
        if !values.isEmpty, let text = rejection?.text { rejection?.text = Diagnostics.clean(text, values: values) }
        // The routes as the engine runs them, when it does.
        let shown = m.vpn.running ?? s, v = m.vpn.state, checks = ExitCheck.shared
        var live = Diagnostics.Live()
        live.on = v.phase == .on
        live.blocked = Set(v.blocked.keys)
        live.signIn = m.vpn.needingSignIn
        live.silent = Set(v.silent)
        live.dropping = Set(v.dropping)
        live.seen = Set(checks.state.answers.keys)
        if checks.state.attempts > 0, !checks.checking { live.failed = Set(checks.state.routes.keys).subtracting(live.seen) }
        let nodes = v.tsExitNodes.map(\.exitDevice)
        for r in shown.routes {
            guard let ip = r.tsExit else { continue }
            live.trouble[r.id] = RouteHealth.exitTrouble(ip: ip, name: r.tsName, status: TailscaleStatus(v.tsState), nodes: nodes,
                                                         listed: m.vpn.tsDevices != nil)
        }
        var explainedNetbird: Set<String> = []
        if live.on, Setup.netbirdSupported, let running = m.vpn.running {
            for r in running.routes {
                // Use the same fixed state words as for Tailscale. No name from NetBird goes into the report.
                switch NbPicker.warning(r, home: running.home, status: v.runState.netbird) {
                case .signedOut, .refused: live.trouble[r.id] = .signedOut
                case .unreachable: live.trouble[r.id] = .offline("")
                case .gone: live.trouble[r.id] = .gone("")
                case nil: continue
                }
                explainedNetbird.insert(r.id)
            }
        }
        // The known reason takes precedence over the generic route status. Keep the actual blocked count for the summary.
        var routeLive = live
        routeLive.blocked.subtract(explainedNetbird)
        routeLive.silent.subtract(explainedNetbird)
        routeLive.dropping.subtract(explainedNetbird)
        return DiagnosticsReport(
            app: "\(info?["CFBundleShortVersionString"] as? String ?? "?") (\(info?["CFBundleVersion"] as? String ?? "?"))",
            system: "macOS \(ProcessInfo.processInfo.operatingSystemVersionString)",
            extensionState: ext, extensionAnswers: answers, phase: m.vpn.state.phase.rawValue,
            killSwitch: s.prefs.killSwitch, killSwitchApplied: t.profile?.killSwitch,
            onDemand: s.prefs.alwaysOn, onDemandApplied: t.profile?.onDemand, onDemandUnavailable: t.onDemandUnavailable,
            providers: providers, imported: imported, home: home.isEmpty ? nil : home,
            runningDiffers: m.vpn.running.map { $0 != s },
            failure: Diagnostics.lastFailure, stop: Diagnostics.lastStop, rejection: rejection,
            sites: Diagnostics.Sites(s), localRules: Diagnostics.localRules(s),
            settings: [Diagnostics.filterLine(shown), Diagnostics.tunnelLine(shown, live)], routes: Diagnostics.routeLines(shown, routeLive),
            restart: Diagnostics.lastRestart)
    }

    static func providerName(_ id: String) -> String? {
        if id == "tailscale" { return "Tailscale exit node" }
        if id == "netbird" { return "NetBird exit" }
        return Providers.get(id)?.name
    }
}

/// Shows the report, then copies it on request: nothing leaves the Mac unless the user pastes it somewhere.
struct CopyDiagnosticsButton: View {
    @State private var copied = false
    @State private var report: String?
    /// Counts clicks of Copy, so an earlier "Copied" timer never clears a later one.
    @State private var copies = 0
    @State private var collecting = false

    var body: some View {
        Button(copied ? "Copied" : "Copy Diagnostics…") {
            collecting = true
            Task {
                report = await DiagnosticsReport.collect().text(now: .now, names: DiagnosticsReport.providerName)
                collecting = false
            }
        }
        .disabled(collecting)
        .help("Shows what would be copied: versions, the connection's state and what last failed, for a message to support.")
        .sheet(isPresented: Binding(get: { report != nil }, set: { if !$0 { report = nil } })) {
            if let report {
                SheetFrame(title: "Copy Diagnostics", subtitle: "Keys, addresses, host names and your setup's own values are hidden where unbraid recognises them. Read it before you share it. It lists your app and macOS versions, your providers' names and what last failed.") {
                    ScrollView {
                        Text(report).font(.system(size: 12, design: .monospaced)).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading).padding(Layout.gutter)
                    }
                    .frame(height: 320).background(Ink.surface)
                } actions: {
                    Button("Cancel", role: .cancel) { self.report = nil }.keyboardShortcut(.cancelAction).contentButton()
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(report, forType: .string)
                        self.report = nil
                        copies += 1
                        let mine = copies
                        copied = true
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            if copies == mine { copied = false }
                        }
                    }.keyboardShortcut(.defaultAction).contentButton(prominent: true)
                }
                .font(.system(size: 13))
            }
        }
    }
}
