import SwiftUI

struct ServeSection: View {
    let signedIn: Bool
    let reach: Bool
    private let model = AppModel.shared
    @State private var control = ServeControl()
    @State private var adding = false
    @State private var confirming: TailnetServe.Entry?

    var body: some View {
        let rows = control.rows ?? []
        Section {
            ForEach(rows, id: \.entry.port) { row in
                let entry = row.entry
                let state = row.shown(connected: model.vpn.state.phase == .on, paused: model.vpn.state.phase == .paused, reach: reach)
                SettingsRow(title: "\(row.name) · \(entry.web ? "Web page" : "Service") on port \(entry.target)",
                            caption: state.line(row), symbol: entry.web ? "globe" : "network", captionLines: nil) {
                    Menu("Options") {
                        if case .ready(let address) = state {
                            Button("Copy Address") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(address, forType: .string)
                            }
                        }
                        if entry.on { Button("Turn Off") { control.change(entry, "off") } }
                        else {
                            Button("Turn On…") { confirming = entry }
                                .disabled(!signedIn || !reach || (entry.web && !Compiler.officialTs(model.setup.home)))
                        }
                        Button("Remove from List") { control.change(entry, "remove") }
                    }.fixedSize().disabled(control.saving)
                }
            }
            SettingsRow(title: rows.isEmpty ? "Share something running on this Mac." : "Share another web page or service",
                        caption: !signedIn ? InboundText.line(.signedOut) : !reach ? InboundText.line(.reachOff)
                            : control.failed ? "Couldn't save the change. Try again." : control.unavailable ? "Couldn't check sharing. Try again." : nil,
                        symbol: "plus.circle") {
                Button("Add…") { adding = true }.contentButton()
                    .disabled(!signedIn || !reach || control.saving || control.rows == nil || rows.count >= TailnetServe.limit)
            }
            if rows.contains(where: { $0.entry.on && $0.status?.State == "needs-setup" }) {
                SettingsRow(title: "Set up web sharing", caption: "In the Tailscale admin console, open DNS and turn on MagicDNS and HTTPS certificates. If you can't change them, ask your network administrator.",
                            symbol: "checkmark.seal", captionLines: nil) {
                    Button("Open Admin Console") { NSWorkspace.shared.open(URL(string: "https://login.tailscale.com/admin/dns")!) }.contentButton()
                }
            }
        } header: {
            Text("Web pages and services")
        } footer: {
            Text("Only people and devices allowed by your Tailscale rules can connect through unbraid. This may include everyone on your Tailscale network.")
        }
        .task { await control.watch() }
        .sheet(isPresented: $adding) { ServeSheet(control: control) }
        .alert("Turn on sharing?", isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } }), presenting: confirming) { entry in
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button("Turn On") { control.change(entry, "on") }
        } message: { entry in
            Text(points(entry.name, web: entry.web))
        }
        .onChange(of: signedIn && reach && model.accountChange == nil && !model.changingSharing && !model.needsAccountSelection) {
            adding = false
            confirming = nil
        }
    }
}

private func points(_ name: String, web: Bool) -> String {
    let devices = AppModel.shared.vpn.tsDevices
    var lines = ["People allowed on \(devices?.network ?? "your Tailscale network") can use \(name) while unbraid is on.",
                 "They may be able to change data or settings in the app."]
    if web {
        if let dns = devices?.me?.dns, dns.contains(".") { lines.append("The name \(dns) will appear in a public certificate log.") }
        else { lines.append("This Mac's Tailscale name will appear in a public certificate log.") }
    }
    return lines.map { "• " + $0 }.joined(separator: "\n")
}

private struct ServeSheet: View {
    let control: ServeControl
    @Environment(\.dismiss) private var dismiss
    @State private var port = ""
    @State private var checked = ""
    @State private var result: TailnetServe.Check?
    @State private var web: Bool?
    private var official: Bool { Compiler.officialTs(AppModel.shared.setup.home) }
    private var program: String? {
        if checked == port, case .found(let path) = result { return path }
        return nil
    }

    var body: some View {
        SheetFrame(title: "Share a web page or service") {
            VStack(alignment: .leading, spacing: 10) {
                Text("Port on this Mac").font(.headline)
                TextField("Port on this Mac", text: $port).labelsHidden()
                Text("Find the port in the app's settings or after the colon in its local address.").foregroundStyle(Ink.dim)
                if checked == port, let result { Text(line(result)) }
                Text("What are you sharing?").font(.headline)
                choice(true, "A web page", "People open it in a browser using HTTPS.").disabled(!official)
                if !official { Text("Web sharing needs HTTPS certificates from Tailscale. Your server doesn't provide them.") }
                choice(false, "Another service", "People connect with another app. unbraid forwards the connection without adding HTTPS.")
                if let program { Text(points(TailnetServe.name(program), web: web == true)).fixedSize(horizontal: false, vertical: true) }
            }.frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Layout.gutter).padding(.bottom, 16)
        } actions: {
            Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            Button("Share") {
                guard let program, let web, let target = Int(port) else { return }
                control.add(target, web: web, shown: program)
                dismiss()
            }.disabled(program == nil || web == nil || (web == true && !official) || control.saving)
        }
        .task(id: port) {
            let input = port
            result = nil
            guard !input.isEmpty else { return }
            do { try await Task.sleep(for: .milliseconds(350)) } catch { return }
            let answer = await control.check(Int(input) ?? 0)
            guard !Task.isCancelled, input == port else { return }
            checked = input
            result = answer
        }
    }

    private func choice(_ value: Bool, _ title: String, _ help: String) -> some View {
        Button { web = value } label: {
            HStack(alignment: .top) {
                Image(systemName: web == value ? "circle.inset.filled" : "circle")
                VStack(alignment: .leading) { Text(title); Text(help).foregroundStyle(Ink.dim).fixedSize(horizontal: false, vertical: true) }
            }
        }.buttonStyle(.plain).accessibilityAddTraits(web == value ? .isSelected : [])
    }

    private func line(_ check: TailnetServe.Check) -> String {
        switch check {
        case .found(let path): "App: \(TailnetServe.name(path))"
        case .invalid: "Enter a port from 1024 to 65535."
        case .listed: "This port is already listed. Open its Options to make changes."
        case .none: "No app is using this port. Start the app or check the number."
        case .other: "This app belongs to another Mac user. Choose an app you started."
        case .unknown: "Couldn't check which app uses this port. Restart the app and try again."
        }
    }
}

private extension TailnetServe.Shown {
    func line(_ row: TailnetServe.Row) -> String {
        switch self {
        case .ready(let address): "Sharing · \(address)"
        case .off: "Off"
        case .starting: row.entry.web ? "Setting up the HTTPS address…" : "Starting sharing…"
        case .stopped: "Sharing stopped. Start \(row.name) again."
        case .another: "A different app is using this port. Remove this entry and add the app you want to share."
        case .setup: "Web sharing needs setup. See Set up web sharing below."
        case .failed: "Couldn't get an HTTPS address. unbraid tries again by itself."
        case .paused: "Sharing paused. Resume unbraid."
        case .disconnected: "Sharing stopped. Turn on unbraid."
        case .noReach: "Sharing stopped. Turn on Reach your tailnet."
        case .unknown: "Couldn't check which app uses this port. Restart the app and try again."
        }
    }
}
