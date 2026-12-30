import SwiftUI

/// "Offer this Mac as an exit node" on the Tailscale page, a section of its own. The switch shows the saved choice;
/// turning it on asks every time, and while sharing waits for Tailscale's approval the row under it says how to get it.
struct ExitNodeSection: View {
    let signedIn: Bool
    let reach: Bool

    private let exitNode = ExitNodeControl.shared
    private let networks = LocalNetworksControl.shared
    @State private var choosing = false
    private let model = AppModel.shared
    @State private var confirming = false

    var body: some View {
        let vpn = model.vpn
        // What runs decides; what would run says so while unbraid is off.
        let exitInUse = (vpn.routing?.tsExit ?? Compiler.activeExit(model.setup)) != nil
        let shown = ExitNodeOffer.shown(signedIn: signedIn, reach: reach, exitInUse: exitInUse, choice: exitNode.choice,
                                        saving: exitNode.saving, failed: exitNode.failed, approved: exitNode.approved,
                                        connected: vpn.state.phase == .on, paused: vpn.state.phase == .paused,
                                        running: vpn.state.tsState == "Running", engineOffers: exitNode.sharing)
        let on = signedIn && reach && (exitNode.choice || exitNode.saving == true)
        let line = ExitNodeText.line(shown)
        let sharing = LocalNetworksOffer.shown(signedIn: signedIn, reach: reach, choice: networks.choice, saving: networks.saving,
                                               failed: networks.failed, states: networks.states, connected: vpn.state.phase == .on,
                                               paused: vpn.state.phase == .paused, running: vpn.state.tsState == "Running")
        let pending = pendingRanges(sharing)
        Section {
            SettingsRow(title: ExitNodeText.title, caption: line, symbol: "arrow.up.forward.circle", captionLines: nil) {
                Toggle("", isOn: Binding(get: { on }, set: { wanted in
                    // Turning it on asks every time; turning it off never.
                    if wanted { confirming = true } else { exitNode.turnOff() }
                }))
                .rowSwitch()
                .disabled(!ExitNodeOffer.switchEnabled(signedIn: signedIn, reach: reach, exitInUse: exitInUse, on: on, saving: exitNode.saving))
                .accessibilityLabel(ExitNodeText.title).accessibilityHint(line)
            }
            networkRows(sharing)
            if shown == .waiting || !pending.isEmpty {
                let own = !Compiler.officialTs(model.setup.home)
                SettingsRow(title: ExitNodeText.approvalTitle,
                            caption: LocalNetworksText.approval(name: name, ownServer: own, exit: shown == .waiting, pending: pending), symbol: "checkmark.seal", captionLines: nil) {
                    if !own {
                        Button("Open Admin Console") { NSWorkspace.shared.open(URL(string: ExitNodeText.adminConsole)!) }.contentButton()
                    }
                }
            }
            if shown == .offFailed {
                SettingsRow(title: "Turn it off again", symbol: "exclamationmark.triangle") {
                    Button("Try Again") { exitNode.turnOff() }.contentButton()
                }
            }
        } header: {
            Text(ExitNodeText.section)
        } footer: {
            Text(ExitNodeText.footer)
        }
        .alert(ExitNodeText.confirmTitle, isPresented: $confirming) {
            // Return must not turn anything on.
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button("Turn On") { Task { await exitNode.turnOn() } }
        } message: {
            Text(ExitNodeText.confirm.joined(separator: "\n\n"))
        }
        .task { await exitNode.load() }
        .task { await networks.load() }
        .sheet(isPresented: $choosing) { LocalNetworksSheet(editing: !networks.choice.isEmpty) }
        .onChange(of: signedIn && reach) { if !signedIn || !reach { choosing = false } }
    }

    private func pendingRanges(_ shown: LocalNetworksOffer.Shown) -> [String] {
        switch shown {
        case .waiting, .mixed: networks.states.filter { $0.here && !$0.approved && networks.choice.contains($0.range) }.map(\.range)
        default: []
        }
    }

    @ViewBuilder private func networkRows(_ shown: LocalNetworksOffer.Shown) -> some View {
        let on = signedIn && reach && (!networks.choice.isEmpty || networks.saving == true)
        let line = LocalNetworksText.line(shown)
        SettingsRow(title: LocalNetworksText.title, caption: line, symbol: "network", captionLines: nil) {
            Toggle("", isOn: Binding(get: { on }, set: { wanted in
                if wanted { choosing = true } else { networks.turnOff() }
            })).rowSwitch().disabled(!signedIn || !reach || networks.saving != nil || shown == .offFailed)
                .accessibilityLabel(LocalNetworksText.title).accessibilityHint(line)
        }
        if on {
            SettingsRow(title: LocalNetworksText.selected, symbol: "network") {
                Button("Edit…") { choosing = true }.contentButton().disabled(networks.saving != nil)
                    .accessibilityLabel("Edit selected networks")
            }
        }
        if shown == .offFailed {
            SettingsRow(title: "Turn it off again", symbol: "exclamationmark.triangle") {
                Button("Try Again") { networks.turnOff() }.contentButton()
            }
        }
    }

    /// This Mac's name in Tailscale, as the admin console lists it.
    private var name: String { model.vpn.tsDevices?.me?.name ?? model.setup.tailscaleHostname }
}
