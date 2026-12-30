import SwiftUI

/// "Let devices reach this Mac" on the Tailscale page. The switch shows the saved choice; "open" and the address come
/// only from the running engine.
struct InboundSection: View {
    let signedIn: Bool
    let reach: Bool

    private let inbound = InboundControl.shared
    private let model = AppModel.shared
    @State private var confirming = false
    @State private var confirmingSharing = false
    @State private var help = false

    var body: some View {
        let shown = Inbound.shown(signedIn: signedIn, reach: reach, choice: inbound.choice, saving: inbound.saving, failed: inbound.failed,
                                  connected: model.vpn.state.phase == .on, paused: model.vpn.state.phase == .paused,
                                  running: model.vpn.state.tsState == "Running", engineOpen: inbound.engineOpen,
                                  address: inbound.savedAddress, opened: inbound.opened)
        let on = signedIn && reach && (inbound.choice || inbound.saving == true)
        let main = on && inbound.saving == nil
        let line = InboundText.line(shown)
        let address: String? = if case .open(let a) = shown { a } else { nil }
        Section {
            SettingsRow(title: InboundText.title, caption: line, symbol: "arrow.down.backward.circle", captionLines: nil) {
                Toggle("", isOn: Binding(get: { on }, set: { wanted in
                    // Turning it on asks every time; turning it off never.
                    if wanted { confirming = true } else { inbound.turnOff() }
                }))
                .rowSwitch()
                .disabled(!signedIn || !reach || inbound.saving != nil)
                .accessibilityLabel(InboundText.title).accessibilityHint(line)
            }
            if inbound.failed {
                SettingsRow(title: "Turn it off again", symbol: "exclamationmark.triangle") {
                    Button("Try Again") { inbound.turnOff() }.contentButton()
                }
            }
            // macOS's own services: only on top of the choice above, and asked about every time it is turned on.
            let sharing = main && inbound.sharing
            let sharingLine = InboundText.sharingLine(main: main, on: sharing, blocked: inbound.sharingBlocked)
            SettingsRow(title: InboundText.sharingTitle, caption: sharingLine, symbol: "display", captionLines: nil) {
                Toggle("", isOn: Binding(get: { sharing }, set: { wanted in
                    if wanted { confirmingSharing = true } else { inbound.setSharing(false) }
                }))
                .rowSwitch()
                .disabled(!main)
                .accessibilityLabel(InboundText.sharingTitle).accessibilityHint(sharingLine)
            }
            SettingsRow(title: InboundText.helpTitle, symbol: "questionmark.circle") {
                Button("Show…") { help = true }.contentButton().accessibilityLabel(InboundText.helpTitle)
            }
        } footer: {
            Text(InboundText.note(on: on, address: address))
        }
        .alert(InboundText.confirmTitle, isPresented: $confirming) {
            Button("Cancel", role: .cancel) {}
            Button("Turn On") { Task { await inbound.turnOn() } }
        } message: {
            Text(InboundText.confirm.joined(separator: "\n\n"))
        }
        .alert(InboundText.sharingConfirmTitle, isPresented: $confirmingSharing) {
            // Return must not open anything.
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button("Turn On") { inbound.setSharing(true) }
        } message: {
            Text(InboundText.sharingConfirm.joined(separator: "\n\n"))
        }
        .onChange(of: main) { if !main { confirmingSharing = false } }
        .sheet(isPresented: $help) {
            VStack(alignment: .leading, spacing: 12) {
                Text(InboundText.helpTitle).font(.headline)
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(InboundText.help, id: \.self) { Text($0).fixedSize(horizontal: false, vertical: true) }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(.trailing, 20) // A scroll bar that always shows covers no text.
                }
                HStack {
                    Spacer()
                    Button("Close") { help = false }.keyboardShortcut(.cancelAction)
                }
            }
            .padding(20).frame(width: 440, height: 420)
        }
        .task { await inbound.load() }
    }
}
