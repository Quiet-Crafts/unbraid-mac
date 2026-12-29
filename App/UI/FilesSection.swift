import SwiftUI

/// "Send and receive files" on the Tailscale page. The switch shows the saved choice; turning it on asks nothing (macOS
/// asks for Downloads itself, at the first file).
struct FilesSection: View {
    let signedIn: Bool
    let reach: Bool
    let exitNode: Bool

    private let files = FilesControl.shared
    private let model = AppModel.shared

    var body: some View {
        if signedIn {
            let connected = model.vpn.state.phase == .on && model.vpn.state.tsState == "Running"
            let row = FileSend.Switch.row(reach: reach, exitNode: exitNode, choice: files.choice, saving: files.saving,
                                          failed: files.failed, shareOff: connected && files.canShareFiles == false)
            Section {
                SettingsRow(title: "Send and receive files", caption: row.caption, symbol: "doc", captionLines: nil) {
                    Toggle("", isOn: Binding(get: { row.on }, set: { wanted in
                        if wanted { Task { await files.turnOn() } } else { files.turnOff() }
                    }))
                    .rowSwitch()
                    .disabled(!row.enabled)
                    .accessibilityLabel("Send and receive files").accessibilityHint(row.caption)
                }
                if row.tryAgain {
                    SettingsRow(title: "Turn it off again", symbol: "exclamationmark.triangle") {
                        Button("Try Again") { files.turnOff() }.contentButton()
                    }
                }
            } header: { Text("Files") } footer: {
                if row.on { Text("If unbraid is missing from Finder's Share menu, choose Edit Extensions… and turn on unbraid.") }
            }
            .task { await files.load() }
        }
    }
}
