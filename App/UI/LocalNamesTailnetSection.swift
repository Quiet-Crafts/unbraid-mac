import SwiftUI

/// The caller binds the saved preference and supplies the report and matching effective rules.
struct LocalNamesTailnetSection: View {
    private static let rowHeight: CGFloat = 44

    let report: TsDns?
    let effective: [DnsRules.EffectiveRule]
    let homeThroughTailscale: Bool
    let signInWanted: Bool
    let vpnPhase: Snapshot.Phase
    let tailscaleStatus: TailscaleStatus?
    @Binding var useTailnetRules: Bool

    var body: some View {
        let text = LocalNamesTailnetText(report: report, effective: effective,
                                        homeThroughTailscale: homeThroughTailscale, useTailnetRules: useTailnetRules,
                                        signInWanted: signInWanted, vpnPhase: vpnPhase, tailscaleStatus: tailscaleStatus)
        Section {
            Toggle(isOn: Binding(get: { text.switchOn }, set: { value in
                if text.switchEnabled { useTailnetRules = value }
            })) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("Use your tailnet's rules").font(.system(size: 13))
                    Text(text.switchDetail).font(.system(size: 12)).foregroundStyle(.secondary)
                }
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            .disabled(!text.switchEnabled)
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Use your tailnet's rules")
            .accessibilityHint(text.switchDetail)
            .frame(minHeight: Self.rowHeight)

            ForEach(text.rows) { row in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    if row.warning {
                        Image(systemName: "exclamationmark.triangle")
                            .foregroundStyle(Color(nsColor: Palette.nsWarning))
                            .accessibilityHidden(true)
                    }
                    VStack(alignment: .leading, spacing: 1) {
                        Text(row.title).font(.system(size: 13))
                        Text(row.detail).font(.system(size: 12)).foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity, minHeight: Self.rowHeight, alignment: .leading)
                .accessibilityElement(children: .combine)
            }
        } header: {
            Text("From your tailnet")
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                if let summary = text.summary { Text(summary) }
                if let footer = text.footer { Text(footer) }
            }
        }
    }
}
