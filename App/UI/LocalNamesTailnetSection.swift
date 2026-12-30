import SwiftUI

/// The caller binds the saved preference and supplies the report and matching effective rules.
struct LocalNamesTailnetSection: View {
    let report: TsDns?
    let effective: [DnsRules.EffectiveRule]
    let homeThroughTailscale: Bool
    let signInWanted: Bool
    let vpnPhase: Snapshot.Phase
    let tailscaleStatus: TailscaleStatus?
    @Binding var useTailnetRules: Bool
    var netbirdHome: Home? = nil

    var body: some View {
        let text = LocalNamesTailnetText(report: report, effective: effective,
                                        homeThroughTailscale: homeThroughTailscale, useTailnetRules: useTailnetRules,
                                        signInWanted: signInWanted, vpnPhase: vpnPhase, tailscaleStatus: tailscaleStatus,
                                        netbirdHome: netbirdHome)
        LocalNamesReportSection(title: "From your tailnet", toggleTitle: "Use your tailnet's rules",
                                switchOn: text.switchOn, switchEnabled: text.switchEnabled, switchDetail: text.switchDetail,
                                rows: text.rows, summary: text.summary, footer: text.footer, preference: $useTailnetRules)
    }
}

struct LocalNamesReportSection: View {
    private static let rowHeight: CGFloat = 44

    let title: String
    let toggleTitle: String
    let switchOn: Bool
    let switchEnabled: Bool
    let switchDetail: String
    let rows: [LocalNamesTailnetText.Row]
    let summary: String?
    let footer: String?
    @Binding var preference: Bool

    /// The same heading and card as the page's own rules.
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 12) {
                    label(toggleTitle, switchDetail).accessibilityHidden(true)
                    Spacer(minLength: 8)
                    Toggle("", isOn: Binding(get: { switchOn }, set: { value in
                        if switchEnabled { preference = value }
                    }))
                    .rowSwitch()
                    .disabled(!switchEnabled)
                    .accessibilityLabel(toggleTitle)
                    .accessibilityHint(switchDetail)
                }
                .modifier(Line())

                ForEach(rows) { row in
                    Divider()
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        if row.warning {
                            Image(systemName: "exclamationmark.triangle")
                                .foregroundStyle(Color(nsColor: Palette.nsWarning))
                                .accessibilityHidden(true)
                        }
                        label(row.title, row.detail)
                    }
                    .modifier(Line())
                    .accessibilityElement(children: .combine)
                }
            }
            .background(Palette.surface, in: .rect(cornerRadius: 8))
            if let summary { note(summary) }
            if let footer { note(footer) }
        }
    }

    private func label(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title).font(.system(size: 13))
            Text(detail).font(.system(size: 12)).foregroundStyle(.secondary)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }

    private struct Line: ViewModifier {
        func body(content: Content) -> some View {
            content.padding(.horizontal, 12).padding(.vertical, 8)
                .frame(maxWidth: .infinity, minHeight: LocalNamesReportSection.rowHeight, alignment: .leading)
        }
    }
}
