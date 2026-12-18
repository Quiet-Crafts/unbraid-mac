import SwiftUI

/// The Local names subpage with the manual editor and the tailnet's rules.
struct LocalNamesPage: View {
    let setup: Setup
    let phase: Snapshot.Phase
    let tailscaleStatus: TailscaleStatus?
    let report: TsDns?
    let effective: [DnsRules.EffectiveRule]
    var hasDefaultTunnel = false
    let signInWanted: Bool
    @Binding var rules: [DnsRule]
    @Binding var useTailnetRules: Bool
    let backTitle: String
    let onBack: () -> Void
    let onHome: () -> Void
    var gate = LocalNamesGate.production

    @State private var editor: Editor?

    private var text: LocalNamesText {
        LocalNamesText(rules: rules, setup: setup, phase: phase, tailscaleStatus: tailscaleStatus,
                       effective: effective, useTailnetRules: useTailnetRules)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button(action: onBack) {
                Label(backTitle, systemImage: "chevron.left").font(.system(size: 13)).foregroundStyle(Palette.adaptive((0xA94B0E, 0xFFA66B)))
            }
            .buttonStyle(.borderless)
            .keyboardShortcut("[", modifiers: .command)
            .accessibilityLabel("Back to \(backTitle)")
            .padding(.horizontal, 20).padding(.top, 16)

            VStack(alignment: .leading, spacing: 2) {
                Text("Local names").font(.system(size: 26, weight: .bold)).tracking(-0.3)
                    .accessibilityAddTraits(.isHeader)
                if gate.showsManualRules {
                    Text(text.summary).font(.system(size: 13)).foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 20).padding(.vertical, 16)

            ScrollView { content }
        }
        .onExitCommand(perform: onBack)
        .sheet(item: $editor) { target in
            LocalNamesEditSheet(draft: target.draft, before: target.rule, setup: setup, phase: phase,
                                tailscaleStatus: tailscaleStatus, rules: $rules, onClose: { editor = nil },
                                report: report, useTailnetRules: useTailnetRules, hasDefaultTunnel: hasDefaultTunnel)
        }
    }

    var content: some View {
        VStack(alignment: .leading, spacing: 16) {
            if gate.showsManualRules { manualSection(text) }
            if setup.tailscale || setup.home.tsEnrolled != nil || report != nil {
                VStack(alignment: .leading, spacing: 8) {
                    LocalNamesTailnetSection(report: report, effective: effective, homeThroughTailscale: setup.home.tailscale,
                                             signInWanted: signInWanted, vpnPhase: phase, tailscaleStatus: tailscaleStatus,
                                             useTailnetRules: $useTailnetRules)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            if gate.showsManualRules {
                Text(text.footer).font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 20).padding(.bottom, 16)
        .accessibilityElement(children: .contain)
    }

    private func manualSection(_ text: LocalNamesText) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Your rules").font(.headline).accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 0) {
                if text.isEmpty {
                    ContentUnavailableView {
                        Label("No Local Names", systemImage: "network")
                    } description: {
                        Text("Add one so names like printer.lan are answered at home, through Tailscale or your home WireGuard tunnel.")
                    } actions: {
                        addButton
                    }
                } else {
                    ForEach(text.rows, id: \.rule.names) { row in
                        ruleRow(row)
                        Divider()
                    }
                    if text.canAdd { addButton.padding(12) }
                }
                if text.needsTunnel { tunnelSetup }
                if let limit = text.limit {
                    Text(limit).font(.callout).foregroundStyle(.secondary).padding(12)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.surface, in: .rect(cornerRadius: 8))
        }
    }

    private func ruleRow(_ row: LocalNamesText.Row) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(row.rule.names)
                if row.warning {
                    Label(row.detail, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(Color(nsColor: Palette.nsWarning))
                } else {
                    Text(row.detail).foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)
            Spacer()
            Button("Edit…") { editor = .edit(row.rule) }
                .accessibilityLabel("Edit \(row.rule.names)")
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
    }

    private var tunnelSetup: some View {
        Button(action: onHome) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Set up Tailscale or a home WireGuard tunnel first")
                    Text("Local names are answered through one of them").foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
            }
            .padding(12)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Set up Tailscale or a home WireGuard tunnel first")
        .accessibilityHint("Local names are answered through one of them")
    }

    private var addButton: some View {
        Button("Add Names…") {
            guard rules.count < DnsRules.max, let via = LocalNamesDraft.tunnels(setup).first else { return }
            editor = .add(via)
        }
    }

    private enum Editor: Hashable, Identifiable {
        case add(DnsRule.Via), edit(DnsRule)

        var id: Self { self }

        var rule: DnsRule? {
            if case .edit(let rule) = self { return rule }
            return nil
        }

        var draft: LocalNamesFields {
            switch self {
            case .add(let via): .init(names: "", server: "", via: via)
            case .edit(let rule): .init(names: rule.names, server: rule.server, via: rule.via)
            }
        }
    }
}
