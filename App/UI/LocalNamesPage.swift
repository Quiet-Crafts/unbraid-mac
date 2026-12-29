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
    var netbirdStatus: NbStatus? = nil
    var useNetbirdRules: Binding<Bool>? = nil
    var netbirdSupported = Setup.netbirdSupported

    @State private var editor: Editor?
    @State private var lastEditor: Editor?
    @FocusState private var editFocus: Editor?

    private var currentNetbird: NbStatus? {
        #if UNBRAID_TESTS
        return netbirdStatus
        #else
        return netbirdStatus ?? AppModel.shared.netbirdPresentationStatus
        #endif
    }

    private var netbirdPreference: Binding<Bool>? {
        #if UNBRAID_TESTS
        return useNetbirdRules
        #else
        let model = AppModel.shared
        return useNetbirdRules ?? Binding(get: { model.setup.prefs.netbirdDns },
                                          set: { enabled in model.setPrefs { $0.netbirdDns = enabled } })
        #endif
    }

    private var netbirdDefaultTunnel: Bool {
        #if UNBRAID_TESTS
        return hasDefaultTunnel
        #else
        return hasDefaultTunnel || AppModel.shared.vpn.hasDefaultLocalNamesTunnel(for: setup.defaultRoute)
        #endif
    }

    private var text: LocalNamesText {
        LocalNamesText(rules: rules, setup: setup, phase: phase, tailscaleStatus: tailscaleStatus,
                       effective: effective, useTailnetRules: useTailnetRules, netbirdStatus: currentNetbird,
                       netbirdSupported: netbirdSupported)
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
        .sheet(item: $editor, onDismiss: restoreEditFocus) { target in
            LocalNamesEditSheet(draft: target.draft, before: target.rule, setup: setup, phase: phase,
                                tailscaleStatus: tailscaleStatus, rules: $rules, onClose: { editor = nil },
                                report: report, useTailnetRules: useTailnetRules, hasDefaultTunnel: hasDefaultTunnel,
                                netbirdStatus: currentNetbird, netbirdSupported: netbirdSupported)
        }
    }

    var content: some View {
        VStack(alignment: .leading, spacing: 16) {
            if gate.showsManualRules { manualSection(text) }
            if netbirdSupported, setup.home.netbirdReady, let preference = netbirdPreference {
                let network = LocalNamesNetbirdText(setup: setup, phase: phase, status: currentNetbird,
                                                    tailnetReport: report, tailnet: effective, hasDefaultTunnel: netbirdDefaultTunnel)
                VStack(alignment: .leading, spacing: 8) {
                    LocalNamesReportSection(title: LocalNamesNetbirdText.title, toggleTitle: LocalNamesNetbirdText.toggle,
                                            switchOn: network.switchOn, switchEnabled: network.switchEnabled,
                                            switchDetail: network.switchDetail, rows: network.rows, summary: network.summary,
                                            footer: network.footer, preference: preference)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            if setup.tailscale || setup.home.tsEnrolled != nil || report != nil {
                VStack(alignment: .leading, spacing: 8) {
                    LocalNamesTailnetSection(report: report, effective: effective, homeThroughTailscale: setup.home.tailscale,
                                             signInWanted: signInWanted, vpnPhase: phase, tailscaleStatus: tailscaleStatus,
                                             useTailnetRules: $useTailnetRules, netbirdHome: netbirdSupported ? setup.home : nil)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            if gate.showsManualRules {
                Text(netbirdSupported ? LocalNamesNetbirdText.pageNote : text.footer).font(.caption).foregroundStyle(.secondary)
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
                        Text(netbirdSupported ? LocalNamesNetbirdText.emptyManual : "Add one so names like printer.lan are answered at home, through Tailscale or your home WireGuard tunnel.")
                    } actions: {
                        addButton
                    }
                    .frame(maxWidth: .infinity).padding(.vertical, 20)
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
            let target = Editor.edit(row.rule)
            Button("Edit…") {
                if netbirdSupported { lastEditor = target }
                editor = target
            }
            .focused($editFocus, equals: target)
            .accessibilityLabel("Edit \(row.rule.names)")
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
    }

    private var tunnelSetup: some View {
        let title = netbirdSupported ? LocalNamesNetbirdText.setupTitle : "Set up Tailscale or a home WireGuard tunnel first"
        return Button(action: onHome) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                    Text("Local names are answered through one of them").foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
            }
            .padding(12)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityHint("Local names are answered through one of them")
    }

    private func restoreEditFocus() {
        guard netbirdSupported else { return }
        if case .edit(let before) = lastEditor, !rules.contains(before) {
            if let rule = rules.first(where: { $0.names == before.names }) { editFocus = .edit(rule) }
            else { editFocus = LocalNamesDraft.tunnels(setup, netbirdSupported: netbirdSupported).first.map(Editor.add) }
        } else {
            editFocus = lastEditor
        }
    }

    private var addButton: some View {
        let target = LocalNamesDraft.tunnels(setup, netbirdSupported: netbirdSupported).first.map(Editor.add)
        return Button("Add Names…") {
            guard rules.count < DnsRules.max, let target else { return }
            if netbirdSupported { lastEditor = target }
            editor = target
        }
        .focused($editFocus, equals: target ?? .add(.wireGuard))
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
