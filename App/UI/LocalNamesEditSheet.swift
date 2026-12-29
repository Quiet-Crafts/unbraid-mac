import SwiftUI

/// Edits a draft until Add, Save, or a confirmed Delete applies a change to the caller's list.
struct LocalNamesEditSheet: View {
    @State var draft: LocalNamesFields
    let before: DnsRule?
    let setup: Setup
    let phase: Snapshot.Phase
    let tailscaleStatus: TailscaleStatus?
    @Binding var rules: [DnsRule]
    let onClose: () -> Void
    var report: TsDns? = nil
    var useTailnetRules = false
    var hasDefaultTunnel = false
    var netbirdStatus: NbStatus? = nil
    var netbirdSupported = Setup.netbirdSupported

    @State private var confirmingDelete = false
    @State private var deleteError: String?

    private var text: LocalNamesEditorText {
        LocalNamesEditorText(draft: draft, before: before, rules: rules, setup: setup, phase: phase,
                             tailscaleStatus: tailscaleStatus, report: report, useTailnetRules: useTailnetRules,
                             hasDefaultTunnel: hasDefaultTunnel, netbirdStatus: netbirdStatus, netbirdSupported: netbirdSupported)
    }

    var body: some View {
        let text = text
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                Text(before == nil ? "Add Names" : "Edit Names").font(.title2.bold())
                    .accessibilityAddTraits(.isHeader)
                Text(before == nil ? "Answered by your home network, through a home tunnel" :
                    "What answers those names, and through which tunnel")
                    .font(.system(size: 12)).foregroundStyle(.secondary)
            }
            .padding(.bottom, 14)

            VStack(alignment: .leading, spacing: 14) {
                field("Names ending in", value: Self.limited($draft.names, to: LocalNamesDraft.nameTyped),
                      placeholder: "lan", error: text.nameError, hint: text.nameHint)
                if let warning = text.warning { warningLine(warning) }
                field("Answered by", value: Self.limited($draft.server, to: LocalNamesDraft.serverTyped),
                      placeholder: "192.168.1.1", error: text.serverError,
                      hint: "A server on your home network")
                if !text.options.isEmpty {
                    Picker("Through", selection: $draft.via) {
                        ForEach(text.options, id: \.self) { via in Text(LocalNamesText.tunnelName(via)).tag(via) }
                    }
                    .pickerStyle(.segmented)
                }
                if let note = text.tunnelNote { warningLine(note) }
                if let error = deleteError ?? text.saveError {
                    Text(error).font(.caption).foregroundStyle(Palette.block)
                }
            }
            .padding(.bottom, 16)

            Divider()
            HStack(spacing: 8) {
                if before != nil {
                    Button("Delete…", role: .destructive) { confirmingDelete = true }
                }
                Spacer()
                Button("Cancel", role: .cancel, action: onClose).keyboardShortcut(.cancelAction)
                Button(before == nil ? "Add" : "Save", action: save)
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(!text.canSave)
            }
            .padding(.vertical, 12)
        }
        .padding(.horizontal, 20).padding(.top, 20)
        .frame(width: 480)
        .alert("Delete your rule for \(before?.names ?? "")?", isPresented: $confirmingDelete) {
            if netbirdSupported {
                Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            } else {
                Button("Cancel", role: .cancel) {}
            }
            Button("Delete", role: .destructive, action: confirmDelete)
        } message: {
            if let warning = text.deleteWarning { Text(warning) }
        }
        .onChange(of: deleteError ?? text.saveError ?? text.serverError ?? text.nameError) { _, error in
            if netbirdSupported, let error { AccessibilityNotification.Announcement(error).post() }
        }
    }

    func save() {
        apply(text.change)
    }

    private func confirmDelete() {
        let deletion = text.deletion
        if case .refused = deletion { deleteError = LocalNamesEditorText.gone }
        else { apply(deletion) }
    }

    static func limited(_ value: Binding<String>, to limit: Int) -> Binding<String> {
        Binding(get: { value.wrappedValue }, set: { input in
            var prefix = input.utf16.prefix(limit)
            if let last = prefix.last, (0xD800...0xDBFF).contains(last) {
                prefix = prefix.dropLast()
            }
            value.wrappedValue = String(decoding: prefix, as: UTF16.self)
        })
    }

    private func field(_ label: String, value: Binding<String>, placeholder: String, error: String?, hint: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.system(size: 13, weight: .medium))
            TextField(label, text: value, prompt: Text(placeholder))
                .labelsHidden().textFieldStyle(.roundedBorder).disableAutocorrection(true)
                .accessibilityLabel(label)
            Text(error ?? hint).font(.caption).foregroundStyle(error == nil ? Color.secondary : Palette.block)
        }
    }

    private func warningLine(_ message: String) -> some View {
        Label(message, systemImage: "exclamationmark.triangle")
            .font(.caption).foregroundStyle(Color(nsColor: Palette.nsWarning))
    }

    private func apply(_ change: LocalNamesDraft.Change?) {
        guard case .changed(let updated) = change else { return }
        rules = updated
        onClose()
    }
}
