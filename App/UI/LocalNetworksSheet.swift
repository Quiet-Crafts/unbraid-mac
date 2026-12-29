import SwiftUI
import SystemConfiguration

struct LocalNetworksSheet: View {
    let editing: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var rows: [LocalNetworks.Row]?
    @State private var selected: [String: LocalNetworks.Kind] = [:]
    @State private var failed = false

    var body: some View {
        SheetFrame(title: editing ? LocalNetworksText.selected : "Share local networks?") {
            VStack(alignment: .leading, spacing: 10) {
                if !editing {
                    Text("People allowed by your Tailscale rules may reach printers, storage and other devices on the networks you select.")
                    Text("Choose only networks you trust and have permission to share.")
                    Text("Each network needs Tailscale approval.")
                    Text("Choose networks").font(.headline)
                }
                if let rows {
                    if rows.isEmpty { Text("Connect this Mac to a local network to share it.") }
                    else {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 12) {
                                ForEach(rows.indices, id: \.self) { index in row(rows[index]) }
                            }.frame(maxWidth: .infinity, alignment: .leading)
                        }.frame(height: min(220, CGFloat(rows.count * 64)))
                    }
                    if selected.count == LocalNetworks.limit { Text("16 networks selected. Deselect one to choose another.") }
                } else if failed { Text(LocalNetworksText.line(.onFailed)) }
                else { ProgressView().controlSize(.small) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Layout.gutter).padding(.bottom, 16)
        } actions: {
            Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.defaultAction)
            Button(editing ? (selected.isEmpty ? "Turn Off" : "Save") : "Turn On") {
                let wanted = selected
                dismiss()
                Task { await LocalNetworksControl.shared.save(wanted) }
            }.disabled(rows == nil || (!editing && selected.isEmpty))
        }
        .onExitCommand { dismiss() }
        .task {
            guard var list = await LocalNetworksControl.shared.load() else { failed = true; return }
            let interfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? []
            for i in list.indices {
                if let name = list[i].interface, let device = interfaces.first(where: { SCNetworkInterfaceGetBSDName($0) as String? == name }) {
                    let type = SCNetworkInterfaceGetInterfaceType(device)
                    list[i].kind = type == kSCNetworkInterfaceTypeIEEE80211 ? .wifi : type == kSCNetworkInterfaceTypeEthernet ? .ethernet : .other
                }
                if editing && list[i].chosen { selected[list[i].range] = list[i].kind ?? .other }
            }
            rows = list
            // The first look only asks a second connection's router for its address; the answer is there at a later one.
            for _ in 0..<5 {
                guard let shown = rows, shown.contains(where: { $0.here && !$0.recognisable }) else { return }
                do { try await Task.sleep(for: .seconds(2)) } catch { return }
                guard let newer = await LocalNetworksControl.shared.load(), !Task.isCancelled else { return }
                rows = LocalNetworks.recognised(shown, in: newer)
            }
        }
    }

    private func row(_ row: LocalNetworks.Row) -> some View {
        let checked = row.recognisable && selected[row.range] != nil
        let title = row.kind == .wifi ? "Wi-Fi network" : row.kind == .ethernet ? "Ethernet network" : "Network"
        return Toggle(isOn: Binding(get: { checked }, set: { selected[row.range] = $0 ? (row.kind ?? .other) : nil })) {
            VStack(alignment: .leading) {
                Text(title)
                Text(row.range + " · " + (row.here ? "Connected" : "Not connected")).foregroundStyle(Ink.dim)
                if !row.recognisable { Text("unbraid can't recognise this network, so it can't be shared.").font(.caption) }
            }
        }.toggleStyle(.checkbox).disabled(!row.recognisable || (!checked && selected.count == LocalNetworks.limit))
    }
}
