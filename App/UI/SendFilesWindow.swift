import SwiftUI

@Observable
final class ShareFiles {
    static let shared = ShareFiles()

    struct Request: Identifiable {
        let id = UUID()
        let urls: [URL]
    }

    var request: Request?
}

/// A Finder selection stays here while the connection and its device list change.
struct SendFilesWindow: View {
    let request: ShareFiles.Request
    @Environment(\.dismissWindow) private var dismissWindow
    @State private var validation: Result<FileSend.Selection, FileSend.Problem>?
    @State private var chosen: Recipient?

    private let vpn = Connection.shared
    private let files = FilesControl.shared

    private struct Recipient: Equatable {
        let epoch: Int
        let reference: TailnetDevices.Reference

        func check(_ vpn: Connection, _ files: FilesControl) -> TailnetDevices.Device? {
            guard let session = vpn.tsDeviceSession, session.epoch == epoch, let thisMac = session.devices.me,
                  files.canShareFiles != false,
                  let device = TailnetDevices.row(reference, in: session)?.device,
                  FileSend.canSend(choice: files.choice, connected: vpn.state.phase == .on,
                                   thisMac: thisMac.id == device.id, online: device.online,
                                   receives: device.canReceiveFiles) else { return nil }
            return device
        }
    }

    var body: some View {
        let session = vpn.tsDeviceSession
        let state = FileSend.ShareState(access: vpn.tsDeviceAccess, session: session, choice: files.choice,
                                        canShare: files.canShareFiles, running: files.board.running?.device)
        let canSend = chosen.map { target in
            session?.epoch == target.epoch && state.devices.contains { $0.reference == target.reference && $0.selectable }
        } ?? false
        VStack(spacing: 0) {
            Group {
                switch validation {
                case .success(let selection):
                    VStack(alignment: .leading, spacing: 16) {
                        summary(selection)
                        if let message = state.message {
                            Text(message).frame(maxWidth: .infinity).padding(16)
                                .background(Ink.surface, in: .rect(cornerRadius: Corner.inner))
                        } else if let session {
                            devices(state.devices, in: session)
                        }
                    }
                case .failure(let problem):
                    VStack(alignment: .leading, spacing: 4) {
                        Text(problem.words.title).fontWeight(.semibold)
                        if let detail = problem.words.detail { Text(detail).foregroundStyle(Ink.dim) }
                    }
                case nil:
                    ProgressView().controlSize(.small).accessibilityLabel("Checking files")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            Divider()
            HStack {
                Spacer()
                if case .failure = validation {
                    Button("Close", action: close).contentButton().keyboardShortcut(.cancelAction)
                } else {
                    Button("Cancel", action: close).contentButton().keyboardShortcut(.cancelAction)
                    if case .success = validation {
                        switch state.action {
                        case .openMain:
                            Button("Open unbraid", action: AppDelegate.openMain).contentButton(prominent: true)
                        case .openTailscale:
                            Button("Open Tailscale Settings", action: SettingsView.openTailscale).contentButton(prominent: true)
                        case nil:
                            if state.message == nil {
                                Button("Send", action: send).contentButton(prominent: true)
                                    .keyboardShortcut(.defaultAction).disabled(!canSend)
                            }
                        }
                    }
                }
            }
            .padding(12)
        }
        .frame(width: 400)
        .foregroundStyle(Ink.text)
        .background(Ink.ground)
        .onChange(of: chosen != nil && !canSend) { _, invalid in if invalid { chosen = nil } }
        .task {
            let urls = request.urls
            let checked = await Task.detached(priority: .userInitiated) {
                FileSend.open(urls).map { FileSend.Selection(first: urls[0].lastPathComponent, sizes: $0.map(\.size)) }
            }.value
            if !Task.isCancelled { validation = checked }
        }
        .onDisappear {
            if ShareFiles.shared.request?.id == request.id { ShareFiles.shared.request = nil }
        }
    }

    private func summary(_ selection: FileSend.Selection) -> some View {
        HStack(spacing: 8) {
            IconTile(symbol: "doc", color: IconTile.Tile.indigo, size: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(selection.title).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
                    .help(selection.title).accessibilityLabel(selection.title)
                Text(selection.line).font(.caption).foregroundStyle(Ink.dim)
            }
        }
    }

    private func devices(_ rows: [FileSend.ShareState.Device], in session: TailnetDevices.Session) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Send to").overline().accessibilityAddTraits(.isHeader)
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(rows) { row in
                        let target = Recipient(epoch: session.epoch, reference: row.reference)
                        let selected = chosen == target
                        Button { chosen = target } label: {
                            HStack(spacing: 10) {
                                Image(systemName: selected ? "smallcircle.filled.circle" : "circle")
                                    .foregroundStyle(selected ? Ink.accentText : Ink.dim).accessibilityHidden(true)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(row.device.name).lineLimit(1).help(row.device.name)
                                    HStack(spacing: 4) {
                                        StatusDot(color: row.selectable ? Ink.connected : Ink.off)
                                        Text(row.status).font(.caption).foregroundStyle(Ink.dim)
                                    }
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 12).frame(height: Measure.listRow)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(row.selectable ? Ink.text : Ink.dim)
                        .disabled(!row.selectable)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                        .overlay(alignment: .bottom) {
                            if row.id != rows.last?.id { Divider().accessibilityHidden(true) }
                        }
                    }
                }
            }
            .scrollBounceBehavior(.basedOnSize)
            .frame(height: Measure.listRow * CGFloat(min(rows.count, 5)))
            .background(Ink.surface, in: .rect(cornerRadius: Corner.inner))
            .clipShape(.rect(cornerRadius: Corner.inner))
        }
    }

    private func send() {
        guard ShareFiles.shared.request?.id == request.id, files.board.running == nil,
              let chosen, let device = chosen.check(vpn, files) else {
            chosen = nil
            return
        }
        files.send(request.urls, to: device.id, device: device.name,
                   stillAllowed: { [vpn, files] in chosen.check(vpn, files) != nil })
        close()
    }

    private func close() { dismissWindow(id: "send-files") }
}
