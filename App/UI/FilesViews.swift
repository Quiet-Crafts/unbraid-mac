import SwiftUI

/// The screens of "Send and receive files" that take plain values (`FileSend`), so tests can draw them.

/// Beside Ping in a device's sheet: Send Files…, or Cancel Sending while it sends.
struct FileSendButton: View {
    let files: FileSend.Sheet

    var body: some View {
        if files.sending {
            Button("Cancel Sending", action: files.cancel)
        } else if files.canSend {
            Button("Send Files…", action: files.choose).disabled(files.busy != nil)
        }
    }
}

/// Under the buttons: the progress, the end, or why nothing was sent.
struct FileSendStatus: View {
    let files: FileSend.Sheet

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let send = files.send, send.running {
                Group {
                    Text(send.progress)
                    if let percent = send.percent { ProgressView(value: Double(percent), total: 100).accessibilityHidden(true) }
                }
                .accessibilityElement(children: .ignore).accessibilityLabel(send.spoken)
                Text("Sending goes on when you close this.")
            } else if let words = files.send?.ending ?? files.problem {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: mark).frame(width: 10).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(words.title).foregroundStyle(Palette.text)
                        if let detail = words.detail { Text(detail) }
                    }
                }
            }
            if let busy = files.busy { Text(busy) }
        }
        .font(.caption).foregroundStyle(Palette.dim)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var mark: String {
        switch files.send?.state.end {
        case .sent: "checkmark"
        case .cancelled: "circle"
        default: "exclamationmark"
        }
    }
}

/// One line in the menu bar panel while a send runs.
struct FileSendLine: View {
    let send: FileSend.Send
    let cancel: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.up").foregroundStyle(Ink.dim).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(send.line).lineLimit(1).truncationMode(.middle)
                if let percent = send.percent { Text("\(percent)%").font(.caption).foregroundStyle(Ink.dim) }
            }
            .accessibilityElement(children: .ignore).accessibilityLabel(send.spoken)
            Spacer(minLength: 8)
            Button("Cancel", action: cancel).contentButton().accessibilityLabel("Cancel sending to \(send.device)")
        }
    }
}
