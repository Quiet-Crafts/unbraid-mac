import SwiftUI

/// The caller owns which list is being browsed.
struct ProtonSourceLine: View {
    let sourceText: ProtonSourceText
    let browse: (ProtonSourceIdentity.Source) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(sourceText.title)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if let action = sourceText.browseAction {
                Button(action.title) { browse(action.source) }
                    .controlSize(.small)
            }
        }
    }
}

/// Place this below a route header that already offers Change Location….
struct ProtonRouteWarning: View {
    let message: String?

    var body: some View {
        if let message {
            Label(message, systemImage: "exclamationmark.triangle")
                .font(.subheadline)
                .foregroundStyle(Ink.warningText)
        }
    }
}
