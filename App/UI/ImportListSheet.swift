import SwiftUI
import UniformTypeIdentifiers

/// Import List: a pasted list or a text file, and what blocking its websites would do, before anything changes.
struct ImportListSheet: View {
    /// The main window's: the sheet's own goes with it.
    let undo: UndoManager?
    private let model = AppModel.shared
    @Environment(\.dismiss) private var dismiss
    /// The profile the sheet was opened for: another one in use since would get the list instead.
    @State private var profile = AppModel.shared.setup.profile
    @State private var text: String
    @State private var fileError: String?
    @State private var checked: (input: Input, preview: SiteImport.Preview?)?
    @State private var picking = false
    @State private var file: URL?
    @FocusState private var focused: Bool

    /// `text`: what the box starts with (the test copy's pictures).
    init(text: String = "", undo: UndoManager?) {
        self.undo = undo
        _text = State(initialValue: text)
    }

    private struct Input: Equatable {
        var text: String
        var sites: [String: String]
        var tailnet: String?
    }

    var body: some View {
        let s = model.setup
        let input = Input(text: text, sites: s.sites, tailnet: Sites.tailnet(of: s))
        // While a new text is read the last answer stays on show, but only the current one can be confirmed.
        let current = checked?.input == input
        let preview = checked?.preview
        let problem = s.profile != profile ? SiteImport.profileChanged : fileError ?? (SiteImport.tooLarge(text) ? SiteImport.tooLargeText : preview?.problem(s.sites.count))
        let said = text.isEmpty && problem == nil ? "" : problem ?? preview.map { $0.action + $0.rest } ?? ""
        SheetFrame(title: "Import List", subtitle: s.profiles.isEmpty ? "" : profile.map { "Profile: \($0)" } ?? "Current setup") {
            VStack(alignment: .leading, spacing: 6) {
                Text("Websites").overline()
                TextEditor(text: $text).font(.system(size: 12, design: .monospaced)).focused($focused)
                    .autocorrectionDisabled().scrollContentBackground(.hidden).padding(.vertical, 6).padding(.horizontal, 3)
                    .frame(height: 148)
                    .overlay(alignment: .topLeading) {
                        if text.isEmpty {
                            Text("One website per line").font(.system(size: 12, design: .monospaced)).foregroundStyle(Ink.dim)
                                .padding(.vertical, 6).padding(.horizontal, 8).allowsHitTesting(false).accessibilityHidden(true)
                        }
                    }
                    .overlay { RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(Ink.separator) }
                    .accessibilityLabel("Websites to block, one per line")
                feedback(preview, problem).font(.system(size: 12)).frame(maxWidth: .infinity, minHeight: 64, maxHeight: 64, alignment: .topLeading)
            }
            .padding(.horizontal, Layout.gutter).padding(.bottom, Layout.inset)
        } status: {
            Button("Open File…") { picking = true }.foregroundStyle(Ink.text)
        } actions: {
            Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
            Button(preview?.button ?? "Block Websites") { block(preview) }
                // Return is a new line in the list.
                .keyboardShortcut(.return, modifiers: .command).contentButton(prominent: true)
                .disabled(!current || file != nil || problem != nil || preview?.names.isEmpty != false)
        }
        .onAppear { focused = true }
        .onChange(of: text) { fileError = nil }
        .task(id: input) {
            let preview = await SiteImport.read(input.text, sites: input.sites, tailnet: input.tailnet)
            guard !Task.isCancelled else { return }
            checked = (input, preview)
        }
        // What the sheet shows, once the typing stops.
        .task(id: said) {
            guard !said.isEmpty, (try? await Task.sleep(for: .seconds(1))) != nil else { return }
            AccessibilityNotification.Announcement(said).post()
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.text, .data]) { r in
            do { file = try r.get() } catch { fileError = error.localizedDescription }
        }
        .task(id: file) {
            guard let file else { return }
            defer { if !Task.isCancelled { self.file = nil } }
            // A file that can't be read leaves the text as it was.
            do {
                let read = try await SiteImport.text(of: file)
                guard !Task.isCancelled else { return }
                text = read
                fileError = nil
            } catch { fileError = error.localizedDescription }
        }
    }

    @ViewBuilder private func feedback(_ preview: SiteImport.Preview?, _ problem: String?) -> some View {
        if let problem {
            Text(problem).foregroundStyle(Ink.failedText)
        } else if let preview, !text.isEmpty {
            VStack(alignment: .leading, spacing: 0) {
                Text("\(Text(preview.action).fontWeight(.semibold))\(preview.rest)")
                ForEach(Array(preview.skipped.prefix(3).enumerated()), id: \.offset) { _, line in
                    Text(line.shown).foregroundStyle(Ink.dim).lineLimit(1).help(line.shown)
                }
            }
        } else {
            Text(SiteImport.hint).foregroundStyle(Ink.dim)
        }
    }

    private func block(_ preview: SiteImport.Preview?) {
        guard let preview else { return }
        if model.importSites(preview.names, to: profile, undo: undo) { dismiss() } else { fileError = SiteImport.refused }
    }
}
