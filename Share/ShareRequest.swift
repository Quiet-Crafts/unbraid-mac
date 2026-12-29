import AppKit
import UniformTypeIdentifiers

/// Gives the app the original URLs in one Open event. The extension never sends or copies files.
/// A view controller, though it shows nothing: macOS ends a share extension without one before it has answered.
final class ShareRequest: NSViewController {
    private var started = false

    override func loadView() { view = NSView(frame: NSRect(x: 0, y: 0, width: 1, height: 1)) }

    override func viewDidAppear() {
        super.viewDidAppear()
        guard !started, let extensionContext else { return }
        started = true
        Task { await Self.handOver(extensionContext) }
    }

    private static func handOver(_ context: NSExtensionContext) async {
        guard let items = context.inputItems as? [NSExtensionItem],
              items.allSatisfy({ $0.attachments?.isEmpty == false }) else {
            return fail(context, "unbraid couldn't get every selected file.")
        }
        let providers = items.flatMap { $0.attachments ?? [] }
        guard (1...ShareNote.limit).contains(providers.count) else {
            return fail(context, "Select 1 to \(ShareNote.limit) files to share with unbraid.")
        }

        var urls: [URL] = []
        for provider in providers {
            guard let url = await fileURL(from: provider) else {
                return fail(context, "unbraid couldn't get every selected file.")
            }
            urls.append(url)
        }
        let scoped = urls.filter { $0.startAccessingSecurityScopedResource() }
        defer { for url in scoped { url.stopAccessingSecurityScopedResource() } }

        // UnbraidShare.appex is in the app's Contents/PlugIns.
        let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        guard Bundle(url: app)?.bundleIdentifier == AppGroup.prefix,
              let directory = ShareNote.directory, let note = ShareNote(urls: urls, at: .now),
              let written = try? note.write(in: directory) else {
            return fail(context, "Couldn't open the selected files in unbraid.")
        }
        do {
            _ = try await NSWorkspace.shared.open(urls, withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
            context.completeRequest(returningItems: nil, completionHandler: nil)
        } catch {
            try? FileManager.default.removeItem(at: written)
            fail(context, "Couldn't open the selected files in unbraid.")
        }
    }

    private static func fileURL(from provider: NSItemProvider) async -> URL? {
        let type = UTType.fileURL.identifier
        guard provider.hasItemConformingToTypeIdentifier(type) else { return nil }
        return await withCheckedContinuation { reply in
            provider.loadItem(forTypeIdentifier: type, options: nil) { item, error in
                let url = (item as? URL) ?? (item as? Data).flatMap { URL(dataRepresentation: $0, relativeTo: nil) }
                reply.resume(returning: error == nil && url?.isFileURL == true ? url : nil)
            }
        }
    }

    private static func fail(_ context: NSExtensionContext, _ message: String) {
        context.cancelRequest(withError: NSError(domain: AppGroup.prefix + ".share", code: 1,
                                                 userInfo: [NSLocalizedDescriptionKey: message]))
    }
}
