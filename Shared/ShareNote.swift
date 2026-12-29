import Foundation

/// The Share extension asks the app to show its Send Files window for these paths, once.
/// Any program that can write in the app group could leave one too: it opens that window and nothing more, and only
/// the user's own click there sends.
nonisolated struct ShareNote: Codable {
    static let limit = 100
    private static let lifetime: TimeInterval = 30
    private let paths: [String]
    private let written: Date

    init?(urls: [URL], at now: Date) {
        guard let paths = Self.paths(urls) else { return nil }
        self.paths = paths
        written = now
    }

    private static func paths(_ urls: [URL]) -> [String]? {
        guard (1...limit).contains(urls.count), urls.allSatisfy(\.isFileURL) else { return nil }
        return urls.map(\.path).sorted()
    }

    private func fresh(at now: Date) -> Bool {
        let age = now.timeIntervalSince(written)
        return age >= 0 && age < Self.lifetime
    }

    static func take(_ note: inout Self?, for urls: [URL], at now: Date) -> Bool {
        guard let value = note, value.fresh(at: now), value.paths == paths(urls) else { return false }
        note = nil
        return true
    }

    static var directory: URL? { AppGroup.container?.appending(path: "share-files", directoryHint: .isDirectory) }

    /// One small file per request, so two shares can wait for the app at once. It appears whole or not at all.
    func write(in directory: URL) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        _ = Self.recent(in: directory, at: written)
        let file = directory.appending(path: UUID().uuidString)
        try JSONEncoder().encode(self).write(to: file, options: .atomic)
        return file
    }

    static func consume(_ urls: [URL], in directory: URL, at now: Date = .now) -> Bool {
        for (file, value) in recent(in: directory, at: now) {
            var note: Self? = value
            // Only the reader that removes this note can accept the request.
            if take(&note, for: urls, at: now), (try? FileManager.default.removeItem(at: file)) != nil { return true }
        }
        return false
    }

    private static func recent(in directory: URL, at now: Date) -> [(URL, Self)] {
        let files = (try? FileManager.default.contentsOfDirectory(at: directory,
                     includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey])) ?? []
        return files.compactMap { file in
            guard UUID(uuidString: file.lastPathComponent) != nil,
                  let info = try? file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                  info.isRegularFile == true, let size = info.fileSize, size < 1_048_576 else { return nil }
            guard let data = try? Data(contentsOf: file), let note = try? JSONDecoder().decode(Self.self, from: data),
                  now.timeIntervalSince(note.written) < lifetime else {
                try? FileManager.default.removeItem(at: file)
                return nil
            }
            return note.fresh(at: now) ? (file, note) : nil
        }
    }
}
