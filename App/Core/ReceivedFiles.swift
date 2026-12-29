import Darwin
import Foundation

/// A file another device sent, written into Downloads by the app, as the user: under a clean name, never over anything,
/// marked as downloaded from elsewhere, and visible under its name only once it is complete.
nonisolated enum FileSave {
    enum Failure: Error, Equatable, Sendable {
        /// The file and the 1 GB that stays free don't fit.
        case noSpace
        /// macOS doesn't let unbraid write there.
        case notAllowed
        /// Switched off halfway: nothing is left.
        case stopped
        case failed
    }

    /// The disk steps a test can make fail.
    struct Disk: Sendable {
        var free: @Sendable (_ folder: Int32) -> Int64? = { folder in
            var info = statfs()
            guard fstatfs(folder, &info) == 0 else { return nil }
            return Int64(info.f_bavail) * Int64(info.f_bsize)
        }
        /// As `write(2)`: the count written, or -1 with `errno` set.
        var write: @Sendable (_ file: Int32, _ bytes: UnsafeRawPointer, _ count: Int) -> Int = { Darwin.write($0, $1, $2) }
    }

    static let temporaryPrefix = ".unbraid-receiving-"
    private static let chunk = 1 << 20

    /// The name Downloads gets, from what a sender called the file: no path parts, no control or direction characters,
    /// no leading dot, at most 240 bytes (room for a number), never empty.
    static func cleanName(_ raw: String) -> String {
        let name = plain(raw)
        return name.isEmpty ? "file" : capped(name, 240)
    }

    private static func plain(_ raw: String) -> String {
        var out = String.UnicodeScalarView()
        for scalar in raw.unicodeScalars.prefix(1024) {
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator, .surrogate: continue
            // Direction and other invisible marks. The joiners are ordinary in real names and emoji.
            case .format where scalar.value != 0x200C && scalar.value != 0x200D: continue
            default: break
            }
            out.append(scalar == "/" || scalar == "\\" || scalar == ":" ? "_" : scalar)
        }
        var name = String(out).trimmingCharacters(in: .whitespaces)
        while name.hasPrefix(".") { name = String(name.dropFirst()).trimmingCharacters(in: .whitespaces) }
        return name
    }

    /// Stem and extension; a very long or no extension is part of the stem.
    private static func split(_ name: String) -> (String, String) {
        guard let dot = name.lastIndex(of: "."), dot != name.startIndex, name[dot...].utf8.count <= 32 else { return (name, "") }
        return (String(name[..<dot]), String(name[dot...]))
    }

    private static func capped(_ name: String, _ limit: Int) -> String {
        guard name.utf8.count > limit else { return name }
        var (stem, end) = split(name)
        while !stem.isEmpty, stem.utf8.count + end.utf8.count > limit { stem.removeLast() }
        return stem.isEmpty ? "file" + end : stem + end
    }

    static func numbered(_ name: String, _ n: Int) -> String {
        guard n > 1 else { return name }
        let (stem, end) = split(name)
        return "\(stem) (\(n))\(end)"
    }

    /// As a notice shows a file or a device name; empty stays empty.
    static func shown(_ raw: String) -> String {
        let name = plain(raw)
        return name.count > 80 ? name.prefix(79) + "…" : name
    }

    /// Copies [size] bytes of [source] into [folder] and returns the name it got. `stop` is asked before every piece and
    /// once more before the file shows. On any failure nothing is left behind.
    static func save(_ source: FileHandle, name: String, size: Int64, into folder: URL, disk: Disk = Disk(),
                     stop: @Sendable () -> Bool) -> Result<String, Failure> {
        func failure(_ code: Int32) -> Failure {
            switch code {
            case EPERM, EACCES: .notAllowed
            case ENOSPC, EDQUOT: .noSpace
            default: .failed
            }
        }
        var info = stat()
        guard size >= 0, fstat(source.fileDescriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size == size else { return .failure(.failed) }
        let directory = open(folder.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard directory >= 0 else { return .failure(failure(errno)) }
        defer { close(directory) }
        func room(for more: Int64) -> Bool { disk.free(directory).map { $0 - more >= Taildrop.floor } ?? false }
        guard room(for: size) else { return .failure(.noSpace) }
        let temporary = temporaryPrefix + UUID().uuidString
        let file = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { return .failure(failure(errno)) }
        var published = false
        defer {
            close(file)
            if !published { unlinkat(directory, temporary, 0) }
        }
        // Before the first byte, so no part of it is ever on disk without it: macOS asks before a received program runs.
        let mark = "0083;\(String(Int(Date().timeIntervalSince1970), radix: 16));unbraid;\(UUID().uuidString)"
        guard mark.withCString({ fsetxattr(file, "com.apple.quarantine", $0, strlen($0), 0, 0) }) == 0 else { return .failure(failure(errno)) }
        var buffer = [UInt8](repeating: 0, count: chunk)
        var copied: Int64 = 0, unchecked = 0
        while true {
            if stop() { return .failure(.stopped) }
            let n = buffer.withUnsafeMutableBytes { pread(source.fileDescriptor, $0.baseAddress, $0.count, off_t(copied)) }
            if n == 0 { break }
            guard n > 0, copied + Int64(n) <= size else { return .failure(.failed) }
            var done = 0
            while done < n {
                let written = buffer.withUnsafeBytes { disk.write(file, $0.baseAddress! + done, n - done) }
                guard written > 0 else { return .failure(failure(written < 0 ? errno : EIO)) }
                done += written
            }
            copied += Int64(n)
            unchecked += n
            // Someone else may use the space meanwhile.
            if unchecked >= 8 * chunk {
                unchecked = 0
                guard room(for: 0) else { return .failure(.noSpace) }
            }
        }
        guard copied == size, fchmod(file, 0o644) == 0, fsync(file) == 0 else { return .failure(.failed) }
        guard room(for: 0) else { return .failure(.noSpace) }
        if stop() { return .failure(.stopped) }
        let clean = cleanName(name)
        for n in 1...999 {
            let candidate = numbered(clean, n)
            // Exclusive: whatever is there, a link too, stays as it is and the next number is tried.
            if renameatx_np(directory, temporary, directory, candidate, UInt32(RENAME_EXCL)) == 0 {
                published = true
                return .success(candidate)
            }
            // A disk that can't rename exclusively fails here: better unsaved than over a file.
            let code = errno
            guard code == EEXIST else { return .failure(failure(code)) }
        }
        return .failure(.failed)
    }

    /// What a quit or crash halfway left in [folder]. Only unbraid's own temporary names.
    static func sweep(_ folder: URL) {
        for name in (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? [] where name.hasPrefix(temporaryPrefix) {
            unlink(folder.appending(path: name).path)
        }
    }
}

/// What the app remembers between looks at the engine's inbox, and what follows from one try (no file names kept).
nonisolated struct ReceiveMemory: Codable, Equatable, Sendable {
    /// Files already in Downloads whose copy the extension may still have: never written twice.
    private(set) var saved: [String] = []
    /// Files the person has been told can't be saved.
    private(set) var told: [String] = []
    private(set) var toldNotAllowed = false

    struct Next: Equatable, Sendable {
        /// The extension may delete its copy.
        var confirm = false
        /// Ask for another file, not this one.
        var skip = false
        /// Ask for nothing more for now.
        var stop = false
        var notice: ReceiveNotice?
    }

    func already(_ id: String) -> Bool { saved.contains(id) }

    mutating func after(_ result: Result<String, FileSave.Failure>, id: String, sender: String) -> Next {
        func first() -> Bool {
            guard !told.contains(id) else { return false }
            told = Array((told + [id]).suffix(100))
            return true
        }
        switch result {
        case .success(let name):
            saved = Array((saved + [id]).suffix(100))
            toldNotAllowed = false
            return Next(confirm: true, notice: .received(name: FileSave.shown(name), device: FileSave.shown(sender)))
        case .failure(.noSpace): return Next(skip: true, notice: first() ? .noSpace : nil)
        case .failure(.failed): return Next(skip: true, notice: first() ? .unsaved : nil)
        case .failure(.notAllowed):
            defer { toldNotAllowed = true }
            return Next(stop: true, notice: toldNotAllowed ? nil : .notAllowed)
        case .failure(.stopped): return Next(stop: true)
        }
    }
}

/// The app's own notifications about received files: the only place their names appear.
nonisolated enum ReceiveNotice: Equatable, Sendable {
    case received(name: String, device: String)
    case noSpace, notAllowed, unsaved
    /// Kept for a day and nobody took them.
    case removed(Int)

    var title: String {
        switch self {
        case .received(let name, let device): device.isEmpty ? "Received \(name)" : "Received \(name) from \(device)"
        case .noSpace: "Not enough space for a received file"
        case .notAllowed: "unbraid can't save to Downloads"
        case .unsaved: "A received file couldn't be saved"
        case .removed(1): "A received file was removed"
        case .removed: "Received files were removed"
        }
    }

    var body: String {
        switch self {
        case .received: "Saved in Downloads."
        case .noSpace: "Free some space; it is kept for a day, then removed."
        case .notAllowed: "Allow it in System Settings, Privacy & Security, Files & Folders. The file is kept for a day, then removed."
        case .unsaved: "It is kept for a day, then removed."
        case .removed: "It couldn't be saved within a day."
        }
    }
}
