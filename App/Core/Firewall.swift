import Foundation

/// What the macOS firewall refuses (System Settings, Network, Firewall). With the kill switch on, the engine takes a
/// device's connection to an app from inside this Mac, where the firewall doesn't look, so unbraid refuses for it.
nonisolated struct Firewall: Equatable, Sendable {
    /// "Block all incoming connections".
    var everything = false
    /// The apps and programs set to Block, as paths.
    var blocked: [String] = []

    /// From what macOS's own tool prints; nil when that isn't what is known here.
    static func parse(state: String, all: String, list: String) -> Firewall? {
        guard let mark = state.range(of: "(State = "), let number = state[mark.upperBound...].first?.wholeNumberValue else { return nil }
        if number == 0 { return Firewall() }
        let all = all.lowercased()
        guard all.contains("block all"), all.contains("enabled") != all.contains("disabled") else { return nil }
        if number == 2 || all.contains("enabled") { return Firewall(everything: true) }
        let lines = list.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard let title = lines.first, title.hasPrefix("Total number of apps = "), let count = Int(title.dropFirst(23)),
              lines.count == 1 + 2 * count else { return nil }
        var blocked: [String] = []
        for n in 0..<count {
            let entry = lines[1 + 2 * n], verdict = lines[2 + 2 * n], start = "\(n + 1) : "
            guard entry.hasPrefix(start) else { return nil }
            switch verdict.lowercased() {
            case "(allow incoming connections)": break
            case "(block incoming connections)": blocked.append(String(entry.dropFirst(start.count)))
            default: return nil
            }
        }
        return Firewall(blocked: blocked)
    }

    /// As it is now. It takes a few milliseconds and needs no rights.
    static func read() async -> Firewall? {
        func ask(_ question: String) async -> String? {
            await SystemTool.output("/usr/libexec/ApplicationFirewall/socketfilterfw", [question])
        }
        guard let state = await ask("--getglobalstate"), let all = await ask("--getblockall"), let list = await ask("--listapps") else { return nil }
        guard var now = parse(state: state, all: all, list: list) else { return nil }
        now.blocked += now.blocked.compactMap(realPlace)
        return now
    }

    /// A running program is known by its real place, where the list may have a link to it.
    static func realPlace(_ path: String) -> String? {
        guard let real = realpath(path, nil) else { return nil }
        defer { free(real) }
        let place = String(cString: real)
        return place.utf8.elementsEqual(path.utf8) ? nil : place // the same accents can be written in two ways
    }

    /// The program itself, or all that is in it when it is a bundle of any kind.
    static func pattern(_ path: String) -> String {
        (Compiler.volumeIgnoresCase(path) ? "(?i)" : "") + "^\(NSRegularExpression.escapedPattern(for: path))(/|$)"
    }
}

extension Inbound.Policy {
    /// Without what the firewall refuses.
    func refusing(_ firewall: Firewall) -> Inbound.Policy {
        if firewall.everything { return .init(byDefault: false, refuse: refuse, allow: []) }
        return .init(byDefault: byDefault, refuse: (refuse + firewall.blocked.map(Firewall.pattern)).sorted(), allow: allow)
    }
}

/// One of macOS's own command-line tools that only reads something.
nonisolated enum SystemTool {
    /// What it prints; nil when it fails, or hangs for two seconds.
    static func output(_ path: String, _ arguments: [String]) async -> String? {
        await withCheckedContinuation { done in
            DispatchQueue.global(qos: .utility).async {
                let p = Process(), pipe = Pipe()
                p.executableURL = URL(fileURLWithPath: path)
                p.arguments = arguments
                p.standardOutput = pipe; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
                guard (try? p.run()) != nil else { return done.resume(returning: nil) }
                let limit = DispatchWorkItem { if p.isRunning { p.terminate() } }
                DispatchQueue.global().asyncAfter(deadline: .now() + 2, execute: limit)
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit(); limit.cancel()
                done.resume(returning: p.terminationStatus == 0 ? String(decoding: data.prefix(1 << 20), as: UTF8.self) : nil)
            }
        }
    }
}
