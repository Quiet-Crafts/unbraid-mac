import Foundation

/// Evidence for comparing two observations from the installed-setup query.
nonisolated struct InstalledSetup: Equatable, Sendable {
    let stamp: InstallStamp
    let revision: String

    init?(reply: [String: String]?) {
        guard let reply, reply["version"] == InstalledSetupWire.version,
              let session = reply["processSession"], let processSession = UUID(uuidString: session),
              session == processSession.uuidString,
              let count = reply["starts"], let starts = UInt64(count), starts > 0, count == String(starts),
              let revision = reply["revision"], revision.wholeMatch(of: /[a-f0-9]{64}/) != nil else { return nil }
        stamp = InstallStamp(processSession: processSession, starts: starts)
        self.revision = revision
    }

    func matches(_ reply: [String: String]?) -> Bool {
        self == Self(reply: reply)
    }
}
