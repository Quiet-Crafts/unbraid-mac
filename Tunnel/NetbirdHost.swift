import Foundation
@preconcurrency import Libbox
import Synchronization

enum NetbirdHost {
    private static let signingIn = Mutex<SignIn?>(nil)

    static func ping(_ address: String, timeoutMs: Int32) -> NSNumber? {
        var ms = 0.0, error: NSError?
        guard LibboxNetbirdPing(address, timeoutMs, &ms, &error), error == nil else { return nil }
        return NSNumber(value: ms)
    }

    static func begin(_ id: UUID, page: @escaping @Sendable (NetbirdSignInWire) -> Void) -> SignIn? {
        signingIn.withLock {
            guard $0 == nil, let native = LibboxNewNetbirdSignIn() else { return nil }
            let attempt = SignIn(id, native, page: page)
            $0 = attempt
            return attempt
        }
    }

    static func cancel(_ id: UUID) {
        signingIn.withLock { current -> SignIn? in
            guard current?.id == id else { return nil }
            defer { current = nil }
            return current
        }?.native.cancel()
    }

    static func signOut(_ server: String, key: String) -> Bool {
        var error: NSError?
        return LibboxNetbirdSignOut(server, key, &error) && error == nil
    }

    final class SignIn: NSObject, LibboxNetbirdSignInHandlerProtocol, @unchecked Sendable {
        fileprivate let id: UUID
        fileprivate let native: LibboxNetbirdSignIn
        private let page: @Sendable (NetbirdSignInWire) -> Void

        fileprivate init(_ id: UUID, _ native: LibboxNetbirdSignIn, page: @escaping @Sendable (NetbirdSignInWire) -> Void) {
            self.id = id
            self.native = native
            self.page = page
        }

        func run(_ server: String, key: String, hostname: String, mayStart: () -> Bool) -> NetbirdSignInWire {
            // A cancel freed the place already, and another sign-in may have it.
            defer { NetbirdHost.signingIn.withLock { if $0?.id == id { $0 = nil } } }
            guard mayStart() else { return .finished(false) }
            do {
                try native.run(server, privateKey: key, hostname: hostname, handler: self)
                return .finished(true)
            } catch {
                return .failed(.init(error.localizedDescription))
            }
        }

        func onPage(_ url: String?, code: String?) {
            guard let url, !url.isEmpty else { return }
            page(.page(url: url, code: code ?? ""))
        }
    }
}
