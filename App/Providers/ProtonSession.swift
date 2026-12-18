import Foundation
import Security
import Synchronization

/// One slot per Proton plan in the app-only Keychain. Each slot is bound to the local account incarnation and Proton UID.
nonisolated final class ProtonSession: Sendable {
    enum Failure: Error, Equatable {
        case wrongAccount, invalidSession, changed, unavailable(OSStatus)
    }

    struct Storage: Sendable {
        let read: @Sendable () throws -> Data?
        let write: @Sendable (Data) throws -> Void
        let remove: @Sendable () throws -> Void
    }

    private struct Record: Codable {
        let account: UUID
        let credential: ProtonAuth.Credential
    }

    private let storage: Mutex<Storage>

    init(storage: Storage) {
        self.storage = Mutex(storage)
    }

    private static let free = ProtonSession(storage: keychainStorage(slot: "free"))
    private static let paid = ProtonSession(storage: keychainStorage(slot: "paid"))

    static func keychain(for plan: ProtonSourceIdentity.Plan) -> ProtonSession {
        plan == .free ? free : paid
    }

    func load(for account: UUID) throws -> ProtonAuth.Credential? {
        try storage.withLock { try read($0, for: account) }
    }

    func save(_ credential: ProtonAuth.Credential, for account: UUID) throws {
        try storage.withLock { storage in
            if let current = try read(storage, for: account), current.uid != credential.uid { throw Failure.wrongAccount }
            try write(credential, for: account, to: storage)
        }
    }

    func replace(_ previous: ProtonAuth.Credential, with credential: ProtonAuth.Credential, for account: UUID) throws {
        guard previous.uid == credential.uid else { throw Failure.wrongAccount }
        try storage.withLock { storage in
            guard try read(storage, for: account) == previous else { throw Failure.changed }
            try write(credential, for: account, to: storage)
        }
    }

    @discardableResult
    func delete(for account: UUID, matching expected: ProtonAuth.Credential? = nil) throws -> ProtonAuth.Credential? {
        try storage.withLock { storage in
            guard let credential = try read(storage, for: account),
                  expected == nil || credential == expected else { return nil }
            try storage.remove()
            return credential
        }
    }

    /// Explicit recovery can remove an unreadable or orphaned slot without exposing another account's credential.
    @discardableResult
    func delete(clearing account: UUID) throws -> ProtonAuth.Credential? {
        try storage.withLock { storage in
            let credential = try? read(storage, for: account)
            try storage.remove()
            return credential
        }
    }

    private func read(_ storage: Storage, for account: UUID) throws -> ProtonAuth.Credential? {
        guard let data = try storage.read() else { return nil }
        guard let record = try? JSONDecoder().decode(Record.self, from: data),
              record.credential.isStorable else { throw Failure.invalidSession }
        guard record.account == account else { throw Failure.wrongAccount }
        return record.credential
    }

    private func write(_ credential: ProtonAuth.Credential, for account: UUID, to storage: Storage) throws {
        guard credential.isStorable else { throw Failure.invalidSession }
        try storage.write(JSONEncoder().encode(Record(account: account, credential: credential)))
    }

    private static func keychainQuery(slot: String) throws -> [String: Any] {
        let suffix = "." + AppGroup.prefix + ".proton-session"
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String],
              let group = groups.first(where: { $0.hasSuffix(suffix) }) else {
            throw Failure.unavailable(errSecMissingEntitlement)
        }
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "app.unbraid.proton-session",
                kSecAttrAccount as String: slot,
                kSecUseDataProtectionKeychain as String: true,
                kSecAttrAccessGroup as String: group]
    }

    private static func keychainStorage(slot: String) -> Storage {
        Storage(read: {
            var query = try keychainQuery(slot: slot)
            query[kSecReturnData as String] = true
            var value: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &value)
            if status == errSecItemNotFound { return nil }
            guard status == errSecSuccess else { throw Failure.unavailable(status) }
            guard let data = value as? Data else { throw Failure.invalidSession }
            return data
        }, write: { data in
            var query = try keychainQuery(slot: slot)
            let update = [kSecValueData as String: data]
            let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
            if status == errSecSuccess { return }
            guard status == errSecItemNotFound else { throw Failure.unavailable(status) }
            query[kSecValueData as String] = data
            query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let added = SecItemAdd(query as CFDictionary, nil)
            guard added == errSecSuccess else { throw Failure.unavailable(added) }
        }, remove: {
            let status = SecItemDelete(try keychainQuery(slot: slot) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.unavailable(status) }
        })
    }
}

/// Keep authenticated requests on the original HTTPS endpoint and return redirects as ordinary HTTP responses.
nonisolated private final class ProtonRedirectRefusal: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

nonisolated extension ProtonAuth {
    static func urlSessionTransport(configuration: URLSessionConfiguration = .ephemeral,
                                    version: String = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0") -> Transport {
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = 20
        configuration.timeoutIntervalForResource = 30
        let session = URLSession(configuration: configuration, delegate: ProtonRedirectRefusal(), delegateQueue: nil)
        return { input in
            let request = try urlRequest(for: input, version: version)
            let (body, response) = try await session.data(for: request)
            guard let response = response as? HTTPURLResponse, response.url == request.url else {
                throw Failure.unexpectedReply
            }
            return Response(status: response.statusCode, body: body)
        }
    }

    static func urlRequest(for input: Request, version: String) throws -> URLRequest {
        let identity = "external-vpn-unbraid@" + version
        let url = URL(string: "https://vpn-api.proton.me" + input.endpoint.rawValue)!
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        request.httpMethod = input.endpoint.method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue(identity, forHTTPHeaderField: "User-Agent")
        request.setValue(identity, forHTTPHeaderField: "x-pm-appversion")
        for name in ["Authorization", "x-pm-uid"] {
            request.setValue(input.headers[name], forHTTPHeaderField: name)
        }
        if !input.fields.isEmpty {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONEncoder().encode(input.fields)
        }
        return request
    }
}
