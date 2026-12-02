// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import WorkOS

/// A `SessionStore` that keeps the session in the Keychain, as one generic
/// password item per `service` and `account`.
///
/// ```swift
/// let sessions = SessionManager(
///     client: workos, store: KeychainSessionStore(account: "client_..."))
/// ```
///
/// The item is readable after the first unlock of the device and is not
/// migrated to another device. A Keychain failure throws
/// `KeychainStoreError.status`, which the session manager reports to its
/// caller without publishing a state it could not store.
public actor KeychainSessionStore: SessionStore {
    private let service: String
    private let account: String
    private let backend: any KeychainBackend

    /// - Parameters:
    ///   - account: The item's account. Use the client ID, so two WorkOS
    ///     applications in one app keep separate sessions.
    ///   - service: The item's service. Default `com.workos.session`.
    public init(account: String, service: String = "com.workos.session") {
        self.init(account: account, service: service, backend: SecurityKeychainBackend())
    }

    init(account: String, service: String, backend: any KeychainBackend) {
        self.service = service
        self.account = account
        self.backend = backend
    }

    public func load() async throws -> Data? {
        try backend.read(service: service, account: account)
    }

    public func save(_ data: Data) async throws {
        try backend.write(service: service, account: account, data: data)
    }

    public func clear() async throws {
        try backend.delete(service: service, account: account)
    }
}
