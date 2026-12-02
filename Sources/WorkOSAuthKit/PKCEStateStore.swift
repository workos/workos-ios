// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

/// What a sign-in needs to finish after the browser returns: the PKCE
/// verifier, the state the callback must echo, and the redirect URI the
/// authorization URL was built for.
public struct PendingSignIn: Codable, Sendable, Equatable {
    public let codeVerifier: String
    public let state: String
    public let redirectUri: String
    public let startedAt: Date

    public init(codeVerifier: String, state: String, redirectUri: String, startedAt: Date) {
        self.codeVerifier = codeVerifier
        self.state = state
        self.redirectUri = redirectUri
        self.startedAt = startedAt
    }
}

/// Where `AuthKitSignIn` keeps the pending sign-in while the browser is
/// open. The value must survive the process, so a redirect that arrives in a
/// new launch can still complete the exchange.
public protocol PKCEStateStore: Sendable {
    func load() async throws -> PendingSignIn?
    func save(_ pending: PendingSignIn) async throws
    func clear() async throws
}

/// A `PKCEStateStore` that keeps the pending sign-in in memory only. For
/// tests and prototypes.
public actor InMemoryPKCEStateStore: PKCEStateStore {
    private var pending: PendingSignIn?

    public init(pending: PendingSignIn? = nil) {
        self.pending = pending
    }

    public func load() async throws -> PendingSignIn? {
        pending
    }

    public func save(_ pending: PendingSignIn) async throws {
        self.pending = pending
    }

    public func clear() async throws {
        pending = nil
    }
}

/// A `PKCEStateStore` that keeps the pending sign-in in the Keychain. The
/// verifier is a secret until the code is exchanged, so it does not belong in
/// user defaults.
public actor KeychainPKCEStateStore: PKCEStateStore {
    private let service: String
    private let account: String
    private let backend: any KeychainBackend

    /// - Parameters:
    ///   - service: The item's service. Default `com.workos.authkit`.
    ///   - account: The item's account. Default `pending-sign-in`. Use the
    ///     client ID when two WorkOS applications sign in from one app.
    public init(service: String = "com.workos.authkit", account: String = "pending-sign-in") {
        self.init(service: service, account: account, backend: SecurityKeychainBackend())
    }

    init(service: String, account: String, backend: any KeychainBackend) {
        self.service = service
        self.account = account
        self.backend = backend
    }

    public func load() async throws -> PendingSignIn? {
        guard let data = try backend.read(service: service, account: account) else {
            return nil
        }
        return try JSONDecoder().decode(PendingSignIn.self, from: data)
    }

    public func save(_ pending: PendingSignIn) async throws {
        try backend.write(service: service, account: account, data: JSONEncoder().encode(pending))
    }

    public func clear() async throws {
        try backend.delete(service: service, account: account)
    }
}
