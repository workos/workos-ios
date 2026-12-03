// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

@testable import WorkOS
@testable import WorkOSAuthKit

/// Reads back the requests a mocked client sent.
struct RequestRecorder {
    let host: String

    var allRequests: [URLRequest] { MockURLProtocol.requests(forHost: host) }
    var lastBody: Data? { MockURLProtocol.bodies(forHost: host).last }
}

/// A `PublicClient` whose transport is mocked, with an empty API key.
func makePublicClient(
    clientID: String = "client_public_123",
    stubs: [MockURLProtocol.Stub] = []
) -> (PublicClient, RequestRecorder) {
    let host = "mock-\(UUID().uuidString.lowercased()).example.test"
    MockURLProtocol.register(host: host, stubs: stubs)
    let sessionConfig = URLSessionConfiguration.ephemeral
    sessionConfig.protocolClasses = [MockURLProtocol.self]
    let session = URLSession(configuration: sessionConfig)
    let configuration = Configuration(
        apiKey: "", baseURL: URL(string: "https://\(host)")!, maxRetries: 0, clientID: clientID)
    let client = WorkOSClient(
        configuration: configuration,
        transport: Transport(configuration: configuration, session: session))
    return (PublicClient(client: client), RequestRecorder(host: host))
}

/// A canned `AuthenticateResponse` body.
let authenticateResponseJSON = #"""
    {"user":{"object":"user","id":"user_01E4ZCR3C56J083X43JQXF3JK5","email":"marcelina.davis@example.com","email_verified":true,"metadata":{},"created_at":"2026-01-15T12:00:00.000Z","updated_at":"2026-01-15T12:00:00.000Z"},"access_token":"eyJhb.nNzb19vaWRjX2tleV9.lc5Uk4yWVk5In0","refresh_token":"yAjhKk123NLIjdrBdGZPf8pLIDvK"}
    """#

func successStub() -> MockURLProtocol.Stub {
    MockURLProtocol.Stub(statusCode: 200, data: Data(authenticateResponseJSON.utf8), headers: [:])
}

/// Decode a URL's query string into a dictionary for assertions.
func queryDictionary(of url: URL) -> [String: String] {
    let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
    var result: [String: String] = [:]
    for item in components?.queryItems ?? [] {
        result[item.name] = item.value
    }
    return result
}

/// An in-memory Keychain, so the stores are tested without the real one.
struct SessionStoreFailure: Error, Equatable {}

/// A session store whose `save` always fails.
actor FailingSessionStore: SessionStore {
    func load() async throws -> Data? { nil }
    func save(_ data: Data) async throws { throw SessionStoreFailure() }
    func clear() async throws {}
}

/// A session store whose `save` takes a while, so a test can land a call
/// inside it. `saveCount` rises when a save begins.
actor SlowSessionStore: SessionStore {
    private var data: Data?
    private let delayNanoseconds: UInt64
    private(set) var saveCount = 0

    init(delay: TimeInterval) {
        delayNanoseconds = UInt64(delay * 1_000_000_000)
    }

    func load() async throws -> Data? { data }

    func save(_ data: Data) async throws {
        saveCount += 1
        try await Task.sleep(nanoseconds: delayNanoseconds)
        self.data = data
    }

    func clear() async throws { data = nil }
}

/// A PKCE store whose `load` takes a while, so a test can land a call inside
/// it. `loadCount` rises when a load begins. Writes go straight to `inner`.
actor SlowLoadPKCEStateStore: PKCEStateStore {
    private let inner: InMemoryPKCEStateStore
    private let delayNanoseconds: UInt64
    private(set) var loadCount = 0

    init(inner: InMemoryPKCEStateStore, delay: TimeInterval) {
        self.inner = inner
        delayNanoseconds = UInt64(delay * 1_000_000_000)
    }

    func load() async throws -> PendingSignIn? {
        loadCount += 1
        try await Task.sleep(nanoseconds: delayNanoseconds)
        return try await inner.load()
    }

    func save(_ pending: PendingSignIn) async throws { try await inner.save(pending) }

    func clear() async throws { try await inner.clear() }
}

final class FakeKeychainBackend: KeychainBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    /// When set, every call fails with this status.
    var failWith: OSStatus?

    private func key(_ service: String, _ account: String) -> String { "\(service)|\(account)" }

    func read(service: String, account: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        if let failWith { throw KeychainStoreError.status(failWith) }
        return items[key(service, account)]
    }

    func write(service: String, account: String, data: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        if let failWith { throw KeychainStoreError.status(failWith) }
        items[key(service, account)] = data
    }

    func delete(service: String, account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if let failWith { throw KeychainStoreError.status(failWith) }
        items[key(service, account)] = nil
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return items.count
    }
}
