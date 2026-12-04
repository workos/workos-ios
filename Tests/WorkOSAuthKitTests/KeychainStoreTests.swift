// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import Testing

@testable import WorkOS
@testable import WorkOSAuthKit

@Suite struct KeychainStoreTests {
    @Test func sessionStoreRoundTripsAndClears() async throws {
        let backend = FakeKeychainBackend()
        let store = KeychainSessionStore(account: "client_1", service: "test", backend: backend)

        #expect(try await store.load() == nil)
        try await store.save(Data("session".utf8))
        #expect(try await store.load() == Data("session".utf8))
        try await store.save(Data("session-2".utf8))
        #expect(try await store.load() == Data("session-2".utf8))
        try await store.clear()
        #expect(try await store.load() == nil)
        try await store.clear()
        #expect(backend.count == 0)
    }

    @Test func sessionStoresAreKeyedByServiceAndAccount() async throws {
        let backend = FakeKeychainBackend()
        let first = KeychainSessionStore(account: "client_1", service: "test", backend: backend)
        let second = KeychainSessionStore(account: "client_2", service: "test", backend: backend)

        try await first.save(Data("one".utf8))

        #expect(try await second.load() == nil)
        #expect(backend.count == 1)
    }

    @Test func aKeychainFailureThrowsItsStatus() async throws {
        let backend = FakeKeychainBackend()
        backend.failWith = errSecAuthFailed
        let store = KeychainSessionStore(account: "client_1", service: "test", backend: backend)

        await #expect(throws: KeychainStoreError.status(errSecAuthFailed)) {
            _ = try await store.load()
        }
        await #expect(throws: KeychainStoreError.status(errSecAuthFailed)) {
            try await store.save(Data())
        }
    }

    @Test func pkceStateStoreRoundTripsAsJSON() async throws {
        let backend = FakeKeychainBackend()
        let store = KeychainPKCEStateStore(service: "test", account: "pending", backend: backend)
        let pending = PendingSignIn(
            codeVerifier: "verifier", state: "state", redirectUri: "myapp://callback",
            startedAt: Date(timeIntervalSince1970: 1_700_000_000))

        #expect(try await store.load() == nil)
        try await store.save(pending)
        #expect(try await store.load() == pending)
        try await store.clear()
        #expect(try await store.load() == nil)
    }
}
