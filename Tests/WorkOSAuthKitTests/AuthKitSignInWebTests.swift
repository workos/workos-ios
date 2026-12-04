// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import Testing

@testable import WorkOS
@testable import WorkOSAuthKit

#if canImport(AuthenticationServices) && !os(watchOS) && !os(tvOS) && !targetEnvironment(macCatalyst)
    /// `signIn` end to end over a fake web session.
    @Suite struct AuthKitSignInWebTests {
        private static let redirectUri = "myapp://callback"

        private static func makeSignIn(store: InMemoryPKCEStateStore) -> AuthKitSignIn {
            let (client, _) = makePublicClient(stubs: [successStub()])
            return AuthKitSignIn(
                client: client, redirectUri: redirectUri, sessions: nil, stateStore: store)
        }

        private static func callback(state: String) -> URL {
            var components = URLComponents(string: redirectUri)!
            components.queryItems = [
                URLQueryItem(name: "code", value: "code_123"),
                URLQueryItem(name: "state", value: state),
            ]
            return components.url!
        }

        private static func waitUntil(_ condition: @MainActor @Sendable () -> Bool) async throws {
            for _ in 0..<200 {
                if await condition() {
                    return
                }
                try await Task.sleep(nanoseconds: 5_000_000)
            }
            #expect(await condition())
        }

        @Test func aNewerSignInClosesTheBrowserButKeepsItsOwnRecord() async throws {
            let store = InMemoryPKCEStateStore()
            let signIn = Self.makeSignIn(store: store)
            let sessions = await FakeSessions()
            let runner = await WebAuthenticationRunner(makeSession: sessions.make)

            let first = Task { try await signIn.signIn(runner: runner) }
            try await Self.waitUntil { sessions.made.count == 1 }
            let second = Task { try await signIn.signIn(runner: runner) }
            try await Self.waitUntil { sessions.made.count == 2 }

            await #expect(throws: AuthKitSignInError.canceled) {
                _ = try await first.value
            }
            // The first attempt's exit left the second attempt's record alone.
            let pending = try #require(try await store.load())
            #expect(await signIn.isPending)

            let session = try await sessions.last()
            await session.finish(with: Self.callback(state: pending.state))
            let response = try await second.value
            #expect(response.user.id == "user_01E4ZCR3C56J083X43JQXF3JK5")
            #expect(try await store.load() == nil)
        }

        @Test func aCanceledTaskClosesTheBrowserAndClearsItsRecord() async throws {
            let store = InMemoryPKCEStateStore()
            let signIn = Self.makeSignIn(store: store)
            let sessions = await FakeSessions()
            let runner = await WebAuthenticationRunner(makeSession: sessions.make)

            let task = Task { try await signIn.signIn(runner: runner) }
            try await Self.waitUntil { sessions.made.count == 1 }
            task.cancel()

            await #expect(throws: AuthKitSignInError.canceled) {
                _ = try await task.value
            }
            let session = try await sessions.last()
            #expect(await session.cancelCount == 1)
            #expect(await signIn.isPending == false)
        }
    }
#endif
