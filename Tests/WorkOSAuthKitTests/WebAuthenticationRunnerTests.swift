// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import Testing

@testable import WorkOSAuthKit

#if canImport(AuthenticationServices) && !os(watchOS) && !os(tvOS) && !targetEnvironment(macCatalyst)
    import AuthenticationServices

    /// A session the test completes or cancels by hand.
    @MainActor
    private final class FakeSession: WebAuthenticationSessionHandle {
        let completion: WebAuthenticationRunner.Completion
        var startResult = true
        private(set) var cancelCount = 0
        /// Whether `cancel()` also calls the completion handler, as the
        /// system session does on some OS versions and not on others.
        var completesOnCancel = true

        init(completion: @escaping WebAuthenticationRunner.Completion) {
            self.completion = completion
        }

        func start() -> Bool { startResult }

        func cancel() {
            cancelCount += 1
            if completesOnCancel {
                completion(nil, ASWebAuthenticationSessionError(.canceledLogin))
            }
        }

        func finish(with url: URL) {
            completion(url, nil)
        }
    }

    /// Hands out fake sessions and keeps them for the test.
    @MainActor
    private final class FakeSessions {
        private(set) var made: [FakeSession] = []
        var startResult = true
        var completesOnCancel = true

        func make(
            url: URL, scheme: String, ephemeral: Bool,
            completion: @escaping WebAuthenticationRunner.Completion
        )
            -> any WebAuthenticationSessionHandle
        {
            let session = FakeSession(completion: completion)
            session.startResult = startResult
            session.completesOnCancel = completesOnCancel
            made.append(session)
            return session
        }

        func last() throws -> FakeSession {
            try #require(made.last)
        }
    }

    @Suite @MainActor struct WebAuthenticationRunnerTests {
        private let url = URL(string: "https://api.workos.com/user_management/authorize")!

        private func makeRunner() -> (WebAuthenticationRunner, FakeSessions) {
            let sessions = FakeSessions()
            let runner = WebAuthenticationRunner(makeSession: sessions.make)
            return (runner, sessions)
        }

        private func waitUntil(_ condition: @MainActor () -> Bool) async throws {
            for _ in 0..<200 where !condition() {
                try await Task.sleep(nanoseconds: 5_000_000)
            }
            #expect(condition())
        }

        @Test func aCallbackResolvesTheRunAndClearsTheSlot() async throws {
            let (runner, sessions) = makeRunner()
            let task = Task {
                try await runner.run(url: url, callbackScheme: "myapp", ephemeral: false)
            }
            try await waitUntil { sessions.made.count == 1 }

            try sessions.last().finish(with: URL(string: "myapp://callback?code=c&state=s")!)

            #expect(try await task.value == URL(string: "myapp://callback?code=c&state=s")!)
            try await waitUntil { !runner.isActive }
        }

        @Test func aNewRunCancelsTheOpenSessionExactlyOnce() async throws {
            let (runner, sessions) = makeRunner()
            let first = Task {
                try await runner.run(url: url, callbackScheme: "myapp", ephemeral: false)
            }
            try await waitUntil { sessions.made.count == 1 }
            let firstSession = try sessions.last()

            let second = Task {
                try await runner.run(url: url, callbackScheme: "myapp", ephemeral: false)
            }
            try await waitUntil { sessions.made.count == 2 }

            await #expect(throws: AuthKitSignInError.canceled) {
                _ = try await first.value
            }
            #expect(firstSession.cancelCount == 1)
            // The stale session's own completion must not disturb the new one.
            firstSession.finish(with: URL(string: "myapp://stale")!)
            #expect(runner.isActive)

            try sessions.last().finish(with: URL(string: "myapp://callback?code=c")!)
            #expect(try await second.value == URL(string: "myapp://callback?code=c")!)
            try await waitUntil { !runner.isActive }
        }

        @Test func aNewRunResumesTheEarlierCallOnceEvenWhenCancelDoesNotCallBack() async throws {
            let (runner, sessions) = makeRunner()
            sessions.completesOnCancel = false
            let first = Task {
                try await runner.run(url: url, callbackScheme: "myapp", ephemeral: false)
            }
            try await waitUntil { sessions.made.count == 1 }

            let second = Task {
                try await runner.run(url: url, callbackScheme: "myapp", ephemeral: false)
            }
            try await waitUntil { sessions.made.count == 2 }

            await #expect(throws: AuthKitSignInError.canceled) {
                _ = try await first.value
            }
            try sessions.last().finish(with: URL(string: "myapp://callback?code=c")!)
            _ = try await second.value
        }

        @Test func cancelingTheTaskClosesTheBrowserAndThrowsCanceled() async throws {
            let (runner, sessions) = makeRunner()
            let task = Task {
                try await runner.run(url: url, callbackScheme: "myapp", ephemeral: false)
            }
            try await waitUntil { sessions.made.count == 1 }
            let session = try sessions.last()

            task.cancel()

            await #expect(throws: AuthKitSignInError.canceled) {
                _ = try await task.value
            }
            try await waitUntil { session.cancelCount == 1 }
            try await waitUntil { !runner.isActive }
        }

        @Test func aSessionThatDoesNotStartThrowsUnavailable() async throws {
            let (runner, sessions) = makeRunner()
            sessions.startResult = false

            await #expect(throws: AuthKitSignInError.unavailable) {
                _ = try await runner.run(url: url, callbackScheme: "myapp", ephemeral: false)
            }
            #expect(!runner.isActive)
        }

        @Test func resumeOnceResumesExactlyOnce() async throws {
            let value: Int = try await withCheckedThrowingContinuation { continuation in
                let once = ResumeOnce(continuation)
                #expect(once.resume(with: .success(1)))
                #expect(!once.resume(with: .success(2)))
                #expect(!once.resume(with: .failure(AuthKitSignInError.canceled)))
            }
            #expect(value == 1)
        }
    }
#endif
