// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import Testing

@testable import WorkOS
@testable import WorkOSAuthKit

@Suite struct AuthKitSignInTests {
    private static let redirectUri = "myapp://callback"

    private static func makeSignIn(
        stubs: [MockURLProtocol.Stub] = [],
        store: InMemoryPKCEStateStore = InMemoryPKCEStateStore(),
        sessions: SessionManager? = nil
    ) -> (AuthKitSignIn, RequestRecorder, InMemoryPKCEStateStore) {
        let (client, recorder) = makePublicClient(stubs: stubs)
        let signIn = AuthKitSignIn(
            client: client, redirectUri: redirectUri, sessions: sessions, stateStore: store)
        return (signIn, recorder, store)
    }

    private static func errorCallback(
        error: String = "access_denied", description: String? = "The user said no", state: String?
    ) -> URL {
        var components = URLComponents(string: redirectUri)!
        var items = [URLQueryItem(name: "error", value: error)]
        if let description {
            items.append(URLQueryItem(name: "error_description", value: description))
        }
        if let state {
            items.append(URLQueryItem(name: "state", value: state))
        }
        components.queryItems = items
        return components.url!
    }

    private static func callback(code: String = "code_123", state: String?) -> URL {
        var components = URLComponents(string: redirectUri)!
        var items = [URLQueryItem(name: "code", value: code)]
        if let state {
            items.append(URLQueryItem(name: "state", value: state))
        }
        components.queryItems = items
        return components.url!
    }

    @Test func startPersistsThePendingSignInThatMatchesTheURL() async throws {
        let (signIn, recorder, store) = Self.makeSignIn()

        let url = try await signIn.start(options: .init(provider: "authkit"))

        let query = queryDictionary(of: url)
        let pending = try #require(try await store.load())
        #expect(query["state"] == pending.state)
        #expect(query["code_challenge_method"] == "S256")
        #expect(query["provider"] == "authkit")
        #expect(query["redirect_uri"] == Self.redirectUri)
        #expect(pending.redirectUri == Self.redirectUri)
        #expect(pending.codeVerifier.count >= 43)
        #expect(await signIn.isPending)
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func thePendingSignInSurvivesANewInstance() async throws {
        let store = InMemoryPKCEStateStore()
        let (first, _, _) = Self.makeSignIn(store: store)
        _ = try await first.start()
        let pending = try #require(try await store.load())

        let (second, recorder, _) = Self.makeSignIn(stubs: [successStub()], store: store)
        let response = try await second.complete(callbackURL: Self.callback(state: pending.state))

        #expect(response.refreshToken == "yAjhKk123NLIjdrBdGZPf8pLIDvK")
        #expect(recorder.allRequests.count == 1)
    }

    @Test func completeExchangesTheCodeWithTheVerifierAndNoSecret() async throws {
        let (signIn, recorder, store) = Self.makeSignIn(stubs: [successStub()])
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        _ = try await signIn.complete(
            callbackURL: Self.callback(code: "code_abc", state: pending.state))

        let request = try #require(recorder.allRequests.first)
        #expect(request.url?.path == "/user_management/authenticate")
        let body = try #require(recorder.lastBody)
        let json = try JSONSerialization.jsonObject(with: body) as? [String: Any]
        #expect(json?["grant_type"] as? String == "authorization_code")
        #expect(json?["code"] as? String == "code_abc")
        #expect(json?["code_verifier"] as? String == pending.codeVerifier)
        #expect(json?["client_id"] as? String == "client_public_123")
        #expect(json?["client_secret"] == nil)
        #expect(try await store.load() == nil)
        #expect(!(await signIn.isPending))
    }

    @Test func aMismatchedStateThrowsAndKeepsTheSignInPending() async throws {
        let (signIn, recorder, store) = Self.makeSignIn(stubs: [successStub()])
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        await #expect(throws: AuthKitSignInError.stateMismatch) {
            _ = try await signIn.complete(callbackURL: Self.callback(state: "someone-else"))
        }
        #expect(try await store.load() == pending)
        #expect(await signIn.isPending)
        #expect(recorder.allRequests.isEmpty)

        // The real callback still completes the attempt.
        let response = try await signIn.complete(callbackURL: Self.callback(state: pending.state))
        #expect(response.user.id == "user_01E4ZCR3C56J083X43JQXF3JK5")
        #expect(try await store.load() == nil)
    }

    @Test func aMissingStateCountsAsAMismatch() async throws {
        let (signIn, recorder, store) = Self.makeSignIn(stubs: [successStub()])
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        await #expect(throws: AuthKitSignInError.stateMismatch) {
            _ = try await signIn.complete(callbackURL: Self.callback(state: nil))
        }
        #expect(try await store.load() == pending)
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func anErrorCallbackWithThePendingStateThrowsDeniedAndClears() async throws {
        let (signIn, recorder, store) = Self.makeSignIn()
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        await #expect(
            throws: AuthKitSignInError.denied(
                error: "access_denied", description: "The user said no")
        ) {
            _ = try await signIn.complete(callbackURL: Self.errorCallback(state: pending.state))
        }
        #expect(try await store.load() == nil)
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func anErrorCallbackWithoutThePendingStateIsUnrelated() async throws {
        let (signIn, _, store) = Self.makeSignIn()
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        await #expect(throws: AuthKitSignInError.invalidCallback) {
            _ = try await signIn.complete(callbackURL: Self.errorCallback(state: nil))
        }
        await #expect(throws: AuthKitSignInError.invalidCallback) {
            _ = try await signIn.complete(callbackURL: Self.errorCallback(state: "someone-else"))
        }
        #expect(try await store.load() == pending)
        #expect(await signIn.isPending)
    }

    @Test func aCallbackWithNeitherCodeNorErrorThrowsAndKeepsTheSignInPending() async throws {
        let (signIn, _, store) = Self.makeSignIn()
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        await #expect(throws: AuthKitSignInError.invalidCallback) {
            _ = try await signIn.complete(callbackURL: URL(string: "\(Self.redirectUri)?foo=bar")!)
        }
        #expect(try await store.load() == pending)
        #expect(await signIn.isPending)
    }

    @Test func completeWithNothingPendingThrows() async throws {
        let (signIn, recorder, _) = Self.makeSignIn(stubs: [successStub()])

        await #expect(throws: AuthKitSignInError.noPendingSignIn) {
            _ = try await signIn.complete(callbackURL: Self.callback(state: "any"))
        }
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func aFailedExchangePropagatesTheAPIErrorAndClears() async throws {
        let errorBody =
            #"{"error":"invalid_grant","error_description":"The code was already used."}"#
        let (signIn, _, store) = Self.makeSignIn(stubs: [
            MockURLProtocol.Stub(statusCode: 400, data: Data(errorBody.utf8), headers: [:])
        ])
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        await #expect {
            _ = try await signIn.complete(callbackURL: Self.callback(state: pending.state))
        } throws: { error in
            guard case .badRequest(let apiError) = error as? WorkOSError else { return false }
            return apiError.code == "invalid_grant"
        }
        #expect(try await store.load() == nil)
    }

    @Test func completeSignsInToTheSessionManager() async throws {
        let sessionStore = InMemorySessionStore()
        let (client, _) = makePublicClient(stubs: [successStub()])
        let sessions = SessionManager(client: client, store: sessionStore)
        let store = InMemoryPKCEStateStore()
        let signIn = AuthKitSignIn(
            client: client, redirectUri: Self.redirectUri, sessions: sessions, stateStore: store)
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        let response = try await signIn.complete(callbackURL: Self.callback(state: pending.state))

        #expect(
            await sessions.state
                == .signedIn(
                    SessionData(
                        accessToken: response.accessToken, refreshToken: response.refreshToken,
                        user: response.user, impersonator: response.impersonator)))
        #expect(try await sessionStore.load() != nil)
    }

    @Test func aNewerSignInWinsOverAnExchangeInFlight() async throws {
        let sessionStore = InMemorySessionStore()
        let (client, recorder) = makePublicClient(stubs: [
            MockURLProtocol.Stub(
                statusCode: 200, data: Data(authenticateResponseJSON.utf8), headers: [:],
                delay: 0.3)
        ])
        let sessions = SessionManager(client: client, store: sessionStore)
        let store = InMemoryPKCEStateStore()
        let signIn = AuthKitSignIn(
            client: client, redirectUri: Self.redirectUri, sessions: sessions, stateStore: store)
        _ = try await signIn.start()
        let first = try #require(try await store.load())

        let outcome = Task {
            try await signIn.complete(callbackURL: Self.callback(state: first.state))
        }
        // Wait until the exchange is on the wire, then replace the attempt.
        while recorder.allRequests.isEmpty {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        try await signIn.cancel()
        _ = try await signIn.start()
        let second = try #require(try await store.load())
        #expect(second.state != first.state)

        await #expect(throws: AuthKitSignInError.superseded) {
            _ = try await outcome.value
        }
        #expect(try await store.load() == second)
        #expect(await sessions.state == .unknown)
        #expect(try await sessionStore.load() == nil)
    }

    @Test func aDuplicateCallbackSharesTheExchange() async throws {
        let sessionStore = InMemorySessionStore()
        let (client, recorder) = makePublicClient(stubs: [
            MockURLProtocol.Stub(
                statusCode: 200, data: Data(authenticateResponseJSON.utf8), headers: [:],
                delay: 0.3)
        ])
        let sessions = SessionManager(client: client, store: sessionStore)
        let store = InMemoryPKCEStateStore()
        let signIn = AuthKitSignIn(
            client: client, redirectUri: Self.redirectUri, sessions: sessions, stateStore: store)
        _ = try await signIn.start()
        let pending = try #require(try await store.load())
        let callback = Self.callback(state: pending.state)

        let leader = Task { try await signIn.complete(callbackURL: callback) }
        while recorder.allRequests.isEmpty {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        let duplicate = Task { try await signIn.complete(callbackURL: callback) }

        let first = try await leader.value
        let second = try await duplicate.value
        #expect(first.accessToken == second.accessToken)
        // One stub, one request: a second exchange would have found no stub.
        #expect(recorder.allRequests.count == 1)
        guard case .signedIn = await sessions.state else {
            Issue.record("expected a signed-in session")
            return
        }
        #expect(try await sessionStore.load() != nil)
        #expect(try await store.load() == nil)
    }

    @Test func aCancelledCallerDoesNotAbortTheExchange() async throws {
        let sessionStore = InMemorySessionStore()
        let (client, recorder) = makePublicClient(stubs: [
            MockURLProtocol.Stub(
                statusCode: 200, data: Data(authenticateResponseJSON.utf8), headers: [:],
                delay: 0.3)
        ])
        let sessions = SessionManager(client: client, store: sessionStore)
        let store = InMemoryPKCEStateStore()
        let signIn = AuthKitSignIn(
            client: client, redirectUri: Self.redirectUri, sessions: sessions, stateStore: store)
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        let callback = Self.callback(state: pending.state)
        let caller = Task { try await signIn.complete(callbackURL: callback) }
        while recorder.allRequests.isEmpty {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        caller.cancel()

        // The exchange that is on the wire finishes and signs in.
        _ = try await caller.value
        guard case .signedIn = await sessions.state else {
            Issue.record("expected a signed-in session")
            return
        }
        #expect(try await sessionStore.load() != nil)
        #expect(try await store.load() == nil)
    }

    @Test func aStaleAttemptNeverClearsANewerRecord() async throws {
        let (signIn, _, store) = Self.makeSignIn(stubs: [
            MockURLProtocol.Stub(
                statusCode: 400, data: Data(#"{"error":"invalid_grant"}"#.utf8), headers: [:],
                delay: 0.3)
        ])
        _ = try await signIn.start()
        let first = try #require(try await store.load())

        let outcome = Task {
            try await signIn.complete(callbackURL: Self.callback(state: first.state))
        }
        try await Task.sleep(nanoseconds: 50_000_000)
        try await signIn.cancel()
        _ = try await signIn.start()
        let second = try #require(try await store.load())

        await #expect(throws: WorkOSError.self) {
            _ = try await outcome.value
        }
        #expect(try await store.load() == second)
    }

    @Test func aStartDuringAStaleClearWaitsForIt() async throws {
        let inner = InMemoryPKCEStateStore()
        let store = SlowLoadPKCEStateStore(inner: inner, delay: 0.3)
        let (client, _) = makePublicClient(stubs: [
            MockURLProtocol.Stub(
                statusCode: 400, data: Data(#"{"error":"invalid_grant"}"#.utf8), headers: [:])
        ])
        let signIn = AuthKitSignIn(
            client: client, redirectUri: Self.redirectUri, sessions: nil, stateStore: store)
        _ = try await signIn.start()
        let first = try #require(try await inner.load())

        let outcome = Task {
            try await signIn.complete(callbackURL: Self.callback(state: first.state))
        }
        // `complete` loads once to find the attempt and, after the failed
        // exchange, once more under the lock to check ownership before the
        // clear. Land `start` inside that second load.
        while await store.loadCount < 2 {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        _ = try await signIn.start()
        let second = try #require(try await inner.load())
        #expect(second.state != first.state)

        // The stale clear ran first and did not touch the newer record.
        await #expect(throws: WorkOSError.self) {
            _ = try await outcome.value
        }
        #expect(try await inner.load() == second)
    }

    @Test func aCancelDuringTheSessionWriteWaitsForIt() async throws {
        let sessionStore = SlowSessionStore(delay: 0.3)
        let (client, _) = makePublicClient(stubs: [successStub()])
        let sessions = SessionManager(client: client, store: sessionStore)
        let store = InMemoryPKCEStateStore()
        let signIn = AuthKitSignIn(
            client: client, redirectUri: Self.redirectUri, sessions: sessions, stateStore: store)
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        let outcome = Task {
            try await signIn.complete(callbackURL: Self.callback(state: pending.state))
        }
        while await sessionStore.saveCount < 1 {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        try await signIn.cancel()
        // Read the state before the outcome is awaited: `cancel` must have
        // returned only after the sign-in landed.
        let stateAfterCancel = await sessions.state

        let response = try await outcome.value
        #expect(
            stateAfterCancel
                == .signedIn(
                    SessionData(
                        accessToken: response.accessToken, refreshToken: response.refreshToken,
                        user: response.user, impersonator: response.impersonator)))
        #expect(try await sessionStore.load() != nil)
        #expect(try await store.load() == nil)
    }

    @Test func aFailedSessionSaveClearsThePendingSignIn() async throws {
        let (client, _) = makePublicClient(stubs: [successStub()])
        let sessions = SessionManager(client: client, store: FailingSessionStore())
        let store = InMemoryPKCEStateStore()
        let signIn = AuthKitSignIn(
            client: client, redirectUri: Self.redirectUri, sessions: sessions, stateStore: store)
        _ = try await signIn.start()
        let pending = try #require(try await store.load())

        await #expect(throws: SessionStoreFailure()) {
            _ = try await signIn.complete(callbackURL: Self.callback(state: pending.state))
        }
        #expect(await signIn.isPending == false)
        #expect(try await store.load() == nil)
        #expect(await sessions.state == .unknown)
    }

    @Test func cancelClearsThePendingSignIn() async throws {
        let (signIn, _, store) = Self.makeSignIn()
        _ = try await signIn.start()

        try await signIn.cancel()

        #expect(try await store.load() == nil)
        #expect(!(await signIn.isPending))
    }

    @Test func redirectCallbackParsesCodeStateAndErrors() throws {
        #expect(
            try RedirectCallback.parse(URL(string: "myapp://callback?code=c&state=s")!)
                == .code("c", state: "s"))
        #expect(
            try RedirectCallback.parse(URL(string: "myapp://callback?error=e")!)
                == .denied(error: "e", description: nil, state: nil))
        #expect(
            try RedirectCallback.parse(URL(string: "myapp://callback?error=e&state=s")!)
                == .denied(error: "e", description: nil, state: "s"))
        #expect(throws: AuthKitSignInError.invalidCallback) {
            _ = try RedirectCallback.parse(URL(string: "myapp://callback")!)
        }
    }
}
