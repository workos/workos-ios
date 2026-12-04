// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import Testing

@testable import WorkOS

/// Tests for the hand-maintained session manager for public clients.
@Suite struct SessionManagerTests {
    private static let now = Date(timeIntervalSince1970: 1_700_000_000)

    private static func jwt(expiresIn seconds: Int, organizationId: String? = nil) -> String {
        var claims: [String: Any] = [
            "exp": Int(now.timeIntervalSince1970) + seconds, "sid": "session_123",
        ]
        if let organizationId {
            claims["org_id"] = organizationId
        }
        return makeTestJWT(claims: claims)
    }

    private static func stored(accessToken: String, refreshToken: String = "refresh_stored")
        -> SessionData
    {
        SessionData(accessToken: accessToken, refreshToken: refreshToken)
    }

    private static func encoded(_ session: SessionData) -> Data {
        try! Coding.makeEncoder().encode(session)
    }

    /// The stored session, decoded, so a comparison does not depend on key order.
    private static func decoded(_ store: InMemorySessionStore) async throws -> SessionData? {
        guard let data = try await store.load() else { return nil }
        return try Coding.makeDecoder().decode(SessionData.self, from: data)
    }

    private static func makeManager(
        stubs: [MockURLProtocol.Stub] = [],
        store: any SessionStore = InMemorySessionStore(),
        maxRetries: Int = 0
    ) -> (SessionManager, RequestRecorder) {
        let (client, recorder) = makeHelperTestClient(
            clientID: "client_public_123", apiKey: "", stubs: stubs, maxRetries: maxRetries)
        let manager = SessionManager(
            client: PublicClient(client: client), store: store, now: { now })
        return (manager, recorder)
    }

    private static let okResponse = MockURLProtocol.Stub(
        statusCode: 200, data: Data(authenticateResponseJSON.utf8), headers: [:])

    /// A 200 refresh response whose access token is a valid JWT, for a test
    /// where a caller checks the token again after the refresh completed.
    /// The canned fixture's token does not parse, so it would read as expired.
    private static func freshResponse(accessToken: String) -> MockURLProtocol.Stub {
        let json = authenticateResponseJSON.replacingOccurrences(
            of: "eyJhb.nNzb19vaWRjX2tleV9.lc5Uk4yWVk5In0", with: accessToken)
        return MockURLProtocol.Stub(statusCode: 200, data: Data(json.utf8), headers: [:])
    }

    private static let invalidGrant = MockURLProtocol.Stub(
        statusCode: 400,
        data: Data(
            #"{"error":"invalid_grant","error_description":"Refresh token already exchanged."}"#
                .utf8),
        headers: [:])

    private static func body(of recorder: RequestRecorder) throws -> [String: Any] {
        let data = try #require(recorder.lastBody)
        return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    // MARK: - Restore and sign in

    @Test func restoreWithNothingStoredIsSignedOut() async throws {
        let (manager, recorder) = Self.makeManager()
        #expect(await manager.state == .unknown)
        #expect(try await manager.restore() == .signedOut)
        #expect(await manager.state == .signedOut)
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func restoreWithAStoredSessionIsSignedIn() async throws {
        let session = Self.stored(accessToken: Self.jwt(expiresIn: 3600))
        let store = InMemorySessionStore(data: Self.encoded(session))
        let (manager, _) = Self.makeManager(store: store)
        #expect(try await manager.restore() == .signedIn(session))
    }

    @Test func restoreClearsAValueThatDoesNotDecode() async throws {
        let store = InMemorySessionStore(data: Data("not json".utf8))
        let (manager, _) = Self.makeManager(store: store)
        #expect(try await manager.restore() == .signedOut)
        #expect(try await store.load() == nil)
    }

    @Test func signInPersistsThenPublishes() async throws {
        let store = InMemorySessionStore()
        let (manager, _) = Self.makeManager(store: store)
        try await manager.restore()
        let response = try Coding.makeDecoder().decode(
            AuthenticateResponse.self, from: Data(authenticateResponseJSON.utf8))

        let session = try await manager.signIn(response)

        #expect(session.refreshToken == "yAjhKk123NLIjdrBdGZPf8pLIDvK")
        #expect(session.user?.email == "marcelina.davis@example.com")
        let saved = try #require(await store.load())
        #expect(try Coding.makeDecoder().decode(SessionData.self, from: saved) == session)
        #expect(await manager.state == .signedIn(session))
    }

    @Test func signInDoesNotPublishWhenTheStoreFails() async throws {
        let (manager, _) = Self.makeManager(store: FailingSaveStore())
        try await manager.restore()
        let response = try! Coding.makeDecoder().decode(
            AuthenticateResponse.self, from: Data(authenticateResponseJSON.utf8))

        await #expect(throws: StoreFailure.self) {
            try await manager.signIn(response)
        }
        #expect(await manager.state == .signedOut)
    }

    @Test func updatesYieldEveryStateChange() async throws {
        let store = InMemorySessionStore()
        let (manager, _) = Self.makeManager(store: store)
        let updates = await manager.updates
        let collector = Task {
            var seen: [SessionState] = []
            for await state in updates {
                seen.append(state)
                if seen.count == 2 { break }
            }
            return seen
        }
        try await manager.restore()
        try await manager.signOut()
        #expect(await collector.value == [.signedOut, .signedOut])
    }

    // MARK: - Access token

    @Test func accessTokenReturnsAValidTokenWithoutARequest() async throws {
        let token = Self.jwt(expiresIn: 3600)
        let store = InMemorySessionStore(data: Self.encoded(Self.stored(accessToken: token)))
        let (manager, recorder) = Self.makeManager(store: store)

        #expect(try await manager.accessToken() == token)
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func accessTokenRunsRestoreWhenTheStateIsUnknown() async throws {
        let token = Self.jwt(expiresIn: 3600)
        let store = InMemorySessionStore(data: Self.encoded(Self.stored(accessToken: token)))
        let (manager, _) = Self.makeManager(store: store)
        #expect(try await manager.accessToken() == token)
        #expect(await manager.state != .unknown)
    }

    @Test func accessTokenIsNilWhenSignedOut() async throws {
        let (manager, recorder) = Self.makeManager()
        #expect(try await manager.accessToken() == nil)
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func accessTokenRefreshesAnExpiredTokenOnce() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let (manager, recorder) = Self.makeManager(stubs: [Self.okResponse], store: store)
        try await manager.restore()

        let token = try await manager.accessToken()

        #expect(token == "eyJhb.nNzb19vaWRjX2tleV9.lc5Uk4yWVk5In0")
        #expect(recorder.allRequests.count == 1)
        let saved = try #require(await store.load())
        let persisted = try Coding.makeDecoder().decode(SessionData.self, from: saved)
        #expect(persisted.refreshToken == "yAjhKk123NLIjdrBdGZPf8pLIDvK")
        #expect(await manager.state == .signedIn(persisted))
    }

    @Test func accessTokenRefreshesWithinTheLeeway() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: 20))))
        let (manager, recorder) = Self.makeManager(stubs: [Self.okResponse], store: store)
        _ = try await manager.accessToken()
        #expect(recorder.allRequests.count == 1)
    }

    @Test func accessTokenTreatsAnUnparseableTokenAsExpired() async throws {
        let store = InMemorySessionStore(data: Self.encoded(Self.stored(accessToken: "opaque")))
        let (manager, recorder) = Self.makeManager(stubs: [Self.okResponse], store: store)
        _ = try await manager.accessToken()
        #expect(recorder.allRequests.count == 1)
    }

    @Test func concurrentCallersShareOneRefresh() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let fresh = Self.jwt(expiresIn: 3600)
        let (manager, recorder) = Self.makeManager(
            stubs: [Self.freshResponse(accessToken: fresh)], store: store)
        try await manager.restore()

        async let first = manager.accessToken()
        async let second = manager.accessToken()
        let tokens = try await [first, second]

        #expect(tokens == [fresh, fresh])
        #expect(recorder.allRequests.count == 1)
    }

    // MARK: - Refresh policy

    @Test func refreshSendsTheStoredTokenAndTheOrganizationWithoutASecret() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(
                Self.stored(
                    accessToken: Self.jwt(expiresIn: -10, organizationId: "org_123"),
                    refreshToken: "refresh_stored")))
        let (manager, recorder) = Self.makeManager(stubs: [Self.okResponse], store: store)
        try await manager.restore()

        let outcome = try await manager.refresh()

        guard case .refreshed(let session) = outcome else {
            Issue.record("expected .refreshed, got \(outcome)")
            return
        }
        #expect(session.refreshToken == "yAjhKk123NLIjdrBdGZPf8pLIDvK")
        let body = try Self.body(of: recorder)
        #expect(body["grant_type"] as? String == "refresh_token")
        #expect(body["refresh_token"] as? String == "refresh_stored")
        #expect(body["organization_id"] as? String == "org_123")
        #expect(body["client_id"] as? String == "client_public_123")
        #expect(body["client_secret"] == nil)
    }

    @Test func invalidGrantSignsOut() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let (manager, recorder) = Self.makeManager(stubs: [Self.invalidGrant], store: store)
        try await manager.restore()

        let outcome = try await manager.refresh()

        guard case .signedOut(let cause) = outcome, case .badRequest(let apiError) = cause else {
            Issue.record("expected .signedOut with a badRequest cause, got \(outcome)")
            return
        }
        #expect(apiError.code == "invalid_grant")
        #expect(try await store.load() == nil)
        #expect(await manager.state == .signedOut)
        #expect(try await manager.accessToken() == nil)
        #expect(recorder.allRequests.count == 1)
    }

    @Test func aNetworkFailureKeepsTheSession() async throws {
        let session = Self.stored(accessToken: Self.jwt(expiresIn: -10))
        let store = InMemorySessionStore(data: Self.encoded(session))
        let (manager, _) = Self.makeManager(stubs: [.failing(.cannotConnectToHost)], store: store)
        try await manager.restore()

        let outcome = try await manager.refresh()

        guard case .kept(let kept, let cause) = outcome, case .network(let failure) = cause else {
            Issue.record("expected .kept with a network cause, got \(outcome)")
            return
        }
        #expect(kept == session)
        #expect(failure.outcome == .notSent)
        #expect(try await Self.decoded(store) == session)
        #expect(await manager.state == .signedIn(session))

        await #expect(throws: WorkOSError.self) {
            _ = try await manager.accessToken()
        }
        #expect(await manager.state == .signedIn(session))
    }

    @Test func aServerErrorKeepsTheSession() async throws {
        let session = Self.stored(accessToken: Self.jwt(expiresIn: -10))
        let store = InMemorySessionStore(data: Self.encoded(session))
        let (manager, _) = Self.makeManager(
            stubs: [MockURLProtocol.Stub(statusCode: 503, data: Data("{}".utf8), headers: [:])],
            store: store)
        try await manager.restore()

        let outcome = try await manager.refresh()

        guard case .kept(_, let cause) = outcome, case .server = cause else {
            Issue.record("expected .kept with a server cause, got \(outcome)")
            return
        }
        #expect(await manager.state == .signedIn(session))
    }

    @Test func refreshWithoutASessionThrows() async throws {
        let (manager, _) = Self.makeManager()
        try await manager.restore()
        await #expect(throws: SessionManagerError.notSignedIn) {
            _ = try await manager.refresh()
        }
    }

    @Test func signOutClearsTheStoreAndTheState() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: 3600))))
        let (manager, recorder) = Self.makeManager(store: store)
        try await manager.restore()

        try await manager.signOut()

        #expect(try await store.load() == nil)
        #expect(await manager.state == .signedOut)
        #expect(recorder.allRequests.isEmpty)
    }
}

extension SessionManagerTests {
    // MARK: - A refresh that lands after the session changed

    /// Wait until the mock has recorded the in-flight request, so the test
    /// acts while the refresh is at its network await.
    private static func waitForRequest(_ recorder: RequestRecorder) async throws {
        for _ in 0..<200 where recorder.allRequests.isEmpty {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        #expect(recorder.allRequests.count == 1, "the refresh request did not start")
    }

    /// A second account: `authenticateResponseJSON` with its own token pair
    /// and a valid access token, so a later `accessToken()` makes no request.
    private static func secondAccount(expiresIn: Int = 3600) throws -> AuthenticateResponse {
        let json =
            authenticateResponseJSON
            .replacingOccurrences(
                of: "eyJhb.nNzb19vaWRjX2tleV9.lc5Uk4yWVk5In0", with: jwt(expiresIn: expiresIn)
            )
            .replacingOccurrences(of: "yAjhKk123NLIjdrBdGZPf8pLIDvK", with: "refresh_second")
        return try Coding.makeDecoder().decode(AuthenticateResponse.self, from: Data(json.utf8))
    }

    private static func delayed(_ stub: MockURLProtocol.Stub) -> MockURLProtocol.Stub {
        var held = stub
        held.delay = 0.3
        return held
    }

    @Test func aSignOutDuringARefreshWins() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let (manager, recorder) = Self.makeManager(
            stubs: [Self.delayed(Self.okResponse)], store: store)
        try await manager.restore()

        let refresh = Task { try await manager.refresh() }
        try await Self.waitForRequest(recorder)
        try await manager.signOut()
        let outcome = try await refresh.value

        guard case .superseded = outcome else {
            Issue.record("expected .superseded, got \(outcome)")
            return
        }
        #expect(await manager.state == .signedOut)
        #expect(try await store.load() == nil)
        #expect(try await manager.accessToken() == nil)
        #expect(recorder.allRequests.count == 1)
    }

    @Test func aNewSignInDuringARefreshWins() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let (manager, recorder) = Self.makeManager(
            stubs: [Self.delayed(Self.okResponse)], store: store)
        try await manager.restore()
        let second = try Self.secondAccount()

        let refresh = Task { try await manager.refresh() }
        try await Self.waitForRequest(recorder)
        let signedIn = try await manager.signIn(second)
        let outcome = try await refresh.value

        guard case .superseded = outcome else {
            Issue.record("expected .superseded, got \(outcome)")
            return
        }
        #expect(signedIn.refreshToken == "refresh_second")
        #expect(await manager.state == .signedIn(signedIn))
        let saved = try #require(await store.load())
        #expect(try Coding.makeDecoder().decode(SessionData.self, from: saved) == signedIn)
        #expect(try await manager.accessToken() == signedIn.accessToken)
        #expect(recorder.allRequests.count == 1)
    }

    @Test func anInvalidGrantAfterANewSignInDoesNotClearTheNewSession() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let (manager, recorder) = Self.makeManager(
            stubs: [Self.delayed(Self.invalidGrant)], store: store)
        try await manager.restore()
        let second = try Self.secondAccount()

        let refresh = Task { try await manager.refresh() }
        try await Self.waitForRequest(recorder)
        let signedIn = try await manager.signIn(second)
        let outcome = try await refresh.value

        guard case .superseded = outcome else {
            Issue.record("expected .superseded, got \(outcome)")
            return
        }
        #expect(await manager.state == .signedIn(signedIn))
        let saved = try #require(await store.load())
        #expect(try Coding.makeDecoder().decode(SessionData.self, from: saved) == signedIn)
        #expect(recorder.allRequests.count == 1)
    }
}

extension SessionManagerTests {
    // MARK: - Storage failures

    @Test func aStoreThatCannotLoadLeavesTheStateUnknownAndRethrows() async throws {
        let store = FlakyLoadStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: 3600))))
        let (manager, recorder) = Self.makeManager(store: store)

        await #expect(throws: StoreFailure.self) {
            try await manager.restore()
        }
        #expect(await manager.state == .unknown)
        await #expect(throws: StoreFailure.self) {
            _ = try await manager.accessToken()
        }
        #expect(await manager.state == .unknown)
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func restoreWorksOnceTheStoreRecovers() async throws {
        let session = Self.stored(accessToken: Self.jwt(expiresIn: 3600))
        let store = FlakyLoadStore(data: Self.encoded(session))
        let (manager, recorder) = Self.makeManager(store: store)
        await #expect(throws: StoreFailure.self) {
            try await manager.restore()
        }

        await store.recover()

        #expect(try await manager.accessToken() == session.accessToken)
        #expect(await manager.state == .signedIn(session))
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func aValueThatDoesNotDecodeAndCannotBeClearedRethrows() async throws {
        let (manager, _) = Self.makeManager(store: FailingClearStore())
        await #expect(throws: StoreFailure.self) {
            try await manager.restore()
        }
        #expect(await manager.state == .unknown)
    }
}

extension SessionManagerTests {
    // MARK: - A restore that overlaps a sign-in or a refresh

    @Test func twoFirstUseCallersShareOneRestoreAndOneRefresh() async throws {
        let store = SlowLoadStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let fresh = Self.jwt(expiresIn: 3600)
        let (manager, recorder) = Self.makeManager(
            stubs: [Self.freshResponse(accessToken: fresh)], store: store)

        async let first = manager.accessToken()
        async let second = manager.accessToken()
        let tokens = try await [first, second]

        #expect(tokens == [fresh, fresh])
        #expect(recorder.allRequests.count == 1)
        let saved = try #require(await store.load())
        let persisted = try Coding.makeDecoder().decode(SessionData.self, from: saved)
        #expect(persisted.accessToken == fresh)
        #expect(await manager.state == .signedIn(persisted))
    }

    @Test func aRestoreThatCompletesAfterASignInDoesNotOverwriteIt() async throws {
        let store = SlowLoadStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: 3600))))
        let (manager, recorder) = Self.makeManager(store: store)
        let second = try Self.secondAccount()

        let restore = Task { try await manager.restore() }
        for _ in 0..<200 where await store.loads == 0 {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        #expect(await store.loads == 1, "the restore did not start its load")
        let signedIn = try await manager.signIn(second)
        let restored = try await restore.value

        #expect(restored == .signedIn(signedIn))
        #expect(await manager.state == .signedIn(signedIn))
        let saved = try #require(await store.load())
        #expect(try Coding.makeDecoder().decode(SessionData.self, from: saved) == signedIn)
        #expect(recorder.allRequests.isEmpty)
    }
}

extension SessionManagerTests {
    // MARK: - A sign-out or sign-in that lands during a store write

    /// Collect every state the manager publishes until the task is cancelled.
    private static func collectUpdates(of manager: SessionManager) async -> Task<
        [SessionState], Never
    > {
        let updates = await manager.updates
        return Task {
            var seen: [SessionState] = []
            for await state in updates {
                seen.append(state)
            }
            return seen
        }
    }

    @Test func aSignOutDuringTheRefreshSaveIsAppliedAfterIt() async throws {
        let store = SlowWriteStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let fresh = Self.jwt(expiresIn: 3600)
        let (manager, recorder) = Self.makeManager(
            stubs: [Self.freshResponse(accessToken: fresh)], store: store)
        try await manager.restore()
        let collector = await Self.collectUpdates(of: manager)

        let refresh = Task { try await manager.refresh() }
        for _ in 0..<200 where await store.saves == 0 {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        #expect(await store.saves == 1, "the refresh did not start its save")
        try await manager.signOut()
        let outcome = try await refresh.value

        guard case .refreshed(let refreshed) = outcome else {
            Issue.record("expected .refreshed, got \(outcome)")
            return
        }
        #expect(refreshed.accessToken == fresh)
        #expect(await manager.state == .signedOut)
        #expect(try await store.load() == nil)
        #expect(try await manager.accessToken() == nil)
        #expect(recorder.allRequests.count == 1)
        try await Task.sleep(nanoseconds: 50_000_000)
        collector.cancel()
        let published = await collector.value
        #expect(published == [.signedIn(refreshed), .signedOut])
    }

    @Test func aSignInDuringAnInvalidGrantClearIsAppliedAfterIt() async throws {
        let store = SlowWriteStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let (manager, recorder) = Self.makeManager(stubs: [Self.invalidGrant], store: store)
        try await manager.restore()
        let second = try Self.secondAccount()
        let collector = await Self.collectUpdates(of: manager)

        let refresh = Task { try await manager.refresh() }
        for _ in 0..<200 where await store.clears == 0 {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        #expect(await store.clears == 1, "the refresh did not start its clear")
        let signedIn = try await manager.signIn(second)
        let outcome = try await refresh.value

        guard case .signedOut = outcome else {
            Issue.record("expected .signedOut, got \(outcome)")
            return
        }
        #expect(await manager.state == .signedIn(signedIn))
        let saved = try #require(await store.load())
        #expect(try Coding.makeDecoder().decode(SessionData.self, from: saved) == signedIn)
        #expect(try await manager.accessToken() == signedIn.accessToken)
        #expect(recorder.allRequests.count == 1)
        try await Task.sleep(nanoseconds: 50_000_000)
        collector.cancel()
        let published = await collector.value
        #expect(published == [.signedOut, .signedIn(signedIn)])
    }
}

extension SessionManagerTests {
    // MARK: - A superseded refresh is not repeated by its waiters

    @Test func waitersOnASupersededRefreshShareOneMoreRefresh() async throws {
        let store = InMemorySessionStore(
            data: Self.encoded(Self.stored(accessToken: Self.jwt(expiresIn: -10))))
        let fresh = Self.jwt(expiresIn: 3600)
        let (manager, recorder) = Self.makeManager(
            stubs: [
                Self.delayed(Self.freshResponse(accessToken: fresh)),
                Self.freshResponse(accessToken: fresh),
            ],
            store: store)
        try await manager.restore()
        let second = try Self.secondAccount(expiresIn: -10)

        async let leader = manager.accessToken()
        async let waiterOne = manager.accessToken()
        async let waiterTwo = manager.accessToken()
        try await Self.waitForRequest(recorder)
        try await manager.signIn(second)
        let tokens = try await [leader, waiterOne, waiterTwo]

        #expect(tokens == [fresh, fresh, fresh])
        #expect(recorder.allRequests.count == 2)
        let saved = try #require(await store.load())
        #expect(try Coding.makeDecoder().decode(SessionData.self, from: saved).accessToken == fresh)
    }
}

private struct StoreFailure: Error {}

/// A store whose `save` and `clear` take 100 ms, so a test can act while a
/// state change is writing. `saves` and `clears` count the writes that
/// started.
private actor SlowWriteStore: SessionStore {
    private var data: Data?
    private(set) var saves = 0
    private(set) var clears = 0

    init(data: Data?) {
        self.data = data
    }

    func load() async throws -> Data? { data }

    func save(_ data: Data) async throws {
        saves += 1
        try await Task.sleep(nanoseconds: 100_000_000)
        self.data = data
    }

    func clear() async throws {
        clears += 1
        try await Task.sleep(nanoseconds: 100_000_000)
        data = nil
    }
}

/// A store whose `load` takes 100 ms, so a test can act while a restore is
/// waiting on it. `loads` counts the loads that started.
private actor SlowLoadStore: SessionStore {
    private var data: Data?
    private(set) var loads = 0

    init(data: Data?) {
        self.data = data
    }

    func load() async throws -> Data? {
        loads += 1
        try await Task.sleep(nanoseconds: 100_000_000)
        return data
    }

    func save(_ data: Data) async throws { self.data = data }
    func clear() async throws { data = nil }
}

/// A store whose `load` fails until `recover()` is called.
private actor FlakyLoadStore: SessionStore {
    private var data: Data?
    private var failing = true

    init(data: Data?) {
        self.data = data
    }

    func recover() {
        failing = false
    }

    func load() async throws -> Data? {
        if failing { throw StoreFailure() }
        return data
    }

    func save(_ data: Data) async throws { self.data = data }
    func clear() async throws { data = nil }
}

/// A store that holds a value that does not decode and refuses to clear it.
private actor FailingClearStore: SessionStore {
    func load() async throws -> Data? { Data("not json".utf8) }
    func save(_ data: Data) async throws {}
    func clear() async throws { throw StoreFailure() }
}

/// A store whose `save` always fails, to prove the manager publishes nothing
/// it could not store.
private actor FailingSaveStore: SessionStore {
    func load() async throws -> Data? { nil }
    func save(_ data: Data) async throws { throw StoreFailure() }
    func clear() async throws {}
}
