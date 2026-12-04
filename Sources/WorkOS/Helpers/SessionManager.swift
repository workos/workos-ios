// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

/// Where a `SessionManager` keeps the session between launches.
///
/// The manager stores one opaque JSON value. The app supplies the storage,
/// for example the Keychain. Every call may throw; the manager reports a
/// storage failure to its caller and never publishes a state it could not
/// store.
public protocol SessionStore: Sendable {
    /// The stored value, or `nil` when nothing is stored.
    func load() async throws -> Data?
    /// Replace the stored value.
    func save(_ data: Data) async throws
    /// Remove the stored value.
    func clear() async throws
}

/// A `SessionStore` that keeps the session in memory only. For tests and
/// prototypes; a real app stores the session in the Keychain.
public actor InMemorySessionStore: SessionStore {
    private var data: Data?

    public init(data: Data? = nil) {
        self.data = data
    }

    public func load() async throws -> Data? {
        data
    }

    public func save(_ data: Data) async throws {
        self.data = data
    }

    public func clear() async throws {
        data = nil
    }
}

/// What a `SessionManager` knows about the session.
public enum SessionState: Sendable, Equatable {
    /// `restore()` has not run yet.
    case unknown
    /// No session is stored.
    case signedOut
    /// A session is stored. Its access token may be expired; `accessToken()`
    /// refreshes it when needed.
    case signedIn(SessionData)
}

/// The result of one refresh.
public enum RefreshOutcome: Sendable {
    /// The API issued a new token pair, and the manager stored it.
    case refreshed(SessionData)
    /// The refresh failed for a reason that does not end the session: a
    /// network failure of either outcome, a server error, or a rate limit.
    /// The stored session is unchanged. Try again later.
    case kept(SessionData, cause: WorkOSError)
    /// The API answered `invalid_grant`: the refresh token is expired,
    /// revoked, or retired. The manager cleared the store.
    case signedOut(cause: WorkOSError)
    /// The session changed while the refresh ran: a sign-out or a new
    /// sign-in. The result was discarded, and the current state stands.
    case superseded
}

/// A failure of the manager itself, as opposed to one of the API.
public enum SessionManagerError: Error, Sendable, Equatable {
    /// `refresh()` was called with no stored session.
    case notSignedIn
    /// The session changed repeatedly while a token was requested, and the
    /// token in hand is expired. Try again.
    case sessionChanged
}

/// Keeps a public client's session between launches and refreshes its
/// access token before it expires.
///
/// Policy:
/// - `accessToken()` returns the stored token while its `exp` claim is later
///   than now plus `refreshLeeway`. Otherwise it refreshes first. Concurrent
///   callers share one refresh.
/// - Only `invalid_grant` ends the session. A network failure, a server
///   error, or a rate limit keeps the stored session, and the call throws
///   that `WorkOSError` so the app can try again later.
/// - The store is written before a new state is published, on every path.
/// - A refresh whose result arrives after a sign-out or a new sign-in is
///   discarded, so it can neither revive the old session nor clear the new
///   one. Every state change runs under one lock across its store write, so
///   a change cannot slip in between the check and the write.
///
/// A refresh sends the stored refresh token. The API keeps the previous
/// refresh token usable until the new one is used, so a retry with the same
/// token is safe. The transport already retries a lost response.
///
/// The manager does not verify the access token. It reads the `exp` and
/// `org_id` claims only, to decide when to refresh and which organization to
/// refresh for.
public actor SessionManager {
    private let client: PublicClient
    private let store: any SessionStore
    private let refreshLeeway: TimeInterval
    private let now: @Sendable () -> Date

    private var continuations: [UUID: AsyncStream<SessionState>.Continuation] = [:]
    /// The refresh in progress, which concurrent callers share. The refresh
    /// clears the slot itself before its result is released, so no caller can
    /// find a finished refresh here and repeat its result.
    private var inFlight: (id: UUID, task: Task<RefreshOutcome, Error>)?
    /// Counts every published state. A refresh compares the value it saw
    /// before its network call with the value after, and discards its result
    /// when they differ.
    private var generation = 0
    /// The actor is reentrant at every `await`. This lock serializes each
    /// state change across its store write, so `signOut()` cannot run between
    /// a refresh's generation check and its `store.save`. Network calls and
    /// `store.load()` run outside it.
    private var stateLocked = false
    private var stateWaiters: [CheckedContinuation<Void, Never>] = []

    /// The current state. `.unknown` until `restore()` runs.
    public private(set) var state: SessionState = .unknown

    /// - Parameters:
    ///   - client: The public client that performs the refresh.
    ///   - store: Where the session is kept between launches.
    ///   - refreshLeeway: How long before `exp` the access token counts as
    ///     expired. Default 30 seconds.
    ///   - now: The clock. Tests pass a fixed one.
    public init(
        client: PublicClient,
        store: any SessionStore,
        refreshLeeway: TimeInterval = 30,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.client = client
        self.store = store
        self.refreshLeeway = refreshLeeway
        self.now = now
    }

    /// A stream of every state change after this call. Each access returns
    /// a new stream.
    public var updates: AsyncStream<SessionState> {
        let id = UUID()
        var captured: AsyncStream<SessionState>.Continuation?
        let stream = AsyncStream<SessionState> { captured = $0 }
        if let continuation = captured {
            continuations[id] = continuation
            continuation.onTermination = { @Sendable [weak self] _ in
                Task { await self?.removeContinuation(id) }
            }
        }
        return stream
    }

    /// Load the stored session. The state becomes `.signedIn` when a session
    /// is stored and decodes, else `.signedOut`. A value that does not decode
    /// is cleared.
    ///
    /// Throws when the store fails to load, or fails to clear a value that
    /// does not decode. The state is then unchanged: still `.unknown`, so the
    /// next `accessToken()` tries again. A storage failure is not a sign-out.
    ///
    /// A sign-in or sign-out that lands while the load runs wins: the loaded
    /// value is then stale, so it is neither published nor cleared, and the
    /// current state is returned.
    @discardableResult
    public func restore() async throws -> SessionState {
        let startedAt = generation
        let loaded = try await store.load()
        await lockState()
        defer { unlockState() }
        guard generation == startedAt else {
            return state
        }
        guard let data = loaded else {
            publish(.signedOut)
            return state
        }
        guard let session = try? Coding.makeDecoder().decode(SessionData.self, from: data) else {
            try await store.clear()
            publish(.signedOut)
            return state
        }
        publish(.signedIn(session))
        return state
    }

    /// Store the session a code or device exchange returned. Throws only when
    /// the store fails; the state is then unchanged.
    @discardableResult
    public func signIn(_ response: AuthenticateResponse) async throws -> SessionData {
        let session = SessionData(
            accessToken: response.accessToken,
            refreshToken: response.refreshToken,
            user: response.user,
            impersonator: response.impersonator
        )
        await lockState()
        defer { unlockState() }
        try await persist(session)
        return session
    }

    /// A valid access token, or `nil` when signed out.
    ///
    /// Returns the stored token while it is valid. Otherwise refreshes first:
    /// a terminal refresh signs the user out and returns `nil`; a transient
    /// one keeps the session and throws its `WorkOSError`. Runs `restore()`
    /// first when the state is still `.unknown`, and rethrows its storage
    /// failure.
    ///
    /// Never returns a token it has not checked. When the session changes
    /// while a refresh runs (`.superseded`), it starts over once: signed out
    /// gives `nil`, a valid token is returned, an expired one is refreshed
    /// again. After two superseded attempts it returns the current token if
    /// that one is still valid, and otherwise throws
    /// `SessionManagerError.sessionChanged` rather than loop.
    public func accessToken() async throws -> String? {
        for _ in 0..<2 {
            if case .unknown = state {
                try await restore()
            }
            guard case .signedIn(let session) = state else {
                return nil
            }
            if !isExpired(session.accessToken) {
                return session.accessToken
            }
            switch try await refreshSharingInFlight() {
            case .refreshed(let refreshed):
                return refreshed.accessToken
            case .kept(_, let cause):
                throw cause
            case .signedOut:
                return nil
            case .superseded:
                continue
            }
        }
        guard case .signedIn(let current) = state else {
            return nil
        }
        if !isExpired(current.accessToken) {
            return current.accessToken
        }
        throw SessionManagerError.sessionChanged
    }

    /// Exchange the stored refresh token for a new token pair now, whether or
    /// not the access token is expired. Concurrent callers share one refresh.
    /// Throws `SessionManagerError.notSignedIn` with no stored session, and
    /// rethrows a store failure. An API failure is returned, not thrown.
    public func refresh() async throws -> RefreshOutcome {
        try await refreshSharingInFlight()
    }

    /// Clear the stored session. No API call: a public client has no session
    /// to revoke, and the logout redirect is a browser flow.
    public func signOut() async throws {
        await lockState()
        defer { unlockState() }
        try await store.clear()
        publish(.signedOut)
    }

    // MARK: - Internals

    private func refreshSharingInFlight() async throws -> RefreshOutcome {
        if let inFlight {
            return try await inFlight.task.value
        }
        let id = UUID()
        let task = Task { try await self.performRefresh(id: id) }
        inFlight = (id, task)
        return try await task.value
    }

    private func performRefresh(id: UUID) async throws -> RefreshOutcome {
        // Runs on the actor as the last step of this refresh, on every path,
        // before the task's result is released to the callers that await it.
        defer {
            if inFlight?.id == id {
                inFlight = nil
            }
        }
        guard case .signedIn(let session) = state else {
            throw SessionManagerError.notSignedIn
        }
        let claims = try? Session.parseJWTPayload(session.accessToken)
        // The actor is free while the network call runs. A sign-out or a new
        // sign-in that lands in that window publishes a new generation, and
        // the result below must then be dropped.
        let startedAt = generation
        let response: AuthenticateResponse
        do {
            response = try await client.authenticateWithRefreshToken(
                refreshToken: session.refreshToken,
                organizationId: claims?.organizationId
            )
        } catch let error as WorkOSError {
            await lockState()
            defer { unlockState() }
            guard generation == startedAt else {
                return .superseded
            }
            // Match on the code, not on the case: the API sends `invalid_grant`
            // as a 400 today, and the rule must survive a status change.
            if error.apiError?.code == "invalid_grant" {
                try await store.clear()
                publish(.signedOut)
                return .signedOut(cause: error)
            }
            return .kept(session, cause: error)
        }
        await lockState()
        defer { unlockState() }
        guard generation == startedAt else {
            return .superseded
        }
        let refreshed = SessionData(
            accessToken: response.accessToken,
            refreshToken: response.refreshToken,
            user: response.user,
            impersonator: response.impersonator
        )
        try await persist(refreshed)
        return .refreshed(refreshed)
    }

    /// Take the state lock. Returns at once when it is free; otherwise waits
    /// until the holder hands it over.
    private func lockState() async {
        if !stateLocked {
            stateLocked = true
            return
        }
        await withCheckedContinuation { continuation in
            stateWaiters.append(continuation)
        }
    }

    /// Release the state lock: hand it to the first waiter, or free it.
    private func unlockState() {
        if stateWaiters.isEmpty {
            stateLocked = false
        } else {
            stateWaiters.removeFirst().resume()
        }
    }

    private func persist(_ session: SessionData) async throws {
        try await store.save(Coding.makeEncoder().encode(session))
        publish(.signedIn(session))
    }

    private func isExpired(_ accessToken: String) -> Bool {
        guard let claims = try? Session.parseJWTPayload(accessToken), let exp = claims.exp else {
            return true
        }
        let expiresAt = Date(timeIntervalSince1970: TimeInterval(exp))
        return expiresAt <= now().addingTimeInterval(refreshLeeway)
    }

    private func publish(_ next: SessionState) {
        generation += 1
        state = next
        for continuation in continuations.values {
            continuation.yield(next)
        }
    }

    private func removeContinuation(_ id: UUID) {
        continuations[id] = nil
    }
}
