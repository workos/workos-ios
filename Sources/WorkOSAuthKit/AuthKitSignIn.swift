// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import WorkOS

/// Signs a user in with AuthKit from a native app: builds the authorization
/// URL with PKCE, opens it in a web authentication session, and exchanges the
/// code the redirect brings back. No client secret is involved.
///
/// ```swift
/// let workos = PublicClient(clientID: "client_...")
/// let sessions = SessionManager(
///     client: workos, store: KeychainSessionStore(account: "client_..."))
/// let signIn = AuthKitSignIn(
///     client: workos, redirectUri: "myapp://callback", sessions: sessions)
///
/// let response = try await signIn.signIn()
/// ```
///
/// The pending sign-in (verifier, state, redirect URI) is written to the
/// `PKCEStateStore` before the browser opens, so a redirect that arrives in a
/// new launch can still finish through `complete(callbackURL:)`. The store is
/// cleared on every terminal path: success, a denied callback, a cancel, and
/// a failed exchange. After a failed exchange, start again. A callback that
/// does not carry the pending `state` is rejected and the sign-in stays
/// pending, so a stray URL cannot cancel a sign-in that is in progress.
///
/// `start`, `cancel`, and the last step of `complete` (the ownership check,
/// the session write, and the clear) run one at a time. A stale attempt
/// therefore never removes a newer record, and no session is written after a
/// `cancel` that already returned. The code exchange runs outside that
/// serialization, so a `start` or a `cancel` during it is not delayed.
///
/// The actor itself is not tied to the main thread. The web authentication
/// session is created and started on the main actor, as the system requires.
/// `signIn` exists on iOS, macOS, and visionOS. On watchOS, tvOS, and Mac
/// Catalyst, present the URL from `start(options:)` yourself and call
/// `complete(callbackURL:)`.
public actor AuthKitSignIn {
    private let client: PublicClient
    private let redirectUri: String
    /// The redirect URI, for the web-session extension in another file.
    var redirectUriForSession: String { redirectUri }
    private let sessions: SessionManager?
    private let stateStore: any PKCEStateStore
    private let now: @Sendable () -> Date
    /// The actor is reentrant at every `await`. This lock serializes the save
    /// in `begin`, the clear in `cancel`, and the last step of `complete`, so
    /// a load and the write that depends on it are never split by another
    /// call.
    private var stateLocked = false
    private var stateWaiters: [CheckedContinuation<Void, Never>] = []
    /// The exchange that runs for each pending state. A duplicate `complete`
    /// for the same callback awaits it instead of spending the code again.
    /// The exchange clears its slot before its result is released, so no
    /// caller finds a finished exchange here.
    private var inFlight: [String: Task<AuthenticateResponse, Error>] = [:]

    /// - Parameters:
    ///   - client: The public client that builds the URL and exchanges the code.
    ///   - redirectUri: The redirect URI registered for the application, for
    ///     example `myapp://callback`. Its scheme is the callback scheme.
    ///   - sessions: When set, a successful exchange also signs in here.
    ///   - stateStore: Where the pending sign-in waits for the redirect.
    public init(
        client: PublicClient,
        redirectUri: String,
        sessions: SessionManager? = nil,
        stateStore: any PKCEStateStore = KeychainPKCEStateStore()
    ) {
        self.init(
            client: client, redirectUri: redirectUri, sessions: sessions,
            stateStore: stateStore, now: Date.init)
    }

    init(
        client: PublicClient,
        redirectUri: String,
        sessions: SessionManager?,
        stateStore: any PKCEStateStore,
        now: @escaping @Sendable () -> Date
    ) {
        self.client = client
        self.redirectUri = redirectUri
        self.sessions = sessions
        self.stateStore = stateStore
        self.now = now
    }

    /// Whether a sign-in waits for its redirect. A store failure reads as
    /// `false`.
    public var isPending: Bool {
        get async {
            (try? await stateStore.load()) != nil
        }
    }

    /// Build the authorization URL and persist the pending sign-in. For an app
    /// that presents the URL itself and later calls `complete(callbackURL:)`.
    public func start(options: AuthorizationOptions = .init()) async throws -> URL {
        try await begin(options: options).url
    }

    /// `start`, returning the record it saved, so a caller can tell its own
    /// attempt from a later one.
    func begin(options: AuthorizationOptions) async throws -> (url: URL, pending: PendingSignIn) {
        let result = try client.getAuthorizationUrlWithPKCE(
            redirectUri: redirectUri,
            provider: options.provider,
            connectionId: options.connectionId,
            organizationId: options.organizationId,
            domainHint: options.domainHint,
            loginHint: options.loginHint,
            screenHint: options.screenHint
        )
        let pending = PendingSignIn(
            codeVerifier: result.codeVerifier, state: result.state, redirectUri: redirectUri,
            startedAt: now())
        await lockState()
        defer { unlockState() }
        try await stateStore.save(pending)
        return (result.url, pending)
    }

    /// Finish a sign-in from the redirect URL: check the state, exchange the
    /// code with the persisted verifier, and sign in to `sessions` when set.
    ///
    /// A callback is accepted only when its `state` matches the pending
    /// record. Throws `AuthKitSignInError.noPendingSignIn` with nothing in
    /// the store; `.stateMismatch` for a code with a different or missing
    /// state; `.invalidCallback` for a URL with neither code nor error, or
    /// with an error that does not carry the pending state; `.denied` for an
    /// error with the pending state; and the `WorkOSError` of a failed
    /// exchange. Only `.denied` and the failed exchange clear the pending
    /// sign-in. The other rejections keep it, so the real callback can still
    /// complete it.
    ///
    /// The attempt owns the pending sign-in it loaded. If another `start` or a
    /// `cancel` replaced or removed that record while the exchange ran, the
    /// result is discarded, nothing is signed in, the newer record stays, and
    /// the call throws `.superseded`. The ownership check, the session write,
    /// and the clear run under the state lock, so a `start` or a `cancel`
    /// that arrives during them waits and is ordered after them.
    ///
    /// Two `complete` calls for the same callback share one exchange: the
    /// second awaits the first and returns its response, so the single-use
    /// code is sent once. The exchange runs to its end when the caller's task
    /// is cancelled, so the sign-in is not lost.
    public func complete(callbackURL: URL) async throws -> AuthenticateResponse {
        guard let pending = try await stateStore.load() else {
            throw AuthKitSignInError.noPendingSignIn
        }
        // A URL with neither code nor error is unrelated; the sign-in stays
        // pending.
        switch try RedirectCallback.parse(callbackURL) {
        case .denied(let error, let description, let state):
            guard state == pending.state else {
                throw AuthKitSignInError.invalidCallback
            }
            try await clearIfOwned(by: pending)
            throw AuthKitSignInError.denied(error: error, description: description)
        case .code(let code, let state):
            guard state == pending.state else {
                throw AuthKitSignInError.stateMismatch
            }
            if let running = inFlight[pending.state] {
                return try await running.value
            }
            // An unstructured task: a cancelled caller does not abandon a
            // request that spends the code, and a duplicate caller shares it.
            let task = Task { try await self.exchange(code: code, pending: pending) }
            inFlight[pending.state] = task
            return try await task.value
        }
    }

    /// Exchange the code, then sign in and clear, while `pending` is still
    /// the pending sign-in.
    private func exchange(code: String, pending: PendingSignIn) async throws
        -> AuthenticateResponse
    {
        // Runs on the actor as the last step, before the task's result is
        // released to the callers that await it.
        defer { inFlight[pending.state] = nil }
        let response: AuthenticateResponse
        do {
            response = try await client.authenticateWithCode(
                code: code, codeVerifier: pending.codeVerifier)
        } catch {
            try await clearIfOwned(by: pending)
            throw error
        }
        // From here to the clear, no `start` or `cancel` interleaves: the
        // record that passes the check is the record that is cleared, and
        // nothing is signed in after a `cancel` that already returned.
        await lockState()
        defer { unlockState() }
        guard try await owns(pending) else {
            throw AuthKitSignInError.superseded
        }
        do {
            if let sessions {
                try await sessions.signIn(response)
            }
        } catch {
            // The code is spent, so the attempt cannot finish later.
            try await clearIfOwnedLocked(by: pending)
            throw error
        }
        try await clearIfOwnedLocked(by: pending)
        return response
    }

    /// Whether the store still holds this attempt's record.
    private func owns(_ pending: PendingSignIn) async throws -> Bool {
        try await stateStore.load()?.state == pending.state
    }

    /// Clear the store only while it still holds this attempt's record, so a
    /// stale attempt never removes a newer one. The load and the clear run
    /// under the state lock, so no `start` saves a newer record between them.
    func clearIfOwned(by pending: PendingSignIn) async throws {
        await lockState()
        defer { unlockState() }
        try await clearIfOwnedLocked(by: pending)
    }

    /// `clearIfOwned(by:)` for a caller that already holds the state lock.
    private func clearIfOwnedLocked(by pending: PendingSignIn) async throws {
        if try await owns(pending) {
            try await stateStore.clear()
        }
    }

    /// Drop the pending sign-in, for example when the app returns to the
    /// foreground without a redirect. Waits for a `complete` that is in its
    /// last step, so the sign-in it writes is never undone by this call.
    public func cancel() async throws {
        await lockState()
        defer { unlockState() }
        try await stateStore.clear()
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
}
