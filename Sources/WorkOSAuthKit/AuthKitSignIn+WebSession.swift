// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import WorkOS

// The web authentication session needs a presentation context, which watchOS
// and tvOS do not provide, and a plain `swift build` for Mac Catalyst cannot
// compile the AuthenticationServices module. On those platforms
// `start(options:)` and `complete(callbackURL:)` remain, and the app presents
// the URL itself.
#if canImport(AuthenticationServices) && !os(watchOS) && !os(tvOS) && !targetEnvironment(macCatalyst)
    import AuthenticationServices

    extension AuthKitSignIn {
        /// Open AuthKit in a web authentication session and finish the sign-in
        /// when the redirect comes back.
        ///
        /// The session is created and started on the main actor. Pass a
        /// `presentationContext` that returns the window to present from; on
        /// iOS, macOS, and visionOS a default provider returns the key window
        /// when none is given. On a platform with no window, the call throws
        /// `AuthKitSignInError.unavailable`.
        ///
        /// A new `signIn` cancels a session that is still open; that earlier
        /// call throws `.canceled`. Cancel the task that awaits this call to
        /// close the browser; the call then throws `.canceled` and clears its
        /// pending sign-in.
        ///
        /// A redirect URI with a custom scheme (`myapp://callback`) is required
        /// here, since the session matches on that scheme. For an `https`
        /// redirect handled by a universal link, present `start(options:)`'s URL
        /// yourself and call `complete(callbackURL:)`.
        ///
        /// - Parameters:
        ///   - options: The optional parameters of the authorization URL.
        ///   - prefersEphemeralSession: Do not share cookies with the system
        ///     browser, so no single sign-on from it and no consent prompt.
        ///   - presentationContext: The window provider for the session.
        public func signIn(
            options: AuthorizationOptions = .init(),
            prefersEphemeralSession: Bool = false,
            presentationContext: (any ASWebAuthenticationPresentationContextProviding)? = nil
        ) async throws -> AuthenticateResponse {
            try await signIn(
                options: options, prefersEphemeralSession: prefersEphemeralSession,
                presentationContext: presentationContext, runner: WebAuthenticationRunner.shared)
        }

        /// `signIn` on a given runner, for tests.
        ///
        /// The attempt holds the record `begin` saved and clears it only while
        /// the store still holds that record. A `.canceled` thrown because a
        /// newer `signIn` closed this browser therefore leaves the newer
        /// attempt's record in place.
        func signIn(
            options: AuthorizationOptions = .init(),
            prefersEphemeralSession: Bool = false,
            presentationContext: (any ASWebAuthenticationPresentationContextProviding)? = nil,
            runner: WebAuthenticationRunner
        ) async throws -> AuthenticateResponse {
            let (url, pending) = try await begin(options: options)
            guard let scheme = URL(string: redirectUriForSession)?.scheme, !scheme.isEmpty,
                scheme.lowercased() != "https", scheme.lowercased() != "http"
            else {
                try await clearIfOwned(by: pending)
                throw AuthKitSignInError.unavailable
            }
            let callbackURL: URL
            do {
                callbackURL = try await runner.run(
                    url: url, callbackScheme: scheme, ephemeral: prefersEphemeralSession,
                    presentationContext: presentationContext)
            } catch {
                try await clearIfOwned(by: pending)
                throw error
            }
            return try await complete(callbackURL: callbackURL)
        }
    }

    /// The part of `ASWebAuthenticationSession` the runner uses, so tests can
    /// drive a fake.
    @MainActor
    protocol WebAuthenticationSessionHandle: AnyObject {
        func start() -> Bool
        func cancel()
    }

    extension ASWebAuthenticationSession: WebAuthenticationSessionHandle {}

    /// Resumes a continuation at most once. The session's completion handler,
    /// a cancel from a newer session, and a task cancellation can each try.
    final class ResumeOnce<Value: Sendable>: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Value, any Error>?

        init(_ continuation: CheckedContinuation<Value, any Error>) {
            self.continuation = continuation
        }

        /// Resume with the value or error; `false` when already resumed.
        @discardableResult
        func resume(with result: Result<Value, any Error>) -> Bool {
            lock.lock()
            let taken = continuation
            continuation = nil
            lock.unlock()
            guard let taken else {
                return false
            }
            taken.resume(with: result)
            return true
        }
    }

    /// Runs web authentication sessions on the main actor, one at a time.
    ///
    /// Each session stays retained until its own completion handler runs. A
    /// new run cancels the session that is still open first, so that earlier
    /// caller throws `.canceled` exactly once. A completion clears the active
    /// slot only while it still holds that session.
    @MainActor
    final class WebAuthenticationRunner {
        typealias Completion = @Sendable (URL?, (any Error)?) -> Void
        typealias MakeSession =
            @MainActor (URL, String, Bool, @escaping Completion) ->
            any WebAuthenticationSessionHandle

        static let shared = WebAuthenticationRunner()

        private let makeSession: MakeSession
        private var active: (any WebAuthenticationSessionHandle)?
        private var activeResume: ResumeOnce<URL>?

        init(makeSession: @escaping MakeSession = WebAuthenticationRunner.systemSession) {
            self.makeSession = makeSession
        }

        /// The system session, with the presentation context resolved.
        static func systemSession(
            url: URL, callbackScheme: String, ephemeral: Bool, completion: @escaping Completion
        ) -> any WebAuthenticationSessionHandle {
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) {
                completion($0, $1)
            }
            session.prefersEphemeralWebBrowserSession = ephemeral
            return session
        }

        func run(
            url: URL,
            callbackScheme: String,
            ephemeral: Bool,
            presentationContext: (any ASWebAuthenticationPresentationContextProviding)?
        ) async throws -> URL {
            let provider = presentationContext ?? DefaultPresentationContext.shared
            guard let provider else {
                throw AuthKitSignInError.unavailable
            }
            return try await run(url: url, callbackScheme: callbackScheme, ephemeral: ephemeral) {
                session in
                (session as? ASWebAuthenticationSession)?.presentationContextProvider = provider
            }
        }

        /// Start a session and wait for its callback. `configure` runs on the
        /// new session before it starts.
        func run(
            url: URL,
            callbackScheme: String,
            ephemeral: Bool,
            configure: @MainActor (any WebAuthenticationSessionHandle) -> Void = { _ in }
        ) async throws -> URL {
            // A session still open belongs to an earlier call: close it, so that
            // call throws `.canceled`, before this one starts.
            if let earlier = active, let earlierResume = activeResume {
                active = nil
                activeResume = nil
                earlier.cancel()
                earlierResume.resume(with: .failure(AuthKitSignInError.canceled))
            }
            let box = SessionBox()
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    let resume = ResumeOnce(continuation)
                    let session = makeSession(url, callbackScheme, ephemeral) {
                        callbackURL, error in
                        Task { @MainActor in
                            self.release(box.session)
                            if let callbackURL {
                                resume.resume(with: .success(callbackURL))
                            } else {
                                resume.resume(with: .failure(Self.mapped(error)))
                            }
                        }
                    }
                    box.session = session
                    box.resume = resume
                    configure(session)
                    active = session
                    activeResume = resume
                    if !session.start() {
                        release(session)
                        resume.resume(with: .failure(AuthKitSignInError.unavailable))
                    }
                }
            } onCancel: {
                Task { @MainActor in
                    guard let session = box.session, let resume = box.resume else {
                        return
                    }
                    self.release(session)
                    session.cancel()
                    resume.resume(with: .failure(AuthKitSignInError.canceled))
                }
            }
        }

        /// Whether a session is open. For tests.
        var isActive: Bool { active != nil }

        /// Clear the active slot only while it still holds this session.
        private func release(_ session: (any WebAuthenticationSessionHandle)?) {
            guard let session, let current = active, current === session else {
                return
            }
            active = nil
            activeResume = nil
        }

        private static func mapped(_ error: (any Error)?) -> any Error {
            guard let error else {
                return AuthKitSignInError.invalidCallback
            }
            if let sessionError = error as? ASWebAuthenticationSessionError {
                switch sessionError.code {
                case .canceledLogin:
                    return AuthKitSignInError.canceled
                case .presentationContextNotProvided, .presentationContextInvalid:
                    return AuthKitSignInError.unavailable
                @unknown default:
                    return error
                }
            }
            return error
        }
    }

    /// Carries the session and its resume into the cancellation handler, which
    /// is created before the session exists.
    @MainActor
    private final class SessionBox {
        var session: (any WebAuthenticationSessionHandle)?
        var resume: ResumeOnce<URL>?
    }

    #if canImport(UIKit)
        import UIKit

        /// The key window of the foreground scene, for apps that pass no provider.
        @MainActor
        private final class DefaultPresentationContext: NSObject,
            ASWebAuthenticationPresentationContextProviding
        {
            static let shared: DefaultPresentationContext? = DefaultPresentationContext()

            func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor
            {
                let scenes = UIApplication.shared.connectedScenes.compactMap {
                    $0 as? UIWindowScene
                }
                let active =
                    scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
                return active?.windows.first { $0.isKeyWindow } ?? active?.windows.first
                    ?? ASPresentationAnchor()
            }
        }
    #elseif canImport(AppKit)
        import AppKit

        /// The key window, for apps that pass no provider.
        @MainActor
        private final class DefaultPresentationContext: NSObject,
            ASWebAuthenticationPresentationContextProviding
        {
            static let shared: DefaultPresentationContext? = DefaultPresentationContext()

            func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor
            {
                NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first
                    ?? ASPresentationAnchor()
            }
        }
    #endif
#endif
