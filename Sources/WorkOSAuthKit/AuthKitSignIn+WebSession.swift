// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import WorkOS

// The web authentication session needs a presentation context, which watchOS
// and tvOS do not provide. There, `start(options:)` and `complete(callbackURL:)`
// remain, and the app presents the URL itself.
#if canImport(AuthenticationServices) && !os(watchOS) && !os(tvOS)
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
            let url = try await start(options: options)
            guard let scheme = URL(string: redirectUriForSession)?.scheme, !scheme.isEmpty,
                scheme.lowercased() != "https", scheme.lowercased() != "http"
            else {
                try await cancel()
                throw AuthKitSignInError.unavailable
            }
            let callbackURL: URL
            do {
                callbackURL = try await WebAuthenticationRunner.run(
                    url: url, callbackScheme: scheme, ephemeral: prefersEphemeralSession,
                    presentationContext: presentationContext)
            } catch {
                try await cancel()
                throw error
            }
            return try await complete(callbackURL: callbackURL)
        }
    }

    /// Runs one `ASWebAuthenticationSession` on the main actor and keeps it
    /// alive until it completes.
    @MainActor
    private enum WebAuthenticationRunner {
        private static var active: ASWebAuthenticationSession?

        static func run(
            url: URL,
            callbackScheme: String,
            ephemeral: Bool,
            presentationContext: (any ASWebAuthenticationPresentationContextProviding)?
        ) async throws -> URL {
            let provider = presentationContext ?? DefaultPresentationContext.shared
            guard let provider else {
                throw AuthKitSignInError.unavailable
            }
            return try await withCheckedThrowingContinuation { continuation in
                let session = ASWebAuthenticationSession(
                    url: url, callbackURLScheme: callbackScheme
                ) {
                    callbackURL, error in
                    Task { @MainActor in
                        active = nil
                    }
                    if let callbackURL {
                        continuation.resume(returning: callbackURL)
                        return
                    }
                    continuation.resume(throwing: Self.mapped(error))
                }
                session.prefersEphemeralWebBrowserSession = ephemeral
                session.presentationContextProvider = provider
                active = session
                if !session.start() {
                    active = nil
                    continuation.resume(throwing: AuthKitSignInError.unavailable)
                }
            }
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

    #if canImport(UIKit) && !os(watchOS)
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
