// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

/// A failure of the sign-in flow itself. A failure of the code exchange is a
/// `WorkOSError`, and a Keychain failure is a `KeychainStoreError`.
public enum AuthKitSignInError: Error, Sendable, Equatable {
    /// The user closed the browser before the redirect.
    case canceled
    /// The redirect carried a code with a `state` that does not match the
    /// pending sign-in, or no `state`. The pending sign-in is kept, so the
    /// real redirect can still complete it.
    case stateMismatch
    /// The redirect carried an OAuth `error` with the pending `state`. The
    /// pending sign-in is cleared.
    case denied(error: String, description: String?)
    /// `complete` was called with no pending sign-in in the store.
    case noPendingSignIn
    /// Another sign-in started, or this one was canceled, while the code
    /// exchange ran. Its result was discarded: nothing was signed in and the
    /// newer pending sign-in was left in place.
    case superseded
    /// The redirect does not belong to the pending sign-in: it carried neither
    /// a code nor an error, or an error without the pending `state`. The
    /// pending sign-in is kept.
    case invalidCallback
    /// This platform cannot present a web authentication session, or no
    /// presentation context was available for it.
    case unavailable
}
