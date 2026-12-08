# Official WorkOS iOS SDK

The WorkOS iOS SDK signs users in with AuthKit from Swift applications. It is a public-client SDK: it holds no API key. It includes PKCE sign-in helpers, a session manager, native sign-in on iOS, typed models and errors, and automatic retries. The WorkOS server SDKs provide the rest of the WorkOS API.

## Get started with WorkOS

1. [Sign up for a WorkOS account](https://dashboard.workos.com/).
2. Create or select an application in the WorkOS Dashboard, then configure its redirect URI.
3. Copy the application's client ID and follow the [AuthKit documentation](https://workos.com/docs/authkit).

## Installation

### Requirements

- iOS 16+ / Mac Catalyst 16+ / macOS 13+ / tvOS 16+ / watchOS 9+ / visionOS 1+
- Xcode 26+
- Swift 6.2+

### Swift Package Manager

In Xcode, open your project and choose **File > Add Package Dependencies**, then enter:

```text
https://github.com/workos/workos-ios
```

Alternatively, add the package to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/workos/workos-ios", from: "0.11.0")
],
targets: [
    .target(
        name: "YourApp",
        dependencies: [
            .product(name: "WorkOS", package: "workos-ios"),
        // Native sign-in: the web authentication session and Keychain stores.
        .product(name: "WorkOSAuthKit", package: "workos-ios"),
        ]
    )
]
```

## Quickstart

### AuthKit in a native app

Use `PublicClient` for native authentication. It requires only your application's client ID and uses PKCE, so no API key or client secret is embedded in your app.

```swift
import WorkOS

let workos = PublicClient(clientID: "client_...")

let authorization = try workos.getAuthorizationUrlWithPKCE(
    redirectUri: "https://example.com/auth/callback",
    provider: "authkit"
)

// Present authorization.url with ASWebAuthenticationSession. After WorkOS
// redirects back to your app, validate the returned state, then exchange the
// authorization code using the original PKCE verifier.
let authentication = try await workos.authenticateWithCode(
    code: authorizationCode,
    codeVerifier: authorization.codeVerifier
)
```

Store `authorization.codeVerifier` securely until the callback completes, and verify that the returned state matches `authorization.state` before exchanging the code.

Refresh the session with the same public client; no API key or client secret is sent:

```swift
do {
    let refreshed = try await workos.authenticateWithRefreshToken(
        refreshToken: storedRefreshToken
    )
    // Persist refreshed.accessToken and refreshed.refreshToken.
} catch WorkOSError.badRequest(let apiError) where apiError.code == "invalid_grant" {
    // The refresh token is expired, revoked, or retired. Sign the user out.
} catch WorkOSError.network {
    // Keep the stored session and try again later.
}
```

Store the returned access token and refresh token in the Keychain, replacing the previous tokens after each successful refresh. Retry transient network, rate-limit, and server failures without clearing the session; a terminal `invalid_grant` requires signing in again.

### Keep the session

`SessionManager` keeps the tokens between launches and refreshes the access token before it expires. You supply the storage through `SessionStore`, for example a Keychain item. `InMemorySessionStore` ships for tests.

```swift
import WorkOSAuthKit  // KeychainSessionStore

let sessions = SessionManager(
    client: workos, store: KeychainSessionStore(account: "client_..."))

// At launch.
let state = try await sessions.restore()

// After the code exchange.
try await sessions.signIn(authentication)

// Before each call to your own backend.
if let accessToken = try await sessions.accessToken() {
    request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
}
```

`accessToken()` returns the stored token while it is valid. It refreshes the token once when the token is about to expire, and concurrent callers share that refresh. A network failure or a server error keeps the session and throws, so try again later. Only `invalid_grant` signs the user out. `state` and `updates` then report `.signedOut`.

> [!IMPORTANT]
> Never include a WorkOS API key in an iOS, macOS, watchOS, tvOS, or visionOS app. API keys must only be used in trusted server environments.

### Native sign-in on iOS

The `WorkOSAuthKit` product runs the whole sign-in: it builds the authorization URL with PKCE, opens it in a web authentication session, checks the redirect, and exchanges the code. It keeps the pending sign-in in the Keychain while the browser is open, so a redirect that arrives in a new launch still completes.

```swift
import WorkOS
import WorkOSAuthKit

let workos = PublicClient(clientID: "client_...")
let sessions = SessionManager(
    client: workos, store: KeychainSessionStore(account: "client_..."))
let signIn = AuthKitSignIn(
    client: workos, redirectUri: "myapp://callback", sessions: sessions)

// From a button handler. The session manager is signed in on success.
let response = try await signIn.signIn()
```

Register the redirect URI in the WorkOS dashboard and its scheme (`myapp`) in your app's `Info.plist` under `CFBundleURLTypes`. The web authentication session matches the redirect by that scheme.

For an `https` redirect that a universal link delivers to your app, present the URL yourself and finish with the redirect:

```swift
let url = try await signIn.start()
// Open url. When your app receives the callback URL:
let response = try await signIn.complete(callbackURL: callbackURL)
```

`signIn` throws `AuthKitSignInError.canceled` when the user closes the browser, `.denied` for an OAuth error that carries the pending `state`, `.stateMismatch` for a code without it, and `.invalidCallback` for a redirect with neither code nor error, or with an error without the pending `state`. A mismatched or invalid redirect leaves the sign-in pending, so the real redirect can still complete it. A failed code exchange throws its `WorkOSError`. When a newer `start` or a `cancel` replaces the pending sign-in while the code exchange runs, that exchange throws `.superseded`: its result is dropped and the newer sign-in is kept. Two `complete` calls for the same callback share one exchange, so the code is sent once, and the exchange runs to its end when the caller's task is cancelled. On watchOS, tvOS, and Mac Catalyst, only `start` and `complete` are available. Present the URL yourself and pass the callback URL to `complete`.

## Upgrading from the full-surface SDK

Versions before this one generated the full WorkOS API. This version is a public-client SDK. It holds only the operations the WorkOS API accepts without an API key:

- `sso.getProfile`, and the SSO authorization and logout URL builders
- `userManagement.getJwks`, `authenticateWithCode`, `authenticateWithRefreshToken`, `authenticateWithDeviceCode`, `createDevice`, and the AuthKit authorization and logout URL builders
- `PublicClient`, `SessionManager`, the PKCE helpers, and the `WorkOSAuthKit` product

This version removes:

- Every other API resource, for example `organizations`, `directorySync`, and `vault`. Use a [WorkOS server SDK](https://workos.com/docs/reference/client-libraries) in a trusted environment.
- The server-side helpers: session cookie sealing and token verification, actions, webhook verification, passwordless, and Vault crypto. The server SDKs keep them.
- The SSO PKCE code exchange and the SSO logout helper. These operations need an API key on the server side.

`Configuration` no longer takes `apiKey`. Its first parameter is `clientID`. `WorkOSClient(apiKey:)` is replaced by `WorkOSClient(clientID:)`. `PublicClient(clientID:)` is unchanged.

A public client sends no `Authorization` header. Put the user's SSO access token in `RequestOptions.additionalHeaders` when you call `sso.getProfile`.

## Documentation

- [AuthKit documentation](https://workos.com/docs/authkit)
- [WorkOS API reference](https://workos.com/docs/reference)
- [Client library reference](https://workos.com/docs/reference/client-libraries)

## Release notes

See [GitHub Releases](https://github.com/workos/workos-ios/releases) for details about each release.

## SDK versioning

The WorkOS iOS SDK follows [Semantic Versioning](https://semver.org/). Breaking changes are released only in major versions; review the release notes before upgrading across a major version boundary.

## Contributing

Contributions are welcome. To run formatting checks, build the package, and execute the test suite locally:

```sh
script/ci
```

