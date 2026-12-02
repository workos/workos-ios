// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

/// A client preset for public-client usage: no API key or client
/// secret is required or ever sent. It exposes only the helper surface that
/// is safe for public clients (native apps, CLIs, browsers).
public struct PublicClient: Sendable {
    let client: WorkOSClient

    /// Create a public client for the given client ID. No API key is required.
    public init(clientID: String, baseURL: URL? = nil) {
        let configuration = Configuration(apiKey: "", baseURL: baseURL, clientID: clientID)
        self.init(client: WorkOSClient(configuration: configuration))
    }

    init(client: WorkOSClient) {
        self.client = client
    }

    /// Build an AuthKit authorization URL.
    public func getAuthorizationUrl(
        redirectUri: String,
        provider: String? = nil,
        connectionId: String? = nil,
        organizationId: String? = nil,
        domainHint: String? = nil,
        loginHint: String? = nil,
        state: String? = nil,
        codeChallenge: String? = nil,
        codeChallengeMethod: String? = nil,
        screenHint: String? = nil
    ) throws -> URL {
        try client.getAuthKitAuthorizationUrl(
            redirectUri: redirectUri,
            provider: provider,
            connectionId: connectionId,
            organizationId: organizationId,
            domainHint: domainHint,
            loginHint: loginHint,
            state: state,
            codeChallenge: codeChallenge,
            codeChallengeMethod: codeChallengeMethod,
            screenHint: screenHint
        )
    }

    /// Build an AuthKit authorization URL with auto-generated PKCE and state.
    public func getAuthorizationUrlWithPKCE(
        redirectUri: String,
        provider: String? = nil,
        connectionId: String? = nil,
        organizationId: String? = nil,
        domainHint: String? = nil,
        loginHint: String? = nil,
        state: String? = nil,
        screenHint: String? = nil
    ) throws -> PKCEAuthorizationUrlResult {
        try client.getAuthKitAuthorizationUrlWithPKCE(
            redirectUri: redirectUri,
            provider: provider,
            connectionId: connectionId,
            organizationId: organizationId,
            domainHint: domainHint,
            loginHint: loginHint,
            state: state,
            screenHint: screenHint
        )
    }

    /// Exchange an authorization code with a PKCE code verifier. No client
    /// secret is sent.
    ///
    /// A code is single use, and the API does not replay it. If the response
    /// to a successful exchange is lost, the retry gets `invalid_grant`. Start
    /// the sign-in again in that case.
    public func authenticateWithCode(
        code: String, codeVerifier: String, requestOptions: RequestOptions? = nil
    ) async throws -> AuthenticateResponse {
        try await client.authKitPKCECodeExchange(
            code: code, codeVerifier: codeVerifier, requestOptions: requestOptions)
    }

    /// Exchange a refresh token for new session tokens. No client secret is
    /// sent. Persist the returned refresh token in place of the one exchanged.
    ///
    /// The API rotates refresh tokens: each exchange issues a new one. The
    /// previous token stays usable until the new one is itself used, plus a
    /// short grace period. So a retry that sends the same token again, after
    /// a timeout or a lost response, gets the current token pair back. This
    /// call keeps the transport's default retry policy: it retries a
    /// `WorkOSError.network` failure of either `NetworkFailure.Outcome` and a
    /// 429 or 5xx response. The API answers short-lived rotation lock
    /// contention with a 429 and no `Retry-After`, and relies on the SDK
    /// backoff.
    ///
    /// When the retries run out, keep the stored session on every
    /// `WorkOSError.network` and try again later: the token is still valid on
    /// the server. Sign the user out only on an `invalid_grant` error. The API
    /// sends it as a 400, which the transport surfaces as
    /// `WorkOSError.badRequest` with `APIError.code` equal to
    /// `"invalid_grant"`. Match on the code, not on the case.
    public func authenticateWithRefreshToken(
        refreshToken: String, organizationId: String? = nil,
        requestOptions: RequestOptions? = nil
    ) async throws -> AuthenticateResponse {
        guard let clientID = client.configuration.clientID else {
            throw HelperError.missingClientID
        }
        var body = EncodableBody()
        body.set("grant_type", "refresh_token")
        body.set("client_id", clientID)
        body.set("refresh_token", refreshToken)
        body.set("organization_id", organizationId)
        return try await client.transport.request(
            method: "POST",
            path: "user_management/authenticate",
            query: [],
            body: body,
            options: requestOptions,
            as: AuthenticateResponse.self
        )
    }

    /// Build an SSO authorization URL.
    public func getSSOAuthorizationUrl(
        redirectUri: String,
        provider: String? = nil,
        connectionId: String? = nil,
        organizationId: String? = nil,
        domainHint: String? = nil,
        loginHint: String? = nil,
        state: String? = nil,
        codeChallenge: String? = nil,
        codeChallengeMethod: String? = nil
    ) throws -> URL {
        try client.getSSOAuthorizationUrl(
            redirectUri: redirectUri,
            provider: provider,
            connectionId: connectionId,
            organizationId: organizationId,
            domainHint: domainHint,
            loginHint: loginHint,
            state: state,
            codeChallenge: codeChallenge,
            codeChallengeMethod: codeChallengeMethod
        )
    }

    /// Build an SSO authorization URL with auto-generated PKCE and state.
    public func getSSOAuthorizationUrlWithPKCE(
        redirectUri: String,
        provider: String? = nil,
        connectionId: String? = nil,
        organizationId: String? = nil,
        domainHint: String? = nil,
        loginHint: String? = nil,
        state: String? = nil
    ) throws -> SSOPKCEAuthorizationUrlResult {
        try client.getSSOAuthorizationUrlWithPKCE(
            redirectUri: redirectUri,
            provider: provider,
            connectionId: connectionId,
            organizationId: organizationId,
            domainHint: domainHint,
            loginHint: loginHint,
            state: state
        )
    }

    /// Exchange an SSO authorization code with PKCE for a profile and token.
    /// No client secret is sent.
    public func getSSOProfileAndTokenWithPKCE(
        code: String, codeVerifier: String, requestOptions: RequestOptions? = nil
    ) async throws -> SSOTokenResponse {
        try await client.ssoPKCECodeExchange(
            code: code, codeVerifier: codeVerifier, requestOptions: requestOptions)
    }

    /// Initiate a device authorization flow.
    public func createDevice(requestOptions: RequestOptions? = nil) async throws
        -> DeviceAuthorizationResponse
    {
        try await client.authKitStartDeviceAuthorization(requestOptions: requestOptions)
    }

    /// Poll for device-code completion.
    public func pollDeviceAuthorization(
        deviceCode: String, interval: Int = 5, requestOptions: RequestOptions? = nil
    ) async throws -> AuthenticateResponse {
        try await client.authKitPollDeviceCode(
            deviceCode: deviceCode, interval: interval, requestOptions: requestOptions)
    }

    /// Fetch the JSON Web Key Set used to verify access tokens.
    public func getJwks(requestOptions: RequestOptions? = nil) async throws -> JwksResponse {
        try await client.getJwks(requestOptions: requestOptions)
    }

    /// The JWKS URL for this public client.
    public func jwksURL() throws -> URL {
        try client.jwksURL()
    }
}
