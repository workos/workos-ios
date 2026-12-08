// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

/// An SSO authorization URL with the auto-generated PKCE verifier and state.
public struct SSOPKCEAuthorizationUrlResult: Sendable {
    public let url: URL
    public let codeVerifier: String
    public let state: String

    public init(url: URL, codeVerifier: String, state: String) {
        self.url = url
        self.codeVerifier = codeVerifier
        self.state = state
    }
}

extension WorkOSClient {
    /// Build an SSO authorization URL client-side, without an HTTP request.
    public func getSSOAuthorizationUrl(
        redirectUri: String,
        clientId: String? = nil,
        provider: String? = nil,
        connectionId: String? = nil,
        organizationId: String? = nil,
        domainHint: String? = nil,
        loginHint: String? = nil,
        state: String? = nil,
        codeChallenge: String? = nil,
        codeChallengeMethod: String? = nil
    ) throws -> URL {
        guard let resolvedClientId = clientId ?? configuration.clientID else {
            throw HelperError.missingClientID
        }

        var query: [URLQueryItem] = [
            URLQueryItem(name: "client_id", value: resolvedClientId),
            URLQueryItem(name: "redirect_uri", value: redirectUri),
            URLQueryItem(name: "response_type", value: "code"),
        ]
        if let provider { query.append(URLQueryItem(name: "provider", value: provider)) }
        if let connectionId {
            query.append(URLQueryItem(name: "connection_id", value: connectionId))
        }
        if let organizationId {
            query.append(URLQueryItem(name: "organization_id", value: organizationId))
        }
        if let domainHint { query.append(URLQueryItem(name: "domain_hint", value: domainHint)) }
        if let loginHint { query.append(URLQueryItem(name: "login_hint", value: loginHint)) }
        if let state { query.append(URLQueryItem(name: "state", value: state)) }
        if let codeChallenge {
            query.append(URLQueryItem(name: "code_challenge", value: codeChallenge))
        }
        if let codeChallengeMethod {
            query.append(
                URLQueryItem(name: "code_challenge_method", value: codeChallengeMethod))
        }

        return transport.buildURL(path: "sso/authorize", query: query)
    }

    /// Build an SSO authorization URL with auto-generated PKCE parameters
    /// and state. Store the returned code verifier for the code exchange.
    public func getSSOAuthorizationUrlWithPKCE(
        redirectUri: String,
        clientId: String? = nil,
        provider: String? = nil,
        connectionId: String? = nil,
        organizationId: String? = nil,
        domainHint: String? = nil,
        loginHint: String? = nil,
        state: String? = nil
    ) throws -> SSOPKCEAuthorizationUrlResult {
        let pair = try PKCE.generatePair()
        let resolvedState = state ?? HelperSupport.randomState()

        let url = try getSSOAuthorizationUrl(
            redirectUri: redirectUri,
            clientId: clientId,
            provider: provider,
            connectionId: connectionId,
            organizationId: organizationId,
            domainHint: domainHint,
            loginHint: loginHint,
            state: resolvedState,
            codeChallenge: pair.codeChallenge,
            codeChallengeMethod: pair.codeChallengeMethod
        )

        return SSOPKCEAuthorizationUrlResult(
            url: url, codeVerifier: pair.codeVerifier, state: resolvedState)
    }
}
