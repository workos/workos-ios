// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import Testing

@testable import WorkOS

/// Tests for the hand-maintained SSO helpers (H14-H15).
@Suite struct SSOHelpersTests {
    // MARK: - H14: authorization URL builder

    @Test func ssoAuthorizationUrlCarriesAllParameters() throws {
        let (client, _) = makeHelperTestClient(clientID: "client_abc")
        let url = try client.getSSOAuthorizationUrl(
            redirectUri: "https://example.com/callback",
            connectionId: "conn_123",
            domainHint: "example.com",
            state: "state-1"
        )

        #expect(url.path == "/sso/authorize")
        let query = queryDictionary(of: url)
        #expect(query["client_id"] == "client_abc")
        #expect(query["redirect_uri"] == "https://example.com/callback")
        #expect(query["response_type"] == "code")
        #expect(query["connection_id"] == "conn_123")
        #expect(query["domain_hint"] == "example.com")
        #expect(query["state"] == "state-1")
    }

    @Test func ssoAuthorizationUrlThrowsWithoutClientID() {
        let (client, _) = makeHelperTestClient(clientID: nil)
        #expect(throws: HelperError.missingClientID) {
            try client.getSSOAuthorizationUrl(redirectUri: "https://example.com/callback")
        }
    }

    // MARK: - H15: PKCE authorization URL

    @Test func ssoPkceAuthorizationUrlGeneratesChallengeAndState() throws {
        let (client, _) = makeHelperTestClient(clientID: "client_abc")
        let result = try client.getSSOAuthorizationUrlWithPKCE(
            redirectUri: "https://example.com/callback")

        let query = queryDictionary(of: result.url)
        #expect(query["code_challenge_method"] == "S256")
        #expect(query["code_challenge"] == PKCE.generateCodeChallenge(for: result.codeVerifier))
        #expect(query["state"] == result.state)
        #expect(!result.state.isEmpty)
    }
}
