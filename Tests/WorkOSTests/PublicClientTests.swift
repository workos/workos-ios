// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
import Testing

@testable import WorkOS

/// Tests for the hand-maintained public-client factory (H19).
@Suite struct PublicClientTests {
    /// Build a `PublicClient` whose transport is mocked, mirroring
    /// `makeHelperTestClient` but with an empty API key.
    static func makePublicClient(
        stubs: [MockURLProtocol.Stub] = []
    ) -> (PublicClient, RequestRecorder) {
        let (client, recorder) = makeHelperTestClient(
            clientID: "client_public_123", apiKey: "", stubs: stubs)
        return (PublicClient(client: client), recorder)
    }

    @Test func initRequiresNoAPIKey() throws {
        let publicClient = PublicClient(clientID: "client_public_123")
        let url = try publicClient.getAuthorizationUrl(
            redirectUri: "https://example.com/callback")
        #expect(url.host == "api.workos.com")
        #expect(queryDictionary(of: url)["client_id"] == "client_public_123")
    }

    @Test func initHonorsCustomBaseURL() throws {
        let publicClient = PublicClient(
            clientID: "client_public_123", baseURL: URL(string: "https://api.example.test")!)
        let url = try publicClient.getAuthorizationUrl(
            redirectUri: "https://example.com/callback")
        #expect(url.host == "api.example.test")
    }

    @Test func authorizationUrlWithPKCEIsConsistent() throws {
        let publicClient = PublicClient(clientID: "client_public_123")
        let result = try publicClient.getAuthorizationUrlWithPKCE(
            redirectUri: "https://example.com/callback")
        let query = queryDictionary(of: result.url)
        #expect(query["code_challenge"] == PKCE.generateCodeChallenge(for: result.codeVerifier))
        #expect(query["code_challenge_method"] == "S256")
        #expect(query["state"] == result.state)
    }

    @Test func ssoAuthorizationUrlWithPKCEIsConsistent() throws {
        let publicClient = PublicClient(clientID: "client_public_123")
        let result = try publicClient.getSSOAuthorizationUrlWithPKCE(
            redirectUri: "https://example.com/callback")
        let query = queryDictionary(of: result.url)
        #expect(query["code_challenge"] == PKCE.generateCodeChallenge(for: result.codeVerifier))
        #expect(query["state"] == result.state)
    }

    @Test func authenticateWithCodeOmitsClientSecret() async throws {
        let (publicClient, recorder) = Self.makePublicClient(stubs: [
            MockURLProtocol.Stub(
                statusCode: 200, data: Data(authenticateResponseJSON.utf8), headers: [:])
        ])
        let response = try await publicClient.authenticateWithCode(
            code: "code_123", codeVerifier: "verifier_456")

        let body = try #require(recorder.lastBody)
        let json = try JSONSerialization.jsonObject(with: body) as? [String: Any]
        #expect(json?["client_id"] as? String == "client_public_123")
        #expect(json?["code_verifier"] as? String == "verifier_456")
        #expect(json?["client_secret"] == nil)
        #expect(response.user.email == "marcelina.davis@example.com")
    }

    @Test(arguments: [nil, "org_123"] as [String?])
    func authenticateWithRefreshTokenOmitsClientSecret(organizationId: String?) async throws {
        let (publicClient, recorder) = Self.makePublicClient(stubs: [
            MockURLProtocol.Stub(
                statusCode: 200, data: Data(authenticateResponseJSON.utf8), headers: [:])
        ])
        let response = try await publicClient.authenticateWithRefreshToken(
            refreshToken: "rt_123", organizationId: organizationId)

        let request = try #require(recorder.lastRequest)
        #expect(request.httpMethod == "POST")
        #expect(request.url?.path == "/user_management/authenticate")
        let body = try #require(recorder.lastBody)
        let json = try JSONSerialization.jsonObject(with: body) as? [String: Any]
        #expect(json?["grant_type"] as? String == "refresh_token")
        #expect(json?["client_id"] as? String == "client_public_123")
        #expect(json?["refresh_token"] as? String == "rt_123")
        #expect(json?["organization_id"] as? String == organizationId)
        #expect(json?["client_secret"] == nil)
        #expect(response.accessToken == "eyJhb.nNzb19vaWRjX2tleV9.lc5Uk4yWVk5In0")
        #expect(response.refreshToken == "yAjhKk123NLIjdrBdGZPf8pLIDvK")
    }

    @Test func authenticateWithRefreshTokenThrowsWithoutClientID() async {
        let (client, recorder) = makeHelperTestClient(clientID: nil, apiKey: "", stubs: [])
        let publicClient = PublicClient(client: client)
        await #expect(throws: HelperError.missingClientID) {
            _ = try await publicClient.authenticateWithRefreshToken(refreshToken: "rt_123")
        }
        #expect(recorder.allRequests.isEmpty)
    }

    @Test func authenticateWithRefreshTokenPropagatesInvalidGrant() async {
        let (client, _) = makeHelperTestClient(
            apiKey: "", statusCode: 400,
            responding: #"{"error":"invalid_grant","error_description":"Refresh token revoked"}"#)
        let publicClient = PublicClient(client: client)
        await #expect {
            _ = try await publicClient.authenticateWithRefreshToken(refreshToken: "rt_revoked")
        } throws: { error in
            (error as? WorkOSError)?.helperErrorCode == "invalid_grant"
        }
    }

    /// The documented sign-out signal on the public API: the transport maps the
    /// OAuth `error` field to `APIError.code`, so an app needs no raw body.
    @Test func refreshExchangeSurfacesInvalidGrantAsBadRequestWithCode() async throws {
        let errorBody =
            #"{"error":"invalid_grant","error_description":"Refresh token already exchanged."}"#
        let (publicClient, recorder) = Self.makePublicClient(stubs: [
            MockURLProtocol.Stub(statusCode: 400, data: Data(errorBody.utf8), headers: [:])
        ])
        do {
            _ = try await publicClient.authenticateWithRefreshToken(refreshToken: "refresh_123")
            Issue.record("expected a badRequest error to be thrown")
        } catch let error as WorkOSError {
            guard case .badRequest(let apiError) = error else {
                Issue.record("expected WorkOSError.badRequest, got \(error)")
                return
            }
            #expect(apiError.code == "invalid_grant")
            #expect(apiError.message == "Refresh token already exchanged.")
        }
        #expect(recorder.allRequests.count == 1)
    }

    /// A lost response is retried with the same token. The API keeps the
    /// previous refresh token usable until the new one is used, so the retry
    /// gets the current pair back.
    @Test func refreshExchangeRetriesTheSameTokenAfterALostResponse() async throws {
        let (publicClient, recorder) = Self.makePublicClient(stubs: [
            .failing(.networkConnectionLost),
            MockURLProtocol.Stub(
                statusCode: 200, data: Data(authenticateResponseJSON.utf8), headers: [:]),
        ])
        _ = try await publicClient.authenticateWithRefreshToken(refreshToken: "refresh_123")

        #expect(recorder.allRequests.count == 2)
        let bodies = MockURLProtocol.bodies(forHost: recorder.host)
        #expect(bodies.count == 2)
        for body in bodies {
            let json = try JSONSerialization.jsonObject(with: body) as? [String: Any]
            #expect(json?["refresh_token"] as? String == "refresh_123")
        }
    }

    @Test func ssoProfileAndTokenWithPKCEOmitsClientSecret() async throws {
        let (publicClient, recorder) = Self.makePublicClient(stubs: [
            MockURLProtocol.Stub(
                statusCode: 200, data: Data(SSOHelpersTests.ssoTokenResponseJSON.utf8),
                headers: [:])
        ])
        _ = try await publicClient.getSSOProfileAndTokenWithPKCE(
            code: "code_123", codeVerifier: "verifier_456")

        let request = try #require(recorder.lastRequest)
        #expect(request.url?.path == "/sso/token")
        let body = try #require(recorder.lastBody)
        let json = try JSONSerialization.jsonObject(with: body) as? [String: Any]
        #expect(json?["client_secret"] == nil)
    }

    @Test func createDeviceUsesConfiguredClientID() async throws {
        let (publicClient, recorder) = Self.makePublicClient(stubs: [
            MockURLProtocol.Stub(
                statusCode: 200,
                data: Data(
                    #"{"device_code":"device_abc","user_code":"BCDF-GHJK","verification_uri":"https://authkit_domain/device","verification_uri_complete":"https://authkit_domain/device?user_code=BCDF-GHJK","expires_in":300,"interval":5}"#
                        .utf8),
                headers: [:])
        ])
        let response = try await publicClient.createDevice()

        let request = try #require(recorder.lastRequest)
        #expect(request.url?.path == "/user_management/authorize/device")
        let body = try #require(recorder.lastBody)
        let json = try JSONSerialization.jsonObject(with: body) as? [String: Any]
        #expect(json?["client_id"] as? String == "client_public_123")
        #expect(response.deviceCode == "device_abc")
    }

    @Test func jwksURLUsesConfiguredClientID() throws {
        let publicClient = PublicClient(clientID: "client_public_123")
        let url = try publicClient.jwksURL()
        #expect(url.absoluteString == "https://api.workos.com/sso/jwks/client_public_123")
    }
}
