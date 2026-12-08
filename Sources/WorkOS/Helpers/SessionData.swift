// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

/// The session a `SessionManager` stores between launches.
public struct SessionData: Codable, Sendable, Equatable {
    public let accessToken: String
    public let refreshToken: String
    public let user: User?
    public let impersonator: AuthenticateResponseImpersonator?

    public init(
        accessToken: String,
        refreshToken: String,
        user: User? = nil,
        impersonator: AuthenticateResponseImpersonator? = nil
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.user = user
        self.impersonator = impersonator
    }

    private enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case user
        case impersonator
    }
}

/// The claims read from an access-token JWT payload.
public struct JWTClaims: Codable, Sendable, Equatable {
    public let sessionId: String?
    public let organizationId: String?
    public let role: String?
    public let permissions: [String]?
    public let entitlements: [String]?
    /// The `exp` claim, in seconds since the Unix epoch.
    public let exp: Int?

    private enum CodingKeys: String, CodingKey {
        case sessionId = "sid"
        case organizationId = "org_id"
        case role
        case permissions
        case entitlements
        case exp
    }

    /// Decode the payload (claims) of a JWT without verifying its signature.
    /// `SessionManager` reads `exp` to decide when to refresh and `org_id`
    /// to decide which organization to refresh for. These claims MUST NOT be
    /// trusted for authentication or authorization: an app binary holds no
    /// key to verify them with. Returns `nil` for a value that is not a JWT.
    static func parseUnverified(_ token: String) -> JWTClaims? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
            let payload = HelperSupport.base64URLDecode(String(parts[1]))
        else {
            return nil
        }
        return try? JSONDecoder().decode(JWTClaims.self, from: payload)
    }
}
