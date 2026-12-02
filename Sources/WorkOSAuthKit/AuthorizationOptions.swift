// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation

/// The optional parameters of an AuthKit authorization URL. Each one mirrors
/// a parameter of `PublicClient.getAuthorizationUrlWithPKCE`.
public struct AuthorizationOptions: Sendable, Equatable {
    public var provider: String?
    public var connectionId: String?
    public var organizationId: String?
    public var domainHint: String?
    public var loginHint: String?
    public var screenHint: String?

    public init(
        provider: String? = nil,
        connectionId: String? = nil,
        organizationId: String? = nil,
        domainHint: String? = nil,
        loginHint: String? = nil,
        screenHint: String? = nil
    ) {
        self.provider = provider
        self.connectionId = connectionId
        self.organizationId = organizationId
        self.domainHint = domainHint
        self.loginHint = loginHint
        self.screenHint = screenHint
    }
}
