// @oagen-ignore-file

import Foundation

/// Client configuration: client ID, endpoint, and request-policy defaults.
///
/// This is a public client. It holds no API key and sends no `Authorization`
/// header. Never put an API key in an app binary.
public struct Configuration: Sendable {
    /// The client ID. The URL builders and the authentication helpers read it
    /// when the caller passes none.
    public var clientID: String?
    /// The base URL all request paths are resolved against.
    public var baseURL: URL
    /// The default per-request timeout, in seconds.
    public var timeout: TimeInterval
    /// The maximum number of retries for retryable failures.
    public var maxRetries: Int
    /// HTTP status codes that trigger a retry.
    public var retryableStatusCodes: Set<Int>

    public static let defaultBaseURL = URL(string: "https://api.workos.com")!

    public init(
        clientID: String? = nil,
        baseURL: URL? = nil,
        timeout: TimeInterval = 60.0,
        maxRetries: Int = 3,
        retryableStatusCodes: Set<Int> = [429, 500, 502, 503, 504]
    ) {
        self.clientID = clientID
        self.baseURL = baseURL ?? Configuration.defaultBaseURL
        self.timeout = timeout
        self.maxRetries = maxRetries
        self.retryableStatusCodes = retryableStatusCodes
    }
}
