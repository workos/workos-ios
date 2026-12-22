// @oagen-ignore-file

import Foundation

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// Records whether an attempt's request bytes reached the wire.
///
/// URLSession delivers task metrics before it completes the task, so the
/// observation is in place by the time `data(for:delegate:)` throws.
/// `requestStartDate` is set once the request started to go out. A failure
/// before it (DNS, connect, TLS) means the server never saw the request, and a
/// failure after it means the server may have processed it. `URLError` alone
/// cannot answer that: a timeout carries the same code before and after the
/// request went out.
final class SendMarker: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    /// What the task metrics showed, if URLSession delivered any.
    enum Observation: Sendable {
        /// The request started to go out.
        case sent
        /// A network phase was recorded (DNS, connect, or a reused connection)
        /// but the request never went out. A refused connect records no
        /// phase, so it lands in `unobserved` and the error code decides.
        case notSent
        /// No network phase was recorded, for example under a custom
        /// `URLProtocol`. The error code decides.
        case unobserved
    }

    private let lock = NSLock()
    private var current: Observation = .unobserved

    var observation: Observation {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        didFinishCollecting metrics: URLSessionTaskMetrics
    ) {
        let transactions = metrics.transactionMetrics
        let observed: Observation
        if transactions.contains(where: { $0.requestStartDate != nil }) {
            observed = .sent
        } else if transactions.contains(where: {
            $0.isReusedConnection || $0.domainLookupStartDate != nil
                || $0.connectStartDate != nil
        }) {
            observed = .notSent
        } else {
            observed = .unobserved
        }
        lock.lock()
        current = observed
        lock.unlock()
    }
}

/// The HTTP transport: request assembly, retries with backoff, and error mapping.
public struct Transport: Sendable {
    public let configuration: Configuration
    let session: URLSession

    public init(configuration: Configuration, session: URLSession = .shared) {
        self.configuration = configuration
        self.session = session
    }

    func request<T: Decodable>(
        method: String,
        path: String,
        query: [URLQueryItem],
        body: (any Encodable & Sendable)?,
        options: RequestOptions?,
        as type: T.Type
    ) async throws -> T {
        let data = try await perform(
            method: method, path: path, query: query, body: body, options: options)
        do {
            return try Coding.makeDecoder().decode(T.self, from: data)
        } catch {
            throw WorkOSError.decoding(error)
        }
    }

    func requestVoid(
        method: String,
        path: String,
        query: [URLQueryItem],
        body: (any Encodable & Sendable)?,
        options: RequestOptions?
    ) async throws {
        _ = try await perform(
            method: method, path: path, query: query, body: body, options: options)
    }

    /// Assemble the absolute URL for a path and query against the configured
    /// base URL. Used for every request and exposed to the generated
    /// URL-builder methods (browser-redirect endpoints that never issue a
    /// request themselves).
    func buildURL(path: String, query: [URLQueryItem]) -> URL {
        var urlString = configuration.baseURL.absoluteString
        if urlString.hasSuffix("/") { urlString.removeLast() }
        urlString += "/" + path
        var components = URLComponents(string: urlString) ?? URLComponents()
        if !query.isEmpty {
            components.queryItems = (components.queryItems ?? []) + query
            components.percentEncodedQuery = components.percentEncodedQuery?
                .replacingOccurrences(of: "+", with: "%2B")
        }
        return components.url ?? configuration.baseURL
    }

    private func perform(
        method: String,
        path: String,
        query: [URLQueryItem],
        body: (any Encodable & Sendable)?,
        options: RequestOptions?
    ) async throws -> Data {
        let url = buildURL(path: path, query: query)

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue(
            "WorkOS iOS/\(WorkOSVersion.current)", forHTTPHeaderField: "User-Agent")
        // A public client holds no API key and sends no `Authorization`
        // header. A request that needs one, such as `sso.getProfile` with the
        // user's SSO access token, carries it in `RequestOptions`.
        request.timeoutInterval = options?.timeout ?? configuration.timeout

        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try Coding.makeEncoder().encode(AnyEncodable(body))
        }

        if method == "POST" {
            request.setValue(
                options?.idempotencyKey ?? UUID().uuidString, forHTTPHeaderField: "Idempotency-Key")
        }

        if let options {
            for (name, value) in options.additionalHeaders {
                request.setValue(value, forHTTPHeaderField: name)
            }
        }

        var attempt = 0
        // Once any attempt may have reached the server, the whole call's
        // outcome is unknown. A later attempt that fails before it sends does
        // not mean the server never saw the request, so the earlier
        // uncertainty must survive to the failure the caller sees.
        var anyUnknown = false
        while true {
            let marker = SendMarker()
            do {
                let (data, response) = try await session.data(for: request, delegate: marker)
                guard let http = response as? HTTPURLResponse else {
                    throw WorkOSError.invalidResponse
                }
                if (200..<300).contains(http.statusCode) {
                    return data
                }
                if configuration.retryableStatusCodes.contains(http.statusCode),
                    attempt < configuration.maxRetries
                {
                    attempt += 1
                    let delay = backoffNanoseconds(
                        attempt: attempt, retryAfter: http.value(forHTTPHeaderField: "Retry-After"))
                    try await Task.sleep(nanoseconds: delay)
                    continue
                }
                throw makeError(
                    statusCode: http.statusCode,
                    data: data,
                    requestID: http.value(forHTTPHeaderField: "X-Request-ID")
                )
            } catch let error as URLError {
                let outcome = Transport.outcome(of: error, observation: marker.observation)
                if outcome == .unknown { anyUnknown = true }
                if attempt < configuration.maxRetries {
                    attempt += 1
                    let delay = backoffNanoseconds(attempt: attempt, retryAfter: nil)
                    try await Task.sleep(nanoseconds: delay)
                    continue
                }
                throw WorkOSError.network(
                    NetworkFailure(outcome: anyUnknown ? .unknown : outcome, error: error))
            }
        }
    }

    /// Whether the server could have processed a failed attempt.
    ///
    /// The task metrics decide when URLSession recorded a network phase. With
    /// no metrics (a custom `URLProtocol`, for example) the error code decides:
    /// a code that can only happen before the request goes out means not sent,
    /// and every other code means unknown.
    static func outcome(
        of error: URLError, observation: SendMarker.Observation
    ) -> NetworkFailure.Outcome {
        switch observation {
        case .sent: return .unknown
        case .notSent: return .notSent
        case .unobserved: return notSentCodes.contains(error.code) ? .notSent : .unknown
        }
    }

    /// `URLError` codes that can only happen before any request byte goes out.
    private static let notSentCodes: [URLError.Code] = [
        .badURL, .unsupportedURL, .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost,
        .notConnectedToInternet, .secureConnectionFailed, .serverCertificateHasBadDate,
        .serverCertificateUntrusted, .serverCertificateHasUnknownRoot,
        .serverCertificateNotYetValid, .clientCertificateRejected, .clientCertificateRequired,
    ]

    /// Longest wait honored from `Retry-After`, so a bad header cannot hang the caller.
    static let maximumRetryAfter: TimeInterval = 60

    func backoffNanoseconds(attempt: Int, retryAfter: String?) -> UInt64 {
        if let retryAfter {
            let requested: TimeInterval?
            if let seconds = Double(retryAfter) {
                requested = seconds.isFinite ? seconds : nil
            } else {
                requested = httpDate(retryAfter)?.timeIntervalSinceNow
            }
            if let requested {
                return UInt64(min(max(0, requested), Self.maximumRetryAfter) * 1_000_000_000)
            }
        }
        let base = 1.0 * pow(2.0, Double(attempt - 1))
        let capped = min(base, 30.0)
        let jitter = capped * 0.5 * Double.random(in: -1...1)
        let delay = max(0, capped + jitter)
        return UInt64(delay * 1_000_000_000)
    }

    /// Parse an HTTP-date in any of the three formats of RFC 9110 §5.6.7.
    private func httpDate(_ value: String) -> Date? {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        for format in [
            "EEE, dd MMM yyyy HH:mm:ss 'GMT'",
            "EEEE, dd-MMM-yy HH:mm:ss 'GMT'",
            "EEE MMM d HH:mm:ss yyyy",
        ] {
            formatter.dateFormat = format
            if let date = formatter.date(from: value) {
                return date
            }
        }
        return nil
    }

    private func makeError(statusCode: Int, data: Data, requestID: String?) -> WorkOSError {
        let decoder = Coding.makeDecoder()
        let body = try? decoder.decode(APIErrorBody.self, from: data)
        let raw = try? decoder.decode(AnyCodable.self, from: data)
        let message = body?.message ?? body?.errorDescription ?? body?.error ?? "HTTP \(statusCode)"
        let apiError = APIError(
            statusCode: statusCode,
            message: message,
            // OAuth-style bodies carry the code under `error`, for example
            // `invalid_grant` from the token endpoint.
            code: body?.code ?? body?.error,
            requestID: requestID ?? body?.requestID,
            raw: raw
        )
        return WorkOSError.from(statusCode: statusCode, apiError: apiError)
    }
}

private struct APIErrorBody: Decodable {
    let message: String?
    let error: String?
    let errorDescription: String?
    let code: String?
    let requestID: String?

    enum CodingKeys: String, CodingKey {
        case message
        case error
        case code
        case errorDescription = "error_description"
        case requestID = "request_id"
    }
}
