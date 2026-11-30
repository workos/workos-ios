// @oagen-ignore-file

import Foundation
import Testing

@testable import WorkOS

private struct EmptyBody: Codable {}

/// Behavioral tests for the shared transport: authentication, per-request
/// options, typed error mapping, retries, and idempotency.
@Suite struct TransportBehaviorTests {
    @Test func sendsAuthorizationAndUserAgentHeaders() async throws {
        let (client, recorder) = makeTestClient()
        _ = try await client.transport.request(
            method: "GET", path: "things", query: [], body: nil, options: nil, as: EmptyBody.self)

        let request = try #require(recorder.lastRequest)
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer sk_test_123")
        #expect(
            request.value(forHTTPHeaderField: "User-Agent")
                == "WorkOS iOS/\(WorkOSVersion.current)")
    }

    @Test func requestOptionsOverrideHeadersAndTimeout() async throws {
        let (client, recorder) = makeTestClient()
        let options = RequestOptions(additionalHeaders: ["X-Test-Header": "test-value"], timeout: 5)
        _ = try await client.transport.request(
            method: "GET", path: "things", query: [], body: nil, options: options,
            as: EmptyBody.self)

        let request = try #require(recorder.lastRequest)
        #expect(request.value(forHTTPHeaderField: "X-Test-Header") == "test-value")
        #expect(request.timeoutInterval == 5)
    }

    @Test func mapsErrorStatusToTypedError() async throws {
        let errorBody = #"{"message":"Not found","code":"entity_not_found","request_id":"req_123"}"#
        let (client, _) = makeTestClient(statusCode: 404, responding: errorBody)
        do {
            _ = try await client.transport.request(
                method: "GET", path: "things/thing_123", query: [], body: nil, options: nil,
                as: EmptyBody.self)
            Issue.record("expected a typed error to be thrown")
        } catch let error as WorkOSError {
            guard case .notFound(let apiError) = error else {
                Issue.record("expected WorkOSError.notFound, got \(error)")
                return
            }
            #expect(apiError.statusCode == 404)
            #expect(apiError.message == "Not found")
            #expect(apiError.code == "entity_not_found")
            #expect(apiError.requestID == "req_123")
        }
    }

    @Test func retriesRetryableStatusThenSucceeds() async throws {
        let (client, recorder) = makeTestClient(stubs: [
            .init(statusCode: 429, data: Data("{}".utf8), headers: ["Retry-After": "0"]),
            .init(statusCode: 200, data: Data("{}".utf8), headers: [:]),
        ])
        _ = try await client.transport.request(
            method: "GET", path: "things", query: [], body: nil, options: nil, as: EmptyBody.self)

        #expect(recorder.allRequests.count == 2)
    }

    /// RFC 9110 allows `Retry-After` to be an HTTP-date in any of three formats.
    @Test(arguments: [
        "EEE, dd MMM yyyy HH:mm:ss 'GMT'",
        "EEEE, dd-MMM-yy HH:mm:ss 'GMT'",
        "EEE MMM d HH:mm:ss yyyy",
    ])
    func waitsUntilRetryAfterHTTPDate(format: String) async throws {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = format
        // HTTP-dates have whole-second precision, so this is 2 to 3 seconds away.
        let retryAt = formatter.string(from: Date().addingTimeInterval(3))
        let retryDate = try #require(formatter.date(from: retryAt))
        let (client, recorder) = makeTestClient(stubs: [
            .init(statusCode: 503, data: Data("{}".utf8), headers: ["Retry-After": retryAt]),
            .init(statusCode: 200, data: Data("{}".utf8), headers: [:]),
        ])
        _ = try await client.transport.request(
            method: "GET", path: "things", query: [], body: nil, options: nil, as: EmptyBody.self)

        #expect(recorder.allRequests.count == 2)
        // Compare with the date in the header, not with elapsed time. Then slow
        // setup cannot make a correct retry fail. The tolerance is for the
        // difference between the wall clock and the sleep clock.
        #expect(Date().timeIntervalSince(retryDate) >= -0.1)
    }

    @Test(arguments: ["120", "1e12", "Fri, 31 Dec 9999 23:59:59 GMT"])
    func capsRetryAfter(value: String) {
        let (client, _) = makeTestClient()
        let delay = client.transport.backoffNanoseconds(attempt: 1, retryAfter: value)

        #expect(delay == 60_000_000_000)
    }

    @Test(arguments: ["inf", "nan", "1e309"])
    func ignoresNonFiniteRetryAfter(value: String) {
        let (client, _) = makeTestClient()
        let delay = client.transport.backoffNanoseconds(attempt: 1, retryAfter: value)

        // First-attempt backoff: 1 s with jitter.
        #expect((500_000_000...1_500_000_000).contains(delay))
    }

    /// asctime pads a one-digit day with a space.
    @Test func parsesSpacePaddedAsctimeDate() {
        let (client, _) = makeTestClient()
        let delay = client.transport.backoffNanoseconds(
            attempt: 1, retryAfter: "Sun Nov  6 08:49:37 1994")

        #expect(delay == 0)
    }

    @Test func postRequestsCarryAnIdempotencyKey() async throws {
        let (client, recorder) = makeTestClient()
        _ = try await client.transport.request(
            method: "POST", path: "things", query: [], body: nil, options: nil, as: EmptyBody.self)

        let request = try #require(recorder.lastRequest)
        #expect(request.value(forHTTPHeaderField: "Idempotency-Key")?.isEmpty == false)
    }

    @Test func explicitIdempotencyKeyIsHonored() async throws {
        let (client, recorder) = makeTestClient()
        let options = RequestOptions(idempotencyKey: "key_123")
        _ = try await client.transport.request(
            method: "POST", path: "things", query: [], body: nil, options: options,
            as: EmptyBody.self)

        let request = try #require(recorder.lastRequest)
        #expect(request.value(forHTTPHeaderField: "Idempotency-Key") == "key_123")
    }
}
