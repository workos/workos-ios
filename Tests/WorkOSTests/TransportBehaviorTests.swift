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

    /// A public client holds no API key, so its requests carry no
    /// `Authorization` header at all, not an empty bearer token.
    @Test func aPublicClientSendsNoAuthorizationHeader() async throws {
        let (client, recorder) = makeHelperTestClient(
            apiKey: "",
            stubs: [
                MockURLProtocol.Stub(statusCode: 200, data: Data("{}".utf8), headers: [:])
            ])
        _ = try await client.transport.request(
            method: "GET", path: "things", query: [], body: nil, options: nil, as: EmptyBody.self)

        let request = try #require(recorder.lastRequest)
        #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
    }

    /// `sso.getProfile` needs the user's SSO access token as a bearer token.
    /// It travels in `RequestOptions.additionalHeaders`.
    @Test func requestOptionsCarryAnAuthorizationHeader() async throws {
        let (client, recorder) = makeHelperTestClient(
            apiKey: "",
            stubs: [
                MockURLProtocol.Stub(statusCode: 200, data: Data("{}".utf8), headers: [:])
            ])
        let options = RequestOptions(additionalHeaders: ["Authorization": "Bearer user_token"])
        _ = try await client.transport.request(
            method: "GET", path: "sso/profile", query: [], body: nil, options: options,
            as: EmptyBody.self)

        let request = try #require(recorder.lastRequest)
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer user_token")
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

    // MARK: - Transport failure classification

    /// Under `MockURLProtocol` no network phase runs, so the error code
    /// decides. A refused connect can only happen before the request goes out.
    @Test func refusedConnectIsNotSent() async throws {
        let (client, recorder) = makeTestClient(
            stubs: [.failing(.cannotConnectToHost)], maxRetries: 0)
        do {
            _ = try await client.transport.request(
                method: "GET", path: "things", query: [], body: nil, options: nil,
                as: EmptyBody.self)
            Issue.record("expected a network failure to be thrown")
        } catch let error as WorkOSError {
            guard case .network(let failure) = error else {
                Issue.record("expected WorkOSError.network, got \(error)")
                return
            }
            #expect(failure.outcome == .notSent)
            #expect(failure.error.code == .cannotConnectToHost)
        }
        #expect(recorder.allRequests.count == 1)
    }

    /// A timeout carries the same code before and after the request goes out.
    /// With no network phase recorded, the transport treats it as unknown.
    @Test func timeoutWithoutMetricsIsOutcomeUnknown() async throws {
        let (client, _) = makeTestClient(stubs: [.failing(.timedOut)], maxRetries: 0)
        do {
            _ = try await client.transport.request(
                method: "POST", path: "things", query: [], body: nil, options: nil,
                as: EmptyBody.self)
            Issue.record("expected a network failure to be thrown")
        } catch let error as WorkOSError {
            guard case .network(let failure) = error else {
                Issue.record("expected WorkOSError.network, got \(error)")
                return
            }
            #expect(failure.outcome == .unknown)
            #expect(failure.error.code == .timedOut)
        }
    }

    /// Both outcomes keep the retry policy: the failed attempt is retried and
    /// the next response wins.
    @Test func networkFailureIsRetriedThenSucceeds() async throws {
        let (client, recorder) = makeTestClient(
            stubs: [
                .failing(.timedOut),
                .init(statusCode: 200, data: Data("{}".utf8), headers: [:]),
            ],
            maxRetries: 1)
        _ = try await client.transport.request(
            method: "POST", path: "things", query: [], body: nil, options: nil, as: EmptyBody.self)

        #expect(recorder.allRequests.count == 2)
    }

    /// A lost response on the first attempt, then a refused connect on the
    /// retry. The first attempt may have been processed, so the call must keep
    /// reporting an unknown outcome. `.notSent` here would tell the caller a
    /// retry is safe when it may run the operation twice.
    @Test func unknownOutcomeStaysUnknownWhenALaterRetryIsNotSent() async throws {
        let (client, recorder) = makeTestClient(
            stubs: [.failing(.networkConnectionLost), .failing(.cannotConnectToHost)],
            maxRetries: 1)
        do {
            _ = try await client.transport.request(
                method: "POST", path: "things", query: [], body: nil, options: nil,
                as: EmptyBody.self)
            Issue.record("expected a network failure to be thrown")
        } catch let error as WorkOSError {
            guard case .network(let failure) = error else {
                Issue.record("expected WorkOSError.network, got \(error)")
                return
            }
            #expect(failure.outcome == .unknown)
            #expect(failure.error.code == .cannotConnectToHost)
        }
        #expect(recorder.allRequests.count == 2)
    }

    /// The metrics decide when URLSession recorded a network phase. The code
    /// decides only when it did not.
    @Test func outcomeClassificationPrefersMetricsOverErrorCode() {
        #expect(Transport.outcome(of: URLError(.timedOut), observation: .sent) == .unknown)
        #expect(Transport.outcome(of: URLError(.timedOut), observation: .notSent) == .notSent)
        #expect(Transport.outcome(of: URLError(.timedOut), observation: .unobserved) == .unknown)
        #expect(
            Transport.outcome(of: URLError(.cannotConnectToHost), observation: .sent) == .unknown)
        #expect(
            Transport.outcome(of: URLError(.cannotConnectToHost), observation: .unobserved)
                == .notSent)
        #expect(
            Transport.outcome(of: URLError(.networkConnectionLost), observation: .unobserved)
                == .unknown)
    }
}
