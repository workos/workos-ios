// @oagen-ignore-file

import Foundation
import Testing

@testable import WorkOS

#if canImport(Network)
    import Network

    /// Classification against real sockets on loopback, where URLSession records
    /// the network phases that decide the outcome. `MockURLProtocol` records no
    /// such phase, so these cases cannot run there.
    @Suite struct TransportSocketTests {
        /// Resumes a continuation once, whatever the listener reports later.
        private final class Once: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false

            func run(_ body: () -> Void) {
                lock.lock()
                defer { lock.unlock() }
                if done { return }
                done = true
                body()
            }
        }

        /// Start a listener that reads the request and then closes the
        /// connection with no response: the fast form of a lost response.
        private static func startDropAfterRequestServer() async throws -> (NWListener, UInt16) {
            let listener = try NWListener(using: .tcp, on: .any)
            listener.newConnectionHandler = { connection in
                connection.start(queue: .global())
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) {
                    _, _, _, _ in
                    connection.cancel()
                }
            }
            let once = Once()
            let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
                listener.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        once.run { continuation.resume(returning: listener.port?.rawValue ?? 0) }
                    case .failed(let error):
                        once.run { continuation.resume(throwing: error) }
                    default:
                        break
                    }
                }
                listener.start(queue: .global())
            }
            return (listener, port)
        }

        private static func request(port: UInt16) -> URLRequest {
            var request = URLRequest(url: URL(string: "http://127.0.0.1:\(port)/things")!)
            request.httpMethod = "POST"
            request.timeoutInterval = 5
            return request
        }

        private static func outcome(port: UInt16) async throws -> NetworkFailure.Outcome? {
            let configuration = Configuration(
                apiKey: "", baseURL: URL(string: "http://127.0.0.1:\(port)")!, timeout: 5,
                maxRetries: 0)
            let transport = Transport(
                configuration: configuration, session: URLSession(configuration: .ephemeral))
            do {
                try await transport.requestVoid(
                    method: "POST", path: "things", query: [], body: nil, options: nil)
                return nil
            } catch WorkOSError.network(let failure) {
                return failure.outcome
            }
        }

        /// The server read the request before it closed the connection, so
        /// the metrics show the request went out.
        @Test func lostResponseIsObservedAsSent() async throws {
            let (listener, port) = try await Self.startDropAfterRequestServer()
            defer { listener.cancel() }
            let marker = SendMarker()
            let session = URLSession(configuration: .ephemeral)
            do {
                _ = try await session.data(for: Self.request(port: port), delegate: marker)
                Issue.record("expected the request to fail")
            } catch {
                // URLSession reports the dropped connection as a URLError.
            }
            #expect(marker.observation == .sent)
        }

        /// Nothing listens on port 1, so the connect is refused before any
        /// request byte goes out. URLSession records no timing for a refused
        /// connect, so the metrics stay unobserved and the error code decides.
        /// The end-to-end case below pins the resulting outcome.
        @Test func refusedConnectIsNotObservedAsSent() async throws {
            let marker = SendMarker()
            let session = URLSession(configuration: .ephemeral)
            do {
                _ = try await session.data(for: Self.request(port: 1), delegate: marker)
                Issue.record("expected the request to fail")
            } catch {
                // Connection refused.
            }
            #expect(marker.observation != .sent)
        }

        /// End to end through the transport: a lost response is an unknown
        /// outcome, and a refused connect is not sent.
        @Test func transportClassifiesRealSocketFailures() async throws {
            let (listener, port) = try await Self.startDropAfterRequestServer()
            defer { listener.cancel() }

            let dropped = try await Self.outcome(port: port)
            #expect(dropped == .unknown)
            let refused = try await Self.outcome(port: 1)
            #expect(refused == .notSent)
        }
    }
#endif
