// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import Foundation
internal import JWTKit

/// Internal session token verification. The SDK has no list of signature
/// algorithms. The JWT library imports each JWKS key and does the signature
/// check. The type of the key decides which algorithms the library accepts.
/// Only keys from the configured WorkOS client's JWKS are trusted;
/// token-provided key URLs and certificates are never used.
enum SessionTokenVerification {
    /// True only for the user access token family. Other token types signed
    /// by the same environment key (agent and widget tokens) are rejected.
    struct TokenFamily: Decodable {
        let isUserAccessToken: Bool

        private enum CodingKeys: String, CodingKey {
            case sid
            case authTime = "auth_time"
            case subProfile = "sub_profile"
            case subType = "sub_type"
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            let sid = try? container.decode(String.self, forKey: .sid)
            let authTime = try? container.decode(Double.self, forKey: .authTime)
            let subProfile = try? container.decodeIfPresent(String.self, forKey: .subProfile)
            let profileIsUser = !container.contains(.subProfile) || subProfile == "user"
            isUserAccessToken =
                sid != nil && authTime != nil && profileIsUser && !container.contains(.subType)
        }

        /// Reads the token family from an unverified JWT payload. Returns false
        /// for malformed tokens.
        static func isUserAccessToken(_ token: String) -> Bool {
            let parts = token.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 3,
                let payload = HelperSupport.base64URLDecode(String(parts[1])),
                let family = try? JSONDecoder().decode(TokenFamily.self, from: payload)
            else { return false }
            return family.isUserAccessToken
        }
    }

    struct VerifiedClaims: Decodable {
        let sub: String
        let exp: Int
        let nbf: Int?
        let isUserAccessToken: Bool

        private enum CodingKeys: String, CodingKey {
            case sub, exp, nbf
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            sub = try container.decode(String.self, forKey: .sub)
            exp = try container.decode(Int.self, forKey: .exp)
            nbf = try container.decodeIfPresent(Int.self, forKey: .nbf)
            isUserAccessToken = try TokenFamily(from: decoder).isUserAccessToken
        }
    }

    private struct Header: Decodable {
        let alg: String
        let kid: String

        private enum CodingKeys: String, CodingKey {
            case alg, kid, crit, b64
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            guard !container.contains(.crit), !container.contains(.b64) else {
                throw SessionError.invalidJWT
            }
            alg = try container.decode(String.self, forKey: .alg)
            kid = try container.decode(String.self, forKey: .kid)
        }
    }

    /// A JWKS entry. It holds each member of the entry. The JWT library decides
    /// which members make a key.
    struct Entry: Decodable {
        /// The value of a member that the entry has.
        enum Value: Equatable {
            case string(String)
            /// A value that is not a JSON string. `null` is such a value.
            case other
        }

        /// The name of a member. The decoder accepts each name.
        private struct Name: CodingKey {
            let stringValue: String
            var intValue: Int? { nil }

            init?(stringValue: String) { self.stringValue = stringValue }
            init?(intValue: Int) { nil }
        }

        /// The names of the JWK members that hold private or symmetric key data
        /// (RFC 7518 section 6, and `priv` of an `AKP` key).
        private static let privateNames: Set<String> = [
            "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv",
        ]

        private let members: [String: Value]

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: Name.self)
            var members: [String: Value] = [:]
            for name in container.allKeys {
                let string = try? container.decode(String.self, forKey: name)
                members[name.stringValue] = string.map(Value.string) ?? .other
            }
            self.members = members
        }

        /// The value of the member `name`. Nil when the entry does not have the member.
        subscript(name: String) -> Value? { members[name] }

        /// The members that the JWT library gets: each string member, but not
        /// `alg` and not a private member. Without `alg`, the library must fit
        /// the token algorithm to the type of the key. The verifier compares
        /// `alg` itself. A symmetric key has no public member, thus the
        /// library gets no key from an `oct` entry.
        var publicMembers: [String: String] {
            var result: [String: String] = [:]
            for (name, value) in members where name != "alg" && !Self.privateNames.contains(name) {
                if case .string(let string) = value { result[name] = string }
            }
            return result
        }
    }

    /// The JWKS document. The verifier reads it from the JSON of the response
    /// and not through a generated model. No key member is mandatory here. The
    /// decoder drops an entry that is not a JSON object. Thus a key that the
    /// verifier cannot use does not make the key set fail.
    private struct KeySet: Decodable {
        let keys: [Entry]

        private enum CodingKeys: String, CodingKey {
            case keys
        }

        private struct Item: Decodable {
            let entry: Entry?

            init(from decoder: Decoder) throws {
                entry = try? Entry(from: decoder)
            }
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            keys = try container.decode([Item].self, forKey: .keys).compactMap(\.entry)
        }
    }

    static func verify(_ token: String, client: WorkOSClient) async throws
        -> (JWTClaims, VerifiedClaims)
    {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
            let headerData = HelperSupport.base64URLDecode(String(parts[0])),
            let payload = HelperSupport.base64URLDecode(String(parts[1])),
            let signature = HelperSupport.base64URLDecode(String(parts[2])), !signature.isEmpty
        else { throw SessionError.invalidJWT }
        let header = try JSONDecoder().decode(Header.self, from: headerData)
        // The JWT library knows the names of the algorithms that a JWKS key can
        // have. A token with a different name fails here, before the JWKS
        // request. `none` and the MAC algorithms are such names.
        guard JWTKit.JWK.Algorithm(rawValue: header.alg) != nil, !header.kid.isEmpty else {
            throw SessionError.invalidJWT
        }

        // Select the key by `kid` among the keys that the JWT library accepts
        // for the token algorithm. The verifier ignores all other keys, because
        // keys of different types can share a `kid` (RFC 7517 section 4.5). Two
        // candidate keys with the same `kid` make the token invalid.
        var matches: [(entry: Entry, verifier: any JWTAlgorithm)] = []
        for entry in try await fetchKeys(client: client)
        where entry["kid"] == .string(header.kid) {
            if let verifier = await verifier(for: entry, algorithm: header.alg) {
                matches.append((entry, verifier))
            }
        }
        // `alg` and `use` are optional in a JWK. When the key has them, they must
        // agree with the token algorithm and with signature use.
        guard matches.count == 1, let match = matches.first,
            match.entry["alg"].map({ $0 == .string(header.alg) }) ?? true,
            match.entry["use"].map({ $0 == .string("sig") }) ?? true
        else { throw SessionError.invalidJWT }

        // Each error of the JWT library makes the token invalid.
        let signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        guard (try? match.verifier.verify(signature, signs: signingInput)) == true else {
            throw SessionError.invalidJWT
        }

        // Parse claims only after the signature has been checked. Expiration is
        // mandatory; expired signed tokens are handled by the session caller.
        let verified = try JSONDecoder().decode(VerifiedClaims.self, from: payload)
        guard !verified.sub.isEmpty, verified.isUserAccessToken,
            verified.nbf.map({ Double($0) <= Date().timeIntervalSince1970 }) ?? true
        else { throw SessionError.invalidJWT }
        return (try JSONDecoder().decode(JWTClaims.self, from: payload), verified)
    }

    /// Fetch the JWKS of the configured client. Each call sends a request; there is no cache.
    private static func fetchKeys(client: WorkOSClient) async throws -> [Entry] {
        guard let clientID = client.configuration.clientID else {
            throw HelperError.missingClientID
        }
        return try await client.transport.request(
            method: "GET", path: "sso/jwks/\(PathEncoding.segment(clientID))", query: [],
            body: nil, options: nil, as: KeySet.self
        ).keys
    }

    /// Give one JWKS entry to the JWT library. The result is the verifier that
    /// the library makes for `algorithm` with the key of the entry. The result
    /// is nil when the library cannot import the entry as a public key. It is
    /// also nil when the library does not accept `algorithm` for the type of
    /// the key.
    private static func verifier(for entry: Entry, algorithm: String) async
        -> (any JWTAlgorithm)?
    {
        guard let data = try? JSONEncoder().encode(entry.publicMembers),
            let jwk = try? JSONDecoder().decode(JWTKit.JWK.self, from: data),
            curveFitsCoordinates(of: jwk)
        else { return nil }
        // A new collection for each entry and each token. The library keeps one
        // key for each `kid`, and it keeps the first algorithm that it used with
        // a key. This collection holds only the key of the entry, thus the
        // library cannot select a different key.
        let keys = JWTKeyCollection()
        guard (try? await keys.add(jwk: jwk)) != nil else { return nil }
        return try? await keys.getKey(for: jwk.keyIdentifier, alg: algorithm)
    }

    /// The coordinate size, in bytes, of each curve that the `crv` member of an
    /// elliptic curve key can name (RFC 7518 section 6.2.1).
    private static let coordinateSizes = ["P-256": 32, "P-384": 48, "P-521": 66]

    /// False for an elliptic curve key whose `crv` member does not name the
    /// curve of its coordinates. The JWT library selects the curve from the
    /// token algorithm and does not read `crv`. Each coordinate must have the
    /// full size of the curve that `crv` names.
    private static func curveFitsCoordinates(of jwk: JWTKit.JWK) -> Bool {
        guard jwk.keyType == .ecdsa else { return true }
        guard let size = jwk.curve.flatMap({ coordinateSizes[$0.rawValue] }) else { return false }
        return [jwk.x, jwk.y].allSatisfy {
            $0.flatMap(HelperSupport.base64URLDecode)?.count == size
        }
    }
}
