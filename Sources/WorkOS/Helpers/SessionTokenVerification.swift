// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import CryptoKit
import Foundation
import Security

/// Internal RS256 and ES256 verification. Only keys from the configured WorkOS
/// client's JWKS are trusted; token-provided key URLs and certificates are never used.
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

    /// A JWKS entry. It holds only the members that the verifier uses. The
    /// decoder does not read the other members of the entry, so their values
    /// have no effect.
    private struct JWK: Decodable {
        /// The names of the members that the verifier uses.
        enum Name: String, CodingKey, CaseIterable {
            case kid, kty, crv, alg, use, n, e, x, y
        }

        /// The value of a member that the entry has.
        enum Value: Equatable {
            case string(String)
            /// A value that is not a JSON string. `null` is such a value.
            case other
        }

        private let members: [Name: Value]

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: Name.self)
            var members: [Name: Value] = [:]
            for name in Name.allCases where container.contains(name) {
                let string = try? container.decode(String.self, forKey: name)
                members[name] = string.map(Value.string) ?? .other
            }
            self.members = members
        }

        /// The value of the member `name`. Nil when the entry does not have the member.
        subscript(name: Name) -> Value? { members[name] }
    }

    /// The signature algorithms that the verifier accepts. The list is fixed: it
    /// never comes from the token, the JWKS, or the caller. Each algorithm
    /// verifies only with a key of its own type.
    private enum Algorithm: String {
        case rs256 = "RS256"
        case es256 = "ES256"

        /// True when `jwk` has the key type, and the curve, that this algorithm needs.
        func accepts(_ jwk: JWK) -> Bool {
            switch self {
            case .rs256: return jwk[.kty] == .string("RSA")
            case .es256: return jwk[.kty] == .string("EC") && jwk[.crv] == .string("P-256")
            }
        }
    }

    /// The JWKS document. The verifier reads it from the JSON of the response
    /// and not through a generated model. No key member is mandatory here. The
    /// decoder drops an entry that is not a JSON object. Thus a key that the
    /// verifier cannot use does not make the key set fail.
    private struct KeySet: Decodable {
        let keys: [JWK]

        private enum CodingKeys: String, CodingKey {
            case keys
        }

        private struct Entry: Decodable {
            let key: JWK?

            init(from decoder: Decoder) throws {
                key = try? JWK(from: decoder)
            }
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            keys = try container.decode([Entry].self, forKey: .keys).compactMap(\.key)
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
        // An algorithm that is not in the allow-list (`none` and HMAC included)
        // fails here, before the JWKS request.
        guard let algorithm = Algorithm(rawValue: header.alg), !header.kid.isEmpty else {
            throw SessionError.invalidJWT
        }

        // Select the key by `kid` among the keys of the type that the algorithm
        // needs. The verifier ignores keys of all other types, because keys of
        // different types can share a `kid` (RFC 7517 section 4.5). Two candidate
        // keys with the same `kid` make the token invalid.
        let matches = try await fetchKeys(client: client).filter {
            $0[.kid] == .string(header.kid) && algorithm.accepts($0)
        }
        // `alg` and `use` are optional in a JWK. When the key has them, they must
        // agree with the token algorithm and with signature use.
        guard matches.count == 1, let jwk = matches.first,
            jwk[.alg].map({ $0 == .string(algorithm.rawValue) }) ?? true,
            jwk[.use].map({ $0 == .string("sig") }) ?? true
        else { throw SessionError.invalidJWT }

        let signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        let isValid: Bool
        switch algorithm {
        case .rs256: isValid = verifyRS256(signature, for: signingInput, with: jwk)
        case .es256: isValid = verifyES256(signature, for: signingInput, with: jwk)
        }
        guard isValid else { throw SessionError.invalidJWT }

        // Parse claims only after the signature has been checked. Expiration is
        // mandatory; expired signed tokens are handled by the session caller.
        let verified = try JSONDecoder().decode(VerifiedClaims.self, from: payload)
        guard !verified.sub.isEmpty, verified.isUserAccessToken,
            verified.nbf.map({ Double($0) <= Date().timeIntervalSince1970 }) ?? true
        else { throw SessionError.invalidJWT }
        return (try JSONDecoder().decode(JWTClaims.self, from: payload), verified)
    }

    /// Fetch the JWKS of the configured client. Each call sends a request; there is no cache.
    private static func fetchKeys(client: WorkOSClient) async throws -> [JWK] {
        guard let clientID = client.configuration.clientID else {
            throw HelperError.missingClientID
        }
        return try await client.transport.request(
            method: "GET", path: "sso/jwks/\(PathEncoding.segment(clientID))", query: [],
            body: nil, options: nil, as: KeySet.self
        ).keys
    }

    /// The decoded bytes of a base64url string member of a JWK. Nil when the
    /// member is absent, is not a string, or is not base64url.
    private static func bytes(_ member: JWK.Name, of jwk: JWK) -> Data? {
        guard case .string(let value)? = jwk[member] else { return nil }
        return HelperSupport.base64URLDecode(value)
    }

    private static func verifyRS256(_ signature: Data, for signingInput: Data, with jwk: JWK)
        -> Bool
    {
        guard let modulus = bytes(.n, of: jwk), !modulus.isEmpty,
            let exponent = bytes(.e, of: jwk), !exponent.isEmpty
        else { return false }
        // Security expects a PKCS#1 DER RSAPublicKey (SEQUENCE of two INTEGERs).
        let keyData = der(tag: 0x30, content: integer(modulus) + integer(exponent))
        guard
            let key = SecKeyCreateWithData(
                keyData as CFData,
                [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic]
                    as CFDictionary, nil),
            SecKeyIsAlgorithmSupported(key, .verify, .rsaSignatureMessagePKCS1v15SHA256)
        else { return false }
        return SecKeyVerifySignature(
            key, .rsaSignatureMessagePKCS1v15SHA256, signingInput as CFData, signature as CFData,
            nil)
    }

    private static func verifyES256(_ signature: Data, for signingInput: Data, with jwk: JWK)
        -> Bool
    {
        // RFC 7518 section 3.4: the JWS signature is R || S, 32 bytes each. A DER
        // signature, or any other length, is not an ES256 signature. CryptoKit
        // rejects a point that is not on the curve.
        guard signature.count == 64,
            let x = bytes(.x, of: jwk), x.count == 32,
            let y = bytes(.y, of: jwk), y.count == 32,
            let key = try? P256.Signing.PublicKey(rawRepresentation: x + y),
            let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: signature)
        else { return false }
        // This overload hashes the input with SHA-256 before it verifies.
        return key.isValidSignature(ecdsa, for: signingInput)
    }

    private static func integer(_ bytes: Data) -> Data {
        var value = Data(bytes.drop(while: { $0 == 0 }))
        if value.isEmpty { value.append(0) }
        if value[0] & 0x80 != 0 { value.insert(0, at: 0) }
        return der(tag: 0x02, content: value)
    }

    private static func der(tag: UInt8, content: Data) -> Data {
        var result = Data([tag])
        if content.count < 128 {
            result.append(UInt8(content.count))
        } else {
            var length = content.count
            var bytes: [UInt8] = []
            while length > 0 {
                bytes.insert(UInt8(length & 0xff), at: 0)
                length >>= 8
            }
            result.append(0x80 | UInt8(bytes.count))
            result.append(contentsOf: bytes)
        }
        result.append(content)
        return result
    }
}
