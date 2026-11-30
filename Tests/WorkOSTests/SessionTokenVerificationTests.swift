// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import CryptoKit
import Foundation
import Security
import Testing

@testable import WorkOS

/// Tests for the signature algorithms and the JWKS key selection of verified sessions.
@Suite struct SessionTokenVerificationTests {
    private static let password = String(repeating: "a", count: 32)

    // Throwaway keys. Each test run generates new keys; WorkOS never uses them.
    private static let rsaKey = Result { try RSAKey() }
    private static let ecKey = P256.Signing.PrivateKey()
    private static let otherECKey = P256.Signing.PrivateKey()
    private static let p384Key = P384.Signing.PrivateKey()
    private static let edKey = Curve25519.Signing.PrivateKey()

    /// The order n of the P-256 group.
    private static let p256Order: [UInt8] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
        0xfc, 0x63, 0x25, 0x51,
    ]

    private struct RSAKey {
        let privateKey: SecKey
        /// The public key as a PKCS#1 DER RSAPublicKey.
        let publicKeyDER: Data
        let modulus: Data
        let exponent: Data

        init() throws {
            let attributes =
                [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary
            privateKey = try #require(SecKeyCreateRandomKey(attributes, nil))
            let publicKey = try #require(SecKeyCopyPublicKey(privateKey))
            publicKeyDER = try #require(SecKeyCopyExternalRepresentation(publicKey, nil)) as Data
            var document = publicKeyDER
            var sequence = try Self.element(&document, tag: 0x30)
            modulus = try Data(Self.element(&sequence, tag: 0x02).drop(while: { $0 == 0 }))
            exponent = try Self.element(&sequence, tag: 0x02)
        }

        /// Remove one DER element with `tag` from the front of `bytes` and return its content.
        private static func element(_ bytes: inout Data, tag: UInt8) throws -> Data {
            guard bytes.popFirst() == tag, let first = bytes.popFirst() else {
                throw CocoaError(.coderReadCorrupt)
            }
            var length = Int(first)
            if length >= 0x80 {
                let count = length & 0x7f
                length = bytes.prefix(count).reduce(0) { $0 << 8 | Int($1) }
                bytes = bytes.dropFirst(count)
            }
            guard bytes.count >= length else { throw CocoaError(.coderReadCorrupt) }
            defer { bytes = bytes.dropFirst(length) }
            return Data(bytes.prefix(length))
        }

        func signature(_ input: Data, _ algorithm: SecKeyAlgorithm) throws -> Data {
            try #require(SecKeyCreateSignature(privateKey, algorithm, input as CFData, nil)) as Data
        }
    }

    private static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func claims(_ overrides: [String: Any?] = [:]) -> [String: Any] {
        var claims: [String: Any] = [
            "sub": "user_123", "sid": "session_123", "org_id": "org_456",
            "auth_time": Int(Date().timeIntervalSince1970),
            "exp": Int(Date().timeIntervalSince1970) + 3600,
        ]
        for (key, value) in overrides {
            claims[key] = value
        }
        return claims
    }

    /// Build a token. `signature` gets the signing input and returns the signature bytes.
    private static func token(
        alg: String, kid: String, header: [String: Any] = [:], claims: [String: Any]? = nil,
        signature: (Data) throws -> Data
    ) throws -> String {
        let header = header.merging(["alg": alg, "kid": kid]) { _, new in new }
        let input =
            try encode(JSONSerialization.data(withJSONObject: header)) + "."
            + encode(JSONSerialization.data(withJSONObject: claims ?? Self.claims()))
        return input + "." + encode(try signature(Data(input.utf8)))
    }

    private static func rs256(_ input: Data) throws -> Data {
        try rsaKey.get().signature(input, .rsaSignatureMessagePKCS1v15SHA256)
    }

    private static func hmac<H: HashFunction>(_: H.Type, secret: Data) -> (Data) -> Data {
        { Data(HMAC<H>.authenticationCode(for: $0, using: SymmetricKey(data: secret))) }
    }

    /// The raw R || S form that JWS requires.
    private static func es256(_ input: Data) throws -> Data {
        try ecKey.signature(for: input).rawRepresentation
    }

    private static func rsToken(kid: String = "rsa-key") throws -> String {
        try token(alg: "RS256", kid: kid, signature: rs256)
    }

    private static func esToken(kid: String = "ec-key") throws -> String {
        try token(alg: "ES256", kid: kid, signature: es256)
    }

    private static func rsaJWK(kid: String = "rsa-key") throws -> [String: Any] {
        let key = try rsaKey.get()
        return [
            "kid": kid, "alg": "RS256", "kty": "RSA", "use": "sig", "n": encode(key.modulus),
            "e": encode(key.exponent), "x5c": ["MIIB"], "x5t#S256": "thumbprint",
        ]
    }

    private static func ecJWK(
        kid: String = "ec-key", key: P256.Signing.PrivateKey = ecKey,
        overrides: [String: Any?] = [:]
    ) -> [String: Any] {
        let point = key.publicKey.rawRepresentation
        var jwk: [String: Any] = [
            "kid": kid, "alg": "ES256", "kty": "EC", "crv": "P-256", "use": "sig",
            "x": encode(point.prefix(32)), "y": encode(point.suffix(32)),
        ]
        for (name, value) in overrides {
            jwk[name] = value
        }
        return jwk
    }

    private static var p384JWK: [String: Any] {
        let point = p384Key.publicKey.rawRepresentation
        return [
            "kid": "p384-key", "alg": "ES384", "kty": "EC", "crv": "P-384", "use": "sig",
            "x": encode(point.prefix(48)), "y": encode(point.suffix(48)),
        ]
    }

    private static var okpJWK: [String: Any] {
        [
            "kid": "okp-key", "alg": "EdDSA", "kty": "OKP", "crv": "Ed25519", "use": "sig",
            "x": encode(edKey.publicKey.rawRepresentation),
        ]
    }

    private static var akpJWK: [String: Any] {
        [
            "kid": "akp-key", "alg": "ML-DSA-44", "kty": "AKP", "use": "sig",
            "pub": encode(Data((0..<1312).map { _ in UInt8.random(in: .min ... .max) })),
        ]
    }

    /// A key of an unknown type whose members have unusual JSON types.
    private static var unknownJWK: [String: Any] {
        let nested: [Any] = [1, "two", NSNull()]
        return [
            "kid": "future-key", "kty": "FUTURE", "alg": 7, "use": ["sig"], "n": true,
            "e": NSNull(), "x": 1.5, "y": ["nested": nested],
        ]
    }

    private static func jwks(_ keys: [Any]) throws -> String {
        String(
            decoding: try JSONSerialization.data(withJSONObject: ["keys": keys]), as: UTF8.self)
    }

    /// Authenticate `token` through the public session API against a JWKS with `keys`.
    private static func authenticate(_ token: String, keys: [Any]) async throws
        -> (AuthenticateSessionResult, RequestRecorder)
    {
        try await authenticate(token, jwks: jwks(keys))
    }

    private static func authenticate(_ token: String, jwks: String) async throws
        -> (AuthenticateSessionResult, RequestRecorder)
    {
        let (client, recorder) = makeHelperTestClient(responding: jwks)
        let sealed = try Session.sealSession(
            accessToken: token, refreshToken: "rt_123", cookiePassword: password)
        let result = await Session.authenticateVerified(
            client: client, sealedSession: sealed, cookiePassword: password)
        return (result, recorder)
    }

    private static func expectInvalid(
        _ result: AuthenticateSessionResult, sourceLocation: SourceLocation = #_sourceLocation
    ) {
        #expect(!result.authenticated, sourceLocation: sourceLocation)
        #expect(!result.needsRefresh, sourceLocation: sourceLocation)
        #expect(result.reason == "invalid_jwt", sourceLocation: sourceLocation)
        #expect(result.sessionId == nil, sourceLocation: sourceLocation)
        #expect(result.organizationId == nil, sourceLocation: sourceLocation)
        #expect(result.user == nil, sourceLocation: sourceLocation)
    }

    // MARK: - Accepted tokens

    @Test(
        arguments: ["RS256", "ES256"],
        [
            "one-key", "rsa-then-ec", "ec-then-rsa", "unknown-key-types",
            "no-x5c-or-thumbprint", "no-optional-members", "entries-that-are-not-objects",
            "malformed-other-keys", "duplicate-other-kid",
        ])
    func verifiesAllowedAlgorithms(alg: String, keySet: String) async throws {
        let rsa = try Self.rsaJWK()
        let ec = Self.ecJWK()
        var keys: [Any] = []
        switch keySet {
        case "one-key": keys = [alg == "RS256" ? rsa : ec]
        case "rsa-then-ec": keys = [rsa, ec]
        case "ec-then-rsa": keys = [ec, rsa]
        case "unknown-key-types":
            keys = [Self.okpJWK, Self.akpJWK, Self.unknownJWK, rsa, Self.p384JWK, ec]
        case "no-x5c-or-thumbprint":
            keys = [rsa.filter { !["x5c", "x5t#S256"].contains($0.key) }, ec]
        case "no-optional-members":
            // `alg`, `use`, `x5c` and `x5t#S256` are optional in a JWK.
            let optional = ["alg", "use", "x5c", "x5t#S256"]
            keys = [rsa, ec].map { $0.filter { !optional.contains($0.key) } }
        case "entries-that-are-not-objects": keys = ["text", NSNull(), 7, [rsa], rsa, ec, true]
        case "malformed-other-keys":
            // Each of these entries is malformed, and none is the key that the token names.
            let badRSA: [String: Any] = ["kid": "bad-rsa", "kty": "RSA", "n": 12, "e": ["AQAB"]]
            let badKid: [String: Any] = ["kid": ["ec-key"], "kty": "EC", "crv": "P-256"]
            keys = [
                badRSA, Self.ecJWK(kid: "bad-ec", overrides: ["x": 1, "y": nil]), badKid,
                ["kty": "RSA"], rsa, ec,
            ]
        case "duplicate-other-kid":
            // Two keys with one `kid` have an effect only on tokens that name that `kid`.
            let other = alg == "RS256" ? "ec-key" : "rsa-key"
            keys = [rsa, ec] + [rsa, ec].filter { $0["kid"] as? String == other }
        default: Issue.record("Unhandled key set")
        }
        let token = try alg == "RS256" ? Self.rsToken() : Self.esToken()
        let (result, recorder) = try await Self.authenticate(token, keys: keys)
        #expect(result.authenticated)
        #expect(result.reason == nil)
        #expect(!result.needsRefresh)
        #expect(result.sessionId == "session_123")
        #expect(result.organizationId == "org_456")
        #expect(recorder.allRequests.count == 1)
        let request = try #require(recorder.lastRequest)
        #expect(request.httpMethod == "GET")
        #expect(request.url?.path == "/sso/jwks/client_test_123")
        #expect(
            request.value(forHTTPHeaderField: "User-Agent") == "WorkOS iOS/\(WorkOSVersion.current)"
        )
    }

    @Test(arguments: ["RS256", "ES256"], ["rsa-then-ec", "ec-then-rsa"])
    func selectsKeyOfAlgorithmTypeWhenTypesShareKid(alg: String, order: String) async throws {
        // Keys of different types can share a `kid` (RFC 7517 section 4.5).
        let rsa = try Self.rsaJWK(kid: "shared")
        let ec = Self.ecJWK(kid: "shared")
        let token =
            try alg == "RS256" ? Self.rsToken(kid: "shared") : Self.esToken(kid: "shared")
        let (result, _) = try await Self.authenticate(
            token, keys: order == "rsa-then-ec" ? [rsa, ec] : [ec, rsa])
        #expect(result.authenticated)
        #expect(result.sessionId == "session_123")
    }

    @Test func es256SignatureVerifiesWithLowAndHighS() async throws {
        // ECDSA accepts (r, n - s) when it accepts (r, s), and JWS permits the two forms.
        // One of the two tokens has s in the high half of the range.
        let order = Self.p256Order
        let token = try Self.esToken()
        var parts = token.components(separatedBy: ".")
        let signature = try #require(HelperSupport.base64URLDecode(parts[2]))
        var otherS = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for index in (0..<32).reversed() {
            let difference = Int(order[index]) - Int(signature[32 + index]) - borrow
            otherS[index] = UInt8(truncatingIfNeeded: difference)
            borrow = difference < 0 ? 1 : 0
        }
        parts[2] = Self.encode(signature.prefix(32) + otherS)
        for token in [token, parts.joined(separator: ".")] {
            let (result, _) = try await Self.authenticate(token, keys: [Self.ecJWK()])
            #expect(result.authenticated)
        }
    }

    // MARK: - Allow-list

    @Test(arguments: [
        "hs256-rsa-public-key", "hs256-ec-public-key-pem", "hs256-ec-public-key-bytes", "hs384",
        "hs512", "none", "none-with-signature", "none-uppercase", "rs384", "ps256", "es384",
        "eddsa", "lowercase-rs256", "lowercase-es256", "es256-with-space",
    ])
    func rejectsAlgorithmsOutsideAllowList(attack: String) async throws {
        // The HMAC attacks use the bytes of a public key as the shared secret.
        let rsaKey = try Self.rsaKey.get()
        let ecPublicKey = Self.ecKey.publicKey
        var token = ""
        switch attack {
        case "hs256-rsa-public-key":
            token = try Self.token(
                alg: "HS256", kid: "rsa-key",
                signature: Self.hmac(SHA256.self, secret: rsaKey.publicKeyDER))
        case "hs256-ec-public-key-pem":
            token = try Self.token(
                alg: "HS256", kid: "ec-key",
                signature: Self.hmac(SHA256.self, secret: Data(ecPublicKey.pemRepresentation.utf8)))
        case "hs256-ec-public-key-bytes":
            token = try Self.token(
                alg: "HS256", kid: "ec-key",
                signature: Self.hmac(SHA256.self, secret: ecPublicKey.x963Representation))
        case "hs384":
            token = try Self.token(
                alg: "HS384", kid: "rsa-key",
                signature: Self.hmac(SHA384.self, secret: rsaKey.publicKeyDER))
        case "hs512":
            token = try Self.token(
                alg: "HS512", kid: "rsa-key",
                signature: Self.hmac(SHA512.self, secret: rsaKey.publicKeyDER))
        case "none": token = try Self.token(alg: "none", kid: "rsa-key") { _ in Data() }
        case "none-with-signature":
            token = try Self.token(alg: "none", kid: "rsa-key", signature: Self.rs256)
        case "none-uppercase":
            token = try Self.token(alg: "NONE", kid: "ec-key", signature: Self.es256)
        case "rs384":
            token = try Self.token(alg: "RS384", kid: "rsa-key") {
                try rsaKey.signature($0, .rsaSignatureMessagePKCS1v15SHA384)
            }
        case "ps256":
            token = try Self.token(alg: "PS256", kid: "rsa-key") {
                try rsaKey.signature($0, .rsaSignatureMessagePSSSHA256)
            }
        case "es384":
            token = try Self.token(alg: "ES384", kid: "p384-key") {
                try Self.p384Key.signature(for: $0).rawRepresentation
            }
        case "eddsa":
            token = try Self.token(alg: "EdDSA", kid: "okp-key") {
                try Self.edKey.signature(for: $0)
            }
        case "lowercase-rs256":
            token = try Self.token(alg: "rs256", kid: "rsa-key", signature: Self.rs256)
        case "lowercase-es256":
            token = try Self.token(alg: "es256", kid: "ec-key", signature: Self.es256)
        case "es256-with-space":
            token = try Self.token(alg: "ES256 ", kid: "ec-key", signature: Self.es256)
        default: Issue.record("Unhandled attack")
        }
        let (result, recorder) = try await Self.authenticate(
            token, keys: [try Self.rsaJWK(), Self.ecJWK(), Self.p384JWK, Self.okpJWK])
        Self.expectInvalid(result)
        // The allow-list rejects the token before a JWKS request.
        #expect(recorder.allRequests.isEmpty)
    }

    // MARK: - Algorithm bound to the key

    @Test(arguments: [
        "rs256-header-ec-kid", "rs256-header-ec-kid-ecdsa-signature",
        "rs256-header-ec-kid-der-signature", "es256-header-rsa-kid",
        "es256-header-rsa-kid-rsa-signature", "es256-header-okp-kid", "rs256-header-akp-kid",
    ])
    func rejectsAlgorithmThatDoesNotMatchKeyType(attack: String) async throws {
        var token = ""
        switch attack {
        case "rs256-header-ec-kid": token = try Self.rsToken(kid: "ec-key")
        case "rs256-header-ec-kid-ecdsa-signature":
            token = try Self.token(alg: "RS256", kid: "ec-key", signature: Self.es256)
        case "rs256-header-ec-kid-der-signature":
            token = try Self.token(alg: "RS256", kid: "ec-key") {
                try Self.ecKey.signature(for: $0).derRepresentation
            }
        case "es256-header-rsa-kid": token = try Self.esToken(kid: "rsa-key")
        case "es256-header-rsa-kid-rsa-signature":
            token = try Self.token(alg: "ES256", kid: "rsa-key", signature: Self.rs256)
        case "es256-header-okp-kid": token = try Self.esToken(kid: "okp-key")
        case "rs256-header-akp-kid": token = try Self.rsToken(kid: "akp-key")
        default: Issue.record("Unhandled attack")
        }
        let (result, recorder) = try await Self.authenticate(
            token, keys: [try Self.rsaJWK(), Self.ecJWK(), Self.okpJWK, Self.akpJWK])
        Self.expectInvalid(result)
        #expect(recorder.allRequests.count == 1)
    }

    @Test(arguments: [
        "p384-key", "p384-label", "missing-crv", "crv-lowercase", "kty-rsa", "kty-lowercase",
        "jwk-alg-es384", "jwk-alg-rs256", "jwk-alg-null", "jwk-use-enc", "jwk-use-null", "short-x",
        "long-y", "missing-y", "x-not-string", "x-not-base64url", "point-not-on-curve",
        "zero-point", "wrong-key", "duplicate-kid", "unknown-kid", "empty-key-set",
    ])
    func rejectsES256TokenWithoutUsableKey(fault: String) async throws {
        let point = Self.ecKey.publicKey.rawRepresentation
        var token = try Self.esToken()
        var keys: [Any] = [try Self.rsaJWK()]
        switch fault {
        case "p384-key":
            // An ECDSA signature with SHA-256 by a P-384 key that the JWKS holds.
            token = try Self.token(alg: "ES256", kid: "p384-key") {
                try Self.p384Key.signature(for: SHA256.hash(data: $0)).rawRepresentation
            }
            keys += [Self.p384JWK, Self.ecJWK()]
        case "p384-label": keys.append(Self.ecJWK(overrides: ["crv": "P-384"]))
        case "missing-crv": keys.append(Self.ecJWK(overrides: ["crv": nil]))
        case "crv-lowercase": keys.append(Self.ecJWK(overrides: ["crv": "p-256"]))
        case "kty-rsa": keys.append(Self.ecJWK(overrides: ["kty": "RSA"]))
        case "kty-lowercase": keys.append(Self.ecJWK(overrides: ["kty": "ec"]))
        case "jwk-alg-es384": keys.append(Self.ecJWK(overrides: ["alg": "ES384"]))
        case "jwk-alg-rs256": keys.append(Self.ecJWK(overrides: ["alg": "RS256"]))
        case "jwk-alg-null": keys.append(Self.ecJWK(overrides: ["alg": NSNull()]))
        case "jwk-use-enc": keys.append(Self.ecJWK(overrides: ["use": "enc"]))
        case "jwk-use-null": keys.append(Self.ecJWK(overrides: ["use": NSNull()]))
        case "short-x":
            keys.append(Self.ecJWK(overrides: ["x": Self.encode(point.prefix(32).dropFirst())]))
        case "long-y":
            keys.append(Self.ecJWK(overrides: ["y": Self.encode(Data([0]) + point.suffix(32))]))
        case "missing-y": keys.append(Self.ecJWK(overrides: ["y": nil]))
        case "x-not-string": keys.append(Self.ecJWK(overrides: ["x": 7]))
        case "x-not-base64url": keys.append(Self.ecJWK(overrides: ["x": "not base64url!"]))
        case "point-not-on-curve":
            var y = Data(point.suffix(32))
            y[31] ^= 1
            keys.append(Self.ecJWK(overrides: ["y": Self.encode(y)]))
        case "zero-point":
            let zero = Self.encode(Data(count: 32))
            keys.append(Self.ecJWK(overrides: ["x": zero, "y": zero]))
        case "wrong-key": keys.append(Self.ecJWK(key: Self.otherECKey))
        case "duplicate-kid": keys += [Self.ecJWK(), Self.ecJWK()]
        case "unknown-kid":
            token = try Self.esToken(kid: "unknown")
            keys.append(Self.ecJWK())
        case "empty-key-set": keys = []
        default: Issue.record("Unhandled fault")
        }
        let (result, _) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
    }

    @Test(arguments: [
        "unknown-kid", "kty-lowercase", "jwk-alg-es256", "jwk-alg-ps256", "jwk-alg-null",
        "jwk-use-enc", "missing-n", "n-not-string", "missing-e",
    ])
    func rejectsRS256TokenWithoutUsableKey(fault: String) async throws {
        var rsa = try Self.rsaJWK()
        var token = try Self.rsToken()
        switch fault {
        case "unknown-kid": token = try Self.rsToken(kid: "unknown")
        case "kty-lowercase": rsa["kty"] = "rsa"
        case "jwk-alg-es256": rsa["alg"] = "ES256"
        case "jwk-alg-ps256": rsa["alg"] = "PS256"
        case "jwk-alg-null": rsa["alg"] = NSNull()
        case "jwk-use-enc": rsa["use"] = "enc"
        case "missing-n": rsa["n"] = nil
        case "n-not-string": rsa["n"] = 65537
        case "missing-e": rsa["e"] = nil
        default: Issue.record("Unhandled fault")
        }
        let (result, _) = try await Self.authenticate(token, keys: [Self.ecJWK(), rsa])
        Self.expectInvalid(result)
    }

    // MARK: - ES256 signature form

    @Test(arguments: [
        "tampered", "empty", "63-bytes", "65-bytes", "65-bytes-leading-zero", "der", "twice",
        "r-and-s-swapped", "all-zero", "r-zero", "s-zero", "r-equal-to-order", "s-equal-to-order",
        "other-key", "rsa-signature",
    ])
    func rejectsInvalidES256Signatures(form: String) async throws {
        let token = try Self.token(alg: "ES256", kid: "ec-key") { input in
            let good = try Self.es256(input)
            switch form {
            case "tampered":
                var signature = good
                signature[63] ^= 1
                return signature
            case "empty": return Data()
            case "63-bytes": return good.dropLast()
            case "65-bytes": return good + [0]
            case "65-bytes-leading-zero": return Data([0]) + good
            case "der": return try Self.ecKey.signature(for: input).derRepresentation
            case "twice": return good + good
            case "r-and-s-swapped": return good.suffix(32) + good.prefix(32)
            case "all-zero": return Data(count: 64)
            case "r-zero": return Data(count: 32) + good.suffix(32)
            case "s-zero": return good.prefix(32) + Data(count: 32)
            case "r-equal-to-order": return Data(Self.p256Order) + good.suffix(32)
            case "s-equal-to-order": return good.prefix(32) + Data(Self.p256Order)
            case "other-key": return try Self.otherECKey.signature(for: input).rawRepresentation
            case "rsa-signature": return try Self.rs256(input)
            default:
                Issue.record("Unhandled form")
                return good
            }
        }
        let (result, _) = try await Self.authenticate(
            token, keys: [try Self.rsaJWK(), Self.ecJWK()])
        Self.expectInvalid(result)
    }

    // MARK: - Checks that do not depend on the algorithm

    @Test(arguments: [
        "agent-token", "widget-token", "missing-sid", "missing-exp", "missing-sub", "future-nbf",
        "critical-header", "key-in-header", "tampered-payload",
    ])
    func es256TokensKeepClaimAndHeaderChecks(attack: String) async throws {
        var header: [String: Any] = [:]
        var claims = Self.claims()
        var signature: (Data) throws -> Data = Self.es256
        switch attack {
        case "agent-token": claims = Self.claims(["sub": "agent_123", "sub_profile": "ai_agent"])
        case "widget-token": claims = Self.claims(["sub_type": "authkit"])
        case "missing-sid": claims = Self.claims(["sid": nil])
        case "missing-exp": claims = Self.claims(["exp": nil])
        case "missing-sub": claims = Self.claims(["sub": nil])
        case "future-nbf": claims = Self.claims(["nbf": 4_102_444_800])
        case "critical-header": header = ["crit": ["custom"], "custom": true]
        case "key-in-header":
            // The token supplies its own key and a key URL. The verifier must not use them.
            header = [
                "jwk": Self.ecJWK(key: Self.otherECKey),
                "jku": "https://attacker.example.test/jwks.json",
            ]
            signature = { try Self.otherECKey.signature(for: $0).rawRepresentation }
        case "tampered-payload": break
        default: Issue.record("Unhandled attack")
        }
        var token = try Self.token(
            alg: "ES256", kid: "ec-key", header: header, claims: claims, signature: signature)
        if attack == "tampered-payload" {
            var parts = token.components(separatedBy: ".")
            parts[1] = Self.encode(
                try JSONSerialization.data(withJSONObject: Self.claims(["role": "admin"])))
            token = parts.joined(separator: ".")
        }
        let (result, _) = try await Self.authenticate(
            token, keys: [try Self.rsaJWK(), Self.ecJWK()])
        Self.expectInvalid(result)
    }

    @Test func expiredES256TokenCanRefreshAndLogOut() async throws {
        let token = try Self.token(
            alg: "ES256", kid: "ec-key",
            claims: Self.claims(["exp": Int(Date().timeIntervalSince1970) - 1]),
            signature: Self.es256)
        let (client, _) = makeHelperTestClient(
            responding: try Self.jwks([try Self.rsaJWK(), Self.ecJWK()]))
        let session = try client.loadVerifiedSession(
            sessionData: Session.sealSession(
                accessToken: token, refreshToken: "rt_123", cookiePassword: Self.password),
            cookiePassword: Self.password)
        let result = await session.authenticateVerified()
        #expect(!result.authenticated)
        #expect(result.needsRefresh)
        #expect(result.reason == "session_expired")
        let url = try await session.getVerifiedLogoutUrl()
        #expect(queryDictionary(of: url)["session_id"] == "session_123")
    }

    // MARK: - Key set documents

    @Test(arguments: [
        #"{"keys":"text"}"#, #"{"keys":{"kid":"ec-key"}}"#, #"{"keys":null}"#, "{}", "[]",
        "null", "<html></html>",
    ])
    func rejectsKeySetDocumentWithoutKeyArray(body: String) async throws {
        for token in [try Self.rsToken(), try Self.esToken()] {
            let (result, _) = try await Self.authenticate(token, jwks: body)
            Self.expectInvalid(result)
        }
    }

    /// The JSON text of `key`. `member` is the JSON text of one more member.
    private static func text(of key: [String: Any], with member: String? = nil) throws -> String {
        let text = String(decoding: try JSONSerialization.data(withJSONObject: key), as: UTF8.self)
        guard let member else { return text }
        return text.dropLast() + ",\(member)}"
    }

    @Test(
        arguments: ["RS256", "ES256"],
        [
            "other-key-nested-objects", "other-key-nested-arrays", "other-key-nested-read-members",
            "selected-key-nested-objects", "selected-key-nested-arrays",
            "selected-key-number-out-of-range",
        ])
    func ignoresValuesThatVerifierDoesNotUse(alg: String, keySet: String) async throws {
        // The test writes the JWKS as text. Each document stays below the limit of
        // `JSONDecoder` for nested values (512 levels).
        let depth = 500
        let objects =
            String(repeating: #"{"a":"#, count: depth) + "1" + String(repeating: "}", count: depth)
        let arrays = String(repeating: "[", count: depth) + String(repeating: "]", count: depth)
        let selected: [String: Any] = try alg == "RS256" ? Self.rsaJWK() : Self.ecJWK()
        let other: [String: Any] = ["kid": "other-key", "kty": "FUTURE"]
        var keys = [try Self.text(of: selected)]
        switch keySet {
        case "other-key-nested-objects":
            keys.insert(try Self.text(of: other, with: #""future":\#(objects)"#), at: 0)
        case "other-key-nested-arrays":
            keys.insert(try Self.text(of: other, with: #""future":\#(arrays)"#), at: 0)
        case "other-key-nested-read-members":
            // A different key has a nested value in each member that the verifier reads.
            let names = ["kid", "kty", "crv", "alg", "use", "n", "e", "x", "y"]
            let members = names.map { #""\#($0)":\#(arrays)"# }.joined(separator: ",")
            keys.insert("{\(members)}", at: 0)
        case "selected-key-nested-objects":
            keys = [try Self.text(of: selected, with: #""future":\#(objects)"#)]
        case "selected-key-nested-arrays":
            keys = [try Self.text(of: selected, with: #""future":\#(arrays)"#)]
        case "selected-key-number-out-of-range":
            // A `Double` cannot hold this number.
            keys = [try Self.text(of: selected, with: #""future":1e999"#)]
        default: Issue.record("Unhandled key set")
        }
        let token = try alg == "RS256" ? Self.rsToken() : Self.esToken()
        let (result, _) = try await Self.authenticate(
            token, jwks: #"{"keys":[\#(keys.joined(separator: ","))]}"#)
        #expect(result.authenticated)
        #expect(result.reason == nil)
        #expect(result.sessionId == "session_123")
    }
}
