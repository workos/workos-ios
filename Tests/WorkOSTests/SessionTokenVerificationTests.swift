// @oagen-ignore-file — hand-maintained; oagen must never overwrite this file.

import CryptoKit
import Foundation
import Security
import Testing

@testable import WorkOS

/// Tests for the signature algorithms and the JWKS key selection of verified sessions.
/// The key that the JWKS publishes decides the algorithm of a token.
@Suite struct SessionTokenVerificationTests {
    private static let password = String(repeating: "a", count: 32)

    // Throwaway keys. Each test run generates new keys; WorkOS never uses them.
    private static let rsaKey = Result { try RSAKey() }
    private static let ecKey = P256.Signing.PrivateKey()
    private static let otherECKey = P256.Signing.PrivateKey()
    private static let p384Key = P384.Signing.PrivateKey()
    private static let p521Key = P521.Signing.PrivateKey()
    private static let edKey = Curve25519.Signing.PrivateKey()

    // RSA keys of 3072 and 4096 bits. Each test run makes them one time, because a new
    // key of these sizes can take a second or more.
    private static let rsa3072Key = Result { try RSAKey(bits: 3072) }
    private static let rsa4096Key = Result { try RSAKey(bits: 4096) }

    /// A static RSA test vector. It holds only public data: the `n` and `e` members of a
    /// public key, and one RS256 signature by the key.
    private struct RSAVector {
        let n: String
        let e: String
        let signature: String

        /// True when the Security framework verifies `signature` for `input` with the
        /// public key of the vector.
        func isValidSignature(of input: Data) throws -> Bool {
            let modulus = try #require(HelperSupport.base64URLDecode(n))
            let exponent = try #require(HelperSupport.base64URLDecode(e))
            let signature = try #require(HelperSupport.base64URLDecode(signature))
            // The public key as a PKCS#1 DER RSAPublicKey: a sequence of two integers.
            let document = Self.element(0x30, Self.integer(modulus) + Self.integer(exponent))
            let attributes =
                [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic]
                as CFDictionary
            let key = try #require(SecKeyCreateWithData(document as CFData, attributes, nil))
            return SecKeyVerifySignature(
                key, .rsaSignatureMessagePKCS1v15SHA256, input as CFData, signature as CFData, nil)
        }

        /// The DER integer of the positive number `bytes`.
        private static func integer(_ bytes: Data) -> Data {
            element(0x02, (bytes.first ?? 0) < 0x80 ? bytes : Data([0]) + bytes)
        }

        /// The DER element with `tag` and `content`.
        private static func element(_ tag: UInt8, _ content: Data) -> Data {
            var length = [UInt8(content.count & 0xff)]
            if content.count > 0xff { length.insert(UInt8(content.count >> 8), at: 0) }
            if content.count > 0x7f { length.insert(0x80 | UInt8(length.count), at: 0) }
            return Data([tag] + length) + content
        }
    }

    // The header and the claims of the token that the two static keys signed. The token
    // expires in the year 2100.
    private static let exponentTokenHeader = #"{"alg":"RS256","kid":"exponent-key"}"#
    private static let exponentTokenClaims =
        #"{"sub":"user_123","sid":"session_123","org_id":"org_456","#
        + #""auth_time":1767225600,"exp":4102444800}"#

    // Static test vectors for RSA keys of 2048 bits. WorkOS never uses the keys. Their
    // public exponents are 0x0100000001 (33 bits) and 0x0200000001 (34 bits). The vectors
    // are static because the test cannot set the public exponent of a new key.
    //
    // The vector for the public exponent of 33 bits: the public key, and the signature of
    // the token above by its key. A cryptography command-line tool made the key and the
    // signature one time, and the private key is not in this repository.
    private static let rsaExponent33Vector = RSAVector(
        n: """
            zDtub_qsUDYUqqNbtKHZZZPbP0a9MJfqI_YO_MfkvCn5RCvdS3MJ9zDg7Idz64JAO7vdBEBajZtm9F0-LCQ4lN\
            lgbbEpBXE9ZWKFMPX6CDnh7lQsifLaSyw8HvgTvWLwrH6pRtR80ATFe6wBc2lD3qsZRWR5timeJLaUQDwsuKzK\
            tAm4IpG9GPoGvf8vo9YwCG-wFK_S8RKxFWmUd-0V6CyLD5nBRDUQJfgHJDtEhQmBewlmc6wMJFoJNdGt0rhZiY\
            g1-OFouY0O8iTRvuQVo4XyNfI_Z1oIWeJIZT26lWWblrov2Cg7jXeYbKrGh1nMUsOqMgdcV-B2EPSeo6vmbQ
            """,
        e: "AQAAAAE",
        signature: """
            ZXc3YSkPXsNtDWvnX3jl2O_1S-EadiEshnesOxG6h4_Ih2ptm18uvbyCPTKTSdIiIBckqI5ljPYxQomGd5vVBm\
            fYkzuFLyDiKpla05pB7_xC9kxYi6LgL4nMQVRQtbOmqFw9UJaFVqa-S87HhJJ-5lTdBdbsg-3bnBqW9PkEzetk\
            JihwCpOJXbljKP7SdyZ3wkrsP-eFJ-pjheLj1tzO3SDG-QvJFnG20s_DPxi25s1V2LPNKjzt4CuOrrEr7U4EsL\
            e2CL-e22Uz-Q7dDm1JMHv344s3LHGnBAKaFMXNQAFkcq80X9dTZ3-N1_2z22RJWstP3dRYvumspzW6sWuCEg
            """)

    // The vector for the public exponent of 34 bits: the public key, and the signature of
    // the token above by its key. A cryptography command-line tool made the key and the
    // signature one time, and the private key is not in this repository.
    private static let rsaExponent34Vector = RSAVector(
        n: """
            ty82wHDmRXMlG9IMIzPrKpchlvcIBPChLB8tGlkpRqguqCZAqgY57q9kzLjmJgqK0YqLlC9zsLd7LJ63vVq6uj\
            ZF96EcItpn0ren8tRp0apMCJjLS_MSGPbB73JPa1e9pF8531-Om12ObVMvdUQ-SfXKtVJnUFJw1mwDCoxqD2s3\
            -cDcZkIQswNFRTAAjtQ5jKSFv8tL5jshOGv6rCrSWuWMeyyfwUlVpl8sYsh9gx0Q3HB7Aus96xL6pPvV8v46gD\
            JY9tCmxep82Rn7WL01m8shccskvNgxOaUJj7NlIX7pPcPcDDsoAeMUqwEcgOYSK-CV2nMoItZAoNXqLUn8Zw
            """,
        e: "AgAAAAE",
        signature: """
            KW3BSqxhATlb3EPrQwTnSj0x6pjITZLdT3RP6eiA8lLZXkPYkz00-snUCTom-55BxATxU6ijH1uL9TeWKC3dLW\
            8Zj7p_UIKoo02BKalyIEj81ATa5eP5tIk0A1ClQdsCHjHcHPBr2pzY7EtNrAOmMFSeaOSsAypKL7KPKbWKBEKF\
            TkyeGBT11XMGL8iTcARBXD5nT67wDQoCHg9wTN1LB6Z9yF8AgrWuSeFU4dKbPcsMpyhPvlTIlYleXiAevyk8G0\
            2phRhkVBsT5rNZhVLKAManSsjJ3h6mQxzh9-Ewdk96cgx8TTJWU-g0ne4XSaqkZhqhY0aHxn7NTdC1-5bM-A
            """)

    /// Each algorithm that the JWT library of the SDK verifies with a key of these tests.
    /// The SDK source has no such list.
    private static let algorithms = [
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
    ]

    /// The Security algorithm of each RSA algorithm.
    private static let rsaSchemes: [String: SecKeyAlgorithm] = [
        "RS256": .rsaSignatureMessagePKCS1v15SHA256, "RS384": .rsaSignatureMessagePKCS1v15SHA384,
        "RS512": .rsaSignatureMessagePKCS1v15SHA512, "PS256": .rsaSignatureMessagePSSSHA256,
        "PS384": .rsaSignatureMessagePSSSHA384, "PS512": .rsaSignatureMessagePSSSHA512,
    ]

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

        /// Make a new key of `bits` bits.
        init(bits: Int = 2048) throws {
            var attributes: [CFString: Any] = [
                kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: bits,
            ]
            if bits > 2048 {
                // On macOS, a key of this size can take many seconds, and each signature by
                // it is slow. With this attribute, macOS makes the type of key that iOS
                // makes, and the two operations are fast. The key stays in memory, and no
                // keychain holds it.
                attributes[kSecUseDataProtectionKeychain] = true
            }
            privateKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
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

    /// Sign as `alg` requires, with the key of these tests for that algorithm.
    private static func sign(_ alg: String) -> (Data) throws -> Data {
        { input in
            switch alg {
            case "ES256": return try es256(input)
            case "ES384": return try p384Key.signature(for: input).rawRepresentation
            case "ES512": return try p521Key.signature(for: input).rawRepresentation
            case "EdDSA": return try edKey.signature(for: input)
            default:
                let scheme = try #require(rsaSchemes[alg])
                return try rsaKey.get().signature(input, scheme)
            }
        }
    }

    private static func rsToken(kid: String = "rsa-key") throws -> String {
        try token(alg: "RS256", kid: kid, signature: rs256)
    }

    private static func esToken(kid: String = "ec-key") throws -> String {
        try token(alg: "ES256", kid: kid, signature: es256)
    }

    private static func rsaJWK(
        kid: String = "rsa-key", key: Result<RSAKey, Error> = rsaKey
    ) throws -> [String: Any] {
        let key = try key.get()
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

    private static var p521JWK: [String: Any] {
        let point = p521Key.publicKey.rawRepresentation
        return [
            "kid": "p521-key", "alg": "ES512", "kty": "EC", "crv": "P-521", "use": "sig",
            "x": encode(point.prefix(66)), "y": encode(point.suffix(66)),
        ]
    }

    private static var okpJWK: [String: Any] {
        [
            "kid": "okp-key", "alg": "EdDSA", "kty": "OKP", "crv": "Ed25519", "use": "sig",
            "x": encode(edKey.publicKey.rawRepresentation),
        ]
    }

    /// The JWK of the key that `sign` uses for `alg`.
    private static func jwk(for alg: String) throws -> [String: Any] {
        switch alg {
        case "ES256": return ecJWK()
        case "ES384": return p384JWK
        case "ES512": return p521JWK
        case "EdDSA": return okpJWK
        default: return try rsaJWK()
        }
    }

    /// One key of each type that the JWT library can import.
    private static func usableKeys() throws -> [[String: Any]] {
        [try rsaJWK(), ecJWK(), p384JWK, p521JWK, okpJWK]
    }

    /// A copy of `jwk` with `overrides`. A nil value removes the member.
    private static func jwk(_ jwk: [String: Any], _ overrides: [String: Any?]) -> [String: Any] {
        var jwk = jwk
        for (name, value) in overrides {
            jwk[name] = value
        }
        return jwk
    }

    /// The P-256 key of these tests with the label of a curve that the JWT library does not know.
    private static var secp256k1JWK: [String: Any] {
        ecJWK(kid: "k256-key", overrides: ["crv": "secp256k1", "alg": "ES256K"])
    }

    private static var ed448JWK: [String: Any] {
        [
            "kid": "ed448-key", "alg": "EdDSA", "kty": "OKP", "crv": "Ed448", "use": "sig",
            "x": encode(Data((0..<57).map { _ in UInt8.random(in: .min ... .max) })),
        ]
    }

    /// A symmetric key. The verifier must never use an entry of this type.
    private static func octJWK(kid: String, alg: String, secret: Data) -> [String: Any] {
        ["kid": kid, "alg": alg, "kty": "oct", "use": "sig", "k": encode(secret)]
    }

    /// The key set `name` for a token that no key verifies. The `oct` entry has the `kid`
    /// and the algorithm of the token. Its key is `secret`.
    private static func keys(_ name: String, kid: String, alg: String, secret: Data) throws
        -> [Any]
    {
        let withoutAlg = try usableKeys().map { jwk($0, ["alg": nil]) }
        let oct = octJWK(kid: kid, alg: alg, secret: secret)
        switch name {
        case "keys-with-alg": return [try rsaJWK(), ecJWK(), p384JWK, okpJWK]
        case "keys-without-alg": return withoutAlg
        case "oct-key": return [oct] + withoutAlg.filter { $0["kid"] as? String != kid }
        case "oct-key-and-public-key": return [oct] + withoutAlg
        default:
            Issue.record("Unhandled key set")
            return []
        }
    }

    /// Entries that the JWT library cannot import. Each has its own `kid`.
    private static var unusableEntries: [Any] {
        let badRSA: [String: Any] = ["kid": "bad-rsa", "kty": "RSA", "n": 12, "e": ["AQAB"]]
        return [
            akpJWK, unknownJWK, secp256k1JWK, ed448JWK,
            octJWK(kid: "oct-key", alg: "HS256", secret: Data("secret".utf8)), badRSA,
            ["kid": "no-kty"], "text", NSNull(), 7,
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

    /// Verify `token` without the session API. The verifier must throw
    /// `SessionError.invalidJWT`: no error of the JWT library comes out of the verifier.
    private static func expectInvalidJWTError(
        _ token: String, keys: [Any], sourceLocation: SourceLocation = #_sourceLocation
    ) async throws {
        let (client, _) = makeHelperTestClient(responding: try jwks(keys))
        await #expect(throws: SessionError.invalidJWT, sourceLocation: sourceLocation) {
            _ = try await SessionTokenVerification.verify(token, client: client)
        }
    }

    // MARK: - Accepted tokens

    @Test(
        arguments: ["RS256", "ES256"],
        [
            "one-key", "rsa-then-ec", "ec-then-rsa", "other-key-types",
            "no-x5c-or-thumbprint", "no-optional-members", "entries-that-are-not-objects",
            "malformed-other-keys", "duplicate-other-kid",
        ])
    func verifiesRS256AndES256WithKeySet(alg: String, keySet: String) async throws {
        let rsa = try Self.rsaJWK()
        let ec = Self.ecJWK()
        var keys: [Any] = []
        switch keySet {
        case "one-key": keys = [alg == "RS256" ? rsa : ec]
        case "rsa-then-ec": keys = [rsa, ec]
        case "ec-then-rsa": keys = [ec, rsa]
        case "other-key-types":
            keys = [
                Self.okpJWK, Self.akpJWK, Self.unknownJWK, Self.secp256k1JWK, Self.ed448JWK,
                Self.octJWK(kid: "oct-key", alg: "HS256", secret: Data("secret".utf8)), rsa,
                Self.p384JWK, Self.p521JWK, ec,
            ]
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

    @Test(arguments: algorithms, ["absent", "equal-to-token-algorithm"])
    func verifiesAlgorithmThatPublishedKeyDecides(alg: String, keyAlgorithm: String) async throws {
        // The JWKS has one key of each usable type and entries that the verifier cannot use.
        // In the first key set, no usable key has an `alg` member.
        let selected = try Self.jwk(for: alg)
        let kid = try #require(selected["kid"] as? String)
        var keys: [Any] = Self.unusableEntries
        for key in try Self.usableKeys() {
            if keyAlgorithm == "absent" {
                keys.append(Self.jwk(key, ["alg": nil]))
            } else {
                keys.append(key["kid"] as? String == kid ? Self.jwk(key, ["alg": alg]) : key)
            }
        }
        let token = try Self.token(alg: alg, kid: kid, signature: Self.sign(alg))
        let (result, recorder) = try await Self.authenticate(token, keys: keys)
        #expect(result.authenticated)
        #expect(result.reason == nil)
        #expect(!result.needsRefresh)
        #expect(result.sessionId == "session_123")
        #expect(result.organizationId == "org_456")
        #expect(recorder.allRequests.count == 1)
    }

    @Test(arguments: [2048, 3072, 4096])
    func verifiesRS256WithRSAKeySize(bits: Int) async throws {
        let pair = bits == 2048 ? Self.rsaKey : bits == 3072 ? Self.rsa3072Key : Self.rsa4096Key
        let key = try pair.get()
        #expect(key.modulus.count == bits / 8)
        let token = try Self.token(alg: "RS256", kid: "rsa-key") {
            try key.signature($0, .rsaSignatureMessagePKCS1v15SHA256)
        }
        let published = try Self.rsaJWK(key: pair)
        for jwk in [published, Self.jwk(published, ["alg": nil])] {
            let (result, _) = try await Self.authenticate(token, keys: [Self.ecJWK(), jwk])
            #expect(result.authenticated)
            #expect(result.sessionId == "session_123")
        }
    }

    @Test func ignoresKeyMembersOfTokenHeader() async throws {
        // The token names a key, a key URL, and certificates. They have no effect: the key
        // of the JWKS verifies the token, and the SDK sends only the JWKS request.
        let attacker = Self.ecJWK(key: Self.otherECKey)
        let header: [String: Any] = [
            "jwk": attacker, "jku": "https://attacker.example.test/jwks.json",
            "x5u": "https://attacker.example.test/certificate.pem", "x5c": ["MIIB"],
        ]
        let token = try Self.token(
            alg: "ES256", kid: "ec-key", header: header, signature: Self.es256)
        let (result, recorder) = try await Self.authenticate(token, keys: [Self.ecJWK()])
        #expect(result.authenticated)
        #expect(recorder.allRequests.count == 1)
        #expect(recorder.lastRequest?.url?.path == "/sso/jwks/client_test_123")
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

    @Test(arguments: algorithms)
    func selectsKeyThatHasTokenAlgorithmWhenKeysShareKid(alg: String) async throws {
        // One key of each type has the same `kid`, and no key has an `alg` member.
        let keys = try Self.usableKeys().map { Self.jwk($0, ["kid": "shared", "alg": nil]) }
        let token = try Self.token(alg: alg, kid: "shared", signature: Self.sign(alg))
        for keys in [keys, Array(keys.reversed())] {
            let (result, _) = try await Self.authenticate(token, keys: keys)
            #expect(result.authenticated)
            #expect(result.sessionId == "session_123")
        }
    }

    @Test(
        arguments: [
            "ec-without-y", "ec-point-not-on-curve", "ec-label-of-other-curve", "ec-oct-entry",
            "ec-unknown-key-type", "rsa-without-n", "rsa-of-1024-bits",
        ], ["usable-key-first", "usable-key-last"])
    func selectsUsableKeyWhenUnusableEntrySharesKid(entry: String, order: String)
        async throws
    {
        // The second entry has the `kid` of the usable key, and the verifier cannot use
        // it. It does not stop the usable key.
        let point = Self.ecKey.publicKey.rawRepresentation
        var usable: [String: Any] = Self.ecJWK()
        var token = try Self.esToken()
        var other: [String: Any] = [:]
        switch entry {
        case "ec-without-y": other = Self.ecJWK(overrides: ["y": nil])
        case "ec-point-not-on-curve":
            var y = Data(point.suffix(32))
            y[31] ^= 1
            other = Self.ecJWK(overrides: ["y": Self.encode(y)])
        case "ec-label-of-other-curve": other = Self.ecJWK(overrides: ["crv": "P-384"])
        case "ec-oct-entry":
            other = Self.octJWK(kid: "ec-key", alg: "ES256", secret: Data(point))
        case "ec-unknown-key-type": other = ["kid": "ec-key", "kty": "FUTURE", "alg": "ES256"]
        case "rsa-without-n", "rsa-of-1024-bits":
            usable = try Self.rsaJWK()
            token = try Self.rsToken()
            other =
                try entry == "rsa-without-n"
                ? Self.jwk(usable, ["n": nil]) : Self.rsaJWK(key: .success(RSAKey(bits: 1024)))
        default: Issue.record("Unhandled entry")
        }
        let keys = order == "usable-key-first" ? [usable, other] : [other, usable]
        let (result, recorder) = try await Self.authenticate(token, keys: keys)
        #expect(result.authenticated)
        #expect(result.sessionId == "session_123")
        #expect(recorder.allRequests.count == 1)
    }

    @Test(
        arguments: ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"],
        ["RS256", "ES256", "ES384", "EdDSA"])
    func keepsPrivateMemberOfKeyFromLibrary(name: String, alg: String) async throws {
        // The key has a member that holds private or symmetric key data, and the value is
        // not a key. The JWT library makes a private key from `d` and fails for such a
        // value. The token verifies, because the library does not get the member.
        let selected = try Self.jwk(for: alg)
        let kid = try #require(selected["kid"] as? String)
        let token = try Self.token(alg: alg, kid: kid, signature: Self.sign(alg))
        for value in [Self.encode(Data([1, 2, 3])), "not base64url!"] {
            let (result, _) = try await Self.authenticate(
                token, keys: [Self.jwk(selected, [name: value])])
            #expect(result.authenticated)
            #expect(result.sessionId == "session_123")
        }
    }

    @Test func givesOnlyPublicStringMembersOfEntryToLibrary() throws {
        // The entry has each member that holds private or symmetric key data, an `alg`
        // member, and members that are not strings. The JWT library gets none of them.
        // It gets `pub`, the public member of a key type that it cannot import now.
        let entry: [String: Any] = [
            "kid": "key", "kty": "oct", "alg": "HS256", "use": "sig", "crv": "P-256", "n": "AQAB",
            "e": "AQAB", "x": "AAAA", "y": "AAAA", "pub": "AAAA", "d": "AAAA", "p": "AAAA",
            "q": "AAAA", "dp": "AAAA", "dq": "AAAA", "qi": "AAAA", "oth": "AAAA", "k": "AAAA",
            "priv": "AAAA", "x5c": ["MIIB"], "key_ops": ["verify"], "future": 7,
            "nothing": NSNull(),
        ]
        let decoded = try JSONDecoder().decode(
            SessionTokenVerification.Entry.self,
            from: JSONSerialization.data(withJSONObject: entry))
        #expect(
            decoded.publicMembers == [
                "kid": "key", "kty": "oct", "use": "sig", "crv": "P-256", "n": "AQAB", "e": "AQAB",
                "x": "AAAA", "y": "AAAA", "pub": "AAAA",
            ])
    }

    @Test func verifiesTokensOfDifferentAlgorithmsWithOneKey() async throws {
        // One client verifies the tokens one after the other, and the key has no `alg`
        // member. A verifier that keeps the algorithm of an earlier token for the key
        // fails here. The second token has a signature that its algorithm does not accept.
        let key = Self.jwk(try Self.rsaJWK(), ["alg": nil])
        let (client, recorder) = makeHelperTestClient(responding: try Self.jwks([key]))
        let tokens = [
            ("RS256", "RS256"), ("PS256", "RS256"), ("RS256", "RS256"), ("PS256", "PS256"),
            ("RS384", "RS384"), ("PS512", "PS512"), ("RS256", "RS256"),
        ]
        for (alg, signature) in tokens {
            let token = try Self.token(alg: alg, kid: "rsa-key", signature: Self.sign(signature))
            let sealed = try Session.sealSession(
                accessToken: token, refreshToken: "rt_123", cookiePassword: Self.password)
            let result = await Session.authenticateVerified(
                client: client, sealedSession: sealed, cookiePassword: Self.password)
            #expect(result.authenticated == (alg == signature))
        }
        // The SDK has no JWKS cache. Each token causes one request.
        #expect(recorder.allRequests.count == tokens.count)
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

    // MARK: - Algorithms that no key verifies

    @Test(
        arguments: [
            "hs256-rsa-public-key", "hs256-ec-public-key-pem", "hs256-ec-public-key-bytes",
            "hs256-okp-public-key", "hs384", "hs512", "none", "none-with-signature",
            "none-uppercase", "lowercase-rs256", "lowercase-es256", "es256-with-space", "rs1",
            "es256k", "ml-dsa-65", "empty-name",
        ],
        ["keys-with-alg", "keys-without-alg", "oct-key", "oct-key-and-public-key"])
    func rejectsAlgorithmThatNoKeyVerifies(attack: String, keySet: String) async throws {
        let rsaKey = try Self.rsaKey.get()
        let ecPublicKey = Self.ecKey.publicKey
        var alg = "HS256"
        var kid = "rsa-key"
        // The HMAC attacks use the bytes of a public key as the shared secret.
        var secret = rsaKey.publicKeyDER
        var signature: ((Data) throws -> Data)?
        switch attack {
        case "hs256-rsa-public-key": break
        case "hs256-ec-public-key-pem":
            kid = "ec-key"
            secret = Data(ecPublicKey.pemRepresentation.utf8)
        case "hs256-ec-public-key-bytes":
            kid = "ec-key"
            secret = ecPublicKey.x963Representation
        case "hs256-okp-public-key":
            kid = "okp-key"
            secret = Self.edKey.publicKey.rawRepresentation
        case "hs384":
            alg = "HS384"
            signature = Self.hmac(SHA384.self, secret: secret)
        case "hs512":
            alg = "HS512"
            signature = Self.hmac(SHA512.self, secret: secret)
        case "none":
            alg = "none"
            signature = { _ in Data() }
        case "none-with-signature":
            alg = "none"
            signature = Self.rs256
        case "none-uppercase":
            alg = "NONE"
            kid = "ec-key"
            signature = Self.es256
        case "lowercase-rs256":
            alg = "rs256"
            signature = Self.rs256
        case "lowercase-es256":
            alg = "es256"
            kid = "ec-key"
            signature = Self.es256
        case "es256-with-space":
            alg = "ES256 "
            kid = "ec-key"
            signature = Self.es256
        case "rs1":
            alg = "RS1"
            signature = { try rsaKey.signature($0, .rsaSignatureMessagePKCS1v15SHA1) }
        case "es256k":
            alg = "ES256K"
            kid = "ec-key"
            signature = Self.es256
        case "ml-dsa-65":
            alg = "ML-DSA-65"
            signature = Self.rs256
        case "empty-name":
            alg = ""
            signature = Self.rs256
        default: Issue.record("Unhandled attack")
        }
        let token = try Self.token(
            alg: alg, kid: kid, signature: signature ?? Self.hmac(SHA256.self, secret: secret))

        let keys = try Self.keys(keySet, kid: kid, alg: alg, secret: secret)
        let (result, recorder) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: keys)
        // The JWT library does not know these names as algorithms of a JWKS key. Thus the
        // SDK sends no JWKS request. A later version of the library can add the two
        // algorithms of the exception. Then the SDK sends the request, and the token stays
        // invalid.
        if !["es256k", "ml-dsa-65"].contains(attack) {
            #expect(recorder.allRequests.isEmpty)
        }
    }

    @Test(arguments: ["keys-with-alg", "keys-without-alg", "oct-key", "oct-key-and-public-key"])
    func rejectsUnsignedTokenInEachLetterCase(keySet: String) async throws {
        // The 16 ways to write `none` in uppercase and lowercase letters.
        let names = (0..<16).map { bits in
            String(
                "none".enumerated().map { index, letter in
                    bits >> index & 1 == 1 ? Character(letter.uppercased()) : letter
                })
        }
        #expect(Set(names).count == 16)
        // The token has no signature, a signature by the RSA key, or a MAC with the bytes
        // of the public key.
        let secret = try Self.rsaKey.get().publicKeyDER
        let signatures: [(Data) throws -> Data] = [
            { _ in Data() }, Self.rs256, Self.hmac(SHA256.self, secret: secret),
        ]
        for name in names {
            let keys = try Self.keys(keySet, kid: "rsa-key", alg: name, secret: secret)
            for signature in signatures {
                let token = try Self.token(alg: name, kid: "rsa-key", signature: signature)
                let (result, recorder) = try await Self.authenticate(token, keys: keys)
                Self.expectInvalid(result)
                #expect(recorder.allRequests.isEmpty)
                try await Self.expectInvalidJWTError(token, keys: keys)
            }
        }
    }

    // MARK: - Algorithm bound to the key

    @Test(
        arguments: [
            "rs256-header-ec-kid", "rs256-header-ec-kid-ecdsa-signature",
            "rs256-header-ec-kid-der-signature", "es256-header-rsa-kid",
            "es256-header-rsa-kid-rsa-signature", "es256-header-okp-kid", "rs256-header-akp-kid",
            "ps256-header-ec-kid", "es384-header-rsa-kid", "eddsa-header-rsa-kid",
            "eddsa-header-ec-kid", "rs256-header-okp-kid", "es256-header-okp-kid-eddsa-signature",
            "es256-header-p384-kid", "es256-header-p384-kid-sha256-signature",
            "es256-header-p521-kid", "es384-header-p256-kid",
            "es384-header-p256-kid-sha384-signature", "es384-header-p521-kid",
            "es512-header-p256-kid", "es512-header-p384-kid",
        ], ["keys-with-alg", "keys-without-alg"])
    func rejectsAlgorithmThatDoesNotMatchKeyType(attack: String, keySet: String) async throws {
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
        // In each case below, the signature is a valid signature by the key that the token
        // names. Only the algorithm of the header does not fit the key.
        case "ps256-header-ec-kid":
            token = try Self.token(alg: "PS256", kid: "ec-key", signature: Self.es256)
        case "es384-header-rsa-kid":
            token = try Self.token(alg: "ES384", kid: "rsa-key", signature: Self.sign("RS384"))
        case "eddsa-header-rsa-kid":
            token = try Self.token(alg: "EdDSA", kid: "rsa-key", signature: Self.rs256)
        case "eddsa-header-ec-kid":
            token = try Self.token(alg: "EdDSA", kid: "ec-key", signature: Self.es256)
        case "rs256-header-okp-kid":
            token = try Self.token(alg: "RS256", kid: "okp-key", signature: Self.sign("EdDSA"))
        case "es256-header-okp-kid-eddsa-signature":
            token = try Self.token(alg: "ES256", kid: "okp-key", signature: Self.sign("EdDSA"))
        case "es256-header-p384-kid":
            token = try Self.token(alg: "ES256", kid: "p384-key", signature: Self.sign("ES384"))
        case "es256-header-p384-kid-sha256-signature":
            token = try Self.token(alg: "ES256", kid: "p384-key") {
                try Self.p384Key.signature(for: SHA256.hash(data: $0)).rawRepresentation
            }
        case "es256-header-p521-kid":
            token = try Self.token(alg: "ES256", kid: "p521-key", signature: Self.sign("ES512"))
        case "es384-header-p256-kid":
            token = try Self.token(alg: "ES384", kid: "ec-key", signature: Self.es256)
        case "es384-header-p256-kid-sha384-signature":
            token = try Self.token(alg: "ES384", kid: "ec-key") {
                try Self.ecKey.signature(for: SHA384.hash(data: $0)).rawRepresentation
            }
        case "es384-header-p521-kid":
            token = try Self.token(alg: "ES384", kid: "p521-key", signature: Self.sign("ES512"))
        case "es512-header-p256-kid":
            token = try Self.token(alg: "ES512", kid: "ec-key", signature: Self.es256)
        case "es512-header-p384-kid":
            token = try Self.token(alg: "ES512", kid: "p384-key", signature: Self.sign("ES384"))
        default: Issue.record("Unhandled attack")
        }
        var keys = try Self.usableKeys()
        if keySet == "keys-without-alg" {
            keys = keys.map { Self.jwk($0, ["alg": nil]) }
        }
        let (result, recorder) = try await Self.authenticate(token, keys: keys + [Self.akpJWK])
        Self.expectInvalid(result)
        #expect(recorder.allRequests.count == 1)
        try await Self.expectInvalidJWTError(token, keys: keys + [Self.akpJWK])
    }

    @Test(
        arguments: algorithms,
        [
            "other-algorithm-of-key-type", "lowercase", "with-space", "null", "number", "HS256",
            "none",
        ])
    func rejectsTokenAlgorithmThatDiffersFromKeyAlgorithm(alg: String, keyAlgorithm: String)
        async throws
    {
        // The token is valid for the key that it names. Only the `alg` member of that key
        // makes the token invalid.
        let other = [
            "RS256": "PS256", "RS384": "RS256", "RS512": "RS256", "PS256": "RS256",
            "PS384": "PS256", "PS512": "PS256", "ES256": "ES384", "ES384": "ES256",
            "ES512": "ES256", "EdDSA": "Ed25519",
        ]
        var member: Any = keyAlgorithm
        switch keyAlgorithm {
        case "other-algorithm-of-key-type": member = try #require(other[alg])
        case "lowercase": member = alg.lowercased()
        case "with-space": member = alg + " "
        case "null": member = NSNull()
        case "number": member = 256
        default: break
        }
        let selected = try Self.jwk(for: alg)
        let kid = try #require(selected["kid"] as? String)
        let keys = try Self.usableKeys().map {
            $0["kid"] as? String == kid ? Self.jwk($0, ["alg": member]) : $0
        }
        let token = try Self.token(alg: alg, kid: kid, signature: Self.sign(alg))
        let (result, recorder) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        #expect(recorder.allRequests.count == 1)
        try await Self.expectInvalidJWTError(token, keys: keys)
    }

    @Test(arguments: [
        "akp-key", "akp-key-rs256-header", "unknown-key-type", "unknown-curve",
        "unknown-curve-es256-header", "ed448-key", "ed448-key-ed448-header", "malformed-key",
        "key-without-type", "oct-key",
    ])
    func rejectsTokenForKeyThatLibraryCannotImport(entry: String) async throws {
        let random = { (count: Int) in
            Data((0..<count).map { _ in UInt8.random(in: .min ... .max) })
        }
        var token = ""
        switch entry {
        case "akp-key":
            token = try Self.token(alg: "ML-DSA-44", kid: "akp-key") { _ in random(2420) }
        case "akp-key-rs256-header": token = try Self.rsToken(kid: "akp-key")
        case "unknown-key-type":
            token = try Self.token(alg: "FUTURE", kid: "future-key") { _ in random(64) }
        // The key with the unknown curve has the bytes of the P-256 key. Thus the
        // signature is a valid P-256 signature by those bytes.
        case "unknown-curve":
            token = try Self.token(alg: "ES256K", kid: "k256-key", signature: Self.es256)
        case "unknown-curve-es256-header": token = try Self.esToken(kid: "k256-key")
        case "ed448-key":
            token = try Self.token(alg: "EdDSA", kid: "ed448-key") { _ in random(114) }
        case "ed448-key-ed448-header":
            token = try Self.token(alg: "Ed448", kid: "ed448-key") { _ in random(114) }
        case "malformed-key": token = try Self.rsToken(kid: "bad-rsa")
        case "key-without-type": token = try Self.rsToken(kid: "no-kty")
        case "oct-key": token = try Self.rsToken(kid: "oct-key")
        default: Issue.record("Unhandled entry")
        }
        let keys: [Any] = try Self.unusableEntries + Self.usableKeys()
        let (result, recorder) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: keys)
        // The SDK sends the JWKS request when the JWT library knows the token algorithm.
        let requests = [
            "akp-key-rs256-header", "unknown-curve-es256-header", "ed448-key", "malformed-key",
            "key-without-type", "oct-key",
        ]
        if requests.contains(entry) {
            #expect(recorder.allRequests.count == 1)
        }
    }

    @Test(arguments: [
        "p384-key", "p384-label", "missing-crv", "crv-lowercase", "kty-rsa", "kty-lowercase",
        "jwk-alg-es384", "jwk-alg-rs256", "jwk-alg-null", "jwk-use-enc", "jwk-use-null", "short-x",
        "long-y", "missing-y", "x-not-string", "x-not-base64url", "point-not-on-curve",
        "zero-point", "wrong-key", "duplicate-kid", "unknown-kid", "empty-key-set",
        "moved-coordinate-byte", "empty-kid", "ed25519-label", "p521-label",
        "p384-label-x-of-label-size", "p384-label-y-of-label-size",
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
        case "moved-coordinate-byte":
            // X has one byte of Y. The bytes X || Y are the bytes of the correct key.
            let moved = ["x": Self.encode(point.prefix(33)), "y": Self.encode(point.suffix(31))]
            keys.append(Self.ecJWK(overrides: moved))
        case "empty-kid":
            // The token and the key have the same empty `kid`.
            token = try Self.esToken(kid: "")
            keys.append(Self.ecJWK(kid: ""))
        case "ed25519-label": keys.append(Self.ecJWK(overrides: ["crv": "Ed25519"]))
        case "p521-label": keys.append(Self.ecJWK(overrides: ["crv": "P-521", "alg": nil]))
        case "p384-label-x-of-label-size", "p384-label-y-of-label-size":
            // The label is P-384. One coordinate has the size of that curve, and the other
            // coordinate does not. The bytes X || Y are the bytes of the correct P-256 key.
            let size = fault == "p384-label-x-of-label-size" ? 48 : 16
            let split: [String: Any?] = [
                "crv": "P-384", "x": Self.encode(point.prefix(size)),
                "y": Self.encode(point.suffix(64 - size)),
            ]
            keys.append(Self.ecJWK(overrides: split))
        default: Issue.record("Unhandled fault")
        }
        let (result, _) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: keys)
    }

    @Test(
        arguments: ["ES384", "ES512"],
        [
            "missing-crv", "crv-lowercase", "crv-of-other-curve", "kty-lowercase", "kty-okp",
            "jwk-use-enc", "short-x", "long-y", "missing-y", "x-not-string",
            "moved-coordinate-byte", "point-not-on-curve", "zero-point", "wrong-key",
            "duplicate-kid", "unknown-kid",
        ])
    func rejectsECDSATokenWithoutUsableKey(alg: String, fault: String) async throws {
        // The key has no `alg` member. Thus only the key itself can make the token invalid.
        let size = alg == "ES384" ? 48 : 66
        let key = Self.jwk(try Self.jwk(for: alg), ["alg": nil])
        let kid = try #require(key["kid"] as? String)
        let point = Data(
            alg == "ES384"
                ? Self.p384Key.publicKey.rawRepresentation
                : Self.p521Key.publicKey.rawRepresentation)
        var token = try Self.token(alg: alg, kid: kid, signature: Self.sign(alg))
        var overrides: [String: Any?] = [:]
        switch fault {
        case "missing-crv": overrides = ["crv": nil]
        case "crv-lowercase": overrides = ["crv": alg == "ES384" ? "p-384" : "p-521"]
        case "crv-of-other-curve": overrides = ["crv": alg == "ES384" ? "P-521" : "P-384"]
        case "kty-lowercase": overrides = ["kty": "ec"]
        case "kty-okp": overrides = ["kty": "OKP"]
        case "jwk-use-enc": overrides = ["use": "enc"]
        case "short-x": overrides = ["x": Self.encode(point.prefix(size).dropFirst())]
        case "long-y": overrides = ["y": Self.encode(Data([0]) + point.suffix(size))]
        case "missing-y": overrides = ["y": nil]
        case "x-not-string": overrides = ["x": 7]
        case "moved-coordinate-byte":
            // X has one byte of Y. The bytes X || Y are the bytes of the correct key.
            overrides = [
                "x": Self.encode(point.prefix(size + 1)), "y": Self.encode(point.suffix(size - 1)),
            ]
        case "point-not-on-curve":
            var y = Data(point.suffix(size))
            y[size - 1] ^= 1
            overrides = ["y": Self.encode(y)]
        case "zero-point":
            let zero = Self.encode(Data(count: size))
            overrides = ["x": zero, "y": zero]
        case "wrong-key":
            let other = Data(
                alg == "ES384"
                    ? P384.Signing.PrivateKey().publicKey.rawRepresentation
                    : P521.Signing.PrivateKey().publicKey.rawRepresentation)
            overrides = [
                "x": Self.encode(other.prefix(size)), "y": Self.encode(other.suffix(size)),
            ]
        case "duplicate-kid": break
        case "unknown-kid":
            token = try Self.token(alg: alg, kid: "unknown", signature: Self.sign(alg))
        default: Issue.record("Unhandled fault")
        }
        var keys: [Any] = [try Self.rsaJWK(), Self.ecJWK(), Self.jwk(key, overrides)]
        if fault == "duplicate-kid" {
            keys.append(key)
        }
        let (result, _) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: keys)
    }

    @Test(arguments: [
        "missing-crv", "crv-lowercase", "crv-ed448", "crv-x25519", "kty-lowercase", "kty-ec",
        "jwk-use-enc", "missing-x", "short-x", "long-x", "x-not-string", "wrong-key",
        "duplicate-kid", "unknown-kid",
    ])
    func rejectsEdDSATokenWithoutUsableKey(fault: String) async throws {
        // The key has no `alg` member. Thus only the key itself can make the token invalid.
        let alg = "EdDSA"
        let key = Self.jwk(Self.okpJWK, ["alg": nil])
        let x = Data(Self.edKey.publicKey.rawRepresentation)
        var token = try Self.token(alg: alg, kid: "okp-key", signature: Self.sign(alg))
        var overrides: [String: Any?] = [:]
        switch fault {
        case "missing-crv": overrides = ["crv": nil]
        case "crv-lowercase": overrides = ["crv": "ed25519"]
        case "crv-ed448": overrides = ["crv": "Ed448"]
        case "crv-x25519": overrides = ["crv": "X25519"]
        case "kty-lowercase": overrides = ["kty": "okp"]
        case "kty-ec": overrides = ["kty": "EC"]
        case "jwk-use-enc": overrides = ["use": "enc"]
        case "missing-x": overrides = ["x": nil]
        case "short-x": overrides = ["x": Self.encode(x.dropLast())]
        case "long-x": overrides = ["x": Self.encode(x + [0])]
        case "x-not-string": overrides = ["x": 7]
        case "wrong-key":
            let other = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
            overrides = ["x": Self.encode(other)]
        case "duplicate-kid": break
        case "unknown-kid":
            token = try Self.token(alg: alg, kid: "unknown", signature: Self.sign(alg))
        default: Issue.record("Unhandled fault")
        }
        var keys: [Any] = [try Self.rsaJWK(), Self.ecJWK(), Self.jwk(key, overrides)]
        if fault == "duplicate-kid" {
            keys.append(key)
        }
        let (result, _) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: keys)
    }

    @Test(arguments: [
        "unknown-kid", "kty-lowercase", "jwk-alg-es256", "jwk-alg-ps256", "jwk-alg-null",
        "jwk-use-enc", "missing-n", "n-not-string", "missing-e", "empty-kid",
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
        case "empty-kid":
            // The token and the key have the same empty `kid`.
            token = try Self.rsToken(kid: "")
            rsa["kid"] = ""
        default: Issue.record("Unhandled fault")
        }
        let (result, _) = try await Self.authenticate(token, keys: [Self.ecJWK(), rsa])
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: [Self.ecJWK(), rsa])
    }

    @Test(arguments: ["RS256", "PS256"], ["key-with-alg", "key-without-alg"])
    func rejectsRSAKeyBelow2048Bits(alg: String, keySet: String) async throws {
        // The JWT library does not import an RSA key of less than 2048 bits. The token has
        // a valid signature by a key of 1024 bits that the JWKS publishes.
        let small = try RSAKey(bits: 1024)
        #expect(small.modulus.count == 128)
        let scheme = try #require(Self.rsaSchemes[alg])
        let token = try Self.token(alg: alg, kid: "small-key") { try small.signature($0, scheme) }
        let published = try Self.rsaJWK(kid: "small-key", key: .success(small))
        let keys: [Any] = [
            Self.jwk(published, ["alg": keySet == "key-with-alg" ? alg : nil]), try Self.rsaJWK(),
            Self.ecJWK(),
        ]
        let (result, recorder) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        #expect(recorder.allRequests.count == 1)
        try await Self.expectInvalidJWTError(token, keys: keys)
        // The key of 2048 bits in the same key set still verifies its token.
        let (other, _) = try await Self.authenticate(try Self.rsToken(), keys: keys)
        #expect(other.authenticated)
    }

    @Test(arguments: [33, 34])
    func rsaKeyNeedsPublicExponentOfAtMost33Bits(bits: Int) async throws {
        // The JWT library does not import an RSA key whose public exponent has more than
        // 33 bits. Each key has 2048 bits. The token has a valid signature by the key that
        // the JWKS publishes.
        let vector = bits == 33 ? Self.rsaExponent33Vector : Self.rsaExponent34Vector
        let modulus = try #require(HelperSupport.base64URLDecode(vector.n))
        #expect(modulus.count == 256 && modulus.first != 0)
        #expect(
            HelperSupport.base64URLDecode(vector.e) == Data([bits == 33 ? 1 : 2, 0, 0, 0, 1]))
        // The two vectors have the same header and the same claims. The Security framework
        // verifies the static signature with the public key of the vector. Thus the
        // signature is valid.
        let input =
            Self.encode(Data(Self.exponentTokenHeader.utf8)) + "."
            + Self.encode(Data(Self.exponentTokenClaims.utf8))
        let isValid = try vector.isValidSignature(of: Data(input.utf8))
        try #require(isValid, "The static signature is not a signature by the static key.")
        let token = input + "." + vector.signature
        let published = Self.jwk(
            try Self.rsaJWK(kid: "exponent-key"), ["n": vector.n, "e": vector.e])
        for jwk in [published, Self.jwk(published, ["alg": nil])] {
            let keys: [Any] = [jwk, try Self.rsaJWK(), Self.ecJWK()]
            let (result, recorder) = try await Self.authenticate(token, keys: keys)
            #expect(recorder.allRequests.count == 1)
            if bits == 33 {
                #expect(result.authenticated)
                #expect(result.sessionId == "session_123")
            } else {
                Self.expectInvalid(result)
                try await Self.expectInvalidJWTError(token, keys: keys)
            }
            // The other RSA key in the same key set still verifies its token.
            let (other, _) = try await Self.authenticate(try Self.rsToken(), keys: keys)
            #expect(other.authenticated)
        }
    }

    @Test(arguments: ["rsa-n", "ec-x", "ec-y", "okp-x"])
    func rejectsKeyMemberInStandardBase64Alphabet(member: String) async throws {
        // The JWT library reads the key data of a JWKS key only in the base64url alphabet.
        // The member has `+` and `/` in the place of `-` and `_`. The token has a valid
        // signature by the key.
        let differs = { (text: String) in text.contains("-") || text.contains("_") }
        let name = String(member.suffix(1))
        var key: [String: Any] = [:]
        var token = ""
        switch member {
        case "rsa-n":
            // Almost all moduli of 3072 bits have one of the two characters. Use the key of
            // the suite. Make at most 4 more keys if its modulus has none.
            var pair = try Self.rsa3072Key.get()
            for _ in 0..<4 where !differs(Self.encode(pair.modulus)) {
                pair = try RSAKey(bits: 3072)
            }
            try #require(
                differs(Self.encode(pair.modulus)),
                "No modulus of 5 RSA keys has a `-` or `_` character in base64url.")
            key = try Self.rsaJWK(kid: "key", key: .success(pair))
            token = try Self.token(alg: "RS256", kid: "key") {
                try pair.signature($0, .rsaSignatureMessagePKCS1v15SHA256)
            }
        case "ec-x", "ec-y":
            // Make keys until the coordinate has one of the two characters.
            let pair = try #require(
                (0..<100).lazy.map { _ in P256.Signing.PrivateKey() }.first {
                    differs(Self.ecJWK(key: $0)[name] as? String ?? "")
                })
            key = Self.ecJWK(kid: "key", key: pair)
            token = try Self.token(alg: "ES256", kid: "key") {
                try pair.signature(for: $0).rawRepresentation
            }
        case "okp-x":
            // Make keys until the public key has one of the two characters.
            let pair = try #require(
                (0..<100).lazy.map { _ in Curve25519.Signing.PrivateKey() }.first {
                    differs(Self.encode($0.publicKey.rawRepresentation))
                })
            let x = Self.encode(pair.publicKey.rawRepresentation)
            key = Self.jwk(Self.okpJWK, ["kid": "key", "x": x])
            token = try Self.token(alg: "EdDSA", kid: "key") { try pair.signature(for: $0) }
        default: Issue.record("Unhandled member")
        }
        let value = try #require(key[name] as? String)
        let standard = value.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        try #require(standard != value)
        // With the base64url member, the token verifies. Thus only the alphabet makes the
        // token invalid.
        let others: [Any] = [try Self.rsaJWK(), Self.ecJWK()]
        let (control, _) = try await Self.authenticate(token, keys: others + [key])
        #expect(control.authenticated)
        for published in [key, Self.jwk(key, ["alg": nil])] {
            let keys = others + [Self.jwk(published, [name: standard])]
            let (result, recorder) = try await Self.authenticate(token, keys: keys)
            Self.expectInvalid(result)
            #expect(recorder.allRequests.count == 1)
            try await Self.expectInvalidJWTError(token, keys: keys)
            // A different key in the same key set still verifies its token.
            let (other, _) = try await Self.authenticate(try Self.esToken(), keys: keys)
            #expect(other.authenticated)
        }
    }

    @Test(arguments: ["rsa-n", "rsa-e", "ec-x", "ec-y", "okp-x"])
    func rejectsKeyMemberWithMorePaddingThanBase64Needs(member: String) async throws {
        // The JWT library reads the key data of a JWKS key with no `=` character, and with
        // the `=` characters that base64 needs. It does not read key data that ends with
        // more `=` characters. The token has a valid signature by the key.
        let name = String(member.suffix(1))
        let alg = member.hasPrefix("rsa") ? "RS256" : member.hasPrefix("ec") ? "ES256" : "EdDSA"
        let key = Self.jwk(try Self.jwk(for: alg), ["kid": "key"])
        let token = try Self.token(alg: alg, kid: "key", signature: Self.sign(alg))
        let value = try #require(key[name] as? String)
        // The number of `=` characters that base64 needs for the member.
        let needed = (4 - value.count % 4) % 4
        let padded = { (count: Int) in
            Self.jwk(key, [name: value + String(repeating: "=", count: count)])
        }
        // With no `=` character, and with the number that base64 needs, the token verifies.
        // Thus only the surplus makes the token invalid.
        let others: [Any] = [try Self.rsaJWK(), Self.ecJWK()]
        for count in Set([0, needed]) {
            let (control, _) = try await Self.authenticate(token, keys: others + [padded(count)])
            #expect(control.authenticated)
        }
        // The member has one `=` character more than base64 needs, or four more. With four
        // more, the number of characters is a multiple of four.
        for surplus in [1, 4] {
            let key = padded(needed + surplus)
            for published in [key, Self.jwk(key, ["alg": nil])] {
                let keys = others + [published]
                let (result, recorder) = try await Self.authenticate(token, keys: keys)
                Self.expectInvalid(result)
                #expect(recorder.allRequests.count == 1)
                try await Self.expectInvalidJWTError(token, keys: keys)
                // A different key in the same key set still verifies its token.
                let (other, _) = try await Self.authenticate(try Self.esToken(), keys: keys)
                #expect(other.authenticated)
            }
        }
    }

    @Test(arguments: ["secp256k1", "Ed448", "X25519", "p-256", ""])
    func rejectsRSAKeyWithCurveNameThatLibraryDoesNotKnow(crv: String) async throws {
        // An RSA key has no curve. But the JWT library reads the `crv` member of each key.
        // It does not import a key with a curve name that it does not know. The token has
        // a valid signature by the key.
        let token = try Self.rsToken()
        let published = try Self.rsaJWK()
        // With a curve name that the library knows, the token verifies. Thus only the
        // unknown name makes the token invalid.
        let (control, _) = try await Self.authenticate(
            token, keys: [Self.jwk(published, ["crv": "P-256"])])
        #expect(control.authenticated)
        for jwk in [published, Self.jwk(published, ["alg": nil])] {
            let keys: [Any] = [Self.jwk(jwk, ["crv": crv]), Self.ecJWK()]
            let (result, recorder) = try await Self.authenticate(token, keys: keys)
            Self.expectInvalid(result)
            #expect(recorder.allRequests.count == 1)
            try await Self.expectInvalidJWTError(token, keys: keys)
            // The EC key in the same key set still verifies its token.
            let (other, _) = try await Self.authenticate(try Self.esToken(), keys: keys)
            #expect(other.authenticated)
        }
    }

    // MARK: - Signature form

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
        try await Self.expectInvalidJWTError(token, keys: [try Self.rsaJWK(), Self.ecJWK()])
    }

    @Test(
        arguments: ["ES384", "ES512"],
        [
            "tampered", "empty", "one-byte-short", "one-byte-long", "leading-zero", "der", "twice",
            "r-and-s-swapped", "all-zero", "r-zero", "s-zero", "other-key", "other-hash",
            "es256-signature", "rsa-signature",
        ])
    func rejectsInvalidECDSASignatures(alg: String, form: String) async throws {
        // The key has no `alg` member. Thus only the signature can make the token invalid.
        let size = alg == "ES384" ? 48 : 66
        let key = Self.jwk(try Self.jwk(for: alg), ["alg": nil])
        let kid = try #require(key["kid"] as? String)
        let token = try Self.token(alg: alg, kid: kid) { input in
            let good = try Self.sign(alg)(input)
            switch form {
            case "tampered":
                var signature = good
                signature[2 * size - 1] ^= 1
                return signature
            case "empty": return Data()
            case "one-byte-short": return good.dropLast()
            case "one-byte-long": return good + [0]
            case "leading-zero": return Data([0]) + good
            case "der":
                return try alg == "ES384"
                    ? Self.p384Key.signature(for: input).derRepresentation
                    : Self.p521Key.signature(for: input).derRepresentation
            case "twice": return good + good
            case "r-and-s-swapped": return good.suffix(size) + good.prefix(size)
            case "all-zero": return Data(count: 2 * size)
            case "r-zero": return Data(count: size) + good.suffix(size)
            case "s-zero": return good.prefix(size) + Data(count: size)
            case "other-key":
                return try alg == "ES384"
                    ? P384.Signing.PrivateKey().signature(for: input).rawRepresentation
                    : P521.Signing.PrivateKey().signature(for: input).rawRepresentation
            case "other-hash":
                // The correct key signs a hash that is not the hash of the curve.
                let digest = SHA256.hash(data: input)
                return try alg == "ES384"
                    ? Self.p384Key.signature(for: digest).rawRepresentation
                    : Self.p521Key.signature(for: digest).rawRepresentation
            case "es256-signature": return try Self.es256(input)
            case "rsa-signature": return try Self.rs256(input)
            default:
                Issue.record("Unhandled form")
                return good
            }
        }
        let keys: [Any] = [try Self.rsaJWK(), Self.ecJWK(), key]
        let (result, _) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: keys)
    }

    @Test(arguments: [
        "tampered", "empty", "one-byte-short", "one-byte-long", "leading-zero", "twice",
        "all-zero", "other-key", "es256-signature", "rsa-signature",
    ])
    func rejectsInvalidEdDSASignatures(form: String) async throws {
        // The key has no `alg` member. Thus only the signature can make the token invalid.
        let token = try Self.token(alg: "EdDSA", kid: "okp-key") { input in
            let good = try Self.sign("EdDSA")(input)
            switch form {
            case "tampered":
                var signature = good
                signature[63] ^= 1
                return signature
            case "empty": return Data()
            case "one-byte-short": return good.dropLast()
            case "one-byte-long": return good + [0]
            case "leading-zero": return Data([0]) + good
            case "twice": return good + good
            case "all-zero": return Data(count: 64)
            case "other-key": return try Curve25519.Signing.PrivateKey().signature(for: input)
            // An ES256 signature has the size of an Ed25519 signature.
            case "es256-signature": return try Self.es256(input)
            case "rsa-signature": return try Self.rs256(input)
            default:
                Issue.record("Unhandled form")
                return good
            }
        }
        let keys: [Any] = [try Self.rsaJWK(), Self.ecJWK(), Self.jwk(Self.okpJWK, ["alg": nil])]
        let (result, _) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: keys)
    }

    @Test(
        arguments: ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
        [
            "tampered", "one-byte-short", "one-byte-long", "leading-zero", "other-scheme",
            "other-hash", "other-key", "es256-signature",
        ])
    func rejectsInvalidRSASignatures(alg: String, form: String) async throws {
        // The key has no `alg` member, and the JWT library accepts each of these algorithms
        // for an RSA key. Thus only the signature can make the token invalid.
        let other = try Self.rsa3072Key.get()
        let scheme = try #require(Self.rsaSchemes[alg])
        let family = String(alg.prefix(2))
        let number = String(alg.dropFirst(2))
        let token = try Self.token(alg: alg, kid: "rsa-key") { input in
            let good = try Self.sign(alg)(input)
            switch form {
            case "tampered":
                var signature = good
                signature[255] ^= 1
                return signature
            case "one-byte-short": return good.dropLast()
            case "one-byte-long": return good + [0]
            case "leading-zero": return Data([0]) + good
            // A valid signature by the correct key with the other scheme and the same hash.
            case "other-scheme":
                return try Self.sign((family == "RS" ? "PS" : "RS") + number)(input)
            // A valid signature by the correct key with the same scheme and a different hash.
            case "other-hash":
                return try Self.sign(family + (number == "256" ? "384" : "256"))(input)
            case "other-key": return try other.signature(input, scheme)
            case "es256-signature": return try Self.es256(input)
            default:
                Issue.record("Unhandled form")
                return good
            }
        }
        let keys: [Any] = [Self.ecJWK(), Self.jwk(try Self.rsaJWK(), ["alg": nil])]
        let (result, _) = try await Self.authenticate(token, keys: keys)
        Self.expectInvalid(result)
        try await Self.expectInvalidJWTError(token, keys: keys)
    }

    @Test(arguments: ["first-zero-byte-removed", "signature-plus-modulus"])
    func rejectsOtherByteFormOfValidRS256Signature(form: String) async throws {
        // An RSA signature is a number. The signature of the token is a different byte form
        // of the number of a valid signature. The JWT library accepts only the form of
        // RFC 8017 section 8.2.2: the size of the modulus, and a value below the modulus.
        // Each test run makes the key. Between 1 in 256 and 1 in 128 of its signatures start
        // with a zero byte. For a typical key, the sum with the modulus has the size of the
        // modulus for about 1 signature in 3. That part is smaller when the modulus is larger.
        let key = try Self.rsa3072Key.get()
        let modulus = [UInt8](key.modulus)
        let otherForm = { (signature: Data) -> Data? in
            if form == "first-zero-byte-removed" {
                // The same number in one byte less.
                return signature.first == 0 ? signature.dropFirst() : nil
            }
            // The sum of the signature and the modulus. Nil when the sum needs one more byte.
            var sum = [UInt8](signature)
            var carry = 0
            for index in sum.indices.reversed() {
                let value = Int(sum[index]) + Int(modulus[index]) + carry
                sum[index] = UInt8(truncatingIfNeeded: value)
                carry = value >> 8
            }
            return carry == 0 ? Data(sum) : nil
        }
        // Sign tokens with a different `jti` until a signature has the other form.
        var tokens: (valid: String, other: String)?
        for jti in 0..<5000 where tokens == nil {
            let valid = try Self.token(
                alg: "RS256", kid: "rsa-key", claims: Self.claims(["jti": "\(jti)"])
            ) { try key.signature($0, .rsaSignatureMessagePKCS1v15SHA256) }
            var parts = valid.components(separatedBy: ".")
            let signature = try #require(HelperSupport.base64URLDecode(parts[2]))
            try #require(signature.count == modulus.count)
            guard let other = otherForm(signature) else { continue }
            parts[2] = Self.encode(other)
            tokens = (valid, parts.joined(separator: "."))
        }
        let (valid, other) = try #require(
            tokens, "No signature of 5000 tokens has the other byte form.")
        let published = try Self.rsaJWK(key: Self.rsa3072Key)
        for jwk in [published, Self.jwk(published, ["alg": nil])] {
            let keys: [Any] = [Self.ecJWK(), jwk]
            // The standard form of the same signature verifies. Thus only the byte form
            // makes the token invalid.
            let (control, _) = try await Self.authenticate(valid, keys: keys)
            #expect(control.authenticated)
            let (result, recorder) = try await Self.authenticate(other, keys: keys)
            Self.expectInvalid(result)
            #expect(recorder.allRequests.count == 1)
            try await Self.expectInvalidJWTError(other, keys: keys)
        }
    }

    @Test(arguments: [
        "salt-of-hash-size", "no-salt", "salt-of-20-bytes", "longest-salt", "mgf1-sha1",
    ])
    func ps256TokenNeedsSaltOfHashSizeAndMGF1WithSameHash(form: String) async throws {
        // The test makes the EMSA-PSS block itself and signs it with the raw RSA operation.
        let key = try Self.rsaKey.get()
        let saltSize = ["salt-of-hash-size": 32, "mgf1-sha1": 32, "salt-of-20-bytes": 20][form]
        let token = try Self.token(alg: "PS256", kid: "rsa-key") { input in
            let size = key.modulus.count
            let hash = Data(SHA256.hash(data: input))
            let saltSize = saltSize ?? (form == "no-salt" ? 0 : size - hash.count - 2)
            let salt = Data((0..<saltSize).map { _ in UInt8.random(in: .min ... .max) })
            let h = Data(SHA256.hash(data: Data(count: 8) + hash + salt))
            var db = Data(count: size - saltSize - hash.count - 2) + [1] + salt
            var mask = Data()
            var counter: UInt32 = 0
            while mask.count < db.count {
                let seed = h + withUnsafeBytes(of: counter.bigEndian) { Data($0) }
                mask +=
                    form == "mgf1-sha1"
                    ? Data(Insecure.SHA1.hash(data: seed)) : Data(SHA256.hash(data: seed))
                counter += 1
            }
            for index in db.indices {
                db[index] ^= mask[index]
            }
            db[0] &= 0x7f
            return try key.signature(db + h + [0xbc], .rsaSignatureRaw)
        }
        let (result, _) = try await Self.authenticate(
            token, keys: [Self.jwk(try Self.rsaJWK(), ["alg": nil])])
        #expect(result.authenticated == (form == "salt-of-hash-size"))
        if form != "salt-of-hash-size" {
            Self.expectInvalid(result)
        }
    }

    // MARK: - Checks that do not depend on the algorithm

    @Test(arguments: [
        "agent-token", "widget-token", "missing-sid", "missing-exp", "missing-sub", "future-nbf",
        "critical-header", "key-in-header", "certificate-in-header", "tampered-payload",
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
        case "certificate-in-header":
            // The token supplies a certificate and a certificate URL for its own key.
            header = [
                "x5c": [Self.otherECKey.publicKey.derRepresentation.base64EncodedString()],
                "x5u": "https://attacker.example.test/certificate.pem",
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
