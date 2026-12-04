// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "WorkOS",
    platforms: [
        .iOS(.v16),
        .macCatalyst(.v16),
        .macOS(.v13),
        .watchOS(.v9),
        .tvOS(.v16),
        .visionOS(.v1),
    ],
    products: [
        .library(name: "WorkOS", targets: ["WorkOS"]),
        .library(name: "WorkOSAuthKit", targets: ["WorkOSAuthKit"]),
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.1.0"),
        .package(url: "https://github.com/vapor/jwt-kit.git", from: "5.9.0"),
    ],
    targets: [
        .target(name: "WorkOS", dependencies: [.product(name: "JWTKit", package: "jwt-kit")]),
        .testTarget(name: "WorkOSTests", dependencies: ["WorkOS"]),
        // Native sign-in for apps: the web authentication session, the
        // persisted PKCE state, and Keychain-backed stores. Separate from the
        // core so an app that only calls the API does not link it.
        .target(name: "WorkOSAuthKit", dependencies: ["WorkOS"]),
        .testTarget(name: "WorkOSAuthKitTests", dependencies: ["WorkOSAuthKit", "WorkOS"]),
    ],
    swiftLanguageModes: [.v5]
)
