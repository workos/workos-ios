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
        .library(name: "WorkOS", targets: ["WorkOS"])
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.1.0"),
        .package(url: "https://github.com/vapor/jwt-kit.git", from: "5.9.0"),
    ],
    targets: [
        .target(name: "WorkOS", dependencies: [.product(name: "JWTKit", package: "jwt-kit")]),
        .testTarget(name: "WorkOSTests", dependencies: ["WorkOS"]),
    ],
    swiftLanguageModes: [.v5]
)
