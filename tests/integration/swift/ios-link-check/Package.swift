// swift-tools-version: 5.9
//
// Builds a dynamic library against the Swift SDK for iOS. Unlike building
// the SDK alone, linking a dynamic library resolves every symbol: the SDK's,
// fasten-core's static library's, and the system libraries they need. A
// missing one fails here instead of in an app. Needs
// swift/CFastenCore.xcframework (swift/scripts/build-xcframework.sh).
import PackageDescription

let package = Package(
    name: "ios-link-check",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "LinkCheck", type: .dynamic, targets: ["LinkCheck"]),
    ],
    dependencies: [
        .package(path: "../../../../swift"),
    ],
    targets: [
        .target(
            name: "LinkCheck",
            dependencies: [.product(name: "Fasten", package: "swift")],
            path: "Sources/LinkCheck"
        ),
    ]
)
