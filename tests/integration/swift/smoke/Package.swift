// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "fasten-itest",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(path: "../../../../swift"),
    ],
    targets: [
        .executableTarget(
            name: "smoke",
            dependencies: [.product(name: "Fasten", package: "swift")],
            path: "Sources/smoke"
        ),
    ]
)
