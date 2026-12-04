// swift-tools-version: 5.9
//
// The stores are fasten-core's, linked in as a static library. Build it, then
// build against it (from the repo root):
//      (cd fasten-core && cargo build --release --no-default-features --features sqlite)
//      mkdir -p swift/.core && cp fasten-core/target/release/libfasten_core.a swift/.core/
//      cd swift && swift build -Xlinker -L"$PWD/.core"
//
// The directory holds only the .a, so the linker cannot pick the shared library.
import PackageDescription

let package = Package(
    name: "fasten",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        .library(name: "Fasten", targets: ["Fasten"]),
    ],
    targets: [
        // fasten-core's C header as a Swift module; the caller passes
        // -L<dir> for libfasten_core.a.
        .systemLibrary(
            name: "CFastenCore",
            path: "Sources/CFastenCore"
        ),
        .target(
            name: "Fasten",
            dependencies: ["CFastenCore"],
            path: "Sources/Fasten",
            linkerSettings: [
                // What the Rust static library needs from the C runtime.
                .linkedLibrary("m", .when(platforms: [.linux])),
                .linkedLibrary("pthread", .when(platforms: [.linux])),
                .linkedLibrary("dl", .when(platforms: [.linux])),
                .linkedLibrary("rt", .when(platforms: [.linux])),
                .linkedLibrary("util", .when(platforms: [.linux])),
                .linkedLibrary("gcc_s", .when(platforms: [.linux])),
            ]
        ),
        .testTarget(
            name: "FastenTests",
            dependencies: ["Fasten"],
            path: "Tests/FastenTests"
        ),
    ]
)
