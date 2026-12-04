// swift-tools-version: 5.9
//
// The stores are fasten-core's, linked in as a static library, imported as
// the module CFastenCore on every platform.
//
// On Linux, build the library and pass its directory to the linker (from
// the repo root):
//      (cd fasten-core && cargo build --release --no-default-features --features sqlite)
//      mkdir -p swift/.core && cp fasten-core/target/release/libfasten_core.a swift/.core/
//      cd swift && swift build -Xlinker -L"$PWD/.core"
// The directory holds only the .a, so the linker cannot pick the shared library.
//
// On macOS (building for macOS or iOS), build swift/CFastenCore.xcframework
// first, which needs Xcode and rustup:
//      swift/scripts/build-xcframework.sh
import PackageDescription

#if os(Linux)
// fasten-core's C header as a Swift module; the caller passes -L<dir>.
let core: Target = .systemLibrary(name: "CFastenCore", path: "Sources/CFastenCore")
#else
let core: Target = .binaryTarget(name: "CFastenCore", path: "CFastenCore.xcframework")
#endif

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
        core,
        .target(
            name: "Fasten",
            dependencies: ["CFastenCore"],
            path: "Sources/Fasten",
            linkerSettings: [
                // What the Rust static library needs from the system.
                .linkedLibrary("m", .when(platforms: [.linux])),
                .linkedLibrary("pthread", .when(platforms: [.linux])),
                .linkedLibrary("dl", .when(platforms: [.linux])),
                .linkedLibrary("rt", .when(platforms: [.linux])),
                .linkedLibrary("util", .when(platforms: [.linux])),
                .linkedLibrary("gcc_s", .when(platforms: [.linux])),
                // rustc's native-static-libs for the Apple targets.
                .linkedFramework("CoreFoundation", .when(platforms: [.macOS, .iOS])),
                .linkedLibrary("iconv", .when(platforms: [.macOS, .iOS])),
            ]
        ),
        .testTarget(
            name: "FastenTests",
            dependencies: ["Fasten"],
            path: "Tests/FastenTests"
        ),
    ]
)
