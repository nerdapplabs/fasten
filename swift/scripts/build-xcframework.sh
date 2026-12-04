#!/bin/sh
# Build fasten-core (SQLite only) as a static library for every Apple
# platform the package supports, and package it as swift/CFastenCore.xcframework,
# which Package.swift links on Apple platforms. Run on macOS with Xcode and
# rustup, from anywhere in the repo:
#
#     swift/scripts/build-xcframework.sh
#
# Each slice is one platform: macOS (arm64 + x86_64), iOS devices (arm64) and
# the iOS simulator (arm64 + x86_64). Slices with two architectures are
# joined with lipo, since an XCFramework holds one library per platform.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
core="$root/fasten-core"
out="$root/swift/CFastenCore.xcframework"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The deployment targets match Package.swift's platforms, so the library
# needs nothing newer than the package does.
export MACOSX_DEPLOYMENT_TARGET=13.0
export IPHONEOS_DEPLOYMENT_TARGET=16.0

targets="aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios"
cd "$core"
# rustup reads the toolchain from rust-toolchain.toml in the repo root.
rustup target add $targets
for t in $targets; do
    cargo build --release --locked --no-default-features --features sqlite --target "$t"
done
# What the static library needs from the system, for the log; Package.swift
# links these on Apple platforms.
cargo rustc --release --locked --no-default-features --features sqlite --lib \
    --crate-type staticlib --target aarch64-apple-ios -- --print native-static-libs 2>&1 \
    | grep native-static-libs || true

lib() { echo "$core/target/$1/release/libfasten_core.a"; }
mkdir -p "$work/macos" "$work/ios" "$work/ios-sim" "$work/headers"
lipo -create "$(lib aarch64-apple-darwin)" "$(lib x86_64-apple-darwin)" -output "$work/macos/libfasten_core.a"
cp "$(lib aarch64-apple-ios)" "$work/ios/libfasten_core.a"
lipo -create "$(lib aarch64-apple-ios-sim)" "$(lib x86_64-apple-ios)" -output "$work/ios-sim/libfasten_core.a"

# The same module name as the Linux system library, so `import CFastenCore`
# is the same on every platform.
cp "$core/include/fasten_core.h" "$work/headers/"
cat > "$work/headers/module.modulemap" <<'EOF'
module CFastenCore {
    header "fasten_core.h"
    export *
}
EOF

rm -rf "$out"
xcodebuild -create-xcframework \
    -library "$work/macos/libfasten_core.a" -headers "$work/headers" \
    -library "$work/ios/libfasten_core.a" -headers "$work/headers" \
    -library "$work/ios-sim/libfasten_core.a" -headers "$work/headers" \
    -output "$out"
echo "built $out"
