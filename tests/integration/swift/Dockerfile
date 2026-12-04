# Swift integration smoke. Build context = fasten repo root.
#
# Same Swift release as fasten-swift.yml. The repo layout is kept so the
# smoke's path dependency on swift/ resolves.

# The SDK links fasten-core statically. Built on bullseye, whose glibc is
# older than the Swift image's, so the library links there.
FROM rust:1.90-bullseye AS core
WORKDIR /workspace
COPY rust-toolchain.toml ./
COPY fasten-core/Cargo.toml fasten-core/Cargo.lock fasten-core/
COPY fasten-core/src/ fasten-core/src/
COPY fasten-core/include/ fasten-core/include/
RUN cd fasten-core && cargo build --release --locked --no-default-features --features sqlite

FROM swift:5.10.1 AS build
WORKDIR /workspace
COPY swift/Package.swift swift/
COPY swift/Sources/ swift/Sources/
COPY fasten-core/include/ fasten-core/include/
COPY --from=core /workspace/fasten-core/target/release/libfasten_core.a /core/
COPY tests/integration/swift/ tests/integration/swift/

RUN cd tests/integration/swift/smoke && swift build -c release --product smoke -Xlinker -L/core

FROM swift:5.10.1-slim
COPY --from=build /workspace/tests/integration/swift/smoke/.build/release/smoke /smoke
CMD ["/smoke"]
