# Node integration smoke. Build context = fasten repo root.
# emit and register run in the native addon, built here for musl.
FROM rust:1.90-alpine@sha256:b4b54b176a74db7e5c68fdfe6029be39a02ccbcfe72b6e5a3e18e2c61b57ae26 AS addon
RUN apk add --no-cache musl-dev perl make linux-headers
COPY fasten-core/ /workspace/fasten-core/
COPY js/native/ /workspace/js/native/
WORKDIR /workspace/js/native
# A Rust cdylib on musl needs the C runtime linked dynamically.
RUN RUSTFLAGS='-C target-feature=-crt-static' cargo build --release --locked

FROM node:24-alpine

WORKDIR /workspace

# SDK source goes side-by-side; rewrite the file: dependency to point at it.
COPY js/ /workspace/sdk-js/
COPY tests/integration/node/ /workspace/test/
COPY --from=addon /workspace/js/native/target/release/libfasten_js_native.so /workspace/fasten.node
ENV FASTEN_NATIVE_ADDON=/workspace/fasten.node

RUN cd /workspace/test \
    && sed -i 's|file:../../../js|file:../sdk-js|' package.json \
    && npm install --no-audit --no-fund --silent

CMD ["node", "/workspace/test/smoke.mjs"]
