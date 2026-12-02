# Swift integration smoke. Build context = fasten repo root.
#
# Same Swift release as fasten-swift.yml. The repo layout is kept so the
# smoke's path dependency on swift/ resolves.
FROM swift:5.10.1 AS build

RUN apt-get update && apt-get install -y --no-install-recommends libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY swift/Package.swift swift/
COPY swift/Sources/ swift/Sources/
COPY tests/integration/swift/ tests/integration/swift/

RUN cd tests/integration/swift/smoke && swift build -c release --product smoke

FROM swift:5.10.1-slim
RUN apt-get update && apt-get install -y --no-install-recommends libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /workspace/tests/integration/swift/smoke/.build/release/smoke /smoke
CMD ["/smoke"]
