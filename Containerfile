# Multi-stage build for cipherdeck-server (compatible with Docker and Podman)
FROM docker.io/library/rust:1-slim-bookworm AS builder

WORKDIR /build

# Cache dependency compilation first
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && \
    echo "fn main() {}" > src/main.rs && \
    cargo build --release --locked 2>/dev/null || cargo build --release && \
    rm -rf src

# Build the actual binary
COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM docker.io/library/debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/Smiley-McSmiles/cipherdeck-server"
LABEL org.opencontainers.image.description="Fast, lightweight, zero-knowledge Linux backend for syncing encrypted .cdeck vaults"
LABEL org.opencontainers.image.licenses="MIT"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 cipherdeck && \
    useradd --system --uid 10001 --gid cipherdeck --home-dir /data --shell /usr/sbin/nologin cipherdeck && \
    mkdir -p /data /etc/cipherdeck && \
    chown -R cipherdeck:cipherdeck /data /etc/cipherdeck

COPY --from=builder /build/target/release/cipherdeck-server /usr/local/bin/cipherdeck-server

ENV CIPHERDECK_LISTEN=0.0.0.0:8443
ENV CIPHERDECK_DATA_DIR=/data
ENV CIPHERDECK_LOG_LEVEL=info

VOLUME ["/data"]
EXPOSE 8443

USER cipherdeck:cipherdeck
ENTRYPOINT ["/usr/local/bin/cipherdeck-server"]
CMD ["serve"]
