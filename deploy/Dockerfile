# Build stage
FROM rust:1.85-slim-bookworm AS builder
WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY config ./config
COPY docs ./docs
COPY README.md SECURITY.md ./

RUN cargo build --release -p parachat-server -p parachat-client \
    && strip target/release/parachat-server target/release/parachat

# Runtime stage
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /var/lib/parachat --shell /usr/sbin/nologin parachat \
    && mkdir -p /var/lib/parachat /etc/parachat \
    && chown -R parachat:parachat /var/lib/parachat

COPY --from=builder /build/target/release/parachat-server /usr/local/bin/
COPY --from=builder /build/target/release/parachat /usr/local/bin/
COPY deploy/docker/server.toml /etc/parachat/server.toml

USER parachat
WORKDIR /var/lib/parachat
EXPOSE 8080
VOLUME ["/var/lib/parachat"]

ENTRYPOINT ["/usr/local/bin/parachat-server"]
CMD ["--config", "/etc/parachat/server.toml"]
