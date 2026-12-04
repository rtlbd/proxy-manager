# syntax=docker/dockerfile:1

ARG RUST_VERSION=1.100
ARG NODE_VERSION=24
ARG DEBIAN_RELEASE=bookworm

# === Stage 1: Web UI build ===
FROM node:${NODE_VERSION}-alpine AS web-builder
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY web/ .
RUN npm run build

# === Stage 2: Rust toolchain + cargo-chef ===
# The builder must use the same Debian release as the runtime image (glibc).
FROM rust:${RUST_VERSION}-slim-${DEBIAN_RELEASE} AS chef
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang pkg-config libssl-dev perl make \
    && rm -rf /var/lib/apt/lists/*
RUN cargo install cargo-chef --version 0.1.78 --locked
WORKDIR /app

# === Stage 3: Dependency recipe ===
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

# === Stage 4: Build ===
FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
# Dependencies only: this layer stays cached until Cargo.toml/Cargo.lock change.
RUN cargo chef cook --release --locked --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin proxy-manager

# === Stage 5: Runtime ===
FROM debian:${DEBIAN_RELEASE}-slim AS runtime

LABEL org.opencontainers.image.title="proxy-manager" \
      org.opencontainers.image.description="A high-performance, zero-downtime reverse proxy manager built on Pingora." \
      org.opencontainers.image.source="https://github.com/rtlbd/proxy-manager" \
      org.opencontainers.image.licenses="MIT"

# Runtime dependencies: TLS roots, OpenSSL, curl (health check), Certbot and DNS plugins.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        openssl \
        certbot \
        python3-pip \
        python3-certbot-dns-cloudflare \
        python3-certbot-dns-route53 \
        python3-certbot-dns-digitalocean \
        python3-certbot-dns-google \
    && pip install --no-cache-dir --break-system-packages certbot-dns-hetzner \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/target/release/proxy-manager /app/proxy-manager
COPY --from=web-builder /app/web/dist /app/static

RUN mkdir -p /app/data /app/logs /etc/letsencrypt

ENV RUST_LOG=info

VOLUME ["/app/data", "/etc/letsencrypt"]

# 8080: HTTP proxy, 443: HTTPS proxy, 81: dashboard/API
EXPOSE 8080 443 81

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS -o /dev/null http://127.0.0.1:81/ || exit 1

CMD ["/app/proxy-manager"]
