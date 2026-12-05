# syntax=docker/dockerfile:1

# Versions in one place.
# The server binary is linked fully statically against musl, so the Alpine
# release used to build it does not have to match the runtime Alpine release.
ARG ALPINE_VERSION=3.25
ARG NODE_VERSION=24
ARG CARGO_CHEF_IMAGE=lukemathwalker/cargo-chef:0.1.78-rust-1.100.1-alpine3.24
ARG CERTBOT_VERSION=5.10.0
ARG CERTBOT_DNS_HETZNER_VERSION=4.0.0

# === Stage 1: Web UI build ===
FROM node:${NODE_VERSION}-alpine${ALPINE_VERSION} AS web-builder
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY web/ .
RUN npm run build

# === Stage 2: Rust toolchain (Alpine/musl) + cargo-chef ===
FROM ${CARGO_CHEF_IMAGE} AS chef
RUN apk add --no-cache \
        musl-dev \
        openssl-dev \
        openssl-libs-static \
        pkgconf \
        cmake \
        clang \
        make \
        perl \
        linux-headers
# Link OpenSSL statically and strip symbols from the release binary.
ENV OPENSSL_STATIC=1 \
    CARGO_PROFILE_RELEASE_STRIP=true
WORKDIR /app

# === Stage 3: Dependency recipe ===
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

# === Stage 4: Server build ===
FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
# Dependencies only: this layer stays cached until Cargo.toml/Cargo.lock change.
RUN cargo chef cook --release --locked --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin proxy-manager \
    && cp target/release/proxy-manager /proxy-manager

# === Stage 5: Certbot + DNS plugins (Python virtualenv) ===
FROM alpine:${ALPINE_VERSION} AS certbot
ARG CERTBOT_VERSION
ARG CERTBOT_DNS_HETZNER_VERSION
RUN apk add --no-cache python3
RUN python3 -m venv /opt/certbot \
    && /opt/certbot/bin/pip install --no-cache-dir \
        "certbot==${CERTBOT_VERSION}" \
        "certbot-dns-cloudflare==${CERTBOT_VERSION}" \
        "certbot-dns-route53==${CERTBOT_VERSION}" \
        "certbot-dns-digitalocean==${CERTBOT_VERSION}" \
        "certbot-dns-google==${CERTBOT_VERSION}" \
        "certbot-dns-hetzner==${CERTBOT_DNS_HETZNER_VERSION}" \
    && /opt/certbot/bin/pip uninstall -y pip \
    && find /opt/certbot -name '__pycache__' -type d -prune -exec rm -rf {} +

# === Stage 6: Runtime ===
FROM alpine:${ALPINE_VERSION} AS runtime

LABEL org.opencontainers.image.title="proxy-manager" \
      org.opencontainers.image.description="A high-performance, zero-downtime reverse proxy manager built on Pingora." \
      org.opencontainers.image.source="https://github.com/rtlbd/proxy-manager" \
      org.opencontainers.image.licenses="MIT"

# python3 runs the Certbot virtualenv (same Alpine release as the certbot stage).
# iptables, iptables-legacy and nftables let proxy-manager allow the ports of
# port and DNS forwards in the host firewall (network_mode: host + NET_ADMIN).
RUN apk add --no-cache ca-certificates python3 tzdata iptables iptables-legacy nftables

COPY --from=certbot /opt/certbot /opt/certbot
RUN ln -s /opt/certbot/bin/certbot /usr/local/bin/certbot

WORKDIR /app
COPY --from=builder /proxy-manager /app/proxy-manager
COPY --from=web-builder /app/web/dist /app/static

RUN mkdir -p /app/data /app/logs /etc/letsencrypt

ENV RUST_LOG=info

VOLUME ["/app/data", "/etc/letsencrypt"]

# 8080: HTTP proxy, 443: HTTPS proxy, 2030: dashboard/API
EXPOSE 8080 443 2030

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:2030/ || exit 1

CMD ["/app/proxy-manager"]
