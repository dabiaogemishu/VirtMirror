# VirtMirror master — multi-stage image
# Builds Rust master + agent, React frontend; small runtime image.

ARG RUST_VERSION=1.88.0
ARG NODE_VERSION=22

# ---------- frontend ----------
FROM node:${NODE_VERSION}-bookworm-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ---------- rust ----------
FROM rust:${RUST_VERSION}-bookworm AS rust-builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add aarch64-unknown-linux-gnu

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

# Dummy workspace members already present; build release for host (amd64) and cross arm64 agent
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc

RUN cargo build --release -p virtmirror-master -p virtmirror-agent \
 && cargo build --release -p virtmirror-agent --target aarch64-unknown-linux-gnu

# ---------- runtime ----------
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/virtmirror --shell /usr/sbin/nologin virtmirror \
    && mkdir -p /var/lib/virtmirror /opt/virtmirror/web /opt/virtmirror/bin \
    && chown -R virtmirror:virtmirror /var/lib/virtmirror

COPY --from=rust-builder /src/target/release/virtmirror-master /usr/local/bin/virtmirror-master
COPY --from=rust-builder /src/target/release/virtmirror-agent /opt/virtmirror/bin/virtmirror-agent
COPY --from=rust-builder /src/target/release/virtmirror-agent /opt/virtmirror/bin/virtmirror-agent-amd64
COPY --from=rust-builder /src/target/aarch64-unknown-linux-gnu/release/virtmirror-agent /opt/virtmirror/bin/virtmirror-agent-arm64
COPY --from=web-builder /src/web/dist /opt/virtmirror/web

USER virtmirror
WORKDIR /var/lib/virtmirror
ENV VIRTMIRROR_BIND=0.0.0.0:8787 \
    VIRTMIRROR_DATA=/var/lib/virtmirror \
    VIRTMIRROR_STATIC=/opt/virtmirror/web \
    VIRTMIRROR_BIN=/opt/virtmirror/bin \
    VIRTMIRROR_ADMIN_USER=admin
# VIRTMIRROR_ADMIN_PASS and VIRTMIRROR_JWT_SECRET must be provided at runtime (.env / compose)

EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8787/api/health || exit 1

ENTRYPOINT ["/usr/local/bin/virtmirror-master"]
