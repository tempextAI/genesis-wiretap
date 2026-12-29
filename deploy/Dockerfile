# Multi-stage distroless container build for genesis-wiretap.
# Builds a 100% static musl clean-room binary with no shell in the runtime image.
#
# Build from the repository root:
#   docker build -f deploy/Dockerfile -t genesis-wiretap:local .

ARG RUST_VERSION=1.100.1
FROM rust:${RUST_VERSION}-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml ./
COPY crates/genesis-wiretap ./crates/genesis-wiretap

# Normalize both manifests to the standalone zero-optional-feature crate so
# builds work identically from the full workspace and clean-room public exports.
RUN awk ' \
      /^members = \[/ { print "members = [\"crates/genesis-wiretap\"]"; if (!/\]/) skip=1; next } \
      /^exclude = \[/ { if (!/\]/) skip=1; next } \
      skip { if (/\]/) skip=0; next } \
      /registry[[:space:]]*=/ { next } \
      { print } \
    ' Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml \
    && awk ' \
      /^\[/ { section=$0; print; next } \
      section == "[features]" { \
        if (/^default[[:space:]]*=/) { \
          print "default = []"; \
          if (/\[/ && !/\]/) skip_bracket=1; \
          next \
        } \
        if (skip_bracket) { if (/\]/) skip_bracket=0; next } \
        if (/^[A-Za-z0-9_-]+[[:space:]]*=/) { \
          if (/\[/ && !/\]/) skip_bracket=1; \
          next \
        } \
      } \
      section ~ /dependencies\]$/ && (/optional[[:space:]]*=[[:space:]]*true/ || /registry[[:space:]]*=/) { \
        if ((/\{/ && !/\}/) || (/\[/ && !/\]/)) skip_dep=1; \
        next \
      } \
      skip_dep { if (/\}/ || /\]/) skip_dep=0; next } \
      { print } \
    ' crates/genesis-wiretap/Cargo.toml > crates/genesis-wiretap/Cargo.toml.tmp \
    && mv crates/genesis-wiretap/Cargo.toml.tmp crates/genesis-wiretap/Cargo.toml

ENV RUSTFLAGS="-C target-feature=+crt-static"

RUN cargo build \
    --manifest-path crates/genesis-wiretap/Cargo.toml \
    --release \
    --no-default-features \
    --bin genesis-wiretap \
    && strip /src/target/release/genesis-wiretap

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /src/target/release/genesis-wiretap /usr/local/bin/genesis-wiretap

USER 65532:65532
EXPOSE 4097

ENTRYPOINT ["/usr/local/bin/genesis-wiretap"]
CMD ["version", "--format", "json"]
