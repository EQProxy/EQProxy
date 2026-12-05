# Official EQProxy image (multi-arch: linux/amd64 + linux/arm64).
#
# Usage:
#   docker buildx build --file docker/Dockerfile --platform linux/amd64,linux/arm64 \
#     --build-arg VERSION=0.10.1 --build-arg VCS_REF="$(git rev-parse HEAD)" \
#     --build-arg BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
#     --tag ghcr.io/eqproxy/eqproxy:0.10.1 --tag ghcr.io/eqproxy/eqproxy:latest \
#     --provenance=mode=max --sbom=true --push .
#
# The binary runs with `docker run ghcr.io/eqproxy/eqproxy --help`.
# The `export` stage isolates the binary to extract it as a release artifact:
#   docker buildx build --file docker/Dockerfile --target export \
#     --platform linux/amd64 --output type=local,dest=docker-out-amd64 .
#
# Runtime base is **Wolfi** (`cgr.dev/chainguard/wolfi-base`, pinned by index
# digest; ADR-0016). The release binary is still linked against musl and is
# fully static (enforced by the `file` gate below), so it does not use the
# Wolfi libc; the distro supplies the CA bundle for operators that point
# `ca_file` at the system trust store (default verification uses the
# compiled-in Mozilla roots), the `nonroot` user (65532) and a shell for
# `docker exec` debugging. The previous base was `scratch` (0 packages);
# Wolfi trades that for debuggability and must keep Scout at 0 critical/0
# high, which the release workflow gates on before promoting the digest.
# Toolchain of the release image, kept equal to rust-toolchain.toml (the
# version CI builds and tests with) and checked by the CI gate that compares
# this value with that file: one compiler for the tested tree and these bytes.
ARG RUST_VERSION=1.100.0
# OCI metadata for the project image. Release builds pass the real values;
# local builds get explicit, honest placeholders instead of inheriting only
# the base image's labels. VERSION is the workspace version without the `v`.
ARG VERSION=dev
ARG VCS_REF=unknown
ARG BUILD_DATE=1970-01-01T00:00:00Z
ARG SOURCE_URL=https://github.com/EQProxy/EQProxy
# 0 = release binary (default). 1 = profiling variant with the `profile`
# feature and frame pointers, built as the explicit `profile` target below.
ARG PROFILE=0

FROM rust:${RUST_VERSION}-alpine AS builder
# A global ARG is not visible inside a stage: redeclare it here, or the
# `if [ "$PROFILE" = "1" ]` below silently takes the release branch.
ARG PROFILE=0
WORKDIR /src

# musl-dev/cmake/perl build aws-lc-rs (the rustls crypto provider);
# ca-certificates provides the bundle copied into the runtime image.
RUN apk add --no-cache musl-dev cmake make gcc g++ perl linux-headers \
    ca-certificates file

# Dependencies first: the registry cache layer survives code changes.
COPY Cargo.toml Cargo.lock ./
# Vendored, minimally patched quinn-proto (ADR-0059). The root manifest points
# `[patch.crates-io]` at this path, so the source must be present before
# `cargo fetch --locked`.
COPY vendor vendor
# Compiled in by `eqproxy-config` (`include_str!`): the public JSON Schema
# ships inside the binary, so it must exist before the crate is compiled.
COPY eqproxy.schema.json ./
COPY eqproxy-core/Cargo.toml eqproxy-core/Cargo.toml
COPY eqproxy-config/Cargo.toml eqproxy-config/Cargo.toml
COPY eqproxy-net/Cargo.toml eqproxy-net/Cargo.toml
COPY eqproxy-cli/Cargo.toml eqproxy-cli/Cargo.toml
# Minimal stubs: cargo requires targets when parsing the manifests.
RUN mkdir -p eqproxy-core/src eqproxy-config/src eqproxy-net/src eqproxy-cli/src \
    && echo "" > eqproxy-core/src/lib.rs \
    && echo "" > eqproxy-config/src/lib.rs \
    && echo "" > eqproxy-net/src/lib.rs \
    && echo "fn main() {}" > eqproxy-cli/src/main.rs \
    && cargo fetch --locked

COPY eqproxy-core eqproxy-core
COPY eqproxy-config eqproxy-config
COPY eqproxy-net eqproxy-net
COPY eqproxy-cli eqproxy-cli
# On the musl target (the default of rust:alpine) this produces a static
# executable; the `file` gate fails the build if that ever stops being true,
# because a dynamic binary would not run on `scratch`.
RUN if [ "$PROFILE" = "1" ]; then \
      CARGO_PROFILE_RELEASE_DEBUG=2 RUSTFLAGS="-C force-frame-pointers=yes" \
        cargo build --release --locked -p eqproxy-cli --features eqproxy-cli/profile; \
    else \
      cargo build --release --locked -p eqproxy-cli; \
    fi \
    && cp target/release/eqproxy /opt/eqproxy \
    && file /opt/eqproxy | grep -Eq 'statically linked|static-pie linked'

# Only the binary, to extract with --target export --output type=local.
FROM scratch AS export
COPY --from=builder /opt/eqproxy /eqproxy

# Runtime (default stage): Wolfi base, static binary, unprivileged user.
#
# State directory for `config apply`/`config rollback` (v0.6.3). The default
# `./.eqproxy` resolves to `/` here, which uid 65532 cannot write, so the
# documented offline state commands used to fail with "Permission denied"
# inside the container. It is created here and mounted as a volume by
# operators that want it to survive a container replacement.
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
ARG VERSION=dev
ARG VCS_REF=unknown
ARG BUILD_DATE=1970-01-01T00:00:00Z
ARG SOURCE_URL=https://github.com/EQProxy/EQProxy
LABEL org.opencontainers.image.title="EQProxy" \
      org.opencontainers.image.authors="ExyonQ" \
      org.opencontainers.image.description="Reverse proxy and load balancer" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.url="${SOURCE_URL}" \
      org.opencontainers.image.documentation="${SOURCE_URL}#readme" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.vendor="ExyonQ" \
      org.opencontainers.image.base.name="cgr.dev/chainguard/wolfi-base:latest" \
      org.opencontainers.image.base.digest="sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54"
RUN mkdir -p /var/lib/eqproxy \
    && chown 65532:65532 /var/lib/eqproxy
COPY --from=builder /opt/eqproxy /opt/eqproxy
ENV EQPROXY_STATE_DIR=/var/lib/eqproxy
USER 65532:65532
EXPOSE 8080
EXPOSE 8443
ENTRYPOINT ["/opt/eqproxy"]
CMD ["--help"]
# The default config path is /etc/eqproxy.toml. With [admin] the probe is an
# authenticated /api/v1/status read; without it, the probe checks the TCP
# listeners. Override the healthcheck in Compose if the config is elsewhere.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/opt/eqproxy", "healthcheck"]

# Profiling variant, never the default target. `perf` is blocked on the
# evidence hosts (perf_event_paranoid=4); the feature samples with SIGPROF
# instead. The build keeps full debug info (`CARGO_PROFILE_RELEASE_DEBUG=2`),
# otherwise a release `pprof` report is mostly raw addresses and the
# flamegraph cannot be attributed. Build with:
#   docker build -f docker/Dockerfile --target profile \
#     --build-arg PROFILE=1 -t eqproxy-profile:v092 .
# The env vars are inert in the release image because the feature is absent.
FROM runtime AS profile
ENV EQPROXY_PPROF_DIR=/tmp/eqproxy-profile
ENV EQPROXY_PROFILE_SAMPLES=1
ENV MIMALLOC_SHOW_STATS=1
