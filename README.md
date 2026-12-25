# EQProxy

EQProxy — the reverse proxy and load balancer that imports your HAProxy and nginx config, and proves the translation routes the same.

[![Releases](https://img.shields.io/badge/releases-all-blue)](https://github.com/EQProxy/EQProxy/releases)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)
![Status](https://img.shields.io/badge/status-pre--1.0-orange)

**Six config importers** — HAProxy, nginx, ingress-nginx, Envoy (partial), Caddy
and Traefik — a 70/70 migration matrix for four **hand-written** translations
(HAProxy, nginx, ingress-nginx, Envoy) and separate Caddy/Traefik differentials
· **1 253 tests passed, 0 failed** in the v0.10.6 candidate suite · a single
static Linux binary (musl).

```bash
# 1. Translate the config you already have. The summary and the report name
#    every directive that was converted, needs review, was degraded or refused.
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w \
  exyonq/eqproxy:latest \
  config import --input haproxy.cfg --output eqproxy.toml --report report.md

# 2. Validate offline (binds nothing). `config explain` traces a request when you need it.
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w \
  exyonq/eqproxy:latest config validate --config eqproxy.toml

# 3. Run it.
docker run --rm -p 8080:8080 -v "$PWD/eqproxy.toml:/etc/eqproxy.toml:ro" \
  exyonq/eqproxy:latest run --config /etc/eqproxy.toml
```

`config import` exits **0** when no directive was rejected or degraded — review
notes in the report may still describe real differences and must be read —
**2** when the file is valid but a directive was refused, a listener could not
be emitted, or a directive was converted with less security than the source
declared (the one-line summary names the degraded directives and the report
explains each one; the report is written even when no TOML is usable), and
**1** on an input/execution error (unreadable or invalid source, or a source
that yields no listener and no rejected directive to report).

**Kubernetes boundary.** For ingress-nginx, EQProxy imports Kubernetes objects
from a **file** and translates each rule into a listener rule. It is **not a
controller**: it does not watch the API server and does not reconcile an
Ingress when the object changes. After a change, export the objects again,
re-import, read the report, validate and reload the process (`SIGHUP` or the
service manager's own mechanism); there is no automatic update. Running EQProxy
inside Kubernetes is supported; watching and reconciling Ingress is not.

## Why you'd try this

**You keep your config.** `config import` reads nginx, HAProxy,
ingress-nginx, Envoy, Caddy and Traefik, classifies every directive as
converted / to-review / degraded / rejected, and writes a report. Envoy is
detected but not fully converted (static clusters, routes, redirects and direct
responses convert; regex-only routes and xDS are rejected with exit 2); Caddy
and Traefik carry the limits named in their migration guides. A silent
half-translation is worse than a refusal, so the converter refuses what it
cannot map and says so.

**The migration matrix is proven, not claimed.** A Rust harness starts the four
originals in containers and the `eqproxy` binary natively, all in front of the
same five echo backends, sends 14 routing cases to each and asserts identical
status, body and headers: **70/70** checks. That matrix compares the four
**hand-written** translations in [`docs/migration/`](docs/migration/README.md),
not output of `config import`; the Envoy importer is partial and rejects the
regex-only route of that fixture (exit 2), while its report names every
construct it could not map. The differential corpus adds
**31/31** cases — routing, header actions, compression, the response cache, an
error page, TLS and one framing limit — with the single documented HAProxy
exclusion named in the corpus.

**It tells you why.** `eqproxy config explain` traces a request through the
rule set per listener (`timeout_on_fire` included); `config schema` ships the
JSON Schema for editor completion; `doctor` and the
`config plan`/`diff`/`apply`/`rollback` commands cover the operational path.

## Status

**v0.10.6 · pre-1.0 · not production-ready.** Published 2026-12-25
([release record](docs/release-0.10.6.md)): GitHub release
[v0.10.6](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.6), image index
`sha256:b721dab0…` on GHCR and Docker Hub behind `:0.10.6` and `:latest`, Scout
0 critical / 0 high / 0 medium / 0 low on both architectures, and ten release
assets with `SHA256SUMS.txt` verified 9/9 after download. v0.10.6 is the first
stable release carrying the prepared v0.10.5 changes (the v0.10.5 tag remains
unpublished at the Scout gate). There are still no users outside the author.
Try it on a staging config and tell me what breaks:
[KNOWN_GAPS.md](KNOWN_GAPS.md) · [open an issue](https://github.com/EQProxy/EQProxy/issues).

## What's in it

Typed per-listener routing rules (host/path/method/header/cookie/map/IP, first
match wins) with four actions — `use_backend`, `split` (weighted canary,
`weight = 0` rollback, hash pinning, mirroring), `redirect` and
`direct_response`; TLS, mTLS on listeners and backends, and SNI; hybrid TLS key exchange
(`X25519MLKEM768`) with a validated `off`/`prefer`/`require` policy; HTTP/2
termination and backend h2; HTTP/3 over QUIC; gRPC; WebSocket and CONNECT;
gzip/Brotli; a per-listener response cache; health checks; failover with
`priority` ladders and backup pools; hot reload without a control plane; an
admin API with roles and audit; opt-in metrics; and a server-rendered panel with
no JavaScript.

## HTTPS and ACME

An HTTPS listener can either read certificate files or ask the integrated ACME
manager for a certificate. HTTP-01 is answered by EQProxy's own HTTP listener,
so no external client is needed:

```toml
[acme]
directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
contact = ["ops@example.com"]
accept_terms = true
storage = "/var/lib/eqproxy/acme"

[acme.sets.main]
names = ["example.com", "www.example.com"]
challenge = "http-01"

[listener.http]
listen = "0.0.0.0:80"
mode = "http"
backend = "app"

[listener.https]
listen = "0.0.0.0:443"
mode = "http"
backend = "app"

[listener.https.tls]
acme = "main"
alpn = ["h2", "http/1.1"]

[backend.app]
server = "127.0.0.1:9000"
```

The same set can use `challenge = "tls-alpn-01"` (answered on the TLS listener
itself) or `challenge = "dns-01"` with a Cloudflare, acme-dns or hook
publisher; wildcards require DNS-01. The manager persists the account and
certificate under `storage`, renews from ARI (or two thirds of the lifetime),
and rotates in place: new TCP, QUIC, HTTP/2 and HTTP/3 handshakes see the new
chain while established connections continue. Before the first certificate is
issued, the listener serves a self-signed bootstrap certificate; clients that
verify certificates fail until the order completes. `SIGUSR1` asks for an
immediate renewal (the CA may refuse one that is too recent).

Certificate files remain a first-class option:

```toml
[listener.https.tls]
cert = "/etc/letsencrypt/live/example.com/fullchain.pem"
key  = "/etc/letsencrypt/live/example.com/privkey.pem"
```

`cert`/`key` and `acme` are mutually exclusive on one listener. Full
configuration, providers and failure behaviour: [docs/acme.md](docs/acme.md).

## Install

Binaries and checksums live on the
[release page](https://github.com/EQProxy/EQProxy/releases/latest). Every
release carries two prebuilt Linux binaries — `eqproxy-linux-arm64` and
`eqproxy-linux-amd64` — the matching sources as
`eqproxy-<version>-src.tar.gz`, the SBOM of each crate and
the Docker Scout report of both image architectures, all checked by one
`SHA256SUMS.txt`. That file lists every attached asset since v0.10.0 — the two
binaries, the source tarball, one SBOM per crate and both Scout reports, nine
entries read back as `9/9 OK` — so one `sha256sum -c` verifies the whole
download. (The v0.9.5 file listed the two binaries and the source tarball
only.) Both images must pass
`docker scout cves --only-severity critical,high --exit-code` on
`linux/amd64` and `linux/arm64` at **0 critical / 0 high** before the release
can be promoted; the reports are attached to the release.

The Linux binaries are **statically linked against musl** (`file` reports
`static-pie linked` on amd64 and `statically linked` on arm64, no `NEEDED`
entries, no interpreter), so they need no libc, no glibc version and no
packages: they run on any Linux distribution of that architecture, and on
`FROM scratch`. There is no prebuilt Darwin asset; macOS builds from source
with `cargo build --release --locked`.

```bash
# Pick your architecture:
#   eqproxy-linux-arm64 | eqproxy-linux-amd64   (static, musl)
curl -sSLO https://github.com/EQProxy/EQProxy/releases/latest/download/eqproxy-linux-amd64
curl -sSLO https://github.com/EQProxy/EQProxy/releases/latest/download/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing   # Linux: sha256sum -c --ignore-missing SHA256SUMS.txt
chmod +x eqproxy-linux-amd64
./eqproxy-linux-amd64 --version
```

## Docker

The same multi-architecture image (`linux/amd64` + `linux/arm64`, Wolfi base)
is published on Docker Hub and GitHub Container Registry with identical
digests:

```bash
docker pull exyonq/eqproxy:latest           # Docker Hub
docker pull ghcr.io/eqproxy/eqproxy:latest  # GitHub Container Registry
docker run --rm exyonq/eqproxy:latest --version
```

The examples use the moving `latest` tag; pin a release tag when you need a
reproducible pull. `docker run` reuses a tag already present locally, so it does
not prove what a registry serves: run `docker pull` first, or pass
`--pull=always` to `docker run`, before checking a tag.

The project image carries `org.opencontainers.image.*` labels for its version,
source, revision, build date, licence and base image, and a `HEALTHCHECK` that
runs `eqproxy healthcheck`. With `[admin]` configured it probes the
authenticated `/api/v1/status` endpoint (the strongest generic liveness probe);
without it, it checks the TCP listeners. It reads `/etc/eqproxy.toml`, the path
used in the example above; override the healthcheck in Compose if your config
lives elsewhere. The default `CMD` is `--help`, so the healthcheck becomes
meaningful when the container is started with `run --config …`.

## Docs

| Document | Contents |
|---|---|
| [Documentation index](docs/README.md) | Current release, reference pages and dated release records |
| [Public deployment](docs/public-deployment.md) | TLS, admin socket and the safe default-404 demo |
| [Caddy migration](docs/caddy-migration.md) | What changes, the migration loop and the differential |
| [Traefik migration](docs/traefik-migration.md) | Rules, priorities, middlewares, labels and `@file`/`@docker` references |
| [Migration matrix](docs/migration/README.md) | 70/70 for the four original sources (HAProxy, nginx, ingress-nginx, Envoy) |
| [ingress-nginx migration guide](docs/ingress-nginx-migration-guide.md) | Inventory, import, validate, shadow, cutover, rollback and retirement |
| [Differential corpus](docs/differential-corpus.md) | 31/31 against the four original sources; Caddy/Traefik have separate evidence |
| [SPEC.md](SPEC.md) · [THREAT_MODEL.md](THREAT_MODEL.md) | Goals, architecture, non-protections |
| [docs/semantics.md](docs/semantics.md) | Per-feature semantics, limits and what EQProxy does **not** do |
| [ADRs](docs/adr/) | One file per design decision |
| [Benchmarks & raw evidence](docs/evidence/) | Every number in this README ships its log |

Documentation is published in English only.

## Parity & evidence

The long version — every capability, the release that introduced it and the raw
evidence behind each number — is in
[docs/parity-and-evidence.md](docs/parity-and-evidence.md). The headline gates:

- **Migration matrix:** 70/70 checks (14 cases × 5 implementations) comparing
  four **hand-written** translations — HAProxy 3.4.6, operator nginx,
  ingress-nginx and static Envoy 1.34.2 — with their sources; this is not
  importer output. The `config import` command covers six formats; the Envoy
  importer is partial and names every rejected construct, while Caddy and
  Traefik have their own corpus and differential.
- **Differential:** 31/31 cases for the four original sources, with one
  documented HAProxy exclusion on the duplicate `Content-Length` case; Caddy
  (8/9, rewrite-by-prefix declared) and Traefik (v3.8.0, both architectures)
  are recorded separately.
- **Scope:** all 120 reference rows classified E1 (differential), E2
  (documented difference) or E3 (ADR) in
  [docs/parity-matrix.md](docs/parity-matrix.md).
- **Performance vs 3.4.6** (netcup-bench amd64, medians of 5): S-H1-04
  **18 207 vs 15 957 rps**, S-H1-05 **15 624 vs 3 466 rps**
  ([benchmark evidence](docs/evidence/v06-bench/)); the HTTP/2 and HTTP/3 gate
  scenarios publish the losses too — S-H2-01 **0.742×**, S-H3-01 **0.668×**, S-H3-02 **0.768×**
  ([pool sizing](docs/evidence/v07-h2-pool-sizing.md),
  [h3 offload](docs/evidence/v07-h3-profile.md)).
- **Release:** the release workflow builds and E2E-verifies the binaries, scans
  both image architectures with Docker Scout at **0 critical / 0 high**, and
  publishes the SBOM, Scout reports and `SHA256SUMS.txt` with the tagged
  release.

## Key decisions

- **Comparison reference:** versions 3.4.6 LTS (primary) + 3.0.29 LTS (legacy
  deployed) of the reference proxy. See
  [ADR-0003](docs/adr/0003-multiversion-reference.md).
- **Production platform:** Linux x86_64 (glibc). See
  [ADR-0001](docs/adr/0001-production-platform.md).
- **Configuration format:** one TOML format behind a typed schema, decided in
  [ADR-0002](docs/adr/0002-configuration-format.md) (**Accepted** 2026-10-12)
  and implemented (parser, semantic validation, versioned `schema_version`).
- **Network stack:** tokio + rustls, this project's own strict HTTP/1.1 parser
  and the `h2` crate for HTTP/2, quinn + h3 for HTTP/3 — **no hyper**: the
  dataplane forwards the exact bytes it validated and refuses any framing with
  two readings ([ADR-0036](docs/adr/0036-own-http1-parser.md)). HTTP/3 is
  **mandatory scope** (Phase 5; two-client interop passed on 2026-10-23, still
  experimental pending the QUIC adversarial tests). See
  [ADR-0004](docs/adr/0004-network-stack-and-crate-layout.md).
- **Performance goal:** match or beat the reference proxy 3.4.6 LTS on
  connections, memory,
  CPU and P50/P95/P99 latencies in the scenarios of
  [BENCHMARK_PLAN.md](BENCHMARK_PLAN.md). First measurements
  (S-TCP-01/S-H1-01/S-TLS-01, [evidence](docs/evidence/phase2c/bench.md)):
  **Comparable** after the A16 keep-alive pool; the rest of the matrix is
  **Not measured** (no data, no claim).
- **Code:** 100 % safe Rust (`#![forbid(unsafe_code)]`, no exceptions);
  extensions WASM-only (Lua discarded due to FFI `unsafe`).
- **Parity scope:** the OSS edition of the reference proxy only.
- **Migration:** configuration converter from the reference proxy to EQProxy
  (CLI `eqproxy config import`) with its own parser for the reference
  configuration format and a conversion report; directives are never silently
  dropped.

## License

Dual: [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), at the recipient's
choice.

---

A product of ExyonQ.
