# v0.10.2 — release preparation, gates and publication record

Language: **English**.

**What this page answers:** what the `0.10.2` cut carries, which version and
changelog state it is prepared in, the gates executed on the tree that will be
tagged, the residual risks, and the publication sequence. It is a record of
executed commands, not a declaration: a leg that did not run is marked
**NOT EXECUTED**, never counted as a pass.

- Version: **0.10.2**, from `[workspace.package] version` in `Cargo.toml`.
- Tag to cut: **`v0.10.2`** (not created). No tag with that name exists on the
  remote at preparation time (`git ls-remote --tags origin refs/tags/v0.10.2*`
  empty).
- Branch/HEAD at preparation: `main`, `44f23b6` plus the uncommitted 0.10.2
  tree (54 changed/new paths); nothing was committed, pushed, tagged or
  released.
- Release type: **patch** by project decision; the cut carries the two
  pending importers (Caddy `0.10.2-a`, Traefik `0.10.2-b`) and the hybrid-TLS
  hardening already in the tree.

## 1. What this cut carries

| Item | Change | Where |
|---|---|---|
| Caddy importer (C-01…C-14) | `--from caddy`/autodetection: Caddyfile and native JSON, upstreams and policies, matchers/`handle`, redirects/rewrites, maps/expressions, TLS/ACME classification, global block and placeholders; corpus and guide | `eqproxy-config/src/import/caddy.rs`, `docs/evidence/v0102-caddy*.md`, `docs/caddy-migration.md` |
| Traefik importer (T-01…T-13) | `--from traefik`/`traefik-labels`, dynamic YAML/TOML + static entryPoints + Docker labels, rule/priority/middleware/service conversion, `@file`/`@docker` namespaces, cross-provider `--labels`/`--file`, corpus and guide | `eqproxy-config/src/import/traefik.rs`, `docs/evidence/v0102-traefik.md`, `docs/traefik-migration.md`, ADR-0061 |
| TLS hybrid key exchange | `X25519MLKEM768` policy, QUIC negotiated-group evidence, TLS/QUIC closure | `docs/evidence/v010-tls-hybrid-kx-closure.md`, ADR-0057…0059 |
| Supply chain | `wasmtime` 50.0.4, Wolfi base repin, `cargo deny`/`vet`, pinned actions | `CHANGELOG.md`, `.github/workflows/` |
| Importer contract | rejection/degradation named in the report, validated TOML before write, no silent drops | `eqproxy-config/src/import/` |

Deliberate limits are stated, not hidden: Envoy exports are detected but not
fully converted (exit 2 with rejected directives); several Traefik middleware
options (`retry`, `circuitBreaker`, `errors`, `replacePath*`, `compress`,
`passHostHeader=false`, TLS certificate files) are `revisar`/`rechazado`;
Traefik TCP/UDP, CRDs and ACME are out of scope. The six-source parity map is
covered by importers; parity does not mean every directive is executable.

## 2. Final snapshot and hashes

Snapshot of the validated **code and configuration** tree (tracked +
untracked, `docs/` excluded so the manifest is not self-referential; new files
included): `25d60074b22b13d77f06e447c6ce47109420e7976877932f6ec3a2a17664f76c`
(1251 files). `Cargo.lock`
`7651bc42888b1eecce5720d25721b953886c3543a80b7f9cc01d85b28641f85a`.
The release binaries and images were built from this content (test-only
`e2e_tls_hybrid` changes do not enter the release binary).
Release binaries at 0.10.2: amd64 `a211b2ed1084a891dd7adc6fb2e04911946e4003ffb27b785fc75bdd584953a1`,
arm64 `67e55512c3a846735241456bae3d26ed1fe9b4d6c2f5a76852f0ca932cd83739`
(also copied under `docs/evidence/v0102-release/raw/`).
Traefik v3.8.0 reference: amd64 `b5d73027657c7bee8ed00ec5459312a76892fd0005d86d7bd1708a4a387ab089`,
arm64 `60d5656067406c8eae58b8802c4b35f3be0755e86fc49338c2bb79175736a29f`.

## 3. Gates executed on the final tree

| Gate | Netcup amd64 | Oracle arm64 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --no-fail-fast` | exit 0, 1024 passed / 0 failed | exit 0, 1024 passed / 0 failed |
| `cargo build --workspace --release` | exit 0 | exit 0 |
| `cargo-nextest 0.9.104 nextest run --workspace` | 5/5 runs: 1024 passed, 8 skipped each | 4/5 runs 1024/8; run 3 failed in `quic_http3_matrix…` |
| Veyra `audit . --profile standard` | ACCEPTED (final tree), `.veyra/evidence/20261205T223418Z` | same run covers the workspace |
| Rust Audit gate | PASS, 6/6 reviewed highs, 0 new, `report/rust-audit-20261205-235416.md` | same scan |

After the 0.10.2 version bump and the release documentation, the same gates
were repeated on the final tree:

| Gate | Netcup amd64 | Oracle arm64 |
|---|---|---|
| fmt / clippy | exit 0 / 0 | exit 0 / 0 |
| `cargo test --workspace --no-fail-fast` | exit 0, **1024 passed / 0 failed** | exit 0, **1024 passed / 0 failed** |
| `cargo build --workspace --release` | exit 0, binary `ba78a8bf03e0a6acc933bd665f023f634b3f0049033473bd76b6cd35ee5191cc` | exit 0, binary `ac529e77695f29ad6fc181ce4f8288be243f36792b07228290247847b34b6f53` |

Both suites are green on the final tree after the test-origin fix in §4.

## 4. QUIC 502 — root cause and fix

The intermittent h3 reset was reproduced in the filtered
`concurrent_quic_handshakes_are_attributed_per_connection` test (1/119, 1/56
and 1/4 under load) and in Oracle nextest run 3/5. Temporary instrumentation
showed the origin served the request and two backend connections opened, but a
second failure mode was `relay stopped: Truncated` with an incomplete response
body.

Root cause: the **test origin** (`start_origin` in
`eqproxy-cli/tests/e2e_tls_hybrid.rs`) read only the request head and closed
the TCP connection. For translated h3 requests that advertise
`transfer-encoding: chunked`, the proxy still sends body framing after the
head; closing with unread inbound data sends a TCP RST and can discard the
response bytes. The proxy then correctly reports a truncated/reset h3 stream.
This is a test-harness defect, **not an EQProxy dataplane defect**; no
production code was changed for it.

Fix: the origin now drains the request body (`content-length` or chunked
framing, including trailers) before answering, as a real origin does. The
concurrent test remains the regression. After the fix, the focused test passed
**100/100 runs on Netcup/amd64 and 100/100 on Oracle/arm64**, and the full
`cargo test --workspace --no-fail-fast` passed 1024/0 on both hosts. Five
nextest full-workspace repetitions are not repeated after the fix; the
focused budget plus the two full suites is the evidence used here.

## 5. Oracle disk

Root `/` was at 100 % (193 GB used, 0 free) during the first arm64 gate: builds
failed with `No space left on device`. The final arm64 gate used `/dev/shm`
(12 GB tmpfs) with `CARGO_INCREMENTAL=0`. Safe cleanup of our own lab trees
(`/home/ubuntu/eqproxy-trf`, `/home/ubuntu/eqproxy-final` source/targets,
`/dev/shm` target and our `/tmp` diagnostics) left Oracle at **181 GB used,
13 GB free, 94 %, 7 % inodes**. Netcup was also at 100 % after the builds; its
own lab trees (`/root/eqproxy-final`, `/root/eqproxy-trf`, ~39 GB) were removed
and it returned to **29 GB free**. Remaining large directories were not
identified as ours and need owner authorization: `/tmp/exy132-src` (33 GB),
`/tmp/eqproxy-0101` (13 GB), `/home/ubuntu/exyonq-p8r-requal` (15 GB),
`/home/ubuntu/campaign` (29 GB), `/home/ubuntu/eqproxy-c12` (6.6 GB) and the
Docker images/build cache (25 GB images, 15 GB cache).

## 6. Images and security scan

Built natively from the final source with `docker build -f docker/Dockerfile`
(no push, no tag, local IDs only):

| | linux/amd64 (Netcup) | linux/arm64 (Oracle) |
|---|---|---|
| local image ID | `sha256:b648d6082a1aa7eafc8c667b7fa996b3131c1bc857a4d1fb98b0e5afe3f1b720` | `sha256:911f0c29e77f019340efb96675a6081d1eaa17da174ecdeb81217eac38baaee4` |
| size | 20 949 105 B | 18 800 878 B |
| base digest | `sha256:2e22ccbd…` (Wolfi pin) | same |
| `docker run --version` | `eqproxy 0.10.2` | `eqproxy 0.10.2` |
| image binary SHA-256 | `4eb25b40544802a2112b5432d5624a04d4729a7677ac95015174b9968129b704` | `76f0915feb2598a3f8e05e24ccae0cb5e549fb301c4d0dc5adcd2da2c55d296c` |
| Docker Scout | v1.29.0, exit 0, **0 critical / 0 high** | v1.29.0, exit 0, **0 critical / 0 high** |

The image binary is built with `rust:1.100-alpine`/musl and statically linked,
so its SHA-256 differs from the glibc release binaries built on the hosts
(`ba78a8bf…`/`ac529e77…`); this is expected and not a reproducibility claim.
Scout SARIF: `docs/evidence/v0102-release/images/scout-{amd64,arm64}.sarif`.
No local image was pushed or turned into a registry digest.

## 7. Verdict

**LISTA PARA REVISIÓN DE PUBLICACIÓN.** Final code, tests, both native gates,
Veyra/Rust Audit and both native images with a clean Scout scan are recorded.
Publication itself is **not authorized and not executed**: no commit, push,
tag, GitHub Release or image publish. Oracle persistent storage is tight
(5.9 GB free after the image build); the release pipeline should pre-flight
that margin.

## 8. Publication record (executed 2026-12-06)

- Commit: `3fc17b5`; signed tag: `v0.10.2` (object `a1f840b`).
- GitHub Release: <https://github.com/EQProxy/EQProxy/releases/tag/v0.10.2>,
  published 2026-12-06T00:44:00Z, 10 assets (binaries, source tarball,
  `SHA256SUMS.txt`, SBOMs, Scout reports). Release workflow run
  `47587909323` completed **success**.
- Published image index (GHCR and Docker Hub, identical):
  `sha256:d329338ede6aaa066bd583b63a8b7d95078aaa8e25a2be25f7191a803bc871a0`;
  amd64 manifest `sha256:c2cdfccf…`, arm64 manifest `sha256:7f866577…`;
  Scout 0 critical / 0 high / 0 medium / 0 low on both.
- Published binaries: amd64 `4ed22dd1f5395aef7542560a94336fffcc3334639fd9894c3f1e5f64e06e92ba`,
  arm64 `ab4d1b72e0607e2791884ae4101190bf2149217074f24add55f4945124674175`;
  `SHA256SUMS.txt` verified after download.
- Fixes required by the workflow: cargo-vet exemptions for wasmtime 50.0.4
  (`be640ae`), SBOM sanitization of `vendor/` paths (`62332ce`), ACL E2E
  isolated from host service paths (`3fc17b5`).

## 9. Publication checklist

## 7. Publication checklist (not executed)

Not done, requires explicit owner authorization:

1. Build/publish native amd64 and arm64 images from this tree, run Docker
   Scout (0 critical/0 high) and verify the image binary; not run here.
2. Commit the 54-path tree, push `main`, create the signed `v0.10.2` tag.
3. Run `release.yml` (it checks the version pin, release notes, tarballs,
   provenance and images) and publish binaries/`SHA256SUMS.txt`.
4. Decide on the QUIC residual risk (§4) and authorize or defer.
5. Free Oracle space only after the owner approves the paths above, or add
   storage.
