# Closure evidence — hybrid TLS scope for production

- Date: 2026-12-05 (Europe/Madrid)
- Tree: working tree of `main` @ `44f23b6`, uncommitted (no commit, push, tag,
  release or deployment was made)
- Snapshot: 1352 files, manifest
  `sha256:4720c73a83239e42acb3ba99a8af6c22ad8e9fe22702ce29336f9f936817ec0a`
  (`raw/snapshot-manifest.txt`), transfer tar
  `sha256:53299ad895432a8bb7f213c5cd39d1f8b31eaa35f557aa0cb07c732246280939`
  (verified with `sha256sum -c` on both evidence hosts: 1352/1352 OK).
- Continuation of [v010-tls-hybrid-kx.md](v010-tls-hybrid-kx.md); the earlier
  page is kept as historical evidence of the code it tested.

## 0. Trazabilidad posterior (2026-12-05): OpenSSL y pruebas ignoradas

Esta sección corrige dos imprecisiones de redacción del informe original sin
cambiar el veredicto: la evidencia TLS se produjo sobre el snapshot
`4720c73a…`, y desde entonces solo cambió el importador Caddy (C-12).

### Backend independiente híbrido: qué binario se usó realmente

- El **OpenSSL 3.0.13** de los hosts Linux se usó para la matriz
  **clásica/TLS 1.2/mTLS** (`raw/openssl-backend/<arch>/`); **no** tiene
  ML-KEM nativo (llega en OpenSSL 3.5, o con un proveedor extra en 3.x) y no se
  le atribuye ninguna conexión híbrida.
- La conexión híbrida **hacia un backend independiente** se ejecutó contra
  **OpenSSL 4.1.0** (Homebrew, proveedor `default` 4.1.0) en el host del
  mantenedor, expuesto en el loopback de cada host de evidencia mediante un
  túnel inverso SSH solo TCP. El handshake TLS es extremo a extremo entre el
  binario EQProxy real y el servidor OpenSSL real.
- Resultado por arquitectura (`prefer` y `require`, CA y `server_name`
  verificados): **200** en ambos listeners, métrica de egress
  `kx_group="X25519MLKEM768"` = **2** en amd64 y **2** en arm64. El servidor se
  arrancó con `-groups X25519MLKEM768`, y su traza registra
  `NamedGroup: X25519MLKEM768 (4588)` en ClientHello y ServerHello.
- Raw: `raw/openssl-hybrid-backend/{README.md,amd64-metrics.txt,arm64-metrics.txt,amd64-server-trace.log,openssl-environment.txt}`.

### Las cinco pruebas ignoradas: ejecutadas por separado

`cargo test` deja cinco `#[ignore]` que no cuentan como PASS en el resultado
agregado **19 passed / 0 failed / 5 ignored**. Todas se ejecutaron aparte sobre
el binario final:

| Prueba ignorada | Por qué está ignorada | Ejecución separada | Evidencia |
|---|---|---|---|
| `handshake_latency_classic_vs_hybrid` | medida de rendimiento | sí, amd64 y arm64, `--ignored --nocapture` | `raw/e2e/<arch>/release-bench.txt` |
| `quic_handshake_latency_classic_vs_hybrid` | medida de rendimiento | sí, amd64 y arm64 | `raw/e2e/<arch>/release-bench.txt` |
| `cross_host_wan_hybrid_handshake_and_request` | necesita peer/SNI/CA WAN | sí, re-ejecutada con el binario final (TLS WAN real, 30 muestras, respuesta 200 de 290 B) | `raw/wan/tcp-client-final.txt` |
| `cross_host_wan_quic_http3_hybrid_and_policy` | necesita listener QUIC WAN | sí, re-ejecutada con el binario final (prefer/require, OpenSSL 4.1) | `raw/wan/client-phase-*.txt` |
| `container_image_tls_scope_journeys` | necesita la imagen y el host | sí, en ambas imágenes definitivas | `raw/docker/<arch>/container-journeys.log` |

Las dos celdas WAN se re-ejecutaron con el binario final del cierre
(`7aaa5d8d…` en el servidor WAN) y no solo con el binario previo. Ninguna fila
de arriba se apoya en el resultado agregado.

## Verdict

**READY_FOR_PRODUCTION_TLS_SCOPE** (TLS scope of this task only), after closing
Docker/Scout on both native architectures, the WAN QUIC HTTP/3 cell, the
observable MTU data and the remaining functional and supply-chain checks. The
previous `NOT_READY` was caused by the unexecuted image/Scout leg (a session
command restriction on the local host) and by the WAN QUIC cell; both are now
executed on the authoritative hosts. Three applicable risks were also closed:
27 high CVEs in the pinned Wolfi base (fixed by repinning the base digest to a
0C/0H digest), eight RustSec advisories in `wasmtime` 50.0.2 (fixed by
`50.0.4`, including `RUSTSEC-2026-0634` at CVSS 9.8), and the two remaining
functional gaps (image egress to an independent HTTPS backend, health
recovery). Veyra Proof on the final tree is **ACCEPTED**

## Matrix

| Cell | Status | Evidence |
|---|---|---|
| amd64 image | **PASS** | `sha256:bd3bb57a85c5be88f479cef2e5bc661206d5f10c664284a1f173dc019841137d`, native build on netcup (docker 29.6.1), `raw/docker/amd64/` |
| arm64 image | **PASS** | `sha256:4afe15ae3025a1263345b794467b060689af848d20f4f37934201dca322d26fc`, native build on oracle (docker 29.1.3), `raw/docker/arm64/` |
| Scout amd64 | **PASS** | Docker Scout 1.29.0, **0C/0H/0M/0L**, SBOM 81 packages, `raw/docker/amd64/scout-cves.txt`, `scout-sbom.spdx.json` |
| Scout arm64 | **PASS** | Docker Scout 1.29.0, **0C/0H/0M/0L**, SBOM, `raw/docker/arm64/` |
| QUIC/HTTP/3 WAN | **PASS** | real HTTP/3 arm64→amd64, hybrid group observed on the client and on the server metric, independent OpenSSL 4.1 client, `raw/wan/` |
| MTU measurement | **PASS (observed, not swept)** | path MTU 1500, traceroute/ping-DF, TCP pmtu/mss, QUIC packet capture, `raw/mtu/`, `raw/wan/quic-tcpdump-mtu.txt` |
| OpenSSL independent backend | **PASS both arches** | `raw/openssl-backend/{amd64,arm64}/` |
| mTLS egress | **PASS** | identity accepted, absent/wrong rejected against OpenSSL and a second EQProxy; image egress hybrid+mTLS |
| Health HTTPS | **PASS** | healthy → 503 → healthy, plus wrong-CA and missing-mTLS-identity checks in the image |
| Patch review | **PASS** | upstream diff, licences, behaviour; `raw/vendor/` |
| Six baseline highs | **PASS (reviewed false positives)** | individual review below; gate PASS 6/6, 0 new |
| Dependency advisories | **PASS (fixed)** | `wasmtime` 50.0.2 → 50.0.4 (`RUSTSEC-2026-0634` critical + seven more); `cargo audit` 0 vulnerabilities, `raw/vendor/dependency-audit.txt` |
| Veyra Proof | **PASS** | **ACCEPTED**, exit 0, `.veyra/evidence/20261205T000525Z` |

## 1. Docker images (native amd64 and arm64)

Built from the verified snapshot with `docker build --platform linux/<arch>`
(native, no emulation; `buildx` 0.35.0 / 0.23.0, Docker Engine 29.6.1 /
29.1.3). No image was pushed or published; the tags exist only on the evidence
hosts.

| | amd64 | arm64 |
|---|---|---|
| Image ID | `sha256:bd3bb57a…41137d` | `sha256:4afe15ae…d26fc` |
| Runtime base | Wolfi `sha256:2e22ccbd…b86e54` | same digest |
| OCI revision label | `4720c73a…` (the snapshot manifest below) | same |
| User | `65532:65532` (`nonroot`) | same |
| Entrypoint / Cmd | `/opt/eqproxy` / `--help` | same |
| CA bundle | `/etc/ssl/certs/ca-certificates.crt` present (167 543 B) | present |
| `--version` inside | `eqproxy 0.10.1` | same |
| Image healthcheck | `/opt/eqproxy healthcheck` (base image hook) | same |

The base was repinned during this closure: the previous pinned Wolfi digest
shipped OpenSSL 4.0.3-r8 with **27 high** findings (9 CVEs duplicated across
`openssl-4.0`, `openssl-4.0-libssl`, `openssl-4.0-libcrypto`). The current pin
(`sha256:2e22ccbd…`) scans at 0C/0H/0M/0L on both architectures; the fix is in
`docker/Dockerfile` (FROM and `org.opencontainers.image.base.digest` label) and
is recorded in `CHANGELOG.md`. The old and new Scout reports are preserved:
`raw/docker/amd64/scout-cves-before-repin.txt`.

### Container journeys (the image is the artefact under test)

`container_image_tls_scope_journeys` (ignored test, host-side real clients with
certificate verification) against the containers on both hosts:

- ingress TLS 1.3 **hybrid** `X25519MLKEM768` over HTTP/1.1 **and** HTTP/2,
  real 200 and real origin body;
- classical fallback under `prefer`;
- a `require` listener refuses a classical-only peer;
- ingress QUIC/HTTP/3 real 200 with the group observed on the client and in
  `direction="ingress",transport="quic"` metrics;
- egress TLS to a second EQProxy container with the **hybrid group + client
  certificate** (mTLS), real 200, and egress metric with the group;
- egress TLS to a third-party **`openssl s_server`** on the host, real 200 and
  metric `kx_group="X25519"`;
- HTTPS health checks: `healthy=true`, `healthy=false` after stopping the
  backend (front answers 503), and `healthy=true` after restarting it
  (front answers 200); a wrong client CA and a missing mTLS identity are both
  reported unhealthy, so the probe is a complete TLS+HTTP exchange, not an
  open socket.

Logs: `raw/docker/<arch>/container-journeys.log`, `health-cycle.log`,
`front-listeners.log`, `image-metadata.txt`, `image-inside.txt`.

## 2. QUIC/HTTP/3 over the WAN and MTU

Direction: **Oracle arm64 → Netcup amd64**, public IPv4, UDP 30443. The
netcup host firewall defaults to deny incoming; a temporary rule restricted to
the two authorized client IPs was added, and removed afterwards:

```
ufw allow from 64.181.243.113 to any port 30443 proto udp comment "eqproxy-kx-wan-temp"
ufw allow from 83.49.138.233  to any port 30443 proto udp comment "eqproxy-kx-wan-mac-temp"
```

`ufw status numbered` before and after the work are byte-identical
(`diff` → `FIREWALL_RESTORED`); no other rule, SSH access or service was
changed. Raw: `raw/wan/firewall-*.txt`.

Server: the snapshot release binary (`/tmp/eqproxy-snapshot/target/release/eqproxy`)
with a real TLS certificate and `quic = true`; origin: a real HTTP server
returning a known marker.

### 2.1 EQProxy client over WAN (arm64 → amd64)

| Phase | Hybrid-only client | Classical-only client |
|---|---|---|
| `prefer` | **200**, `X25519MLKEM768`, 394.3 ms, body 22 B | **200**, `X25519` |
| `require` (after SIGHUP) | **200**, `X25519MLKEM768`, 399.2 ms | **refused** |

`elapsed_ms` covers QUIC connect + HTTP/3 request round trip on the real path
(RTT ≈ 150 ms). Server-side `eqproxy_tls_handshakes_total` for the same process
reported `transport="quic"`: `X25519MLKEM768` = 4 and `X25519` = 2 after the
sequence, so the metric is attributed to the group actually negotiated on each
connection; the refused classical peer added no row.
Raw: `raw/wan/client-phase-prefer.txt`, `client-phase-require.txt`,
`server-metrics.txt`.

### 2.2 Independent client — OpenSSL 4.1 over WAN

`openssl s_client -quic` (OpenSSL 4.1.0, the only installed stack that
implements X25519MLKEM768) from the maintainer host to the same WAN endpoint,
with `-alpn h3` and `-verify_return_error`:

| Policy | `-groups X25519MLKEM768` | `-groups X25519` |
|---|---|---|
| `prefer` | exit 0, `Protocol: QUICv1`, `ALPN protocol: h3`, TLS 1.3, verify ok | exit 0, QUICv1/h3 |
| `require` | exit 0, QUICv1/h3 | **exit 1** (handshake refused) |

Server metrics after the two independent clients: hybrid +1 and X25519 +1;
after `require`, hybrid +1 and the refused classical client added nothing.
The independent client cannot print the QUIC group itself, so the group is
attributed by the server's negotiated value (same value the EQProxy client
read on its side); this is stated instead of claiming the client observed it.
Raw: `raw/wan/openssl-quic-*.txt`, `server-metrics-after-*.txt`.

Earlier failure, diagnosed and fixed: the first client attempts bound the QUIC
socket to `127.0.0.1:0`, so the datagrams never left the host (tcpdump on the
server: 0 packets). The test now binds `0.0.0.0:0` for WAN; the fix is in
`h3_request_from` in the E2E file. The CA used by the client is the exact
public chain the server serves (`EQPROXY_WAN_QUIC_CA`), not a local fixture.

### 2.3 MTU/PMTU observed (no synthetic shaping, no tc/netem)

- Netcup `eth0`: MTU 1500. Established TCP connection to the arm64 host:
  `mss:1448 pmtu:1500`. ICMP from netcup is filtered, so ping-DF gives no
  answer there (reported, not used as proof).
- Oracle `enp0s6`: MTU 9000; `tracepath` shows `pmtu 1500` from hop 2
  (140.91.234.228) onwards; ping-DF: 1472 B ok, **1473 B fails** → path MTU
  1500.
- QUIC packets on the real path (tcpdump on netcup): server Initial/Handshake
  datagrams of 1200, 279 and 138 B; a client→server capture shows a 2400 B UDP
  datagram flagged DF, which is the local GRO aggregate before segmentation
  (wire segments remain ≤1500 B). The hybrid TLS handshake completes with the
  padded 1200 B QUIC Initials and does not fragment at the IP layer; no
  fragmentation, retransmission or handshake failure was observed in the
  captured exchange.
- Limits: one direction (arm64→amd64) and one path; no explicit MTU sweep, no
  IPv6 cell, no artificial MTU changes.

Raw: `raw/mtu/netcup-to-oracle.txt`, `raw/mtu/oracle-to-netcup.txt`,
`raw/wan/quic-tcpdump-mtu.txt`.

## 3. Independent HTTPS backend per architecture

`openssl s_server` 3.0.13 (system OpenSSL; it has no X25519MLKEM768) on the
same host as the real release binary, exercised through the proxy; the hybrid
group itself is covered by the second-EQProxy backend and the macOS OpenSSL
4.1 matrix.

| Cell | amd64 | arm64 |
|---|---|---|
| classical backend, `prefer` | 200, metric `1.3 X25519` | 200, `1.3 X25519` |
| classical backend, `require` | 502 | 502 |
| classical backend, `off` | 200 | 200 |
| mTLS with valid identity | 200 | 200 |
| mTLS without identity | 502 | 502 |
| mTLS with wrong identity | 502 | 502 |
| TLS 1.2 backend, `prefer` | 200, metric `1.2 X25519` | 200, `1.2 X25519` |
| TLS 1.2 backend, `require` | 502 | 502 |

The mTLS cases use `-verify_return_error`; without it OpenSSL logs the
verification error but continues, which is why an earlier run appeared to
accept a wrong client certificate (an `s_server` invocation detail, not a
product behaviour). Raw: `raw/openssl-backend/<arch>/matrix.txt`, `metrics.txt`,
`environment.txt`.

## 4. Vendor patch review

- Diff against the registry copy of `quinn-proto` 0.11.19: exactly four textual
  changes in two files (`src/crypto/rustls.rs`, `src/transport_parameters.rs`),
  no other file differs (`raw/vendor/upstream-diff.txt`). Both licence files
  are byte-identical to upstream
  (`raw/vendor/provenance.txt`); the lockfile has no checksum for the path
  package.
- Making `negotiated_key_exchange_group` public only publishes a value the
  crate already computed after the handshake settles; it is `Option` and EQProxy
  maps `None` to `unknown`. No new panic: the previous `expect` is replaced by
  `.map(...)`. The observation runs once per accepted connection, after
  `got_handshake_data`, so retransmissions cannot duplicate it.
- The `unimplemented!` → `panic!` change in the fallback arm of the
  `apply_params!` write macro keeps the same abort and message; the arm is
  unreachable while the enum and the macro list agree (it is a
  compiler-exhaustiveness placeholder for a future parameter). It is not
  reachable from untrusted traffic in this build; no wire bytes change.
- Dependency audit: `cargo audit 0.22.2` against the **2026-12-05** advisory
  database (commit `7720381`, 2026-12-05T00:15:37+01:00) reports
  **0 vulnerabilities, 0 warnings**, exit 0. The patched path package is
  **not** represented in `cargo audit` output, so its advisories were checked
  explicitly: `RUSTSEC-2026-0342` (patched `>=0.11.17`) and
  `RUSTSEC-2026-0343` (patched `>=0.11.18`); 0.11.19 is unaffected by both.
- **`wasmtime` security update (this closure).** The first final Veyra run was
  REJECTED by eight advisories published on 2026-12-04 for `wasmtime` 50.0.2
  (plugin runtime), including `RUSTSEC-2026-0634` (CVSS 9.8, Cranelift
  spill-slot offsets), `RUSTSEC-2026-0633/0635/0636/0637/0638/0639` and
  `RUSTSEC-2026-0486`. The dependency was updated to **50.0.4** (the patched
  release for all of them); `cargo audit` now reports 0, and the workspace
  suite (998 passed), release E2E, images and Scout were re-run on the new
  binary. A rejected run is preserved in `.veyra/evidence/20261204T234604Z/`
  as historical evidence, not hidden.
  `raw/vendor/dependency-audit.txt`.

## 5. The six baseline `high` findings (Rust Audit)

All six are the versioned, reviewed false positives; the gate reports exactly
six occurrences, 0 new, 0 extra, 0 stale (PASS, exit 0, report
`report/rust-audit-20261205-012156.md`). Individual review:

| # | Rule | Location | Finding | Review / evidence |
|---|---|---|---|---|
| 1 | R20 | `Cargo.toml:1` | `pprof` near `approx` (possible typosquat) | `pprof 0.15` is a real crates.io crate, optional behind the `profile` feature (`eqproxy-cli/Cargo.toml:30`); `cargo tree -i pprof` only resolves when that feature is enabled. Not a typosquat. |
| 2 | R21 | `eqproxy-cli/build.rs:14` | build script runs a command | Runs the checked-in `eqproxy-net/build-support/gen-test-certs.sh` only for non-release profiles (`PROFILE == "release"` returns at lines 10–13); no network, no invented dependency. |
| 3 | R21 | `eqproxy-net/build.rs:14` | same | Same script and same release early return. |
| 4 | R18c | `lints/eqproxy-lints/src/lib.rs:7` | `rustc_ast` near-miss | `lints/eqproxy-lints` is a Dylint `rustc_private` crate outside the workspace members; `rustc_ast` comes from the compiler sysroot with the pinned nightly toolchain, not crates.io. |
| 5 | R18a | `lints/eqproxy-lints/src/lib.rs:8` | `rustc_errors` undeclared | Same: compiler-private crate, declared with `extern crate` under `#![feature(rustc_private)]`. |
| 6 | R18a | `lints/eqproxy-lints/src/lib.rs:9` | `rustc_lint` undeclared | Same. |

Raw: `raw/vendor/baseline-six-highs.txt`. No product code was changed for
these entries; they are not CVEs and are not counted as vulnerabilities.

## 6. Final gates and reuse

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --no-fail-fast`: **998 passed, 0 failed**, exit 0.
- `cargo build --workspace --release`: exit 0.
- Release E2E (`--test-threads=1`): **19 passed, 0 failed, 5 ignored** on macOS
  arm64 (7.54 s), netcup amd64 (final run) and oracle arm64; the five ignored
  are the two handshake benches, the TCP WAN cell, the QUIC WAN cell and the
  container cell, all executed separately (WAN cells in §2, container cells in
  §1, benches re-measured below).
- Veyra Proof: **ACCEPTED**, exit 0, `.veyra/evidence/20261205T000525Z`
  ("All required profile tools executed without blocking findings");
  `cargo-geiger` remains the declared INCONCLUSIVE tool.
- Rust Audit gate: **PASS**, 6/6 reviewed highs, 0 new, report
  `report/rust-audit-20261205-012156.md`.
- Documentation gates (`check-evidence-test-citations.py` and
  `check-short-health-probes.py`, self-test + run): OK, exit 0.
- Release binaries of this closure: `e13a0615` (macOS arm64),
  `8be67c2b` (netcup amd64), `18c297bb` (oracle arm64).
- Reused evidence: the functional matrices of
  [v010-tls-hybrid-kx.md](v010-tls-hybrid-kx.md) still apply to the same TLS
  code paths and were re-run on the final tree (19/0/5 above). The handshake
  performance was **re-measured** on the final binary because the `wasmtime`
  update changed it: amd64 TCP hybrid p50 740.8 µs vs 712.9 µs classical
  (QUIC 1127.0 vs 1100.1), arm64 TCP 2250.9 vs 2150.5 (QUIC 2728.3 vs 2580.0),
  RSS 24 312 / 21 996 KiB, n=300, 0 failed. WAN QUIC was also re-run on the
  final binary (394.3 ms `prefer`, 399.2 ms `require`).

## 7. Limits and risks

- WAN QUIC was proven in one direction (Oracle arm64 → Netcup amd64) on one
  path; the reverse direction was not executed and is not claimed.
- MTU: observed path MTU and packet behaviour, not a controlled sweep; no IPv6
  cell and no artificial MTU changes (forbidden by the prompt).
- Docker Scout inventories the image (base packages + the binary); Rust crate
  dependencies are not part of the image SBOM, so `cargo audit` plus the
  explicit RustSec check of the vendored crate covers that axis instead. The
  two scanners are not substitutes.
- The image healthcheck is inherited from the base/Dockerfile and reports
  `unhealthy` until a configuration is provided; it is not used as a journey
  check here.
- The vendored `quinn-proto` patch must be removed when upstream publishes the
  negotiated group (ADR-0059); the diff is reviewed above.
- `cargo audit` does not resolve path-patched packages, so the patched
  `quinn-proto` was checked against the RustSec database by hand; that check is
  repeated whenever the advisory database changes.
- No FIPS claim, no post-quantum authentication, certificates/signatures stay
  classical.

## 8. Raw index

```
raw/snapshot-manifest.txt / .sha256 / snapshot.tar.sha256
raw/docker/amd64/{image.txt,image-inspect.json,image-metadata.txt,image-inside.txt,
                  container-journeys.log,health-cycle.log,front-listeners.log,
                  scout-cves.txt,scout-cves-before-repin.txt,scout-sbom.spdx.json,
                  docker-version.txt,scout-version.txt}
raw/docker/arm64/{same}
raw/wan/{firewall-before,firewall-add,firewall-remove,firewall-final-remove}.txt
raw/wan/{client-phase-prefer,client-phase-require}.txt
raw/wan/{openssl-quic-X25519MLKEM768,openssl-quic-X25519,
         openssl-quic-require-X25519MLKEM768,openssl-quic-require-X25519}.txt
raw/wan/{server-metrics,server-metrics-after-openssl,server-metrics-after-require}.txt
raw/wan/{quic-tcpdump-mtu,oracle-to-netcup-udp-capture}.txt
raw/mtu/{netcup-to-oracle,oracle-to-netcup}.txt
raw/openssl-backend/{amd64,arm64}/{matrix.txt,metrics.txt,environment.txt}
raw/vendor/{upstream-diff,provenance,dependency-audit,baseline-six-highs}.txt
raw/e2e/{amd64,arm64}/release-e2e.txt
raw/local-macos-arm64/release-e2e.txt
```
