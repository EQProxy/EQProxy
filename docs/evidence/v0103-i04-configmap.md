# I-04 — ingress-nginx ConfigMap: inventario, conversiones y dataplane

Status: **CLOSED** (listener-level dataplane) with the residual limitations
listed at the end. Review the **HTTP/2/HTTP/3 runtime NOT EXECUTED** note before
calling the whole proxy production-ready.

## Reference and inventory

- Pinned revision `kubernetes/ingress-nginx`
  `dbb11b92ddb77bee9c35e462479129354c84f939`, `configmap.md`
  SHA-256 `f0bbf0b57bc10fa4549069426fd30b8d55412643831ab5bb646df0de677606de`.
- **192 rows, 192 unique names**; snapshot
  `eqproxy-config/tests/fixtures/ingress-nginx-configmap-192.txt`.
- Registry `eqproxy-config/src/import/configmap_annotations.tsv`; generator
  `eqproxy-config/src/import/configmap_inventory.rs`; table
  `docs/ingress-nginx-configmap.md`.
- Regenerate: `EQPROXY_UPDATE_CONFIGMAP_TABLE=1 cargo test -p eqproxy-config
  import::configmap_inventory::tests::table_is_current`.
- Counts: **10 convertidas, 168 revisar, 12 rechazadas, 2 no traducidas**
  (192). Extra code keys outside the official table remain documented
  separately: `access-log`, `enable-prometheus-metrics`, `max-connections`.
- Roadmap says 183; the pinned document has 192. No source list explains the
  nine-name difference and I do not invent one.

## Implemented conversions (real dataplane)

| ConfigMap | Schema / runtime | Precedence and limits |
|---|---|---|
| `proxy-body-size` | `listener.limits.max_body_bytes` | annotation wins; `0` = unlimited; invalid reviewed, not emitted |
| `proxy-connect-timeout` | `listener.connect_timeout` | annotation wins; duration grammar |
| `proxy-read-timeout` | `listener.backend_read_timeout`; `ResolvedListener::upstream_read_timeout()` | pause between upstream reads (response head and body); annotation wins |
| `proxy-send-timeout` | `listener.backend_send_timeout`; `ResolvedListener::upstream_send_timeout()` | pause between upstream writes under backpressure; annotation wins |
| `proxy-buffer-size` | `listener.limits.response_head_bytes` | independent from `max_head_bytes` (request head); annotation wins; over-limit head fails closed with **502** |
| `proxy-real-ip-cidr` | `listener.real_ip_cidrs` + `RealIpPolicy` | explicit IPv4/IPv6 allowlist; requires `enable-real-ip`; untrusted peers cannot spoof |
| `enable-real-ip` | activates the above | only with a valid CIDR list |
| `forwarded-for-header` | `listener.real_ip_header` | active with the trusted chain |
| `compute-full-forwarded-for` | `real_ip_recursive = true` | right-to-left walk of trusted hops |
| `use-forwarded-headers` | `listener.forwarded_headers = "replace"` | only with `enable-real-ip` + valid `proxy-real-ip-cidr`; otherwise review |

`ResolvedListener` has separate `backend_read_timeout` and
`backend_send_timeout`; `copy_exact_dual` (`eqproxy-net/src/http1.rs`) uses the
read bound for the reader and the send bound for the writer. The HTTP/1.1
response-head path uses `upstream_response_head_timeout()` and
`limits.response_head_bytes`; HTTP/2 and HTTP/3 relays use the same fields.
`RealIpPolicy` resolves the effective client before ACL, rate limit, affinity,
access log and forwarded-header emission; the socket peer remains known but is
not used for those decisions.

## Netcup amd64 / Oracle arm64 real-binary matrix

Final binaries:

- Netcup amd64: `d2b396782b7c9f9bf2e1db0c4914a896ce96f51be651d3faa766ae9556f56157`
- Oracle arm64: `d7a76265b9a390b77d00dbd3b4c78861d236d1973deeaa09abcc22c30fbd85d6`

`bash /tmp/i04_dp_arch.py` (real Python backend/client, real EQProxy process):

| Scenario | Netcup amd64 | Oracle arm64 |
|---|---|---|
| read: 200 ms bound, one byte then 1 s pause | **203 ms**, `200`, 1 body byte, cut | **201 ms**, `200`, 1 body byte, cut |
| send: 200 ms bound, backend never reads, 8 MiB request | **213 ms**, reset | **212 ms**, reset |
| buffer: `response_head_bytes = 1024`, 3000-byte upstream header | **502** | **502** |
| buffer: normal upstream header | **200** | **200** |
| buffer: 3000-byte **request** header + normal response | **200** | **200** |
| real IP trusted `127.0.0.1/32`, XFF `203.0.113.9`, ACL `203.0.113.9` | **200**, backend saw `xff=203.0.113.9` | **200**, same |
| real IP untrusted CIDR list, spoofed XFF | **403** | **403** |
| chain `203.0.113.9, 198.51.100.7`, recursive | **403** (rightmost untrusted) | **403** |

Body size, from `bash /tmp/i04_http_arch.sh`:

| Case | Netcup | Oracle |
|---|---|---|
| ConfigMap `16k`, annotation `8k`, 10 KiB POST | **413** | **413** |
| same, 4 KiB POST | **200** | **200** |
| ConfigMap `0`, 64 KiB POST | **200** | **200** |

Connect timeout, final binaries:

- Netcup local drop rule, 200 ms bound: **502 after 211 ms**.
- Oracle via a dedicated Netcup port and a temporary `iptables` DROP limited to
  Oracle's source IP/port (Netcup root, rule removed and verified absent):
  **502 after 205 ms**. This proves a real expiry, not an immediate refusal or
  DNS error.

## Targeted tests

```text
cargo test -p eqproxy-net --test e2e_upstream_timeouts
  2 passed (read stall, blocked send)
cargo test -p eqproxy-net --test e2e_limits
  7 passed (including the independent response-head bound)
cargo test -p eqproxy-net --lib real_ip_tests
  4 passed (trusted, untrusted spoof, recursive chain, malformed)
cargo test -p eqproxy-config --lib import::ingress::configmap_tests
  4 passed (43-key fixture, every key reported, real dataplane fields)
cargo test -p eqproxy-config --lib import::ingress::inventory_conversion_tests
  1 passed
cargo test -p eqproxy-config --lib validate::tests::dataplane_timeout...
  1 passed (invalid CIDR and response-head range; valid combination)
cargo test -p eqproxy-config --lib import::configmap_inventory
  2 passed (192 both directions, table current)
```

CLI import of the 43-key fixture: `11 converted, 0 degraded, 27 with notes,
3 rejected`; `config validate` returns `config OK`.

## Dylint / Rust Audit / Veyra / geiger

- **Dylint: PASS** after the repair (6.4, nightly-2026-10-22):
  `cargo dylint --all` exit 0; UI test exit 0.
- **Rust Audit: PASS**, exit 0, `report/rust-audit-20261208-193219.md`:
  6 reviewed baseline highs, 0 new, 0 extra, 0 stale.
- **Veyra: ACCEPTED**, evidence `.veyra/evidence/20261208T183251Z/report.md`.
  All required profile tools executed: rustfmt, cargo check, clippy, **cargo
  test (149.5 s, OK)**, cargo-audit, anti-theater, nextest, llvm-cov, deny,
  machete, **dylint**, semver-checks and veyra-e2e. The earlier 900 s timeout
  was caused by unrelated desktop load (load average ~60-89 from BTLEServer,
  fileproviderd and a separate exyonq build); the controlled run passed
  cargo-test in 149.5 s.
- **geiger: INCONCLUSIVE** (coverage warnings in 4 dependency runs); not a
  pass. Veyra's decision is still ACCEPTED because geiger is not a blocking
  tool in this profile, but the unsafe count is a lower bound and is not
  reported as a PASS.

## Limitations, not hidden

- **Per-route different values on one listener:** the conversion is
  listener-level. When two Ingress objects on the same address declare
  different read/send/buffer values, the importer emits a **review** diagnostic
  and keeps the first; it does not silently promise route-level values. Use
  separate listener addresses for different values. This is a deliberate
  limitation of the current importer, not a silent conversion.
- **HTTP/2:** verified over real h2c on both architectures (read `200` + reset
  at 202/206 ms, send reset at 212/211 ms, response-head buffer `502`/`200`,
  trusted IP `200`/spoof `403`); the exact rows are in
  `docs/evidence/v0103-i05-types.md`.
- **HTTP/3:** the initial `502` was a **stale EQProxy process from a previous
  failed probe** still bound to the port (its log connected to an old backend
  port while the new TOML used another). After identifying and terminating it,
  the same aioquic client got **200**, read reset at 218/215 ms, buffer
  `502`/`200` and IP `200`/`403` on both architectures. H3 **send timeout**
  is **NOT EXECUTED** (client sent 0 bytes before reset).
- Chunked request/response bodies still use the existing per-direction
  inactivity bound in some copy helpers; the exact-length paths are those
  proven above.
- No commit/push/tag/release. ACME remains `b02c7b5`, I-01…I-03 preserved.

## Precedencia por ruta — estado final (abierta)

`proxy-connect-timeout`, `proxy-read-timeout`, `proxy-send-timeout` y
`proxy-buffer-size` siguen resolviéndose por listener: la anotación de una
Ingress se fusiona en `Settings` y la primera gana con revisión. El dataplane
lee `ResolvedListener`; no existe todavía un `RouteOverrides` en schema, IR, CLI
ni HTTP/1-2/3. No hay tráfico de dos rutas con valores distintos que demuestre
la precedencia; el remanente sigue **BLOQUEADO** y no altera el recuento de I-07.
