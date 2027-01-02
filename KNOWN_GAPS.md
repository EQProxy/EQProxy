# Known gaps

Language: **English**.

**What this page answers:** what the v0.10.6 release does not do, or does not
prove yet, so a trial on a staging config starts from an honest list. It is not
a roadmap; the reasons and the rejected alternatives are in the linked ADRs.
Last reviewed 2026-12-31 for the v0.10.7 worktree; the current published
release remains v0.10.6 ([release record](docs/release-0.10.6.md)); `v0.10.5` is a preserved tag whose
publication was blocked at the Scout gate (see its record), `v0.10.4` was cut
from `cff9b9a`, `v0.10.3` from `23de643`, `v0.10.2` from `3fc17b5`, `v0.10.1`
from `2ba60d6` and `v0.10.0` from `bdf88bb`.

## Out of scope by decision

- **FastCGI, uwsgi and scgi** — not implemented
  ([ADR-0032](docs/adr/0032-fastcgi-uwsgi-scgi-decision.md)).
- **Cache `stale-while-revalidate` / `stale-if-error`** — the cache serves,
  revalidates and locks, but not the stale directives
  ([ADR-0034](docs/adr/0034-http-response-cache.md)).
- **Native service discovery** — no Consul/Eureka/xDS client; backends are
  configured, resolved by DNS and health-checked
  ([ADR-0044](docs/adr/0044-no-native-service-discovery.md)).
- **Kubernetes controller** — ingress-nginx objects are imported as files;
  EQProxy does not watch the API server and does not reconcile Ingress. Running
  EQProxy inside Kubernetes is supported, but changing an Ingress requires the
  operator to export, import, read the report, validate and reload (SIGHUP or
  the service manager); there is no automatic update.

## Implemented with narrower semantics

- **Hybrid key exchange ships one group.** The only hybrid group exposed is
  `X25519MLKEM768`; `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and pure
  `MLKEM768` are rejected by the gate rather than accepted and ignored.
  Certificate authentication stays classical and no FIPS claim is made. The
  negotiated group is observable on TCP and QUIC; QUIC reads it through a
  locally vendored, one-field patch of `quinn-proto` 0.11.19
  ([ADR-0059](docs/adr/0059-vendored-quinn-proto-negotiated-group.md)), which
  must be removed when upstream exposes the value publicly. See
  [ADR-0057](docs/adr/0057-tls-hybrid-key-exchange-policy.md).
- **TLS operational scope of the hybrid slice.** Egress mTLS
  (`client_cert`/`client_key`) and `type = "https"` health checks exist, but a
  client identity rotates only through a reload/admin write (the in-place
  certificate endpoint covers listener certificates, not the egress identity),
  an HTTPS check cannot probe a Unix-domain socket, and the Docker image /
  Docker Scout journey is not part of the verified evidence where the
  environment forbids `docker`
  ([ADR-0058](docs/adr/0058-live-quic-replacement-egress-mtls-and-https-health.md)).

## Experimental or unproven

- **v0.10.7 residual protocol and scope limits.** The four narrow-semantics
  entries were closed and removed by S-09; exact behavior, the row→test map
  and the protocol matrix remain in
  [docs/v0107-semantics-matrix.md](docs/v0107-semantics-matrix.md). Remaining
  limits are: `map` is a key table for rule conditions and the `$map` response
  placeholder, not a general variable/expression engine (`geo`, `set`,
  `split_clients` and regex keys remain out of scope); raw error pages are
  not templates or a byte-for-byte passthrough and `Transfer-Encoding` input
  is refused; `force_proxy_date` is an HTTP-only ordinary/cache-response
  policy and a missing origin `Date` is still not synthesized by default; and
  configured `continue_headers` are delivered only in EQProxy's own HTTP/1.1
  `100 Continue`. HTTP/2 informational responses remain status-only, HTTP/3
  skips them, and gRPC/protocol-switch/tunnel paths do not use that emitter.
  H2, H3, gRPC, upgrade and CONNECT now have dedicated real-binary E2E wire
  coverage in `e2e_continue_headers.rs`. The only remaining importer gap is
  source-justified: none of the supported source formats exposes a directive
  for fields of the generated `100 Continue`, so no importer may infer them
  from generic response headers. The
  permanent test targets are
  [e2e_rules.rs](eqproxy-net/tests/e2e_rules.rs),
  [e2e_map_volatile.rs](eqproxy-cli/tests/e2e_map_volatile.rs),
  [e2e_error_page_raw_headers.rs](eqproxy-cli/tests/e2e_error_page_raw_headers.rs),
  [e2e_date_cache.rs](eqproxy-cli/tests/e2e_date_cache.rs) and
  [e2e_continue_headers.rs](eqproxy-cli/tests/e2e_continue_headers.rs).
- **HTTP/3** is experimental but **maintained**: browsers and `curl` over h3
  are unverified, and the QUIC adversarial tests of
  [THREAT_MODEL](THREAT_MODEL.md) T19 are not executed
  ([ADR-0013](docs/adr/0013-http3-quic.md)). "Experimental" means
  unverified, not deprecated: the retirement announced in v0.10.0 is
  withdrawn ([ADR-0055](docs/adr/0055-http3-and-wasm-stay.md)).
- **HTTP/3 stays behind the operator's explicit `quic = true`** and is never
  announced (`Alt-Svc`) unless that flag turns it on; no test and no migration
  path depends on it being on. That is an operational default, not a
  deprecation ([ADR-0055](docs/adr/0055-http3-and-wasm-stay.md)).
- **The standalone `eqproxy_migrate.py` converter is deprecated and retires in
  `0.10.8`.** `eqproxy config import` replaces it; the script is
  maintainer-local (`ROADMAP EQPROXY/`, in `.git/info/exclude`) and is not part
  of any release artifact.
- **The `convert_duration` overflow is fixed in v0.10.1.** The
  `config_import` fuzz target found it after `v0.10.0` was published: `1e400`
  saturates one part to `u64::MAX` and the next part wraps (a wrong duration in
  a release build, an abort when overflow checks are on). The accumulator now
  rejects a part that is not finite or does not fit (`checked_add`) and leaves
  the directive to the existing «duración no reconocida» review; the regression
  `a_duration_that_cannot_fit_is_reviewed_not_wrapped` and the fuzz-artifact
  reproduction are release gates ([record](docs/release-0.10.1.md)).
- **HTTP/3 is not covered by the SNI/Host rule (still not applied to HTTP/3).** The QUIC path is
  experimental and maintained; it does not compare the handshake name with
  `Host` yet ([ADR-0053](docs/adr/0053-sni-and-host-must-match.md),
  [ADR-0055](docs/adr/0055-http3-and-wasm-stay.md)).
- **The WASM host is maintained** ([ADR-0055](docs/adr/0055-http3-and-wasm-stay.md)):
  ABI v1, deny-by-default capabilities and a per-invocation `Store`; since
  ADR-0054 the guest runs on the blocking pool, not on the async worker.
  There is no retirement version.
- **A request field value that is not UTF-8 is a `400`**
  (EXT-M-05): the rule engine stores text and the forwarded bytes must match
  the decision. Upstream response bytes keep their exact bytes.
- **No users outside the author yet.** v0.10.6 is not declared production
  ready; the Phase 9 gate is pending.
- **The v0.10.6 release is Linux-only:** no Darwin binary is published, so macOS
  users build from source. The macOS binaries verified locally during
  preparation were never shipped.

## Limits of the evidence

- **Integrated ACME is verified only in part.** HTTP-01, TLS-ALPN-01 and
  DNS-01 (wildcard, automatic acme-dns **and** Cloudflare with a real scoped
  token) were issued against Let's Encrypt staging on amd64; all three were
  also issued on native arm64 (8080/8443 behind a temporary TCP relay).
  EAB, multi-SAN and multi-set were exercised against the **Pebble test CA**
  with EAB required, including HTTP-01/TLS-ALPN-01 on arm64. A **public CA
  that requires EAB** was not available, so that specific combination remains
  unverified. See [docs/evidence/v0103-acme.md](docs/evidence/v0103-acme.md).
  On a multi-set listener TLS-ALPN-01 is answered only by the first set.

- **Importer scope is not compatibility.** Envoy is detected and imported but
  not fully converted; Caddy and Traefik directives listed as `revisar` /
  `rechazado` in ADR-0056/ADR-0061 (for example Traefik `retry`,
  `circuitBreaker`, `errors`, `replacePath*`, `compress`, `passHostHeader=false`
  and certificate files, or Caddy static-file serving) have no automatic
  equivalent.
- The migration matrix is **14 declared cases × 5 implementations = 70/70** for
  the four original sources, not a proof for arbitrary configurations; Caddy
  and Traefik have their own corpora and differentials
  ([method and limits](docs/migration/README.md)).
- The differential corpus covers declared shared semantics; a green corpus is
  the absence of a counterexample, not equivalence
  ([corpus](docs/differential-corpus.md)).
- The published source tarball is not rebuilt in CI. The v0.9.4 tarball's
  SHA-256 was verified against the published `SHA256SUMS.txt`, but the file-list
  inspection belongs to the v0.9.1 cut
  ([release checklist §5.2](docs/release-0.9.1.md#52-not-verified-by-hand)).

## Report a gap

Open an issue with a sanitised config and the command that failed:
<https://github.com/EQProxy/EQProxy/issues>.
