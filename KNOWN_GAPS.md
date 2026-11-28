# Known gaps

Language: **English**.

**What this page answers:** what the published v0.10.1 does not do, or does not
prove yet, so a trial on a staging config starts from an honest list. It is not
a roadmap; the reasons and the rejected alternatives are in the linked ADRs.
Last reviewed 2026-11-28 against the `release/v0.9.5` tree at `2ba60d6`, the
`v0.10.1` tag target ([release record](docs/release-0.10.1.md)); the previous
`v0.10.0` was cut from `bdf88bb` on 2026-11-17
([record](docs/release-0.10.0.md)).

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
  EQProxy does not watch the API server.

## Implemented with narrower semantics

- `map` conditions support `equals` matching only.
- `error_pages` with `format = "raw"` keeps only the status, `Content-Type` and
  body of the file; the generated `Date` replaces any written in it.
- An origin that omits `Date` is relayed as-is: the proxy stamps only the
  responses it generates itself.
- The `100 Continue` interim response carries no header fields.

## Experimental or unproven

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
- **The `convert_duration` overflow is fixed in the published v0.10.1.** The
  `config_import` fuzz target found it after `v0.10.0` was published: `1e400`
  saturates one part to `u64::MAX` and the next part wraps (a wrong duration in
  a release build, an abort when overflow checks are on). The accumulator now
  rejects a part that is not finite or does not fit (`checked_add`) and leaves
  the directive to the existing «duración no reconocida» review; the regression
  `a_duration_that_cannot_fit_is_reviewed_not_wrapped` and the fuzz-artifact
  reproduction are release gates ([record](docs/release-0.10.1.md)).
- **HTTP/3 is not covered by the SNI/Host rule of v0.10.1.** The QUIC path is
  experimental and maintained; it does not compare the handshake name with
  `Host` yet ([ADR-0053](docs/adr/0053-sni-and-host-must-match.md),
  [ADR-0055](docs/adr/0055-http3-and-wasm-stay.md)).
- **The WASM host is maintained** ([ADR-0055](docs/adr/0055-http3-and-wasm-stay.md)):
  ABI v1, deny-by-default capabilities and a per-invocation `Store`; since
  ADR-0054 the guest runs on the blocking pool, not on the async worker.
  There is no retirement version.
- **A request field value that is not UTF-8 is a `400` in v0.10.1**
  (EXT-M-05): the rule engine stores text and the forwarded bytes must match
  the decision. Upstream response bytes keep their exact bytes.
- **No users outside the author yet.** v0.10.1 is not declared production
  ready; the Phase 9 gate is pending.
- **The v0.10.1 release is Linux-only:** no Darwin binary is published, so macOS
  users build from source. The macOS binaries verified locally during
  preparation were never shipped.

## Limits of the evidence

- The migration matrix is **13 declared cases × 5 implementations = 65/65**,
  not a proof for arbitrary configurations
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
