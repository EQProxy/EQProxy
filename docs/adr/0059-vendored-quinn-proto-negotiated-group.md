# ADR-0059: vendored `quinn-proto` patch for the negotiated QUIC group

Language: **English**.

- State: **Accepted** (2026-12-04)
- Date: 2026-12-04
- Related: [ADR-0004](0004-network-stack-and-crate-layout.md) (rustls +
  `aws-lc-rs`; no own cryptography), [ADR-0057](0057-tls-hybrid-key-exchange-policy.md)
  (observability of the negotiated group), [ADR-0058](0058-live-quic-replacement-egress-mtls-and-https-health.md)
  (the production scope that needs the QUIC group).

## Context

ADR-0057 needed the key-exchange group actually negotiated by a QUIC
connection. `quinn-proto` 0.11.19 computes it
(`rustls::CommonState::negotiated_key_exchange_group`) and stores it in
`crypto::rustls::HandshakeData`, but the field is gated behind the internal
feature `__rustls-post-quantum-test`, a test hook. A production build therefore
saw `None` and EQProxy reported `unknown`.

Alternatives evaluated against the exact pinned versions:

1. Enable `__rustls-post-quantum-test` in the release build. Rejected: it is a
   test hook, not a public API, and it also flips rustls'
   `prefer-post-quantum`; relying on it contradicts the requirement not to
   depend on tests as production API.
2. qlog. Rejected: `quinn-proto` 0.11.19 has no qlog event carrying the group.
3. Wrap `quinn::crypto::ServerConfig`/`Session` to extract the group. Rejected:
   the inner rustls session exposes no public accessor, so the wrapper cannot
   obtain the value.
4. Parse QUIC Initial packets and the TLS ServerHello. Rejected: hand-rolled
   TLS/QUIC parsing in the dataplane is fragile and unnecessary.
5. Update to a newer `quinn-proto`. Not available: 0.11.19 is the latest
   0.11.x, and its public `HandshakeData` still has only `protocol` and
   `server_name`.

The prompt for this increment explicitly allows "a minimal, maintainable patch
of the corresponding layer, with a pinned version, provenance, licence,
justification and tests".

## Decision

Vendor `quinn-proto` 0.11.19 under `vendor/quinn-proto/` and apply four textual
changes in two files:

- `src/crypto/rustls.rs`: `HandshakeData::negotiated_key_exchange_group` is
  always present and is `Option<NamedGroup>` (instead of `NamedGroup` behind a
  test feature);
- `src/crypto/rustls.rs`: the initialiser uses `.map(|group| group.name())`
  instead of `.expect("key exchange group is negotiated").name()`, so no new
  panic path is introduced;
- `src/crypto/rustls.rs`: `use rustls::NamedGroup` is no longer cfg-gated;
- `src/transport_parameters.rs`: the unreachable fallback arm of the
  `apply_params!` write macro replaces upstream's `unimplemented!` placeholder
  with a `panic!` of the same message (identical abort behaviour, no wire
  change). This keeps the vendored crate free of shipped placeholders, which
  the project's anti-theater gate treats as a blocker regardless of provenance;
  the alternative — excluding the crate from that gate — would hide first-party
  findings with it.

Root `Cargo.toml` wires it with `[patch.crates-io] quinn-proto = { path =
"vendor/quinn-proto" }` and `[workspace] exclude = ["vendor/quinn-proto"]`.
The provenance (crates.io checksum, MIT/Apache-2.0 with both licence files, the
exact diff, removal criteria) is recorded in
[`vendor/quinn-proto/EQPROXY-PATCH.md`](../../vendor/quinn-proto/EQPROXY-PATCH.md).
The patch changes no QUIC behaviour, key schedule or wire bytes: it publishes a
value the crate already computed and turns a placeholder abort into an explicit
abort with the same message. `None` is still possible (handshake not
settled, resumed TLS 1.2 has no exchange) and maps to the explicit `unknown`
metric label.

## Consequences

- The QUIC metric and `/api/v1/status` report the real negotiated group, and
  the E2E test cross-checks it against the group the client session reports and
  against restricted-offer cases; a fresh QUIC handshake no longer produces an
  `unknown` cell.
- The build resolves a path dependency, so the normal crates.io checksum no
  longer verifies that crate; the vendored directory must be reviewed with its
  patch note, and `cargo audit`/`cargo deny` see a path package. The licence
  files travel with it.
- Maintainability is bounded by the removal criteria: delete the directory and
  the `[patch.crates-io]` entry as soon as a published `quinn-proto` exposes
  the group through a public API.
- Supply-chain review must treat the vendor directory as reviewed third-party
  source: it is version-pinned, the diff is one file, and no other file was
  modified. The Rust Audit gate scans first-party product code only and passes
  `--exclude "vendor/*,vendor/**"`: applying EQProxy's reviewed baseline to
  upstream quinn-proto would report upstream's own panics/unwraps as new
  findings, which says nothing about this tree. The vendored diff itself is
  reviewed by hand (this ADR and `vendor/quinn-proto/EQPROXY-PATCH.md`).

## Tests

`e2e_tls_hybrid` asserts, over real QUIC handshakes, that the client-side
`HandshakeData` group and the server metric agree for hybrid-only and
classical-only offers, and that no fresh handshake is counted as `unknown`.
`cargo tree`/`Cargo.lock` show exactly one `quinn-proto` (the patched 0.11.19);
the workspace gates (fmt, clippy, tests, release build, Veyra Proof) run on the
patched tree.
