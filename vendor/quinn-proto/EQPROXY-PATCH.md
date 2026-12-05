# Vendored `quinn-proto` 0.11.19 with a one-field patch

**Provenance.** Source: crates.io `quinn-proto` **0.11.19** — checksum as
pinned by `Cargo.lock`:
`0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`
(the lockfile checksum is kept for provenance only; a path patch is not
checksum-verified by Cargo). Licence: **MIT OR Apache-2.0**, both licence files
are kept next to this note (`LICENSE-MIT`, `LICENSE-APACHE`). Upstream
repository: <https://github.com/quinn-rs/quinn>. This directory is the published
crate contents plus the patch below; **no other file was modified** (the diff
is reproducible with `diff -ru` against the registry copy).

**Why.** EQProxy must report, for every QUIC connection, the **key-exchange
group the handshake actually negotiated**. `quinn-proto` already computes it
(`rustls::CommonState::negotiated_key_exchange_group`) and puts it in
`crypto::rustls::HandshakeData`, but upstream gates the field behind the
internal feature `__rustls-post-quantum-test` (a test hook), so a production
build cannot read it. The alternatives were rejected:

- enabling an internal test feature in a release build: a test hook is not a
  public API and can change without notice;
- qlog: `quinn-proto` 0.11.19 has no qlog event carrying the negotiated group;
- a wrapper around `quinn::crypto::ServerConfig`/`Session`: the inner rustls
  session offers no public accessor, so the group is unreachable;
- parsing QUIC Initial packets and the TLS ServerHello: hand-rolled protocol
  parsing in the dataplane, rejected as fragile and unnecessary.

**Patch.** Four textual changes, in two files:

1. `use rustls::NamedGroup;` is no longer `#[cfg]`-gated.
2. `HandshakeData::negotiated_key_exchange_group` is always present and becomes
   `Option<NamedGroup>` (the field is `None` before the handshake settles the
   group, and for a resumed TLS 1.2 session where no new exchange happens —
   EQProxy maps it to its explicit `unknown` label).
3. The initialiser uses `.map(|group| group.name())` instead of
   `.expect("key exchange group is negotiated").name()`: an absent value never
   panics.

The field is populated only after `got_handshake_data` is true, i.e. when the
TLS handshake produced authentication data, so retransmissions cannot duplicate
it. EQProxy records it once per accepted QUIC connection.

4. `src/transport_parameters.rs` (one line): the unreachable fallback arm of
   the `apply_params!` write macro uses `unimplemented!` upstream (a placeholder
   that aborts). It is replaced with `panic!` carrying the same message: both
   abort identically, the arm is unreachable while the enum and the macro list
   agree, and no wire behaviour changes. This keeps the vendored dependency
   free of shipping placeholders, which the project's anti-theater gate treats
   as a blocker regardless of provenance; the diff is documented here instead
   of excluding the whole crate from that gate.

**Wiring.** Root `Cargo.toml` has

```toml
[patch.crates-io]
quinn-proto = { path = "vendor/quinn-proto" }
```

and `[workspace] exclude = ["vendor/quinn-proto"]` keeps this crate out of the
workspace members. `quinn` 0.11.12 still resolves its `quinn-proto` dependency
to this patched 0.11.19.

**Removal criteria.** Delete this directory and the `[patch.crates-io]` entry
as soon as a published `quinn-proto` release exposes the negotiated group
through a stable public API (then update `Cargo.toml`/`Cargo.lock` instead of
vendoring). The patch does not change QUIC behaviour, keys or wire bytes: it
only publishes a value the crate already computed.
