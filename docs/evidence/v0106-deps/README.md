# v0.10.6 — dependency, runtime-base and build-tool review

Language: **English**.

**What this page answers:** which dependency/tool updates were reviewed and
applied for 0.10.6, which were deliberately left at their previous versions to
preserve measured behaviour, and the evidence for that decision.

Raw logs: [raw/](raw/) — initial dry-run/update log, pin-back logs, final
lockfile change lists, vet regeneration log.

## Inputs reviewed (2026-12-25)

- Candidate delta from the last public release **v0.10.4**: all v0.10.5
  changes (O-01…O-10, importer alignment, fuzz/integration input coverage,
  workspace alignment) plus the Wolfi base update and the HTTP/3 test race fix
  already on `main` after the failed v0.10.5 tag.
- `cargo audit` before and after: **exit 0, 0 vulnerabilities** (321 → 318
  crate dependencies after the reviewed changes).
- `cargo deny check`: advisories/bans/licenses/sources **ok**, exit 0.
- `cargo update --dry-run`: showed 90 compatible packages available; the
  complete candidate update was inspected and initially applied. The final
  applied set is in [raw/applied-lock-changes.txt](raw/applied-lock-changes.txt);
  fuzz-workspace updates are in
  [raw/fuzz-lock-changes.txt](raw/fuzz-lock-changes.txt).
- Runtime base: `cgr.dev/chainguard/wolfi-base:latest` index digest
  `sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc`
  (amd64 manifest `sha256:f3f22dd3…`, arm64 `sha256:25de3aff…`, glibc
  2.44-r39), already pinned in `docker/Dockerfile` by commit e668f29.
  Docker Scout v1.28.0 on the base gave 0C/0H/0M/0L on both architectures;
  the full-image preflight (Scout v1.30.0) is the required gate and is
  recorded in the release record/preflight artifact.
- Rust toolchain: pinned `1.100.0` in `rust-toolchain.toml` and
  `docker/Dockerfile`; `rustup check` shows 1.100.1 and 1.101.0 available.
  They were **not** adopted: they would change the built artifact (build
  effective) and the measured O-09/O-01 binaries need their attribution; no
  RustSec advisory requires a compiler bump. This is a deliberate pin, not an
  unreviewed omission.
- Docker Scout CLI gate pin: updated from v1.25.0 (installer commit c7ac4ce…)
  to **v1.30.0** (commit `871b9c1dd13adec356d4a292269974a100864191`) in
  `release.yml`, used by both the workflow_dispatch preflight and the tag
  pipeline. Local verification used v1.28.0 before the workflow pin; the
  preflight run records its actual `docker scout version` in
  `scout/SCOUT-VERSION.txt`.
- `cargo-cyclonedx` remains installed by the workflow without a version pin;
  SBOMs are generated from the same workspace/lock at build time (release
  verification checks their component version 0.10.6).
- No GitHub Action SHA or secret name changed except the Scout CLI pin; no
  new dependency, feature flag or runtime was added.

## Applied (final lockfile)

Compatible updates kept:

- CLI/argument parsing and terminal styling: clap 4.6.7→4.6.10 (+clap_builder,
  clap_derive, clap_lex), anstream/anstyle/anstyle-parse/anstyle-query/
  anstyle-wincon, colorchoice.
- Compression: brotli 9.0.0→9.1.6, brotli-decompressor 6.0.1→6.4.2,
  flate2 1.1.10→1.1.11, crc32fast 1.5.3→1.5.6, zlib-rs 0.6.8→0.6.10.
- Build/proc-macro and WASM support crates: syn 3.0.9→3.0.10, anyhow,
  arrayvec, autocfg, bumpalo, gimli, regalloc2, target-lexicon, postcard,
  jobserver, find-msvc-tools, wasm-bindgen family, js-sys, jni family,
  simd_cesu8, xattr, windows-link/windows-sys, android_system_properties.
- Workspace crates 0.10.5→0.10.6 (version bump; internal requirements
  `^0.10.6`); fuzz/Cargo.lock contains the matching workspace versions and
  compatible updates for the independent fuzz graph (local tooling, not a
  shipped artifact).

Final `Cargo.lock` diff is summarised in
[raw/applied-lock-changes.txt](raw/applied-lock-changes.txt); every entry was
built, linted and tested. `cargo vet regenerate exemptions` was run; the
regenerated supply-chain store passes `cargo vet --locked` with **317
exemptions** (these are exemptions, not new audits).

## Deliberately not applied

### TLS stack (behaviour regression found and rejected)

Updating to rustls 0.23.49 / aws-lc-rs 1.20.0 / rustls-pki-types 1.16.0 /
rustls-webpki 0.103.17 / hyper-rustls 0.27.11 / webpki-roots 1.0.12 / pem
4.0.1 / rcgen 0.14.12 initially required replacing deprecated builder calls
with explicit providers (the intermediate branch was compiled and tested).
The full suite then failed two real TLS hybrid tests:

- `client_offer_order_and_require_select_the_expected_group` expected
  X25519 for a classical-first client offer under prefer; the updated rustls
  selected X25519MLKEM768.
- `egress_policy_selects_the_documented_group_and_keeps_verification`
  expected the classical fallback to report X25519; it reported secp384r1.

rustls 0.23.49's server handshake now chooses its key-exchange group by the
new internal server ranking (`NamedGroup::rank`) rather than the client's
order, breaking EQProxy's documented prefer semantics and fallback test.
No public hook exists to restore the old selection. The update was reverted:
rustls 0.23.46, rustls-pki-types 1.15.1, rustls-webpki 0.103.16, aws-lc-rs
1.18.2, aws-lc-sys 0.46.0, hyper-rustls 0.27.10, webpki-roots 1.0.10, pem
4.0.0, rcgen 0.14.11, h2 0.4.20, hyper 1.13.0, hyper-util 0.1.21, rand
0.10.3, rand_pcg 0.10.2, getrandom 0.4.3. The deprecated-builder edits were
reverted too; the documented TLS behaviour stays tested and shipped.

### O-09 measured runtime path

The 24 h soak PASS for v0.10.5 was measured on binary e316346d… (archive
7bd6ebd3…). To keep its attribution, the runtime crates used by that soak
configuration (plain HTTP/1.1, admin reload, apply/validate loop) were pinned
back to their previous versions after review: tokio 1.53.3, mio 1.2.4,
socket2 0.6.5, libc 0.2.190, errno 0.3.14, bytes 1.12.1, http 1.5.0,
httpdate 1.0.3, memchr 2.8.3, regex/regex-automata/regex-syntax 1.13.1/0.4.18/
0.8.11, thiserror 2.0.21, log 0.4.34, tracing 0.1.44 / tracing-core 0.1.36 /
tracing-attributes 0.1.31, signal-hook-registry 1.4.8, smallvec 1.16.4,
hashbrown 0.17.1, indexmap 2.14.2, ahash 0.8.12, allocator-api2 0.2.21,
itoa 1.0.18, rustc-hash 2.1.3, uuid 1.29.0, zerocopy/zerocopy-derive 0.8.63,
zeroize 1.9.1, cpufeatures 0.3.1, cc 1.8.0.
The final applied updates are outside the measured soak path (TLS is held at
its old versions as above; CLI startup, compression, build/proc-macro and
WASM support crates are not exercised by the soak), so the old soak result is
still applicable and remains attributed to its actual binary. No new 24 h
soak was run; O-01 is revalidated on the final candidate in both
architectures as recorded in the release record.

### Unchanged / deferred

- No Rust compiler bump (see above).
- No new crate dependency and no license/policy change (`deny.toml` unchanged).
- `wasmtime` stays at 50.0.5; `quinn`/`h3` stay at their prior versions;
  the vendored quinn-proto patch remains as reviewed in ADR-0059.
