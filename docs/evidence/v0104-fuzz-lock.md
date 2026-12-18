# v0.10.4 — fuzz workspace dependency refresh (follow-up 2026-12-19)

Language: **English**.

**What this page answers:** how the independent `fuzz` workspace lock was
moved to the Wasmtime 50.0.5 set, which effective versions and checksums it
carries, and which checks were executed on that workspace. The release tag
`v0.10.4` still carries the older `fuzz/Cargo.lock`; these changes are in the
working tree for review and are not committed, pushed or tagged.

## Scope and change

- Only `fuzz/Cargo.lock` changed. `Cargo.lock` (root) and every manifest
  (`Cargo.toml`, `fuzz/Cargo.toml`) are unchanged: `git status --short` shows
  only the fuzz lock plus the documentation/evidence updates of this
  follow-up. Root `Cargo.lock` SHA-256 before and after:
  `73f4965ac85acefe1d17ced4f4990bbda3d1822d7e719d570dc14eeeeda41500`.
- `fuzz/Cargo.lock` SHA-256 before:
  `54634889f3c87b4e9bb6ab1e2334bbfa92d131c9fb168037b8859afa57e5d283`; after:
  `8b22021263fba701df97438236099bf89db9f68c9c61bec0ea5d7d14f5980ec1`.
- Diff: 64 insertions / 64 deletions (version and checksum lines for the
  updated packages only); no dependency edges changed.

Commands (from the repository root):

```bash
cargo update --manifest-path fuzz/Cargo.toml -p wasmtime --precise 50.0.5
# advisory-driven lock updates, still inside the same manifests:
cargo update --manifest-path fuzz/Cargo.toml -p serde_json --precise 1.0.157
cargo update --manifest-path fuzz/Cargo.toml -p rustls-webpki --precise 0.103.16
cargo update --manifest-path fuzz/Cargo.toml -p webpki-roots --precise 1.0.10
cargo update --manifest-path fuzz/Cargo.toml -p serde --precise 1.0.230
cargo update --manifest-path fuzz/Cargo.toml -p pin-project-lite --precise 0.2.19
```

The first command moved the whole Wasmtime 50.0.5 family (Cranelift and
Pulley included). After it, `cargo audit --file fuzz/Cargo.lock` still
reported five vulnerabilities and four yanked-crate warnings in unrelated
crates; the remaining commands refreshed those entries to the versions the
root lock already carries, within the existing manifest requirements. No
manifest change was necessary.

## Effective versions

| Family | Version in `fuzz/Cargo.lock` |
|---|---|
| `wasmtime`, `wasmtime-environ`, `wasmtime-internal-*` (10 crates) | 50.0.5 |
| `pulley-interpreter`, `pulley-macros` | 50.0.5 |
| `cranelift-*` (13 crates: assembler-x64, bforest, bitset, codegen, control, entity, frontend, isle, native, srcgen and meta/shared) | 0.137.5 |
| `serde`, `serde_core`, `serde_derive` | 1.0.230 |
| `serde_json` | 1.0.157 |
| `rustls-webpki` | 0.103.16 |
| `webpki-roots` | 1.0.10 |
| `pin-project-lite` | 0.2.19 |

The 32 compared packages (the Wasmtime/Cranelift/Pulley family plus the
advisory-driven crates) have the same versions and checksums in `Cargo.lock`
and `fuzz/Cargo.lock` (0 mismatches); the fuzz entries are the set already
resolved and shipped by the root lock.

## Checks executed

| Command | Result |
|---|---|
| `cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 --locked` | exit 0 |
| `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` | exit 0 (23.81 s) |
| `cargo check --manifest-path fuzz/Cargo.toml --bins` (fuzz.yml procedure) | exit 0 |
| `cargo +nightly fuzz build framing` | exit 0 (6m 29s) |
| `cargo +nightly fuzz build rules` | exit 0 |
| `cargo +nightly fuzz build config_import` | exit 0 |
| `cargo audit --file fuzz/Cargo.lock` | exit 0 (270 crate dependencies, 1662 advisories loaded) |
| `cargo deny --manifest-path fuzz/Cargo.toml check advisories` | `advisories ok`, exit 0 |

Before the Wasmtime refresh, `cargo audit --file fuzz/Cargo.lock` reported the
Wasmtime advisories on 50.0.1 (RUSTSEC-2026-0692 among them); after the
refresh, the reported items were 5 vulnerabilities and 4 yanked warnings in
`rustls-webpki`, `serde_json`, `webpki-roots`, `serde*` and `pin-project-lite`,
all resolved by the lock updates above, leaving exit 0.

Environment: macOS arm64 (`aarch64-apple-darwin`); stable `rustc 1.100.0`
(`0ef1bc386 2026-11-09`) and `cargo 1.100.0` (`3acc79c0c 2026-11-05`) for the
workspace check; nightly `cargo 1.101.0-nightly` (`15be64aa0 2026-10-20`),
`rustc 1.101.0-nightly` (`7189d39d9 2026-10-22`) and `cargo-fuzz 0.13.2` for
the fuzz builds; `cargo-audit 0.22.2` and `cargo-deny 0.20.2` for the
dependency checks. Built fuzz binaries:
`fuzz/target/aarch64-apple-darwin/release/{framing,rules,config_import}`.

`cargo deny --manifest-path fuzz/Cargo.toml check` as a whole is not a valid
gate for this manifest: the `eqproxy-core-fuzz` crate has no license field
and uses wildcard path dependencies, so bans/licenses fail for structural
reasons unrelated to the lockfile; only the advisories check is meaningful
here and it passes.

## Limits

- Working tree only: not committed, pushed, tagged or released; the published
  `v0.10.4` tag and its assets still carry the previous fuzz lock
  (`wasmtime 50.0.1` / `cranelift 0.137.1` / `pulley 50.0.1`).
- No fuzz campaign (libFuzzer run) was executed in this follow-up; only the
  workspace resolution, compilation of all three targets and the dependency
  checks.
- This is a local tooling workspace, not part of the shipped binary or image.
