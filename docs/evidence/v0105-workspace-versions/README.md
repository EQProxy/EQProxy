# v0.10.5 — workspace and internal dependency version audit

Language: **English**.

**What this page answers:** why the old `0.10.1` declarations could build
locally yet were stale package metadata; what was changed for 0.10.5; and
what was verified in manifests, lockfiles, packaged metadata and distributed
artifacts.

## Inventory before the change

At `HEAD` `b6db468` the workspace version in `Cargo.toml` was `0.10.4`.
The member manifests declared internal path dependencies with a stale
`version` field:

| Manifest | Old declaration | `path` effect | `version` effect |
|---|---|---|---|
| `Cargo.toml` | `[workspace.package] version = "0.10.4"` | — | package version of all four members |
| `eqproxy-cli/Cargo.toml` | `eqproxy-core = { path = "../eqproxy-core", version = "0.10.1" }` (same for config, net) | resolved the local directory in the workspace, so `cargo build/test` worked | stale `^0.10.1` requirement in package metadata; a consumer/package resolution would look for 0.10.1 or older and mismatch the shipped 0.10.4 workspace |
| `eqproxy-config/Cargo.toml` | `eqproxy-core = { path = "../eqproxy-core", version = "0.10.1" }` | local path resolved | same stale requirement |
| `eqproxy-net/Cargo.toml` | `eqproxy-core = { path = "../eqproxy-core", version = "0.10.1" }` | local path resolved | same stale requirement |
| `eqproxy-core/Cargo.toml` | no internal dependency | — | — |

So `0.10.1` **resolved locally only because `path` wins in the workspace**;
it was not a valid statement about which crate generation was packaged or
consumed. `cargo metadata` exposed the stale requirement and packaging/
downstream consumers would have resolved the wrong version.

## Change for 0.10.5

- `Cargo.toml`: `[workspace.package] version = "0.10.5"`; added the shared
  internal dependencies under `[workspace.dependencies]`:
  `eqproxy-core = { path = "eqproxy-core", version = "0.10.5" }`,
  `eqproxy-config = { path = "eqproxy-config", version = "0.10.5" }`,
  `eqproxy-net = { path = "eqproxy-net", version = "0.10.5" }`.
- `eqproxy-cli/Cargo.toml`: depends on `eqproxy-core`, `eqproxy-config` and
  `eqproxy-net` with `workspace = true`; no second hard-coded version list.
- `eqproxy-config/Cargo.toml` and `eqproxy-net/Cargo.toml`: `eqproxy-core =
  { workspace = true }`.
- `eqproxy-core/Cargo.toml` keeps `version.workspace = true` (no internal
  deps).
- `Cargo.lock` and `fuzz/Cargo.lock` refreshed by the version bump.
- `eqproxy.toml.example` header now says `v0.10.5`; release notes, changelog
  and release record are 0.10.5 (the release workflow pins the tag to
  `Cargo.toml`).

## Verification executed

```bash
cargo metadata --locked --format-version 1 --no-deps   # exit 0
cargo check --locked --workspace --all-targets         # covered by clippy --all-targets
cargo test --workspace --locked                        # exit 0 (see release record)
cargo build --workspace --release --locked             # exit 0
```

`cargo metadata` output (saved in
[`raw/cargo-metadata.json`](raw/cargo-metadata.json)):

```text
eqproxy-core 0.10.5 internal_deps=[]
eqproxy-config 0.10.5 internal_deps=[('eqproxy-core', '^0.10.5', '/Volumes/Lexar/Cursor/EQProxy/eqproxy-core')]
eqproxy-net 0.10.5 internal_deps=[('eqproxy-core', '^0.10.5', '/Volumes/Lexar/Cursor/EQProxy/eqproxy-core')]
eqproxy-cli 0.10.5 internal_deps=[('eqproxy-config', '^0.10.5', '.../eqproxy-config'), ('eqproxy-core', '^0.10.5', '.../eqproxy-core'), ('eqproxy-net', '^0.10.5', '.../eqproxy-net')]
```

Lockfile diff audit (Python `tomllib`, compared with `git show
HEAD:Cargo.lock` and `HEAD:fuzz/Cargo.lock`): the only removed/added package
identities are:

```text
Cargo.lock removed: eqproxy-cli 0.10.4, eqproxy-config 0.10.4, eqproxy-core 0.10.4, eqproxy-net 0.10.4
Cargo.lock added:   eqproxy-cli 0.10.5, eqproxy-config 0.10.5, eqproxy-core 0.10.5, eqproxy-net 0.10.5
fuzz/Cargo.lock removed: eqproxy-config 0.10.4, eqproxy-core 0.10.4, eqproxy-net 0.10.4
fuzz/Cargo.lock added:   eqproxy-config 0.10.5, eqproxy-core 0.10.5, eqproxy-net 0.10.5
```

No external dependency version, checksum or source changed in either lockfile;
`git diff -- Cargo.lock fuzz/Cargo.lock` contains only those workspace
version lines.

## Packaging and distribution coherence

The release workflow does **not** publish these crates to crates.io; the
distributed artifacts are the GitHub release (two static Linux binaries,
source tarball, four CycloneDX SBOMs, two Scout reports, `SHA256SUMS.txt`)
and the multi-arch GHCR/Docker Hub image. Therefore "packaged manifests and
publish order" is checked as follows:

- Normalized package metadata from `cargo metadata --locked` has the correct
  `^0.10.5` internal requirement and `0.10.5` member version (above).
- `cargo package --locked --no-verify --allow-dirty -p eqproxy-core` with an
  isolated target directory succeeded (exit 0, 14 files, 249.1 KiB). The
  dependent crates (`eqproxy-config`, `eqproxy-net`, `eqproxy-cli`) cannot be
  `cargo package`d because their internal dependencies are not published on
  crates.io (`error: no matching package named 'eqproxy-core' found`,
  exit 101) — expected for this distribution policy, not a release failure.
  Raw logs: [`raw/package-eqproxy-core.log`](raw/package-eqproxy-core.log),
  [`raw/package-eqproxy-config.log`](raw/package-eqproxy-config.log),
  [`raw/package-eqproxy-net.log`](raw/package-eqproxy-net.log),
  [`raw/package-eqproxy-cli.log`](raw/package-eqproxy-cli.log). If crates are
  ever published, the order must be `eqproxy-core` → `eqproxy-config`/`eqproxy-net`
  → `eqproxy-cli`; this release does not do that.
- The release workflow derives the binary version, source tarball version,
  SBOM component version and image label from the same `Cargo.toml` 0.10.5
  workspace version; published-artifact checks are recorded in the
  [v0.10.5 release record](../../release-0.10.5.md).
