# v0.10.1 — release preparation, gates and publication record

Language: **English**.

**What this page answers:** what the `0.10.1` cut carries, which version and
changelog state it is prepared in, the gates that were executed on the tree
that will be tagged, the publication sequence (with the fuzz campaign before
the tag), and how the published artifact is verified. It is a record of
executed commands, not a declaration: a leg that did not run is marked
**NOT EXECUTED**, never counted as a pass.

- Version: **0.10.1**, from `[workspace.package] version` in `Cargo.toml`.
- Tag to cut: **`v0.10.1`**, annotated and SSH-signed, on the release commit
  (same convention as `v0.10.0`: object `fb56e28` → `bdf88bb`).
- Branch: `release/v0.9.5`; the published `v0.10.0` is `bdf88bb` and is an
  ancestor of this tree.
- Release type: **patch**. The configuration schema and the public structs do
  not move; `cargo semver-checks --baseline-rev v0.10.0 --release-type major`
  reports **no semver update required** on the three crates. The behaviour
  changes this patch carries are security and protocol fixes; the one that
  affects clients (SNI vs `Host`) has a migration note in
  [ADR-0053](adr/0053-sni-and-host-must-match.md).
- Cut of `0.10.1` (owner instruction of 2026-11-28): the patch that 0.10.0
  left out **plus** the `EXT-M` debt of the external audit of 2026-11-10 and
  the process findings. A cut is not declared complete because it compiles:
  §3 lists what ran.

## 1. What this cut carries

| Item | Change | Where |
|---|---|---|
| `config_import` duration overflow (post-tag finding of 2026-11-18) | `convert_duration` rejects a part that is not finite or does not fit the running total (`checked_add`); no new error path | `eqproxy-config/src/import/mod.rs`, `f55c432` |
| EXT-M-01 | A cache HIT applies the rule/CORS policy exactly once: the representation's CORS fields are replaced, `Vary` is folded keeping the origin's tokens | `eqproxy-net/src/http1.rs`, `cache.rs` |
| EXT-M-02 | HTTP/1 response heads are sanitized: `Connection` + nominated fields, `Proxy-*`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade` do not cross the proxy; `101` keeps the negotiated pair, `Transfer-Encoding` stays as framing | `eqproxy-net/src/http1.rs` |
| EXT-M-03 | The TLS SNI and the HTTP `Host`/h2 `:authority` must name the same server; mismatch is `421` before rules, cache and backend. No SNI keeps the previous behaviour; h3 is declared a limit | `eqproxy-net/src/{http1,http2,proxy}.rs`, [ADR-0053](adr/0053-sni-and-host-must-match.md) |
| EXT-M-04 | Repeated list-valued request fields are combined once before rules and forwarding (`Cookie` keeps `; `); duplicated singletons are `400` | `eqproxy-net/src/http1.rs` |
| EXT-M-05 | A non-UTF-8 request field value is an explicit `400`, never a lossy recoding that diverges from the forwarded bytes | `eqproxy-net/src/http1.rs` |
| EXT-M-06 | `PluginHost::run` executes on the blocking pool; each call keeps its own `Store`, `on_error` and ordering unchanged; a panicking host task maps to `Failed` | `eqproxy-net/src/{http1,plugin}.rs`, [ADR-0054](adr/0054-wasm-runs-on-the-blocking-pool.md) |
| EXT-M-10 | Process-wide budget of 1024 concurrent h2/h3 streams (`AtomicUsize`, RAII guard); over-budget streams get an explicit `503`; connection and process keep serving | `eqproxy-net/src/{proxy,http2,http3}.rs` |
| EXT-M-11 | Rate-limiter bucket map has a hard ceiling of 65 536; at the ceiling only idle buckets are reclaimed, a new IP is refused (`429`) instead of evicting an active bucket; counters exposed | `eqproxy-net/src/proxy.rs` |
| EXT-M-13 | A cache entry is measured by its real weight (body + headers + overhead) before assembly; over-budget entries are not stored and the client still receives the whole body | `eqproxy-net/src/cache.rs`, `http1.rs` |
| EXT-M-14 | `MAX_LINE_BYTES` applies to every header line, before parsing, with `431`; the request line keeps its own contract | `eqproxy-net/src/http1.rs` |
| B-08 / P1-9 rest | HAProxy `server`/`default-server` and nginx `upstream server` parameters get a per-server verdict: convert (weight, maxconn, backup, source, uniform TLS/check/PROXY), or reject/review with a specific reason. Corpus gains no unjustified `Degraded` | `eqproxy-config/src/import/{haproxy,nginx,mod,report}.rs`, fixtures |
| B-09 / EXT-M-12 | `cargo deny check` + `cargo vet` are CI and tag gates; every Action and the Scout installer are pinned by SHA; the candidate image carries a signed build-provenance attestation; semver-checks is a tag gate; `wasmtime` 50.0.1 → 50.0.2 clears two RustSec advisories | `.github/workflows/*.yml`, `deny.toml`, `supply-chain/` |
| B-03 / EXT-M-16 | The migration differential (14 cases × 5 real implementations) runs in CI with real containers, not as a quoted manual result | `.github/workflows/ci.yml` |
| B-02 / native builds | Every binary and image is compiled **on its own architecture**: amd64 on `netcup-bench`, arm64 on `oracle-quasar`. The workflow installs two dedicated SSH keys, the hosts build and push their per-arch manifest, and the runner only aggregates, scans, attests and promotes. No byte is built under QEMU | `.github/workflows/release.yml`, `.github/scripts/native-build.sh` |
| C-01 | `concurrency` cancels superseded CI/Fuzz runs; every job has `timeout-minutes`; the release run is never cancelled mid-publication | workflows |
| C-02 | The `Fuzz` campaign is a **pre-tag** step of this checklist (§4), with its run id recorded in the tag message and the post-publication update | this page |
| C-03 | `PARITY_MATRIX.md` stays local-only by decision; the published evidence cites it as a local source, not as debt | `docs/parity-and-evidence.md` |

The published `0.10.0` keeps the `convert_duration` defect until this tag
ships: its assets and images were built from `bdf88bb`, before `f55c432`.

## 2. Version and changelog state

These are the facts the release workflow checks; each one has its command.

| Fact | Command | Result |
|---|---|---|
| Workspace version | `sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml \| head -1` | `0.10.1` |
| Version pin on a tag | `VER=...; test "v$VER" = "v0.10.1"` | exit 0 |
| Path-dependency pins | `git grep -n 'version = "0.10.1" }' -- '*/Cargo.toml'` | 5 lines (`eqproxy-cli` ×3, `eqproxy-config`, `eqproxy-net`) |
| Lockfiles | `grep -A1 '^name = "eqproxy-' Cargo.lock \| grep -c 'version = "0.10.1"'` (and fuzz lock) | 4 and 3 |
| Changelog section | `grep -n '^## \[v0.10.1\]' CHANGELOG.md` | `## [v0.10.1] — 2026-11-28` |
| Release body | the workflow's own extractor (`.github/workflows/release.yml`) | prints `## EQProxy v0.10.1 — 2026-11-28` |
| Image usage example | `grep -n '0.10.1' docker/Dockerfile` | `VERSION=0.10.1`, tag `…:0.10.1` |

The `CHANGELOG.md` heading is what the workflow extracts for the release page;
a version without a section fails the release instead of publishing an empty
body. `[Unreleased]` stays present and empty.

## 3. Gates executed on the tree to tag

Every item below ran on the working tree that produced the release commit. The
exact results:

| Gate | Command | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | exit 0 |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 |
| Suite (macOS arm64) | `cargo test --workspace` | **917 passed, 0 failed, 3 ignored** (42 targets; the ignored ones are the Docker matrices `migration`/`differential` and the rate-limiter RSS evidence) |
| Suite (native Linux amd64, `netcup-bench`) | `cargo test --workspace --locked` | **918 passed, 0 failed, 3 ignored** |
| Suite (native Linux arm64, `oracle-quasar`) | `cargo test --workspace --locked` | **918 passed, 0 failed, 3 ignored** |
| Release build | `cargo build --workspace --release --locked` | exit 0; `target/release/eqproxy --version` → `eqproxy 0.10.1`, sha256 `f93c3469…` |
| Dylint | `cargo dylint --all` | exit 0 |
| Semver | `cargo semver-checks --baseline-rev v0.10.0 --release-type major` | exit 0; **no semver update required** on `eqproxy-core`, `eqproxy-config`, `eqproxy-net` |
| Patch regression | `cargo test -p eqproxy-config --lib a_duration_that_cannot_fit_is_reviewed_not_wrapped` | 1 passed |
| Fuzz artifact | `cargo +nightly fuzz run config_import <crash-4e019cfb…> -- -runs=1` | exit 0, 9 ms, no crash (artifact from run 44235938866) |
| Line gates | the five `check-*.py` (`--self-test` first) and `git diff --check` | all exit 0 |
| Rust Audit | `.github/scripts/rust-audit-gate.sh` | **PASS**: 6 high exactly match 6 reviewed, 0 new, 0 extra, 0 stale |
| Veyra | `veyra audit . --profile standard` | **ACCEPTED**, exit 0, evidence `.veyra/evidence/20261128T121047Z`; 13 tools OK; `cargo-geiger` INCONCLUSIVE (coverage warnings, pre-existing) |
| CodeGraph | `codegraph-rust index . --stats-json /tmp/cg-0101.json` | `graph_complete: true`, `vector_index_ready: true`, 100 files, 105 853 lines, 11 547 nodes, 23 660 edges, 720 172 ms |
| Native binary E2E | `bash scripts/evidence/0101-native/run_host_e2e.sh <tree>` on both hosts | both exit 0: `--version` = 0.10.1, `config validate` + error path, live HTTP 200 with the origin body, TLS termination 200, then the suite above. Binary sha256 `a592051b…` (amd64) and `b6328444…` (arm64) |

CodeGraph queries: the index was rebuilt over this tree and the two required
`agent` queries were run. Every `file:line` was re-resolved with `rg` before it
was used:

- `agent context` located `host_matches_sni` at `eqproxy-net/src/http1.rs:4684`
  and `serve_http_inner` at `:4756` (confirmed), and the three tests that pin
  the contract (`http1.rs:6494`, `e2e_http2.rs:655`, `:716`). It could **not**
  find the comparison inside `serve_http_inner`; source shows it at
  `http1.rs:4816-4823`. It also claimed the h2 path did not use the predicate;
  `rg` shows `http2.rs:221` `serve_h2_with_sni` → `:369`
  `http1::serve_http_with_sni`, i.e. the same H1 translation and the same
  predicate. Both claims are corrected here against the source.
- `agent impact` on `MAX_PROCESS_STREAMS` reported `process_stream_limit`
  (`proxy.rs:2304`), `try_acquire_process_stream` (`:2328`), the h2 caller
  (`http2.rs:234`) and the h3 caller (`http3.rs:227`), plus the invariant test
  (`proxy.rs:4029`): all confirmed by `rg`.
- The index is structure, not behaviour: it does not replace the suite, Veyra
  or Rust Audit.

### Native builds: no QEMU

The release pipeline builds each architecture on the server that owns it, as
owner decision 2026-11-07 requires (extended on 2026-11-28 to forbid building
arm64 under QEMU as well):

- `native-preflight` probes `root@netcup-bench` (x86_64) and
  `ubuntu@oracle-quasar` (aarch64) before the suites run; a release that cannot
  reach both builders fails in five minutes, not after the guard job.
- `.github/scripts/native-build.sh` runs **on the host**: it clones the exact
  SHA from the public repository, builds `docker/Dockerfile` with `buildx`
  pinned to the host's own platform (`--platform linux/amd64` on netcup,
  `linux/arm64` on oracle), verifies `eqproxy 0.10.1` with the built binary,
  and either emits the binary back over `ssh` (`emit-binary`) or pushes
  `ghcr.io/eqproxy/eqproxy:<version>-candidate-<arch>` with a temporary
  `DOCKER_CONFIG` (the registry token arrives on stdin and is removed after the
  login).
- The runner only performs registry-side operations: `buildx imagetools create`
  for the multi-arch index, Docker Scout, the signed provenance attestation,
  promotion, the Docker Hub mirror and the digest checks.
- Verification also runs natively: the candidate image journeys and the admin
  socket ACL E2E run on each host, and the post-publication replay pulls the
  published tag and runs `--version`, `config validate`/`apply`, the h2/h3 ALPN
  contract and live proxied traffic on the same architecture.
- The QEMU steps were removed from `release.yml`: `grep -c qemu` on that file
  returns **0**, and no `--platform linux/amd64,linux/arm64` build remains.
- Secrets: `NETCUP_SSH_KEY` and `ORACLE_SSH_KEY` are dedicated ed25519 keys
  authorized only for these two hosts; they are not the owner's keys and are
  not used by any other workflow.

## 4. Fuzz before the tag, then publication

**C-02 rule:** the `Fuzz` workflow must finish **green on the exact commit that
is tagged** before the tag exists. A campaign run after the tag is the defect
this release exists to stop repeating (run 44235938866 found the
`convert_duration` overflow after `v0.10.0` was public).

Sequence (only after §3 is green and the owner has authorised the tag):

```bash
# 0. Exact tree, clean.
git status --short                    # empty
git merge-base --is-ancestor v0.10.0^{commit} HEAD   # exit 0

# 1. Push the branch, wait for CI on that SHA (suite, supply chain, migration
#    matrix, Rust Audit, admin ACL on both runner architectures).
git push origin release/v0.9.5
gh run list --workflow CI --limit 3

# 2. Fuzz campaign on the same SHA, before any tag exists.
gh workflow run fuzz.yml --ref release/v0.9.5 -f seconds=60
gh run list --workflow Fuzz --limit 3      # record the run id
gh run watch <fuzz-run-id> --exit-status   # must be success

# 3. Annotated, SSH-signed tag on the gated commit. The message records the
#    CI and Fuzz run ids.
git tag -a v0.10.1 -m "EQProxy v0.10.1 (CI <id>, Fuzz <id>)" <release-commit>
git -c gpg.ssh.allowedSignersFile=<file> tag -v v0.10.1
git push origin v0.10.1
gh run watch <release-run-id> --exit-status
```

Do not move or recreate the tag if a job fails: fix the tree and cut a new
commit with a new tag target, or re-run the failed job when the tree is
unchanged. The release run keeps `--provenance=mode=max --sbom=true`, the
candidate index is scanned by Scout on both architectures, and the published
tags are created by promoting that same digest, so no unscanned byte reaches
`:0.10.1` or `:latest`.

## 5. Post-publication verification — executed 2026-11-28

All items ran against the published `v0.10.1`
(release `2026-11-28T17:59:20Z`, run
[46171116793](https://github.com/EQProxy/EQProxy/actions/runs/46171116793)):

- [x] **Release page:** `gh release view v0.10.1` — ten assets, not a draft, not
      a prerelease (`gh release download` fetched all ten).
- [x] **Checksums:** `sha256sum -c SHA256SUMS.txt` over the downloaded assets —
      **9/9 OK** (the checksum file is the tenth asset and is not listed in
      itself).
- [x] **Binaries:** the published `eqproxy-linux-amd64` (`a428c039…`) runs
      `eqproxy 0.10.1` on `netcup-bench`; the published `eqproxy-linux-arm64`
      (`d6fd06e6…`) runs `eqproxy 0.10.1` on `oracle-quasar`. Both were executed
      on their own architecture.
- [x] **Image index:** `docker buildx imagetools inspect`/registry reads —
      `sha256:bade2ce48bd4ca99bb5bd618856c819810a06996d8f3b747633b72d078a571f6`
      on **both** `ghcr.io/eqproxy/eqproxy:0.10.1` and `exyonq/eqproxy:0.10.1`,
      equal to the candidate index the run scanned and promoted. Per-arch
      manifests: `sha256:e347f828…` (amd64), `sha256:1e18052a…` (arm64).
- [x] **Signed provenance:** `gh attestation verify
      oci://ghcr.io/eqproxy/eqproxy:0.10.1 --repo EQProxy/EQProxy` — exit 0.
- [x] **Scout:** both published `SCOUT-0.10.1-linux-*.md` report
      `critical: 0 · high: 0 · medium: 0 · low: 0`.
- [x] **Native replay:** the release workflow re-pulled the published image
      from both registries and replayed `--version`, `config validate`/`apply`,
      the h2/h3 ALPN contract and live proxied traffic **on each host**
      (`netcup-bench` amd64, `oracle-quasar` arm64). No emulation was used.
- [x] **Docs realigned:** `KNOWN_GAPS.md`, `docs/production-verdict.md`,
      `README.md`, `SPEC.md`, `repo.md`, `CONTRIBUTING.md` and
      `docs/parity-and-evidence.md` now state the published facts, and
      `veyra.toml` `[semver] baseline` moved to `v0.10.1` **after** the tag
      existed (`cargo test -p eqproxy-config --test semver_contract` passes).

## 6. Process findings closed by this cut

- **The 16-day queued run** `43097461103` (CI, `release/v0.9.5`, head
  `84e5eb3`, `status=queued` with zero jobs since 2026-11-11) was cancelled by
  GitHub on **2026-11-27**; `gh api` read back
  `status=completed, conclusion=cancelled`. `concurrency` with
  `cancel-in-progress` plus per-job `timeout-minutes` prevents a superseded run
  from squatting again, and the change is exercised by the CI run of this
  branch.
- **The tag cannot be created with a pending campaign:** §4 is the checklist
  step, and the tag message records the Fuzz run id.
- **`cargo deny` found two real advisories on the tree before the tag**
  (`wasmtime 50.0.1`), fixed by moving to `50.0.2`: a new gate that immediately
  failed its first run is the reason it exists.
- **`cargo vet` is a bootstrap gate:** the 257 exemptions in
  `supply-chain/config.toml` record the tree that predates the gate, not
  audits. From here a new dependency must be audited or explicitly exempted,
  which is what the gate enforces; a green run is "no new unreviewed
  dependency", never "everything audited".

## 7. References to `0.10.0` that stay

No publication input hardcodes the version: `Cargo.toml`, the four crate
manifests, both lockfiles, `docker/Dockerfile`, `.github/workflows/release.yml`
and `.github/workflows/dockerhub-page.yml` read `[workspace.package] version`
or the pushed tag. The `0.10.0` strings that remain in tracked files are the
record of what is already published:

| File | Why `0.10.0` stays |
|---|---|
| `CHANGELOG.md` | the `## [v0.10.0]` section is that release's notes |
| `README.md`, `SPEC.md`, `repo.md`, `CONTRIBUTING.md` | the status banner/pointer to the published release (updated by §5) |
| `KNOWN_GAPS.md`, `docs/production-verdict.md` | what the published v0.10.0 does not do (updated by §5) |
| `SECURITY.md` | the per-listener `maxconn` property of the v0.10.0 line |
| `docs/release-0.10.0.md` | its own preparation and publication record |
| `docs/parity-and-evidence.md` | the published-release banner over the v0.9.5 record |
| `docs/adr/0052-…`, `docs/adr/0053-…`, `docs/adr/0054-…` | decisions taken against the 0.10.0/0.10.1 step |
| `docs/evidence/v092-audit-tool-status.md` | historical evidence of that tree |
| `veyra.toml` | `[semver] baseline = "v0.10.0"` until `v0.10.1` exists (§5 moves it) |
| `eqproxy-config/Cargo.toml` | comment explaining the non-exhaustive allowance against the v0.10.0 baseline |

## 8. Limits and open items

- **HTTP/3 is not covered by EXT-M-03.** The h3 path is experimental and
  maintained ([ADR-0055](adr/0055-http3-and-wasm-stay.md); the retirement
  announced in v0.10.0 is withdrawn); its QUIC handshake name is not compared
  with `Host` in this patch. Declared here and in `KNOWN_GAPS.md`, not claimed
  as verified.
- **EXT-M-05 rejects request values that are not UTF-8** with `400`. That is a
  deliberate, documented contract (the rule engine stores `String`); upstream
  response bytes keep their exact bytes.
- **EXT-M-10 uses a fixed process ceiling (1024)** rather than a configuration
  field, because a new field would change the public schema in a patch. The
  `EQPROXY_MAX_PROCESS_STREAMS` environment variable exists only as a test
  hook, is read once and is not a supported knob.
- **EXT-M-11 at the ceiling refuses a new IP** rather than evicting an active
  bucket: evicting would reset its window and bypass the limit. Known IPs keep
  being served.
- **The production verdict does not become positive with this patch.** `P1-1`
  and `P1-2` are executed for this tree (native hosts and CI matrix), the
  `EXT-M` groups are closed above except the limits named here, but the
  verdict remains **NOT PRODUCTION READY** for the reasons in
  [production-verdict](production-verdict.md).
- **Signing:** GitHub reports the `v0.10.0` signature `verified=false,
  reason=unknown_key` because the public key is not registered on the account
  as a *Signing Key*. Register it before cutting `v0.10.1`, or expect the same
  display and verify locally with `git tag -v`.
- **CI slots:** the release workflow runs the workspace suite twice (root and
  unprivileged user), the supply-chain gates, semver-checks and builds three
  images; budget the same wall time as `v0.10.0` (about three hours from tag to
  publication).

## 9. Closure criteria of the roadmap

| # | Criterion | State |
|---|---|---|
| 1 | Binaries and image report `eqproxy 0.10.1`; no wrapped duration | §3 (binary) and §5 (image); the fix is in the tagged tree |
| 2 | Tag cut with the gates on its own commit, Veyra and CodeGraph included | §3 executed on the tree; §4 cuts the tag after CI and Fuzz |
| 3 | `P1-1` and `P1-2` are not debt | native E2E on both hosts (§3) and the migration matrix in CI (B-03) |
| 4 | `EXT-M` groups have a verdict per item | §1; the residual limits are named in §8 |
| 5 | `P1-10` is a pipeline gate | `cargo deny`, `cargo vet`, semver-checks, pinning and attestation in §1/§3 |
| 6 | The queued run is resolved and a release cannot be tagged with a pending campaign | §6 and §4 |
| 7 | No `NOT EXECUTED` is reported as PASS | this page marks each leg with its command and result |

## 10. Publication record — 2026-11-28

- **Tag:** `v0.10.1`, annotated and SSH-signed, over commit
  `2ba60d6` on `release/v0.9.5`; `git tag -v` verifies it locally against
  `gpg.ssh.allowedSignersFile`.
- **GitHub Release:** published **2026-11-28T17:59:20Z** (`isDraft: false`,
  `isPrerelease: false`), ten assets:
  `eqproxy-linux-amd64`, `eqproxy-linux-arm64`, `eqproxy-0.10.1-src.tar.gz`,
  four CycloneDX SBOMs, two Scout reports and `SHA256SUMS.txt`.
- **Release run:** [46171116793](https://github.com/EQProxy/EQProxy/actions/runs/46171116793)
  (`success`). The run was re-executed once after the build servers were fixed
  (`buildx` on `oracle-quasar` lived only in the user's `~/.docker/cli-plugins`,
  which the temporary `DOCKER_CONFIG` hid; it was installed system-wide). The
  tagged tree did not change: the gate/`linux` jobs were reused, the image job
  rebuilt the candidate and the promotion ran on the same digests.
- **Native builds:** the amd64 half was compiled on `netcup-bench` and the arm64
  half on `oracle-quasar` with their own `buildx`, no QEMU. Candidate index
  `sha256:bade2ce4…`; per-arch manifests `sha256:b79cdbc0…` (amd64) and
  `sha256:413de43d…` (arm64) as pushed by each host.
- **Registries:** the same index promoted to `:0.10.1` and `:latest` on
  `ghcr.io/eqproxy/eqproxy` and `exyonq/eqproxy`; the Docker Hub page was
  re-rendered from the published facts and read back byte-identical.
- **Gates before the tag:** CI [46168890756](https://github.com/EQProxy/EQProxy/actions/runs/46168890756)
  (`success`), Fuzz [46168895450](https://github.com/EQProxy/EQProxy/actions/runs/46168895450)
  (`success`, three targets, 60 s), release dry run
  [46164008995](https://github.com/EQProxy/EQProxy/actions/runs/46164008995)
  (`success`, native builds without publishing), Veyra **ACCEPTED**
  (`.veyra/evidence/20261128T171518Z`), Rust Audit **PASS** (6 reviewed, 0
  new), suite **917/0/3** on macOS arm64 and **918/0/3** on each native Linux
  host.
- **`main` sincronizada:** el merge de `release/v0.9.5` en `main` llegaba
  tarde (68 commits de retraso) y se cerró en el PR #11 (`3d8d070`). Desde este
  corte, `release.yml` ejecuta el job `sync-main` después de publicar
  (`release` + `image`): detecta la rama que lleva el tag, la fusiona en `main`,
  empuja y despacha `ci.yml` sobre `main`, porque un push con `GITHUB_TOKEN` no
  dispara workflows. El workflow manual `sync-main.yml` permite reintentar con
  dry-run por defecto, y un conflicto detiene el job en lugar de adivinar.
