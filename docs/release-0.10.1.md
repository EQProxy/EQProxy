# v0.10.1 — release preparation and checklist

Language: **English**.

**What this page answers:** what the next patch carries, which version and
changelog state it is prepared in, the exact gates that must pass on the tree
that will be tagged, and the publication sequence to follow. **Nothing here is
published:** as of 2026-11-18 there is no `v0.10.1` tag, no push, no GitHub
release and no image; this page is the checklist to execute, not a record of a
publication.

- Version: **0.10.1**, from `[workspace.package] version` in `Cargo.toml`.
- Tag to cut: **`v0.10.1`**, annotated and SSH-signed, on the release commit
  (the same convention as `v0.10.0`, annotated object `fb56e28` → `bdf88bb`).
- Branch: `release/v0.9.5`; the published `v0.10.0` is `bdf88bb` and is an
  ancestor of this tree.
- Release type: **patch**. No public API item changes and no new lint or
  dependency is added; `cargo-semver-checks` keeps `v0.10.0` as its baseline
  (`veyra.toml`, `[semver] baseline = "v0.10.0"`).

## 1. What the patch carries

| Item | Change | Location |
|---|---|---|
| `config_import` duration overflow (P0-7 finding of 2026-11-18) | `convert_duration` rejects a part that is not finite or does not fit the running total (`checked_add`) and leaves the directive to the existing «duración no reconocida» review; no new error path, no silent fallback | `eqproxy-config/src/import/mod.rs`, fix `f55c432` |
| Regression test | `a_duration_that_cannot_fit_is_reviewed_not_wrapped` | tests in `eqproxy-config/src/import/mod.rs` |
| Documentation | CHANGELOG entry, this checklist, and the `0.10.0` record now links here | `CHANGELOG.md`, `docs/release-0.10.1.md`, `docs/release-0.10.0.md` |
| Packaging | workspace version and the five path-dependency pins to `0.10.1`; both lockfiles; the `docker/Dockerfile` usage example | `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`, `eqproxy-cli/Cargo.toml`, `eqproxy-config/Cargo.toml`, `eqproxy-net/Cargo.toml`, `docker/Dockerfile` |

The defect is in the published `0.10.0`: a release build wraps the total (a
wrong duration), while any overflow-checked build aborts. The finding, the
fuzz artifact and the red→green evidence are in
[release-0.10.0](release-0.10.0.md#post-tag-finding-fuzz-overflow-in-convert_duration).
The fix is `513f6c9` on `main` and `f55c432` on this branch; both were verified
with the real target and the real artifact before this patch was prepared.

Nothing else is claimed for this patch: no EXT-M/P1 item is closed, and the
production verdict stays **NOT PRODUCTION READY** for the reasons in
[production-verdict](production-verdict.md).

## 2. Version and changelog state

These are the facts the release workflow checks; each one has its command.

| Fact | Command | Expected |
|---|---|---|
| Workspace version | `sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml \| head -1` | `0.10.1` |
| Version pin on a tag | `VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml \| head -1); test "v$VER" = "v0.10.1"` | exit 0 |
| Path-dependency pins | `git grep -n 'version = "0.10.1" }' -- '*/Cargo.toml'` | 5 lines: `eqproxy-cli` ×3, `eqproxy-config` ×1, `eqproxy-net` ×1 |
| Lockfiles | `grep -A1 '^name = "eqproxy-' Cargo.lock \| grep -c 'version = "0.10.1"'` (and the same on `fuzz/Cargo.lock`) | 4 workspace members in `Cargo.lock`, 3 in `fuzz/Cargo.lock` |
| Changelog section | `grep -n '^## \[v0.10.1\]' CHANGELOG.md` | `## [v0.10.1] — 2026-11-18` |
| Release body | the workflow's own extractor (`.github/workflows/release.yml`, "Extract the release notes for this version") | prints `## EQProxy v0.10.1 — 2026-11-18` |
| Semver baseline | `grep -n 'baseline' veyra.toml` | `v0.10.0`, unchanged |
| Image usage example | `grep -n '0.10.1' docker/Dockerfile` | `VERSION=0.10.1`, tag `ghcr.io/eqproxy/eqproxy:0.10.1` |

A plain `git grep 'version = "0.10.1"' -- Cargo.lock fuzz/Cargo.lock` answers
6 and 4, not 4 and 3: two unrelated registry crates in those lockfiles are also
at `0.10.1`. The command in the table filters on the `eqproxy-*` package names,
which is what the patch owns.

The `CHANGELOG.md` heading is what the workflow extracts for the release page;
a version without a section fails the release instead of publishing an empty
body. `[Unreleased]` stays present and empty for the next change.

## 3. Gates on the exact tree to tag

Every item runs on the committed tree the tag will point at. Do not tag while
one is red or not executed.

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace` — expect **884 passed, 0 failed, 2 ignored** on
      macOS arm64 at the previous branch tip `42a0378`; the Linux CI and release
      guard run one extra `#[cfg(target_os = "linux")]` test
      (`e2e_admin::admin_unix_socket_acl_uids_write_replace_and_clear_the_posix_acl`),
      so their figure is **885 / 0 / 2**. Record the real number from this run.
- [ ] `cargo build --workspace --release --locked`
- [ ] `cargo dylint --all` (pinned nightly)
- [ ] `cargo semver-checks --baseline-rev v0.10.0 --release-type major` — exit 0
      on all three crates
- [ ] Regression, real target: `cargo test -p eqproxy-config --lib
      a_duration_that_cannot_fit_is_reviewed_not_wrapped`
- [ ] Fuzz artifact from the failing run
      ([44235938866](https://github.com/EQProxy/EQProxy/actions/runs/44235938866),
      asset `fuzz-config_import-failure`, input
      `crash-4e019cfb443724a87b82b17493615f23edd2b7ff`):
      `cargo +nightly fuzz run config_import <artifact> -- -runs=1` — exit 0,
      no crash. This is the reproduction of the finding, not a smoke run.
- [ ] Line gates, each with `--self-test` first:
      `check-secrets.py`, `check-evidence-test-citations.py`,
      `check-short-health-probes.py`, `check-docker-build-target.py`,
      `check-uid-skips.py`
- [ ] `bash .github/scripts/rust-audit-gate.sh` (Python ≥ 3.11) — exit 0, no new
      high finding
- [ ] `veyra audit . --profile standard` — ACCEPTED, with the semver and dylint
      legs OK (leg 1 of the audit stack)
- [ ] CodeGraph index rebuilt over the tagged tree, with the touched slice
      re-resolved by `rg` (leg 3; mandatory to attempt and report)
- [ ] `git diff --check`

## 4. Publication sequence (not executed)

**NOT EXECUTED: every command below.** They are the order to follow after the
owner authorizes the tag, with `0.10.1`/`v0.10.1` substituted.

```bash
# 0. Start from the release branch, on the exact gated tree.
git switch release/v0.9.5
git status --short                 # must be empty
git merge-base --is-ancestor v0.10.0^{commit} HEAD   # must be 0

# 1. Version, changelog and code are already in the tree.
grep -n '^version = "0.10.1"' Cargo.toml
grep -n '^## \[v0.10.1\]' CHANGELOG.md

# 2. Gates from section 3 (re-run on the commit that will be tagged).

# 3. Annotated, signed tag on the release commit.
git tag -a v0.10.1 -m "EQProxy v0.10.1" <release-commit>
git -c gpg.ssh.allowedSignersFile=<file> tag -v v0.10.1

# 4. Push the branch, then the tag. The tag push runs release.yml.
git push origin release/v0.9.5
git push origin v0.10.1

# 5. Follow the run to completion.
gh run list --workflow Release --limit 3
gh run watch <run-id> --exit-status
```

Do not move or recreate the tag if a job fails: fix the tree, and cut a new
commit with a new tag target as `v0.9.5`/`v0.10.0` did, or re-run the failed
job when the tree is unchanged.

## 5. Post-publication verification

- [ ] `gh release view v0.10.1 --json tagName,isDraft,isPrerelease,publishedAt,assets`
      — ten assets, not a draft, not a prerelease
- [ ] `gh release download v0.10.1 -D <dir>` then
      `shasum -a 256 -c SHA256SUMS.txt` — **9/9 OK**
- [ ] Both binaries and both architectures answer `eqproxy 0.10.1`
      (`docker run --platform linux/amd64|linux/arm64 … --version`)
- [ ] `docker buildx imagetools inspect ghcr.io/eqproxy/eqproxy:0.10.1` and
      `… exyonq/eqproxy:0.10.1` — one index, digest equal to the one the Scout
      gate scanned and promoted
- [ ] Both `SCOUT-0.10.1-linux-*.md` report `0C 0H`
- [ ] The published image is re-pulled and its journeys replayed (`--version`,
      configuration and live proxied traffic) on both architectures
- [ ] `docs/production-verdict.md`, `KNOWN_GAPS.md` and `repo.md` updated from
      the published facts, with the run and digest cited

## 6. Not executed in this preparation

- No tag, no `git push`, no GitHub release, no image build or registry push.
- No commit: the version, changelog and documentation changes are in the
  working tree of `release/v0.9.5`, to be reviewed and committed by the owner
  with the rest of the patch.
- The section 3 gates were **not** re-run for this preparation turn; the values
  quoted for the suite belong to `42a0378` and are marked as such. Executed
  here, on the working tree: `cargo tree --workspace --locked --offline
  --depth 0` (exit 0, all four members at `0.10.1` — the lockfiles match the
  manifests), the version pin (exit 0), the workflow's changelog extractor on
  `0.10.1` (exit 0, `## EQProxy v0.10.1 — 2026-11-18`),
  `cargo test -p eqproxy-config --test semver_contract` (1 passed, exit 0),
  `cargo test -p eqproxy-config --lib a_duration_that_cannot_fit` (1 passed,
  exit 0), `cargo build --workspace --locked` (exit 0, 25.85 s) — the built
  binary answers `eqproxy 0.10.1` — and `git diff --check` (exit 0). fmt,
  clippy, the full suite, the
  release build, dylint, semver-checks, the fuzz artifact, Veyra, Rust Audit
  and CodeGraph stay unchecked until the tree that will be tagged is gated.
- The native `linux/amd64` and `linux/arm64` journeys on `netcup-bench` and
  `oracle-quasar` (P1-1) remain **NOT EXECUTED**, as they were for `v0.10.0`.

## 7. References to `0.10.0` that stay

No publication input hardcodes the version: `Cargo.toml`, the four crate
manifests, both lockfiles, `docker/Dockerfile`, `.github/workflows/release.yml`
and `.github/workflows/dockerhub-page.yml` all read
`[workspace.package] version` or the pushed tag, so `0.10.1` reaches the tag,
the tarball name, the SBOMs, the release body and the image tags without
touching any of them again. The `0.10.0` strings that remain in tracked files
are only the record of what is already published:

| File | Why `0.10.0` stays |
|---|---|
| `CHANGELOG.md` | the `## [v0.10.0]` section and its links are that release's notes |
| `README.md` | the status banner describes the published release and its artifact |
| `SPEC.md` | project state: "v0.10.0 published (2026-11-17)" |
| `repo.md` | status pointer to the published release |
| `CONTRIBUTING.md` | "Latest published release — v0.10.0": the ten assets, their SHA-256 and the promoted digest |
| `KNOWN_GAPS.md` | what the published v0.10.0 does not do, including the one open defect |
| `SECURITY.md` | the per-listener `maxconn` property of the v0.10.0 line |
| `docs/production-verdict.md` | the verdict for the v0.10.0 tree; its revision rows now name the tree they measured |
| `docs/release-0.10.0.md` | its own preparation and publication record |
| `docs/parity-and-evidence.md` | the published-release banner over the v0.9.5 capability record |
| `docs/adr/0050-…`, `docs/adr/0052-…` | historical decisions about the 0.10.0 step |
| `docs/evidence/v092-audit-tool-status.md` | historical evidence of that tree |
| `veyra.toml` | `[semver] baseline = "v0.10.0"`: the baseline is the **published tag**, and it must not move until `v0.10.1` exists, or the audit would compare against a tag nobody can fetch |
| `eqproxy-config/Cargo.toml` | comment explaining why the non-exhaustive allowance is gone against the v0.10.0 baseline |
| `docs/release-0.10.1.md` | this page, which cites the 0.10.0 record it patches |

`README.md`, `SPEC.md`, `repo.md`, `CONTRIBUTING.md`, `docs/production-verdict.md`
and this section's assumptions about "current" state change when the patch is
published; updating them is the last item of the post-publication checklist in
section 5.

## 8. Risks and open items

- **The published `v0.10.0` keeps the defect until this tag ships.** Its assets
  and images were built from `bdf88bb`, before `f55c432`.
- **The production verdict does not change with this patch.** P1-1…P1-10 and the
  EXT-M groups are open; the patch closes one post-tag defect and nothing else.
- **Signing:** GitHub reports the `v0.10.0` signature `verified=false,
  reason=unknown_key` because the public key is not registered on the account as
  a *Signing Key*. Register it before cutting `v0.10.1`, or expect the same
  display and verify locally with `git tag -v`.
- **CI slots:** the release workflow runs the workspace suite twice (root and
  unprivileged user) and builds three images; budget the same wall time as the
  `v0.10.0` run (about three hours from tag to publication).
