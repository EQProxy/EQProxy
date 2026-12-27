# Contributing to EQProxy

EQProxy is a reverse proxy and load balancer in Rust. It is pre-1.0: v0.10.6 is
the current release (2026-12-25); its publication record is in
[docs/release-0.10.6.md](docs/release-0.10.6.md). v0.10.5 remains a preserved
unpublished tag (blocked at the Docker Scout gate) and v0.10.4 is the previous
published release. Issues and pull requests are
welcome; for a change that touches behaviour, configuration or the wire
protocol, open an issue first so the scope can be agreed before code is
written.

## Development setup

Install a Rust toolchain: the workspace uses edition 2024, so **Rust 1.85 or
newer** is required. The version every leg actually builds with is pinned in
`rust-toolchain.toml` (currently 1.100.0) and `rustup` installs it
automatically when you enter the checkout; CI and the release image use that
same compiler, so bumping the pin is a deliberate change with its own
verification rather than a moving `stable`.

```bash
git clone https://github.com/EQProxy/EQProxy.git
cd EQProxy
git config core.hooksPath .githooks
cargo build --workspace
cargo test --workspace
```

Debug and test builds generate the self-signed TLS/mTLS fixtures with the
`openssl` CLI into `OUT_DIR/fixtures`; keep `openssl` on `PATH` (the CI
runners and macOS provide it). Release builds skip generation, so the release
binary and image neither need OpenSSL nor ship test keys. The generated PEMs
are never committed.

Run the proxy against the example configuration, which is also the quickest
smoke test of a change:

```bash
cargo run -p eqproxy-cli -- config validate --config eqproxy.toml.example
cargo run -p eqproxy-cli -- run --config eqproxy.toml.example
```

`config validate` is offline and binds nothing; `run` serves with the example
listeners until `SIGINT`.

The optional CodeMap checks read a local index under `.codemap/`:

```bash
codemap index --root .          # refreshes .codemap/index.db and .codemap/pages/
codemap lint --severity warning
```

`.codemap/pages/*.md` (`crates`, `gaps`, `ipc-map`, `ui`) are generated
projections of that index, not hand-written documents, and are not committed.
`codemap index` renders them; `codemap pages export` only copies pages that
already exist. Regenerate them with `codemap index` after reindexing, or
`codemap lint` reports `stale_page` for every page.

## Before opening a PR

Run the build gates CI runs on every push, with the same flags:

```bash
python3 .github/scripts/check-secrets.py --self-test
python3 .github/scripts/check-secrets.py
python3 .github/scripts/check-secrets.py --range origin/main..HEAD
python3 .github/scripts/check-markdown-links.py --self-test
python3 .github/scripts/check-markdown-links.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The secret gate rejects private keys with no allowlist; public certificates
are not matches. It scans the tracked tree, staged blobs (`--staged`, also run
by the `.githooks/pre-commit` hook after `core.hooksPath` is configured) and
every commit added by a push or pull request (`--range`). The range mode scans
added lines, so a key added and then deleted in the same change is still
caught. The release workflow repeats these checks and scans the exported
source tarball for private keys.

CI also runs the admin-socket ACL journey on native Linux runners
(`.github/scripts/admin-unix-acl-e2e.sh`, amd64 and arm64). It needs root, `setpriv`
and POSIX ACLs, so it is not part of the loop above; run it on Linux before a
change that touches the admin plane:

```bash
cargo build --release --locked -p eqproxy-cli
sudo env EQPROXY_BIN="$PWD/target/release/eqproxy" \
  bash .github/scripts/admin-unix-acl-e2e.sh
```

Then exercise the behaviour you changed the way a user would: start the
binary with a configuration that reaches your code path and check the
observable result (status, body, headers, log line, metric, clean shutdown).
A green build or a process that starts is not evidence that a feature works.
Request a review before merge; do not assume an automatic review.

## Tests and evidence

- Every fix or feature arrives with the smallest test that demonstrates the
  contract or observable effect. Name the level honestly: unit, contract,
  integration or E2E.
- When a change crosses sockets, TLS, HTTP/2 or QUIC frames, the test uses the
  real dependency (a real origin, a real client) — a mock presented as
  integration is not accepted.
- Cover the error and boundary cases, and state what must happen when a
  dependency fails or invalid input arrives.
- Never weaken an assertion, skip a test or change an expected result to make
  a check pass. If a test has to change, explain why in the PR.
- Report checks that could not run as **not executed**, never as a pass.

## Audits

A change is not finished until it has been audited on four independent legs.
Each one answers a different question, and none of them substitutes another:

| Leg | Question | Tool |
|---|---|---|
| Toolchain | Does the workspace build, lint and pass the whole suite? | `veyra audit . --profile standard` |
| Static | Are there stubs, fake tests, swallowed errors, panic/`unsafe` misuse or invented dependencies? | Rust Audit `scan` |
| Structure | Is the change where it says it is, and what else does it reach? | CodeGraph Rust (`codegraph-rust`) |
| Memory | What must the next session know? | Hindsight note |

The toolchain and static legs are blocking: a rejected verdict or a scan
finding is diagnosed, never silenced. CodeGraph is evidence of structure only
— its graph citations are checked against the source and its prose is
advisory, so it never counts as proof that something works. EvoForge is no
longer part of this process (removed 2026-10-24); the slice eval it ran could
not say anything about the real programme that the suite had not already
said.

Run the Rust Audit gate through
[`.github/scripts/rust-audit-gate.sh`](.github/scripts/rust-audit-gate.sh). It
takes no scan arguments and always applies the versioned reviewed
`rust-audit-baseline.json` with `--fail-on high`; do not run `rust_audit.py
scan` directly for the gate and do not pass `--baseline` by hand. The gate
works in a clean clone and in CI. It also checks occurrence counts, so a
second high with the same reviewed fingerprint cannot hide behind the tool's
set-based diff; a new, extra or stale entry exits `1`. A missing or malformed
baseline, a tool/engine mismatch or a scan execution failure exits `2` and is
**NOT EXECUTED / BLOCKED**, not a pass. Never create an empty baseline. See the
[Rust Audit runbook](docs/rust-audit-runbook.md).

## Scope discipline

- [`SPEC.md`](SPEC.md) is the product contract. Behaviour that is not in the
  spec needs a spec change first.
- Design decisions live in [`docs/adr/`](docs/adr/): a change to a module
  interface, the configuration format, the wire behaviour or a dependency
  needs a new or amended ADR.
- All code is safe Rust: `unsafe_code = "forbid"` is set at the workspace
  level and there are no exceptions. `unsafe` and FFI may only come from
  dependencies.
- New dependencies are justified in an ADR, pinned in `Cargo.lock`, audited
  with `cargo deny` and must not pull in a second crypto provider or a C
  toolchain for compression.
- Version numbers are pinned: no unpinned "latest" enters `Cargo.lock`.
- HTTP/3, gRPC and WebSockets over h2 are on `main` but stay labelled
  experimental until their evidence says otherwise; do not present them as
  production-verified beyond what `docs/evidence/` documents.

## What never enters a commit

Credentials, private notes and generated artifacts stay out of the diff. Test
TLS material is generated at build time: do not add `.pem` or `.key` files to
the tree. Imported conversation or tool attachments (for example
`.cloud-attachments/`) are local-only and belong in `.git/info/exclude`, not
in a commit or the Docker context.

Enable **GitHub secret scanning and push protection** in
**Settings → Code security** for the repository. CI and the pre-commit hook
are the local backstops; push protection is the remote gate that refuses a
credential before it becomes reachable on GitHub.

Before pushing, this check must print nothing:

```bash
# No AI/bot co-authorship trailers: the owner commits as a human author.
git log origin/main..HEAD --format=%b | grep -iE '^co-authored-by:'
```

## Releases

### Latest published release — v0.10.6

`v0.10.6` was published `2026-12-25T22:06:35Z` from the annotated, SSH-signed
tag `v0.10.6` (object `48f91a621bdb6ff4c0d56a7b2f029238605586df`) over commit
`02aab23205e2bc2df641edf11575d5e93772974d`. Workflow run
[51852955552](https://github.com/EQProxy/EQProxy/actions/runs/51852955552)
completed `success`. The GitHub Release
[v0.10.6](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.6) — marked
Latest — carries ten assets: the two Linux binaries, source tarball, four
CycloneDX SBOMs, two Scout reports and `SHA256SUMS.txt`; the downloaded
checksums verify 9/9. The image index
`sha256:b721dab0756c574837b873cc8109546d845c72e89e18bed69502c81927bf1e99`
is on GHCR and Docker Hub behind `:0.10.6` and `:latest`, with Scout
0C/0H/0M/0L on both architectures. CI and the full-image Scout preflight
passed on the same commit before the tag; the tag run rebuilt and re-scanned
its own images before promotion. Full record and verification:
[docs/release-0.10.6.md](docs/release-0.10.6.md). The signed `v0.10.5` tag is
preserved as an unpublished attempt (blocked at Scout); see
[docs/release-0.10.5.md](docs/release-0.10.5.md).

### Previous published release — v0.10.4

`v0.10.4` was published `2026-12-18T20:39:12Z` from the annotated, SSH-signed
tag `v0.10.4` over commit `cff9b9acb1eb4abc3dedab55e8b2898dabd82123`. Workflow
run [50373367466](https://github.com/EQProxy/EQProxy/actions/runs/50373367466)
attempt 1 completed `success`. The GitHub Release
[v0.10.4](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.4) carries ten
assets: the two Linux binaries, source tarball, four CycloneDX SBOMs, two Scout
reports and `SHA256SUMS.txt`; the downloaded checksums verify 9/9. The image
index `sha256:4d312a571c78fe271ed5b26562a09a391cff7c7bc0197c8ea5207ff575e1c99c`
is on GHCR and Docker Hub behind `:0.10.4` and `:latest`, with Scout
0C/0H/0M/0L on both architectures. The full record and verification are in
[docs/release-0.10.4.md](docs/release-0.10.4.md). The section below is the
previous published release, kept as history.

### Earlier published release — v0.10.3

`v0.10.3` was published `2026-12-15T21:36:45Z` from the annotated, SSH-signed
tag `v0.10.3` over commit `23de6430873681076d413b3099e399b783d3feb4`. Workflow
run [49635261620](https://github.com/EQProxy/EQProxy/actions/runs/49635261620)
attempt 2 completed `success`. The GitHub Release
[v0.10.3](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.3) carries ten
assets; the downloaded checksums verify 9/9. The image index
`sha256:bbbffefa391e9bfdd84d5106bfbbcde9676df6279e0974f8f0c85c377dab5d52` is on
GHCR and Docker Hub behind `:0.10.3` and `:latest`, with Scout 0C/0H/0M/0L on
both architectures. The full record is in
[docs/release-0.10.3.md](docs/release-0.10.3.md).

### Earlier published release — v0.10.2

`v0.10.2` was published `2026-12-06T00:44:00Z` from the annotated, SSH-signed
tag `v0.10.2` over commit `3fc17b5`. The tag run
[47587909323](https://github.com/EQProxy/EQProxy/actions/runs/47587909323)
finished `success`. Its `release` job produced the ten assets — two Linux
binaries, the source tarball, four CycloneDX SBOMs, the two Scout reports and
`SHA256SUMS.txt` — and its image job compiled the amd64 half on `netcup-bench`
and the arm64 half on `oracle-quasar` (native, no QEMU), scanned both
architectures with Docker Scout (`0C 0H 0M 0L` on each), promoted the index
`sha256:d329338ede6aaa066bd583b63a8b7d95078aaa8e25a2be25f7191a803bc871a0`
to `:0.10.2` and `:latest` on GHCR and Docker Hub, and re-pulled and replayed
the published image on both hosts.

| Release asset | SHA-256 |
|---|---|
| `eqproxy-linux-amd64` | `4ed22dd1f5395aef7542560a94336fffcc3334639fd9894c3f1e5f64e06e92ba` |
| `eqproxy-linux-arm64` | `ab4d1b72e0607e2791884ae4101190bf2149217074f24add55f4945124674175` |
| `eqproxy-0.10.2-src.tar.gz` | `7bb586cb99cac6be595288713a3fab52ef02e17b41f33ec60db852f014476169` |
| `eqproxy-core.cdx.json` | `53915b5e53c6d4871b2e8ee191bc3fe9009e3eced1a5ce97ddbee359f8702930` |
| `eqproxy-config.cdx.json` | `70845accfb45a846f1fb0e738a89f2bada3a21699dda14fe1594e2864d3d76f3` |
| `eqproxy-net.cdx.json` | `31cd634bf3d6d780931cd449357360faf20c13965a70fa0d9a9d55910537b0d2` |
| `eqproxy-cli.cdx.json` | `a221d60e25e554555decc244a9ae9423ae28f2d907cad2bfa51f24568cd4512f` |
| `SCOUT-0.10.2-linux-amd64.md` | `6c33b35d1c684b0842b21d6d36142fa44b7ed7540009c7f512e39573aa547eaf` |
| `SCOUT-0.10.2-linux-arm64.md` | `6b0fda3d1b423acad09461c289fce86dcde1effe9c29e7ed64378b2ac0a06d96` |

Those nine lines are exactly what `SHA256SUMS.txt` checks in this release —
`sha256sum -c SHA256SUMS.txt` reads `9/9 OK` after downloading every asset — and
the checksum file itself, being an attached asset, is not listed in it. From
v0.10.0 the file covers every attached asset: the `release` job assembles a
flat `dist/` (both binaries, the source tarball, one SBOM per workspace member
and both Scout reports) and its checksum step refuses to continue unless
`SHA256SUMS.txt` holds one line per published asset.

Both registries serve one OCI index, promoted by digest after the Scout scan:
`sha256:d329338ede6aaa066bd583b63a8b7d95078aaa8e25a2be25f7191a803bc871a0`
for `ghcr.io/eqproxy/eqproxy:0.10.2`, `ghcr.io/eqproxy/eqproxy:latest`,
`exyonq/eqproxy:0.10.2` and `exyonq/eqproxy:latest`. Its platform manifests are
`sha256:c2cdfccf…` (`linux/amd64`) and `sha256:7f866577…` (`linux/arm64`),
each reported **0 critical / 0 high / 0 medium / 0 low** by Docker Scout. Both
halves are compiled on their own host — amd64 on `netcup-bench`, arm64 on
`oracle-quasar`, no QEMU — and the release workflow re-pulled the published
tags and replayed the journeys natively on each host before finishing
`success`. There is no Darwin asset: the release is Linux-only.

Only a `v*` tag publishes. The release workflow needs two repository secrets
(Settings → Secrets and variables → Actions); neither belongs in the tree:

| Secret | Value |
|---|---|
| `DOCKERHUB_USERNAME` | Docker Hub account that owns `exyonq/eqproxy`. |
| `DOCKERHUB_TOKEN` | Docker Hub token with read/write on that repository. |
| `NETCUP_SSH_KEY` | ed25519 key authorized only on `netcup-bench` (linux/amd64 builder). |
| `ORACLE_SSH_KEY` | ed25519 key authorized only on `oracle-quasar` (linux/arm64 builder). |

The GHCR push uses the workflow's automatic `GITHUB_TOKEN` with
`packages: write`; `ghcr.io/eqproxy/eqproxy` is linked to
[`EQProxy/EQProxy`](https://github.com/EQProxy/EQProxy). No package PAT secret
is required.

The image job is a hard gate: it builds one candidate index, scans both
`linux/amd64` and `linux/arm64` with Docker Scout
(`--only-severity critical,high --exit-code`) and only promotes that exact
digest. The release job requires both Scout reports, so a critical/high
finding or a missing report fails the tag. Never bypass, waive or replace it
with a smoke check.

The GHCR package lives in the same user namespace as the repository owner, so
the image job pushes with the workflow's `GITHUB_TOKEN`; no package PAT or
classic-token exception is needed.

To rotate the Docker Hub token, create a new token on the `exyonq` account
with write access to `exyonq/eqproxy`, update the `DOCKERHUB_TOKEN` secret, and
re-run the failed tag. Revoke the old token afterwards.

### Pre-tag preflight — required

Before cutting a tag, run the release workflow manually on the candidate commit
that CI certifies:

```bash
gh workflow run release.yml --ref main
gh run watch <run-id> --exit-status
```

The `workflow_dispatch` path runs the same guard, native Linux builds, full
multi-arch candidate images, **Docker Scout on each architecture's manifest
digest**, native image E2E and Admin ACL E2E as a tag run, but only pushes
commit-scoped candidate tags (`VERSION-candidate-SHA12`), never promotes stable
tags, creates a Release or mirrors to Docker Hub. Its `scout-reports` artifact
contains Scout version, build info, raw Markdown/CVEs and a CycloneDX SBOM per
architecture. Do not sign or push the release tag until that preflight and CI
are green for the exact commit to tag; a tag run rebuilds, rescans and verifies
its own digests before promotion.

### Release notes — short by design

The GitHub release body is **not** the CHANGELOG section. It is
`docs/release-notes/vX.Y.Z.md`, copied verbatim by the `release` job and
validated by `python3 .github/scripts/check-release-notes.py`; the `guard` job
fails the tag without it and CI runs the same gate. The format follows what
operators already read elsewhere: nginx publishes a terse `CHANGES` entry per
version and OpenLiteSpeed a themed title with a handful of one-line bullets.
The v0.10.1 page was rewritten to this format on 2026-11-28 (it had 138 lines).

- Heading `## EQProxy vX.Y.Z — YYYY-MM-DD` (the CHANGELOG date), one summary
  sentence, `### Highlights` with **3–6 single-line** bullets prefixed
  `**Security:**`, `**Bugfix:**`, `**Feature:**`, `**Change:**` or
  `**Performance:**`, then `### Upgrade` with the `docker pull` line and one
  line of artifacts, image digest and verification.
- At most 30 non-empty lines and 320 words; links to `CHANGELOG.md` and
  `docs/release-X.Y.Z.md` pinned at the tag.
- `docs/release-notes/TEMPLATE.md` has the skeleton. If a change needs more
  than that, it belongs in the CHANGELOG or the release record.

### Post-release sync — automatic

A published tag whose commit is not an ancestor of `main` leaves the default
branch showing the previous release, so the workflow closes that gap itself.
After the `release` and `image` jobs succeed, the `sync-main` job runs
`.github/scripts/sync-main-after-release.sh <tag>`: it finds the branch that
carries the tag, merges it into `main` (the commit author is the person who
signed the tag; no bot or AI attribution is written), pushes the merge and
dispatches `ci.yml` on `main` — a `GITHUB_TOKEN` push does not trigger
workflows, which is why `ci.yml` accepts `workflow_dispatch` — and waits for
that run. The job is green only when `main` is green.

A conflict stops the job with the file list; the script never guesses a
resolution. Resolve it by hand and retry with the **Sync main with the release
line** workflow (`.github/workflows/sync-main.yml`), which runs the same script
and is dry-run by default. The script is idempotent: on an already-synced tree
it reports that the branch is contained in `main` and exits 0.

## Commit style

Subject in the imperative, prefixed with the area it touches, body explaining
why:

```
feat(net): close idle backend h2 sessions and replay refused streams

docs: record the backend HTTP/2 session lifecycle slice
```

Use `feat`, `fix`, `docs`, `ci`, `test` or `refactor` as the prefix and the
crate or area in the scope. Do not add AI co-authorship footers or
"Generated with …" attribution: the commit is signed by its human author. The
owner's human identities (`Doken-Tokuyama`, `ExyonQ`) are both valid; only an
assistant or bot as co-author is refused.

## Documentation and changelog

- Documentation is published in **English only**.
- Public docs live under `docs/` (ADRs, migration guides, differential
  corpus) and the top-level `SPEC.md`, `THREAT_MODEL.md` and
  `BENCHMARK_PLAN.md`.
- Every user-visible change gets a `CHANGELOG.md` entry under `[Unreleased]`,
  in the Keep-a-Changelog style the file already uses, naming what was
  verified and linking its evidence.
- Evidence goes under `docs/evidence/` with the commands, the artifact under
  test (binary or image digest) and the raw data. A conclusion without raw
  data is not evidence.
- A test cited in `docs/evidence/` must exist in the Rust tree of the same
  commit. CI and the release pipeline run
  `.github/scripts/check-evidence-test-citations.py`, which refuses a
  test-shaped name the tree does not define; a name kept on purpose as
  history is declared with its reason in
  `.github/scripts/evidence-test-citations-allow.txt` (run the script locally
  to see the verdict).
- Relative links and heading anchors in tracked Markdown are checked by
  `.github/scripts/check-markdown-links.py` (CI job
  `markdown-links`). It resolves inline, reference-style (full/collapsed/
  shortcut) and HTML `href` links, plus `<https://…>` autolinks, and compares
  Markdown `#fragment`s with GitHub's heading slugs. External URLs are not
  requested by default; `--check-external` (with `--timeout` and `--jobs`)
  opts into a network check of each unique HTTP(S) target. The
  `external-links.yml` workflow runs that check weekly, after main changes
  that touch Markdown docs or the checker, and on manual dispatch
  (`gh workflow run external-links.yml --ref main`); a failing run opens or
  updates one `[external-links]` issue and a passing run closes it. It is
  deliberately not triggered by pull requests, so an external site cannot
  block a normal PR. Run the checker with `--self-test` first, as CI does.
- Two blocks of the Linux suite only hold for an **unprivileged** uid: each
  asserts that a `chown(2)` to a foreign group is refused. Run as root they
  print `SKIP (running as root): <reason>` and carry on. CI runs the suite
  both ways: the unprivileged run must print none of those lines, and the root
  run must print exactly the ones declared in
  `.github/scripts/uid-skips.txt`. Run
  `python3 .github/scripts/check-uid-skips.py --self-test`, or give it a
  capture with `--root-log <log>` / `--user-log <log>`; a root capture needs
  `--nocapture`, or the marker never reaches the log.
- `docs/` publishes documentation (`.md`) and the recorded data only, never
  code. The harnesses that produced the measurements live outside the
  repository, in the maintainer's tree, and the evidence names them so a
  reader knows which program produced each number and can ask for it.

## Benchmarks

Scenario IDs and methodology come from [`BENCHMARK_PLAN.md`](BENCHMARK_PLAN.md)
§3–§5: same backends and topology for both products, at least five
repetitions, medians with the full range, and every scenario published —
including the ones EQProxy loses. Never cherry-pick the best run, and never
compare numbers taken on a host whose load you did not record.

## License

EQProxy is dual-licensed under the **MIT** and **Apache-2.0** licenses
(`LICENSE-MIT`, `LICENSE-APACHE`). By submitting a contribution you agree
that it is licensed under both, with no additional terms.

## Security

Do not open a public issue with a working exploit. Describe the affected
surface and the impact, and ask the maintainers for a private channel; the
threat model in [`THREAT_MODEL.md`](THREAT_MODEL.md) is the reference for what
is in scope.
