# I-03 — snippet reload-risk diagnostic and audit triage

Status: **CLOSED** for the diagnostic/acceptance scope; architecture and audit
results are below. I-03 does not claim that any snippet is invalid or that a
cluster is blocked.

## What the report now says

When a snippet is rejected, the report preserves the I-02 data (full key,
`Ingress <namespace>/<name>`, real line, bounded/redacted fragment) and adds:

- **known facts:** EQProxy rejected the annotation, did not execute or
  translate it, kept it out of the TOML and closed the host with a local 503;
- **conditional risk:** if ingress-nginx includes the snippet in the generated
  configuration and that configuration does not validate, the reload can fail;
  the previous configuration may continue serving, and endpoint-only changes
  can still use the Lua path without a reload;
- **not verified:** NGINX syntax, admission/webhook behaviour and version,
  controller logs/events and dataplane state; the presence of a snippet does
  not prove it is invalid or that a reload is blocked;
- **recovery order:** inspect controller version/logs/events, locate the
  Ingress/error, back up and correct/remove through the authorized procedure,
  confirm reconciliation/reload and real traffic, then re-import and validate
  in EQProxy;
- **real example commands** with placeholders (`kubectl logs`, `describe pod`,
  `describe ingress`), without executing them here and without recommending
  disabling the webhook.

The full source discussion and citations are in
[`docs/ingress-nginx-snippets.md`](../ingress-nginx-snippets.md).

## With and without contextual evidence

`--controller-log <FILE>` is optional and only for ingress-nginx. EQProxy reads
the file locally (no cluster API, no watch, no controller) and associates a
line only when **the same line** contains both `namespace/name` and the full
annotation key. With such a line the report says “Evidencia contextual
aportada…” but still does not claim that the line proves the cause, the syntax
or the cluster state. Without a matching line it says “Sin evidencia
contextual aportada…”. A log is never required to import a file.

## Invalid and valid fixtures

Files: [`v0103-i03/`](v0103-i03/).

The invalid fixture contains `add_header X-Broken "unterminated;` and the valid
fixture contains `add_header X-Test "ok";`. Both are carried by a test Ingress
next to an independent clean Ingress. Real NGINX, isolated prefix
(`nginx/1.31.8`, `/opt/homebrew/bin/nginx`, no server started):

```text
nginx -t -c /tmp/i03-nginx/conf/invalid.conf -p /tmp/i03-nginx/
  exit 1
  nginx: [emerg] unexpected end of file, expecting ";" or "}" ...:10
  nginx: configuration file ... test failed

nginx -t -c /tmp/i03-nginx/conf/valid.conf -p /tmp/i03-nginx/
  exit 0
  nginx: the configuration file ... syntax is ok
  nginx: configuration file ... test is successful
```

Those checks prove the **fixture** is invalid/valid. They do not make EQProxy
run `nginx -t` on user snippets: the importer deliberately does not interpret
untrusted NGINX.

CLI on the real binary (local macOS):

```text
eqproxy config import --from ingress --input docs/evidence/v0103-i03/invalid-snippet.yaml \
  --output /tmp/i03-invalid.toml --report /tmp/i03-invalid.md
  exit 2; 2 converted, 0 degraded, 2 with notes, 1 rejected
  config validate: config OK: 1 listener(s), 1 backend(s)
  report has "Riesgo condicional", "No verificado por EQProxy",
  "Sin evidencia contextual"; TOML has no "add_header"

eqproxy config import ... valid-snippet.yaml ...
  exit 2; same counts; report uses the same conditional wording, not an
  "invalid" claim; TOML has no "add_header"

eqproxy config import ... invalid-snippet.yaml ... \
  --controller-log docs/evidence/v0103-i03/controller-log.txt
  exit 2; report has "Evidencia contextual aportada" and still
  "No verificado por EQProxy"
```

In both fixtures the affected host is fail-closed and the independent host
remains usable; this reuses the I-02 mechanism and its HTTP tests.

## Tests

```text
cargo test --workspace
  all suites green (run serially; Veyra cargo-test/nextest also OK below)

cargo test -p eqproxy-config import
  172 passed, 0 failed

cargo test -p eqproxy-config --lib i03_tests
  3 passed, 0 failed

cargo test -p eqproxy-cli --test cli_e2e controller_log_is_optional
  1 passed, 0 failed
```

`i03_tests` asserts the conditional-risk wording, the recovery order, the
absence of an invalidity claim, no snippet in the TOML, and the
with/without-evidence difference. The I-02 tests continue to cover seven
snippets, lines, redaction, host isolation and the real 503/200 HTTP paths.

## Audit triage

### Rust Audit R04

The finding was a test fixture placeholder (`names = ["example.com"]` and
`ops@example.com`) in `eqproxy-config/src/validate_acme.rs`, not production
ACME validation. The fixture was changed to
`acme-test.exyonq.com` (contact `ops@acme-test.exyonq.com`), preserving the
validation and its tests. The ACME tests still pass:

```text
cargo test -p eqproxy-config --lib validate_acme
  4 passed, 0 failed
```

Rust Audit was re-run after this change:

```text
bash .github/scripts/rust-audit-gate.sh
Rust Audit high gate PASS: 6 high finding(s) exactly match 6 reviewed high
occurrence(s); 0 new, 0 extra, 0 stale.
report/rust-audit-20261208-071655.md
```

The six baseline findings are the reviewed set already recorded in the
versioned baseline; R04 is gone.

### Veyra advisories

The previous evidence (`20261208T043309Z`) showed:

- `serde_json` 1.0.154: RUSTSEC-2026-0649 and RUSTSEC-2026-0650, solution
  “upgrade to >= 1.0.157”; updated in `Cargo.lock` to **1.0.157**
  (`cargo update -p serde_json --precise 1.0.157`).
- `rustix` 1.1.5: RUSTSEC-2026-0486 (unsound xattr zero-length buffer); updated
  to **1.1.6** with `cargo update -p rustix`.
- `cargo audit` over the resulting lockfile: **exit 0**.
- The Mach-O failures and nextest failures in the previous Veyra run were
  concurrent-build artifacts (the binary was reported “cannot execute binary
  file”/“Malformed Mach-o” while another build was writing); the same CLI test
  passes serially. Final Veyra is run alone on the final tree and recorded
  below.
- Dylint failure is a toolchain mismatch: its pinned
  `nightly-2026-05-28` is rustc 1.98, while `weirdnet-tls 0.3.0` requires
  rustc 1.99. A newer installed nightly (`nightly-2026-10-22`, rustc 1.101)
  was tried, but the lints crate then fails to compile against the changed
  `declare_early_lint` API (`default_field_values`), so the experiment was
  reverted. This is an environment/toolchain blocker, not a source finding;
  it is not declared fixed.

Final Veyra rerun on `20261208T060006Z` (alone, after the concurrency fix and
the lockfile updates):

```text
Decision: REJECTED
Decision reason: dylint:dylint-finding
OK: rustfmt, cargo check, clippy, cargo test, cargo-audit,
    veyra-anti-theater, cargo-nextest, cargo-llvm-cov, cargo-deny,
    cargo-machete, cargo-semver-checks, veyra-e2e
Errors: cargo-geiger INCONCLUSIVE (coverage warnings in 4 runs; lower bound,
        not a pass)
Evidence: .veyra/evidence/20261208T060006Z/report.md
```

The previous Mach-O/nextest failures did not reproduce when run alone; the
advisory errors are gone. Only dylint remains as an error finding, plus the
inconclusive geiger leg. Veyra is therefore still **not green**.

## Audit outcome summary

- Rust Audit: **PASS** (exit 0), `report/rust-audit-20261208-071655.md`; six
  baseline highs, 0 new/extra/stale.
- Veyra: **REJECTED** (`20261208T060006Z`), only `dylint:dylint-finding` plus
  geiger inconclusive; cargo test/nextest/audit/deny/llvm-cov are OK. The
  dylint blocker is the old nightly versus `weirdnet-tls` rustc 1.99; a newer
  nightly was tried and reverted because the lints crate does not compile.
- Advisories: serde_json 1.0.157 and rustix 1.1.6; `cargo audit` exit 0.

## Architecture runs

Final binaries built natively and run on both hosts (Oracle SSH was initially
unreachable, then verified after it returned):

| Host | Arch | Binary SHA-256 | Invalid fixture | Valid fixture | With `--controller-log` |
|---|---|---|---|---|---|
| Netcup | amd64 | `17e4b58122579f3fae0a8d595a6a8f5699f7a86668e13f7e5ff2d7dbd001fb14` | exit `2`, TOML valid, risk/no-evidence text, 0 residue | exit `2`, TOML valid, same conditional text | exit `2`, “Evidencia contextual aportada”, still “No verificado” |
| Oracle | arm64 | `46d878b709c1a99a6a8d301c973e565fe0f5991bd3b6ac1cf9bde6b0cd5285ab` | exit `2`, TOML valid, risk/no-evidence text, 0 residue | exit `2`, TOML valid, same conditional text | exit `2`, “Evidencia contextual aportada”, still “No verificado” |

Both hosts output for the invalid fixture: `2 converted, 0 degraded, 2 with
notes, 1 rejected`; `config validate` OK; affected host fail-closed and
independent host preserved (the imported TOML is validated by the real
binary). The
invalid/valid distinction comes from the external `nginx -t` checks above, not
from EQProxy.

## Limits

- EQProxy does not validate snippet syntax; the invalid/valid classification
  is external to the importer.
- Full regex/rewrite parity remains I-07; this I-03 work does not change the
  conservative host rejection.
- No cluster was contacted; no `kubectl` command in this document was executed.
- No commit/push/tag/release.
