# C-12 evidence — Caddy global block and placeholders

- Date: 2026-12-05 (Europe/Madrid)
- Scope: importer `eqproxy config import --from caddy`, roadmap `0.10.2-a`
  task C-12. TLS/QUIC scope is unchanged and keeps its
  [closure evidence](v010-tls-hybrid-kx-closure.md).
- Reference Caddy: **v2.11.9**, the same version as the C-13 differential
  (`caddy:2-alpine`), `h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=`
- Controller: `eqproxy 0.10.1` built from the working tree at `44f23b6`
  (uncommitted; no commit, push, tag, release or deployment).

## Artifacts

| Architecture | Host | EQProxy binary SHA-256 | Caddy binary SHA-256 |
|---|---|---|---|
| local macOS arm64 | MacBook (Darwin 25.5.0) | `a53e914a2e2998d8115c21893342240943d4fbd7692cf6c8926855b415e721dd` | `151fe2febcc0e7baf8a88d2e206953b813975aca3b0e35dd5573d826972caecd` |
| linux/amd64 native | netcup-bench (Linux 6.8.0-147, x86_64) | `525d0dbf7229921e665309fc6832420ce95b2bde6fe9686ac2d006e34159eec2` | `a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf` |
| linux/arm64 native | oracle-quasar (Linux 7.0.0-1013, aarch64) | `dc705f413a5d57793ecd56fc57dee473fc52ca6eaca17289298614cd65f62f6f` | `762d7763ed8e303d50bf11fb0274627266907ea8c170720d7d9a6fd0b9bf5c65` |

Raw environment records: `raw/<arch>/environment.txt`.

## Global block (behaviour, not documentation)

`caddy adapt`/`validate` were run on
`raw/<arch>/01-globals-placeholders.caddyfile`; the importer was run on the same
file. Caddy's adapted JSON is `01-caddy-adapt.json`, the import report is
`01-eqproxy.report.md`, the generated TOML `01-eqproxy.toml`.

| Option | Caddy 2.11.9 behaviour (observed) | Importer outcome |
|---|---|---|
| `email ops@example.com` | stored as the ACME account email; no field in adapted HTTP config | **review**; nothing emitted |
| `admin off` | `"admin": {"disabled": true}` in adapted JSON | **converted decision**: no `[admin]` section is emitted, so EQProxy's admin API is disabled |
| `auto_https off` | `automatic_https.disable = true`; a host site still gets `tls_connection_policies`, i.e. stays HTTPS | **converted decision**: no automation/redirects; host site stays 443 (TLS material is the operator's, C-10), never HTTP:80 |
| `servers { protocols h1 h2; 0rtt off; max_header_size 1MB }` | `protocols`, `0rtt` and `max_header_size` are server options in adapted JSON | per-option **review**; `0rtt off` is **converted** (EQProxy never offers 0-RTT); `name` informational; duplicate `servers` for the same listener is rejected like Caddy |

`01-eqproxy-import.txt` records `7 converted, 0 degraded, 4 with notes, 2
rejected` and exit code `2`, because the two placeholder sites below are not
generated. The TOML contains no `email`, `admin`, `auto_https` or `servers`
key. **Before this patch** `auto_https off` made a host site fall back to
`0.0.0.0:80`; the adapt output above shows that Caddy keeps it on HTTPS, so the
old behaviour was a silent protocol change. The C-12 unit test
`c12_auto_https_off_never_turns_a_host_site_into_plain_http` pins the fixed
behaviour (443, review, never HTTP:80).

Also in this patch: a Caddyfile whose first character is `{` (global block) was
being sent to the JSON importer; the parser now requires a quoted JSON key
after the opening brace before choosing the JSON dialect, covered by every
global test and the corpus test.

## Placeholders (measured values)

`raw/<arch>/03-caddy-placeholder-responses.txt` is Caddy's own answer, one
request each; the same request shape was used against EQProxy for the
hostport row.

| Placeholder | Caddy v2.11.9 observed | EQProxy 0.10.1 observed | Verdict |
|---|---|---|---|
| `{http.request.hostport}` | `c12.example:<port>` | `$host` = `c12.example:<port>` (same request, `Location`) | **translated** → `$host` |
| `{http.request.host}` / `{host}` | `c12.example` (no port) | `$host` includes the port | review |
| `{http.request.uri.path}` / `{path}` | `/a/b` for `/a%2Fb?x=1` (decoded) | `$uri` keeps `%2F` semantics; `%2F` is rejected as ambiguous | review |
| `{http.request.uri}` / `{uri}` | `/a%2Fb?x=1` (raw) | `$request_uri` normalises unreserved escapes | review |
| `{http.request.uri.query}` / `{query}` | `x=1` (raw) | no query template variable | review |
| `{http.error.status_code}` / `{err.status_code}` | `502` from `handle_errors` behind a refused upstream | no error-handling context | review |

The importer's table in `01-eqproxy.report.md` has one row per occurrence with
location, context, original text and the verdict; the cause, impact and action
for each `review` are in the row itself. A site with a `review` placeholder in
an emitted position is not generated:

```
import exit: 2
--- placeholders in TOML (must be empty) ---
```

`raw/<arch>/03-eqproxy-refused-check.txt` shows the exit code and that the
generated TOML contains no `{…}`. The guard
`raw_placeholder_in` also fails the import if a known Caddy placeholder ever
reaches the TOML, and unit tests keep it narrow enough not to reject regex
quantifiers (`[0-9]{2}`).

## Differential: same request, same observable Location

The versioned harness (local-only, `scripts/evidence/v0102-caddy-c12/`) starts
real Caddy v2.11.9 and the imported EQProxy on loopback, sends the same
request and compares status/`Location`:

```
$ bash scripts/evidence/v0102-caddy-c12/differential.sh \
    <caddy> <eqproxy> docs/evidence/v0102-caddy-c12/raw/<arch> <arch>
differential ok: ...
MATCH
```

| Architecture | `02-hostport-diff.txt` | `03-eqproxy-refused-check.txt` |
|---|---|---|
| local macOS arm64 | **MATCH** | exit **2**, no placeholder in TOML |
| linux/amd64 | **MATCH** | exit **2**, no placeholder in TOML |
| linux/arm64 | **MATCH** | exit **2**, no placeholder in TOML |

The Caddy and EQProxy locations differ only in the loopback port each process
was given; both are `https://c12.example:<port>/x`, which is Caddy's
`{http.request.hostport}` and EQProxy's `$host` for the same request.

## Tests run

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 |
| `cargo test --workspace --no-fail-fast` | **1007 passed, 0 failed** (was 998; +8 C-12 unit tests, +1 real-binary E2E) |
| `cargo build --workspace --release` | exit 0 |
| `cargo test -p eqproxy-cli --test cli_e2e imported_caddy_c12` | 1 passed: globals decision, hostport `Location`, refused site + real traffic on the good site |
| `cargo test -p eqproxy-config --lib import::caddy` | 39 passed (31 existing + 8 C-12) |
| differential harness on macOS arm64, linux/amd64, linux/arm64 | MATCH in all three |

The C-12 unit tests pin: global decisions and no field leak; `auto_https off`
not becoming HTTP:80; JSON-vs-Caddyfile detection; only `hostport` translated;
untranslatable placeholders skipped and reported; alias normalisation and
unknown placeholders; duplicate `servers`; map values with placeholders; the
raw-placeholder guard.

## Reproduce

```console
$ cargo test -p eqproxy-config --lib import::caddy
$ cargo test -p eqproxy-cli --test cli_e2e imported_caddy_c12
# Real Caddy 2.11.9 differential (local-only harness):
$ bash scripts/evidence/v0102-caddy-c12/differential.sh \
    /path/to/caddy /path/to/eqproxy /tmp/c12-out local
```

## Limits and non-claims

- The three required placeholders are **reviewed**, not implemented: no
  decoded-path or error-context template variable exists in EQProxy today. The
  importer does not claim Caddy compatibility for them.
- `handle_errors` itself is out of scope; only the placeholder occurrence is
  reported when the directive is rejected.
- `servers` options are not applied to any EQProxy listener; they are
  operator decisions. The only exact conversion is `0rtt off`.
- Caddy-only fixtures use loopback, cleartext HTTP and one request per cell.
  No ACME/TLS automation, no static files, no concurrency or performance claim.
- The TLS closure evidence was produced on the tree before this C-12 work
  (snapshot `4720c73a…`); C-12 changes the importer, not the TLS/QUIC code.
