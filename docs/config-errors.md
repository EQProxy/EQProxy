# Configuration error contract

This document is the published contract of the errors produced by the
`eqproxy-config` gate (`eqproxy config validate`, startup, hot writes). It
answers three questions for tooling and operators: **where** the problem is,
**what** failed in terms of the file, and **how to fix it**. The tests in
`eqproxy-config/tests/config_errors_contract.rs` and
`eqproxy-config/tests/error_messages.rs` enforce this document in both
directions: every code emitted is documented, every documented code exists,
and the golden messages below are the exact output of the current code.

## 1. The unit: `ConfigError`

A configuration error carries:

| Part | Meaning |
|---|---|
| `file` | Path of the configuration file as passed to `load`/`parse_str`. |
| `line`, `column` | 1-based position of the offending key or table header. Inline array/table members fall back to the key that holds the inline value. A schema/TOML parse error points at the parser span. `column` may be absent (semantic errors located only by a fallback line). |
| `field` | Field path with serde syntax, e.g. `listener.web.rules[1].use_backend`. Absent only when the failure has no field (root-level TOML syntax error, file-level budget/I/O error, too many sections). |
| `code` | Stable identifier from the table in §3. |
| `cause` | What failed, in one or more lines. |
| `example` | A fix ready to copy into the file. |

The human-readable form (`Display`, also the CLI stderr text) is:

```text
configuration error in {file}:{line}:{column} — field `{field}` [{code}]: {cause}
  example: {example}
```

The location and field parts are omitted when the error has none; the code,
cause and example are always present. Every field error names at least a line,
and a line+column whenever the source text has the field or its enclosing
table/rule.

### 1.1 Resource resolution errors (files read after validation)

Certificates, keys, CAs, map files, error-page files, admin secret files and the
access-log destination are read in the resolution phase, still **before any
listener socket is opened**. When such a file cannot be read or parsed, the
resolver error starts with the field path and the CLI turns it into the same
`ConfigError` shape using the same `SourceMap`:

```text
configuration error in eqproxy.toml:7:1 — field `listener.web.tls.cert` [E_TLS]: "/nonexistent/cert.pem": could not read /nonexistent/cert.pem — No such file or directory (os error 2)
  example: cert = "/path/to/cert.pem" (readable PEM, relative to the config file)
```

The `cause` names the affected resource and the OS cause; the code follows the
field family (`E_TLS`, `E_MAP`, `E_ERROR_PAGES`, `E_ADMIN`, `E_ACCESS_LOG`,
`E_ACME`, `E_BACKEND`, `E_LISTENER`, or `E_GLOBAL`). The same located error is
returned in text and in `--json` for `config validate`, `config explain`,
`config plan`, `run`, `diff --journey`, `apply`/reload (where the source text is
available) and `doctor`/`healthcheck` (admin secret). A resolver error whose
message does not begin with a field path keeps the plain operator message; no
location is invented.

### 1.2 Import errors

Import failures are `ImportError` (`message`, optional `report`,
`rejected_only`, `location`). Since v0.10.4 `location` is
`{line, column}`: both are present for every import error tied to a source
position — nginx tokens and include directives, Caddy and Caddy JSON,
serde_json, and YAML. Columns are 1-based Unicode scalar counts from the start
of the line (the same convention as `SourceMap`), never byte offsets.

YAML flow tracking (2026-12-18): the flow splitter returns each part's byte
offset inside its collection, and nested sequences/mappings propagate the
offset of the trimmed value, so a nested flow map missing a colon, an
unclosed nested flow map, an unterminated quoted string and an unsupported
escape report the exact original column of the offending value (for an
escape, the backslash). This covers quoted strings, Unicode text before the
failure and errors on later lines; each line resets the column count.
Block indentation, block values and anchors keep their exact columns from the
previous slice. An error inside an nginx `include`d file points at the
`include` directive in the requesting file and names the included file in the
message. The CLI renders `error: {input}:{line}:{column}: …`.

### 1.3 Location criterion and errors without a source position

**Clarified criterion (owner request, 2026-12-18):** an exact source location
is required whenever the error corresponds to a **directive or value with a
real position** in a source file — a schema/semantic field, a resource
reference, an imported directive/value, an `include`. For those, the error
must carry `archivo:línea:columna` (or the import `line`+`column`), the
involved directive/field, the cause and the fix example.

When **no such position exists**, the error must state its origin as precisely
as it is known and must not fabricate coordinates: a CLI option error names the
option, the cause and the copy-ready solution (`--include-root`, `--input`,
`--labels`, `--file`, `--static`, `--controller-log`, `--header`,
`--client-ip`, `--metrics-interval`, `--timeout-ms`); a file I/O error names
the file; a source that produced no listener or an internal consistency check
names that condition. In JSON those errors keep
`file`/`line`/`column`/`field`/`code` as `null` and put the option, cause and
fix in `cause`; the CLI frame names the input path where one exists. They are
reported as `location: null`, never as a guessed line 0/1.

This is the logical exception to the literal "every error has
`archivo:línea:columna`" wording: the requirement applies to errors that can
point at a real directive/value; errors without one identify their origin
without inventing coordinates.

## 2. `schema_version` policy

`SCHEMA_VERSION` in `eqproxy-config` is the newest schema version the binary
knows (currently `1`). Compatibility policy:

- **Accepted:** every version in `1..=SCHEMA_VERSION`.
- **N-1 accepted:** when the schema advances to `N`, configurations declaring
  `N-1` keep loading with the same semantics; a binary only rejects versions
  *newer* than the ones it knows.
- **Invalid:** `schema_version = 0` is never accepted.
- **Newer rejected:** a version above `SCHEMA_VERSION` fails with
  `E_SCHEMA_VERSION` and a cause naming the supported range, before any
  socket or file is opened.

With `SCHEMA_VERSION = 1` the accepted range is `1..=1`; the `N-1` case
applies as soon as a second schema version exists (version `1` is then the
accepted `N-1`).

## 3. Stable codes

Codes are part of the public interface. A code is never renamed, removed or
reused for a different meaning; new diagnostics get a new code. The constants
live in `eqproxy_config::error::codes` (`codes::ALL` lists the full set).

| Code | Meaning |
|---|---|
| `E_PARSE_SYNTAX` | TOML syntax error (including duplicate keys), or a deserialization failure that is none of the schema codes below. |
| `E_SCHEMA_FIELD` | Unknown key (`deny_unknown_fields`). |
| `E_SCHEMA_TYPE` | Known key with the wrong type or an invalid value (including an unknown enum variant). |
| `E_SCHEMA_MISSING` | Required key missing. |
| `E_SCHEMA_VERSION` | `schema_version` outside `1..=SCHEMA_VERSION`. |
| `E_TOO_LARGE` | Configuration exceeds the 1 MiB size budget. |
| `E_IO` | The configuration file could not be read. |
| `E_GLOBAL` | Global limits: section count, `shutdown_grace`, metrics budget. |
| `E_ADMIN` | Administration plane (`[admin]`). |
| `E_ACCESS_LOG` | Access log (`[access_log]`). |
| `E_MAP` | Data maps (`[maps.*]`), including empty maps without a default, and rules pointing at a missing map. |
| `E_LISTENER` | Listener settings: address syntax, `mode`, timeouts, limits, proxy protocol, rule-list budget. |
| `E_LISTENER_ADDRESS` | Two listeners claim the same or an overlapping address. |
| `E_FALLBACK` | Listener fallback: missing, contradictory (`backend`/`redirect`/`default_response`), or an invalid redirect. |
| `E_TLS` | TLS settings of a listener or backend, including missing certificate material. |
| `E_BACKEND` | Backend settings (servers, health, affinity, timeouts, retries), or a reference to a backend that does not exist. |
| `E_RULE` | Generic rule checks: hash policy, request mirror, rule-list budget, rules on a non-HTTP listener. |
| `E_RULE_ACTION` | Rule action: exactly-one-action selection, rewrite, and the action's own fields. |
| `E_SPLIT` | Split action: target count, duplicate/missing target, weight range, all-zero split. |
| `E_RULE_HEADERS` | Rule header actions (`set`/`add`/`del`/response headers) and CORS. |
| `E_RULE_AUTH` | Rule rate limit and authentication. |
| `E_RULE_TERMINAL` | Rule terminal actions (`redirect`, `direct_response`) and rule conditions rejected by the shared rule compiler. |
| `E_CACHE` | Response cache of a listener. |
| `E_COMPRESSION` | Response compression of a listener. |
| `E_QUIC` | QUIC / HTTP/3 listener settings. |
| `E_PLUGIN` | WASM request filter plugin. |
| `E_ERROR_PAGES` | Error pages. |
| `E_FORWARDED` | Forwarded headers, real IP and response head buffer. |
| `E_LOCAL_RESPONSE` | Listener `local_response` fallback. |
| `E_ALPN` | ALPN protocol list of a listener or backend. |
| `E_ACME` | Integrated ACME configuration. |

## 4. JSON shape (`ConfigError::to_json`)

`to_json()` returns a JSON object with exactly these flat keys. A missing
location, column or field is `null`; keys are never omitted, so consumers can
address every key unconditionally.

| Key | Type | Meaning |
|---|---|---|
| `code` | string | One of the stable codes in §3. |
| `file` | string | Configuration file path. |
| `line` | number or null | 1-based line. |
| `column` | number or null | 1-based column. |
| `field` | string or null | Field path, e.g. `listener.web.maxconn`. |
| `cause` | string | What failed (may contain newlines for TOML parse errors). |
| `example` | string | A fix ready to copy. |

Example (`maxconn = "many"`):

```json
{
  "code": "E_SCHEMA_TYPE",
  "file": "eqproxy.toml",
  "line": 5,
  "column": 11,
  "field": "listener.web.maxconn",
  "cause": "TOML parse error at line 5, column 11\n  |\n5 | maxconn = \"many\"\n  |           ^^^^^^\ninvalid type: string \"many\", expected u32\n",
  "example": "maxconn = 1024"
}
```

`CheckResult` keeps `errors: Vec<ConfigError>` and `warnings: Vec<String>`;
warnings are not `ConfigError`s, carry no code, and are printed as one line
each.

## 5. Warnings with locations (D-03)

Warnings that name rules include `file:line` so the operator can open the
rule directly. Two shapes:

- **Unreachable rule** (first match wins; only a proven implication is
  reported — identical conditions, or an earlier rule whose conditions contain
  the later one):

  `listener "web": rule "second" (eqproxy.toml:10) is unreachable — shadowed by earlier rule "first" (eqproxy.toml:6): every request it can match also matches the earlier rule (first match wins)`

- **Split target left disabled** (`weight = 0` while another target routes
  traffic):

  `listener "web": rule "canary" (eqproxy.toml:8) split target "canary" has weight = 0: it is disabled and receives no traffic; raise its weight above 0 to enable it, or remove the target`

An all-zero split is an error (`E_SPLIT`), not a warning. The migration
corpus (`docs/migration/eqproxy.toml`) is the no-false-positive fixture: it
produces neither warning (test
`migration_corpus_produces_no_shadowing_or_zero_weight_warnings`).

## 6. Golden messages (D-10)

Ten representative diagnostics with the **exact** `Display` text of the
current implementation. Each names its line (and column when the source has
it), field, code, cause and example; the warning names both rules and lines.
Changing any of these strings is a deliberate change: update
`eqproxy-config/tests/error_messages.rs` and this table in the same commit.

Reproduce them with:

```bash
cargo test -p eqproxy-config --test error_messages
```

Each case is a source string in that file (file name `eqproxy.toml`); the
tests assert the exact output shown here.

### 1. Unknown key

```toml
schema_version = 1
[listener.web]
listen = "127.0.0.1:8080"
backend = "api"
maxcon = 10
[backend.api]
server = "127.0.0.1:9000"
```

```text
configuration error in eqproxy.toml:5:1 — field `listener.web.maxcon` [E_SCHEMA_FIELD]: TOML parse error at line 5, column 1
  |
5 | maxcon = 10
  | ^^^^^^
unknown field `maxcon`, expected one of `listen`, `mode`, `backend`, `redirect`, `default_response`, `maxconn`, `connect_timeout`, `idle_timeout`, `client_header_timeout`, `server_header_timeout`, `backend_read_timeout`, `backend_send_timeout`, `max_stream_duration`, `tls`, `quic`, `proxy_receive`, `proxy_allow`, `forwarded_headers`, `real_ip_cidrs`, `real_ip_header`, `real_ip_recursive`, `local_response`, `error_pages`, `compression`, `limits`, `plugin`, `cache`, `rules`

  example: remove or fix the field name; the valid fields are in eqproxy.toml.example
```

### 2. Wrong type

```toml
schema_version = 1
[listener.web]
listen = "127.0.0.1:8080"
backend = "api"
maxconn = "many"
[backend.api]
server = "127.0.0.1:9000"
```

```text
configuration error in eqproxy.toml:5:11 — field `listener.web.maxconn` [E_SCHEMA_TYPE]: TOML parse error at line 5, column 11
  |
5 | maxconn = "many"
  |           ^^^^^^
invalid type: string "many", expected u32

  example: maxconn = 1024
```

### 3. Dangling backend reference

```toml
schema_version = 1
[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "ghost"
```

```text
configuration error in eqproxy.toml:5:1 — field `listener.web.backend` [E_BACKEND]: backend "ghost" does not exist
  example: backend = "ghost" requires a [backend.ghost] section with server = "127.0.0.1:9000"
```

### 4. Unreachable rule (warning)

```toml
schema_version = 1
[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
[[listener.web.rules]]
name = "first"
path_prefix = "/admin"
use_backend = "api"
[[listener.web.rules]]
name = "second"
path_prefix = "/admin"
use_backend = "api"
[backend.api]
server = "127.0.0.1:9000"
```

```text
listener "web": rule "second" (eqproxy.toml:10) is unreachable — shadowed by earlier rule "first" (eqproxy.toml:6): every request it can match also matches the earlier rule (first match wins)
```

### 5. TLS listener without certificate material

```toml
schema_version = 1
[listener.web]
listen = "127.0.0.1:8443"
mode = "http"
backend = "api"
[listener.web.tls]
min_version = "1.2"
[backend.api]
server = "127.0.0.1:9000"
```

```text
configuration error in eqproxy.toml:6:1 — field `listener.web.tls` [E_TLS]: a TLS listener needs cert and key, or acme = "<set>"
  example: cert = "certs/fullchain.pem" and key = "certs/privkey.pem", or acme = "main"
```

### 6. Negative maxconn

```toml
schema_version = 1
[listener.web]
listen = "127.0.0.1:8080"
backend = "api"
maxconn = -1
[backend.api]
server = "127.0.0.1:9000"
```

```text
configuration error in eqproxy.toml:5:11 — field `listener.web.maxconn` [E_SCHEMA_TYPE]: TOML parse error at line 5, column 11
  |
5 | maxconn = -1
  |           ^^
invalid value: integer `-1`, expected u32

  example: maxconn = 1024
```

### 7. Duplicate map key

```toml
schema_version = 1
[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
[[listener.web.rules]]
name = "tenant"
map = { name = "tenants", key = "host" }
use_backend = "api"
[maps.tenants]
entries = { acme = "vip", acme = "free" }
[backend.api]
server = "127.0.0.1:9000"
```

```text
configuration error in eqproxy.toml:11:12 [E_PARSE_SYNTAX]: TOML parse error at line 11, column 12
   |
11 | entries = { acme = "vip", acme = "free" }
   |            ^
duplicate key `acme`

  example: see eqproxy.toml.example
```

### 8. Future schema_version

```toml
schema_version = 99
[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
[backend.api]
server = "127.0.0.1:9000"
```

```text
configuration error in eqproxy.toml:1:1 — field `schema_version` [E_SCHEMA_VERSION]: schema_version = 99 not supported by this binary (supported: 1..=1)
  example: schema_version = 1
```

### 9. Duplicate listener address

```toml
schema_version = 1
[listener.a]
listen = "127.0.0.1:8080"
backend = "api"
[listener.b]
listen = "127.0.0.1:8080"
backend = "api"
[backend.api]
server = "127.0.0.1:9000"
```

```text
configuration error in eqproxy.toml:6:1 — field `listener.b.listen` [E_LISTENER_ADDRESS]: listener "a" and listener "b" both listen on 127.0.0.1:8080; two listeners cannot share one address
  example: give each listener its own port, e.g. listen = "127.0.0.1:8081"
```

### 10. Rule with no action

```toml
schema_version = 1
[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
[[listener.web.rules]]
name = "route"
path_prefix = "/api"
[backend.api]
server = "127.0.0.1:9000"
```

```text
configuration error in eqproxy.toml:6:1 — field `listener.web.rules[0]` [E_RULE_ACTION]: set exactly one of use_backend, split, redirect or direct_response
  example: use_backend = "api" (route) | split = [{ backend = "stable", weight = 90 }, { backend = "canary", weight = 10 }] | redirect = { status = 301, location = "https://$host$request_uri" } | direct_response = { status = 200, body = "ok" }
```

## 7. What counts as a breaking change

Breaking changes to this contract require a versioned announcement (a
roadmap/release note) and a migration note:

- renaming, removing or reusing a stable code, or changing what a code means;
- removing or renaming a JSON key, changing its type, or omitting a key
  that used to be present (`null` vs missing is part of the contract);
- changing the `Display` frame (`configuration error in … — field … [CODE]: …`
  / `  example: …`) or the 1-based meaning of `line`/`column`;
- rejecting a `schema_version` that an earlier binary accepted (for example
  dropping the accepted `N-1`).

Non-breaking changes:

- adding a new code for a new diagnostic;
- adding validation that rejects a configuration which previously slipped
  through — it fails with a documented code and a precise location;
- changing the wording of `cause`/`example` or the variable text after the
  code (the golden table and `tests/error_messages.rs` are updated together;
  consumers must match on `code` and read `field`/`line`, not parse the prose);
- accepting a newer `schema_version` in a new binary while still accepting
  every older one in `1..=SCHEMA_VERSION`.

## 8. Verification map

| Claim | Test |
|---|---|
| Documented codes == emitted constants, and every emitted code is documented | `tests/config_errors_contract.rs` (`documented_codes_match_the_emitted_constants`, `every_code_used_in_source_is_declared_and_documented`) |
| `schema_version` policy (current accepted, newer rejected, `N-1`/`0` boundary) | `tests/config_errors_contract.rs` (`schema_version_accepts_the_current_and_previous_and_rejects_newer`) |
| `to_json` flat shape with `null` for missing parts | `tests/error_messages.rs` (`golden_error_json_is_flat_and_stable`) and `src/error.rs` unit tests |
| Ten golden messages exact, each naming its line | `tests/error_messages.rs` (one test per case) |
| Unreachable-rule and split-weight warnings name both lines / the rule line | `src/validate.rs` tests and `tests/error_messages.rs` |
| No false positives on the migration corpus | `src/validate.rs` (`migration_corpus_produces_no_shadowing_or_zero_weight_warnings`) |
| Resource resolution errors carry `archivo:línea:columna`, field, code, cause and example (text and JSON) | `eqproxy-cli/tests/static_gate_e2e.rs` (`resolution_errors_carry_file_line_and_json`), `sighup`/`ConfigApplier` paths annotated where source is available |
| Import errors keep the directive location; YAML block and nested-flow errors report exact line+column (quoted, Unicode, later lines) | `eqproxy-config/tests/import_error_location.rs` (`yaml_block_errors_report_exact_columns`, `yaml_nested_flow_errors_report_original_columns`, `nginx_include_errors_report_the_include_directive_position`) and `eqproxy-cli/tests/config_diagnostics_e2e.rs` (`import_json_reports_nested_flow_yaml_line_and_column`) |
| CLI option errors name the option, cause and fix with `location: null` | `eqproxy-cli/tests/config_diagnostics_e2e.rs` (`cli_option_error_names_option_cause_and_fix_without_location`) and `eqproxy-config/tests/import_error_location.rs` (`errors_without_a_known_position_leave_location_none`) |
