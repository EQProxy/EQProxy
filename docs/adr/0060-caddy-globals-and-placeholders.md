# ADR-0060 — Caddy global options and placeholders (C-12)

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** roadmap `0.10.2-a`, task C-12; importer C-03…C-11; ADR-0056
  (importer scope), ADR-0044 (no ACME)
- **Evidence:** [`docs/evidence/v0102-caddy-c12.md`](../evidence/v0102-caddy-c12.md)

## Context

The Caddyfile importer (ADR-0056) classified every global option as a generic
`review` and translated three placeholders blindly to `$host`/`$uri`/
`$request_uri` in `Location` headers. C-12 had to decide, with real Caddy
behaviour, which global options (`email`, `admin`, `auto_https`, `servers`) and
which runtime placeholders (`{http.request.host}`, `{http.request.uri.path}`,
`{http.error.status_code}`) have an honest equivalent in EQProxy and which must
be reviewed without leaking a raw `{…}` into the generated TOML.

Caddy **v2.11.9** is the reference in this repository (the C-13 differential
uses `caddy:2-alpine` v2.11.9). Behaviour was measured on that binary and on
`eqproxy 0.10.1`; documentation was used only to choose the probes.

## Decisions

### Global block

| Option | Verdict | Why |
|---|---|---|
| `email` | review | Caddy's ACME account; EQProxy has no ACME (ADR-0044). Never emitted. |
| `admin off` | **converted (decision)** | The importer emits no `[admin]`, so EQProxy's admin plane is disabled in both configurations. |
| `admin <addr>` / `admin { … }` | review | EQProxy's admin API has different routes, token auth and lifecycle. Enabling it from a Caddy address or origin list would be a different feature, so nothing is copied. |
| `auto_https off` | **converted (decision)** | Caddy disables certificate automation and HTTP→HTTPS redirects; EQProxy does neither, so the result matches. It does **not** switch sites to HTTP. |
| `auto_https on/disable_*` | review | EQProxy cannot emit certificates or the fine-grained automatic-HTTPS policy. |
| `servers … { … }` | per-option review | EQProxy derives listeners from site addresses; there is no global server object. Options are classified one by one and never copied across listeners. `0rtt off` is **converted**: EQProxy never offers 0-RTT on QUIC. `name` is informational. A second `servers` block for the same listener is rejected, as Caddy rejects it. |

The parser now distinguishes a Caddyfile global block from Caddy's native JSON
by checking whether the first token after `{` is a quoted JSON key; previously
a file starting with a global block was sent to the JSON importer.

### `auto_https off` does not change the protocol

Measured with `caddy adapt` (v2.11.9): a site with a host is served over HTTPS
even with `auto_https off`; only a port-only address (`:8080`) is plain HTTP.
The importer therefore keeps a host site at 443 (review: the operator supplies
certificate/key, C-10) and never emits `0.0.0.0:80` merely because automatic
HTTPS is off. Explicit `http://` remains plain. `localhost`/IP hosts follow the
same host rule; port-only addresses stay HTTP.

### Placeholders

Measured values (same request, `Host: c12.example:PORT`, path `/a%2Fb?x=1`):

| Placeholder | Caddy 2.11.9 | EQProxy 0.10.1 | Verdict |
|---|---|---|---|
| `{http.request.hostport}` | `c12.example:PORT` | `$host` = `c12.example:PORT` | **converted** to `$host` |
| `{http.request.host}` / `{host}` | `c12.example` (port removed) | `$host` keeps the port | review |
| `{http.request.uri.path}` / `{path}` | `/a/b` (percent-decoded) | `$uri` normalises only unreserved escapes and rejects `%2F` | review |
| `{http.request.uri}` / `{uri}` | `/a%2Fb?x=1` (raw) | `$request_uri` normalises escapes | review |
| `{http.request.uri.query}` / `{query}` | raw query | no query template variable | review |
| `{http.error.status_code}` / `{err.status_code}` | e.g. `502` in `handle_errors` | no error-handling context | review |
| unknown `{name}` | replaced at runtime | no equivalent | review |

Only `{http.request.hostport}` is copied; it is the single case where the
EQProxy variable is byte-for-byte the Caddy value, including case and IPv6
brackets. The same substitution applies to `Location` (`redir`) and response
headers. Aliases are normalised in the report (`{host}` →
`http.request.host`).

A site that contains a `review` placeholder in a position that would be emitted
says so: the site is **not generated**, the import exits `2`, and the report
keeps the placeholder row with its cause, impact and action. A directive whose
placeholder cannot be emitted is never written with the raw `{…}`; a final
scan of the generated TOML refuses to write any file that still contains a known
Caddy placeholder (defence in depth, narrow enough not to reject regex
quantifiers such as `[0-9]{2}`).

## Consequences

- `eqproxy config import --from caddy` exits `2` when C-12 leaves a site out;
  callers must read the report, not only the exit code.
- The importer is honest rather than complete: `host`, `path` and
  `error.status_code` are not approximated. Adding a decoded-path or
  error-context template variable to EQProxy would be a separate feature; the
  importer does not invent it.
- The `servers` options stay operator decisions; applying one listener's
  options to every EQProxy listener would silently change the others.
- The TLS/QUIC scope of this repository is untouched: `0rtt off` is the only
  server option that maps to an existing guarantee.
