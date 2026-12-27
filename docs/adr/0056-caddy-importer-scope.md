# ADR-0056 — Caddy importer: closed scope and what it refuses

Language: **English**.

- **Status:** accepted (2026-11-28, roadmap v0.10.2 batch `0.10.2-a`)
- **Deciders:** project owner (roadmap v0.10.2, C-01) + implementation.
- **Related:** [ADR-0044](0044-no-native-service-discovery.md) (what the importer is
  not), [ADR-0013](0013-http3-quic.md), `docs/release-0.10.1.md`,
  roadmap v0.10.2 §1 (local-only).

## Context

Caddy is the fifth source of `eqproxy config import` and the first one whose
configuration language is a translation layer over a different native format:
Caddy's native configuration is JSON and the Caddyfile is an adapter. Its
evaluation order is not file order, its default load balancer is `random`, its
upstreams can be discovered at runtime and its TLS can be automatic. A naive
translation produces a proxy that starts and serves the wrong thing, which is
worse than a refusal.

The contract of the importer already forbids silence: `Conv::touch` fails when
a walked directive produced no classification, and the four existing
importers classify every directive as converted, degraded, review or rejected.

## Decision

The importer accepts exactly these two inputs and this scope:

1. **Caddyfile** (`--from caddy`), parsed as its own grammar (site addresses,
   nested blocks, quoted arguments, heredocs, comments, placeholders kept as
   text) and converted with Caddy's **effective** evaluation order, not the
   file order.
2. **Caddy JSON** (`apps.http.servers.routes`, the output of `caddy adapt`) as
   the second entry, producing the same report as the equivalent Caddyfile.

Converted:

- `reverse_proxy` → `[backend.*]` pool: upstreams, `lb_policy`, `header_up`,
  `header_down`, active/passive health checks, transport timeouts and
  `flush_interval`.
- Site addresses → `[listener.*]` (explicit scheme/port; `auto_https off`
  allows a bare host to become cleartext).
- `encode gzip` → `compression.gzip`.
- `redir`/`rewrite` → listener redirect or `rules.*` rewrite; `respond` →
  direct response; `try_files` only when it stays inside EQProxy's rule model.
- `tls cert.pem key.pem` → **review**: the certificate paths are never copied
  into the output; the operator declares them in `eqproxy.toml`.
- `map` with string equality → `[maps.*]`; numeric destinations (status code,
  port) → **review** with the known Caddy community failure quoted.
- Placeholders with an equivalent (`{http.request.host}`,
  `{http.request.uri.path}`, `{http.error.status_code}`); the rest are review
  with the literal text preserved.

Refused, always with the alternative named (never approximated):

- ACME and `tls internal` (`caddy` issues certificates; EQProxy does not),
  `on_demand` TLS.
- `file_server`, `root` + `file_server`, `try_files` that serves files: EQProxy
  does not serve static files.
- Dynamic upstreams (`dynamic a`, `dynamic srv`, `dynamic multi`).
- Third-party adapters and non-standard plugins.
- Kubernetes CRDs, live providers (`docker`, `consul`, `etcd`, …): ADR-0044.
- Executing Caddy during the import: the importer is static analysis.

The ADR also fixes the two honesty rules that C-05 and C-07 enforce in code:
`lb_policy random` (Caddy's default) is **review**, never silently emitted as
`roundrobin`; and when Caddy's directive ordering cannot be reproduced
deterministically, the report says so instead of emitting a maybe-wrong order.

## Consequences

- The importer can refuse a whole configuration; that is a valid outcome, not a
  failure, and the CLI exit code 2 already distinguishes it from an invalid
  TOML.
- The corpus and the differential against Caddy (C-13) are the evidence that
  the converted subset behaves like Caddy; without them the subset is not
  claimed.
- No new public configuration field is introduced for Caddy semantics: the
  translated configuration uses the existing v1 schema.

## Compliance

- Every directive in the corpus has a verdict; `Conv::touch` turns a missing
  one into an error.
- The generated TOML is re-parsed and validated before it is written (the
  contract shared with the other four sources).

## Scope correction (v0.10.5 importer audit, 2026-12-25)

- The "Converted" bullet lists `respond → direct response`, but the shipped
  Caddyfile slice never implemented `respond`: it is **rejected** with its
  reason (exit 2). The native JSON `static_response` handler is converted to
  `direct_response`; the Caddyfile shorthand is not. See
  [`docs/caddy-migration.md`](../caddy-migration.md) for the boundary.
- `header { … }`, `header -Name` and `header +Name` are rejected and block
  the site; only the single-line `header [<matcher>] <field> <value>` is
  converted.
- A site refused as a whole (or blocked by review placeholders) now returns
  exit `2` with the classification report and no TOML, as the Consequences
  below already required; previously some of those paths exited `1` without a
  report.
- `lb_policy` omitted is a **review** only when the pool has more than one
  upstream (with one server there is no split to change).
