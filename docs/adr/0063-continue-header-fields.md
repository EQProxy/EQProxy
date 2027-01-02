# ADR-0063 — Fields on the proxy-generated `100 Continue`

- **Status:** accepted
- **Date:** 2026-12-30
- **Context:** roadmap v0.10.7 S-05, RFC 9110 §10.1.1 (`Expect`),
  RFC 9112 §10.1.2 (`100 Continue`), RFC 9110 §15.2 (informational responses)

## Context

For an HTTP/1.1 request with `Expect: 100-continue` and a body, EQProxy first
forwards the request head to the selected backend and then releases the client
with its own real interim:

```
HTTP/1.1 100 Continue

```

The client is not allowed to send the request body until it receives that
interim. This happens in the HTTP/1.1 engine after the forwarded head has
reached the backend and before the body-forwarding loop.

Interim responses received from the upstream are a separate path. When the
proxy already sent its own `100 Continue`, an upstream `100 Continue` is
consumed, never duplicated to the client; other upstream 1xx responses are
forwarded with their existing sanitization. The option below must not change
either path.

## Decision

### Configuration and default

`listener.<name>.continue_headers` is an array of the existing
`{ name = "...", value = "..." }` header entries. It is **empty by default**,
which preserves the exact previous bytes of the proxy-generated interim. It is
an `http`-mode option; a TCP listener with a non-empty list is rejected.

Values use the existing header-value templates: literal text plus
`$remote_addr`, `$host` and `$scheme`. Names and values go through the existing
header validation (no spaces/control characters/colon in names, no control
characters or unknown placeholders in values).

The following framing and connection fields are rejected at configuration
time with a diagnostic naming the field and the `100 Continue` contract:
`Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
`Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`,
`Trailer` and `Upgrade`. The proxy owns framing and connection handling on
this interim, so an operator cannot inject them.

### Application point and protocols

The fields are added only to the proxy-generated interim in
`eqproxy-net/src/http1.rs`, after the backend request head write succeeded and
only when the client is waiting for permission to send a body:

```
request.expect_continue && !matches!(request.framing, BodyFraming::None)
```

With the option omitted, or for a request without `Expect`, no fields are
added and no new interim is created. Configured fields never enter the final
response, the forwarded request, the body stream, or an upstream 1xx.

The effective delivery scope is **HTTP/1.1**:

- direct HTTP/1.1 clients receive the configured fields in the `100 Continue`
  block;
- the HTTP/2 server translation currently forwards informational responses
  as status-only (no header fields), so configured fields are not delivered
  to HTTP/2 clients;
- HTTP/3 has no informational-response support in the current server path and
  skips 1xx responses, so configured fields are not delivered there;
- gRPC and protocol-switch/tunnel paths do not use this HTTP/1.1 emitter.

The option is accepted on an HTTP listener that also negotiates h2/h3; its
fields simply apply only to HTTP/1.1 exchanges. Extending informational-header
delivery to h2/h3 would be a separate protocol change, not a silent promise of
this option.

## Alternatives

- **Make it global.** Rejected: the interim is listener-level and different
  listeners may front different applications or request-id conventions.
- **Per-rule fields.** Rejected for this increment: the fallback listener and
  requests without a matching rule also need the interim, and the existing
  listener-level scope keeps the emitter deterministic.
- **Modify upstream 1xx responses.** Rejected: existing forwarding semantics
  are preserved; the option names the proxy-generated interim only.
- **Allow framing/connection fields.** Rejected: they would compete with the
  proxy's framing and connection handling and risk malformed 1xx responses.

## Consequences

- `eqproxy-config` gains the listener field, schema/example documentation and
  validation; `eqproxy-cli` resolves it into `ResolvedListener`; the HTTP/1.1
  writer renders the configured lines with the existing header utilities.
- `KNOWN_GAPS.md` records the residual protocol limits and links here; S-09
  removed the former active gap entry. The fields remain HTTP/1.1-only for
  delivery. H2 status-only, H3 skip, gRPC relay and upgrade/CONNECT tunnel
  behavior now have dedicated real-binary E2E wire tests in
  `eqproxy-cli/tests/e2e_continue_headers.rs`. No protocol field-delivery
  evidence gap remains; the source-format absence is documented in
  [the v0.10.7 matrix](../v0107-semantics-matrix.md).
- The permanent E2E regression uses a real binary, a real TCP origin and a
  client that sends the head first, reads the full interim, then sends the
  body. It covers configured fields, omitted-option compatibility, a request
  without `Expect`, an upstream redundant `100`, and invalid configurations.
