# ADR-0053: the TLS SNI and the HTTP `Host` must name the same server

Language: **English**.

- State: **Accepted** (2026-11-28)
- Date: 2026-11-28
- Related: EXT-M-03 (external audit of 2026-11-10), `P1-6`, ADR-0051
  (vhosts per listener), `docs/release-0.10.1.md`

## Context

A TLS listener terminates the handshake for whatever name the client puts in
SNI and then routes the HTTP request by its `Host` header (or `:authority` on
HTTP/2). Those are two independent values. Before this decision a client could
present SNI for `a.example` — receiving and validating that certificate — and
send `Host: b.example`, which routed as `b.example` without ever proving it
could reach `b`. That is domain fronting between virtual hosts served by the
same listener, and it is the residual the external audit recorded as
EXT-M-03.

## Decision

On a TLS listener, a request whose `Host` names a different server than the
SNI the client presented is answered **`421 Misdirected Request`** (RFC 9110
§15.5.20) **before rules, cache or backend selection**. The check is one
comparison:

- DNS names are compared case-insensitively, ignoring the `:port` suffix and a
  single trailing dot.
- A client that presents **no SNI** (an IP-literal connection, or a TLS stack
  configured without it) has no name to compare and keeps the previous
  behaviour. So does a request without `Host` (HTTP/1.0).
- The check covers HTTP/1.1 and HTTP/2 on TLS listeners. HTTP/3 (QUIC) is
  **not covered in 0.10.1**: it is experimental and **maintained**
  ([ADR-0013](0013-http3-quic.md), [ADR-0055](0055-http3-and-wasm-stay.md); the
  retirement announced in v0.10.0 is withdrawn), and its handshake name is
  carried by a different code path. It is declared as a known limit below
  rather than claimed as verified.
- No configuration knob is added. A `strict`/`loose` switch would be a new
  public field on an exhaustive struct, i.e. a breaking-class change for a
  patch release (ADR-0052); the secure behaviour is the default and the
  deployment that needs a different one terminates TLS elsewhere.

## Consequences and migration

- **Clients must send `Host` equal to the SNI** (ignoring port and case). A
  reverse proxy in front that rewrites `Host` to another name while preserving
  the client's SNI will now receive `421`; configure it to terminate TLS itself
  or to keep the names aligned. This is the intended failure: the alternative
  is silently serving a virtual host the certificate never covered.
- A connection to an IP with `Host: name` (no SNI) is unchanged; a connection
  with `SNI: name` and `Host: <ip>` is refused, because the two names differ.
- The `421` carries a short local body and is logged like any local response;
  it never reaches a rule, a plugin, the cache or a backend.

## Alternatives rejected

- **Tolerate the mismatch and document it.** Leaves EXT-M-03 open and keeps a
  silent fronting path; rejected.
- **Opt-in strict mode behind a new field.** Adds public API in a patch and
  leaves the vulnerable default; deferred until a version that may change the
  structs (the field would be additive but the baseline exposes the structs
  exhaustively).
- **Compare the certificate SANs instead of SNI.** More expensive per request,
  and the attacker-controlled value is the SNI; comparing SNI with `Host`
  expresses the property directly.
