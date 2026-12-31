# ADR-0062 — Origin `Date`, forced proxy `Date` and cache age

- **Status:** accepted
- **Date:** 2026-12-30
- **Context:** roadmap v0.10.7 S-04, RFC 9110 §6.6.1, RFC 9111 §§4.2 and 4.2.3,
  [ADR-0034](0034-http-response-cache.md) (HTTP cache),
  [ADR-0045](0045-custom-error-pages.md) (raw error pages)

## Context

EQProxy forwards the origin response head, replacing only the product
`Server` banner and hop-by-hop fields. An origin `Date` is therefore relayed
exactly, including when it is old. An origin that omits `Date` reaches the
client without one: EQProxy adds `Date` only to responses it generates itself.

The HTTP response cache is deliberately different from a generic RFC 9111
shared cache. Its entries record `stored_at`, and `Age` on a HIT is seconds
since that instant. TTL is the listener's `default_ttl` shortened by the
origin's `s-maxage`/`max-age`, or zero for `no-cache`; origin `Date`/`Age` do
not correct the entry's age or TTL. That is ADR-0034's existing contract.

A downstream cache, however, calculates freshness from what EQProxy emits:
`Date`, `Age` and the cache directives. With an old origin `Date` and no
forced policy, the response can be stale the moment it arrives even when
EQProxy's own entry is still a HIT. With a missing `Date`, a downstream cache
must use its response time as the date value (RFC 9111 §4.2.3).

## Decision

### Default: preserve the current relay, including omission

`force_proxy_date` is **`false` by default** on every listener. The proxy
relays the origin's `Date` value byte-for-byte, keeps multiple origin values
unchanged, and does not synthesize one when the origin omitted it. Local
responses, redirects, auth denials and raw error pages keep their existing
emitter-owned current `Date`. Cache-generated `304`/`Age` fields keep their
existing stored-entry `Date`/`Age` semantics.

This is intentionally the current behaviour: no response is retroactively
made to look fresh, operators keep the origin's clock signal (including its
absence), and a downstream cache can still use RFC 9111 §4.2.3's
`response_time` fallback. Synthesizing `Date` by default would hide an
origin clock problem and would change downstream freshness for every
configuration, so it is not the default.

### Optional: force one current proxy `Date`

A listener may set `force_proxy_date = true`. It is an `http`-mode option
(validation rejects it on a TCP listener). For ordinary proxied HTTP
responses emitted through the HTTP/1 response writer — direct HTTP/1.1 and
the HTTP/2/HTTP/3 requests that share the engine through translation — the
proxy then removes every origin `Date` field and inserts exactly one current,
valid IMF-fixdate `Date` (RFC 9110 §6.6.1). The same replacement applies to
cache HITs and revalidated entries at serve time. Missing and old origin
dates are both replaced.

Generated local responses already carry exactly one current proxy `Date`;
raw error pages keep S-03's rule that `Date` belongs to the emitter. The
forced option introduces no second field on those paths. Successful
protocol-switch/tunnel handshakes and the gRPC local-answer/relay path have
separate emitters and are outside this replacement; non-HTTP modes have no
`Date` semantics.

The option is per listener because cache settings, error pages and header
policy are listener-scoped, and one reverse proxy may front origins with
different clock quality.

### Cache age, TTL and downstream freshness

Forcing `Date` is an emission policy only. It:

- does **not** rewrite the stored response representation or its stored
  `Date` header;
- does **not** reset `stored_at`, the entry's age or `hit` accounting;
- does **not** extend or shorten TTL (`default_ttl`, `s-maxage`, `max-age`,
  `no-cache` keep their existing meaning); and
- does **not** change the existing rule that EQProxy's cache ignores origin
  `Date`/`Age` for its own freshness decision.

On a HIT, `Age` is still generated from seconds since `stored_at`. A
downstream cache computes RFC 9111 §§4.2/4.2.3:

```
apparent_age        = max(0, response_time - date_value)
corrected_age_value = age_value + response_delay
current_age         = max(apparent_age, corrected_age_value) + resident_time
fresh               = current_age < freshness_lifetime
```

Consequences the operator can rely on:

- **Default, old origin `Date`:** the stale `Date` is relayed. A downstream
  cache may classify the response as stale on arrival; EQProxy still serves
  its own HIT until its entry TTL expires because its cache uses
  `stored_at`. The two freshness clocks can disagree.
- **Default, missing `Date`:** no `Date` is emitted. A downstream cache uses
  response time as the date value and can still calculate age from `Age` on
  a HIT.
- **Forced, old or missing origin `Date`:** the emitted `Date` is the proxy's
  current clock. With a MISS there is no new `Age` unless the origin sent
  one; with a HIT the existing `Age` is preserved. Since `Date` is current
  and `Age` still grows, downstream freshness remaining on a HIT is reduced
  by the same `Age`, not reset. A downstream cache uses the emitted
  `Cache-Control` freshness lifetime; when the origin's `max-age` is longer
  than EQProxy's configured `default_ttl` (which can only shorten it),
  downstream can consider the response fresh longer than EQProxy's own
  entry. That is existing cache-directive behaviour; forced `Date` does not
  change `Cache-Control`. On a MISS with an origin `Age`, RFC 9111's
  `max(apparent_age, age_value)` still lets the origin's age dominate if it
  is larger.
- **Already stale at arrival:** an old origin `Date` and a short `max-age`
  make the default response stale for a downstream cache immediately. Forced
  mode can make it look fresh for the configured lifetime, but it must not
  make EQProxy's entry live longer: after the cache TTL expires, the next
  request goes to the origin.

Responses already stored before this option is enabled are not rewritten in
the cache. A later HIT served under forced mode gets the current proxy
`Date` only in the emitted head; the stored entry and its age remain intact.
A cache persistence format change is not needed.

## Alternatives

- **Always synthesize `Date` when missing.** Rejected as the default because
  it changes every existing configuration and can make a response whose
  origin omitted a clock look fresh. The explicit forced option gives
  operators that choice while keeping the default transparent.
- **Rewrite cached entries when forcing `Date`.** Rejected: it would mutate
  stored representations, change their age/freshness and make a config flip
  retroactively rewrite history. Emission-time replacement on the HIT is
  sufficient and keeps `Age`/TTL intact.
- **Make the internal cache correct origin `Date`/`Age` in this task.**
  Rejected as a separate cache-semantics change (ADR-0034). The task asks for
  an observable policy and an emission option; changing internal age
  calculation would require a different TTL/revalidation contract and tests
  for every cache path.

## Consequences and verification

- The schema gains `listener.<name>.force_proxy_date` (default `false`); the
  resolver carries it to `ResolvedListener` and the HTTP/1 writer/cache serve
  applies `with_proxy_date`.
- The E2E matrix uses a real binary, real TCP origin and real cache with
  missing, fresh and two-hour-old origin `Date`, in default and forced mode.
  It records emitted `Date`, `Age`, `X-Cache`, `Cache-Control`, origin count
  and the downstream freshness calculation. A short-TTL case proves a forced
  `Date` does not extend the entry TTL.
- `KNOWN_GAPS.md` records the residual protocol/scope limits and links here;
  S-09 removed the former active gap entry. S-08 converted HAProxy's
  unconditional `http-response set-header Date %[date,http_date]` idiom to
  `force_proxy_date = true`; conditional and static Date rules stay reviewed.
