# ADR-0055 — HTTP/3 and the WASM host stay; the 0.10.8 retirement is withdrawn

Language: **English**.

- **Status:** accepted (2026-11-28). Supersedes the retirement announced in
  v0.10.0 for HTTP/3 and for the WASM host, and stated again in
  [ADR-0053](0053-sni-and-host-must-match.md), `KNOWN_GAPS.md` and the local
  roadmap of 0.10.8.
- **Deciders:** project owner (explicit instruction, 2026-11-28).
- **Related:** [ADR-0013](0013-http3-quic.md) (HTTP/3 over QUIC),
  [ADR-0031](0031-wasm-plugin-host.md) (WASM host ABI v1),
  [ADR-0054](0054-wasm-runs-on-the-blocking-pool.md) (execution model),
  [ADR-0053](0053-sni-and-host-must-match.md) (SNI/Host), `SPEC.md` §3 item 11
  (HTTP/3 to clients is a mandatory requirement), `THREAT_MODEL.md` T19.

## Context

v0.10.0 announced two retirements for the 0.10.8 cut ("Retiradas"): HTTP/3 left
the release contract and the WASM host was to be removed unless a user was
found. The premise was maintenance cost without demonstrated demand. Three
facts changed the conclusion:

- **HTTP/3 is a SPEC requirement**, not an optional experiment: `SPEC.md` §3
  item 11 records the owner's 2026-10-12 decision that HTTP/3 to clients is
  mandatory. Withdrawing it would be a product decision contradicting the
  requirement, not a cleanup of dead code.
- The 0.10.1 `EXT-M` work made the front door stricter (SNI/Host `421`,
  hop-by-hop stripping, duplicate and non-UTF-8 header semantics) on HTTP/1.1
  and HTTP/2. Keeping the QUIC path keeps the same listener available to QUIC
  clients; retiring it would leave operators a TCP-only proxy with no migration
  story.
- The maintenance cost that motivated retiring the WASM host was its **inline
  execution** on the async worker. ADR-0054 removed exactly that: the guest
  runs on the blocking pool, with a per-invocation `Store`, fuel/epoch bounds
  and `on_error` policy unchanged.

## Decision

1. **HTTP/3 stays.** It remains in the binary and the image, behind the
   operator's explicit `quic = true`, and keeps its **experimental** label until
   the interoperability evidence exists (browser and `curl` h3 journeys,
   `THREAT_MODEL` T19). "Experimental" means *unverified*, not *deprecated*:
   there is **no retirement version**.
2. **The WASM plugin host stays.** ABI v1, deny-by-default capabilities,
   per-invocation `Store`, blocking-pool execution (ADR-0054). No retirement
   version.
3. **The `eqproxy_migrate.py` retirement is unaffected.** It is a
   maintainer-local tool superseded by `eqproxy config import`, unrelated to
   this decision.
4. **No runtime or schema change.** `quic`, the `plugin` block and the
   configuration schema keep their shape; this ADR changes the status contract
   and the documents that carried the retirement promise, nothing else.
5. The h3 limits stay **declared** instead of promised away: the SNI/Host rule
   of ADR-0053 does not cover the QUIC path yet, and T19 is not executed.

## Consequences

- Maintenance and security support continue for both components; a future
  finding is fixed in place, not deferred to a retirement.
- The 0.10.8 roadmap no longer removes these components: the HTTP/3
  interoperability work (T19, h3 journeys) is normal maintenance of an
  experimental feature, not a removal gate.
- Documents that announced the retirement are **amended, not rewritten**: the
  v0.10.0 and v0.10.1 `CHANGELOG` entries keep their history with a pointer to
  this ADR.
- The remaining cost is explicit: the experimental label, the missing h3
  SNI/Host parity and T19 stay in `KNOWN_GAPS.md` until they are closed.

## Compliance

- A `grep` of the **HTTP/3 retirement claim** over the tracked documentation
  returns only the historical `CHANGELOG` entries, each pointing here; the
  `eqproxy_migrate.py` retirement is the only one still scheduled.
- No code path, test or configuration key is removed by this ADR; `cargo test`,
  the line gates and the release pipeline are unaffected.
