# ADR-0054: a WASM filter runs on the blocking pool, not on the async worker

Language: **English**.

- State: **Accepted** (2026-11-28). Supersedes the execution-model half of
  [ADR-0031](0031-wasm-plugin-host.md) §4; the ABI, the budgets, the imports
  and the failure policy stay exactly as decided there.
- Date: 2026-11-28
- Related: EXT-M-06 (external audit of 2026-11-10), `P1-7`, ADR-0031,
  `docs/release-0.10.1.md`

## Context

ADR-0031 §4 chose to run the guest **inline on the dataplane worker**, on the
argument that a filter can only compute: the host imports cannot block, fuel
bounds instructions and the epoch deadline bounds wall-clock time. The
argument is sound about the guest and incomplete about the worker: while the
guest computes, the async worker that called it cannot poll any other
connection. The external audit measured the consequence as EXT-M-06 — a
plugin allowed a deadline of tens of milliseconds can stall every unrelated
request scheduled on that worker for the same window, and the fuel/epoch
budget bounds the stall but does not remove it.

## Decision

The HTTP/1 engine runs `PluginHost::run` on Tokio's **blocking pool**
(`spawn_blocking`) and awaits the result before using it:

- The guest still has no blocking import, still consumes fuel and still has
  its epoch deadline; none of ADR-0031's guarantees is relaxed.
- Each invocation builds its own `Store`, so parallel invocations share no
  mutable guest state and the blocking pool may run several at once.
- A join failure (a panicking host task) is mapped to
  `PluginOutcome::Failed { reason }`, so the listener's `on_error` policy
  decides: `closed` answers 503, `open` forwards the request unmutated. A
  plugin cannot take the connection down through the host.
- The request order is unchanged: authentication, routing and then the
  plugin, before any backend byte. The await only moves *where* the guest
  computes, not when its answer is applied.

## Consequences

- A plugin deadline no longer stalls unrelated requests on the same worker;
  the acceptance test runs two concurrent invocations with a 100 ms deadline
  on a current-thread runtime and asserts they overlap instead of serialising.
- One filter invocation now costs a blocking-pool dispatch. The pool is
  bounded by Tokio (and each listener's concurrency still bounds outstanding
  requests), so this is a scheduling cost, not an unbounded thread spawn.
- The "no per-request thread" sentence of ADR-0031 §4 no longer describes the
  implementation; the reason it was written (no unbounded threads) still
  holds through the bounded pool.

## Alternatives rejected

- **Keep it inline and document the stall.** Leaves EXT-M-06 open; a filter
  with a legitimate deadline starves unrelated traffic.
- **One dedicated thread per plugin.** Unbounded under load and reorders
  requests; the blocking pool already provides the isolation with a bound.
- **A separate process per invocation.** Far beyond the patch and changes the
  failure and hot-reload model ADR-0031 fixed.
