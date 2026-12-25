# ADR-0014 — mimalloc as the global allocator

- **Status:** Accepted (2026-10-23)
- **Context:** v0.7 gate, scenario S-H3-01 (HTTP/3, 1 KiB, 64 streams in
  flight), EQProxy 0.341× HAProxy 3.4.6.
- **Evidence:** [`docs/evidence/v07-h3-profile.md`](../evidence/v07-h3-profile.md),
  campaign [`v07-h3-bench/run-20261023T134656Z`](../evidence/v07-h3-bench/run-20261023T134656Z/report.json).

## Problem

`perf` on a DWARF build of the exact S-H3-01 artifact attributed **~20 % of
CPU to musl's allocator** (`__lock` 5.6 %, `__libc_free` 4.8 %,
`__libc_malloc_impl` 2.5 %, `alloc_slot` 1.1 %, `calloc` 1.0 %, `__unlock`
2.6 %) and a further **~8 % to the kernel path its lock drives**
(`futex_wake` 2.0 % self plus `__pv_queued_spin_lock_slowpath`,
`_raw_spin_lock` and `__raw_callee_save___pv_queued_spin_unlock`). An
allocation-counting build measured **108 allocations and 34 KiB allocated per
proxied request**, 44 KiB of it zeroed, across eight tokio workers. musl's
malloc serialises those allocations on a group lock; free from a different
worker than the one that allocated wakes waiters with a futex, so a small
1 KiB GET pays for a lock convoy.

The h1 engine, h3 translation and quinn all allocate per request; removing
every allocation would mean rewriting quinn/h3, and the per-request budget
would still be tens of objects.

## Decision

Use **mimalloc 0.1.52** (`default-features = false`) as the process-wide
allocator, installed in `eqproxy-cli/src/main.rs` behind
`#[global_allocator]`. It keeps per-thread free lists, so an allocation and
its free do not contend on one global lock and normally do not leave the
allocating thread.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep musl malloc | Measured cost above; no tuning knob in musl's mallocng. |
| jemalloc / rpmalloc / snmalloc | Same class of change; mimalloc is the smallest integration (one crate, C compiled by `cc` in the existing builder) and was the one measured. |
| Pool buffers per connection | Fixes our own buffers only; quinn, h3 and the h1 engine keep allocating per request. |
| Reduce worker threads | Changes scheduling semantics for all workloads and hides rather than removes the contention. |

## Consequences

- `libmimalloc-sys` is compiled into the static musl binary; image size grows
  by the allocator's text (~200 KiB), and the image stays `scratch` with no
  runtime package.
- Peak RSS is now a mimalloc property (per-thread heaps and retained free
  lists); it is measured by the benchmark probe and reported with the
  results, never assumed.
- The allocator applies to every code path (HTTP/1.1, HTTP/2, HTTP/3,
  control plane), so historical v0.6 numbers are not directly comparable to
  post-ADR builds on CPU/throughput; the v0.7 evidence records the artifact
  hash for each campaign.
- `unsafe_code` stays forbidden in the workspace: `mimalloc::MiMalloc`
  implements `GlobalAlloc` inside the dependency, the binary only names the
  type.

## Verification

Same host, same config, same generator, 12 s runs alternating:

| Build | Throughput | p50 |
|---|---|---|
| musl malloc (v07 image) | 18 815 req/s | 3.00 ms |
| mimalloc (same source + allocator) | **26 190 req/s** | **2.15 ms** |

Zero errors and `sanity = ok` in both. The final S-H3-01 campaign re-run with
the published image is in `v07-h3-profile.md` §7.

## Follow-up (2026-12-23): disable THP in mimalloc (O-09-RSS)

The final-tree 24 h soak failed the unchanged RSS criterion (+2 042.8 KiB /
+9.006 % between the baseline hour and last hour) while FDs, TIME_WAIT,
applies, traffic and apply latency passed. Diagnosis
([`docs/evidence/v0105-o09-rss/`](../evidence/v0105-o09-rss/)) showed the
drift was dominated by transparent-huge-page (THP) accounting: mimalloc's
MADV_HUGEPAGE let khugepaged collapse 2 MiB regions in its heap mapping, and
RSS then jumped by +2–4 MiB while mimalloc's committed memory stayed the
same. In the 30 s smaps probe RssAnon rose 11 440 → 15 164 KiB (+3 724 KiB),
AnonHugePages rose 10 240 → 12 288 KiB (+2 048 KiB) and RssFile stayed
10 732 KiB. Thus 2 048 KiB of that 3 724 KiB anonymous step is counted in
AnonHugePages; the remaining 1 676 KiB are non-huge anonymous pages, not all
of the step is a huge-page delta. Most of the process delta (3 620 of
3 724 KiB) was inside one 64 MiB `[anon]` mapping with `VmFlags … hg`; about
104 KiB was in other anonymous mappings. In the controlled 300-apply
trial the same binary held RSS at 13.2 MiB with THP off
(`MIMALLOC_ALLOW_THP=0`) versus 25.9 MiB with THP on, while committed memory
was 12.7–12.8 MiB in both. Together with the final 24 h PASS on the
`no_thp` binary under the original criteria, this supports disabling THP;
it resolves the drift observed under this load and does not prove that every
possible leak is absent.

The dependency line keeps mimalloc 0.1.52 and adds its existing `no_thp`
feature (`MI_NO_THP`, Linux): `mimalloc = { version = "0.1",
features = ["no_thp"] }` (still `default-features = false`). No new crate is
added. The manifest test `global_allocator_keeps_mimalloc_no_thp_enabled`
guards the feature.

Validation: the fresh 24 h soak on the rebuilt final binary `e316346d…`
(source archive `7bd6ebd3…`, `--scale`) ran 2026-12-23 01:50:29 →
2026-12-24 01:50:29 UTC and returned **PASS** with the unchanged thresholds:
RSS baseline 12 935.2 → last-hour 13 195.7 KiB (**+2.014 %**, peak 13 232 KiB),
FDs max 12 → 11 (growth −1), TIME_WAIT max 321, apply p95 52.84 → 52.93 ms,
288/288 applies ok, 432 001 requests ok, 0 errors; mimalloc committed
12.2 MiB at exit. The 13 232 KiB peak is the maximum VmRSS among the 1 440
harness samples; mimalloc's exit summary also prints `peak rss 21.5 MiB`,
which is its separate process-info lifetime high-water (Linux `getrusage`
`ru_maxrss`), not the same measured quantity. Raw evidence is in
[`docs/evidence/v0105-o09-final-nothp/`](../evidence/v0105-o09-final-nothp/).
O-09 and O-09-RSS are closed; the earlier PASS of `b2b4bc8c…` remains
historical and unrelated. The conclusion is limited to the drift observed
under this soak's load and cadence; it does not establish the absence of
every possible leak under other workloads.
