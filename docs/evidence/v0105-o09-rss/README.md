# O-09-RSS — RSS drift diagnosis and fix (v0.10.5, 2026-12-23)

This directory preserves the controlled diagnostics that followed the final-tree
soak failure (`docs/evidence/v0105-o09-final/`: RSS +2 042.8 KiB / +9.006 %,
fail against the unchanged 5 % criterion). All diagnostics are real runs of the
real amd64 binary on netcup-bench (x86_64, kernel 6.8.0-147-generic) with the
same loopback origin and HTTP traffic as the soak; they are diagnostic evidence,
not substitutes for the required 24 h run.

## What the failed series showed

- The failed 24 h series has repeated RSS jumps of about +2–4 MiB at
  ~7 200 s intervals (elapsed 18 360, 25 560, 32 760, …), always returning to
  the same band afterwards; hourly means rise 12 times and fall 11 times.
  The jump is not a monotonic staircase, but the first-to-last-hour criterion
  is an explicit FAIL and was not adjusted.
- The same 2 h jump pattern exists in the historical pre-O-01 run (smaller
  baseline/last-hour growth, which happened to stay at +4.895 %).

## Controlled experiments

1. **Whole-series breakdown with smaps** (`rapid-30-thp-smaps/`): final binary
   `47ec4aebfcc5…` (THP-capable, no `--scale` change to allocator), 31 applies
   in 30.4 s. `soak.csv` RSS goes 22 172 → 25 896 KiB; `smaps.csv` shows
   **RssFile stays 10 732 KiB**, **RssAnon goes 11 440 → 15 164 KiB**, and
   **AnonHugePages goes 10 240 → 12 288 KiB**. The `smaps-*.txt` snapshots
   place 3 620 of the 3 724 KiB process delta inside one 64 MiB `[anon]`
   mapping (`50ab9800000-50af9800000`, `VmFlags: rd wr mr mw me nr sd hg`),
   whose Rss goes 10 240 → 11 812 → 13 860 KiB; about 104 KiB of the delta
   is in other anonymous mappings. `hg` is MADV_HUGEPAGE: the host is
   `always [madvise] never`, so only explicit advice enables THP. Within the
   3 724 KiB process RssAnon increase, **2 048 KiB is accounted in
   AnonHugePages** and **1 676 KiB are non-huge anonymous pages** (1 572 KiB
   in that mapping, about 104 KiB elsewhere); the 3 724 KiB step is not all
   a huge-page delta.
2. **Same binary, mimalloc THP disabled by runtime option**
   (`rapid-30-nothp/`): `MIMALLOC_ALLOW_THP=0`, 31 applies in 30.4 s,
   RSS 12 987 KiB mean / 13 188 KiB peak instead of 25 896; no THP collapse.
3. **300 rapid applies, THP on** (`rapid-300-thp/`): 300 applies in 300.0 s,
   RSS 25 857 KiB mean / 25 896 peak; mimalloc stats at exit: committed
   12.8 MiB, purged 10.3 MiB, peak rss 24.8 MiB.
4. **300 rapid applies, THP off** (`rapid-300-nothp/`): 300 applies in 300.2 s,
   RSS 13 234 KiB mean / 13 304 peak, **growth 0.0 %**; mimalloc stats at
   exit: committed 12.7 MiB, purged 10.2 MiB, peak rss 21.5 MiB.
5. **Short baseline** (`short-5-apply-thp/`): 5 applies in 21.7 s, RSS mean
   22 884 KiB, mimalloc committed 10.7 MiB, peak rss 22.9 MiB.

**Measure note.** In experiments 2–5, "RSS mean/peak" is the maximum VmRSS
over the harness's periodic samples. "mimalloc stats at exit: peak rss" is a
different quantity: mimalloc's process info reports the Linux `getrusage`
`ru_maxrss` lifetime high-water (see `eqproxy.log`); the two are not
interchangeable and should not be compared as if they were the same gauge.

The allocator's committed memory is essentially the same in experiments 3 and
4 (12.8 vs 12.7 MiB), while the same binary with THP off keeps sampled RSS
about 12.6 MiB lower (13.2 vs 25.9 MiB). This controlled comparison, the
unchanged committed memory, the `hg` advice in the mmap and the delayed,
quantised steps together support THP accounting as the dominant contributor
to the drift (khugepaged collapses pages after they are populated). It does
not mean every KiB of the 30 s step was a huge page — see the 2 048 / 3 724
split above. The conclusion is limited to the drift observed under this load
and cadence; these measurements do not rule out other leaks under different
workloads or longer horizons. What supports activating `no_thp` is the
controlled THP-off trial, the comparable committed memory, and the final
24 h PASS on the rebuilt binary under the original criteria (below).

## Fix

`eqproxy-cli/Cargo.toml` now enables mimalloc's existing `no_thp` feature
(`mimalloc = { version = "0.1", default-features = false, features = ["no_thp"] }`).
On Linux this compiles mimalloc with `MI_NO_THP=1`, which omits the
MADV_HUGEPAGE advice; normal 4 KiB pages are used and RSS reflects resident
memory. There is no new dependency. ADR-0014 records the decision and the
measurements. A manifest regression test
`global_allocator_keeps_mimalloc_no_thp_enabled` in
`eqproxy-cli/src/main.rs` fails if the feature is silently removed.

## Validation after the fix

- Final source archive for the rebuilt artifacts:
  `7bd6ebd346b0c4b02e8f93120427a568a730b01c51f45980425df5a9a709d18a`.
- Native amd64 binary built with the repository Dockerfile on netcup-bench:
  `e316346dd0aaddee1f185508bea15e2bd247596d3477babc6b935397335109af`;
  arm64 oracle-quasar:
  `89d779954df25d5bcd26b11cbf1518e145a0f003f10dd3752486c5bc9b98920d`.
- A short check of the rebuilt amd64 binary (`/tmp/eqproxy-finalbin-check3`,
  11 rapid applies) showed RSS 12 756 → 13 196 KiB and no THP growth.
- **The required 24 h soak on that binary completed with PASS** in
  `/tmp/eqproxy-o09-final-nothp2/` (harness PID 3385033, proxy PID 3385038,
  active 2026-12-23 01:50:29 UTC → 2026-12-24 01:50:29 UTC, monotonic
  86 400.066 s = 24.0000 h, `--scale` observed, source archive `7bd6ebd3…`,
  binary `e316346d…`, exit 0, 1 440 samples, 288/288 applies ok, 432 001
  requests ok, 0 errors). Unchanged criteria: RSS baseline 12 935.2 → last-hour
  13 195.7 KiB = **+260.5 KiB (+2.014 %)**; the maximum of the 1 440 harness
  VmRSS samples is 13 232 KiB; FDs 12 → 11 max (growth −1, max 13); TIME_WAIT
  max 321; apply p50/p95/p99 52.447/52.945/53.638 ms; liveness healthy.
  Mimalloc's exit stats add committed 12.2 MiB and its own process-info
  `peak rss 21.5 MiB` (`getrusage ru_maxrss` lifetime high-water), a
  different metric from the harness-sampled 13 232 KiB peak. Raw artifacts
  are in `docs/evidence/v0105-o09-final-nothp/` (`soak.csv`, `summary.json`,
  `chart.svg`, `report.md`, `run-meta.json`, `eqproxy.log`, `launch.log`,
  `SHA256SUMS`). **O-09 and O-09-RSS are closed; roadmap 10/10.**
