# Veyra Proof Report

- Workspace: /Volumes/Lexar/Cursor/EQProxy
- Timestamp UTC: 20261218T170629Z
- OS / Architecture: macOS / aarch64
- Rust toolchain: 1.100.0-aarch64-apple-darwin (overridden by '/Volumes/Lexar/Cursor/EQProxy/rust-toolchain.toml')
- Profile: standard
- Decision: ACCEPTED
- Decision reason: All required profile tools executed without blocking findings
- Evidence manifest: manifest.json

## OK

- rustfmt
- cargo check
- clippy
- cargo test
- cargo-audit
- veyra-anti-theater
- cargo-nextest
- cargo-llvm-cov
- cargo-deny
- cargo-machete
- dylint
- cargo-semver-checks
- veyra-e2e

## Problems

- (none)

## Skipped

- (none)

## Excluded

- (none)

## Errors

- cargo-geiger — cargo-geiger completed the scan but reported coverage warning(s) in 4 run(s): some dependency files were not scanned or could not be parsed, so unsafe counts are a lower bound — this is not a pass (inconclusive); see tools/geiger/stderr.log

## Project Changes

- No project manifest or lockfile changes detected.

## Time

-    383.6s  cargo-test (OK)
-    335.3s  llvm-cov (OK)
-    284.7s  veyra-anti-theater (OK)
-    240.3s  geiger (INCONCLUSIVE)
-    126.7s  veyra-e2e (OK)
-     91.8s  semver-checks (OK)
-     55.6s  nextest (OK)
-     36.3s  dylint (OK)
- total in tools: 1628.7s of 1630.02s wall
