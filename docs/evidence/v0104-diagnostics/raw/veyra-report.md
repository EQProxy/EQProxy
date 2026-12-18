# Veyra Proof Report

- Workspace: /Volumes/Lexar/Cursor/EQProxy
- Timestamp UTC: 20261216T234349Z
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

-    843.4s  geiger (INCONCLUSIVE)
-    588.7s  llvm-cov (OK)
-    513.0s  cargo-test (OK)
-    214.5s  veyra-anti-theater (OK)
-    133.4s  semver-checks (OK)
-     98.0s  veyra-e2e (OK)
-     52.1s  nextest (OK)
-     15.8s  clippy (OK)
- total in tools: 2494.76s of 2495.13s wall
