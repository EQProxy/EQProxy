# v0.10.2 — safe public demos and the abuse-scan false positive

**Objective.** Make the safe public deployment the easy one after a report of a
public EQProxy 0.10.1 instance suspended by a hosting provider: the demo
listener had `backend = "demo"`, the demo answered `200` to any path and echoed
it, so a probe of `/supershell/login/` returned `200` with `supershell` in the
body and an automated scanner classified the host as a panel.

**Scope.** A listener-level `default_response`; a `doctor` warning for a public
listener without rules whose unmatched answer is not a 4xx; an opt-in
`doctor --probe-backends`; and the public-deployment guide. The proxy's
fallback model is unchanged: this adds a safe local fallback, it does not
remove catch-all backends.

## What changed

- `[listener.<name>.default_response]` (`status`, `content_type`, `body`)
  answers requests that match no rule, instead of the fallback backend. It
  coexists with `backend` (rules still use it), is mutually exclusive with
  `redirect`, requires `mode = "http"`, and may be the only fallback of a
  listener. `config explain` prints `no rule matched -> default_response 404`.
- `eqproxy doctor` warns when a listener on `0.0.0.0`/`::` has no rules and its
  unmatched answer is not a 4xx, naming `default_response` as the fix.
- `eqproxy doctor --probe-backends` (opt-in) requests a random path from each
  reachable plain-HTTP backend (fallback and rule backends) and warns when it
  answers `200`. TLS, hostname and Unix backends are reported as skipped.
- [`docs/public-deployment.md`](../public-deployment.md): safe demo backend,
  default-404 pattern, checklist and the evidence to keep if a provider's
  scanner fires.

## Verification with the real binary

Config: listener `127.0.0.1:18080`, `backend = "demo"`,
`default_response = { status = 404, body = "not found\n" }`, one rule
`/ok -> demo`; origin `python3 -m http.server` on `127.0.0.1:19000`.

| Request | Response |
|---|---|
| `GET /ok` | `HTTP/1.0 200 OK`, body `backend-ok` (from the origin) |
| `GET /supershell/login/` | `HTTP/1.1 404 not found`, body `not found`, no path echoed |

`config validate` → exit 0. `config explain --path /supershell/login/` →
`no rule matched -> default_response 404`.

`doctor` with a public (`0.0.0.0`) listener, one fallback backend and no
rules:

- without `default_response`: `warn: listener "web" listens on
  0.0.0.0:18080 without rules: every unmatched path answers backend "demo";
  … path-probing scanners can misclassify the deployment — set
  [listener.web] default_response = { status = 404, … }`.
- with a 404 `default_response`: no warning (`doctor: PASS`).

`doctor --probe-backends` against an origin that answers `200` to any path:
`warn: probe 127.0.0.1:19000 backend "demo" … answers 200 to a random path`.
Against an origin that answers `404`: `ok: … answers 404 to a random path`.

## Tests

- `default_response_answers_unmatched_requests_before_the_backend` (runtime
  decision: 404, content type and body).
- `doctor_warns_about_a_public_catch_all`,
  `doctor_accepts_a_public_listener_with_a_404_default`,
  `doctor_probe_warns_only_when_the_backend_answers_200` and
  `http_status_reads_the_status_line` (unit).
- `doctor_warns_about_a_public_catch_all`,
  `doctor_accepts_a_public_listener_with_a_404_default` and
  `doctor_probe_backends_warns_when_a_backend_answers_200` (E2E through the
  real binary).

Full workspace suite: `cargo test --workspace` → **945 passed, 0 failed, 3
ignored, 42 suites** on macOS arm64. `cargo clippy --workspace --all-targets
- -D warnings` and `cargo fmt --all -- --check` are green.

## Limits

- The probe is plain HTTP/1.1: TLS-only, hostname and Unix backends are
  reported as skipped, not probed. It is opt-in and best-effort; a connection
  failure is a warning, not a proof the backend is down.
- It does not reproduce the provider's scanner or its rule; it detects the
  deployment condition (a backend that answers `200` to an arbitrary path).
- A catch-all backend is still allowed. The guidance is a 404 default, not a
  new restriction.
- `X-Content-Type-Options: nosniff` on generated responses is not part of this
  change.
