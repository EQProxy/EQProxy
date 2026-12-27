#!/usr/bin/env python3
"""Check that the root-suite host can back the 400-stream fixture's backlog.

``eqproxy-net/tests/e2e_http2.rs::bind_keepalive_origin`` calls
``socket.listen(4096)`` and ``pool_sizing_keeps_a_400_stream_burst_without_churn``
starts 400 backend connections at once. Linux clamps the requested backlog to
``net.core.somaxconn``: the effective queue is ``min(4096, somaxconn)``. If it
is smaller than the burst, the accept queue can overflow and one exchange
ends as a 502 without a dial error — the host-side dependency behind the
intermittent failure in CI run 40722095133.

The root job in ``ci.yml`` and ``release.yml`` calls this before the suite.
It requires at least 512 queue slots (the 400 connections plus headroom) and
prints what it observed. A host that cannot provide that fails with a named
message instead of a mysterious 502.

Usage:
    python3 .github/scripts/check-root-backlog.py
    python3 .github/scripts/check-root-backlog.py --somaxconn 4096
    python3 .github/scripts/check-root-backlog.py --self-test
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

SOMAXCONN = Path("/proc/sys/net/core/somaxconn")
FIXTURE_BACKLOG = 4096
BURST = 400
# 400 connections are in the burst; leave room for the accept queue to be
# serviced while the reader is preempted.
REQUIRED_BACKLOG = 512


def evaluate(somaxconn: int) -> tuple[bool, int, str]:
    """Return ``(ok, effective backlog, detail)`` for an observed value."""
    effective = min(somaxconn, FIXTURE_BACKLOG)
    ok = effective >= REQUIRED_BACKLOG
    detail = (
        f"400-stream fixture: listen({FIXTURE_BACKLOG}) is clamped by "
        f"net.core.somaxconn={somaxconn} to an effective backlog of "
        f"{effective}; the {BURST}-connection burst needs at least "
        f"{REQUIRED_BACKLOG}"
    )
    return ok, effective, detail


def read_somaxconn() -> tuple[int | None, str | None]:
    """Read the kernel value; return a readable error if that is impossible."""
    try:
        return int(SOMAXCONN.read_text(encoding="ascii").strip()), None
    except (OSError, ValueError) as error:
        return None, f"cannot read {SOMAXCONN}: {error}"


def self_test() -> int:
    cases = [(4096, True, 4096), (1024, True, 1024), (512, True, 512),
             (511, False, 511), (400, False, 400), (128, False, 128)]
    for value, expected_ok, expected_effective in cases:
        ok, effective, detail = evaluate(value)
        if ok != expected_ok or effective != expected_effective:
            raise AssertionError(
                f"evaluate({value}) -> {ok}, {effective}; detail={detail}"
            )
    if "net.core.somaxconn=511" not in evaluate(511)[2]:
        raise AssertionError("the failure detail must name the observed value")
    print(
        "self-test ok: effective backlog accepts 512+, rejects 511 and below"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--somaxconn",
        type=int,
        help="simulate an observed net.core.somaxconn value instead of reading it",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="exercise the effective-backlog calculation and exit",
    )
    args = parser.parse_args()
    if args.self_test:
        return self_test()

    if args.somaxconn is None:
        somaxconn, error = read_somaxconn()
        if somaxconn is None:
            print(
                f"error: root suite cannot prove the 400-stream fixture's backlog: {error}; "
                "the root job only runs on Linux where /proc/sys/net/core/somaxconn exists",
                file=sys.stderr,
            )
            return 1
    else:
        somaxconn = args.somaxconn

    ok, _effective, detail = evaluate(somaxconn)
    if not ok:
        print(
            f"error: root suite cannot safely run the 400-stream fixture: {detail}. "
            "Raise net.core.somaxconn on the runner or change the fixture/guard deliberately.",
            file=sys.stderr,
        )
        return 1
    print(f"ok: {detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
