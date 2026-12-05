# Independent hybrid backend over OpenSSL 4.1.0 (per architecture)

This directory closes the traceability gap in the TLS closure report: the
Linux OpenSSL **3.0.13** used for the non-hybrid backend matrix cannot offer
ML-KEM (native ML-KEM arrived in OpenSSL 3.5; the 3.0 series only through an
extra provider). The hybrid egress cell was executed against an independent
**OpenSSL 4.1.0** server on the maintainer host, exposed only on the target
host's loopback through an SSH reverse tunnel. The tunnel carries TCP only;
the TLS handshake itself is end-to-end between the real EQProxy binary and the
real OpenSSL server.

## Server

```
/opt/homebrew/bin/openssl version
OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)
...
Providers:
  default
    name: OpenSSL Default Provider
    version: 4.1.0
    status: active

/opt/homebrew/bin/openssl s_server \
  -accept 34443 -cert /tmp/eqproxy-ct/cert.pem -key /tmp/eqproxy-ct/key.pem \
  -www -naccept 12 -groups X25519MLKEM768

# on the maintainer host, one per target:
ssh -N -o ExitOnForwardFailure=yes -R 127.0.0.1:34443:127.0.0.1:34443 netcup-bench
ssh -N -o ExitOnForwardFailure=yes -R 127.0.0.1:34444:127.0.0.1:34444 oracle-quasar
```

`-groups X25519MLKEM768` restricts the server offer to one group, so a
classical client cannot complete the handshake. The trace below is the
server-side record of the negotiated group (`amd64-server-trace.log`, captured
with `-trace` on one handshake):

```
extension_type=supported_groups(10), length=4
    X25519MLKEM768 (4588)
extension_type=key_share(51), length=1222
    NamedGroup: X25519MLKEM768 (4588)
extension_type=key_share(51), length=1124
    NamedGroup: X25519MLKEM768 (4588)
```

## EQProxy side

Both listeners used the same independent server, one with `pqc = "prefer"`
and one with `pqc = "require"`, valid CA (`/tmp/eqproxy-ct/cert.pem`) and
`server_name = "localhost"`. The exact config is in the evidence history; the
relevant part:

```toml
[listener.prefer]
listen = "127.0.0.1:32643"
mode = "http"
backend = "indep_prefer"

[listener.require]
listen = "127.0.0.1:32644"
mode = "http"
backend = "indep_require"

[backend.indep_prefer]
server = "127.0.0.1:34443"
[backend.indep_prefer.tls]
verify = true
ca_file = "/tmp/eqproxy-ct/cert.pem"
server_name = "localhost"
pqc = "prefer"

[backend.indep_require]
server = "127.0.0.1:34443"
[backend.indep_require.tls]
verify = true
ca_file = "/tmp/eqproxy-ct/cert.pem"
server_name = "localhost"
pqc = "require"
```

| Architecture | Binary | Result | Egress metric |
|---|---|---|---|
| linux/amd64 (netcup) | `eqproxy 0.10.1` snapshot binary | both listeners **200** from OpenSSL's `-www` page | `X25519MLKEM768` **2** (`amd64-metrics.txt`) |
| linux/arm64 (oracle) | `eqproxy 0.10.1` final binary | both listeners **200** | `X25519MLKEM768` **2** (`arm64-metrics.txt`) |

The two handshakes per host are `prefer` and `require`; `require` proves the
policy accepts an independent server that only offers the hybrid group, and a
classical-only backend still fails closed under `require` in the container
journeys.

## What this does not claim

- Linux OpenSSL 3.0.13 remains the backend for the **classical/TLS 1.2/mTLS**
  matrix; it is not attributed ML-KEM capability anywhere.
- The SSH reverse tunnel is a lab transport to place the independent server
  next to the EQProxy binary; it is not a substitute for a real network path
  and is not used by any product configuration.
- One server process per arch, loopback only, no load or concurrency claims.
