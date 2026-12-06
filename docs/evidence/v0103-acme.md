# Integrated ACME — staging evidence (2026-12-06)

Status: **COMPLETE for the stated scope, except a public EAB CA.** The three
challenge types were exercised against Let's Encrypt **staging** with the real
binaries on amd64 and arm64; EAB, multi-SAN and multi-set were exercised
against Pebble. The remaining gap is listed at the end.

## Artifacts

| Host | Architecture | Binary SHA-256 |
|---|---|---|
| `31.57.147.173` (test host) | amd64 | `9a0f8155e389c577281ebe9526457c5480d0f082f4c380ff1d249def55ba36f2` |
| Oracle (`oracle-quasar`) | arm64 | `4a85d45679bba17196c3c9c606bbf0da0afd9e3f36e9e9272c84136f79338a69` |

Both binaries were built natively (`cargo build --release -p eqproxy-cli`) on
Netcup amd64 and Oracle arm64; no QEMU was used.

## HTTP-01 (amd64)

Configuration: listener `0.0.0.0:80` (HTTP) and `0.0.0.0:443` (TLS, `acme =
"main"`), set `acme-test.exyonq.com`, challenge `http-01`, staging directory.
The listener started with a self-signed bootstrap certificate, `state=Issuing`,
then:

```text
INFO ACME set main: state=Valid source=Some(Acme) failures=0 ari=false
INFO ACME set main: state=Valid source=Some(Acme) failures=0 ari=true
```

Served certificate: issuer `(STAGING) Baloney Bulgur YE2`, SAN
`acme-test.exyonq.com`. A restart kept the same SHA-256 fingerprint
(`2A:2B:B2:65:…:57:69`), so the account and certificate were reused.

## TLS-ALPN-01 (amd64)

Same name and listener, `challenge = "tls-alpn-01"`, empty storage. The TLS
listener offered `acme-tls/1` in addition to `h2`/`http/1.1`; the resolver
answered validation only with the challenge certificate. Result: `state=Valid`,
issuer `(STAGING) Artificial Amaranth YE1`, SAN `acme-test.exyonq.com`, serial
`2C25CBA8B989BAE6892515A10328B2A6B9A6`, `notBefore=Dec 6 01:51:34 2026 GMT`.

HTTP/1.1, HTTP/2 (`nghttp` negotiated `h2`) and HTTP/3 (`aioquic` negotiated
`h3`) requests returned `200` with this certificate.

## DNS-01 wildcard and provider (amd64)

A registration was created with `POST https://auth.acme-dns.io/register`; the
public zone got:

```text
_acme-challenge.acme-test.exyonq.com CNAME <fulldomain>.auth.acme-dns.io
```

`[acme.sets.main.dns] provider = "acme-dns"` with the 0600 registration JSON.
The TLS listener was on `:443` only (DNS-01 needs no inbound port); challenge
`dns-01`, names `*.acme-test.exyonq.com`. Result:

```text
INFO ACME set main: state=Valid source=Some(Acme) failures=0 ari=true
```

Served certificate: issuer `(STAGING) Baloney Bulgur YE2`, SAN
`*.acme-test.exyonq.com`, serial `2CF2F7EA09A2BDF8A0967A2DFFC1728AB21F`.
This is an automatic provider: `present` updated the TXT through the acme-dns
API and no manual record edit happened during the order.

## DNS-01 wildcard on arm64

The same acme-dns registration and CNAME, arm64 binary, listener
`0.0.0.0:8443` (the production ports on that host are owned by another
service). Empty storage, `dns-01`, `*.acme-test.exyonq.com`. Result: `state=Valid`,
issuer `(STAGING) Baloney Bulgur YE2`, SAN `*.acme-test.exyonq.com`, serial
`2CEF9D1CE2F51A35EB0235980C34A9526B3E`.

## Hot rotation (amd64)

After a valid HTTP-01 certificate, the persisted `last_issued` was moved back
(test setup only) and `SIGUSR1` sent. The process stayed alive and logged:

```text
INFO ACME: SIGUSR1 received; asking for an immediate renewal
INFO ACME set main: state=Issuing source=Some(Acme)
INFO ACME set main: state=Valid source=Some(Acme)
```

Served SHA-256 fingerprint changed from
`02:56:E6:96:…:F5:83` to `1E:F6:A2:72:…:48:6A` **without restarting the
process**; the listener stayed up. A `SIGHUP` config reload kept the same
fingerprint (`40:CE:2A:63:…:31:3E`) and did not replace the ACME resolver with a
bootstrap one.

## Persistence

After restart, the same certificate fingerprint was served and
`store/account/*.json`, `store/cert/main.json` and `store/state/main.json`
were present with mode 0600 under a 0700 tree (`FileStore`).

## Cloudflare provider, real API (amd64)

A scoped `Zone.DNS:Edit` token (kept in a 0600 file, never logged) was used with
`provider = "cloudflare"`, zone `exyonq.com`. From an empty store the manager
created the TXT record, Let's Encrypt staging validated it and issued
`*.acme-test.exyonq.com`:

```text
INFO ACME set main: state=Valid source=Some(Acme) failures=0 ari=true
issuer=C = US, O = Let's Encrypt, CN = (STAGING) Baloney Bulgur YE2
serial=2C178450FE9B7B77AE44EA42892301CA0B0A
```

A forced renewal (`SIGUSR1`, test-only `last_issued` adjustment) issued a new
certificate in place and changed the served fingerprint from
`AF:51:CD:40:…:28:BE` to `20:73:AE:0A:…:CB:B9` without a restart. After each
order the provider deleted its record: the Cloudflare API listed **0** TXT
records for `_acme-challenge.acme-test.exyonq.com`.

## All three challenges on native arm64 with Let's Encrypt staging

Oracle's 80/443 belong to the production service, so the arm64 listener used
8080/8443 and `31.57.147.173` relayed TCP 80/443 to it over a temporary SSH
tunnel. The ACME client and TLS termination ran in the native arm64 binary;
only the TCP path was relayed.

| Challenge | Serial | Issuer |
|---|---|---|
| HTTP-01 | `2C2565D994387E972E342A0083CA5FBA3CBF` | `(STAGING) Baloney Bulgur YE2` |
| TLS-ALPN-01 | `2C4503077D806EFBD9B12649E1E5A84C4EE3` | `(STAGING) Baloney Bulgur YE2` |

A forced `SIGUSR1` renewal on TLS-ALPN-01 changed the fingerprint from
`98:5A:8B:EF:…:3B:85` to `8D:0B:6F:80:…:65:84` without restarting the arm64
process.

## Private CA: EAB, multi-SAN and multi-set

A second, stricter run used **Pebble v2.10.3** with
`externalAccountBindingRequired: true` and a 32-byte MAC key. It is a test CA,
not Let's Encrypt, but it enforces the EAB branch and lets the validation ports
be moved (80→8080, 443→8443) without touching a production socket.

- **EAB required:** account creation succeeded only with the configured
  `kid`/HMAC key; the log says `INFO ACME: EAB account registered`. An earlier
  attempt with a different key returned the CA's JWS verification error.
- **HTTP-01 amd64:** issuer `Pebble Intermediate CA 6a0d5f`, serial
  `5022C337A851B990`.
- **Multi-SAN amd64:** set `one` requested
  `[acme-one.exyonq.com, acme-alt.exyonq.com]`; the served certificate carries
  both SANs.
- **Multi-set amd64:** listener `acme = ["one", "two"]` issued one certificate
  per set and the SNI resolver served the matching one:
  `acme-one` → SANs `acme-one,acme-alt`; `acme-two` → SAN `acme-two`. The first
  implementation returned the first set's default for every name; the fix
  parses the leaf SANs and only accepts a child whose certificate covers the
  SNI.
- **HTTP-01 arm64:** issuer `Pebble Intermediate CA 79fc62`, serial
  `3481B775A291CA60`.
- **TLS-ALPN-01 arm64:** issuer `Pebble Intermediate CA 79fc62`, serial
  `299058E744106A8D`.

The Pebble CA private key is public test material; its root was removed from
the test host trust store after the run.

## NOT EXECUTED / gaps

- **EAB against a public CA that requires it:** NOT EXECUTED. The enforcement
  path was exercised against Pebble; Let's Encrypt staging does not require
  EAB, so a public EAB CA remains unverified.
- **Cloudflare provider against the real API:** executed with a scoped token
  (issuance and renewal above); the token was removed from the host after the
  run.
- **HTTP-01/TLS-ALPN-01 on arm64 against Let's Encrypt:** executed on
  8080/8443 with a temporary TCP relay from 80/443 (see above); no production
  port was touched.

## Final-tree rerun

The binaries listed above were rebuilt from the final working tree (native
Netcup amd64 and Oracle arm64, no QEMU) and the three challenges were repeated
from empty stores:

| Run | Serial | Issuer |
|---|---|---|
| HTTP-01 amd64 | `2C208CB603A4EC9C8FC7DD874D50BACD66F9` | `(STAGING) Artificial Amaranth YE1` |
| TLS-ALPN-01 amd64 | `2C4FAFFF24CF89542C2294884D9EAF7F41CE` | `(STAGING) Artificial Amaranth YE1` |
| DNS-01 wildcard amd64 | `2C81F970BDD79D9FBC1B80E928EB25D3AC54` | `(STAGING) Artificial Amaranth YE1` |

After switching the same binaries to the persisted acme-dns stores, both hosts
served the stored wildcard certificate (`state=Valid`, `ari=true`) without a
new order.
