# ACME certificates in EQProxy

EQProxy can obtain, serve and renew certificates through ACME (RFC 8555)
without a separate proxy: HTTP-01 is answered by its HTTP listeners, TLS-ALPN-01
by the same TLS listener that serves the certificate, and DNS-01 through a
provider hook or the built-in Cloudflare/acme-dns clients. Wildcards require
DNS-01. Everything is persisted under `acme.storage`; a restart reuses the
account and certificate instead of ordering again.

## Configuration

```toml
[acme]
# Use the staging directory first; switching to production is an explicit edit.
directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
contact = ["ops@example.com"]
accept_terms = true
storage = "/var/lib/eqproxy/acme"
# Optional, for CAs that require External Account Binding:
# eab_kid = "kid"
# eab_hmac_key_file = "/etc/eqproxy/eab.key"

[acme.sets.main]
names = ["example.com", "www.example.com"]
challenge = "http-01"          # "tls-alpn-01" or "dns-01"
# profile = "shortlived"      # only when the CA offers it
ari = true

[listener.http]
listen = "0.0.0.0:80"          # HTTP-01 answers live here
mode = "http"
backend = "app"

[listener.https]
listen = "0.0.0.0:443"
mode = "http"
backend = "app"
quic = true

[listener.https.tls]
acme = "main"                  # instead of cert/key
alpn = ["h2", "http/1.1"]

[backend.app]
server = "127.0.0.1:9000"
```

`cert`/`key` and `acme` are mutually exclusive on one listener. A listener
without either is rejected. A listener may combine several sets in one SNI
resolver:

```toml
[listener.https.tls]
acme = ["main", "internal-ca"]
```


## Challenges

| Challenge | Where it is answered | Requirements |
|---|---|---|
| `http-01` | an HTTP listener, before routing, cache or backend | port 80 reachable by the CA; no redirect before the token path |
| `tls-alpn-01` | the TLS listener that references the set | port 443 reachable; EQProxy adds `acme-tls/1` to that listener's ALPN and serves only the challenge certificate for it |
| `dns-01` | the configured DNS publisher | wildcard support; a TXT record at `_acme-challenge.<name>` |

Before the first certificate exists the listener is already bound with a
self-signed bootstrap certificate: clients that verify certificates fail the
handshake until the first order completes. This is deliberate; EQProxy never
presents a self-signed certificate as trusted. The state is logged as
`state=Issuing`, `state=Valid`, `state=Failing` (with the CA error) and
`state=Missing`, and the certificate is installed in place when it arrives.

## DNS providers

### Cloudflare

```toml
[acme.sets.main.dns]
provider = "cloudflare"
zone_id = "<zone id from the Cloudflare dashboard>"
token_file = "/etc/eqproxy/cloudflare.token"   # 0600, API token with Zone.DNS Edit
```

The token is read per request and never logged. `present` creates the TXT
record; `cleanup` deletes the records that match its name and value.

### acme-dns

acme-dns delegates one CNAME to its own API, so the operator does not need
zone-wide DNS credentials:

```toml
[acme.sets.main.dns]
provider = "acme-dns"
credentials_file = "/etc/eqproxy/acme-dns.json"
# api_url = "https://auth.acme-dns.io"
```

Register once with `POST https://auth.acme-dns.io/register`, store the JSON
(`subdomain`, `username`, `password`, `fulldomain`) in a 0600 file, and create
this CNAME in the public zone:

```text
_acme-challenge.<name>  CNAME  <fulldomain>
```

### Hook

```toml
[acme.sets.main.dns]
command = "/usr/local/bin/acme-dns-hook"
# env = { CF_API_TOKEN_FILE = "/etc/eqproxy/cloudflare.token" }
wait = "30s"
```

The hook runs `present` and `cleanup` with `WEIRDNET_TLS_ACTION`,
`WEIRDNET_TLS_DOMAIN`, `WEIRDNET_TLS_NAME` and `WEIRDNET_TLS_TXT` in the
environment. It is the extension point for providers without a built-in client.

## Renewal and rotation

The ACME manager renews from the CA's ACME Renewal Information (ARI) window when
available and otherwise two thirds into the certificate lifetime. Failures back
off from one hour to one day and never remove the certificate that is serving.
A successful renewal swaps the resolver in place: established connections are
untouched, new TCP, QUIC and HTTP/2/3 handshakes see the new chain.

`SIGUSR1` asks for an immediate renewal. The CA/library refuses a forced
renewal within a day of the last issue; that refusal is reported by the status
monitor instead of being hidden.

The persisted layout is:

```text
<storage>/store/account/<hash>.json   ACME account credentials (0600)
<storage>/store/cert/<set>.json       chain + private key (0600)
<storage>/store/state/<set>.json      ARI cache, last issue, failures
```

## Limitations in this slice

- A listener can reference one set (`acme = "main"`) or several
  (`acme = ["one", "two"]`), combined in one SNI resolver. TLS-ALPN-01 is
  answered by the first set in that list; additional sets in the same listener
  are certificate-only.
- Multiple names in one set are SANs of a single order.
- A wildcard requires `dns-01`.
- EAB is supported for account registration and was exercised against a test
  CA that requires it (Pebble); a public EAB CA was not available.
- The CA can refuse a name for policy reasons (rate limits, denied domains); the
  status reports the CA error and the previous certificate keeps serving.
