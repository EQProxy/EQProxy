# Running EQProxy on a public IP

A public demo is the first thing a path-probing abuse scanner sees. EQProxy
does not make a deployment abusive, but a **catch-all backend that answers
`200` to every path and echoes the requested path** can look like one: a probe
of `/supershell/login/` returns `200` with `supershell` in the body, and a
scanner whose rule is “200 + that string” may classify the IP as a panel. The
same happens with a catch-all `proxy_pass` in nginx or HAProxy; this page keeps
the safe pattern one line away.

## The safe pattern: 404 for unmatched paths

Keep the backend for the routes you serve and answer everything else locally:

```toml
schema_version = 1

[listener.web]
listen = "0.0.0.0:443"
mode = "http"
backend = "app"

[listener.web.tls]
cert = "certs/fullchain.pem"
key = "certs/privkey.pem"

# Unmatched paths answer 404 and never reach the backend. Coexists with
# `backend` (rules still use it); mutually exclusive with `redirect`.
[listener.web.default_response]
status = 404
content_type = "text/plain"
body = "not found\n"

[[listener.web.rules]]
name = "home"
path = "/"
use_backend = "app"

[backend.app]
server = "127.0.0.1:9000"
```

`default_response` takes precedence over the fallback backend for requests
that match no rule. A listener with only `default_response` (no backend) is a
valid pure-404 listener; `config validate` accepts it, and `config explain`
shows `no rule matched -> default_response 404`.

## A demo backend that cannot look like a panel

If the demo is a real backend, answer only the paths you publish and make the
body fixed — never echo the request path:

```python
from http.server import BaseHTTPRequestHandler, HTTPServer

BODY = b'{"service":"eqproxy-demo"}\n'

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/", "/healthz"):
            status, body = 200, BODY
        else:
            status, body = 404, b"not found\n"
        self.send_response(status)
        self.send_header("Content-Type", "application/json" if status == 200 else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", 9000), Handler).serve_forever()
```

A static file server with its normal `404` for missing files is equally fine.
The dangerous combination is **200 for any path + the path in the response**.

## Checklist before the IP is public

- [ ] `default_response` (or a final catch-all 404 rule) is set on every public
      HTTP listener; the fallback backend is not a catch-all 200.
- [ ] The demo backend does not echo the request path or arbitrary query text.
- [ ] TLS uses a real certificate for the names you publish; `config validate`
      reads the certificate and key.
- [ ] SSH is key-only (`PasswordAuthentication no`, `PermitRootLogin no`).
- [ ] The admin plane is a Unix socket (or bound to loopback and allowlisted),
      never `0.0.0.0` without `allow_remote` and a token.
- [ ] `eqproxy doctor --config eqproxy.toml` passes; `Doctor` warns about a
      public listener with no rules and a fallback backend.
- [ ] Keep the configuration, the binary `--version` and its SHA-256, and the
      access/error logs. `Server: EQProxy` is intentional and useful for
      attribution in an abuse review.
- [ ] Optional: run `eqproxy doctor --config eqproxy.toml --probe-backends`
      before opening the port. It requests a random path from each reachable
      plain-HTTP backend and warns when one answers `200`.

```bash
sha256sum eqproxy-linux-amd64
eqproxy --version
eqproxy doctor --config eqproxy.toml --probe-backends
```

`--probe-backends` is opt-in and best-effort: it speaks plain HTTP/1.1, so
TLS-only, hostname and Unix backends are reported as skipped, not probed.

## If a provider's scanner fires

This is a deployment false positive, not a proxy vulnerability. Keep and
provide:

1. The effective configuration and `eqproxy --version` plus the binary SHA-256.
2. The request log line for the probe and the proxy's own response: with the
   safe pattern it is a `404` with a fixed body; a `200` whose body echoes the
   probe path is evidence that the response came from a catch-all demo backend.
3. The certificate and the `Server: EQProxy` header, if the scanner recorded
   them. A scanner that cannot show port, response or body has not demonstrated
   a panel.

The `Server: EQProxy` header is not hidden: attribution is the point.

## Related

- [`eqproxy.toml.example`](../eqproxy.toml.example): `default_response`,
  `local_response`, error pages and the rest of the listener surface.
- [`docs/converters.md`](converters.md): what `config import` translates and
  which file-based pages it reports for manual completion.
- [README — Docker](../README.md#docker): the quickstart images.
