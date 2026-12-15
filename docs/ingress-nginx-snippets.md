# ingress-nginx snippets: what EQProxy reports and what it does not prove

This note explains the diagnostic added for the 0.10.3 ingress-nginx importer
(I-03). It separates **what EQProxy did**, **what could happen in
ingress-nginx**, and **what remains unverified**. It is not a claim that a
particular cluster is broken.

## Policy: snippets are rejected, never interpreted

For every annotation in the union below, the importer emits a **rejected**
note, keeps the annotation out of the TOML and closes the affected host with a
local `503`:

- `auth-snippet`, `configuration-snippet`, `modsecurity-snippet`,
  `server-snippet`, `stream-snippet` (the five official rows of the 117-key
  inventory);
- `http-snippet` and `location-snippet` (handled by the importer, outside the
  official 117-row snapshot).

The note contains the full key, `Ingress <namespace>/<name>`, the real source
line, a bounded/redacted fragment and the conditional reload risk. The
importer **does not** run `nginx -t` on an untrusted snippet: a full NGINX
context and modules are required, and validating arbitrary configuration is
not a safe import-time operation.

## Conditional failure mode in ingress-nginx

The controller builds `nginx.conf` from the cluster model and reloads NGINX
when a non-endpoint change requires it. A snippet that makes the generated
configuration invalid can make that reload fail. The previous, valid
configuration can continue serving traffic, while changes that require a
reload are not applied; endpoint-only changes use the Lua balancer path and
may still be applied without a reload. This is a conditional failure mode, not
proof that a given snippet is invalid and not proof that “the whole cluster is
down” or that every request is failing.

The upstream “How it works” page describes both the reload requirement and the
failure mode:
<https://kubernetes.github.io/ingress-nginx/how-it-works/>. Its historical
description of the optional validating admission webhook is not sufficient for
current versions: a maintainer clarified that validation of the resulting
NGINX configuration during Ingress admission was disabled in patch releases
because that check was vulnerable to unauthenticated remote code execution;
validation remains at actual reload time. See the issue and the maintainer
comment:
<https://github.com/kubernetes/ingress-nginx/issues/13351#issuecomment-2863222505>.

Therefore an active webhook is **not** a guarantee that a snippet is valid. The
diagnostic is correct whether snippets are allowed and included in the
generated configuration, or are disabled/rejected before that point. The
ConfigMap reference documents `allow-snippet-annotations` (default `false`) and
the risk class of these annotations:
<https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/>.

## What EQProxy knows and what it does not

Known from the manifest:

- the annotation is present and its value;
- the Ingress namespace/name and the real line;
- EQProxy's policy (reject; no translation; host fail-closed).

Not known from the manifest:

- whether the snippet's NGINX syntax is valid;
- the controller version, its admission/webhook configuration and whether the
  snippet is allowed;
- the controller logs/events and the dataplane state;
- whether a reload is currently failing or the previous configuration is being
  served.

A snippet is **not** labelled invalid merely because it was rejected. If the
operator supplies `--controller-log`, EQProxy only associates a line that
contains **both** the Ingress (`namespace/name`) and the annotation key with
that diagnostic; it still does not claim the line proves the cause or the
cluster state. Without such a line the report says that no contextual evidence
was supplied.

## Practical verification and recovery order

These commands are examples; substitute names and namespaces. They are
read-only until the operator chooses an authorized correction path.

```bash
# 1. Controller version and recent logs/events
kubectl -n <controller-namespace> get pods -l app.kubernetes.io/name=ingress-nginx \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.containers[0].image}{"\n"}{end}'
kubectl -n <controller-namespace> logs <controller-pod> --tail=200
kubectl -n <controller-namespace> describe pod <controller-pod>

# 2. Locate the Ingress and its errors
kubectl -n <ingress-namespace> describe ingress <ingress-name>
kubectl -n <ingress-namespace> get events --field-selector \
  involvedObject.kind=Ingress,involvedObject.name=<ingress-name>

# 3. Correct or remove the problematic snippet through the authorized
#    procedure (GitOps/change window), after a backup; do not disable the
#    webhook as a general workaround.
```

Then verify that the controller reconciles/reloads and that real traffic is
served, and finally re-import the corrected manifest into EQProxy and run
`eqproxy config validate`. Do not run these commands against production as
part of the importer; they are an operator checklist.

## Report protection

The report can contain snippet fragments because it is a migration artefact.
Fragments are bounded and lines with credentials/authorization/cookies/
`proxy_set_header` are replaced by `[redacted]`, but the report should still be
protected as configuration data.

## Fixture validity (independent of EQProxy)

The invalid and valid fixtures in
[`v0103-i03/`](evidence/v0103-i03/) were checked with **nginx 1.31.8** in an
isolated prefix:

```text
nginx -t -c docs/evidence/v0103-i03/nginx-invalid.conf -p /tmp/i03-nginx
  exit 1: unexpected end of file, expecting ";" or "}" ...:10

nginx -t -c docs/evidence/v0103-i03/nginx-valid.conf -p /tmp/i03-nginx
  exit 0: syntax is ok / test is successful
```

That check proves the fixture used in the test is invalid or valid,
respectively. It does **not** make EQProxy classify arbitrary snippets: the
importer deliberately does not validate untrusted NGINX. The same report text
is used for both fixtures; only the manifest value and the optional
operator-supplied evidence differ.
