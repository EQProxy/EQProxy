# `config explain` y `config diff --journey`

## `config explain`: por qué esta petición va a este backend

```bash
eqproxy config explain --config docs/migration/eqproxy.toml \
  --listener web --method GET --host shop.example.com --path / \
  [--header NAME=VALUE ...] [--client-ip 10.1.2.3] [--json]
```

Simula una petición contra la configuración cargada sin abrir sockets ni
cambiar estado. El motor de evaluación es el mismo que usa el proxy: la lista
`listener.routes` se recorre en orden y **la primera regla que coincide gana**;
las reglas posteriores no se evalúan y se muestran como
`not evaluated (first match wins)`. La decisión de primera coincidencia es
`ResolvedListener::first_matching_route`, compartida por el plano de tráfico,
`explain` y `config diff --journey`; las condiciones las evalúa un único
`Rule::evaluate` (`Rule::matches` y `Rule::explain` lo llaman). La traza
(`trace_routes`) es compartida por `explain` y `config diff --journey`.
El backend/pool/servidor que muestra `explain` se calcula con un balanceador
desechable y se etiqueta como simulación (`simulation: true`): no predice
estado vivo, salud, drenado ni una rotación real.

### Qué imprime

1. Petición simulada y listener (con TLS/SNI si lo hay).
2. Una línea por regla **hasta la primera coincidencia**, con el predicado que
   falló (`no match (host: expected …, got …)`), la acción si coincidió, y la
   ubicación en el TOML `[source: archivo:línea:columna]` del encabezado
   `[[listener.<nombre>.rules]]`.
3. `route_decision`: la regla ganadora con su ubicación y la acción resultante,
   o, si ninguna coincide, el fallback del listener con su ubicación: el backend
   por defecto (`[backend.<nombre>]`), el `redirect` o `default_response`
   (cabecera `[listener.<nombre>]`).
4. Los mapas en vigor, el backend contactado (balance, servidores, TLS, PROXY,
   salud, afinidad, `all_backups`, `slow_start`, y `source=` con la línea de
   `[backend.<nombre>]`), los timeouts y qué hace cada uno al dispararse, la
   compresión/HTTP3/`local_response`, la cola, los reintentos, el estado
   inicial de cada servidor y el primer pick del balanceador desechable.

Salida real sobre la matriz de migración (`m1`, `GET /` en
`shop.example.com`):

```text
simulation: true (no requests issued, no state changed)
request: GET / host=shop.example.com
listener "web": listen=0.0.0.0:8080 mode=http maxconn=1024 tls=no
rules: 12 (first match wins)
rule[0] "healthz": no match (path: expected "/healthz", got "/") [source: docs/migration/eqproxy.toml:18:1]
rule[1] "old-blog": no match (path: expected "/old/blog", got "/") [source: docs/migration/eqproxy.toml:25:1]
rule[2] "admin-writes": no match (path: expected prefix "/admin", got "/") [source: docs/migration/eqproxy.toml:34:1]
rule[3] "admin-reads": no match (path: expected prefix "/admin", got "/") [source: docs/migration/eqproxy.toml:41:1]
rule[4] "reports": no match (path: expected prefix "/reports/", got "/") [source: docs/migration/eqproxy.toml:48:1]
rule[5] "tls-origin": no match (path: expected prefix "/tls/", got "/") [source: docs/migration/eqproxy.toml:56:1]
rule[6] "canary-cookie": no match (cookie "canary": not present) [source: docs/migration/eqproxy.toml:63:1]
rule[7] "canary-header": no match (header "x-canary": not present) [source: docs/migration/eqproxy.toml:69:1]
rule[8] "api-rewrite": no match (host: expected "api.example.com", got "shop.example.com") [source: docs/migration/eqproxy.toml:76:1]
rule[9] "api-json": no match (host: expected "api.example.com", got "shop.example.com") [source: docs/migration/eqproxy.toml:84:1]
rule[10] "api": no match (host: expected "api.example.com", got "shop.example.com") [source: docs/migration/eqproxy.toml:90:1]
rule[11] "shop": match -> use_backend "web" [source: docs/migration/eqproxy.toml:97:1]
route_decision: first matching rule -> use_backend "web" (rule "shop" at docs/migration/eqproxy.toml:97:1)
backend "web": balance=roundrobin servers=1 tls=no proxy_protocol=none health_check=none affinity=none source=docs/migration/eqproxy.toml:102:1
timeouts: connect=5s idle=60s client_header=5s server_header=30s max_stream=0ns
timeout_on_fire: connect=502 after 5s; client_header=408(first exchange)/close after 5s; server_header=504 after 30s; idle=close after 60s
queue: none (no server up -> 503 immediately)
retries: none (one dial per exchange)
server 172.24.0.11:80 weight=1 state=UP(initial)
decision: server 172.24.0.11:80 reason="first weighted round-robin pick on a throwaway balancer (simulation)"
```

### Journey de la matriz

| Journey | Petición | Regla ganadora | Backend |
|---|---|---|---|
| `m1` | `GET /` `shop.example.com` | `shop` (`eqproxy.toml:97`) | `web` |
| `m2` | `GET /api/x` `shop.example.com` + `Cookie: canary=on` | `canary-cookie` (`:63`) | `canary` |
| `m3` | `GET /` `shop.example.com` + `X-Canary: on` | `canary-header` (`:69`) | `canary` |
| `m12` | `GET /x` `other.example.com` | ninguna → fallback `fallback` (`[backend.fallback]` `:114`) | `fallback` |

En `m2`/`m3` las reglas posteriores a la ganadora salen como `not evaluated
(first match wins)`; en `m12` todas fallan y `route_decision` nombra el backend
por defecto con su línea.

### Formato de `--header`

`--header NAME=VALUE` (repetible). El nombre se compara sin distinguir
mayúsculas, igual que en el parser HTTP; los valores con `=` se aceptan porque
solo se parte por el primer `=`. Un `--header` sin `=` o un `--client-ip` que
no parsea salen con código 1 y un ejemplo copiable.

### `--json`

El mismo modelo alimenta `--json` (contrato en [`config-json.md`](config-json.md)):
`request`, `listener`, `rules` (`index`, `name`, `location`, `matched`,
`evaluated`, `failed_predicate`, `action`), `decision` (`kind`, `rule`,
`location`, `action`, `backend`, `backend_location`, `pool`,
`chosen_server`), `backend`, `timeouts`, `timeout_on_fire` y el resto de hechos
del texto.

## `config diff --journey`: qué cambia para el tráfico

```bash
eqproxy config diff [--json] \
  --journey "m1: GET / shop.example.com" \
  --journey "m2: GET /api/x shop.example.com | Cookie: canary=on" \
  --journey "m3: GET / shop.example.com | X-Canary: on" \
  baseline.toml candidate.toml
```

Sintaxis de `--journey` (repetible):

```text
<nombre>: <MÉTODO> <RUTA> <HOST> [| Cabecera: valor; Cabecera2: valor2]
```

- El nombre va antes del primer `:`.
- Método, ruta y host se separan por espacios (tres tokens exactos); el host
  puede llevar `:puerto`.
- Tras `|`, cabeceras separadas por `;`, cada una `Nombre: valor`. El valor
  puede contener `:`.
- Un journey mal formado se rechaza con código 1 y un mensaje que muestra la
  forma esperada.

Cada journey se evalúa **en ambos lados** con la misma traza que `explain`
(`trace_routes` sobre el modelo resuelto), para cada listener presente en
cualquiera de las dos configuraciones, y se clasifica:

- `unchanged`: misma regla ganadora (o fallback), misma acción y mismo backend.
  El índice de la regla no cuenta: insertar una regla no cambia el tráfico.
- `changed`: se imprime `regla vieja -> nueva`, `acción vieja -> nueva` y
  `backend viejo -> nuevo`.

Ejemplo con la aceptación de D-06 (v0.9.5 → TOML de migración, que añade la
regla `tls-origin`, el backend `tls_origin` y su TLS):

```text
1 difference(s):
+ backend "tls_origin" (only in right)
traffic diff:
listener "web":
  + rule[5] "tls-origin": when host="shop.example.com", path_prefix="/tls/" -> use_backend "tls_origin"
+ backend "tls_origin" (added):
  referenced by: listener "web" rule "tls-origin"
  + server 172.24.0.16:8443 weight=1
  ~ tls verify: true -> false

journeys:
  m1 GET / host=shop.example.com @ listener "web": unchanged (rule "shop", action use_backend "web", backend web)
  m2 GET /api/x host=shop.example.com headers=[Cookie: canary=on] @ listener "web": unchanged (rule "canary-cookie", action use_backend "canary", backend canary)
  m3 GET / host=shop.example.com headers=[X-Canary: on] @ listener "web": unchanged (rule "canary-header", action use_backend "canary", backend canary)
```

### Diff orientado a tráfico

Además de las líneas clásicas (`N difference(s):`), `traffic diff:` describe
por listener:

- reglas añadidas/eliminadas (`+ rule[i] "nombre": ...`) y cambiadas
  (`~ rule "nombre": resumen -> resumen`), con condiciones, acción, rewrite y
  cabeceras/CORS/rate-limit/auth en el resumen;
- un cambio **solo de pesos** de un `split` se reporta explícitamente:
  `~ rule "canary" split weights: [web=90, canary=10] -> [web=80, canary=20]
  (weight-only)`;
- cambio de fallback (`~ default: ... -> ...`), TLS del listener (`cert`,
  `key`, versiones, ALPN, CA de cliente, SNI/ACME), límites (`maxconn`,
  `max_body_bytes`, …) y timeouts (todos, incluidos lectura/escritura al
  upstream);
- por backend: servidores añadidos/eliminados, cambios de `weight`/`backup`/
  `priority` (con `(weight-only)` cuando solo cambia el peso), cambios de pool
  (`balance`, `all_backups`, `slow_start`) y TLS de salida (`verify`,
  `ca_file`, `server_name`, certificado de cliente, ALPN, versión mínima),
  más `referenced by:` con los listeners/reglas que lo usan.

Sin `--journey`, el diff es puro sobre las dos configuraciones parseadas (no
lee certificados ni ficheros de mapas). Con `--journey`, ambos lados se
resuelven con el mismo camino que `explain`; si uno no resuelve, se sale con 1
y el error nombra el lado. Un lado que no carga o no valida sale con 1; en
`--json` los errores van en el informe.

## Pruebas de este contrato

- `eqproxy-cli/tests/config_diagnostics_e2e.rs`: E2E con el binario real
  (`CARGO_BIN_EXE_eqproxy`) sobre `docs/migration/eqproxy.toml` y
  `eqproxy-cli/tests/fixtures/migration-v095.toml` (m1/m2/m3/m12, JSON,
  round-trip, esquema, códigos de salida, traza de importación).
- `eqproxy-cli/src/main.rs` (tests unitarios): `explain_report_golden_is_stable_with_locations`
  fija la salida exacta con ubicaciones y `explain_report_golden_fallback_states_the_default_backend_location`
  fija el fallback con su línea.
- `eqproxy-cli/tests/cli_e2e.rs`: el test de orden de reglas fija que tras la
  primera coincidencia las siguientes salen como `not evaluated`.

## Límites

- El balanceador y el `split` se simulan con instancias desechables: el pick
  mostrado es el primero de una ronda nueva, no el estado vivo de un proceso.
- `explain` no hace DNS: los servidores con nombre aparecen como
  `UNRESOLVED(dns)`.
- La comparación de journeys usa el host/ruta tal como se pasan (sin reescribir
  mayúsculas ni normalizar la ruta); el motor de reglas aplica la misma
  normalización que al tráfico real.
- `--config /dev/stdin` no es fiable para `explain` en dos pasadas; el
  comando lee el fichero una sola vez, pero las ubicaciones necesitan el texto
  en memoria, por lo que un pipe no interactivo no se puede releer.
