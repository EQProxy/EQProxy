# Informe de conversión Caddy → EQProxy

- Entrada: `/var/folders/7z/2dgl35v966d7hs3w_jbg8klr0000gn/T/tmp.TW20vQciVK/01-globals-placeholders.caddyfile`
- Salida: `docs/evidence/v0102-caddy-c12/raw/local-macos-arm64/01-eqproxy.toml`
- Listeners generados: **2** · Backends generados: **1**
- Directivas leídas: **13** · clasificadas: **13** — convertidas **7** · con degradación **0** · con aviso **4** · rechazadas **2**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `caddy_0_0_0_0_18081` | 0.0.0.0:18081 | http | redirect 302 | no |
| `caddy_example_test_18080` | 0.0.0.0:18080 | http | `caddy_127_0_0_1_9000` | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `caddy_127_0_0_1_9000` | 127.0.0.1:9000 (1) | roundrobin | — | none | no |
## Placeholders de Caddy (C-12)

Una fila por ocurrencia. `traducido` solo aparece cuando la variable de plantilla de EQProxy rinde el mismo valor que Caddy en esa posición; `revisar` significa que no se ha aproximado: el sitio con esa ocurrencia no se emite y ningún placeholder queda crudo en el TOML.

| placeholder | normalizado | ubicación | contexto | original | veredicto | destino / causa · impacto · acción |
|---|---|---|---|---|---|---|
| `{http.request.hostport}` | `http.request.hostport` | línea 17:16 | site :18081 (línea 16:1) > redir | `redir https://{http.request.hostport}/x` | traducido → `$host` — Caddy 2.11.9 {http.request.hostport} y EQProxy $host rinden el Host recibido con puerto, conservando mayúsculas y corchetes IPv6 (medido en ambos) |
| `{http.request.host}` | `http.request.host` | línea 21:16 | site :18082 (línea 20:1) > header | `header X-Host {http.request.host}` | revisar — causa: Caddy elimina el puerto: {http.request.host} es el host sin puerto (y sin corchetes en IPv6). EQProxy solo expone $host, que es el Host recibido con puerto (comprobado con Caddy 2.11.9 y EQProxy 0.10.1) · impacto: una cabecera o Location generada incluiría el puerto que Caddy no incluye, y la comparación con el host sería distinta · acción: usa {http.request.hostport} si quieres el host con puerto; si el puerto nunca llega en Host, revisa el valor y escribe $host explícitamente |
| `{http.request.uri.path}` | `http.request.uri.path` | línea 26:17 | site :18083 (línea 25:1) > redir | `redir https://x{http.request.uri.path}` | revisar — causa: Caddy decodifica los escapes de porcentaje en {http.request.uri.path} (%2F→/, %20→espacio); EQProxy $uri solo normaliza caracteres no reservados y rechaza %2F como ambiguo · impacto: un redirect o una cabecera podría apuntar a un path distinto al que Caddy habría generado · acción: revisa la regla; si el path no lleva escapes, $uri coincide, pero el importador no puede demostrarlo para cada petición |


## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (2)

- `:18082` — *site :18082 (línea 20:1)*: sitio no emitido: contiene al menos un placeholder de Caddy que EQProxy no puede representar con la misma semántica (ver tabla de placeholders); no se aproxima ni se deja el placeholder crudo en el TOML
- `:18083` — *site :18083 (línea 25:1)*: sitio no emitido: contiene al menos un placeholder de Caddy que EQProxy no puede representar con la misma semántica (ver tabla de placeholders); no se aproxima ni se deja el placeholder crudo en el TOML

### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (4)

- `email ops@example.com` — *global options (línea 2:2)*: Caddy usa email para la cuenta ACME; EQProxy no tiene ACME ni cuenta de certificados (ADR-0044, C-10). No se emite: gestiona los certificados fuera del TOML
- `protocols h1 h2` — *global options (línea 5:2) > servers (todos los listeners de Caddy)*: protocolos HTTP de Caddy (h1/h2/h3) son globales por listener; EQProxy negocia ALPN por listener según su configuración TLS/QUIC. No se copia a todos los listeners: declara el protocolo en cada listener de EQProxy
- `max_header_size 1MB` — *global options (línea 5:2) > servers (todos los listeners de Caddy)*: el límite de cabeceras de Caddy no es idéntico a listener.*.limits.max_head_bytes de EQProxy (que incluye la línea de petición y otros topes): no se aproxima sin revisar el valor operativo
- `http://example.test:18080` — *site http://example.test:18080 (línea 12:1)*: el sitio nombra «example.test», pero la dirección de escucha del TOML es IP:PORT: se emite 0.0.0.0:18080 y el filtrado por nombre de host necesita reglas (C-07)

### ℹ️ informativo (0)


### ✅ convertido (7)

- `admin off` — *global options (línea 3:2)*: decisión explícita: admin off queda satisfecho porque el TOML generado no emite [admin]; la API de administración de EQProxy permanece deshabilitada. No se copia ninguna dirección ni origen
- `auto_https off` — *global options (línea 4:2)*: decisión explícita: auto_https off desactiva la emisión automática de certificados y la redirección HTTP→HTTPS de Caddy. EQProxy tampoco emite certificados ni redirecciones automáticas, así que el resultado coincide; NO convierte a HTTP los sitios con nombre de host: un https:// o un tls explícito siguen siendo intención TLS y se revisan con C-10
- `0rtt off` — *global options (línea 5:2) > servers (todos los listeners de Caddy)*: decisión explícita: EQProxy no ofrece 0-RTT en QUIC (documentado y probado en el cierre TLS), así que 0rtt off queda satisfecho sin campo en el TOML
- `http://example.test:18080` — *site http://example.test:18080 (línea 12:1)*: dirección de escucha en claro
- `reverse_proxy 127.0.0.1:9000` — *site http://example.test:18080 (línea 12:1)*: pool de 1 upstream(s) del sitio (línea 13:2)
- `:18081` — *site :18081 (línea 16:1)*: dirección de escucha solo-puerto: Caddy la sirve en claro
- `redir https://{http.request.hostport}/x` — *site :18081 (línea 16:1)*: listener sin backend: todas las peticiones redirigen

## Qué no se ha traducido

- sitio no emitido: contiene al menos un placeholder de Caddy que EQProxy no puede representar con la misma semántica (ver tabla de placeholders); no se aproxima ni se deja el placeholder crudo en el TOML (2)

Cada uno de estos puntos es un cambio de comportamiento frente al proxy de origen. Hasta que se resuelvan (o se acepten por escrito), la configuración **no es equivalente**.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
