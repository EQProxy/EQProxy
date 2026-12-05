# Informe de conversión Caddy → EQProxy

- Entrada: `/var/folders/7z/2dgl35v966d7hs3w_jbg8klr0000gn/T/tmp.TW20vQciVK/refused.caddyfile`
- Salida: `docs/evidence/v0102-caddy-c12/raw/local-macos-arm64/03-eqproxy-refused.toml`
- Listeners generados: **1** · Backends generados: **1**
- Directivas leídas: **4** · clasificadas: **4** — convertidas **2** · con degradación **0** · con aviso **1** · rechazadas **1**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `caddy_keep_example_18084` | 0.0.0.0:18084 | http | `caddy_127_0_0_1_9000` | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `caddy_127_0_0_1_9000` | 127.0.0.1:9000 (1) | roundrobin | — | none | no |
## Placeholders de Caddy (C-12)

Una fila por ocurrencia. `traducido` solo aparece cuando la variable de plantilla de EQProxy rinde el mismo valor que Caddy en esa posición; `revisar` significa que no se ha aproximado: el sitio con esa ocurrencia no se emite y ningún placeholder queda crudo en el TOML.

| placeholder | normalizado | ubicación | contexto | original | veredicto | destino / causa · impacto · acción |
|---|---|---|---|---|---|---|
| `{http.request.uri.path}` | `http.request.uri.path` | línea 2:17 | site :18083 (línea 1:1) > redir | `redir https://x{http.request.uri.path}` | revisar — causa: Caddy decodifica los escapes de porcentaje en {http.request.uri.path} (%2F→/, %20→espacio); EQProxy $uri solo normaliza caracteres no reservados y rechaza %2F como ambiguo · impacto: un redirect o una cabecera podría apuntar a un path distinto al que Caddy habría generado · acción: revisa la regla; si el path no lleva escapes, $uri coincide, pero el importador no puede demostrarlo para cada petición |


## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (1)

- `:18083` — *site :18083 (línea 1:1)*: sitio no emitido: contiene al menos un placeholder de Caddy que EQProxy no puede representar con la misma semántica (ver tabla de placeholders); no se aproxima ni se deja el placeholder crudo en el TOML

### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (1)

- `http://keep.example:18084` — *site http://keep.example:18084 (línea 4:1)*: el sitio nombra «keep.example», pero la dirección de escucha del TOML es IP:PORT: se emite 0.0.0.0:18084 y el filtrado por nombre de host necesita reglas (C-07)

### ℹ️ informativo (0)


### ✅ convertido (2)

- `http://keep.example:18084` — *site http://keep.example:18084 (línea 4:1)*: dirección de escucha en claro
- `reverse_proxy 127.0.0.1:9000` — *site http://keep.example:18084 (línea 4:1)*: pool de 1 upstream(s) del sitio (línea 5:2)

## Qué no se ha traducido

- sitio no emitido: contiene al menos un placeholder de Caddy que EQProxy no puede representar con la misma semántica (ver tabla de placeholders); no se aproxima ni se deja el placeholder crudo en el TOML (1)

Cada uno de estos puntos es un cambio de comportamiento frente al proxy de origen. Hasta que se resuelvan (o se acepten por escrito), la configuración **no es equivalente**.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
