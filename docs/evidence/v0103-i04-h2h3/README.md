# I-04 — buffer y send por campo en H2/H3 (Netcup y Oracle)

Pruebas focalizadas del remanente I-04/H3. No cambian el recuento 12/12 del
roadmap. Se ejecutaron con el **árbol de trabajo final** (HEAD `b02c7b5` más los
cambios sin commit del roadmap y de esta corrección), no con solo el hash de
`HEAD`.

## Artefactos

| Servidor | Arquitectura | Binario `eqproxy` (SHA-256) | Uso |
|---|---|---|---|
| Netcup | x86_64 | `eb4a9dff70066134b7399db26bb9ae4b5cea5a7f8ddddc1e969c5b1030b15f92` | matriz H2/H3 |
| Oracle | aarch64 | `b58677a800603c01f641f36d5d5af8647797d2cdf03c8aececc9facc1bd38b53` | matriz H2/H3 |
| Netcup | x86_64 | `ce54e0f12a0863f2498eaa94a6222688a38af46a19b1bee7459e79eb8c7aa976` | muestras send finales |
| Oracle | aarch64 | `50e1ef49055968aea286140e22203beca0d8c4e5ee8c2a2d040dc82da3541b92` | prueba focalizada de independencia |
| Oracle | aarch64 | `d30bcc84ec1436f2387c6691bbecbba021009cdc17dbd09fa56678b2d3a075c5` | prueba focalizada de send |

La matriz se conserva con los binarios que la produjeron. Después se sustituyó
la cota de relay `max_head_bytes` por una cota propia de 1 MiB (independiente
del límite de petición); ese cambio no interviene en los escenarios de la
matriz (cabecera de 3000 B con `max_head_bytes` por defecto) y está cubierto
por las regresiones H1/H2/H3 de abajo. Las muestras focalizadas de send se
tomaron con el binario final de Netcup.

**Procedencia de los dos binarios de Oracle (separada):**

- Buffer/independencia Oracle: `50e1ef49055968aea286140e22203beca0d8c4e5ee8c2a2d040dc82da3541b92`.
- Send Oracle: `d30bcc84ec1436f2387c6691bbecbba021009cdc17dbd09fa56678b2d3a075c5`.

Ambos se compilaron desde el mismo árbol de trabajo final, pero los hashes de
binario son distintos. No se declara que el build sea reproducible ni se
presentan como el mismo ejecutable: la prueba de independencia y la de send
quedan asociadas a su hash respectivo. Los hashes de fuente de abajo
identifican el árbol inspeccionado; no sustituyen la identidad del binario.

Hashes de fuente final (árbol sin commit):

```text
a3937fba8f261080de04d1c2b616e23c2804d9d826883656181a7e6c6431edd8  eqproxy-net/src/http1.rs
83e748c939353b7ce9f0ad0e61bce2bb900af87576e229f1f402cf1c391ee5dd  eqproxy-net/src/http2.rs
b5d98e2f00765cf316dafcc37ef0585125fe920409c0ae3fd4abcad9b55f5f31  eqproxy-net/src/http3.rs
f59aa7fa0215471b314b8fbcb4f19efcfab5b1cd9b48b35e93dc92dc744a397a  eqproxy-net/tests/e2e_http2.rs
e5f538f558e083671d600543ec6b7105eee8a9516967c58ac712d0e86364e096  eqproxy-net/tests/e2e_http3.rs
59b2fd3c1539a0125d918be4b504b54c7488f13d9a650bd15b76bd2ba3250d88  eqproxy-net/tests/e2e_limits.rs
dd76d1a7cb8e40c7e13729ba0ca93d026cdc5f397a7056176d9db82228f6581a  eqproxy-net/tests/e2e_upstream_timeouts.rs
```

El manifiesto [`i04-h2h3.yaml`](i04-h2h3.yaml) se importó con el CLI real en
cada servidor (`config import --from ingress`): **15 convertidas, 0 degraded,
0 con notas, 0 rechazadas**; `config validate` devolvió `config OK` y un
listener con cinco rutas. El TOML resultante está en
[`netcup-config.toml`](netcup-config.toml) y
[`oracle-config.toml`](oracle-config.toml); las anotaciones por ruta se
conservaron (`response_head_bytes` 1024/4096; `backend_send_timeout` 1s/3s).
Para H3 el arnés añadió `quic = true` y el certificado autofirmado de
laboratorio al listener; el resto de la configuración salió del importador.

## Montaje

- Un backend HTTP/1 real en `127.0.0.1:19090` por servidor.
  - `/buf-small`, `/buf-large` devuelven una cabecera `X-Big` de **3000 bytes**
    y cuerpo `ok`.
  - `/send-fast`, `/send-slow` leen solo la cabecera y **dejan de leer el
    cuerpo** (`SO_RCVBUF=4096`) para producir contrapresión.
  - `/ok` responde `200 ok` sin bloqueo.
- Un listener de prueba (sin tocar listeners de producción ni reiniciar
  servicios) y un cliente real por protocolo:
  - H2: `h2` sobre h2c, una conexión TCP con streams 1, 3 y 5.
  - H3: `aioquic`/`h3` sobre una conexión QUIC, streams 0, 4 y 8.
- En cada escenario se abren las tres peticiones en la **misma conexión**:
  dos rutas a probar y `/ok` sano; se registran conexión, stream, ruta, estado,
  reset, marcas de tiempo y bytes que el cliente entregó a la librería.
- El backend solo lee la cabecera en `/send-*`; por tanto `body_bytes=0` en esas
  conexiones y el avance real de escritura del upstream **no se cuantifica**
  byte a byte. Lo que sí se mide es el instante de reset de cada stream y que
  el stream sano completa `200` mientras los otros siguen bloqueados.

El arnés está en `scripts/evidence/v0103-i04-h2h3/i04_matrix.py` (local-only,
fuera de `docs/` según la política del repositorio).

## Matriz Netcup × Oracle × H2/H3

Valores efectivos por ruta: buffer `/buf-small=1024`, `/buf-large=4096`;
send `/send-fast=1s`, `/send-slow=3s`.

| Servidor | Protocolo | Campo | Ruta / stream | Resultado | Evidencia |
|---|---|---|---|---|---|
| Netcup | H2 | buffer | `/buf-small` s1, `/buf-large` s3, `/ok` s5 | **PASS**: 502 / 200 `ok` / 200 `ok` | 3 ms; backend alcanzó las 3 rutas |
| Oracle | H2 | buffer | `/buf-small` s1, `/buf-large` s3, `/ok` s5 | **PASS**: 502 / 200 `ok` / 200 `ok` | 4 ms |
| Netcup | H3 | buffer | `/buf-small` s0, `/buf-large` s4, `/ok` s8 | **PASS**: 502 / 200 `ok` / 200 `ok` | 17–18 ms; misma conexión QUIC |
| Oracle | H3 | buffer | `/buf-small` s0, `/buf-large` s4, `/ok` s8 | **PASS**: 502 / 200 `ok` / 200 `ok` | 22–26 ms; misma conexión QUIC |
| Netcup | H2 | send | `/send-fast` s1, `/send-slow` s3, `/ok` s5 | **PASS**: reset RST_STREAM(2) a 1181 ms / 4271 ms; `/ok` 200 a 3 ms | sin 504; bytes cliente 2.686.946 / 2.686.943 |
| Oracle | H2 | send | `/send-fast` s1, `/send-slow` s3, `/ok` s5 | **PASS**: reset RST_STREAM(2) a 1221 ms / 4228 ms; `/ok` 200 a 2 ms | sin 504; bytes cliente 2.752.487 / 2.719.713 |
| Netcup | H3 | send | `/send-fast` s0, `/send-slow` s4, `/ok` s8 | **PASS**: reset H3_INTERNAL_ERROR(258) a 1307 ms / 3310 ms; `/ok` 200 a 12 ms | sin 504; 8 MiB encolados por stream |
| Oracle | H3 | send | `/send-fast` s0, `/send-slow` s4, `/ok` s8 | **PASS**: reset H3_INTERNAL_ERROR(258) a 1587 ms / 3590 ms; `/ok` 200 a 11 ms | sin 504; 8 MiB encolados por stream |

## Lectura honesta de los resultados

- **Buffer:** la cabecera de 3000 B supera el límite de `/buf-small` (1024) y
  cabe en `/buf-large` (4096). La ruta limitada responde 502; la permitida y
  `/ok` responden 200 con cuerpo `ok`. No hay truncamiento silencioso en los
  streams sanos y el backend fue alcanzado en todas las rutas.
- **Send:** las dos rutas comparten conexión y se solapan; `/ok` completa 200
  mientras las otras dos están bloqueadas. Los resets de cada stream ocurren en
  instantes distintos y ordenados con sus plazos (1 s antes que 3 s). Las
  tolerancias observadas son de cientos de ms a ~1,2 s sobre el valor nominal
  (p. ej. H2 lento 4,2 s para 3 s), por lo que se declara **PASS de
  diferenciación y orden de plazos**, no una medida exacta del temporizador.
- **No se recibió un 504**: el cliente observó reset de stream, no cabeceras de
  respuesta. En H2 el reset es `RST_STREAM(INTERNAL_ERROR=2)`; en H3,
  `H3_INTERNAL_ERROR=258`. El stream sano completó 200; no se observó cierre de
  la conexión compartida mientras los streams bloqueados seguían activos.
- **Límite de medición:** el backend deja de leer tras la cabecera y no se
  instrumentó el número exacto de bytes aceptados/escritos por EQProxy hacia el
  socket upstream. Los bytes de cliente son los que la librería H2/H3 aceptó o
  encoló, no una prueba de escritura upstream byte a byte. No se presenta como
  paridad general de todos los buffers de nginx: el límite verificado es
  `response_head_bytes` (cabecera de respuesta).

## Correcciones de producto realizadas

1. **Buffer por ruta en H2/H3.** El relay H2/H3 volvía a aplicar
   `cfg.limits.response_head_bytes` (límite global del listener) al leer la
   respuesta que el motor HTTP/1 ya había aceptado con el override de la ruta.
   Resultado previo: `/buf-large` (4096) recibía reset en H2. El primer intento
   de corrección usó `cfg.limits.max_head_bytes`, pero ese campo es el límite
   **de petición**, no el de respuesta; se sustituyó por una cota propia de
   relay de **1 MiB** (máximo aceptado por la validación de configuración),
   dejando la decisión efectiva por ruta al motor HTTP/1
   (`eqproxy-net/src/http2.rs`, `eqproxy-net/src/http3.rs`).
2. **Timeout de envío en cuerpos chunked.** `copy_chunked_capped` usaba el
   mismo `idle` para leer del cliente y escribir al upstream; ahora recibe
   `send_idle` y las escrituras usan el `backend_send_timeout` de la ruta
   (`eqproxy-net/src/http1.rs`).
3. **H3 no debe preemptar el plazo de la ruta.** El bucle de cuerpo H3 usaba
   `idle` del listener para el `next_event`; ahora usa la cota generosa de
   `server_header_timeout` para dejar que el motor HTTP/1 aplique el override
   de la ruta (`eqproxy-net/src/http3.rs`).

### Límites independientes

`max_head_bytes` acota la **petición**; `response_head_bytes` acota la
**respuesta upstream**. El relay H2/H3 no debe reutilizar el primero para la
segunda. La combinación pedida (petición pequeña, límite de petición 1024,
respuesta 3000 B y límite de respuesta 4096) se comprueba en H1, H2 y H3:

- H1: `response_head_bound_is_independent_from_the_request_head_bound`
  (ampliado en `e2e_limits.rs`) ejecuta también el listener con
  `max_head_bytes=1024`, `response_head_bytes=4096` y una petición pequeña
  contra una respuesta de 3000 B: **200**, no 502.
- H2: `h2_response_head_limit_is_per_route` (`e2e_http2.rs`) usa ese mismo
  listener; `/small` 1024 → 502 y `/large` 4096 → 200 `ok`.
- H3: `http3_response_head_limit_is_per_route_and_independent`
  (`e2e_http3.rs`) repite el caso sobre QUIC: 502 / 200.

Las tres pruebas pasan; los tests H2/H3 fallan con la cota de petición, por lo
que la regresión es significativa.

### Oracle final: comprobación focalizada de independencia

Se recompiló el binario final en Oracle arm64 (`cargo +1.100.0 build --release
-p eqproxy-cli`, 4m 28s) y se ejecutó **solo** el escenario buffer con
`oracle-independence.toml`: `limits.max_head_bytes=1024`,
`limits.response_head_bytes=4096`, rutas `/buf-small=1024` y `/buf-large=4096`;
respuesta upstream con cabecera de 3000 B. Resultado en H2 y H3:

| Protocolo | `/buf-small` | `/buf-large` | `/ok` |
|---|---|---|---|
| H2 | 502 | **200 `ok`** | 200 `ok` |
| H3 | 502 | **200 `ok`** | 200 `ok` |

Los streams se abrieron en la misma conexión (H2 1/3/5; H3 0/4/8). El 200 de
`/buf-large` demuestra que el límite de petición de 1024 no recorta una
respuesta de 3000 B permitida por el límite de respuesta de 4096.

Configuración: [`oracle-independence.toml`](oracle-independence.toml).

#### H2: crudo, aviso y JSON limpio

El archivo [`oracle-h2-independence.json`](oracle-h2-independence.json) es en
realidad la **captura cruda** (SHA-256
`c3f632993bbb7a9ca419e9371a4b7e93d5667fdd346e15e1039d4843fc82ce09`,
comprobado antes y después de la extracción), no un JSON puro: contiene dos líneas de `config validate` antes del objeto y las
líneas `LOG`/`METRICS` después. Se conserva byte a byte. Su copia idéntica con
nombre de log es
[`oracle-h2-independence.raw.log`](oracle-h2-independence.raw.log), con el
mismo SHA-256; `cmp` confirma que ambos son idénticos.

Las dos líneas previas al JSON, conservadas sin interpretar su origen
(stdout/stderr no consta), son:

```text
warning: listener "ingress_0_0_0_0_80" listens on 0.0.0.0:80 without TLS: expose it only on trusted networks or enable [listener.ingress_0_0_0_0_80.tls]
config OK: 1 listener(s), 5 backend(s) in /tmp/i04-indep.toml
```

El objeto JSON completo observado se extrajo byte a byte (desde el primer `{`
hasta el cierre del objeto, 1044 bytes) a
[`oracle-h2-independence.clean.json`](oracle-h2-independence.clean.json)
(SHA-256 `b2f02c1971ba1baf93fa5656f14bbb8f8938e259bf663afcc85f20816932a484`).
Es JSON válido (`python3 -m json.tool` y `json.loads`) y su contenido es
exactamente el objeto del crudo; no se inventaron ni completaron campos. El
resto del crudo (`LOG`/`METRICS`/`shutdown complete`) no forma parte del JSON
limpio.

Resultados presentes en el objeto H2: `/buf-small` **502** (stream 1),
`/buf-large` **200** con cuerpo `ok` (stream 3) y `/ok` **200** con cuerpo `ok`
(stream 5).

El H3 de independencia
([`oracle-h3-independence.json`](oracle-h3-independence.json)) sigue siendo la
captura cruda completa, con el objeto seguido de `LOG`; no se ha alterado.

### Oracle final: send focalizado

Recompilado el mismo árbol final en Oracle arm64 y ejecutado `--only send` con
[`oracle-send-final.toml`](oracle-send-final.toml) (rutas `/send-fast` 1 s y `/send-slow` 3 s,
`/ok` sano, backend que deja de leer):

| Protocolo | `/send-fast` | `/send-slow` | `/ok` |
|---|---|---|---|
| H2 | `RST_STREAM(2)` a **1223 ms** | `RST_STREAM(2)` a **4514 ms** | 200 a 4 ms |
| H3 | `H3_INTERNAL_ERROR(258)` a **1588 ms** | `H3_INTERNAL_ERROR(258)` a **3585 ms** | 200 a 28 ms |

Conexión única por protocolo (H2 streams 1/3/5; H3 0/4/8). Sin 504 legible.
Crudos: [`oracle-h2-send-final.json`](oracle-h2-send-final.json),
[`oracle-h3-send-final.json`](oracle-h3-send-final.json).

**Nota de artefacto:** el binario `50e1ef49…` de la prueba de independencia se
eliminó al limpiar los temporales; al recompilar el mismo árbol en la misma
ruta se obtuvo `d30bcc84…`, no un hash reproducible. El send se ejecutó con
`d30bcc84…`; el código fuente es el mismo árbol final. No se presenta `d30b…`
como `50e1…`.

### Otras regresiones

- `chunked_send_timeout_uses_the_route_override` (`e2e_upstream_timeouts.rs`):
  cuerpo chunked real, backend que no lee, ruta con 100 ms y listener con 2 s;
  el corte debe llegar antes de 900 ms. Cubre el cambio de
  `copy_chunked_capped`.
- `http3_send_timeout_uses_the_route_override` (`e2e_http3.rs`): cuerpo H3
  bloqueado, backend que no lee, ruta 100 ms y listener 2 s; exige reset y
  corte <900 ms.

### Muestras focalizadas de send

Se ejecutó en Netcup, con el binario final
`ce54e0f12a0863f2498eaa94a6222688a38af46a19b1bee7459e79eb8c7aa976`, el arnés
`--only send` con muestreo `ss -tin` cada ~50 ms. Resultados crudos:
[`netcup-h2-send-progress.json`](netcup-h2-send-progress.json) y
[`netcup-h3-send-progress.json`](netcup-h3-send-progress.json).

- H2: sockets upstream correlacionados por `peer_port`; `bytes_sent` máximo
  ~164 KB, `notsent` final ~2,5 MB, `bytes_acked` estancado en ~49/65 KB;
  resets de stream a 1092/4546 ms; `/ok` 200.
- H3: `bytes_sent` máximo ~32 KB, `notsent` ~2,5 MB, `bytes_acked` estancado en
  ~9/17 KB; resets a 1345/3341 ms; `/ok` 200.
- **No confirmado:** la atribución exacta de cada muestra al stream, porque el
  último cambio de `bytes_sent` aparece después del reset de uno de los
  streams; el socket upstream puede sobrevivir al reset del stream. No se usa
  esta muestra para afirmar bytes exactos por stream ni un 504. Lo confirmado
  es que la escritura deja de progresar, la cola `notsent` crece y el cliente
  observa reset, con el stream sano intacto.

## Comandos

Build nativo en cada servidor (mismo árbol copiado a `/tmp/i04-h2h3-src`):

```bash
# Netcup (x86_64)
cd /tmp/i04-h2h3-src && PATH=/root/.cargo/bin:$PATH cargo build --release -p eqproxy-cli
# Oracle (aarch64)
cd /tmp/i04-h2h3-src && PATH=/home/ubuntu/.cargo/bin:$PATH cargo +1.100.0 build --release -p eqproxy-cli

# Importación y validación reales
BIN=/tmp/i04-h2h3-src/target/release/eqproxy
"$BIN" config import --from ingress --input /tmp/i04-h2h3.yaml \
  --output /tmp/i04-h2h3-server.toml --report /tmp/i04-h2h3-server.md
"$BIN" config validate --config /tmp/i04-h2h3-server.toml

# H2 / H3 (mismo comando en ambos servidores; Netcup usa /tmp/i04-venv/bin/python)
python3 /tmp/i04_matrix.py --bin "$BIN" --base /tmp/i04-h2h3-server.toml \
  --proto h2 --port 29280
python3 /tmp/i04_matrix.py --bin "$BIN" --base /tmp/i04-h2h3-server.toml \
  --proto h3 --port 29543 --cert /tmp/i04-h2h3/cert.pem --key /tmp/i04-h2h3/key.pem

# Muestreo focalizado de send (solo Netcup, binario final; requiere ss)
I04_SAMPLE=1 /tmp/i04-venv/bin/python /tmp/i04_matrix.py --bin "$BIN" \
  --base /tmp/i04-h2h3-server.toml --proto h2 --only send --port 29681 \
  > netcup-h2-send-progress.json
I04_SAMPLE=1 /tmp/i04-venv/bin/python /tmp/i04_matrix.py --bin "$BIN" \
  --base /tmp/i04-h2h3-server.toml --proto h3 --only send --port 29644 \
  --cert /tmp/i04-h2h3/cert.pem --key /tmp/i04-h2h3/key.pem \
  > netcup-h3-send-progress.json
```

Logs crudos: [`netcup-h2.json`](netcup-h2.json), [`oracle-h2.json`](oracle-h2.json),
[`netcup-h3.json`](netcup-h3.json), [`oracle-h3.json`](oracle-h3.json). Cada
JSON incluye el log del proxy tras la línea `LOG`; se conserva sin secretos.
Los temporales de prueba (`/tmp/i04-h2h3*`, `/tmp/i04-venv`, `/tmp/i04-*-src`,
`/tmp/i04-matrix-*`) se retiraron al cerrar; no se reinició ningún servicio.

## Qué no se ha verificado aquí

- El contrato de un 504 legible bajo contrapresión: no se recibió; se observa
  reset de stream. No se declara 504 recibido.
- La atribución exacta por stream de los bytes escritos al upstream: las
  muestras `ss` confirman estancamiento y cola, pero su última variación puede
  caer después del reset de un stream; no se presenta como byte a byte por
  stream.
- Paridad con todos los buffers de nginx: solo se ha probado el límite de
  cabecera de respuesta.

## Gates de cierre

- `cargo fmt --all -- --check`: **exit 0**.
- `cargo clippy --workspace --all-targets -- -D warnings`: **exit 0**.
- Suites afectadas: `e2e_http2` **16 passed**, `e2e_http3` **16 passed**,
  `e2e_limits` **7 passed**, `e2e_upstream_timeouts` **3 passed** (42 en total,
  0 fallos).
- `veyra audit . --profile standard`: **ACCEPTED, exit 0**;
  `.veyra/evidence/20261214T190355Z/` (1292 s de herramientas; incluye
  `cargo-test`, `nextest`, `llvm-cov`, `veyra-e2e`, `semver-checks`,
  `dylint`). `cargo-geiger`: **INCONCLUSIVE** (coverage warnings en 4 runs), no
  se convierte en PASS.
- `bash .github/scripts/rust-audit-gate.sh`: **PASS, exit 0**; 6 high baseline,
  0 nuevos, 0 extra, 0 stale;
  `report/rust-audit-20261214-201930.md`.
- Regresiones focalizadas ejecutadas: las 42 pruebas anteriores incluyen
  `h2_response_head_limit_is_per_route`,
  `http3_response_head_limit_is_per_route_and_independent`,
  `chunked_send_timeout_uses_the_route_override`,
  `http3_send_timeout_uses_the_route_override` y
  `response_head_bound_is_independent_from_the_request_head_bound`.
