# I-06 — ssl-passthrough, UDP y alternativa TCP

## I-06 — CERRADO

### TLS passthrough

El importador distingue el túnel TCP de EQProxy de `ssl-passthrough` de
ingress-nginx:

- `ssl-passthrough: "true"` → **revisar/rechazar con contexto**, host omitido
  por completo (sin regla ni 503 expuesto); no se emite backend HTTP ni se sirve
  el host sin la semántica SNI. Mensaje: ingress-nginx selecciona backend por SNI sin terminar
  TLS y exige `--enable-ssl-passthrough`; EQProxy no enruta TLS por SNI.
- `ssl-passthrough: "false"` → **informativo**, el host sigue el camino HTTP
  normal; no se rechaza.
- Cualquier otro valor (`"yes"`, etc.) → **rechazado**, host bloqueado; no es un
  no-op silencioso.

El bloqueo cubre **todos los Ingress que comparten host**: si uno pide
passthrough verdadero, el host entero se omite del TOML y no se enruta a
ningún backend, aunque otro Ingress limpio declare el mismo host. Se conserva
el diagnóstico de las demás anotaciones, snippets incluidos.

### UDP y TCP de ConfigMap

`udp-services` se conserva como lista de `(puerto, namespace/servicio:puerto)`:

- Cada entrada **se nombra individualmente** en el informe con puerto, contexto
  y destino; no se emite ningún listener TCP como si fuera UDP.
- Entrada sin `namespace/servicio` (`bad: no-namespace`) o puerto inválido →
  **rechazada** con el valor.
- Alternativa documentada: proxy UDP independiente (p. ej. HAProxy en modo
  `udp`) o exponer el servicio fuera de EQProxy. **HTTP/3 usa QUIC/UDP como
  servidor, no reenvía datagramas UDP arbitrarios**.

`tcp-services` válido (`9000: default/tcp-app:9000`) sigue generando
`[listener.tcp_9000]` con backend `tcp-app_9000`; el TOML generado por el
fixture I-06 pasa `config validate`.

### Alternativa TCP con TLS real

Configuración real:

```toml
[listener.tunnel]
listen = "127.0.0.1:29920"
mode = "tcp"
backend = "tls"
[backend.tls]
server = "127.0.0.1:<backend>"
```

Backend TLS real con certificado autofirmado CN `localhost`; cliente Python
`ssl` con `cafile` verifica el certificado **del backend**, no el de EQProxy.
Resultado en Netcup amd64 y Oracle arm64:

```json
{"case":"tcp_tls_tunnel","backend_cert_cn":"localhost",
 "payload":"hello-from-tls-backend","tls_version":null}
```

Esto demuestra un túnel TCP a un backend **fijo** sin terminación TLS. No
reproduce selección de backend por SNI, terminación compartida ni el
comportamiento de un controller; para esos casos se mantiene un componente que
sí haga enrutamiento SNI.

## Matriz de importación I-06

Manifiesto `eqproxy-config/tests/fixtures/ingress-i06.yaml`: dos hosts passthrough
(true/false), uno inválido, un Ingress limpio, `tcp-services` válido y tres
entradas UDP (dos válidas, una sin namespace).

```text
eqproxy config import ... --input ingress-i06.yaml
  exit 2; 3 converted, 0 degraded, 5 with notes, 5 rejected
  generated TOML is valid
eqproxy config validate /tmp/i06.toml
  config OK: 2 listener(s), 2 backend(s)
```

Contenido relevante:

- `[listener.tcp_9000]` → `tcp-app_9000` (TCP conservado).
- `normal.example.test` → backend `normal_8080` (false no rechaza).
- `pass.example.test` e `invalid.example.test` → **ausentes del TOML** (sin ruta ni fallback), con diagnóstico y host bloqueado.
- UDP 53/8125 → aviso por entrada; no hay listener UDP.
- `bad: no-namespace` → rechazado.
- Test de regresión: `i06_passthrough_and_udp_are_rejected_with_context_and_tcp_still_converts`.

## Remanentes I-04

### HTTP/3 — causa del 502 y matriz

El 502 inicial **no era del producto**: el puerto 29900 seguía ocupado por un
proceso EQProxy de un intento anterior que había fallado antes de su limpieza.
El log mostraba `could not connect to 127.0.0.1:64424` mientras el TOML nuevo
apuntaba a otro puerto. Tras identificar y terminar el proceso obsoleto, el
mismo cliente y fixture devolvieron **200** con 1 byte y corte por timeout.

Matriz con `aioquic` (cliente H3 real), certificado autofirmado y backend HTTP
real, binarios finales Netcup `0c8c4fec594ed92b873c199ad12f2a297be6bf364da888ee6d40210f8364c293`
y Oracle `362371c473e73d121f56cb7fe91a8da976b757c6f60f50d3fe5a25a8dd617cae`:

| Caso H3 | Netcup amd64 | Oracle arm64 |
|---|---|---|
| read 200 ms, 1 byte + pausa | **200**, 1 byte, **reset en 220 ms** | **200**, **reset en 216 ms** |
| buffer 1024, cabecera 3000 | **502**, sin body | **502**, sin body |
| buffer normal | **200**, `ok` | **200**, `ok` |
| IP confiable + ACL | **200**, `xff=203.0.113.9` | **200**, igual |
| spoof no confiable | **403** | **403** |
| cadena recursiva | **403** | **403** |
| send timeout | **reset 258 en 718 ms**, 3.735.552 bytes de DATA | **reset 258 en 750 ms**, 4.014.080 bytes |

El `sent_bytes=0` original era un **error del harness**, no del producto:
`H3Connection.send_data()` exige `end_stream` y el TypeError se tragaba; al
pasar `end_stream=False` el cliente envió megabytes. El backend no leía, la
escritura quedó pendiente y el stream terminó con reset 258 tras el plazo. No
se probó el caso de progreso dentro del plazo; queda **NOT EXECUTED**.

### Precedencia por ruta — BLOQUEADA

Sigue siendo por listener; el importador conserva el primer valor y emite
revisión. No se presenta como paridad por ruta y queda pendiente.

## Auditorías (código final I-06)

- **Veyra: ACCEPTED**, `.veyra/evidence/20261211T203500Z/report.md`;
  `cargo test` **OK en 494,4 s**, `dylint` OK, audit/deny/nextest/llvm-cov,
  semver y veyra-e2e OK.
- **Rust Audit: PASS**, exit 0, `report/rust-audit-20261211-214655.md`:
  6 baseline revisados, 0 nuevos, 0 extra, 0 stale.
- **Dylint: PASS** (incluido en Veyra; reparación 6.4/nightly conservada).
- **`cargo test --workspace`: exit 0**, 44 binarios OK, 0 fallos.
- **geiger: INCONCLUSIVE**, no PASS.

### H3 send: progreso dentro del plazo

Backend HTTP real que lee el body y responde `200 ok:131072`; cliente aioquic
sube 131072 bytes con `end_stream` en el último DATA:

| Host | Estado | Body | Reset | Tiempo |
|---|---|---|---|---|
| macOS arm64 (release local) | **200** | `ok:131072` | — | **206 ms** |
| Netcup amd64 | **200** | `ok:131072` | — | **183 ms** |
| Oracle arm64 | **200** | `ok:131072` | — | **184 ms** |

La causa del timeout Oracle era el **harness**: enviaba DATA inmediatamente tras
HEADERS, antes de que el control H3/QUIC estuviera listo; con 150 ms de espera
el mismo backend y binario responden 200. Es un fallo del cliente de prueba, no
del producto. El `backend_send_timeout` del caso de contrapresión es 200 ms; el
control de progreso usa 2 s y completa en <0,21 s.

### I-06 catch-all (binarios finales)

Importado el fixture I-06 y sustituidos el listener y el backend por direcciones
reales; peticiones con `Host`:

| Host | Netcup | Oracle | Backend |
|---|---|---|---|
| `pass.example.test` (true) | **503** | **503** | **no recibe** |
| `invalid.example.test` | **503** | **503** | **no recibe** |
| `normal.example.test` | **200** | **200** | recibe |

Los hosts rechazados tienen regla local 503; no caen al backend por defecto.
Hash Netcup/Oracle de esta pasada: `0c8c4fec…`/`362371c4…`.

## Raw evidence

- `docs/evidence/v0103-i06/i06.toml`, `i06.md`, `i06.log`
- `docs/evidence/v0103-i06/h2-matrix.json`
- `docs/evidence/v0103-i06/h3-matrix.json`
- `docs/evidence/v0103-i06/tcp-tls.json`
- `docs/evidence/v0103-i06/h3-502-stale.log` (old port/backend mismatch)

## H3 reset: atribución temporal pendiente

El reset 258 con `backend_send_timeout = "200ms"` se observó tras enviar
3.735.552 B (Netcup) y 4.014.080 B (Oracle), con 718/750 ms de duración total.
No se registraron timestamps monotónicos del último avance de escritura al
backend ni del instante del reset; los bytes y el tiempo total no identifican
el reloj. Por tanto la causa temporal exacta sigue **abierta**, aunque el
control positivo de progreso (200 con 131072 B) está confirmado en las tres
máquinas. El timeout Oracle anterior de progreso era el harness (DATA antes del
control H3), no el producto.
