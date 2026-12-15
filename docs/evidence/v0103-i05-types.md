# I-05 — tipos YAML, valores string y remanentes I-04

## I-05 — CERRADO

El parser YAML del importador ya distingue el **tipo YAML** del contenido:

- `Scalar` = cadena YAML (con o sin comillas).
- `Bool` = `true`/`false` sin comillas.
- `Number` = número plano (entero o decimal simple).
- `Null` = `null`/`~`.
- `Seq`/`Map` = listas y mapas.

`.text()` sigue devolviendo el texto para los usos internos, pero
`is_kubernetes_string()`/`yaml_kind()` permiten al importador de ingress-nginx
rechazar lo que Kubernetes no acepta en `metadata.annotations`/ConfigMap
`data` sin convertirlo silenciosamente. El valor original se conserva con
`display()` (con `[a, b]` y `{k: v}` para listas/mapas), sin usar `text()`
vacío.

Pruebas de parser en `eqproxy-config/src/import/yaml.rs`
(`typed_scalar_tests`): plain `true` → `Bool`, `"true"` → `Scalar`, `10` →
`Number`, `"10"` → `Scalar`, `5m` → `Scalar`, `null` → `Null`, lista/mapa
conservan su forma.

Matriz CLI real (`eqproxy config import` + `config validate`) sobre
`eqproxy-config/tests/fixtures/ingress-types-i05.yaml`:

| Entrada | Resultado |
|---|---|
| `proxy-connect-timeout: null` (ConfigMap data) | **revisar**, `valor YAML null`, no se emite |
| `proxy-read-timeout: true` (ConfigMap data) | **revisar**, `valor YAML boolean`, no se emite |
| `whitelist-source-range: [10.0.0.0/8]` (data) | **revisar**, `valor YAML sequence`, no se emite |
| `custom-http-errors: {404: 503}` (data) | **revisar**, `valor YAML map`, no se emite |
| `enable-cors: true` (annotation, sin comillas) | **revisar**, `valor YAML boolean`, no se convierte |
| `nginx…/proxy-read-timeout: "10"` | **convertida** a `backend_read_timeout = "10s"` |
| `nginx…/proxy-send-timeout: "5m"` | **revisar**: los timeouts proxy son segundos enteros; no se emite |
| ConfigMap `proxy-send-timeout: "5m"` | **revisar**, no se emite (no se convierte a 300 s) |
| `ssl-session-timeout: "5m"` | **revisar** (clave sin equivalente); se conserva el valor, no se emite |
| `custom-http-errors: "404,503"` | **revisar** por falta de página de error legible; no se inventan códigos |
| `whitelist-source-range: "10.0.0.0/8,not-a-cidr"` | **revisar** con valor inválido; regla **fail-closed** `0.0.0.0/32, ::/128` |
| `proxy-body-size: "1m"` | **convertida** `max_body_bytes = 1048576` |
| `proxy-buffer-size: "16k"` | **convertida** `response_head_bytes = 16384` |
| `0`, overflow y buffer fuera de rango | **revisar**, sin campo en TOML |

El import terminó con **7 convertidas, 0 degradadas, 13 con aviso, 0
rechazadas** y `config validate` → **OK**. El test de regresión
`typed_yaml_and_invalid_values_are_reported_without_invalid_toml` comprueba el
informe, la ausencia de `300s`, la ausencia de booleanos en TOML y que el TOML
generado parsea y valida. `zero_overflow_and_out_of_range_values_are_reviewed_not_emitted`
cubre `0`, overflow y buffer fuera de rango.

Cero: para `proxy-connect/read/send-timeout` **cero no se convierte**. EQProxy
`0s` significa desactivado y no se asume que ese sea el cero de ingress-nginx;
se revisa. Para `proxy-body-size`, `0` sí significa ilimitado, que es la
semántica de esa clave.

## Remanentes I-04

### HTTP/2: VERIFICADO

Binarios: Netcup amd64
`d2b396782b7c9f9bf2e1db0c4914a896ce96f51be651d3faa766ae9556f56157`;
Oracle arm64
`d7a76265b9a390b77d00dbd3b4c78861d236d1973deeaa09abcc22c30fbd85d6`.
Cliente `h2` real (h2c), backend HTTP/1.1 real, script `/tmp/i04_h2_arch.py`:

| Caso h2 | Netcup | Oracle |
|---|---|---|
| read 200 ms, 1 byte + pausa | `200`, 1 byte, **reset 2 en 202 ms** | `200`, 1 byte, **reset 2 en 206 ms** |
| send 200 ms, backend no lee, 8 MiB | **reset 2 en 212 ms**, 2.703.327 bytes aceptados | **reset 2 en 211 ms**, 2.785.246 bytes |
| buffer 1024, cabecera 3000 | **502**, sin body | **502**, sin body |
| buffer normal | **200**, `ok` | **200**, `ok` |
| real IP confiable + ACL | **200**, `xff=203.0.113.9` | **200**, igual |
| spoof no confiable | **403** | **403** |
| cadena recursiva con salto no confiable | **403** | **403** |

### HTTP/3: NOT EXECUTED

Intenté cliente `aioquic` contra un listener `quic = true` con certificado
autofirmado. La primera ejecución devolvió un **502 local inmediato** con
`backend opened=0`; eso no demuestra el camino de timeout ni de buffer y no se
presenta como PASS. Queda **NOT EXECUTED** hasta ajustar el cliente/QUIC y
repetir read, send, buffer e identidad. No declaro h3 validado.

### Precedencia por ruta: BLOQUEADA (limitación declarada)

La conversión sigue siendo **por listener**. El importador conserva el primer
valor y emite revisión cuando dos Ingress del mismo listener declaran valores
distintos; no sirve una semántica por ruta. Para valores distintos hacen falta
listeners separados. No se presenta como equivalencia.

## Auditorías (código final de I-05)

- **Dylint: PASS**, incluido en Veyra final (6.4 + nightly-2026-10-22).
- **Rust Audit: PASS**, exit 0, `report/rust-audit-20261208-212353.md`:
  6 baseline revisados, 0 nuevos, 0 extra, 0 stale.
- **Veyra: ACCEPTED**, `.veyra/evidence/20261208T195315Z/report.md`;
  `cargo test` 137,7 s **OK**, dylint OK, audit/deny/nextest/llvm-cov/semver/e2e
  OK. El ACCEPTED anterior (`20261208T183251Z`) queda superado por este.
- **`cargo test --workspace`: exit 0**, 44 binarios de test OK, 0 fallos.
- **geiger: INCONCLUSIVE**, no PASS (límite inferior de unsafe).

## Límites

- No commit/push/tag/release.
- Los remanentes h3 y precedencia por ruta no se cierran en este paso.
