# I-04 — precedencia por ruta: verificación final

Binarios nativos finales:

- macOS arm64: `6b81ed78e5f6f733064b88b681c2bcb45134d2a184a68a6807c0f63e9423f870`
- Netcup amd64: `56138d90835bbb291bc611c35437e7b5deb65401f52dd597948a4b3c251691c0`
- Oracle arm64: `2862588aed4315fd7042b8da6759547a36e05d046c70da626ff80bb923b293cf`

Backends HTTP reales en Python, mismo listener por binario. Evidencia cruda en
`docs/evidence/v0103-i04-final/`.

| Campo | Protocolo | macOS | Netcup | Oracle | Resultado |
|---|---|---|---|---|---|
| connect-timeout | HTTP/1 | sí (1,0 s vs 7,0 s) | sí (1,0/7,0) | sí (1,0/7,0) | `/fast` 502 a 1 s; `/slow` 502 a 7 s |
| read-timeout | HTTP/1 | sí (504 vs 200) | sí | sí | backend 2 s, fast 1 s → 504; slow 5 s → 200 |
| send-timeout | HTTP/1 | parcial (fast ~1 s, slow sin respuesta) | parcial (ambos reset) | parcial (ambos reset) | respuesta final no capturada; no se declara PASS |
| buffer de cabecera | HTTP/1 | sí (502 vs 200) | sí | sí | cabecera 3000 B, buffer 1024 → 502; 4096 → 200 |
| herencia global + override | HTTP/1 | sí | sí | sí | listener 5 s; fast 1 s → 504; slow hereda 5 s → 200 |
| keep-alive sucesivo | HTTP/1 | sí | sí | sí | fast 200, slow big 200, fast big 502 en la misma conexión |
| streams concurrentes read | HTTP/2 (h2c, una conexión) | sí | sí | sí | stream fast 504, stream slow 200, sin contaminación |
| streams concurrentes read | HTTP/3 (una conexión QUIC) | sí | sí | sí | fast 504, slow 200, sin contaminación |
| buffer concurrente | HTTP/2 | sí (`local-h2-buffer.json`) | NOT EXECUTED | NOT EXECUTED | fast 502, slow 200 |
| buffer concurrente | HTTP/3 | sí (`local-h3-buffer.json`) | NOT EXECUTED | NOT EXECUTED | fast 502, slow 200 |
| send concurrente | HTTP/2 | intento sin respuesta legible (`h2_send` vacío) | NOT EXECUTED | NOT EXECUTED | no PASS |

H2/H3 usan la misma conexión y dos rutas con `backend_read_timeout` distinto;
el fast expira a 1 s y el slow completa a 2 s con 5 s. Resultados Netcup/Oracle
guardados en `*-h2.json` y `*-h3.json`.

`proxy-connect-timeout` aplica en HTTP/1/2/3 al dial; `read`/`send` y el buffer
de cabecera se aplican por petición/stream a través del motor HTTP/1 compartido.

**No ejecutado / límite:** la respuesta final del send bajo contrapresión no se
capturó (reset); no se presenta como PASS. El send H2 concurrente no devolvió
estado ni reset legible (`{}`). El buffer H2/H3 sólo se ejecutó en macOS; en
Netcup/Oracle no se repitió. No hay pruebas por campo en HTTP/3 para
connect/send separados de read/buffer; los streams H3 sí cubren read y buffer
por ruta en local.

## Actualización — H2/H3 por campo en Netcup y Oracle

Las filas `NOT EXECUTED` de buffer/send H2/H3 en Netcup y Oracle se ejecutaron
el 2026-12-14 con un binario final distinto (árbol sin commit) y el arnés
[`../v0103-i04-h2h3/README.md`](../v0103-i04-h2h3/README.md). Resultado:
buffer H2/H3 **PASS** (502/200 en las dos máquinas) y send H2/H3 **PASS** por
orden de resets por stream (1 s antes que 3 s, sin 504 legible; stream sano
200). El send H1 conserva la limitación histórica de respuesta final no
capturada.

La ejecución descubrió y corrigió dos defectos reales en el relay H2/H3:
el límite global de cabecera se reaplicaba sobre el override de ruta, y el
bucle H3 podía preemptar el plazo de send de la ruta. Detalle y hashes en la
evidencia nueva. Las filas H2/H3 de la tabla anterior quedan **sustituidas**
por esa ejecución; no se reescribe el resto de la evidencia histórica.

La revisión de cierre (2026-12-14) corrigió además que el relay H2/H3 usara
`max_head_bytes` (límite de petición) como cota de respuesta; ahora usa una
cota propia de 1 MiB y la decisión efectiva sigue en el motor HTTP/1. La
independencia petición/respuesta se comprueba en H1, H2 y H3; ver
`../v0103-i04-h2h3/README.md`.
