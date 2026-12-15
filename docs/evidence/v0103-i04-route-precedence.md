# I-04 — Precedencia por ruta: evidencia

Implementación: `RouteConfig.connect_timeout`, `backend_read_timeout`,
`backend_send_timeout` y `response_head_bytes` en schema, IR, resolución CLI y
`RouteOverrides` por `ResolvedRoute`. El importador copia la anotación a la
regla; el dataplane la aplica por petición/stream (HTTP/1, y por tanto los
streams HTTP/2 y HTTP/3 que usan el mismo motor), sin mutar el listener.

Binario final: `007d7f4440078f5c081857c25a7b729fdae9345dc191abd81843b2b69eef5e66`
(macOS arm64 release). Las pruebas de abajo se repitieron con ese binario
para read/buffer/keepalive/connect; send conserva la limitación indicada.

## Lectura por ruta (dos rutas, mismo listener)

Backend que tarda 2 s en responder. Ruta `/fast` con
`backend_read_timeout = "1s"`; ruta `/slow` con `"5s"`.

```json
{
  "fast_delay": "HTTP/1.1 504 gateway timeout",
  "slow_delay": "HTTP/1.1 200 OK"
}
```

## Buffer de cabeceras por ruta

Backend devuelve una cabecera de 3000 B. `/fast` con
`response_head_bytes = 1024`; `/slow` con `4096`.

```json
{
  "fast_big": "HTTP/1.1 502 bad gateway",
  "slow_big": "HTTP/1.1 200 OK"
}
```

## Keep-alive: la misma conexión cambia de ruta

Tres peticiones sucesivas en **una** conexión TCP:

```json
{
  "same_connection_fast_ok": "HTTP/1.1 200 OK",
  "same_connection_slow_big": "HTTP/1.1 200 OK",
  "same_connection_fast_big": "HTTP/1.1 502 bad gateway"
}
```

## Connect timeout por ruta

Backend no enrutable (`10.255.255.1:81`). `/fast` con `connect_timeout = "1s"`;
`/slow` con `"7s"`.

```json
{
  "fast_connect": ["HTTP/1.1 502 bad gateway", 1.05],
  "slow_connect": ["HTTP/1.1 502 bad gateway", 7.0]
}
```

## Send timeout por ruta (backpressure)

Backend acepta y no lee. `POST` de 2 MiB. `/fastsend` con
`backend_send_timeout = "1s"`; `/slowsend` con `"5s"`. EQProxy cortó la primera
a ~1.0 s y la segunda no terminó antes del timeout del cliente (20 s), con
reset de la conexión; no se capturó una respuesta 504 legible por el reset.
El override de send está conectado al mismo mecanismo que read/buffer; la
evidencia de respuesta final queda **parcial** y se reporta así.

## No ejecutado

- HTTP/2 y HTTP/3 con dos streams concurrentes y overrides distintos: el
  código los hereda del motor HTTP/1 por stream, pero no se ejecutó un cliente
  H2/H3 concurrente específico para esta evidencia.
- Netcup amd64 y Oracle arm64: **NOT EXECUTED** en este incremento.
