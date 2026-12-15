# H3 send reset — atribución final

Configuración: listener H3 con `backend_send_timeout = "1s"`, `idle_timeout`
por defecto 60 s, `max_stream_duration` 0, backend TCP real que acepta y **no
lee**; cliente aioquic envía 8 MiB de DATA. EQProxy nativo bajo `strace -tt`
(traza completa en `netcup-strace.txt` / `oracle-strace.txt`).

## Cronología (Netcup amd64)

```
301399 19:31:24.307303 sendto(11, "aaaa…", 9320, MSG_NOSIGNAL, NULL, 0) = 3396
301405 19:31:25.308496 shutdown(11, SHUT_WR) = 0
```

- Último avance de escritura al backend: **19:31:24.307303**, solo 3396 de 9320
  bytes del bloque (socket lleno).
- No hay ninguna escritura al backend entre ese instante y el shutdown.
- `shutdown` al backend: **19:31:25.308496**: **1,001193 s** después.
- Plazo configurado de send: **1 s**. Idle 60 s, read no aplica (no se lee), no
  hay `max_stream_duration`.

## Cronología (Oracle arm64)

```
1306938 18:31:43.185269 sendto(11, "aaaa…", 13116, MSG_NOSIGNAL, NULL, 0) = 6279
1306939 18:31:44.186685 shutdown(11, SHUT_WR) = 0
```

- Último avance de escritura: 18:31:43.185269 (6279 de 13116 B).
- Shutdown: 18:31:44.186685, **1,001416 s** después.

## Conclusión

El reset/cierre se atribuye al **`backend_send_timeout` de 1 s**, no al idle de
60 s ni a otro plazo: el último avance de escritura queda a 1,001 s del cierre,
sin progreso intermedio, y el backend nunca leyó. No se atribuye a un reloj no
configurado.

Limitación: el cliente no recibió una respuesta H3 legible antes del cierre
(`status: null`); el reset se documenta por la traza del proceso y el socket,
no por un cuerpo de error. Los binarios usados son los mismos de I-07
(Netcup `56138d90…`, Oracle `2862588a…`).
