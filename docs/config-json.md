# Contrato JSON de diagnósticos (`--json`)

`eqproxy config validate|explain|diff|import --json` escribe **un único objeto
JSON en stdout** y nada más en stdout. Los avisos y los errores viajan dentro
del objeto; en modo `--json` los mensajes humanos (avisos, resumen, informe
Markdown, traza) no se mezclan con stdout ni se imprimen en stderr.

> **Inestable hasta 1.0.** El contrato puede cambiar entre versiones menores.
> Cada informe lleva `"schema_version": 1`; un cambio incompatible incrementa
> ese número. El esquema publicado es
> [`config-json.schema.json`](config-json.schema.json) (JSON Schema draft
> 2020-12) y cubre los cuatro comandos.

## Reglas comunes

| Campo | Tipo | Significado |
|---|---|---|
| `schema_version` | entero | Versión del contrato JSON (hoy `1`). |
| `command` | cadena | `config.validate`, `config.explain`, `config.diff` o `config.import`. |
| `ok` | booleano | `true` solo cuando el comando termina con éxito (código de salida 0). |
| `errors` | array | Errores; en validación/explain/diff son `ConfigError::to_json()`; en importaciones fallidas o errores de ejecución, un objeto con el mismo formato plano y solo `cause` poblado. |
| `warnings` | array de cadenas | Avisos de validación (reglas inalcanzables, split con peso 0, listener sin TLS, …). |

Los errores de configuración usan claves planas, siempre presentes (null si no
aplica): `code`, `file`, `line`, `column`, `field`, `cause`, `example`.
`code` es el código estable del contrato de errores (`docs/config-errors.md`
en la línea de trabajo de D-02/D-07); `null` identifica un fallo que no es un
`ConfigError` (argumento inválido, resolución inconsistente).

El orden de las claves es estable: los objetos generados con `serde_json`
salen con claves ordenadas y los structs en el orden de declaración. Las
listas mantienen el orden del fichero o el orden de petición.

### Códigos de salida (sin cambios respecto al modo texto)

| Comando | 0 | 1 | 2 |
|---|---|---|---|
| `config validate` | configuración válida y resoluble | inválida, ilegible o no resoluble | — |
| `config explain` | decisión simulada | configuración inválida, listener desconocido, argumento inválido | — |
| `config diff` | informe con o sin diferencias | un lado no carga, no valida o no resuelve; `--journey` mal formado | — |
| `config import` | conversión limpia | entrada ilegible, conversión fallida o destino no escribible | directivas rechazadas o degradadas (el TOML escrito sigue siendo válido) |

## `config validate --json`

```json
{
  "schema_version": 1,
  "command": "config.validate",
  "ok": false,
  "file": "/tmp/bad.toml",
  "errors": [
    {
      "code": "E_BACKEND",
      "file": "/tmp/bad.toml",
      "line": 4,
      "column": 1,
      "field": "listener.web.backend",
      "cause": "backend \"missing\" does not exist",
      "example": "backend = \"missing\" requires a [backend.missing] section with server = \"127.0.0.1:9000\""
    }
  ],
  "warnings": []
}
```

`ok` es `true` solo si la configuración pasa el mismo gate que el modo texto
(errores semánticos, resolución, regla de cero listeners y plano de
administración). Un error del gate posterior a la validación aparece como
objeto de error con `code: null` y el mismo `cause` que el modo texto.

## `config explain --json`

Claves de éxito: `request`, `listener`, `rules`, `decision`, `backend`,
`timeouts`, `timeout_on_fire`, `http3`, `compression`, `local_response`,
`maps`, además de las comunes. En fallo, el informe solo lleva las comunes,
`file` y `errors`.

- `request`: `method`, `host`, `path`, `client_ip`, `headers` (`[{name, value}]`).
- `listener`: `name`, `listen`, `mode`, `maxconn`, `tls` (booleano o
  `{enabled, sni[]}`), `location` (cabecera `[listener.<name>]`).
- `rules`: una entrada por regla en orden: `index`, `name`, `location`
  (cabecera `[[listener.<name>.rules]]`), `matched` (solo la ganadora),
  `evaluated` (`false` para las reglas posteriores a la primera coincidencia),
  `failed_predicate` (el predicado que falló; `null` si coincidió o no se
  evaluó) y `action` (resumen de la acción si coincidió).
- `decision`: `kind` (`rule`, `default_backend`, `default_response`,
  `default_redirect`, `no_fallback`), `summary`, `rule` (`{index, name,
  location}`), `location` (regla ganadora o origen del fallback), `action`,
  `action_headers`, `backend`, `backend_location`, `pool`
  (`{balance, servers, all_backups, slow_start_ms}`) y `chosen_server`.
- `backend`: hechos del backend simulado (`name`, `location`, `balance`,
  `servers` con `state` `UP(initial)|DOWN(initial)|UNRESOLVED(dns)`, `tls`,
  `proxy_protocol`, `health_check`, `affinity`, `all_backups`,
  `slow_start_ms`, `queue`, `retries`); `null` si la acción es local.
- `timeouts` y `timeout_on_fire`: los mismos hechos que imprime el texto, en
  milisegundos y como cadena accionable.

Detalle del texto, ubicaciones y clasificación de journeys:
[`config-explain.md`](config-explain.md).

## `config diff --json`

```json
{
  "schema_version": 1,
  "command": "config.diff",
  "ok": true,
  "left": "baseline.toml",
  "right": "eqproxy.toml",
  "warnings": [],
  "errors": [],
  "changes": ["+ backend \"tls_origin\" (only in right)"],
  "traffic": {
    "listeners": [],
    "backends": []
  },
  "journeys": []
}
```

- `changes`: las líneas del diff de configuración (`+`, `-`, `~`), la misma
  lista que imprime el texto antes de `traffic diff:`.
- `traffic.listeners`: solo listeners afectados; `status`
  (`added|removed|changed`), `rules_added`/`rules_removed`
  (`{index, name, summary}`), `rules_changed` (`{name, from, to,
  weight_only, split_weights?}`), `default_change` (si cambia),
  `tls_changes`, `limit_changes`, `timeout_changes` (cada una
  `{field, from, to}`).
- `traffic.backends`: solo backends afectados; `status`, `referenced_by`,
  `servers_added`/`servers_removed` (`{addr, weight, backup, priority}`),
  `servers_changed` (`{addr, field, from, to, weight_only}`),
  `pool_changes` y `tls_changes`.
- `journeys`: una entrada por petición de `--journey` y listener:
  `name`, `listener`, `method`, `path`, `host`, `headers`,
  `classification` (`unchanged|changed`), `old` y `new`
  (`{rule, rule_index, action, backend}` o `null` si el listener no existe en
  ese lado). La clasificación compara regla, acción y backend, no el índice
  (insertar una regla antes de otra no cambia el tráfico).

Un cambio que solo mueve los pesos de un `split` aparece con
`weight_only: true` y `split_weights: {from[], to[]}`; un cambio de peso de
un servidor aparece en `servers_changed` con `field: "weight"` y
`weight_only: true`.

## `config import --json`

```json
{
  "schema_version": 1,
  "command": "config.import",
  "ok": true,
  "exit_code": 0,
  "source": "nginx",
  "input": "nginx.conf",
  "output": "eqproxy.toml",
  "counts": {"seen": 4, "converted": 3, "review": 1, "rejected": 0, "ignored": 0},
  "degraded": [],
  "trace": {
    "walked": 5,
    "entries": [
      {"context": "server example.test", "directive": "listen 80", "severity": "done", "units": 1, "message": "..."}
    ]
  },
  "errors": []
}
```

- `exit_code` repite el código de salida dentro del informe: `0` limpio,
  `2` con directivas rechazadas o degradadas, `1` error de entrada o de
  ejecución (no se escribe nada). `ok` es `true` solo con `exit_code: 0`.
- `counts`: `seen`, `converted`, `review`, `rejected`, `ignored`; `null`
  cuando no hubo `Outcome`.
- `degraded`: directivas convertidas con menos seguridad que la declarada.
- `trace`: `{walked, entries}`; cada entrada es
  `{context, directive, severity, units, message}` con `severity` en
  `done|info|review|degraded|gap|rejected`. `walked` es la suma de `units`.
  El `--json` siempre incluye la traza; en modo texto se imprime con
  `--explain` después del informe y el veredicto, una línea por entrada:
  `[severity] context: directive -> message`.
- Si el fichero `--report` está indicado, el informe Markdown se escribe en
  ese fichero también en modo `--json`; nunca se mezcla con stdout.
- En fallo, `counts` y `trace` son `null` y `errors[0].cause` nombra la
  causa (por ejemplo `error: cannot read <ruta>: ...`).

## `--json` y round-trip

La salida se genera con `serde_json` y se puede volver a parsear y serializar
sin pérdida: los tests recortan la salida del binario, la parsean, comprueban
claves y valores, la serializan de nuevo y verifican que el segundo parseo es
igual al primero. El test de esquema recorre las cuatro salidas reales y exige
que cada clave de nivel superior emitida esté declarada en
[`config-json.schema.json`](config-json.schema.json).

## Límites conocidos

- El contrato es inestable antes de 1.0; solo `schema_version` promete
  detección de cambios incompatibles.
- `config explain --json` no emite `errors` en éxito (el campo es exclusivo
  del informe de fallo), igual que `validate` no emite hechos de una
  configuración válida.
- Las claves de `traffic` que no aplican se emiten como listas vacías u
  omitidas según el esquema (`default_change` y `split_weights` se omiten
  cuando no existen).
