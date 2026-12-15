# Netcup — limpieza segura de artefactos de build

Fecha: 2026-12-13, a petición del propietario. Solo artefactos de compilación
`target/`; no se borraron fuentes, evidencias, backups, logs, volúmenes,
imágenes, contenedores ni servicios.

## Antes / después

| Métrica | Antes | Después |
|---|---:|---:|
| `/dev/vda3` usado | 485 G | **155 G** |
| Disponible | **0 B** | **328 G** |
| Uso | 100 % | **33 %** |
| Inodos usados | 9 % | **7 %** |

Inventario previo: `netcup-cleanup-before.txt`; estado posterior:
`netcup-cleanup-after.txt`.

## Qué se retiró

**54 directorios `target/`** de compilación Cargo (salida regenerable), entre
ellos los mayores:

- `/root/ol04-probe/target` (70 G)
- `/root/exyonq-ip82/target` (45 G)
- `/tmp/exy132-src/target` (16 G)
- `/tmp/eqproxy-0101/target` (14 G)
- `/root/exyonq-ol04-b383e3d/target` (14 G)
- `/root/exyonq-verify-4e2c07c/target` (12 G)
- `/tmp/exy-w0-final/target` (11 G)

También targets menores de `/root/campaign/*`, `/tmp/*` y árboles de auditoría.
Las fuentes, `Cargo.toml`, `docs/` y evidencias de esos árboles permanecen; solo
se perdió la caché de compilación.

## Qué se conservó

- Los procesos `eqproxy run` de `/root/eqproxy-trf` (siguen vivos; su `target/` ya no existía y no se tocó el proceso).
- `/opt/eqproxy-test/bin/eqproxy` y `/opt/eqproxy-prod/eqproxy.toml`.
- Árboles fuente, documentación y evidencia.
- Docker: imágenes, volúmenes, contenedores y build cache **intactos**; no se
  ejecutó `docker system prune` ni ningún `prune`.
- Journal, logs, backups y `/tmp` no-target intactos.
- No se reinició ningún servicio.

## Incidente corregido

El filtro `*/vendor/*` no cubrió cuatro directorios de **código fuente** de la
crate `cc` que se llaman `src/target`:

- `/root/.cargo/registry/src/.../cc-1.8.0/src/target`
- `/root/.cargo/registry/src/.../cc-1.10.0/src/target`
- `/root/.cargo/registry/src/.../cc-1.2.65/src/target`
- `/root/p14ub-linux-t3/work/cargo-home/registry/src/.../cc-1.4.3/src/target`

No son artefactos de build. Se restauraron exactamente desde los `.crate`
correspondientes de la caché de Cargo y se verificó que `src/target` existe en
los cuatro. No afecta a fuentes de EQProxy ni a evidencia.

## Comprobación posterior

- `df`: **328 G disponibles**, 33 %.
- Inodos: 7 %.
- `eqproxy run` del servicio y de los cinco procesos trf: siguen activos.
- Fallos de servicios (`apache2`, `apt-daily`, `exyonq-healthcheck`, `mariadb`)
  son **previos** y no se tocaron.
- `cargo 1.100.0`, nightly `1.100.0-nightly` y `cargo-fuzz 0.13.2` disponibles
  en `/root/.cargo/bin`; ya hay espacio para compilar.
- El fuzz amd64 **no se ha ejecutado** en esta limpieza; queda como campaña
  pendiente si se solicita.
