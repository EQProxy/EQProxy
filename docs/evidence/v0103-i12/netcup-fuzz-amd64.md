# Campaña fuzz `config_import` en Netcup amd64

Fecha: 2026-12-13. Código final de I-12, corpus existente, herramientas de
`/root/.cargo`. Sin commit, push, tag, release ni cambios de servicio.

## Entrada y binario

- Árbol copiado a `/tmp/i12-eqproxy` desde el workspace final.
- `fuzz/fuzz_targets/config_import.rs`:
  `dd98484b363aa1dd10bbfda6ab9fee550737ea7288f190ddb9f2f3cc6efc5631`
- `fuzz/Cargo.toml`:
  `baf1362a90d63714607491a47f117b3a3ce5bada1643cf6fbb165ff4ed20514b`
- `fuzz/Cargo.lock`:
  `d95a8df9e595f699e920bc18427f4c0f879946946a03c001d6a9ff31f0fba70a`
- Corpus: **6.897 ficheros** (incluye las 26 semillas `ingress-hostile-*` y
  el corpus de trabajo); el tar de macOS añadió ficheros AppleDouble `._*` que
  se eliminaron antes de la campaña (6.897 reales).
- Build: `cargo +nightly fuzz build config_import`, **6m 01s**, exit 0.
- Binario fuzz:
  `359143f0fcbac1914de3b07d8d315c789586e47c1c63d673d4be2c03a55128f6`.

## Toolchain y arquitectura

```text
Linux v2202606373957475879 6.8.0-147-generic #147-Ubuntu SMP PREEMPT_DYNAMIC ... x86_64
rustc 1.100.0 (0ef1bc386 2026-11-09)          # stable, del PATH
cargo 1.100.0 (3acc79c0c 2026-11-05)
cargo 1.100.0-nightly (3c0b53475 2026-09-04)  # usado con +nightly
cargo-fuzz 0.13.2
```

## Campaña

Comando exacto, en `/tmp/i12-eqproxy`:

```bash
PATH=/root/.cargo/bin:$PATH \
cargo +nightly fuzz run config_import -- \
  -max_total_time=60 -print_final_stats=1 -max_len=65536 -rss_limit_mb=2048
```

- Duración de pared: **62 s** (`start=1797196683`, `end=1797196745`);
  libFuzzer informa **61 s**.
- Ejecuciones: **32.850** (`average_exec_per_sec: 538`).
- Unidades nuevas: 300; RSS pico: **871 MB**.
- Exit code: **0**; sin `panic`, cuelgue ni fallo ASan.
- Sin artefactos nuevos en `fuzz/artifacts/config_import` antes de borrar el
  directorio temporal.

### Límite de 64 KiB

`-max_len=65536` y el target recortan a 64 KiB. La semilla mayor del corpus es
**70.285 B**, así que en esta campaña se procesó **truncada**, no completa. No
se declara fuzzed la cola descartada; el replay separado la pasa completa y
termina en negativa normal. El corpus efectivo se mantuvo por debajo del cap
para las semillas pequeñas.

## Servicios y espacio

Antes y después de la campaña, sin reinicios:

```text
docker:active  containerd:active
exyonq:inactive  eqproxy:inactive  nginx:inactive
apache2:failed  apt-daily:failed  exyonq-healthcheck:failed  mariadb:failed
```

Son los mismos estados previos; no se reinició ni habilitó nada. Los procesos
`eqproxy run` existentes siguieron activos.

- Antes: 155 G usados, 328 G libres, 33 %; inodos 7 %.
- Tras compilar/ejecutar y borrar `/tmp/i12-eqproxy`: **155 G usados, 328 G
  libres, 33 %**; inodos 7 %. El temporal propio se eliminó.

## Logs

- `fuzz-netcup-amd64.log`
- `fuzz-netcup-amd64-meta.txt`
- `fuzz-netcup-amd64-build.log`
