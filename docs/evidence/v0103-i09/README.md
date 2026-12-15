# I-09 — frontera Kubernetes: superficies

Comprobación con el binario real; fecha 2026-12-11.

| Superficie | Archivo / ruta | Declaración | Comprobación |
|---|---|---|---|
| README | `README.md` (Kubernetes boundary) | importa ficheros; no controller; exportar/importar/revisar/validar/recargar | texto presente; enlaza la guía |
| Informe del importador | `eqproxy-config/src/import/report.rs` | bloque `Frontera Kubernetes` sólo para `Source::Ingress` | import exit 0 y exit 2 con aviso (abajo) |
| Guía I-08 | `docs/ingress-nginx-migration-guide.md` | no controller, sin watch/reconciliación, bucle manual y recarga | texto y comandos reales |
| Sitio | `Web ExyonQ/site/docs/eqproxy/migration/04-ingress-nginx.md` → `https://eqproxy.dev/migration/ingress-nginx/` | no controller, no watch, no reconciliación; bucle del operador | fuente editada; `build-docs.py` genera HTML con el bloque; **NOT PUBLISHED** |
| KNOWN_GAPS | `KNOWN_GAPS.md` | controller no soportado; bucle del operador | texto presente |

## CLI real

```bash
eqproxy config import --from ingress --input eqproxy-config/tests/fixtures/ingress-list.yaml \
  --output /tmp/i09.toml --report /tmp/i09-report.md
# exit 0; el informe contiene «Frontera Kubernetes» (línea 4)
```

```bash
eqproxy config import --from ingress --input /tmp/i09-reject.yaml \
  --output /tmp/i09-reject.toml --report /tmp/i09-reject.md
# exit 2; sin TOML; el informe contiene «Frontera Kubernetes» (línea 4)
```

Los informes son Markdown; `config import` no expone un segundo formato de
informe. Crudos en este directorio.

## Sitio

La fuente está fuera del repositorio EQProxy, en
`/Volumes/Lexar/Cursor/Web ExyonQ/site/docs/eqproxy/migration/04-ingress-nginx.md`.
Se insertó el bloque y se regeneró `site/dist-docs/.../index.html` localmente.
No se desplegó. Detalle en `docs/site-ingress-nginx-boundary.md`.

## Búsqueda reproducible

`rg` sobre las superficies; salida en `surface-search.txt`. No hay afirmaciones
contradictorias de reconciliación/watch en las superficies editables. El sitio
no se puede editar desde este workspace y queda pendiente de publicar el
borrador.
