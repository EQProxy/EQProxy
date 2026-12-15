//! Pinned ingress-nginx `ConfigMap` option inventory.
//!
//! The importer consults this registry for every key it does not translate
//! explicitly, and `docs/ingress-nginx-configmap.md` is generated from it. The
//! independent 192-name fixture is compared in both directions so the table
//! cannot silently grow, shrink or duplicate an official option.

#[cfg(test)]
use std::fmt::Write as _;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Converted,
    Review,
    Rejected,
    Untranslated,
}

impl Verdict {
    #[cfg(test)]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Converted => "convertida",
            Self::Review => "revisar",
            Self::Rejected => "rechazada",
            Self::Untranslated => "no traducida",
        }
    }
}

#[derive(Debug)]
pub(crate) struct Spec {
    pub key: &'static str,
    pub verdict: Verdict,
    pub detail: &'static str,
}

const TSV: &str = include_str!("configmap_annotations.tsv");

fn parse(text: &'static str) -> Vec<Spec> {
    let mut specs = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.splitn(3, '\t');
        let (Some(key), Some(verdict), Some(detail)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let verdict = match verdict {
            "convertida" => Verdict::Converted,
            "revisar" => Verdict::Review,
            "rechazada" => Verdict::Rejected,
            "no traducida" => Verdict::Untranslated,
            _ => continue,
        };
        if detail.is_empty() {
            continue;
        }
        specs.push(Spec {
            key,
            verdict,
            detail,
        });
    }
    specs
}

pub(crate) fn specs() -> &'static [Spec] {
    static SPECS: OnceLock<Vec<Spec>> = OnceLock::new();
    SPECS.get_or_init(|| {
        let mut specs = parse(TSV);
        specs.sort_by(|a, b| a.key.cmp(b.key));
        specs
    })
}

pub(crate) fn spec(key: &str) -> Option<&'static Spec> {
    specs().iter().find(|spec| spec.key == key)
}

#[cfg(test)]
fn registry_metadata(label: &str) -> &'static str {
    let prefix = format!("# {label}: ");
    TSV.lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or("")
}

#[cfg(test)]
#[allow(clippy::format_push_string)]
pub(crate) fn markdown() -> String {
    let mut counts = [0usize; 4];
    for spec in specs() {
        counts[spec.verdict as usize] += 1;
    }
    let mut out = String::new();
    out.push_str("# Opciones del ConfigMap de ingress-nginx: inventario de 192 claves\n\n");
    out.push_str(
        "Generado desde `eqproxy-config/src/import/configmap_annotations.tsv`, el \
         mismo registro que consulta el importador. No editar a mano.\n\n",
    );
    out.push_str(&format!(
        "- Fuente: `{}`\n\
         - Documento: `{}`\n\
         - SHA-256 del documento: `{}`\n\
         - Alcance: las **192 filas** de la tabla «Configuration options»; no encabezados, \
         enlaces ni menciones en prosa.\n\
         - Recuento: {} convertidas, {} revisar, {} rechazadas, {} no traducidas.\n\
         - Regenerar: `EQPROXY_UPDATE_CONFIGMAP_TABLE=1 cargo test -p eqproxy-config \
         import::configmap_inventory::tests::table_is_current`\n\n",
        registry_metadata("Source"),
        registry_metadata("Document"),
        registry_metadata("SHA-256"),
        counts[0],
        counts[1],
        counts[2],
        counts[3],
    ));
    out.push_str("| # | Clave | Estado | Efecto, equivalencia real y condiciones |\n");
    out.push_str("|---:|---|---|---|\n");
    for (index, spec) in specs().iter().enumerate() {
        let _ = writeln!(
            out,
            "| {} | `{}` | {} | {} |",
            index + 1,
            spec.key,
            spec.verdict.label(),
            spec.detail.replace('|', "\\|").replace('\n', " ")
        );
    }
    out.push_str("\n## Claves adicionales reconocidas por el código (fuera de las 192)\n\n");
    out.push_str("| Clave | Estado | Efecto / motivo |\n|---|---|---|\n");
    out.push_str("| `access-log` | revisar | Nombre antiguo/no tabulado: EQProxy usa `[access_log]`; revisar. |\n");
    out.push_str("| `enable-prometheus-metrics` | revisar | Alias no tabulado: EQProxy expone métricas por `[admin]`; revisar. |\n");
    out.push_str("| `max-connections` | convertida | `listener.maxconn = N` (entero > 0). Clave no incluida en la tabla oficial de 192. |\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFICIAL: &str = include_str!("../../tests/fixtures/ingress-nginx-configmap-192.txt");

    fn official() -> Vec<&'static str> {
        OFFICIAL
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    }

    #[test]
    fn registry_matches_pinned_192_in_both_directions() {
        let official = official();
        assert_eq!(official.len(), 192);
        assert_eq!(
            official
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            192,
            "official fixture must not contain duplicates"
        );
        let registry = specs();
        assert_eq!(registry.len(), 192);
        let registry_keys: std::collections::BTreeSet<&str> =
            registry.iter().map(|spec| spec.key).collect();
        assert_eq!(registry_keys.len(), 192);
        let official_keys: std::collections::BTreeSet<&str> = official.into_iter().collect();
        let missing: Vec<_> = official_keys.difference(&registry_keys).collect();
        let extra: Vec<_> = registry_keys.difference(&official_keys).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "missing={missing:?} extra={extra:?}"
        );
        for spec in registry {
            assert!(!spec.detail.trim().is_empty(), "{} has no detail", spec.key);
        }
        let converted = registry
            .iter()
            .filter(|spec| spec.verdict == Verdict::Converted)
            .count();
        assert!(
            converted >= 2,
            "the inventory must contain real conversions"
        );
    }

    #[test]
    fn table_is_current() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../docs/ingress-nginx-configmap.md");
        let generated = markdown();
        if std::env::var_os("EQPROXY_UPDATE_CONFIGMAP_TABLE").is_some() {
            std::fs::write(&path, &generated).expect("write table");
            return;
        }
        let published = std::fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "{} is missing ({err}); regenerate with \
                 EQPROXY_UPDATE_CONFIGMAP_TABLE=1 cargo test -p eqproxy-config \
                 import::configmap_inventory::tests::table_is_current",
                path.display()
            )
        });
        assert_eq!(
            published,
            generated,
            "{} is stale; regenerate with EQPROXY_UPDATE_CONFIGMAP_TABLE=1",
            path.display()
        );
    }
}
