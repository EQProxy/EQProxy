//! The pinned ingress-nginx annotation inventory.
//!
//! The importer's report and `docs/ingress-nginx-annotations.md` are generated
//! from [`specs`], which is parsed from [`TSV`]. The official set is a separate
//! fixture (`tests/fixtures/ingress-nginx-annotations-117.txt`) pinned to one
//! upstream commit; a test compares both directions so a typo can neither
//! remove nor invent an official key.

#[cfg(test)]
use std::fmt::Write as _;
use std::sync::OnceLock;

/// The prefix the importer recognises as ingress-nginx.
pub(crate) const PREFIX: &str = "nginx.ingress.kubernetes.io/";

/// The four public verdicts of the inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The importer emits a real field/rule under the stated conditions.
    Converted,
    /// No complete automatic translation; read it before switching.
    Review,
    /// The importer rejects/gaps it or omits the Ingress.
    Rejected,
    /// Deliberately omitted; the effect and risk are named.
    Ignored,
}

impl Verdict {
    #[cfg(test)]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Converted => "convertida",
            Self::Review => "revisar",
            Self::Rejected => "rechazada",
            Self::Ignored => "ignorada a propósito",
        }
    }
}

/// One official annotation and its reviewed verdict.
#[derive(Debug)]
pub(crate) struct Spec {
    /// Bare key (no `nginx.ingress.kubernetes.io/` prefix).
    pub key: &'static str,
    pub verdict: Verdict,
    /// Conditions, real importer behaviour and limits.
    pub detail: &'static str,
}

impl Spec {
    /// Full annotation key as it appears in a manifest.
    #[cfg(test)]
    pub(crate) fn full_key(&self) -> String {
        format!("{PREFIX}{}", self.key)
    }
}

const TSV: &str = include_str!("ingress_annotations.tsv");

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
            "ignorada" => Verdict::Ignored,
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

/// All 117 reviewed annotations, in key order.
pub(crate) fn specs() -> &'static [Spec] {
    static SPECS: OnceLock<Vec<Spec>> = OnceLock::new();
    SPECS.get_or_init(|| {
        let mut specs = parse(TSV);
        specs.sort_by(|a, b| a.key.cmp(b.key));
        specs
    })
}

/// The spec for a bare annotation key.
pub(crate) fn spec(key: &str) -> Option<&'static Spec> {
    specs().iter().find(|spec| spec.key == key)
}

/// The count per verdict, used by the table header and tests.
#[cfg(test)]
pub(crate) fn counts() -> [usize; 4] {
    let mut counts = [0; 4];
    for spec in specs() {
        counts[spec.verdict as usize] += 1;
    }
    counts
}

/// Reads a `# Label: value` provenance line from the registry itself.
#[cfg(test)]
fn registry_metadata(label: &str) -> &'static str {
    let prefix = format!("# {label}: ");
    TSV.lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or("")
}

/// Renders the published Markdown table from the same registry the importer
/// uses. This is the only source of the file's rows.
#[cfg(test)]
#[allow(clippy::format_push_string)]
pub(crate) fn markdown() -> String {
    let counts = counts();
    let mut out = String::new();
    out.push_str("# Anotaciones de ingress-nginx: inventario de 117 claves\n\n");
    out.push_str(
        "Generado desde `eqproxy-config/src/import/ingress_annotations.tsv`, el \
         mismo registro que consulta el importador. No editar a mano.\n\n",
    );
    let _ = write!(
        out,
        "- Fuente: `{}`\n\
         - Documento: `{}`\n\
         - SHA-256 del documento: `{}`\n\
         - Alcance: las **117 filas de la tabla** del documento, no todas las \
         cadenas con aspecto de anotación del resto del texto.\n\
         - Recuento: {} convertidas, {} revisar, {} rechazadas, {} ignoradas a propósito.\n\
         - Regenerar: `EQPROXY_UPDATE_INGRESS_TABLE=1 cargo test -p eqproxy-config \
         ingress_inventory_table_is_current`\n\n",
        registry_metadata("Source"),
        registry_metadata("Document"),
        registry_metadata("SHA-256"),
        counts[Verdict::Converted as usize],
        counts[Verdict::Review as usize],
        counts[Verdict::Rejected as usize],
        counts[Verdict::Ignored as usize],
    );
    out.push_str("| # | Anotación | Veredicto | Condiciones, comportamiento real y límites |\n");
    out.push_str("|---:|---|---|---|\n");
    for (index, spec) in specs().iter().enumerate() {
        let _ = writeln!(
            out,
            "| {} | `{}` | {} | {} |",
            index + 1,
            spec.full_key(),
            spec.verdict.label(),
            spec.detail.replace('|', "\\|").replace('\n', " ")
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFICIAL: &str = include_str!("../../tests/fixtures/ingress-nginx-annotations-117.txt");

    fn official() -> Vec<&'static str> {
        OFFICIAL
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    }

    #[test]
    fn registry_matches_the_pinned_official_set_in_both_directions() {
        let official = official();
        assert_eq!(official.len(), 117, "the fixture must carry 117 rows");
        assert_eq!(
            official
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            117,
            "the official fixture must not contain duplicates"
        );
        let registry = specs();
        assert_eq!(registry.len(), 117, "the registry must carry 117 rows");
        let registry_keys: std::collections::BTreeSet<String> =
            registry.iter().map(Spec::full_key).collect();
        assert_eq!(
            registry_keys.len(),
            117,
            "the registry must not contain duplicate keys"
        );
        let official_keys: std::collections::BTreeSet<String> =
            official.iter().map(|key| (*key).to_owned()).collect();
        let missing: Vec<_> = official_keys.difference(&registry_keys).collect();
        let extra: Vec<_> = registry_keys.difference(&official_keys).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "registry/official mismatch; missing={missing:?} extra={extra:?}"
        );
        assert_eq!(counts().iter().sum::<usize>(), 117);
        for spec in registry {
            assert!(!spec.detail.trim().is_empty(), "{} has no detail", spec.key);
        }
    }

    #[test]
    fn every_official_key_has_a_verdict_and_the_four_categories_are_known() {
        for key in official() {
            let bare = key.strip_prefix(PREFIX).expect("official prefix");
            let spec = spec(bare).unwrap_or_else(|| panic!("missing verdict for {key}"));
            assert!(
                [
                    Verdict::Converted,
                    Verdict::Review,
                    Verdict::Rejected,
                    Verdict::Ignored,
                ]
                .contains(&spec.verdict),
                "{key} has an unknown verdict"
            );
            assert!(!spec.detail.is_empty(), "{key} has no explanation");
        }
    }

    #[test]
    fn ingress_inventory_table_is_current() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../docs/ingress-nginx-annotations.md");
        let generated = markdown();
        if std::env::var_os("EQPROXY_UPDATE_INGRESS_TABLE").is_some() {
            std::fs::write(&path, &generated).expect("write generated inventory table");
            return;
        }
        let published = std::fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "{} is missing ({err}); regenerate with \
                 EQPROXY_UPDATE_INGRESS_TABLE=1 cargo test -p eqproxy-config \
                 ingress_inventory_table_is_current",
                path.display()
            )
        });
        assert_eq!(
            published,
            generated,
            "{} is stale; regenerate with EQPROXY_UPDATE_INGRESS_TABLE=1 \
             cargo test -p eqproxy-config ingress_inventory_table_is_current",
            path.display()
        );
    }
}
