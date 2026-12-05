//! Key-exchange policy shared by the configuration gate and the dataplane.
//!
//! One source of truth for the accepted group names, the mode defaults and
//! the mode/list coherence rules, so the configuration gate, the CLI resolver
//! and the dataplane cannot drift from each other. This module has no TLS
//! dependency: it only names groups and validates a policy. The mapping to
//! the pinned rustls/aws-lc-rs provider lives in `eqproxy-net`.
//!
//! Scope: TLS 1.3 hybrid `X25519MLKEM768` (X25519 + ML-KEM-768). This build
//! ships no other hybrid group, and the gate rejects names it cannot really
//! negotiate instead of announcing parity.

/// Post-quantum key-exchange mode (the `pqc` configuration field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PqMode {
    /// Classical groups only: no hybrid group is offered or accepted.
    Off,
    /// Offer `X25519MLKEM768` first and keep classical fallbacks (default:
    /// the order the pinned rustls/aws-lc-rs build already uses).
    #[default]
    Prefer,
    /// Only `X25519MLKEM768`, TLS 1.3 only; a peer without it fails.
    Require,
}

impl PqMode {
    /// Every mode, in documented order.
    pub const ALL: [Self; 3] = [Self::Off, Self::Prefer, Self::Require];

    /// Configuration name (`off`, `prefer`, `require`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Prefer => "prefer",
            Self::Require => "require",
        }
    }

    /// Whether this mode offers the hybrid group at all.
    #[must_use]
    pub fn allows_hybrid(self) -> bool {
        matches!(self, Self::Prefer | Self::Require)
    }
}

/// One key-exchange group this build can really negotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KxGroupName {
    /// `X25519MLKEM768`: hybrid X25519 + ML-KEM-768 (TLS 1.3 only).
    X25519MlKem768,
    /// `X25519`.
    X25519,
    /// `secp256r1` (NIST P-256).
    Secp256r1,
    /// `secp384r1` (NIST P-384).
    Secp384r1,
}

impl KxGroupName {
    /// Every supported group, in the default preference order.
    pub const ALL: [Self; 4] = [
        Self::X25519MlKem768,
        Self::X25519,
        Self::Secp256r1,
        Self::Secp384r1,
    ];

    /// Canonical configuration name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::X25519 => "X25519",
            Self::Secp256r1 => "secp256r1",
            Self::Secp384r1 => "secp384r1",
        }
    }

    /// Whether this group is the post-quantum hybrid key exchange.
    #[must_use]
    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }

    /// Parses a configured name (case-insensitive, plus the common
    /// `P-256`/`prime256v1`/`P-384` aliases).
    ///
    ///# Errors
    ///
    ///Returns an actionable message naming the accepted groups.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x25519mlkem768" => Ok(Self::X25519MlKem768),
            "x25519" => Ok(Self::X25519),
            "secp256r1" | "p-256" | "prime256v1" => Ok(Self::Secp256r1),
            "secp384r1" | "p-384" => Ok(Self::Secp384r1),
            _ => Err(format!(
                "\"{raw}\" is not a supported key-exchange group: accepted names are \
                 X25519MLKEM768, X25519, secp256r1 and secp384r1 (this build ships no other \
                 hybrid group)"
            )),
        }
    }
}

/// Groups a mode offers when no explicit list is configured.
#[must_use]
pub fn default_groups(mode: PqMode) -> Vec<KxGroupName> {
    match mode {
        // The pinned rustls/aws-lc-rs default order: hybrid first, then the
        // classical groups TLS 1.2 and a non-ML-KEM TLS 1.3 peer fall back to.
        PqMode::Prefer => KxGroupName::ALL.to_vec(),
        PqMode::Off => vec![
            KxGroupName::X25519,
            KxGroupName::Secp256r1,
            KxGroupName::Secp384r1,
        ],
        PqMode::Require => vec![KxGroupName::X25519MlKem768],
    }
}

/// Groups a policy really offers, in preference order.
#[must_use]
pub fn effective_groups(mode: PqMode, groups: Option<&[KxGroupName]>) -> Vec<KxGroupName> {
    groups.map_or_else(|| default_groups(mode), <[KxGroupName]>::to_vec)
}

/// Validates the mode/list coherence.
///
/// An absent list uses the mode default and is always valid. An explicit list
/// must be non-empty, duplicate-free and coherent with the mode:
/// - `off`: no hybrid group;
/// - `prefer`: `X25519MLKEM768` plus at least one classical fallback;
/// - `require`: only `X25519MLKEM768` (and it must be listed).
///
///# Errors
///
///Returns an actionable message naming the field values that contradict the
///mode.
pub fn validate_groups(mode: PqMode, groups: Option<&[KxGroupName]>) -> Result<(), String> {
    let Some(groups) = groups else {
        return Ok(());
    };
    if groups.is_empty() {
        return Err(
            "groups is empty: list at least one supported group (X25519MLKEM768, X25519, \
             secp256r1, secp384r1), or remove the field to use the policy default"
                .to_owned(),
        );
    }
    let mut seen: Vec<KxGroupName> = Vec::with_capacity(groups.len());
    for group in groups {
        if seen.contains(group) {
            return Err(format!(
                "\"{}\" appears more than once in groups: the order is the preference, so a \
                 duplicate has no meaning",
                group.name()
            ));
        }
        seen.push(*group);
    }
    let hybrid = groups.iter().any(|group| group.is_hybrid());
    let classical = groups.iter().filter(|group| !group.is_hybrid()).count();
    match mode {
        PqMode::Off => {
            if hybrid {
                return Err(
                    "pqc = \"off\" cannot offer the hybrid group X25519MLKEM768: drop it from \
                     groups, or use pqc = \"prefer\""
                        .to_owned(),
                );
            }
        }
        PqMode::Prefer => {
            if !groups.contains(&KxGroupName::X25519MlKem768) {
                return Err(
                    "pqc = \"prefer\" needs the hybrid group X25519MLKEM768 in groups (list it \
                     first to prefer it), or use pqc = \"off\""
                        .to_owned(),
                );
            }
            if classical == 0 {
                return Err(
                    "pqc = \"prefer\" needs at least one classical fallback group (X25519, \
                     secp256r1 or secp384r1) so a peer without ML-KEM can still connect"
                        .to_owned(),
                );
            }
        }
        PqMode::Require => {
            if !groups.contains(&KxGroupName::X25519MlKem768) {
                return Err(
                    "pqc = \"require\" needs the hybrid group X25519MLKEM768 in groups: no \
                     other group is accepted"
                        .to_owned(),
                );
            }
            if classical > 0 {
                let name = groups
                    .iter()
                    .find(|group| !group.is_hybrid())
                    .map_or("", |group| group.name());
                return Err(format!(
                    "pqc = \"require\" accepts only the hybrid group X25519MLKEM768, but groups \
                     also lists the classical group \"{name}\": remove it, or use \
                     pqc = \"prefer\" to keep a fallback"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(names: &[&str]) -> Vec<KxGroupName> {
        names
            .iter()
            .map(|name| KxGroupName::parse(name).expect("name parses"))
            .collect()
    }

    #[test]
    fn names_are_case_insensitive_and_alias_the_nist_curves() {
        assert_eq!(
            KxGroupName::parse("x25519mlkem768").expect("hybrid"),
            KxGroupName::X25519MlKem768
        );
        assert_eq!(
            KxGroupName::parse("X25519").expect("x"),
            KxGroupName::X25519
        );
        assert_eq!(
            KxGroupName::parse("P-256").expect("p256"),
            KxGroupName::Secp256r1
        );
        assert_eq!(
            KxGroupName::parse("prime256v1").expect("prime"),
            KxGroupName::Secp256r1
        );
        assert_eq!(
            KxGroupName::parse("SecP384r1").expect("p384"),
            KxGroupName::Secp384r1
        );
        let err = KxGroupName::parse("SecP256r1MLKEM768").expect_err("unsupported hybrid");
        assert!(err.contains("not a supported key-exchange group"), "{err}");
        assert!(
            err.contains("X25519MLKEM768"),
            "the error names what is accepted"
        );
    }

    #[test]
    fn mode_defaults_are_the_documented_lists() {
        assert_eq!(
            default_groups(PqMode::Prefer),
            vec![
                KxGroupName::X25519MlKem768,
                KxGroupName::X25519,
                KxGroupName::Secp256r1,
                KxGroupName::Secp384r1
            ]
        );
        assert!(
            !default_groups(PqMode::Off)
                .iter()
                .any(|group| group.is_hybrid())
        );
        assert_eq!(
            default_groups(PqMode::Require),
            vec![KxGroupName::X25519MlKem768]
        );
    }

    #[test]
    fn absent_list_is_valid_and_resolves_to_the_mode_default() {
        for mode in PqMode::ALL {
            validate_groups(mode, None).expect("absent list");
            assert_eq!(effective_groups(mode, None), default_groups(mode));
        }
    }

    #[test]
    fn empty_duplicate_and_incoherent_lists_are_rejected() {
        let empty: Vec<KxGroupName> = Vec::new();
        let err = validate_groups(PqMode::Prefer, Some(&empty)).expect_err("empty");
        assert!(err.contains("groups is empty"), "{err}");

        let duplicate = parse_all(&["X25519MLKEM768", "X25519", "X25519"]);
        let err = validate_groups(PqMode::Prefer, Some(&duplicate)).expect_err("duplicate");
        assert!(err.contains("more than once"), "{err}");

        let off_with_hybrid = parse_all(&["X25519MLKEM768", "X25519"]);
        let err = validate_groups(PqMode::Off, Some(&off_with_hybrid)).expect_err("off hybrid");
        assert!(err.contains("cannot offer the hybrid group"), "{err}");

        let prefer_without_hybrid = parse_all(&["X25519"]);
        let err =
            validate_groups(PqMode::Prefer, Some(&prefer_without_hybrid)).expect_err("no hybrid");
        assert!(err.contains("needs the hybrid group"), "{err}");

        let prefer_without_classical = parse_all(&["X25519MLKEM768"]);
        let err = validate_groups(PqMode::Prefer, Some(&prefer_without_classical))
            .expect_err("no fallback");
        assert!(err.contains("classical fallback"), "{err}");

        let require_with_classical = parse_all(&["X25519MLKEM768", "X25519"]);
        let err = validate_groups(PqMode::Require, Some(&require_with_classical))
            .expect_err("require classical");
        assert!(err.contains("only the hybrid group"), "{err}");
    }

    #[test]
    fn coherent_explicit_lists_are_accepted() {
        for (mode, names) in [
            (PqMode::Prefer, &["X25519MLKEM768", "X25519"][..]),
            (PqMode::Prefer, &["X25519MLKEM768", "secp384r1"][..]),
            (PqMode::Off, &["X25519", "secp256r1"][..]),
            (PqMode::Require, &["X25519MLKEM768"][..]),
        ] {
            let groups = parse_all(names);
            validate_groups(mode, Some(&groups)).unwrap_or_else(|err| panic!("{mode:?}: {err}"));
        }
    }
}
