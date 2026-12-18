//! Actionable configuration error: file, line, column, field, cause, example
//! and a stable error code (the documented contract lives in
//! `docs/config-errors.md`).

use std::fmt;
use std::path::PathBuf;

/// Stable error codes emitted by the configuration gate.
///
/// The values are part of the public error contract: they never change once
/// published (a new meaning gets a new code). `docs/config-errors.md` carries
/// the table and `tests/config_errors_contract.rs` fails when the two drift.
pub mod codes {
    /// TOML syntax error or a deserialization failure that is none of the
    /// more specific schema codes.
    pub const E_PARSE_SYNTAX: &str = "E_PARSE_SYNTAX";
    /// Unknown key (`deny_unknown_fields`).
    pub const E_SCHEMA_FIELD: &str = "E_SCHEMA_FIELD";
    /// Known key with the wrong type or an invalid value.
    pub const E_SCHEMA_TYPE: &str = "E_SCHEMA_TYPE";
    /// Required key missing.
    pub const E_SCHEMA_MISSING: &str = "E_SCHEMA_MISSING";
    /// `schema_version` outside the range this binary accepts.
    pub const E_SCHEMA_VERSION: &str = "E_SCHEMA_VERSION";
    /// Configuration exceeds the size budget.
    pub const E_TOO_LARGE: &str = "E_TOO_LARGE";
    /// The file could not be read.
    pub const E_IO: &str = "E_IO";
    /// Global limits: section count, `shutdown_grace`, metrics budget.
    pub const E_GLOBAL: &str = "E_GLOBAL";
    /// Administration plane (`[admin]`).
    pub const E_ADMIN: &str = "E_ADMIN";
    /// Access log (`[access_log]`).
    pub const E_ACCESS_LOG: &str = "E_ACCESS_LOG";
    /// Data maps (`[maps.*]`) and the rules that reference them.
    pub const E_MAP: &str = "E_MAP";
    /// Listener settings: address syntax, limits, timeouts, proxy protocol,
    /// mode and rule-list budget.
    pub const E_LISTENER: &str = "E_LISTENER";
    /// Two listeners claim the same or an overlapping address.
    pub const E_LISTENER_ADDRESS: &str = "E_LISTENER_ADDRESS";
    /// Listener fallback: missing, contradictory or an invalid redirect.
    pub const E_FALLBACK: &str = "E_FALLBACK";
    /// TLS settings of a listener or backend.
    pub const E_TLS: &str = "E_TLS";
    /// Backend settings and references to backends that do not exist.
    pub const E_BACKEND: &str = "E_BACKEND";
    /// Generic rule checks: hash policy, request mirror, rule list budget.
    pub const E_RULE: &str = "E_RULE";
    /// Rule action: selection, rewrite, split shape and targets.
    pub const E_RULE_ACTION: &str = "E_RULE_ACTION";
    /// Split target with weight 0 or a split that can route nowhere.
    pub const E_SPLIT: &str = "E_SPLIT";
    /// Rule header actions and CORS.
    pub const E_RULE_HEADERS: &str = "E_RULE_HEADERS";
    /// Rule rate limit and authentication.
    pub const E_RULE_AUTH: &str = "E_RULE_AUTH";
    /// Rule terminal actions (redirect, direct response) and conditions
    /// rejected by the shared rule compiler.
    pub const E_RULE_TERMINAL: &str = "E_RULE_TERMINAL";
    /// Response cache of a listener.
    pub const E_CACHE: &str = "E_CACHE";
    /// Response compression of a listener.
    pub const E_COMPRESSION: &str = "E_COMPRESSION";
    /// QUIC / HTTP/3 listener settings.
    pub const E_QUIC: &str = "E_QUIC";
    /// WASM request filter plugin.
    pub const E_PLUGIN: &str = "E_PLUGIN";
    /// Error pages.
    pub const E_ERROR_PAGES: &str = "E_ERROR_PAGES";
    /// Forwarded headers, real IP and response head buffer.
    pub const E_FORWARDED: &str = "E_FORWARDED";
    /// Listener `local_response` fallback.
    pub const E_LOCAL_RESPONSE: &str = "E_LOCAL_RESPONSE";
    /// ALPN protocol list of a listener or backend.
    pub const E_ALPN: &str = "E_ALPN";
    /// Integrated ACME configuration.
    pub const E_ACME: &str = "E_ACME";

    /// Every code the gate can emit, in the order of the published table.
    pub const ALL: &[&str] = &[
        E_PARSE_SYNTAX,
        E_SCHEMA_FIELD,
        E_SCHEMA_TYPE,
        E_SCHEMA_MISSING,
        E_SCHEMA_VERSION,
        E_TOO_LARGE,
        E_IO,
        E_GLOBAL,
        E_ADMIN,
        E_ACCESS_LOG,
        E_MAP,
        E_LISTENER,
        E_LISTENER_ADDRESS,
        E_FALLBACK,
        E_TLS,
        E_BACKEND,
        E_RULE,
        E_RULE_ACTION,
        E_SPLIT,
        E_RULE_HEADERS,
        E_RULE_AUTH,
        E_RULE_TERMINAL,
        E_CACHE,
        E_COMPRESSION,
        E_QUIC,
        E_PLUGIN,
        E_ERROR_PAGES,
        E_FORWARDED,
        E_LOCAL_RESPONSE,
        E_ALPN,
        E_ACME,
    ];
}

/// Location in the source file (1-based).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub line: usize,
    pub column: Option<usize>,
}

/// Configuration error with all the context needed to fix it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Affected configuration file.
    pub file: PathBuf,
    /// Line (and column) when known.
    pub location: Option<Location>,
    /// Involved field, with serde path (e.g. `listener.web.listen`).
    pub field: Option<String>,
    /// What failed.
    pub cause: String,
    /// Fix example ready to copy.
    pub example: String,
    /// Stable error code from [`codes`].
    pub code: &'static str,
}

impl ConfigError {
    /// Machine-readable shape of the error: flat keys `code`, `file`,
    /// `line`, `column`, `field`, `cause` and `example`; a missing
    /// location, column or field is JSON `null` (never omitted), so
    /// consumers can address every key unconditionally.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "code": self.code,
            "file": self.file.display().to_string(),
            "line": self.location.as_ref().map(|loc| loc.line),
            "column": self.location.as_ref().and_then(|loc| loc.column),
            "field": self.field,
            "cause": self.cause,
            "example": self.example,
        })
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "configuration error in {}", self.file.display())?;
        if let Some(loc) = &self.location {
            write!(f, ":{}", loc.line)?;
            if let Some(col) = loc.column {
                write!(f, ":{col}")?;
            }
        }
        if let Some(field) = &self.field {
            write!(f, " — field `{field}`")?;
        }
        write!(f, " [{}]: {}", self.code, self.cause)?;
        write!(f, "\n  example: {}", self.example)
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ConfigError {
        ConfigError {
            file: PathBuf::from("eqproxy.toml"),
            location: Some(Location {
                line: 12,
                column: Some(3),
            }),
            field: Some("listener.web.listen".to_owned()),
            cause: "is not an address".to_owned(),
            example: "listen = \"127.0.0.1:8080\"".to_owned(),
            code: codes::E_LISTENER,
        }
    }

    #[test]
    fn display_includes_file_line_column_code_field_cause_example() {
        let shown = sample().to_string();
        for expected in [
            "eqproxy.toml:12:3",
            "listener.web.listen",
            "[E_LISTENER]",
            "is not an address",
            "example: listen = \"127.0.0.1:8080\"",
        ] {
            assert!(shown.contains(expected), "missing {expected:?} in: {shown}");
        }
    }

    #[test]
    fn to_json_is_flat_with_null_for_missing_parts() {
        let value = sample().to_json();
        assert_eq!(value["code"], "E_LISTENER");
        assert_eq!(value["file"], "eqproxy.toml");
        assert_eq!(value["line"], 12);
        assert_eq!(value["column"], 3);
        assert_eq!(value["field"], "listener.web.listen");
        assert_eq!(value["cause"], "is not an address");
        assert_eq!(value["example"], "listen = \"127.0.0.1:8080\"");

        let bare = ConfigError {
            file: PathBuf::from("eqproxy.toml"),
            location: None,
            field: None,
            cause: "could not read the file".to_owned(),
            example: "create one".to_owned(),
            code: codes::E_IO,
        };
        let value = bare.to_json();
        assert!(value["line"].is_null(), "{value}");
        assert!(value["column"].is_null(), "{value}");
        assert!(value["field"].is_null(), "{value}");
        assert_eq!(value.as_object().map_or(0, serde_json::Map::len), 7);
    }

    #[test]
    fn codes_are_unique_and_namespaced() {
        let mut seen = std::collections::BTreeSet::new();
        for code in codes::ALL {
            assert!(code.starts_with("E_"), "{code}");
            assert!(seen.insert(*code), "duplicate code {code}");
        }
    }
}
