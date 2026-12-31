//! Semantic validation: dangling references, ranges and warnings for
//! dangerous configurations. Errors with line, field, cause and example.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use eqproxy_core::expectation::{IpAllowlist, IpBlock, RegexMatcher, StatusExpectation};
use eqproxy_core::maps;
use eqproxy_core::rules::{
    Rule, validate_header_value, validate_header_value_with_map, validate_location,
};
use eqproxy_core::tls_policy::{KxGroupName, PqMode, validate_groups};

use crate::error::{ConfigError, Location, codes};
use crate::find_line;
use crate::schema::{
    Config, CookieConditionConfig, ErrorPageFormat, ForwardedHeaders, HeaderConditionConfig,
    HealthCheckKind, ListenerConfig, ListenerMode, MAX_ADMIN_ACL_UIDS, MAX_AUTH_USERS,
    MAX_ERROR_PAGE_BYTES, MAX_ERROR_PAGES, MAX_LOCAL_RESPONSE_BYTES, MAX_MAP_RELOAD_INTERVAL,
    MAX_METRICS_SERIES, MAX_QUEUE, MAX_RETRIES, MAX_RULES, MAX_SECTIONS, MAX_SERVER_MAXCONN,
    MAX_SERVER_PRIORITY, MAX_SERVER_WEIGHT, MAX_SPLIT_TARGETS, MIN_ADMIN_TOKEN_BYTES,
    MIN_MAP_RELOAD_INTERVAL, MapConditionConfig, PqcMode, RuleConfig, SCHEMA_VERSION, TlsVersion,
};
use crate::source::SourceMap;

/// Result of validating a full configuration.
#[derive(Debug, Default)]
pub struct CheckResult {
    /// Errors that prevent using the configuration.
    pub errors: Vec<ConfigError>,
    /// Warnings: the configuration is usable but risky.
    pub warnings: Vec<String>,
}

impl CheckResult {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Pushes a semantic error. The location is refined from the error's field
/// path by the [`SourceMap`] in [`check`], which overrides the needle
/// fallback when the field or its enclosing table is indexed.
#[allow(clippy::too_many_arguments)]
fn push_semantic_error(
    result: &mut CheckResult,
    file: &Path,
    source: &str,
    field: String,
    cause: String,
    example: String,
    needle: &str,
    code: &'static str,
) {
    result.errors.push(ConfigError {
        file: file.to_path_buf(),
        location: find_line(source, needle).map(|line| Location { line, column: None }),
        field: Some(field),
        cause,
        example,
        code,
    });
}

/// Validates `config` (parsed) against the `source` text to locate lines.
#[must_use]
pub fn check(config: &Config, source: &str, file: &Path) -> CheckResult {
    check_with_max_sections(config, source, file, MAX_SECTIONS)
}

/// Like [`check`], with an explicit combined-section ceiling. The default
/// process budget is [`MAX_SECTIONS`]; the only caller that passes a larger
/// value is the explicit bounded `--scale` startup mode
/// ([`MAX_SECTIONS_SCALED`], ADR-0002). Every other check (file size, rules
/// per listener, resources, locations) is unchanged.
#[must_use]
pub fn check_with_max_sections(
    config: &Config,
    source: &str,
    file: &Path,
    max_sections: usize,
) -> CheckResult {
    let mut result = CheckResult::default();
    let source_map = SourceMap::new(source);
    check_globals(config, source, file, max_sections, &mut result);
    check_admin(config, source, file, &mut result);
    check_access_log(config, source, file, &mut result);
    check_maps(config, source, file, &mut result);
    check_listeners(config, source, file, &source_map, &mut result);
    check_backends(config, source, file, &mut result);
    check_listener_tls(config, source, file, &mut result);
    crate::validate_acme::check(config, source, file, &mut result);
    // Every semantic error cites the source position of its field (or the
    // closest enclosing table/rule) when the text has it. The line found by
    // the error-site needle is only the fallback for unindexed fields.
    for error in &mut result.errors {
        if let Some(field) = error.field.as_deref()
            && let Some(location) = source_map.locate(field)
        {
            error.location = Some(location);
        }
    }
    result
}

fn check_globals(
    config: &Config,
    source: &str,
    file: &Path,
    max_sections: usize,
    result: &mut CheckResult,
) {
    let sections = config.listener.len() + config.backend.len();
    if sections > max_sections {
        let scale_hint = if max_sections <= MAX_SECTIONS {
            "; a deployment that needs more can opt into the bounded scale mode at startup (--scale, up to 4096 sections)"
        } else {
            ""
        };
        result.errors.push(ConfigError {
            file: file.to_path_buf(),
            location: None,
            field: None,
            cause: format!(
                "too many sections: {sections} across [listener.*] and [backend.*] (maximum {max_sections})"
            ),
            example: format!(
                "reduce to {max_sections} combined sections; split the configuration per service (ADR-0002){scale_hint}"
            ),
            code: codes::E_GLOBAL,
        });
    }

    macro_rules! err {
        ($field:expr, $cause:expr, $example:expr, $needle:expr $(,)?) => {
            push_semantic_error(
                result,
                file,
                source,
                $field,
                $cause,
                $example,
                $needle,
                codes::E_GLOBAL,
            )
        };
        ($field:expr, $cause:expr, $example:expr, $needle:expr, $code:expr $(,)?) => {
            push_semantic_error(
                result, file, source, $field, $cause, $example, $needle, $code,
            )
        };
    }

    // Compatibility policy (Q3, declared): a binary accepts every
    // schema version it knows — 1 up to its own — so older configs keep
    // working (backward compatible). Newer ones and the invalid 0 are
    // rejected naming the supported range.
    if config.schema_version == 0 || config.schema_version > SCHEMA_VERSION {
        err!(
            "schema_version".to_owned(),
            format!(
                "schema_version = {} not supported by this binary (supported: 1..={SCHEMA_VERSION})",
                config.schema_version
            ),
            "schema_version = 1".to_owned(),
            "schema_version",
            codes::E_SCHEMA_VERSION
        );
    }

    if config.listener.is_empty() {
        result
            .warnings
            .push("no [listener.*] sections: the dataplane will not accept connections".to_owned());
    }

    if config.shutdown_grace.is_zero() {
        err!(
            "shutdown_grace".to_owned(),
            "shutdown_grace must be greater than 0".to_owned(),
            "shutdown_grace = \"10s\"".to_owned(),
            "shutdown_grace",
        );
    }

    // Metrics detail (CE4): the series budget is a hard ceiling. Zero (which
    // would refuse every series and make `detailed = true` a lie) and
    // anything above the resource cap are rejected, never clamped.
    if config.metrics.max_series == 0 || config.metrics.max_series > MAX_METRICS_SERIES {
        err!(
            "metrics.max_series".to_owned(),
            format!(
                "metrics.max_series must be between 1 and {MAX_METRICS_SERIES} (got {})",
                config.metrics.max_series
            ),
            "max_series = 128".to_owned(),
            "[metrics]",
        );
    }
}

#[allow(clippy::too_many_lines)]
fn check_admin(config: &Config, source: &str, file: &Path, result: &mut CheckResult) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_ADMIN,
        );
    };
    // Administration plane (v0.8, D6): loopback by default, a real secret,
    // and never the public listener's address. SPEC §9 requires the strict
    // separation between public and administration, so none of this is a
    // warning: a config that would expose the plane is rejected.
    if let Some(admin) = &config.admin {
        let section = "[admin]";
        // Unix-only knobs are refused without a Unix socket instead of
        // being silently ignored (the operator would believe they apply).
        if admin.unix_socket.is_none() {
            if admin.unix_socket_mode.is_some() {
                err(
                    "admin.unix_socket_mode".to_owned(),
                    "unix_socket_mode only applies when unix_socket is set".to_owned(),
                    "remove unix_socket_mode or set unix_socket".to_owned(),
                    section,
                );
            }
            if admin.unix_socket_gid.is_some() {
                err(
                    "admin.unix_socket_gid".to_owned(),
                    "unix_socket_gid only applies when unix_socket is set".to_owned(),
                    "remove unix_socket_gid or set unix_socket".to_owned(),
                    section,
                );
            }
            if !admin.unix_socket_allow_uids.is_empty() {
                err(
                    "admin.unix_socket_allow_uids".to_owned(),
                    "unix_socket_allow_uids only applies when unix_socket is set".to_owned(),
                    "remove unix_socket_allow_uids or set unix_socket".to_owned(),
                    section,
                );
            }
            if !admin.unix_socket_acl_uids.is_empty() {
                err(
                    "admin.unix_socket_acl_uids".to_owned(),
                    "unix_socket_acl_uids only applies when unix_socket is set".to_owned(),
                    "remove unix_socket_acl_uids or set unix_socket".to_owned(),
                    section,
                );
            }
        }
        match (&admin.listen, &admin.unix_socket) {
            (Some(_), Some(_)) => err(
                "admin.listen".to_owned(),
                "set exactly one of listen or unix_socket, not both".to_owned(),
                "unix_socket = \"/run/eqproxy/admin.sock\"".to_owned(),
                section,
            ),
            (None, None) => err(
                "admin.listen".to_owned(),
                "set exactly one of listen (IP:PORT) or unix_socket (path)".to_owned(),
                "unix_socket = \"/run/eqproxy/admin.sock\"".to_owned(),
                section,
            ),
            (Some(listen), None) => match listen.parse::<SocketAddr>() {
                Ok(addr) => {
                    if !addr.ip().is_loopback() && !admin.allow_remote {
                        err(
                            "admin.listen".to_owned(),
                            format!(
                                "{listen} is not a loopback address; this slice has no TLS and would send the bearer token in the clear"
                            ),
                            "listen = \"127.0.0.1:9001\" (or allow_remote = true deliberately)"
                                .to_owned(),
                            section,
                        );
                    }
                    // Port 0 asks the kernel for a free port, so two `:0` binds
                    // cannot collide (each gets its own ephemeral port); only a
                    // concrete port is a real overlap.
                    let shared = addr.port() != 0
                        && config.listener.values().any(|listener| {
                            listener
                                .listen
                                .parse::<SocketAddr>()
                                .is_ok_and(|public| public == addr)
                        });
                    if shared {
                        err(
                            "admin.listen".to_owned(),
                            format!("{listen} is also a [listener.*] address"),
                            "give the admin plane its own port, never the public one".to_owned(),
                            section,
                        );
                    }
                }
                Err(_) => err(
                    "admin.listen".to_owned(),
                    format!("\"{listen}\" is not an IP:PORT address"),
                    "listen = \"127.0.0.1:9001\"".to_owned(),
                    section,
                ),
            },
            (None, Some(path)) => {
                if admin.allow_remote {
                    err(
                        "admin.allow_remote".to_owned(),
                        "allow_remote only applies to a TCP listen address; a Unix socket has no remote bind".to_owned(),
                        "remove allow_remote (the socket's mode 0600 is the boundary)".to_owned(),
                        section,
                    );
                }
                if path.as_os_str().is_empty() {
                    err(
                        "admin.unix_socket".to_owned(),
                        "unix_socket must not be empty".to_owned(),
                        "unix_socket = \"/run/eqproxy/admin.sock\"".to_owned(),
                        section,
                    );
                }
                let mode = admin.unix_socket_mode.as_deref().unwrap_or("0600");
                match mode {
                    "0600" => {
                        if admin.unix_socket_gid.is_some() {
                            err(
                                "admin.unix_socket_gid".to_owned(),
                                "a 0600 socket has no group owner; set unix_socket_mode = \"0660\" to use the gid".to_owned(),
                                "remove unix_socket_gid or set unix_socket_mode = \"0660\"".to_owned(),
                                section,
                            );
                        }
                    }
                    "0660" => {
                        if admin.unix_socket_gid.is_none() {
                            err(
                                "admin.unix_socket_gid".to_owned(),
                                "unix_socket_mode = \"0660\" requires the numeric group id that will own the socket".to_owned(),
                                "unix_socket_gid = 20".to_owned(),
                                section,
                            );
                        }
                    }
                    other => err(
                        "admin.unix_socket_mode".to_owned(),
                        format!(
                            "\"{other}\" is not a supported socket mode; use \"0600\" (owner only) or \"0660\" (owner and group)"
                        ),
                        "unix_socket_mode = \"0600\"".to_owned(),
                        section,
                    ),
                }
                let mut seen = std::collections::BTreeSet::new();
                for uid in &admin.unix_socket_allow_uids {
                    if !seen.insert(*uid) {
                        err(
                            "admin.unix_socket_allow_uids".to_owned(),
                            format!("uid {uid} is listed more than once"),
                            "unix_socket_allow_uids = [501, 502]".to_owned(),
                            section,
                        );
                    }
                }
                // Named ACL users (ADR-0023) are a filesystem layer, not a
                // credential one: the kernel checks them at connect.
                if !admin.unix_socket_acl_uids.is_empty() {
                    if mode != "0660" {
                        err(
                            "admin.unix_socket_acl_uids".to_owned(),
                            "a named ACL user needs the group class (the ACL mask); set unix_socket_mode = \"0660\""
                                .to_owned(),
                            "unix_socket_mode = \"0660\"\nunix_socket_acl_uids = [501]".to_owned(),
                            section,
                        );
                    }
                    if !cfg!(target_os = "linux") {
                        err(
                            "admin.unix_socket_acl_uids".to_owned(),
                            "POSIX ACLs on the admin socket are implemented on Linux only (system.posix_acl_access)"
                                .to_owned(),
                            "remove unix_socket_acl_uids or move the plane to Linux".to_owned(),
                            section,
                        );
                    }
                    if admin.unix_socket_acl_uids.len() > MAX_ADMIN_ACL_UIDS {
                        err(
                            "admin.unix_socket_acl_uids".to_owned(),
                            format!(
                                "{} uids listed; at most {MAX_ADMIN_ACL_UIDS} fit in one access ACL",
                                admin.unix_socket_acl_uids.len()
                            ),
                            format!(
                                "unix_socket_acl_uids = [{}]",
                                admin
                                    .unix_socket_acl_uids
                                    .iter()
                                    .take(2)
                                    .map(u32::to_string)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                            section,
                        );
                    }
                    let mut acl_seen = std::collections::BTreeSet::new();
                    for uid in &admin.unix_socket_acl_uids {
                        if !acl_seen.insert(*uid) {
                            err(
                                "admin.unix_socket_acl_uids".to_owned(),
                                format!("uid {uid} is listed more than once"),
                                "unix_socket_acl_uids = [501, 502]".to_owned(),
                                section,
                            );
                        }
                    }
                }
            }
        }
        match (&admin.token, &admin.token_file) {
            (Some(_), Some(_)) | (None, None) => err(
                "admin.token".to_owned(),
                "set exactly one of token or token_file".to_owned(),
                "token_file = \"/etc/eqproxy/admin.token\"".to_owned(),
                section,
            ),
            (Some(token), None) => {
                if token.trim() != token {
                    err(
                        "admin.token".to_owned(),
                        "token has leading or trailing whitespace".to_owned(),
                        "token = \"...\" with no surrounding spaces".to_owned(),
                        section,
                    );
                } else if token.len() < MIN_ADMIN_TOKEN_BYTES {
                    err(
                        "admin.token".to_owned(),
                        format!(
                            "token is {} bytes; use at least {MIN_ADMIN_TOKEN_BYTES}",
                            token.len()
                        ),
                        "openssl rand -hex 32 > admin.token and use token_file".to_owned(),
                        section,
                    );
                }
            }
            (None, Some(path)) => {
                if path.as_os_str().is_empty() {
                    err(
                        "admin.token_file".to_owned(),
                        "token_file is empty".to_owned(),
                        "token_file = \"/etc/eqproxy/admin.token\"".to_owned(),
                        section,
                    );
                }
            }
        }
        // Write privilege (v0.8, ADR-0018): its own secret, never the read
        // one. Absent = the plane stays read-only, which is the default.
        match (&admin.write_token, &admin.write_token_file) {
            (Some(_), Some(_)) => err(
                "admin.write_token".to_owned(),
                "set exactly one of write_token or write_token_file".to_owned(),
                "write_token_file = \"/etc/eqproxy/admin-write.token\"".to_owned(),
                section,
            ),
            // No write secret: every write is refused (`403 write_disabled`).
            (None, None) => {}
            (Some(token), None) => {
                if token.trim() != token {
                    err(
                        "admin.write_token".to_owned(),
                        "token has leading or trailing whitespace".to_owned(),
                        "write_token = \"...\" with no surrounding spaces".to_owned(),
                        section,
                    );
                } else if token.len() < MIN_ADMIN_TOKEN_BYTES {
                    err(
                        "admin.write_token".to_owned(),
                        format!(
                            "token is {} bytes; use at least {MIN_ADMIN_TOKEN_BYTES}",
                            token.len()
                        ),
                        "openssl rand -hex 32 > admin-write.token and use write_token_file"
                            .to_owned(),
                        section,
                    );
                } else if admin.token.as_deref().is_some_and(|read| read == token) {
                    err(
                        "admin.write_token".to_owned(),
                        "the write token equals the read token: one secret per privilege level"
                            .to_owned(),
                        "use a different secret with `openssl rand -hex 32`".to_owned(),
                        section,
                    );
                }
            }
            (None, Some(path)) => {
                if path.as_os_str().is_empty() {
                    err(
                        "admin.write_token_file".to_owned(),
                        "write_token_file is empty".to_owned(),
                        "write_token_file = \"/etc/eqproxy/admin-write.token\"".to_owned(),
                        section,
                    );
                }
            }
        }
        if admin.allow_remote && admin.listen.is_some() && admin.unix_socket.is_none() {
            result.warnings.push(
                "admin.allow_remote = true: the admin plane listens beyond loopback and this slice has no TLS; the bearer token travels in the clear"
                    .to_owned(),
            );
        }
    }
}

fn check_access_log(config: &Config, source: &str, file: &Path, result: &mut CheckResult) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_ACCESS_LOG,
        );
    };
    // Structured access log (v0.8, ADR-0020): absent = off. A destination
    // that cannot be represented as one line is refused at the gate, before
    // the process starts writing (a newline in a path is a config error,
    // not a log-injection vector).
    if let Some(access) = &config.access_log
        && let Some(path) = &access.path
    {
        let section = "[access_log]";
        let raw = path.to_string_lossy();
        if raw.trim().is_empty() {
            err(
                "access_log.path".to_owned(),
                "path is empty".to_owned(),
                "path = \"/var/log/eqproxy/access.log\" (or omit it to use stdout)".to_owned(),
                section,
            );
        } else if raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
            err(
                "access_log.path".to_owned(),
                "path contains a control character".to_owned(),
                "path = \"/var/log/eqproxy/access.log\"".to_owned(),
                section,
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
fn check_maps(config: &Config, source: &str, file: &Path, result: &mut CheckResult) {
    macro_rules! err {
        ($field:expr, $cause:expr, $example:expr, $needle:expr $(,)?) => {
            push_semantic_error(
                result,
                file,
                source,
                $field,
                $cause,
                $example,
                $needle,
                codes::E_MAP,
            )
        };
    }
    // Data maps (C10/PP-02): one source per map, bounded data, sane
    // reload window. The file itself is read at load time (`run`), like
    // certificates.
    let referenced_maps: std::collections::BTreeSet<&str> = config
        .listener
        .values()
        .flat_map(|listener| listener.rules.iter())
        .filter_map(|rule| rule.map.as_ref().map(|map| map.name.as_str()))
        .collect();
    for (name, map) in &config.maps {
        let section = format!("[maps.{name}]");
        let field = |suffix: &str| format!("maps.{name}.{suffix}");
        match (&map.file, &map.entries) {
            (Some(_), Some(_)) | (None, None) => err!(
                field(""),
                "set exactly one of file or entries".to_owned(),
                "file = \"tenants.map\" (hot-reloaded) or entries = { acme = \"vip\" } (static)"
                    .to_owned(),
                &section,
            ),
            (Some(file), None) => {
                if file.trim().is_empty() {
                    err!(
                        field("file"),
                        "file is empty".to_owned(),
                        "file = \"tenants.map\" (relative to the config file)".to_owned(),
                        &section,
                    );
                }
            }
            (None, Some(entries)) => {
                // D-09: a static map with no entries and no default can
                // never answer a lookup; report it with the rest of the
                // configuration, before any socket is opened. A map with a
                // default stays useful for keys without an entry.
                if entries.is_empty() && map.default.is_none() {
                    err!(
                        field("entries"),
                        "the map has no entries and no default: every lookup would miss".to_owned(),
                        "entries = { acme = \"vip\" } (or default = \"free\")".to_owned(),
                        &section,
                    );
                }
                if entries.len() > maps::MAX_MAP_ENTRIES {
                    err!(
                        field("entries"),
                        format!(
                            "too many entries: {} (maximum {})",
                            entries.len(),
                            maps::MAX_MAP_ENTRIES
                        ),
                        format!(
                            "split the data into at most {} entries per map",
                            maps::MAX_MAP_ENTRIES
                        ),
                        &section,
                    );
                }
                let mut hostname_keys = std::collections::HashSet::new();
                for (key, value) in entries {
                    let key_check = if map.hostnames {
                        maps::validate_hostname_key(key)
                    } else {
                        maps::validate_key(key)
                    };
                    if let Err(why) = key_check {
                        err!(
                            field("entries"),
                            why,
                            if map.hostnames {
                                "*.example.com = \"vip\" (hostnames use literal, *.suffix, .suffix or suffix.* keys)"
                                    .to_owned()
                            } else {
                                "acme = \"vip\" (keys are single tokens)".to_owned()
                            },
                            &section,
                        );
                    }
                    if map.hostnames {
                        let normalized = key.to_ascii_lowercase();
                        if !hostname_keys.insert(normalized.clone()) {
                            err!(
                                field("entries"),
                                format!(
                                    "duplicate hostname key {normalized:?}: hostnames match ASCII case-insensitively"
                                ),
                                "keep only one spelling of each hostname key".to_owned(),
                                &section,
                            );
                        }
                    }
                    if let Err(why) = maps::validate_value(value) {
                        err!(
                            field("entries"),
                            why,
                            "acme = \"vip\" (values are single-line)".to_owned(),
                            &section,
                        );
                    }
                }
            }
        }
        if let Some(default) = &map.default
            && let Err(why) = maps::validate_value(default)
        {
            err!(
                field("default"),
                why,
                "default = \"free\" (value for keys without an entry)".to_owned(),
                &section,
            );
        }
        let interval = map.reload_interval;
        if !interval.is_zero()
            && (interval < MIN_MAP_RELOAD_INTERVAL || interval > MAX_MAP_RELOAD_INTERVAL)
        {
            err!(
                field("reload_interval"),
                format!(
                    "reload_interval = {interval:?} out of range (\"0s\" = load once; otherwise between {MIN_MAP_RELOAD_INTERVAL:?} and {MAX_MAP_RELOAD_INTERVAL:?})"
                ),
                "reload_interval = \"5s\"".to_owned(),
                &section,
            );
        }
        if !referenced_maps.contains(name.as_str()) {
            result
                .warnings
                .push(format!("[maps.{name}] is never referenced by any rule"));
        }
    }
}

fn check_listeners(
    config: &Config,
    source: &str,
    file: &Path,
    source_map: &SourceMap,
    result: &mut CheckResult,
) {
    for (name, listener) in &config.listener {
        check_listener_endpoint(name, listener, config, source, file, result);
        check_listener_plugin(name, listener, source, file, result);
        check_listener_proxy(name, listener, source, file, result);
        check_listener_cache(name, listener, source, file, result);
        check_listener_quic(name, listener, source, file, result);
        check_listener_alpn(name, listener, source, file, result);
        check_listener_forwarded(name, listener, source, file, result);
        check_listener_local_response(name, listener, source, file, result);
        check_listener_error_pages(name, listener, source, file, result);
        check_listener_date(name, listener, source, file, result);
        check_listener_continue_headers(name, listener, source, file, result);
        check_listener_compression(name, listener, source, file, result);
        check_listener_rules(name, listener, config, source, file, result);
        check_listener_warnings(name, listener, result);
        check_rule_shadowing(name, listener, source_map, file, result);
    }
    check_listener_addresses(config, source, file, result);
}

/// Two listeners cannot own one `IP:PORT`. Exact duplicates collide, and a
/// wildcard (`0.0.0.0` or `[::]`) also overlaps every concrete address it
/// covers on that port. This is rejected even where `SO_REUSEADDR` would let
/// both binds succeed: the wildcard claims the concrete listener's traffic, so
/// which accept loop receives a connection is ambiguous. `[::]` covers IPv4
/// too because `EQProxy` leaves `IPV6_V6ONLY` at the OS default (dual-stack on
/// Linux and macOS). Port 0 asks the kernel for a fresh port per listener, so
/// it is exempt.
fn check_listener_addresses(config: &Config, source: &str, file: &Path, result: &mut CheckResult) {
    let mut seen: Vec<(SocketAddr, &str)> = Vec::new();
    for (name, listener) in &config.listener {
        let Ok(addr) = listener.listen.parse::<SocketAddr>() else {
            continue;
        };
        if addr.port() == 0 {
            continue;
        }
        let first = seen
            .iter()
            .find(|(seen_addr, _)| addresses_overlap(*seen_addr, addr))
            .map(|(seen_addr, seen_name)| (*seen_addr, *seen_name));
        if let Some((first_addr, first)) = first {
            let cause = if first_addr == addr {
                format!(
                    "listener \"{first}\" and listener \"{name}\" both listen on {addr}; \
                     two listeners cannot share one address"
                )
            } else {
                format!(
                    "listener \"{first}\" on {first_addr} and listener \"{name}\" on {addr} overlap; \
                     both would accept the same traffic on port {}",
                    addr.port()
                )
            };
            result.errors.push(ConfigError {
                file: file.to_path_buf(),
                location: find_line(source, &format!("[listener.{name}]"))
                    .map(|line| Location { line, column: None }),
                field: Some(format!("listener.{name}.listen")),
                cause,
                example: "give each listener its own port, e.g. listen = \"127.0.0.1:8081\""
                    .to_owned(),
                code: codes::E_LISTENER_ADDRESS,
            });
        }
        seen.push((addr, name.as_str()));
    }
}

/// Whether two non-ephemeral addresses claim the same incoming connections.
/// Port 0 is filtered by the caller.
///
/// Exact addresses collide, and so does a wildcard with any concrete address
/// it covers. `[::]` covers IPv4 too because the bind does not set
/// `IPV6_V6ONLY`, whose OS default is dual-stack on Linux and macOS. A concrete
/// IPv6 address does not cover IPv4, nor the reverse; IPv4-mapped IPv6
/// addresses are compared as IPv4 because they reach the same endpoint.
fn addresses_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    if let (Some(a), Some(b)) = (ipv4_endpoint(a.ip()), ipv4_endpoint(b.ip())) {
        return a.is_unspecified() || b.is_unspecified() || a == b;
    }
    match (a.ip(), b.ip()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.is_unspecified() || b.is_unspecified() || a == b,
        (IpAddr::V6(a), IpAddr::V6(b)) => a.is_unspecified() || b.is_unspecified() || a == b,
        (IpAddr::V4(_), IpAddr::V6(v6)) | (IpAddr::V6(v6), IpAddr::V4(_)) => v6.is_unspecified(),
    }
}

/// The IPv4 endpoint behind an address: IPv4 itself, or a mapped IPv6 one.
fn ipv4_endpoint(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

/// Endpoint, timeouts and buffer limits of one listener.
#[allow(clippy::too_many_lines)]
fn check_listener_endpoint(
    name: &str,
    listener: &ListenerConfig,
    config: &Config,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    macro_rules! err {
        ($field:expr, $cause:expr, $example:expr, $needle:expr $(,)?) => {
            push_semantic_error(
                result,
                file,
                source,
                $field,
                $cause,
                $example,
                $needle,
                codes::E_LISTENER,
            )
        };
        ($field:expr, $cause:expr, $example:expr, $needle:expr, $code:expr $(,)?) => {
            push_semantic_error(
                result, file, source, $field, $cause, $example, $needle, $code,
            )
        };
    }
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    if listener.listen.parse::<SocketAddr>().is_err() {
        err!(
            field("listen"),
            format!(
                "\"{}\" is not a valid address (expected IP:PORT)",
                listener.listen
            ),
            "listen = \"127.0.0.1:8080\"".to_owned(),
            &section,
        );
    }

    // A listener needs one fallback: forward to a backend, answer every
    // otherwise-unmatched request with a local redirect, or serve a local
    // default response. Backend sections are checked in the backend loop
    // below.
    if listener.backend.is_none()
        && listener.redirect.is_none()
        && listener.default_response.is_none()
    {
        err!(
            field("backend"),
            "the listener has no fallback: set backend, redirect or default_response".to_owned(),
            "backend = \"api\" (or [listener.web.redirect] location = \"https://$host$request_uri\", or [listener.web.default_response] status = 404)".to_owned(),
            &section,
        codes::E_FALLBACK);
    }
    if listener.backend.is_some() && listener.redirect.is_some() {
        err!(
            field("redirect"),
            "`backend` and `redirect` are mutually exclusive: set only one fallback".to_owned(),
            "redirect = { location = \"https://$host$request_uri\" } (remove `backend`)".to_owned(),
            &section,
            codes::E_FALLBACK
        );
    }
    if listener.redirect.is_some() && listener.default_response.is_some() {
        err!(
            field("default_response"),
            "`redirect` and `default_response` are mutually exclusive: they are both the unmatched-request fallback".to_owned(),
            "remove one of the two".to_owned(),
            &section,
        codes::E_FALLBACK);
    }
    if let Some(backend) = &listener.backend
        && !config.backend.contains_key(backend)
    {
        err!(
            field("backend"),
            format!("backend \"{backend}\" does not exist"),
            format!(
                "backend = \"{backend}\" requires a [backend.{backend}] section with server = \"127.0.0.1:9000\""
            ),
            &section,
            codes::E_BACKEND
        );
    }
    if let Some(redirect) = &listener.redirect {
        if listener.mode != ListenerMode::Http {
            err!(
                field("redirect"),
                "a redirect fallback needs mode = \"http\"".to_owned(),
                "mode = \"http\"".to_owned(),
                &section,
                codes::E_FALLBACK
            );
        }
        if let Some(status) = redirect.status
            && !matches!(status, 301 | 302 | 303 | 307 | 308)
        {
            err!(
                field("redirect.status"),
                format!("redirect status {status} is not a redirect (301, 302, 303, 307, 308)"),
                "status = 308".to_owned(),
                &section,
                codes::E_FALLBACK
            );
        }
        if let Err(cause) = validate_location(&redirect.location) {
            err!(
                field("redirect.location"),
                cause.to_string(),
                "location = \"https://$host$request_uri\"".to_owned(),
                &section,
                codes::E_FALLBACK
            );
        }
    }
    if let Some(default) = &listener.default_response {
        if listener.mode != ListenerMode::Http {
            err!(
                field("default_response"),
                "a default response needs mode = \"http\"".to_owned(),
                "mode = \"http\"".to_owned(),
                &section,
                codes::E_LOCAL_RESPONSE
            );
        }
        if !(200..=599).contains(&default.status) {
            err!(
                field("default_response.status"),
                format!(
                    "default_response.status = {} out of range (200-599)",
                    default.status
                ),
                "status = 404".to_owned(),
                &section,
                codes::E_LOCAL_RESPONSE
            );
        }
        if let Some(content_type) = &default.content_type
            && content_type.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            err!(
                field("default_response.content_type"),
                "content_type contains control characters".to_owned(),
                "content_type = \"text/plain\"".to_owned(),
                &section,
                codes::E_LOCAL_RESPONSE
            );
        }
        if let Some(body) = &default.body
            && body.len() > MAX_LOCAL_RESPONSE_BYTES
        {
            err!(
                field("default_response.body"),
                format!(
                    "default_response.body is {} bytes (maximum {MAX_LOCAL_RESPONSE_BYTES})",
                    body.len()
                ),
                "shorter body, or a backend for large payloads".to_owned(),
                &section,
                codes::E_LOCAL_RESPONSE
            );
        }
    }

    if listener.maxconn == 0 {
        err!(
            field("maxconn"),
            "maxconn must be at least 1".to_owned(),
            "maxconn = 1024".to_owned(),
            &section,
        );
    }

    if listener.connect_timeout.is_zero() {
        err!(
            field("connect_timeout"),
            "connect_timeout must be greater than 0".to_owned(),
            "connect_timeout = \"5s\"".to_owned(),
            &section,
        );
    }

    if listener.idle_timeout.is_zero() {
        err!(
            field("idle_timeout"),
            "idle_timeout must be greater than 0".to_owned(),
            "idle_timeout = \"60s\"".to_owned(),
            &section,
        );
    }

    if listener.client_header_timeout.is_zero() {
        err!(
            field("client_header_timeout"),
            "client_header_timeout must be greater than 0".to_owned(),
            "client_header_timeout = \"5s\"".to_owned(),
            &section,
        );
    }

    if listener.server_header_timeout.is_zero() {
        err!(
            field("server_header_timeout"),
            "server_header_timeout must be greater than 0".to_owned(),
            "server_header_timeout = \"30s\"".to_owned(),
            &section,
        );
    }

    // Message and buffer limits (B-N19/B-I17/B-E19): the bounds keep a
    // typo (`max_head_bytes = 16`, thought of as KiB) from turning into
    // an outage, and a zero-sized pipe from deadlocking every stream.
    if !(1024..=1_048_576).contains(&listener.limits.max_head_bytes) {
        err!(
            field("limits.max_head_bytes"),
            format!(
                "{} is outside 1024..=1048576 bytes",
                listener.limits.max_head_bytes
            ),
            "max_head_bytes = 16384".to_owned(),
            &section,
        );
    }

    if !(1..=1000).contains(&listener.limits.max_headers) {
        err!(
            field("limits.max_headers"),
            format!(
                "{} is outside 1..=1000 header fields",
                listener.limits.max_headers
            ),
            "max_headers = 100".to_owned(),
            &section,
        );
    }

    if let Some(buffer) = listener.limits.stream_buffer_bytes
        && !(1024..=1_048_576).contains(&buffer)
    {
        err!(
            field("limits.stream_buffer_bytes"),
            format!("{buffer} is outside 1024..=1048576 bytes"),
            "stream_buffer_bytes = 16384 (omit for the protocol default)".to_owned(),
            &section,
        );
    }
}

/// WASM request filter (B-I5/B-E4, ADR-0031).
fn check_listener_plugin(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_PLUGIN,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    // WASM request filter (B-I5/B-E4, ADR-0031): the file is loaded and
    // compiled at resolution, but the bounds belong to the gate so a typo
    // is reported with field, line and example instead of a runtime 503.
    if let Some(plugin) = &listener.plugin {
        if listener.mode == ListenerMode::Tcp {
            err(
                field("plugin"),
                "a WASM plugin filters HTTP requests and requires mode = \"http\"".to_owned(),
                "mode = \"http\"".to_owned(),
                &section,
            );
        }
        if plugin.path.trim().is_empty() {
            err(
                field("plugin.path"),
                "path is empty".to_owned(),
                "path = \"plugins/filter.wasm\"".to_owned(),
                &section,
            );
        }
        if !(1..=100_000_000).contains(&plugin.fuel) {
            err(
                field("plugin.fuel"),
                format!("{} is outside 1..=100000000 instructions", plugin.fuel),
                "fuel = 10000000".to_owned(),
                &section,
            );
        }
        if plugin.timeout < Duration::from_millis(1) || plugin.timeout > Duration::from_secs(5) {
            err(
                field("plugin.timeout"),
                format!(
                    "{:?} is outside 1ms..=5s (epoch resolution is 1 ms)",
                    plugin.timeout
                ),
                "timeout = \"50ms\"".to_owned(),
                &section,
            );
        }
        if !(1_048_576..=268_435_456).contains(&plugin.memory_bytes) {
            err(
                field("plugin.memory_bytes"),
                format!(
                    "{} is outside 1048576..=268435456 bytes",
                    plugin.memory_bytes
                ),
                "memory_bytes = 16777216".to_owned(),
                &section,
            );
        }
        if !(1..=64).contains(&plugin.max_header_ops) {
            err(
                field("plugin.max_header_ops"),
                format!("{} is outside 1..=64 mutations", plugin.max_header_ops),
                "max_header_ops = 16".to_owned(),
                &section,
            );
        }
        // ABI v1 hands the plugin at most 64 KiB of request head; the
        // listener budget must not be larger, or a valid request would
        // become a plugin failure. Keep in sync with
        // eqproxy-net::plugin::MAX_PLUGIN_INPUT (layering prevents the
        // config crate from depending on the dataplane crate).
        if listener.limits.max_head_bytes > 65_536 {
            err(
                field("limits.max_head_bytes"),
                format!(
                    "{} exceeds the 65536-byte WASM plugin input budget; lower it or remove the plugin",
                    listener.limits.max_head_bytes
                ),
                "max_head_bytes = 16384".to_owned(),
                &section,
            );
        }
    }
}

/// PROXY protocol reception (B-H9).
fn check_listener_proxy(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_LISTENER,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    if listener.proxy_receive {
        if listener.proxy_allow.is_empty() {
            err(
                field("proxy_allow"),
                "proxy_receive = true requires at least one trusted origin".to_owned(),
                "proxy_allow = [\"10.0.0.0/8\"] (IP or CIDR list)".to_owned(),
                &section,
            );
        }
        for entry in &listener.proxy_allow {
            if let Err(cause) = IpBlock::parse(entry) {
                err(
                    field("proxy_allow"),
                    cause,
                    "proxy_allow = [\"10.0.0.0/8\", \"192.0.2.1\"]".to_owned(),
                    &section,
                );
            }
        }
    }
}

/// HTTP response cache (B-N7/H1, ADR-0034).
fn check_listener_cache(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_CACHE,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    // HTTP response cache (B-N7/H1, ADR-0034): the file is loaded at
    // resolution, but the bounds belong to the gate so a typo is
    // reported with field, line and example instead of a silent
    // misbehaviour (a zero TTL would revalidate every request; an
    // entry larger than memory would never fit).
    if let Some(cache) = &listener.cache {
        if listener.mode == ListenerMode::Tcp {
            err(
                field("cache"),
                "a response cache needs HTTP semantics and requires mode = \"http\"".to_owned(),
                "mode = \"http\"".to_owned(),
                &section,
            );
        }
        if cache.default_ttl < Duration::from_secs(1)
            || cache.default_ttl > Duration::from_hours(24)
        {
            err(
                field("cache.default_ttl"),
                format!(
                    "{:?} is outside 1s..=1day (origins can only shorten it)",
                    cache.default_ttl
                ),
                "default_ttl = \"60s\"".to_owned(),
                &section,
            );
        }
        if !(1_048_576..=1_073_741_824).contains(&cache.max_memory_bytes) {
            err(
                field("cache.max_memory_bytes"),
                format!(
                    "{} is outside 1048576..=1073741824 bytes",
                    cache.max_memory_bytes
                ),
                "max_memory_bytes = 67108864".to_owned(),
                &section,
            );
        }
        if !(65_536..=67_108_864).contains(&cache.max_entry_bytes) {
            err(
                field("cache.max_entry_bytes"),
                format!(
                    "{} is outside 65536..=67108864 bytes",
                    cache.max_entry_bytes
                ),
                "max_entry_bytes = 1048576".to_owned(),
                &section,
            );
        }
        if cache.max_entry_bytes > cache.max_memory_bytes {
            err(
                field("cache.max_entry_bytes"),
                format!(
                    "{} exceeds max_memory_bytes ({}): no entry would ever fit",
                    cache.max_entry_bytes, cache.max_memory_bytes
                ),
                "max_entry_bytes = 1048576 (at most max_memory_bytes)".to_owned(),
                &section,
            );
        }
        if let Some(disk) = &cache.disk_path
            && disk.as_os_str().is_empty()
        {
            err(
                field("cache.disk_path"),
                "disk_path is empty".to_owned(),
                "disk_path = \"cache/web\" (omit for memory only)".to_owned(),
                &section,
            );
        }
    }
}

/// Origin/forced `Date` policy (ADR-0062).
fn check_listener_date(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    if listener.force_proxy_date && listener.mode != ListenerMode::Http {
        push_semantic_error(
            result,
            file,
            source,
            format!("listener.{name}.force_proxy_date"),
            "force_proxy_date is only meaningful in mode = \"http\"".to_owned(),
            "mode = \"http\" or remove force_proxy_date".to_owned(),
            "force_proxy_date",
            codes::E_LISTENER,
        );
    }
}

/// Fields of the proxy-generated HTTP/1.1 `100 Continue` interim (S-05).
fn check_listener_continue_headers(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    const FORBIDDEN: &[&str] = &[
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
    ];
    if listener.continue_headers.is_empty() {
        return;
    }
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_LISTENER,
        );
    };
    let field = |suffix: &str| format!("listener.{name}.{suffix}");
    if listener.mode != ListenerMode::Http {
        err(
            field("continue_headers"),
            "continue_headers is only meaningful in mode = \"http\"".to_owned(),
            "mode = \"http\" or remove continue_headers".to_owned(),
            "continue_headers",
        );
    }
    for (index, op) in listener.continue_headers.iter().enumerate() {
        let lower = op.name.to_ascii_lowercase();
        if op.name.is_empty()
            || op
                .name
                .bytes()
                .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b':')
        {
            err(
                field(&format!("continue_headers[{index}].name")),
                "not a valid header name".to_owned(),
                "name = \"x-request-id\" (no spaces, control characters or :)".to_owned(),
                "continue_headers",
            );
        }
        if FORBIDDEN.contains(&lower.as_str()) {
            err(
                field(&format!("continue_headers[{index}].name")),
                format!(
                    "{lower} is a framing or connection field and cannot appear in the proxy-generated 100 Continue"
                ),
                "name = \"x-request-id\"".to_owned(),
                "continue_headers",
            );
        }
        if let Err(cause) = validate_header_value(&op.value) {
            err(
                field(&format!("continue_headers[{index}].value")),
                cause.to_string(),
                "value = \"$host\" (literal text or $remote_addr, $host, $scheme)".to_owned(),
                "continue_headers",
            );
        }
    }
}

/// HTTP/3 over QUIC (B-H2).
fn check_listener_quic(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_QUIC,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    // HTTP/3 (B-H2): QUIC terminates HTTP over TLS 1.3 on the same
    // address, over UDP. There is no connection preamble to carry a
    // PROXY v1 line, and a byte tunnel never parses HTTP.
    if listener.quic {
        if listener.tls.is_none() {
            err(
                field("quic"),
                "quic = true requires TLS: QUIC always runs over TLS 1.3".to_owned(),
                format!("add [listener.{name}.tls] with cert/key, or quic = false"),
                &section,
            );
        }
        if listener.mode != ListenerMode::Http {
            err(
                field("quic"),
                "quic = true requires mode = \"http\" (HTTP/3 is an HTTP transport)".to_owned(),
                "mode = \"http\"".to_owned(),
                &section,
            );
        }
        if listener.proxy_receive {
            err(
                field("quic"),
                "quic = true cannot receive a PROXY v1 header: QUIC has no connection preamble"
                    .to_owned(),
                "quic = false or proxy_receive = false".to_owned(),
                &section,
            );
        }
        if listener
            .tls
            .as_ref()
            .is_some_and(|tls| tls.max_version == Some(TlsVersion::V1_2))
        {
            err(
                field("tls.max_version"),
                "quic = true needs TLS 1.3, but tls.max_version = \"1.2\" caps the listener at 1.2"
                    .to_owned(),
                "tls.max_version = \"1.3\" (or remove it), or quic = false".to_owned(),
                &section,
            );
        }
    }
}

/// `h3` belongs to the QUIC endpoint, never to TCP ALPN.
fn check_listener_alpn(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_ALPN,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    if let Some(tls) = &listener.tls
        && tls
            .alpn
            .iter()
            .any(|proto| proto.eq_ignore_ascii_case("h3"))
    {
        err(
            field("tls.alpn"),
            "alpn \"h3\" belongs to the QUIC endpoint and is offered there automatically"
                .to_owned(),
            "remove \"h3\" from tls.alpn (list \"h2\" and \"http/1.1\" for TCP)".to_owned(),
            &section,
        );
    }
}

/// Forwarded headers need HTTP semantics.
fn check_listener_forwarded(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_FORWARDED,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    if let Some(header) = &listener.real_ip_header
        && (header.trim().is_empty() || header.bytes().any(|b| b < 0x21 || b == 0x7f))
    {
        err(
            field("real_ip_header"),
            "real_ip_header must be a non-empty HTTP header name without controls".to_owned(),
            "real_ip_header = \"X-Forwarded-For\"".to_owned(),
            &section,
        );
    }
    if !listener.real_ip_cidrs.is_empty() {
        if listener.mode != ListenerMode::Http {
            err(
                field("real_ip_cidrs"),
                "real_ip_cidrs is only meaningful in mode = \"http\"".to_owned(),
                "mode = \"http\" or remove real_ip_cidrs".to_owned(),
                &section,
            );
        }
        if let Err(why) = eqproxy_core::expectation::IpAllowlist::parse(&listener.real_ip_cidrs) {
            err(
                field("real_ip_cidrs"),
                why,
                "real_ip_cidrs = [\"10.0.0.0/8\", \"2001:db8::/32\"]".to_owned(),
                &section,
            );
        }
    }
    if !(1024..=1_048_576).contains(&listener.limits.response_head_bytes) {
        err(
            field("limits.response_head_bytes"),
            format!(
                "{} is outside 1024..=1048576 bytes",
                listener.limits.response_head_bytes
            ),
            "limits.response_head_bytes = 16384".to_owned(),
            &section,
        );
    }
    if listener.forwarded_headers != ForwardedHeaders::Off && listener.mode != ListenerMode::Http {
        err(
            field("forwarded_headers"),
            "forwarded_headers is only meaningful in mode = \"http\"".to_owned(),
            "mode = \"http\" or forwarded_headers = \"off\"".to_owned(),
            &section,
        );
    }
}

/// Custom local response (C9).
fn check_listener_local_response(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_LOCAL_RESPONSE,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    if let Some(local) = &listener.local_response {
        if !(400..=599).contains(&local.status) {
            err(
                field("local_response.status"),
                format!(
                    "local_response.status = {} out of range (rule: local responses are 400-599)",
                    local.status
                ),
                "status = 503".to_owned(),
                &section,
            );
        }
        if local.body.len() > MAX_LOCAL_RESPONSE_BYTES {
            err(
                field("local_response.body"),
                format!(
                    "local_response.body is {} bytes (rule: maximum {MAX_LOCAL_RESPONSE_BYTES})",
                    local.body.len()
                ),
                "shorten the body (8 KiB budget)".to_owned(),
                &section,
            );
        }
        if local.content_type.trim().is_empty() {
            err(
                field("local_response.content_type"),
                "local_response.content_type must not be empty".to_owned(),
                "content_type = \"text/plain; charset=utf-8\"".to_owned(),
                &section,
            );
        }
        if listener.mode != ListenerMode::Http {
            err(
                field("local_response"),
                "local_response is only meaningful in mode = \"http\"".to_owned(),
                "mode = \"http\" or remove local_response".to_owned(),
                &section,
            );
        }
    }
}

/// Custom error pages (B-H15/B-E18/B-N14).
#[allow(clippy::too_many_lines)]
fn check_listener_error_pages(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_ERROR_PAGES,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    // Custom error pages (B-H15/B-E18/B-N14): the structural rules are
    // checked here; file existence and the `raw` syntax are checked when
    // the snapshot is resolved (the same place certificates are read).
    if !listener.error_pages.is_empty() {
        if listener.mode != ListenerMode::Http {
            err(
                field("error_pages"),
                "error_pages is only meaningful in mode = \"http\"".to_owned(),
                "mode = \"http\" or remove [[listener.<name>.error_pages]]".to_owned(),
                &section,
            );
        }
        if listener.error_pages.len() > MAX_ERROR_PAGES {
            err(
                field("error_pages"),
                format!(
                    "{} error pages declared (rule: maximum {MAX_ERROR_PAGES})",
                    listener.error_pages.len()
                ),
                "group the codes into fewer pages".to_owned(),
                &section,
            );
        }
        let mut seen: Vec<(u16, usize)> = Vec::new();
        for (index, page) in listener.error_pages.iter().enumerate() {
            let at = format!("error_pages[{index}]");
            if page.codes.is_empty() {
                err(
                    field(&format!("{at}.codes")),
                    "codes is empty: an error page must name at least one status".to_owned(),
                    "codes = [502, 503, 504]".to_owned(),
                    &section,
                );
            }
            for code in &page.codes {
                if !(400..=599).contains(code) {
                    err(
                        field(&format!("{at}.codes")),
                        format!("code {code} out of range (rule: error pages cover 400-599)"),
                        "codes = [502, 503, 504]".to_owned(),
                        &section,
                    );
                }
                if let Some((_, other)) = seen.iter().find(|(seen, _)| seen == code) {
                    err(
                        field(&format!("{at}.codes")),
                        format!(
                            "code {code} is already covered by error_pages[{other}]: one page per code"
                        ),
                        "remove the duplicate code".to_owned(),
                        &section,
                    );
                } else {
                    seen.push((*code, index));
                }
            }
            match (&page.file, &page.body, &page.location) {
                (Some(file), None, None) => {
                    if file.trim().is_empty() {
                        err(
                            field(&format!("{at}.file")),
                            "file is empty".to_owned(),
                            "file = \"errors/50x.html\"".to_owned(),
                            &section,
                        );
                    }
                }
                (None, Some(body), None) => {
                    if page.format == ErrorPageFormat::Raw {
                        err(
                            field(&format!("{at}.format")),
                            "format = \"raw\" needs a file: the status line lives in it"
                                .to_owned(),
                            "format = \"body\" or add the file".to_owned(),
                            &section,
                        );
                    }
                    if body.len() > MAX_ERROR_PAGE_BYTES {
                        err(
                            field(&format!("{at}.body")),
                            format!(
                                "body is {} bytes (rule: maximum {MAX_ERROR_PAGE_BYTES})",
                                body.len()
                            ),
                            "shorten the body or use a file".to_owned(),
                            &section,
                        );
                    }
                    if body.trim().is_empty() {
                        err(
                            field(&format!("{at}.body")),
                            "body is empty: it would serve a blank page".to_owned(),
                            "a short HTML body or a file".to_owned(),
                            &section,
                        );
                    }
                }
                (None, None, Some(location)) => {
                    if page.format == ErrorPageFormat::Raw {
                        err(
                            field(&format!("{at}.format")),
                            "format = \"raw\" cannot be a redirect: the file carries a status line"
                                .to_owned(),
                            "format = \"body\" with location, or a file".to_owned(),
                            &section,
                        );
                    }
                    if let Some(cause) = error_location_problem(location) {
                        err(
                            field(&format!("{at}.location")),
                            cause,
                            "location = \"/maintenance\" or \"https://status.example.com/\""
                                .to_owned(),
                            &section,
                        );
                    }
                }
                (Some(_), Some(_), None) => err(
                    field(&at),
                    "file and body are mutually exclusive".to_owned(),
                    "keep one of the two".to_owned(),
                    &section,
                ),
                (_, _, Some(_)) => err(
                    field(&at),
                    "location, file and body are mutually exclusive".to_owned(),
                    "keep only location".to_owned(),
                    &section,
                ),
                (None, None, None) => err(
                    field(&at),
                    "an error page needs a file, a body or a location".to_owned(),
                    "file = \"errors/50x.html\", body = \"<h1>down</h1>\" or location = \"/maintenance\""
                        .to_owned(),
                    &section,
                ),
            }
            if page.location.is_some()
                && let Some(status) = page.status
                && (!(300..=399).contains(&status) || status == 304)
            {
                err(
                    field(&format!("{at}.status")),
                    format!(
                        "status = {status} cannot carry a redirect (rule: 300-399, without 304)"
                    ),
                    "status = 302 (or remove it)".to_owned(),
                    &section,
                );
            }
            if let Some(status) = page.status
                && (!(200..=599).contains(&status) || status == 204 || status == 304)
            {
                err(
                    field(&format!("{at}.status")),
                    format!(
                        "status = {status} cannot carry a page (rule: 200-599, without 204/304)"
                    ),
                    "status = 503".to_owned(),
                    &section,
                );
            }
            if page.content_type.trim().is_empty() {
                err(
                    field(&format!("{at}.content_type")),
                    "content_type must not be empty".to_owned(),
                    "content_type = \"text/html; charset=utf-8\"".to_owned(),
                    &section,
                );
            }
            if page.status.is_some() && page.format == ErrorPageFormat::Raw {
                err(
                    field(&format!("{at}.status")),
                    "a raw page carries its own status line: `status` would contradict it"
                        .to_owned(),
                    "remove status, or use format = \"body\"".to_owned(),
                    &section,
                );
            }
            if page.intercept && page.format == ErrorPageFormat::Raw {
                err(
                    field(&format!("{at}.intercept")),
                    "intercept is not allowed on a raw page: its status line is fixed".to_owned(),
                    "remove intercept, or use format = \"body\"".to_owned(),
                    &section,
                );
            }
        }
    }
}

/// Response compression (B-N6/H6).
fn check_listener_compression(
    name: &str,
    listener: &ListenerConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_COMPRESSION,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    // Response compression (B-N6/H6): an http-only feature whose options
    // are validated with the same grammar the dataplane applies.
    if listener.compression.gzip || listener.compression.brotli {
        if listener.mode != ListenerMode::Http {
            err(
                field("compression"),
                "compression is only meaningful in mode = \"http\"".to_owned(),
                "mode = \"http\" or remove [listener.<name>.compression]".to_owned(),
                &section,
            );
        }
        if !(1..=9).contains(&listener.compression.level) {
            err(
                field("compression.level"),
                format!(
                    "compression.level = {} is outside 1-9 (rule: 1 fastest to 9 smallest)",
                    listener.compression.level
                ),
                "level = 6".to_owned(),
                &section,
            );
        }
        if listener.compression.brotli_quality > 11 {
            err(
                field("compression.brotli_quality"),
                format!(
                    "compression.brotli_quality = {} is outside 0-11 (rule: 0 fastest to 11 smallest)",
                    listener.compression.brotli_quality
                ),
                "brotli_quality = 5".to_owned(),
                &section,
            );
        }
        if listener.compression.types.is_empty() {
            err(
                field("compression.types"),
                "compression.types is empty: no response could ever be compressed".to_owned(),
                "types = [\"text/*\", \"application/json\"] or disable compression".to_owned(),
                &section,
            );
        }
        for spec in &listener.compression.types {
            if let Err(why) = eqproxy_core::compression::MediaType::parse(spec) {
                err(
                    field("compression.types"),
                    why,
                    "types = [\"text/*\", \"application/json\"]".to_owned(),
                    &section,
                );
            }
        }
    }
}

/// Routing rules (v0.6, B-H3/B-H4): one validator per concern.
fn check_listener_rules(
    name: &str,
    listener: &ListenerConfig,
    config: &Config,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_RULE,
        );
    };
    let section = format!("[listener.{name}]");
    let field = |suffix: &str| format!("listener.{name}.{suffix}");

    if !listener.rules.is_empty() {
        if listener.mode != ListenerMode::Http {
            err(
                field("rules"),
                "routing rules are only meaningful in mode = \"http\"".to_owned(),
                format!("mode = \"http\" or remove [[listener.{name}.rules]]"),
                &section,
            );
        }
        if listener.rules.len() > MAX_RULES {
            err(
                field("rules"),
                format!(
                    "too many rules: {} (maximum {MAX_RULES} per listener)",
                    listener.rules.len()
                ),
                format!("reduce to {MAX_RULES} [[listener.{name}.rules]] tables"),
                &section,
            );
        }
        for (i, rule) in listener.rules.iter().enumerate() {
            check_rule_action(name, i, rule, config, source, file, result);
            check_rule_hash_and_mirror(name, i, rule, config, source, file, result);
            check_rule_headers(name, i, rule, source, file, result);
            check_rule_rate_and_auth(name, i, rule, source, file, result);
            check_rule_terminal(name, i, rule, config, source, file, result);
        }
    }
}

/// Exactly one action, its targets and the rewrite that shapes it.
#[allow(clippy::too_many_lines)]
fn check_rule_action(
    name: &str,
    i: usize,
    rule: &RuleConfig,
    config: &Config,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    macro_rules! err {
        ($field:expr, $cause:expr, $example:expr, $needle:expr $(,)?) => {
            push_semantic_error(
                result,
                file,
                source,
                $field,
                $cause,
                $example,
                $needle,
                codes::E_RULE_ACTION,
            )
        };
        ($field:expr, $cause:expr, $example:expr, $needle:expr, $code:expr $(,)?) => {
            push_semantic_error(
                result, file, source, $field, $cause, $example, $needle, $code,
            )
        };
    }
    let section = format!("[listener.{name}]");
    let rule_field = |suffix: &str| {
        if suffix.is_empty() {
            format!("listener.{name}.rules[{i}]")
        } else {
            format!("listener.{name}.rules[{i}].{suffix}")
        }
    };

    // Exactly one action per rule (v0.6 slice 2).
    let actions = u8::from(rule.use_backend.is_some())
        + u8::from(rule.split.is_some())
        + u8::from(rule.redirect.is_some())
        + u8::from(rule.direct_response.is_some());
    if actions != 1 {
        err!(
            rule_field(""),
            "set exactly one of use_backend, split, redirect or direct_response"
                .to_owned(),
            "use_backend = \"api\" (route) | split = [{ backend = \"stable\", weight = 90 }, { backend = \"canary\", weight = 10 }] | redirect = { status = 301, location = \"https://$host$request_uri\" } | direct_response = { status = 200, body = \"ok\" }".to_owned(),
            &section,
        );
    }
    // Weighted traffic split (B-I11): sound references,
    // bounded targets, no duplicates, at least one enabled.
    if let Some(targets) = &rule.split {
        if targets.len() < 2 {
            err!(
                rule_field("split"),
                "a split needs at least two targets (use use_backend for one backend)"
                    .to_owned(),
                "split = [{ backend = \"stable\", weight = 90 }, { backend = \"canary\", weight = 10 }]".to_owned(),
                &section,
            codes::E_SPLIT);
        }
        if targets.len() > MAX_SPLIT_TARGETS {
            err!(
                rule_field("split"),
                format!(
                    "too many targets: {} (maximum {MAX_SPLIT_TARGETS})",
                    targets.len()
                ),
                format!("reduce split to {MAX_SPLIT_TARGETS} targets"),
                &section,
                codes::E_SPLIT
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        for (j, target) in targets.iter().enumerate() {
            if !seen.insert(target.backend.as_str()) {
                err!(
                    rule_field(&format!("split[{j}].backend")),
                    format!("backend \"{}\" is listed twice", target.backend),
                    "each backend appears exactly once in split".to_owned(),
                    &section,
                    codes::E_SPLIT
                );
            }
            if !config.backend.contains_key(&target.backend) {
                err!(
                    rule_field(&format!("split[{j}].backend")),
                    format!("backend \"{}\" does not exist", target.backend),
                    format!(
                        "split = [{{ backend = \"{}\", weight = 90 }}] requires a [backend.{}] section",
                        target.backend, target.backend
                    ),
                    &section,
                    codes::E_SPLIT
                );
            }
            if target.weight > MAX_SERVER_WEIGHT {
                err!(
                    rule_field(&format!("split[{j}].weight")),
                    format!(
                        "weight = {} out of range (0..={MAX_SERVER_WEIGHT})",
                        target.weight
                    ),
                    "weight = 10 (0 = target disabled)".to_owned(),
                    &section,
                    codes::E_SPLIT
                );
            }
        }
        if !targets.iter().any(|target| target.weight > 0) {
            err!(
                rule_field("split"),
                "every target has weight = 0 (no request would ever be routed)".to_owned(),
                "give at least one target a weight above 0".to_owned(),
                &section,
                codes::E_SPLIT
            );
        }
    }
    if let Some(backend) = &rule.use_backend
        && !config.backend.contains_key(backend)
    {
        err!(
            rule_field("use_backend"),
            format!("backend \"{backend}\" does not exist"),
            format!("use_backend = \"{backend}\" requires a [backend.{backend}] section"),
            &section,
            codes::E_BACKEND
        );
    } // `rewrite` modifies a forwarding action only.
    if let Some(rewrite) = &rule.rewrite {
        if !rule.forwards() {
            err!(
                rule_field("rewrite"),
                "rewrite only applies to forwarding rules (use_backend or split)".to_owned(),
                "use_backend = \"api\" + [listener.LISTENER.rules.rewrite] (or use redirect)"
                    .to_owned(),
                &section,
            );
        }
        if rewrite.path_prefix_rewrite.is_none()
            && rewrite.path_replace.is_none()
            && rewrite.path_regex_replace.is_none()
            && rewrite.host_rewrite.is_none()
        {
            err!(
                rule_field("rewrite"),
                "rewrite sets no field".to_owned(),
                "path_prefix_rewrite = \"/v2\", path_replace = \"/v2\" or host_rewrite = \"internal\""
                    .to_owned(),
                &section,
            );
        }
        if rewrite.path_regex_replace.is_some() && rule.path_regex.is_none() {
            err!(
                rule_field("rewrite.path_regex_replace"),
                "path_regex_replace needs the rule's path_regex".to_owned(),
                "path_regex = \"/api(/|$)(.*)\" plus rewrite.path_regex_replace = \"/$2\""
                    .to_owned(),
                &section,
            );
        }
        let set_fields = usize::from(rewrite.path_prefix_rewrite.is_some())
            + usize::from(rewrite.path_replace.is_some())
            + usize::from(rewrite.path_regex_replace.is_some())
            + usize::from(rewrite.host_rewrite.is_some());
        if set_fields > 1 {
            err!(
                rule_field("rewrite"),
                "set exactly one rewrite action".to_owned(),
                "path_prefix_rewrite, path_replace, path_regex_replace or host_rewrite".to_owned(),
                &section,
            );
        }
        if let Some(replacement) = &rewrite.path_replace
            && (!(replacement.starts_with('/'))
                || replacement
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#'))
        {
            err!(
                rule_field("rewrite.path_replace"),
                "not a valid path".to_owned(),
                "path_replace = \"/v2\" (starts with /; no spaces, ? or #)".to_owned(),
                &section,
            );
        }
        if let Some(prefix) = &rewrite.path_prefix_rewrite {
            if rule.path_prefix.is_none() {
                err!(
                    rule_field("rewrite.path_prefix_rewrite"),
                    "path_prefix_rewrite needs the rule's path_prefix to replace".to_owned(),
                    "path_prefix = \"/api\" plus path_prefix_rewrite = \"/v2\"".to_owned(),
                    &section,
                );
            }
            if !(prefix.is_empty() || prefix.starts_with('/'))
                || prefix
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
            {
                err!(
                    rule_field("rewrite.path_prefix_rewrite"),
                    "not a valid path prefix".to_owned(),
                    "path_prefix_rewrite = \"/v2\" (starts with /; no spaces, ? or #)".to_owned(),
                    &section,
                );
            }
        }
        if let Some(host) = &rewrite.host_rewrite
            && (host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f))
        {
            err!(
                rule_field("rewrite.host_rewrite"),
                "not a valid host value".to_owned(),
                "host_rewrite = \"internal.svc\" (no spaces or control characters)".to_owned(),
                &section,
            );
        }
    }
}

/// Hash policy and request mirror (B-H3).
fn check_rule_hash_and_mirror(
    name: &str,
    i: usize,
    rule: &RuleConfig,
    config: &Config,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_RULE,
        );
    };
    let section = format!("[listener.{name}]");
    let rule_field = |suffix: &str| {
        if suffix.is_empty() {
            format!("listener.{name}.rules[{i}]")
        } else {
            format!("listener.{name}.rules[{i}].{suffix}")
        }
    };

    // Hash policy (B-H3, Envoy `hash_policy`): the key selects
    // among the split targets, so it needs a split with two or
    // more active targets. Per-server stickiness is
    // `[backend.*.affinity]`, not this field.
    if let Some(hash) = &rule.hash_policy {
        match hash_key_problem(&hash.key) {
            Some(cause) => err(
                rule_field("hash_policy.key"),
                cause,
                "key = \"cookie:session\" (or header:NAME, source, path, host)"
                    .to_owned(),
                &section,
            ),
            None => match &rule.split {
                None => err(
                    rule_field("hash_policy"),
                    "hash_policy needs a split action: with one backend there is nothing to hash between (use [backend.*.affinity] for per-server stickiness)"
                        .to_owned(),
                    "split = [{ backend = \"a\", weight = 1 }, { backend = \"b\", weight = 1 }] + hash_policy = { key = \"cookie:session\" }".to_owned(),
                    &section,
                ),
                Some(targets)
                    if targets.iter().filter(|t| t.weight > 0).count() < 2 => err(
                        rule_field("hash_policy"),
                        "hash_policy needs at least two targets with weight > 0"
                            .to_owned(),
                        "give two split targets a weight above 0".to_owned(),
                        &section,
                    ),
                Some(_) => {}
            },
        }
    }
    // Mirror policy (B-H3, Envoy `request_mirror_policies`):
    // a copy of the request to another backend, fire-and-forget.
    if let Some(mirror) = &rule.request_mirror {
        if !rule.forwards() {
            err(
                rule_field("request_mirror"),
                "request_mirror only applies to forwarding rules (use_backend or split)"
                    .to_owned(),
                "use_backend = \"api\" + [listener.LISTENER.rules.request_mirror] backend = \"shadow\"".to_owned(),
                &section,
            );
        }
        if !config.backend.contains_key(&mirror.backend) {
            err(
                rule_field("request_mirror.backend"),
                format!("backend \"{}\" does not exist", mirror.backend),
                format!(
                    "request_mirror = {{ backend = \"{}\" }} requires a [backend.{}] section",
                    mirror.backend, mirror.backend
                ),
                &section,
            );
        }
        if mirror.percentage == 0 || mirror.percentage > 100 {
            err(
                rule_field("request_mirror.percentage"),
                format!("percentage = {} out of range (1..=100)", mirror.percentage),
                "percentage = 10 (one in every ten requests); omit it for 100".to_owned(),
                &section,
            );
        }
    }
}

/// Header mutations and CORS (B-N4/B-I4/B-E17/B-I10).
#[allow(clippy::too_many_lines)]
fn check_rule_headers(
    name: &str,
    i: usize,
    rule: &RuleConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_RULE_HEADERS,
        );
    };
    let section = format!("[listener.{name}]");
    let rule_field = |suffix: &str| {
        if suffix.is_empty() {
            format!("listener.{name}.rules[{i}]")
        } else {
            format!("listener.{name}.rules[{i}].{suffix}")
        }
    };

    // Header actions (B-N4/B-I4/B-E17). Request-side ones
    // modify a forwarded request: forwarding actions only
    // (like `rewrite`). The proxy owns the framing headers.
    let request_header_ops = !rule.set_headers.is_empty()
        || !rule.add_headers.is_empty()
        || !rule.del_headers.is_empty();
    if request_header_ops && !rule.forwards() {
        err(
            rule_field("set_headers"),
            "set_headers/add_headers/del_headers only apply to forwarding rules (use_backend or split)"
                .to_owned(),
            "use_backend = \"api\" + set_headers = [{ name = \"x-beta\", value = \"on\" }] (or use response_headers)".to_owned(),
            &section,
        );
    }
    for (op_field, ops) in [
        ("set_headers", &rule.set_headers),
        ("add_headers", &rule.add_headers),
        ("response_headers", &rule.response_headers),
    ] {
        for (j, op) in ops.iter().enumerate() {
            let name = op.name.to_ascii_lowercase();
            if op.name.is_empty() || op.name.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
                err(
                    rule_field(&format!("{op_field}[{j}].name")),
                    "not a valid header name".to_owned(),
                    "name = \"x-beta\" (no spaces, control characters or :)".to_owned(),
                    &section,
                );
            }
            if matches!(name.as_str(), "content-length" | "transfer-encoding") {
                err(
                    rule_field(&format!("{op_field}[{j}].name")),
                    format!("{name} is a framing header the proxy owns"),
                    "a custom header like \"x-backend-hint\" (framing stays the proxy's job)"
                        .to_owned(),
                    &section,
                );
            }
            let allow_map = op_field == "response_headers" && rule.map.is_some();
            if let Err(cause) = validate_header_value_with_map(&op.value, allow_map) {
                err(
                    rule_field(&format!("{op_field}[{j}].value")),
                    cause.to_string(),
                    if allow_map {
                        "value = \"$map\" (literal text or $remote_addr, $host, $scheme, $map)"
                            .to_owned()
                    } else {
                        "value = \"$scheme\" (literal text or $remote_addr, $host, $scheme)"
                            .to_owned()
                    },
                    &section,
                );
            }
        }
    }
    for (j, name) in rule.del_headers.iter().enumerate() {
        let lowered = name.to_ascii_lowercase();
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
            err(
                rule_field(&format!("del_headers[{j}]")),
                "not a valid header name".to_owned(),
                "del_headers = [\"x-gone\"]".to_owned(),
                &section,
            );
        }
        if matches!(lowered.as_str(), "content-length" | "transfer-encoding") {
            err(
                rule_field(&format!("del_headers[{j}]")),
                format!("{lowered} is a framing header the proxy owns"),
                "del_headers = [\"x-gone\"] (a custom header; framing stays the proxy's job)"
                    .to_owned(),
                &section,
            );
        }
    }
    // CORS policy (B-I10).
    if let Some(cors) = &rule.cors {
        if !rule.forwards() {
            err(
                rule_field("cors"),
                "cors only applies to forwarding rules (use_backend or split)".to_owned(),
                "use_backend = \"api\" + [listener.LISTENER.rules.cors]".to_owned(),
                &section,
            );
        }
        if cors.allow_origin.is_empty() || cors.allow_origin.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            err(
                rule_field("cors.allow_origin"),
                "not a valid origin value".to_owned(),
                "allow_origin = \"https://app.example.com\"".to_owned(),
                &section,
            );
        }
        if cors.allow_origin == "*" && cors.allow_credentials {
            err(
                rule_field("cors.allow_origin"),
                "\"*\" cannot be combined with allow_credentials (the browser rejects that pair)"
                    .to_owned(),
                "allow_origin = \"https://app.example.com\" with allow_credentials = true"
                    .to_owned(),
                &section,
            );
        }
        for (op_field, value) in [
            ("cors.allow_methods", cors.allow_methods.as_deref()),
            ("cors.allow_headers", cors.allow_headers.as_deref()),
            ("cors.expose_headers", cors.expose_headers.as_deref()),
        ] {
            if let Some(value) = value
                && value.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                err(
                    rule_field(op_field),
                    "value contains control characters".to_owned(),
                    "comma-separated header list (e.g. \"GET, POST\")".to_owned(),
                    &section,
                );
            }
        }
    }
}

/// Rate limit and authentication (B-N8/B-I7/B-E16, B-N9/B-I9).
#[allow(clippy::too_many_lines)]
fn check_rule_rate_and_auth(
    name: &str,
    i: usize,
    rule: &RuleConfig,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        push_semantic_error(
            result,
            file,
            source,
            field,
            cause,
            example,
            needle,
            codes::E_RULE_AUTH,
        );
    };
    let section = format!("[listener.{name}]");
    let rule_field = |suffix: &str| {
        if suffix.is_empty() {
            format!("listener.{name}.rules[{i}]")
        } else {
            format!("listener.{name}.rules[{i}].{suffix}")
        }
    };

    // Rate limit (B-N8/B-I7/B-E16): explicit values only.
    if let Some(limit) = &rule.rate_limit {
        if limit.rate == 0 {
            err(
                rule_field("rate_limit.rate"),
                "rate must be at least 1".to_owned(),
                "rate = 10".to_owned(),
                &section,
            );
        }
        if limit.per.is_zero() {
            err(
                rule_field("rate_limit.per"),
                "per must be greater than zero".to_owned(),
                "per = \"1s\"".to_owned(),
                &section,
            );
        }
        if limit.burst == Some(0) {
            err(
                rule_field("rate_limit.burst"),
                "burst must be at least 1".to_owned(),
                "burst = 20".to_owned(),
                &section,
            );
        }
    }
    // Authentication (B-N9/B-I9): at least one mechanism;
    // htpasswd entries are parsed with the same code the
    // dataplane verifies with (defined once, Q8).
    if let Some(auth) = &rule.auth {
        if auth.url.is_none() && auth.kind.is_none() {
            err(
                rule_field("auth"),
                "auth needs at least one of url or type".to_owned(),
                "url = \"http://127.0.0.1:9000/verify\" (or type = \"basic\")".to_owned(),
                &section,
            );
        }
        if let Some(url) = &auth.url
            && let Err(cause) = eqproxy_core::auth::parse_auth_url(url)
        {
            err(
                rule_field("auth.url"),
                cause,
                "url = \"http://127.0.0.1:9000/verify\"".to_owned(),
                &section,
            );
        }
        if auth.kind.is_none() && (!auth.users.is_empty() || auth.realm.is_some()) {
            err(
                rule_field("auth.type"),
                "users and realm only apply to type = \"basic\"".to_owned(),
                "type = \"basic\"".to_owned(),
                &section,
            );
        }
        if auth.kind.is_some() && auth.users.is_empty() {
            err(
                rule_field("auth.users"),
                "basic auth needs at least one user".to_owned(),
                "users = [\"alice:$apr1$…\"]".to_owned(),
                &section,
            );
        }
        if auth.users.len() > MAX_AUTH_USERS {
            err(
                rule_field("auth.users"),
                format!(
                    "too many users: {} (maximum {MAX_AUTH_USERS} per rule)",
                    auth.users.len()
                ),
                format!("at most {MAX_AUTH_USERS} users entries"),
                &section,
            );
        }
        if let Err(cause) = eqproxy_core::auth::BasicUsers::parse(&auth.users) {
            err(
                rule_field("auth.users"),
                cause,
                "users = [\"alice:$apr1$…\"] (htpasswd entries)".to_owned(),
                &section,
            );
        }
        if let Some(realm) = &auth.realm
            && (realm.is_empty()
                || realm
                    .bytes()
                    .any(|b| b < 0x20 || b == 0x7f || b == b'"' || b == b'\\'))
        {
            err(
                rule_field("auth.realm"),
                "not a valid realm (no control characters, quotes or backslashes)".to_owned(),
                "realm = \"EQProxy\"".to_owned(),
                &section,
            );
        }
    }
}

/// Redirect, direct response, map reference and compile check.
#[allow(clippy::too_many_lines)]
fn check_rule_terminal(
    name: &str,
    i: usize,
    rule: &RuleConfig,
    config: &Config,
    source: &str,
    file: &Path,
    result: &mut CheckResult,
) {
    macro_rules! err {
        ($field:expr, $cause:expr, $example:expr, $needle:expr $(,)?) => {
            push_semantic_error(
                result,
                file,
                source,
                $field,
                $cause,
                $example,
                $needle,
                codes::E_RULE_TERMINAL,
            )
        };
        ($field:expr, $cause:expr, $example:expr, $needle:expr, $code:expr $(,)?) => {
            push_semantic_error(
                result, file, source, $field, $cause, $example, $needle, $code,
            )
        };
    }
    let section = format!("[listener.{name}]");
    let rule_field = |suffix: &str| {
        if suffix.is_empty() {
            format!("listener.{name}.rules[{i}]")
        } else {
            format!("listener.{name}.rules[{i}].{suffix}")
        }
    };

    if let Some(redirect) = &rule.redirect {
        if let Some(status) = redirect.status
            && !matches!(status, 301 | 302 | 303 | 307 | 308)
        {
            err!(
                rule_field("redirect.status"),
                format!("redirect status {status} is not a redirect (301, 302, 303, 307, 308)"),
                "status = 308".to_owned(),
                &section,
            );
        }
        if let Err(cause) = validate_location(&redirect.location) {
            err!(
                rule_field("redirect.location"),
                cause.to_string(),
                "location = \"https://$host$request_uri\"".to_owned(),
                &section,
            );
        }
    }
    if let Some(direct) = &rule.direct_response {
        if !(200..=599).contains(&direct.status) {
            err!(
                rule_field("direct_response.status"),
                format!(
                    "direct_response.status = {} out of range (200-599)",
                    direct.status
                ),
                "status = 200".to_owned(),
                &section,
            );
        }
        if let Some(content_type) = &direct.content_type
            && content_type.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            err!(
                rule_field("direct_response.content_type"),
                "content_type contains control characters".to_owned(),
                "content_type = \"text/plain\"".to_owned(),
                &section,
            );
        }
        if let Some(body) = &direct.body
            && body.len() > MAX_LOCAL_RESPONSE_BYTES
        {
            err!(
                rule_field("direct_response.body"),
                format!(
                    "direct_response.body is {} bytes (maximum {MAX_LOCAL_RESPONSE_BYTES})",
                    body.len()
                ),
                "shorter body, or a backend for large payloads".to_owned(),
                &section,
            );
        }
    }
    // Map-backed condition (C10): the referenced map must
    // exist (shape problems land in Rule::compile below).
    if let Some(map) = &rule.map
        && !config.maps.contains_key(&map.name)
    {
        err!(
            rule_field("map.name"),
            format!("map \"{}\" does not exist", map.name),
            format!(
                "map = {{ name = \"{}\", key = \"host\" }} requires a [maps.{}] section",
                map.name, map.name
            ),
            &section,
            codes::E_MAP
        );
    }
    let spec = match rule.to_spec(i) {
        Ok(spec) => Some(spec),
        Err(cause) => {
            let example = if cause.example.is_empty() {
                format!("rule \"{}\"", rule.name.clone().unwrap_or_default())
            } else {
                cause.example
            };
            err!(
                rule_field(cause.field.as_deref().unwrap_or("")),
                cause.cause,
                example,
                &section,
            );
            None
        }
    };
    if let Some(spec) = spec
        && let Err(cause) = Rule::compile(&spec)
    {
        let example = if cause.example.is_empty() {
            format!("rule \"{}\"", rule.name.clone().unwrap_or_default())
        } else {
            cause.example
        };
        err!(
            rule_field(cause.field.as_deref().unwrap_or("")),
            cause.cause,
            example,
            &section,
        );
    }
}

/// Warnings that depend on the listener as a whole.
fn check_listener_warnings(name: &str, listener: &ListenerConfig, result: &mut CheckResult) {
    if let Ok(addr) = listener.listen.parse::<SocketAddr>() {
        if !addr.ip().is_loopback() && listener.tls.is_none() {
            result.warnings.push(format!(
                "listener \"{name}\" listens on {addr} without TLS: expose it only on trusted networks or enable [listener.{name}.tls]"
            ));
        }
        if listener.maxconn > 65_535 {
            result.warnings.push(format!(
                "listener \"{name}\" maxconn={} needs ~{} descriptors; check `ulimit -n`",
                listener.maxconn,
                u64::from(listener.maxconn) * 2
            ));
        }
    }
}

/// Warnings that depend on the rule order and on split weights (D-03).
///
/// `first match wins`: a rule whose predicate is implied by an earlier rule
/// can never win, so the warning names both rules and their source lines.
/// Only a proven implication is reported (see [`rule_implies`]); conditions
/// that overlap without one containing the other stay silent.
fn check_rule_shadowing(
    name: &str,
    listener: &ListenerConfig,
    source_map: &SourceMap,
    file: &Path,
    result: &mut CheckResult,
) {
    for (later_index, later) in listener.rules.iter().enumerate() {
        if let Some(earlier_index) = listener.rules[..later_index]
            .iter()
            .position(|earlier| rule_implies(earlier, later))
        {
            let earlier = &listener.rules[earlier_index];
            let later_name = rule_display_name(later, later_index);
            let earlier_name = rule_display_name(earlier, earlier_index);
            result.warnings.push(format!(
                "listener \"{name}\": rule \"{later_name}\" ({}) is unreachable — shadowed by earlier rule \"{earlier_name}\" ({}): every request it can match also matches the earlier rule (first match wins)",
                rule_at(file, rule_location(source_map, name, later_index).as_ref()),
                rule_at(file, rule_location(source_map, name, earlier_index).as_ref()),
            ));
        }
    }
    for (index, rule) in listener.rules.iter().enumerate() {
        let Some(targets) = &rule.split else {
            continue;
        };
        // An all-zero split is already an error; warn only about a target
        // left disabled in a split that still routes traffic.
        if !targets.iter().any(|target| target.weight > 0) {
            continue;
        }
        for target in targets.iter().filter(|target| target.weight == 0) {
            let rule_name = rule_display_name(rule, index);
            result.warnings.push(format!(
                "listener \"{name}\": rule \"{rule_name}\" ({}) split target \"{}\" has weight = 0: it is disabled and receives no traffic; raise its weight above 0 to enable it, or remove the target",
                rule_at(file, rule_location(source_map, name, index).as_ref()),
                target.backend,
            ));
        }
    }
}

/// `name` of a rule, or the documented default `rule-N`.
fn rule_display_name(rule: &RuleConfig, index: usize) -> String {
    rule.name.clone().unwrap_or_else(|| format!("rule-{index}"))
}

/// Source position of rule `index`: its `[[listener.<name>.rules]]` header
/// (or the `rules` key for an inline array), falling back to the listener.
fn rule_location(source_map: &SourceMap, listener: &str, index: usize) -> Option<Location> {
    if let Some(location) = source_map.rules(listener).get(index).cloned().flatten() {
        return Some(location);
    }
    source_map
        .locate(&format!("listener.{listener}.rules"))
        .or_else(|| source_map.listener(listener))
}

/// `file:line` for a warning, or a named placeholder when the line is unknown.
fn rule_at(file: &Path, location: Option<&Location>) -> String {
    match location {
        Some(location) => format!("{}:{}", file.display(), location.line),
        None => format!("{} (line unknown)", file.display()),
    }
}

/// ASCII-only case-insensitive prefix check (same result as lowercasing
/// both sides, which is what the compiled host patterns do).
fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack.len() >= needle.len()
        && haystack.as_bytes()[..needle.len()].eq_ignore_ascii_case(needle.as_bytes())
}

/// Host condition of a rule (`Any` matches every host).
#[derive(Clone, Copy)]
enum HostCondition<'a> {
    Any,
    Exact(&'a str),
    Prefix(&'a str),
    Regex(&'a str),
    Invalid,
}

fn host_condition(rule: &RuleConfig) -> HostCondition<'_> {
    match (&rule.host, &rule.host_prefix, &rule.host_regex) {
        (None, None, None) => HostCondition::Any,
        (Some(host), None, None) => HostCondition::Exact(host),
        (None, Some(prefix), None) => HostCondition::Prefix(prefix),
        (None, None, Some(regex)) => HostCondition::Regex(regex),
        _ => HostCondition::Invalid,
    }
}

/// True when every host matching `later` also matches `earlier`.
fn host_implied(earlier: HostCondition<'_>, later: HostCondition<'_>) -> bool {
    use HostCondition as H;
    match (earlier, later) {
        (H::Invalid, _) | (_, H::Invalid) => false,
        (H::Any, _) => true,
        (H::Exact(want), H::Exact(got)) => want.eq_ignore_ascii_case(got),
        (H::Prefix(prefix), H::Exact(host)) => starts_with_ignore_ascii_case(host, prefix),
        (H::Prefix(prefix), H::Prefix(got)) => starts_with_ignore_ascii_case(got, prefix),
        // Host regexes run over the lowercased host (Q8).
        (H::Regex(regex), H::Exact(host)) => RegexMatcher::parse(regex)
            .is_ok_and(|matcher| matcher.is_match(&host.to_ascii_lowercase())),
        (H::Regex(want), H::Regex(got)) => want == got,
        _ => false,
    }
}

/// Path condition of a rule (`Any` matches every path).
#[derive(Clone, Copy)]
enum PathCondition<'a> {
    Any,
    Exact(&'a str),
    Prefix(&'a str),
    Regex(&'a str),
    Invalid,
}

fn path_condition(rule: &RuleConfig) -> PathCondition<'_> {
    match (&rule.path, &rule.path_prefix, &rule.path_regex) {
        (None, None, None) => PathCondition::Any,
        (Some(path), None, None) => PathCondition::Exact(path),
        (None, Some(prefix), None) => PathCondition::Prefix(prefix),
        (None, None, Some(regex)) => PathCondition::Regex(regex),
        _ => PathCondition::Invalid,
    }
}

/// True when every path matching `later` also matches `earlier`.
fn path_implied(earlier: PathCondition<'_>, later: PathCondition<'_>) -> bool {
    use PathCondition as P;
    match (earlier, later) {
        (P::Invalid, _) | (_, P::Invalid) => false,
        (P::Any, _) => true,
        (P::Exact(want), P::Exact(got)) | (P::Regex(want), P::Regex(got)) => want == got,
        (P::Prefix(prefix), P::Exact(path)) => path.starts_with(prefix),
        (P::Prefix(prefix), P::Prefix(got)) => got.starts_with(prefix),
        (P::Regex(regex), P::Exact(path)) => {
            RegexMatcher::parse(regex).is_ok_and(|matcher| matcher.is_match(path))
        }
        _ => false,
    }
}

/// True when every path `later` can match also survives `earlier`'s
/// `not_path_prefix` exclusions.
fn not_path_prefix_implied(earlier: &RuleConfig, later: &RuleConfig) -> bool {
    let later_path = path_condition(later);
    earlier.not_path_prefix.iter().all(|excluded| {
        // `later` itself removes every path with this prefix.
        if later
            .not_path_prefix
            .iter()
            .any(|own| excluded.starts_with(own.as_str()))
        {
            return true;
        }
        match later_path {
            PathCondition::Any | PathCondition::Invalid | PathCondition::Regex(_) => false,
            PathCondition::Exact(path) => !path.starts_with(excluded.as_str()),
            PathCondition::Prefix(prefix) => {
                !prefix.starts_with(excluded.as_str()) && !excluded.starts_with(prefix)
            }
        }
    })
}

fn methods_implied(earlier: &RuleConfig, later: &RuleConfig) -> bool {
    if earlier.methods.is_empty() {
        return true;
    }
    if later.methods.is_empty() {
        return false;
    }
    later
        .methods
        .iter()
        .all(|method| earlier.methods.contains(method))
}

/// One header or cookie value condition.
#[derive(Clone, Copy)]
enum ValueCondition<'a> {
    Present,
    Exact(&'a str),
    Regex(&'a str),
    Invalid,
}

fn header_condition(condition: &HeaderConditionConfig) -> ValueCondition<'_> {
    match (&condition.exact, &condition.regex, condition.present) {
        (Some(exact), None, false) => ValueCondition::Exact(exact),
        (None, Some(regex), false) => ValueCondition::Regex(regex),
        (None, None, true) => ValueCondition::Present,
        _ => ValueCondition::Invalid,
    }
}

fn cookie_condition(condition: &CookieConditionConfig) -> ValueCondition<'_> {
    match (&condition.exact, &condition.regex, condition.present) {
        (Some(exact), None, false) => ValueCondition::Exact(exact),
        (None, Some(regex), false) => ValueCondition::Regex(regex),
        (None, None, true) => ValueCondition::Present,
        _ => ValueCondition::Invalid,
    }
}

/// True when every value satisfying `later` also satisfies `earlier`.
fn value_implied(earlier: ValueCondition<'_>, later: ValueCondition<'_>) -> bool {
    use ValueCondition as V;
    match (earlier, later) {
        (V::Invalid, _) | (_, V::Invalid) => false,
        (V::Present, _) => true,
        (V::Exact(want), V::Exact(got)) | (V::Regex(want), V::Regex(got)) => want == got,
        (V::Regex(regex), V::Exact(value)) => {
            RegexMatcher::parse(regex).is_ok_and(|matcher| matcher.is_match(value))
        }
        _ => false,
    }
}

fn headers_implied(earlier: &[HeaderConditionConfig], later: &[HeaderConditionConfig]) -> bool {
    earlier.iter().all(|want| {
        later.iter().any(|got| {
            want.name.eq_ignore_ascii_case(&got.name)
                && value_implied(header_condition(want), header_condition(got))
        })
    })
}

fn cookies_implied(earlier: &[CookieConditionConfig], later: &[CookieConditionConfig]) -> bool {
    earlier.iter().all(|want| {
        later.iter().any(|got| {
            want.name.eq_ignore_ascii_case(&got.name)
                && value_implied(cookie_condition(want), cookie_condition(got))
        })
    })
}

/// Start and end addresses of one CIDR entry, or `None` when it does not
/// parse (the compiler already reports that error).
fn cidr_bounds(entry: &str) -> Option<(IpAddr, IpAddr)> {
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => (
            address.trim().parse::<IpAddr>().ok()?,
            Some(prefix.trim().parse::<u8>().ok()?),
        ),
        None => (entry.trim().parse::<IpAddr>().ok()?, None),
    };
    match address {
        IpAddr::V4(v4) => {
            let prefix = prefix.unwrap_or(32);
            if prefix > 32 {
                return None;
            }
            let host_bits = u32::from(32 - prefix);
            let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
            let network = u32::from(v4) & mask;
            Some((
                IpAddr::V4(Ipv4Addr::from(network)),
                IpAddr::V4(Ipv4Addr::from(network | !mask)),
            ))
        }
        IpAddr::V6(v6) => {
            let prefix = prefix.unwrap_or(128);
            if prefix > 128 {
                return None;
            }
            let host_bits = u32::from(128 - prefix);
            let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
            let network = u128::from(v6) & mask;
            Some((
                IpAddr::V6(std::net::Ipv6Addr::from(network)),
                IpAddr::V6(std::net::Ipv6Addr::from(network | !mask)),
            ))
        }
    }
}

fn ip_implied(earlier: &RuleConfig, later: &RuleConfig) -> bool {
    if earlier.ip.is_empty() {
        return true;
    }
    if later.ip.is_empty() {
        return false;
    }
    let Ok(allowed) = IpAllowlist::parse(&earlier.ip) else {
        return false;
    };
    later.ip.iter().all(|entry| match cidr_bounds(entry) {
        Some((low, high)) => allowed.contains(low) && allowed.contains(high),
        None => false,
    })
}

/// The lookup-key source of a map condition, normalized for comparison.
fn map_key_source(condition: &MapConditionConfig) -> Option<(String, Option<String>)> {
    match (&condition.key, &condition.header) {
        (Some(key), None) => Some((key.clone(), None)),
        (None, Some(header)) => Some((String::new(), Some(header.to_ascii_lowercase()))),
        _ => None,
    }
}

fn map_implied(earlier: &RuleConfig, later: &RuleConfig) -> bool {
    let Some(want) = &earlier.map else {
        return true;
    };
    let Some(got) = &later.map else {
        return false;
    };
    if want.name != got.name {
        return false;
    }
    match (map_key_source(want), map_key_source(got)) {
        (Some(want_key), Some(got_key)) if want_key == got_key => {}
        _ => return false,
    }
    match (&want.equals, &got.equals) {
        (None, _) => true,
        (Some(want), Some(got)) => want == got,
        (Some(_), None) => false,
    }
}

/// True when every request `later` can match also matches `earlier`: a
/// conservative implication over the compiled rule conditions. `false` means
/// "not proven", never "disjoint".
fn rule_implies(earlier: &RuleConfig, later: &RuleConfig) -> bool {
    host_implied(host_condition(earlier), host_condition(later))
        && path_implied(path_condition(earlier), path_condition(later))
        && not_path_prefix_implied(earlier, later)
        && methods_implied(earlier, later)
        && headers_implied(&earlier.headers, &later.headers)
        && cookies_implied(&earlier.cookies, &later.cookies)
        && ip_implied(earlier, later)
        && map_implied(earlier, later)
}

#[allow(clippy::too_many_lines)]
fn check_backends(config: &Config, source: &str, file: &Path, result: &mut CheckResult) {
    macro_rules! err {
        ($field:expr, $cause:expr, $example:expr, $needle:expr $(,)?) => {
            push_semantic_error(
                result,
                file,
                source,
                $field,
                $cause,
                $example,
                $needle,
                codes::E_BACKEND,
            )
        };
    }
    let mut kx_errors: Vec<ConfigError> = Vec::new();
    for (name, backend) in &config.backend {
        let section = format!("[backend.{name}]");
        let field = |suffix: &str| format!("backend.{name}.{suffix}");
        // Session affinity (B-H8/B-N13/B-I8).
        if let Some(affinity) = &backend.affinity {
            if affinity.mode != "cookie" && affinity.mode != "source" {
                err!(
                    field("affinity.mode"),
                    "mode must be \"cookie\" or \"source\"".to_owned(),
                    "mode = \"cookie\"".to_owned(),
                    &section,
                );
            }
            if let Some(cookie) = &affinity.cookie
                && (cookie.is_empty()
                    || cookie
                        .bytes()
                        .any(|b| b <= 0x20 || b == 0x7f || b == b';' || b == b'='))
            {
                err!(
                    field("affinity.cookie"),
                    "not a valid cookie name".to_owned(),
                    "cookie = \"eqproxy_affinity\"".to_owned(),
                    &section,
                );
            }
        }

        match (&backend.server, &backend.servers) {
            (None, None) => err!(
                field("server"),
                "the backend defines no servers".to_owned(),
                "server = \"127.0.0.1:9000\" (one server) or servers = [{ addr = \"127.0.0.1:9000\", weight = 1 }]".to_owned(),
                &section,
            ),
            (Some(_), Some(_)) => err!(
                field("servers"),
                "`server` and `servers` are mutually exclusive: define only one".to_owned(),
                "servers = [{ addr = \"127.0.0.1:9000\", weight = 1 }] (remove `server`)".to_owned(),
                &section,
            ),
            _ => {}
        }

        if let Some(servers) = &backend.servers
            && servers.is_empty()
        {
            err!(
                field("servers"),
                "`servers` is empty: the backend would have no destination".to_owned(),
                "servers = [{ addr = \"127.0.0.1:9000\", weight = 1 }]".to_owned(),
                &section,
            );
        }

        let entries = backend.server_entries();
        let mut seen_addrs = std::collections::BTreeSet::new();
        for (idx, entry) in entries.iter().copied().enumerate() {
            let addr = entry.addr;
            let weight = entry.weight;
            let suffix = if backend.server.is_some() {
                "server".to_owned()
            } else {
                format!("servers[{idx}].addr")
            };
            let target = crate::schema::parse_server_target(addr);
            if let Err(why) = &target {
                err!(
                    field(&suffix),
                    format!("{why} (expected IP:PORT, HOSTNAME:PORT or unix:/absolute/path)"),
                    "addr = \"127.0.0.1:9000\" (or \"api.internal:9000\", or \"unix:/run/app.sock\")"
                        .to_owned(),
                    &section,
                );
            }
            let is_unix = matches!(&target, Ok(crate::schema::ServerTarget::Unix(_)));
            // ADR-0043: a Unix target is local and has no transport address,
            // so the three knobs that need one cannot be silently ignored.
            if is_unix {
                if backend.proxy_protocol != crate::schema::ProxyProtocolMode::None {
                    err!(
                        field("proxy_protocol"),
                        "proxy_protocol cannot be sent to a Unix socket backend: there is no peer address to announce"
                            .to_owned(),
                        "drop `proxy_protocol` from this backend (ADR-0043)".to_owned(),
                        &section,
                    );
                }
                if backend.tls.is_some() {
                    err!(
                        field("tls"),
                        "TLS does not apply to a Unix socket backend: the connection never leaves the host"
                            .to_owned(),
                        "drop `tls` from this backend (ADR-0043)".to_owned(),
                        &section,
                    );
                }
                if entry.source.is_some() {
                    err!(
                        field(&format!("servers[{idx}].source")),
                        "source binds a TCP socket and cannot apply to a Unix target".to_owned(),
                        "drop `source` from this server, or use a TCP `addr`".to_owned(),
                        &section,
                    );
                }
            }
            if let Some(source) = entry.source
                && source.parse::<std::net::IpAddr>().is_err()
            {
                err!(
                    field(&format!("servers[{idx}].source")),
                    format!(
                        "source = \"{source}\" is not an IP address (hostnames are not resolved here)"
                    ),
                    "source = \"10.0.0.5\" (a literal IPv4 or IPv6 address)".to_owned(),
                    &section,
                );
            }
            if weight > MAX_SERVER_WEIGHT {
                err!(
                    field(&format!("servers[{idx}].weight")),
                    format!("weight = {weight} out of range (maximum {MAX_SERVER_WEIGHT})"),
                    "weight = 1 (range 0..=256; 0 = drained)".to_owned(),
                    &section,
                );
            }
            if entry.maxconn > MAX_SERVER_MAXCONN {
                err!(
                    field(&format!("servers[{idx}].maxconn")),
                    format!(
                        "maxconn = {} out of range (maximum {MAX_SERVER_MAXCONN})",
                        entry.maxconn
                    ),
                    "maxconn = 100 (range 0..=1000000; 0 = only the listener maxconn applies)"
                        .to_owned(),
                    &section,
                );
            }
            if entry.maxconn > 0 && weight == 0 {
                err!(
                    field(&format!("servers[{idx}].maxconn")),
                    "maxconn on a drained server (weight = 0) can never be reached: the slot is never selected"
                        .to_owned(),
                    "drop `maxconn` or give the server a weight above 0".to_owned(),
                    &section,
                );
            }
            if entry.priority > MAX_SERVER_PRIORITY {
                err!(
                    field(&format!("servers[{idx}].priority")),
                    format!(
                        "priority = {} out of range (maximum {MAX_SERVER_PRIORITY})",
                        entry.priority
                    ),
                    "priority = 10 (range 0..=255; higher fails over first)".to_owned(),
                    &section,
                );
            }
            if entry.priority > 0 && !entry.backup {
                err!(
                    field(&format!("servers[{idx}].priority")),
                    "priority is only meaningful on a backup server, and this slot is not `backup`"
                        .to_owned(),
                    "add `backup = true` to order it, or drop `priority`".to_owned(),
                    &section,
                );
            }
            // Hostnames are case-insensitive, Unix paths are not: lowercasing
            // every address would reject `/run/App.sock` and `/run/app.sock`
            // as duplicates of one another.
            let duplicate_key = match &target {
                Ok(crate::schema::ServerTarget::Unix(path)) => {
                    format!("unix:{}", path.display())
                }
                _ => addr.to_ascii_lowercase(),
            };
            if !seen_addrs.insert(duplicate_key) {
                err!(
                    field(&suffix),
                    format!("duplicate server: \"{addr}\" appears more than once"),
                    "each `addr` must be unique within the backend".to_owned(),
                    &section,
                );
            }
        }

        // `option allbackups` (B8): the whole backup tier balances at once,
        // so there is no rung left for `priority` to order — the reference
        // says so explicitly ("there will not be any priority order between
        // the backup servers anymore"). A silent no-op is refused, like
        // `priority` on a primary; and an option that has no backup server
        // to balance would be exactly that.
        if backend.all_backups {
            if let Some(idx) = entries.iter().position(|entry| entry.priority > 0) {
                err!(
                    field(&format!("servers[{idx}].priority")),
                    "all_backups = true balances every backup at once: no failover ladder is left for `priority` to order".to_owned(),
                    "drop `priority` (keep it only when one backup serves at a time)".to_owned(),
                    &section,
                );
            }
            if !entries.iter().any(|entry| entry.backup) {
                err!(
                    field("all_backups"),
                    "all_backups = true has no `backup = true` server to balance".to_owned(),
                    "mark the pool members `backup = true`, or drop `all_backups`".to_owned(),
                    &section,
                );
            }
        }

        // Slow start (B14): bounded like HAProxy `slowstart` (0 = off,
        // maximum 1h). A silent unbounded ramp would be a footgun.
        if backend.slow_start > std::time::Duration::from_secs(3600) {
            err!(
                field("slow_start"),
                format!(
                    "slow_start = \"{:?}\" out of range (maximum 1h)",
                    backend.slow_start
                ),
                "slow_start = \"30s\" (0s = disabled; maximum 1h)".to_owned(),
                &section,
            );
        }

        // Re-resolution (B-H13/B-N18/B-E15): bounded. "0s" = resolve
        // once at startup (no periodic re-resolution).
        if backend.resolve_interval > std::time::Duration::from_hours(24) {
            err!(
                field("resolve_interval"),
                format!(
                    "resolve_interval = \"{:?}\" out of range (maximum 24h)",
                    backend.resolve_interval
                ),
                "resolve_interval = \"30s\" (0s = resolve once at startup; maximum 24h)".to_owned(),
                &section,
            );
        }

        if let Some(hc) = &backend.health_check {
            if hc.interval.is_zero() {
                err!(
                    field("health_check.interval"),
                    "health_check.interval must be greater than 0".to_owned(),
                    "interval = \"2s\"".to_owned(),
                    &section,
                );
            }
            if hc.timeout.is_zero() {
                err!(
                    field("health_check.timeout"),
                    "health_check.timeout must be greater than 0".to_owned(),
                    "timeout = \"1s\"".to_owned(),
                    &section,
                );
            }
            if hc.fall == 0 {
                err!(
                    field("health_check.fall"),
                    "health_check.fall must be at least 1".to_owned(),
                    "fall = 3".to_owned(),
                    &section,
                );
            }
            if hc.rise == 0 {
                err!(
                    field("health_check.rise"),
                    "health_check.rise must be at least 1".to_owned(),
                    "rise = 2".to_owned(),
                    &section,
                );
            }

            if hc.kind == HealthCheckKind::Https {
                if backend.tls.is_none() {
                    err!(
                        field("health_check.type"),
                        "type = \"https\" needs [backend.<name>.tls]: the check uses that TLS configuration (CA, SNI, key-exchange policy and client certificate)"
                            .to_owned(),
                        "add [backend.api.tls] with verify/ca_file/server_name, or use type = \"http\""
                            .to_owned(),
                        &section,
                    );
                }
                for entry in backend.server_entries() {
                    if let Ok(crate::schema::ServerTarget::Unix(_)) =
                        crate::schema::parse_server_target(entry.addr)
                    {
                        err!(
                            field("health_check.type"),
                            "type = \"https\" cannot probe a Unix-domain socket: TLS needs an IP or hostname"
                                .to_owned(),
                            "use type = \"http\" for this Unix backend".to_owned(),
                            &section,
                        );
                    }
                }
            }
            if hc.kind == HealthCheckKind::Http || hc.kind == HealthCheckKind::Https {
                if let Err(cause) = StatusExpectation::parse(&hc.expect_status) {
                    err!(
                        field("health_check.expect_status"),
                        cause,
                        "expect_status = \"200-299\"".to_owned(),
                        &section,
                    );
                }
                if let Some(rstring) = &hc.expect_rstring
                    && let Err(cause) = RegexMatcher::parse(rstring)
                {
                    err!(
                        field("health_check.expect_rstring"),
                        cause,
                        "expect_rstring = \"^ok$\"".to_owned(),
                        &section,
                    );
                }
                if !hc.http_path.starts_with('/') {
                    err!(
                        field("health_check.http_path"),
                        format!(
                            "http_path = \"{}\" must start with '/' (rule: origin-form path)",
                            hc.http_path
                        ),
                        "http_path = \"/healthz\"".to_owned(),
                        &section,
                    );
                }
            }
        }

        if backend.maxqueue > MAX_QUEUE {
            err!(
                field("maxqueue"),
                format!(
                    "maxqueue = {} exceeds the budget (rule: 0..={MAX_QUEUE})",
                    backend.maxqueue
                ),
                "maxqueue = 64".to_owned(),
                &section,
            );
        }
        if backend.maxqueue > 0 && backend.timeout_queue.is_zero() {
            err!(
                field("timeout_queue"),
                "timeout_queue must be greater than 0 when maxqueue > 0".to_owned(),
                "timeout_queue = \"5s\"".to_owned(),
                &section,
            );
        }
        if backend.retries > MAX_RETRIES {
            err!(
                field("retries"),
                format!(
                    "retries = {} exceeds the maximum (rule: 0..={MAX_RETRIES})",
                    backend.retries
                ),
                "retries = 2".to_owned(),
                &section,
            );
        }
        if backend.retry_non_idempotent && backend.retries == 0 {
            result.warnings.push(format!(
                "backend \"{name}\" sets retry_non_idempotent but retries = 0: it has no effect"
            ));
        }

        if let Some(tls) = &backend.tls {
            for (cause, example) in alpn_problems(&tls.alpn) {
                err!(field("tls.alpn"), cause, example, &section);
            }
            // Post-quantum key-exchange policy offered to the backend
            // (`backend.*.tls.pqc`/`groups`): same names and coherence rules
            // as the listener side.
            kx_errors.extend(tls_kx_policy_errors(
                &format!("backend.{name}.tls"),
                tls.pqc,
                tls.groups.as_deref(),
                None,
                &section,
                source,
                file,
            ));
            // mTLS egress (v0.10.x): a client identity needs both PEMs, and
            // either one alone is a configuration error, never a silent
            // half-identity.
            match (&tls.client_cert, &tls.client_key) {
                (Some(_), None) => err!(
                    field("tls.client_cert"),
                    "client_cert needs client_key: both PEMs are required to present a client certificate"
                        .to_owned(),
                    "client_key = \"certs/client.key\"".to_owned(),
                    &section,
                ),
                (None, Some(_)) => err!(
                    field("tls.client_key"),
                    "client_key needs client_cert: both PEMs are required to present a client certificate"
                        .to_owned(),
                    "client_cert = \"certs/client.pem\"".to_owned(),
                    &section,
                ),
                _ => {}
            }
            // v0.7: `alpn = ["h2"]` on a backend is a real opt-in — the
            // dataplane speaks HTTP/2 to that backend (a `tcp` listener
            // relays bytes and ignores ALPN, as it always did).
            if !tls.verify && tls.ca_file.is_some() {
                result.warnings.push(format!(
                    "backend \"{name}\" sets ca_file but verify = false: the CA is unused and the backend is not verified"
                ));
            }
        }
    }
    result.errors.extend(kx_errors);
}

#[allow(clippy::too_many_lines)]
fn check_listener_tls(config: &Config, source: &str, file: &Path, result: &mut CheckResult) {
    macro_rules! err {
        ($field:expr, $cause:expr, $example:expr, $needle:expr $(,)?) => {
            push_semantic_error(
                result,
                file,
                source,
                $field,
                $cause,
                $example,
                $needle,
                codes::E_TLS,
            )
        };
    }
    let mut kx_errors: Vec<ConfigError> = Vec::new();
    for (name, listener) in &config.listener {
        if let Some(tls) = &listener.tls {
            let section = format!("[listener.{name}]");
            // A TLS listener needs certificate material: cert+key files or an
            // ACME set. Checked statically, before any socket or file read.
            if tls.acme.is_none() && (tls.cert.is_empty() || tls.key.is_empty()) {
                err!(
                    format!("listener.{name}.tls"),
                    "a TLS listener needs cert and key, or acme = \"<set>\"".to_owned(),
                    "cert = \"certs/fullchain.pem\" and key = \"certs/privkey.pem\", or acme = \"main\"".to_owned(),
                    &section,
                );
            }
            if let Some(max) = tls.max_version
                && max < tls.min_version
            {
                let label = |version: TlsVersion| match version {
                    TlsVersion::V1_2 => "1.2",
                    TlsVersion::V1_3 => "1.3",
                };
                err!(
                    format!("listener.{name}.tls.max_version"),
                    format!(
                        "max_version = \"{}\" is lower than min_version = \"{}\": no TLS version could be negotiated",
                        label(max),
                        label(tls.min_version)
                    ),
                    "max_version = \"1.3\" (or remove it)".to_owned(),
                    &section,
                );
            }
            for (cause, example) in alpn_problems(&tls.alpn) {
                err!(
                    format!("listener.{name}.tls.alpn"),
                    cause,
                    example,
                    &section,
                );
            }
            // Post-quantum key-exchange policy (`tls.pqc`/`tls.groups`):
            // names, duplicates and mode coherence are the same rules the
            // dataplane enforces.
            kx_errors.extend(tls_kx_policy_errors(
                &format!("listener.{name}.tls"),
                tls.pqc,
                tls.groups.as_deref(),
                tls.max_version,
                &section,
                source,
                file,
            ));
            // v0.7: a `mode = "http"` listener serves every ALPN protocol
            // it offers (`h2` terminates HTTP/2 and speaks HTTP/1.1 to the
            // backend; `http/1.1` terminates HTTP/1.1). Nothing to gate.
            // SNI certificates (B-I2/B-H10/B-E9): every entry needs
            // names, each name must be a DNS name (never an IP literal)
            // and no name may be claimed twice.
            let mut claimed: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for (index, cert) in tls.certs.iter().enumerate() {
                let field = format!("listener.{name}.tls.certs[{index}].names");
                if cert.names.is_empty() {
                    err!(
                        field.clone(),
                        "an SNI certificate needs at least one name (exact DNS name or *.domain)"
                            .to_owned(),
                        "names = [\"api.example.com\", \"*.api.example.com\"]".to_owned(),
                        &section,
                    );
                    continue;
                }
                for raw in &cert.names {
                    if let Some(cause) = sni_name_problem(raw) {
                        err!(
                            field.clone(),
                            cause,
                            "names = [\"api.example.com\", \"*.api.example.com\"]".to_owned(),
                            &section,
                        );
                        continue;
                    }
                    let key = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                    if let Some(previous) = claimed.insert(key.clone(), index)
                        && previous != index
                    {
                        err!(
                            field.clone(),
                            format!(
                                "\"{key}\" is already claimed by listener.{name}.tls.certs[{previous}]"
                            ),
                            "each SNI name belongs to exactly one certificate".to_owned(),
                            &section,
                        );
                    }
                }
            }
        }
    }
    result.errors.extend(kx_errors);
}

/// Builds the diagnostics of a `tls.pqc`/`tls.groups` pair on a listener or
/// backend TLS section.
///
/// Names, duplicates and mode coherence are the same rules the dataplane
/// enforces (`eqproxy_core::tls_policy`), so the gate cannot accept a policy
/// the runtime would reject — and a `require` policy cannot be combined with
/// a TLS 1.2 cap that would make the requirement unreachable (silently
/// overriding the cap is not an option). Returns the errors instead of
/// pushing them so a caller's own `err` closure keeps its borrow.
#[allow(clippy::too_many_arguments)]
fn tls_kx_policy_errors(
    prefix: &str,
    pqc: PqcMode,
    groups: Option<&[String]>,
    max: Option<TlsVersion>,
    needle: &str,
    source: &str,
    file: &Path,
) -> Vec<ConfigError> {
    let location = || find_line(source, needle).map(|line| Location { line, column: None });
    let mode = match pqc {
        PqcMode::Off => PqMode::Off,
        PqcMode::Prefer => PqMode::Prefer,
        PqcMode::Require => PqMode::Require,
    };
    let field = |suffix: &str| format!("{prefix}.{suffix}");
    let mut errors = Vec::new();
    let mut parsed = Vec::new();
    let mut names_ok = true;
    if let Some(raw_groups) = groups {
        for name in raw_groups {
            match KxGroupName::parse(name) {
                Ok(group) => parsed.push(group),
                Err(cause) => {
                    names_ok = false;
                    errors.push(ConfigError {
                        file: file.to_path_buf(),
                        location: location(),
                        field: Some(field("groups")),
                        cause,
                        example: "groups = [\"X25519MLKEM768\", \"X25519\", \"secp256r1\", \"secp384r1\"]"
                            .to_owned(),
                        code: codes::E_TLS,
                    });
                }
            }
        }
    }
    if names_ok && let Err(cause) = validate_groups(mode, groups.map(|_| parsed.as_slice())) {
        errors.push(ConfigError {
            file: file.to_path_buf(),
            location: location(),
            field: Some(field("groups")),
            cause,
            example: "groups = [\"X25519MLKEM768\", \"X25519\"] with pqc = \"prefer\"".to_owned(),
            code: codes::E_TLS,
        });
    }
    if mode == PqMode::Require && max == Some(TlsVersion::V1_2) {
        errors.push(ConfigError {
            file: file.to_path_buf(),
            location: location(),
            field: Some(field("max_version")),
            cause: "pqc = \"require\" accepts only the hybrid group, which exists in TLS 1.3 \
                    only, but max_version = \"1.2\" caps the endpoint at TLS 1.2: no handshake \
                    could ever satisfy both"
                .to_owned(),
            example: "max_version = \"1.3\" (or remove it), or use pqc = \"prefer\"".to_owned(),
            code: codes::E_TLS,
        });
    }
    errors
}

/// Problems of an error-page redirect target (`errorloc`, B-H16).
///
/// A static target only: `HAProxy`'s `errorloc` has no request template, and
/// an unresolved `$…` in a `Location` header would reach the client. Spaces
/// and control bytes are refused because they cannot be written to a header
/// verbatim.
fn error_location_problem(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty() {
        return Some("location is empty".to_owned());
    }
    if value.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Some("location contains spaces or control characters".to_owned());
    }
    if value.contains('$') {
        return Some(
            "location is static: request placeholders ($host, $uri) are not rendered here"
                .to_owned(),
        );
    }
    if !(value.starts_with('/') || value.starts_with("http://") || value.starts_with("https://")) {
        return Some(
            "location must start with / or be an absolute http:// or https:// URL".to_owned(),
        );
    }
    None
}

/// Problems of a `hash_policy.key` (B-H3): `source`, `path`, `host`,
/// `cookie:NAME` or `header:NAME` (name 1..=255 bytes, no controls).
fn hash_key_problem(raw: &str) -> Option<String> {
    let key = raw.trim();
    match key {
        "source" | "path" | "host" => None,
        _ => match key.split_once(':') {
            Some((kind, name)) if kind == "cookie" || kind == "header" => {
                if name.is_empty() || name.len() > 255 {
                    return Some(format!("\"{raw}\": the {kind} name must be 1..=255 bytes"));
                }
                if name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                    return Some(format!(
                        "\"{raw}\": the {kind} name must not contain spaces or control characters"
                    ));
                }
                None
            }
            Some((kind, _)) => Some(format!(
                "\"{raw}\": unknown key kind \"{kind}\" (use cookie:NAME or header:NAME)"
            )),
            None => Some(format!(
                "\"{raw}\": use source, path, host, cookie:NAME or header:NAME"
            )),
        },
    }
}

/// Problems of one configured SNI name (B-I2/B-H10/B-E9): a DNS name or
/// a `*.` wildcard for exactly one extra label. IP literals are rejected
/// because a TLS client never sends them as SNI (RFC 6066).
pub(crate) fn sni_name_problem(raw: &str) -> Option<String> {
    let name = raw.trim().trim_end_matches('.');
    if name.is_empty() {
        return Some("the SNI name is empty".to_owned());
    }
    if name.len() > 253 {
        return Some(format!("\"{raw}\" is longer than 253 bytes"));
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Some(format!(
            "\"{raw}\" is an IP literal: clients never send an IP as SNI (RFC 6066), so this name can never match — use a DNS name or drop it"
        ));
    }
    let labels = match name.strip_prefix("*.") {
        Some("") => {
            return Some(format!(
                "\"{raw}\": the wildcard needs a domain after it (*.example.com)"
            ));
        }
        Some(rest) => rest,
        None => {
            if name.contains('*') {
                return Some(format!(
                    "\"{raw}\": the wildcard must be the leftmost label (*.example.com)"
                ));
            }
            name
        }
    };
    if labels.contains('*') {
        return Some(format!(
            "\"{raw}\": only one wildcard label is allowed, as the leftmost one"
        ));
    }
    for label in labels.split('.') {
        if label.is_empty() {
            return Some(format!("\"{raw}\" has an empty label"));
        }
        if label.len() > 63 {
            return Some(format!(
                "\"{raw}\": label \"{label}\" is longer than 63 bytes"
            ));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Some(format!(
                "\"{raw}\": labels must be letters, digits or '-' (got \"{label}\")"
            ));
        }
    }
    None
}

/// Problems of an ALPN list: non-empty names, no duplicates (A14).
/// Returns (cause, example) pairs to insert with the error context.
fn alpn_problems(alpn: &[String]) -> Vec<(String, String)> {
    let mut problems = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for proto in alpn {
        if proto.is_empty() || proto.len() > 255 {
            problems.push((
                format!("invalid ALPN protocol \"{proto}\": must be 1..=255 bytes"),
                "alpn = [\"http/1.1\"]".to_owned(),
            ));
        }
        if !seen.insert(proto.as_str()) {
            problems.push((
                format!("duplicate ALPN protocol: \"{proto}\""),
                "alpn = [\"http/1.1\"]".to_owned(),
            ));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_str;
    use crate::schema::{BackendConfig, ListenerConfig, ListenerMode};
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn sni_names_accept_dns_and_single_label_wildcards_only() {
        for ok in [
            "api.example.com",
            "API.Example.COM.",
            "*.example.com",
            "a-b.example.test",
        ] {
            assert_eq!(sni_name_problem(ok), None, "{ok} must be accepted");
        }
        for (bad, needle) in [
            ("", "empty"),
            ("127.0.0.1", "IP literal"),
            ("::1", "IP literal"),
            ("api.*.example.com", "leftmost"),
            ("*", "leftmost"),
            ("a..example.com", "empty label"),
            ("api example.com", "labels must be"),
            ("*.com*", "leftmost"),
        ] {
            let problem =
                sni_name_problem(bad).unwrap_or_else(|| panic!("{bad:?} must be rejected"));
            assert!(
                problem.contains(needle),
                "{bad:?}: expected {needle:?}, got {problem:?}"
            );
        }
        let long = format!("{}.example.com", "a".repeat(64));
        assert!(sni_name_problem(&long).is_some_and(|p| p.contains("63")));
    }

    #[test]
    fn per_server_maxconn_is_bounded_and_meaningless_on_a_drained_slot() {
        // B-H16 `server … maxconn`: the ceiling is a resource budget, and a
        // cap on a `weight = 0` slot can never be reached — both are errors
        // with the field and the fix named, not silent passes.
        let over = check_source(
            "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", maxconn = 1000001 }]\n",
        );
        assert!(
            over.errors
                .iter()
                .any(|err| err.cause.contains("maxconn = 1000001 out of range")),
            "an over-budget cap must be refused: {:?}",
            over.errors
        );

        let drained = check_source(
            "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", weight = 0, maxconn = 10 }]\n",
        );
        assert!(
            drained
                .errors
                .iter()
                .any(|err| err.cause.contains("drained server")),
            "a cap on a drained slot must be refused: {:?}",
            drained.errors
        );

        let valid = check_source(
            "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", maxconn = 10 }]\n",
        );
        assert!(
            valid.is_valid(),
            "a bounded cap is valid: {:?}",
            valid.errors
        );
    }

    fn check_source(source: &str) -> CheckResult {
        let file = PathBuf::from("eqproxy.toml");
        let config = parse_str(source, &file).expect("valid TOML");
        check(&config, source, &file)
    }

    #[test]
    fn two_listeners_on_one_address_are_rejected_and_port_zero_is_exempt() {
        let duplicate = check_source(
            "schema_version = 1\n\
             [listener.a]\n\
             listen = \"127.0.0.1:8080\"\n\
             backend = \"api\"\n\
             [listener.b]\n\
             listen = \"127.0.0.1:8080\"\n\
             backend = \"api\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert_eq!(
            duplicate.errors.len(),
            1,
            "one error for the second listener: {:?}",
            duplicate.errors
        );
        let error = &duplicate.errors[0];
        assert_eq!(error.field.as_deref(), Some("listener.b.listen"));
        assert!(
            error.cause.contains("listener \"a\"")
                && error.cause.contains("listener \"b\"")
                && error.cause.contains("127.0.0.1:8080"),
            "the cause must name both listeners and the address: {}",
            error.cause
        );
        // Each `:0` listener gets its own ephemeral port, so they cannot
        // collide; rejecting them would break tests and short-lived previews.
        let ephemeral = check_source(
            "schema_version = 1\n\
             [listener.e1]\n\
             listen = \"127.0.0.1:0\"\n\
             backend = \"api\"\n\
             [listener.e2]\n\
             listen = \"127.0.0.1:0\"\n\
             backend = \"api\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            ephemeral.is_valid(),
            "two ephemeral listeners stay valid: {:?}",
            ephemeral.errors
        );
    }

    #[test]
    fn wildcard_and_concrete_listeners_on_one_port_overlap() {
        fn config(first: &str, second: &str) -> String {
            format!(
                "schema_version = 1\n\
                 [listener.a]\n\
                 listen = \"{first}\"\n\
                 backend = \"api\"\n\
                 [listener.b]\n\
                 listen = \"{second}\"\n\
                 backend = \"api\"\n\
                 [backend.api]\n\
                 server = \"127.0.0.1:9000\"\n"
            )
        }

        for (first, second) in [
            ("0.0.0.0:8080", "127.0.0.1:8080"),
            ("127.0.0.1:8080", "0.0.0.0:8080"),
            ("[::]:8080", "[::1]:8080"),
            ("[::1]:8080", "[::]:8080"),
            ("[::]:8080", "127.0.0.1:8080"),
            ("127.0.0.1:8080", "[::]:8080"),
            ("0.0.0.0:8080", "[::]:8080"),
            ("[::]:8080", "0.0.0.0:8080"),
            ("0.0.0.0:8080", "[::ffff:127.0.0.1]:8080"),
            ("[::ffff:127.0.0.1]:8080", "0.0.0.0:8080"),
            ("127.0.0.1:8080", "[::ffff:127.0.0.1]:8080"),
            ("[::ffff:127.0.0.1]:8080", "127.0.0.1:8080"),
            ("[::ffff:0.0.0.0]:8080", "127.0.0.1:8080"),
        ] {
            let result = check_source(&config(first, second));
            assert_eq!(
                result.errors.len(),
                1,
                "{first} and {second} must overlap: {:?}",
                result.errors
            );
            let error = &result.errors[0];
            assert_eq!(error.field.as_deref(), Some("listener.b.listen"));
            assert!(
                error.cause.contains("listener \"a\"")
                    && error.cause.contains("listener \"b\"")
                    && error.cause.contains(first)
                    && error.cause.contains(second)
                    && error.cause.contains("overlap"),
                "the cause must name both listeners, both addresses and the overlap: {}",
                error.cause
            );
        }

        for (first, second) in [
            ("0.0.0.0:8080", "[::1]:8080"),
            ("[::1]:8080", "0.0.0.0:8080"),
            ("127.0.0.1:8080", "127.0.0.2:8080"),
            ("[::ffff:127.0.0.1]:8080", "127.0.0.2:8080"),
            ("[::ffff:127.0.0.1]:8080", "[::1]:8080"),
            ("0.0.0.0:8080", "127.0.0.1:8081"),
            ("0.0.0.0:0", "127.0.0.1:0"),
            ("[::]:0", "[::1]:0"),
            ("[::]:0", "0.0.0.0:0"),
        ] {
            let result = check_source(&config(first, second));
            assert!(
                result.is_valid(),
                "{first} and {second} must stay valid: {:?}",
                result.errors
            );
        }
    }

    /// Config with `listeners` [listener.*] and `backends` [backend.*] built
    /// directly: the budget lives in `check`, and parsing thousands of
    /// TOML sections under the miri interpreter is pure cost.
    use crate::schema::MAX_SECTIONS_SCALED;

    fn config_with_sections(listeners: usize, backends: usize) -> Config {
        use std::collections::BTreeMap;
        let mut config = Config {
            acme: None,
            schema_version: SCHEMA_VERSION,
            listener: BTreeMap::new(),
            backend: BTreeMap::new(),
            maps: BTreeMap::new(),
            shutdown_grace: Duration::from_secs(10),
            metrics: crate::schema::MetricsConfig::default(),
            admin: None,
            access_log: None,
        };
        for i in 0..backends {
            config.backend.insert(
                format!("b{i}"),
                BackendConfig {
                    server: Some("127.0.0.1:9000".to_owned()),
                    ..BackendConfig::default()
                },
            );
        }
        for i in 0..listeners {
            config.listener.insert(
                format!("l{i}"),
                ListenerConfig {
                    listen: "127.0.0.1:0".to_owned(),
                    mode: ListenerMode::Tcp,
                    backend: Some("b0".to_owned()),
                    redirect: None,
                    default_response: None,
                    maxconn: 1024,
                    connect_timeout: Duration::from_secs(5),
                    idle_timeout: Duration::from_secs(60),
                    client_header_timeout: Duration::from_secs(5),
                    server_header_timeout: Duration::from_secs(30),
                    backend_read_timeout: Duration::ZERO,
                    backend_send_timeout: Duration::ZERO,
                    max_stream_duration: Duration::ZERO,
                    limits: crate::schema::LimitsConfig::default(),
                    tls: None,
                    quic: false,
                    proxy_receive: false,
                    proxy_allow: Vec::new(),
                    forwarded_headers: ForwardedHeaders::default(),
                    real_ip_cidrs: Vec::new(),
                    real_ip_header: None,
                    real_ip_recursive: false,
                    local_response: None,
                    compression: crate::schema::CompressionConfig::default(),
                    plugin: None,
                    cache: None,
                    rules: Vec::new(),
                    error_pages: Vec::new(),
                    force_proxy_date: false,
                    continue_headers: Vec::new(),
                },
            );
        }
        config
    }

    fn check_config(config: &Config) -> CheckResult {
        check(config, "", Path::new("eqproxy.toml"))
    }

    #[test]
    fn plugin_bounds_are_enforced_and_http_mode_is_required() {
        let valid = r#"
            schema_version = 1
            [listener.web]
            listen = "127.0.0.1:8080"
            mode = "http"
            backend = "api"
            [listener.web.plugin]
            path = "plugins/filter.wasm"
            fuel = 1000000
            timeout = "10ms"
            memory_bytes = 2097152
            max_header_ops = 8
            on_error = "open"
            [backend.api]
            server = "127.0.0.1:9000"
        "#;
        let result = check_source(valid);
        assert!(result.errors.is_empty(), "{:?}", result.errors);

        for (snippet, field) in [
            ("path = \"\"", "listener.web.plugin.path"),
            ("fuel = 0", "listener.web.plugin.fuel"),
            ("timeout = \"0s\"", "listener.web.plugin.timeout"),
            ("memory_bytes = 1024", "listener.web.plugin.memory_bytes"),
            ("max_header_ops = 0", "listener.web.plugin.max_header_ops"),
        ] {
            let path_line = if std::path::Path::new(field)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("path"))
            {
                ""
            } else {
                "path = \"p.wasm\""
            };
            let source = format!(
                r#"
                schema_version = 1
                [listener.web]
                listen = "127.0.0.1:8080"
                mode = "http"
                backend = "api"
                [listener.web.plugin]
                {path_line}
                {snippet}
                [backend.api]
                server = "127.0.0.1:9000"
                "#
            );
            let result = check_source(&source);
            assert!(
                result
                    .errors
                    .iter()
                    .any(|error| error.field.as_deref() == Some(field)),
                "missing {field} for {snippet}: {:?}",
                result.errors
            );
        }

        // A plugin filters HTTP requests only: a TCP listener rejects it.
        let tcp = r#"
            schema_version = 1
            [listener.db]
            listen = "127.0.0.1:5432"
            mode = "tcp"
            backend = "pg"
            [listener.db.plugin]
            path = "p.wasm"
            [backend.pg]
            server = "127.0.0.1:5433"
        "#;
        let result = check_source(tcp);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.field.as_deref() == Some("listener.db.plugin")),
            "{:?}",
            result.errors
        );

        // The ABI receives at most 64 KiB of head: a larger listener budget
        // is refused instead of truncating valid requests.
        let head = r#"
            schema_version = 1
            [listener.web]
            listen = "127.0.0.1:8080"
            mode = "http"
            backend = "api"
            [listener.web.limits]
            max_head_bytes = 131072
            [listener.web.plugin]
            path = "p.wasm"
            [backend.api]
            server = "127.0.0.1:9000"
        "#;
        let result = check_source(head);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.field.as_deref() == Some("listener.web.limits.max_head_bytes")),
            "{:?}",
            result.errors
        );
    }

    #[test]
    fn limits_bounds_are_enforced_and_the_defaults_are_valid() {
        let valid = r#"
            schema_version = 1
            [listener.web]
            listen = "127.0.0.1:8080"
            backend = "api"
            [listener.web.limits]
            max_head_bytes = 32768
            max_headers = 200
            max_body_bytes = 1048576
            stream_buffer_bytes = 16384
            [backend.api]
            server = "127.0.0.1:9000"
        "#;
        let result = check_source(valid);
        assert!(result.errors.is_empty(), "{:?}", result.errors);

        // An empty table resolves to the historical defaults: 16 KiB head,
        // 100 headers, no body cap and protocol-default pipes.
        let defaults = r#"
            schema_version = 1
            [listener.web]
            listen = "127.0.0.1:8080"
            backend = "api"
            [listener.web.limits]
            [backend.api]
            server = "127.0.0.1:9000"
        "#;
        let result = check_source(defaults);
        assert!(result.errors.is_empty(), "{:?}", result.errors);

        for (snippet, field) in [
            ("max_head_bytes = 16", "listener.web.limits.max_head_bytes"),
            ("max_headers = 0", "listener.web.limits.max_headers"),
            (
                "stream_buffer_bytes = 0",
                "listener.web.limits.stream_buffer_bytes",
            ),
        ] {
            let source = format!(
                r#"
                schema_version = 1
                [listener.web]
                listen = "127.0.0.1:8080"
                backend = "api"
                [listener.web.limits]
                {snippet}
                [backend.api]
                server = "127.0.0.1:9000"
                "#
            );
            let result = check_source(&source);
            assert!(
                result
                    .errors
                    .iter()
                    .any(|e| e.field.as_deref() == Some(field)),
                "missing {field} for {snippet}: {:?}",
                result.errors
            );
        }
    }

    #[test]
    fn http_check_errors_name_field_and_rule() {
        let result = check_source(
            r#"
            schema_version = 1
            [backend.api]
            server = "127.0.0.1:9000"
            [backend.api.health_check]
            type = "http"
            expect_status = "300-200"
            expect_rstring = "("
            http_path = "healthz"
            "#,
        );
        let fields: Vec<_> = result
            .errors
            .iter()
            .filter_map(|e| e.field.clone())
            .collect();
        for expected in [
            "backend.api.health_check.expect_status",
            "backend.api.health_check.expect_rstring",
            "backend.api.health_check.http_path",
        ] {
            assert!(
                fields.iter().any(|f| f == expected),
                "missing error for {expected}: {fields:?}"
            );
        }
        for e in &result.errors {
            assert!(
                e.cause.contains("rule:"),
                "cause must name the rule: {}",
                e.cause
            );
        }
    }

    #[test]
    fn proxy_receive_forwarded_and_local_response_rules() {
        let result = check_source(
            r#"
            schema_version = 1
            [listener.web]
            listen = "127.0.0.1:8080"
            mode = "tcp"
            backend = "api"
            proxy_receive = true
            forwarded_headers = "append"
            [listener.web.local_response]
            status = 999
            body = "x"
            content_type = ""
            [backend.api]
            server = "127.0.0.1:9000"
            "#,
        );
        let fields: Vec<_> = result
            .errors
            .iter()
            .filter_map(|e| e.field.clone())
            .collect();
        for expected in [
            "listener.web.proxy_allow",
            "listener.web.forwarded_headers",
            "listener.web.local_response.status",
            "listener.web.local_response.content_type",
            "listener.web.local_response",
        ] {
            assert!(
                fields.iter().any(|f| f == expected),
                "missing error for {expected}: {fields:?}"
            );
        }
    }

    /// Authentication (B-N9/B-I9): every bad auth block is rejected
    /// naming its field and the fix; a well-formed pair of mechanisms
    /// validates.
    #[test]
    fn auth_rules_name_the_field_and_the_fix() {
        let source_for = |auth: &str| {
            format!(
                "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\n[[listener.web.rules]]\npath = \"/x\"\nuse_backend = \"api\"\n{auth}\n[backend.api]\nserver = \"127.0.0.1:9000\"\n"
            )
        };
        for (auth, field, why) in [
            (
                "[listener.web.rules.auth]\nrealm = \"x\"",
                "listener.web.rules[0].auth",
                "at least one of url or type",
            ),
            (
                "[listener.web.rules.auth]\nurl = \"https://auth.example/verify\"",
                "listener.web.rules[0].auth.url",
                "http:// only",
            ),
            (
                "[listener.web.rules.auth]\ntype = \"basic\"",
                "listener.web.rules[0].auth.users",
                "at least one user",
            ),
            (
                "[listener.web.rules.auth]\nusers = [\"alice:x\"]",
                "listener.web.rules[0].auth.type",
                "only apply to type",
            ),
            (
                "[listener.web.rules.auth]\ntype = \"basic\"\nusers = [\"alice:$2y$05$abcdefghijklmnopqrstuv\"]",
                "listener.web.rules[0].auth.users",
                "openssl passwd -apr1",
            ),
            (
                "[listener.web.rules.auth]\ntype = \"basic\"\nusers = [\"alice:x\"]\nrealm = \"bad\\\"realm\"",
                "listener.web.rules[0].auth.realm",
                "realm",
            ),
        ] {
            let result = check_source(&source_for(auth));
            let err = result
                .errors
                .iter()
                .find(|err| err.field.as_deref() == Some(field))
                .unwrap_or_else(|| panic!("no error for {field}: {:?}", result.errors));
            assert!(
                err.cause.contains(why),
                "cause must contain {why:?}: {}",
                err.cause
            );
        }
        for auth in [
            "[listener.web.rules.auth]\ntype = \"basic\"\nusers = [\"alice:$apr1$eqpr0xyS$DDjQzF4.2qDil6v9iW4Xo1\"]\nrealm = \"EQProxy\"",
            "[listener.web.rules.auth]\nurl = \"http://127.0.0.1:9000/verify\"",
            "[listener.web.rules.auth]\nurl = \"http://auth.example/verify\"\ntype = \"basic\"\nusers = [\"alice:x\"]",
        ] {
            let result = check_source(&source_for(auth));
            assert!(result.is_valid(), "unexpected errors: {:?}", result.errors);
        }
    }

    #[test]
    fn queue_and_retries_rules() {
        let result = check_source(
            r#"
            schema_version = 1
            [backend.api]
            server = "127.0.0.1:9000"
            maxqueue = 100000
            timeout_queue = "0s"
            retries = 9
            "#,
        );
        let fields: Vec<_> = result
            .errors
            .iter()
            .filter_map(|e| e.field.clone())
            .collect();
        for expected in [
            "backend.api.maxqueue",
            "backend.api.timeout_queue",
            "backend.api.retries",
        ] {
            assert!(
                fields.iter().any(|f| f == expected),
                "missing error for {expected}: {fields:?}"
            );
        }
    }

    #[test]
    fn v05_full_config_is_valid() {
        let result = check_source(
            r#"
            schema_version = 1
            [metrics]
            detailed = true
            [listener.web]
            listen = "127.0.0.1:8080"
            mode = "http"
            backend = "api"
            proxy_receive = true
            proxy_allow = ["10.0.0.0/8", "192.0.2.1"]
            forwarded_headers = "append"
            [listener.web.local_response]
            status = 503
            body = "gone"
            [listener.web.tls]
            cert = "c.pem"
            key = "k.pem"
            client_ca = "ca.pem"
            [backend.api]
            servers = [{ addr = "127.0.0.1:9000", weight = 1 }]
            maxqueue = 64
            timeout_queue = "2s"
            retries = 2
            [backend.api.health_check]
            type = "http"
            http_path = "/healthz"
            expect_status = "200-299,301"
            expect_rstring = "ok"
            passive = true
            "#,
        );
        assert!(result.is_valid(), "unexpected errors: {:?}", result.errors);
    }

    #[test]
    fn tls_max_version_must_not_be_lower_than_min_and_quic_needs_13() {
        let base = |max: &str, quic: bool| {
            format!(
                "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nquic = {quic}\nbackend = \"api\"\n[listener.web.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\nmin_version = \"1.3\"\nmax_version = \"{max}\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n"
            )
        };
        let capped = check_source(&base("1.2", false));
        assert!(
            capped.errors.iter().any(|error| {
                error.field.as_deref() == Some("listener.web.tls.max_version")
                    && error.cause.contains("lower than min_version")
            }),
            "max 1.2 with min 1.3 has no version to negotiate: {:?}",
            capped.errors
        );
        let valid_cap = check_source(&base("1.3", false));
        assert!(
            valid_cap.is_valid(),
            "min=max=1.3 is a valid range: {:?}",
            valid_cap.errors
        );
        let quic_cap = check_source(&base("1.2", true));
        assert!(
            quic_cap.errors.iter().any(|error| {
                error.field.as_deref() == Some("listener.web.tls.max_version")
                    && error.cause.contains("needs TLS 1.3")
            }),
            "QUIC cannot run with max_version 1.2: {:?}",
            quic_cap.errors
        );
    }

    #[test]
    fn pqc_modes_and_group_lists_are_validated_on_listeners_and_backends() {
        let listener = |extra: &str| {
            format!(
                "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\n[listener.web.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\n{extra}[backend.api]\nserver = \"127.0.0.1:9000\"\n"
            )
        };
        // The default (`prefer`, mode-default groups) and every coherent
        // explicit combination are accepted.
        for extra in [
            "",
            "pqc = \"prefer\"\n",
            "pqc = \"prefer\"\ngroups = [\"X25519MLKEM768\", \"X25519\"]\n",
            "pqc = \"off\"\n",
            "pqc = \"off\"\ngroups = [\"X25519\", \"secp256r1\"]\n",
            "pqc = \"require\"\n",
            "pqc = \"require\"\ngroups = [\"X25519MLKEM768\"]\nmax_version = \"1.3\"\n",
        ] {
            let result = check_source(&listener(extra));
            assert!(result.is_valid(), "{extra}: {:?}", result.errors);
        }
        let field_errors = |result: &CheckResult, field: &str| {
            result
                .errors
                .iter()
                .filter(|error| error.field.as_deref() == Some(field))
                .map(|error| error.cause.clone())
                .collect::<Vec<_>>()
        };
        // require + 1.2 cap: unreachable requirement, rejected with the
        // field that contradicts it.
        let capped = check_source(&listener("pqc = \"require\"\nmax_version = \"1.2\"\n"));
        let causes = field_errors(&capped, "listener.web.tls.max_version");
        assert!(
            causes.iter().any(|cause| cause.contains("TLS 1.3")),
            "require + max 1.2 must be rejected: {causes:?}"
        );
        // require cannot keep a classical fallback in the list.
        let classical = check_source(&listener(
            "pqc = \"require\"\ngroups = [\"X25519MLKEM768\", \"X25519\"]\n",
        ));
        assert!(
            field_errors(&classical, "listener.web.tls.groups")
                .iter()
                .any(|cause| cause.contains("only the hybrid group")),
            "{:?}",
            classical.errors
        );
        // prefer needs the hybrid group and a classical fallback.
        let no_hybrid = check_source(&listener("pqc = \"prefer\"\ngroups = [\"X25519\"]\n"));
        assert!(
            field_errors(&no_hybrid, "listener.web.tls.groups")
                .iter()
                .any(|cause| cause.contains("needs the hybrid group")),
            "{:?}",
            no_hybrid.errors
        );
        let no_fallback = check_source(&listener(
            "pqc = \"prefer\"\ngroups = [\"X25519MLKEM768\"]\n",
        ));
        assert!(
            field_errors(&no_fallback, "listener.web.tls.groups")
                .iter()
                .any(|cause| cause.contains("classical fallback")),
            "{:?}",
            no_fallback.errors
        );
        // off cannot offer the hybrid group at all.
        let off_hybrid = check_source(&listener("pqc = \"off\"\ngroups = [\"X25519MLKEM768\"]\n"));
        assert!(
            field_errors(&off_hybrid, "listener.web.tls.groups")
                .iter()
                .any(|cause| cause.contains("cannot offer the hybrid group")),
            "{:?}",
            off_hybrid.errors
        );
        // Unknown names, duplicates and an explicitly empty list are errors,
        // never silently dropped.
        let unknown = check_source(&listener(
            "pqc = \"prefer\"\ngroups = [\"SecP256r1MLKEM768\"]\n",
        ));
        assert!(
            field_errors(&unknown, "listener.web.tls.groups")
                .iter()
                .any(|cause| cause.contains("not a supported key-exchange group")),
            "{:?}",
            unknown.errors
        );
        let duplicate = check_source(&listener(
            "pqc = \"prefer\"\ngroups = [\"X25519MLKEM768\", \"X25519\", \"X25519\"]\n",
        ));
        assert!(
            field_errors(&duplicate, "listener.web.tls.groups")
                .iter()
                .any(|cause| cause.contains("more than once")),
            "{:?}",
            duplicate.errors
        );
        let empty = check_source(&listener("pqc = \"prefer\"\ngroups = []\n"));
        assert!(
            field_errors(&empty, "listener.web.tls.groups")
                .iter()
                .any(|cause| cause.contains("groups is empty")),
            "{:?}",
            empty.errors
        );
    }

    #[test]
    fn backend_client_identity_and_https_health_are_validated() {
        let base = |extra_tls: &str, health: &str| {
            format!(
                "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:9000\"\n[backend.api.tls]\nverify = true\n{extra_tls}\n[backend.api.health_check]\n{health}"
            )
        };
        let fields = |result: &CheckResult| {
            result
                .errors
                .iter()
                .filter_map(|error| error.field.clone())
                .collect::<Vec<_>>()
        };

        // Both PEMs or neither: a half identity is an error with its field.
        let only_cert = check_source(&base("client_cert = \"c.pem\"", "type = \"tcp\""));
        assert!(
            fields(&only_cert)
                .iter()
                .any(|field| field == "backend.api.tls.client_cert"),
            "{:?}",
            only_cert.errors
        );
        let only_key = check_source(&base("client_key = \"k.pem\"", "type = \"tcp\""));
        assert!(
            fields(&only_key)
                .iter()
                .any(|field| field == "backend.api.tls.client_key"),
            "{:?}",
            only_key.errors
        );
        let pair = check_source(&base(
            "client_cert = \"c.pem\"\nclient_key = \"k.pem\"",
            "type = \"tcp\"",
        ));
        assert!(pair.is_valid(), "{:?}", pair.errors);

        // `https` needs the backend TLS section...
        let no_tls = check_source(
            "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:9000\"\n[backend.api.health_check]\ntype = \"https\"\n",
        );
        assert!(
            fields(&no_tls)
                .iter()
                .any(|field| field == "backend.api.health_check.type"),
            "{:?}",
            no_tls.errors
        );
        // ... and cannot probe a Unix socket.
        let unix_backend = check_source(
            "schema_version = 1\n[backend.api]\nserver = \"unix:/run/app.sock\"\n[backend.api.tls]\nverify = true\n[backend.api.health_check]\ntype = \"https\"\n",
        );
        assert!(
            fields(&unix_backend)
                .iter()
                .any(|field| field == "backend.api.health_check.type"),
            "{:?}",
            unix_backend.errors
        );
        // A TCP backend with TLS and an https check is valid.
        let ok = check_source(&base(
            "",
            "type = \"https\"\nhttp_path = \"/healthz\"\nexpect_status = \"200-299\"",
        ));
        assert!(ok.is_valid(), "{:?}", ok.errors);
    }

    #[test]
    fn backend_pqc_policy_uses_the_same_rules_and_field_path() {
        let base = "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:9000\"\n[backend.api.tls]\nverify = true\n";
        let valid = check_source(&format!(
            "{base}pqc = \"require\"\ngroups = [\"X25519MLKEM768\"]\n"
        ));
        assert!(valid.is_valid(), "errors: {:?}", valid.errors);
        let invalid = check_source(&format!(
            "{base}pqc = \"require\"\ngroups = [\"X25519MLKEM768\", \"X25519\"]\n"
        ));
        assert!(
            invalid.errors.iter().any(|error| {
                error.field.as_deref() == Some("backend.api.tls.groups")
                    && error.cause.contains("only the hybrid group")
            }),
            "backend field path and rule: {:?}",
            invalid.errors
        );
    }

    #[test]
    fn error_page_location_is_static_and_3xx_only() {
        let base = "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:9000\"\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\nmode = \"http\"\n";
        let valid = check_source(&format!(
            "{base}[[listener.web.error_pages]]\ncodes = [503]\nlocation = \"https://status.example.test/maintenance\"\nstatus = 303\n"
        ));
        assert!(valid.is_valid(), "errors: {:?}", valid.errors);

        for (body, expected) in [
            ("location = \"/x\"\nbody = \"a\"\n", "mutually exclusive"),
            (
                "location = \"/x\"\nstatus = 200\n",
                "cannot carry a redirect",
            ),
            ("location = \"/$host\"\n", "static"),
            ("location = \"relative/x\"\n", "must start with /"),
        ] {
            let result = check_source(&format!(
                "{base}[[listener.web.error_pages]]\ncodes = [503]\n{body}"
            ));
            assert!(
                result
                    .errors
                    .iter()
                    .any(|error| error.cause.contains(expected)),
                "{body:?} must fail with {expected:?}: {:?}",
                result.errors
            );
        }
    }

    #[test]
    fn metrics_series_budget_is_validated_not_clamped() {
        let base = |budget: &str| {
            format!(
                "schema_version = 1\n[metrics]\ndetailed = true\nmax_series = {budget}\n\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n\n[backend.api]\nserver = \"127.0.0.1:9000\"\n"
            )
        };
        // The default is the documented one, not zero.
        let default = check_source(
            "schema_version = 1\n[metrics]\ndetailed = true\n\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n\n[backend.api]\nserver = \"127.0.0.1:9000\"\n",
        );
        assert!(default.is_valid(), "errors: {:?}", default.errors);
        for (budget, ok) in [("1", true), ("4096", true), ("0", false), ("4097", false)] {
            let result = check_source(&base(budget));
            assert_eq!(
                result.is_valid(),
                ok,
                "max_series = {budget}: errors {:?}",
                result.errors
            );
            if !ok {
                assert_eq!(
                    result.errors[0].field.as_deref(),
                    Some("metrics.max_series")
                );
                assert!(
                    result.errors[0].cause.contains("between 1 and 4096"),
                    "cause: {}",
                    result.errors[0].cause
                );
            }
        }
    }

    #[test]
    fn schema_version_policy_accepts_known_rejects_newer() {
        // Backward compatibility (Q3): every known version is accepted.
        let result = check_source(
            "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n\n[backend.api]\nserver = \"127.0.0.1:9000\"\n",
        );
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        // Newer (and the invalid 0) are rejected, naming the range.
        for version in ["0", "2", "99"] {
            let source = format!(
                "schema_version = {version}\n\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n\n[backend.api]\nserver = \"127.0.0.1:9000\"\n"
            );
            let result = check_source(&source);
            assert!(!result.is_valid(), "version {version} must be rejected");
            let err = &result.errors[0];
            assert_eq!(err.field.as_deref(), Some("schema_version"));
            assert!(
                err.cause.contains("not supported by this binary"),
                "cause: {}",
                err.cause
            );
            assert!(
                err.cause.contains("supported: 1..="),
                "must name the supported range: {}",
                err.cause
            );
        }
    }

    #[test]
    fn valid_config_has_no_errors() {
        let result = check_source(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
backend = "api"

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(result.is_valid(), "errors: {:?}", result.errors);
    }

    #[test]
    fn force_proxy_date_defaults_false_and_is_http_only() {
        let file = PathBuf::from("eqproxy.toml");
        let omitted = parse_str(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"

[backend.api]
server = "127.0.0.1:9000"
"#,
            &file,
        )
        .expect("valid TOML");
        assert!(!omitted.listener["web"].force_proxy_date);

        let tcp = check_source(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "tcp"
backend = "api"
force_proxy_date = true

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(
            tcp.errors.iter().any(|err| {
                err.field
                    .as_deref()
                    .is_some_and(|field| field.ends_with(".force_proxy_date"))
                    && err.cause.contains("mode = \"http\"")
            }),
            "TCP mode must reject force_proxy_date: {:?}",
            tcp.errors
        );

        let http = check_source(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
force_proxy_date = true

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(http.is_valid(), "errors: {:?}", http.errors);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn continue_headers_validate_fields_and_are_http_only() {
        let valid = check_source(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
continue_headers = [{ name = "X-Request-Id", value = "req-$host" }]

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(valid.is_valid(), "errors: {:?}", valid.errors);

        for forbidden in [
            "Content-Length",
            "Transfer-Encoding",
            "Connection",
            "Keep-Alive",
            "TE",
            "Upgrade",
        ] {
            let result = check_source(&format!(
                r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
continue_headers = [{{ name = "{forbidden}", value = "x" }}]

[backend.api]
server = "127.0.0.1:9000"
"#
            ));
            assert!(
                result.errors.iter().any(|err| {
                    err.field
                        .as_deref()
                        .is_some_and(|field| field.ends_with(".continue_headers[0].name"))
                        && err.cause.contains(&forbidden.to_ascii_lowercase())
                        && err.cause.contains("framing or connection")
                        && err.cause.contains("100 Continue")
                }),
                "{forbidden} must be rejected with a clear diagnostic: {:?}",
                result.errors
            );
        }

        let bad_name = check_source(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
continue_headers = [{ name = "Bad Name", value = "x" }]

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(
            bad_name
                .errors
                .iter()
                .any(|err| err.cause.contains("not a valid header name")),
            "invalid name must be rejected: {:?}",
            bad_name.errors
        );

        let bad_value = check_source(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"
continue_headers = [{ name = "X-Request-Id", value = "$request_uri" }]

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(
            bad_value
                .errors
                .iter()
                .any(|err| err.cause.contains("unknown placeholder")),
            "invalid value template must be rejected: {:?}",
            bad_value.errors
        );

        let tcp = check_source(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "tcp"
backend = "api"
continue_headers = [{ name = "X-Request-Id", value = "req" }]

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(
            tcp.errors.iter().any(|err| {
                err.field
                    .as_deref()
                    .is_some_and(|field| field.ends_with(".continue_headers"))
                    && err.cause.contains("mode = \"http\"")
            }),
            "TCP mode must reject continue_headers: {:?}",
            tcp.errors
        );
    }

    #[test]
    fn map_response_placeholder_is_limited_to_rules_with_a_map_condition() {
        let without_map = check_source(
            r#"
schema_version = 1

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"

[[listener.web.rules]]
host = "example.com"
use_backend = "api"
response_headers = [{ name = "x-map", value = "$map" }]

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(
            without_map.errors.iter().any(|err| {
                err.field
                    .as_deref()
                    .is_some_and(|field| field.ends_with(".response_headers[0].value"))
                    && err.cause.contains("unknown placeholder in value: \"map\"")
            }),
            "a rule without a map condition must not render $map: {:?}",
            without_map.errors
        );

        let request_side = check_source(
            r#"
schema_version = 1

[maps.hosts]
entries = { "example.com" = "apex" }

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"

[[listener.web.rules]]
host = "example.com"
map = { name = "hosts", key = "host" }
use_backend = "api"
set_headers = [{ name = "x-map", value = "$map" }]

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(
            request_side
                .errors
                .iter()
                .any(|err| err.cause.contains("unknown placeholder in value: \"map\"")),
            "$map is only available in response_headers: {:?}",
            request_side.errors
        );

        let valid = check_source(
            r#"
schema_version = 1

[maps.hosts]
entries = { "example.com" = "apex" }

[listener.web]
listen = "127.0.0.1:8080"
mode = "http"
backend = "api"

[[listener.web.rules]]
host = "example.com"
map = { name = "hosts", key = "host" }
use_backend = "api"
response_headers = [{ name = "x-map", value = "$map" }]

[backend.api]
server = "127.0.0.1:9000"
"#,
        );
        assert!(valid.is_valid(), "errors: {:?}", valid.errors);
    }

    #[test]
    fn map_volatile_is_optional_and_round_trips() {
        let file = PathBuf::from("eqproxy.toml");
        let default = parse_str(
            "schema_version = 1\n[maps.hosts]\nentries = { \"example.com\" = \"apex\" }\n",
            &file,
        )
        .expect("map without volatile parses");
        assert!(
            !default.maps["hosts"].volatile,
            "volatile defaults to false"
        );

        let enabled = parse_str(
            "schema_version = 1\n[maps.hosts]\nvolatile = true\nentries = { \"example.com\" = \"apex\" }\n",
            &file,
        )
        .expect("map with volatile parses");
        assert!(enabled.maps["hosts"].volatile);
    }

    #[test]
    fn missing_backend_is_reported_with_line_field_cause_example() {
        let source = "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"ghost\"\n";
        let result = check_source(source);
        assert!(!result.is_valid());
        let err = &result.errors[0];
        assert_eq!(err.field.as_deref(), Some("listener.web.backend"));
        // D-02: the location is the `backend` key itself (line 5, column 1),
        // not the enclosing `[listener.web]` header.
        let loc = err.location.as_ref().expect("must locate the line");
        assert_eq!(loc.line, 5, "backend key line: {source:?}");
        assert_eq!(loc.column, Some(1), "backend key column: {source:?}");
        assert!(err.cause.contains("ghost"), "cause: {}", err.cause);
        assert!(
            err.example.contains("[backend.ghost]"),
            "example: {}",
            err.example
        );
    }

    #[test]
    fn redirect_only_listener_needs_no_backend_but_needs_http_and_one_fallback() {
        let source = "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             mode = \"http\"\n\
             [listener.web.redirect]\n\
             status = 301\n\
             location = \"https://$host$request_uri\"\n";
        assert!(check_source(source).is_valid());

        let both = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             backend = \"api\"\n\
             [listener.web.redirect]\n\
             location = \"https://$host$request_uri\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            both.errors.iter().any(|error| {
                error.field.as_deref() == Some("listener.web.redirect")
                    && error.cause.contains("mutually exclusive")
            }),
            "{:?}",
            both.errors
        );

        let tcp = check_source(&source.replace("mode = \"http\"", "mode = \"tcp\""));
        assert!(
            tcp.errors.iter().any(|error| {
                error.field.as_deref() == Some("listener.web.redirect")
                    && error.cause.contains("mode = \"http\"")
            }),
            "{:?}",
            tcp.errors
        );

        let bad = check_source(&source.replace("status = 301", "status = 200"));
        assert!(
            bad.errors.iter().any(|error| {
                error.field.as_deref() == Some("listener.web.redirect.status")
                    && error.cause.contains("not a redirect")
            }),
            "{:?}",
            bad.errors
        );
    }

    #[test]
    fn bad_listen_address_is_reported() {
        let result = check_source(
            "schema_version = 1\n[listener.web]\nlisten = \"80x\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:1\"\n",
        );
        let err = &result.errors[0];
        assert_eq!(err.field.as_deref(), Some("listener.web.listen"));
        assert!(err.example.contains("listen = \"127.0.0.1:8080\""));
    }

    #[test]
    fn zero_timeouts_and_maxconn_are_reported() {
        let result = check_source(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nbackend = \"api\"\nmaxconn = 0\nconnect_timeout = \"0s\"\nidle_timeout = \"0ms\"\n[backend.api]\nserver = \"127.0.0.1:1\"\n",
        );
        let fields: Vec<_> = result
            .errors
            .iter()
            .filter_map(|e| e.field.clone())
            .collect();
        assert_eq!(
            fields,
            vec![
                "listener.web.maxconn",
                "listener.web.connect_timeout",
                "listener.web.idle_timeout"
            ]
        );
    }

    #[test]
    fn wrong_schema_version_is_reported() {
        let result = check_source("schema_version = 99\n");
        assert!(!result.is_valid());
        assert_eq!(result.errors[0].field.as_deref(), Some("schema_version"));
    }

    #[test]
    fn too_many_sections_are_rejected_with_budget_reason() {
        let result = check_config(&config_with_sections(MAX_SECTIONS + 1, 1));
        assert!(!result.is_valid());
        let err = result
            .errors
            .iter()
            .find(|e| e.cause.contains("too many sections"))
            .expect("must report the section budget");
        assert!(err.example.contains("ADR-0002"), "example: {}", err.example);
    }

    #[test]
    fn sections_at_the_budget_are_accepted() {
        let result = check_config(&config_with_sections(MAX_SECTIONS - 1, 1));
        assert!(result.is_valid(), "errors: {:?}", result.errors);
    }

    #[test]
    fn budget_counts_listeners_and_backends_by_their_sum() {
        // 1025 [listener.*] without [backend.*]: the sum (1025) exceeds the
        // budget even though the product is 0 — combined sections count.
        let result = check_config(&config_with_sections(MAX_SECTIONS + 1, 0));
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.cause.contains("too many sections")),
            "expected a budget error: {:?}",
            result.errors
        );
    }

    #[test]
    fn scale_mode_admits_the_2800_section_shape_on_top_of_the_default() {
        // O-01 (v0.10.5): 800 frontends + 2 000 backends = 2 800 sections.
        // The default process budget still rejects it; the explicit bounded
        // scale mode accepts the same configuration without loosening any
        // other check.
        let shape = config_with_sections(800, 2_000);
        let file = std::path::Path::new("scale.toml");
        let default = check_config(&shape);
        assert!(!default.is_valid(), "the default must reject 2800 sections");
        let err = default
            .errors
            .iter()
            .find(|e| e.cause.contains("too many sections"))
            .expect("default section budget error");
        assert!(err.cause.contains("maximum 1024"), "{}", err.cause);
        assert!(err.example.contains("ADR-0002"), "{}", err.example);
        assert!(err.example.contains("--scale"), "{}", err.example);
        let scaled = check_with_max_sections(&shape, "", file, MAX_SECTIONS_SCALED);
        assert!(scaled.is_valid(), "scaled errors: {:?}", scaled.errors);
    }

    #[test]
    fn scale_mode_budget_is_inclusive_at_4096_and_rejects_4097() {
        let file = std::path::Path::new("scale.toml");
        let at = check_with_max_sections(
            &config_with_sections(MAX_SECTIONS_SCALED - 1, 1),
            "",
            file,
            MAX_SECTIONS_SCALED,
        );
        assert!(at.is_valid(), "at the scaled budget: {:?}", at.errors);
        let over = check_with_max_sections(
            &config_with_sections(MAX_SECTIONS_SCALED, 1),
            "",
            file,
            MAX_SECTIONS_SCALED,
        );
        assert!(!over.is_valid(), "4097 sections must be rejected");
        let err = over
            .errors
            .iter()
            .find(|e| e.cause.contains("too many sections"))
            .expect("scaled budget error");
        assert!(err.cause.contains("maximum 4096"), "{}", err.cause);
        assert!(
            !err.example.contains("--scale"),
            "no scale hint once scaled: {}",
            err.example
        );
    }

    #[test]
    fn maxconn_descriptor_warning_fires_only_above_65535() {
        let config_with = |maxconn: u32| {
            format!(
                "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\nmaxconn = {maxconn}\n\n[backend.api]\nserver = \"127.0.0.1:9000\"\n"
            )
        };
        let at = check_source(&config_with(65_535));
        assert!(
            !at.warnings.iter().any(|w| w.contains("descriptors")),
            "must not warn at 65535: {:?}",
            at.warnings
        );
        let above = check_source(&config_with(65_536));
        assert!(
            above.warnings.iter().any(|w| w.contains("descriptors")),
            "must warn at 65536: {:?}",
            above.warnings
        );
    }

    #[test]
    fn server_and_servers_are_exclusive() {
        let both = check_source(
            "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:1\"\nservers = [{ addr = \"127.0.0.1:2\" }]\n",
        );
        assert!(!both.is_valid());
        assert_eq!(both.errors[0].field.as_deref(), Some("backend.api.servers"));

        let neither = check_source("schema_version = 1\n[backend.api]\nbalance = \"roundrobin\"\n");
        assert!(!neither.is_valid());
        assert_eq!(
            neither.errors[0].field.as_deref(),
            Some("backend.api.server")
        );
    }

    #[test]
    fn servers_list_is_validated_for_emptiness_addresses_weights_and_dupes() {
        let empty = check_source("schema_version = 1\n[backend.api]\nservers = []\n");
        assert!(
            empty
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("backend.api.servers")),
            "errors: {:?}",
            empty.errors
        );

        let bad = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"80x\", weight = 1 }, { addr = \"127.0.0.1:2\", weight = 257 }, { addr = \"127.0.0.1:2\" }]\n",
        );
        let fields: Vec<_> = bad.errors.iter().filter_map(|e| e.field.clone()).collect();
        assert_eq!(
            fields,
            vec![
                "backend.api.servers[0].addr",
                "backend.api.servers[1].weight",
                "backend.api.servers[2].addr",
            ],
            "errors: {:?}",
            bad.errors
        );

        let ok = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"127.0.0.1:1\", weight = 3 }, { addr = \"127.0.0.1:2\", weight = 0 }]\n",
        );
        assert!(ok.is_valid(), "errors: {:?}", ok.errors);
    }

    #[test]
    fn priority_orders_backups_and_is_rejected_outside_the_backup_tier() {
        let ok = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"127.0.0.1:1\" }, { addr = \"127.0.0.1:2\", backup = true, priority = 10 }, { addr = \"127.0.0.1:3\", backup = true }]\n",
        );
        assert!(ok.is_valid(), "errors: {:?}", ok.errors);

        let too_high = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"127.0.0.1:1\", backup = true, priority = 256 }]\n",
        );
        assert_eq!(
            too_high.errors[0].field.as_deref(),
            Some("backend.api.servers[0].priority"),
            "errors: {:?}",
            too_high.errors
        );

        let outside = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"127.0.0.1:1\", priority = 1 }]\n",
        );
        assert_eq!(
            outside.errors[0].field.as_deref(),
            Some("backend.api.servers[0].priority"),
            "a silent no-op on a primary is refused: {:?}",
            outside.errors
        );
    }

    #[test]
    fn all_backups_balances_the_pool_and_refuses_a_contradiction() {
        // `option allbackups` (B8) on a real pool: every backup serves, so
        // `priority` has nothing to order and the backend has a pool to
        // balance. Weights are the spreading mechanism here.
        let ok = check_source(
            "schema_version = 1\n[backend.api]\nall_backups = true\nservers = [{ addr = \"127.0.0.1:1\", backup = true, weight = 2 }, { addr = \"127.0.0.1:2\", backup = true }]\n",
        );
        assert!(ok.is_valid(), "errors: {:?}", ok.errors);

        let ladder = check_source(
            "schema_version = 1\n[backend.api]\nall_backups = true\nservers = [{ addr = \"127.0.0.1:1\", backup = true, priority = 10 }, { addr = \"127.0.0.1:2\", backup = true }]\n",
        );
        assert_eq!(
            ladder.errors[0].field.as_deref(),
            Some("backend.api.servers[0].priority"),
            "a ladder that cannot run is refused, not ignored: {:?}",
            ladder.errors
        );
        assert!(
            ladder.errors[0].cause.contains("all_backups"),
            "the error names the option it contradicts: {:?}",
            ladder.errors[0]
        );

        let no_backup = check_source(
            "schema_version = 1\n[backend.api]\nall_backups = true\nservers = [{ addr = \"127.0.0.1:1\" }, { addr = \"127.0.0.1:2\" }]\n",
        );
        assert_eq!(
            no_backup.errors[0].field.as_deref(),
            Some("backend.api.all_backups"),
            "an option with no backup to balance is refused: {:?}",
            no_backup.errors
        );

        // The single-server form has no backup slot either.
        let single = check_source(
            "schema_version = 1\n[backend.api]\nall_backups = true\nserver = \"127.0.0.1:1\"\n",
        );
        assert_eq!(
            single.errors[0].field.as_deref(),
            Some("backend.api.all_backups"),
            "`server` cannot back a pool: {:?}",
            single.errors
        );
    }

    #[test]
    fn backup_servers_parse_and_validate_without_weakening_the_list() {
        let ok = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"127.0.0.1:1\" }, { addr = \"127.0.0.1:2\", backup = true }, { addr = \"127.0.0.1:3\", weight = 2, backup = true }]\n",
        );
        assert!(ok.is_valid(), "errors: {:?}", ok.errors);

        let bad = parse_str(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"127.0.0.1:1\", backup = \"yes\" }]\n",
            &std::path::PathBuf::from("eqproxy.toml"),
        )
        .expect_err("a non-boolean backup must be rejected at parse time");
        assert_eq!(
            bad.field.as_deref(),
            Some("backend.api.servers[0].backup"),
            "the error names the offending key: {bad:?}"
        );
    }

    #[test]
    fn unix_targets_and_source_bind_choose_their_valid_combinations() {
        use crate::schema::{ServerTarget, parse_server_target};

        // Parser: both reference spellings name the same local socket, and a
        // path that cannot work is refused with its cause (ADR-0043).
        assert_eq!(
            parse_server_target("unix:/run/app.sock").expect("nginx spelling"),
            ServerTarget::Unix(std::path::PathBuf::from("/run/app.sock"))
        );
        assert_eq!(
            parse_server_target("unix@/run/app.sock").expect("haproxy spelling"),
            ServerTarget::Unix(std::path::PathBuf::from("/run/app.sock")),
            "both spellings normalise to one target"
        );
        let relative = parse_server_target("unix:run/app.sock").expect_err("relative");
        assert!(relative.contains("absolute"), "{relative}");
        let empty = parse_server_target("unix:").expect_err("empty path");
        assert!(empty.contains("empty"), "{empty}");
        // Correction fuzzing (v0.10.5): a mixed-case scheme prefix must not
        // parse as hostname `unix` on port 99, because its canonical
        // lowercase form `unix:99` is a relative Unix path. The scheme is
        // case-insensitive for both spellings.
        let mixed = parse_server_target("Unix:99").expect_err("scheme prefix is case-insensitive");
        assert!(mixed.contains("absolute"), "{mixed}");
        let lower = parse_server_target("unix:99").expect_err("relative Unix path");
        assert!(lower.contains("absolute"), "{lower}");
        assert_eq!(
            parse_server_target("UNIX:/run/app.sock").expect("uppercase scheme"),
            ServerTarget::Unix(std::path::PathBuf::from("/run/app.sock"))
        );
        assert_eq!(
            parse_server_target("Unix@/run/app.sock").expect("uppercase haproxy spelling"),
            ServerTarget::Unix(std::path::PathBuf::from("/run/app.sock"))
        );

        // A Unix target is local: TLS, PROXY and `source` are refused rather
        // than silently ignored.
        let bad = check_source(
            "schema_version = 1\n[backend.api]\ntls = { verify = false }\nproxy_protocol = \"v1\"\nservers = [{ addr = \"unix:/run/app.sock\", source = \"10.0.0.5\" }]\n",
        );
        let fields: Vec<_> = bad.errors.iter().filter_map(|e| e.field.clone()).collect();
        assert_eq!(
            fields,
            vec![
                "backend.api.proxy_protocol",
                "backend.api.tls",
                "backend.api.servers[0].source"
            ],
            "errors: {:?}",
            bad.errors
        );

        let unix_ok = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"unix:/run/app.sock\" }]\n",
        );
        assert!(unix_ok.is_valid(), "errors: {:?}", unix_ok.errors);

        // `source` is a literal IP on a TCP server, and it is usable there.
        let source_ok = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", source = \"10.0.0.5\" }]\n",
        );
        assert!(source_ok.is_valid(), "errors: {:?}", source_ok.errors);

        let source_bad = check_source(
            "schema_version = 1\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", source = \"app.local\" }]\n",
        );
        let error = &source_bad.errors[0];
        assert_eq!(
            error.field.as_deref(),
            Some("backend.api.servers[0].source")
        );
        assert!(error.cause.contains("is not an IP address"), "{error:?}");
        assert!(
            error.example.contains("source = \"10.0.0.5\""),
            "the example shows the accepted shape: {error:?}"
        );
    }

    #[test]
    fn error_pages_are_bounded_and_their_contradictions_are_refused() {
        let base = "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:9000\"\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\nmode = \"http\"\n";

        let both_kinds = check_source(&format!(
            "{base}[[listener.web.error_pages]]\ncodes = [502, 503]\nbody = \"<h1>sin servicio</h1>\"\n\n[[listener.web.error_pages]]\ncodes = [429]\nstatus = 503\nbody = \"calma\"\nfile = \"\"\n"
        ));
        assert!(
            !both_kinds.is_valid(),
            "file and body together must be refused, even with an empty path"
        );

        let duplicate = check_source(&format!(
            "{base}[[listener.web.error_pages]]\ncodes = [502, 503]\nbody = \"a\"\n\n[[listener.web.error_pages]]\ncodes = [503]\nbody = \"b\"\n"
        ));
        let error = &duplicate.errors[0];
        assert_eq!(
            error.field.as_deref(),
            Some("listener.web.error_pages[1].codes")
        );
        assert!(
            error.cause.contains("already covered by error_pages[0]"),
            "{error:?}"
        );

        let out_of_range = check_source(&format!(
            "{base}[[listener.web.error_pages]]\ncodes = [200]\nbody = \"a\"\n"
        ));
        assert!(
            out_of_range
                .errors
                .iter()
                .any(|error| error.cause.contains("400-599")),
            "an error page cannot cover a success: {:?}",
            out_of_range.errors
        );

        let raw_with_body = check_source(&format!(
            "{base}[[listener.web.error_pages]]\ncodes = [502]\nformat = \"raw\"\nbody = \"a\"\n"
        ));
        assert!(
            raw_with_body
                .errors
                .iter()
                .any(|error| error.cause.contains("needs a file")),
            "a raw page carries its status line in a file: {:?}",
            raw_with_body.errors
        );

        let raw_intercept = check_source(&format!(
            "{base}[[listener.web.error_pages]]\ncodes = [502]\nformat = \"raw\"\nfile = \"502.http\"\nintercept = true\n"
        ));
        assert!(
            raw_intercept.errors.iter().any(|error| error
                .cause
                .contains("intercept is not allowed on a raw page")),
            "a raw page's status line cannot be combined with intercept: {:?}",
            raw_intercept.errors
        );

        let no_body = check_source(&format!(
            "{base}[[listener.web.error_pages]]\ncodes = [502]\nstatus = 204\n"
        ));
        let fields: Vec<_> = no_body
            .errors
            .iter()
            .filter_map(|error| error.field.clone())
            .collect();
        assert!(
            fields.contains(&"listener.web.error_pages[0]".to_owned()),
            "a page without file or body is refused: {fields:?}"
        );
        assert!(
            no_body
                .errors
                .iter()
                .any(|error| error.cause.contains("cannot carry a page")),
            "204 cannot carry a page: {:?}",
            no_body.errors
        );

        // Pages are an HTTP feature; a TCP listener rejects them instead of
        // carrying dead configuration.
        let tcp = check_source(
            "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:9000\"\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\nmode = \"tcp\"\n[[listener.web.error_pages]]\ncodes = [502]\nbody = \"a\"\n",
        );
        assert_eq!(
            tcp.errors[0].field.as_deref(),
            Some("listener.web.error_pages"),
            "{:?}",
            tcp.errors
        );
        assert!(
            tcp.errors[0].cause.contains("only meaningful in mode"),
            "{tcp:?}"
        );
    }

    #[test]
    fn hostname_servers_parse_and_validate_actionably() {
        use crate::schema::{ServerTarget, parse_server_target};

        // Parser (shared by validate and the dataplane translation).
        assert_eq!(
            parse_server_target("127.0.0.1:9000").expect("literal"),
            ServerTarget::Ip("127.0.0.1:9000".parse().expect("addr"))
        );
        assert_eq!(
            parse_server_target("[::1]:9000").expect("v6"),
            ServerTarget::Ip("[::1]:9000".parse().expect("addr"))
        );
        assert_eq!(
            parse_server_target("API.Internal:9000").expect("name"),
            ServerTarget::Name {
                host: "api.internal".to_owned(),
                port: 9000,
            },
            "hostnames are lowercased (DNS is case-insensitive)"
        );
        let missing_port = parse_server_target("api.internal").expect_err("no port");
        assert!(missing_port.contains(":PORT"), "{missing_port}");
        let bad_host = parse_server_target("bad host:80").expect_err("space");
        assert!(bad_host.contains("letters, digits"), "{bad_host}");
        let bad_port = parse_server_target("api.internal:http").expect_err("port");
        assert!(bad_port.contains("between 0 and 65535"), "{bad_port}");
        let raw_v6 = parse_server_target("::1:8080").expect_err("unbracketed v6");
        assert!(raw_v6.contains("brackets"), "{raw_v6}");

        // Validation: hostnames accepted, errors name field + cause.
        let ok = check_source(
            "schema_version = 1\n[backend.api]\nresolve_interval = \"30s\"\nservers = [{ addr = \"api.internal:9000\" }]\n",
        );
        assert!(ok.is_valid(), "errors: {:?}", ok.errors);

        let bad = check_source(
            "schema_version = 1\n[backend.api]\nresolve_interval = \"25h\"\nservers = [{ addr = \"bad host:80\" }]\n",
        );
        let fields: Vec<_> = bad.errors.iter().filter_map(|e| e.field.clone()).collect();
        assert_eq!(
            fields,
            vec![
                "backend.api.servers[0].addr",
                "backend.api.resolve_interval"
            ],
            "errors: {:?}",
            bad.errors
        );
        assert!(
            bad.errors[0].cause.contains("letters, digits"),
            "the address error must name the cause: {:?}",
            bad.errors[0]
        );
        assert!(
            bad.errors[1].cause.contains("maximum 24h"),
            "the interval error must name the bound: {:?}",
            bad.errors[1]
        );
    }

    #[test]
    fn health_check_values_must_be_positive() {
        let result = check_source(
            "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:1\"\n[backend.api.health_check]\ninterval = \"0s\"\ntimeout = \"0ms\"\nfall = 0\nrise = 0\n",
        );
        let fields: Vec<_> = result
            .errors
            .iter()
            .filter_map(|e| e.field.clone())
            .collect();
        assert_eq!(
            fields,
            vec![
                "backend.api.health_check.interval",
                "backend.api.health_check.timeout",
                "backend.api.health_check.fall",
                "backend.api.health_check.rise",
            ]
        );
    }

    #[test]
    fn alpn_lists_reject_empty_and_duplicate_protocols() {
        let result = check_source(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nbackend = \"api\"\n[listener.web.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\nalpn = [\"http/1.1\", \"http/1.1\", \"\"]\n[backend.api]\nserver = \"127.0.0.1:1\"\n",
        );
        let alpn_errors: Vec<_> = result
            .errors
            .iter()
            .filter(|e| e.field.as_deref().is_some_and(|f| f.ends_with("tls.alpn")))
            .collect();
        assert_eq!(alpn_errors.len(), 2, "errors: {:?}", result.errors);
        assert!(alpn_errors[0].cause.contains("duplicate"));
        assert!(alpn_errors[1].cause.contains("invalid"));
    }

    #[test]
    fn http_listener_accepts_h2_alpn_because_it_terminates_it() {
        // v0.7: the h2 gate moved from "cannot be served" to a real
        // dataplane. Both tokens are accepted; h2 alongside http/1.1 too.
        for alpn in ["alpn = [\"h2\"]\n", "alpn = [\"h2\", \"http/1.1\"]\n"] {
            let result = check_source(&format!(
                "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n[listener.web.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\n{alpn}[backend.api]\nserver = \"127.0.0.1:1\"\n"
            ));
            assert!(result.is_valid(), "errors: {:?}", result.errors);
        }
    }

    #[test]
    fn http_listener_accepts_http1_alpn_and_no_alpn() {
        for alpn in ["alpn = [\"http/1.1\"]\n", ""] {
            let result = check_source(&format!(
                "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n[listener.web.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\n{alpn}[backend.api]\nserver = \"127.0.0.1:1\"\n"
            ));
            assert!(result.is_valid(), "errors: {:?}", result.errors);
        }
    }

    #[test]
    fn tcp_listener_keeps_h2_alpn_for_byte_tunnels() {
        // mode = "tcp" relays bytes without parsing them, so advertising h2
        // there is a legitimate tunnel hint, not the HTTP/1.1 trap.
        let result = check_source(
            "schema_version = 1\n[listener.tunnel]\nlisten = \"127.0.0.1:0\"\nmode = \"tcp\"\nbackend = \"api\"\n[listener.tunnel.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\nalpn = [\"h2\"]\n[backend.api]\nserver = \"127.0.0.1:1\"\n",
        );
        assert!(result.is_valid(), "errors: {:?}", result.errors);
    }

    #[test]
    fn backend_h2_alpn_is_accepted_for_an_http_listener() {
        // v0.7: `alpn = ["h2"]` on a backend is a real opt-in — the dataplane
        // opens an HTTP/2 session to it, so the gate that forbade it (v0.6.3,
        // when the backend side only spoke HTTP/1.1) no longer applies.
        let result = check_source(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:1\"\n[backend.api.tls]\nalpn = [\"h2\"]\n",
        );
        assert!(result.is_valid(), "errors: {:?}", result.errors);
    }

    #[test]
    fn backend_h2_alpn_is_allowed_for_a_tcp_tunnel() {
        let result = check_source(
            "schema_version = 1\n[listener.tunnel]\nlisten = \"127.0.0.1:0\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:1\"\n[backend.api.tls]\nalpn = [\"h2\"]\n",
        );
        assert!(result.is_valid(), "errors: {:?}", result.errors);
    }

    #[test]
    fn non_loopback_listener_without_tls_warns_but_with_tls_does_not() {
        let plain = check_source(
            "schema_version = 1\n[listener.web]\nlisten = \"0.0.0.0:8080\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:1\"\n",
        );
        assert!(plain.is_valid());
        assert!(
            plain.warnings.iter().any(|w| w.contains("without TLS")),
            "warnings: {:?}",
            plain.warnings
        );

        let with_tls = check_source(
            "schema_version = 1\n[listener.web]\nlisten = \"0.0.0.0:8080\"\nbackend = \"api\"\n[listener.web.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\n[backend.api]\nserver = \"127.0.0.1:1\"\n",
        );
        assert!(with_tls.is_valid());
        assert!(
            !with_tls.warnings.iter().any(|w| w.contains("without TLS")),
            "warnings: {:?}",
            with_tls.warnings
        );
    }

    #[test]
    fn dangerous_configs_produce_warnings_not_errors() {
        let result = check_source(
            "schema_version = 1\n[listener.web]\nlisten = \"0.0.0.0:8080\"\nbackend = \"api\"\nmaxconn = 100000\n[backend.api]\nserver = \"127.0.0.1:1\"\n",
        );
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("trusted networks")),
            "warnings: {:?}",
            result.warnings
        );
        assert!(
            result.warnings.iter().any(|w| w.contains("ulimit")),
            "warnings: {:?}",
            result.warnings
        );
    }

    // --- B-I11 (split) and C10 (hot maps) gate ---

    fn split_config(targets: &str) -> String {
        format!(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             mode = \"http\"\n\
             backend = \"stable\"\n\
             [[listener.web.rules]]\n\
             name = \"canary\"\n\
             path_prefix = \"/\"\n\
             split = [{targets}]\n\
             [backend.stable]\n\
             server = \"127.0.0.1:9000\"\n\
             [backend.canary]\n\
             server = \"127.0.0.1:9001\"\n"
        )
    }

    #[test]
    fn split_targets_are_validated_with_actionable_fields() {
        let ok = check_source(&split_config(
            "{ backend = \"stable\", weight = 90 }, { backend = \"canary\", weight = 10 }",
        ));
        assert!(ok.is_valid(), "errors: {:?}", ok.errors);

        let ghost = check_source(&split_config(
            "{ backend = \"stable\", weight = 9 }, { backend = \"ghost\", weight = 1 }",
        ));
        let err = ghost
            .errors
            .iter()
            .find(|e| e.field.as_deref() == Some("listener.web.rules[0].split[1].backend"))
            .expect("names split[1].backend");
        assert!(err.cause.contains("ghost"), "{err:?}");
        assert!(err.example.contains("[backend.ghost]"), "{err:?}");

        let dupe = check_source(&split_config(
            "{ backend = \"stable\", weight = 1 }, { backend = \"stable\", weight = 1 }",
        ));
        assert!(
            dupe.errors.iter().any(|e| e.cause.contains("listed twice")),
            "errors: {:?}",
            dupe.errors
        );

        let single = check_source(&split_config("{ backend = \"stable\", weight = 1 }"));
        assert!(
            single
                .errors
                .iter()
                .any(|e| e.cause.contains("at least two targets")),
            "errors: {:?}",
            single.errors
        );

        let zero = check_source(&split_config(
            "{ backend = \"stable\", weight = 0 }, { backend = \"canary\", weight = 0 }",
        ));
        assert!(
            zero.errors
                .iter()
                .any(|e| e.cause.contains("weight = 0 (no request")),
            "errors: {:?}",
            zero.errors
        );

        let heavy = check_source(&split_config(
            "{ backend = \"stable\", weight = 257 }, { backend = \"canary\", weight = 1 }",
        ));
        assert!(
            heavy.errors.iter().any(|e| e.field.as_deref()
                == Some("listener.web.rules[0].split[0].weight")
                && e.cause.contains("out of range")),
            "errors: {:?}",
            heavy.errors
        );
    }

    #[test]
    fn split_is_an_exclusive_action_and_forwards() {
        let both = check_source(
            &split_config(
                "{ backend = \"stable\", weight = 1 }, { backend = \"canary\", weight = 1 }",
            )
            .replace("split = ", "use_backend = \"stable\"\nsplit = "),
        );
        assert!(
            both.errors
                .iter()
                .any(|e| e.cause.contains("set exactly one of use_backend, split")),
            "errors: {:?}",
            both.errors
        );

        // A split forwards: rewrite and request-side header ops apply.
        let forwards = check_source(
            &split_config(
                "{ backend = \"stable\", weight = 1 }, { backend = \"canary\", weight = 1 }",
            )
            .replace(
                "split = ",
                "set_headers = [{ name = \"x-beta\", value = \"on\" }]\nrewrite = { host_rewrite = \"internal\" }\nsplit = ",
            ),
        );
        assert!(forwards.is_valid(), "errors: {:?}", forwards.errors);
    }

    // --- B-H3 (hash_policy and request_mirror) gate ---

    /// Split rule (two live targets) plus the `extra` rule keys and a
    /// `shadow` backend the mirror can point at.
    fn hashed_source(extra: &str) -> String {
        format!(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             mode = \"http\"\n\
             backend = \"stable\"\n\
             [[listener.web.rules]]\n\
             name = \"hashed\"\n\
             path_prefix = \"/\"\n\
             split = [{{ backend = \"stable\", weight = 1 }}, {{ backend = \"canary\", weight = 1 }}]\n\
             {extra}\n\
             [backend.stable]\n\
             server = \"127.0.0.1:9000\"\n\
             [backend.canary]\n\
             server = \"127.0.0.1:9001\"\n\
             [backend.shadow]\n\
             server = \"127.0.0.1:9002\"\n"
        )
    }

    #[test]
    fn hash_policy_and_request_mirror_accept_the_supported_forms() {
        for extra in [
            "hash_policy = { key = \"cookie:session\" }",
            "hash_policy = { key = \"header:x-user\" }",
            "hash_policy = { key = \"source\" }",
            "request_mirror = { backend = \"shadow\" }",
            "request_mirror = { backend = \"shadow\", percentage = 10 }",
            "hash_policy = { key = \"path\" }\nrequest_mirror = { backend = \"shadow\", percentage = 100 }",
        ] {
            let result = check_source(&hashed_source(extra));
            assert!(
                result.is_valid(),
                "{extra:?} must be valid: {:?}",
                result.errors
            );
        }
    }

    #[test]
    fn hash_policy_errors_name_the_field_the_cause_and_a_fix() {
        // Unknown key kind: names the field and the accepted grammar.
        let unknown = check_source(&hashed_source("hash_policy = { key = \"iphash\" }"));
        let err = unknown
            .errors
            .iter()
            .find(|e| e.field.as_deref() == Some("listener.web.rules[0].hash_policy.key"))
            .expect("names hash_policy.key");
        assert!(
            err.cause
                .contains("use source, path, host, cookie:NAME or header:NAME"),
            "{err:?}"
        );
        assert!(err.example.contains("cookie:session"), "{err:?}");

        // An empty cookie/header name is rejected with its own cause.
        let empty = check_source(&hashed_source("hash_policy = { key = \"cookie:\" }"));
        assert!(
            empty
                .errors
                .iter()
                .any(|e| e.cause.contains("name must be 1..=255 bytes")),
            "errors: {:?}",
            empty.errors
        );

        // Without a split there is nothing to hash between: the error says
        // so and points at the per-server stickiness instead.
        let no_split = check_source(
            &hashed_source("hash_policy = { key = \"source\" }")
                .replace(
                    "split = [{ backend = \"stable\", weight = 1 }, { backend = \"canary\", weight = 1 }]",
                    "use_backend = \"stable\"",
                ),
        );
        let err = no_split
            .errors
            .iter()
            .find(|e| e.field.as_deref() == Some("listener.web.rules[0].hash_policy"))
            .expect("names hash_policy");
        assert!(err.cause.contains("needs a split action"), "{err:?}");
        assert!(
            err.cause.contains("affinity"),
            "the cause names the real alternative for one backend: {err:?}"
        );
        assert!(err.example.contains("split ="), "{err:?}");

        // One live target is the same problem: no key to spread.
        let one_target = check_source(
            &hashed_source("hash_policy = { key = \"source\" }").replace(
                "split = [{ backend = \"stable\", weight = 1 }, { backend = \"canary\", weight = 1 }]",
                "split = [{ backend = \"stable\", weight = 1 }, { backend = \"canary\", weight = 0 }]",
            ),
        );
        assert!(
            one_target
                .errors
                .iter()
                .any(|e| e.cause.contains("at least two targets with weight > 0")),
            "errors: {:?}",
            one_target.errors
        );
    }

    #[test]
    fn request_mirror_errors_name_the_field_the_cause_and_a_fix() {
        // Unknown backend: names the field and shows the missing section.
        let ghost = check_source(&hashed_source("request_mirror = { backend = \"ghost\" }"));
        let err = ghost
            .errors
            .iter()
            .find(|e| e.field.as_deref() == Some("listener.web.rules[0].request_mirror.backend"))
            .expect("names request_mirror.backend");
        assert!(err.cause.contains("ghost"), "{err:?}");
        assert!(err.example.contains("[backend.ghost]"), "{err:?}");

        // Percentage outside 1..=100 is rejected, never clamped.
        for bad in ["0", "101"] {
            let percentage = check_source(&hashed_source(&format!(
                "request_mirror = {{ backend = \"shadow\", percentage = {bad} }}"
            )));
            let err = percentage
                .errors
                .iter()
                .find(|e| {
                    e.field.as_deref() == Some("listener.web.rules[0].request_mirror.percentage")
                })
                .unwrap_or_else(|| panic!("percentage = {bad} must be rejected: {percentage:?}"));
            assert!(err.cause.contains("1..=100"), "{err:?}");
        }

        // A local answer has no request to mirror.
        let redirect = check_source(&hashed_source("request_mirror = { backend = \"shadow\" }")
            .replace(
                "split = [{ backend = \"stable\", weight = 1 }, { backend = \"canary\", weight = 1 }]",
                "redirect = { status = 301, location = \"https://example.com\" }",
            ));
        assert!(
            redirect.errors.iter().any(|e| e.field.as_deref()
                == Some("listener.web.rules[0].request_mirror")
                && e.cause.contains("forwarding rules")),
            "errors: {:?}",
            redirect.errors
        );
    }

    #[test]
    fn mixed_header_and_cookie_match_kinds_are_rejected_by_the_gate() {
        let header = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             [[listener.web.rules]]\n\
             name = \"mixed\"\n\
             headers = [{ name = \"x-a\", exact = \"1\", regex = \"2\" }]\n\
             use_backend = \"api\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            header.errors.iter().any(|e| e.field.as_deref()
                == Some("listener.web.rules[0].headers[0]")
                && e.cause.contains("exactly one of exact, regex or present")),
            "errors: {:?}",
            header.errors
        );

        let cookie = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             [[listener.web.rules]]\n\
             name = \"mixed\"\n\
             cookies = [{ name = \"canary\", exact = \"1\", present = true }]\n\
             use_backend = \"api\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            cookie.errors.iter().any(|e| e.field.as_deref()
                == Some("listener.web.rules[0].cookies[0]")
                && e.cause.contains("exactly one of exact, regex or present")),
            "errors: {:?}",
            cookie.errors
        );
    }

    #[test]
    fn map_sections_validate_sources_budgets_and_reload_window() {
        let both = check_source(
            "schema_version = 1\n[maps.t]\nfile = \"t.map\"\nentries = { a = \"1\" }\n",
        );
        assert!(
            both.errors
                .iter()
                .any(|e| e.cause.contains("set exactly one of file or entries")),
            "errors: {:?}",
            both.errors
        );
        let neither = check_source("schema_version = 1\n[maps.t]\ndefault = \"x\"\n");
        assert!(
            neither
                .errors
                .iter()
                .any(|e| e.cause.contains("set exactly one of file or entries")),
            "errors: {:?}",
            neither.errors
        );
        let fast = check_source(
            "schema_version = 1\n[maps.t]\nfile = \"t.map\"\nreload_interval = \"100ms\"\n",
        );
        let err = fast
            .errors
            .iter()
            .find(|e| e.field.as_deref() == Some("maps.t.reload_interval"))
            .expect("names maps.t.reload_interval");
        assert!(err.cause.contains("out of range"), "{err:?}");

        let bad_key =
            check_source("schema_version = 1\n[maps.t]\nentries = { \"has space\" = \"1\" }\n");
        assert!(
            bad_key
                .errors
                .iter()
                .any(|e| e.cause.contains("whitespace")),
            "errors: {:?}",
            bad_key.errors
        );

        // Unreferenced maps warn; referenced ones do not.
        let orphan = check_source("schema_version = 1\n[maps.t]\nfile = \"t.map\"\n");
        assert!(orphan.is_valid(), "errors: {:?}", orphan.errors);
        assert!(
            orphan.warnings.iter().any(|w| w.contains("[maps.t]")),
            "warnings: {:?}",
            orphan.warnings
        );
    }

    #[test]
    fn map_hostnames_validate_masks_and_case_insensitive_duplicates() {
        let good = check_source(
            "schema_version = 1\n\
             [maps.hostnames]\n\
             hostnames = true\n\
             entries = { \"example.com\" = \"apex\", \"*.example.com\" = \"sub\", \".example.net\" = \"dot\", \"example.*\" = \"suffix\" }\n\
             default = \"free\"\n",
        );
        assert!(good.is_valid(), "errors: {:?}", good.errors);

        let bad_mask = check_source(
            "schema_version = 1\n\
             [maps.hostnames]\n\
             hostnames = true\n\
             entries = { \"foo*bar.example\" = \"x\" }\n",
        );
        assert!(
            bad_mask.errors.iter().any(|e| {
                e.field.as_deref() == Some("maps.hostnames.entries") && e.cause.contains("wildcard")
            }),
            "errors: {:?}",
            bad_mask.errors
        );

        let duplicate = check_source(
            "schema_version = 1\n\
             [maps.hostnames]\n\
             hostnames = true\n\
             entries = { \"Example.com\" = \"1\", \"example.com\" = \"2\" }\n",
        );
        assert!(
            duplicate.errors.iter().any(|e| {
                e.field.as_deref() == Some("maps.hostnames.entries")
                    && e.cause.contains("duplicate hostname key")
            }),
            "errors: {:?}",
            duplicate.errors
        );

        let literal = check_source(
            "schema_version = 1\n\
             [maps.literal]\n\
             entries = { \"foo*bar.example\" = \"x\" }\n",
        );
        assert!(
            literal.is_valid(),
            "without hostnames the wildcard-looking key stays literal: {:?}",
            literal.errors
        );
    }

    #[test]
    fn map_conditions_need_an_existing_map_and_valid_shape() {
        let ghost = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             [[listener.web.rules]]\n\
             name = \"gate\"\n\
             map = { name = \"ghost\", key = \"host\" }\n\
             use_backend = \"api\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        let err = ghost
            .errors
            .iter()
            .find(|e| e.field.as_deref() == Some("listener.web.rules[0].map.name"))
            .expect("names map.name");
        assert!(err.cause.contains("does not exist"), "{err:?}");
        assert!(err.example.contains("[maps.ghost]"), "{err:?}");

        let ambiguous = check_source(
            "schema_version = 1\n\
             [maps.t]\n\
             file = \"t.map\"\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             [[listener.web.rules]]\n\
             name = \"gate\"\n\
             map = { name = \"t\", key = \"host\", header = \"x-a\" }\n\
             use_backend = \"api\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            ambiguous.errors.iter().any(|e| e.field.as_deref()
                == Some("listener.web.rules[0].map.key")
                && e.cause.contains("exactly one of key or header")),
            "errors: {:?}",
            ambiguous.errors
        );

        // Cookies: a bad name is rejected with the shared matcher grammar.
        let bad_cookie = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8080\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             [[listener.web.rules]]\n\
             name = \"canary\"\n\
             cookies = [{ name = \"bad name\", present = true }]\n\
             use_backend = \"api\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            bad_cookie.errors.iter().any(|e| e.field.as_deref()
                == Some("listener.web.rules[0].cookies[0]")
                && e.cause.contains("cookie name")),
            "errors: {:?}",
            bad_cookie.errors
        );
    }

    /// HTTP/3 (B-H2) is TLS 1.3 over UDP on an HTTP listener: the gate names
    /// the exact missing piece instead of failing at bind time.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn quic_requires_tls_http_mode_and_no_proxy_header() {
        let no_tls = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8443\"\n\
             backend = \"api\"\n\
             quic = true\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            no_tls
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("listener.web.quic")
                    && e.cause.contains("requires TLS")),
            "errors: {:?}",
            no_tls.errors
        );

        let tcp_mode = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8443\"\n\
             mode = \"tcp\"\n\
             backend = \"api\"\n\
             quic = true\n\
             [listener.web.tls]\n\
             cert = \"cert.pem\"\n\
             key = \"key.pem\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            tcp_mode
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("listener.web.quic")
                    && e.cause.contains("mode = \"http\"")),
            "errors: {:?}",
            tcp_mode.errors
        );

        let proxy_header = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8443\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             quic = true\n\
             proxy_receive = true\n\
             proxy_allow = [\"10.0.0.0/8\"]\n\
             [listener.web.tls]\n\
             cert = \"cert.pem\"\n\
             key = \"key.pem\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            proxy_header
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("listener.web.quic")
                    && e.cause.contains("PROXY v1")),
            "errors: {:?}",
            proxy_header.errors
        );

        // `h3` is the QUIC endpoint's ALPN, never a TCP one.
        let h3_alpn = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8443\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             [listener.web.tls]\n\
             cert = \"cert.pem\"\n\
             key = \"key.pem\"\n\
             alpn = [\"h2\", \"h3\"]\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            h3_alpn.errors.iter().any(|e| {
                e.field.as_deref() == Some("listener.web.tls.alpn")
                    && e.cause.contains("QUIC endpoint")
            }),
            "errors: {:?}",
            h3_alpn.errors
        );

        let valid = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:8443\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             quic = true\n\
             [listener.web.tls]\n\
             cert = \"cert.pem\"\n\
             key = \"key.pem\"\n\
             alpn = [\"h2\", \"http/1.1\"]\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n",
        );
        assert!(
            valid.errors.is_empty(),
            "a TLS + http listener must accept quic: {:?}",
            valid.errors
        );
    }

    /// Administration plane (v0.8): loopback by default, one real secret,
    /// and never the public listener's address.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn admin_plane_is_loopback_with_one_secret() {
        let base = "schema_version = 1\n\
                    [listener.web]\n\
                    listen = \"127.0.0.1:8080\"\n\
                    backend = \"api\"\n\
                    [backend.api]\n\
                    server = \"127.0.0.1:9000\"\n";
        let ok = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"0123456789abcdef\"\n"
        ));
        assert!(ok.errors.is_empty(), "{:?}", ok.errors);

        let remote = check_source(&format!(
            "{base}[admin]\nlisten = \"0.0.0.0:9001\"\ntoken = \"0123456789abcdef\"\n"
        ));
        assert!(
            remote
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("admin.listen")),
            "a non-loopback bind without allow_remote must be rejected: {:?}",
            remote.errors
        );

        let allowed = check_source(&format!(
            "{base}[admin]\nlisten = \"0.0.0.0:9001\"\ntoken = \"0123456789abcdef\"\nallow_remote = true\n"
        ));
        assert!(allowed.errors.is_empty(), "{:?}", allowed.errors);
        assert!(
            allowed.warnings.iter().any(|w| w.contains("allow_remote")),
            "a remote bind must warn that the token travels in the clear"
        );

        let short = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"short\"\n"
        ));
        assert!(short.errors.iter().any(|e| e.cause.contains("at least")));

        let both = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"0123456789abcdef\"\ntoken_file = \"admin.token\"\n"
        ));
        assert!(both.errors.iter().any(|e| e.cause.contains("exactly one")));

        let shared = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:8080\"\ntoken = \"0123456789abcdef\"\n"
        ));
        assert!(
            shared
                .errors
                .iter()
                .any(|e| e.cause.contains("also a [listener.*] address"))
        );

        let malformed = check_source(&format!(
            "{base}[admin]\nlisten = \"localhost\"\ntoken = \"0123456789abcdef\"\n"
        ));
        assert!(
            malformed
                .errors
                .iter()
                .any(|e| e.cause.contains("not an IP:PORT"))
        );

        // Ephemeral binds (`:0`) never collide: the kernel hands each one a
        // different port, so this is a valid configuration (used by tests
        // and by a supervisor that does not care about the number).
        let ephemeral = check_source(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:0\"\n\
             backend = \"api\"\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n\
             [admin]\n\
             listen = \"127.0.0.1:0\"\n\
             token = \"0123456789abcdef\"\n",
        );
        assert!(
            ephemeral.errors.is_empty(),
            "two ephemeral binds are not a collision: {:?}",
            ephemeral.errors
        );

        // Write privilege (ADR-0018): optional, its own distinct secret.
        let writable = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"0123456789abcdef\"\nwrite_token = \"fedcba9876543210\"\n"
        ));
        assert!(writable.errors.is_empty(), "{:?}", writable.errors);

        let same = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"0123456789abcdef\"\nwrite_token = \"0123456789abcdef\"\n"
        ));
        assert!(
            same.errors
                .iter()
                .any(|e| e.field.as_deref() == Some("admin.write_token")
                    && e.cause.contains("equals the read token")),
            "privilege levels must not share a secret: {:?}",
            same.errors
        );

        let two_write_sources = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"0123456789abcdef\"\nwrite_token = \"fedcba9876543210\"\nwrite_token_file = \"admin-write.token\"\n"
        ));
        assert!(
            two_write_sources
                .errors
                .iter()
                .any(|e| e.cause.contains("exactly one"))
        );

        let short_write = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"0123456789abcdef\"\nwrite_token = \"short\"\n"
        ));
        assert!(
            short_write
                .errors
                .iter()
                .any(|e| e.cause.contains("at least"))
        );
    }

    #[test]
    fn access_log_path_and_format_are_gated() {
        let empty = check_source("schema_version = 1\n[access_log]\npath = \"   \"\n");
        assert!(
            empty
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("access_log.path")),
            "{:?}",
            empty.errors
        );
        let control = check_source("schema_version = 1\n[access_log]\npath = \"a\\nb\"\n");
        assert!(
            control
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("access_log.path")),
            "a newline in the destination is refused: {:?}",
            control.errors
        );
        let ok = check_source(
            r#"
            schema_version = 1
            [access_log]
            format = "combined"
            path = "access.log"
            [listener.web]
            listen = "127.0.0.1:0"
            backend = "api"
            [backend.api]
            server = "127.0.0.1:9000"
            "#,
        );
        assert!(ok.is_valid(), "{:?}", ok.errors);
    }

    /// Unix socket (ADR-0021, B-H14): the path replaces `listen`, and the
    /// TCP-only knob is refused instead of being silently ignored.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn admin_unix_socket_replaces_the_tcp_listen() {
        let base = "schema_version = 1\n\
                    [listener.web]\n\
                    listen = \"127.0.0.1:8080\"\n\
                    backend = \"api\"\n\
                    [backend.api]\n\
                    server = \"127.0.0.1:9000\"\n";
        let unix = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\n"
        ));
        assert!(unix.is_valid(), "{:?}", unix.errors);

        // Relative paths are legal: the CLI resolves them against the file,
        // like every other path the document names.
        let relative = check_source(&format!(
            "{base}[admin]\nunix_socket = \"run/admin.sock\"\ntoken = \"0123456789abcdef\"\n"
        ));
        assert!(relative.is_valid(), "{:?}", relative.errors);

        let neither = check_source(&format!("{base}[admin]\ntoken = \"0123456789abcdef\"\n"));
        assert!(
            neither
                .errors
                .iter()
                .any(|e| e.cause.contains("exactly one of listen")),
            "a plane with no endpoint must be rejected: {:?}",
            neither.errors
        );

        let both = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\n"
        ));
        assert!(
            both.errors.iter().any(|e| e.cause.contains("not both")),
            "two endpoints are ambiguous: {:?}",
            both.errors
        );

        let remote = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nallow_remote = true\n"
        ));
        assert!(
            remote
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("admin.allow_remote")),
            "allow_remote has no meaning for a Unix socket: {:?}",
            remote.errors
        );

        let empty = check_source(&format!(
            "{base}[admin]\nunix_socket = \"\"\ntoken = \"0123456789abcdef\"\n"
        ));
        assert!(
            empty
                .errors
                .iter()
                .any(|e| e.cause.contains("must not be empty")),
            "{:?}",
            empty.errors
        );

        // Group-shared socket and peer-uid allowlist (ADR-0022): the mode
        // and gid form a pair, and Unix-only knobs need a Unix socket.
        let group = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_mode = \"0660\"\nunix_socket_gid = 20\nunix_socket_allow_uids = [501, 502]\n"
        ));
        assert!(group.is_valid(), "{:?}", group.errors);

        let group_without_gid = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_mode = \"0660\"\n"
        ));
        assert!(
            group_without_gid
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("admin.unix_socket_gid")),
            "{:?}",
            group_without_gid.errors
        );

        let gid_with_owner_only = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_gid = 20\n"
        ));
        assert!(
            gid_with_owner_only
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("admin.unix_socket_gid")),
            "a 0600 socket must not carry a group owner: {:?}",
            gid_with_owner_only.errors
        );

        let broad = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_mode = \"0666\"\nunix_socket_gid = 20\n"
        ));
        assert!(
            broad
                .errors
                .iter()
                .any(|e| e.cause.contains("not a supported socket mode")),
            "{:?}",
            broad.errors
        );

        let duplicate = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_allow_uids = [501, 501]\n"
        ));
        assert!(
            duplicate
                .errors
                .iter()
                .any(|e| e.cause.contains("more than once")),
            "{:?}",
            duplicate.errors
        );

        let without_socket = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"0123456789abcdef\"\nunix_socket_allow_uids = [501]\n"
        ));
        assert!(
            without_socket
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("admin.unix_socket_allow_uids")),
            "a TCP plane must not silently ignore a uid list: {:?}",
            without_socket.errors
        );
    }

    /// Named POSIX ACL users (ADR-0023): Linux-only, tied to the `0660` group
    /// class whose bits are the ACL mask, deduplicated and bounded.
    #[test]
    fn admin_socket_acl_uids_require_group_mode_and_linux() {
        let base = "schema_version = 1\n\
                    [listener.web]\n\
                    listen = \"127.0.0.1:8080\"\n\
                    backend = \"api\"\n\
                    [backend.api]\n\
                    server = \"127.0.0.1:9000\"\n";
        let accepted = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_mode = \"0660\"\nunix_socket_gid = 20\nunix_socket_acl_uids = [501, 502]\n"
        ));
        if cfg!(target_os = "linux") {
            assert!(accepted.is_valid(), "{:?}", accepted.errors);
        } else {
            assert!(
                accepted
                    .errors
                    .iter()
                    .any(|e| e.cause.contains("Linux only")),
                "a POSIX ACL cannot be installed off Linux; it must be rejected, not ignored: {:?}",
                accepted.errors
            );
        }

        // The ACL mask is the mode's group class: owner-only cannot carry a
        // named user without silently becoming group-readable.
        let owner_only = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_acl_uids = [501]\n"
        ));
        assert!(
            owner_only.errors.iter().any(|e| {
                e.field.as_deref() == Some("admin.unix_socket_acl_uids")
                    && e.cause.contains("ACL mask")
            }),
            "{:?}",
            owner_only.errors
        );

        let duplicate = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_mode = \"0660\"\nunix_socket_gid = 20\nunix_socket_acl_uids = [501, 501]\n"
        ));
        assert!(
            duplicate.errors.iter().any(|e| {
                e.field.as_deref() == Some("admin.unix_socket_acl_uids")
                    && e.cause.contains("more than once")
            }),
            "{:?}",
            duplicate.errors
        );

        let many: Vec<String> = (0..65).map(|index| (5_000 + index).to_string()).collect();
        let too_many = check_source(&format!(
            "{base}[admin]\nunix_socket = \"/run/eqproxy/admin.sock\"\ntoken = \"0123456789abcdef\"\nunix_socket_mode = \"0660\"\nunix_socket_gid = 20\nunix_socket_acl_uids = [{}]\n",
            many.join(", ")
        ));
        assert!(
            too_many.errors.iter().any(|e| {
                e.field.as_deref() == Some("admin.unix_socket_acl_uids")
                    && e.cause.contains("at most 64")
            }),
            "{:?}",
            too_many.errors
        );

        let without_socket = check_source(&format!(
            "{base}[admin]\nlisten = \"127.0.0.1:9001\"\ntoken = \"0123456789abcdef\"\nunix_socket_acl_uids = [501]\n"
        ));
        assert!(
            without_socket
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("admin.unix_socket_acl_uids")),
            "a TCP plane must not silently ignore an ACL list: {:?}",
            without_socket.errors
        );
    }

    #[test]
    fn dataplane_timeout_buffer_and_real_ip_bounds_are_validated() {
        let base = "schema_version = 1\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
        let bad_cidr = check_source(&format!(
            "{base}[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\nreal_ip_cidrs = [\"not-a-cidr\"]\n"
        ));
        assert!(
            bad_cidr
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("listener.web.real_ip_cidrs")),
            "{:?}",
            bad_cidr.errors
        );
        let bad_buffer = check_source(&format!(
            "{base}[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\n[listener.web.limits]\nresponse_head_bytes = 16\n"
        ));
        assert!(
            bad_buffer
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("listener.web.limits.response_head_bytes")),
            "{:?}",
            bad_buffer.errors
        );
        let good = check_source(&format!(
            "{base}[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\nbackend_read_timeout = \"5s\"\nbackend_send_timeout = \"7s\"\nreal_ip_cidrs = [\"10.0.0.0/8\"]\nreal_ip_header = \"X-Forwarded-For\"\nreal_ip_recursive = true\n[listener.web.limits]\nresponse_head_bytes = 4096\n"
        ));
        assert!(good.is_valid(), "{:?}", good.errors);
    }

    // --- D-03: unreachable rules, split weight 0; D-09: empty maps ---

    /// Source text with two named rules (and two backends to route to).
    fn shadow_source(rules: &str) -> String {
        format!(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:0\"\n\
             mode = \"http\"\n\
             backend = \"stable\"\n\
             {rules}\
             [backend.stable]\n\
             server = \"127.0.0.1:9000\"\n\
             [backend.canary]\n\
             server = \"127.0.0.1:9001\"\n"
        )
    }

    /// 1-based line of the `[[listener.web.rules]]` header that names `name`
    /// (the name line is one below its header).
    fn rule_header_line(source: &str, name: &str) -> usize {
        source
            .lines()
            .position(|line| line.trim() == format!("name = \"{name}\""))
            .unwrap_or_else(|| panic!("rule {name} not found"))
    }

    fn unreachable_warnings(result: &CheckResult) -> Vec<&str> {
        result
            .warnings
            .iter()
            .map(String::as_str)
            .filter(|warning| warning.contains("is unreachable"))
            .collect()
    }

    #[test]
    fn identical_rule_condition_is_reported_unreachable_with_both_lines() {
        let source = shadow_source(
            "[[listener.web.rules]]\n\
             name = \"first\"\n\
             host = \"shop.example.com\"\n\
             path_prefix = \"/admin\"\n\
             use_backend = \"stable\"\n\
             [[listener.web.rules]]\n\
             name = \"second\"\n\
             host = \"shop.example.com\"\n\
             path_prefix = \"/admin\"\n\
             use_backend = \"canary\"\n\
             ",
        );
        let result = check_source(&source);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        let warnings = unreachable_warnings(&result);
        assert_eq!(warnings.len(), 1, "warnings: {:?}", result.warnings);
        let warning = warnings[0];
        let first_line = rule_header_line(&source, "first");
        let second_line = rule_header_line(&source, "second");
        assert!(
            warning.contains(&format!("rule \"second\" (eqproxy.toml:{second_line})")),
            "{warning}"
        );
        assert!(
            warning.contains(&format!("rule \"first\" (eqproxy.toml:{first_line})")),
            "{warning}"
        );
        assert!(warning.contains("shadowed by earlier rule"), "{warning}");
        assert!(warning.contains("first match wins"), "{warning}");
        assert!(warning.contains("listener \"web\""), "{warning}");
    }

    #[test]
    fn broader_earlier_rule_shadows_a_narrower_later_rule() {
        let source = shadow_source(
            "[[listener.web.rules]]\n\
             name = \"broad\"\n\
             host = \"shop.example.com\"\n\
             path_prefix = \"/admin\"\n\
             use_backend = \"stable\"\n\
             [[listener.web.rules]]\n\
             name = \"narrow\"\n\
             host = \"shop.example.com\"\n\
             path_prefix = \"/admin/writes\"\n\
             use_backend = \"canary\"\n\
             ",
        );
        let result = check_source(&source);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        let warnings = unreachable_warnings(&result);
        assert_eq!(warnings.len(), 1, "warnings: {:?}", result.warnings);
        let warning = warnings[0];
        let broad_line = rule_header_line(&source, "broad");
        let narrow_line = rule_header_line(&source, "narrow");
        assert!(
            warning.contains(&format!("rule \"narrow\" (eqproxy.toml:{narrow_line})")),
            "{warning}"
        );
        assert!(
            warning.contains(&format!("rule \"broad\" (eqproxy.toml:{broad_line})")),
            "{warning}"
        );
    }

    #[test]
    fn narrow_before_broad_is_not_shadowed() {
        let source = shadow_source(
            "[[listener.web.rules]]\n\
             name = \"narrow\"\n\
             host = \"shop.example.com\"\n\
             path_prefix = \"/admin/writes\"\n\
             use_backend = \"canary\"\n\
             [[listener.web.rules]]\n\
             name = \"broad\"\n\
             host = \"shop.example.com\"\n\
             path_prefix = \"/admin\"\n\
             use_backend = \"stable\"\n\
             ",
        );
        let result = check_source(&source);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert!(
            unreachable_warnings(&result).is_empty(),
            "warnings: {:?}",
            result.warnings
        );
    }

    #[test]
    fn header_and_ip_conditions_only_warn_when_the_implication_is_provable() {
        // Earlier rule requires the header to be present; the later one
        // requires an exact value, which implies presence.
        let header_shadow = shadow_source(
            "[[listener.web.rules]]\n\
             name = \"presence\"\n\
             headers = [{ name = \"x-canary\", present = true }]\n\
             use_backend = \"stable\"\n\
             [[listener.web.rules]]\n\
             name = \"exact\"\n\
             headers = [{ name = \"x-canary\", exact = \"on\" }]\n\
             use_backend = \"canary\"\n\
             ",
        );
        let result = check_source(&header_shadow);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert_eq!(
            unreachable_warnings(&result).len(),
            1,
            "{:?}",
            result.warnings
        );
        assert!(unreachable_warnings(&result)[0].contains("rule \"exact\""));

        // An exact value in the earlier rule does not shadow a presence
        // check in the later rule: other values still reach it.
        let header_open = shadow_source(
            "[[listener.web.rules]]\n\
             name = \"exact\"\n\
             headers = [{ name = \"x-canary\", exact = \"on\" }]\n\
             use_backend = \"stable\"\n\
             [[listener.web.rules]]\n\
             name = \"presence\"\n\
             headers = [{ name = \"x-canary\", present = true }]\n\
             use_backend = \"canary\"\n\
             ",
        );
        let result = check_source(&header_open);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert!(
            unreachable_warnings(&result).is_empty(),
            "{:?}",
            result.warnings
        );

        // A /16 inside an earlier /8 is shadowed; another network is not.
        let ip_shadow = shadow_source(
            "[[listener.web.rules]]\n\
             name = \"office\"\n\
             ip = [\"10.0.0.0/8\"]\n\
             use_backend = \"stable\"\n\
             [[listener.web.rules]]\n\
             name = \"lab\"\n\
             ip = [\"10.20.0.0/16\"]\n\
             use_backend = \"canary\"\n\
             ",
        );
        let result = check_source(&ip_shadow);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert_eq!(
            unreachable_warnings(&result).len(),
            1,
            "{:?}",
            result.warnings
        );
        assert!(unreachable_warnings(&result)[0].contains("rule \"lab\""));

        let ip_disjoint = shadow_source(
            "[[listener.web.rules]]\n\
             name = \"office\"\n\
             ip = [\"10.0.0.0/8\"]\n\
             use_backend = \"stable\"\n\
             [[listener.web.rules]]\n\
             name = \"partner\"\n\
             ip = [\"192.168.0.0/16\"]\n\
             use_backend = \"canary\"\n\
             ",
        );
        let result = check_source(&ip_disjoint);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert!(
            unreachable_warnings(&result).is_empty(),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn cookie_and_header_rules_do_not_shadow_each_other() {
        // The migration matrix's canary rules: one keyed by cookie, one by
        // header. Neither condition implies the other.
        let source = shadow_source(
            "[[listener.web.rules]]\n\
             name = \"canary-cookie\"\n\
             host = \"shop.example.com\"\n\
             cookies = [{ name = \"canary\", exact = \"on\" }]\n\
             use_backend = \"canary\"\n\
             [[listener.web.rules]]\n\
             name = \"canary-header\"\n\
             host = \"shop.example.com\"\n\
             headers = [{ name = \"x-canary\", exact = \"on\" }]\n\
             use_backend = \"canary\"\n\
             ",
        );
        let result = check_source(&source);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert!(
            unreachable_warnings(&result).is_empty(),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn split_target_with_zero_weight_warns_as_disabled() {
        let source = split_config(
            "{ backend = \"stable\", weight = 90 }, { backend = \"canary\", weight = 0 }",
        );
        let result = check_source(&source);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        let warning = result
            .warnings
            .iter()
            .find(|warning| warning.contains("has weight = 0"))
            .unwrap_or_else(|| panic!("no weight-0 warning: {:?}", result.warnings));
        let rule_line = rule_header_line(&source, "canary");
        assert!(
            warning.contains(&format!("rule \"canary\" (eqproxy.toml:{rule_line})")),
            "{warning}"
        );
        assert!(warning.contains("split target \"canary\""), "{warning}");
        assert!(warning.contains("disabled"), "{warning}");
        assert!(warning.contains("receives no traffic"), "{warning}");
        assert!(warning.contains("raise its weight above 0"), "{warning}");

        // All-zero splits are already an error; no redundant warning.
        let all_zero = check_source(&split_config(
            "{ backend = \"stable\", weight = 0 }, { backend = \"canary\", weight = 0 }",
        ));
        assert!(
            all_zero.errors.iter().any(|e| e.code == codes::E_SPLIT),
            "errors: {:?}",
            all_zero.errors
        );
        assert!(
            !all_zero
                .warnings
                .iter()
                .any(|w| w.contains("has weight = 0")),
            "warnings: {:?}",
            all_zero.warnings
        );
    }

    #[test]
    fn migration_corpus_produces_no_shadowing_or_zero_weight_warnings() {
        let source = include_str!("../../docs/migration/eqproxy.toml");
        let file = PathBuf::from("docs/migration/eqproxy.toml");
        let config = parse_str(source, &file).expect("migration config parses");
        let result = check(&config, source, &file);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        for warning in &result.warnings {
            assert!(
                !warning.contains("is unreachable"),
                "false shadowing warning: {warning}"
            );
            assert!(
                !warning.contains("has weight = 0"),
                "false zero-weight warning: {warning}"
            );
        }
    }

    #[test]
    fn empty_map_without_default_is_reported_statically_with_location() {
        let source = "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:0\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             [[listener.web.rules]]\n\
             name = \"tenant\"\n\
             map = { name = \"tenants\", key = \"host\" }\n\
             use_backend = \"api\"\n\
             [maps.tenants]\n\
             entries = {}\n\
             [backend.api]\n\
             server = \"127.0.0.1:9000\"\n";
        let result = check_source(source);
        let err = result
            .errors
            .iter()
            .find(|e| e.field.as_deref() == Some("maps.tenants.entries"))
            .unwrap_or_else(|| panic!("no empty-map error: {:?}", result.errors));
        assert_eq!(err.code, codes::E_MAP);
        assert!(err.cause.contains("no entries and no default"), "{err}");
        assert!(err.example.contains("default"), "{err}");
        let loc = err.location.as_ref().expect("located");
        let line = source
            .lines()
            .position(|l| l.trim() == "entries = {}")
            .expect("entries line")
            + 1;
        assert_eq!(loc.line, line);
        assert_eq!(loc.column, Some(1));

        // A default keeps an entry-less map meaningful.
        let with_default = source.replace("entries = {}", "entries = {}\ndefault = \"free\"");
        let result = check_source(&with_default);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.field.as_deref() == Some("maps.tenants.entries")),
            "errors: {:?}",
            result.errors
        );
    }
}
