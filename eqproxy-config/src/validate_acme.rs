//! Semantic checks for the integrated ACME configuration.
//!
//! These run after the generic listener/TLS checks: they validate the ACME
//! sets, the challenge/provider pairing, wildcard rules and the listener
//! references, with the same `file:line` diagnostics as the rest of the gate.

use std::path::Path;

use crate::error::{ConfigError, Location, codes};
use crate::find_line;
use crate::schema::{AcmeChallenge, Config};
use crate::validate::CheckResult;

/// Validates `[acme]`, its sets and the listeners that reference them.
#[allow(clippy::too_many_lines)]
pub(crate) fn check(config: &Config, source: &str, file: &Path, result: &mut CheckResult) {
    let Some(acme) = &config.acme else {
        return;
    };
    let mut err = |field: String, cause: String, example: String, needle: &str| {
        result.errors.push(ConfigError {
            file: file.to_path_buf(),
            location: find_line(source, needle).map(|line| Location { line, column: None }),
            field: Some(field),
            cause,
            example,
            code: codes::E_ACME,
        });
    };

    if !acme.directory.starts_with("https://") {
        err(
            "acme.directory".to_owned(),
            "directory must be an https URL to an RFC 8555 directory (the ACME client is https-only)"
                .to_owned(),
            "directory = \"https://acme-staging-v02.api.letsencrypt.org/directory\"".to_owned(),
            "[acme]",
        );
    }
    match (&acme.eab_kid, &acme.eab_hmac_key_file) {
        (Some(kid), Some(file)) if !kid.trim().is_empty() && !file.trim().is_empty() => {}
        (None, None) => {}
        _ => err(
            "acme.eab_kid".to_owned(),
            "EAB needs both eab_kid and eab_hmac_key_file".to_owned(),
            "eab_kid = \"<key id>\" and eab_hmac_key_file = \"/etc/eqproxy/eab.key\"".to_owned(),
            "[acme]",
        ),
    }
    if !acme.accept_terms {
        err(
            "acme.accept_terms".to_owned(),
            "the CA's terms of service must be accepted explicitly".to_owned(),
            "accept_terms = true".to_owned(),
            "[acme]",
        );
    }
    if acme.storage.trim().is_empty() {
        err(
            "acme.storage".to_owned(),
            "storage is empty".to_owned(),
            "storage = \"/var/lib/eqproxy/acme\"".to_owned(),
            "[acme]",
        );
    }
    if acme.sets.is_empty() {
        err(
            "acme.sets".to_owned(),
            "an [acme] section needs at least one [acme.sets.<name>]".to_owned(),
            "[acme.sets.main] names = [\"acme-test.exyonq.com\"]".to_owned(),
            "[acme]",
        );
    }

    let mut claimed: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (name, set) in &acme.sets {
        let section = format!("[acme.sets.{name}]");
        let prefix = format!("acme.sets.{name}");
        if set.names.is_empty() {
            err(
                format!("{prefix}.names"),
                "a certificate set needs at least one DNS name".to_owned(),
                "names = [\"acme-test.exyonq.com\", \"www.acme-test.exyonq.com\"]".to_owned(),
                &section,
            );
        }
        for raw in &set.names {
            let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            let wildcard = normalized.starts_with("*.");
            if normalized.is_empty()
                || normalized.contains(char::is_whitespace)
                || normalized.contains('/')
                || normalized.parse::<std::net::IpAddr>().is_ok()
            {
                err(
                    format!("{prefix}.names"),
                    format!("\"{raw}\" is not a DNS name"),
                    "names = [\"acme-test.exyonq.com\"]".to_owned(),
                    &section,
                );
                continue;
            }
            if wildcard && set.challenge != AcmeChallenge::Dns01 {
                err(
                    format!("{prefix}.challenge"),
                    format!("{raw} is a wildcard and wildcards require challenge = \"dns-01\""),
                    "challenge = \"dns-01\"".to_owned(),
                    &section,
                );
            }
            if let Some(previous) = claimed.insert(normalized.clone(), prefix.clone())
                && previous != prefix
            {
                err(
                    format!("{prefix}.names"),
                    format!("\"{normalized}\" is already claimed by [acme.sets.{previous}]"),
                    "each DNS name belongs to exactly one certificate set".to_owned(),
                    &section,
                );
            }
        }
        if set.challenge == AcmeChallenge::Dns01 {
            match &set.dns {
                None => err(
                    format!("{prefix}.dns"),
                    "challenge = \"dns-01\" needs [acme.sets.<name>.dns]".to_owned(),
                    "[acme.sets.<name>.dns] provider = \"cloudflare\"".to_owned(),
                    &section,
                ),
                Some(dns) => {
                    let provider = dns.provider.as_deref().unwrap_or("hook");
                    match provider {
                        "hook" => {
                            if dns.command.as_deref().is_none_or(|c| c.trim().is_empty()) {
                                err(
                                    format!("{prefix}.dns.command"),
                                    "provider = \"hook\" needs a command".to_owned(),
                                    "command = \"/usr/local/bin/acme-dns-hook\"".to_owned(),
                                    &section,
                                );
                            }
                        }
                        "cloudflare" => {
                            if dns.zone_id.as_deref().is_none_or(|z| z.trim().is_empty()) {
                                err(
                                    format!("{prefix}.dns.zone_id"),
                                    "provider = \"cloudflare\" needs a zone_id".to_owned(),
                                    "zone_id = \"<cloudflare zone id>\"".to_owned(),
                                    &section,
                                );
                            }
                            if dns
                                .token_file
                                .as_deref()
                                .is_none_or(|t| t.trim().is_empty())
                            {
                                err(
                                    format!("{prefix}.dns.token_file"),
                                    "provider = \"cloudflare\" needs a token_file".to_owned(),
                                    "token_file = \"/etc/eqproxy/cloudflare.token\"".to_owned(),
                                    &section,
                                );
                            }
                            if dns.command.is_some() {
                                err(
                                    format!("{prefix}.dns.command"),
                                    "command belongs to provider = \"hook\"".to_owned(),
                                    "remove command".to_owned(),
                                    &section,
                                );
                            }
                        }
                        "acme-dns" => {
                            if dns
                                .credentials_file
                                .as_deref()
                                .is_none_or(|c| c.trim().is_empty())
                            {
                                err(
                                    format!("{prefix}.dns.credentials_file"),
                                    "provider = \"acme-dns\" needs a credentials_file".to_owned(),
                                    "credentials_file = \"/etc/eqproxy/acme-dns.json\"".to_owned(),
                                    &section,
                                );
                            }
                        }
                        other => err(
                            format!("{prefix}.dns.provider"),
                            format!(
                                "unknown DNS provider \"{other}\" (hook, cloudflare or acme-dns)"
                            ),
                            "provider = \"cloudflare\"".to_owned(),
                            &section,
                        ),
                    }
                }
            }
        } else if set.dns.is_some() {
            result.warnings.push(format!(
                "acme set \"{name}\" has [acme.sets.{name}.dns] but does not use dns-01; it is ignored"
            ));
        }
    }

    let mut first_referenced: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    for (listener, cfg) in &config.listener {
        if let Some(tls) = &cfg.tls
            && let Some(reference) = &tls.acme
        {
            let sets = reference.sets();
            if let Some(first) = sets.first() {
                first_referenced.insert((*first).to_owned());
            }
            for set in sets {
                if !acme.sets.contains_key(set) {
                    err(
                        format!("listener.{listener}.tls.acme"),
                        format!("acme set \"{set}\" is not defined in [acme.sets]"),
                        "add [acme.sets.<name>] or point acme at an existing set".to_owned(),
                        &format!("[listener.{listener}]"),
                    );
                }
            }
            if !tls.cert.is_empty() || !tls.key.is_empty() {
                err(
                    format!("listener.{listener}.tls.acme"),
                    "set either tls.acme or tls.cert/tls.key, not both".to_owned(),
                    "remove cert/key from this listener or remove acme".to_owned(),
                    &format!("[listener.{listener}]"),
                );
            }
        }
    }
    for (name, set) in &acme.sets {
        if set.challenge == AcmeChallenge::TlsAlpn01 && !first_referenced.contains(name) {
            err(
                format!("acme.sets.{name}.challenge"),
                "tls-alpn-01 needs a TLS listener with tls.acme pointing at this set".to_owned(),
                format!("[listener.https.tls] acme = \"{name}\""),
                &format!("[acme.sets.{name}]"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::parse_str;

    fn errors(source: &str) -> Vec<String> {
        let file = std::path::Path::new("eqproxy.toml");
        let config = parse_str(source, file).expect("valid TOML");
        let result = crate::validate::check(&config, source, file);
        result.errors.into_iter().map(|e| e.to_string()).collect()
    }

    const BASE: &str = r#"
schema_version = 1
[listener.https]
listen = "127.0.0.1:0"
mode = "http"
backend = "app"
[listener.https.tls]
acme = "main"
[backend.app]
server = "127.0.0.1:9000"
[acme]
directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
contact = ["ops@acme-test.exyonq.com"]
accept_terms = true
storage = "/tmp/eqproxy-acme"
[acme.sets.main]
names = ["acme-test.exyonq.com"]
challenge = "http-01"
"#;

    #[test]
    fn a_valid_acme_configuration_passes() {
        assert!(errors(BASE).is_empty(), "{:?}", errors(BASE));
    }

    #[test]
    fn terms_and_wildcard_rules_are_enforced() {
        let no_terms = BASE.replace("accept_terms = true", "accept_terms = false");
        assert!(errors(&no_terms).iter().any(|e| e.contains("accept_terms")));
        let wildcard = BASE.replace(
            "names = [\"acme-test.exyonq.com\"]",
            "names = [\"*.acme-test.exyonq.com\"]",
        );
        assert!(errors(&wildcard).iter().any(|e| e.contains("dns-01")));
    }

    #[test]
    fn plain_http_directory_is_rejected_because_the_client_is_https_only() {
        // Input-coverage finding: the gate used to accept http:// while the
        // instant-acme client is https-only, so the runtime could never reach
        // that directory. Reject it at validation with the fix named.
        let source = BASE.replace(
            "https://acme-staging-v02.api.letsencrypt.org/directory",
            "http://127.0.0.1:18099/directory",
        );
        let errs = errors(&source);
        assert!(
            errs.iter()
                .any(|e| e.contains("acme.directory") && e.contains("https URL")),
            "{source}: {errs:?}"
        );
    }

    #[test]
    fn dns_challenge_needs_a_provider() {
        let dns = BASE
            .replace("challenge = \"http-01\"", "challenge = \"dns-01\"")
            .replace(
                "names = [\"acme-test.exyonq.com\"]",
                "names = [\"*.acme-test.exyonq.com\"]",
            );
        assert!(errors(&dns).iter().any(|e| e.contains("dns")));
    }

    #[test]
    fn a_second_tls_alpn_set_is_rejected() {
        let source = BASE.replace("acme = \"main\"", "acme = [\"main\", \"second\"]")
            + r#"
[acme.sets.second]
names = ["other.example"]
challenge = "tls-alpn-01"
"#;
        let source = source.replace("challenge = \"http-01\"", "challenge = \"tls-alpn-01\"");
        assert!(
            errors(&source)
                .iter()
                .any(|e| e.contains("tls-alpn-01") && e.contains("second")),
            "{:?}",
            errors(&source)
        );
    }
}
