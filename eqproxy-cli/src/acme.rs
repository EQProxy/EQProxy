//! Runtime owner of the integrated ACME managers.
//!
//! One [`Acme`] per certificate set, sharing one HTTP-01 token board and one
//! store root. The managers are created before the TLS listeners resolve and
//! spawned only after every socket is bound, so an initial order never races
//! the listener that must answer its challenge.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use eqproxy_config::schema::{AcmeChallenge, Config};
use weirdnet_tls::instant_acme::{ExternalAccountKey, NewAccount};
use weirdnet_tls::{
    Acme, AcmeConfig, ChallengeKind, Directory, DnsChallenge, FileStore, HookDns, Http01Board,
    Resolver,
};

/// ACME managers and the challenge board shared by all HTTP listeners.
pub struct AcmeRuntime {
    board: Arc<Http01Board>,
    managers: BTreeMap<String, Arc<Acme>>,
    resolvers: BTreeMap<String, Arc<Resolver>>,
}

impl AcmeRuntime {
    /// Builds the managers from `[acme]`. Returns `None` when the section is
    /// absent. No order is started here; [`spawn`](Self::spawn) does that
    /// after the listeners are bound.
    ///
    ///# Errors
    ///
    ///Returns a diagnostic when a set is incomplete, the store cannot be
    ///created or the ACME configuration is rejected.
    #[allow(clippy::too_many_lines)]
    pub async fn build(config: &Config, base_dir: &Path) -> Result<Option<Self>, String> {
        let Some(acme) = &config.acme else {
            return Ok(None);
        };
        let storage = if Path::new(&acme.storage).is_absolute() {
            Path::new(&acme.storage).to_path_buf()
        } else {
            base_dir.join(&acme.storage)
        };
        let store_root = storage.join("store");
        let store = Arc::new(FileStore::new(&store_root));
        // EAB registration is the only account operation that cannot be
        // delegated to weirdnet-tls: its AccountBuilder path has no EAB
        // parameter. Register once, persist the same credentials, and the
        // manager's normal `load`/`account` path reuses them.
        if let (Some(kid), Some(key_file)) = (&acme.eab_kid, &acme.eab_hmac_key_file) {
            let key_path = if Path::new(key_file).is_absolute() {
                Path::new(key_file).to_path_buf()
            } else {
                base_dir.join(key_file)
            };
            register_eab(&acme.directory, &acme.contact, kid, &key_path, &store).await?;
        }
        let board = Arc::new(Http01Board::new());
        let directory = match acme.directory.as_str() {
            "https://acme-v02.api.letsencrypt.org/directory" => Directory::LetsEncrypt,
            "https://acme-staging-v02.api.letsencrypt.org/directory" => {
                Directory::LetsEncryptStaging
            }
            url => Directory::Custom(url.to_owned()),
        };
        let mut managers = BTreeMap::new();
        let mut resolvers = BTreeMap::new();
        for (name, set) in &acme.sets {
            let resolver = Arc::new(
                Resolver::with_self_signed(&set.names)
                    .map_err(|e| format!("acme.sets.{name}: self-signed bootstrap: {e}"))?,
            );
            let mut cfg = AcmeConfig::new(name.clone(), set.names.clone());
            cfg.directory = directory.clone();
            cfg.contact.clone_from(&acme.contact);
            cfg.challenge = match set.challenge {
                AcmeChallenge::Http01 => ChallengeKind::Http01,
                AcmeChallenge::TlsAlpn01 => ChallengeKind::TlsAlpn01,
                AcmeChallenge::Dns01 => ChallengeKind::Dns01,
            };
            cfg.profile.clone_from(&set.profile);
            cfg.ari = set.ari;
            let mut manager = Acme::new(cfg, store.clone(), Arc::clone(&resolver))
                .map_err(|e| format!("acme.sets.{name}: {e}"))?
                .with_http01(Arc::clone(&board))
                .with_default_cert(true);
            if let Some(dns) = &set.dns {
                match dns.provider.as_deref().unwrap_or("hook") {
                    "cloudflare" => {
                        let zone = dns.zone_id.clone().ok_or_else(|| {
                            format!("acme.sets.{name}.dns: cloudflare needs zone_id")
                        })?;
                        let token = dns.token_file.clone().ok_or_else(|| {
                            format!("acme.sets.{name}.dns: cloudflare needs token_file")
                        })?;
                        let client = crate::acme_cloudflare::CloudflareDns::new(zone, token)
                            .map_err(|e| format!("acme.sets.{name}.dns: {e}"))?;
                        manager = manager.with_dns(Arc::new(client) as Arc<dyn DnsChallenge>);
                    }
                    "acme-dns" => {
                        let file = dns.credentials_file.clone().ok_or_else(|| {
                            format!("acme.sets.{name}.dns: acme-dns needs credentials_file")
                        })?;
                        let path = if Path::new(&file).is_absolute() {
                            Path::new(&file).to_path_buf()
                        } else {
                            base_dir.join(&file)
                        };
                        let client = crate::acme_dns::AcmeDns::new(
                            dns.api_url.clone(),
                            path.to_string_lossy().as_ref(),
                        )
                        .map_err(|e| format!("acme.sets.{name}.dns: {e}"))?;
                        manager = manager.with_dns(Arc::new(client) as Arc<dyn DnsChallenge>);
                    }
                    _ => {
                        let command = dns
                            .command
                            .clone()
                            .ok_or_else(|| format!("acme.sets.{name}.dns: hook needs command"))?;
                        let mut hook = HookDns::new(command);
                        for (key, value) in &dns.env {
                            hook = hook
                                .with_env(key, value)
                                .map_err(|e| format!("acme.sets.{name}.dns.env {key}: {e}"))?;
                        }
                        manager = manager.with_dns(Arc::new(hook) as Arc<dyn DnsChallenge>);
                    }
                }
            }
            manager
                .load()
                .map_err(|e| format!("acme.sets.{name}: load: {e}"))?;
            managers.insert(name.clone(), Arc::new(manager));
            resolvers.insert(name.clone(), resolver);
        }
        Ok(Some(Self {
            board,
            managers,
            resolvers,
        }))
    }

    /// HTTP-01 token board to attach to every HTTP listener.
    #[must_use]
    pub fn board(&self) -> Option<Arc<Http01Board>> {
        (!self.board.is_empty() || !self.managers.is_empty()).then(|| Arc::clone(&self.board))
    }

    /// Live resolver for one certificate set.
    #[must_use]
    pub fn resolver(&self, set: &str) -> Option<Arc<Resolver>> {
        self.resolvers.get(set).cloned()
    }

    /// Combined resolver for a listener that references several sets.
    #[must_use]
    pub fn multi_resolver(
        &self,
        sets: &[&str],
    ) -> Option<Arc<dyn weirdnet_tls::rustls::server::ResolvesServerCert>> {
        let children: Vec<Arc<Resolver>> = sets
            .iter()
            .filter_map(|set| self.resolvers.get(*set).cloned())
            .collect();
        if children.len() != sets.len() || children.is_empty() {
            return None;
        }
        Some(Arc::new(crate::acme_multi::MultiResolver::new(children)))
    }

    /// Live leaf fingerprint for a listener with several sets.
    #[must_use]
    pub fn multi_leaf_fingerprint(
        &self,
        sets: &[&str],
    ) -> Option<Arc<dyn Fn() -> String + Send + Sync>> {
        let children: Vec<Arc<Resolver>> = sets
            .iter()
            .filter_map(|set| self.resolvers.get(*set).cloned())
            .collect();
        if children.len() != sets.len() || children.is_empty() {
            return None;
        }
        let multi = Arc::new(crate::acme_multi::MultiResolver::new(children));
        Some(Arc::new(move || multi.leaf_fingerprint()))
    }

    /// Closure reporting the leaf currently served for `set` (follows
    /// renewals in place).
    #[must_use]
    pub fn leaf_fingerprint(&self, set: &str) -> Option<Arc<dyn Fn() -> String + Send + Sync>> {
        let resolver = self.resolver(set)?;
        Some(Arc::new(move || {
            resolver
                .lookup(None)
                .and_then(|(_, key)| {
                    key.end_entity_cert()
                        .ok()
                        .map(|leaf| eqproxy_net::tls::leaf_fingerprint_of(leaf))
                })
                .unwrap_or_else(|| "sha256:none".to_owned())
        }))
    }

    /// Asks the running renewers to renew now. The library refuses a forced
    /// renewal within a day of the last issue; a refusal is reported as such
    /// by the status monitor, never hidden.
    pub fn trigger_renewal(&self) {
        for manager in self.managers.values() {
            manager.trigger_renewal();
        }
    }

    /// Starts the renewal/issuance tasks. Call only after every listener is
    /// bound and serving its challenge path.
    pub fn spawn(&self) {
        for (name, manager) in &self.managers {
            let challenge = manager.config().challenge.as_str();
            let task_name = name.clone();
            let mut status = manager.watch();
            tokio::spawn(async move {
                let mut previous = None;
                loop {
                    let current = status.borrow().clone();
                    let line = format!(
                        "state={:?} source={:?} failures={} ari={} last_error={:?}",
                        current.state,
                        current.source,
                        current.failures,
                        current.ari,
                        current.last_error
                    );
                    if previous.as_ref() != Some(&line) {
                        eprintln!("INFO ACME set {task_name}: {line}");
                        previous = Some(line);
                    }
                    if status.changed().await.is_err() {
                        break;
                    }
                }
            });
            let task = Arc::clone(manager).spawn();
            // A detached task keeps its own Arc; dropping the JoinHandle does
            // not cancel it. The manager logs its own failures through the
            // renewal status, never through credentials.
            drop(task);
            eprintln!("INFO ACME set {name}: {challenge} challenge; issuance/renewal task started");
        }
    }
}

/// Registers an ACME account with External Account Binding and writes the
/// credentials into the shared store, so `Acme::account()` finds them.
async fn register_eab(
    directory: &str,
    contact: &[String],
    kid: &str,
    key_file: &Path,
    store: &Arc<FileStore>,
) -> Result<(), String> {
    let key = weirdnet_tls::store::account_key(directory);
    if weirdnet_tls::store::get_json::<weirdnet_tls::instant_acme::AccountCredentials>(
        store.as_ref(),
        &key,
    )
    .map_err(|e| format!("EAB account read: {e}"))?
    .is_some()
    {
        return Ok(());
    }
    let raw = std::fs::read_to_string(key_file)
        .map_err(|e| format!("EAB HMAC key file {}: {e}", key_file.display()))?;
    let decoded = decode_eab_key(raw.trim())?;
    let eab = ExternalAccountKey::new(kid.to_owned(), &decoded);
    let mails: Vec<String> = contact.iter().map(|e| format!("mailto:{e}")).collect();
    let contacts: Vec<&str> = mails.iter().map(String::as_str).collect();
    let new = NewAccount {
        contact: &contacts,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let builder = weirdnet_tls::instant_acme::Account::builder()
        .map_err(|e| format!("EAB account builder: {e}"))?;
    let (_account, credentials) = builder
        .create(&new, directory.to_owned(), Some(&eab))
        .await
        .map_err(|e| format!("EAB account create: {e}"))?;
    weirdnet_tls::store::put_json(store.as_ref(), &key, &credentials)
        .map_err(|e| format!("EAB account store: {e}"))?;
    eprintln!("INFO ACME: EAB account registered for {directory}");
    Ok(())
}

fn decode_eab_key(raw: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    for engine in [&URL_SAFE_NO_PAD, &STANDARD_NO_PAD, &URL_SAFE, &STANDARD] {
        if let Ok(bytes) = engine.decode(raw)
            && !bytes.is_empty()
        {
            return Ok(bytes);
        }
    }
    Err("EAB HMAC key is not valid base64/base64url".to_owned())
}

#[cfg(test)]
mod tests {
    use super::decode_eab_key;

    #[test]
    fn eab_key_accepts_url_and_standard_base64() {
        assert_eq!(decode_eab_key("YQ").unwrap(), b"a");
        assert_eq!(decode_eab_key("YQ==").unwrap(), b"a");
        assert!(decode_eab_key("").is_err());
        assert!(decode_eab_key("not base64!").is_err());
    }
}
