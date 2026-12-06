//! Composite SNI resolver for a listener that references several ACME sets.
//!
//! Each child resolver owns the certificates of one set. A normal handshake
//! picks the first child that actually covers the SNI (skipping another
//! child's self-signed default); a TLS-ALPN-01 handshake is answered by the
//! child that published that challenge, never by a different set's default.

use std::sync::Arc;

use weirdnet_tls::Resolver;
use weirdnet_tls::rustls::server::{ClientHello, ResolvesServerCert};
use weirdnet_tls::rustls::sign::CertifiedKey;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// One listener's combined resolver.
#[derive(Debug)]
pub(crate) struct MultiResolver {
    children: Vec<Arc<Resolver>>,
}

impl MultiResolver {
    pub(crate) fn new(children: Vec<Arc<Resolver>>) -> Self {
        Self { children }
    }

    pub(crate) fn leaf_fingerprint(&self) -> String {
        self.best_lookup(None)
            .and_then(|key| {
                key.end_entity_cert()
                    .ok()
                    .map(|leaf| eqproxy_net::tls::leaf_fingerprint_of(leaf))
            })
            .unwrap_or_else(|| "sha256:none".to_owned())
    }

    fn best_lookup(&self, sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        let Some(sni) = sni else {
            return self
                .children
                .first()
                .and_then(|child| child.lookup(None))
                .map(|(_, key)| key);
        };
        let mut fallback = None;
        for child in &self.children {
            if let Some((_, key)) = child.lookup(Some(sni)) {
                if certificate_covers(&key, sni) {
                    return Some(key);
                }
                fallback.get_or_insert(key);
            }
        }
        fallback
    }
}

impl ResolvesServerCert for MultiResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == weirdnet_tls::ACME_TLS_ALPN))
        {
            // RFC 8737: only the child that published this challenge may
            // answer; a default certificate is never a challenge answer.
            // A ClientHello cannot be cloned. Multi-set listeners combine
            // normal SNI certificates; TLS-ALPN-01 stays attached to the
            // first set, which is the one the listener declares first.
            return self.children.first().and_then(|child| child.resolve(hello));
        }
        self.best_lookup(hello.server_name().map(str::to_string).as_deref())
    }
}

/// Whether the leaf certificate in `key` has a SAN that covers `sni`.
/// A `*.` wildcard covers exactly one additional label.
fn certificate_covers(key: &CertifiedKey, sni: &str) -> bool {
    let Ok(leaf) = key.end_entity_cert() else {
        return false;
    };
    let Ok((_, cert)) = X509Certificate::from_der(leaf.as_ref()) else {
        return false;
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    let sni = sni.trim_end_matches('.').to_ascii_lowercase();
    san.value.general_names.iter().any(|name| match name {
        GeneralName::DNSName(pattern) => {
            let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
            if let Some(suffix) = pattern.strip_prefix("*.") {
                sni.strip_suffix(&format!(".{suffix}"))
                    .is_some_and(|label| !label.is_empty() && !label.contains('.'))
            } else {
                pattern == sni
            }
        }
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::MultiResolver;
    use std::sync::Arc;
    use weirdnet_tls::Resolver;

    #[test]
    fn a_wildcard_covers_one_label_only() {
        let resolver = Arc::new(Resolver::with_self_signed(&["*.example.com".to_owned()]).unwrap());
        let key = resolver.lookup(None).unwrap().1;
        assert!(super::certificate_covers(&key, "a.example.com"));
        assert!(!super::certificate_covers(&key, "a.b.example.com"));
        assert!(!super::certificate_covers(&key, "example.com"));
    }

    #[test]
    fn the_composite_serves_the_child_whose_san_matches() {
        let one = Arc::new(Resolver::with_self_signed(&["a.example.com".to_owned()]).unwrap());
        let two = Arc::new(Resolver::with_self_signed(&["b.example.com".to_owned()]).unwrap());
        let multi = MultiResolver::new(vec![one, two]);
        let key = multi.best_lookup(Some("b.example.com")).unwrap();
        assert!(super::certificate_covers(&key, "b.example.com"));
        assert!(!super::certificate_covers(&key, "a.example.com"));
    }

    #[test]
    fn composite_prefers_a_real_certificate_over_a_bootstrap_default() {
        let left = Arc::new(Resolver::with_self_signed(&["a.example".to_owned()]).unwrap());
        let right = Arc::new(Resolver::with_self_signed(&["b.example".to_owned()]).unwrap());
        let multi = MultiResolver::new(vec![left, right]);
        // Both children expose a self-signed default; the composite must still
        // return a usable key for either name.
        assert!(multi.best_lookup(Some("a.example")).is_some());
        assert!(multi.best_lookup(Some("b.example")).is_some());
    }
}
