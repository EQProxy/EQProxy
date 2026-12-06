//! acme-dns DNS-01 provider.
//!
//! acme-dns delegates one `_acme-challenge` CNAME to its own API, so the
//! operator does not need a DNS provider token with zone-wide write access.
//! The registration JSON is created once with `POST /register` and kept in a
//! 0600 file; `present` replaces the TXT through `/update`.

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use weirdnet_tls::challenge::{BoxFuture, DnsChallenge, DnsRecord};
use weirdnet_tls::{Error, Result};

/// One acme-dns registration.
pub(crate) struct AcmeDns {
    api_url: String,
    credentials: Credentials,
    client: Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<Bytes>,
    >,
}

#[derive(serde::Deserialize)]
struct Credentials {
    subdomain: String,
    username: String,
    password: String,
}

impl AcmeDns {
    /// Loads the registration JSON and builds the HTTPS client.
    pub(crate) fn new(api_url: Option<String>, credentials_file: &str) -> Result<Self> {
        let raw = std::fs::read_to_string(credentials_file)
            .map_err(|e| Error::Challenge(format!("acme-dns credentials: {e}")))?;
        let credentials: Credentials = serde_json::from_str(&raw)
            .map_err(|e| Error::Challenge(format!("acme-dns credentials JSON: {e}")))?;
        let connector = HttpsConnectorBuilder::new()
            .with_native_roots()
            .map_err(|e| Error::Challenge(format!("acme-dns: platform roots: {e}")))?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            api_url: api_url
                .unwrap_or_else(|| "https://auth.acme-dns.io".to_owned())
                .trim_end_matches('/')
                .to_owned(),
            credentials,
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    async fn update(&self, record: &DnsRecord) -> Result<()> {
        let body = json!({
            "subdomain": self.credentials.subdomain,
            "txt": record.value,
        });
        let payload = serde_json::to_vec(&body)
            .map_err(|e| Error::Challenge(format!("acme-dns JSON: {e}")))?;
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}/update", self.api_url))
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .header("X-Api-User", &self.credentials.username)
            .header("X-Api-Key", &self.credentials.password)
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| Error::Challenge(format!("acme-dns request: {e}")))?;
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            self.client.request(request),
        )
        .await
        .map_err(|_| Error::Challenge("acme-dns API timeout".to_owned()))?
        .map_err(|e| Error::Challenge(format!("acme-dns transport: {e}")))?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| Error::Challenge(format!("acme-dns body: {e}")))?
            .to_bytes();
        if status != StatusCode::OK {
            let detail = String::from_utf8_lossy(&bytes);
            return Err(Error::Challenge(format!(
                "acme-dns update {status}: {}",
                detail.chars().take(200).collect::<String>()
            )));
        }
        // The API echoes {"txt": "..."} on success; a malformed body is not a
        // reason to claim success.
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Challenge(format!("acme-dns response JSON: {e}")))?;
        if value.get("txt").and_then(Value::as_str) != Some(record.value.as_str()) {
            return Err(Error::Challenge(
                "acme-dns did not confirm the TXT value".to_owned(),
            ));
        }
        Ok(())
    }
}

impl DnsChallenge for AcmeDns {
    fn present<'a>(&'a self, record: &'a DnsRecord) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.update(record).await })
    }

    fn cleanup<'a>(&'a self, _record: &'a DnsRecord) -> BoxFuture<'a, Result<()>> {
        // acme-dns replaces the TXT on the next order; there is no delete.
        Box::pin(async { Ok(()) })
    }
}
