//! Cloudflare DNS-01 provider.
//!
//! A tiny API client built on the hyper stack already linked by the ACME
//! dependency. The token is read from a file per request (never from argv,
//! never logged), and every call is bounded by a timeout. `present` creates
//! one TXT record; `cleanup` deletes every record with the same name and
//! value, so a crash between the two does not leave an accumulation.

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use weirdnet_tls::challenge::{BoxFuture, DnsChallenge, DnsRecord};
use weirdnet_tls::{Error, Result};

/// Cloudflare API client for one zone.
pub(crate) struct CloudflareDns {
    zone_id: String,
    token_file: String,
    client: Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<Bytes>,
    >,
}

impl CloudflareDns {
    /// Builds the client; fails when the platform root store is unavailable.
    pub(crate) fn new(zone_id: String, token_file: String) -> Result<Self> {
        let connector = HttpsConnectorBuilder::new()
            .with_native_roots()
            .map_err(|e| Error::Challenge(format!("Cloudflare: platform roots: {e}")))?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            zone_id,
            token_file,
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    async fn token(&self) -> Result<String> {
        let raw = tokio::fs::read_to_string(&self.token_file)
            .await
            .map_err(|e| Error::Challenge(format!("Cloudflare token file: {e}")))?;
        let token = raw.trim();
        if token.is_empty() {
            return Err(Error::Challenge(
                "Cloudflare token file is empty".to_owned(),
            ));
        }
        Ok(token.to_owned())
    }

    async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let token = self.token().await?;
        let uri = format!("https://api.cloudflare.com/client/v4{path}");
        let payload = match body {
            Some(body) => serde_json::to_vec(&body)
                .map_err(|e| Error::Challenge(format!("Cloudflare JSON: {e}")))?,
            None => Vec::new(),
        };
        let mut request = Request::builder()
            .method(method)
            .uri(&uri)
            .header(hyper::header::AUTHORIZATION, format!("Bearer {token}"));
        if !payload.is_empty() {
            request = request.header(hyper::header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| Error::Challenge(format!("Cloudflare request: {e}")))?;
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            self.client.request(request),
        )
        .await
        .map_err(|_| Error::Challenge("Cloudflare API timeout".to_owned()))?
        .map_err(|e| Error::Challenge(format!("Cloudflare API transport: {e}")))?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| Error::Challenge(format!("Cloudflare API body: {e}")))?
            .to_bytes();
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Challenge(format!("Cloudflare API JSON ({status}): {e}")))?;
        if status != StatusCode::OK || value.get("success").and_then(Value::as_bool) != Some(true) {
            let errors = value
                .get("errors")
                .map_or_else(|| "no error detail".to_owned(), ToString::to_string);
            return Err(Error::Challenge(format!(
                "Cloudflare API {status}: {errors}"
            )));
        }
        Ok(value)
    }

    async fn present_inner(&self, record: &DnsRecord) -> Result<()> {
        let body = json!({
            "type": "TXT",
            "name": record.name,
            "content": record.value,
            "ttl": 120,
            "comment": "EQProxy ACME DNS-01 (managed)",
        });
        self.api(
            Method::POST,
            &format!("/zones/{}/dns_records", self.zone_id),
            Some(body),
        )
        .await?;
        Ok(())
    }

    async fn cleanup_inner(&self, record: &DnsRecord) -> Result<()> {
        let list = self
            .api(
                Method::GET,
                &format!(
                    "/zones/{}/dns_records?type=TXT&per_page=100&name={}",
                    self.zone_id, record.name
                ),
                None,
            )
            .await?;
        let Some(items) = list.get("result").and_then(Value::as_array) else {
            return Ok(());
        };
        for item in items {
            if item.get("content").and_then(Value::as_str) != Some(record.value.as_str()) {
                continue;
            }
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                self.api(
                    Method::DELETE,
                    &format!("/zones/{}/dns_records/{id}", self.zone_id),
                    None,
                )
                .await?;
            }
        }
        Ok(())
    }
}

impl DnsChallenge for CloudflareDns {
    fn present<'a>(&'a self, record: &'a DnsRecord) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.present_inner(record).await })
    }

    fn cleanup<'a>(&'a self, record: &'a DnsRecord) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.cleanup_inner(record).await })
    }
}
