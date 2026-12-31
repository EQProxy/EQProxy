//! Custom error pages (B-H15 · B-E18 · B-N14, ADR-0045).
//!
//! One page answers one or more status codes. The bytes are resolved at
//! snapshot time (a bad file rejects the configuration, it never fails per
//! request) and served from memory, so a page costs no I/O on the hot path.
//!
//! Two classes exist, on purpose:
//!
//! - **local failures** — `EQProxy` generated the status (no server, connect
//!   failure, header timeout, request rejected). Any page covering the code
//!   applies.
//! - **interception** — the backend answered, and the page only replaces that
//!   response when the entry declared `intercept`. This mirrors nginx
//!   `proxy_intercept_errors` / ingress-nginx `custom-http-errors`: an origin
//!   error is discarded, never appended to.
//!
//! The upstream connection of an intercepted exchange is closed, not reused:
//! its body was never read, so parking it would desync the next request.

use std::sync::Arc;

use http::header::{HeaderName, HeaderValue};

/// One resolved error page.
#[derive(Debug, Clone)]
pub struct ErrorPage {
    /// Codes this page answers (400-599).
    pub codes: Vec<u16>,
    /// Status actually sent when one is fixed (`error_page 404 =200`,
    /// `errorfile`'s status line, the 302 of an `errorloc`). `None` answers
    /// with the code that fired, which is what a page covering several codes
    /// normally means.
    pub status: Option<u16>,
    /// `Content-Type` of the payload.
    pub content_type: String,
    /// Extra response fields from a `format = "raw"` file, in file order.
    /// Repeated fields are preserved; [`Self::extra_response_headers`] filters
    /// proxy-owned, hop-by-hop and `Connection`-nominated fields at emission.
    pub headers: Vec<(String, String)>,
    /// Payload bytes, already loaded and bounded.
    pub body: Arc<[u8]>,
    /// Redirect target instead of a body (`HAProxy` `errorloc`). When present,
    /// `status` is a 3xx and `body` is empty.
    pub location: Option<String>,
    /// Replace matching upstream responses too.
    pub intercept: bool,
}

/// Fields the error-page emitter owns. `Content-Type` comes from the parsed
/// page, `Content-Length` is recomputed from the emitted body,
/// `Transfer-Encoding` is framing and never emitted by this identity page, and
/// `Server`/`Date` are the proxy's response fields.
const OUTPUT_OWNED_RESPONSE_FIELDS: &[&str] = &[
    "content-type",
    "content-length",
    "transfer-encoding",
    "server",
    "date",
];

impl ErrorPage {
    /// Extra response fields that survive emission, in file order.
    ///
    /// The fixed hop-by-hop list is the crate-wide one in
    /// [`crate::http1::is_hop_by_hop_name`], plus the framing fields and the
    /// proxy-owned `Server`/`Date` values above. Every field named by any
    /// `Connection` field is also removed (ASCII case-insensitive,
    /// comma-separated, OWS-trimmed), regardless of whether the nomination
    /// appears before or after the named field. Repeated end-to-end fields
    /// remain separate lines in their original order.
    #[must_use]
    pub(crate) fn extra_response_headers(&self) -> Vec<(&str, &str)> {
        let mut nominated = Vec::new();
        for (name, value) in &self.headers {
            if !name.eq_ignore_ascii_case("connection") {
                continue;
            }
            for token in value.split(',') {
                let token = token.trim();
                if !token.is_empty() {
                    nominated.push(token.to_ascii_lowercase());
                }
            }
        }
        self.headers
            .iter()
            .filter_map(|(name, value)| {
                let lower = name.to_ascii_lowercase();
                if OUTPUT_OWNED_RESPONSE_FIELDS.contains(&lower.as_str())
                    || crate::http1::is_hop_by_hop_name(&lower)
                    || nominated.iter().any(|token| token == &lower)
                    || HeaderName::from_bytes(name.as_bytes()).is_err()
                    || HeaderValue::from_bytes(value.as_bytes()).is_err()
                {
                    return None;
                }
                Some((name.as_str(), value.as_str()))
            })
            .collect()
    }
}

/// Resolved pages of one listener. Empty = the built-in minimal errors.
#[derive(Debug, Clone, Default)]
pub struct ErrorPages {
    pages: Vec<ErrorPage>,
}

impl ErrorPages {
    /// Wraps already-resolved pages. The caller guarantees one page per code
    /// (configuration validation rejects duplicates), so lookup is a scan
    /// over at most a few dozen entries.
    #[must_use]
    pub fn from_pages(pages: Vec<ErrorPage>) -> Self {
        Self { pages }
    }

    /// Is the listener using custom pages at all?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    /// Page covering a status `EQProxy` generated locally.
    #[must_use]
    pub fn page_for(&self, code: u16) -> Option<&ErrorPage> {
        self.pages.iter().find(|page| page.codes.contains(&code))
    }

    /// Page that must replace a matching **upstream** response.
    #[must_use]
    pub fn intercept_for(&self, code: u16) -> Option<&ErrorPage> {
        self.pages
            .iter()
            .find(|page| page.intercept && page.codes.contains(&code))
    }

    /// Number of declared pages.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pages.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(codes: &[u16], status: Option<u16>, intercept: bool) -> ErrorPage {
        ErrorPage {
            codes: codes.to_vec(),
            status,
            content_type: "text/html".to_owned(),
            headers: Vec::new(),
            body: Arc::from(b"down\n".as_slice()),
            location: None,
            intercept,
        }
    }

    #[test]
    fn local_and_upstream_lookups_are_separate() {
        // A page without `intercept` answers local failures only, exactly the
        // nginx default (`proxy_intercept_errors off`).
        let pages = ErrorPages::from_pages(vec![page(&[502, 504], Some(500), false)]);
        assert_eq!(pages.page_for(504).map(|p| p.status), Some(Some(500)));
        assert!(pages.intercept_for(504).is_none());

        let pages = ErrorPages::from_pages(vec![page(&[502], None, true)]);
        assert!(pages.intercept_for(502).is_some());
        assert!(pages.page_for(503).is_none(), "a code outside the page");
        assert_eq!(pages.len(), 1);
        assert!(!pages.is_empty());
        assert!(ErrorPages::default().is_empty());
    }

    #[test]
    fn emission_filters_owned_and_nominated_fields_and_keeps_repeats() {
        let page = ErrorPage {
            codes: vec![502],
            status: None,
            content_type: "text/plain".to_owned(),
            headers: vec![
                ("X-Nominated-Early".to_owned(), "drop".to_owned()),
                (
                    "Connection".to_owned(),
                    "X-Nominated-Early, X-Other".to_owned(),
                ),
                ("X-Other".to_owned(), "drop".to_owned()),
                ("X-Keep".to_owned(), "one".to_owned()),
                ("X-Trace".to_owned(), "a".to_owned()),
                ("X-Trace".to_owned(), "b".to_owned()),
                ("X-Nominated-Late".to_owned(), "drop".to_owned()),
                ("Connection".to_owned(), "X-Nominated-Late".to_owned()),
                ("Content-Type".to_owned(), "text/html".to_owned()),
                ("Content-Length".to_owned(), "3".to_owned()),
                ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
                ("Server".to_owned(), "origin".to_owned()),
                (
                    "Date".to_owned(),
                    "Mon, 01 Jan 2001 00:00:00 GMT".to_owned(),
                ),
                ("Keep-Alive".to_owned(), "timeout=5".to_owned()),
                ("Proxy-Connection".to_owned(), "keep-alive".to_owned()),
                ("Proxy-Authenticate".to_owned(), "Basic".to_owned()),
                ("Proxy-Authorization".to_owned(), "Basic abc".to_owned()),
                ("TE".to_owned(), "trailers".to_owned()),
                ("Trailer".to_owned(), "X-Trailer".to_owned()),
                ("Upgrade".to_owned(), "h2c".to_owned()),
                ("Cache-Control".to_owned(), "no-store".to_owned()),
                ("Retry-After".to_owned(), "30".to_owned()),
            ],
            body: Arc::from(b"out".as_slice()),
            location: None,
            intercept: false,
        };
        assert_eq!(
            page.extra_response_headers(),
            vec![
                ("X-Keep", "one"),
                ("X-Trace", "a"),
                ("X-Trace", "b"),
                ("Cache-Control", "no-store"),
                ("Retry-After", "30"),
            ]
        );
    }
}
