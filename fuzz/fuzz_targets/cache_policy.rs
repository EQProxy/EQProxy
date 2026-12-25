#![no_main]

//! Correction fuzz target for EQProxy's HTTP cache policy: request bypass
//! decision, base key, origin-head parsing, freshness TTL, storability/Vary,
//! end-to-end header filtering and conditional matching.
//!
//! Oracle: no policy call panics; cache keys always use GET and lowercase the
//! host while keeping scheme/target verbatim; `decide` only accepts GET/HEAD
//! without a body, cookie affinity, session headers or no-store; an effective
//! TTL never exceeds the default and is zero on no-cache; a parsed origin
//! head has lowercase headers and a non-empty visible reason; storability
//! rejects non-storable statuses, session headers and unkeyable Vary; the
//! end-to-end filter is idempotent and strips framing/managed headers; a
//! stored representation is consistent with those helpers; `*` matches any
//! ETag.

use std::time::Duration;

use eqproxy_net::cache::{
    Bypass, CacheSettings, base_key, client_fresh, decide, effective_ttl, end_to_end,
    parse_origin_head, storable_vary, store_representation, vary_values,
};
use libfuzzer_sys::fuzz_target;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn parse_headers(blob: &str) -> Vec<(String, String)> {
    blob.lines()
        .take(64)
        .filter_map(|line| {
            line.split_once(':')
                .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .filter(|(name, _)| !name.is_empty())
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(64 * 1024)];
    let parts: Vec<&[u8]> = data.split(|b| *b == 0).collect();
    let part = |i: usize| parts.get(i).map_or(String::new(), |bytes| text(bytes));
    let method = part(0);
    let scheme = part(1);
    let host = part(2);
    let target = part(3);
    let headers = parse_headers(&part(4));
    let origin_head = parts.get(5).copied().unwrap_or(&[]);
    let ttl_directives: Vec<String> = part(6).lines().map(str::to_owned).collect();
    let if_none_match = part(7);

    // Base key: always GET; host lowercased; scheme/target verbatim.
    let key = base_key(&method, &scheme, &host, &target);
    assert_eq!(key.method, "GET", "cache key method must always be GET");
    assert_eq!(
        key.host,
        host.to_lowercase(),
        "cache key host must be lowercased"
    );
    assert_eq!(key.scheme, scheme, "cache key scheme is verbatim");
    assert_eq!(key.target, target, "cache key target is verbatim");
    assert_eq!(
        base_key("HEAD", &scheme, &host, &target),
        key,
        "HEAD shares the GET key"
    );

    // Request bypass decision and its documented necessary conditions.
    let valid_method = method == "GET" || method == "HEAD";
    assert_eq!(
        decide(&method, false, &headers, false).err(),
        if valid_method {
            Some(Bypass::Body)
        } else {
            Some(Bypass::Method)
        },
        "body rejection must depend on the method check"
    );
    if valid_method {
        assert_eq!(
            decide(&method, true, &headers, true).err(),
            Some(Bypass::CookieAffinity),
            "cookie affinity must bypass a bodyless valid request"
        );
    }
    let has_session = headers.iter().any(|(name, _)| {
        name.eq_ignore_ascii_case("cookie")
            || name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("range")
    });
    let has_no_store = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("cache-control")
            && value
                .split(',')
                .any(|d| d.trim().eq_ignore_ascii_case("no-store"))
    });
    match decide(&method, true, &headers, false) {
        Ok(decision) => {
            assert!(
                valid_method,
                "decide accepted an invalid method: {method:?}"
            );
            assert!(!has_session, "decide accepted a session/range header");
            assert!(!has_no_store, "decide accepted no-store");
            let _ = decision.force_revalidate;
            assert_eq!(
                decide(&method, true, &headers, false).is_ok(),
                true,
                "decide must be deterministic"
            );
        }
        Err(reason) => {
            assert_eq!(
                decide(&method, true, &headers, false).err(),
                Some(reason)
            );
            if reason == Bypass::Method {
                assert!(!valid_method, "Method bypass on a valid method");
            }
            if reason == Bypass::SessionHeader {
                assert!(
                    has_session,
                    "SessionHeader bypass without a session/range header"
                );
            }
            if reason == Bypass::NoStore {
                assert!(has_no_store, "NoStore bypass without a no-store directive");
            }
        }
    }

    // Effective TTL: never above the default; no-cache forces zero.
    let default = Duration::from_secs(60);
    let ttl = effective_ttl(default, &ttl_directives);
    assert!(
        ttl <= default,
        "effective TTL exceeded the configured default"
    );
    assert_eq!(
        effective_ttl(Duration::ZERO, &ttl_directives),
        Duration::ZERO
    );
    if ttl_directives
        .iter()
        .any(|d| d.trim().eq_ignore_ascii_case("no-cache"))
    {
        assert_eq!(ttl, Duration::ZERO, "no-cache must force a zero TTL");
    }

    // Origin head facts and storability.
    if let Some(facts) = parse_origin_head(origin_head) {
        assert!(!facts.reason.is_empty(), "origin reason must be non-empty");
        assert!(
            facts.reason.chars().all(|c| (' '..='~').contains(&c)),
            "reason must be visible ASCII"
        );
        for (name, _) in &facts.headers {
            assert!(!name.is_empty(), "parsed header has an empty name");
            assert_eq!(
                name,
                &name.to_lowercase(),
                "parsed header name must be lowercase: {name:?}"
            );
        }
        let varies = storable_vary(&facts);
        if let Some(vary) = &varies {
            assert_eq!(vary, &facts.vary, "storable Vary must be the origin's list");
            assert!(!vary.iter().any(|v| v == "*"), "Vary: * cannot be stored");
            assert!(
                !vary.iter().any(|v| v == "cookie" || v == "authorization"),
                "session Vary cannot be stored"
            );
            assert!(
                [200u16, 301, 308, 404, 410].contains(&facts.status),
                "unstorable status was accepted: {}",
                facts.status
            );
            for forbidden in ["set-cookie", "www-authenticate", "proxy-authenticate"] {
                assert!(
                    !facts.headers.iter().any(|(name, _)| name == forbidden),
                    "response with session header {forbidden} was stored"
                );
            }
            for value in &facts.cache_control {
                for directive in value.split(',') {
                    let directive = directive.trim();
                    assert!(
                        !directive.eq_ignore_ascii_case("no-store")
                            && !directive.eq_ignore_ascii_case("private"),
                        "explicit opt-out was stored: {directive:?}"
                    );
                }
            }
        }
        let vary_values_out = vary_values(&headers, &facts.vary);
        assert_eq!(
            vary_values_out.len(),
            facts.vary.len(),
            "one value per Vary name"
        );
        let filtered = end_to_end(&facts.headers);
        assert!(
            filtered.len() <= facts.headers.len(),
            "end-to-end filter grew the header list"
        );
        for (name, _) in &filtered {
            assert!(!name.is_empty());
            for forbidden in [
                "content-length",
                "connection",
                "transfer-encoding",
                "x-cache",
                "age",
            ] {
                assert_ne!(
                    name, forbidden,
                    "end-to-end headers kept managed/framing header {forbidden}"
                );
            }
        }
        assert_eq!(
            end_to_end(&filtered),
            filtered,
            "end-to-end filtering must be idempotent"
        );
        let _ = ttl;
        // Stored representation is consistent with the same policy helpers.
        let settings = CacheSettings::test_defaults();
        let declared_len = part(8).parse::<u64>().ok();
        if let Some(stored) = store_representation(
            &settings,
            &key,
            &headers,
            &method,
            declared_len,
            origin_head,
        ) {
            assert_eq!(
                stored.key, key,
                "stored representation key must be the request key"
            );
            assert_eq!(
                stored.vary, facts.vary,
                "stored Vary must equal the origin's Vary"
            );
            assert_eq!(
                stored.headers, filtered,
                "stored headers must be end-to-end filtered"
            );
            assert_eq!(
                stored.vary_values,
                vary_values(&headers, &stored.vary),
                "stored Vary values must come from the request headers"
            );
            let stored_ttl = effective_ttl(settings.default_ttl, &facts.cache_control);
            assert_eq!(
                stored.ttl, stored_ttl,
                "stored TTL must be the effective TTL"
            );
            assert!(
                stored.len <= settings.max_entry_bytes as u64,
                "stored len exceeds max_entry_bytes"
            );
        }
    }

    // Conditional matching.
    let etag = if if_none_match.is_empty() {
        None
    } else {
        Some(if_none_match.as_str())
    };
    assert!(
        client_fresh("*", etag),
        "* must match any current representation"
    );
    assert!(
        !client_fresh("", None),
        "empty If-None-Match cannot match an absent ETag"
    );
    assert_eq!(
        client_fresh(&if_none_match, etag),
        client_fresh(&if_none_match, etag)
    );
});
