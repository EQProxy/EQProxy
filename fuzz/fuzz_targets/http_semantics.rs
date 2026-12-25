#![no_main]

//! Correction fuzz target for EQProxy-owned HTTP value transformations:
//! host keys, request-target paths, cookie extraction, redirect/header
//! template validation+rendering, prefix rewrites and panel path detection.
//!
//! Oracle: no transformation panics; host keys are lowercase; `path_of`
//! strips the query and never invents text; a template validates iff it
//! renders; a literal template renders verbatim; placeholder templates
//! interpolate the supplied request value; `rewrite_prefix` replaces the
//! matched prefix literally and leaves a non-matching path untouched; cookie
//! lookup is name-case-insensitive and returns the trimmed first value.

use eqproxy_core::rules::{
    cookie_value, host_key, path_of, render_header_value, render_location, rewrite_prefix,
    validate_header_value, validate_location,
};
use eqproxy_net::panel;
use libfuzzer_sys::fuzz_target;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(32 * 1024)];
    let chunks: Vec<String> = text(data).split('\n').take(32).map(str::to_owned).collect();
    let at = |i: usize| chunks.get(i).map_or("", String::as_str);

    // Host key: deterministic, lowercase output.
    let host = at(0);
    let key = host_key(host);
    assert_eq!(
        key,
        key.to_ascii_lowercase(),
        "host_key must lowercase: {host:?}"
    );
    assert_eq!(host_key(host), key, "host_key must be deterministic");
    assert_eq!(host_key(""), "", "empty host key stays empty");

    // Request path: everything before the first '?'.
    let target = at(1);
    let path = path_of(target);
    assert!(
        !path.contains('?'),
        "path_of leaked a query: {target:?} -> {path:?}"
    );
    assert!(
        target.starts_with(path),
        "path_of must be a prefix of the target"
    );
    assert!(path.len() <= target.len());

    // Redirect template: validation and rendering agree.
    let location = at(2);
    let host_value = at(3);
    let rendered_location = render_location(location, host_value, target);
    assert_eq!(
        validate_location(location).is_ok(),
        rendered_location.is_ok(),
        "validate_location and render_location must agree on {location:?}"
    );
    if let Ok(out) = &rendered_location {
        assert_eq!(
            render_location(location, host_value, target),
            rendered_location
        );
        if !location.contains('$') {
            assert_eq!(out, location, "literal location must render verbatim");
        }
        if location.contains("$host")
            && !location.contains("$request_uri")
            && !location.contains("$uri")
        {
            assert!(
                out.contains(host_value),
                "validated $host template must interpolate the host: {location:?} -> {out:?}"
            );
        }
        if location == "$uri" {
            assert_eq!(out, path, "$uri renders the query-less path");
        }
        if location == "$request_uri" {
            assert_eq!(out, target, "$request_uri renders the full target");
        }
    }

    // Header value template: same agreement and interpolation.
    let header_template = at(4);
    let remote = at(5);
    let scheme = at(6);
    let header_host = at(7);
    let rendered_header = render_header_value(header_template, remote, header_host, scheme);
    assert_eq!(
        validate_header_value(header_template).is_ok(),
        rendered_header.is_ok(),
        "validate_header_value and render_header_value must agree on {header_template:?}"
    );
    if let Ok(out) = &rendered_header {
        assert_eq!(
            render_header_value(header_template, remote, header_host, scheme),
            rendered_header
        );
        if !header_template.contains('$') {
            assert_eq!(
                out, header_template,
                "literal header value must render verbatim"
            );
        }
    }

    // Prefix rewrite is literal and preserves the suffix.
    let rewrite_path = at(8);
    let prefix = at(9);
    let replacement = at(10);
    let rewritten = rewrite_prefix(rewrite_path, prefix, replacement);
    match rewrite_path.strip_prefix(prefix) {
        Some(rest) => {
            assert_eq!(rewritten, format!("{replacement}{rest}"));
            assert!(rewritten.starts_with(replacement));
        }
        None => assert_eq!(
            rewritten, rewrite_path,
            "non-matching path must be unchanged"
        ),
    }

    // Cookie lookup: first matching name wins, case-insensitively, trimmed.
    let cookie_value_raw = at(11);
    let cookie_name = at(12);
    let headers = vec![("Cookie".to_owned(), cookie_value_raw.to_owned())];
    if let Some(value) = cookie_value(&headers, cookie_name) {
        assert_eq!(value, value.trim(), "cookie value must be trimmed");
        let upper = cookie_name.to_ascii_uppercase();
        assert_eq!(
            cookie_value(&headers, &upper),
            Some(value),
            "cookie name lookup must be case-insensitive"
        );
    }
    assert_eq!(
        cookie_value(&[], cookie_name),
        None,
        "no headers means no cookie"
    );
    let lower_headers = vec![("cookie".to_owned(), cookie_value_raw.to_owned())];
    assert_eq!(
        cookie_value(&lower_headers, cookie_name),
        cookie_value(&headers, cookie_name),
        "Cookie header name must be case-insensitive"
    );

    // Panel path detection from a request head.
    let head = at(13);
    let wants = panel::wants(head);
    if wants {
        let target = head
            .split(' ')
            .nth(1)
            .expect("wants requires a target token");
        let path = target.split('?').next().unwrap_or(target);
        assert!(
            path == "/panel" || path.starts_with("/panel/"),
            "panel::wants accepted a non-panel path: {head:?}"
        );
    }
    assert!(panel::wants("GET /panel HTTP/1.1"));
    assert!(panel::wants("POST /panel/apply?x=1 HTTP/1.1"));
    assert!(!panel::wants("GET /panelx HTTP/1.1"));
    assert!(!panel::wants(""));
});
