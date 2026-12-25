#![no_main]

//! Correction fuzz target for EQProxy's authentication grammars:
//! `auth-url` targets, htpasswd entries (plain and `$apr1$`) and Basic
//! credentials, plus the dataplane's Basic gate.
//!
//! Input is NUL-separated: part 0 is an auth-url candidate, part 1 holds one
//! htpasswd entry per line, part 2 holds request headers (`Name: value`).
//!
//! Oracle: parsing never panics; an accepted auth-url re-parses to itself,
//! is lowercased, has a nonzero port and keeps an absolute path free of
//! whitespace/control bytes (no header injection into the subrequest);
//! accepted htpasswd
//! entries verify their own plain password and reject a wrong one; a user
//! parsed from Basic credentials is authorized by `check_basic` exactly when
//! those credentials verify; every denial is an explicit 401 challenge.

use eqproxy_core::auth::{BasicUsers, basic_credentials, parse_auth_url};
use eqproxy_net::auth::check_basic;
use libfuzzer_sys::fuzz_target;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(32 * 1024)];
    let parts: Vec<&[u8]> = data.split(|b| *b == 0).collect();
    let part = |i: usize| parts.get(i).map_or(String::new(), |bytes| text(bytes));

    // 1. auth-url grammar and round-trip on its public fields.
    let url_text = part(0);
    match parse_auth_url(&url_text) {
        Ok(url) => {
            assert!(!url.host.is_empty(), "accepted auth-url has an empty host");
            assert_ne!(url.port, 0, "accepted auth-url has port 0");
            assert_eq!(
                url.host,
                url.host.to_ascii_lowercase(),
                "accepted auth-url host must be lowercased"
            );
            assert!(
                url.path.starts_with('/'),
                "accepted auth-url path must be absolute: {url:?}"
            );
            assert!(
                !url.path.bytes().any(|b| b <= b' ' || b == 0x7f)
                    && !url.path.contains('\r')
                    && !url.path.contains('\n')
                    && !url.path.contains(' '),
                "accepted auth-url path carries whitespace/control bytes: {url:?}"
            );
            assert!(
                !url.host.bytes().any(|b| b < 0x20 || b == 0x7f),
                "accepted auth-url host carries control bytes: {url:?}"
            );
            let authority = if url.host.contains(':') {
                format!("[{}]:{}", url.host, url.port)
            } else {
                format!("{}:{}", url.host, url.port)
            };
            let rebuilt = format!("http://{authority}{}", url.path);
            let again = parse_auth_url(&rebuilt).expect("canonical auth-url must re-parse");
            assert_eq!(again, url, "canonical auth-url must be a fixed point");
        }
        Err(why) => {
            assert!(!why.is_empty(), "auth-url rejection must explain itself");
            assert!(
                why.contains("http://"),
                "auth-url rejection must name the accepted form: {why}"
            );
        }
    }

    // 2. htpasswd entries: one entry per non-empty line.
    let entries: Vec<String> = part(1)
        .lines()
        .filter(|line| !line.is_empty())
        .take(32)
        .map(str::to_owned)
        .collect();
    match BasicUsers::parse(&entries) {
        Ok(users) => {
            for entry in &entries {
                let (user, hash) = entry.split_once(':').expect("accepted entry has a colon");
                if !hash.starts_with('$') && !hash.starts_with('{') {
                    assert!(
                        users.verify(user, hash),
                        "plain entry must verify its own password: {entry:?}"
                    );
                    let wrong = format!("{hash}x");
                    assert!(
                        !users.verify(user, &wrong),
                        "plain entry must reject a different password: {entry:?}"
                    );
                }
                assert!(
                    !users.verify(&format!("{user}-absent"), hash),
                    "unknown user must never authorize: {entry:?}"
                );
            }
        }
        Err(why) => {
            assert!(!why.is_empty(), "htpasswd rejection must explain itself");
            assert!(
                why.contains("rule:") || why.contains("openssl"),
                "htpasswd rejection must carry the fix: {why}"
            );
        }
    }

    // 3. Basic credentials and the dataplane gate agree.
    let mut headers = Vec::new();
    for line in part(2).lines().take(16) {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    if let Some((user, password)) = basic_credentials(&headers) {
        assert!(!user.is_empty(), "Basic credentials must carry a user");
        let entry = format!("{user}:{password}");
        if let Ok(users) = BasicUsers::parse(std::slice::from_ref(&entry)) {
            assert!(
                users.verify(&user, &password),
                "credentials parsed by basic_credentials must verify their own entry"
            );
            let deny = check_basic(&users, &headers, "FuzzRealm");
            assert!(
                deny.is_none(),
                "a verifying credential pair must pass check_basic: {deny:?}"
            );
        }
    }
    let fixed = BasicUsers::parse(&["alice:$apr1$eqpr0xyS$DDjQzF4.2qDil6v9iW4Xo1".to_owned()])
        .expect("fixed apr1 user parses");
    if let Some(deny) = check_basic(&fixed, &headers, "FuzzRealm") {
        assert_eq!(deny.status, 401, "Basic denial must be 401");
        assert!(deny.body.is_empty(), "Basic denial has no body");
        assert_eq!(
            deny.headers.len(),
            1,
            "Basic denial carries exactly the challenge header"
        );
        assert_eq!(deny.headers[0].0, "www-authenticate");
        assert!(
            deny.headers[0].1.contains("FuzzRealm"),
            "challenge must name the configured realm: {:?}",
            deny.headers[0].1
        );
    }
});
