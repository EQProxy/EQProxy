//! Local ACME **HTTP-01 issuance** integration: `EQProxy`'s real HTTP listener
//! with the real `weirdnet_tls::Http01Board`, driven by the real
//! `weirdnet_tls::Acme` manager through a complete RFC 8555 order.
//!
//! No external CA and no network beyond loopback: the CA transport is an
//! in-process `HttpClient` test double (the same design as
//! `weirdnet_tls::testing::MockCa`, whose feature is not enabled in this
//! workspace), and it validates the challenge the only way that is real for
//! HTTP-01: it performs a TCP HTTP GET to `EQProxy`'s listener for the token
//! path and compares the body with the key authorization derived from the
//! account JWK. Certificates are signed with the system `openssl` the
//! repository's test-certificate build already requires.
//!
//! What this proves about `EQProxy` itself:
//! * a published token is answered by the listener **before** routing, with
//!   `200` and the key authorization (the origin receives zero requests);
//! * the token is removed from the board after issuance;
//! * the issued certificate is installed in the resolver for the set name;
//! * an **unpublished** token is not intercepted and reaches the backend.
//!
//! Real CA / staging issuance and renewal timing remain NOT EXECUTED (no
//! authorised CA and no public name in this environment).

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use eqproxy_core::Metrics;
use eqproxy_net::{BoundProxy, ProxyMode, ResolvedListener, bind};
use weirdnet_tls::instant_acme::{BodyWrapper, BytesResponse, HttpClient};
use weirdnet_tls::{
    Acme, AcmeConfig, ChallengeKind, Directory, Http01Board, MemoryStore, Resolver,
};

const WAIT: Duration = Duration::from_secs(20);
const BASE: &str = "https://ca.test";
const NAME: &str = "acme.example.test";

// ----------------------------------------------------------- local test CA ---

#[derive(Clone, Debug)]
struct ValidationRecord {
    expected: String,
    actual: String,
    ok: bool,
}

struct CaState {
    tmp: PathBuf,
    ca_pem_path: PathBuf,
    ca_key_path: PathBuf,
    ca_pem: String,
    names: Vec<String>,
    thumb: Option<String>,
    token: String,
    key_auth: Option<String>,
    http_addr: Option<SocketAddr>,
    order_status: String,
    authz_status: String,
    cert_pem: Option<String>,
    validation: Option<ValidationRecord>,
    serial: u64,
}

#[derive(Clone)]
struct LocalCa {
    state: Arc<Mutex<CaState>>,
}

struct Reply {
    status: u16,
    ctype: &'static str,
    body: String,
    location: Option<String>,
}

impl Reply {
    fn json(status: u16, body: &Value) -> Self {
        Self {
            status,
            ctype: "application/json",
            body: body.to_string(),
            location: None,
        }
    }

    fn problem(status: u16, kind: &str, detail: &str) -> Self {
        Self {
            status,
            ctype: "application/problem+json",
            body: json!({
                "type": format!("urn:ietf:params:acme:error:{kind}"),
                "detail": detail,
            })
            .to_string(),
            location: None,
        }
    }

    fn into_response(self) -> BytesResponse {
        let mut builder = http::Response::builder()
            .status(self.status)
            .header("Content-Type", self.ctype)
            .header("Replay-Nonce", "local-test-nonce");
        if let Some(location) = self.location {
            builder = builder.header("Location", location);
        }
        let parts = builder.body(()).expect("response parts").into_parts().0;
        BytesResponse {
            parts,
            body: Box::new(Bytes::from(self.body)),
        }
    }
}

struct Outcome {
    reply: Reply,
    /// The challenge was acknowledged with a POST body: validate it now.
    validate: bool,
}

fn b64d(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .unwrap_or_default()
}

/// RFC 7638 JWK thumbprint, base64url. sha256 comes from the same `openssl`
/// the repository test certificates already use.
fn jwk_thumbprint(jwk: &Value) -> String {
    use std::io::Write as _;
    let canonical = match jwk["kty"].as_str() {
        Some("EC") => json!({
            "crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]
        }),
        Some("RSA") => json!({
            "e": jwk["e"], "kty": jwk["kty"], "n": jwk["n"]
        }),
        _ => json!({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}),
    };
    let mut child = Command::new("openssl")
        .args(["dgst", "-sha256", "-binary"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn openssl dgst");
    child
        .stdin
        .take()
        .expect("openssl stdin")
        .write_all(canonical.to_string().as_bytes())
        .expect("feed JWK canonicalization");
    let output = child.wait_with_output().expect("openssl dgst output");
    assert!(output.status.success(), "openssl dgst failed: {output:?}");
    URL_SAFE_NO_PAD.encode(&output.stdout)
}

impl LocalCa {
    fn new(names: &[&str]) -> Self {
        let tmp = std::env::temp_dir().join(format!(
            "eqproxy-acme-local-ca-{}-{}",
            std::process::id(),
            names.join("-")
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create CA temp dir");
        let ca_pem_path = tmp.join("ca.pem");
        let ca_key_path = tmp.join("ca.key");
        let output = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2", "-keyout",
            ])
            .arg(&ca_key_path)
            .arg("-out")
            .arg(&ca_pem_path)
            .args([
                "-subj",
                "/CN=EQProxy Local ACME Test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
            ])
            .output()
            .expect("run openssl req for the local CA");
        assert!(
            output.status.success(),
            "local CA generation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let ca_pem = std::fs::read_to_string(&ca_pem_path).expect("read CA PEM");
        Self {
            state: Arc::new(Mutex::new(CaState {
                tmp,
                ca_pem_path,
                ca_key_path,
                ca_pem,
                names: names.iter().map(|n| (*n).to_owned()).collect(),
                thumb: None,
                token: "tok0".to_owned(),
                key_auth: None,
                http_addr: None,
                order_status: "pending".to_owned(),
                authz_status: "pending".to_owned(),
                cert_pem: None,
                validation: None,
                serial: 0x1000,
            })),
        }
    }

    fn set_http_addr(&self, addr: SocketAddr) {
        self.state.lock().expect("ca lock").http_addr = Some(addr);
    }

    fn validation(&self) -> Option<ValidationRecord> {
        self.state.lock().expect("ca lock").validation.clone()
    }

    fn root_pem(&self) -> String {
        self.state.lock().expect("ca lock").ca_pem.clone()
    }
}

impl CaState {
    fn order_json(&self) -> Value {
        let mut v = json!({
            "status": self.order_status,
            "identifiers": self
                .names
                .iter()
                .map(|n| json!({"type": "dns", "value": n}))
                .collect::<Vec<_>>(),
            "authorizations": [format!("{BASE}/authz/0")],
            "finalize": format!("{BASE}/finalize/0"),
        });
        if self.cert_pem.is_some() {
            v["certificate"] = json!(format!("{BASE}/cert/0"));
        }
        v
    }

    fn challenge_json(&self) -> Value {
        json!({
            "type": "http-01",
            "url": format!("{BASE}/chall/0/http-01"),
            "token": self.token,
            "status": self.authz_status,
        })
    }

    fn authz_json(&self) -> Value {
        json!({
            "identifier": {"type": "dns", "value": self.names.first().cloned().unwrap_or_default()},
            "status": self.authz_status,
            "challenges": [self.challenge_json()],
        })
    }

    fn challenge_reply(&self) -> Reply {
        Reply::json(200, &self.challenge_json())
    }

    fn record_validation(&mut self, expected: String, actual: Result<String, String>, ok: bool) {
        let actual_text = match actual {
            Ok(text) => text,
            Err(error) => format!("<http error: {error}>"),
        };
        self.validation = Some(ValidationRecord {
            expected,
            actual: actual_text,
            ok,
        });
        if ok { "valid" } else { "invalid" }.clone_into(&mut self.authz_status);
        if ok { "ready" } else { "invalid" }.clone_into(&mut self.order_status);
    }

    fn sign_csr(&mut self, csr: &[u8]) -> Result<(), String> {
        let csr_path = self.tmp.join("request.der");
        let ext_path = self.tmp.join("leaf.ext");
        let leaf_path = self.tmp.join("leaf.pem");
        std::fs::write(&csr_path, csr).map_err(|e| format!("write CSR: {e}"))?;
        let san = self
            .names
            .iter()
            .map(|n| format!("DNS:{n}"))
            .collect::<Vec<_>>()
            .join(",");
        let ext = format!(
            "subjectAltName={san}\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
        );
        std::fs::write(&ext_path, ext).map_err(|e| format!("write ext: {e}"))?;
        self.serial += 1;
        let output = Command::new("openssl")
            .args(["x509", "-req", "-inform", "DER", "-in"])
            .arg(&csr_path)
            .arg("-CA")
            .arg(&self.ca_pem_path)
            .arg("-CAkey")
            .arg(&self.ca_key_path)
            .args(["-days", "30", "-sha256", "-extfile"])
            .arg(&ext_path)
            .arg("-set_serial")
            .arg(format!("0x{:x}", self.serial))
            .arg("-out")
            .arg(&leaf_path)
            .output()
            .map_err(|e| format!("run openssl x509: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "openssl x509 failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let leaf = std::fs::read_to_string(&leaf_path).map_err(|e| format!("read leaf: {e}"))?;
        self.cert_pem = Some(format!("{leaf}{}", self.ca_pem));
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, method: &str, path: &str, body: &[u8]) -> Outcome {
        let jws: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let protected: Value =
            serde_json::from_slice(&b64d(jws["protected"].as_str().unwrap_or("")))
                .unwrap_or(Value::Null);
        let payload_raw = b64d(jws["payload"].as_str().unwrap_or(""));
        let payload: Value = serde_json::from_slice(&payload_raw).unwrap_or(Value::Null);
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let done = |reply| Outcome {
            reply,
            validate: false,
        };
        match (method, parts.as_slice()) {
            (_, ["dir"]) => done(Reply::json(
                200,
                &json!({
                    "newNonce": format!("{BASE}/nonce"),
                    "newAccount": format!("{BASE}/acct"),
                    "newOrder": format!("{BASE}/order"),
                    "revokeCert": format!("{BASE}/revoke"),
                    "meta": {"profiles": {"classic": "90 days"}},
                }),
            )),
            (_, ["nonce"]) => done(Reply {
                status: 200,
                ctype: "text/plain",
                body: String::new(),
                location: None,
            }),
            ("POST", ["acct"]) => {
                self.thumb = Some(jwk_thumbprint(&protected["jwk"]));
                let mut reply = Reply::json(201, &json!({"status": "valid"}));
                reply.location = Some(format!("{BASE}/acct/0"));
                done(reply)
            }
            ("POST", ["acct", "0"]) => done(Reply::json(200, &json!({"status": "valid"}))),
            ("POST", ["order"]) => {
                let Some(thumb) = self.thumb.clone() else {
                    return done(Reply::problem(401, "accountDoesNotExist", "no account"));
                };
                let asked: Vec<String> = payload["identifiers"].as_array().map_or_default(|v| {
                    v.iter()
                        .filter_map(|i| i["value"].as_str().map(str::to_ascii_lowercase))
                        .collect()
                });
                if asked.is_empty() {
                    return done(Reply::problem(400, "malformed", "no identifiers"));
                }
                self.names = asked;
                self.key_auth = Some(format!("{}.{thumb}", self.token));
                "pending".clone_into(&mut self.order_status);
                "pending".clone_into(&mut self.authz_status);
                self.cert_pem = None;
                self.validation = None;
                let mut reply = Reply::json(201, &self.order_json());
                reply.location = Some(format!("{BASE}/order/0"));
                done(reply)
            }
            ("POST", ["order", "0"]) => done(Reply::json(200, &self.order_json())),
            ("POST", ["authz", "0"]) => done(Reply::json(200, &self.authz_json())),
            ("POST", ["chall", "0", "http-01"]) => {
                if payload_raw.is_empty() {
                    return done(self.challenge_reply());
                }
                // set_ready: the CA now validates by fetching the token from
                // the real listener; the reply is rebuilt after that fetch.
                Outcome {
                    reply: self.challenge_reply(),
                    validate: true,
                }
            }
            ("POST", ["finalize", "0"]) => {
                if self.order_status != "ready" {
                    return done(Reply::problem(
                        403,
                        "orderNotReady",
                        "the order is not ready",
                    ));
                }
                let csr = b64d(payload["csr"].as_str().unwrap_or(""));
                match self.sign_csr(&csr) {
                    Ok(()) => {
                        "valid".clone_into(&mut self.order_status);
                        done(Reply::json(200, &self.order_json()))
                    }
                    Err(error) => done(Reply::problem(400, "badCSR", &error)),
                }
            }
            ("POST", ["cert", "0"]) => match &self.cert_pem {
                Some(pem) => done(Reply {
                    status: 200,
                    ctype: "application/pem-certificate-chain",
                    body: pem.clone(),
                    location: None,
                }),
                None => done(Reply::problem(404, "malformed", "no certificate yet")),
            },
            _ => done(Reply::problem(
                404,
                "malformed",
                &format!("no {method} {path}"),
            )),
        }
    }
}

async fn fetch_challenge(addr: SocketAddr, token: &str) -> Result<String, String> {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    stream
        .write_all(
            format!(
                "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {NAME}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut answer = String::new();
    tokio::time::timeout(WAIT, stream.read_to_string(&mut answer))
        .await
        .map_err(|_| "challenge answer timeout".to_owned())?
        .map_err(|e| format!("read: {e}"))?;
    let (head, body) = answer
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("no head/body split: {answer:?}"))?;
    if !head.starts_with("HTTP/1.1 200 ") {
        return Err(format!(
            "challenge fetch refused: {}",
            head.lines().next().unwrap_or("")
        ));
    }
    Ok(body.trim().to_owned())
}

impl HttpClient for LocalCa {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<
        Box<dyn Future<Output = Result<BytesResponse, weirdnet_tls::instant_acme::Error>> + Send>,
    > {
        let ca = self.clone();
        Box::pin(async move {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let body = req
                .into_body()
                .collect()
                .await
                .map_or_default(http_body_util::Collected::to_bytes);
            let outcome = {
                let mut state = ca.state.lock().expect("ca lock");
                state.handle(&method, &path, &body)
            };
            let mut reply = outcome.reply;
            if outcome.validate {
                let (addr, token, expected) = {
                    let state = ca.state.lock().expect("ca lock");
                    (
                        state.http_addr.expect("test set the HTTP-01 address"),
                        state.token.clone(),
                        state.key_auth.clone().expect("order stored the key auth"),
                    )
                };
                let actual = fetch_challenge(addr, &token).await;
                let ok = matches!(&actual, Ok(text) if *text == expected);
                let mut state = ca.state.lock().expect("ca lock");
                state.record_validation(expected, actual, ok);
                reply = state.challenge_reply();
            }
            Ok(reply.into_response())
        })
    }
}

// ---------------------------------------------------------------- harness ---

struct Origin {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

async fn start_origin() -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            head.extend_from_slice(&chunk[..n]);
                            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok",
                    )
                    .await;
            });
        }
    });
    Origin { addr, hits }
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect proxy");
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {NAME}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .expect("write request");
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut answer))
        .await
        .expect("answer in time")
        .expect("read answer");
    String::from_utf8_lossy(&answer).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http01_challenge_is_answered_before_routing_and_certificate_is_installed() {
    let origin = start_origin().await;
    let names = vec![NAME.to_owned()];
    let board = Arc::new(Http01Board::new());
    let resolver = Arc::new(Resolver::with_self_signed(&names).expect("bootstrap resolver"));
    let ca = LocalCa::new(&[NAME]);

    let mut config = AcmeConfig::new("main", names.clone());
    config.directory = Directory::Custom(format!("{BASE}/dir"));
    config.challenge = ChallengeKind::Http01;
    config.ari = false;
    config.contact = vec!["ops@example.com".to_owned()];
    let http_client = ca.clone();
    let manager = Acme::new(config, Arc::new(MemoryStore::new()), Arc::clone(&resolver))
        .expect("ACME manager")
        .with_http01(Arc::clone(&board))
        .with_http_client(move || Box::new(http_client.clone()));

    let listener = ResolvedListener::new(
        "http",
        "127.0.0.1:0".parse().expect("listener addr"),
        "api",
        origin.addr,
        ProxyMode::Http,
        64,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_acme_http01(Arc::clone(&board));
    let metrics = Arc::new(Metrics::default());
    let bound: BoundProxy = bind(vec![listener], metrics).await.expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    ca.set_http_addr(addr);

    let info = tokio::time::timeout(WAIT, manager.issue())
        .await
        .expect("issuance before the deadline")
        .expect("the local ACME order must complete");
    assert!(
        info.names.iter().any(|n| n == NAME),
        "the issued leaf must cover the set name: {:?}",
        info.names
    );

    let record = ca
        .validation()
        .expect("the CA must have validated the HTTP-01 challenge");
    assert!(record.ok, "validation failed: {record:?}");
    assert_eq!(
        record.actual, record.expected,
        "EQProxy must answer the token with the exact key authorization the manager published"
    );
    assert!(
        record.expected.starts_with("tok0."),
        "the answer is the key authorization for the challenge token: {record:?}"
    );
    assert_eq!(
        origin.hits.load(Ordering::SeqCst),
        0,
        "the challenge must be answered before routing: the origin must see no request"
    );
    assert!(
        board.is_empty(),
        "the token must be removed from the board after issuance"
    );

    // The issued certificate is what the resolver now serves for the name.
    let (_, key) = resolver
        .lookup(Some(NAME))
        .expect("the resolver must have the issued certificate");
    let leaf = key.end_entity_cert().expect("resolver leaf");
    let installed = weirdnet_tls::cert::info(leaf).expect("installed leaf parses");
    assert!(
        installed.names.iter().any(|n| n == NAME),
        "{:?}",
        installed.names
    );
    assert_eq!(
        installed.der, info.der,
        "the resolver must serve exactly the certificate the local CA issued"
    );

    // After issuance, an unpublished token is not intercepted: normal routing.
    let answer = http_get(addr, "/.well-known/acme-challenge/not-published").await;
    assert!(
        answer.starts_with("HTTP/1.1 200 "),
        "an unknown token must route normally: {answer:?}"
    );
    assert!(answer.ends_with("origin-ok"), "{answer:?}");
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    let root = ca.root_pem();
    assert!(
        root.contains("BEGIN CERTIFICATE"),
        "the local CA root is PEM"
    );
    drop(bound);
}
