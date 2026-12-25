//! ingress-nginx → `EQProxy`.
//!
//! Reads the multi-document manifest stream (`ConfigMaps`, Endpoints, Services
//! and Ingress objects), resolves each Ingress backend through its Endpoints
//! (or through the in-cluster service DNS name when the Endpoints object is
//! absent) and emits one listener per public address with `host` + `path`
//! rules — the shape an ingress controller actually has. Annotations map to
//! the fields `EQProxy` has: CORS, rate limit, IP allowlist, rewrite, HSTS,
//! body size, timeouts and load balancing. Everything else is classified,
//! including `configuration-snippet` (never executed) and `ssl-passthrough`
//! (needs SNI routing `EQProxy` does not do).

use std::collections::{BTreeMap, BTreeSet};

use super::configmap_inventory;
use super::ingress_inventory::{self, PREFIX, Verdict};
use super::yaml::{self, Value};
use super::{Conv, HeaderOp, ImportError, Listener, Rule, convert_duration, parse_size};

/// Listener-level values gathered from the Ingress that first claimed the
/// address (an ingress controller has one configuration for the address).
#[derive(Debug, Default, Clone)]
struct Settings {
    maxconn: Option<u32>,
    max_body_bytes: Option<u64>,
    connect_timeout: Option<String>,
    server_header_timeout: Option<String>,
    idle_timeout: Option<String>,
    backend_read_timeout: Option<String>,
    backend_send_timeout: Option<String>,
    response_head_bytes: Option<u64>,
    real_ip_cidrs: Vec<String>,
    real_ip_header: Option<String>,
    real_ip_recursive: bool,
    forwarded_headers: Option<&'static str>,
}

/// Per-Ingress behaviour extracted from its annotations.
#[derive(Debug, Default, Clone)]
struct Behaviour {
    cors: Option<String>,
    rate: Option<u32>,
    ip: Vec<String>,
    rewrite: Option<String>,
    rewrite_path: Option<String>,
    rewrite_regex: Option<String>,
    use_regex: bool,
    redirect: Option<String>,
    redirect_body: Option<String>,
    redirect_content_type: Option<String>,
    response_headers: Vec<HeaderOp>,
    connect_timeout: Option<String>,
    server_header_timeout: Option<String>,
    backend_read_timeout: Option<String>,
    backend_send_timeout: Option<String>,
    response_head_bytes: Option<u64>,
    real_ip_cidrs: Vec<String>,
    max_body_bytes: Option<u64>,
}

/// `rewrite-target` is only convertible when it is a literal prefix without
/// captures; captures depend on ingress-nginx's regex evaluation.
fn literal_rewrite_target(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()
        && value.starts_with('/')
        && !value.contains('$')
        && !value.contains('(')
        && !value.contains('['))
    .then_some(value)
}

/// One routing entry collected from all Ingress objects of one address.
struct Route {
    host: Option<String>,
    path: String,
    prefix: bool,
    backend: String,
    behaviour: Behaviour,
}

#[allow(clippy::too_many_lines)]
pub(super) fn convert(
    conv: &mut Conv,
    text: &str,
    controller_evidence: Option<&str>,
) -> Result<(), ImportError> {
    let raw_documents = yaml::documents(text).map_err(|err| {
        ImportError::new(format!("YAML no válido: {err}")).with_location(Some(err.location()))
    })?;
    let documents = expand_lists(raw_documents);

    let mut global: BTreeMap<String, String> = BTreeMap::new();
    let mut endpoints: BTreeMap<(String, String), Vec<(String, u16)>> = BTreeMap::new();
    let mut services: BTreeMap<(String, String), u16> = BTreeMap::new();
    let mut tcp_services: Vec<(String, String)> = Vec::new();
    let mut udp_ports: Vec<(String, String)> = Vec::new();
    let mut ingresses: Vec<(usize, &Value)> = Vec::new();

    for (doc_index, doc) in documents.iter().enumerate() {
        match doc.get("kind").and_then(Value::text).unwrap_or_default() {
            "ConfigMap" => {
                let name = doc
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::text)
                    .unwrap_or_default()
                    .to_owned();
                match name.as_str() {
                    "ingress-nginx-controller" | "nginx-configuration" => {
                        for (key, value) in doc
                            .get("data")
                            .map_or_else(Default::default, Value::entries)
                        {
                            if !value.is_kubernetes_string() {
                                let shown = value.display();
                                conv.review(
                                    1,
                                    format!("{key}: {shown}"),
                                    "ConfigMap data",
                                    format!(
                                        "valor YAML `{}` donde Kubernetes exige una cadena; no se interpreta ni se emite (use comillas en YAML)",
                                        value.yaml_kind()
                                    ),
                                );
                                continue;
                            }
                            global.insert(key.clone(), value.text().unwrap_or_default().to_owned());
                        }
                    }
                    "tcp-services" => {
                        for (port, target) in doc
                            .get("data")
                            .map_or_else(Default::default, Value::entries)
                        {
                            tcp_services
                                .push((port.clone(), target.text().unwrap_or_default().to_owned()));
                        }
                    }
                    "udp-services" => {
                        for (port, target) in doc
                            .get("data")
                            .map_or_else(Default::default, Value::entries)
                        {
                            udp_ports.push((port.clone(), target.display()));
                        }
                    }
                    other => conv.review(
                        1,
                        format!("ConfigMap {other}"),
                        "ConfigMap",
                        "configuración de otro controlador: se ignora",
                    ),
                }
            }
            "Endpoints" => {
                let (namespace, name) = metadata(doc);
                let mut addrs = Vec::new();
                for subset in doc
                    .get("subsets")
                    .map_or_else(Default::default, Value::items)
                {
                    let port = subset
                        .get("ports")
                        .map_or_else(Default::default, Value::items)
                        .iter()
                        .find_map(|port| port.get("port").and_then(Value::text))
                        .and_then(|text| text.parse::<u16>().ok());
                    let Some(port) = port else { continue };
                    for address in subset
                        .get("addresses")
                        .map_or_else(Default::default, Value::items)
                    {
                        if let Some(ip) = address.get("ip").and_then(Value::text) {
                            addrs.push((ip.to_owned(), port));
                        }
                    }
                }
                endpoints.insert((namespace, name), addrs);
            }
            "Service" => {
                let (namespace, name) = metadata(doc);
                if let Some(port) = doc
                    .get("spec")
                    .and_then(|s| s.get("ports"))
                    .map_or_else(Default::default, Value::items)
                    .first()
                    .and_then(|p| p.get("port"))
                    .and_then(Value::text)
                    .and_then(|text| text.parse::<u16>().ok())
                {
                    services.insert((namespace, name), port);
                }
            }
            "Ingress" => ingresses.push((doc_index, doc)),
            other if !other.is_empty() => conv.review(
                1,
                format!("kind: {other}"),
                "manifiesto",
                "tipo de objeto sin traducción: se ignora",
            ),
            _ => {}
        }
    }

    // Address → routes. An ingress controller serves every host from one
    // address, which is exactly EQProxy's listener + `host` rules shape.
    let mut by_address: BTreeMap<String, Vec<Route>> = BTreeMap::new();
    let mut settings: BTreeMap<String, Settings> = BTreeMap::new();
    let source_lines = annotation_source_lines(text);
    let mut blocked_hosts: BTreeSet<String> = BTreeSet::new();
    let mut passthrough_hosts: BTreeSet<String> = BTreeSet::new();
    let mut blocked_addresses: BTreeSet<String> = BTreeSet::new();
    // `use-regex: true` changes path matching for every route of the host,
    // including routes declared by another Ingress.
    let regex_hosts: BTreeSet<String> = ingresses
        .iter()
        .filter(|(_, doc)| {
            doc.get("metadata")
                .and_then(|m| m.get("annotations"))
                .map_or_else(Default::default, Value::entries)
                .iter()
                .any(|(key, value)| {
                    key == &format!("{PREFIX}use-regex") && value.display() == "true"
                })
        })
        .flat_map(|(_, doc)| ingress_hosts(doc))
        .collect();
    for (_, doc) in &ingresses {
        let annotations: Vec<(String, String)> = doc
            .get("metadata")
            .and_then(|m| m.get("annotations"))
            .map_or_else(Default::default, Value::entries)
            .iter()
            .map(|(key, value)| (key.clone(), value.display()))
            .collect();
        let has_snippet = annotations
            .iter()
            .any(|(key, _)| snippet_key(key).is_some());
        let use_regex_true = annotations
            .iter()
            .any(|(key, value)| key == &format!("{PREFIX}use-regex") && value == "true");
        let unsafe_regex = annotations.iter().any(|(key, value)| {
            (key == &format!("{PREFIX}use-regex") && value != "true" && value != "false")
                || (key == &format!("{PREFIX}rewrite-target")
                    && literal_rewrite_target(value).is_none()
                    && !use_regex_true)
        });
        let unsafe_passthrough = annotations
            .iter()
            .any(|(key, value)| key == &format!("{PREFIX}ssl-passthrough") && value != "false");
        if has_snippet || unsafe_regex || unsafe_passthrough {
            let hosts = ingress_hosts(doc);
            if hosts.is_empty() {
                blocked_addresses.insert("0.0.0.0:80".to_owned());
                blocked_addresses.insert("0.0.0.0:443".to_owned());
            } else {
                if unsafe_passthrough {
                    passthrough_hosts.extend(hosts.iter().cloned());
                }
                blocked_hosts.extend(hosts);
            }
        }
    }

    for (doc_index, doc) in &ingresses {
        let doc = *doc;
        let (namespace, name) = metadata(doc);
        let context = format!("Ingress {namespace}/{name}");
        let annotations: Vec<(String, String)> = doc
            .get("metadata")
            .and_then(|m| m.get("annotations"))
            .map_or_else(Default::default, Value::entries)
            .iter()
            .map(|(key, value)| (key.clone(), value.display()))
            .collect();

        let typed_annotations: BTreeSet<String> = doc
            .get("metadata")
            .and_then(|m| m.get("annotations"))
            .map_or_else(Default::default, Value::entries)
            .iter()
            .filter(|(_, value)| !value.is_kubernetes_string())
            .map(|(key, _)| key.clone())
            .collect();
        let lines = source_lines.get(*doc_index).cloned().unwrap_or_default();
        let snippets: Vec<(&String, &String)> = annotations
            .iter()
            .filter(|(key, _)| snippet_key(key).is_some())
            .map(|(key, value)| (key, value))
            .collect();
        let use_regex_true = annotations
            .iter()
            .any(|(key, value)| key == &format!("{PREFIX}use-regex") && value == "true");
        let unsafe_regex = annotations.iter().any(|(key, value)| {
            (key == &format!("{PREFIX}use-regex") && value != "true" && value != "false")
                || (key == &format!("{PREFIX}rewrite-target")
                    && literal_rewrite_target(value).is_none()
                    && !use_regex_true)
        });
        if !snippets.is_empty() || unsafe_regex {
            for (key, value) in &annotations {
                let before = conv.notes.len();
                let text = if snippet_key(key).is_some() {
                    format!("{key}: {}", safe_snippet_fragment(value))
                } else {
                    format!("{key}: {value}")
                };
                if snippet_key(key).is_some() {
                    let evidence = controller_evidence
                        .and_then(|log| {
                            controller_evidence_line(log, &format!("{namespace}/{name}"), key)
                        })
                        .is_some();
                    conv.reject(
                        1,
                        &text,
                        &context,
                        snippet_diagnostic(
                            &annotation_line(&lines, key),
                            &safe_snippet_fragment(value),
                            evidence,
                        ),
                    );
                } else if key == &format!("{PREFIX}use-regex") {
                    let message = if value == "true" {
                        "use-regex activo: afecta al matching regex de TODAS las rutas del host, no solo a las de este Ingress; el importador no lo reproduce y el host se rechaza"
                    } else if value == "false" {
                        "use-regex está en false: no activa regex por sí solo, pero el host se rechaza por otro objeto/rewrite-target que sí lo activa"
                    } else {
                        "use-regex con valor inválido (solo se acepta \"true\" o \"false\"): no se puede decidir el matching y el host se rechaza"
                    };
                    conv.reject(
                        1,
                        &text,
                        &context,
                        format!("{message}; {}", annotation_line(&lines, key)),
                    );
                } else if key == &format!("{PREFIX}rewrite-target") {
                    conv.reject(
                        1,
                        &text,
                        &context,
                        format!(
                            "rewrite-target activa matching regex case-insensitive en TODAS las rutas del host (aunque no haya use-regex); {}; no se emite ninguna ruta del host",
                            annotation_line(&lines, key)
                        ),
                    );
                } else if key == &format!("{PREFIX}ssl-passthrough") && value == "true" {
                    conv.gap(
                        1,
                        &text,
                        &context,
                        format!(
                            "passthrough TLS: EQProxy no enruta por SNI sin terminar TLS; {}; Ingress omitido",
                            annotation_line(&lines, key)
                        ),
                    );
                } else {
                    conv.review(
                        1,
                        &text,
                        &context,
                        "Ingress omitido por snippet/regex rechazado: la anotación no se convierte",
                    );
                }
                conv.touch(&text, &context, before)?;
            }
            continue;
        }

        let doc_hosts = ingress_hosts(doc);
        if !doc_hosts.is_empty() && doc_hosts.iter().all(|host| blocked_hosts.contains(host)) {
            for (key, value) in &annotations {
                let before = conv.notes.len();
                let text = format!("{key}: {value}");
                if key == &format!("{PREFIX}ssl-passthrough") && value == "true" {
                    conv.gap(
                        1,
                        &text,
                        &context,
                        "ingress-nginx selecciona backend por SNI sin terminar TLS y exige --enable-ssl-passthrough; EQProxy no enruta TLS por SNI. Host bloqueado (503 local); use un listener TCP a un backend fijo solo si el destino es único y no hay terminación compartida",
                    );
                } else if key == &format!("{PREFIX}ssl-passthrough") {
                    conv.reject(
                        1,
                        &text,
                        &context,
                        "valor de ssl-passthrough distinto de true/false: no se puede decidir el enrutamiento; host bloqueado",
                    );
                } else {
                    conv.review(
                        1,
                        &text,
                        &context,
                        "host bloqueado por una anotación no representable (snippet, regex o ssl-passthrough): el Ingress no se convierte",
                    );
                }
                conv.touch(&text, &context, before)?;
            }
            continue;
        }

        if annotations
            .iter()
            .any(|(key, value)| key == &format!("{PREFIX}ssl-passthrough") && value == "true")
        {
            // The Ingress is omitted (no SNI routing without terminating TLS),
            // but every annotation it carries is still diagnosed: a `continue`
            // before the loop used to hide all of them.
            for (key, value) in &annotations {
                let before = conv.notes.len();
                let text = format!("{key}: {value}");
                if key == &format!("{PREFIX}ssl-passthrough") && value == "true" {
                    conv.gap(
                        1,
                        &text,
                        &context,
                        "passthrough TLS: EQProxy no enruta por SNI sin terminar TLS (haría falta \
                         ssl_preread); Ingress omitido",
                    );
                } else {
                    conv.review(
                        1,
                        &text,
                        &context,
                        "Ingress omitido por ssl-passthrough: la anotación no se convierte",
                    );
                }
                conv.touch(&text, &context, before)?;
            }
            continue;
        }

        let mut behaviour = Behaviour::default();
        let mut tls = false;
        for (full_key, value) in &annotations {
            let before = conv.notes.len();
            let text = format!("{full_key}: {value}");
            if typed_annotations.contains(full_key) {
                let kind = doc
                    .get("metadata")
                    .and_then(|m| m.get("annotations"))
                    .and_then(|m| m.get(full_key))
                    .map_or("desconocido", Value::yaml_kind);
                conv.review(
                    1,
                    &text,
                    &context,
                    format!(
                        "valor YAML `{kind}` donde Kubernetes exige una cadena; no se interpreta ni se convierte (use comillas en YAML); {}",
                        annotation_line(&lines, full_key)
                    ),
                );
                conv.touch(&text, &context, before)?;
                continue;
            }
            if let Some(key) = full_key.strip_prefix(PREFIX) {
                annotation(conv, key, value, &context, &mut behaviour, &mut tls);
            } else {
                conv.review(
                    1,
                    &text,
                    &context,
                    format!(
                        "anotación con prefijo ajeno «{full_key}»: no es ingress-nginx, no se interpreta ni se convierte"
                    ),
                );
            }
            conv.touch(&text, &context, before)?;
        }
        for entry in doc
            .get("spec")
            .and_then(|s| s.get("tls"))
            .map_or_else(Default::default, Value::items)
        {
            if let Some(secret) = entry.get("secretName").and_then(Value::text) {
                tls = true;
                conv.review(
                    1,
                    format!("tls secretName {secret}"),
                    &context,
                    "el secreto de Kubernetes no es un fichero: móntelo y configure \
                     [listener.*.tls] cert/key (o [listener.*.tls].certs por host)",
                );
            }
        }

        let address = if tls {
            "0.0.0.0:443".to_owned()
        } else {
            "0.0.0.0:80".to_owned()
        };
        settings.entry(address.clone()).or_insert_with(|| Settings {
            maxconn: global
                .get("max-connections")
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|value| *value > 0),
            max_body_bytes: behaviour
                .max_body_bytes
                .or_else(|| global.get("proxy-body-size").and_then(|v| parse_size(v))),
            connect_timeout: behaviour.connect_timeout.clone().or_else(|| {
                global
                    .get("proxy-connect-timeout")
                    .and_then(|value| parse_proxy_seconds(value))
            }),
            server_header_timeout: behaviour.server_header_timeout.clone(),
            backend_read_timeout: behaviour.backend_read_timeout.clone().or_else(|| {
                global
                    .get("proxy-read-timeout")
                    .and_then(|value| parse_proxy_seconds(value))
            }),
            backend_send_timeout: behaviour.backend_send_timeout.clone().or_else(|| {
                global
                    .get("proxy-send-timeout")
                    .and_then(|value| parse_proxy_seconds(value))
            }),
            response_head_bytes: behaviour
                .response_head_bytes
                .or_else(|| global.get("proxy-buffer-size").and_then(|v| parse_size(v)))
                .filter(|v| *v > 0),
            real_ip_cidrs: if !matches!(
                global.get("enable-real-ip").map(String::as_str),
                Some("true" | "on")
            ) {
                Vec::new()
            } else if behaviour.real_ip_cidrs.is_empty() {
                global
                    .get("proxy-real-ip-cidr")
                    .map_or_else(Vec::new, |value| {
                        let entries: Vec<String> = value
                            .split(',')
                            .map(str::trim)
                            .filter(|part| !part.is_empty())
                            .map(str::to_owned)
                            .collect();
                        if entries.is_empty()
                            || entries.iter().any(|entry| {
                                eqproxy_core::expectation::IpBlock::parse(entry).is_err()
                            })
                        {
                            Vec::new()
                        } else {
                            entries
                        }
                    })
            } else {
                behaviour.real_ip_cidrs.clone()
            },
            real_ip_header: global.get("forwarded-for-header").cloned(),
            real_ip_recursive: true,
            forwarded_headers: None,
            idle_timeout: global
                .get("keep-alive")
                .and_then(|value| convert_duration(conv, value, "s", "keep-alive", "ConfigMap")),
        });
        if let Some(config) = settings.get_mut(&address)
            && !config.real_ip_cidrs.is_empty()
        {
            config.forwarded_headers = Some("replace");
        }

        let mut routes = 0usize;
        for rule in doc
            .get("spec")
            .and_then(|s| s.get("rules"))
            .map_or_else(Default::default, Value::items)
        {
            let host = rule.get("host").and_then(Value::text).map(str::to_owned);
            for path in rule
                .get("http")
                .and_then(|h| h.get("paths"))
                .map_or_else(Default::default, Value::items)
            {
                let raw_path = path
                    .get("path")
                    .and_then(Value::text)
                    .unwrap_or("/")
                    .to_owned();
                if host
                    .as_deref()
                    .is_some_and(|host| blocked_hosts.contains(host))
                {
                    conv.review(
                        1,
                        format!("path {raw_path} en host {}", host.as_deref().unwrap_or("*")),
                        &context,
                        "host bloqueado por snippet/regex rechazado: la ruta no se emite",
                    );
                    continue;
                }
                let prefix = path
                    .get("pathType")
                    .and_then(Value::text)
                    .unwrap_or("Prefix")
                    != "Exact";
                let backend_service = path
                    .get("backend")
                    .and_then(|backend| backend.get("service"));
                let service_name = backend_service
                    .and_then(|service| service.get("name"))
                    .and_then(Value::text)
                    .unwrap_or_default()
                    .to_owned();
                if service_name.is_empty() {
                    conv.reject(
                        1,
                        format!("path {raw_path}"),
                        &context,
                        "path sin backend.service.name (se admite networking.k8s.io/v1): se omite",
                    );
                    continue;
                }
                let port = backend_service
                    .and_then(|service| service.get("port"))
                    .and_then(|port| port.get("number"))
                    .and_then(Value::text)
                    .and_then(|text| text.parse::<u16>().ok())
                    .or_else(|| {
                        services
                            .get(&(namespace.clone(), service_name.clone()))
                            .copied()
                    });
                let Some(port) = port else {
                    conv.reject(
                        1,
                        format!("service {service_name}"),
                        &context,
                        "sin puerto en el manifiesto ni en el Service: se omite la ruta",
                    );
                    continue;
                };
                let backend =
                    backend_for(conv, &endpoints, &namespace, &service_name, port, &context);
                routes += 1;
                conv.done(
                    1,
                    format!("path {raw_path} → {service_name}:{port}"),
                    &context,
                    format!(
                        "regla {}→ backend «{backend}»",
                        host.as_deref()
                            .map_or(String::new(), |host| format!("host {host} "))
                    ),
                );
                by_address.entry(address.clone()).or_default().push(Route {
                    host: host.clone(),
                    path: raw_path,
                    prefix,
                    backend,
                    behaviour: behaviour.clone(),
                });
            }
        }
        // `spec.defaultBackend` is the Ingress-native default backend. It
        // used to be ignored silently: only a host-less rule happened to
        // produce a listener fallback. Translate it as a host-less "/" route
        // with the Ingress behaviour defaults (the default backend is a
        // controller-level destination, not a per-path annotation carrier).
        if let Some(default_backend) = doc.get("spec").and_then(|spec| spec.get("defaultBackend")) {
            if !snippets.is_empty() || unsafe_regex {
                conv.reject(
                    1,
                    "defaultBackend".to_owned(),
                    &context,
                    "el Ingress tiene un snippet/regex que bloquea sus hosts: el defaultBackend tampoco se emite (fail-closed)",
                );
            } else if let Some(service) = default_backend.get("service") {
                let service_name = service
                    .get("name")
                    .and_then(Value::text)
                    .unwrap_or_default()
                    .to_owned();
                if service_name.is_empty() {
                    conv.reject(
                        1,
                        "defaultBackend".to_owned(),
                        &context,
                        "defaultBackend.service sin name (se admite networking.k8s.io/v1): se omite",
                    );
                } else {
                    let port = service
                        .get("port")
                        .and_then(|port| port.get("number"))
                        .and_then(Value::text)
                        .and_then(|text| text.parse::<u16>().ok())
                        .or_else(|| {
                            services
                                .get(&(namespace.clone(), service_name.clone()))
                                .copied()
                        });
                    let Some(port) = port else {
                        conv.reject(
                            1,
                            "defaultBackend".to_owned(),
                            &context,
                            format!(
                                "service {service_name}: sin puerto en defaultBackend ni en el Service: se omite"
                            ),
                        );
                        continue;
                    };
                    // Resolve the destination servers before creating a backend:
                    // a host-less "/" rule often already resolves to the same
                    // servers, and adding a second backend just to compare its
                    // generated name left two catch-all rules behind.
                    let target_addrs: Vec<String> =
                        match endpoints.get(&(namespace.clone(), service_name.clone())) {
                            Some(addresses) if !addresses.is_empty() => addresses
                                .iter()
                                .map(|(ip, endpoint_port)| format!("{ip}:{endpoint_port}"))
                                .collect(),
                            _ => vec![format!(
                                "{service_name}.{namespace}.svc.cluster.local:{port}"
                            )],
                        };
                    let existing_hostless: Option<(String, Vec<String>)> = by_address
                        .get(&address)
                        .and_then(|routes| {
                            routes
                                .iter()
                                .find(|route| route.host.is_none() && route.path == "/")
                        })
                        .and_then(|route| {
                            conv.backends.get(&route.backend).map(|backend| {
                                (
                                    route.backend.clone(),
                                    backend
                                        .servers
                                        .iter()
                                        .map(|server| server.addr.clone())
                                        .collect::<Vec<_>>(),
                                )
                            })
                        });
                    if let Some((existing_backend, addrs)) = &existing_hostless
                        && *addrs == target_addrs
                    {
                        conv.done(
                            1,
                            format!("defaultBackend → {service_name}:{port}"),
                            &context,
                            format!(
                                "mismo destino que la regla sin host ya emitida («{existing_backend}»)"
                            ),
                        );
                    } else {
                        let backend = backend_for(
                            conv,
                            &endpoints,
                            &namespace,
                            &service_name,
                            port,
                            &context,
                        );
                        if let Some((existing_backend, _)) = &existing_hostless {
                            conv.review(
                                1,
                                format!("defaultBackend → {service_name}:{port}"),
                                &context,
                                format!(
                                    "otra regla sin host ya usa «{existing_backend}»; EQProxy evaluará también el defaultBackend «{backend}» como regla sin host y el orden del TOML decide: revisa cuál debe ganar"
                                ),
                            );
                        } else {
                            conv.done(
                                1,
                                format!("defaultBackend → {service_name}:{port}"),
                                &context,
                                format!("backend por defecto «{backend}» para hosts no declarados"),
                            );
                        }
                        by_address.entry(address.clone()).or_default().push(Route {
                            host: None,
                            path: "/".to_owned(),
                            prefix: true,
                            backend,
                            behaviour: Behaviour::default(),
                        });
                        routes += 1;
                    }
                }
            } else if default_backend.get("resource").is_some() {
                conv.reject(
                    1,
                    "defaultBackend".to_owned(),
                    &context,
                    "defaultBackend por resource (otro tipo de objeto) no se resuelve: se omite; usa service/name",
                );
            } else {
                conv.reject(
                    1,
                    "defaultBackend".to_owned(),
                    &context,
                    "defaultBackend sin service.name: no hay backend que emitir",
                );
            }
        }
        if routes == 0 {
            conv.reject(
                1,
                format!("Ingress {name}"),
                &context,
                "sin rutas con backend resoluble: no genera listener",
            );
        }
    }

    if !global.is_empty() {
        global_config(conv, &global)?;
    }

    for host in &blocked_hosts {
        let reason = if passthrough_hosts.contains(host) {
            "host omitido por ssl-passthrough: EQProxy no enruta TLS por SNI; no se emite ninguna ruta ni fallback para este host"
        } else {
            "anotación no representable (snippet o regex): el host queda con una respuesta local 503 (fail-closed) y no se enruta a ningún backend"
        };
        conv.review(1, format!("host {host}"), "host", reason);
    }
    for (address, routes) in by_address {
        if blocked_addresses.contains(&address) {
            continue;
        }
        let mut rules: Vec<Rule> = routes
            .iter()
            .map(|route| Rule {
                name: format!(
                    "{}{}",
                    route.host.clone().unwrap_or_else(|| "-".to_owned()),
                    route.path
                ),
                use_backend: route
                    .behaviour
                    .redirect
                    .is_none()
                    .then(|| route.backend.clone()),
                host: route.host.clone(),
                path_prefix: if route.behaviour.use_regex
                    || route
                        .host
                        .as_deref()
                        .is_some_and(|host| regex_hosts.contains(host))
                {
                    None
                } else if route.prefix {
                    Some(route.path.clone())
                } else {
                    None
                },
                path_regex: if route.behaviour.use_regex
                    || route
                        .host
                        .as_deref()
                        .is_some_and(|host| regex_hosts.contains(host))
                {
                    Some(format!("(?i){}", route.path))
                } else {
                    None
                },
                path: if route.prefix
                    || route.behaviour.use_regex
                    || route
                        .host
                        .as_deref()
                        .is_some_and(|host| regex_hosts.contains(host))
                {
                    None
                } else {
                    Some(route.path.clone())
                },
                ip: if route.behaviour.redirect.is_some() {
                    Vec::new()
                } else {
                    route.behaviour.ip.clone()
                },
                cors_origin: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route.behaviour.cors.clone()
                },
                rate_limit: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route
                        .behaviour
                        .rate
                        .map(|rate| (rate, "1s".to_owned(), None))
                },
                rewrite_prefix: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route.behaviour.rewrite.clone()
                },
                rewrite_path: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route.behaviour.rewrite_path.clone()
                },
                rewrite_regex: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route.behaviour.rewrite_regex.clone()
                },
                connect_timeout: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route.behaviour.connect_timeout.clone()
                },
                backend_read_timeout: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route.behaviour.backend_read_timeout.clone()
                },
                backend_send_timeout: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route.behaviour.backend_send_timeout.clone()
                },
                response_head_bytes: if route.behaviour.redirect.is_some() {
                    None
                } else {
                    route.behaviour.response_head_bytes
                },
                redirect: route
                    .behaviour
                    .redirect
                    .clone()
                    .map(|location| (Some(301), location)),
                redirect_body: route.behaviour.redirect_body.clone(),
                redirect_content_type: route.behaviour.redirect_content_type.clone(),
                response_headers: if route.behaviour.redirect.is_some() {
                    Vec::new()
                } else {
                    route.behaviour.response_headers.clone()
                },
                ..Rule::default()
            })
            .collect();
        for host in &blocked_hosts {
            let name = format!(
                "deny_{}_{}",
                address.replace([':', '.'], "_"),
                host.replace(['.', '*'], "_")
            );
            if rules.iter().any(|rule| rule.name == name) {
                continue;
            }
            rules.push(Rule {
                name,
                host: Some(host.clone()),
                path_prefix: Some("/".to_owned()),
                direct_response: Some((503, None)),
                ..Rule::default()
            });
        }
        // nginx matches the longest location within a host and only falls
        // back to the default backend when no host rule matches. EQProxy is
        // first-match-wins, so:
        //   1. fail-closed deny rules come first (never shadowed);
        //   2. host rules come before the host-less fallback (the old
        //      `host.unwrap_or_default()` put "" first and made every host
        //      rule unreachable when a defaultBackend/host-less "/" existed);
        //   3. within a host, the longest path first, exact before a prefix
        //      of the same length.
        rules.sort_by_key(|rule| {
            let path_len = rule
                .path_prefix
                .as_deref()
                .or(rule.path.as_deref())
                .or(rule.path_regex.as_deref())
                .map_or(0, str::len);
            (
                rule.direct_response.is_none(),
                rule.host.is_none(),
                rule.host.clone().unwrap_or_default(),
                std::cmp::Reverse(path_len),
                rule.path.is_none(),
            )
        });
        let explicit_default = rules.iter().any(|rule| {
            rule.host.is_none()
                && rule.path_prefix.as_deref() == Some("/")
                && rule.use_backend.is_some()
        });
        let fallback = rules
            .iter()
            .find(|rule| rule.path_prefix.as_deref() == Some("/") && rule.use_backend.is_some())
            .or_else(|| rules.iter().find(|rule| rule.use_backend.is_some()))
            .and_then(|rule| rule.use_backend.clone());
        if let Some(fallback) = fallback.as_deref()
            && !explicit_default
        {
            conv.review(
                1,
                format!("listener {address}"),
                "fallback",
                format!(
                    "sin defaultBackend ni regla sin host: una petición de un host no declarado se enruta a «{fallback}»; ingress-nginx responde con su backend por defecto (normalmente 404). Declara spec.defaultBackend o una regla sin host con el destino que quieras para el fallback"
                ),
            );
        }
        let name =
            conv.free_listener_name(&format!("ingress_{}", address.replace([':', '.'], "_")));
        let mut listener = if let Some(fallback) = fallback {
            Listener::new(address.clone(), "http", fallback)
        } else if let Some((status, location)) = rules.iter().find_map(|rule| rule.redirect.clone())
        {
            Listener::redirect(address.clone(), "http", status, location)
        } else {
            continue;
        };
        listener.rules = rules;
        let config = settings.get(&address).cloned().unwrap_or_default();
        listener.maxconn = config.maxconn.unwrap_or(1024);
        listener.max_body_bytes = config.max_body_bytes;
        listener.connect_timeout = config.connect_timeout;
        listener.server_header_timeout = config.server_header_timeout;
        listener.backend_read_timeout = config.backend_read_timeout;
        listener.backend_send_timeout = config.backend_send_timeout;
        listener.response_head_bytes = config.response_head_bytes;
        listener.real_ip_cidrs = config.real_ip_cidrs;
        listener.real_ip_header = config.real_ip_header;
        listener.real_ip_recursive = config.real_ip_recursive;
        listener.forwarded_headers = config.forwarded_headers;
        listener.idle_timeout = config.idle_timeout;
        if address.ends_with(":443") {
            conv.review(
                1,
                address.clone(),
                "listener",
                "sin certificado montado: rellene [listener.*.tls] con cert/key antes de aplicar \
                 (el Ingress declara un secretName, no una ruta de fichero)",
            );
        }
        conv.done(
            1,
            address.clone(),
            "listener",
            format!(
                "listener «{name}» con {} reglas host+path",
                listener.rules.len()
            ),
        );
        conv.add_listener(name, listener);
    }

    for (port, target) in tcp_services {
        let context = "ConfigMap tcp-services".to_owned();
        let Ok(port) = port.parse::<u16>() else {
            conv.reject(
                1,
                format!("{port}: {target}"),
                &context,
                "puerto no numérico",
            );
            continue;
        };
        if port == 0 {
            conv.reject(
                1,
                format!("{port}: {target}"),
                &context,
                "puerto 0 no es un listener válido",
            );
            continue;
        }
        let (namespace, rest) = target.split_once('/').unwrap_or(("default", &target));
        let (service, port_text) = rest.split_once(':').unwrap_or((rest, ""));
        let Ok(service_port) = port_text.parse::<u16>() else {
            conv.reject(
                1,
                format!("{port}: {target}"),
                &context,
                "puerto del servicio no numérico",
            );
            continue;
        };
        if service.is_empty() || service_port == 0 {
            conv.reject(
                1,
                format!("{port}: {target}"),
                &context,
                "servicio o puerto TCP inválido (formato namespace/servicio:puerto); no se emite",
            );
            continue;
        }
        let backend = backend_for(conv, &endpoints, namespace, service, service_port, &context);
        let name = conv.free_listener_name(&format!("tcp_{port}"));
        conv.done(
            1,
            format!("{port}: {target}"),
            &context,
            format!("listener «{name}» (tcp 0.0.0.0:{port}) → backend «{backend}»"),
        );
        conv.add_listener(
            name,
            Listener::new(format!("0.0.0.0:{port}"), "tcp", backend),
        );
    }
    for (port, target) in udp_ports {
        let Some((namespace, rest)) = target.split_once('/') else {
            conv.reject(
                1,
                format!("{port}: {target}"),
                "ConfigMap udp-services",
                "entrada sin namespace/servicio: no se puede identificar el destino; no se emite",
            );
            continue;
        };
        let (service, service_port) = rest.split_once(':').unwrap_or((rest, ""));
        if service.is_empty() || service_port.parse::<u16>().is_err() {
            conv.reject(
                1,
                format!("{port}: {target}"),
                "ConfigMap udp-services",
                "servicio/puerto UDP inválido: no se puede identificar el destino; no se emite",
            );
            continue;
        }
        conv.gap(
            1,
            format!("{port}: {target}"),
            "ConfigMap udp-services",
            format!(
                "UDP {namespace}/{service}:{service_port} no se traduce: EQProxy no es un proxy de datagramas UDP. HTTP/3 usa QUIC/UDP como servidor, no reenvía UDP arbitrario; use un proxy UDP independiente: el módulo UDP de HAProxy Enterprise (no HAProxy Community) o un `stream` de NGINX con `listen ... udp;` y `proxy_pass` (requiere el módulo stream), o exponga el servicio fuera de EQProxy"
            ),
        );
    }
    if conv.listener_count() == 0 {
        let report = super::report::render(super::Source::Ingress, conv, conv.classify());
        return Err(ImportError::new(
            "el manifiesto no produjo ningún listener: necesita al menos un Ingress con backend \
             resoluble o una entrada de tcp-services"
                .to_owned(),
        )
        .with_report(report)
        .rejected_only());
    }
    Ok(())
}

/// `kubectl get ... -o yaml` can return `kind: List` with `items`; flatten
/// recursively so no object is silently ignored. Other `*List` kinds are
/// accepted when they carry the same `items` array.
fn expand_lists(documents: Vec<Value>) -> Vec<Value> {
    fn push(value: Value, out: &mut Vec<Value>) {
        let is_list = value
            .get("kind")
            .and_then(Value::text)
            .is_some_and(|kind| kind == "List" || kind.ends_with("List"));
        if is_list {
            for item in value
                .get("items")
                .map_or_else(Default::default, Value::items)
            {
                push(item.clone(), out);
            }
        } else {
            out.push(value);
        }
    }
    let mut out = Vec::with_capacity(documents.len());
    for document in documents {
        push(document, &mut out);
    }
    out
}

/// Distinct explicit hosts of an Ingress. An entry without `host` is a
/// catch-all and cannot be isolated per host.
fn ingress_hosts(doc: &Value) -> BTreeSet<String> {
    doc.get("spec")
        .and_then(|spec| spec.get("rules"))
        .map_or_else(Default::default, Value::items)
        .iter()
        .filter_map(|rule| rule.get("host").and_then(Value::text))
        .map(str::to_owned)
        .collect()
}

/// `metadata.namespace`/`name` with the API defaults.
fn metadata(doc: &Value) -> (String, String) {
    let meta = doc.get("metadata");
    let namespace = meta
        .and_then(|m| m.get("namespace"))
        .and_then(Value::text)
        .unwrap_or("default")
        .to_owned();
    let name = meta
        .and_then(|m| m.get("name"))
        .and_then(Value::text)
        .unwrap_or("sin-nombre")
        .to_owned();
    (namespace, name)
}

/// Backend for a Service:port, from its Endpoints or the cluster DNS name.
fn backend_for(
    conv: &mut Conv,
    endpoints: &BTreeMap<(String, String), Vec<(String, u16)>>,
    namespace: &str,
    service: &str,
    port: u16,
    context: &str,
) -> String {
    let name = conv.free_backend_name(&format!("{service}_{port}"));
    let mut backend = super::Backend::default();
    match endpoints.get(&(namespace.to_owned(), service.to_owned())) {
        Some(addresses) if !addresses.is_empty() => {
            for (ip, endpoint_port) in addresses {
                backend.servers.push(super::Server {
                    addr: format!("{ip}:{endpoint_port}"),
                    weight: 1,
                    backup: false,
                    maxconn: 0,
                    source: None,
                });
                conv.done(
                    1,
                    format!("Endpoints {service}"),
                    context,
                    format!("servidor {ip}:{endpoint_port} del backend «{name}»"),
                );
            }
        }
        _ => {
            let host = format!("{service}.{namespace}.svc.cluster.local:{port}");
            backend.servers.push(super::Server {
                addr: host.clone(),
                weight: 1,
                backup: false,
                maxconn: 0,
                source: None,
            });
            conv.review(
                1,
                format!("Service {service}:{port}"),
                context,
                format!(
                    "sin Endpoints en el manifiesto: se usa el nombre DNS «{host}» (EQProxy lo re-resuelve en caliente)"
                ),
            );
        }
    }
    conv.add_backend(name.clone(), backend);
    name
}

/// Finds an operator-supplied line that mentions both the Ingress
/// (`namespace/name`) and the snippet annotation. It never reads a cluster and
/// never treats a general controller error as proof of this Ingress's state.
fn controller_evidence_line<'a>(
    evidence: &'a str,
    namespace_name: &str,
    full_key: &str,
) -> Option<&'a str> {
    let target = namespace_name.to_ascii_lowercase();
    let bare = full_key.strip_prefix(PREFIX).unwrap_or(full_key);
    evidence.lines().find(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains(&target)
            && (line.contains(full_key) || line.to_ascii_lowercase().contains(bare))
    })
}

/// The useful I-03 diagnostic: policy fact, conditional reload risk, facts
/// that remain unknown and an operational verification order.
fn snippet_diagnostic(line: &str, fragment: &str, evidence: bool) -> String {
    let evidence_text = if evidence {
        "Evidencia contextual aportada por el operador: una línea del log/eventos \
         menciona este Ingress y esta anotación; EQProxy la asocia, pero no ha \
         verificado la sintaxis, la causa ni el estado del clúster."
    } else {
        "Sin evidencia contextual aportada: no se ha verificado la sintaxis del \
         snippet, la admisión/webhook, la versión del controlador, los logs/eventos \
         ni el estado del clúster; la presencia del snippet no demuestra que sea \
         inválido ni que una recarga esté bloqueada."
    };
    format!(
        "snippet NGINX rechazado por política: EQProxy no lo ejecuta ni lo traduce; \
         {line}; fragmento: «{fragment}». Hecho conocido: la anotación queda fuera \
         del TOML y el host afectado se cierra con 503. Riesgo condicional para \
         ingress-nginx: si el controlador incluye este snippet en la configuración \
         generada y esa configuración no valida, la recarga puede fallar; puede \
         seguir sirviéndose la configuración anterior y algunos cambios de \
         endpoints pueden aplicarse sin recarga. No verificado por EQProxy: \
         sintaxis NGINX, admisión/webhook (su comportamiento depende de la \
         versión; la validación de la configuración generada se retiró en \
         versiones parcheadas por un problema de seguridad), versión del \
         controlador, logs/eventos y estado del dataplane. {evidence_text} Orden \
         de comprobación: 1) versión y logs/eventos del controlador; 2) localizar \
         el Ingress y el error de configuración; 3) respaldar y corregir o retirar \
         la configuración problemática con el procedimiento autorizado del \
         operador; 4) confirmar reconciliación/recarga y tráfico; 5) reimportar y \
         validar en EQProxy. Ejemplos: \
         `kubectl -n <namespace-controlador> logs <pod-controlador> --tail=200`, \
         `kubectl -n <namespace-controlador> describe pod <pod-controlador>`, \
         `kubectl -n <namespace-ingress> describe ingress <nombre>`. No ejecute \
         `nginx -t` sobre snippets no confiables durante la importación ni \
         desactive el webhook como solución general."
    )
}

/// Annotations whose value is NGINX configuration. The first five are in the
/// official 117-row table; `http-snippet` and `location-snippet` are the two
/// extra keys named by the roadmap.
const SNIPPET_KEYS: [&str; 7] = [
    "auth-snippet",
    "configuration-snippet",
    "modsecurity-snippet",
    "server-snippet",
    "stream-snippet",
    "http-snippet",
    "location-snippet",
];

fn snippet_key(full_key: &str) -> Option<&'static str> {
    let bare = full_key.strip_prefix(PREFIX)?;
    SNIPPET_KEYS.iter().copied().find(|key| *key == bare)
}

/// Line numbers of `metadata.annotations.<full key>` per document, 1-based.
/// This is a deliberately narrow second read of the source: it follows the
/// indentation of `metadata`/`annotations`, skips comments and block-scalar
/// bodies, and never searches the whole text for a key. The YAML value itself
/// still comes from the real parser.
fn annotation_source_lines(text: &str) -> Vec<BTreeMap<String, usize>> {
    let mut documents: Vec<Vec<(usize, String)>> = Vec::new();
    let mut current: Vec<(usize, String)> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed == "---" {
            if current
                .iter()
                .any(|(_, line)| !strip_yaml_comment(line).trim().is_empty())
            {
                documents.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
            continue;
        }
        if trimmed == "..." || trimmed.starts_with('%') {
            continue;
        }
        current.push((index + 1, raw.to_owned()));
    }
    if current
        .iter()
        .any(|(_, line)| !strip_yaml_comment(line).trim().is_empty())
    {
        documents.push(current);
    }
    documents
        .iter()
        .map(|doc| annotation_lines_in_document(doc))
        .collect()
}

fn annotation_lines_in_document(lines: &[(usize, String)]) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    let mut metadata_indent: Option<usize> = None;
    let mut annotations_indent: Option<usize> = None;
    let mut index = 0usize;
    while index < lines.len() {
        let (number, raw) = &lines[index];
        let line = strip_yaml_comment(raw).trim_end();
        let content = line.trim_start();
        let indent = line.len() - content.len();
        index += 1;
        if content.is_empty() {
            continue;
        }
        if let Some(annotation_indent) = annotations_indent {
            if indent > annotation_indent {
                let Some((key, rest)) = split_yaml_key(content) else {
                    continue;
                };
                let key = unquote_yaml_key(key.trim());
                if key.is_empty() {
                    continue;
                }
                let full_key = if key.starts_with(PREFIX) {
                    key.to_owned()
                } else {
                    format!("{PREFIX}{key}")
                };
                found.entry(full_key).or_insert(*number);
                if is_block_scalar(rest.trim()) {
                    while let Some((_, next)) = lines.get(index) {
                        let next_line = strip_yaml_comment(next).trim_end();
                        let next_content = next_line.trim_start();
                        if next_content.is_empty() {
                            index += 1;
                            continue;
                        }
                        let next_indent = next_line.len() - next_content.len();
                        if next_indent <= indent {
                            break;
                        }
                        index += 1;
                    }
                }
                continue;
            }
            annotations_indent = None;
        }
        match metadata_indent {
            None => {
                if indent == 0 && content.starts_with("metadata:") {
                    metadata_indent = Some(indent);
                }
            }
            Some(meta) => {
                if indent <= meta {
                    metadata_indent = None;
                } else if content.starts_with("annotations:") {
                    let rest = content
                        .strip_prefix("annotations:")
                        .unwrap_or_default()
                        .trim();
                    if rest.is_empty() {
                        annotations_indent = Some(indent);
                    }
                }
            }
        }
    }
    found
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (index, ch) in line.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                '#' if index == 0
                    || line[..index].ends_with(' ')
                    || line[..index].ends_with('\t') =>
                {
                    return &line[..index];
                }
                _ => {}
            },
        }
    }
    line
}

/// Splits `key: rest` outside quotes. This is only used for annotation keys,
/// which cannot contain flow mappings; the YAML parser remains the authority
/// for the value.
fn split_yaml_key(content: &str) -> Option<(&str, &str)> {
    let mut quote: Option<char> = None;
    for (index, ch) in content.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                ':' if index + 1 == content.len()
                    || content[index + 1..].starts_with([' ', '\t']) =>
                {
                    return Some((&content[..index], &content[index + 1..]));
                }
                _ => {}
            },
        }
    }
    None
}

fn unquote_yaml_key(key: &str) -> &str {
    if key.len() >= 2
        && ((key.starts_with('"') && key.ends_with('"'))
            || (key.starts_with('\'') && key.ends_with('\'')))
    {
        &key[1..key.len() - 1]
    } else {
        key
    }
}

fn is_block_scalar(rest: &str) -> bool {
    rest == "|" || rest == ">" || rest == "|-" || rest == ">-" || rest == "|+" || rest == ">+"
}

/// A short, redacted fragment for a report. Snippet lines that look like a
/// credential are replaced as a whole; the result is bounded.
fn safe_snippet_fragment(value: &str) -> String {
    let mut fragment = String::new();
    for line in value.lines().take(4) {
        let secret = [
            "authorization",
            "auth_basic",
            "password",
            "passwd",
            "secret",
            "token",
            "api_key",
            "apikey",
            "proxy_set_header",
            "set-cookie",
            "cookie",
        ]
        .iter()
        .any(|needle| line.to_ascii_lowercase().contains(needle));
        if !fragment.is_empty() {
            fragment.push_str(" / ");
        }
        fragment.push_str(if secret { "[redacted]" } else { line.trim() });
        if fragment.chars().count() > 160 {
            fragment = fragment.chars().take(160).collect::<String>() + "…";
            break;
        }
    }
    fragment
}

/// ingress-nginx proxy timeouts are seconds (optionally an `s` suffix); a
/// duration suffix such as `5m` is not silently reinterpreted. `0` is left to
/// review: zero is not assumed to mean disabled; upstream zero semantics must
/// be checked against the pinned version.
fn parse_proxy_seconds(raw: &str) -> Option<String> {
    let value = raw.trim();
    let digits = value.strip_suffix('s').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seconds = digits.parse::<u64>().ok()?;
    if seconds == 0 {
        return None;
    }
    Some(format!("{seconds}s"))
}

fn annotation_line(lines: &BTreeMap<String, usize>, full_key: &str) -> String {
    lines.get(full_key).map_or_else(
        || "línea desconocida".to_owned(),
        |line| format!("línea {line}"),
    )
}

/// One `nginx.ingress.kubernetes.io/*` annotation.
#[allow(clippy::too_many_lines)]
fn annotation(
    conv: &mut Conv,
    key: &str,
    value: &str,
    context: &str,
    behaviour: &mut Behaviour,
    tls: &mut bool,
) {
    let text = format!("{PREFIX}{key}: {value}");
    match key {
        "proxy-connect-timeout" => {
            behaviour.connect_timeout = parse_proxy_seconds(value);
            if behaviour.connect_timeout.is_none() {
                conv.review(
                    1,
                    &text,
                    context,
                    "se esperaban segundos enteros (> 0, sin sufijo m/h); no se emite",
                );
            }
            if behaviour.connect_timeout.is_some() {
                conv.done(1, &text, context, "regla connect_timeout (override por ruta)");
            } else {
                conv.review(
                    1,
                    &text,
                    context,
                    "se esperaban segundos enteros (> 0, sin sufijo m/h); no se emite",
                );
            }
        }
        "proxy-read-timeout" => {
            behaviour.backend_read_timeout = parse_proxy_seconds(value);
            if behaviour.backend_read_timeout.is_some() {
                conv.done(
                    1,
                    &text,
                    context,
                    "regla backend_read_timeout (pausa entre lecturas del upstream)",
                );
            } else {
                conv.review(
                    1,
                    &text,
                    context,
                    "se esperaban segundos enteros (> 0, sin sufijo m/h); no se emite",
                );
            }
        }
        "proxy-send-timeout" => {
            behaviour.backend_send_timeout = parse_proxy_seconds(value);
            if behaviour.backend_send_timeout.is_some() {
                conv.done(
                    1,
                    &text,
                    context,
                    "regla backend_send_timeout (pausa entre escrituras al upstream)",
                );
            } else {
                conv.review(
                    1,
                    &text,
                    context,
                    "se esperaban segundos enteros (> 0, sin sufijo m/h); no se emite",
                );
            }
        }
        "proxy-buffer-size" => match parse_size(value) {
            Some(size) if (1024..=1_048_576).contains(&size) => {
                behaviour.response_head_bytes = Some(size);
                conv.done(1, &text, context, "regla response_head_bytes (buffer de cabeceras)");
            }
            Some(size) => conv.review(
                1,
                &text,
                context,
                format!("{size} está fuera de 1024..=1048576 bytes; no se emite"),
            ),
            None => conv.review(1, &text, context, "tamaño no reconocido; no se emite"),
        },
        "ssl-passthrough" => match value {
            "true" => {
                conv.gap(
                    1,
                    &text,
                    context,
                    "ingress-nginx selecciona backend por SNI sin terminar TLS y exige --enable-ssl-passthrough; EQProxy no enruta TLS por SNI. El host queda bloqueado; use un listener TCP a un backend fijo solo si hay un único destino y no hay terminación compartida.",
                );
            }
            "false" => conv.info(
                1,
                &text,
                context,
                "passthrough desactivado: el host sigue el camino HTTP normal",
            ),
            other => conv.reject(
                1,
                format!("{key}: {other}"),
                context,
                "valor inválido (solo true/false): no se puede decidir el enrutamiento; host bloqueado",
            ),
        },
        "proxy-body-size" => match parse_size(value) {
            Some(size) => {
                behaviour.max_body_bytes = Some(size);
                conv.done(
                    1,
                    &text,
                    context,
                    format!("listener.limits.max_body_bytes = {size}"),
                );
            }
            None => conv.review(1, &text, context, "tamaño no reconocido"),
        },
        "ssl-redirect" | "force-ssl-redirect" => {
            if !matches!(value, "false" | "off") {
                *tls = true;
            }
            conv.review(
                1,
                &text,
                context,
                "la redirección 80 → 443 es un listener aparte con reglas redirect; este conversor \
                 genera el listener que sirve tráfico",
            );
        }
        "load-balance" => match value {
            "round_robin" | "roundrobin" => conv.done(
                1,
                &text,
                context,
                "balance = \"roundrobin\" en los backends del Ingress",
            ),
            "least_conn" => conv.done(
                1,
                &text,
                context,
                "balance = \"leastconn\" en los backends del Ingress",
            ),
            other => conv.gap(
                1,
                format!("{key}: {other}"),
                context,
                "algoritmo sin soporte: EQProxy emite roundrobin ponderado",
            ),
        },
        "enable-cors" => {
            if value == "true" {
                behaviour.cors = Some("*".to_owned());
                conv.review(
                    1,
                    &text,
                    context,
                    "regla cors con allow_origin = \"*\" hasta que cors-allow-origin diga otro",
                );
            } else {
                conv.info(1, &text, context, "CORS desactivado");
            }
        }
        "cors-allow-origin" => {
            behaviour.cors = Some(value.to_owned());
            conv.done(1, &text, context, "[[listener.*.rules]].cors.allow_origin");
        }
        "cors-allow-methods"
        | "cors-allow-headers"
        | "cors-expose-headers"
        | "cors-max-age"
        | "cors-allow-credentials" => conv.review(
            1,
            &text,
            context,
            "[[listener.*.rules]].cors admite métodos, cabeceras y max_age: transcríbalo a mano",
        ),
        "limit-rps" => match value.parse::<u32>() {
            Ok(rate) => {
                behaviour.rate = Some(rate);
                conv.done(
                    1,
                    &text,
                    context,
                    format!("[[listener.*.rules]].rate_limit rate = {rate}, per = \"1s\""),
                );
            }
            Err(_) => conv.review(1, &text, context, "rate no numérico"),
        },
        "limit-rpm" => match value.parse::<u32>() {
            Ok(rate) => {
                behaviour.rate = Some(rate);
                conv.review(
                    1,
                    &text,
                    context,
                    "rate_limit con per = \"60s\" (el conversor emite per = \"1s\")",
                );
            }
            Err(_) => conv.review(1, &text, context, "rate no numérico"),
        },
        "limit-connections" => conv.review(
            1,
            &text,
            context,
            "límite por cliente: EQProxy solo tiene maxconn por listener",
        ),
        "whitelist-source-range" | "allowlist-source-range" => {
            let entries: Vec<String> = value
                .split(',')
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect();
            let invalid: Vec<&String> = entries
                .iter()
                .filter(|entry| eqproxy_core::expectation::IpBlock::parse(entry).is_err())
                .collect();
            if entries.is_empty() || !invalid.is_empty() {
                // Fail closed: dropping the allowlist would turn a broken
                // security control into "allow everyone".
                behaviour.ip = vec!["0.0.0.0/32".to_owned(), "::/128".to_owned()];
                conv.review(
                    1,
                    &text,
                    context,
                    format!(
                        "lista de IPs vacía o inválida ({invalid:?}): se aplica una regla que no permite ninguna dirección; corrija el valor"
                    ),
                );
            } else {
                behaviour.ip = entries;
                conv.done(
                    1,
                    &text,
                    context,
                    "[[listener.*.rules]].ip con los rangos declarados",
                );
            }
        }
        "denylist-source-range" => conv.review(
            1,
            &text,
            context,
            "lista negra: EQProxy expresa la positiva (ip); invierta la regla a mano",
        ),
        "affinity" => match value {
            "cookie" => conv.review(
                1,
                &text,
                context,
                "[backend.*.affinity] mode = \"cookie\" (actívelo en el backend del Ingress)",
            ),
            "ip" => conv.review(1, &text, context, "[backend.*.affinity] mode = \"source\""),
            other => conv.gap(
                1,
                format!("{key}: {other}"),
                context,
                "modo de afinidad sin equivalente",
            ),
        },
        "session-cookie-name" => conv.review(
            1,
            &text,
            context,
            "[backend.*.affinity].cookie con este nombre",
        ),
        "enable-hsts" => {
            if value == "true" {
                *tls = true;
                behaviour.response_headers.push(HeaderOp {
                    name: "Strict-Transport-Security".to_owned(),
                    value: "max-age=31536000".to_owned(),
                });
                conv.done(
                    1,
                    &text,
                    context,
                    "response_headers += Strict-Transport-Security: max-age=31536000",
                );
            } else {
                conv.info(1, &text, context, "HSTS desactivado");
            }
        }
        "hsts-max-age" => {
            let mut applied = false;
            for header in &mut behaviour.response_headers {
                if header
                    .name
                    .eq_ignore_ascii_case("Strict-Transport-Security")
                {
                    header.value = format!("max-age={value}");
                    applied = true;
                }
            }
            if applied {
                conv.done(
                    1,
                    &text,
                    context,
                    "response_headers Strict-Transport-Security max-age",
                );
            } else {
                // `hsts-max-age` without `enable-hsts: true` creates no header:
                // claiming Done would promise a field the TOML does not have.
                conv.review(
                    1,
                    &text,
                    context,
                    "hsts-max-age sin enable-hsts: no hay cabecera HSTS que ajustar",
                );
            }
        }
        "backend-protocol" => match value {
            "AUTO_HTTP" | "HTTP" => conv.info(
                1,
                &text,
                context,
                "HTTP/1.1 al backend (por defecto en EQProxy)",
            ),
            "GRPC" => conv.review(
                1,
                &text,
                context,
                "gRPC: [backend.*.tls].alpn = [\"h2\"] (el listener habla h2 al backend)",
            ),
            "HTTPS" | "AUTO_HTTPS" => conv.review(
                1,
                &text,
                context,
                "[backend.*.tls] (verify/ca_file/server_name) hacia el origen",
            ),
            other => conv.gap(
                1,
                format!("{key}: {other}"),
                context,
                "protocolo de backend sin equivalente",
            ),
        },
        "configuration-snippet" | "server-snippet" | "http-snippet" | "location-snippet" => conv
            .review(
                1,
                &text,
                context,
                "snippet de nginx: no se ejecuta ni se traduce (sustituto: plugin WASM o reglas)",
            ),
        "proxy-set-headers" | "proxy-hide-headers" | "proxy-pass-headers" => conv.review(
            1,
            &text,
            context,
            "[[listener.*.rules]].set_headers / del_headers: transcríbalo a mano",
        ),
        "custom-http-errors" => {
            let codes: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|code| !code.is_empty())
                .collect();
            if codes.is_empty() {
                conv.review(
                    1,
                    &text,
                    context,
                    "lista vacía: no intercepta ningún código",
                );
            } else if let Some(bad) = codes
                .iter()
                .find(|code| !code.parse::<u16>().is_ok_and(|c| (400..=599).contains(&c)))
            {
                conv.review(
                    1,
                    &text,
                    context,
                    format!("«{bad}» no es un código 400-599: revise la lista"),
                );
            } else {
                let list = codes.join(", ");
                conv.review(
                    1,
                    &text,
                    context,
                    format!(
                        "intercepta {list} con la página del default backend, que el conversor no puede \
                         leer: añada [[listener.*.error_pages]] codes = [{list}], intercept = true y un \
                         body o file"
                    ),
                );
            }
        }
        "proxy-next-upstream" | "proxy-next-upstream-tries" => conv.review(
            1,
            &text,
            context,
            "[backend.*].retries + retry_non_idempotent",
        ),
        "permanent-redirect" => {
            behaviour.redirect = Some(value.to_owned());
            behaviour.redirect_body = Some(
                "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n".to_owned(),
            );
            behaviour.redirect_content_type = Some("text/html".to_owned());
            conv.done(
                1,
                &text,
                context,
                "regla redirect 301 con Location, body HTML de nginx y text/html",
            );
        }
        "rewrite-target" => {
            if value.contains('$') {
                behaviour.rewrite_regex = Some(value.to_owned());
                conv.done(
                    1,
                    &text,
                    context,
                    "path_regex_replace con capturas; requiere use-regex y path_regex",
                );
            } else if let Some(target) = literal_rewrite_target(value) {
                behaviour.rewrite_path = Some(target.to_owned());
                conv.done(
                    1,
                    &text,
                    context,
                    format!("path_replace «{target}» (descarta el sufijo y conserva la query)"),
                );
            } else {
                conv.reject(
                    1,
                    &text,
                    context,
                    "rewrite-target no es una ruta literal válida ni una sustitución con capturas",
                );
            }
        }
        "use-regex" | "rewrite-target-regex" => {
            if matches!(value, "false" | "off") {
                behaviour.use_regex = false;
                conv.info(
                    1,
                    &text,
                    context,
                    "regex desactivada: las rutas del Ingress se emiten como prefijo literal",
                );
            } else if value == "true" {
                behaviour.use_regex = true;
                conv.done(
                    1,
                    &text,
                    context,
                    "path_regex case-insensitive para todas las rutas del host",
                );
            } else {
                conv.reject(
                    1,
                    &text,
                    context,
                    "use-regex inválido (solo true/false): no se puede decidir el matching",
                );
            }
        }
        other => {
            let Some(spec) = ingress_inventory::spec(other) else {
                conv.review(
                    1,
                    &text,
                    context,
                    format!(
                        "anotación desconocida «{PREFIX}{other}»: no está en el inventario oficial; revísela a mano"
                    ),
                );
                return;
            };
            match spec.verdict {
                Verdict::Converted => conv.review(
                    1,
                    &text,
                    context,
                    format!(
                        "el inventario la marca convertida pero esta rama no la emitió: {}",
                        spec.detail
                    ),
                ),
                Verdict::Review => conv.review(1, &text, context, spec.detail),
                Verdict::Rejected => conv.gap(1, &text, context, spec.detail),
                Verdict::Ignored => conv.info(1, &text, context, spec.detail),
            }
        }
    }
}

/// The controller `ConfigMap` (`enable-http2`, `ssl-protocols`, …).
#[allow(clippy::too_many_lines)]
fn global_config(conv: &mut Conv, global: &BTreeMap<String, String>) -> Result<(), ImportError> {
    for (key, value) in global {
        let before = conv.notes.len();
        let text = format!("{key}: {value}");
        match key.as_str() {
            "max-connections" => match value.parse::<u32>() {
                Ok(value) if value > 0 => conv.done(
                    1,
                    &text,
                    "ConfigMap",
                    format!("listener.maxconn = {value}"),
                ),
                _ => conv.review(
                    1,
                    &text,
                    "ConfigMap",
                    "max-connections debe ser un entero > 0; no se emite",
                ),
            },
            "proxy-body-size" => match parse_size(value) {
                Some(0) => conv.done(
                    1,
                    &text,
                    "ConfigMap",
                    "listener.limits.max_body_bytes = 0 (ilimitado)",
                ),
                Some(size) => conv.done(
                    1,
                    &text,
                    "ConfigMap",
                    format!("listener.limits.max_body_bytes = {size}"),
                ),
                None => conv.review(
                    1,
                    &text,
                    "ConfigMap",
                    "tamaño no reconocido (use 1024, 8k, 4m…); no se emite",
                ),
            },
            "keep-alive" => conv.review(
                1,
                &text,
                "ConfigMap",
                "listener.idle_timeout (segundos; nginx habla de keep-alive y EQProxy de inactividad)",
            ),
            "load-balance" => conv.done(
                1,
                &text,
                "ConfigMap",
                "balance por defecto de los backends generados",
            ),
            "ssl-protocols" => conv.review(
                1,
                &text,
                "ConfigMap",
                "[listener.*.tls].min_version/max_version (EQProxy nunca acepta TLS 1.0/1.1; el certificado se monta a mano)",
            ),
            "enable-http2" => conv.review(
                1,
                &text,
                "ConfigMap",
                "[listener.*.tls].alpn con \"h2\" cuando el listener tenga TLS",
            ),
            "access-log" | "log-format-upstream" | "log-format-stream" => conv.review(
                1,
                &text,
                "ConfigMap",
                "[access_log] con format = \"json\" o \"combined\"",
            ),
            "enable-metrics" | "enable-prometheus-metrics" => conv.review(
                1,
                &text,
                "ConfigMap",
                "[admin] (GET /metrics con bearer token) en lugar de exponerlo al público",
            ),
            "use-proxy-protocol" => conv.review(
                1,
                &text,
                "ConfigMap",
                "[listener.*].proxy_receive + proxy_allow (allowlist obligatoria)",
            ),
            "default-ssl-certificate" | "ssl-certificate" => conv.review(
                1,
                &text,
                "ConfigMap",
                "el secreto de Kubernetes no es una ruta: móntelo y rellene [listener.*.tls]",
            ),
            "upstream-keepalive-connections" | "upstream-keepalive-timeout" => conv.info(
                1,
                &text,
                "ConfigMap",
                "el pool de EQProxy es fijo: 64 conexiones idle por servidor, 60 s",
            ),
            "allow-snippet-annotations" => conv.gap(
                1,
                &text,
                "ConfigMap",
                "habilita snippets que EQProxy no ejecuta ni traduce; no se emite",
            ),
            "proxy-connect-timeout" => match parse_proxy_seconds(value) {
                Some(duration) => conv.done(
                    1,
                    &text,
                    "ConfigMap",
                    format!("listener.connect_timeout = {duration} (la anotación por Ingress tiene precedencia)"),
                ),
                None => conv.review(1, &text, "ConfigMap", "se esperaban segundos enteros (> 0, sin sufijo m/h); no se emite"),
            },
            "proxy-read-timeout" => match parse_proxy_seconds(value) {
                Some(duration) => conv.done(1, &text, "ConfigMap", format!("listener.backend_read_timeout = {duration} (anotación gana)")),
                None => conv.review(1, &text, "ConfigMap", "se esperaban segundos enteros (> 0, sin sufijo m/h); no se emite"),
            },
            "proxy-send-timeout" => match parse_proxy_seconds(value) {
                Some(duration) => conv.done(1, &text, "ConfigMap", format!("listener.backend_send_timeout = {duration} (anotación gana)")),
                None => conv.review(1, &text, "ConfigMap", "se esperaban segundos enteros (> 0, sin sufijo m/h); no se emite"),
            },
            "proxy-buffer-size" => match parse_size(value) {
                Some(size) if (1024..=1_048_576).contains(&size) => conv.done(1, &text, "ConfigMap", format!("listener.limits.response_head_bytes = {size}")),
                Some(size) => conv.review(1, &text, "ConfigMap", format!("{size} está fuera de 1024..=1048576 bytes; no se emite")),
                None => conv.review(1, &text, "ConfigMap", "tamaño no válido para el buffer de cabecera de respuesta; no se emite"),
            },
            "use-forwarded-headers" => {
                let trust = matches!(global.get("enable-real-ip").map(String::as_str), Some("true" | "on"))
                    && global
                        .get("proxy-real-ip-cidr")
                        .is_some_and(|value| !value.trim().is_empty());
                if matches!(value.as_str(), "true" | "on") && trust {
                    conv.done(1, &text, "ConfigMap", "listener.forwarded_headers = \"replace\" con identidad resuelta por CIDR de confianza");
                } else {
                    conv.review(1, &text, "ConfigMap", "sin proxy-real-ip-cidr + enable-real-ip no se reenvía una identidad no confiable");
                }
            }
            "proxy-real-ip-cidr" => {
                let cidrs: Vec<String> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned)
                    .collect();
                let bad: Vec<&String> = cidrs
                    .iter()
                    .filter(|cidr| eqproxy_core::expectation::IpBlock::parse(cidr).is_err())
                    .collect();
                if cidrs.is_empty() || !bad.is_empty() {
                    conv.review(1, &text, "ConfigMap", format!("CIDR inválido o lista vacía: {bad:?}; no se emite"));
                } else if !matches!(global.get("enable-real-ip").map(String::as_str), Some("true" | "on")) {
                    conv.review(1, &text, "ConfigMap", "requiere enable-real-ip = \"true\"; no se emite");
                } else {
                    conv.done(1, &text, "ConfigMap", "listener.real_ip_cidrs + real_ip_recursive (solo peers de confianza)");
                }
            }
            "enable-real-ip" => {
                if matches!(value.as_str(), "true" | "on") && global.contains_key("proxy-real-ip-cidr") {
                    conv.done(1, &text, "ConfigMap", "activa la cadena X-Forwarded-For con proxy-real-ip-cidr");
                } else {
                    conv.review(1, &text, "ConfigMap", "solo se activa junto con proxy-real-ip-cidr válido");
                }
            }
            "forwarded-for-header" => conv.info(1, &text, "ConfigMap", "listener.real_ip_header cuando la cadena de confianza está activa"),
            "compute-full-forwarded-for" => conv.info(1, &text, "ConfigMap", "real_ip_recursive = true cuando hay lista de confianza"),
            other => {
                let Some(spec) = configmap_inventory::spec(other) else {
                    conv.review(
                        1,
                        &text,
                        "ConfigMap",
                        format!("clave desconocida «{other}»: no está en el inventario de 192; revísela a mano"),
                    );
                    conv.touch(&text, "ConfigMap", before)?;
                    continue;
                };
                match spec.verdict {
                    configmap_inventory::Verdict::Converted => conv.review(
                        1,
                        &text,
                        "ConfigMap",
                        format!(
                            "el inventario la marca convertida pero esta rama no la emitió: {}",
                            spec.detail
                        ),
                    ),
                    configmap_inventory::Verdict::Review
                    | configmap_inventory::Verdict::Untranslated => {
                        conv.review(1, &text, "ConfigMap", spec.detail);
                    }
                    configmap_inventory::Verdict::Rejected => {
                        conv.gap(1, &text, "ConfigMap", spec.detail);
                    }
                }
            }
        }
        conv.touch(&text, "ConfigMap", before)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_defaults_to_the_default_namespace() {
        let doc = yaml::documents("kind: Ingress\nmetadata:\n  name: web\n")
            .expect("parse")
            .remove(0);
        assert_eq!(metadata(&doc), ("default".to_owned(), "web".to_owned()));
    }

    #[test]
    fn custom_http_errors_names_the_codes_and_the_missing_body() {
        // ingress-nginx intercepts the listed codes with its default backend,
        // whose body is not in the Ingress: the converter names both halves
        // instead of inventing a page.
        let source = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n    nginx.ingress.kubernetes.io/custom-http-errors: \"404,503\"\nspec:\n  rules:\n    - host: shop.example.com\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n";
        let outcome = super::super::convert(super::super::Source::Ingress, source)
            .expect("custom-http-errors must convert");
        assert!(!outcome.toml.contains("error_pages"), "{}", outcome.toml);
        assert!(
            outcome.report.contains("intercepta 404, 503")
                && outcome.report.contains("body o file"),
            "the annotation must name the codes and the missing content:\n{}",
            outcome.report
        );
    }

    #[test]
    fn hsts_max_age_without_enable_hsts_is_not_done() {
        let source = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n    nginx.ingress.kubernetes.io/hsts-max-age: \"31536000\"\nspec:\n  rules:\n    - host: shop.example.com\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n";
        let outcome = super::super::convert(super::super::Source::Ingress, source)
            .expect("hsts-max-age alone is classified");
        assert!(
            !outcome.toml.contains("Strict-Transport-Security"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.report.contains("hsts-max-age sin enable-hsts"),
            "the missing HSTS header must be explained:\n{}",
            outcome.report
        );
        let done = outcome
            .report
            .split("### ✅ convertido")
            .nth(1)
            .and_then(|section| section.split("###").next())
            .expect("the report has a Done section");
        assert!(
            !done.contains("hsts-max-age"),
            "hsts-max-age must not read as converted when it filled no field:\n{done}"
        );
    }

    #[test]
    fn backend_without_endpoints_uses_the_cluster_dns_name() {
        let mut conv = Conv::default();
        let endpoints = BTreeMap::new();
        let name = backend_for(&mut conv, &endpoints, "default", "web", 8080, "Ingress web");
        assert_eq!(name, "web_8080");
        let toml = super::super::emit_toml(&conv);
        assert!(
            toml.contains("web.default.svc.cluster.local:8080"),
            "the DNS fallback must be visible in the output: {toml}"
        );
    }
    fn manifest(annotations: &str, namespace: &str, name: &str, host: &str) -> String {
        format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: {name}\n  namespace: {namespace}\n  annotations:\n{annotations}\nspec:\n  rules:\n    - host: {host}\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n"
        )
    }

    #[test]
    fn omitted_ingress_still_reports_every_annotation() {
        let passthrough = manifest(
            "    nginx.ingress.kubernetes.io/ssl-passthrough: \"true\"\n    nginx.ingress.kubernetes.io/proxy-body-size: \"8m\"\n    nginx.ingress.kubernetes.io/auth-url: \"https://auth.example.com/check\"\n    example.com/foreign: \"kept-out\"\n",
            "edge",
            "passthrough",
            "secure.example.com",
        );
        let normal = manifest(
            "    nginx.ingress.kubernetes.io/limit-rps: \"10\"\n",
            "shop",
            "web",
            "shop.example.com",
        );
        let source = format!("{normal}---\n{passthrough}");
        let outcome = super::super::convert(super::super::Source::Ingress, &source)
            .expect("the normal Ingress provides a listener");
        assert!(
            outcome.report.contains("Ingress edge/passthrough"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("ssl-passthrough: true")
                && outcome.report.contains("proxy-body-size: 8m")
                && outcome.report.contains("auth-url")
                && outcome.report.contains("example.com/foreign"),
            "every annotation of the omitted Ingress must be diagnosed:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("host bloqueado"),
            "{}",
            outcome.report
        );
        assert!(
            !outcome.toml.contains("use_backend = \"pass_"),
            "the blocked host must not route to a backend:\n{}",
            outcome.toml
        );
    }

    #[test]
    fn foreign_prefix_and_unknown_key_are_not_ingress_nginx() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/auth-url: \"https://auth.example.com/check\"\n    nginx.ingress.kubernetes.io/does-not-exist: \"x\"\n    example.com/some-key: \"y\"\n",
            "default",
            "web",
            "shop.example.com",
        );
        let outcome = super::super::convert(super::super::Source::Ingress, &source)
            .expect("a normal Ingress still converts");
        assert!(
            outcome.report.contains("Autenticación externa"),
            "the official unhandled annotation uses the registry detail:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("no está en el inventario oficial")
                && outcome.report.contains("prefijo ajeno"),
            "unknown and foreign annotations need distinct diagnostics:\n{}",
            outcome.report
        );
        assert!(
            !outcome.report.contains("anotación «does-not-exist»"),
            "a foreign prefix must not be stripped into a false ingress-nginx key:\n{}",
            outcome.report
        );
    }

    #[test]
    fn the_same_annotation_in_two_namespaces_keeps_both_contexts() {
        let one = manifest(
            "    nginx.ingress.kubernetes.io/limit-rps: \"10\"\n",
            "one",
            "web",
            "one.example.com",
        );
        let two = manifest(
            "    nginx.ingress.kubernetes.io/limit-rps: \"20\"\n",
            "two",
            "web",
            "two.example.com",
        );
        let outcome =
            super::super::convert(super::super::Source::Ingress, &format!("{one}---\n{two}"))
                .expect("both ingresses share one listener");
        assert!(
            outcome.report.contains("Ingress one/web"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("Ingress two/web"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.matches("limit-rps: 10").count() == 1
                && outcome.report.matches("limit-rps: 20").count() == 1,
            "both occurrences must survive; no cross-object deduplication:\n{}",
            outcome.report
        );
    }

    #[test]
    fn conditioned_values_are_reported_with_the_real_outcome() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/limit-rps: \"not-a-number\"\n    nginx.ingress.kubernetes.io/cors-allow-origin: \"https://app.example.com\"\n",
            "default",
            "web",
            "shop.example.com",
        );
        let outcome = super::super::convert(super::super::Source::Ingress, &source)
            .expect("annotations are classified");
        assert!(
            outcome.report.contains("rate no numérico"),
            "{}",
            outcome.report
        );
        assert!(
            outcome
                .toml
                .contains("allow_origin = \"https://app.example.com\""),
            "a literal cors origin is emitted:\n{}",
            outcome.toml
        );
    }

    #[test]
    #[allow(clippy::format_push_string)]
    fn every_official_key_is_processed_by_the_real_importer() {
        let mut annotations = String::new();
        for spec in super::super::ingress_inventory::specs() {
            if super::snippet_key(&spec.full_key()).is_some() || spec.key == "rewrite-target" {
                continue;
            }
            let value = match spec.key {
                "affinity" => "cookie",
                "backend-protocol" => "HTTP",
                "cors-allow-origin" => "https://app.example.com",
                "custom-http-errors" => "404",
                "load-balance" => "roundrobin",
                "limit-rps" => "10",
                "proxy-body-size" => "1m",
                "proxy-connect-timeout" => "5",
                "rewrite-target" => "/",
                "whitelist-source-range" => "10.0.0.0/8",
                "ssl-passthrough" | "use-regex" => "false",
                _ => "example",
            };
            annotations.push_str(&format!("    {}: \"{value}\"\n", spec.full_key()));
        }
        let source = manifest(&annotations, "default", "all", "all.example.com");
        let outcome = super::super::convert(super::super::Source::Ingress, &source)
            .expect("all official annotations are classified without aborting");
        for spec in super::super::ingress_inventory::specs() {
            if super::snippet_key(&spec.full_key()).is_some() || spec.key == "rewrite-target" {
                continue;
            }
            let key = spec.full_key();
            assert!(
                outcome.report.contains(&key),
                "{} was not diagnosed:\n{}",
                key,
                outcome.report
            );
        }
        assert!(!outcome.report.contains("no está en el inventario oficial"));
    }
}

#[cfg(test)]
mod omitted_only_tests {
    use super::super::{Source, convert};

    fn manifest(annotations: &str, namespace: &str, name: &str, host: &str) -> String {
        format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: {name}\n  namespace: {namespace}\n  annotations:\n{annotations}\nspec:\n  rules:\n    - host: {host}\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n"
        )
    }

    #[test]
    fn a_manifest_with_only_an_omitted_ingress_still_carries_the_report() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/ssl-passthrough: \"true\"\n    nginx.ingress.kubernetes.io/proxy-body-size: \"8m\"\n    nginx.ingress.kubernetes.io/configuration-snippet: \"add_header X-Test yes;\"\n",
            "edge",
            "only",
            "secure.example.com",
        );
        let err = convert(Source::Ingress, &source).expect_err("no listener is a failure");
        let report = err
            .report
            .as_deref()
            .expect("the classification report survives");
        assert!(report.contains("Ingress edge/only"), "{report}");
        assert!(report.contains("ssl-passthrough: true"), "{report}");
        assert!(report.contains("proxy-body-size: 8m"), "{report}");
        assert!(report.contains("configuration-snippet"), "{report}");
        assert!(err.to_string().contains("no produjo ningún listener"));
    }
}

#[cfg(test)]
mod inventory_conversion_tests {
    use super::super::ingress_inventory::{Verdict, specs};
    use super::super::{Source, convert};

    fn manifest(annotation: &str, value: &str) -> String {
        format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: ns\n  annotations:\n    {annotation}: \"{value}\"\nspec:\n  rules:\n    - host: shop.example.com\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n"
        )
    }

    #[test]
    fn every_registry_conversion_really_emits_a_done_note() {
        for spec in specs().iter().filter(|s| s.verdict == Verdict::Converted) {
            let value = match spec.key {
                "cors-allow-origin" => "https://app.example.com",
                "enable-cors" | "use-regex" => "true",
                "load-balance" => "least_conn",
                "limit-rps" | "proxy-connect-timeout" => "10",
                "proxy-read-timeout" | "proxy-send-timeout" => "10s",
                "proxy-buffer-size" => "8k",
                "proxy-body-size" => "1m",
                "rewrite-target" => "/new",
                "permanent-redirect" => "https://example.test/new",
                "whitelist-source-range" => "10.0.0.0/8",
                other => panic!("no sample value for converted {other}"),
            };
            let outcome = convert(Source::Ingress, &manifest(&spec.full_key(), value))
                .expect("a single official annotation must not abort the import");
            let done = outcome
                .report
                .split("### ✅ convertido")
                .nth(1)
                .and_then(|section| section.split("###").next())
                .expect("the report has a Done section");
            assert!(
                done.contains(&spec.full_key()),
                "{} is registry-converted but not Done:\n{}",
                spec.full_key(),
                outcome.report
            );
        }
    }
}

#[cfg(test)]
mod i02_tests {
    use super::super::{Source, convert};
    use super::PREFIX;

    const SNIPPETS: [&str; 7] = [
        "auth-snippet",
        "configuration-snippet",
        "modsecurity-snippet",
        "server-snippet",
        "stream-snippet",
        "http-snippet",
        "location-snippet",
    ];

    fn manifest(annotations: &str, name: &str, host: &str) -> String {
        format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: {name}\n  namespace: edge\n  annotations:\n{annotations}\nspec:\n  rules:\n    - host: {host}\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n"
        )
    }

    #[test]
    fn invalid_whitelist_fails_closed_instead_of_allowing_everyone() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/whitelist-source-range: \"not-a-cidr\"\n",
            "web",
            "shop.example.test",
        );
        let outcome = convert(Source::Ingress, &source).expect("invalid CIDR is reviewed");
        assert!(
            outcome.toml.contains("ip = [\"0.0.0.0/32\", \"::/128\"]"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.report.contains("cero direcciones") || outcome.report.contains("no permite"),
            "{}",
            outcome.report
        );
    }

    #[test]
    fn permanent_redirect_carries_the_nginx_body_and_content_type() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/permanent-redirect: \"https://example.test/new\"\n",
            "web",
            "redirect.example.test",
        );
        let outcome = convert(Source::Ingress, &source).expect("redirect imports");
        assert!(
            outcome
                .toml
                .contains("location = \"https://example.test/new\""),
            "{}",
            outcome.toml
        );
        assert!(outcome.toml.contains("<html>"), "{}", outcome.toml);
        assert!(
            outcome.toml.contains("content_type = \"text/html\""),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn all_seven_snippet_keys_are_rejected_with_the_real_line_and_fragment() {
        for key in SNIPPETS {
            let full = format!("{PREFIX}{key}");
            let source = manifest(
                &format!("    {full}: \"add_header X-Test yes;\"\n"),
                "web",
                "shop.example.com",
            );
            let err = convert(Source::Ingress, &source)
                .expect_err("a snippet must not produce a usable config");
            let report = err
                .report
                .as_deref()
                .expect("the report survives the refusal");
            assert!(
                report.contains(&full),
                "{key} missing from report:\n{report}"
            );
            assert!(
                report.contains("línea 7"),
                "{key} has no real line:\n{report}"
            );
            assert!(
                report.contains("snippet NGINX"),
                "{key} is not rejected as a snippet:\n{report}"
            );
            assert!(
                report.contains("add_header X-Test yes;"),
                "{key} has no recognizable fragment:\n{report}"
            );
            assert!(err.to_string().contains("no produjo ningún listener"));
        }
    }

    #[test]
    fn block_snippet_reports_its_line_and_redacts_credentials() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/configuration-snippet: |\n      add_header Authorization top-secret;\n      proxy_set_header X-Api-Key super-secret;\n      add_header X-Test yes;\n",
            "web",
            "shop.example.com",
        );
        let err = convert(Source::Ingress, &source).expect_err("the snippet omits the address");
        let report = err.report.as_deref().expect("report");
        assert!(report.contains("línea 7"), "{report}");
        assert!(report.contains("[redacted]"), "{report}");
        assert!(
            !report.contains("top-secret"),
            "credential leaked:\n{report}"
        );
        assert!(
            !report.contains("super-secret"),
            "credential leaked:\n{report}"
        );
    }

    #[test]
    fn a_snippet_blocks_the_shared_address_instead_of_leaving_the_fallback_public() {
        let safe = manifest(
            "    nginx.ingress.kubernetes.io/limit-rps: \"10\"\n",
            "safe",
            "safe.example.com",
        );
        let unsafe_one = manifest(
            "    nginx.ingress.kubernetes.io/configuration-snippet: \"add_header X-Protect yes;\"\n",
            "protected",
            "protected.example.com",
        );
        let outcome = convert(Source::Ingress, &format!("{safe}---\n{unsafe_one}"))
            .expect("the independently-scoped host must remain usable");
        assert!(
            outcome.report.contains("Ingress edge/protected"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("snippet NGINX"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.toml.contains("direct_response = { status = 503 }"),
            "the blocked host needs a fail-closed response:\n{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("host = \"protected.example.com\"")
                && outcome.toml.contains("host = \"safe.example.com\""),
            "{}",
            outcome.toml
        );
        assert!(
            !outcome
                .toml
                .contains("protected.example.com\"\nuse_backend"),
            "the protected host must not reach a backend:\n{}",
            outcome.toml
        );
    }

    #[test]
    fn use_regex_true_and_captures_become_path_regex() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/use-regex: \"true\"\n    nginx.ingress.kubernetes.io/rewrite-target: \"/x/$1\"\n",
            "web",
            "shop.example.com",
        );
        let outcome = convert(Source::Ingress, &source).expect("regex rules are representable");
        assert!(
            outcome.report.contains("path_regex case-insensitive"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.toml.contains("path_regex = \"(?i)/\""),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("path_regex_replace = \"/x/$1\""),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn rewrite_target_capture_is_rejected_even_without_use_regex() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/rewrite-target: \"/x/$1\"\n",
            "web",
            "shop.example.com",
        );
        let err = convert(Source::Ingress, &source)
            .expect_err("a capture cannot become a literal prefix");
        let report = err.report.as_deref().expect("report");
        assert!(
            report.contains("rewrite-target activa matching regex"),
            "{report}"
        );
        assert!(report.contains("línea 7"), "{report}");
    }

    #[test]
    fn use_regex_false_still_converts_the_literal_route() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/use-regex: \"false\"\n",
            "web",
            "shop.example.com",
        );
        let outcome = convert(Source::Ingress, &source)
            .expect("case-insensitive prefix matching is EQProxy's default");
        assert!(
            outcome.report.contains("regex desactivada"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.toml.contains("host = \"shop.example.com\""),
            "{}",
            outcome.toml
        );
    }
    fn manifest_ns(annotations: &str, namespace: &str, name: &str, host: &str) -> String {
        manifest(annotations, name, host)
            .replace("  namespace: edge", &format!("  namespace: {namespace}"))
    }

    #[test]
    #[allow(clippy::format_push_string)]
    fn seven_snippets_plus_an_independent_ingress_write_a_report_and_a_safe_toml() {
        let mut annotations = String::new();
        for key in SNIPPETS {
            annotations.push_str(&format!("    {PREFIX}{key}: \"add_header X-{key} yes;\"\n"));
        }
        let protected = manifest_ns(&annotations, "edge", "web", "protected.example.com");
        let clean = manifest_ns(
            "    nginx.ingress.kubernetes.io/limit-rps: \"10\"\n",
            "shop",
            "web",
            "shop.example.com",
        );
        let source = format!("{protected}---\n{clean}");
        let outcome = convert(Source::Ingress, &source)
            .expect("the independent Ingress keeps a usable listener");
        assert!(
            outcome.report.contains("Ingress edge/web"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("Ingress shop/web"),
            "{}",
            outcome.report
        );
        for key in SNIPPETS {
            let full = format!("{PREFIX}{key}");
            let line = source
                .lines()
                .position(|line_content| line_content.contains(&full))
                .expect("the fixture carries the key")
                + 1;
            assert!(
                outcome.report.contains(&full),
                "{full} missing:\n{}",
                outcome.report
            );
            assert!(
                outcome.report.contains(&format!("línea {line}")),
                "{full} must cite line {line}:\n{}",
                outcome.report
            );
        }
        assert!(!outcome.toml.contains("add_header"), "{}", outcome.toml);
        assert!(
            outcome.toml.contains("direct_response = { status = 503 }"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("host = \"shop.example.com\""),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn use_regex_changes_matching_on_the_whole_host_but_not_another_host() {
        let regex = manifest(
            "    nginx.ingress.kubernetes.io/use-regex: \"true\"\n",
            "regex",
            "shared.example.com",
        );
        let same_host = manifest(
            "    nginx.ingress.kubernetes.io/limit-rps: \"5\"\n",
            "same",
            "shared.example.com",
        );
        let independent = manifest(
            "    nginx.ingress.kubernetes.io/limit-rps: \"10\"\n",
            "independent",
            "independent.example.com",
        );
        let outcome = convert(
            Source::Ingress,
            &format!("{regex}---\n{same_host}---\n{independent}"),
        )
        .expect("both hosts are representable");
        assert!(
            outcome.toml.contains("host = \"shared.example.com\""),
            "{}",
            outcome.toml
        );
        let shared = outcome.toml.matches("path_regex = \"(?i)/\"").count();
        assert!(
            shared >= 2,
            "all shared-host routes must be regex:\n{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("host = \"independent.example.com\"")
                && outcome.toml.contains("path_prefix = \"/\""),
            "{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("direct_response = { status = 503 }"),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn invalid_use_regex_value_is_rejected() {
        let source = manifest(
            "    nginx.ingress.kubernetes.io/use-regex: \"yes\"\n",
            "web",
            "shop.example.com",
        );
        let err = convert(Source::Ingress, &source)
            .expect_err("invalid regex values must not be guessed");
        let report = err.report.as_deref().expect("report");
        assert!(report.contains("valor inválido"), "{report}");
        assert!(report.contains("línea 7"), "{report}");
    }

    #[test]
    fn literal_rewrite_target_converts_to_a_whole_path_replace() {
        let rewrite = manifest(
            "    nginx.ingress.kubernetes.io/rewrite-target: \"/new\"\n",
            "rewrite",
            "shared.example.com",
        );
        let independent = manifest("", "independent", "independent.example.com");
        let outcome = convert(Source::Ingress, &format!("{rewrite}---\n{independent}"))
            .expect("a literal prefix rewrite is representable");
        assert!(
            outcome.report.contains("path_replace"),
            "{}",
            outcome.report
        );
        assert!(
            outcome
                .toml
                .contains("rewrite = { path_replace = \"/new\" }"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("host = \"shared.example.com\"")
                && outcome.toml.contains("host = \"independent.example.com\""),
            "{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("direct_response = { status = 503 }"),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn snippet_and_ssl_passthrough_are_both_reported_and_no_route_is_created() {
        let normal = manifest("", "normal", "normal.example.com");
        let omitted = manifest(
            "    nginx.ingress.kubernetes.io/ssl-passthrough: \"true\"\n    nginx.ingress.kubernetes.io/configuration-snippet: \"add_header X-Test yes;\"\n",
            "omitted",
            "secure.example.com",
        );
        let outcome = convert(Source::Ingress, &format!("{normal}---\n{omitted}"))
            .expect("the normal host keeps a listener");
        assert!(
            outcome.report.contains("ssl-passthrough"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("configuration-snippet"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("snippet NGINX"),
            "{}",
            outcome.report
        );
        assert!(
            !outcome.toml.contains("secure.example.com\"\nuse_backend"),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn snippet_line_ignores_comments_and_block_bodies() {
        let source = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: edge\n  annotations:\n    # nginx.ingress.kubernetes.io/configuration-snippet: \"commented-out\"\n    nginx.ingress.kubernetes.io/configuration-snippet: |\n      nginx.ingress.kubernetes.io/configuration-snippet: \"inside-the-block\"\n      add_header X-Test yes;\nspec:\n  rules:\n    - host: shop.example.com\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n"
            .to_owned();
        let err = convert(Source::Ingress, &source).expect_err("the snippet rejects the host");
        let report = err.report.as_deref().expect("report");
        assert!(
            report.contains("línea 8"),
            "the real key line is 8:\n{report}"
        );
        assert!(
            !report.contains("línea 7"),
            "a comment must not be cited:\n{report}"
        );
        assert!(
            !report.contains("línea 9"),
            "block content must not be cited:\n{report}"
        );
        assert!(report.contains("add_header X-Test yes;"), "{report}");
    }
    #[test]
    fn fail_closed_deny_precedes_a_catch_all_route() {
        let protected = manifest(
            "    nginx.ingress.kubernetes.io/configuration-snippet: \"add_header X-Protect yes;\"\n",
            "protected",
            "protected.example.com",
        );
        let catch_all = manifest("", "catchall", "unused.example.com")
            .replace("    - host: unused.example.com\n", "    - ");
        let outcome = convert(Source::Ingress, &format!("{protected}---\n{catch_all}"))
            .expect("the catch-all route keeps a listener");
        let deny = outcome
            .toml
            .find("direct_response = { status = 503 }")
            .expect("deny rule");
        let backend = outcome
            .toml
            .find("use_backend = \"web_8080\"")
            .expect("catch-all backend");
        assert!(
            deny < backend,
            "the deny rule must be evaluated before the catch-all route:\n{}",
            outcome.toml
        );
    }
}
#[cfg(test)]
mod i03_tests {
    use super::super::{ImportOptions, Source, convert, convert_with_options};
    use super::PREFIX;

    fn manifest(annotation_value: &str, name: &str, host: &str) -> String {
        format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: {name}\n  namespace: application-test\n  annotations:\n    {PREFIX}configuration-snippet: |\n{annotation_value}spec:\n  rules:\n    - host: {host}\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n"
        )
    }

    fn clean() -> String {
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: clean\n  namespace: application-test\nspec:\n  rules:\n    - host: clean.example.test\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n"
            .to_owned()
    }

    #[test]
    fn invalid_fixture_is_rejected_with_a_conditional_reload_risk_and_recovery_order() {
        // The invalid syntax is independently proved with nginx -t in the
        // evidence file; the importer must not pretend to prove it here.
        let invalid = manifest(
            "      add_header X-Broken \"unterminated;\n",
            "app-test-ingress",
            "broken.example.test",
        );
        let outcome = convert(Source::Ingress, &format!("{invalid}---\n{}", clean()))
            .expect("the independent Ingress keeps a usable listener");
        for needle in [
            "Riesgo condicional para ingress-nginx",
            "puede seguir sirviéndose la configuración anterior",
            "No verificado por EQProxy",
            "no demuestra que sea inválido",
            "Orden de comprobación",
            "nginx -t",
            "desactive el webhook",
        ] {
            assert!(
                outcome.report.contains(needle),
                "missing {needle:?}:\n{}",
                outcome.report
            );
        }
        assert!(
            outcome.report.contains("add_header X-Broken"),
            "{}",
            outcome.report
        );
        assert!(!outcome.toml.contains("unterminated"), "{}", outcome.toml);
    }

    #[test]
    fn a_valid_snippet_is_still_rejected_by_policy_without_claiming_invalidity() {
        let valid = manifest(
            "      add_header X-Test \"ok\";\n",
            "app-test-ingress",
            "valid.example.test",
        );
        let outcome = convert(Source::Ingress, &format!("{valid}---\n{}", clean()))
            .expect("the independent Ingress keeps a usable listener");
        assert!(
            outcome.report.contains("rechazado por política"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("No verificado por EQProxy"),
            "{}",
            outcome.report
        );
        assert!(
            !outcome.toml.contains("add_header X-Test"),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn contextual_evidence_changes_only_the_evidence_sentence() {
        let invalid = manifest(
            "      add_header X-Broken \"unterminated;\n",
            "app-test-ingress",
            "broken.example.test",
        );
        let source = format!("{invalid}---\n{}", clean());
        let log = "2026-12-08 controller.go:208 application-test/app-test-ingress nginx.ingress.kubernetes.io/configuration-snippet failed reload\n";
        let with_evidence = convert_with_options(
            Source::Ingress,
            &source,
            ImportOptions {
                controller_evidence: Some(log),
                ..ImportOptions::default()
            },
        )
        .expect("the independent Ingress keeps a usable listener");
        let without_evidence = convert(Source::Ingress, &source)
            .expect("the independent Ingress keeps a usable listener");
        assert!(
            with_evidence
                .report
                .contains("Evidencia contextual aportada"),
            "{}",
            with_evidence.report
        );
        assert!(
            without_evidence.report.contains("Sin evidencia contextual"),
            "{}",
            without_evidence.report
        );
        assert!(
            with_evidence.report.contains("Riesgo condicional"),
            "{}",
            with_evidence.report
        );
        assert!(
            !with_evidence.report.contains("la recarga está confirmada"),
            "{}",
            with_evidence.report
        );
    }
}

#[cfg(test)]
mod configmap_tests {
    use super::super::{Source, convert};
    use std::path::PathBuf;

    fn fixture(name: &str) -> PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    #[test]
    fn every_configmap_key_is_reported_and_real_values_reach_the_toml() {
        let path = fixture("ingress-configmap-30.yaml");
        let source = std::fs::read_to_string(&path).expect("fixture readable");
        let mut in_data = false;
        let keys: Vec<&str> = source
            .lines()
            .filter_map(|line| {
                if line == "data:" {
                    in_data = true;
                    return None;
                }
                if line == "---" {
                    in_data = false;
                }
                if !in_data {
                    return None;
                }
                line.strip_prefix("  ")
                    .and_then(|line| line.split_once(':'))
                    .map(|(key, _)| key.trim())
                    .filter(|key| !key.is_empty())
            })
            .collect();
        assert!(keys.len() >= 30, "fixture must carry at least 30 keys");
        let outcome = convert(Source::Ingress, &source).expect("fixture converts");
        for key in &keys {
            assert!(
                outcome.report.contains(&format!("{key}:")),
                "ConfigMap key {key} disappeared from the report:\n{}",
                outcome.report
            );
        }
        assert!(
            outcome
                .report
                .contains("max-connections debe ser un entero > 0")
        );
        assert!(outcome.report.contains("totally-unknown-option"));
        assert!(outcome.report.contains("proxy-body-size"));
        assert!(outcome.report.contains("proxy-connect-timeout"));
        assert!(outcome.report.contains("http-snippet"));
        assert!(
            outcome.toml.contains("max_body_bytes = 8388608"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("connect_timeout = \"3s\""),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("backend_read_timeout = \"30s\""),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("backend_send_timeout = \"40s\""),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("response_head_bytes = 8192"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome
                .toml
                .contains("real_ip_cidrs = [\"10.0.0.0/8\", \"fd00::/8\"]"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("forwarded_headers = \"replace\""),
            "{}",
            outcome.toml
        );
        assert!(!outcome.toml.contains("log_format"), "{}", outcome.toml);
        assert!(!outcome.toml.contains("SecRuleEngine"), "{}", outcome.toml);
    }

    #[test]
    fn ingress_annotation_body_size_wins_over_the_global_configmap() {
        let source = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\n  namespace: ingress-nginx\ndata:\n  proxy-body-size: \"8m\"\n  proxy-connect-timeout: \"9s\"\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: default\n  annotations:\n    nginx.ingress.kubernetes.io/proxy-body-size: \"1m\"\n    nginx.ingress.kubernetes.io/proxy-connect-timeout: \"2s\"\nspec:\n  rules:\n    - host: shop.example.test\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n";
        let outcome = convert(Source::Ingress, source).expect("precedence fixture converts");
        assert!(
            outcome.toml.contains("max_body_bytes = 1048576"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("connect_timeout = \"2s\""),
            "{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("max_body_bytes = 8388608"),
            "{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("connect_timeout = \"9s\""),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn global_connect_timeout_reaches_the_listener_and_invalid_values_do_not() {
        let source = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\n  namespace: ingress-nginx\ndata:\n  proxy-connect-timeout: \"9s\"\n  max-connections: \"2048\"\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: default\nspec:\n  rules:\n    - host: shop.example.test\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n";
        let outcome = convert(Source::Ingress, source).expect("timeouts convert");
        assert!(
            outcome.toml.contains("connect_timeout = \"9s\""),
            "{}",
            outcome.toml
        );
        assert!(outcome.toml.contains("maxconn = 2048"), "{}", outcome.toml);

        let invalid = source.replace("\"9s\"", "\"soon\"");
        let outcome = convert(Source::Ingress, &invalid).expect("invalid timeout is classified");
        assert!(
            outcome.report.contains("segundos enteros"),
            "{}",
            outcome.report
        );
        assert!(
            !outcome.toml.contains("connect_timeout = \"soon\""),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn typed_yaml_and_invalid_values_are_reported_without_invalid_toml() {
        let source =
            std::fs::read_to_string(fixture("ingress-types-i05.yaml")).expect("typed fixture");
        let outcome =
            convert(Source::Ingress, &source).expect("typed manifest is classified, not a panic");
        assert!(
            outcome.report.contains("valor YAML `boolean`"),
            "plain boolean must be named as a YAML type:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("proxy-connect-timeout: ")
                && outcome.report.contains("valor YAML `null`"),
            "null ConfigMap value must be diagnosed:\n{}",
            outcome.report
        );
        assert!(
            outcome
                .report
                .contains("whitelist-source-range: [10.0.0.0/8]")
                && outcome.report.contains("valor YAML `sequence`"),
            "list ConfigMap value must be diagnosed:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("custom-http-errors: {404: 503}")
                && outcome.report.contains("valor YAML `map`"),
            "map ConfigMap value must be diagnosed:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("proxy-read-timeout: true"),
            "typed ConfigMap value must keep its key and value:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("enable-cors: true")
                && outcome.report.contains("valor YAML `boolean`"),
            "typed annotation must be diagnosed:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("proxy-send-timeout: 5m")
                && outcome.report.contains("segundos enteros"),
            "5m must be reviewed for a proxy timeout, not converted to 300s:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("not-a-cidr"),
            "invalid CIDR must be named:\n{}",
            outcome.report
        );
        assert!(
            outcome.toml.contains("max_body_bytes = 1048576"),
            "a quoted body size still converts:\n{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("backend_read_timeout = \"10s\""),
            "a numeric proxy timeout converts:\n{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("response_head_bytes = 16384"),
            "a valid buffer size converts:\n{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("300s"),
            "5m must not become 300s:\n{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("true\n"),
            "typed boolean must not leak into TOML:\n{}",
            outcome.toml
        );
        // The importer's own parse+validate step already ran; assert it explicitly too.
        let file = std::path::Path::new("<typed>");
        let config = crate::parse_str(&outcome.toml, file).expect("generated TOML parses");
        let check = crate::validate::check(&config, &outcome.toml, file);
        assert!(
            check.is_valid(),
            "generated TOML must validate: {:?}",
            check.errors
        );
    }

    #[test]
    fn zero_overflow_and_out_of_range_values_are_reviewed_not_emitted() {
        let source = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\n  namespace: ingress-nginx\ndata:\n  proxy-read-timeout: \"0\"\n  proxy-send-timeout: \"999999999999999999999\"\n  proxy-buffer-size: \"0\"\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: default\nspec:\n  rules:\n    - host: edge.example.test\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n";
        let outcome = convert(Source::Ingress, source).expect("invalid bounds are classified");
        assert!(
            outcome.report.matches("segundos enteros").count() >= 2,
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("fuera de 1024..=1048576"),
            "{}",
            outcome.report
        );
        assert!(
            !outcome.toml.contains("backend_read_timeout"),
            "{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("backend_send_timeout"),
            "{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("response_head_bytes"),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn i06_passthrough_and_udp_are_rejected_with_context_and_tcp_still_converts() {
        let source = std::fs::read_to_string(fixture("ingress-i06.yaml")).expect("i06 fixture");
        let outcome = convert(Source::Ingress, &source).expect("i06 is classified without panic");
        assert!(
            outcome.report.contains("ssl-passthrough: true"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("no enruta TLS por SNI"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("ssl-passthrough: yes"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("valor de ssl-passthrough distinto"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("UDP default/dns:53 no se traduce"),
            "{}",
            outcome.report
        );
        assert!(
            outcome
                .report
                .contains("UDP observability/statsd:8125 no se traduce"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("bad: no-namespace"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.toml.contains("[listener.tcp_9000]"),
            "{}",
            outcome.toml
        );
        assert!(!outcome.toml.contains("mode = \"udp\""), "{}", outcome.toml);
        assert!(
            !outcome.toml.contains("use_backend = \"pass_"),
            "{}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("use_backend = \"invalid_"),
            "{}",
            outcome.toml
        );
        let file = std::path::Path::new("<i06>");
        let config = crate::parse_str(&outcome.toml, file).expect("generated TOML parses");
        let check = crate::validate::check(&config, &outcome.toml, file);
        assert!(
            check.is_valid(),
            "generated TOML must validate: {:?}",
            check.errors
        );
    }

    #[test]
    fn kubectl_list_documents_are_expanded_without_losing_objects() {
        let source = std::fs::read_to_string(fixture("ingress-list.yaml")).expect("list fixture");
        let outcome = convert(Source::Ingress, &source).expect("a Kubernetes List imports");
        assert!(
            outcome.report.contains("list.example.test"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.toml.contains("max_body_bytes = 2097152"),
            "{}",
            outcome.toml
        );
        assert!(!outcome.toml.contains("4194304"), "{}", outcome.toml);
    }

    #[test]
    fn route_override_fixture_keeps_both_routes_independent() {
        let source = std::fs::read_to_string(fixture("ingress-route-overrides.yaml"))
            .expect("route fixture");
        let outcome = convert(Source::Ingress, &source).expect("route overrides import");
        let toml = &outcome.toml;
        assert!(toml.contains("name = \"route.i04.test/fast\""), "{toml}");
        assert!(toml.contains("name = \"route.i04.test/slow\""), "{toml}");
        assert!(toml.contains("connect_timeout = \"1s\""), "{toml}");
        assert!(toml.contains("connect_timeout = \"9s\""), "{toml}");
        assert!(toml.contains("backend_read_timeout = \"2s\""), "{toml}");
        assert!(toml.contains("backend_read_timeout = \"7s\""), "{toml}");
        assert!(toml.contains("backend_send_timeout = \"3s\""), "{toml}");
        assert!(toml.contains("backend_send_timeout = \"8s\""), "{toml}");
        assert!(toml.contains("response_head_bytes = 2048"), "{toml}");
        assert!(toml.contains("response_head_bytes = 4096"), "{toml}");
    }

    #[test]
    fn regex_capture_fixture_emits_path_regex_and_replacement() {
        let source = std::fs::read_to_string(fixture("ingress-regex-capture.yaml"))
            .expect("capture fixture");
        let outcome = convert(Source::Ingress, &source).expect("capture regex imports");
        assert!(
            outcome.toml.contains("path_regex = \"(?i)/api(/|$)(.*)\""),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("path_regex_replace = \"/$2\""),
            "{}",
            outcome.toml
        );
        let file = std::path::Path::new("<capture>");
        let config = crate::parse_str(&outcome.toml, file).expect("generated TOML parses");
        let check = crate::validate::check(&config, &outcome.toml, file);
        assert!(check.is_valid(), "{:?}", check.errors);
    }

    #[test]
    fn zero_body_size_is_reported_as_unlimited() {
        let source = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\n  namespace: ingress-nginx\ndata:\n  proxy-body-size: \"0\"\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: default\nspec:\n  rules:\n    - host: shop.example.test\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 8080\n";
        let outcome = convert(Source::Ingress, source).expect("zero body size converts");
        assert!(outcome.report.contains("ilimitado"), "{}", outcome.report);
        assert!(
            outcome.toml.contains("max_body_bytes = 0") || !outcome.toml.contains("max_body_bytes"),
            "{}",
            outcome.toml
        );
    }
}
