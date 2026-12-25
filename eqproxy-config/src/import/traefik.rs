//! Traefik importer (v0.10.2-b, tasks T-01…T-13).
//!
//! Static configuration is read only for `entryPoints` (the listener surface);
//! providers, ACME resolvers, the API, ping and metrics are control-plane or
//! discovery features and are rejected with their source text. Dynamic
//! configuration (YAML/TOML, or a `docker inspect` label dump) is the routing
//! tree: routers, services and middlewares.
//!
//! Traefik evaluates routers by priority (explicit, else rule length); `EQProxy`
//! is first-match-wins, so routers are sorted by the priority Traefik uses and
//! emitted in that order. References are resolved before emitting anything: a
//! missing middleware or service rejects the route instead of producing a
//! partial rule.

use std::collections::BTreeMap;

use serde_json::Value as Json;

use super::{
    Affinity, Backend, Conv, HeaderCondition, HeaderOp, HealthCheck, ImportError, Listener, Rule,
    Server,
};

const MAX_DNF: usize = 64;

pub(super) fn convert(
    conv: &mut Conv,
    text: &str,
    static_text: Option<&str>,
    labels: bool,
    other: Option<&str>,
) -> Result<(), ImportError> {
    let static_config = match static_text {
        Some(text) => parse_static(conv, text)?,
        None => StaticConfig::default(),
    };
    let (file, docker) = if labels {
        let docker = parse_labels(conv, text, &static_config)?;
        let file = match other {
            Some(text) => Some(parse_dynamic(text)?),
            None => None,
        };
        (file, Some(docker))
    } else {
        let file = Some(parse_dynamic(text)?);
        let docker = match other {
            Some(text) => Some(parse_labels(conv, text, &static_config)?),
            None => None,
        };
        (file, docker)
    };
    convert_dynamic(conv, file.as_ref(), docker.as_ref(), &static_config)
}

// ---------------------------------------------------------------------------
// Generic document parsing (YAML/TOML/JSON all become serde_json::Value)
// ---------------------------------------------------------------------------

fn parse_dynamic(text: &str) -> Result<Json, ImportError> {
    if (text.trim_start().starts_with('{') || text.trim_start().starts_with('['))
        && let Ok(value) = serde_json::from_str::<Json>(text)
    {
        return Ok(value);
    }
    if let Ok(value) = toml::from_str::<toml::Value>(text) {
        return Ok(toml_to_json(value));
    }
    let docs = super::yaml::documents(text).map_err(|err| {
        ImportError::new(format!("Traefik YAML inválido: {err}"))
            .with_location(Some(err.location()))
    })?;
    let Some(first) = docs
        .into_iter()
        .find(|doc| !matches!(doc, super::yaml::Value::Null))
    else {
        return Err(ImportError::new("Traefik: el fichero dinámico está vacío"));
    };
    Ok(yaml_to_json(&first))
}

fn parse_static(conv: &mut Conv, text: &str) -> Result<StaticConfig, ImportError> {
    let value = parse_dynamic(text)?;
    let entry_points = value.get("entryPoints");
    let mut config = StaticConfig::default();
    let Some(entries) = entry_points.and_then(Json::as_object) else {
        // A static file without entryPoints is valid Traefik configuration,
        // but it cannot create listeners; say so instead of inventing them.
        conv.review(
            1,
            "static configuration",
            "static",
            "la configuración estática no declara entryPoints: no hay listeners que EQProxy pueda derivar",
        );
        return Ok(config);
    };
    for (name, entry) in entries {
        let context = format!("entryPoints.{name}");
        let address = entry
            .get("address")
            .and_then(Json::as_str)
            .map(str::trim)
            .filter(|address| !address.is_empty());
        let Some(address) = address else {
            conv.reject(
                1,
                format!("entryPoints.{name}"),
                &context,
                "entryPoint sin `address`: Traefik no puede escuchar sin dirección y EQProxy tampoco la inventa",
            );
            continue;
        };
        let http = entry.get("http");
        let tls = http.and_then(|http| http.get("tls")).is_some();
        let mut middlewares: Vec<String> = Vec::new();
        if let Some(items) = http
            .and_then(|http| http.get("middlewares"))
            .and_then(Json::as_array)
        {
            middlewares.extend(items.iter().filter_map(Json::as_str).map(str::to_owned));
        }
        let transport = entry.get("transport");
        if transport.is_some() {
            conv.review(
                1,
                format!("entryPoints.{name}.transport"),
                &context,
                "transporte de entryPoint (por ejemplo HTTP/3 o proxyProtocol) sin equivalente exacto; revisa el listener de EQProxy",
            );
        }
        config.entry_points.insert(
            name.clone(),
            EntryPoint {
                address: address.to_owned(),
                tls,
                middlewares,
            },
        );
    }
    if let Some(docker) = value
        .get("providers")
        .and_then(|providers| providers.get("docker"))
    {
        config.docker.exposed_by_default = docker
            .get("exposedByDefault")
            .and_then(Json::as_bool)
            .unwrap_or(true);
        config.docker.default_rule = docker
            .get("defaultRule")
            .and_then(Json::as_str)
            .map(str::to_owned);
        config.docker.use_bind_port_ip = docker
            .get("useBindPortIP")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        config.docker.network = docker
            .get("network")
            .and_then(Json::as_str)
            .map(str::to_owned);
    }
    reject_control_plane(conv, &value);
    Ok(config)
}

fn reject_control_plane(conv: &mut Conv, value: &Json) {
    for (key, label) in [
        ("providers", "providers"),
        ("certificatesResolvers", "certificatesResolvers"),
        ("api", "api"),
        ("ping", "ping"),
        ("metrics", "metrics"),
    ] {
        if let Some(section) = value.get(key) {
            let text = compact_json(section);
            conv.reject(
                1,
                format!("{key}: {text}"),
                "static",
                match label {
                    "providers" => {
                        "Traefik descubre configuración en vivo (Docker, Consul, Kubernetes…); este importador es offline y no ejecuta proveedores vivos. Aporta el fichero dinámico o el volcado de etiquetas, no el proveedor"
                    }
                    "certificatesResolvers" => {
                        "ACME/certificados automáticos fuera del alcance (ADR-0044): EQProxy no emite ni renueva certificados"
                    }
                    "api" => "el API de control de Traefik no se importa; EQProxy tiene su propio plano de administración",
                    "ping" => "ping es un endpoint de salud de Traefik; no se traslada",
                    _ => "métricas de Traefik fuera del alcance del importador",
                },
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Static / dynamic shapes
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct StaticConfig {
    entry_points: BTreeMap<String, EntryPoint>,
    docker: DockerSettings,
}

#[derive(Debug, Clone)]
struct DockerSettings {
    exposed_by_default: bool,
    default_rule: Option<String>,
    use_bind_port_ip: bool,
    network: Option<String>,
}

impl Default for DockerSettings {
    fn default() -> Self {
        Self {
            exposed_by_default: true,
            default_rule: None,
            use_bind_port_ip: false,
            network: None,
        }
    }
}

#[derive(Debug, Clone)]
struct EntryPoint {
    address: String,
    tls: bool,
    middlewares: Vec<String>,
}

#[derive(Debug, Clone)]
struct Router {
    name: String,
    provider: &'static str,
    rule: String,
    service: Option<String>,
    middlewares: Vec<String>,
    entry_points: Vec<String>,
    priority: Option<i64>,
    tls: Option<Json>,
    path: String,
}

#[derive(Debug, Clone)]
struct Service {
    name: String,
    servers: Vec<ServerDef>,
    sticky: Option<Json>,
    health_check: Option<Json>,
    pass_host_header: Option<bool>,
    path: String,
}

#[derive(Debug, Clone)]
struct ServerDef {
    url: String,
    weight: u32,
    path: String,
}

#[derive(Debug, Clone)]
struct Middleware {
    name: String,
    kind: String,
    body: Json,
    path: String,
}

#[allow(clippy::too_many_lines)]
fn convert_dynamic(
    conv: &mut Conv,
    file: Option<&Json>,
    docker: Option<&Json>,
    static_config: &StaticConfig,
) -> Result<(), ImportError> {
    let mut routers = Vec::new();
    let mut services = BTreeMap::new();
    let mut middlewares = BTreeMap::new();
    for (root, provider) in [(file, "file"), (docker, "docker")] {
        let Some(root) = root else { continue };
        let Some(http) = root.get("http") else {
            if provider == "file" {
                if root.get("tcp").is_some() {
                    conv.reject(1, "tcp", "dynamic", "el enrutado TCP de Traefik no tiene equivalente en esta rebanada de EQProxy; solo se importa HTTP/HTTPS");
                }
                if root.get("udp").is_some() {
                    conv.reject(1, "udp", "dynamic", "el enrutado UDP no tiene equivalente");
                }
            }
            continue;
        };
        routers.extend(parse_routers(conv, http, provider));
        for (name, service) in parse_services(conv, http) {
            services.insert(format!("{provider}/{name}"), service);
        }
        for (name, middleware) in parse_middlewares(conv, http) {
            middlewares.insert(format!("{provider}/{name}"), middleware);
        }
    }

    if routers.is_empty() {
        conv.review(1, "http.routers", "dynamic", "no hay routers que importar");
    }
    // T-05: Traefik priority = explicit priority, else rule length, higher first.
    for router in &mut routers {
        router.priority = Some(
            router
                .priority
                .unwrap_or_else(|| i64::try_from(router.rule.chars().count()).unwrap_or(i64::MAX)),
        );
    }
    routers.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    for pair in routers.windows(2) {
        if pair[0].priority == pair[1].priority {
            conv.review(
                1,
                format!("{} / {}", pair[0].name, pair[1].name),
                "http.routers",
                "dos routers empatan en prioridad; Traefik 3 no garantiza un orden entre ellos y el orden de emisión de EQProxy desempata por nombre: revisa el solape",
            );
        }
    }

    // Listeners come from entryPoints only: no static file, no address.
    let entry_names: Vec<String> = if static_config.entry_points.is_empty() {
        Vec::new()
    } else {
        static_config.entry_points.keys().cloned().collect()
    };
    if entry_names.is_empty() {
        conv.reject(
            routers.len().max(1),
            "entryPoints",
            "static",
            "falta la configuración estática con entryPoints: sin dirección de escucha no se emite ningún listener (no se inventa :80/:443)",
        );
        return Ok(());
    }
    let mut failures: Vec<String> = Vec::new();
    for entry_name in &entry_names {
        let Some(entry) = static_config.entry_points.get(entry_name) else {
            continue;
        };
        let context = format!("entryPoints.{entry_name}");
        if entry.tls {
            // A TLS entrypoint is refused, not merely reviewed: the listener
            // is not emitted, so leaving it as a review would exit 0 while a
            // whole listener is missing. The operator declares cert/key in a
            // listener of their own.
            conv.reject(
                1,
                format!("entryPoints.{entry_name}.http.tls"),
                &context,
                "entryPoint TLS: EQProxy necesita cert/key explícitos y no emite listeners en claro para un entrypoint que Traefik sirve por HTTPS; el listener no se emite (C-10/T-10)",
            );
            continue;
        }
        let Some(listen) = parse_address(&entry.address) else {
            conv.reject(
                1,
                format!("entryPoints.{entry_name}.address"),
                &context,
                format!(
                    "dirección de entryPoint no soportada: `{}` (se espera :puerto, ip:puerto o [v6]:puerto)",
                    entry.address
                ),
            );
            continue;
        };
        let selected: Vec<&Router> = routers
            .iter()
            .filter(|router| {
                router.entry_points.is_empty()
                    || router.entry_points.iter().any(|name| name == entry_name)
            })
            .collect();
        if selected.is_empty() {
            conv.review(
                1,
                format!("entryPoints.{entry_name}"),
                &context,
                "entryPoint sin routers asociados: no se emite listener vacío",
            );
            continue;
        }
        let mut listener = Listener {
            listen,
            mode: "http".to_owned(),
            maxconn: 1024,
            default_response: Some((404, "text/plain".to_owned(), String::new())),
            ..Listener::default()
        };
        for router in selected {
            match build_router(conv, router, entry, &services, &middlewares, &mut listener) {
                Ok(()) => {}
                Err(reason) => {
                    failures.push(reason.clone());
                    conv.reject(1, format!("routers.{}", router.name), &router.path, reason);
                }
            }
        }
        if listener.rules.is_empty() {
            conv.review(
                1,
                format!("entryPoints.{entry_name}"),
                &context,
                "ningún router de este entryPoint se pudo representar sin aproximación; no se emite un listener parcial",
            );
            continue;
        }
        let name = conv.free_listener_name(&format!("traefik_{entry_name}"));
        conv.add_listener(name, listener);
    }
    if conv.listeners.is_empty()
        && let Some(reason) = failures.first()
    {
        return Err(ImportError::new(format!(
            "ningún listener de Traefik pudo emitirse sin aproximación: {reason}"
        )));
    }
    Ok(())
}

fn parse_routers(conv: &mut Conv, http: &Json, provider: &'static str) -> Vec<Router> {
    let Some(routers) = http.get("routers").and_then(Json::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name, value) in routers {
        let path = format!("http.routers.{name}");
        let context = path.clone();
        let Some(rule) = value.get("rule").and_then(Json::as_str) else {
            conv.reject(
                1,
                format!("routers.{name}"),
                &context,
                "router sin `rule`: no se inventa una regla",
            );
            continue;
        };
        let entry_points = string_list(value.get("entryPoints"));
        let service = value
            .get("service")
            .and_then(Json::as_str)
            .map(str::to_owned);
        let middlewares = string_list(value.get("middlewares"));
        let priority = value.get("priority").and_then(Json::as_i64);
        let tls = value.get("tls").cloned();
        out.push(Router {
            name: name.clone(),
            provider,
            rule: rule.to_owned(),
            service,
            middlewares,
            entry_points,
            priority,
            tls,
            path,
        });
    }
    out
}

fn parse_services(conv: &mut Conv, http: &Json) -> BTreeMap<String, Service> {
    let mut out = BTreeMap::new();
    let Some(services) = http.get("services").and_then(Json::as_object) else {
        return out;
    };
    for (name, value) in services {
        let path = format!("http.services.{name}");
        let Some(lb) = value.get("loadBalancer") else {
            conv.review(
                1,
                format!("services.{name}"),
                &path,
                "servicio que no es loadBalancer (weighted/mirroring/failover): fuera de esta rebanada; revisa cómo repartir el tráfico",
            );
            continue;
        };
        let mut servers = Vec::new();
        for (index, server) in lb
            .get("servers")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let Some(url) = server.get("url").and_then(Json::as_str) else {
                conv.reject(
                    1,
                    format!("services.{name}.loadBalancer.servers[{index}]"),
                    &path,
                    "servidor sin `url`: Traefik no puede enrutar a un backend sin dirección y EQProxy no la inventa",
                );
                continue;
            };
            let weight = server
                .get("weight")
                .and_then(Json::as_u64)
                .and_then(|w| u32::try_from(w).ok())
                .unwrap_or(1);
            servers.push(ServerDef {
                url: url.to_owned(),
                weight,
                path: format!("{path}.loadBalancer.servers[{index}]"),
            });
        }
        if servers.is_empty() {
            conv.reject(
                1,
                format!("services.{name}"),
                &path,
                "loadBalancer sin servidores: una ruta a este servicio no tendría backend",
            );
            continue;
        }
        out.insert(
            name.clone(),
            Service {
                name: name.clone(),
                servers,
                sticky: lb.get("sticky").cloned(),
                health_check: lb.get("healthCheck").cloned(),
                pass_host_header: lb.get("passHostHeader").and_then(Json::as_bool),
                path,
            },
        );
    }
    out
}

fn parse_middlewares(conv: &mut Conv, http: &Json) -> BTreeMap<String, Middleware> {
    let mut out = BTreeMap::new();
    let Some(middlewares) = http.get("middlewares").and_then(Json::as_object) else {
        return out;
    };
    for (name, value) in middlewares {
        let path = format!("http.middlewares.{name}");
        let Some(object) = value.as_object() else {
            conv.reject(
                1,
                format!("middlewares.{name}"),
                &path,
                "middleware que no es un objeto",
            );
            continue;
        };
        let Some((kind, body)) = object.iter().next() else {
            conv.reject(1, format!("middlewares.{name}"), &path, "middleware vacío");
            continue;
        };
        let kind = canonical_middleware_kind(kind);
        out.insert(
            name.clone(),
            Middleware {
                name: name.clone(),
                kind,
                body: body.clone(),
                path,
            },
        );
    }
    out
}

// ---------------------------------------------------------------------------
// Router build: rules, references and middleware chain
// ---------------------------------------------------------------------------

fn build_router(
    conv: &mut Conv,
    router: &Router,
    entry: &EntryPoint,
    services: &BTreeMap<String, Service>,
    middlewares: &BTreeMap<String, Middleware>,
    listener: &mut Listener,
) -> Result<(), String> {
    let expression = parse_rule(&router.rule)
        .map_err(|err| format!("regla de router inválida `{}`: {err}", router.rule))?;
    let conjunctions = to_dnf(&expression);
    if conjunctions.len() > MAX_DNF {
        return Err(format!(
            "la regla `{}` expande a {} combinaciones (máximo {MAX_DNF}); no se emite una ruta más amplia",
            router.rule,
            conjunctions.len()
        ));
    }
    let service_name = router
        .service
        .as_deref()
        .ok_or_else(|| "router sin `service`: no se emite una ruta sin backend".to_owned())?;
    let service_key = provider_key(service_name, router.provider);
    let service = services
        .get(&service_key)
        .ok_or_else(|| {
            format!(
                "servicio `{service_name}` no encontrado entre los datos aportados ({}); la ruta no se emite",
                router.path
            )
        })?;
    let mut chain: Vec<&Middleware> = Vec::new();
    for reference in entry.middlewares.iter().chain(router.middlewares.iter()) {
        let key = provider_key(reference, router.provider);
        let Some(middleware) = middlewares.get(&key) else {
            return Err(format!(
                "middleware `{reference}` no encontrado (referenciado por {}); Traefik lo ignoraría y serviría una ruta distinta, EQProxy no emite la ruta",
                router.path
            ));
        };
        chain.push(middleware);
    }
    let backend_name = conv.free_backend_name(&format!("traefik_{}", service.name));
    let backend = build_backend(conv, service, &backend_name)?;
    let plans = build_chain(conv, router, &chain, &backend_name)?;
    let tls_classified = classify_router_tls(conv, router);
    if !tls_classified {
        return Err(format!(
            "router `{}` usa TLS que no puede representarse sin certificado; no se emite en claro",
            router.name
        ));
    }
    conv.add_backend(backend_name.clone(), backend);
    for (index, conjunction) in conjunctions.iter().enumerate() {
        for mut plan in plans.iter().cloned() {
            let mut rule = Rule {
                name: format!("{}_r{}_{}", sanitize(&router.name), index, plan.index),
                use_backend: Some(backend_name.clone()),
                ..Rule::default()
            };
            apply_conjunction(&mut rule, conjunction)?;
            if rule.rewrite_prefix.is_some() && rule.path_prefix.is_none() {
                return Err(format!(
                    "middleware de prefijo en `{}` sin PathPrefix que reescribir: EQProxy necesita el prefijo en la regla; no se emite",
                    router.name
                ));
            }
            rule.set_headers = plan.set_headers;
            rule.response_headers = plan.response_headers;
            rule.rate_limit = plan.rate_limit;
            rule.rewrite_prefix = plan.rewrite_prefix;
            rule.redirect = plan.redirect;
            rule.ip.append(&mut plan.ip);
            listener.rules.push(rule);
        }
    }
    conv.done(
        conjunctions.len(),
        format!("routers.{}", router.name),
        &router.path,
        format!(
            "regla `{}` con prioridad {}; servicio `{}` ({} servidor(es)); cadena de {} middleware(s)",
            router.rule,
            router.priority.unwrap_or_default(),
            service.name,
            service.servers.len(),
            chain.len()
        ),
    );
    Ok(())
}

#[derive(Default, Clone)]
struct ChainPlan {
    index: usize,
    set_headers: Vec<HeaderOp>,
    response_headers: Vec<HeaderOp>,
    rate_limit: Option<(u32, String, Option<u32>)>,
    rewrite_prefix: Option<String>,
    redirect: Option<(Option<u16>, String)>,
    ip: Vec<String>,
}

fn build_backend(conv: &mut Conv, service: &Service, _name: &str) -> Result<Backend, String> {
    let mut backend = Backend {
        balance: "roundrobin".to_owned(),
        ..Backend::default()
    };
    for server in &service.servers {
        let Some((scheme, host_port)) = split_url(&server.url) else {
            return Err(format!(
                "URL de servidor no soportada `{}` ({}); se espera scheme://host:port",
                server.url, server.path
            ));
        };
        if scheme == "https" {
            conv.review(
                usize::try_from(server.weight.min(1)).unwrap_or(1),
                format!("servers.url {}", server.url),
                &server.path,
                "backend HTTPS: EQProxy verifica el certificado por nombre; revisa CA/SNI del backend",
            );
        } else if scheme != "http" {
            return Err(format!(
                "esquema de servidor `{scheme}` no soportado ({}); solo http/https",
                server.path
            ));
        }
        backend.servers.push(Server {
            addr: host_port,
            weight: server.weight,
            ..Server::default()
        });
    }
    if let Some(health) = &service.health_check {
        let mut check = HealthCheck {
            interval: "2s".to_owned(),
            timeout: "1s".to_owned(),
            fall: 3,
            rise: 2,
            kind: Some("http"),
            ..HealthCheck::default()
        };
        if let Some(path) = health.get("path").and_then(Json::as_str) {
            check.http_path = Some(path.to_owned());
        }
        if let Some(interval) = health.get("interval").and_then(Json::as_str) {
            interval.clone_into(&mut check.interval);
        }
        if let Some(timeout) = health.get("timeout").and_then(Json::as_str) {
            timeout.clone_into(&mut check.timeout);
        }
        if let Some(hostname) = health.get("hostname").and_then(Json::as_str) {
            check.http_host = Some(hostname.to_owned());
        }
        backend.health_check = Some(check);
    }
    if let Some(sticky) = &service.sticky {
        let cookie = sticky.get("cookie");
        let name = cookie
            .and_then(|cookie| cookie.get("name"))
            .and_then(Json::as_str)
            .unwrap_or("eqproxy_affinity");
        let mut attributes_review = false;
        if let Some(cookie) = cookie {
            for key in ["secure", "httpOnly", "sameSite"] {
                if cookie.get(key).is_some() {
                    attributes_review = true;
                }
            }
        }
        backend.affinity = Some(Affinity {
            mode: "cookie".to_owned(),
            cookie: Some(name.to_owned()),
        });
        if attributes_review {
            conv.review(
                1,
                format!("services.{}.loadBalancer.sticky", service.name),
                &service.path,
                "la cookie de afinidad se traduce por nombre; secure/httpOnly/sameSite no tienen campo equivalente en EQProxy: revisa los atributos",
            );
        } else {
            conv.done(
                1,
                format!("services.{}.loadBalancer.sticky", service.name),
                &service.path,
                format!("afinidad por cookie `{name}`"),
            );
        }
    }
    if service.pass_host_header == Some(false) {
        conv.review(
            1,
            format!("services.{}.loadBalancer.passHostHeader", service.name),
            &service.path,
            "passHostHeader=false reescribe el Host al del servidor; EQProxy no tiene ese interruptor: revisa si el backend depende del Host",
        );
    }
    Ok(backend)
}

#[allow(clippy::too_many_lines)]
fn build_chain(
    conv: &mut Conv,
    router: &Router,
    chain: &[&Middleware],
    backend: &str,
) -> Result<Vec<ChainPlan>, String> {
    let _ = backend;
    let mut plans = vec![ChainPlan::default()];
    let mut headers_seen = 0;
    let mut rewrite_seen = 0;
    let mut redirect_seen = 0;
    for middleware in chain {
        let mut plan = ChainPlan {
            index: plans[0].index,
            ..ChainPlan::default()
        };
        match middleware.kind.as_str() {
            "stripPrefix" | "addPrefix" => {
                rewrite_seen += 1;
                if rewrite_seen > 1 {
                    return Err(format!(
                        "cadena con más de una reescritura de prefijo ({}); EQProxy solo expresa una por regla y no se aproxima",
                        middleware.path
                    ));
                }
                let prefix = if middleware.kind == "stripPrefix" {
                    let Some(_prefix) =
                        first_string(middleware.body.get("prefixes")).or_else(|| {
                            middleware
                                .body
                                .get("prefix")
                                .and_then(Json::as_str)
                                .map(str::to_owned)
                        })
                    else {
                        return Err(format!("stripPrefix sin `prefixes` ({})", middleware.path));
                    };
                    String::new()
                } else {
                    let Some(prefix) = middleware.body.get("prefix").and_then(Json::as_str) else {
                        return Err(format!("addPrefix sin `prefix` ({})", middleware.path));
                    };
                    prefix.to_owned()
                };
                plan.rewrite_prefix = Some(prefix);
                conv.done(
                    1,
                    format!("middlewares.{}.{}", middleware.name, middleware.kind),
                    &middleware.path,
                    "reescritura de prefijo del router (stripPrefix/addPrefix)",
                );
            }
            "headers" => {
                headers_seen += 1;
                collect_headers(conv, middleware, &mut plan)?;
            }
            "compress" => {
                conv.review(
                    1,
                    format!("middlewares.{}.compress", middleware.name),
                    &middleware.path,
                    "compresión por router: EQProxy la configura solo por listener; si todo el listener la comparte se activa, si no se revisa",
                );
            }
            "rateLimit" => {
                let average = middleware
                    .body
                    .get("average")
                    .and_then(Json::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                let Some(average) = average else {
                    return Err(format!(
                        "rateLimit sin `average` válido ({})",
                        middleware.path
                    ));
                };
                let burst = middleware
                    .body
                    .get("burst")
                    .and_then(Json::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                let period = middleware
                    .body
                    .get("period")
                    .and_then(Json::as_str)
                    .unwrap_or("1s");
                let per = match period {
                    "1s" => "1s",
                    "1m" => "60s",
                    "1h" => "3600s",
                    other => {
                        return Err(format!(
                            "rateLimit period `{other}` ({}) sin equivalente exacto en EQProxy (1s/1m/1h)",
                            middleware.path
                        ));
                    }
                };
                plan.rate_limit = Some((average, per.to_owned(), burst));
                conv.done(
                    1,
                    format!("middlewares.{}.rateLimit", middleware.name),
                    &middleware.path,
                    format!("límite {average} peticiones por {per}, burst {burst:?}"),
                );
            }
            "ipAllowList" => {
                let ip_strategy = middleware.body.get("ipStrategy");
                if ip_strategy.is_some() {
                    conv.review(
                        1,
                        format!("middlewares.{}.ipAllowList.ipStrategy", middleware.name),
                        &middleware.path,
                        "ipStrategy (depth/remoteAddr/header) cambia qué IP se compara; EQProxy usa la IP de la conexión. No se aproxima",
                    );
                }
                let ranges = string_list(middleware.body.get("sourceRange"));
                if ranges.is_empty() {
                    return Err(format!("ipAllowList sin sourceRange ({})", middleware.path));
                }
                if ranges.iter().any(|range| {
                    range.contains(' ')
                        || range.contains('/')
                        || range.parse::<std::net::IpAddr>().is_ok()
                }) {
                    plan.ip = ranges;
                    conv.done(
                        1,
                        format!("middlewares.{}.ipAllowList", middleware.name),
                        &middleware.path,
                        "lista de IP/CIDR de origen sobre la IP de conexión",
                    );
                } else {
                    return Err(format!(
                        "ipAllowList con rangos no interpretables ({})",
                        middleware.path
                    ));
                }
            }
            "redirectScheme" => {
                redirect_seen += 1;
                if redirect_seen > 1 {
                    return Err(format!(
                        "más de una redirección en la cadena ({})",
                        middleware.path
                    ));
                }
                let scheme = middleware
                    .body
                    .get("scheme")
                    .and_then(Json::as_str)
                    .unwrap_or("https");
                let port = middleware.body.get("port").and_then(Json::as_str);
                let code = middleware
                    .body
                    .get("permanent")
                    .and_then(Json::as_bool)
                    .map_or(302, |permanent| if permanent { 301 } else { 302 });
                let location = match port {
                    Some(port) => format!("{scheme}://$host:{port}$request_uri"),
                    None => format!("{scheme}://$host$request_uri"),
                };
                plan.redirect = Some((Some(code), location));
                conv.done(
                    1,
                    format!("middlewares.{}.redirectScheme", middleware.name),
                    &middleware.path,
                    "redirección de esquema con $host/$request_uri",
                );
            }
            "redirectRegex" | "replacePathRegex" | "replacePath" | "errors" | "retry"
            | "circuitBreaker" => {
                conv.review(
                    1,
                    format!("middlewares.{}.{}", middleware.name, middleware.kind),
                    &middleware.path,
                    match middleware.kind.as_str() {
                        "retry" => "EQProxy no reintenta la petición completa con el mismo contrato; no se aproxima",
                        "circuitBreaker" => "EQProxy no tiene cortacircuitos por router; no se aproxima",
                        "errors" => "las páginas de error de Traefik dependen de servicios/middlewares de error; EQProxy tiene error_pages estáticos: revisa",
                        "replacePath" => "sustitución del path completo sin patrón expresable como prefijo de EQProxy: revisa",
                        _ => "regex de Traefik/Go con capturas o sustitución: no se acepta como equivalente a la sintaxis de EQProxy sin comprobar patrón y reemplazo",
                    },
                );
            }
            other => {
                return Err(format!(
                    "middleware `{other}` ({}) no soportado en esta cadena; no se emite la ruta",
                    middleware.path
                ));
            }
        }
        // Merge headers across two `headers` middlewares (T-07): later values
        // win on the same name, and different names are both kept.
        merge_plan(&mut plans[0], plan);
        plans[0].index += 1;
    }
    if headers_seen > 1 {
        conv.info(
            1,
            "headers fusionados",
            &router.path,
            format!(
                "{headers_seen} middlewares `headers` del router fusionados: se conservan las claves distintas y la última gana en conflicto; el informe lo registra (T-07)"
            ),
        );
    }
    Ok(plans)
}

fn merge_plan(target: &mut ChainPlan, source: ChainPlan) {
    for header in source.set_headers {
        merge_header(&mut target.set_headers, header);
    }
    for header in source.response_headers {
        merge_header(&mut target.response_headers, header);
    }
    if source.rate_limit.is_some() {
        target.rate_limit = source.rate_limit;
    }
    if source.rewrite_prefix.is_some() {
        target.rewrite_prefix = source.rewrite_prefix;
    }
    if source.redirect.is_some() {
        target.redirect = source.redirect;
    }
    target.ip.extend(source.ip);
}

fn merge_header(headers: &mut Vec<HeaderOp>, header: HeaderOp) {
    if let Some(existing) = headers
        .iter_mut()
        .find(|existing| existing.name.eq_ignore_ascii_case(&header.name))
    {
        existing.value = header.value;
    } else {
        headers.push(header);
    }
}

fn collect_headers(
    conv: &mut Conv,
    middleware: &Middleware,
    plan: &mut ChainPlan,
) -> Result<(), String> {
    let Some(body) = middleware.body.as_object() else {
        return Err(format!("headers sin objeto ({})", middleware.path));
    };
    for (key, value) in body {
        match key.as_str() {
            "customRequestHeaders" => {
                collect_header_map(conv, middleware, value, &mut plan.set_headers, "petición")?;
            }
            "customResponseHeaders" => collect_header_map(
                conv,
                middleware,
                value,
                &mut plan.response_headers,
                "respuesta",
            )?,
            "sslRedirect"
            | "stsSeconds"
            | "stsIncludeSubdomains"
            | "stsPreload"
            | "forceSTSHeader"
            | "frameDeny"
            | "contentTypeNosniff"
            | "browserXssFilter"
            | "contentSecurityPolicy"
            | "referrerPolicy"
            | "permissionsPolicy"
            | "isDevelopment"
            | "accessControlAllowOriginList"
            | "accessControlAllowMethods"
            | "accessControlAllowHeaders"
            | "accessControlExposeHeaders"
            | "accessControlAllowCredentials"
            | "accessControlMaxAge"
            | "addVaryHeader"
            | "allowedHosts"
            | "hostsProxyHeaders"
            | "customFrameOptionsValue" => {
                conv.review(
                    1,
                    format!("middlewares.{}.headers.{key}", middleware.name),
                    &middleware.path,
                    "subopción de headers de Traefik sin campo equivalente exacto en EQProxy; revisa el efecto",
                );
            }
            other => {
                conv.review(
                    1,
                    format!("middlewares.{}.headers.{other}", middleware.name),
                    &middleware.path,
                    "subopción de headers desconocida para esta versión de referencia; no se aproxima",
                );
            }
        }
    }
    Ok(())
}

fn collect_header_map(
    conv: &mut Conv,
    middleware: &Middleware,
    value: &Json,
    out: &mut Vec<HeaderOp>,
    direction: &str,
) -> Result<(), String> {
    let Some(map) = value.as_object() else {
        return Err(format!(
            "headers.{direction} no es un mapa ({})",
            middleware.path
        ));
    };
    for (name, value) in map {
        let Some(text) = value.as_str() else {
            return Err(format!(
                "valor de cabecera `{name}` no es texto ({})",
                middleware.path
            ));
        };
        out.push(HeaderOp {
            name: name.clone(),
            value: text.to_owned(),
        });
    }
    conv.done(
        1,
        format!("middlewares.{}.headers", middleware.name),
        &middleware.path,
        format!("cabeceras de {direction}"),
    );
    Ok(())
}

fn classify_router_tls(conv: &mut Conv, router: &Router) -> bool {
    let Some(tls) = &router.tls else {
        return true;
    };
    if let Some(resolver) = tls.get("certResolver").and_then(Json::as_str) {
        conv.reject(
            1,
            format!("routers.{}.tls.certResolver", router.name),
            &router.path,
            format!("certResolver `{resolver}`: ACME/certificados automáticos fuera del alcance (ADR-0044); la ruta no se emite"),
        );
        return false;
    }
    if let Some(certificates) = tls.get("certificates") {
        let _ = certificates;
        conv.review(
            1,
            format!("routers.{}.tls.certificates", router.name),
            &router.path,
            "certificados por fichero: las rutas no se copian; declara cert/key en el listener de EQProxy (T-10)",
        );
        return false;
    }
    for key in ["domains", "options"] {
        if tls.get(key).is_some() {
            conv.review(
                1,
                format!("routers.{}.tls.{key}", router.name),
                &router.path,
                "TLS de Traefik sin equivalente exacto; revisa dominios/opciones antes de migrar",
            );
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Rules: parser and translation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Expr {
    Match(Match),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

#[derive(Debug, Clone)]
enum Match {
    Host(Vec<String>),
    HostRegexp,
    Path(Vec<String>),
    PathPrefix(Vec<String>),
    Method(Vec<String>),
    Headers(Vec<(String, String)>),
    Query,
    ClientIp(Vec<String>),
}

#[derive(Debug, Clone, Default)]
struct Conjunction {
    hosts: Vec<String>,
    paths: Vec<String>,
    prefixes: Vec<String>,
    methods: Vec<String>,
    headers: Vec<(String, String)>,
    ips: Vec<String>,
    reviews: Vec<String>,
}

fn parse_rule(input: &str) -> Result<Expr, String> {
    let mut parser = RuleParser {
        bytes: input.as_bytes(),
        position: 0,
    };
    let expression = parser.expression()?;
    parser.skip_ws();
    if parser.position != parser.bytes.len() {
        return Err(format!(
            "texto sobrante en la regla: `{}`",
            &input[parser.position..]
        ));
    }
    Ok(expression)
}

struct RuleParser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl RuleParser<'_> {
    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.position)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.position += 1;
        }
    }

    fn peek(&mut self, text: &str) -> bool {
        self.skip_ws();
        self.bytes[self.position..].starts_with(text.as_bytes())
    }

    fn consume(&mut self, text: &str) -> bool {
        if self.peek(text) {
            self.position += text.len();
            true
        } else {
            false
        }
    }

    fn expression(&mut self) -> Result<Expr, String> {
        let mut items = vec![self.term()?];
        while self.consume("||") {
            items.push(self.term()?);
        }
        Ok(if items.len() == 1 {
            items.remove(0)
        } else {
            Expr::Or(items)
        })
    }

    fn term(&mut self) -> Result<Expr, String> {
        let mut items = vec![self.factor()?];
        while self.consume("&&") {
            items.push(self.factor()?);
        }
        Ok(if items.len() == 1 {
            items.remove(0)
        } else {
            Expr::And(items)
        })
    }

    fn factor(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        if self.consume("(") {
            let inner = self.expression()?;
            if !self.consume(")") {
                return Err("paréntesis sin cerrar".to_owned());
            }
            return Ok(inner);
        }
        let start = self.position;
        while self
            .bytes
            .get(self.position)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            self.position += 1;
        }
        let name = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| "nombre de matcher no UTF-8".to_owned())?
            .to_owned();
        if name.is_empty() {
            return Err(format!(
                "se esperaba un matcher en `{}`",
                String::from_utf8_lossy(&self.bytes[self.position..])
            ));
        }
        if !self.consume("(") {
            return Err(format!("`{name}` sin paréntesis de argumentos"));
        }
        let mut args = Vec::new();
        loop {
            self.skip_ws();
            if self.consume(")") {
                break;
            }
            let value = self.argument()?;
            args.push(value);
            self.skip_ws();
            if self.consume(",") {
                continue;
            }
            if !self.consume(")") {
                return Err(format!("argumentos de `{name}` sin cerrar"));
            }
            break;
        }
        match name.as_str() {
            "Host" => Ok(Expr::Match(Match::Host(args))),
            "HostRegexp" => Ok(Expr::Match(Match::HostRegexp)),
            "Path" => Ok(Expr::Match(Match::Path(args))),
            "PathPrefix" => Ok(Expr::Match(Match::PathPrefix(args))),
            "Method" => Ok(Expr::Match(Match::Method(args))),
            "ClientIP" => Ok(Expr::Match(Match::ClientIp(args))),
            "Headers" | "Header" => {
                if args.len() % 2 != 0 {
                    return Err(format!("`{name}` espera pares clave,valor"));
                }
                let mut pairs = Vec::new();
                let mut iter = args.into_iter();
                while let (Some(key), Some(value)) = (iter.next(), iter.next()) {
                    pairs.push((key, value));
                }
                Ok(Expr::Match(Match::Headers(pairs)))
            }
            "Query" => Ok(Expr::Match(Match::Query)),
            other => Err(format!("matcher `{other}` fuera del alcance de T-04")),
        }
    }

    fn argument(&mut self) -> Result<String, String> {
        self.skip_ws();
        let Some(&first) = self.bytes.get(self.position) else {
            return Err("argumento ausente".to_owned());
        };
        if first == b'`' || first == b'"' {
            let quote = first;
            self.position += 1;
            let mut out = Vec::new();
            while let Some(&byte) = self.bytes.get(self.position) {
                self.position += 1;
                if byte == b'\\' {
                    if let Some(&next) = self.bytes.get(self.position) {
                        out.push(next);
                        self.position += 1;
                        continue;
                    }
                    return Err("escape incompleto".to_owned());
                }
                if byte == quote {
                    return String::from_utf8(out).map_err(|_| "argumento no UTF-8".to_owned());
                }
                out.push(byte);
            }
            return Err("argumento entrecomillado sin cerrar".to_owned());
        }
        let start = self.position;
        while let Some(&byte) = self.bytes.get(self.position) {
            if byte == b',' || byte == b')' {
                break;
            }
            self.position += 1;
        }
        let value = String::from_utf8_lossy(&self.bytes[start..self.position])
            .trim()
            .to_owned();
        if value.is_empty() {
            return Err("argumento vacío".to_owned());
        }
        Ok(value)
    }
}

fn to_dnf(expression: &Expr) -> Vec<Conjunction> {
    match expression {
        Expr::Match(m) => conjunction_variants(m),
        Expr::And(items) => {
            let mut result = vec![Conjunction::default()];
            for item in items {
                let next = to_dnf(item);
                let mut combined = Vec::new();
                for left in &result {
                    for right in &next {
                        let mut merged = left.clone();
                        merged.hosts.extend(right.hosts.clone());
                        merged.paths.extend(right.paths.clone());
                        merged.prefixes.extend(right.prefixes.clone());
                        merged.methods.extend(right.methods.clone());
                        merged.headers.extend(right.headers.clone());
                        merged.ips.extend(right.ips.clone());
                        merged.reviews.extend(right.reviews.clone());
                        combined.push(merged);
                    }
                }
                result = combined;
            }
            result
        }
        Expr::Or(items) => items.iter().flat_map(to_dnf).collect(),
    }
}

fn conjunction_variants(m: &Match) -> Vec<Conjunction> {
    let values = match m {
        Match::Host(values)
        | Match::Method(values)
        | Match::ClientIp(values)
        | Match::Path(values)
        | Match::PathPrefix(values) => Some(values),
        _ => None,
    };
    let Some(values) = values else {
        return vec![conjunction_from(m)];
    };
    values
        .iter()
        .map(|value| {
            let mut conjunction = Conjunction::default();
            match m {
                Match::Host(_) => conjunction.hosts = vec![value.clone()],
                Match::Method(_) => conjunction.methods = vec![value.clone()],
                Match::ClientIp(_) => conjunction.ips = vec![value.clone()],
                Match::Path(_) => conjunction.paths = vec![value.clone()],
                Match::PathPrefix(_) => conjunction.prefixes = vec![value.clone()],
                _ => {}
            }
            conjunction
        })
        .collect()
}

fn conjunction_from(m: &Match) -> Conjunction {
    let mut conjunction = Conjunction::default();
    match m {
        Match::Host(values) => conjunction.hosts.clone_from(values),
        Match::HostRegexp => {
            conjunction
                .reviews
                .push("HostRegexp: EQProxy tiene host_regex pero la semántica de regex Go no se acepta como equivalente sin probar el patrón".to_owned());
        }
        Match::Path(values) => conjunction.paths.clone_from(values),
        Match::PathPrefix(values) => conjunction.prefixes.clone_from(values),
        Match::Method(values) => conjunction.methods.clone_from(values),
        Match::Headers(pairs) => conjunction.headers.extend(
            pairs
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        ),
        Match::Query => conjunction
            .reviews
            .push("Query: EQProxy no expresa condiciones de query en el esquema v1".to_owned()),
        Match::ClientIp(values) => conjunction.ips.clone_from(values),
    }
    conjunction
}

fn apply_conjunction(rule: &mut Rule, conjunction: &Conjunction) -> Result<(), String> {
    if !conjunction.reviews.is_empty() {
        return Err(conjunction.reviews.join("; "));
    }
    if conjunction.hosts.len() == 1 {
        rule.host = Some(conjunction.hosts[0].clone());
    } else if conjunction.hosts.len() > 1 {
        return Err("varios Host en conjunción: EQProxy solo expresa un host por regla".to_owned());
    }
    if conjunction.paths.len() == 1 {
        rule.path = Some(conjunction.paths[0].clone());
    } else if conjunction.paths.len() > 1 {
        return Err("varios Path en conjunción".to_owned());
    }
    if conjunction.prefixes.len() == 1 {
        rule.path_prefix = Some(conjunction.prefixes[0].clone());
    } else if conjunction.prefixes.len() > 1 {
        return Err("varios PathPrefix en conjunción".to_owned());
    }
    rule.methods.clone_from(&conjunction.methods);
    rule.headers = conjunction
        .headers
        .iter()
        .map(|(name, value)| HeaderCondition {
            name: name.clone(),
            exact: Some(value.clone()),
            ..HeaderCondition::default()
        })
        .collect();
    rule.ip.clone_from(&conjunction.ips);
    Ok(())
}

// ---------------------------------------------------------------------------
// T-11: Docker labels from a real `docker inspect` dump
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn parse_labels(
    conv: &mut Conv,
    text: &str,
    static_config: &StaticConfig,
) -> Result<Json, ImportError> {
    let value: Json = serde_json::from_str(text).map_err(|err| {
        let line = err.line();
        let column = err.column();
        let error = ImportError::new(format!(
            "Traefik labels: JSON de docker inspect inválido: {err}"
        ));
        if line > 0 {
            error.at(line, Some(column))
        } else {
            error
        }
    })?;
    let container = if let Some(items) = value.as_array() {
        items.first().ok_or_else(|| {
            ImportError::new("Traefik labels: el array de docker inspect está vacío")
        })?
    } else {
        &value
    };
    let labels = container
        .get("Config")
        .and_then(|config| config.get("Labels"))
        .or_else(|| container.get("Labels"))
        .and_then(Json::as_object)
        .or_else(|| {
            // A plain label map is accepted for tests and for
            // `docker inspect --format '{{json .Config.Labels}}'` output.
            value
                .as_object()
                .filter(|object| object.keys().any(|key| key.starts_with("traefik.")))
        })
        .ok_or_else(|| {
            ImportError::new(
                "Traefik labels: falta Config.Labels (se acepta el array de docker inspect o el mapa de etiquetas)",
            )
        })?;
    if labels.is_empty() {
        return Err(ImportError::new(
            "Traefik labels: el contenedor no declara etiquetas",
        ));
    }
    if let Some(enabled) = labels.get("traefik.enable").and_then(Json::as_str)
        && enabled.eq_ignore_ascii_case("false")
    {
        conv.info(
            1,
            "traefik.enable=false",
            "docker labels",
            "contenedor excluido por Traefik; no se emite nada",
        );
        return Ok(Json::Object(serde_json::Map::new()));
    }
    let container_name = container.get("Name").and_then(Json::as_str).map_or_else(
        || "container".to_owned(),
        |name| name.trim_start_matches('/').to_owned(),
    );
    let mut http = Json::Object(serde_json::Map::new());
    let mut routers = serde_json::Map::new();
    let mut services = serde_json::Map::new();
    let mut middlewares = serde_json::Map::new();
    for (key, value) in labels {
        let Some(rest) = key.strip_prefix("traefik.") else {
            continue;
        };
        let Some(text) = value.as_str() else {
            continue;
        };
        if rest == "enable" || rest.starts_with("docker.") {
            continue;
        }
        let Some(rest) = rest.strip_prefix("http.") else {
            conv.review(
                1,
                format!("etiqueta {key}"),
                "docker labels",
                "etiqueta de Traefik fuera del árbol HTTP (tcp/udp): no tiene equivalente en esta rebanada",
            );
            continue;
        };
        let parts: Vec<&str> = rest.split('.').collect();
        let target = match parts.first().copied() {
            Some("routers") => &mut routers,
            Some("services") => &mut services,
            Some("middlewares") => &mut middlewares,
            _ => {
                conv.review(
                    1,
                    format!("etiqueta {key}"),
                    "docker labels",
                    "etiqueta HTTP de Traefik no reconocida en esta versión; revisa el nombre",
                );
                continue;
            }
        };
        if parts.len() < 3 {
            conv.reject(
                1,
                format!("etiqueta {key}"),
                "docker labels",
                "etiqueta HTTP sin nombre de router/servicio/middleware",
            );
            continue;
        }
        let name = parts[1];
        let entry = target
            .entry(name.to_owned())
            .or_insert_with(|| Json::Object(serde_json::Map::new()));
        insert_dotted(entry, &parts[2..], Json::String(text.to_owned()));
    }
    let container_ip = if static_config.docker.use_bind_port_ip {
        published_host(container)
    } else {
        container_network_ip(container, &static_config.docker)
    };
    let port = container_port(container, labels, static_config, conv);
    if let Some(service_name) = default_service_name(labels) {
        let service = services
            .entry(service_name.clone())
            .or_insert_with(|| Json::Object(serde_json::Map::new()));
        if service.get("loadBalancer").is_none() {
            let url = if let (Some(ip), Some(port)) = (&container_ip, port) {
                format!("http://{ip}:{port}")
            } else {
                conv.review(
                    1,
                    format!("traefik.http.services.{service_name}"),
                    "docker labels",
                    "no se pudo resolver IP/puerto del contenedor de forma determinista (varias redes o puertos); revisa la matriz Docker y declara `loadbalancer.server.port`",
                );
                String::new()
            };
            let mut lb = serde_json::Map::new();
            if !url.is_empty() {
                lb.insert(
                    "servers".to_owned(),
                    Json::Array(vec![serde_json::json!({ "url": url })]),
                );
            }
            service
                .as_object_mut()
                .expect("service must be an object")
                .insert("loadBalancer".to_owned(), Json::Object(lb));
        }
    }
    if routers.is_empty() {
        if let Some(rule) = &static_config.docker.default_rule {
            let rule = rule.replace("{{.Name}}", &container_name);
            let mut router = serde_json::Map::new();
            router.insert("rule".to_owned(), Json::String(rule.clone()));
            if let Some(service_name) = default_service_name(labels) {
                router.insert("service".to_owned(), Json::String(service_name));
            }
            routers.insert(container_name.clone(), Json::Object(router));
            conv.review(
                1,
                format!("defaultRule {rule}"),
                "docker labels",
                "router sintetizado con providers.docker.defaultRule: se reproduce la regla offline, pero el proveedor vivo no se ejecuta",
            );
        } else if static_config.docker.exposed_by_default {
            conv.review(
                1,
                "docker labels",
                "docker labels",
                "contenedor sin etiquetas de router y sin defaultRule: Traefik no crearía router; no se inventa uno",
            );
        }
    }
    http.as_object_mut()
        .expect("http object")
        .insert("routers".to_owned(), Json::Object(routers));
    http.as_object_mut()
        .expect("http object")
        .insert("services".to_owned(), Json::Object(services));
    http.as_object_mut()
        .expect("http object")
        .insert("middlewares".to_owned(), Json::Object(middlewares));
    Ok(Json::Object(
        [("http".to_owned(), http)].into_iter().collect(),
    ))
}

fn insert_dotted(target: &mut Json, parts: &[&str], value: Json) {
    if parts.is_empty() {
        return;
    }
    let Some(object) = target.as_object_mut() else {
        return;
    };
    if parts.len() == 1 {
        object.insert(parts[0].to_owned(), value);
        return;
    }
    let entry = object
        .entry(parts[0].to_owned())
        .or_insert_with(|| Json::Object(serde_json::Map::new()));
    insert_dotted(entry, &parts[1..], value);
}

fn default_service_name(labels: &serde_json::Map<String, Json>) -> Option<String> {
    labels
        .iter()
        .find_map(|(key, _value)| {
            let rest = key.strip_prefix("traefik.http.services.")?;
            let name = rest.split('.').next()?;
            Some(name.to_owned())
        })
        .or_else(|| {
            labels.iter().find_map(|(key, value)| {
                let rest = key.strip_prefix("traefik.http.routers.")?;
                let mut parts = rest.split('.');
                let _name = parts.next()?;
                if parts.next()? != "service" {
                    return None;
                }
                value.as_str().map(str::to_owned)
            })
        })
}

fn container_network_ip(container: &Json, docker: &DockerSettings) -> Option<String> {
    let networks = container
        .get("NetworkSettings")
        .and_then(|settings| settings.get("Networks"))
        .and_then(Json::as_object)?;
    if let Some(network) = &docker.network {
        return networks
            .get(network.as_str())
            .and_then(|value| value.get("IPAddress"))
            .and_then(Json::as_str)
            .filter(|ip| !ip.is_empty())
            .map(str::to_owned);
    }
    let mut candidates: Vec<(&String, &Json)> = networks.iter().collect();
    candidates.sort_by(|a, b| a.0.cmp(b.0));
    candidates.into_iter().find_map(|(_, network)| {
        network
            .get("IPAddress")
            .and_then(Json::as_str)
            .filter(|ip| !ip.is_empty())
            .map(str::to_owned)
    })
}

fn published_host(container: &Json) -> Option<String> {
    let ports = container
        .get("NetworkSettings")
        .and_then(|settings| settings.get("Ports"))
        .and_then(Json::as_object)?;
    for entries in ports.values() {
        if let Some(binding) = entries.as_array().and_then(|items| items.first())
            && let (Some(host_ip), Some(host_port)) = (
                binding.get("HostIp").and_then(Json::as_str),
                binding.get("HostPort").and_then(Json::as_str),
            )
            && !host_ip.is_empty()
            && !host_port.is_empty()
        {
            return Some(format!("{host_ip}:{host_port}"));
        }
    }
    None
}

fn container_port(
    container: &Json,
    labels: &serde_json::Map<String, Json>,
    static_config: &StaticConfig,
    conv: &mut Conv,
) -> Option<u16> {
    if let Some(port) = labels.iter().find_map(|(key, value)| {
        if !key.ends_with(".loadbalancer.server.port") {
            return None;
        }
        value.as_str()?.parse::<u16>().ok()
    }) {
        conv.done(
            1,
            "loadbalancer.server.port",
            "docker labels",
            format!("puerto {port} de la etiqueta"),
        );
        return Some(port);
    }
    let mut ports: Vec<u16> = container
        .get("NetworkSettings")
        .and_then(|settings| settings.get("Ports"))
        .and_then(Json::as_object)
        .map_or_else(Vec::new, |ports| {
            ports
                .keys()
                .filter_map(|key| key.split('/').next()?.parse::<u16>().ok())
                .collect()
        });
    if ports.is_empty()
        && let Some(exposed) = container
            .get("Config")
            .and_then(|config| config.get("ExposedPorts"))
            .and_then(Json::as_object)
    {
        ports = exposed
            .keys()
            .filter_map(|key| key.split('/').next()?.parse::<u16>().ok())
            .collect();
    }
    ports.sort_unstable();
    ports.dedup();
    match ports.as_slice() {
        [port] => {
            conv.info(
                1,
                "puerto del contenedor",
                "docker labels",
                format!(
                    "puerto {port} inferido de los puertos publicados/expuestos del volcado (useBindPortIP={})",
                    static_config.docker.use_bind_port_ip
                ),
            );
            Some(*port)
        }
        [] => {
            conv.review(
                1,
                "loadbalancer.server.port",
                "docker labels",
                "no hay puerto explícito ni un único puerto publicado/expuesto; Traefik usaría la matriz de puertos y EQProxy no la adivina",
            );
            None
        }
        _ => {
            conv.review(
                1,
                "loadbalancer.server.port",
                "docker labels",
                format!(
                    "varios puertos publicados/expuestos {ports:?} sin etiqueta que elija: revisa la matriz de puertos de Traefik"
                ),
            );
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_address(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Some(port) = raw.strip_prefix(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            return Some(format!("0.0.0.0:{port}"));
        }
        return None;
    }
    if raw.parse::<std::net::SocketAddr>().is_ok() {
        return Some(raw.to_owned());
    }
    None
}

fn canonical_middleware_kind(kind: &str) -> String {
    match kind.to_ascii_lowercase().as_str() {
        "stripprefix" => "stripPrefix",
        "addprefix" => "addPrefix",
        "replacepath" => "replacePath",
        "replacepathregex" => "replacePathRegex",
        "redirectregex" => "redirectRegex",
        "redirectscheme" => "redirectScheme",
        "ratelimit" => "rateLimit",
        "ipallowlist" => "ipAllowList",
        "circuitbreaker" => "circuitBreaker",
        "headers" => "headers",
        "compress" => "compress",
        "errors" => "errors",
        "retry" => "retry",
        _ => return kind.to_owned(),
    }
    .to_owned()
}

fn provider_key(reference: &str, owner: &str) -> String {
    reference.split_once('@').map_or_else(
        || format!("{owner}/{reference}"),
        |(name, provider)| format!("{provider}/{name}"),
    )
}

fn string_list(value: Option<&Json>) -> Vec<String> {
    match value {
        Some(Json::Array(items)) => items
            .iter()
            .filter_map(Json::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Json::String(text)) => text
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn first_string(value: Option<&Json>) -> Option<String> {
    match value {
        Some(Json::String(text)) => Some(text.clone()),
        Some(Json::Array(items)) => items.first().and_then(Json::as_str).map(str::to_owned),
        _ => None,
    }
}

fn split_url(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    let with_port = if authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
    {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    Some((scheme.to_ascii_lowercase(), with_port))
}

fn sanitize(name: &str) -> String {
    super::sanitize_name(name)
}

fn compact_json(value: &Json) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    if text.len() > 120 {
        format!("{}…", &text[..120])
    } else {
        text
    }
}

fn yaml_to_json(value: &super::yaml::Value) -> Json {
    match value {
        super::yaml::Value::Null => Json::Null,
        super::yaml::Value::Bool(value) => Json::Bool(*value),
        super::yaml::Value::Number(text) => text.parse::<i64>().map_or_else(
            |_| Json::String(text.clone()),
            |number| Json::Number(number.into()),
        ),
        super::yaml::Value::Scalar(text) => {
            if text == "true" {
                Json::Bool(true)
            } else if text == "false" {
                Json::Bool(false)
            } else if let Ok(number) = text.parse::<i64>() {
                Json::Number(number.into())
            } else {
                Json::String(text.clone())
            }
        }
        super::yaml::Value::Seq(items) => Json::Array(items.iter().map(yaml_to_json).collect()),
        super::yaml::Value::Map(entries) => Json::Object(
            entries
                .iter()
                .map(|(key, value)| (key.clone(), yaml_to_json(value)))
                .collect(),
        ),
    }
}

fn toml_to_json(value: toml::Value) -> Json {
    match value {
        toml::Value::String(text) => Json::String(text),
        toml::Value::Integer(number) => Json::Number(number.into()),
        toml::Value::Float(number) => {
            serde_json::Number::from_f64(number).map_or(Json::Null, Json::Number)
        }
        toml::Value::Boolean(flag) => Json::Bool(flag),
        toml::Value::Datetime(datetime) => Json::String(datetime.to_string()),
        toml::Value::Array(items) => Json::Array(items.into_iter().map(toml_to_json).collect()),
        toml::Value::Table(table) => Json::Object(
            table
                .into_iter()
                .map(|(key, value)| (key, toml_to_json(value)))
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::{ImportOptions, Source, convert_with_options};

    fn convert(dynamic: &str, static_text: &str) -> Result<crate::import::Outcome, ImportError> {
        convert_with_options(
            Source::Traefik,
            dynamic,
            ImportOptions {
                include_root: None,
                traefik_static: Some(static_text),
                traefik_docker: None,
                traefik_file: None,
                controller_evidence: None,
            },
        )
    }

    fn labels(text: &str, static_text: &str) -> Result<crate::import::Outcome, ImportError> {
        convert_with_options(
            Source::TraefikLabels,
            text,
            ImportOptions {
                include_root: None,
                traefik_static: Some(static_text),
                traefik_docker: None,
                traefik_file: None,
                controller_evidence: None,
            },
        )
    }

    const STATIC: &str = "entryPoints:\n  web:\n    address: \":18080\"\n";
    const STATIC_TLS: &str =
        "entryPoints:\n  websecure:\n    address: \":18443\"\n    http:\n      tls: {}\n";

    fn dynamic(routers: &str, services: &str, middlewares: &str) -> String {
        let mut out = format!("http:\n  routers:\n{routers}  services:\n{services}");
        if !middlewares.is_empty() {
            out.push_str("  middlewares:\n");
            out.push_str(middlewares);
        }
        out
    }

    #[test]
    fn rules_parse_precedence_alternation_and_parentheses() {
        let dnf = to_dnf(&parse_rule("Host(`a`) || Host(`b`) && Path(`/x`)").expect("parse"));
        assert_eq!(dnf.len(), 2);
        assert!(dnf.iter().any(|c| c.hosts == ["a"]));
        assert!(dnf.iter().any(|c| c.hosts == ["b"] && c.paths == ["/x"]));
        let dnf = to_dnf(
            &parse_rule("(Host(`a`) || Host(`b`)) && Method(`GET`, `HEAD`)").expect("parse"),
        );
        assert_eq!(dnf.len(), 4);
        assert!(parse_rule("Host(`a`").is_err());
        assert!(parse_rule("Host(`a`) &&").is_err());
        assert!(parse_rule("Bogus(`x`)").is_err());
    }

    #[test]
    fn variadic_matchers_are_or_and_reach_their_rule() {
        let outcome = convert(
            &dynamic(
                "    r:\n      rule: Host(`a.example`, `b.example`)\n      service: s\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            STATIC,
        )
        .expect("convert");
        assert_eq!(
            outcome.toml.matches("host = ").count(),
            2,
            "{}",
            outcome.toml
        );
        assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    }

    #[test]
    fn priorities_order_the_emitted_rules_with_a_warning_on_ties() {
        let outcome = convert(
            &dynamic(
                "    low:\n      rule: Host(`a.example`)\n      service: s\n      priority: 1\n    high:\n      rule: Host(`a.example`)\n      service: s\n      priority: 20\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            STATIC,
        )
        .expect("convert");
        let high = outcome.toml.find("high_r0_0").expect("high rule");
        let low = outcome.toml.find("low_r0_0").expect("low rule");
        assert!(
            high < low,
            "higher priority must be emitted first:\n{}",
            outcome.toml
        );
        assert!(outcome.report.contains("prioridad"), "{}", outcome.report);
    }

    #[test]
    fn missing_middleware_rejects_the_route_and_keeps_it_out_of_the_toml() {
        let error = convert(
            &dynamic(
                "    api:\n      rule: Host(`a.example`)\n      service: s\n      middlewares: [missing]\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            STATIC,
        )
        .expect_err("a missing middleware must not produce a route");
        let message = format!("{error}");
        assert!(message.contains("missing"), "{message}");
        assert!(message.contains("middleware"), "{message}");
    }

    #[test]
    fn two_headers_middlewares_are_merged_and_reported() {
        let outcome = convert(
            &dynamic(
                "    app:\n      rule: Host(`a.example`)\n      service: s\n      middlewares: [h1, h2]\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "    h1:\n      headers:\n        customResponseHeaders:\n          X-One: one\n          X-Shared: first\n    h2:\n      headers:\n        customResponseHeaders:\n          X-Two: two\n          X-Shared: second\n",
            ),
            STATIC,
        )
        .expect("convert");
        assert!(outcome.toml.contains("X-One"), "{}", outcome.toml);
        assert!(outcome.toml.contains("X-Two"), "{}", outcome.toml);
        assert!(outcome.toml.contains("second"), "{}", outcome.toml);
        assert!(!outcome.toml.contains("first"), "{}", outcome.toml);
        assert!(outcome.report.contains("fusion"), "{}", outcome.report);
    }

    #[test]
    fn tls_forms_are_classified_and_no_certificate_path_is_emitted() {
        let outcome = convert(
            &dynamic(
                "    secure:\n      rule: Host(`a.example`)\n      service: s\n      tls:\n        certResolver: le\n    files:\n      rule: Host(`b.example`)\n      service: s\n      priority: 3\n      tls:\n        certificates:\n          - certFile: /etc/certs/site.pem\n            keyFile: /etc/certs/site-key.pem\n    good:\n      rule: Host(`c.example`)\n      service: s\n      priority: 2\n      tls:\n        certResolver: le\n    plain:\n      rule: Host(`d.example`)\n      service: s\n      priority: 1\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            STATIC,
        )
        .expect("convert");
        assert!(!outcome.toml.contains("/etc/certs"), "{}", outcome.toml);
        assert!(
            outcome.report.contains("certResolver"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("certificates"),
            "{}",
            outcome.report
        );
        assert!(outcome.counts.rejected >= 2, "{}", outcome.report);
    }

    #[test]
    fn entrypoint_default_middlewares_run_before_router_middlewares() {
        let statik = "entryPoints:\n  web:\n    address: \":18080\"\n    http:\n      middlewares: [default-strip]\n";
        let outcome = convert(
            &dynamic(
                "    app:\n      rule: Host(`a.example`) && PathPrefix(`/api`)\n      service: s\n      middlewares: [hdr]\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "    default-strip:\n      stripPrefix:\n        prefixes: [/api]\n    hdr:\n      headers:\n        customRequestHeaders:\n          X-From: router\n",
            ),
            statik,
        )
        .expect("convert");
        assert!(
            outcome.toml.contains("path_prefix_rewrite = \"\""),
            "{}",
            outcome.toml
        );
        assert!(outcome.toml.contains("X-From"), "{}", outcome.toml);
        assert!(outcome.report.contains("stripPrefix"), "{}", outcome.report);
    }

    #[test]
    fn weights_health_and_sticky_reach_the_backend() {
        let outcome = convert(
            &dynamic(
                "    app:\n      rule: Host(`a.example`)\n      service: s\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n            weight: 3\n          - url: http://127.0.0.1:9001\n            weight: 1\n        healthCheck:\n          path: /health\n          interval: 2s\n          timeout: 1s\n        sticky:\n          cookie:\n            name: trf_stick\n",
                "",
            ),
            STATIC,
        )
        .expect("convert");
        assert!(outcome.toml.contains("weight = 3"), "{}", outcome.toml);
        assert!(outcome.toml.contains("127.0.0.1:9001"), "{}", outcome.toml);
        assert!(
            outcome.toml.contains("path = \"/health\""),
            "{}",
            outcome.toml
        );
        assert!(outcome.toml.contains("trf_stick"), "{}", outcome.toml);
        assert!(outcome.toml.contains("affinity"), "{}", outcome.toml);
    }

    #[test]
    fn query_and_hostregexp_are_reviewed_and_not_emitted_as_wider_routes() {
        let outcome = convert(
            &dynamic(
                "    q:\n      rule: Query(`x`, `1`)\n      service: s\n    r:\n      rule: HostRegexp(`^.+\\.example$`)\n      service: s\n    ok:\n      rule: Host(`ok.example`)\n      service: s\n      priority: 9\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            STATIC,
        )
        .expect("convert");
        assert!(outcome.report.contains("Query"), "{}", outcome.report);
        assert!(outcome.report.contains("HostRegexp"), "{}", outcome.report);
        assert!(outcome.toml.contains("ok.example"), "{}", outcome.toml);
    }

    #[test]
    fn client_ip_and_headers_conditions_reach_the_rule() {
        let outcome = convert(
            &dynamic(
                "    app:\n      rule: Host(`a.example`) && ClientIP(`10.0.0.0/8`) && Headers(`X-Env`, `prod`) && Method(`GET`)\n      service: s\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            STATIC,
        )
        .expect("convert");
        assert!(
            outcome.toml.contains("ip = [\"10.0.0.0/8\"]"),
            "{}",
            outcome.toml
        );
        assert!(outcome.toml.contains("X-Env"), "{}", outcome.toml);
        assert!(
            outcome.toml.contains("methods = [\"GET\"]"),
            "{}",
            outcome.toml
        );
    }

    #[test]
    fn static_control_plane_is_rejected_with_the_resolver_named() {
        let outcome = convert(
            &dynamic(
                "    app:\n      rule: Host(`a.example`)\n      service: s\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            "entryPoints:\n  web:\n    address: \":18080\"\nproviders:\n  docker: {}\ncertificatesResolvers:\n  le:\n    acme:\n      email: ops@example.com\napi: {}\nping: {}\nmetrics: {}\n",
        )
        .expect("convert");
        for needle in [
            "providers",
            "certificatesResolvers",
            "api",
            "ping",
            "metrics",
        ] {
            assert!(
                outcome.report.contains(needle),
                "missing {needle}: {}",
                outcome.report
            );
        }
        assert!(outcome.counts.rejected >= 4, "{}", outcome.report);
    }

    #[test]
    fn labels_dump_and_dynamic_file_produce_the_same_toml() {
        let inspect = r#"[{"Name":"/lab","Config":{"Labels":{"traefik.enable":"true","traefik.http.routers.app.rule":"Host(`a.example`) && PathPrefix(`/api`)","traefik.http.routers.app.service":"app","traefik.http.services.app.loadbalancer.server.port":"19000"}},"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"127.0.0.1"}},"Ports":{"19000/tcp":[{"HostIp":"127.0.0.1","HostPort":"19000"}]}}}]"#;
        let from_labels = labels(inspect, STATIC).expect("labels");
        let from_file = convert(
            &dynamic(
                "    app:\n      rule: Host(`a.example`) && PathPrefix(`/api`)\n      service: app\n",
                "    app:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:19000\n",
                "",
            ),
            STATIC,
        )
        .expect("dynamic");
        assert_eq!(from_labels.toml, from_file.toml);
    }

    #[test]
    fn labels_disabled_and_ambiguous_ports_are_not_invented() {
        let disabled = labels(
            r#"[{"Name":"/off","Config":{"Labels":{"traefik.enable":"false"}}}]"#,
            STATIC,
        )
        .expect_err("a disabled container produces nothing to import");
        assert!(format!("{disabled}").contains("no listener"), "{disabled}");
        let ambiguous = labels(
            r#"[{"Name":"/multi","Config":{"Labels":{"traefik.enable":"true","traefik.http.routers.m.rule":"Host(`m.example`)"}},"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"127.0.0.1"}},"Ports":{"80/tcp":[],"81/tcp":[]}}}]"#,
            STATIC,
        );
        assert!(
            ambiguous.is_err(),
            "no deterministic port must not be invented"
        );
    }

    #[test]
    fn tls_entrypoint_is_not_emitted_as_plain_http() {
        let error = convert(
            &dynamic(
                "    app:\n      rule: Host(`a.example`)\n      service: s\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            STATIC_TLS,
        )
        .expect_err("a TLS-only entrypoint cannot become a plain listener");
        assert!(format!("{error}").contains("no listener"), "{error}");
        assert!(error.rejected_only, "a classified refusal exits 2: {error}");
        let report = error.report.expect("the refusal keeps its report");
        assert!(
            report.contains("entryPoints.websecure.http.tls"),
            "{report}"
        );
    }

    #[test]
    fn tls_entrypoint_is_rejected_even_when_a_plain_entrypoint_converts() {
        let outcome = convert(
            &dynamic(
                "    app:\n      rule: Host(`a.example`)\n      service: s\n",
                "    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n",
                "",
            ),
            "entryPoints:\n  web:\n    address: \":18080\"\n  websecure:\n    address: \":18443\"\n    http:\n      tls: {}\n",
        )
        .expect("the plain entrypoint still converts");
        assert_eq!(outcome.counts.rejected, 1, "{}", outcome.report);
        assert!(
            outcome.toml.contains("listen = \"0.0.0.0:18080\""),
            "{}",
            outcome.toml
        );
        assert!(!outcome.toml.contains("18443"), "{}", outcome.toml);
        assert!(
            outcome.report.contains("entryPoints.websecure.http.tls"),
            "{}",
            outcome.report
        );
    }

    #[test]
    fn detection_distinguishes_traefik_from_kubernetes_and_caddy() {
        use crate::import::Source;
        let dynamic = "http:\n  routers:\n    r:\n      rule: Host(`a`)\n";
        assert_eq!(Source::detect(dynamic), Source::Traefik);
        let labels = r#"{"traefik.http.routers.r.rule":"Host(`a`)"}"#;
        assert_eq!(Source::detect(labels), Source::TraefikLabels);
        let k8s = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: x\n";
        assert_eq!(Source::detect(k8s), Source::Ingress);
        let caddy = "{\n\tadmin off\n}\n:8080 {\n respond \"ok\"\n}\n";
        assert_eq!(Source::detect(caddy), Source::Caddy);
        assert_ne!(Source::detect(dynamic), Source::TraefikLabels);
    }
}
