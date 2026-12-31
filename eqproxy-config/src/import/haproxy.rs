//! `HAProxy` → `EQProxy`.
//!
//! Reads the section grammar (`global`, `defaults`, `frontend`, `backend`,
//! `listen`, …), the `server`/`default-server` parameter list and the timeout
//! set, and maps what the v1 schema expresses today: backends with weights and
//! backup servers, TCP **and HTTP** health checks, retries, bounded queue,
//! cookie/source affinity, slow start, `option forwardfor`, TLS to the backend
//! and to clients (with SNI-less single certificates), `http-request`
//! set-header/deny and conditional `use_backend` over the conditions
//! `[[listener.*.rules]]` can evaluate. Everything else is classified.

use std::collections::BTreeMap;

use super::{
    Conv, HeaderOp, ImportError, Listener, ListenerTls, Rule, convert_duration, normalize_addr,
};

/// Directives `EQProxy` covers in a field the converter does not fill in.
fn supported_manually(name: &str) -> Option<&'static str> {
    Some(match name {
        "stats" => "[admin].unix_socket + token_file (plano de administración con bearer token)",
        "log" => "[access_log].path con format = \"json\" | \"combined\"",
        "log-format" | "log-format-sd" => "[access_log].format (campos estables, no plantillas)",
        "errorfile" | "errorloc" | "errorloc302" | "errorloc303" => {
            "[[listener.*.error_pages]] (file/body o location)"
        }
        "monitor-uri" => "una regla con path + direct_response 200 en [[listener.*.rules]]",
        "resolvers" => "[backend.*].resolve_interval (re-resolución en caliente)",
        "server-template" => {
            "servidores HOSTNAME:PORT en [backend.*].servers (resolución en caliente)"
        }
        "peers" => "sin sincronía de estado entre instancias (cada una mantiene su vista)",
        "stick-table" | "stick" => {
            "[backend.*.affinity] (cookie o source), sin rate-limit por tabla"
        }
        "compression" => "[listener.*.compression] (gzip/brotli negociados por Accept-Encoding)",
        "http-reuse" => "política de pool fija: 64 conexiones idle por servidor, 60 s",
        "maxqueue" => "[backend.*].maxqueue + timeout_queue",
        "retries" => "[backend.*].retries",
        "retry-on" => "[backend.*].retries + retry_non_idempotent",
        "backlog" => "lo fija el sistema (somaxconn)",
        "nbthread" => "runtime multi-hilo de tokio (no configurable)",
        "daemon" => "ejecute bajo systemd/supervisord",
        "chroot" => "aislamiento del sistema (contenedor, usuario sin privilegios)",
        "ulimit-n" => "`eqproxy doctor` comprueba el presupuesto de descriptores",
        "tune" | "tune.bufsize" | "tune.maxrewrite" => "sin mandos de runtime expuestos",
        "h1-case-adjust" | "h1-case-adjust-bogus-client" | "h1-case-adjust-bogus-server" => {
            "EQProxy normaliza el framing de HTTP/1.1 y rechaza lo dudoso"
        }
        "option httpclose" | "option http-server-close" | "option http-keep-alive" => {
            "keep-alive HTTP/1.1 con pool de backend propio"
        }
        "option forwardfor" => "[listener.*].forwarded_headers = \"append\"",
        "http-response" => "[[listener.*.rules]].response_headers",
        "acl" => "condiciones de [[listener.*.rules]] (host, path, ip, method, header, cookie)",
        _ => return None,
    })
}

/// Directives with no equivalent at all.
fn unsupported(name: &str) -> Option<&'static str> {
    Some(match name {
        "lua-load" | "lua-load-per-thread" | "lua-prepend-path" => {
            "Lua no se admite: la extensión es un plugin WASM en un sandbox (ADR-0031)"
        }
        "filter" => "filtros (compresión, SPOE): use compression o un plugin WASM",
        "program" | "mailers" | "userlist" => "sin equivalente",
        "stick-table" => "stick-tables como almacén compartido: solo hay afinidad por cookie/IP",
        "tcp-request" | "tcp-response" => "reglas L4 por conexión: sin motor de ACLs L4",
        "transparent" => "TPROXY: sin soporte",
        "source" => "source bind / usesrc: sin soporte",
        "dispatch" => "dispatch a otro proceso: sin soporte",
        "redir" => "redirección del servidor (ahora obsoleto en HAProxy): use una regla redirect",
        "force-persist" | "ignore-persist" => "persistencia forzada: sin soporte",
        "load-server-state-from-file" => "persistencia de estado entre reinicios: sin soporte",
        "dynamic-cookie-key" => "clave del cookie dinámico: la afinidad usa un cookie propio",
        "external-check" | "agent-check" => "checks externos/agente: solo TCP y HTTP",
        "setenv" => "variables de entorno del proceso: sin equivalente en el TOML",
        "ssl-engine" => "motor criptográfico externo: sin soporte",
        "strict-limits" => "límites estrictos: sin mando",
        "capture" => "captura de cabeceras: use el access log estructurado",
        "disable-h2-upgrade" => "h2 no se negocia por upgrade, sino por ALPN",
        "option httplog" | "option dontlognull" | "option redispatch" | "option tcplog" => {
            "opción sin mapeo automático: revísela en [access_log] y [backend.*].retries"
        }
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Line grammar
// ---------------------------------------------------------------------------

/// Splits one line into arguments, honouring single and double quotes.
fn split_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut has_current = false;
    for ch in line.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    has_current = true;
                } else if ch.is_whitespace() {
                    if has_current {
                        args.push(std::mem::take(&mut current));
                        has_current = false;
                    }
                } else {
                    current.push(ch);
                    has_current = true;
                }
            }
        }
    }
    if has_current {
        args.push(current);
    }
    args
}

/// Removes the trailing comment of a line, honouring quotes.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (index, ch) in line.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                '#' => return &line[..index],
                _ => {}
            },
        }
    }
    line
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Global,
    Defaults,
    Frontend,
    Backend,
    Listen,
    Other,
}

#[derive(Debug)]
struct Section {
    kind: Kind,
    name: String,
    lines: Vec<Vec<String>>,
}

fn sections(text: &str) -> Vec<Section> {
    let mut out: Vec<Section> = vec![Section {
        kind: Kind::Global,
        name: String::new(),
        lines: Vec::new(),
    }];
    for raw in text.lines() {
        let args = split_args(strip_comment(raw));
        if args.is_empty() {
            continue;
        }
        let keyword = args[0].to_ascii_lowercase();
        let (kind, starts) = match keyword.as_str() {
            "global" | "defaults" if args.len() == 1 => (
                if keyword == "global" {
                    Kind::Global
                } else {
                    Kind::Defaults
                },
                true,
            ),
            "frontend" => (Kind::Frontend, true),
            "backend" => (Kind::Backend, true),
            "listen" => (Kind::Listen, true),
            "peers" | "resolvers" | "userlist" | "mailers" | "program" | "cache" | "ring"
            | "log-forward" | "fcgi-app" | "traces" => (Kind::Other, true),
            _ => (Kind::Other, false),
        };
        if starts {
            out.push(Section {
                kind,
                name: args.get(1).cloned().unwrap_or_default(),
                lines: Vec::new(),
            });
        } else if let Some(last) = out.last_mut() {
            last.lines.push(args);
        }
    }
    // An empty leading `global` (nothing before the first keyword) or a
    // `defaults` with no lines carries nothing to classify.
    out.retain(|section| {
        !section.lines.is_empty()
            || matches!(section.kind, Kind::Frontend | Kind::Backend | Kind::Listen)
    });
    out
}

/// Server-line parameters: `key value`, `key=value` and bare flags.
fn server_params(args: &[String], into: &mut BTreeMap<String, String>) {
    const WITH_VALUE: &[&str] = &[
        "weight",
        "inter",
        "fastinter",
        "downinter",
        "fall",
        "rise",
        "maxconn",
        "maxqueue",
        "slowstart",
        "port",
        "sni",
        "check-sni",
        "verify",
        "ca-file",
        "crt",
        "alpn",
        "proto",
        "minconn",
        "observe",
        "on-error",
        "on-marked-down",
        "on-marked-up",
        "error-limit",
        "agent-inter",
        "agent-port",
        "source",
        "interface",
        "namespace",
        "pool",
        "pool-maxconn",
        "pool-purge-delay",
        "resolve-prefer",
        "resolve-net",
        "init-addr",
        "log-bufsize",
        "ssl-min-ver",
        "ssl-max-ver",
        "check-alpn",
        "agent-addr",
        "agent-send",
        "redir",
        "id",
        "cookie",
        "shard",
        "guid",
        "set-proxy-v2-tlv-fmt",
        "ws",
    ];
    let mut index = 0;
    while index < args.len() {
        let token = &args[index];
        let lower = token.to_ascii_lowercase();
        if let Some((key, value)) = lower.split_once('=')
            && (WITH_VALUE.contains(&key) || !value.is_empty())
        {
            into.insert(key.to_owned(), value.to_owned());
            index += 1;
            continue;
        }
        if lower == "no-check" {
            into.insert("check".to_owned(), "no".to_owned());
            index += 1;
            continue;
        }
        if WITH_VALUE.contains(&lower.as_str()) {
            let value = args.get(index + 1).cloned().unwrap_or_default();
            into.insert(lower, value);
            index += 2;
            continue;
        }
        into.insert(lower, "yes".to_owned());
        index += 1;
    }
}

/// Outcome of a per-server parameter `EQProxy` has no field for.
///
/// A closed type instead of a raw `Severity` so the table cannot claim a
/// conversion it does not make, and cannot file a degradation without
/// naming the lost property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Walked, no translation needed (metadata, or a no-op default).
    Info,
    /// Converted approximately: the value lands elsewhere or is ignored.
    Review,
    /// No equivalent in the schema today.
    Rejected,
}

impl Verdict {
    fn record(self, conv: &mut Conv, directive: &str, context: &str, message: &str) {
        match self {
            Self::Info => conv.info(1, directive, context, message),
            Self::Review => conv.review(1, directive, context, message),
            Self::Rejected => conv.gap(1, directive, context, message),
        }
    }
}

/// Verdict of one `server`-line parameter that has no dedicated mapping.
///
/// The table is the B-08 contract: a `server` parameter either reaches a
/// field (handled in `server_line`) or is named here with its own reason —
/// never a generic «review it by hand», and never dropped in silence.
#[allow(clippy::too_many_lines)]
fn server_param_verdict(key: &str) -> Option<(Verdict, &'static str)> {
    Some(match key {
        "tfo" => (
            Verdict::Rejected,
            "TCP Fast Open: no hay campo por servidor; la apertura la decide el sistema",
        ),
        "check-ssl" => (
            Verdict::Rejected,
            "chequeo de salud sobre TLS: [backend.*.health_check] sondea en TCP o HTTP en claro",
        ),
        "check-sni" => (
            Verdict::Rejected,
            "SNI del chequeo: health_check no envía SNI; use type = \"http\" con http_host",
        ),
        "check-alpn" => (
            Verdict::Rejected,
            "ALPN del chequeo: health_check no negocia ALPN",
        ),
        "check-send-proxy" => (
            Verdict::Rejected,
            "PROXY protocol en el chequeo: health_check no lo emite",
        ),
        "minconn" => (
            Verdict::Rejected,
            "mínimo de conexiones por servidor: el esquema solo tiene maxconn (tope), no un mínimo",
        ),
        "maxqueue" => (
            Verdict::Review,
            "[backend.*].maxqueue es del backend entero, no por servidor: si todos comparten el tope, transcríbalo",
        ),
        "observe" => (
            Verdict::Rejected,
            "modo de observación del chequeo (layer4/layer7): sin equivalente",
        ),
        "error-limit" => (
            Verdict::Rejected,
            "límite de errores de observación: sin equivalente (el chequeo activo usa fall/rise)",
        ),
        "on-marked-down" | "on-marked-up" | "on-error" => (
            Verdict::Rejected,
            "acción de estado del servidor: EQProxy no ejecuta ganchos por servidor",
        ),
        "agent-check" | "agent-port" | "agent-inter" | "agent-addr" | "agent-send"
        | "no-agent-check" => (
            Verdict::Rejected,
            "chequeo por agente externo: solo hay chequeo TCP/HTTP activo y detección pasiva",
        ),
        "fastinter" => (
            Verdict::Review,
            "intervalo rápido: EQProxy usa un solo health_check.interval (el de «inter»)",
        ),
        "downinter" => (
            Verdict::Review,
            "intervalo de servidor caído: EQProxy usa un solo health_check.interval (el de «inter»)",
        ),
        "non-stick" => (
            Verdict::Rejected,
            "excluir este servidor de la persistencia: sin equivalente",
        ),
        "redir" => (
            Verdict::Rejected,
            "redirección de este servidor: use una regla redirect del listener",
        ),
        "id" => (
            Verdict::Info,
            "identificador de servidor de HAProxy: metadato sin efecto en eqproxy.toml",
        ),
        "cookie" => (
            Verdict::Review,
            "valor de cookie por servidor: [backend.*.affinity].cookie solo nombra la cookie; EQProxy genera el valor y los clientes con el valor antiguo pierden la persistencia",
        ),
        "port" => (
            Verdict::Rejected,
            "puerto forzado por «port»: escriba el puerto en la dirección del servidor (EQProxy usa addr)",
        ),
        "proto" => (
            Verdict::Review,
            "[backend.*.tls].alpn = [\"h2\"] si el origen negocia h2 (solo con «ssl»)",
        ),
        "interface" => (
            Verdict::Rejected,
            "interfaz de salida: por servidor solo hay dirección de origen (source), no interfaz",
        ),
        "namespace" => (
            Verdict::Rejected,
            "network namespace de salida: sin soporte",
        ),
        "resolve-prefer" => (
            Verdict::Rejected,
            "preferencia de familia al resolver: EQProxy re-resuelve en caliente sin fijar familia",
        ),
        "resolve-net" => (
            Verdict::Rejected,
            "red de resolución: EQProxy re-resuelve en caliente sin red propia",
        ),
        "init-addr" => (
            Verdict::Review,
            "método de arranque de la resolución: EQProxy sirve desde el primer momento y resuelve en segundo plano",
        ),
        "shard" => (
            Verdict::Rejected,
            "shard de servidores: sin equivalente en el esquema",
        ),
        "guid" => (
            Verdict::Info,
            "GUID de servidor de HAProxy: metadato sin efecto",
        ),
        "send-proxy-v2" => (
            Verdict::Rejected,
            "PROXY protocol v2: EQProxy solo emite v1",
        ),
        "send-proxy-v2-ssl" | "send-proxy-v2-ssl-cn" => (
            Verdict::Rejected,
            "PROXY protocol v2 con TLV de TLS: EQProxy solo emite v1 sin TLVs",
        ),
        "ssl-reuse" | "no-ssl-reuse" => (
            Verdict::Review,
            "reutilización de sesión TLS: la fija el pool (64 conexiones idle, 60 s)",
        ),
        "pool-maxconn" | "pool-purge-delay" | "pool" => (
            Verdict::Review,
            "pool de conexiones por servidor: EQProxy fija 64 idle y 60 s",
        ),
        "ws" => (
            Verdict::Info,
            "«ws»: EQProxy reenvía el Upgrade de WebSocket tal cual",
        ),
        "ssl" | "verify" | "ca-file" | "sni" | "alpn" | "crt" | "ssl-min-ver" | "ssl-max-ver"
        | "check" | "no-check" | "weight" | "maxconn" | "backup" | "no-backup" | "down"
        | "disabled" | "send-proxy" | "source" | "inter" | "fall" | "rise" | "slowstart" => {
            return None;
        }
        _other => (
            Verdict::Rejected,
            "parámetro de HAProxy sin campo por servidor en el esquema: ajústelo a mano en [backend.*] o separe este destino en otro backend",
        ),
    })
}

/// One walked `server` line: what the backend-level fields must resolve once
/// every line is known (PROXY protocol, TLS identity, health check).
#[derive(Debug, Clone)]
struct SeenServer {
    name: String,
    ssl: bool,
    send_proxy: bool,
    check: bool,
}

#[derive(Default)]
struct Defaults {
    mode: Option<String>,
    balance: Option<String>,
    timeouts: BTreeMap<String, String>,
    forwardfor: bool,
    maxconn: Option<u32>,
    /// `errorfile <code> <file>` from `defaults`: applies to every listener.
    errorfiles: BTreeMap<u16, String>,
    /// `errorloc <code> <url>` from `defaults`: (target, 3xx status).
    errorlocs: BTreeMap<u16, (String, u16)>,
    /// `http-response set-header Date %[date,http_date]` in defaults.
    force_proxy_date: bool,
}

/// Replaces any page covering one of `page`'s codes, so a later `errorfile`
/// or `errorloc` for the same status wins (`HAProxy`'s last declaration does)
/// instead of emitting two pages for one code, which validation refuses.
fn upsert_error_page(pages: &mut Vec<super::ErrorPageIr>, page: super::ErrorPageIr) {
    pages.retain(|existing| !existing.codes.iter().any(|code| page.codes.contains(code)));
    pages.push(page);
}

/// Parses `errorfile <code> <file>` with a status `EQProxy` can serve as an
/// error page. The file is a complete HTTP response (`format = "raw"`).
fn parse_errorfile(args: &[String]) -> Option<(u16, String)> {
    if args.len() != 3 {
        return None;
    }
    let code = args[1]
        .parse::<u16>()
        .ok()
        .filter(|code| (400..=599).contains(code))?;
    let file = args[2].trim();
    (!file.is_empty()).then(|| (code, file.to_owned()))
}

/// The exact unconditional `HAProxy` idiom that means "replace every Date with
/// the current HTTP date": `http-response set-header Date %[date,http_date]`.
/// Conditional or arbitrary-value Date rules are not equivalent to
/// `force_proxy_date` and stay reviewed.
fn is_current_date_response_rule(args: &[String]) -> bool {
    args.len() == 4
        && args[0].eq_ignore_ascii_case("http-response")
        && args[1].eq_ignore_ascii_case("set-header")
        && args[2].eq_ignore_ascii_case("date")
        && args[3] == "%[date,http_date]"
}

#[allow(clippy::too_many_lines)]
pub(super) fn convert(conv: &mut Conv, text: &str) -> Result<(), ImportError> {
    let sections = sections(text);
    let mut defaults = Defaults::default();

    for section in &sections {
        if section.kind != Kind::Global {
            continue;
        }
        let context = "global";
        for args in &section.lines {
            let before = conv.notes.len();
            let text = args.join(" ");
            match args[0].to_ascii_lowercase().as_str() {
                "maxconn" => match args.get(1).map(|v| v.parse::<u32>()) {
                    Some(Ok(value)) => {
                        defaults.maxconn = Some(value);
                        conv.done(1, &text, context, format!("listener.maxconn = {value}"));
                    }
                    _ => conv.review(1, &text, context, "maxconn no numérico: se usa 1024"),
                },
                keyword => match supported_manually(keyword) {
                    Some(place) => conv.review(
                        1,
                        &text,
                        context,
                        format!("EQProxy sí lo cubre en {place}: transcríbalo a mano"),
                    ),
                    None => match unsupported(keyword) {
                        Some(reason) => conv.gap(1, &text, context, reason),
                        None => conv.info(
                            1,
                            text.clone(),
                            context,
                            "directiva global sin traducción (no afecta a eqproxy.toml)",
                        ),
                    },
                },
            }
            conv.touch(&text, context, before)?;
        }
    }

    for section in sections.iter().filter(|s| s.kind == Kind::Defaults) {
        let context = "defaults";
        for args in &section.lines {
            let before = conv.notes.len();
            let text = args.join(" ");
            let keyword = args[0].to_ascii_lowercase();
            match keyword.as_str() {
                "errorfile" => match parse_errorfile(args) {
                    Some((code, file)) => {
                        defaults.errorfiles.insert(code, file.clone());
                        conv.done(
                            1,
                            &text,
                            context,
                            format!(
                                "[[listener.*.error_pages]] codes = [{code}], file = {file:?}, \
                                 format = \"raw\" en cada listener"
                            ),
                        );
                    }
                    None => conv.review(
                        1,
                        &text,
                        context,
                        "errorfile espera un código 400–599 y un fichero de respuesta HTTP completa",
                    ),
                },
                                "errorloc" | "errorloc302" | "errorloc303" => match (
                    args.get(1).and_then(|code| code.parse::<u16>().ok()),
                    args.get(2),
                ) {
                    (Some(code), Some(location)) => {
                        let status = if keyword == "errorloc303" { 303 } else { 302 };
                        defaults.errorlocs.insert(code, (location.clone(), status));
                        conv.done(
                            1,
                            &text,
                            context,
                            format!(
                                "[[listener.*.error_pages]] codes = [{code}], location = \"{location}\", status = {status} en cada listener"
                            ),
                        );
                    }
                    _ => conv.review(
                        1,
                        &text,
                        context,
                        "errorloc sin código y URL: transcríbalo a [[listener.*.error_pages]].location",
                    ),
                },
                "mode" => {
                    let mode = args.get(1).cloned().unwrap_or_else(|| "http".to_owned());
                    defaults.mode = Some(mode.clone());
                    conv.review(
                        1,
                        &text,
                        context,
                        format!("modo por defecto «{mode}»: el modo real lo fija cada listener"),
                    );
                }
                "http-response" => {
                    if is_current_date_response_rule(args) {
                        defaults.force_proxy_date = true;
                        conv.done(
                            1,
                            &text,
                            context,
                            "listener.*.force_proxy_date = true en cada listener HTTP (fecha actual del proxy)",
                        );
                    } else {
                        conv.review(
                            1,
                            &text,
                            context,
                            "EQProxy sí lo cubre en [[listener.*.rules]].response_headers: \
                             transcríbalo a mano",
                        );
                    }
                }
                "balance" => {
                    let algorithm = args
                        .get(1)
                        .cloned()
                        .unwrap_or_else(|| "roundrobin".to_owned());
                    defaults.balance = Some(algorithm.clone());
                    if algorithm == "roundrobin" || algorithm == "leastconn" {
                        conv.done(
                            1,
                            &text,
                            context,
                            format!("balance por defecto «{algorithm}» en los backends generados"),
                        );
                    } else {
                        conv.gap(
                            1,
                            &text,
                            context,
                            format!(
                                "balance «{algorithm}» sin soporte: EQProxy usa roundrobin o leastconn ponderados"
                            ),
                        );
                    }
                }
                "timeout" => {
                    let name = args
                        .get(1)
                        .cloned()
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let value = args.get(2).cloned().unwrap_or_default();
                    if matches!(name.as_str(), "queue" | "tunnel") {
                        conv.gap(
                            1,
                            text.clone(),
                            context,
                            format!("«timeout {name}» sin equivalente: idle_timeout es el único plazo de inactividad"),
                        );
                    } else {
                        defaults.timeouts.insert(name.clone(), value.clone());
                        if convert_duration(conv, &value, "ms", &text, context).is_some() {
                            conv.done(1, &text, context, format!("timeout por defecto «{name}»"));
                        }
                    }
                }
                "option" => {
                    let option = args.get(1).map_or("", String::as_str);
                    if option == "forwardfor" {
                        defaults.forwardfor = true;
                        conv.done(
                            1,
                            &text,
                            context,
                            "[listener.*].forwarded_headers = \"append\" en cada listener",
                        );
                    } else {
                        let key = format!("option {option}");
                        match supported_manually(&key) {
                            Some(place) => conv.review(
                                1,
                                &text,
                                context,
                                format!("EQProxy sí lo cubre en {place}"),
                            ),
                            None => conv.gap(1, &text, context, "opción sin equivalente conocido"),
                        }
                    }
                }
                keyword => match supported_manually(keyword) {
                    Some(place) => conv.review(
                        1,
                        &text,
                        context,
                        format!("EQProxy sí lo cubre en {place}: transcríbalo a mano"),
                    ),
                    None => conv.review(
                        1,
                        text.clone(),
                        context,
                        "directiva de defaults sin traducción automática: revísela a mano",
                    ),
                },
            }
            conv.touch(&text, context, before)?;
        }
    }

    // Backends first: listeners reference them by name.
    for section in sections.iter().filter(|s| s.kind == Kind::Backend) {
        backend(conv, section, &defaults)?;
    }
    for section in sections.iter().filter(|s| s.kind == Kind::Listen) {
        backend_named(conv, section, &defaults)?;
    }
    for section in sections.iter().filter(|s| s.kind == Kind::Frontend) {
        frontend(conv, section, &defaults, None)?;
    }
    for section in sections.iter().filter(|s| s.kind == Kind::Listen) {
        frontend(conv, section, &defaults, Some(&section.name))?;
    }
    for section in sections.iter().filter(|s| s.kind == Kind::Other) {
        let context = format!("{} {}", kind_name(section.kind), section.name);
        let before = conv.notes.len();
        conv.gap(
            1,
            section.name.clone(),
            &context,
            format!(
                "sección «{}» sin soporte en EQProxy: revísela a mano",
                kind_name(section.kind)
            ),
        );
        conv.touch(&section.name, &context, before)?;
    }
    Ok(())
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Global => "global",
        Kind::Defaults => "defaults",
        Kind::Frontend => "frontend",
        Kind::Backend => "backend",
        Kind::Listen => "listen",
        Kind::Other => "sección",
    }
}

/// `backend { … }`.
fn backend(conv: &mut Conv, section: &Section, defaults: &Defaults) -> Result<(), ImportError> {
    backend_body(conv, section, defaults, false)
}

/// `listen { … }`: a backend **and** a frontend with the same name.
fn backend_named(
    conv: &mut Conv,
    section: &Section,
    defaults: &Defaults,
) -> Result<(), ImportError> {
    backend_body(conv, section, defaults, true)
}

#[allow(clippy::too_many_lines)]
fn backend_body(
    conv: &mut Conv,
    section: &Section,
    defaults: &Defaults,
    named: bool,
) -> Result<(), ImportError> {
    let context = format!(
        "{} {}",
        if named { "listen" } else { "backend" },
        section.name
    );
    let name = if named {
        let cleaned = super::sanitize_name(&section.name);
        if cleaned.is_empty() {
            conv.free_backend_name(&section.name)
        } else {
            cleaned
        }
    } else {
        conv.free_backend_name(&section.name)
    };
    let mut balance = defaults.balance.clone().unwrap_or_default();
    if balance != "roundrobin" && balance != "leastconn" {
        balance = String::new();
    }
    let mut backend = super::Backend {
        balance,
        ..super::Backend::default()
    };
    let mut checked = false;
    // `proxy_protocol`, `[backend.*.tls]` and `[backend.*.health_check]` are
    // backend-level fields: what a subset of the servers declares has to be
    // resolved after every line is known, never silently collapsed.
    let mut checked_by_server = false;
    let mut tls_owner: Option<String> = None;
    let mut check_owner: Option<(String, String, u32, u32)> = None;
    let mut seen: Vec<SeenServer> = Vec::new();
    let mut default_server: BTreeMap<String, String> = BTreeMap::new();

    for args in &section.lines {
        let before = conv.notes.len();
        let text = args.join(" ");
        let keyword = args[0].to_ascii_lowercase();
        match keyword.as_str() {
            "errorfile" | "errorloc" | "errorloc302" | "errorloc303" if !named => conv.review(
                1,
                &text,
                &context,
                "HAProxy declara páginas de error por backend; EQProxy las declara por listener: transcríbalas a [[listener.*.error_pages]] del listener que use este backend",
            ),
            "errorfile" | "errorloc" | "errorloc302" | "errorloc303" => {}
            "mode" => conv.info(
                1,
                &text,
                &context,
                "el modo (tcp/http) real lo fija cada listener de EQProxy",
            ),
            "balance" => {
                let algorithm = args
                    .get(1)
                    .cloned()
                    .unwrap_or_else(|| "roundrobin".to_owned());
                if algorithm == "roundrobin" || algorithm == "leastconn" {
                    backend.balance.clone_from(&algorithm);
                    conv.done(1, &text, &context, format!("balance = \"{algorithm}\""));
                } else if algorithm == "source" {
                    backend.affinity = Some(super::Affinity {
                        mode: "source".to_owned(),
                        cookie: None,
                    });
                    conv.done(
                        1,
                        &text,
                        &context,
                        "[backend.*.affinity] mode = \"source\" (hash de la IP del cliente)",
                    );
                } else {
                    conv.gap(
                        1,
                        &text,
                        &context,
                        format!(
                            "balance «{algorithm}» sin soporte: EQProxy emite roundrobin ponderado"
                        ),
                    );
                }
            }
            "server" => {
                server_line(
                    conv,
                    args,
                    &context,
                    &mut backend,
                    &default_server,
                    &mut checked,
                    &mut checked_by_server,
                    &mut tls_owner,
                    &mut check_owner,
                    &mut seen,
                );
            }
            "default-server" => {
                let mut declared: BTreeMap<String, String> = BTreeMap::new();
                server_params(&args[1..], &mut declared);
                for (key, value) in &declared {
                    let rendered = if value == "yes" {
                        key.clone()
                    } else {
                        format!("{key} {value}")
                    };
                    let rendered = format!("default-server {rendered}");
                    match key.as_str() {
                        "weight" | "maxconn" | "backup" | "check" | "inter" | "fall" | "rise"
                        | "ssl" | "verify" | "ca-file" | "sni" | "alpn" | "ssl-min-ver"
                        | "ssl-max-ver" | "send-proxy" | "source" | "slowstart" => conv.review(
                            1,
                            &rendered,
                            &context,
                            format!(
                                "default-server: «{key}» se hereda en cada línea server y se clasifica allí"
                            ),
                        ),
                        other => match server_param_verdict(other) {
                            Some((verdict, reason)) => {
                                verdict.record(conv, &rendered, &context, reason);
                            }
                            None => conv.gap(
                                1,
                                &rendered,
                                &context,
                                "parámetro de default-server sin clasificar: repórtelo",
                            ),
                        },
                    }
                }
                if declared.is_empty() {
                    conv.review(
                        1,
                        &text,
                        &context,
                        "default-server sin parámetros: no altera ninguna línea server",
                    );
                }
                default_server = declared;
            }
            "option" => {
                let option = args
                    .get(1)
                    .map_or_else(Default::default, |v| v.to_ascii_lowercase());
                if option == "httpchk" {
                    let mut health = backend
                        .health_check
                        .take()
                        .unwrap_or_else(Conv::default_health_check);
                    health.kind = Some("http");
                    // `option httpchk [METHOD] [URI[/VERSION]]`
                    let uri = args.get(2).filter(|value| value.starts_with('/'));
                    if let Some(uri) = uri {
                        let path = uri
                            .split_whitespace()
                            .next()
                            .unwrap_or("/")
                            .trim_end_matches("HTTP/1.1")
                            .trim_end_matches("HTTP/1.0");
                        health.http_path =
                            Some(if path.is_empty() { "/" } else { path }.to_owned());
                    }
                    backend.health_check = Some(health);
                    checked = true;
                    conv.done(
                        1,
                        &text,
                        &context,
                        "health_check con type = \"http\" (B-H6: status esperado y ruta)",
                    );
                } else if option == "forwardfor" {
                    conv.review(
                        1,
                        &text,
                        &context,
                        "[listener.*].forwarded_headers = \"append\" (se activa en el listener que use este backend)",
                    );
                } else {
                    match supported_manually(&format!("option {option}")) {
                        Some(place) => conv.review(
                            1,
                            &text,
                            &context,
                            format!("EQProxy sí lo cubre en {place}"),
                        ),
                        None => conv.gap(1, &text, &context, "opción sin equivalente conocido"),
                    }
                }
            }
            "http-check" => {
                if let Some(action) = args.get(1).map(|v| v.to_ascii_lowercase())
                    && action == "expect"
                {
                    let what = args.get(2).cloned().unwrap_or_default();
                    let value = args.get(3).cloned().unwrap_or_default();
                    if what == "status" {
                        let mut health = backend
                            .health_check
                            .take()
                            .unwrap_or_else(Conv::default_health_check);
                        health.kind = Some("http");
                        health.expect_status = Some(value.clone());
                        backend.health_check = Some(health);
                        checked = true;
                        conv.done(
                            1,
                            &text,
                            &context,
                            format!("health_check.expect_status = \"{value}\""),
                        );
                    } else {
                        conv.review(
                            1,
                            &text,
                            &context,
                            "http-check expect rstring: EQProxy solo compara el código de estado",
                        );
                    }
                } else {
                    conv.review(
                        1,
                        &text,
                        &context,
                        "http-check: EQProxy envía GET/HEAD con la ruta de health_check.http_path",
                    );
                }
            }
            "cookie" => {
                if let Some(name) = args.get(1) {
                    backend.affinity = Some(super::Affinity {
                        mode: "cookie".to_owned(),
                        cookie: Some(name.clone()),
                    });
                    conv.done(
                        1,
                        &text,
                        &context,
                        format!("[backend.*.affinity] mode = \"cookie\", cookie = \"{name}\""),
                    );
                } else {
                    conv.review(1, &text, &context, "cookie sin nombre: se ignora");
                }
            }
            "timeout" => {
                let kind = args
                    .get(1)
                    .cloned()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let value = args.get(2).cloned().unwrap_or_default();
                if matches!(kind.as_str(), "queue" | "tunnel") {
                    conv.gap(
                        1,
                        &text,
                        &context,
                        format!("«timeout {kind}» sin equivalente en este backend"),
                    );
                } else {
                    backend.timeouts.insert(kind.clone(), value);
                    conv.done(1, &text, &context, format!("timeout «{kind}» del backend"));
                }
            }
            "retries" => match args.get(1).and_then(|v| v.parse::<u32>().ok()) {
                Some(value) => {
                    backend.retries = value.min(5);
                    conv.done(1, &text, &context, format!("retries = {}", backend.retries));
                }
                None => conv.review(1, &text, &context, "retries no numérico: se deja 0"),
            },
            "maxqueue" => match args.get(1).and_then(|v| v.parse::<u32>().ok()) {
                Some(value) => {
                    backend.maxqueue = value.min(10_000);
                    conv.done(
                        1,
                        &text,
                        &context,
                        format!("maxqueue = {}", backend.maxqueue),
                    );
                }
                None => conv.review(1, &text, &context, "maxqueue no numérico: se deja 0"),
            },
            keyword => match supported_manually(keyword) {
                Some(place) => conv.review(
                    1,
                    &text,
                    &context,
                    format!("EQProxy sí lo cubre en {place}: transcríbalo a mano"),
                ),
                None => match unsupported(keyword) {
                    Some(reason) => conv.gap(1, &text, &context, reason),
                    None => conv.review(
                        1,
                        text.clone(),
                        &context,
                        "directiva de backend sin traducción automática: revísela a mano",
                    ),
                },
            },
        }
        conv.touch(&text, &context, before)?;
    }

    resolve_proxy_protocol(conv, &context, &mut backend, &seen);
    warn_backend_wide_tls(conv, &context, &backend, &seen);
    if checked_by_server {
        for server in seen.iter().filter(|server| !server.check) {
            conv.review(
                1,
                format!("server {} sin check", server.name),
                &context,
                "health_check es por backend: también se sondea este servidor, que no declara «check»; si no debe sondearse, separe el destino",
            );
        }
    }

    if checked && backend.health_check.is_none() {
        backend.health_check = Some(Conv::default_health_check());
    }
    if backend.servers.is_empty() {
        conv.reject(
            1,
            format!("{} {}", kind_name(section.kind), section.name),
            &context,
            "backend sin servidores traducibles: se omite",
        );
        return Ok(());
    }
    if name != section.name && !named {
        conv.review(
            1,
            format!("backend {}", section.name),
            &context,
            format!("renombrado a «{name}» (el nombre no es válido o ya estaba usado)"),
        );
    }
    conv.add_backend(name, backend);
    Ok(())
}

/// One `server name address [params]` line.
///
/// Every parameter is classified: the ones the schema holds per server
/// (`weight`, `maxconn`, `backup`, `source`) are converted; the ones that land
/// on a backend-level field (`ssl`, `check`, `send-proxy`) are resolved
/// against the other servers of the backend; the rest get their own reason
/// from [`server_param_verdict`]. Nothing is dropped in silence.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn server_line(
    conv: &mut Conv,
    args: &[String],
    context: &str,
    backend: &mut super::Backend,
    defaults: &BTreeMap<String, String>,
    checked: &mut bool,
    checked_by_server: &mut bool,
    tls_owner: &mut Option<String>,
    check_owner: &mut Option<(String, String, u32, u32)>,
    seen: &mut Vec<SeenServer>,
) {
    if args.len() < 3 {
        conv.review(
            1,
            args.join(" "),
            context,
            "línea server incompleta: se omite",
        );
        return;
    }
    let name = args[1].clone();
    let raw = args[2].clone();
    // Parameters declared on this line, kept apart from `default-server`'s so
    // an inherited one is classified once (at its `default-server` line)
    // instead of once per server, and so an unsupported default cannot hide.
    let mut own: BTreeMap<String, String> = BTreeMap::new();
    server_params(&args[3..], &mut own);
    let mut params = defaults.clone();
    params.extend(own.iter().map(|(key, value)| (key.clone(), value.clone())));
    let Some(addr) = normalize_addr(conv, &raw, None, &format!("server {name}"), context, true)
    else {
        return;
    };
    conv.done(
        1,
        format!("server {name} {raw}"),
        context,
        format!("servidor {addr}"),
    );
    let ssl_on = params.contains_key("ssl");
    let check_on = params.get("check").is_some_and(|value| value != "no");

    // `source` (ADR-0043) is a per-server field: a literal IP, never a name.
    let source = params.get("source").and_then(|value| {
        let (ip, port) = split_source(value);
        let directive = format!("server {name} source {value}");
        if let Err(why) = ip.parse::<std::net::IpAddr>() {
            conv.gap(
                1,
                &directive,
                context,
                format!("«{why}»: el esquema no resuelve nombres para la dirección de origen"),
            );
            return None;
        }
        if addr.starts_with("unix:") {
            conv.gap(
                1,
                &directive,
                context,
                "«source» no aplica a un destino Unix: no hay socket TCP que enlazar (ADR-0043)",
            );
            return None;
        }
        match port {
            Some(port) => conv.review(
                1,
                &directive,
                context,
                format!("source = \"{ip}\" (EQProxy fija la IP de origen, no el puerto {port})"),
            ),
            None => conv.done(
                1,
                &directive,
                context,
                format!(
                    "source = \"{ip}\" (dirección de origen del socket de salida, por servidor)"
                ),
            ),
        }
        Some(ip)
    });

    let mut weight = 1u32;
    if let Some(value) = params.get("weight") {
        match value.parse::<u32>() {
            Ok(parsed) if parsed > 256 => {
                weight = 256;
                conv.review(
                    1,
                    format!("weight {parsed}"),
                    context,
                    "weight > 256: recortado",
                );
            }
            Ok(parsed) => weight = parsed,
            Err(_) => conv.review(
                1,
                format!("weight {value}"),
                context,
                "weight no numérico: 1",
            ),
        }
    }
    // `down` and `disabled` are different states in HAProxy; both drain the
    // server here, and each one says so with its own wording.
    if params.contains_key("down") {
        weight = 0;
        conv.review(
            1,
            format!("server {name} down"),
            context,
            "«down» ≈ weight = 0: fuera de servicio, EQProxy lo sigue chequeando",
        );
    }
    if params.contains_key("disabled") {
        weight = 0;
        conv.review(
            1,
            format!("server {name} disabled"),
            context,
            "«disabled» ≈ weight = 0: nace fuera de rotación; HAProxy exige reactivarlo a mano y EQProxy lo recupera con el chequeo",
        );
    }
    let backup = params.contains_key("backup");
    if backup {
        conv.done(
            1,
            format!("server {name} backup"),
            context,
            "backup = true (solo se usa cuando ningún primario es elegible)",
        );
    }

    if ssl_on {
        let verify = match params.get("verify").map(|value| value.to_ascii_lowercase()) {
            Some(value) if matches!(value.as_str(), "none" | "off" | "0") => {
                conv.review(
                    1,
                    format!("server {name} verify none"),
                    context,
                    "verify = false: EQProxy verifica por defecto; desactivarlo tiene riesgo",
                );
                false
            }
            _ => true,
        };
        let ca_file = params.get("ca-file").cloned();
        let server_name = params.get("sni").cloned();
        let alpn: Vec<String> = params.get("alpn").map_or_else(Vec::new, |value| {
            value
                .split(',')
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect()
        });
        let min_version = params
            .get("ssl-min-ver")
            .and_then(|raw| tls_version(conv, raw, &name, context, "ssl-min-ver"));
        // `[backend.*.tls]` has `min_version` but no `max_version`: the cap is
        // parsed to name exactly what is lost, not to emit it.
        let max_version = params
            .get("ssl-max-ver")
            .and_then(|raw| tls_version(conv, raw, &name, context, "ssl-max-ver"));
        let identity = (
            verify,
            ca_file.clone(),
            server_name.clone(),
            alpn.clone(),
            min_version,
        );
        let current = backend.tls.as_ref().map(|current| {
            (
                current.verify,
                current.ca_file.clone(),
                current.server_name.clone(),
                current.alpn.clone(),
                current.min_version,
            )
        });
        let declared: Vec<String> = own
            .iter()
            .filter(|(key, _)| {
                matches!(
                    key.as_str(),
                    "ssl"
                        | "verify"
                        | "ca-file"
                        | "sni"
                        | "alpn"
                        | "ssl-min-ver"
                        | "ssl-max-ver"
                        | "crt"
                )
            })
            .map(|(key, value)| {
                if value == "yes" {
                    key.clone()
                } else {
                    format!("{key} {value}")
                }
            })
            .collect();
        let accepted = match (tls_owner.clone(), current) {
            (Some(owner), Some(current)) if current != identity => {
                conv.gap(
                    1,
                    format!("server {name} ssl"),
                    context,
                    format!(
                        "identidad TLS por servidor: [backend.*.tls] es única y ya la fija «{owner}»; este servidor declara {} — separe este destino en otro backend o repita la misma identidad",
                        declared.join(", ")
                    ),
                );
                false
            }
            (Some(_), Some(_)) => true,
            _ => {
                backend.tls = Some(super::BackendTls {
                    verify,
                    ca_file,
                    server_name,
                    alpn,
                    min_version,
                });
                *tls_owner = Some(name.clone());
                true
            }
        };
        if accepted {
            conv.done(
                1,
                format!("server {name} ssl"),
                context,
                "[backend.*.tls] (verify, ca_file, server_name, alpn)",
            );
            if let Some(version) = min_version {
                let raw = params.get("ssl-min-ver").map_or(version, String::as_str);
                conv.done(
                    1,
                    format!("server {name} ssl-min-ver {raw}"),
                    context,
                    format!("[backend.*.tls].min_version = \"{version}\""),
                );
            }
            if let Some(raw) = params.get("ssl-max-ver") {
                match max_version {
                    Some("1.3") => conv.info(
                        1,
                        format!("server {name} ssl-max-ver {raw}"),
                        context,
                        "TLS 1.3 es el techo de EQProxy: no hay nada que capar",
                    ),
                    Some("1.2") => conv.degraded(
                        1,
                        format!("server {name} ssl-max-ver {raw}"),
                        context,
                        super::Degradation::ProtocolPolicy,
                        "[backend.*.tls] no tiene max_version: se emite min_version y el handshake aún podría negociar TLS 1.3",
                    ),
                    _ => {}
                }
            }
            if let Some(crt) = params.get("crt") {
                conv.degraded(
                    1,
                    format!("server {name} crt {crt}"),
                    context,
                    super::Degradation::ClientCertificate,
                    format!(
                        "«{crt}» no tiene campo en [backend.*.tls]; el resto de TLS sí se emite"
                    ),
                );
            }
        }
    }

    if check_on {
        *checked = true;
        *checked_by_server = true;
        // A copy: a divergent server must not overwrite the policy the
        // backend already emits for its siblings.
        let mut health = backend
            .health_check
            .clone()
            .unwrap_or_else(Conv::default_health_check);
        if let Some(inter) = params.get("inter")
            && let Some(value) = convert_duration(conv, inter, "ms", "inter", context)
        {
            health.interval = value;
        }
        if let Some(fall) = params
            .get("fall")
            .and_then(|value| value.parse::<u32>().ok())
        {
            health.fall = fall.max(1);
        }
        if let Some(rise) = params
            .get("rise")
            .and_then(|value| value.parse::<u32>().ok())
        {
            health.rise = rise.max(1);
        }
        let identity = (health.interval.clone(), health.fall, health.rise);
        let divergent = check_owner
            .as_ref()
            .is_some_and(|(_, interval, fall, rise)| {
                (*interval != identity.0) || (*fall != identity.1) || (*rise != identity.2)
            });
        if let (Some((owner, interval, fall, rise)), true) = (check_owner.clone(), divergent) {
            conv.gap(
                1,
                format!("server {name} check"),
                context,
                format!(
                    "health_check es por backend y ya lo fija «{owner}» ({interval}, fall {fall}, rise {rise}); este servidor declara {} — sin chequeo por servidor: separe este destino en otro backend",
                    identity.0
                ),
            );
        } else {
            if check_owner.is_none() {
                *check_owner = Some((name.clone(), identity.0.clone(), identity.1, identity.2));
            }
            backend.health_check = Some(health);
            conv.done(
                1,
                format!("server {name} check"),
                context,
                "health_check activo (interval/fall/rise)",
            );
        }
    }

    // `server … maxconn N` (B-H16): per-server concurrency cap, real field in
    // the schema since v0.8.5. A non-numeric value is a review, never a
    // silent 0.
    let maxconn = match params.get("maxconn") {
        Some(raw) => {
            if let Ok(value) = raw.parse::<u32>() {
                conv.done(
                    1,
                    format!("server {name} maxconn {value}"),
                    context,
                    format!(
                        "maxconn = {value} (tope de intercambios concurrentes de este servidor)"
                    ),
                );
                value
            } else {
                conv.review(
                    1,
                    format!("server {name} maxconn {raw}"),
                    context,
                    "maxconn no numérico: se omite el tope por servidor",
                );
                0
            }
        }
        None => 0,
    };
    if params.contains_key("slowstart") {
        conv.review(
            1,
            format!("server {name} slowstart"),
            context,
            "[backend.*].slow_start (ventana del backend, no por servidor)",
        );
    }

    // Everything else the line declares gets its own verdict: a parameter
    // with no dedicated mapping never disappears.
    for (key, value) in &own {
        if key == "source" {
            continue;
        }
        let rendered = if value == "yes" {
            key.clone()
        } else {
            format!("{key} {value}")
        };
        match key.as_str() {
            "weight" | "maxconn" | "backup" | "down" | "disabled" | "send-proxy" | "slowstart"
            | "ssl" => {}
            "check" => {
                if value == "no" {
                    conv.info(
                        1,
                        &rendered,
                        context,
                        "chequeo desactivado para este servidor («no-check»)",
                    );
                }
            }
            "inter" | "fall" | "rise" => {
                if !check_on {
                    conv.info(
                        1,
                        &rendered,
                        context,
                        format!("«{key}» sin «check»: no tiene efecto"),
                    );
                }
            }
            "verify" | "ca-file" | "sni" | "alpn" | "ssl-min-ver" | "ssl-max-ver" | "crt" => {
                if !ssl_on {
                    conv.info(
                        1,
                        &rendered,
                        context,
                        format!("«{key}» sin «ssl»: no tiene efecto en una conexión en claro"),
                    );
                }
            }
            "no-backup" => conv.info(
                1,
                &rendered,
                context,
                "«no-backup»: el servidor es primario (EQProxy lo emite así)",
            ),
            other => {
                let directive = format!("server {name} {rendered}");
                match server_param_verdict(other) {
                    Some((verdict, reason)) => {
                        verdict.record(conv, &directive, context, reason);
                    }
                    None => conv.gap(
                        1,
                        &directive,
                        context,
                        "parámetro de servidor sin clasificar: repórtelo",
                    ),
                }
            }
        }
    }

    backend.servers.push(super::Server {
        addr,
        weight,
        backup,
        maxconn,
        source,
    });
    seen.push(SeenServer {
        name,
        ssl: ssl_on,
        send_proxy: params.contains_key("send-proxy"),
        check: check_on,
    });
}

/// `ssl-min-ver`/`ssl-max-ver` → the two versions `EQProxy` knows.
fn tls_version(
    conv: &mut Conv,
    raw: &str,
    server: &str,
    context: &str,
    flag: &str,
) -> Option<&'static str> {
    match raw.to_ascii_lowercase().as_str() {
        "tlsv1.2" => Some("1.2"),
        "tlsv1.3" => Some("1.3"),
        _ => {
            conv.review(
                1,
                format!("server {server} {flag} {raw}"),
                context,
                "solo TLSv1.2 y TLSv1.3 existen en EQProxy (1.0/1.1 nunca)",
            );
            None
        }
    }
}

/// Splits `source` into a literal address and the optional fixed port.
fn split_source(value: &str) -> (String, Option<String>) {
    let value = value.trim().trim_matches(['"', '\'']);
    if value.parse::<std::net::IpAddr>().is_ok() {
        return (value.to_owned(), None);
    }
    match value.rsplit_once(':') {
        Some((ip, port)) if !ip.contains(':') && port.chars().all(|ch| ch.is_ascii_digit()) => {
            (ip.to_owned(), Some(port.to_owned()))
        }
        _ => (value.to_owned(), None),
    }
}

/// Resolves `send-proxy` against the whole backend.
///
/// `[backend.*].proxy_protocol` is one value for every server, so a subset
/// that declares PROXY v1 cannot be emitted: the servers that did not declare
/// it would receive a PROXY header they never expect. The conversion refuses
/// to collapse that and names the servers to split.
fn resolve_proxy_protocol(
    conv: &mut Conv,
    context: &str,
    backend: &mut super::Backend,
    seen: &[SeenServer],
) {
    let declaring: Vec<&SeenServer> = seen.iter().filter(|server| server.send_proxy).collect();
    if declaring.is_empty() {
        backend.proxy_protocol_v1 = false;
        return;
    }
    if declaring.len() == seen.len() {
        backend.proxy_protocol_v1 = true;
        for server in declaring {
            conv.done(
                1,
                format!("server {} send-proxy", server.name),
                context,
                "proxy_protocol = \"v1\" (todos los servidores lo declaran)",
            );
        }
        return;
    }
    backend.proxy_protocol_v1 = false;
    let others = seen.len() - declaring.len();
    for server in declaring {
        conv.gap(
            1,
            format!("server {} send-proxy", server.name),
            context,
            format!(
                "«send-proxy» es por servidor y [backend.*].proxy_protocol es por backend: no se emite para no anunciar PROXY a los {others} servidor(es) que no lo declaran; separe este destino en otro backend y active proxy_protocol = \"v1\""
            ),
        );
    }
}

/// Warns the servers that ride on a TLS policy a sibling declared.
fn warn_backend_wide_tls(
    conv: &mut Conv,
    context: &str,
    backend: &super::Backend,
    seen: &[SeenServer],
) {
    if backend.tls.is_none() {
        return;
    }
    for server in seen.iter().filter(|server| !server.ssl) {
        conv.review(
            1,
            format!("server {} sin ssl", server.name),
            context,
            "el backend emite [backend.*.tls] para todos sus servidores y este no declara «ssl»: separe los destinos TLS en otro backend",
        );
    }
}

/// `frontend { … }` and the frontend half of `listen { … }`.
#[allow(clippy::too_many_lines)]
fn frontend(
    conv: &mut Conv,
    section: &Section,
    defaults: &Defaults,
    combined_backend: Option<&str>,
) -> Result<(), ImportError> {
    let context = format!(
        "{} {}",
        if combined_backend.is_some() {
            "listen"
        } else {
            "frontend"
        },
        section.name
    );
    let mut mode = defaults.mode.clone().unwrap_or_else(|| "http".to_owned());
    let mut binds: Vec<Vec<String>> = Vec::new();
    let mut default_backend: Option<String> = None;
    let mut timeouts: BTreeMap<String, String> = BTreeMap::new();
    let mut maxconn = defaults.maxconn.unwrap_or(1024);
    let mut forwarded = defaults.forwardfor;
    let mut force_proxy_date = defaults.force_proxy_date;
    let mut set_headers: Vec<HeaderOp> = Vec::new();
    let mut deny_rules: Vec<Rule> = Vec::new();
    let mut path_rules: Vec<Rule> = Vec::new();
    let mut pending_rewrites: Vec<Rule> = Vec::new();
    // Inherited `errorfile`/`errorloc` directives (defaults) plus the ones
    // declared here. A frontend declaration for a code replaces the
    // inherited one instead of duplicating it.
    let mut error_pages: Vec<super::ErrorPageIr> = Vec::new();
    for (code, file) in &defaults.errorfiles {
        upsert_error_page(
            &mut error_pages,
            super::ErrorPageIr {
                codes: vec![*code],
                file: Some(file.clone()),
                body: None,
                location: None,
                raw: true,
                status: None,
                intercept: false,
            },
        );
    }
    for (code, (location, status)) in &defaults.errorlocs {
        upsert_error_page(
            &mut error_pages,
            super::ErrorPageIr {
                codes: vec![*code],
                file: None,
                body: None,
                location: Some(location.clone()),
                raw: false,
                status: Some(*status),
                intercept: false,
            },
        );
    }

    for args in &section.lines {
        let before = conv.notes.len();
        let text = args.join(" ");
        let keyword = args[0].to_ascii_lowercase();
        match keyword.as_str() {
            "mode" => {
                mode = args.get(1).cloned().unwrap_or_else(|| "http".to_owned());
                conv.info(1, &text, &context, format!("modo del listener «{mode}»"));
            }
            "bind" => {
                binds.push(args[1..].to_vec());
                conv.done(
                    1,
                    text.clone(),
                    &context,
                    "listener de EQProxy sobre esta dirección",
                );
            }
            "maxconn" => match args.get(1).and_then(|v| v.parse::<u32>().ok()) {
                Some(value) => {
                    maxconn = value;
                    conv.done(1, &text, &context, format!("listener.maxconn = {value}"));
                }
                None => conv.review(1, &text, &context, "maxconn no numérico: se usa 1024"),
            },
            "errorfile" => match parse_errorfile(args) {
                Some((code, file)) => {
                    upsert_error_page(
                        &mut error_pages,
                        super::ErrorPageIr {
                            codes: vec![code],
                            file: Some(file.clone()),
                            body: None,
                            location: None,
                            raw: true,
                            status: None,
                            intercept: false,
                        },
                    );
                    conv.done(
                        1,
                        &text,
                        &context,
                        format!(
                            "[[listener.*.error_pages]] codes = [{code}], file = {file:?}, \
                             format = \"raw\""
                        ),
                    );
                }
                None => conv.review(
                    1,
                    &text,
                    &context,
                    "errorfile espera un código 400–599 y un fichero de respuesta HTTP completa",
                ),
            },
            "errorloc" | "errorloc302" | "errorloc303" => {
                match (
                    args.get(1).and_then(|code| code.parse::<u16>().ok()),
                    args.get(2),
                ) {
                    (Some(code), Some(location)) => {
                        let status = if keyword == "errorloc303" { 303 } else { 302 };
                        upsert_error_page(
                            &mut error_pages,
                            super::ErrorPageIr {
                                codes: vec![code],
                                file: None,
                                body: None,
                                location: Some(location.clone()),
                                raw: false,
                                status: Some(status),
                                intercept: false,
                            },
                        );
                        conv.done(
                            1,
                            &text,
                            &context,
                            format!(
                                "[[listener.*.error_pages]] codes = [{code}], location = \"{location}\", status = {status}"
                            ),
                        );
                    }
                    _ => conv.review(
                        1,
                        &text,
                        &context,
                        "errorloc sin código y URL: transcríbalo a [[listener.*.error_pages]].location",
                    ),
                }
            }
            "default_backend" => {
                default_backend = args.get(1).cloned();
                conv.done(
                    1,
                    &text,
                    &context,
                    "backend de respaldo del listener (el `backend` de [listener.*])",
                );
            }
            "use_backend" => {
                let target = args.get(1).cloned().unwrap_or_default();
                let condition = args.iter().position(|arg| arg == "if" || arg == "unless");
                match condition {
                    None => {
                        default_backend = default_backend.or(Some(target.clone()));
                        conv.review(
                            1,
                            &text,
                            &context,
                            format!("use_backend sin condición → backend de respaldo «{target}»"),
                        );
                    }
                    Some(position) => {
                        let negated = args[position] == "unless";
                        let resolved = if conv.has_backend(&super::sanitize_name(&target)) {
                            Some(super::sanitize_name(&target))
                        } else if conv.has_backend(&target) {
                            Some(target.clone())
                        } else {
                            None
                        };
                        match (condition_rule(&args[position + 1..], &target), resolved) {
                            (Some(mut rule), Some(resolved)) if !negated => {
                                rule.use_backend = Some(resolved.clone());
                                conv.done(
                                    1,
                                    &text,
                                    &context,
                                    format!("regla [[listener.*.rules]] → «{resolved}»"),
                                );
                                // A `set-path` whose replacement is this rule's
                                // prefix needs a rule for the *source* prefix that
                                // rewrites into it: it is the same backend, one
                                // step earlier in the chain.
                                let mut rewritten = Vec::new();
                                for pending in &pending_rewrites {
                                    if pending.host == rule.host
                                        && pending.rewrite_prefix.is_some()
                                        && pending.rewrite_prefix == rule.path_prefix
                                        && pending.path_prefix.is_some()
                                    {
                                        let mut clone = rule.clone();
                                        clone.path_prefix.clone_from(&pending.path_prefix);
                                        clone.path = None;
                                        clone.rewrite_prefix.clone_from(&pending.rewrite_prefix);
                                        clone.name = format!("{} (rewrite)", rule.name);
                                        rewritten.push(clone);
                                    }
                                }
                                path_rules.extend(rewritten);
                                path_rules.push(rule);
                            }
                            (Some(_), None) => conv.reject(
                                1,
                                &text,
                                &context,
                                format!(
                                    "use_backend «{target}»: el backend no existe o no fue traducible, así que la regla no se emite"
                                ),
                            ),
                            (Some(_), Some(_)) => conv.gap(
                                1,
                                &text,
                                &context,
                                "«unless» no se traduce: las reglas de EQProxy solo expresan la condición positiva",
                            ),
                            (None, _) => conv.gap(
                                1,
                                &text,
                                &context,
                                "condición ACL sin traducción a [[listener.*.rules]]: revísela a mano",
                            ),
                        }
                    }
                }
            }
            "timeout" => {
                let kind = args
                    .get(1)
                    .cloned()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let value = args.get(2).cloned().unwrap_or_default();
                if matches!(kind.as_str(), "queue" | "tunnel") {
                    conv.gap(
                        1,
                        &text,
                        &context,
                        format!("«timeout {kind}» sin equivalente"),
                    );
                } else {
                    timeouts.insert(kind, value);
                    conv.done(1, &text, &context, "timeout del listener");
                }
            }
            "option" => {
                let option = args
                    .get(1)
                    .map_or_else(Default::default, |v| v.to_ascii_lowercase());
                if option == "forwardfor" {
                    forwarded = true;
                    conv.done(
                        1,
                        &text,
                        &context,
                        "forwarded_headers = \"append\" (X-Forwarded-For con la IP del cliente)",
                    );
                } else {
                    match supported_manually(&format!("option {option}")) {
                        Some(place) => conv.review(
                            1,
                            &text,
                            &context,
                            format!("EQProxy sí lo cubre en {place}"),
                        ),
                        None => conv.gap(1, &text, &context, "opción sin equivalente conocido"),
                    }
                }
            }
            "http-request" => {
                http_request(
                    conv,
                    args,
                    &context,
                    &mut set_headers,
                    &mut deny_rules,
                    &mut path_rules,
                    &mut pending_rewrites,
                    &mut forwarded,
                );
            }
            "http-response" => {
                if is_current_date_response_rule(args) && mode == "http" {
                    force_proxy_date = true;
                    conv.done(
                        1,
                        &text,
                        &context,
                        "force_proxy_date = true (fecha actual del proxy, política equivalente a date,http_date)",
                    );
                } else if is_current_date_response_rule(args) {
                    conv.review(
                        1,
                        &text,
                        &context,
                        "force_proxy_date solo aplica a listeners HTTP; el modo de este listener no lo es",
                    );
                } else {
                    conv.review(
                        1,
                        &text,
                        &context,
                        "EQProxy sí lo cubre en [[listener.*.rules]].response_headers: \
                         transcríbalo a mano",
                    );
                }
            }
            keyword => match supported_manually(keyword) {
                Some(place) => conv.review(
                    1,
                    &text,
                    &context,
                    format!("EQProxy sí lo cubre en {place}: transcríbalo a mano"),
                ),
                None => match unsupported(keyword) {
                    Some(reason) => conv.gap(1, &text, &context, reason),
                    None => conv.review(
                        1,
                        &text,
                        &context,
                        "directiva de frontend sin traducción automática: revísela a mano",
                    ),
                },
            },
        }
        conv.touch(&text, &context, before)?;
    }

    // Resolve the fallback backend.
    let backend_name = match combined_backend {
        Some(name) => {
            let wanted = super::sanitize_name(name);
            if conv.has_backend(&wanted) {
                Some(wanted)
            } else {
                None
            }
        }
        None => {
            if let Some(reference) = default_backend.clone() {
                let wanted = super::sanitize_name(&reference);
                if conv.has_backend(&wanted) {
                    Some(wanted)
                } else if conv.has_backend(&reference) {
                    Some(reference)
                } else {
                    conv.reject(
                        1,
                        format!("default_backend {reference}"),
                        &context,
                        "el backend referenciado no existe o no fue traducible: listener omitido",
                    );
                    None
                }
            } else {
                let only = conv.only_backend();
                if let Some(name) = only {
                    conv.review(
                        1,
                        &context,
                        &context,
                        format!("sin default_backend: se asume el único backend «{name}»"),
                    );
                    Some(name)
                } else {
                    conv.reject(
                    1,
                    &context,
                    &context,
                    "sin default_backend traducible: EQProxy exige un backend o un redirect por listener",
                );
                    None
                }
            }
        }
    };
    let Some(backend_name) = backend_name else {
        return Ok(());
    };

    if binds.is_empty() {
        binds.push(vec!["0.0.0.0:80".to_owned()]);
        conv.review(
            1,
            "bind",
            &context,
            "sin bind: se asume 0.0.0.0:80 (revíselo antes de aplicar)",
        );
    }

    for bind in binds {
        let raw = bind
            .first()
            .cloned()
            .unwrap_or_else(|| "0.0.0.0:80".to_owned());
        let flags: Vec<String> = bind.iter().skip(1).cloned().collect();
        let has = |needle: &str| flags.iter().any(|flag| flag.eq_ignore_ascii_case(needle));
        let ssl = has("ssl");
        let mut cert: Option<String> = None;
        let mut alpn: Vec<String> = Vec::new();
        let mut min_version: Option<&'static str> = None;
        let mut max_version: Option<&'static str> = None;
        let mut quic = false;
        let mut index = 0;
        while index < flags.len() {
            let flag = flags[index].to_ascii_lowercase();
            match flag.as_str() {
                "ssl" => {}
                "crt" => {
                    cert = flags.get(index + 1).cloned();
                    index += 1;
                }
                "alpn" => {
                    if let Some(value) = flags.get(index + 1) {
                        alpn = value
                            .split(',')
                            .map(|item| item.trim().to_owned())
                            .filter(|item| !item.is_empty())
                            .collect();
                    }
                    index += 1;
                }
                "quic" | "proto" => {
                    if flag == "quic" || flags.get(index + 1).is_some_and(|v| v == "quic") {
                        quic = true;
                    }
                    if flag == "proto" {
                        index += 1;
                    }
                }
                "name" | "accept-proxy" => {
                    if flag == "name" {
                        index += 1;
                    } else {
                        conv.review(
                            1,
                            "accept-proxy",
                            &context,
                            "[listener.*].proxy_receive + proxy_allow (allowlist obligatoria): actívelo a mano",
                        );
                    }
                }
                "crt-list" => conv.gap(
                    1,
                    "crt-list",
                    &context,
                    "varios certificados por SNI: EQProxy lo soporta en [listener.*.tls].certs; transcríbalo a mano",
                ),
                "ssl-min-ver" | "ssl-max-ver" => {
                    let value = flags.get(index + 1).map_or("", String::as_str);
                    let parsed = match value.to_ascii_lowercase().as_str() {
                        "tlsv1.2" => Some("1.2"),
                        "tlsv1.3" => Some("1.3"),
                        _ => None,
                    };
                    match parsed {
                        Some(version) if flag == "ssl-min-ver" => min_version = Some(version),
                        Some(version) => max_version = Some(version),
                        None => conv.review(
                            1,
                            format!("{flag} {value}"),
                            &context,
                            "solo TLSv1.2 y TLSv1.3 existen en EQProxy (1.0/1.1 nunca)",
                        ),
                    }
                    index += 1;
                }
                other => {
                    if matches!(
                        other,
                        "tfo" | "v4v6" | "v6v4" | "deferred" | "prefer-client-ciphers" | "strict-sni"
                            | "allow-0rtt" | "npn" | "extended-negotiation" | "no-tlsv10"
                            | "no-tlsv11" | "no-tlsv12" | "no-tlsv13" | "no-sslv3"
                            | "ciphers" | "ciphersuites" | "ca-ignore-err"
                            | "crt-ignore-err" | "crl-file" | "ecdhe" | "dhe" | "curves"
                    ) {
                        conv.review(
                            1,
                            other.to_owned(),
                            &context,
                            "flag de bind sin equivalente exacto (se ignora)",
                        );
                        if matches!(other, "ciphers" | "ciphersuites" | "curves") {
                            index += 1;
                        }
                    } else {
                        conv.gap(
                            1,
                            other.to_owned(),
                            &context,
                            "flag de bind sin equivalente conocido",
                        );
                    }
                }
            }
            index += 1;
        }

        let Some(addr) = normalize_addr(
            conv,
            &raw,
            Some(if ssl { 443 } else { 80 }),
            &format!("bind {raw}"),
            &context,
            false,
        ) else {
            continue;
        };

        let tls = if ssl || cert.is_some() {
            if let Some(cert) = cert {
                conv.review(
                    1,
                    format!("crt {cert}"),
                    &context,
                    format!(
                        "HAProxy usa un PEM combinado: EQProxy exige cert y key separados — se emite key = «{cert}.key» y hay que corregirlo"
                    ),
                );
                Some(ListenerTls {
                    certs: Vec::new(),
                    key: format!("{cert}.key"),
                    cert,
                    alpn: alpn.clone(),
                    min_version,
                    max_version,
                    client_ca: None,
                })
            } else {
                conv.reject(
                    1,
                    "bind ssl",
                    &context,
                    "TLS sin «crt»: no hay certificado; el listener se emite en claro",
                );
                None
            }
        } else {
            None
        };

        let name = conv.free_listener_name(&section.name);
        let mut listener = Listener::new(
            addr,
            if mode == "tcp" { "tcp" } else { "http" },
            backend_name.clone(),
        );
        listener.maxconn = maxconn.max(1);
        listener.tls = tls;
        listener.quic = quic && listener.tls.is_some();
        listener.forwarded_headers = if forwarded && listener.mode == "http" {
            Some("append")
        } else {
            None
        };

        let effective = |kind: &str| -> Option<String> {
            timeouts
                .get(kind)
                .cloned()
                .or_else(|| defaults.timeouts.get(kind).cloned())
        };
        if let Some(value) = effective("connect") {
            listener.connect_timeout = convert_duration(
                conv,
                &value,
                "ms",
                &format!("timeout connect {value}"),
                &context,
            );
        }
        if let Some(value) = effective("http-request") {
            listener.client_header_timeout = convert_duration(
                conv,
                &value,
                "ms",
                &format!("timeout http-request {value}"),
                &context,
            );
        }
        if let Some(value) = effective("server") {
            listener.server_header_timeout = convert_duration(
                conv,
                &value,
                "ms",
                &format!("timeout server {value}"),
                &context,
            );
        }
        let client = effective("client");
        let server = effective("server").or_else(|| effective("client"));
        if let Some(value) = client.clone().or(server.clone()) {
            listener.idle_timeout = convert_duration(
                conv,
                &value,
                "ms",
                &format!("timeout client/server {value}"),
                &context,
            );
        }
        if client.is_some() && server.is_some() && client != server {
            conv.review(
                1,
                "timeout client/server",
                &context,
                "EQProxy tiene un solo idle_timeout bidireccional: se usa el menor de los dos",
            );
        }

        // Rules: denies first, then the conditional ones, each carrying the
        // unconditional header edits (HAProxy applies them to every request).
        let mut rules: Vec<Rule> = Vec::new();
        rules.extend(deny_rules.iter().cloned());
        for mut rule in path_rules.iter().cloned() {
            if let Some(pending) = pending_rewrites.iter().find(|pending| {
                pending.host == rule.host
                    && pending.path_prefix.is_some()
                    && pending.path_prefix == rule.path_prefix
            }) {
                rule.rewrite_prefix.clone_from(&pending.rewrite_prefix);
            }
            if !set_headers.is_empty() {
                rule.set_headers.extend(set_headers.iter().cloned());
            }
            rules.push(rule);
        }
        if !set_headers.is_empty() && rules.iter().all(|rule| rule.set_headers.is_empty()) {
            // A rule needs at least one match condition, so an unconditional
            // header edit cannot be a rule of its own: it is named instead of
            // inventing a condition that would narrow its scope.
            conv.review(
                1,
                "http-request set-header",
                &context,
                format!(
                    "sin una condición a la que asociarlo no se emite (una regla necesita condición): \
                     añada [[]] a mano en [listener.*.rules] con {}",
                    set_headers
                        .iter()
                        .map(|op| format!("set_headers name = \"{}\"", op.name))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
        }
        listener.rules = rules;
        listener.force_proxy_date = force_proxy_date && listener.mode == "http";

        conv.done(
            1,
            format!("bind {raw}"),
            &context,
            format!(
                "listener «{name}» ({}) → backend «{backend_name}»",
                listener.mode
            ),
        );
        listener.error_pages.clone_from(&error_pages);
        conv.add_listener(name, listener);
    }
    Ok(())
}

/// `http-request {action}` in a frontend.
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn http_request(
    conv: &mut Conv,
    args: &[String],
    context: &str,
    set_headers: &mut Vec<HeaderOp>,
    deny_rules: &mut Vec<Rule>,
    path_rules: &mut Vec<Rule>,
    pending_rewrites: &mut Vec<Rule>,
    forwarded: &mut bool,
) {
    let text = args.join(" ");
    let action = args
        .get(1)
        .map_or_else(Default::default, |value| value.to_ascii_lowercase());
    match action.as_str() {
        "set-header" | "add-header" => {
            let (Some(name), Some(value)) = (args.get(2), args.get(3)) else {
                conv.review(1, &text, context, "set-header incompleto: se ignora");
                return;
            };
            if value.contains("%[") {
                conv.review(
                    1,
                    &text,
                    context,
                    "plantilla de HAProxy («%[…]») sin soporte: las cabeceras de EQProxy admiten $remote_addr, $host y $scheme",
                );
                return;
            }
            let op = HeaderOp {
                name: name.clone(),
                value: value.clone(),
            };
            let extra = args.iter().position(|arg| arg == "if" || arg == "unless");
            if extra.is_some() {
                conv.review(
                    1,
                    text.clone(),
                    context,
                    "cabecera condicionada por ACL: EQProxy la aplica a toda petición que case con la regla; revísela",
                );
            }
            if action == "add-header" {
                conv.review(
                    1,
                    &text,
                    context,
                    "add-header: EQProxy tiene add_headers, pero el conversor emite set_headers para no duplicar valores",
                );
            }
            if name.eq_ignore_ascii_case("X-Forwarded-For") {
                *forwarded = true;
            }
            conv.done(
                1,
                &text,
                context,
                format!("set_headers += {{ {name}, {value} }}"),
            );
            set_headers.push(op);
        }
        "deny" | "reject" => {
            let mut rule = Rule {
                name: "deny".to_owned(),
                direct_response: Some((403, None)),
                ..Rule::default()
            };
            let position = args.iter().position(|arg| arg == "if" || arg == "unless");
            match position {
                Some(position) => match condition_rule(&args[position + 1..], "") {
                    Some(condition) => {
                        rule.ip = condition.ip;
                        rule.path_prefix = condition.path_prefix;
                        rule.path = condition.path;
                        rule.host = condition.host;
                        rule.host_regex = condition.host_regex;
                        rule.headers = condition.headers;
                        rule.methods = condition.methods;
                        conv.done(
                            1,
                            &text,
                            context,
                            "regla [[listener.*.rules]] con direct_response 403 para la condición",
                        );
                        deny_rules.push(rule);
                    }
                    None => conv.gap(
                        1,
                        &text,
                        context,
                        "deny con condición ACL sin traducción: revíselo a mano",
                    ),
                },
                None => {
                    conv.review(
                        1,
                        &text,
                        context,
                        "deny incondicional: EQProxy responde 403 con direct_response, pero dejaría el listener inútil; se omite",
                    );
                }
            }
        }
        "redirect" => {
            let position = args.iter().position(|arg| arg == "if" || arg == "unless");
            let condition =
                position.and_then(|position| condition_rule(&args[position + 1..], ""));
            let mut status = 302u16;
            let mut location = None;
            let mut index = 2;
            while index < position.unwrap_or(args.len()) {
                match args[index].as_str() {
                    "code" => {
                        status = args
                            .get(index + 1)
                            .and_then(|value| value.parse::<u16>().ok())
                            .unwrap_or(302);
                        index += 2;
                    }
                    "location" => {
                        location = args.get(index + 1).cloned();
                        index += 2;
                    }
                    _ => index += 1,
                }
            }
            match (condition, location) {
                (Some(mut rule), Some(location)) => {
                    rule.redirect = Some((Some(status), location));
                    conv.done(
                        1,
                        &text,
                        context,
                        format!("regla [[listener.*.rules]] con redirect {status}"),
                    );
                    path_rules.push(rule);
                }
                _ => conv.review(
                    1,
                    &text,
                    context,
                    "http-request redirect sin condición o location traducibles: revíselo a mano",
                ),
            }
        }
        "return" => {
            let position = args.iter().position(|arg| arg == "if" || arg == "unless");
            let condition =
                position.and_then(|position| condition_rule(&args[position + 1..], ""));
            let mut status = None;
            let mut body = None;
            let mut content_type = None;
            let mut index = 2;
            while index < position.unwrap_or(args.len()) {
                match args[index].as_str() {
                    "status" => {
                        status = args
                            .get(index + 1)
                            .and_then(|value| value.parse::<u16>().ok());
                        index += 2;
                    }
                    "string" => {
                        body = args.get(index + 1).cloned();
                        index += 2;
                    }
                    "content-type" => {
                        content_type = args.get(index + 1).cloned();
                        index += 2;
                    }
                    _ => index += 1,
                }
            }
            match (condition, status) {
                (Some(mut rule), Some(status)) => {
                    rule.direct_response = Some((status, body));
                    rule.direct_response_content_type = content_type;
                    conv.done(
                        1,
                        &text,
                        context,
                        format!("regla [[listener.*.rules]] con direct_response {status}"),
                    );
                    path_rules.push(rule);
                }
                _ => conv.review(
                    1,
                    &text,
                    context,
                    "http-request return sin condición o status traducibles: revíselo a mano",
                ),
            }
        }
        "set-path" => {
            let position = args.iter().position(|arg| arg == "if" || arg == "unless");
            let condition =
                position.and_then(|position| condition_rule(&args[position + 1..], ""));
            let expression = args.get(2).cloned().unwrap_or_default();
            match (condition, regsub_prefix(&expression)) {
                (Some(mut rule), Some((prefix, replacement)))
                    if rule.path_prefix.as_deref() == Some(prefix.as_str()) =>
                {
                    rule.rewrite_prefix = Some(replacement.clone());
                    conv.done(
                        1,
                        &text,
                        context,
                        format!(
                            "regla con rewrite.path_prefix_rewrite = \"{replacement}\""
                        ),
                    );
                    pending_rewrites.push(rule);
                }
                _ => conv.gap(
                    1,
                    &text,
                    context,
                    "set-path: solo se traduce %[path,regsub(^PREFIJO/,DESTINO/)] cuando la regla \
                     casa exactamente ese prefijo; el resto necesita una reescritura a mano",
                ),
            }
        }
        "replace-path" | "replace-uri" | "replace-header" | "del-header" | "set-uri" => conv.review(
            1,
            &text,
            context,
            "reescritura de cabecera/URI: EQProxy tiene rewrite.path_prefix_rewrite y del_headers; transcríbalo a mano",
        ),
        other => conv.gap(
            1,
            &text,
            context,
            format!("acción «http-request {other}» sin equivalente conocido"),
        ),
    }
}

/// A supported `HAProxy` ACL sample fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fetch {
    Path,
    PathBeg,
    Host,
    Header(String),
    HeaderDomain(String),
    Source,
    Method,
    UrlBeg,
    Cookie(String),
}

/// Parses `hdr(<name>)`, `hdr_dom(<name>)` and the simple fetch names the
/// rule schema can evaluate. A bare `hdr` is not a fetch: treating the next
/// token as a header name used to collapse `hdr` and `hdr_dom` into the same
/// Host rule.
fn parse_fetch(token: &str) -> Option<Fetch> {
    let lower = token.to_ascii_lowercase();
    // `hdr(host),lower,field(1,:)` is the common HAProxy idiom for the
    // port-free host: the rule engine's `host` is already lowercased and
    // port-free, so the whole converter chain maps to it.
    let compact = lower.replace(' ', "");
    if matches!(
        compact.as_str(),
        "hdr(host),lower,field(1,:)" | "hdr(host),field(1,:)" | "hdr(host),lower"
    ) {
        return Some(Fetch::Host);
    }
    if lower.starts_with("cook(") && lower.ends_with(')') {
        let name = &token[5..token.len() - 1];
        if name.is_empty()
            || name.contains('(')
            || name.contains(')')
            || name.contains(char::is_whitespace)
        {
            return None;
        }
        return Some(Fetch::Cookie(name.to_owned()));
    }
    match lower.as_str() {
        "path" => return Some(Fetch::Path),
        "path_beg" => return Some(Fetch::PathBeg),
        "host" => return Some(Fetch::Host),
        "src" => return Some(Fetch::Source),
        "method" => return Some(Fetch::Method),
        "url_beg" => return Some(Fetch::UrlBeg),
        _ => {}
    }
    let (inner, domain) = if let Some(inner) = lower.strip_prefix("hdr_dom(") {
        (inner, true)
    } else {
        let inner = lower.strip_prefix("hdr(")?;
        (inner, false)
    };
    let name = inner.strip_suffix(')')?;
    if name.is_empty()
        || name.contains('(')
        || name.contains(')')
        || name.contains(char::is_whitespace)
    {
        return None;
    }
    if domain {
        // `hdr_dom` extracts the domain of a header; only Host has one.
        if name != "host" {
            return None;
        }
        Some(Fetch::HeaderDomain(name.to_owned()))
    } else {
        Some(Fetch::Header(name.to_owned()))
    }
}

/// Recognizes `HAProxy`'s `%[path,regsub(^PREFIX,REPLACEMENT)]` prefix rewrite
/// and returns the literal prefix and replacement.
fn regsub_prefix(expression: &str) -> Option<(String, String)> {
    let inner = expression
        .strip_prefix("%[path,regsub(")?
        .strip_suffix(")]")?;
    let (pattern, replacement) = inner.split_once(',')?;
    let prefix = pattern.strip_prefix('^')?;
    (!prefix.is_empty()
        && prefix.starts_with('/')
        && replacement.starts_with('/')
        && !replacement.contains('$'))
    .then(|| (prefix.to_owned(), replacement.to_owned()))
}

/// Escapes a literal so it can be embedded in a `regex` condition.
fn regex_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(
            character,
            '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            out.push('\\');
        }
        out.push(character);
    }
    out
}

/// Domain matching for `hdr_dom(host) -m dom`: a dot-delimited suffix that
/// also accepts the bare domain and a leading `*.` wildcard. The host sample
/// arrives lowercased and without its port; the pattern is lowered to match
/// `HAProxy`'s case-insensitive domain semantics.
fn domain_regex(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_lowercase();
    let name = value
        .strip_prefix("*.")
        .or_else(|| value.strip_prefix('.'))
        .unwrap_or(&value);
    if name.is_empty() || name.contains(':') {
        return None;
    }
    Some(format!("(^|\\.){}$", regex_literal(name)))
}

/// Builds the header condition for `hdr(<name>)`. `str` stays an exact
/// byte-for-byte comparison; the ordered and regex methods become anchored
/// regexes, and `-i` adds the regex crate's inline case-insensitive flag.
fn header_condition(
    name: &str,
    method: &str,
    value: &str,
    insensitive: bool,
) -> Option<super::HeaderCondition> {
    if value.is_empty() {
        return None;
    }
    let mut condition = super::HeaderCondition {
        name: name.to_owned(),
        ..super::HeaderCondition::default()
    };
    let flag = if insensitive { "(?i)" } else { "" };
    let literal = regex_literal(value);
    match method {
        "str" if !insensitive => condition.exact = Some(value.to_owned()),
        "str" => condition.regex = Some(format!("{flag}^{literal}$")),
        "beg" => condition.regex = Some(format!("{flag}^{literal}")),
        "end" => condition.regex = Some(format!("{flag}{literal}$")),
        "sub" => condition.regex = Some(format!("{flag}{literal}")),
        "reg" => condition.regex = Some(format!("{flag}{value}")),
        "dom" => condition.regex = Some(format!("{flag}{}", domain_regex(value)?)),
        "found" => condition.present = true,
        _ => return None,
    }
    Some(condition)
}

/// Applies `hdr_dom(<host>)` using the rule engine's port-free Host
/// comparison. Exact stays `host`; the other string methods are expressed as
/// anchored regexes over the lowercased host (the engine strips the port
/// before matching).
fn apply_header_domain(rule: &mut Rule, method: &str, value: &str) -> Option<()> {
    if value.is_empty() {
        return None;
    }
    let lowered = value.trim().to_ascii_lowercase();
    match method {
        "str" => rule.host = Some(value.to_owned()),
        "beg" => rule.host_regex = Some(format!("^{}", regex_literal(&lowered))),
        "end" => rule.host_regex = Some(format!("{}$", regex_literal(&lowered))),
        "sub" => rule.host_regex = Some(regex_literal(&lowered)),
        "reg" => rule.host_regex = Some(format!("(?i){value}")),
        "dom" => rule.host_regex = Some(domain_regex(value)?),
        _ => return None,
    }
    Some(())
}

/// Parses a `HAProxy` inline ACL (`{ path_beg /api }`) into a rule.
///
/// Only the conditions `[[listener.*.rules]]` evaluates are accepted; anything
/// else returns `None` so the caller classifies the directive instead of
/// emitting a rule that would mean something else. `hdr` and `hdr_dom` are
/// deliberately distinct: `hdr(host)` compares the literal header value
/// (including any port), while `hdr_dom(host)` matches the port-free domain.
#[allow(clippy::too_many_lines)]
fn condition_rule(args: &[String], backend: &str) -> Option<Rule> {
    let mut rule = Rule {
        use_backend: if backend.is_empty() {
            None
        } else {
            Some(backend.to_owned())
        },
        ..Rule::default()
    };
    let mut tokens: Vec<&str> = Vec::new();
    let mut negated: Vec<bool> = Vec::new();
    let mut negate_next = false;
    for arg in args {
        match arg.as_str() {
            "{" | "}" => {}
            "!" => negate_next = true,
            token if token.starts_with('!') => {
                let rest = &token[1..];
                if rest == "{" || rest == "}" {
                    negate_next = true;
                } else {
                    tokens.push(rest);
                    negated.push(true);
                    negate_next = false;
                }
            }
            token => {
                tokens.push(token);
                negated.push(negate_next);
                negate_next = false;
            }
        }
    }
    if negate_next {
        return None;
    }
    let mut index = 0;
    let mut seen = 0usize;
    while index < tokens.len() {
        let fetch = parse_fetch(tokens[index])?;
        let fetch_negated = negated.get(index).copied().unwrap_or(false);
        index += 1;
        if fetch_negated && !matches!(fetch, Fetch::PathBeg | Fetch::UrlBeg) {
            return None;
        }
        let mut insensitive = false;
        let mut method = "str".to_owned();
        while index < tokens.len() {
            match tokens[index] {
                "-i" => {
                    insensitive = true;
                    index += 1;
                }
                "-m" => {
                    let value = tokens.get(index + 1)?.to_ascii_lowercase();
                    if !matches!(
                        value.as_str(),
                        "str" | "beg" | "end" | "sub" | "reg" | "dom" | "found"
                    ) {
                        return None;
                    }
                    method = value;
                    index += 2;
                }
                token if token.starts_with('-') => return None,
                _ => break,
            }
        }
        match fetch {
            Fetch::Path => {
                if insensitive {
                    return None;
                }
                let value = tokens.get(index)?.to_string();
                match method.as_str() {
                    "str" => rule.path = Some(value),
                    "reg" => rule.path_regex = Some(value),
                    _ => return None,
                }
                index += 1;
            }
            Fetch::PathBeg | Fetch::UrlBeg => {
                if insensitive || method != "str" {
                    return None;
                }
                let value = tokens.get(index)?.to_string();
                if fetch_negated {
                    rule.not_path_prefix.push(value);
                } else {
                    rule.path_prefix = Some(value);
                }
                index += 1;
            }
            Fetch::Host => {
                if insensitive || method != "str" {
                    return None;
                }
                rule.host = Some(tokens.get(index)?.to_string());
                index += 1;
            }
            Fetch::Header(name) => {
                if method == "found" {
                    rule.headers.push(super::HeaderCondition {
                        name,
                        present: true,
                        ..super::HeaderCondition::default()
                    });
                } else {
                    let value = tokens.get(index)?;
                    rule.headers
                        .push(header_condition(&name, &method, value, insensitive)?);
                    index += 1;
                }
            }
            Fetch::HeaderDomain(name) => {
                if method == "found" {
                    rule.headers.push(super::HeaderCondition {
                        name,
                        present: true,
                        ..super::HeaderCondition::default()
                    });
                } else {
                    let value = tokens.get(index)?;
                    apply_header_domain(&mut rule, &method, value)?;
                    index += 1;
                }
            }
            Fetch::Source => {
                if insensitive || method != "str" {
                    return None;
                }
                let value = tokens.get(index)?.to_string();
                rule.ip = vec![if value.contains('/') {
                    value
                } else if value.contains(':') {
                    format!("{value}/128")
                } else {
                    format!("{value}/32")
                }];
                index += 1;
            }
            Fetch::Method => {
                if insensitive || method != "str" {
                    return None;
                }
                rule.methods = vec![tokens.get(index)?.to_string()];
                index += 1;
            }
            Fetch::Cookie(name) => {
                if method != "str" {
                    return None;
                }
                let value = tokens.get(index)?;
                let flag = if insensitive { "(?i)" } else { "" };
                let literal = regex_literal(value);
                rule.headers.push(super::HeaderCondition {
                    name: "cookie".to_owned(),
                    regex: Some(format!(
                        "{flag}(?:^|;\\s*){}=(?:{})(?:;|$)",
                        regex_literal(&name),
                        literal
                    )),
                    ..super::HeaderCondition::default()
                });
                index += 1;
            }
        }
        seen += 1;
    }
    if seen == 0 { None } else { Some(rule) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_split_on_quotes_and_drop_comments() {
        assert_eq!(
            split_args("server web1 10.0.0.1:80 check weight 5"),
            vec!["server", "web1", "10.0.0.1:80", "check", "weight", "5"]
        );
        assert_eq!(
            split_args("bind :443 ssl crt \"/etc/certs/a b.pem\""),
            vec!["bind", ":443", "ssl", "crt", "/etc/certs/a b.pem"]
        );
        assert_eq!(strip_comment("bind :80 # comentario"), "bind :80 ");
        assert_eq!(
            strip_comment("add_header X \"#no\" # sí"),
            "add_header X \"#no\" "
        );
    }

    #[test]
    fn server_parameters_accept_both_spellings() {
        let mut params = BTreeMap::new();
        server_params(
            &[
                "check".to_owned(),
                "inter".to_owned(),
                "2s".to_owned(),
                "weight=100".to_owned(),
            ],
            &mut params,
        );
        assert_eq!(params.get("check").map(String::as_str), Some("yes"));
        assert_eq!(params.get("inter").map(String::as_str), Some("2s"));
        assert_eq!(params.get("weight").map(String::as_str), Some("100"));
    }

    #[test]
    fn errorfile_becomes_a_raw_page_without_copying_the_asset() {
        // ADR-0045: the file is a complete HTTP response, and the raw
        // format now keeps its end-to-end headers. Preserve the operator's
        // path like TLS material; existence is validated when the config is
        // loaded, not copied by the importer.
        let source = "global\n\ndefaults\n    mode http\n    errorfile 502 /etc/haproxy/errors/502.http\n\nfrontend fe\n    bind :80\n    default_backend app\n    errorfile 503 /etc/haproxy/errors/503.http\n\nbackend app\n    server s1 10.0.0.1:8080\n";
        let outcome = super::super::convert(super::super::Source::Haproxy, source)
            .expect("errorfile must be classified");
        assert!(
            outcome.toml.contains("codes = [502]")
                && outcome.toml.contains("codes = [503]")
                && outcome.toml.contains("format = \"raw\""),
            "both raw pages must be emitted:\n{}",
            outcome.toml
        );
        for directive in [
            "errorfile 502 /etc/haproxy/errors/502.http",
            "errorfile 503 /etc/haproxy/errors/503.http",
        ] {
            let line = outcome
                .report
                .lines()
                .find(|line| line.contains(directive))
                .unwrap_or_else(|| panic!("{directive} is missing from the report"));
            assert!(
                line.contains("format = \"raw\""),
                "{directive} must name its raw destination: {line}"
            );
        }
        assert!(
            !outcome.report.contains("no copia el fichero"),
            "the file-path contract is no longer a review:\n{}",
            outcome.report
        );
        let parsed = crate::parse_str(&outcome.toml, std::path::Path::new("haproxy.cfg"))
            .expect("generated TOML parses");
        let check =
            crate::validate::check(&parsed, &outcome.toml, std::path::Path::new("haproxy.cfg"));
        assert!(check.is_valid(), "{check:?}");
    }

    #[test]
    fn current_date_response_rule_becomes_force_proxy_date() {
        let source = "global\n\ndefaults\n    mode http\n\nfrontend fe\n    bind :80\n    default_backend app\n    http-response set-header Date %[date,http_date]\n\nbackend app\n    server s1 10.0.0.1:8080\n";
        let outcome = super::super::convert(super::super::Source::Haproxy, source)
            .expect("current Date policy must convert");
        assert!(
            outcome.toml.contains("force_proxy_date = true"),
            "current-date substitution must become the listener policy:\n{}",
            outcome.toml
        );
        assert!(
            outcome.report.contains("force_proxy_date = true"),
            "the report must name the emitted policy:\n{}",
            outcome.report
        );
        let parsed = crate::parse_str(&outcome.toml, std::path::Path::new("haproxy.cfg"))
            .expect("generated TOML parses");
        let check =
            crate::validate::check(&parsed, &outcome.toml, std::path::Path::new("haproxy.cfg"));
        assert!(check.is_valid(), "{check:?}");
    }

    #[test]
    fn conditional_or_static_date_rule_stays_reviewed() {
        for rule in [
            "http-response set-header Date %[date,http_date] if { path /x }",
            "http-response set-header Date \"Sun, 06 Nov 1994 08:49:37 GMT\"",
        ] {
            let source = format!(
                "global\n\ndefaults\n    mode http\n\nfrontend fe\n    bind :80\n    default_backend app\n    {rule}\n\nbackend app\n    server s1 10.0.0.1:8080\n"
            );
            let outcome = super::super::convert(super::super::Source::Haproxy, &source)
                .expect("unsupported Date form must be classified");
            assert!(
                !outcome.toml.contains("force_proxy_date"),
                "{rule} is not the unconditional current-date rule:\n{}",
                outcome.toml
            );
            assert!(
                outcome.report.lines().any(|line| {
                    line.contains("http-response set-header Date")
                        && line.contains("response_headers")
                }),
                "{rule} must stay reviewed:\n{}",
                outcome.report
            );
        }
    }

    #[test]
    fn generic_response_header_is_not_inferred_as_continue_header() {
        // HAProxy's `http-response set-header` does not transform the 100
        // Continue interim (probed with HAProxy 3.4.6). Mapping it to
        // `continue_headers` would add a field the source does not send.
        let source = "global\n\ndefaults\n    mode http\n\nfrontend fe\n    bind :80\n    default_backend app\n    http-response set-header X-Final yes\n\nbackend app\n    server s1 10.0.0.1:8080\n";
        let outcome = super::super::convert(super::super::Source::Haproxy, source)
            .expect("generic response header must be classified");
        assert!(
            !outcome.toml.contains("continue_headers"),
            "a generic response rule is not a 100 Continue header:\n{}",
            outcome.toml
        );
        assert!(
            outcome
                .report
                .lines()
                .any(|line| line.contains("http-response set-header X-Final yes")
                    && line.contains("response_headers")),
            "the generic rule must remain a review:\n{}",
            outcome.report
        );
    }

    #[test]
    fn errorloc_and_tls_version_flags_become_real_configuration() {
        // B-H16: `errorloc` is a 302 redirect, not a body; B-N16: the bind
        // version flags become the listener range instead of being ignored.
        let source = "global\n\ndefaults\n    mode http\n\nfrontend fe\n    bind :443 ssl crt /etc/c.pem ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2\n    default_backend app\n    errorloc 503 https://status.example.test/maintenance\n\nbackend app\n    server s1 10.0.0.1:8080\n";
        let outcome = super::super::convert(super::super::Source::Haproxy, source)
            .expect("errorloc must convert");
        assert!(
            outcome
                .toml
                .contains("location = \"https://status.example.test/maintenance\"")
                && outcome.toml.contains("status = 302"),
            "errorloc must become a redirect page:\n{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("min_version = \"1.2\"")
                && outcome.toml.contains("max_version = \"1.2\""),
            "the bind version flags must reach the listener:\n{}",
            outcome.toml
        );
        let parsed = crate::parse_str(&outcome.toml, std::path::Path::new("haproxy.cfg"))
            .expect("generated TOML parses");
        let check =
            crate::validate::check(&parsed, &outcome.toml, std::path::Path::new("haproxy.cfg"));
        assert!(check.is_valid(), "{check:?}");
    }

    #[test]
    fn sections_keep_their_lines_and_kind() {
        let parsed = sections(
            "global\n    maxconn 10\n\ndefaults\n    mode http\n\nfrontend fe\n    bind :80\n",
        );
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[1].kind, Kind::Defaults);
        assert_eq!(parsed[2].name, "fe");
        assert_eq!(
            parsed[2].lines[0],
            vec!["bind".to_owned(), ":80".to_owned()]
        );
    }

    #[test]
    fn hdr_and_hdr_dom_keep_distinct_semantics() {
        let literal = condition_rule(
            &[
                "{".to_owned(),
                "hdr(host)".to_owned(),
                "example.com:8080".to_owned(),
                "}".to_owned(),
            ],
            "svc",
        )
        .expect("hdr(host)");
        assert!(literal.host.is_none(), "hdr(host) is not a domain rule");
        assert_eq!(literal.headers.len(), 1);
        assert_eq!(
            literal.headers[0].exact.as_deref(),
            Some("example.com:8080")
        );

        let domain = condition_rule(
            &[
                "{".to_owned(),
                "hdr_dom(host)".to_owned(),
                "example.com".to_owned(),
                "}".to_owned(),
            ],
            "svc",
        )
        .expect("hdr_dom(host)");
        assert_eq!(domain.host.as_deref(), Some("example.com"));
        assert!(domain.headers.is_empty(), "hdr_dom is not a header rule");

        let suffix = condition_rule(
            &[
                "{".to_owned(),
                "hdr_dom(host)".to_owned(),
                "-m".to_owned(),
                "end".to_owned(),
                ".example.com".to_owned(),
                "}".to_owned(),
            ],
            "svc",
        )
        .expect("hdr_dom -m end");
        assert_eq!(suffix.host_regex.as_deref(), Some("\\.example\\.com$"));
    }

    #[test]
    fn header_and_domain_acls_emit_different_configuration() {
        let source = "defaults\n    mode http\n\nfrontend fe\n    bind 127.0.0.1:0\n    default_backend fallback\n    use_backend literal if { hdr(host) example.com }\n    use_backend tenant if { hdr(X-Tenant) -i acme }\n    use_backend domain if { hdr_dom(host) example.com }\n    use_backend suffix if { hdr_dom(host) -m end .example.com }\n\nbackend literal\n    server s1 10.0.0.1:8080\nbackend tenant\n    server s1 10.0.0.1:8080\nbackend domain\n    server s1 10.0.0.1:8080\nbackend suffix\n    server s1 10.0.0.1:8080\nbackend fallback\n    server s1 10.0.0.1:8080\n";
        let outcome = super::super::convert(super::super::Source::Haproxy, source)
            .expect("header ACLs must convert");
        assert!(
            outcome
                .toml
                .contains("headers = [{ name = \"host\", exact = \"example.com\" }]"),
            "hdr(host) must stay a literal header condition:\n{}",
            outcome.toml
        );
        assert!(
            outcome
                .toml
                .contains("headers = [{ name = \"x-tenant\", regex = \"(?i)^acme$\" }]"),
            "hdr(X-Tenant) -i must become a case-insensitive header regex:\n{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("host = \"example.com\""),
            "hdr_dom(host) must use the port-free Host condition:\n{}",
            outcome.toml
        );
        assert!(
            outcome
                .toml
                .contains("host_regex = \"\\\\.example\\\\.com$\""),
            "hdr_dom -m end must become a Host suffix regex:\n{}",
            outcome.toml
        );
        let parsed = crate::parse_str(&outcome.toml, std::path::Path::new("haproxy.cfg"))
            .expect("generated TOML parses");
        let check =
            crate::validate::check(&parsed, &outcome.toml, std::path::Path::new("haproxy.cfg"));
        assert!(check.is_valid(), "{check:?}");
    }

    #[test]
    fn inline_acls_map_only_what_the_schema_can_evaluate() {
        let rule = condition_rule(
            &[
                "{".to_owned(),
                "path_beg".to_owned(),
                "/api".to_owned(),
                "}".to_owned(),
            ],
            "svc",
        )
        .expect("path_beg");
        assert_eq!(rule.path_prefix.as_deref(), Some("/api"));
        assert_eq!(rule.use_backend.as_deref(), Some("svc"));
        assert!(
            condition_rule(
                &[
                    "{".to_owned(),
                    "path_reg".to_owned(),
                    "^/a.*".to_owned(),
                    "}".to_owned()
                ],
                "svc"
            )
            .is_none(),
            "an unmappable condition must not become a rule"
        );
        let negated = condition_rule(
            &[
                "{".to_owned(),
                "!".to_owned(),
                "path_beg".to_owned(),
                "/x".to_owned(),
                "}".to_owned(),
            ],
            "svc",
        )
        .expect("negated path_beg is a real not_path_prefix condition");
        assert_eq!(negated.not_path_prefix, vec!["/x".to_owned()]);
        assert!(negated.path_prefix.is_none());
    }
    #[test]
    fn server_maxconn_becomes_a_per_server_cap() {
        // B-H16: `server … maxconn N` has a real field now; it must be
        // translated, not reported as a gap, and the emitted TOML must carry
        // the number (the list form, since the inline single-server form
        // cannot express it).
        let source = "defaults\n    mode http\n\nfrontend fe\n    bind :80\n    default_backend bk\n\nbackend bk\n    server s1 10.0.0.1:8080 maxconn 50\n";
        let outcome =
            super::super::convert(super::super::Source::Haproxy, source).expect("convert");
        assert!(
            outcome.toml.contains("maxconn = 50"),
            "the cap must reach the generated file:\n{}",
            outcome.toml
        );
        assert!(
            !outcome.report.contains("maxconn por servidor sin soporte"),
            "the old gap note must be gone:\n{}",
            outcome.report
        );
        assert_eq!(
            outcome.counts.rejected, 0,
            "a convertible cap is not a rejection:\n{}",
            outcome.report
        );
    }

    #[test]
    fn default_server_parameters_are_classified_once() {
        // A parameter inherited by every `server` line is named at its own
        // `default-server` line: an unsupported one must not be repeated per
        // server (and must not hide).
        let source = "defaults\n    mode http\n\nfrontend fe\n    bind :80\n    default_backend bk\n\nbackend bk\n    default-server tfo check inter 2s\n    server s1 10.0.0.1:8080\n    server s2 10.0.0.2:8080\n";
        let outcome =
            super::super::convert(super::super::Source::Haproxy, source).expect("convert");
        assert!(
            outcome.report.contains("default-server tfo")
                && outcome.report.contains("TCP Fast Open"),
            "the inherited parameter must be named at default-server:\n{}",
            outcome.report
        );
        assert_eq!(
            outcome.report.matches("`default-server tfo`").count(),
            1,
            "it is classified once, not once per server:\n{}",
            outcome.report
        );
        assert!(
            !outcome.report.contains("server s1 tfo") && !outcome.report.contains("server s2 tfo"),
            "the inherited parameter must not be repeated per server:\n{}",
            outcome.report
        );
        assert_eq!(
            outcome.counts.rejected, 1,
            "only the unrepresentable parameter is rejected:\n{}",
            outcome.report
        );
    }

    #[test]
    fn server_source_hostname_is_refused_and_never_invented() {
        let source = "defaults\n    mode http\n\nfrontend fe\n    bind :80\n    default_backend bk\n\nbackend bk\n    server s1 10.0.0.1:8080 source db-host\n";
        let outcome =
            super::super::convert(super::super::Source::Haproxy, source).expect("convert");
        assert!(
            outcome
                .report
                .contains("no resuelve nombres para la dirección de origen"),
            "a hostname `source` must be refused with its cause:\n{}",
            outcome.report
        );
        assert!(
            !outcome.toml.contains("source ="),
            "a source the schema cannot hold must not be emitted:\n{}",
            outcome.toml
        );
    }

    #[test]
    fn server_source_is_emitted_per_server() {
        let source = "defaults\n    mode http\n\nfrontend fe\n    bind :80\n    default_backend bk\n\nbackend bk\n    server s1 10.0.0.1:8080 source 10.0.0.99\n    server s2 10.0.0.2:8080\n";
        let outcome =
            super::super::convert(super::super::Source::Haproxy, source).expect("convert");
        assert!(
            outcome.toml.contains("source = \"10.0.0.99\""),
            "the per-server source must reach the generated file:\n{}",
            outcome.toml
        );
        assert!(
            !outcome.report.contains("no resuelve nombres"),
            "a literal IP is a conversion, not a review:\n{}",
            outcome.report
        );
    }

    #[test]
    fn non_numeric_server_maxconn_is_reviewed_not_silently_dropped() {
        let source = "defaults\n    mode http\n\nfrontend fe\n    bind :80\n    default_backend bk\n\nbackend bk\n    server s1 10.0.0.1:8080 maxconn many\n";
        let outcome =
            super::super::convert(super::super::Source::Haproxy, source).expect("convert");
        assert!(
            outcome.report.contains("maxconn no numérico"),
            "the bad value must be named:\n{}",
            outcome.report
        );
        assert!(
            !outcome.toml.contains("maxconn ="),
            "an unparseable cap must not be invented:\n{}",
            outcome.toml
        );
    }
    #[test]
    fn the_migration_fixture_converts_every_routing_rule() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/migration/haproxy.cfg");
        let text = std::fs::read_to_string(&path).expect("read the HAProxy fixture");
        let outcome = super::super::convert(super::super::Source::Haproxy, &text)
            .expect("the repository's own HAProxy fixture must import");
        let toml = &outcome.toml;
        assert_eq!(toml.matches("[[listener.fe.rules]]").count(), 11, "{toml}");
        assert!(
            toml.contains("direct_response = { status = 200, body = \"ok\""),
            "{toml}"
        );
        assert!(
            toml.contains("redirect = { status = 301, location = \"/blog\" }"),
            "{toml}"
        );
        assert!(toml.contains("methods = [\"POST\"]"), "{toml}");
        assert!(toml.contains("not_path_prefix = [\"/admin\"]"), "{toml}");
        assert!(toml.contains("path_prefix_rewrite = \"/api/\""), "{toml}");
        let parsed = crate::parse_str(toml, &path).expect("parse");
        let check = crate::validate::check(&parsed, toml, &path);
        assert!(check.is_valid(), "{check:?}");
    }
}
