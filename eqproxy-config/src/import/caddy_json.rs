//! Caddy's native JSON (C-11): the subset produced by `caddy adapt` for site
//! routes with `reverse_proxy` and `static_response` (redirect/direct).
//!
//! The JSON is already in effective handler order, so the adapter preserves
//! the route order. Handlers outside this slice are rejected with the reason;
//! nothing is guessed.

use serde_json::Value;

use super::{Matcher, matcher_rules};
use crate::import::{Backend, Conv, ImportError, Listener, Server};

enum Action {
    Proxy(String),
    Redirect(u16, String),
    Direct(u16, String, Option<String>),
}

struct JsonPlan {
    matcher: Option<Matcher>,
    action: Action,
}

fn json_error(message: impl std::fmt::Display) -> ImportError {
    ImportError::new(format!("Caddy JSON: {message}"))
}

fn listen_address(raw: &str) -> Option<String> {
    if raw.starts_with("unix/") || raw.starts_with("unix//") {
        return None;
    }
    if let Some(port) = raw.strip_prefix(':') {
        return Some(format!("0.0.0.0:{port}"));
    }
    if raw.parse::<std::net::SocketAddr>().is_ok() {
        return Some(raw.to_owned());
    }
    None
}

fn matcher_from(value: Option<&Value>, context: &str, conv: &mut Conv) -> Option<Matcher> {
    let sets = value.and_then(Value::as_array)?;
    if sets.len() > 1 {
        conv.review(
            1,
            "match",
            context,
            "Caddy JSON trae varios conjuntos de match (OR); esta rebanada solo traduce el primero (C-11)",
        );
    }
    let object = sets.first().and_then(Value::as_object)?;
    let mut matcher = Matcher::default();
    for (key, value) in object {
        match key.as_str() {
            "host" => {
                for host in value.as_array().into_iter().flatten() {
                    if let Some(host) = host.as_str() {
                        matcher.hosts.push(host.to_owned());
                    }
                }
            }
            "path" => {
                for path in value.as_array().into_iter().flatten() {
                    if let Some(path) = path.as_str() {
                        if let Some(prefix) = path.strip_suffix('*') {
                            matcher.prefixes.push(prefix.to_owned());
                        } else {
                            matcher.paths.push(path.to_owned());
                        }
                    }
                }
            }
            "method" => {
                for method in value.as_array().into_iter().flatten() {
                    if let Some(method) = method.as_str() {
                        matcher.methods.push(method.to_ascii_uppercase());
                    }
                }
            }
            other => {
                conv.reject(
                    1,
                    format!("match {other}"),
                    context,
                    format!("match `{other}` de Caddy JSON fuera del alcance de C-11"),
                );
                return None;
            }
        }
    }
    if matcher.is_empty() {
        None
    } else {
        Some(matcher)
    }
}

fn backend_from_proxy(conv: &mut Conv, handler: &Value, context: &str) -> Option<String> {
    let upstreams = handler.get("upstreams")?.as_array()?;
    let mut servers = Vec::new();
    for upstream in upstreams {
        let Some(dial) = upstream.get("dial").and_then(Value::as_str) else {
            conv.reject(1, "reverse_proxy", context, "upstream sin `dial`");
            return None;
        };
        let addr = dial
            .strip_prefix("http://")
            .or_else(|| dial.strip_prefix("https://"))
            .unwrap_or(dial);
        servers.push(Server {
            addr: addr.to_owned(),
            weight: 1,
            ..Server::default()
        });
    }
    if servers.is_empty() {
        conv.reject(1, "reverse_proxy", context, "reverse_proxy sin upstreams");
        return None;
    }
    let name = conv.free_backend_name(&format!(
        "caddy_json_{}",
        super::super::sanitize_name(&context.replace([' ', '.', ':', ','], "_"))
    ));
    conv.add_backend(
        name.clone(),
        Backend {
            servers,
            ..Backend::default()
        },
    );
    conv.done(
        1,
        "reverse_proxy",
        context,
        format!("backend `{name}` con los upstreams del JSON"),
    );
    Some(name)
}

#[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
fn walk_routes(
    conv: &mut Conv,
    routes: &[Value],
    inherited: Option<Matcher>,
    context: &str,
    plans: &mut Vec<JsonPlan>,
) -> Result<(), ImportError> {
    for route in routes {
        let matcher = matcher_from(route.get("match"), context, conv).or_else(|| inherited.clone());
        let Some(handlers) = route.get("handle").and_then(Value::as_array) else {
            continue;
        };
        let mut rewrite = None;
        for handler in handlers {
            let kind = handler.get("handler").and_then(Value::as_str).unwrap_or("");
            match kind {
                "subroute" => {
                    let nested = handler
                        .get("routes")
                        .and_then(Value::as_array)
                        .map_or(&[][..], Vec::as_slice);
                    walk_routes(conv, nested, matcher.clone(), context, plans)?;
                }
                "rewrite" => {
                    if let Some(prefix) = handler.get("strip_path_prefix").and_then(Value::as_str) {
                        rewrite = Some(prefix.to_owned());
                    } else if let Some(uri) = handler.get("uri").and_then(Value::as_str) {
                        conv.review(
                            1,
                            format!("rewrite {uri}"),
                            context,
                            "rewrite JSON completo fuera de C-11; solo se traduce strip_path_prefix",
                        );
                    }
                }
                "headers" => {
                    conv.review(
                        1,
                        "headers",
                        context,
                        "las cabeceras JSON necesitan la expansión de C-09; no se emiten a medias (C-11)",
                    );
                }
                "reverse_proxy" => {
                    let Some(backend) = backend_from_proxy(conv, handler, context) else {
                        continue;
                    };
                    if let Some(strip) = rewrite.take() {
                        conv.review(
                            1,
                            format!("strip_path_prefix {strip}"),
                            context,
                            "el strip de JSON se traduce como rewrite_prefix de la regla",
                        );
                    }
                    plans.push(JsonPlan {
                        matcher: matcher.clone(),
                        action: Action::Proxy(backend),
                    });
                }
                "static_response" => {
                    let status = handler
                        .get("status_code")
                        .and_then(Value::as_u64)
                        .and_then(|status| u16::try_from(status).ok())
                        .unwrap_or(200);
                    let location = handler
                        .get("headers")
                        .and_then(|headers| headers.get("Location"))
                        .and_then(Value::as_array)
                        .and_then(|values| values.first())
                        .and_then(Value::as_str);
                    if let Some(location) = location {
                        plans.push(JsonPlan {
                            matcher: matcher.clone(),
                            action: Action::Redirect(status, location.to_owned()),
                        });
                    } else {
                        let body = handler
                            .get("body")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        plans.push(JsonPlan {
                            matcher: matcher.clone(),
                            action: Action::Direct(status, body, None),
                        });
                    }
                }
                other => {
                    conv.reject(
                        1,
                        format!("handler {other}"),
                        context,
                        format!("handler JSON `{other}` fuera del alcance de C-11"),
                    );
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
pub(super) fn convert(conv: &mut Conv, text: &str) -> Result<(), ImportError> {
    let root: Value = serde_json::from_str(text).map_err(|error| {
        let line = error.line();
        let column = error.column();
        let error = json_error(format!("JSON inválido: {error}"));
        if line > 0 {
            error.at(line, Some(column))
        } else {
            error
        }
    })?;
    let servers = root
        .pointer("/apps/http/servers")
        .and_then(Value::as_object)
        .ok_or_else(|| json_error("falta apps.http.servers"))?;
    for (server_name, server) in servers {
        let context = format!("Caddy JSON server {server_name}");
        let Some(listens) = server.get("listen").and_then(Value::as_array) else {
            conv.reject(1, "listen", &context, "servidor sin `listen` (C-11)");
            continue;
        };
        let routes = server
            .get("routes")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let mut plans = Vec::new();
        walk_routes(conv, routes, None, &context, &mut plans)?;
        let default_backend = plans.iter().find_map(|plan| {
            if plan.matcher.is_none()
                && let Action::Proxy(backend) = &plan.action
            {
                return Some(backend.clone());
            }
            None
        });
        let backend = default_backend.or_else(|| {
            plans.iter().rev().find_map(|plan| {
                if let Action::Proxy(backend) = &plan.action {
                    Some(backend.clone())
                } else {
                    None
                }
            })
        });
        let Some(backend) = backend else {
            conv.reject(
                1,
                "routes",
                &context,
                "el JSON no tiene ningún reverse_proxy utilizable (C-11)",
            );
            continue;
        };
        for listen in listens {
            let Some(raw) = listen.as_str() else { continue };
            let Some(addr) = listen_address(raw) else {
                conv.reject(
                    1,
                    "listen",
                    &context,
                    format!("listen `{raw}` no es TCP (C-11)"),
                );
                continue;
            };
            let name = conv.free_listener_name(&format!(
                "caddy_json_{}",
                super::super::sanitize_name(&format!("{server_name}_{raw}"))
            ));
            let mut listener = Listener::new(addr, "http", backend.clone());
            let mut rules = Vec::new();
            for plan in &plans {
                let Some(matcher) = &plan.matcher else {
                    continue;
                };
                match &plan.action {
                    Action::Proxy(backend) => {
                        rules.extend(
                            matcher_rules(matcher, Some(backend), None, None, &name)
                                .into_iter()
                                .map(|plan| plan.rule),
                        );
                    }
                    Action::Redirect(status, location) => {
                        rules.extend(
                            matcher_rules(matcher, None, Some((*status, location)), None, &name)
                                .into_iter()
                                .map(|plan| plan.rule),
                        );
                    }
                    Action::Direct(status, body, content_type) => {
                        let mut built = matcher_rules(matcher, None, None, None, &name);
                        for plan in &mut built {
                            plan.rule.direct_response = Some((*status, Some(body.clone())));
                            plan.rule
                                .direct_response_content_type
                                .clone_from(content_type);
                        }
                        rules.extend(built.into_iter().map(|plan| plan.rule));
                    }
                }
            }
            listener.rules = rules;
            conv.add_listener(name, listener);
        }
    }
    Ok(())
}
