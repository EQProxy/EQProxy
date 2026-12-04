//! Caddyfile importer (v0.10.2 batch `0.10.2-a`; ADR-0056).
//!
//! The Caddyfile is a translation layer over Caddy's native JSON: its grammar
//! has site addresses, nested blocks, quoted arguments, heredocs and
//! `{placeholders}` that are resolved at request time. This module parses that
//! grammar (C-03) and converts the subset that has an honest v1 equivalent
//! (C-04): site addresses to listeners, `reverse_proxy` to a backend pool, and
//! `lb_policy` only when the algorithm matches. Everything else is classified
//! by [`Conv`] as review or rejected with the reason — a walked directive that
//! produced no classification is an error, exactly as in the other importers.
//!
//! Matchers, the `handle`/`route` ordering of C-07, `redir`/`rewrite` of C-08,
//! `map` with string equality and value expansion (C-09), the three `tls`
//! forms (C-10) and the native JSON for `reverse_proxy`/`static_response`
//! (C-11) are implemented. Not in this slice (declared, not silently
//! skipped): `respond`, globals and placeholders beyond `auto_https` (C-12).

use super::{Affinity, Backend, BackendTls, Conv, HealthCheck, ImportError, Listener, Server};

#[path = "caddy_json.rs"]
mod caddy_json;

/// One lexical token. `Newline` is significant: it ends a directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Word,
    Open,
    Close,
    Newline,
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    text: String,
    line: usize,
    column: usize,
}

/// Start of the line that contains `index` (0-based char offset).
fn line_start_at(chars: &[char], index: usize) -> usize {
    chars[..index]
        .iter()
        .rposition(|&ch| ch == '\n')
        .map_or(0, |position| position + 1)
}

fn err(line: usize, column: usize, message: impl std::fmt::Display) -> ImportError {
    ImportError::new(format!("Caddyfile line {line}:{column}: {message}"))
}

/// Tokenizes a Caddyfile.
///
/// The rules that matter for the report: block braces are standalone tokens,
/// while a `{placeholder}` embedded in an argument stays inside the word; a
/// `#` outside quotes starts a comment; `"…"` honours `\"` and `\\`, and
/// `` `…` `` is raw; `<<EOF … EOF` is one heredoc token. Every token keeps its
/// line and column so the report can point at the source.
fn lex(text: &str) -> Result<Vec<Token>, ImportError> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens: Vec<Token> = Vec::new();
    let mut index = 0usize;
    let mut line = 1usize;
    let mut line_start = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        let column = index - line_start + 1;
        match ch {
            '\n' => {
                if !matches!(
                    tokens.last().map(|token| token.kind),
                    Some(Kind::Newline) | None
                ) {
                    tokens.push(Token {
                        kind: Kind::Newline,
                        text: String::new(),
                        line,
                        column,
                    });
                }
                line += 1;
                line_start = index + 1;
                index += 1;
            }
            '\r' | ' ' | '\t' => index += 1,
            '#' => {
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
            }
            '{' => {
                let standalone = chars
                    .get(index + 1)
                    .is_none_or(|next| matches!(next, ' ' | '\t' | '\r' | '\n'));
                if standalone {
                    tokens.push(Token {
                        kind: Kind::Open,
                        text: "{".to_owned(),
                        line,
                        column,
                    });
                    index += 1;
                } else {
                    let (token, next, next_line) = lex_word(&chars, index, line, column)?;
                    tokens.push(token);
                    index = next;
                    line = next_line;
                    line_start = line_start_at(&chars, index);
                }
            }
            '}' => {
                tokens.push(Token {
                    kind: Kind::Close,
                    text: "}".to_owned(),
                    line,
                    column,
                });
                index += 1;
            }
            '"' | '`' => {
                let (token, next, next_line) = lex_quoted(&chars, index, line, column)?;
                tokens.push(token);
                index = next;
                line = next_line;
                line_start = line_start_at(&chars, index);
            }
            '<' if chars.get(index + 1) == Some(&'<') => {
                let (token, next, next_line) = lex_heredoc(&chars, index, line, column)?;
                tokens.push(token);
                index = next;
                line = next_line;
                line_start = line_start_at(&chars, index);
            }
            _ => {
                let (token, next, next_line) = lex_word(&chars, index, line, column)?;
                tokens.push(token);
                index = next;
                line = next_line;
                line_start = line_start_at(&chars, index);
            }
        }
    }
    Ok(tokens)
}

fn lex_quoted(
    chars: &[char],
    start: usize,
    line: usize,
    column: usize,
) -> Result<(Token, usize, usize), ImportError> {
    let quote = chars[start];
    let mut index = start + 1;
    let mut text = String::new();
    let mut current_line = line;
    while index < chars.len() {
        let ch = chars[index];
        if ch == quote {
            return Ok((
                Token {
                    kind: Kind::Word,
                    text,
                    line,
                    column,
                },
                index + 1,
                current_line,
            ));
        }
        if quote == '"' && ch == '\\' {
            let escaped = chars
                .get(index + 1)
                .copied()
                .ok_or_else(|| err(line, column, "unterminated escape in a quoted argument"))?;
            match escaped {
                '"' | '\\' => text.push(escaped),
                'n' => text.push('\n'),
                't' => text.push('\t'),
                'r' => text.push('\r'),
                other => {
                    text.push('\\');
                    text.push(other);
                }
            }
            index += 2;
            continue;
        }
        if ch == '\n' {
            current_line += 1;
        }
        text.push(ch);
        index += 1;
    }
    Err(err(line, column, "unterminated quoted argument"))
}

fn lex_heredoc(
    chars: &[char],
    start: usize,
    line: usize,
    column: usize,
) -> Result<(Token, usize, usize), ImportError> {
    let mut index = start + 2;
    let mut marker = String::new();
    while index < chars.len() && !matches!(chars[index], ' ' | '\t' | '\r' | '\n') {
        marker.push(chars[index]);
        index += 1;
    }
    if marker.is_empty() {
        return Err(err(line, column, "a heredoc needs a marker: <<EOF"));
    }
    while index < chars.len() && chars[index] != '\n' {
        index += 1;
    }
    if index < chars.len() {
        index += 1;
    }
    let mut current_line = line + 1;
    let mut body = String::new();
    loop {
        if index >= chars.len() {
            return Err(err(
                line,
                column,
                format!("unterminated heredoc <<{marker}"),
            ));
        }
        let mut end = index;
        while end < chars.len() && chars[end] != '\n' {
            end += 1;
        }
        let candidate: String = chars[index..end].iter().collect();
        if candidate.trim() == marker {
            return Ok((
                Token {
                    kind: Kind::Word,
                    text: body,
                    line,
                    column,
                },
                (end + 1).min(chars.len()),
                current_line + 1,
            ));
        }
        body.push_str(&candidate);
        body.push('\n');
        current_line += 1;
        index = (end + 1).min(chars.len());
    }
}

fn lex_word(
    chars: &[char],
    start: usize,
    line: usize,
    column: usize,
) -> Result<(Token, usize, usize), ImportError> {
    let mut index = start;
    let mut text = String::new();
    let mut depth = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if depth == 0 && index > start && matches!(ch, ' ' | '\t' | '\r' | '\n') {
            break;
        }
        match ch {
            '{' => {
                depth += 1;
                text.push(ch);
            }
            '}' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                text.push(ch);
            }
            _ => text.push(ch),
        }
        index += 1;
    }
    if depth != 0 {
        return Err(err(
            line,
            column,
            "unterminated {placeholder} in an argument",
        ));
    }
    Ok((
        Token {
            kind: Kind::Word,
            text,
            line,
            column,
        },
        index,
        line,
    ))
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Directive {
    name: String,
    args: Vec<String>,
    block: Option<Vec<Directive>>,
    line: usize,
    column: usize,
}

#[derive(Debug, Clone)]
struct Site {
    addresses: Vec<String>,
    directives: Vec<Directive>,
    line: usize,
    column: usize,
}

#[derive(Debug, Default)]
struct Ast {
    global: Vec<Directive>,
    sites: Vec<Site>,
}

struct Parser {
    tokens: Vec<Token>,
    position: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            position: 0,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.position)
    }

    fn bump(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.position).cloned();
        if token.is_some() {
            self.position += 1;
        }
        token
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek().map(|token| token.kind), Some(Kind::Newline)) {
            self.position += 1;
        }
    }

    fn parse(mut self) -> Result<Ast, ImportError> {
        let mut ast = Ast::default();
        self.skip_newlines();
        if matches!(self.peek().map(|token| token.kind), Some(Kind::Open)) {
            let (line, column) = self
                .peek()
                .map_or((1, 1), |token| (token.line, token.column));
            self.bump();
            ast.global = self.parse_block(line, column)?;
        }
        loop {
            self.skip_newlines();
            let Some(token) = self.peek() else { break };
            if token.kind == Kind::Close {
                return Err(err(
                    token.line,
                    token.column,
                    "unexpected } outside a site block",
                ));
            }
            let (line, column) = (token.line, token.column);
            let mut addresses = Vec::new();
            while let Some(token) = self.peek() {
                match token.kind {
                    Kind::Word => {
                        addresses.push(token.text.clone());
                        self.bump();
                    }
                    _ => break,
                }
            }
            if addresses.is_empty() {
                return Err(err(line, column, "expected a site address"));
            }
            match self.peek().map(|token| token.kind) {
                Some(Kind::Open) => {
                    self.bump();
                    let directives = self.parse_block(line, column)?;
                    ast.sites.push(Site {
                        addresses,
                        directives,
                        line,
                        column,
                    });
                }
                Some(Kind::Newline) | None => {
                    return Err(err(
                        line,
                        column,
                        "a site address must open a block: `example.com { … }`",
                    ));
                }
                _ => {
                    return Err(err(line, column, "expected { after the site address"));
                }
            }
        }
        Ok(ast)
    }

    fn parse_block(
        &mut self,
        opened_at_line: usize,
        opened_at_column: usize,
    ) -> Result<Vec<Directive>, ImportError> {
        let mut directives = Vec::new();
        loop {
            self.skip_newlines();
            let Some(token) = self.peek() else {
                return Err(err(
                    opened_at_line,
                    opened_at_column,
                    "block opened here is never closed",
                ));
            };
            if token.kind == Kind::Close {
                self.bump();
                return Ok(directives);
            }
            let (line, column) = (token.line, token.column);
            let Some(name) = self.bump() else {
                return Err(err(
                    opened_at_line,
                    opened_at_column,
                    "block opened here is never closed",
                ));
            };
            if name.kind != Kind::Word {
                return Err(err(line, column, "expected a directive name"));
            }
            let mut args = Vec::new();
            let mut block = None;
            loop {
                match self.peek().map(|token| token.kind) {
                    Some(Kind::Word) => {
                        if let Some(token) = self.bump() {
                            args.push(token.text);
                        }
                    }
                    Some(Kind::Open) => {
                        self.bump();
                        block = Some(self.parse_block(line, column)?);
                        break;
                    }
                    _ => break,
                }
            }
            let has_block = block.is_some();
            directives.push(Directive {
                name: name.text,
                args,
                block,
                line,
                column,
            });
            if !has_block {
                // A directive ends at a newline or at the closing brace of the
                // enclosing block; the loop above stops at either.
                if matches!(self.peek().map(|token| token.kind), Some(Kind::Newline)) {
                    self.bump();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Conversion
// ---------------------------------------------------------------------------

/// Converts a Caddyfile into the shared IR.
pub(super) fn convert(conv: &mut Conv, text: &str) -> Result<(), ImportError> {
    if text.trim_start().starts_with('{') {
        return caddy_json::convert(conv, text);
    }
    let ast = Parser::new(lex(text)?).parse()?;
    let mut auto_https_off = false;
    for directive in &ast.global {
        classify_global(conv, directive, &mut auto_https_off)?;
    }
    for site in &ast.sites {
        convert_site(conv, site, auto_https_off)?;
    }
    Ok(())
}

fn classify_global(
    conv: &mut Conv,
    directive: &Directive,
    auto_https_off: &mut bool,
) -> Result<(), ImportError> {
    let context = format!(
        "global options (línea {}:{})",
        directive.line, directive.column
    );
    let before = conv.notes.len();
    let body = directive.args.join(" ");
    match directive.name.as_str() {
        "auto_https" => match directive.args.first().map(String::as_str) {
            Some("off") => {
                *auto_https_off = true;
                conv.done(
                    1,
                    format!("auto_https {body}"),
                    &context,
                    "sitios sin esquema se emiten en claro (el operador gestiona TLS)",
                );
            }
            Some(
                value @ ("on" | "disable_redirects" | "disable_certs" | "ignore_loaded_certs"),
            ) => {
                conv.review(
                    1,
                    format!("auto_https {value}"),
                    &context,
                    "Caddy gestiona TLS automático; EQProxy no emite certificados (ADR-0044, C-10) — el sitio se emite en claro",
                );
            }
            _ => {
                conv.reject(
                    1,
                    format!("auto_https {body}"),
                    &context,
                    "valor de auto_https no reconocido; Caddy lo rechazaría igualmente",
                );
            }
        },
        "email" | "admin" | "servers" | "storage" => {
            conv.review(
                1,
                format!("{} {body}", directive.name),
                &context,
                "opción global de Caddy sin equivalente en el esquema v1: revísala y decide el valor operativo fuera del TOML",
            );
        }
        "debug" => {
            conv.info(
                1,
                "debug",
                &context,
                "flag de depuración de Caddy; no afecta al TOML",
            );
        }
        "http_port" | "https_port" => {
            conv.review(
                1,
                format!("{} {body}", directive.name),
                &context,
                "puerto por defecto de Caddy: decláralo explícitamente en cada dirección de sitio",
            );
        }
        other => {
            conv.reject(
                1,
                format!("{other} {body}").trim_end().to_owned(),
                &context,
                format!(
                    "opción global de Caddy fuera del alcance del importador (ADR-0056), línea {}:{}",
                    directive.line,
                    directive.column
                ),
            );
        }
    }
    conv.touch(&directive.name, &context, before)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Matchers and rules (C-07)
// ---------------------------------------------------------------------------

/// One resolved Caddy matcher: conditions are `AND`ed, and a list inside one
/// condition is `OR`ed (Caddy's semantics).
#[derive(Debug, Default, Clone)]
struct Matcher {
    hosts: Vec<String>,
    paths: Vec<String>,
    prefixes: Vec<String>,
    methods: Vec<String>,
    headers: Vec<super::HeaderCondition>,
    map: Option<super::MapConditionIr>,
}

impl Matcher {
    fn is_empty(&self) -> bool {
        self.hosts.is_empty()
            && self.paths.is_empty()
            && self.prefixes.is_empty()
            && self.methods.is_empty()
            && self.headers.is_empty()
            && self.map.is_none()
    }

    /// Human description for the report.
    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.hosts.is_empty() {
            parts.push(format!("host={}", self.hosts.join(",")));
        }
        if !self.paths.is_empty() {
            parts.push(format!("path={}", self.paths.join(",")));
        }
        if !self.prefixes.is_empty() {
            parts.push(format!("path_prefix={}", self.prefixes.join(",")));
        }
        if !self.methods.is_empty() {
            parts.push(format!("method={}", self.methods.join(",")));
        }
        if !self.headers.is_empty() {
            parts.push(format!("headers={}", self.headers.len()));
        }
        if let Some(map) = &self.map {
            parts.push(format!(
                "map={}{}",
                map.name,
                map.equals
                    .as_deref()
                    .map_or_else(String::new, |equals| format!("={equals}"))
            ));
        }
        if parts.is_empty() {
            "sin matcher (catch-all)".to_owned()
        } else {
            parts.join(" ")
        }
    }
}

#[derive(Debug)]
struct RulePlan {
    rule: super::Rule,
    backend: String,
}

#[derive(Debug, Clone)]
struct MapSource {
    name: String,
    key: Option<String>,
    header: Option<String>,
}

fn map_key_source(raw: &str) -> Result<(Option<String>, Option<String>), String> {
    let inner = raw
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .ok_or_else(|| format!("la fuente del map debe ser un placeholder, no `{raw}`"))?;
    match inner {
        "host" | "http.request.host" => Ok((Some("host".to_owned()), None)),
        "path" | "http.request.uri.path" => Ok((Some("path".to_owned()), None)),
        "method" | "http.request.method" => Ok((Some("method".to_owned()), None)),
        "remote_host" | "remote_addr" => Ok((Some("ip".to_owned()), None)),
        other => {
            let header = other
                .strip_prefix("http.request.header.")
                .or_else(|| other.strip_prefix("header."));
            match header {
                Some(name) if !name.is_empty() => Ok((None, Some(name.to_owned()))),
                _ => Err(format!(
                    "la fuente del map `{raw}` no tiene equivalente en [maps.*] (key = ip/host/path/method o header = nombre) (C-09)"
                )),
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn collect_maps(
    conv: &mut Conv,
    site: &Site,
    context: &str,
) -> Result<std::collections::BTreeMap<String, MapSource>, ImportError> {
    let mut sources = std::collections::BTreeMap::new();
    for directive in &site.directives {
        if directive.name != "map" {
            continue;
        }
        let before = conv.notes.len();
        let Some(source) = directive.args.first() else {
            conv.reject(1, "map", context, "map necesita fuente y destinos (C-09)");
            conv.touch("map", context, before)?;
            continue;
        };
        let destinations = &directive.args[1..];
        if destinations.is_empty() {
            conv.reject(
                1,
                format!("map {source}"),
                context,
                "map necesita al menos un destino `{variable}` (C-09)",
            );
            conv.touch("map", context, before)?;
            continue;
        }
        let mut variables = Vec::new();
        let mut invalid = false;
        for destination in destinations {
            let Some(variable) = destination
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
            else {
                conv.reject(
                    1,
                    format!("map {source} {destination}"),
                    context,
                    "cada destino del map debe ser un placeholder `{nombre}` (C-09)",
                );
                invalid = true;
                break;
            };
            let name = super::sanitize_name(variable);
            if name.is_empty()
                || conv.maps.contains_key(&name)
                || sources.contains_key(variable)
                || variables
                    .iter()
                    .any(|(existing, _): &(String, String)| existing == variable)
            {
                conv.reject(
                    1,
                    format!("map {source} {destination}"),
                    context,
                    format!("el map «{variable}» no tiene un nombre único y no vacío (C-09)"),
                );
                invalid = true;
                break;
            }
            variables.push((variable.to_owned(), name));
        }
        if invalid {
            conv.touch("map", context, before)?;
            continue;
        }
        let (key, header) = match map_key_source(source) {
            Ok(source) => source,
            Err(reason) => {
                conv.reject(1, format!("map {source}"), context, reason);
                conv.touch("map", context, before)?;
                continue;
            }
        };
        let Some(block) = &directive.block else {
            conv.reject(
                1,
                format!("map {source}"),
                context,
                "un map necesita un bloque con las entradas (C-09)",
            );
            conv.touch("map", context, before)?;
            continue;
        };
        let outputs = variables.len();
        let mut entries: Vec<std::collections::BTreeMap<String, String>> =
            vec![std::collections::BTreeMap::new(); outputs];
        let mut defaults: Vec<Option<String>> = vec![None; outputs];
        for entry in block {
            if entry.name == "default" {
                if entry.args.len() != outputs || defaults.iter().any(Option::is_some) {
                    conv.reject(
                        1,
                        "map default",
                        context,
                        "`default` espera un valor por destino y puede aparecer una sola vez (C-09)",
                    );
                    invalid = true;
                    break;
                }
                for (index, value) in entry.args.iter().enumerate() {
                    defaults[index] = Some(value.clone());
                }
                continue;
            }
            if entry.args.len() != outputs {
                conv.reject(
                    1,
                    format!("map {}", entry.name),
                    context,
                    "cada entrada del map necesita un valor por destino (C-09)",
                );
                invalid = true;
                break;
            }
            for (index, value) in entry.args.iter().enumerate() {
                entries[index].insert(entry.name.clone(), value.clone());
            }
        }
        if invalid {
            conv.touch("map", context, before)?;
            continue;
        }
        let mut names = Vec::new();
        for (index, (variable, name)) in variables.into_iter().enumerate() {
            conv.maps.insert(
                name.clone(),
                super::MapIr {
                    entries: entries[index].clone(),
                    default: defaults[index].clone(),
                },
            );
            sources.insert(
                variable,
                MapSource {
                    name: name.clone(),
                    key: key.clone(),
                    header: header.clone(),
                },
            );
            names.push(name);
        }
        conv.done(
            1,
            format!("map {source} {}", destinations.join(" ")),
            context,
            format!(
                "[maps.{}] con las entradas del bloque",
                names.join("], [maps.")
            ),
        );
        conv.touch("map", context, before)?;
    }
    Ok(sources)
}

fn apply_expression(
    matcher: &mut Matcher,
    args: &[String],
    maps: &std::collections::BTreeMap<String, MapSource>,
) -> Result<(), String> {
    let [variable, operator, value] = args else {
        return Err(
            "solo se traduce `expression {variable} == \"valor\"`; el resto de expresiones necesita C-12 (C-09)"
                .to_owned(),
        );
    };
    if operator != "==" {
        return Err(format!(
            "el operador `{operator}` de expression no tiene equivalente en C-09; solo `==`"
        ));
    }
    let variable = variable
        .strip_prefix('{')
        .and_then(|item| item.strip_suffix('}'))
        .ok_or_else(|| format!("`{variable}` no es un placeholder"))?;
    let Some(source) = maps.get(variable) else {
        return Err(format!(
            "la expresión usa {{{variable}}}, que no es una salida de un map de este sitio; EQProxy no sustituye variables en texto (C-09)"
        ));
    };
    if matcher.map.is_some() {
        return Err("varias condiciones map en el mismo matcher no se traducen (C-09)".to_owned());
    }
    matcher.map = Some(super::MapConditionIr {
        name: source.name.clone(),
        key: source.key.clone(),
        header: source.header.clone(),
        equals: Some(value.clone()),
    });
    Ok(())
}

fn collect_matchers(
    conv: &mut Conv,
    site: &Site,
    context: &str,
    maps: &std::collections::BTreeMap<String, MapSource>,
) -> Result<std::collections::BTreeMap<String, Matcher>, ImportError> {
    let mut matchers = std::collections::BTreeMap::new();
    for directive in &site.directives {
        if !directive.name.starts_with('@') {
            continue;
        }
        let before = conv.notes.len();
        match parse_matcher(directive, maps) {
            Ok(matcher) if !matcher.is_empty() => {
                if matcher.hosts.iter().any(|host| host.starts_with("*.")) {
                    conv.review(
                        1,
                        format!("{} host", directive.name),
                        context,
                        "Caddy empareja el host por sufijo con `*.dominio`; EQProxy no tiene ese campo y emite host_regex: revisa la precedencia (C-07)",
                    );
                }
                matchers.insert(directive.name.clone(), matcher.clone());
                conv.done(
                    1,
                    directive.name.clone(),
                    context,
                    format!("matcher resuelto: {}", matcher.describe()),
                );
            }
            Ok(_) => {
                conv.reject(
                    1,
                    directive.name.clone(),
                    context,
                    "matcher vacío: Caddy tampoco lo acepta",
                );
            }
            Err(reason) => {
                conv.reject(1, directive.name.clone(), context, reason);
            }
        }
        conv.touch(&directive.name, context, before)?;
    }
    Ok(matchers)
}

/// Parses a named matcher: `@name { host … path … }` or `@name path /api/*`.
fn parse_matcher(
    directive: &Directive,
    maps: &std::collections::BTreeMap<String, MapSource>,
) -> Result<Matcher, String> {
    let mut matcher = Matcher::default();
    if let Some(block) = &directive.block {
        for condition in block {
            if condition.name == "expression" {
                apply_expression(&mut matcher, &condition.args, maps)?;
            } else {
                apply_condition(&mut matcher, &condition.name, &condition.args)?;
            }
        }
    } else {
        let Some(condition) = directive.args.first() else {
            return Err("matcher sin condiciones".to_owned());
        };
        if condition == "expression" {
            apply_expression(&mut matcher, &directive.args[1..], maps)?;
        } else {
            apply_condition(&mut matcher, condition, &directive.args[1..])?;
        }
    }
    Ok(matcher)
}

fn apply_condition(matcher: &mut Matcher, name: &str, args: &[String]) -> Result<(), String> {
    match name {
        "host" => {
            if args.is_empty() {
                return Err("host sin argumentos".to_owned());
            }
            matcher.hosts.extend(args.iter().cloned());
            Ok(())
        }
        "path" => {
            if args.is_empty() {
                return Err("path sin argumentos".to_owned());
            }
            for arg in args {
                if let Some(prefix) = arg.strip_suffix('*') {
                    matcher.prefixes.push(prefix.to_owned());
                } else {
                    matcher.paths.push(arg.clone());
                }
            }
            Ok(())
        }
        "path_regexp" => Err(
            "Caddy `path_regexp` no tiene campo equivalente en el esquema v1 (path/path_prefix): se rechaza en vez de aproximarlo"
                .to_owned(),
        ),
        "method" => {
            if args.is_empty() {
                return Err("method sin argumentos".to_owned());
            }
            matcher
                .methods
                .extend(args.iter().map(|method| method.to_ascii_uppercase()));
            Ok(())
        }
        "header" => match args {
            [name] if !name.starts_with('!') => {
                matcher.headers.push(super::HeaderCondition {
                    name: name.clone(),
                    present: true,
                    ..super::HeaderCondition::default()
                });
                Ok(())
            }
            [name, value] if !name.starts_with('!') && !value.starts_with('~') => {
                matcher.headers.push(super::HeaderCondition {
                    name: name.clone(),
                    exact: Some(value.clone()),
                    ..super::HeaderCondition::default()
                });
                Ok(())
            }
            _ => Err(
                "matcher `header` con ausencia (!Name) o regex (~) no se traduce en C-07".to_owned(),
            ),
        },
        "not" | "expression" | "query" | "remote_ip" | "client_ip" | "protocol" | "file"
        | "path_fastcgi" => Err(format!(
            "matcher «{name}» sin equivalente en el esquema v1: se rechaza con motivo (C-07)"
        )),
        other => Err(format!("matcher «{other}» fuera del alcance (C-07)")),
    }
}

/// Resolves the matcher argument of a directive: `@name` or an inline path.
fn resolve_reference(
    matchers: &std::collections::BTreeMap<String, Matcher>,
    argument: &str,
) -> Result<Matcher, String> {
    if let Some(name) = argument.strip_prefix('@') {
        matchers.get(&format!("@{name}")).cloned().ok_or_else(|| {
            format!("la referencia @{name} no existe: Caddy fallaría al adaptar la configuración")
        })
    } else if let Some(prefix) = argument.strip_suffix('*') {
        Ok(Matcher {
            prefixes: vec![prefix.to_owned()],
            ..Matcher::default()
        })
    } else {
        Ok(Matcher {
            paths: vec![argument.to_owned()],
            ..Matcher::default()
        })
    }
}

/// Splits `reverse_proxy [matcher] upstream…` into the matcher and the rest.
fn split_matcher(args: &[String]) -> (Option<&str>, &[String]) {
    match args.first().map(String::as_str) {
        Some(first) if first.starts_with('@') || first.starts_with('/') => {
            (Some(first), &args[1..])
        }
        _ => (None, args),
    }
}

fn matcher_rules(
    matcher: &Matcher,
    backend: Option<&str>,
    redirect: Option<(u16, &str)>,
    rewrite: Option<&str>,
    base_name: &str,
) -> Vec<RulePlan> {
    let hosts: Vec<Option<&str>> = if matcher.hosts.is_empty() {
        vec![None]
    } else {
        matcher
            .hosts
            .iter()
            .map(|host| Some(host.as_str()))
            .collect()
    };
    let paths: Vec<Option<(&str, bool)>> = {
        let mut paths: Vec<Option<(&str, bool)>> = matcher
            .prefixes
            .iter()
            .map(|prefix| Some((prefix.as_str(), true)))
            .collect();
        paths.extend(
            matcher
                .paths
                .iter()
                .map(|path| Some((path.as_str(), false))),
        );
        if paths.is_empty() {
            paths.push(None);
        }
        paths
    };
    let mut rules = Vec::new();
    let mut index = 0usize;
    for host in &hosts {
        for path in &paths {
            let mut rule = super::Rule {
                name: format!("{base_name}_{index}"),
                use_backend: backend.map(str::to_owned),
                redirect: redirect.map(|(status, location)| (Some(status), location.to_owned())),
                methods: matcher.methods.clone(),
                headers: matcher.headers.clone(),
                map: matcher.map.clone(),
                ..super::Rule::default()
            };
            if let Some(host) = host {
                if let Some(suffix) = host.strip_prefix("*.") {
                    let escaped = suffix.replace('.', "\\.");
                    rule.host_regex = Some(format!("^[^.]+\\.{escaped}$"));
                } else {
                    rule.host = Some((*host).to_owned());
                }
            }
            if let Some((path, is_prefix)) = path {
                if *is_prefix {
                    rule.path_prefix = Some((*path).to_owned());
                    rule.rewrite_prefix = rewrite.map(str::to_owned);
                } else {
                    rule.path = Some((*path).to_owned());
                }
            }
            rules.push(RulePlan {
                rule,
                backend: backend.unwrap_or_default().to_owned(),
            });
            index += 1;
        }
    }
    rules
}

/// Caddy evaluates site directives in its own order, not in file order. The
/// rank covers the directives this slice understands; `route` preserves the
/// written order of its children.
fn directive_rank(name: &str) -> u8 {
    match name {
        // Caddy's documented HTTP handler order: encode (middleware), then
        // the routing/dispatching directives, then the responders.
        "redir" => 5,
        "rewrite" => 6,
        "encode" => 10,
        "handle" => 20,
        "handle_path" => 21,
        "route" => 22,
        "reverse_proxy" => 30,
        // Site options, outside the handler chain; processed for their own
        // effect and kept after the rules.
        "tls" => 50,
        "log" => 60,
        "bind" => 70,
        _ => 100,
    }
}

/// Specificity of a directive with a single path matcher, as Caddy sorts
/// same-named directives: longer path first, exact before prefix, then
/// alphabetical. `CatchAll` (no matcher) sorts last; any other matcher keeps the
/// written order and breaks the sorted run.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PathOrder {
    Specific {
        len: usize,
        exact: bool,
        path: String,
    },
    CatchAll,
}

fn path_order(
    directive: &Directive,
    matchers: &std::collections::BTreeMap<String, Matcher>,
) -> Option<PathOrder> {
    let reference = match directive.name.as_str() {
        "handle" | "handle_path" => directive.args.first().map(String::as_str),
        "reverse_proxy" => split_matcher(&directive.args).0,
        _ => None,
    };
    let matcher = match reference {
        Some(reference) => resolve_reference(matchers, reference).ok()?,
        None => Matcher::default(),
    };
    if !matcher.hosts.is_empty() || !matcher.methods.is_empty() || !matcher.headers.is_empty() {
        return None;
    }
    match (matcher.paths.as_slice(), matcher.prefixes.as_slice()) {
        ([path], []) => Some(PathOrder::Specific {
            len: path.len(),
            exact: true,
            path: path.clone(),
        }),
        ([], [prefix]) => Some(PathOrder::Specific {
            len: prefix.len(),
            exact: false,
            path: prefix.clone(),
        }),
        ([], []) => Some(PathOrder::CatchAll),
        _ => None,
    }
}

fn compare_path_order(a: &PathOrder, b: &PathOrder) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (PathOrder::Specific { .. }, PathOrder::CatchAll) => Ordering::Less,
        (PathOrder::CatchAll, PathOrder::Specific { .. }) => Ordering::Greater,
        (PathOrder::CatchAll, PathOrder::CatchAll) => Ordering::Equal,
        (
            PathOrder::Specific {
                len: a_len,
                exact: a_exact,
                path: a_path,
            },
            PathOrder::Specific {
                len: b_len,
                exact: b_exact,
                path: b_path,
            },
        ) => b_len
            .cmp(a_len)
            .then_with(|| b_exact.cmp(a_exact))
            .then_with(|| a_path.cmp(b_path)),
    }
}

/// Applies Caddy's same-name sorting: a run of single-path directives is
/// ordered by specificity; any other matcher keeps its position and splits the
/// run, exactly as the Caddyfile adapter documents.
fn reorder_same_name(
    order: &mut [usize],
    site: &Site,
    matchers: &std::collections::BTreeMap<String, Matcher>,
) {
    let mut start = 0;
    while start < order.len() {
        let name = site.directives[order[start]].name.clone();
        let mut end = start + 1;
        while end < order.len() && site.directives[order[end]].name == name {
            end += 1;
        }
        let mut index = start;
        while index < end {
            let mut run = index;
            while run < end && path_order(&site.directives[order[run]], matchers).is_some() {
                run += 1;
            }
            if run - index > 1 {
                order[index..run].sort_by(|&left, &right| {
                    compare_path_order(
                        &path_order(&site.directives[left], matchers).expect("single path"),
                        &path_order(&site.directives[right], matchers).expect("single path"),
                    )
                });
            }
            index = if run == index { index + 1 } else { run };
        }
        start = end;
    }
}

fn rule_path_specificity(rule: &super::Rule) -> Option<(usize, bool)> {
    match (&rule.path, &rule.path_prefix) {
        (Some(path), None) => Some((path.len(), true)),
        (None, Some(prefix)) => Some((prefix.len(), false)),
        _ => None,
    }
}

fn strictly_more_specific(a: &super::Rule, b: &super::Rule) -> bool {
    match (rule_path_specificity(a), rule_path_specificity(b)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

fn headers_can_overlap(a: &[super::HeaderCondition], b: &[super::HeaderCondition]) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    for left in a {
        for right in b {
            if left.name.eq_ignore_ascii_case(&right.name)
                && matches!((&left.exact, &right.exact), (Some(x), Some(y)) if x != y)
            {
                return false;
            }
        }
    }
    true
}

fn paths_overlap(a: &super::Rule, b: &super::Rule) -> bool {
    if a.path_regex.is_some() || b.path_regex.is_some() {
        return true;
    }
    match (&a.path, &a.path_prefix, &b.path, &b.path_prefix) {
        (Some(a), None, Some(b), None) => a == b,
        (Some(a), None, None, Some(prefix)) => a.starts_with(prefix),
        (None, Some(prefix), Some(b), None) => b.starts_with(prefix),
        (None, Some(a), None, Some(b)) => a.starts_with(b) || b.starts_with(a),
        _ => true,
    }
}

fn rules_overlap(a: &super::Rule, b: &super::Rule) -> bool {
    let host_may_overlap = if a.host_regex.is_some()
        || b.host_regex.is_some()
        || a.host_prefix.is_some()
        || b.host_prefix.is_some()
    {
        true
    } else if let (Some(a_host), Some(b_host)) = (&a.host, &b.host) {
        a_host.eq_ignore_ascii_case(b_host)
    } else {
        true
    };
    if !host_may_overlap {
        return false;
    }
    if !paths_overlap(a, b) {
        return false;
    }
    if !a.methods.is_empty()
        && !b.methods.is_empty()
        && !a.methods.iter().any(|method| b.methods.contains(method))
    {
        return false;
    }
    headers_can_overlap(&a.headers, &b.headers)
}

fn warn_ambiguous_order(conv: &mut Conv, plans: &[RulePlan], context: &str) {
    let mut warned = 0usize;
    for (index, left) in plans.iter().enumerate() {
        for right in &plans[index + 1..] {
            if !rules_overlap(&left.rule, &right.rule) {
                continue;
            }
            if strictly_more_specific(&left.rule, &right.rule)
                || strictly_more_specific(&right.rule, &left.rule)
            {
                continue;
            }
            if warned == 8 {
                conv.review(
                    1,
                    "orden de reglas",
                    context,
                    "hay más de 8 pares de reglas solapadas sin especificidad de path que decida; revisa el orden completo del TOML (C-07)",
                );
                return;
            }
            conv.review(
                1,
                "orden de reglas",
                context,
                format!(
                    "«{}» y «{}» pueden emparejar la misma petición y ninguna es más específica por path: EQProxy aplica la primera del TOML; revisa el orden (C-07)",
                    left.rule.name, right.rule.name
                ),
            );
            warned += 1;
        }
    }
}

#[allow(clippy::too_many_lines)]
fn convert_site(conv: &mut Conv, site: &Site, auto_https_off: bool) -> Result<(), ImportError> {
    let context = format!(
        "site {} (línea {}:{})",
        site.addresses.join(" "),
        site.line,
        site.column
    );
    if site.addresses.len() != 1 {
        conv.reject(
            site.addresses.len(),
            site.addresses.join(" "),
            &context,
            "importador Caddy: los sitios con varias direcciones se abordan en C-07; declara un sitio por dirección",
        );
        return Ok(());
    }
    let address = &site.addresses[0];
    let Some(listen) = parse_listen(conv, address, &context, auto_https_off) else {
        return Ok(());
    };

    let maps = collect_maps(conv, site, &context)?;
    let matchers = collect_matchers(conv, site, &context, &maps)?;
    let mut order: Vec<usize> = site
        .directives
        .iter()
        .enumerate()
        .filter(|(_, directive)| !directive.name.starts_with('@') && directive.name != "map")
        .map(|(index, _)| index)
        .collect();
    // Caddy's effective order, stable so equal ranks keep the written order.
    order.sort_by_key(|&index| (directive_rank(&site.directives[index].name), index));
    reorder_same_name(&mut order, site, &matchers);

    let mut default_backend: Option<String> = None;
    let mut default_redirect: Option<(Option<u16>, String)> = None;
    let mut pending_rewrites: Vec<(Matcher, String)> = Vec::new();
    let mut pending_headers: Vec<HeaderPlan> = Vec::new();
    let mut plans: Vec<RulePlan> = Vec::new();
    let mut compression_gzip = false;
    let mut tls_review = false;
    let mut blocked = false;
    for index in order {
        let directive = &site.directives[index];
        let before = conv.notes.len();
        match directive.name.as_str() {
            "reverse_proxy" => {
                convert_proxy_entry(
                    conv,
                    directive,
                    &matchers,
                    &context,
                    None,
                    &mut default_backend,
                    &mut plans,
                )?;
            }
            "handle" => {
                convert_group(
                    conv,
                    directive,
                    &matchers,
                    &context,
                    false,
                    &mut default_backend,
                    &mut plans,
                )?;
            }
            "handle_path" => {
                convert_group(
                    conv,
                    directive,
                    &matchers,
                    &context,
                    true,
                    &mut default_backend,
                    &mut plans,
                )?;
            }
            "route" => {
                convert_route(
                    conv,
                    directive,
                    &matchers,
                    &context,
                    &mut default_backend,
                    &mut plans,
                )?;
            }
            "redir" => {
                convert_redirect(
                    conv,
                    directive,
                    &matchers,
                    &maps,
                    &context,
                    &mut default_redirect,
                    &mut plans,
                    &mut blocked,
                )?;
            }
            "rewrite" => {
                collect_rewrite(
                    conv,
                    directive,
                    &matchers,
                    &context,
                    &mut pending_rewrites,
                    &mut blocked,
                )?;
            }
            "header" => {
                collect_header(
                    conv,
                    directive,
                    &matchers,
                    &context,
                    &mut pending_headers,
                    &mut blocked,
                )?;
            }
            "file_server" | "php_fastcgi" => {
                conv.reject(
                    1,
                    directive.name.clone(),
                    &context,
                    "EQProxy no sirve ficheros estáticos ni PHP; pon un servidor de ficheros delante o conserva Caddy para ese sitio (C-08)",
                );
                blocked = true;
            }
            "root" => {
                conv.reject(
                    1,
                    format!("root {}", directive.args.join(" ")),
                    &context,
                    "root es una opción de file_server/php_fastcgi y EQProxy no sirve ficheros; no se emite a medias (C-08)",
                );
                blocked = true;
            }
            "try_files" => {
                conv.reject(
                    1,
                    format!("try_files {}", directive.args.join(" ")),
                    &context,
                    "try_files depende de la existencia de ficheros; EQProxy no sirve estáticos y no lo aproxima (C-08)",
                );
                blocked = true;
            }
            "encode" => {
                if directive.args.iter().any(|arg| arg == "gzip") {
                    compression_gzip = true;
                    conv.done(1, "encode gzip", &context, "compresión gzip del listener");
                } else {
                    conv.review(
                        1,
                        format!("encode {}", directive.args.join(" ")),
                        &context,
                        "EQProxy solo comprime gzip; el resto de codificaciones no se emiten",
                    );
                }
            }
            "tls" => {
                tls_review = true;
                classify_tls(conv, directive, &context);
            }
            "log" => {
                conv.info(
                    1,
                    "log",
                    &context,
                    "EQProxy registra por listener; no se emite bloque de log de Caddy",
                );
            }
            "bind" => {
                conv.review(
                    1,
                    format!("bind {}", directive.args.join(" ")),
                    &context,
                    "la dirección de escucha se toma solo de la dirección del sitio",
                );
            }
            other => {
                conv.reject(
                    1,
                    format!("{other} {}", directive.args.join(" "))
                        .trim_end()
                        .to_owned(),
                    &context,
                    format!(
                        "«{other}» no tiene equivalente en esta rebanada del importador Caddy; consulta C-08/C-09/C-10/C-11/C-12"
                    ),
                );
            }
        }
        conv.touch(&directive.name, &context, before)?;
    }

    if blocked {
        let reason = conv
            .notes
            .iter()
            .rev()
            .find(|note| note.severity == super::Severity::Rejected)
            .map_or_else(
                || "Caddy directive rejected: no partial TOML is written (C-08)".to_owned(),
                |note| format!("{}: {}", note.directive, note.message),
            );
        return Err(ImportError::new(reason));
    }
    if !pending_headers.is_empty() {
        let Some(backend) = default_backend.clone() else {
            conv.reject(
                1,
                "header",
                &context,
                "una cabecera de respuesta necesita un reverse_proxy catch-all al que aplicarse (C-09)",
            );
            return Ok(());
        };
        if !plans.is_empty() {
            conv.reject(
                1,
                "header",
                &context,
                "una cabecera junto a reglas/handles se aplicaría solo a una parte del sitio; no se emite a medias (C-09)",
            );
            return Ok(());
        }
        let headers = std::mem::take(&mut pending_headers);
        for plan in headers {
            emit_header_plan(conv, &plan, &maps, &backend, &context, &mut plans)?;
        }
    }
    if !pending_rewrites.is_empty() {
        let Some(backend) = default_backend.clone() else {
            conv.reject(
                1,
                "rewrite",
                &context,
                "un rewrite exacto necesita un reverse_proxy catch-all al que aplicarse; sin él no se emite a medias (C-08)",
            );
            return Ok(());
        };
        if !plans.is_empty() {
            conv.reject(
                1,
                "rewrite",
                &context,
                "un rewrite junto a reglas/handles cambia qué regla empareja después; EQProxy no lo emite a medias (C-08)",
            );
            return Ok(());
        }
        for (matcher, target) in pending_rewrites {
            let base = format!(
                "{}_rewrite_{}",
                super::sanitize_name(&context.replace([' ', '.', ':', ','], "_")),
                plans.len()
            );
            plans.extend(rewrite_rules(&matcher, &target, &backend, &base));
        }
    }
    warn_ambiguous_order(conv, &plans, &context);
    if let Some((status, location)) = default_redirect.take() {
        if !plans.is_empty() || default_backend.is_some() {
            conv.reject(
                1,
                "redir",
                &context,
                "un redir sin matcher cubre todo el sitio y deja inalcanzables las demás rutas; declara un matcher o separa el sitio (C-08)",
            );
            return Ok(());
        }
        if tls_review {
            conv.review(
                1,
                "tls",
                &context,
                "el sitio se emite en claro: aporta cert y key en el TOML (C-10)",
            );
        }
        let name = conv.free_listener_name(&format!("caddy_{}", listen.name_hint));
        let mut listener = Listener::redirect(listen.addr, "http", status, location);
        listener.compression_gzip = compression_gzip;
        conv.add_listener(name, listener);
        return Ok(());
    }
    let backend = if let Some(backend) = default_backend {
        backend
    } else {
        let Some(last) = plans
            .iter()
            .rev()
            .find_map(|plan| (!plan.backend.is_empty()).then(|| plan.backend.clone()))
        else {
            conv.reject(
                1,
                site.addresses[0].clone(),
                &context,
                "el sitio solo declara redirecciones con matcher y ningún reverse_proxy catch-all: EQProxy necesita un fallback para el resto (C-08)",
            );
            return Ok(());
        };
        conv.review(
            1,
            site.addresses[0].clone(),
            &context,
            format!(
                "el sitio no tiene un reverse_proxy catch-all: Caddy responde 404 a lo que no empareja y EQProxy reenvía a «{last}»; revisa el fallback"
            ),
        );
        last
    };
    if tls_review {
        conv.review(
            1,
            "tls",
            &context,
            "el sitio se emite en claro: aporta cert y key en el TOML (C-10)",
        );
    }
    let name = conv.free_listener_name(&format!("caddy_{}", listen.name_hint));
    let mut listener = Listener::new(listen.addr, "http", backend);
    listener.compression_gzip = compression_gzip;
    listener.rules = plans.into_iter().map(|plan| plan.rule).collect();
    conv.add_listener(name, listener);
    Ok(())
}

fn is_redirect_status(raw: &str) -> bool {
    matches!(raw, "permanent" | "temporary" | "html")
        || raw.parse::<u16>().is_ok()
        || raw.starts_with('{')
}

fn redirect_status(raw: Option<&str>) -> Result<u16, String> {
    match raw {
        None | Some("temporary") => Ok(302),
        Some("permanent") => Ok(301),
        Some("html") => Err(
            "el redirect `html` de Caddy usa un documento con meta-refresh; EQProxy no lo emite (C-08)"
                .to_owned(),
        ),
        Some(value) => match value.parse::<u16>() {
            Ok(status) if (300..=399).contains(&status) => Ok(status),
            Ok(401) => Err(
                "EQProxy solo emite redirecciones 3xx; el 401 de Caddy no es un Location (C-08)"
                    .to_owned(),
            ),
            _ => Err(format!(
                "código de redirección no válido: `{value}` (3xx, temporary, permanent)"
            )),
        },
    }
}

/// First `{variable}` in `raw` that is an output of a Caddy `map`.
fn map_placeholder<'a>(
    raw: &'a str,
    maps: &std::collections::BTreeMap<String, MapSource>,
) -> Option<&'a str> {
    let start = raw.find('{')?;
    let end = raw[start + 1..].find('}')? + start + 1;
    let variable = &raw[start + 1..end];
    maps.contains_key(variable).then_some(variable)
}

/// Caddy placeholders with an `EQProxy` template equivalent. Anything else is
/// refused instead of leaking a raw `{…}` into the `Location` header.
fn translate_location(raw: &str) -> Result<String, String> {
    let mut location = raw.to_owned();
    for (from, to) in [
        ("{http.request.uri.path}", "$uri"),
        ("{http.request.uri}", "$request_uri"),
        ("{http.request.host}", "$host"),
        ("{uri}", "$request_uri"),
        ("{path}", "$uri"),
        ("{host}", "$host"),
    ] {
        location = location.replace(from, to);
    }
    if location.contains('{') {
        return Err(format!(
            "el placeholder de Caddy en `{raw}` no tiene equivalente en la plantilla de EQProxy ($host, $uri, $request_uri) (C-08)"
        ));
    }
    Ok(location)
}

#[derive(Debug, Clone)]
struct HeaderPlan {
    matcher: Matcher,
    name: String,
    value: String,
}

#[allow(clippy::unnecessary_wraps)]
fn collect_header(
    conv: &mut Conv,
    directive: &Directive,
    matchers: &std::collections::BTreeMap<String, Matcher>,
    context: &str,
    pending: &mut Vec<HeaderPlan>,
    blocked: &mut bool,
) -> Result<(), ImportError> {
    if !pending.is_empty() {
        conv.reject(
            1,
            "header",
            context,
            "varios `header` en el mismo sitio no se combinan en una regla; agrupa las cabeceras (C-09)",
        );
        *blocked = true;
        return Ok(());
    }
    let args = &directive.args;
    let matcher_reference = args
        .first()
        .is_some_and(|arg| arg.starts_with('@') || arg.starts_with('/'));
    let start = usize::from(matcher_reference);
    let (field, value) = match &args[start..] {
        [field] => (field, None),
        [field, value] => (field, Some(value)),
        _ => {
            conv.reject(
                1,
                format!("header {}", args.join(" ")),
                context,
                "sintaxis esperada: header [<matcher>] <campo> [<valor>] (C-09)",
            );
            *blocked = true;
            return Ok(());
        }
    };
    if field.starts_with('-') || field.starts_with('+') || directive.block.is_some() {
        conv.reject(
            1,
            format!("header {field}"),
            context,
            "solo se emite `header <campo> <valor>`; borrar/añadir o el bloque necesitan más semántica (C-09)",
        );
        *blocked = true;
        return Ok(());
    }
    let matcher = if matcher_reference {
        match resolve_reference(matchers, &args[0]) {
            Ok(matcher) => matcher,
            Err(reason) => {
                conv.reject(1, "header", context, reason);
                *blocked = true;
                return Ok(());
            }
        }
    } else {
        Matcher::default()
    };
    let Some(value) = value else {
        conv.reject(
            1,
            format!("header {field}"),
            context,
            "una cabecera sin valor no tiene equivalente de respuesta en esta rebanada (C-09)",
        );
        *blocked = true;
        return Ok(());
    };
    pending.push(HeaderPlan {
        matcher,
        name: field.clone(),
        value: value.clone(),
    });
    conv.done(
        1,
        format!("header {field} {value}"),
        context,
        "cabecera de respuesta pendiente de expandir sobre el reverse_proxy catch-all",
    );
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn emit_header_plan(
    conv: &mut Conv,
    plan: &HeaderPlan,
    maps: &std::collections::BTreeMap<String, MapSource>,
    backend: &str,
    context: &str,
    plans: &mut Vec<RulePlan>,
) -> Result<(), ImportError> {
    let variable = map_placeholder(&plan.value, maps);
    let mut values: Vec<(Option<String>, String)> = Vec::new();
    if let Some(variable) = variable {
        let Some(source) = maps.get(variable) else {
            return Ok(());
        };
        let Some(map) = conv.maps.get(&source.name).cloned() else {
            return Ok(());
        };
        values.extend(
            map.entries
                .iter()
                .map(|(key, value)| (Some(key.clone()), value.clone())),
        );
        if let Some(default) = &map.default {
            values.push((None, default.clone()));
        }
    } else {
        values.push((None, plan.value.clone()));
    }
    for (key, value) in values {
        let mut matcher = plan.matcher.clone();
        if let Some(key) = key {
            let Some(variable) = variable else {
                continue;
            };
            let Some(source) = maps.get(variable) else {
                continue;
            };
            matcher = match matcher_with_map_key(&matcher, source, &key) {
                Ok(matcher) => matcher,
                Err(reason) => {
                    conv.review(1, "header", context, reason);
                    return Ok(());
                }
            };
        }
        if matcher.is_empty() {
            matcher.prefixes = vec!["/".to_owned()];
        }
        let rendered = variable.map_or_else(
            || value.clone(),
            |variable| plan.value.replace(&format!("{{{variable}}}"), &value),
        );
        let base = format!(
            "{}_header_{}",
            super::sanitize_name(&context.replace([' ', '.', ':', ','], "_")),
            plans.len()
        );
        let mut rules = matcher_rules(&matcher, Some(backend), None, None, &base);
        for rule in &mut rules {
            rule.rule.response_headers = vec![super::HeaderOp {
                name: plan.name.clone(),
                value: rendered.clone(),
            }];
        }
        plans.extend(rules);
    }
    Ok(())
}

fn matcher_with_map_key(
    matcher: &Matcher,
    source: &MapSource,
    key: &str,
) -> Result<Matcher, String> {
    let mut matcher = matcher.clone();
    match (&source.key, &source.header) {
        (Some(key_source), None) => match key_source.as_str() {
            "host" => {
                if !matcher.hosts.is_empty() {
                    return Err(
                        "el map por host se cruza con otro matcher de host; EQProxy no puede ANDar dos hosts (C-09)"
                            .to_owned(),
                    );
                }
                matcher.hosts = vec![key.to_ascii_lowercase()];
            }
            "path" => {
                if !matcher.paths.is_empty() || !matcher.prefixes.is_empty() {
                    return Err(
                        "el map por path se cruza con otro matcher de path; EQProxy no puede ANDar dos paths (C-09)"
                            .to_owned(),
                    );
                }
                matcher.paths = vec![key.to_owned()];
            }
            "method" => {
                if !matcher.methods.is_empty() {
                    return Err(
                        "el map por método se cruza con otro matcher de método (C-09)".to_owned(),
                    );
                }
                matcher.methods = vec![key.to_ascii_uppercase()];
            }
            other => {
                return Err(format!(
                    "el map por `{other}` no puede convertirse en condición de regla (C-09)"
                ));
            }
        },
        (None, Some(header)) => matcher.headers.push(super::HeaderCondition {
            name: header.clone(),
            exact: Some(key.to_owned()),
            ..super::HeaderCondition::default()
        }),
        _ => {
            return Err("el map no declara una clave de origen utilizable (C-09)".to_owned());
        }
    }
    Ok(matcher)
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)]
fn expand_map_redirect(
    conv: &mut Conv,
    matchers: &std::collections::BTreeMap<String, Matcher>,
    maps: &std::collections::BTreeMap<String, MapSource>,
    matcher_reference: Option<&str>,
    status_arg: Option<&str>,
    target: &str,
    variable: &str,
    context: &str,
    plans: &mut Vec<RulePlan>,
) -> Result<(), ImportError> {
    let Some(source) = maps.get(variable) else {
        return Ok(());
    };
    let Some(map) = conv.maps.get(&source.name).cloned() else {
        return Ok(());
    };
    let template_status = status_arg.map(|raw| raw.replace(&format!("{{{variable}}}"), ""));
    let template_target = target.replace(&format!("{{{variable}}}"), "");
    let remaining_status = template_status
        .as_deref()
        .and_then(|raw| map_placeholder(raw, maps));
    let remaining_target = map_placeholder(&template_target, maps);
    if remaining_status.is_some() || remaining_target.is_some() {
        conv.review(
            1,
            format!("redir {target}"),
            context,
            "la redirección usa más de un map; EQProxy no compone varias sustituciones en una regla — sepárala en reglas por valor (C-09)",
        );
        return Ok(());
    }
    let matcher = match matcher_reference {
        Some("*") | None => Matcher::default(),
        Some(reference) => match resolve_reference(matchers, reference) {
            Ok(matcher) => matcher,
            Err(reason) => {
                conv.reject(1, format!("redir {reference}"), context, reason);
                return Ok(());
            }
        },
    };
    let mut values: Vec<(Option<String>, String)> = map
        .entries
        .iter()
        .map(|(key, value)| (Some(key.clone()), value.clone()))
        .collect();
    if let Some(default) = &map.default {
        values.push((None, default.clone()));
    }
    if values.is_empty() {
        conv.review(
            1,
            format!("redir {target}"),
            context,
            format!("el map {{{variable}}} no tiene entradas ni default; no hay redirección que emitir (C-09)"),
        );
        return Ok(());
    }
    let mut emitted = 0usize;
    for (key, value) in values {
        let is_default = key.is_none();
        let mut entry_matcher = matcher.clone();
        if let Some(key) = key {
            entry_matcher = match matcher_with_map_key(&entry_matcher, source, &key) {
                Ok(matcher) => matcher,
                Err(reason) => {
                    conv.review(1, format!("redir {target}"), context, reason);
                    return Ok(());
                }
            };
        }
        let location = target.replace(&format!("{{{variable}}}"), &value);
        let status = if status_arg.is_some_and(|raw| raw == format!("{{{variable}}}")) {
            match redirect_status(Some(&value)) {
                Ok(status) => status,
                Err(reason) => {
                    conv.review(
                        1,
                        format!("redir {target}"),
                        context,
                        format!(
                            "el valor `{value}` del map no es un código de redirección: {reason}"
                        ),
                    );
                    return Ok(());
                }
            }
        } else {
            match redirect_status(status_arg) {
                Ok(status) => status,
                Err(reason) => {
                    conv.reject(1, format!("redir {target}"), context, reason);
                    return Ok(());
                }
            }
        };
        let location = match translate_location(&location) {
            Ok(location) => location,
            Err(reason) => {
                conv.review(1, format!("redir {target}"), context, reason);
                return Ok(());
            }
        };
        if is_default && entry_matcher.is_empty() {
            // A rule needs at least one condition; "/" is the catch-all path
            // for the map default, which Caddy applies to every other key.
            entry_matcher.prefixes = vec!["/".to_owned()];
        }
        let base = format!(
            "{}_redirect_map_{}_{}",
            super::sanitize_name(&context.replace([' ', '.', ':', ','], "_")),
            plans.len(),
            emitted
        );
        plans.extend(matcher_rules(
            &entry_matcher,
            None,
            Some((status, &location)),
            None,
            &base,
        ));
        emitted += 1;
    }
    conv.done(
        1,
        format!("redir {target}"),
        context,
        format!("map {{{variable}}} expandido en {emitted} regla(s) de redirección"),
    );
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)]
fn convert_redirect(
    conv: &mut Conv,
    directive: &Directive,
    matchers: &std::collections::BTreeMap<String, Matcher>,
    maps: &std::collections::BTreeMap<String, MapSource>,
    context: &str,
    default_redirect: &mut Option<(Option<u16>, String)>,
    plans: &mut Vec<RulePlan>,
    blocked: &mut bool,
) -> Result<(), ImportError> {
    let args = &directive.args;
    let first_is_matcher = args
        .first()
        .is_some_and(|arg| arg.starts_with('@') || arg == "*")
        || (args.len() >= 2 && args[0].starts_with('/') && !is_redirect_status(&args[1]));
    let matcher_reference = first_is_matcher.then(|| args[0].as_str());
    let start = usize::from(matcher_reference.is_some());
    let (target, status_arg) = match &args[start..] {
        [target] => (target, None),
        [target, status] => (target, Some(status.as_str())),
        _ => {
            conv.reject(
                1,
                format!("redir {}", args.join(" ")),
                context,
                "sintaxis esperada: redir [<matcher>] <destino> [3xx|temporary|permanent]",
            );
            *blocked = true;
            return Ok(());
        }
    };
    if let Some(variable) = status_arg
        .and_then(|raw| map_placeholder(raw, maps))
        .or_else(|| map_placeholder(target, maps))
    {
        return expand_map_redirect(
            conv,
            matchers,
            maps,
            matcher_reference,
            status_arg,
            target,
            variable,
            context,
            plans,
        );
    }
    let status = match redirect_status(status_arg) {
        Ok(status) => status,
        Err(reason) => {
            conv.reject(1, format!("redir {target}"), context, reason);
            *blocked = true;
            return Ok(());
        }
    };
    let location = match translate_location(target) {
        Ok(location) => location,
        Err(reason) => {
            conv.reject(1, format!("redir {target}"), context, reason);
            *blocked = true;
            return Ok(());
        }
    };
    let Some(reference) = matcher_reference else {
        if default_redirect.is_some() {
            conv.reject(
                1,
                format!("redir {target}"),
                context,
                "hay más de un redir sin matcher; el segundo nunca se alcanzaría (C-08)",
            );
            *blocked = true;
            return Ok(());
        }
        *default_redirect = Some((Some(status), location));
        conv.done(
            1,
            format!("redir {target}"),
            context,
            "listener sin backend: todas las peticiones redirigen",
        );
        return Ok(());
    };
    if reference == "*" {
        if default_redirect.is_some() {
            conv.reject(
                1,
                "redir *",
                context,
                "hay más de un redir catch-all; el segundo nunca se alcanzaría (C-08)",
            );
            *blocked = true;
            return Ok(());
        }
        *default_redirect = Some((Some(status), location));
        conv.done(
            1,
            "redir *",
            context,
            "listener sin backend: todas las peticiones redirigen",
        );
        return Ok(());
    }
    let matcher = match resolve_reference(matchers, reference) {
        Ok(matcher) => matcher,
        Err(reason) => {
            conv.reject(1, format!("redir {reference}"), context, reason);
            *blocked = true;
            return Ok(());
        }
    };
    let base = format!(
        "{}_redirect_{}",
        super::sanitize_name(&context.replace([' ', '.', ':', ','], "_")),
        plans.len()
    );
    plans.extend(matcher_rules(
        &matcher,
        None,
        Some((status, &location)),
        None,
        &base,
    ));
    conv.done(
        1,
        format!("redir {reference} {target} {status}"),
        context,
        format!("regla de redirección {status} -> {location:?}"),
    );
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn collect_rewrite(
    conv: &mut Conv,
    directive: &Directive,
    matchers: &std::collections::BTreeMap<String, Matcher>,
    context: &str,
    pending: &mut Vec<(Matcher, String)>,
    blocked: &mut bool,
) -> Result<(), ImportError> {
    let args = &directive.args;
    let (matcher_reference, target) = match args.as_slice() {
        [target] => (None, target),
        [reference, target] if reference.starts_with('@') || reference.starts_with('/') => {
            (Some(reference.as_str()), target)
        }
        _ => {
            conv.reject(
                1,
                format!("rewrite {}", args.join(" ")),
                context,
                "sintaxis esperada: rewrite [<matcher>] <destino>",
            );
            *blocked = true;
            return Ok(());
        }
    };
    if target.contains('{') || target.contains('?') || target.contains('#') {
        conv.reject(
            1,
            format!("rewrite {target}"),
            context,
            "EQProxy solo reescribe un path exacto a un destino literal; placeholders, query y fragmentos no se aproximan (C-08)",
        );
        *blocked = true;
        return Ok(());
    }
    let Some(reference) = matcher_reference else {
        conv.reject(
            1,
            format!("rewrite {target}"),
            context,
            "un rewrite sin matcher afecta a todo el sitio y EQProxy no puede expresar la sustitución completa; usa handle_path para quitar un prefijo (C-08)",
        );
        *blocked = true;
        return Ok(());
    };
    let matcher = match resolve_reference(matchers, reference) {
        Ok(matcher) => matcher,
        Err(reason) => {
            conv.reject(1, format!("rewrite {reference}"), context, reason);
            *blocked = true;
            return Ok(());
        }
    };
    if !matcher.prefixes.is_empty() || matcher.paths.len() != 1 {
        conv.reject(
            1,
            format!("rewrite {reference} {target}"),
            context,
            "EQProxy solo reescribe un path exacto (no prefijos ni varios paths); usa handle_path para strip de prefijo (C-08)",
        );
        *blocked = true;
        return Ok(());
    }
    pending.push((matcher, target.clone()));
    conv.review(
        1,
        format!("rewrite {reference} {target}"),
        context,
        "EQProxy no tiene rewrite de path exacto: se emite como path_prefix y también reescribe las rutas que empiezan por ese path; verifica que el prefijo sea el que quieres (C-08)",
    );
    Ok(())
}

fn rewrite_rules(matcher: &Matcher, target: &str, backend: &str, base: &str) -> Vec<RulePlan> {
    let mut rules = matcher_rules(matcher, Some(backend), None, None, base);
    for plan in &mut rules {
        let path = plan.rule.path.take().unwrap_or_default();
        plan.rule.path_prefix = Some(path);
        plan.rule.rewrite_prefix = Some(target.to_owned());
    }
    rules
}

#[allow(clippy::too_many_arguments)]
fn convert_proxy_entry(
    conv: &mut Conv,
    directive: &Directive,
    matchers: &std::collections::BTreeMap<String, Matcher>,
    context: &str,
    forced: Option<(&Matcher, Option<String>)>,
    default_backend: &mut Option<String>,
    plans: &mut Vec<RulePlan>,
) -> Result<(), ImportError> {
    let (reference, rest) = split_matcher(&directive.args);
    let (matcher, rewrite, args) = match forced {
        Some((matcher, rewrite)) => {
            if reference.is_some() {
                conv.reject(
                    1,
                    directive.name.clone(),
                    context,
                    "un reverse_proxy dentro de un grupo no puede llevar otro matcher (C-07)",
                );
                return Ok(());
            }
            (Some(matcher.clone()), rewrite, directive.args.clone())
        }
        None => match reference {
            Some(reference) => match resolve_reference(matchers, reference) {
                Ok(matcher) => (Some(matcher), None, rest.to_vec()),
                Err(reason) => {
                    conv.reject(1, directive.name.clone(), context, reason);
                    return Ok(());
                }
            },
            None => (None, None, directive.args.clone()),
        },
    };
    let proxy = Directive {
        name: directive.name.clone(),
        args,
        block: directive.block.clone(),
        line: directive.line,
        column: directive.column,
    };
    let Some((hint, backend)) = convert_reverse_proxy(conv, &proxy, context)? else {
        return Ok(());
    };
    let backend_name = conv.free_backend_name(&hint);
    conv.add_backend(backend_name.clone(), backend);
    match matcher {
        Some(matcher) => {
            let base = format!(
                "{}_rule_{}",
                super::sanitize_name(&context.replace([' ', '.', ':', ','], "_")),
                plans.len()
            );
            plans.extend(matcher_rules(
                &matcher,
                Some(&backend_name),
                None,
                rewrite.as_deref(),
                &base,
            ));
        }
        None => {
            if default_backend.is_some() {
                conv.reject(
                    1,
                    format!("reverse_proxy {}", proxy.args.join(" ")),
                    context,
                    "un segundo reverse_proxy catch-all necesita matchers: no se emite en silencio (C-07)",
                );
            } else {
                *default_backend = Some(backend_name);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn convert_group(
    conv: &mut Conv,
    directive: &Directive,
    matchers: &std::collections::BTreeMap<String, Matcher>,
    context: &str,
    strip_prefix: bool,
    default_backend: &mut Option<String>,
    plans: &mut Vec<RulePlan>,
) -> Result<(), ImportError> {
    let Some(block) = &directive.block else {
        conv.reject(
            1,
            directive.name.clone(),
            context,
            "handle requiere un bloque con directivas",
        );
        return Ok(());
    };
    let Some(reference) = directive.args.first() else {
        conv.reject(
            1,
            directive.name.clone(),
            context,
            "handle sin matcher agrupa el resto del sitio y no se emite a medias (C-07)",
        );
        return Ok(());
    };
    let matcher = match resolve_reference(matchers, reference) {
        Ok(matcher) => matcher,
        Err(reason) => {
            conv.reject(1, directive.name.clone(), context, reason);
            return Ok(());
        }
    };
    let rewrite = if strip_prefix {
        if matcher.prefixes.len() != 1 || !matcher.paths.is_empty() {
            conv.reject(
                1,
                directive.name.clone(),
                context,
                "handle_path necesita exactamente un matcher de prefijo (`/api/*`) para saber qué quitar (C-07)",
            );
            return Ok(());
        }
        // Caddy strips the literal prefix and keeps the request rooted:
        // `/strip/hello` becomes `/hello`, not `hello`. Replacing a prefix
        // that ends in `/` with `/` preserves that leading slash.
        Some(if matcher.prefixes[0].ends_with('/') {
            "/".to_owned()
        } else {
            String::new()
        })
    } else {
        None
    };
    let proxies: Vec<&Directive> = block
        .iter()
        .filter(|child| child.name == "reverse_proxy")
        .collect();
    if proxies.len() != 1 {
        conv.reject(
            1,
            directive.name.clone(),
            context,
            "esta rebanada de C-07 solo convierte un reverse_proxy dentro del grupo; el resto de directivas se rechazan",
        );
        return Ok(());
    }
    for child in block {
        let before = conv.notes.len();
        if child.name == "reverse_proxy" {
            convert_proxy_entry(
                conv,
                child,
                matchers,
                context,
                Some((&matcher, rewrite.clone())),
                default_backend,
                plans,
            )?;
        } else {
            conv.reject(
                1,
                format!("{} {}", child.name, child.args.join(" "))
                    .trim_end()
                    .to_owned(),
                context,
                format!(
                    "«{}» dentro de un grupo necesita C-08/C-09/C-10",
                    child.name
                ),
            );
        }
        conv.touch(&child.name, context, before)?;
    }
    conv.done(
        1,
        format!("{}{}", directive.name, reference),
        context,
        format!(
            "grupo con matcher {}; regla emitida en el orden efectivo de Caddy",
            matcher.describe()
        ),
    );
    Ok(())
}

fn convert_route(
    conv: &mut Conv,
    directive: &Directive,
    matchers: &std::collections::BTreeMap<String, Matcher>,
    context: &str,
    default_backend: &mut Option<String>,
    plans: &mut Vec<RulePlan>,
) -> Result<(), ImportError> {
    let Some(block) = &directive.block else {
        conv.reject(1, "route", context, "route requiere un bloque");
        return Ok(());
    };
    for child in block {
        let before = conv.notes.len();
        match child.name.as_str() {
            "reverse_proxy" => {
                convert_proxy_entry(conv, child, matchers, context, None, default_backend, plans)?;
            }
            "handle" | "handle_path" => {
                convert_group(
                    conv,
                    child,
                    matchers,
                    context,
                    child.name == "handle_path",
                    default_backend,
                    plans,
                )?;
            }
            other => {
                conv.reject(
                    1,
                    format!("{other} {}", child.args.join(" "))
                        .trim_end()
                        .to_owned(),
                    context,
                    format!("«{other}» dentro de route necesita C-08/C-09"),
                );
            }
        }
        conv.touch(&child.name, context, before)?;
    }
    conv.done(
        1,
        "route",
        context,
        "contenido convertido en el orden escrito, sin reordenar",
    );
    Ok(())
}

struct ListenSpec {
    addr: String,
    name_hint: String,
}

fn parse_listen(
    conv: &mut Conv,
    raw: &str,
    context: &str,
    auto_https_off: bool,
) -> Option<ListenSpec> {
    let before = conv.notes.len();
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("http://") {
        (Some("http"), rest)
    } else if let Some(rest) = raw.strip_prefix("https://") {
        (Some("https"), rest)
    } else if let Some(rest) = raw.strip_prefix("http://.") {
        (Some("http"), rest)
    } else {
        (None, raw)
    };
    let (host, port) = if let Some(port) = rest.strip_prefix(':') {
        if port.chars().all(|ch| ch.is_ascii_digit()) && !port.is_empty() {
            ("0.0.0.0", Some(port.to_owned()))
        } else {
            (rest, None)
        }
    } else if let Some((host, port)) = rest.rsplit_once(':') {
        if port.chars().all(|ch| ch.is_ascii_digit()) && !port.is_empty() {
            (host, Some(port.to_owned()))
        } else {
            (rest, None)
        }
    } else {
        (rest, None)
    };
    let Some(port) = port else {
        if scheme == Some("http") || auto_https_off {
            conv.done(
                1,
                raw.to_owned(),
                context,
                "sitio en claro sin puerto: se usa 80",
            );
            return Some(ListenSpec {
                addr: format!("{host}:80"),
                name_hint: format!("{host}_80"),
            });
        }
        conv.reject(
            1,
            raw.to_owned(),
            context,
            "un sitio sin esquema ni puerto depende de auto_https (certificados automáticos, fuera del alcance): declara http:// o un puerto (C-10)",
        );
        return None;
    };
    if scheme == Some("https") {
        conv.review(
            1,
            raw.to_owned(),
            context,
            "Caddy servía HTTPS en este sitio; el listener se emite en claro y el operador aporta cert/key (C-10)",
        );
    } else {
        conv.done(1, raw.to_owned(), context, "dirección de escucha");
    }
    conv.touch(raw, context, before).ok()?;
    let listen_host = if host.parse::<std::net::IpAddr>().is_ok() {
        host.to_owned()
    } else {
        conv.review(
            1,
            raw.to_owned(),
            context,
            format!(
                "el sitio nombra «{host}», pero la dirección de escucha del TOML es IP:PORT: se emite 0.0.0.0:{port} y el filtrado por nombre de host necesita reglas (C-07)"
            ),
        );
        "0.0.0.0".to_owned()
    };
    Some(ListenSpec {
        addr: format!("{listen_host}:{port}"),
        name_hint: format!("{host}_{port}"),
    })
}

fn classify_tls(conv: &mut Conv, directive: &Directive, context: &str) {
    let has_on_demand = directive.args.iter().any(|arg| arg == "on_demand")
        || directive
            .block
            .as_ref()
            .is_some_and(|block| block.iter().any(|item| item.name == "on_demand"));
    if has_on_demand {
        conv.reject(
            1,
            "tls on_demand",
            context,
            "Caddy emite el certificado en el handshake (`on_demand`); EQProxy no gestiona ACME ni emite certificados: aporta cert y key (C-10)",
        );
        return;
    }
    let has_internal = directive.args.iter().any(|arg| arg == "internal")
        || directive
            .block
            .as_ref()
            .is_some_and(|block| block.iter().any(|item| item.name == "issuer"))
        || directive.args.is_empty();
    if has_internal {
        conv.reject(
            1,
            "tls",
            context,
            "Caddy emite y renueva certificados (ACME o `tls internal`); EQProxy no: aporta cert y key (C-10)",
        );
    } else {
        conv.review(
            1,
            format!("tls {}", directive.args.join(" ")),
            context,
            "las rutas de certificado no se copian al TOML; declara cert y key con las rutas definitivas (C-10)",
        );
    }
}

#[allow(clippy::too_many_lines)]
fn convert_reverse_proxy(
    conv: &mut Conv,
    directive: &Directive,
    context: &str,
) -> Result<Option<(String, Backend)>, ImportError> {
    if matches!(directive.args.first().map(String::as_str), Some("dynamic"))
        && matches!(
            directive.args.get(1).map(String::as_str),
            Some("a" | "srv" | "multi")
        )
    {
        conv.reject(
            1,
            format!("reverse_proxy {}", directive.args.join(" ")),
            context,
            "los upstreams dinámicos (DNS/SRV, sin health checks activos) no tienen equivalente: usa una lista estática o resuelve fuera de EQProxy (C-06)",
        );
        return Ok(None);
    }
    let mut servers = Vec::new();
    let mut upstreams = 0usize;
    let mut tls_to_backend: Option<String> = None;
    for arg in &directive.args {
        if arg.starts_with('@') || arg.starts_with('/') {
            conv.reject(
                1,
                format!("reverse_proxy {arg}"),
                context,
                "los matchers de Caddy (orden y solapes) llegan en C-07; no se aproximan como catch-all",
            );
            return Ok(None);
        }
        match parse_upstream(arg) {
            Ok((addr, server_name)) => {
                upstreams += 1;
                if let Some(name) = server_name {
                    tls_to_backend = Some(name);
                }
                servers.push(Server {
                    addr,
                    weight: 1,
                    ..Server::default()
                });
            }
            Err(reason) => {
                conv.reject(1, format!("reverse_proxy {arg}"), context, reason);
                return Ok(None);
            }
        }
    }
    if upstreams == 0 {
        conv.reject(
            1,
            "reverse_proxy",
            context,
            "reverse_proxy sin upstream: Caddy tampoco lo acepta",
        );
        return Ok(None);
    }
    let mut backend = Backend {
        servers,
        ..Backend::default()
    };
    let mut health: Option<HealthCheck> = None;
    let mut health_seen = false;
    let mut lb_seen = false;
    if let Some(block) = &directive.block {
        for option in block {
            let before = conv.notes.len();
            match option.name.as_str() {
                "lb_policy" => {
                    lb_seen = true;
                    let policy = option.args.first().map_or("", String::as_str);
                    let policy_args = &option.args[1..];
                    match policy {
                        "round_robin" => conv.done(
                            1,
                            "lb_policy round_robin",
                            context,
                            "es el balanceo por defecto de EQProxy",
                        ),
                        "least_conn" => {
                            "leastconn".clone_into(&mut backend.balance);
                            conv.done(1, "lb_policy least_conn", context, "balance = leastconn");
                        }
                        "weighted_round_robin" => {
                            if policy_args.len() > backend.servers.len() {
                                conv.reject(
                                    1,
                                    format!(
                                        "lb_policy weighted_round_robin {}",
                                        policy_args.join(" ")
                                    ),
                                    context,
                                    format!(
                                        "hay {} pesos para {} upstreams; Caddy espera uno por upstream (o ninguno, que vale 0)",
                                        policy_args.len(),
                                        backend.servers.len()
                                    ),
                                );
                                return Ok(None);
                            }
                            let mut weights = Vec::with_capacity(backend.servers.len());
                            for index in 0..backend.servers.len() {
                                match policy_args.get(index) {
                                    Some(raw) => {
                                        if let Ok(weight) = raw.parse::<u32>() {
                                            weights.push(weight);
                                        } else {
                                            conv.reject(
                                                1,
                                                format!(
                                                    "lb_policy weighted_round_robin {}",
                                                    policy_args.join(" ")
                                                ),
                                                context,
                                                "los pesos deben ser enteros no negativos",
                                            );
                                            return Ok(None);
                                        }
                                    }
                                    None => weights.push(0),
                                }
                            }
                            if weights.iter().any(|weight| *weight > crate::schema::MAX_SERVER_WEIGHT)
                            {
                                conv.reject(
                                    1,
                                    format!(
                                        "lb_policy weighted_round_robin {}",
                                        policy_args.join(" ")
                                    ),
                                    context,
                                    format!(
                                        "EQProxy limita el peso a {}; reduce los pesos",
                                        crate::schema::MAX_SERVER_WEIGHT
                                    ),
                                );
                                return Ok(None);
                            }
                            if !weights.iter().any(|weight| *weight > 0) {
                                conv.reject(
                                    1,
                                    format!(
                                        "lb_policy weighted_round_robin {}",
                                        policy_args.join(" ")
                                    ),
                                    context,
                                    "todos los pesos son 0: ningún upstream recibiría tráfico",
                                );
                                return Ok(None);
                            }
                            for (server, weight) in backend.servers.iter_mut().zip(weights) {
                                server.weight = weight;
                            }
                            conv.done(
                                1,
                                format!(
                                    "lb_policy weighted_round_robin {}",
                                    policy_args.join(" ")
                                ),
                                context,
                                "pesos aplicados al SWRR de EQProxy (0 = servidor drenado)",
                            );
                        }
                        "ip_hash" | "client_ip_hash" => {
                            backend.affinity = Some(Affinity {
                                mode: "source".to_owned(),
                                cookie: None,
                            });
                            conv.review(
                                1,
                                format!("lb_policy {policy}"),
                                context,
                                "EQProxy emite [backend.*.affinity] mode = \"source\" (hash de la IP de origen); Caddy usa rendezvous hashing y client_ip_hash depende de trusted_proxies, así que la asignación puede diferir — verifica la afinidad (C-04)",
                            );
                        }
                        "uri_hash" => conv.review(
                            1,
                            "lb_policy uri_hash",
                            context,
                            "EQProxy no tiene afinidad por URI; se emite roundrobin y peticiones con la misma URI pueden caer en otro upstream — usa cookie/source o una regla split (C-04)",
                        ),
                        "random" => conv.review(
                            1,
                            "lb_policy random",
                            context,
                            "Caddy reparte con «random»; EQProxy emite roundrobin (SWRR). El reparto cambia — revisa o declara lb_policy round_robin/least_conn (C-05)",
                        ),
                        "first" => conv.review(
                            1,
                            "lb_policy first",
                            context,
                            "Caddy elige el primer upstream disponible; EQProxy no ordena el failover sin health checks, backup/priority — revísalo (C-04)",
                        ),
                        "random_choose" | "header" | "cookie" | "query" => conv.review(
                            1,
                            format!("lb_policy {policy}"),
                            context,
                            format!(
                                "Caddy reparte con «{policy}»; EQProxy no tiene esa política, se emite roundrobin y el reparto cambia — revisa o fija una lista estática (C-04)"
                            ),
                        ),
                        other => conv.review(
                            1,
                            format!("lb_policy {other}"),
                            context,
                            format!(
                                "Caddy reparte con «{other}»; EQProxy solo tiene roundrobin y leastconn. El TOML se emite con el balanceo por defecto y el reparto cambia — revísalo o fija una lista estática (C-05)"
                            ),
                        ),
                    }
                }
                "health_uri" | "health_interval" | "health_timeout" | "health_status"
                | "health_body" => {
                    health_seen = true;
                    let check = health.get_or_insert_with(|| {
                        let mut check = Conv::default_health_check();
                        check.kind = Some("http");
                        check
                    });
                    match option.name.as_str() {
                        "health_uri" => check.http_path = option.args.first().cloned(),
                        "health_interval" => {
                            if let Some(value) = option.args.first() {
                                check.interval.clone_from(value);
                            }
                        }
                        "health_timeout" => {
                            if let Some(value) = option.args.first() {
                                check.timeout.clone_from(value);
                            }
                        }
                        "health_status" => check.expect_status = option.args.first().cloned(),
                        "health_body" => {
                            conv.review(
                                1,
                                format!("health_body {}", option.args.join(" ")),
                                context,
                                "EQProxy comprueba el código de estado, no el cuerpo; el check se emite sin la aserción de cuerpo",
                            );
                        }
                        _ => {}
                    }
                    conv.review(
                        1,
                        format!("{} {}", option.name, option.args.join(" ")),
                        context,
                        "Caddy tiene health checks activos con sus propios defaults; EQProxy emite interval/timeout y usa fall 3 / rise 2 — verifica el comportamiento deseado (C-04)",
                    );
                }
                "header_up" | "header_down" => {
                    conv.review(
                        1,
                        format!("{} {}", option.name, option.args.join(" ")),
                        context,
                        "las cabeceras por dirección necesitan reglas del listener (C-08); no se emiten a medias",
                    );
                }
                "transport"
                | "flush_interval"
                | "max_fails"
                | "fail_duration"
                | "unhealthy_connection"
                | "unhealthy_status"
                | "unhealthy_latency"
                | "unhealthy_request_count"
                | "stream_close_delay"
                | "stream_timeout"
                | "trusted_proxies" => {
                    conv.review(
                        1,
                        format!("{} {}", option.name, option.args.join(" ")),
                        context,
                        "opción de transporte/salud de Caddy sin traducción directa en el esquema v1 (C-04); revísala",
                    );
                }
                other => {
                    conv.reject(
                        1,
                        format!("{other} {}", option.args.join(" "))
                            .trim_end()
                            .to_owned(),
                        context,
                        "opción de reverse_proxy fuera del alcance del importador (ADR-0056)",
                    );
                }
            }
            conv.touch(&option.name, context, before)?;
        }
    }
    if !lb_seen && backend.servers.len() > 1 {
        conv.review(
            1,
            "lb_policy (default random)",
            context,
            "Caddy usa «random» por defecto; EQProxy emite roundrobin (SWRR). El reparto cambia — declara lb_policy round_robin/least_conn o revisa el resultado (C-05)",
        );
    }
    if health_seen {
        backend.health_check = health;
    }
    conv.done(
        upstreams,
        format!("reverse_proxy {}", directive.args.join(" ")),
        context,
        format!(
            "pool de {upstreams} upstream(s) del sitio (línea {}:{})",
            directive.line, directive.column
        ),
    );
    if let Some(name) = tls_to_backend {
        backend.tls = Some(BackendTls {
            verify: true,
            server_name: Some(name),
            ..BackendTls::default()
        });
        conv.done(
            1,
            "reverse_proxy https://",
            context,
            "TLS al backend con verificación de nombre",
        );
    }
    Ok(Some((
        format!("caddy_{}", backend_hint(directive)),
        backend,
    )))
}

fn backend_hint(directive: &Directive) -> String {
    directive.args.first().map_or_else(
        || "backend".to_owned(),
        |arg| {
            arg.trim_start_matches("https://")
                .trim_start_matches("http://")
                .replace([':', '/', '.'], "_")
        },
    )
}

/// Returns the `EQProxy` server address and, for `https://`, the name to verify.
fn parse_upstream(raw: &str) -> Result<(String, Option<String>), String> {
    if raw.contains('{') {
        return Err(
            "un upstream con placeholder se resuelve en runtime; EQProxy necesita una lista estática"
                .to_owned(),
        );
    }
    if let Some(path) = raw.strip_prefix("unix//") {
        return Ok((format!("unix:/{path}"), None));
    }
    if let Some(rest) = raw.strip_prefix("https://") {
        let (host, port) = split_host_port(rest, "443");
        return Ok((format!("{host}:{port}"), Some(host)));
    }
    if let Some(rest) = raw.strip_prefix("http://") {
        let (host, port) = split_host_port(rest, "80");
        return Ok((format!("{host}:{port}"), None));
    }
    let (host, port) = split_host_port(raw, "80");
    Ok((format!("{host}:{port}"), None))
}

fn split_host_port(raw: &str, default_port: &str) -> (String, String) {
    let raw = raw.trim_end_matches('/');
    if let Some((host, port)) = raw.rsplit_once(':')
        && !host.is_empty()
        && !port.is_empty()
        && port.chars().all(|ch| ch.is_ascii_digit())
    {
        return (host.to_owned(), port.to_owned());
    }
    (raw.to_owned(), default_port.to_owned())
}

#[cfg(test)]
mod tests {
    use super::super::{Source, convert};
    use super::*;

    fn convert_text(text: &str) -> Result<super::super::Outcome, ImportError> {
        convert(Source::Caddy, text)
    }

    #[test]
    fn lexer_keeps_quotes_placeholders_and_comments() {
        let tokens = lex("# cabecera\n:8080 {\n  respond \"hola mundo\" {http.request.host}\n}\n")
            .expect("lex");
        let words: Vec<&str> = tokens
            .iter()
            .filter(|token| token.kind == Kind::Word)
            .map(|token| token.text.as_str())
            .collect();
        assert!(words.contains(&"hola mundo"), "{words:?}");
        assert!(words.contains(&"{http.request.host}"), "{words:?}");
        assert!(!words.iter().any(|word| word.contains("cabecera")));
    }

    #[test]
    fn an_embedded_placeholder_stays_in_its_argument() {
        let tokens = lex("redir https://example.com{uri}\n").expect("lex");
        let words: Vec<&str> = tokens
            .iter()
            .filter(|token| token.kind == Kind::Word)
            .map(|token| token.text.as_str())
            .collect();
        assert_eq!(words, ["redir", "https://example.com{uri}"]);
    }

    #[test]
    fn parser_nests_blocks_and_keeps_lines() {
        let ast = Parser::new(
            lex(":8080 {\n reverse_proxy localhost:9000 {\n  lb_policy round_robin\n }\n}\n")
                .expect("lex"),
        )
        .parse()
        .expect("parse");
        assert_eq!(ast.sites.len(), 1);
        let proxy = &ast.sites[0].directives[0];
        assert_eq!(proxy.name, "reverse_proxy");
        assert!(proxy.block.is_some());
        assert_eq!(proxy.line, 2);
        assert_eq!(proxy.column, 2);
        assert_eq!(ast.sites[0].line, 1);
        assert_eq!(ast.sites[0].column, 1);
        let lb_policy = &proxy.block.as_ref().expect("block")[0];
        assert_eq!((lb_policy.line, lb_policy.column), (3, 3));
    }

    #[test]
    fn the_public_corpus_parses_with_line_and_column() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../docs/evidence/v0102-caddy-corpus");
        let mut paths: Vec<_> = std::fs::read_dir(&dir)
            .expect("corpus directory")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "caddyfile"))
            .collect();
        paths.sort();
        assert_eq!(paths.len(), 20, "corpus files: {paths:?}");
        for path in paths {
            let text = std::fs::read_to_string(&path).expect("read corpus file");
            let tokens = lex(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let lines: Vec<&str> = text.lines().collect();
            for token in &tokens {
                assert!(
                    token.line >= 1 && token.line <= lines.len(),
                    "{}: token outside the file: {token:?}",
                    path.display()
                );
                let width = lines[token.line - 1].chars().count();
                assert!(
                    token.column >= 1 && token.column <= width + 1,
                    "{}: column outside line {}: {token:?}",
                    path.display(),
                    token.line
                );
                let source_char = lines[token.line - 1].chars().nth(token.column - 1);
                if token.kind == Kind::Word
                    && !token.text.is_empty()
                    && !matches!(source_char, Some('"' | '`' | '<'))
                {
                    let rest: String = lines[token.line - 1]
                        .chars()
                        .skip(token.column - 1)
                        .collect();
                    assert!(
                        rest.starts_with(&token.text),
                        "{}: {}:{} does not point at {:?}: {rest:?}",
                        path.display(),
                        token.line,
                        token.column,
                        token.text
                    );
                }
            }
            let ast = Parser::new(tokens)
                .parse()
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert!(
                !ast.sites.is_empty() || !ast.global.is_empty(),
                "{}: parsed to an empty AST",
                path.display()
            );
        }
    }

    #[test]
    fn converts_a_site_level_reverse_proxy() {
        let outcome = convert_text(":8080 {\n reverse_proxy 127.0.0.1:9000\n}\n").expect("convert");
        assert!(outcome.toml.contains("listen = \"0.0.0.0:8080\""));
        assert!(outcome.toml.contains("server = \"127.0.0.1:9000\""));
        assert_eq!(outcome.counts.rejected, 0);
    }

    #[test]
    fn least_conn_maps_and_random_is_reviewed() {
        let outcome = convert_text(
            ":8080 {\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001 {\n  lb_policy least_conn\n }\n}\n",
        )
        .expect("convert");
        assert!(outcome.toml.contains("balance = \"leastconn\""));
        let random =
            convert_text(":8080 {\n reverse_proxy 127.0.0.1:9000 {\n  lb_policy random\n }\n}\n")
                .expect("convert");
        assert!(random.report.to_ascii_lowercase().contains("random"));
        assert!(!random.toml.contains("balance ="));
        assert!(random.counts.converted >= 1, "listener y pool");
        assert!(random.counts.review >= 1, "random se revisa");
    }

    #[test]
    fn lb_policies_are_translated_or_reviewed_with_the_change() {
        let outcome = convert_text(
            ":18080 {\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001\n}\n\
             :18081 {\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001 {\n  lb_policy round_robin\n }\n}\n\
             :18082 {\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001 {\n  lb_policy least_conn\n }\n}\n\
             :18083 {\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001 {\n  lb_policy ip_hash\n }\n}\n\
             :18084 {\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001 {\n  lb_policy uri_hash\n }\n}\n\
             :18085 {\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001 {\n  lb_policy weighted_round_robin 5 1\n }\n}\n",
        )
        .expect("convert");
        assert!(outcome.toml.contains("balance = \"leastconn\""));
        assert!(outcome.toml.contains("mode = \"source\""));
        assert!(outcome.toml.contains("weight = 5"));
        assert!(
            !outcome.toml.contains("weight = 1"),
            "the default weight is omitted, not repeated"
        );
        let report = outcome.report.to_ascii_lowercase();
        assert!(report.contains("default random"), "{report}");
        assert!(report.contains("roundrobin"), "{report}");
        assert!(report.contains("uri_hash"), "{report}");
        assert!(report.contains("afinidad"), "{report}");
        assert!(report.contains("ip_hash"), "{report}");
        assert!(outcome.counts.review >= 3, "{:?}", outcome.counts);
        assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    }

    #[test]
    fn weighted_round_robin_rejects_invalid_weights_without_partial_toml() {
        for bad in [
            "weighted_round_robin 0 0",
            "weighted_round_robin 1 1 1",
            "weighted_round_robin 1 300",
        ] {
            let text = format!(
                ":8080 {{\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001 {{\n  lb_policy {bad}\n }}\n}}\n"
            );
            assert!(
                convert_text(&text).is_err(),
                "accepted invalid weights: {bad}"
            );
        }
    }

    #[test]
    fn map_expression_becomes_a_map_condition() {
        let outcome = convert_text(
            ":8080 {\n map {host} {tier} {\n  vip.example.com vip\n  default free\n }\n @vip expression {tier} == vip\n reverse_proxy @vip 127.0.0.1:9001\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        assert!(outcome.toml.contains("[maps.tier]"), "{}", outcome.toml);
        assert!(
            outcome
                .toml
                .contains("entries = { \"vip.example.com\" = \"vip\" }"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome
                .toml
                .contains("map = { name = \"tier\", key = \"host\", equals = \"vip\" }"),
            "{}",
            outcome.toml
        );
        assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    }

    #[test]
    fn numeric_map_in_a_redir_becomes_one_rule_per_value() {
        let outcome = convert_text(
            ":8081 {\n map {host} {code} {\n  example.com 301\n  default 302\n }\n redir https://example.com{uri} {code}\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        assert!(
            outcome.toml.contains("status = 301") && outcome.toml.contains("status = 302"),
            "each map value must become a literal redirect: {}",
            outcome.toml
        );
        assert!(
            outcome.report.contains("expandido en 2"),
            "the report must explain the expansion: {}",
            outcome.report
        );
        assert!(
            !outcome.toml.contains("[maps.code]"),
            "the expanded rules use literals, so the map is not emitted: {}",
            outcome.toml
        );
        assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    }

    #[test]
    fn map_in_a_redir_location_is_expanded_per_entry() {
        let outcome = convert_text(
            ":8082 {\n map {host} {dest} {\n  a.example https://a.example\n  b.example https://b.example\n  default https://fallback.example\n }\n redir {dest}{uri}\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        for expected in [
            "https://a.example$request_uri",
            "https://b.example$request_uri",
            "https://fallback.example$request_uri",
        ] {
            assert!(
                outcome.toml.contains(expected),
                "missing {expected:?} in: {}",
                outcome.toml
            );
        }
        assert!(
            outcome.report.contains("expandido en 3"),
            "{}",
            outcome.report
        );
    }

    #[test]
    fn multiple_map_outputs_become_multiple_maps() {
        let outcome = convert_text(
            ":8083 {\n map {host} {tier} {region} {\n  vip.example.com vip eu\n  default free us\n }\n @vip expression {tier} == vip\n @eu expression {region} == eu\n reverse_proxy @vip 127.0.0.1:9001\n reverse_proxy @eu 127.0.0.1:9002\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        assert!(outcome.toml.contains("[maps.tier]"), "{}", outcome.toml);
        assert!(outcome.toml.contains("[maps.region]"), "{}", outcome.toml);
        assert!(
            outcome
                .toml
                .contains("entries = { \"vip.example.com\" = \"vip\" }"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome
                .toml
                .contains("entries = { \"vip.example.com\" = \"eu\" }"),
            "{}",
            outcome.toml
        );
        assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    }

    #[test]
    fn map_in_a_response_header_is_expanded_per_entry() {
        let outcome = convert_text(
            ":8084 {\n map {host} {color} {\n  a.example red\n  default blue\n }\n header X-Color {color}\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        assert!(
            outcome
                .toml
                .contains("response_headers = [{ name = \"X-Color\", value = \"red\" }]"),
            "{}",
            outcome.toml
        );
        assert!(
            outcome
                .toml
                .contains("response_headers = [{ name = \"X-Color\", value = \"blue\" }]"),
            "{}",
            outcome.toml
        );
        assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    }

    #[test]
    fn redir_emits_a_rule_or_a_listener_fallback() {
        let outcome =
            convert_text(":8080 {\n redir /old /new 308\n reverse_proxy 127.0.0.1:9000\n}\n")
                .expect("convert");
        assert!(outcome.toml.contains("status = 308"), "{}", outcome.toml);
        assert!(
            outcome.toml.contains("location = \"/new\""),
            "{}",
            outcome.toml
        );
        assert!(outcome.toml.contains("path = \"/old\""), "{}", outcome.toml);

        let catch_all =
            convert_text(":8081 {\n redir https://example.com{uri}\n}\n").expect("convert");
        assert!(
            catch_all.toml.contains("status = 302"),
            "{}",
            catch_all.toml
        );
        assert!(
            catch_all
                .toml
                .contains("location = \"https://example.com$request_uri\""),
            "{}",
            catch_all.toml
        );
        assert!(
            !catch_all.toml.contains("backend ="),
            "a redirect-only listener needs no backend: {}",
            catch_all.toml
        );
    }

    #[test]
    fn rewrite_exact_is_applied_to_the_catch_all_proxy() {
        let outcome =
            convert_text(":8080 {\n rewrite /old /new\n reverse_proxy 127.0.0.1:9000\n}\n")
                .expect("convert");
        assert!(
            outcome.toml.contains("path_prefix = \"/old\""),
            "{}",
            outcome.toml
        );
        assert!(
            outcome.toml.contains("path_prefix_rewrite = \"/new\""),
            "{}",
            outcome.toml
        );
        assert!(outcome.report.contains("prefijo"), "{}", outcome.report);
        let error = convert_text(":8080 {\n rewrite /api{uri}\n reverse_proxy 127.0.0.1:9000\n}\n")
            .expect_err("a placeholder rewrite must not be approximated");
        assert!(format!("{error}").contains("rewrite"), "{error}");
    }

    #[test]
    fn file_server_and_acme_are_refused_not_approximated() {
        let outcome =
            convert_text("example.com {\n reverse_proxy 127.0.0.1:9000\n file_server\n}\n");
        assert!(
            outcome.is_err(),
            "una dirección sin esquema ni puerto depende de auto_https"
        );
        let error = convert_text(":8080 {\n reverse_proxy 127.0.0.1:9000\n file_server\n}\n")
            .expect_err("a static site must not produce partial TOML");
        assert!(format!("{error}").contains("file_server"), "{error}");
        let outcome = convert_text(":8443 {\n reverse_proxy 127.0.0.1:9000\n tls internal\n}\n")
            .expect("convert");
        assert!(outcome.report.contains("tls internal") || outcome.report.contains("ACME"));
        assert!(outcome.counts.rejected >= 1);
    }

    #[test]
    fn root_and_try_files_are_rejected_without_partial_toml() {
        for (directive, needle) in [
            ("root * /srv/www", "root"),
            ("try_files {path} /index.html", "try_files"),
        ] {
            let text = format!(":8080 {{\n reverse_proxy 127.0.0.1:9000\n {directive}\n}}\n");
            let error = convert_text(&text).expect_err("static directive must fail");
            let message = format!("{error}");
            assert!(message.contains(needle), "{message}");
        }
    }

    #[test]
    fn dynamic_upstream_and_matchers_are_refused() {
        for form in [
            "dynamic a 127.0.0.1:9000",
            "dynamic srv _http._tcp.example.com",
            "dynamic multi {\n  a 127.0.0.1:9000\n }",
        ] {
            assert!(
                convert_text(&format!(":8080 {{\n reverse_proxy {form}\n}}\n")).is_err(),
                "dynamic upstreams are refused and produce no listener: {form}"
            );
        }
        assert!(
            convert_text(":8080 {\n reverse_proxy @api 127.0.0.1:9000\n}\n").is_err(),
            "un sitio cuyo único reverse_proxy tiene matcher no produce listener"
        );
    }

    #[test]
    fn tls_forms_are_classified_without_copying_paths() {
        let internal = convert_text(":8443 {\n tls internal\n reverse_proxy 127.0.0.1:9000\n}\n")
            .expect("convert");
        assert!(internal.report.contains("ACME") || internal.report.contains("internal"));
        assert!(internal.counts.rejected >= 1);

        let files = convert_text(
            ":8444 {\n tls /etc/caddy/cert.pem /etc/caddy/key.pem\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        assert!(
            files.report.contains("no se copian") || files.report.contains("rutas"),
            "{}",
            files.report
        );
        assert!(
            !files.toml.contains("/etc/caddy/cert.pem")
                && !files.toml.contains("/etc/caddy/key.pem"),
            "certificate paths must not leak into the TOML: {}",
            files.toml
        );

        let on_demand =
            convert_text(":8445 {\n tls {\n  on_demand\n }\n reverse_proxy 127.0.0.1:9000\n}\n")
                .expect("convert");
        assert!(
            on_demand.report.contains("on_demand"),
            "{}",
            on_demand.report
        );
        assert!(on_demand.counts.rejected >= 1);
    }

    #[test]
    fn https_site_is_emitted_cleartext_with_a_review() {
        let outcome =
            convert_text("https://example.com:8443 {\n reverse_proxy 127.0.0.1:9000\n}\n")
                .expect("convert");
        assert!(outcome.toml.contains("listen = \"0.0.0.0:8443\""));
        assert!(outcome.report.to_ascii_lowercase().contains("https"));
        assert!(outcome.counts.review >= 1);
    }

    #[test]
    fn named_matcher_becomes_a_rule_and_catch_all_stays_default() {
        let outcome = convert_text(
            ":8080 {\n @api {\n  path /api/*\n  method GET POST\n }\n reverse_proxy @api 127.0.0.1:9001\n reverse_proxy 127.0.0.1:9002\n}\n",
        )
        .expect("convert");
        assert!(
            outcome
                .toml
                .contains("[[listener.caddy_0_0_0_0_8080.rules]]")
        );
        assert!(outcome.toml.contains("path_prefix = \"/api/\""));
        assert!(outcome.toml.contains("methods = [\"GET\", \"POST\"]"));
        assert!(
            outcome
                .toml
                .contains("use_backend = \"caddy_127_0_0_1_9001\"")
        );
        assert!(outcome.toml.contains("backend = \"caddy_127_0_0_1_9002\""));
        assert_eq!(outcome.counts.rejected, 0);
    }

    #[test]
    fn handle_path_strips_the_matched_prefix() {
        let outcome = convert_text(
            ":8080 {\n handle_path /strip/* {\n  reverse_proxy 127.0.0.1:9001\n }\n}\n",
        )
        .expect("convert");
        assert!(outcome.toml.contains("path_prefix = \"/strip/\""));
        assert!(outcome.toml.contains("path_prefix_rewrite = \"/\""));
        assert!(outcome.report.contains("catch-all"), "{}", outcome.report);
    }

    #[test]
    fn route_keeps_the_written_order() {
        let outcome = convert_text(
            ":8080 {\n @a path /a\n @b path /b\n route {\n  reverse_proxy @b 127.0.0.1:9002\n  reverse_proxy @a 127.0.0.1:9001\n }\n}\n",
        )
        .expect("convert");
        let rules = &outcome.toml[outcome.toml.find("[[listener").expect("rules")..];
        let first_b = rules
            .find("use_backend = \"caddy_127_0_0_1_9002\"")
            .expect("b");
        let first_a = rules
            .find("use_backend = \"caddy_127_0_0_1_9001\"")
            .expect("a");
        assert!(
            first_b < first_a,
            "route must keep the written order: {}",
            outcome.toml
        );
    }

    #[test]
    fn handles_are_sorted_by_path_specificity_before_emitting() {
        let outcome = convert_text(
            ":8080 {\n handle /api/* {\n  reverse_proxy 127.0.0.1:9000\n }\n handle /api/v1/* {\n  reverse_proxy 127.0.0.1:9001\n }\n}\n",
        )
        .expect("convert");
        let rules = &outcome.toml[outcome.toml.find("[[listener").expect("rules")..];
        let v1 = rules.find("caddy_127_0_0_1_9001").expect("v1");
        let api = rules.find("caddy_127_0_0_1_9000").expect("api");
        assert!(
            v1 < api,
            "/api/v1/* must be evaluated before /api/*: {}",
            outcome.toml
        );
    }

    #[test]
    fn overlapping_rules_without_specificity_warn() {
        let outcome = convert_text(
            ":8080 {\n handle /api/* {\n  reverse_proxy 127.0.0.1:9000\n }\n handle /api/* {\n  reverse_proxy 127.0.0.1:9001\n }\n}\n",
        )
        .expect("convert");
        assert!(
            outcome.report.contains("orden de reglas"),
            "{}",
            outcome.report
        );
        assert!(
            outcome.report.contains("misma petición"),
            "{}",
            outcome.report
        );
        assert!(outcome.counts.review >= 1);
    }

    #[test]
    fn handle_without_matcher_and_unknown_reference_are_refused() {
        let outcome = convert_text(
            ":8080 {\n reverse_proxy 127.0.0.1:9000\n handle {\n  reverse_proxy 127.0.0.1:9001\n }\n}\n",
        )
        .expect("convert");
        assert!(outcome.report.contains("handle sin matcher"));
        assert!(outcome.counts.rejected >= 1);
        let outcome = convert_text(
            ":8080 {\n reverse_proxy 127.0.0.1:9000\n reverse_proxy @nope 127.0.0.1:9001\n}\n",
        )
        .expect("convert");
        assert!(outcome.report.contains("@nope"));
        assert!(outcome.counts.rejected >= 1);
    }

    #[test]
    fn wildcard_host_is_reviewed_as_a_regex() {
        let outcome = convert_text(
            ":8080 {\n @app host *.example.com\n reverse_proxy @app 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        assert!(outcome.toml.contains("host_regex"));
        assert!(outcome.counts.review >= 1);
    }

    #[test]
    fn json_reverse_proxy_is_equivalent_to_the_caddyfile() {
        let caddyfile =
            convert_text(":8087 {\n reverse_proxy 127.0.0.1:9000\n}\n").expect("caddyfile");
        let json = convert_text(
            "{\"apps\":{\"http\":{\"servers\":{\"srv0\":{\"listen\":[\":8087\"],\"routes\":[{\"handle\":[{\"handler\":\"reverse_proxy\",\"upstreams\":[{\"dial\":\"127.0.0.1:9000\"}]}]}]}}}}}",
        )
        .expect("json");
        for outcome in [&caddyfile, &json] {
            assert!(
                outcome.toml.contains("listen = \"0.0.0.0:8087\""),
                "{}",
                outcome.toml
            );
            assert!(
                outcome.toml.contains("server = \"127.0.0.1:9000\""),
                "{}",
                outcome.toml
            );
            assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
        }
    }

    #[test]
    fn json_redirect_and_direct_response_are_converted() {
        let outcome = convert_text(
            "{\"apps\":{\"http\":{\"servers\":{\"srv0\":{\"listen\":[\":8088\"],\"routes\":[{\"match\":[{\"path\":[\"/old\"]}],\"handle\":[{\"handler\":\"static_response\",\"status_code\":308,\"headers\":{\"Location\":[\"/new\"]}}]},{\"match\":[{\"path\":[\"/ok\"]}],\"handle\":[{\"handler\":\"static_response\",\"status_code\":200,\"body\":\"ok\"}]},{\"handle\":[{\"handler\":\"reverse_proxy\",\"upstreams\":[{\"dial\":\"127.0.0.1:9000\"}]}]}]}}}}}",
        )
        .expect("json");
        assert!(outcome.toml.contains("path = \"/old\""), "{}", outcome.toml);
        assert!(
            outcome
                .toml
                .contains("redirect = { status = 308, location = \"/new\" }"),
            "{}",
            outcome.toml
        );
        assert!(outcome.toml.contains("body = \"ok\""), "{}", outcome.toml);
    }

    #[test]
    fn json_unknown_handler_is_rejected_with_the_reason() {
        let outcome = convert_text(
            "{\"apps\":{\"http\":{\"servers\":{\"srv0\":{\"listen\":[\":8089\"],\"routes\":[{\"match\":[{\"path\":[\"/x\"]}],\"handle\":[{\"handler\":\"file_server\"}]},{\"handle\":[{\"handler\":\"reverse_proxy\",\"upstreams\":[{\"dial\":\"127.0.0.1:9000\"}]}]}]}}}}}",
        )
        .expect("json with a fallback proxy");
        assert!(outcome.report.contains("file_server"), "{}", outcome.report);
        assert!(outcome.counts.rejected >= 1);
    }

    #[test]
    fn detection_recognises_caddy_and_keeps_the_others() {
        assert_eq!(
            Source::detect(":8080 {\n reverse_proxy 127.0.0.1:9000\n}\n"),
            Source::Caddy
        );
        assert_eq!(
            Source::detect("http {\n server { listen 80; }\n}\n"),
            Source::Nginx
        );
        assert_eq!(Source::detect("global\n maxconn 9\n"), Source::Haproxy);
        assert_eq!(
            Source::detect("{\"apps\":{\"http\":{\"servers\":{}}}}"),
            Source::Caddy
        );
        assert_eq!(Source::parse("caddyfile"), Some(Source::Caddy));
    }
}
