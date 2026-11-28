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
//! Not in this slice (declared, not silently skipped): matchers, `handle`/
//! `route` ordering (C-07), `redir`/`rewrite`/`map`/`respond` (C-08/C-09), the
//! certificate forms of `tls` (C-10), the native JSON (C-11), globals and
//! placeholders beyond `auto_https` (C-12).

use super::{Backend, BackendTls, Conv, HealthCheck, ImportError, Listener, Server};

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
}

fn err(line: usize, message: impl std::fmt::Display) -> ImportError {
    ImportError::new(format!("Caddyfile line {line}: {message}"))
}

/// Tokenizes a Caddyfile.
///
/// The rules that matter for the report: block braces are standalone tokens,
/// while a `{placeholder}` embedded in an argument stays inside the word; a
/// `#` outside quotes starts a comment; `"…"` honours `\"` and `\\`, and
/// `` `…` `` is raw; `<<EOF … EOF` is one heredoc token. Every token keeps its
/// line so the report can point at the source.
fn lex(text: &str) -> Result<Vec<Token>, ImportError> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens: Vec<Token> = Vec::new();
    let mut index = 0usize;
    let mut line = 1usize;
    while index < chars.len() {
        let ch = chars[index];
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
                    });
                }
                line += 1;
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
                    });
                    index += 1;
                } else {
                    let (token, next, next_line) = lex_word(&chars, index, line)?;
                    tokens.push(token);
                    index = next;
                    line = next_line;
                }
            }
            '}' => {
                tokens.push(Token {
                    kind: Kind::Close,
                    text: "}".to_owned(),
                    line,
                });
                index += 1;
            }
            '"' | '`' => {
                let (token, next, next_line) = lex_quoted(&chars, index, line)?;
                tokens.push(token);
                index = next;
                line = next_line;
            }
            '<' if chars.get(index + 1) == Some(&'<') => {
                let (token, next, next_line) = lex_heredoc(&chars, index, line)?;
                tokens.push(token);
                index = next;
                line = next_line;
            }
            _ => {
                let (token, next, next_line) = lex_word(&chars, index, line)?;
                tokens.push(token);
                index = next;
                line = next_line;
            }
        }
    }
    Ok(tokens)
}

fn lex_quoted(
    chars: &[char],
    start: usize,
    line: usize,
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
                },
                index + 1,
                current_line,
            ));
        }
        if quote == '"' && ch == '\\' {
            let escaped = chars
                .get(index + 1)
                .copied()
                .ok_or_else(|| err(line, "unterminated escape in a quoted argument"))?;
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
    Err(err(line, "unterminated quoted argument"))
}

fn lex_heredoc(
    chars: &[char],
    start: usize,
    line: usize,
) -> Result<(Token, usize, usize), ImportError> {
    let mut index = start + 2;
    let mut marker = String::new();
    while index < chars.len() && !matches!(chars[index], ' ' | '\t' | '\r' | '\n') {
        marker.push(chars[index]);
        index += 1;
    }
    if marker.is_empty() {
        return Err(err(line, "a heredoc needs a marker: <<EOF"));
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
            return Err(err(line, format!("unterminated heredoc <<{marker}")));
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
) -> Result<(Token, usize, usize), ImportError> {
    let mut index = start;
    let mut text = String::new();
    let mut depth = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if depth == 0 && index > start && matches!(ch, ' ' | '\t' | '\r' | '\n' | '{' | '}') {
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
        return Err(err(line, "unterminated {placeholder} in an argument"));
    }
    Ok((
        Token {
            kind: Kind::Word,
            text,
            line,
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
}

#[derive(Debug, Clone)]
struct Site {
    addresses: Vec<String>,
    directives: Vec<Directive>,
    line: usize,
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
            let line = self.peek().map_or(1, |token| token.line);
            self.bump();
            ast.global = self.parse_block(line)?;
        }
        loop {
            self.skip_newlines();
            let Some(token) = self.peek() else { break };
            if token.kind == Kind::Close {
                return Err(err(token.line, "unexpected } outside a site block"));
            }
            let line = token.line;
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
                return Err(err(line, "expected a site address"));
            }
            match self.peek().map(|token| token.kind) {
                Some(Kind::Open) => {
                    self.bump();
                    let directives = self.parse_block(line)?;
                    ast.sites.push(Site {
                        addresses,
                        directives,
                        line,
                    });
                }
                Some(Kind::Newline) | None => {
                    return Err(err(
                        line,
                        "a site address must open a block: `example.com { … }`",
                    ));
                }
                _ => {
                    return Err(err(line, "expected { after the site address"));
                }
            }
        }
        Ok(ast)
    }

    fn parse_block(&mut self, opened_at: usize) -> Result<Vec<Directive>, ImportError> {
        let mut directives = Vec::new();
        loop {
            self.skip_newlines();
            let Some(token) = self.peek() else {
                return Err(err(opened_at, "block opened here is never closed"));
            };
            if token.kind == Kind::Close {
                self.bump();
                return Ok(directives);
            }
            let line = token.line;
            let Some(name) = self.bump() else {
                return Err(err(opened_at, "block opened here is never closed"));
            };
            if name.kind != Kind::Word {
                return Err(err(line, "expected a directive name"));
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
                        block = Some(self.parse_block(line)?);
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
    let context = format!("global options (línea {})", directive.line);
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
                    "opción global de Caddy fuera del alcance del importador (ADR-0056), línea {}",
                    directive.line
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
}

impl Matcher {
    fn is_empty(&self) -> bool {
        self.hosts.is_empty()
            && self.paths.is_empty()
            && self.prefixes.is_empty()
            && self.methods.is_empty()
            && self.headers.is_empty()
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

fn collect_matchers(
    conv: &mut Conv,
    site: &Site,
    context: &str,
) -> Result<std::collections::BTreeMap<String, Matcher>, ImportError> {
    let mut matchers = std::collections::BTreeMap::new();
    for directive in &site.directives {
        if !directive.name.starts_with('@') {
            continue;
        }
        let before = conv.notes.len();
        match parse_matcher(directive) {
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
fn parse_matcher(directive: &Directive) -> Result<Matcher, String> {
    let mut matcher = Matcher::default();
    if let Some(block) = &directive.block {
        for condition in block {
            apply_condition(&mut matcher, &condition.name, &condition.args)?;
        }
    } else {
        let Some(condition) = directive.args.first() else {
            return Err("matcher sin condiciones".to_owned());
        };
        apply_condition(&mut matcher, condition, &directive.args[1..])?;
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
    backend: &str,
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
                use_backend: Some(backend.to_owned()),
                methods: matcher.methods.clone(),
                headers: matcher.headers.clone(),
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
                backend: backend.to_owned(),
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
        "handle" => 10,
        "handle_path" => 11,
        "route" => 20,
        "reverse_proxy" => 30,
        "encode" => 40,
        "tls" => 50,
        "log" => 60,
        "bind" => 70,
        _ => 100,
    }
}

#[allow(clippy::too_many_lines)]
fn convert_site(conv: &mut Conv, site: &Site, auto_https_off: bool) -> Result<(), ImportError> {
    let context = format!("site {} (línea {})", site.addresses.join(" "), site.line);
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

    let matchers = collect_matchers(conv, site, &context)?;
    let mut order: Vec<usize> = site
        .directives
        .iter()
        .enumerate()
        .filter(|(_, directive)| !directive.name.starts_with('@'))
        .map(|(index, _)| index)
        .collect();
    // Caddy's effective order, stable so equal ranks keep the written order.
    order.sort_by_key(|&index| (directive_rank(&site.directives[index].name), index));

    let mut default_backend: Option<String> = None;
    let mut plans: Vec<RulePlan> = Vec::new();
    let mut compression_gzip = false;
    let mut tls_review = false;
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

    let backend = if let Some(backend) = default_backend {
        backend
    } else {
        let Some(last) = plans.last().map(|plan| plan.backend.clone()) else {
            conv.reject(
                1,
                site.addresses[0].clone(),
                &context,
                "el sitio no declara reverse_proxy y EQProxy no sirve ficheros: no se emite listener",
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
    };
    let Some((hint, backend)) = convert_reverse_proxy(conv, &proxy, context)? else {
        return Ok(());
    };
    let backend_name = conv.free_backend_name(&hint);
    conv.add_backend(backend_name.clone(), backend);
    match matcher {
        Some(matcher) => {
            let base = format!(
                "{}_rule",
                super::sanitize_name(&context.replace([' ', '.', ':', ','], "_"))
            );
            plans.extend(matcher_rules(
                &matcher,
                &backend_name,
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
    if let Some(block) = &directive.block {
        for option in block {
            let before = conv.notes.len();
            match option.name.as_str() {
                "lb_policy" => {
                    let policy = option.args.first().map_or("", String::as_str);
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
    if health_seen {
        backend.health_check = health;
    }
    conv.done(
        upstreams,
        format!("reverse_proxy {}", directive.args.join(" ")),
        context,
        format!(
            "pool de {upstreams} upstream(s) del sitio (línea {})",
            directive.line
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
    fn file_server_and_acme_are_refused_not_approximated() {
        let outcome =
            convert_text("example.com {\n reverse_proxy 127.0.0.1:9000\n file_server\n}\n");
        assert!(
            outcome.is_err(),
            "una dirección sin esquema ni puerto depende de auto_https"
        );
        let outcome = convert_text(":8080 {\n reverse_proxy 127.0.0.1:9000\n file_server\n}\n")
            .expect("convert");
        assert!(outcome.report.contains("file_server"));
        assert!(outcome.counts.rejected >= 1);
        let outcome = convert_text(":8443 {\n reverse_proxy 127.0.0.1:9000\n tls internal\n}\n")
            .expect("convert");
        assert!(outcome.report.contains("tls internal") || outcome.report.contains("ACME"));
        assert!(outcome.counts.rejected >= 1);
    }

    #[test]
    fn dynamic_upstream_and_matchers_are_refused() {
        assert!(
            convert_text(":8080 {\n reverse_proxy dynamic a 127.0.0.1:9000\n}\n").is_err(),
            "dynamic upstreams are refused and produce no listener"
        );
        assert!(
            convert_text(":8080 {\n reverse_proxy @api 127.0.0.1:9000\n}\n").is_err(),
            "un sitio cuyo único reverse_proxy tiene matcher no produce listener"
        );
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
