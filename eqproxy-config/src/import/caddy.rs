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
    ImportError::new(format!("Caddyfile line {line}:{column}: {message}")).at(line, Some(column))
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
    /// `(line, column)` of each argument token, parallel to `args`; used by the
    /// placeholder report to point at the occurrence, not just the directive.
    arg_positions: Vec<(usize, usize)>,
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
            let mut arg_positions = Vec::new();
            let mut block = None;
            loop {
                match self.peek().map(|token| token.kind) {
                    Some(Kind::Word) => {
                        if let Some(token) = self.bump() {
                            arg_positions.push((token.line, token.column));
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
                arg_positions,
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
// Placeholders (C-12)
// ---------------------------------------------------------------------------

/// Where an argument is rendered, which decides whether `EQProxy` has a
/// request-time template at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TemplateContext {
    /// No template expansion: the value is emitted literally.
    None,
    /// A `Location` header; `EQProxy` renders `$host`, `$uri`, `$request_uri`.
    Location,
    /// A response header; `EQProxy` renders `$remote_addr`, `$host`, `$scheme`.
    Header,
    /// An entry of a Caddy `map`, emitted as a literal rule value.
    MapValue,
}

impl TemplateContext {
    fn supports(self, variable: &str) -> bool {
        match variable {
            "$host" => matches!(self, Self::Location | Self::Header),
            "$uri" | "$request_uri" => self == Self::Location,
            _ => false,
        }
    }
}

/// Canonical Caddy placeholder name, resolving the documented aliases.
///
/// Only names Caddy itself documents are canonicalised; a name that is not in
/// this list is reported as unknown instead of guessed.
fn canonical_placeholder(name: &str) -> Option<&'static str> {
    Some(match name {
        "host" | "http.request.host" => "http.request.host",
        "hostport" | "http.request.hostport" => "http.request.hostport",
        "path" | "http.request.uri.path" => "http.request.uri.path",
        "uri" | "http.request.uri" => "http.request.uri",
        "query" | "http.request.uri.query" => "http.request.uri.query",
        "err.status_code" | "http.error.status_code" => "http.error.status_code",
        _ => return None,
    })
}

/// A placeholder whose verdict is `review`: the site is not emitted.
fn review_verdict(canonical: &str, context: TemplateContext) -> super::PlaceholderVerdict {
    use super::PlaceholderVerdict;
    let (cause, impact, action) = match canonical {
        "http.request.host" => (
            "Caddy elimina el puerto: {http.request.host} es el host sin puerto (y sin corchetes en IPv6). EQProxy solo expone $host, que es el Host recibido con puerto (comprobado con Caddy 2.11.9 y EQProxy 0.10.1)",
            "una cabecera o Location generada incluiría el puerto que Caddy no incluye, y la comparación con el host sería distinta",
            "usa {http.request.hostport} si quieres el host con puerto; si el puerto nunca llega en Host, revisa el valor y escribe $host explícitamente",
        ),
        "http.request.uri.path" => (
            "Caddy decodifica los escapes de porcentaje en {http.request.uri.path} (%2F→/, %20→espacio); EQProxy $uri solo normaliza caracteres no reservados y rechaza %2F como ambiguo",
            "un redirect o una cabecera podría apuntar a un path distinto al que Caddy habría generado",
            "revisa la regla; si el path no lleva escapes, $uri coincide, pero el importador no puede demostrarlo para cada petición",
        ),
        "http.request.uri" => (
            "Caddy entrega el target sin decodificar en {http.request.uri}; EQProxy $request_uri decodifica los caracteres no reservados y rechaza %2F",
            "la URI reconstruida puede diferir de la original para peticiones con escapes",
            "revisa la regla y evita depender de escapes; el importador no lo aproxima",
        ),
        "http.request.uri.query" => (
            "EQProxy no expone la query como variable de plantilla",
            "la query no puede reproducirse en una cabecera o Location",
            "reescribe la regla sin query, o implementa la lógica en el backend",
        ),
        "http.error.status_code" => (
            "EQProxy no tiene un contexto de manejo de errores equivalente a handle_errors; error_pages selecciona códigos estáticos, no el estado en tiempo de ejecución",
            "el cuerpo/cabecera de error no puede generarse con ese código",
            "mantén el manejo de errores en Caddy o configura error_pages con códigos fijos",
        ),
        _ => (
            "variable de Caddy sin equivalente conocido en EQProxy",
            "el valor no puede representarse sin inventar semántica",
            "sustitúyelo por un literal o implementa el caso en EQProxy antes de migrar",
        ),
    };
    let cause = if context == TemplateContext::MapValue {
        format!("{cause}; además, un valor de map se emite como literal y no admite plantillas")
    } else {
        cause.to_owned()
    };
    PlaceholderVerdict::Review {
        cause,
        impact: impact.to_owned(),
        action: action.to_owned(),
    }
}

/// Verdict for one placeholder occurrence, given where it is written.
fn placeholder_verdict(
    canonical: Option<&str>,
    context: TemplateContext,
) -> super::PlaceholderVerdict {
    use super::PlaceholderVerdict;
    match canonical {
        // The one exact equivalent: Caddy's hostport is the Host header with
        // its port, which is exactly EQProxy's $host in both supported
        // template positions.
        Some("http.request.hostport") if context.supports("$host") => {
            PlaceholderVerdict::Translated {
                destination: "$host".to_owned(),
                semantics: "Caddy 2.11.9 {http.request.hostport} y EQProxy $host rinden el Host recibido con puerto, conservando mayúsculas y corchetes IPv6 (medido en ambos)".to_owned(),
            }
        }
        Some("http.request.hostport") => review_verdict("http.request.hostport", context),
        Some(canonical) => review_verdict(canonical, context),
        None => PlaceholderVerdict::Review {
            cause: "variable desconocida: no es un nombre de Caddy 2.11.9 ni una variable de un map de este sitio".to_owned(),
            impact: "no puede traducirse ni comprobarse".to_owned(),
            action: "corrige el nombre o define un map en el sitio; el importador no lo adivina".to_owned(),
        },
    }
}

fn is_review(verdict: &super::PlaceholderVerdict) -> bool {
    matches!(verdict, super::PlaceholderVerdict::Review { .. })
}

/// One `{…}` occurrence with its byte range inside the argument.
fn placeholder_occurrences(raw: &str) -> Vec<(usize, usize, String)> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'{' {
            index += 1;
            continue;
        }
        let Some(relative_end) = raw[index + 1..].find('}') else {
            break;
        };
        let end = index + 1 + relative_end;
        let name = &raw[index + 1..end];
        if name.is_empty()
            || name
                .chars()
                .any(|c| c.is_whitespace() || c == '{' || c == '}')
        {
            index += 1;
            continue;
        }
        out.push((index, end + 1, name.to_owned()));
        index = end + 1;
    }
    out
}

/// `(line, column)` of `offset` inside an argument that starts at
/// `(line, column)`; arguments do not normally span lines, but a quoted
/// argument may.
fn offset_position(start: (usize, usize), raw: &str, offset: usize) -> (usize, usize) {
    let prefix = &raw[..offset];
    let newlines = prefix.bytes().filter(|&b| b == b'\n').count();
    if newlines == 0 {
        (start.0, start.1 + prefix.chars().count())
    } else {
        let line = start.0 + newlines;
        let column = prefix
            .rsplit('\n')
            .next()
            .map_or(1, |tail| tail.chars().count() + 1);
        (line, column)
    }
}

/// Template context of the argument at `index` of one Caddy directive.
fn template_context(directive: &Directive, index: usize) -> TemplateContext {
    match directive.name.as_str() {
        "redir" => {
            let args = &directive.args;
            let start = usize::from(
                args.first()
                    .is_some_and(|arg| arg.starts_with('@') || arg.starts_with('/'))
                    && args.len() > 1,
            );
            if index == start {
                TemplateContext::Location
            } else {
                TemplateContext::None
            }
        }
        "header" => {
            let args = &directive.args;
            let start = usize::from(
                args.first()
                    .is_some_and(|arg| arg.starts_with('@') || arg.starts_with('/')),
            );
            if index == start + 1 {
                TemplateContext::Header
            } else {
                TemplateContext::None
            }
        }
        _ => TemplateContext::None,
    }
}

/// Placeholder names declared by the site's `map` directives; they are map
/// outputs (C-09), not Caddy runtime placeholders.
fn map_variable_names(site: &Site) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    for directive in &site.directives {
        if directive.name != "map" {
            continue;
        }
        for destination in directive.args.iter().skip(1) {
            if let Some(name) = destination
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
            {
                names.insert(name.to_owned());
            }
        }
    }
    names
}

/// Walks one directive tree recording every placeholder occurrence.
///
/// Returns `true` when the subtree contains a placeholder the importer cannot
/// represent; the caller then refuses to emit the site instead of guessing.
fn scan_placeholders(
    conv: &mut Conv,
    directive: &Directive,
    context: &str,
    path: &str,
    map_names: &std::collections::BTreeSet<String>,
    global: bool,
    override_context: Option<TemplateContext>,
) -> bool {
    let mut review = false;
    let text = format!("{} {}", directive.name, directive.args.join(" "))
        .trim_end()
        .to_owned();
    // `map` source and destination arguments are C-09 variables, not runtime
    // placeholders; its block values are scanned below.
    if directive.name == "map" {
        if let Some(block) = &directive.block {
            for child in block {
                review |= scan_placeholders(
                    conv,
                    child,
                    context,
                    &format!("{path} > map"),
                    map_names,
                    global,
                    Some(TemplateContext::MapValue),
                );
            }
        }
        return review;
    }
    for (index, argument) in directive.args.iter().enumerate() {
        if argument.starts_with('@') && !argument.contains('{') {
            continue;
        }
        let kind = override_context.unwrap_or_else(|| {
            if global {
                TemplateContext::None
            } else {
                template_context(directive, index)
            }
        });
        for (start, end, name) in placeholder_occurrences(argument) {
            if map_names.contains(&name) {
                continue;
            }
            let canonical = canonical_placeholder(&name);
            let verdict = placeholder_verdict(canonical, kind);
            // A value with no template position is not emitted by this
            // directive (the importer rejects it for another reason), so it
            // is reported but does not by itself suppress the site.
            review |= !matches!(kind, TemplateContext::None) && is_review(&verdict);
            let position = directive
                .arg_positions
                .get(index)
                .copied()
                .unwrap_or((directive.line, directive.column));
            let (line, column) = offset_position(position, argument, start);
            conv.add_placeholder(super::PlaceholderNote {
                placeholder: argument[start..end].to_owned(),
                normalized: canonical.unwrap_or(name.as_str()).to_owned(),
                original: text.clone(),
                location: format!("línea {line}:{column}"),
                context: format!("{context} > {path}"),
                verdict,
            });
        }
    }
    if let Some(block) = &directive.block {
        for child in block {
            review |= scan_placeholders(
                conv,
                child,
                context,
                &format!("{} > {}", path, directive.name),
                map_names,
                global,
                override_context,
            );
        }
    }
    review
}

/// Scans the whole AST once, before conversion, so the report lists every
/// placeholder even inside directives the importer later rejects.
fn scan_ast(conv: &mut Conv, ast: &Ast) -> Vec<bool> {
    for directive in &ast.global {
        let context = format!(
            "global options (línea {}:{})",
            directive.line, directive.column
        );
        scan_placeholders(
            conv,
            directive,
            &context,
            &directive.name,
            &std::collections::BTreeSet::new(),
            true,
            None,
        );
    }
    let mut blocked = Vec::with_capacity(ast.sites.len());
    for site in &ast.sites {
        let context = format!(
            "site {} (línea {}:{})",
            site.addresses.join(" "),
            site.line,
            site.column
        );
        let maps = map_variable_names(site);
        let mut review = false;
        for directive in &site.directives {
            review |= scan_placeholders(
                conv,
                directive,
                &context,
                &directive.name,
                &maps,
                false,
                None,
            );
        }
        blocked.push(review);
    }
    blocked
}

/// Translator used while emitting a value. It only accepts occurrences whose
/// verdict is `translated`; the pre-scan has already refused any site with a
/// `review` occurrence, so an error here is an internal inconsistency.
fn translate_placeholders(raw: &str, context: TemplateContext) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut last = 0;
    for (start, end, name) in placeholder_occurrences(raw) {
        out.push_str(&raw[last..start]);
        match canonical_placeholder(&name) {
            Some("http.request.hostport") if context.supports("$host") => out.push_str("$host"),
            None => out.push_str(&raw[start..end]),
            _ => {
                return Err(format!(
                    "el placeholder `{}` no tiene equivalente exacto en esta posición; la directiva no se emite",
                    &raw[start..end]
                ));
            }
        }
        last = end;
    }
    out.push_str(&raw[last..]);
    Ok(out)
}

/// Defence in depth: names that a raw Caddy placeholder would use if one
/// escaped the translator. Kept narrow so TOML regexes (`[0-9]{2}`) do not
/// trip it.
fn looks_like_caddy_placeholder(name: &str) -> bool {
    canonical_placeholder(name).is_some()
        || name.starts_with("http.")
        || name.starts_with("err.")
        || name.starts_with("tls.")
        || name.starts_with("file.")
        || name.starts_with("env.")
        || name.starts_with("system.")
        || name.starts_with("client_ip")
}

/// Returns the first raw Caddy placeholder left in `toml`, if any.
pub(super) fn raw_placeholder_in(toml: &str) -> Option<String> {
    placeholder_occurrences(toml)
        .into_iter()
        .map(|(_, _, name)| name)
        .find(|name| looks_like_caddy_placeholder(name))
}

// ---------------------------------------------------------------------------
// Conversion
// ---------------------------------------------------------------------------

/// Converts a Caddyfile into the shared IR.
pub(super) fn convert(conv: &mut Conv, text: &str) -> Result<(), ImportError> {
    // A Caddyfile global options block also starts with `{`; only a JSON
    // object (`{"…` or `{ "…`) is the native JSON dialect. Distinguishing them
    // here keeps a global block from being parsed as JSON (C-12).
    let trimmed = text.trim_start();
    let json_object = trimmed
        .strip_prefix('{')
        .is_some_and(|rest| rest.trim_start().starts_with('"'));
    if trimmed.starts_with('{') && json_object {
        return caddy_json::convert(conv, text);
    }
    let ast = Parser::new(lex(text)?).parse()?;
    // C-12: every placeholder is classified once, before conversion, so the
    // report names it even when the enclosing directive is rejected.
    let blocked_sites = scan_ast(conv, &ast);
    let mut servers_seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for directive in &ast.global {
        classify_global(conv, directive, &mut servers_seen)?;
    }
    for (site, blocked) in ast.sites.iter().zip(blocked_sites) {
        if blocked {
            conv.gap(
                1,
                site.addresses.join(" "),
                &format!(
                    "site {} (línea {}:{})",
                    site.addresses.join(" "),
                    site.line,
                    site.column
                ),
                "sitio no emitido: contiene al menos un placeholder de Caddy que EQProxy no puede representar con la misma semántica (ver tabla de placeholders); no se aproxima ni se deja el placeholder crudo en el TOML",
            );
            continue;
        }
        convert_site(conv, site)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn classify_global(
    conv: &mut Conv,
    directive: &Directive,
    servers_seen: &mut std::collections::BTreeSet<String>,
) -> Result<(), ImportError> {
    let context = format!(
        "global options (línea {}:{})",
        directive.line, directive.column
    );
    let before = conv.notes.len();
    let body = directive.args.join(" ");
    let original = format!("{} {body}", directive.name).trim_end().to_owned();
    match directive.name.as_str() {
        "auto_https" => match directive.args.first().map(String::as_str) {
            Some("off") if directive.args.len() == 1 => {
                conv.done(
                    1,
                    original,
                    &context,
                    "decisión explícita: auto_https off desactiva la emisión automática de certificados y la redirección HTTP→HTTPS de Caddy. EQProxy tampoco emite certificados ni redirecciones automáticas, así que el resultado coincide; NO convierte a HTTP los sitios con nombre de host: un https:// o un tls explícito siguen siendo intención TLS y se revisan con C-10",
                );
            }
            Some("on") if directive.args.len() == 1 => {
                conv.review(
                    1,
                    original,
                    &context,
                    "Caddy emitiría certificados y redirecciones automáticas; EQProxy no emite certificados (ADR-0044, C-10): el operador aporta cert/key y redirecciones explícitas",
                );
            }
            Some(mode @ ("disable_redirects" | "disable_certs" | "ignore_loaded_certs"))
                if directive.args.len() == 1 =>
            {
                conv.review(
                    1,
                    original,
                    &context,
                    match mode {
                        "disable_redirects" => {
                            "desactiva solo la redirección HTTP→HTTPS automática de Caddy; EQProxy no crea redirecciones automáticas, pero tampoco puede reproducir el resto de la política de auto_https: revísala"
                        }
                        "disable_certs" => {
                            "desactiva solo la emisión automática de certificados; EQProxy no emite certificados, pero el sitio necesita cert/key explícitos: revísalo"
                        }
                        _ => {
                            "Caddy automatizaría certificados aunque existan certificados cargados a mano; EQProxy no automatiza, así que la opción no tiene equivalente"
                        }
                    },
                );
            }
            _ => {
                conv.reject(
                    1,
                    original,
                    &context,
                    "sintaxis de auto_https no reconocida: Caddy 2.11.9 acepta off, on, disable_redirects, disable_certs o ignore_loaded_certs",
                );
            }
        },
        "email" => {
            if directive.block.is_some() {
                conv.reject(
                    1,
                    original,
                    &context,
                    "email toma un único argumento; un bloque no es sintaxis de Caddy",
                );
            } else {
                conv.review(
                    1,
                    original,
                    &context,
                    "Caddy usa email para la cuenta ACME; EQProxy no tiene ACME ni cuenta de certificados (ADR-0044, C-10). No se emite: gestiona los certificados fuera del TOML",
                );
            }
        }
        "admin" => classify_admin(conv, directive, &context, &original),
        "servers" => classify_servers(conv, directive, &context, servers_seen)?,
        "storage" => {
            conv.review(
                1,
                original,
                &context,
                "almacenamiento de certificados/estado de Caddy; EQProxy no emite certificados y su estado lo gestiona el operador (C-10)",
            );
        }
        "debug" => {
            conv.info(
                1,
                original,
                &context,
                "flag de depuración de Caddy; no afecta al TOML",
            );
        }
        "http_port" | "https_port" => {
            conv.review(
                1,
                original,
                &context,
                "puerto por defecto de Caddy: decláralo explícitamente en cada dirección de sitio",
            );
        }
        other => {
            conv.reject(
                1,
                original,
                &context,
                format!(
                    "opción global «{other}» fuera del alcance del importador (ADR-0056); Caddy 2.11.9 la rechazaría si no existiera"
                ),
            );
        }
    }
    conv.touch(&directive.name, &context, before)?;
    Ok(())
}

/// `admin` global option: `off`, an address, or a block.
///
/// Only `admin off` is translated: `EQProxy` does not emit an `[admin]` section,
/// so the admin API is disabled in both configurations. Enabling Caddy's
/// admin endpoint (an address or a block with origins/listen) is not copied:
/// `EQProxy`'s admin plane has different routes, authentication and default
/// lifecycle, so the operator must decide it explicitly.
#[allow(clippy::too_many_lines)]
fn classify_admin(conv: &mut Conv, directive: &Directive, context: &str, original: &str) {
    if directive.block.is_none() && directive.args.as_slice() == ["off"] {
        conv.done(
            1,
            original,
            context,
            "decisión explícita: admin off queda satisfecho porque el TOML generado no emite [admin]; la API de administración de EQProxy permanece deshabilitada. No se copia ninguna dirección ni origen",
        );
        return;
    }
    if directive.block.is_some() {
        let Some(block) = &directive.block else {
            return;
        };
        if !directive.args.is_empty() {
            conv.review(
                1,
                original,
                context,
                "admin con dirección y bloque: la dirección/orígenes de Caddy no se aplican a la API de EQProxy (distinta autenticación y rutas); revísalo",
            );
        }
        classify_nested_global_block(conv, block, &format!("{context} > admin"));
        return;
    }
    match directive.args.as_slice() {
        [address] if !address.is_empty() => {
            conv.review(
                1,
                original,
                context,
                format!(
                    "Caddy expondría la API de administración en `{address}`; EQProxy no copia esa dirección ni activa [admin] desde aquí (la API local tiene token, rutas y ciclo de vida propios). Si la necesitas, configúrala explícitamente en el TOML"
                ),
            );
        }
        _ => {
            conv.reject(
                1,
                original.to_owned(),
                context,
                "sintaxis de admin no reconocida: Caddy 2.11.9 acepta off, una dirección o un bloque",
            );
        }
    }
}

/// Every directive nested inside a global option block is classified (never
/// dropped silently), with its own line/column context and the original text.
fn classify_nested_global_block(conv: &mut Conv, block: &[Directive], context: &str) {
    for child in block {
        conv.review(
            1,
            format!("{} {}", child.name, child.args.join(" "))
                .trim_end()
                .to_owned(),
            context,
            "subopción anidada de una opción global de Caddy: se conserva en el informe y no se aplica a ningún listener de EQProxy",
        );
        if let Some(children) = &child.block {
            classify_nested_global_block(conv, children, &format!("{context} > {}", child.name));
        }
    }
}

/// `servers` global option: options scoped to Caddy listeners.
///
/// `EQProxy` derives each listener from a site address; it has no global
/// "server" object, so these options are classified one by one and never
/// copied across listeners. `0rtt off` is the single exact equivalence:
/// `EQProxy` does not offer 0-RTT on QUIC at all, so the declared state holds.
fn classify_servers(
    conv: &mut Conv,
    directive: &Directive,
    context: &str,
    servers_seen: &mut std::collections::BTreeSet<String>,
) -> Result<(), ImportError> {
    let Some(block) = &directive.block else {
        conv.reject(
            1,
            format!("servers {}", directive.args.join(" "))
                .trim_end()
                .to_owned(),
            context,
            "servers necesita un bloque con las opciones del listener",
        );
        return Ok(());
    };
    if directive.args.len() > 1 {
        conv.reject(
            1,
            format!("servers {}", directive.args.join(" "))
                .trim_end()
                .to_owned(),
            context,
            "servers acepta como mucho una dirección de listener antes del bloque",
        );
        return Ok(());
    }
    let listener = directive.args.first().cloned().unwrap_or_default();
    if !servers_seen.insert(listener.clone()) {
        let shown = if listener.is_empty() {
            "sin dirección (todos los listeners)".to_owned()
        } else {
            format!("para `{listener}`")
        };
        conv.reject(
            1,
            format!("servers {listener} {{ … }}").trim_end().to_owned(),
            context,
            format!(
                "Caddy 2.11.9 rechaza dos bloques servers {shown}: la configuración duplicada no se puede traducir"
            ),
        );
    }
    let scope = directive.args.first().map_or_else(
        || "todos los listeners de Caddy".to_owned(),
        |address| format!("listener `{address}` de Caddy"),
    );
    for child in block {
        classify_server_option(conv, child, context, &scope)?;
    }
    if block.is_empty() {
        conv.reject(
            1,
            "servers { }".to_owned(),
            context,
            "bloque servers vacío: no declara ninguna opción",
        );
    }
    Ok(())
}

fn classify_server_option(
    conv: &mut Conv,
    directive: &Directive,
    context: &str,
    scope: &str,
) -> Result<(), ImportError> {
    let nested = format!("{context} > servers ({scope})");
    let original = format!("{} {}", directive.name, directive.args.join(" "))
        .trim_end()
        .to_owned();
    let before = conv.notes.len();
    match directive.name.as_str() {
        "name" => {
            conv.info(
                1,
                original.clone(),
                &nested,
                "nombre interno del servidor de Caddy; EQProxy nombra sus listeners desde la dirección del sitio: no se copia",
            );
        }
        "listen" => {
            conv.review(
                1,
                original.clone(),
                &nested,
                "la dirección de escucha de Caddy no se aplica a EQProxy: cada listener de EQProxy se deriva de la dirección del sitio; no se reescribe otro listener",
            );
        }
        "protocols" => {
            conv.review(
                1,
                original.clone(),
                &nested,
                "protocolos HTTP de Caddy (h1/h2/h3) son globales por listener; EQProxy negocia ALPN por listener según su configuración TLS/QUIC. No se copia a todos los listeners: declara el protocolo en cada listener de EQProxy",
            );
        }
        "0rtt" if directive.args.as_slice() == ["off"] => {
            conv.done(
                1,
                original.clone(),
                &nested,
                "decisión explícita: EQProxy no ofrece 0-RTT en QUIC (documentado y probado en el cierre TLS), así que 0rtt off queda satisfecho sin campo en el TOML",
            );
        }
        "0rtt" => {
            conv.review(
                1,
                original.clone(),
                &nested,
                "EQProxy no ofrece 0-RTT en QUIC; si Caddy lo activaba, esa capacidad se pierde. Revísalo antes de migrar",
            );
        }
        "strict_sni_host" => {
            conv.review(
                1,
                original.clone(),
                &nested,
                "Caddy puede exigir que el Host coincida con el SNI; EQProxy no expone esa comprobación global en esta versión. Revísalo si usas autenticación de cliente",
            );
        }
        "max_header_size" => {
            conv.review(
                1,
                original.clone(),
                &nested,
                "el límite de cabeceras de Caddy no es idéntico a listener.*.limits.max_head_bytes de EQProxy (que incluye la línea de petición y otros topes): no se aproxima sin revisar el valor operativo",
            );
        }
        "trusted_proxies"
        | "trusted_proxies_strict"
        | "trusted_proxies_unix"
        | "client_ip_headers" => {
            conv.review(
                1,
                original.clone(),
                &nested,
                "la confianza en proxies de Caddy no tiene un campo equivalente en el esquema v1; EQProxy usa forwarded_headers por listener. Revísalo y decide el modo explícitamente",
            );
        }
        "timeouts" | "keepalive_interval" | "keepalive_idle" | "listener_wrappers"
        | "log_credentials" | "metrics" | "trace" | "enable_full_duplex" | "expected_headers" => {
            conv.review(
                1,
                original.clone(),
                &nested,
                "opción global de servidor de Caddy sin equivalente exacto en el esquema v1 de EQProxy; no se aplica a ningún listener y queda para revisión del operador",
            );
        }
        other => {
            conv.reject(
                1,
                original.clone(),
                &nested,
                format!(
                    "opción `{other}` de servers fuera del alcance del importador; Caddy 2.11.9 no la reconoce en esta versión"
                ),
            );
        }
    }
    if let Some(block) = &directive.block {
        classify_nested_global_block(conv, block, &format!("{nested} > {}", directive.name));
    }
    conv.touch(&directive.name, &nested, before)?;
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
                    ..super::MapIr::default()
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
///
/// `*` is Caddy's wildcard matcher: it constrains nothing, so it is dropped
/// like an absent matcher. Treating it as an upstream produced the invalid
/// address `*:80` and aborted the whole import (C-04).
fn split_matcher(args: &[String]) -> (Option<&str>, &[String]) {
    match args.first().map(String::as_str) {
        Some("*") => (None, &args[1..]),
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
fn convert_site(conv: &mut Conv, site: &Site) -> Result<(), ImportError> {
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
    let Some(listen) = parse_listen(conv, address, &context) else {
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
    // First directive that made the site unrepresentable, for the error's
    // source location. It is that directive's own position in the Caddyfile.
    let mut blocked_at: Option<(usize, usize)> = None;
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
        if blocked && blocked_at.is_none() {
            blocked_at = Some((directive.line, directive.column));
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
        let location = blocked_at.map(|(line, column)| super::ImportLocation {
            line,
            column: Some(column),
        });
        // A blocking out-of-scope directive refuses the site in a source that
        // parsed and was classified: keep the report and exit 2 (no TOML) so
        // the operator sees every classified directive, not only the message.
        let counts = conv.classify();
        let report = super::report::render(super::Source::Caddy, conv, counts);
        return Err(ImportError::new(reason)
            .with_location(location)
            .with_report(report)
            .rejected_only());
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
    translate_placeholders(raw, TemplateContext::Location)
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
    let value = match translate_placeholders(value, TemplateContext::Header) {
        Ok(value) => value,
        Err(reason) => {
            conv.reject(1, format!("header {field} {value}"), context, reason);
            *blocked = true;
            return Ok(());
        }
    };
    let directive_text = format!("header {field} {value}");
    pending.push(HeaderPlan {
        matcher,
        name: field.clone(),
        value,
    });
    conv.done(
        1,
        directive_text,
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
            (Some(matcher.clone()), rewrite, rest.to_vec())
        }
        None => match reference {
            Some(reference) => match resolve_reference(matchers, reference) {
                Ok(matcher) => (Some(matcher), None, rest.to_vec()),
                Err(reason) => {
                    conv.reject(1, directive.name.clone(), context, reason);
                    return Ok(());
                }
            },
            None => (None, None, rest.to_vec()),
        },
    };
    let proxy = Directive {
        name: directive.name.clone(),
        args,
        arg_positions: directive.arg_positions.clone(),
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

fn parse_listen(conv: &mut Conv, raw: &str, context: &str) -> Option<ListenSpec> {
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
    // Caddy 2.11.9: a site address with a host defaults to HTTPS even when
    // auto_https is off; only a port-only address (`:8080`) is plain HTTP.
    // Verified with `caddy adapt` (see docs/evidence/v0102-caddy-c12.md).
    let (host, port, port_only) = if let Some(port) = rest
        .strip_prefix(':')
        .filter(|port| !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()))
    {
        (String::new(), Some(port.to_owned()), true)
    } else if let Some((host, port)) = rest.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) {
            (host.to_owned(), Some(port.to_owned()), false)
        } else {
            (rest.to_owned(), None, false)
        }
    } else {
        (rest.to_owned(), None, false)
    };
    let tls_intent = scheme == Some("https") || (scheme.is_none() && !host.is_empty());
    let port = match (port, scheme) {
        (Some(port), _) => port,
        (None, Some("http")) => "80".to_owned(),
        (None, _) if tls_intent => "443".to_owned(),
        (None, _) => {
            conv.reject(
                1,
                raw.to_owned(),
                context,
                "dirección de sitio sin host ni puerto: no hay listener que EQProxy pueda derivar",
            );
            return None;
        }
    };
    if tls_intent {
        conv.review(
            1,
            raw.to_owned(),
            context,
            format!(
                "Caddy sirve este sitio por HTTPS (auto_https solo automatiza certificados/redirecciones, no cambia el protocolo); el listener de EQProxy se emite en claro en el puerto {port} y el operador aporta cert/key con su configuración TLS (C-10)"
            ),
        );
    } else {
        conv.done(
            1,
            raw.to_owned(),
            context,
            if port_only {
                "dirección de escucha solo-puerto: Caddy la sirve en claro"
            } else {
                "dirección de escucha en claro"
            },
        );
    }
    conv.touch(raw, context, before).ok()?;
    let listen_host = if host.is_empty() {
        "0.0.0.0".to_owned()
    } else if host.parse::<std::net::IpAddr>().is_ok() {
        host.clone()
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
    let name_host = if host.is_empty() {
        "0_0_0_0"
    } else {
        host.as_str()
    };
    Some(ListenSpec {
        addr: format!("{listen_host}:{port}"),
        name_hint: format!("{name_host}_{port}"),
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
            ":8081 {\n map {host} {code} {\n  example.com 301\n  default 302\n }\n redir https://example.com/x {code}\n reverse_proxy 127.0.0.1:9000\n}\n",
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
            ":8082 {\n map {host} {dest} {\n  a.example https://a.example\n  b.example https://b.example\n  default https://fallback.example\n }\n redir {dest}/x\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        for expected in [
            "https://a.example/x",
            "https://b.example/x",
            "https://fallback.example/x",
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
            convert_text(":8081 {\n redir https://example.com{http.request.hostport}/x\n}\n")
                .expect("convert");
        assert!(
            catch_all.toml.contains("status = 302"),
            "{}",
            catch_all.toml
        );
        assert!(
            catch_all
                .toml
                .contains("location = \"https://example.com$host/x\""),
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
    #[test]
    fn c12_global_options_are_classified_without_inventing_fields() {
        let outcome = convert_text(
            "{\n email ops@example.com\n admin off\n auto_https off\n servers {\n  name srv0\n  protocols h1 h2\n  0rtt off\n }\n}\nhttp://a.example {\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        // Nothing from the Caddy global block becomes a TOML field.
        for forbidden in ["email", "auto_https", "servers", "[admin]"] {
            assert!(
                !outcome.toml.contains(forbidden),
                "`{forbidden}` must not leak into the TOML: {}",
                outcome.toml
            );
        }
        assert!(
            outcome.report.contains("decisión explícita"),
            "{}",
            outcome.report
        );
        assert!(outcome.report.contains("admin off"), "{}", outcome.report);
        assert!(outcome.report.contains("0rtt off"), "{}", outcome.report);
        assert!(outcome.report.contains("protocols"), "{}", outcome.report);
        assert!(outcome.report.contains("email"), "{}", outcome.report);
        assert!(outcome.counts.converted >= 1, "{}", outcome.report);
        assert!(outcome.counts.review >= 3, "{}", outcome.report);
    }

    #[test]
    fn c12_auto_https_off_never_turns_a_host_site_into_plain_http() {
        // Caddy 2.11.9 still serves a host site over HTTPS with auto_https off;
        // emitting HTTP:80 here would silently change the protocol.
        let outcome = convert_text(
            "{\n auto_https off\n}\nexample.com {\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("the site is emitted as HTTPS intent with a review");
        assert!(
            outcome.toml.contains("listen = \"0.0.0.0:443\""),
            "a host site is HTTPS (443), never HTTP:80: {}",
            outcome.toml
        );
        assert!(
            !outcome.toml.contains("0.0.0.0:80"),
            "auto_https off must not turn the site into HTTP:80: {}",
            outcome.toml
        );
        assert!(outcome.report.contains("HTTPS"), "{}", outcome.report);
        assert!(outcome.counts.review >= 1, "{}", outcome.report);
        // Explicit http:// remains plain, and the off decision is recorded.
        let outcome = convert_text(
            "{\n auto_https off\n}\nhttp://plain.example {\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        assert!(outcome.toml.contains("listen = \"0.0.0.0:80\""));
        assert!(
            outcome.report.contains("auto_https off"),
            "{}",
            outcome.report
        );
    }

    #[test]
    fn c12_redirect_translates_only_the_exact_hostport_placeholder() {
        let outcome = convert_text(":8080 {\n redir https://{http.request.hostport}/x\n}\n")
            .expect("convert");
        assert!(
            outcome.toml.contains("location = \"https://$host/x\""),
            "{}",
            outcome.toml
        );
        assert!(!outcome.toml.contains("{http.request"), "{}", outcome.toml);
        assert!(outcome.report.contains("traducido"), "{}", outcome.report);
        assert!(
            outcome.report.contains("http.request.hostport"),
            "{}",
            outcome.report
        );
    }

    #[test]
    fn c12_untranslatable_placeholders_skip_the_site_and_are_reported() {
        let outcome = convert_text(
            ":8080 {\n header X-Host {http.request.host}\n reverse_proxy 127.0.0.1:9000\n}\n:8081 {\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("the second site is still convertible");
        assert!(
            !outcome.toml.contains("X-Host") && !outcome.toml.contains("{http.request"),
            "{}",
            outcome.toml
        );
        assert_eq!(outcome.counts.rejected, 1, "{}", outcome.report);
        assert!(outcome.report.contains("revisar"), "{}", outcome.report);
        assert!(
            outcome.report.contains("http.request.host"),
            "{}",
            outcome.report
        );
        assert!(outcome.report.contains("Location") || outcome.report.contains("puerto"));
        assert!(
            outcome.report.contains("sitio no emitido"),
            "{}",
            outcome.report
        );
    }

    #[test]
    fn c12_placeholders_are_normalized_and_never_leak_into_the_toml() {
        let outcome = convert_text(
            ":8080 {\n header X-Path {path}\n reverse_proxy 127.0.0.1:9000\n}\n:8081 {\n redir https://x{http.request.uri.path}\n}\n:8082 {\n reverse_proxy 127.0.0.1:9000\n}\n:8083 {\n handle_errors {\n  respond \"{http.error.status_code}\"\n }\n}\n:8084 {\n header X-Unknown {foo}\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("one site remains convertible");
        for needle in [
            "http.request.uri.path",
            "http.error.status_code",
            "desconocid",
            "revisar",
        ] {
            assert!(
                outcome.report.contains(needle),
                "missing {needle}: {}",
                outcome.report
            );
        }
        assert!(!outcome.toml.contains("{http."), "{}", outcome.toml);
        assert!(!outcome.toml.contains("{path}"), "{}", outcome.toml);
        assert!(!outcome.toml.contains("{foo}"), "{}", outcome.toml);
        assert!(outcome.counts.rejected >= 4, "{}", outcome.report);
    }

    #[test]
    fn c12_duplicate_servers_blocks_are_reported_like_caddy() {
        let outcome = convert_text(
            "{\n servers {\n  protocols h1\n }\n servers {\n  protocols h2\n }\n}\nhttp://a.example {\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("convert");
        assert!(
            outcome.report.contains("rechaza dos bloques servers"),
            "{}",
            outcome.report
        );
        assert!(outcome.counts.rejected >= 1, "{}", outcome.report);
    }

    #[test]
    fn c12_map_values_with_placeholders_are_reviewed_not_emitted() {
        let outcome = convert_text(
            ":8080 {\n map {host} {v} {\n  a.example \"{http.request.host}\"\n }\n header X-V {v}\n reverse_proxy 127.0.0.1:9000\n}\n:8081 {\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect("one site remains convertible");
        assert!(!outcome.toml.contains("X-V"), "{}", outcome.toml);
        assert!(!outcome.toml.contains("{http.request"), "{}", outcome.toml);
        assert!(outcome.report.contains("map"), "{}", outcome.report);
        assert!(outcome.counts.rejected >= 1, "{}", outcome.report);
    }

    #[test]
    fn c12_raw_placeholder_guard_catches_leaks_only() {
        assert_eq!(
            raw_placeholder_in("location = \"https://{http.request.host}/x\"").as_deref(),
            Some("http.request.host")
        );
        assert_eq!(raw_placeholder_in("location = \"https://$host/x\""), None);
        assert_eq!(raw_placeholder_in("path_regex = \"^/[0-9]{2}$\""), None);
    }

    #[test]
    fn reverse_proxy_wildcard_matcher_is_a_catch_all() {
        let outcome = convert_text(":8080 {\n reverse_proxy * 127.0.0.1:9000\n}\n")
            .expect("the wildcard matcher must not become an upstream");
        assert!(
            outcome.toml.contains("server = \"127.0.0.1:9000\""),
            "{}",
            outcome.toml
        );
        assert!(!outcome.toml.contains("*:80"), "{}", outcome.toml);
        assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    }

    #[test]
    fn wildcard_matcher_with_respond_reports_respond_without_internal_error() {
        let outcome = convert_text(
            ":8080 {\n @health path /healthz\n respond @health \"ok\" 200\n reverse_proxy * 127.0.0.1:9000\n}\n",
        )
        .expect("respond is rejected in the report, not an internal validation error");
        assert!(
            outcome.toml.contains("server = \"127.0.0.1:9000\""),
            "{}",
            outcome.toml
        );
        assert!(!outcome.toml.contains("*:80"), "{}", outcome.toml);
        assert!(outcome.report.contains("respond"), "{}", outcome.report);
        assert!(outcome.counts.rejected >= 1, "{}", outcome.report);
    }

    #[test]
    fn all_sites_blocked_by_placeholder_keep_report_and_exit_two() {
        let err = convert_text(
            ":8080 {\n header X-Host {http.request.host}\n reverse_proxy 127.0.0.1:9000\n}\n",
        )
        .expect_err("the only site is blocked by a review placeholder");
        assert!(err.rejected_only, "{}", err.message);
        let report = err
            .report
            .expect("a rejected-only conversion keeps its report");
        assert!(report.contains("http.request.host"), "{report}");
        assert!(report.contains("sitio no emitido"), "{report}");
    }

    #[test]
    fn blocked_site_keeps_report_and_location() {
        let err = convert_text(":8080 {\n reverse_proxy 127.0.0.1:9000\n file_server\n}\n")
            .expect_err("file_server blocks the site");
        assert!(err.rejected_only, "{}", err.message);
        assert_eq!(
            err.location.as_ref().map(|loc| loc.line),
            Some(3),
            "{}",
            err.message
        );
        let report = err.report.expect("a blocked site keeps its report");
        assert!(report.contains("file_server"), "{report}");
    }
}
