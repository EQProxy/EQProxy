//! Minimal YAML reader for the importer.
//!
//! Covers the subset a Kubernetes manifest and an Envoy bootstrap use: block
//! mappings and sequences, quoted and plain scalars, flow sequences
//! (`["h2", "http/1.1"]`) and flow mappings (`{ address: 127.0.0.1,
//! port_value: 9901 }`), nested to any depth, block scalars (`|`, `>`) and
//! multi-document files (`---`). Anchors, aliases, tags and merge keys are
//! **rejected with a message** — the importer must not silently read a
//! manifest it does not understand.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Value {
    Null,
    Scalar(String),
    /// A plain YAML boolean (not a Kubernetes annotation/data string).
    Bool(bool),
    /// A plain YAML number (not a Kubernetes annotation/data string).
    Number(String),
    Seq(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    pub(super) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Map(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub(super) fn entries(&self) -> &[(String, Value)] {
        match self {
            Self::Map(entries) => entries,
            _ => &[],
        }
    }

    pub(super) fn items(&self) -> &[Value] {
        match self {
            Self::Seq(items) => items,
            _ => &[],
        }
    }

    pub(super) fn text(&self) -> Option<&str> {
        match self {
            Self::Scalar(text) | Self::Number(text) => Some(text),
            Self::Bool(value) => Some(if *value { "true" } else { "false" }),
            _ => None,
        }
    }

    /// True only for a YAML scalar that Kubernetes accepts as a string
    /// (quoted or plain non-boolean/non-null/non-number).
    pub(super) fn is_kubernetes_string(&self) -> bool {
        matches!(self, Self::Scalar(_))
    }

    /// Compact reconstruction for diagnostics (never used for conversion).
    pub(super) fn display(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            Self::Scalar(text) | Self::Number(text) => text.clone(),
            Self::Bool(value) => value.to_string(),
            Self::Seq(items) => format!(
                "[{}]",
                items
                    .iter()
                    .map(Self::display)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Map(entries) => format!(
                "{{{}}}",
                entries
                    .iter()
                    .map(|(key, value)| format!("{key}: {}", value.display()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    /// Human-readable YAML kind for the report.
    pub(super) fn yaml_kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Scalar(_) => "string",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::Seq(_) => "sequence",
            Self::Map(_) => "map",
        }
    }
}

/// One YAML parse failure with the one-based source line and column of the
/// failing token. Both are always known: the reader carries the line
/// indentation and the byte offset of every block value and every nested
/// flow part, so columns are computed over the source characters (1-based,
/// Unicode scalar values), never guessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct YamlError {
    message: String,
    line: usize,
    column: usize,
}

impl YamlError {
    fn at(message: impl Into<String>, line: usize, column: usize) -> Self {
        Self {
            message: message.into(),
            line,
            column,
        }
    }

    /// Failure at the first content character of an indented block line
    /// (`line_indent` is the count of leading spaces): the parser knows that
    /// exact column from the raw indentation.
    fn at_block(message: impl Into<String>, line: usize, line_indent: usize) -> Self {
        Self::at(message, line, line_indent + 1)
    }

    /// Source position of the failure for [`super::ImportError`].
    pub(super) fn location(&self) -> super::ImportLocation {
        super::ImportLocation {
            line: self.line,
            column: Some(self.column),
        }
    }
}

impl std::fmt::Display for YamlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

struct Lines {
    /// `(source line, indentation, content)`; the line is one-based.
    items: Vec<(usize, usize, String)>,
    pos: usize,
}

impl Lines {
    fn peek(&self) -> Option<&(usize, usize, String)> {
        self.items.get(self.pos)
    }

    fn advance(&mut self) {
        self.pos += 1;
    }
}

/// Marker that separates a block-scalar key from its folded body.
const BLOCK: char = '\u{1}';

/// Parses a document stream.
pub(super) fn documents(text: &str) -> Result<Vec<Value>, YamlError> {
    let mut documents = Vec::new();
    let mut current: Vec<(usize, usize, String)> = Vec::new();
    let mut lines = text.lines().enumerate().peekable();

    while let Some((index, raw)) = lines.next() {
        let line_no = index + 1;
        let line = strip_comment(raw).trim_end().to_owned();
        let indent = line.len() - line.trim_start().len();
        let content = line.trim_start().to_owned();
        if content.is_empty() {
            continue;
        }
        if content == "---" {
            flush(&mut current, &mut documents)?;
            continue;
        }
        if content == "..." || content.starts_with('%') {
            continue;
        }
        let is_block_scalar = content.ends_with('|')
            || content.ends_with('>')
            || content.ends_with("|-")
            || content.ends_with(">-")
            || content.ends_with("|+")
            || content.ends_with(">+");
        if is_block_scalar {
            let mut scalar = String::new();
            while let Some(next) = lines.peek() {
                let next_line = next.1.trim_end();
                if next_line.trim().is_empty() {
                    scalar.push('\n');
                    lines.next();
                    continue;
                }
                let next_indent = next_line.len() - next_line.trim_start().len();
                if next_indent <= indent {
                    break;
                }
                scalar.push_str(next_line.trim_start());
                scalar.push('\n');
                lines.next();
            }
            let key = content.trim_end_matches(['|', '>', '-', '+']);
            current.push((
                line_no,
                indent,
                format!("{key}{BLOCK}{}", scalar.trim_end()),
            ));
            continue;
        }
        current.push((line_no, indent, content));
    }
    flush(&mut current, &mut documents)?;
    Ok(documents)
}

fn flush(current: &mut Vec<(usize, usize, String)>, out: &mut Vec<Value>) -> Result<(), YamlError> {
    if current.is_empty() {
        return Ok(());
    }
    let mut lines = Lines {
        items: std::mem::take(current),
        pos: 0,
    };
    let value = parse_block(&mut lines, 0)?;
    out.push(value);
    Ok(())
}

fn strip_comment(line: &str) -> &str {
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

fn parse_block(lines: &mut Lines, indent: usize) -> Result<Value, YamlError> {
    match lines.peek() {
        None => Ok(Value::Null),
        Some((_, line_indent, content)) => {
            if *line_indent < indent {
                return Ok(Value::Null);
            }
            if content.starts_with('-') && (content.len() == 1 || content.starts_with("- ")) {
                parse_seq(lines, *line_indent)
            } else {
                parse_map(lines, *line_indent)
            }
        }
    }
}

fn parse_seq(lines: &mut Lines, indent: usize) -> Result<Value, YamlError> {
    let mut items = Vec::new();
    while let Some((line_no, line_indent, content)) = lines.peek() {
        let line_no = *line_no;
        if *line_indent < indent {
            break;
        }
        if *line_indent > indent {
            return Err(YamlError::at_block(
                format!("secuencia: indentación inesperada ({line_indent} > {indent})"),
                line_no,
                *line_indent,
            ));
        }
        if !(content.starts_with('-') && (content.len() == 1 || content.starts_with("- "))) {
            break;
        }
        let item = content[1..].trim_start().to_owned();
        // The item is a suffix of the line content: its column is the
        // indentation plus the characters before it (`- `), 1-based.
        let item_offset = content.len() - item.len();
        let item_column = *line_indent + content[..item_offset].chars().count() + 1;
        lines.advance();
        if item.is_empty() {
            let next_indent = lines.peek().map(|(_, i, _)| *i);
            match next_indent {
                Some(next) if next > indent => items.push(parse_block(lines, next)?),
                _ => items.push(Value::Null),
            }
            continue;
        }
        if let Some((key, rest)) = split_key(&item) {
            let rest_offset = item.len() - rest.len();
            let rest_column = item_column + item[..rest_offset].chars().count();
            items.push(Value::Map(item_entries(
                lines,
                key,
                &rest,
                indent,
                line_no,
                rest_column,
            )?));
        } else {
            items.push(scalar_value(&item, line_no, item_column)?);
        }
    }
    Ok(Value::Seq(items))
}

/// Entries of a sequence item written as an inline mapping (`- key: value`),
/// including its nested block and any sibling keys at the same indentation.
fn item_entries(
    lines: &mut Lines,
    key: String,
    rest: &str,
    indent: usize,
    line_no: usize,
    rest_column: usize,
) -> Result<Vec<(String, Value)>, YamlError> {
    let mut entries = Vec::new();
    if rest.is_empty() {
        match lines.peek().map(|(_, i, _)| *i) {
            Some(next) if next > indent => {
                entries.push((key, parse_block(lines, next)?));
            }
            _ => entries.push((key, Value::Null)),
        }
    } else {
        entries.push((key, scalar_value(rest, line_no, rest_column)?));
    }
    // Sibling keys of the item live at any deeper indentation, not only at the
    // one the first nested block used (`load_balancing_weight` after a deeper
    // `endpoint:` map, for instance).
    if let Some(next) = lines
        .peek()
        .map(|(_, i, _)| *i)
        .filter(|next| *next > indent)
        && let Value::Map(siblings) = parse_map(lines, next)?
    {
        entries.extend(siblings);
    }
    Ok(entries)
}

fn parse_map(lines: &mut Lines, indent: usize) -> Result<Value, YamlError> {
    let mut entries = Vec::new();
    while let Some((line_no, line_indent, content)) = lines.peek() {
        let line_no = *line_no;
        if *line_indent < indent {
            break;
        }
        if *line_indent > indent {
            return Err(YamlError::at_block(
                format!("mapa: indentación inesperada ({line_indent} > {indent})"),
                line_no,
                *line_indent,
            ));
        }
        if content.starts_with('-') && (content.len() == 1 || content.starts_with("- ")) {
            break;
        }
        let Some((key, rest)) = split_key(content) else {
            return Err(YamlError::at_block(
                format!("mapa: se esperaba «clave: valor» en «{content}»"),
                line_no,
                *line_indent,
            ));
        };
        let rest_column = *line_indent + content[..content.len() - rest.len()].chars().count() + 1;
        lines.advance();
        if rest.is_empty() {
            match lines.peek() {
                Some((_, next, _)) if *next > indent => {
                    let next = *next;
                    entries.push((key, parse_block(lines, next)?));
                }
                // A sequence may sit at the same indentation as its key:
                //   tls:
                //   - hosts: …
                Some((_, next, content))
                    if *next == indent && (content.starts_with("- ") || content == "-") =>
                {
                    entries.push((key, parse_seq(lines, indent)?));
                }
                _ => entries.push((key, Value::Null)),
            }
        } else {
            entries.push((key, scalar_value(&rest, line_no, rest_column)?));
        }
    }
    Ok(Value::Map(entries))
}

fn split_key(content: &str) -> Option<(String, String)> {
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    let iter = content.char_indices().peekable();
    for (index, ch) in iter {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                ':' if depth == 0 => {
                    let key = content[..index].trim().trim_matches(['"', '\'']).to_owned();
                    let rest = content[index + 1..].trim_start().to_owned();
                    // `key: value` needs a space or end-of-line after the colon;
                    // `12:30` or `type.googleapis.com/x` are scalars.
                    if rest.is_empty() || content[index + 1..].starts_with(' ') {
                        return Some((key, rest));
                    }
                    if rest.starts_with('[') || rest.starts_with('{') {
                        return Some((key, rest));
                    }
                    return None;
                }
                _ => {}
            },
        }
    }
    None
}

fn scalar_value(raw: &str, line: usize, column: usize) -> Result<Value, YamlError> {
    // Callers pass trimmed slices with the column of their first character;
    // account for any leading whitespace anyway so the position stays exact.
    let original = raw;
    let raw = raw.trim();
    let column = column
        + original[..original.len() - original.trim_start().len()]
            .chars()
            .count();
    if raw.is_empty() {
        return Ok(Value::Null);
    }
    if let Some(scalar) = raw.strip_prefix('\u{1}') {
        return Ok(Value::Scalar(scalar.to_owned()));
    }
    if raw == "null" || raw == "Null" || raw == "NULL" || raw == "~" {
        return Ok(Value::Null);
    }
    if raw.eq_ignore_ascii_case("true") {
        return Ok(Value::Bool(true));
    }
    if raw.eq_ignore_ascii_case("false") {
        return Ok(Value::Bool(false));
    }
    if is_plain_number(raw) {
        return Ok(Value::Number(raw.to_owned()));
    }
    if raw == "{}" {
        return Ok(Value::Map(Vec::new()));
    }
    if raw == "[]" {
        return Ok(Value::Seq(Vec::new()));
    }
    if raw.starts_with('[') && raw.ends_with(']') {
        let inner = &raw[1..raw.len() - 1];
        let mut items = Vec::new();
        for (offset, text) in split_flow(inner) {
            let part = text.trim();
            if part.is_empty() {
                continue;
            }
            let lead = text.len() - text.trim_start().len();
            let part_column = column + 1 + inner[..offset + lead].chars().count();
            items.push(scalar_value(part, line, part_column)?);
        }
        return Ok(Value::Seq(items));
    }
    if raw.starts_with('{') {
        if !raw.ends_with('}') {
            return Err(YamlError::at(
                format!("mapa en línea sin cerrar: «{raw}»"),
                line,
                column,
            ));
        }
        let inner = &raw[1..raw.len() - 1];
        let mut entries = Vec::new();
        for (offset, text) in split_flow(inner) {
            let part = text.trim();
            if part.is_empty() {
                continue;
            }
            let lead = text.len() - text.trim_start().len();
            let part_column = column + 1 + inner[..offset + lead].chars().count();
            let Some((key, value, value_offset)) = split_flow_key(part) else {
                return Err(YamlError::at(
                    format!("mapa en línea: se esperaba «clave: valor» en «{part}»"),
                    line,
                    part_column,
                ));
            };
            let value_column = part_column + part[..value_offset].chars().count();
            entries.push((key, scalar_value(&value, line, value_column)?));
        }
        return Ok(Value::Map(entries));
    }
    if raw.starts_with('&') || raw.starts_with('*') || raw.starts_with('!') {
        return Err(YamlError::at(
            format!("anclas, alias y etiquetas YAML no soportados: «{raw}»"),
            line,
            column,
        ));
    }
    if raw.starts_with('"') || raw.starts_with('\'') {
        let quote = raw.chars().next().unwrap_or('"');
        if raw.len() < 2 || !raw.ends_with(quote) {
            return Err(YamlError::at(
                format!("cadena sin cerrar: «{raw}»"),
                line,
                column,
            ));
        }
        let inner = &raw[1..raw.len() - 1];
        // YAML escapes only apply inside double quotes; a single-quoted
        // scalar keeps its bytes (its only escape is `''`, below).
        if quote == '"' {
            let decoded = unescape_double(inner).map_err(|(offset, message)| {
                YamlError::at(message, line, column + 1 + inner[..offset].chars().count())
            })?;
            return Ok(Value::Scalar(decoded));
        }
        return Ok(Value::Scalar(inner.replace("''", "'")));
    }
    Ok(Value::Scalar(raw.to_owned()))
}

/// Conservative YAML 1.1 plain-number recognizer: an optional sign followed
/// by digits, optionally a decimal fraction. Hex/octal/sexagesimal forms are
/// intentionally not guessed; they stay strings unless quoted.
fn is_plain_number(raw: &str) -> bool {
    let digits = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    if digits.is_empty() {
        return false;
    }
    let mut parts = digits.split('.');
    let Some(integer) = parts.next() else {
        return false;
    };
    let frac = parts.next();
    if parts.next().is_some() || integer.is_empty() || !integer.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    match frac {
        None => true,
        Some(frac) => !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Resolves the YAML escapes of a double-quoted scalar. On failure returns
/// the byte offset of the offending backslash inside `inner` next to the
/// message, so the caller can report its exact source column.
fn unescape_double(inner: &str) -> Result<String, (usize, String)> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.char_indices();
    while let Some((offset, ch)) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some((_, 'n')) => out.push('\n'),
            Some((_, 'r')) => out.push('\r'),
            Some((_, 't')) => out.push('\t'),
            Some((_, '0')) => out.push('\0'),
            Some((_, 'b')) => out.push('\u{8}'),
            Some((_, 'f')) => out.push('\u{c}'),
            Some((_, '"')) => out.push('"'),
            Some((_, '\\')) => out.push('\\'),
            Some((_, '/')) => out.push('/'),
            Some((_, other)) => {
                return Err((
                    offset,
                    format!("escape «\\{other}» no soportado en una cadena entre comillas dobles"),
                ));
            }
            None => {
                return Err((offset, "cadena sin cerrar: termina en «\\»".to_owned()));
            }
        }
    }
    Ok(out)
}

/// Splits a flow collection body at its top-level commas, returning each raw
/// part with the byte offset inside `inner` where it starts (after the
/// previous comma). The offsets are what keeps nested-flow error columns
/// anchored to the original line.
fn split_flow(inner: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    for (offset, ch) in inner.char_indices() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                current.push(ch);
            }
            Some(_) => current.push(ch),
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    current.push(ch);
                }
                '[' | '{' => {
                    depth += 1;
                    current.push(ch);
                }
                ']' | '}' => {
                    depth -= 1;
                    current.push(ch);
                }
                ',' if depth == 0 => {
                    out.push((start, std::mem::take(&mut current)));
                    start = offset + ch.len_utf8();
                }
                _ => current.push(ch),
            },
        }
    }
    if !current.trim().is_empty() {
        out.push((start, current));
    }
    out
}

/// Splits one flow-mapping entry (`key: value`) at its top-level colon. A
/// leading colon belongs to the key (`:method` in an Envoy header match), so
/// the separator is the next colon that is followed by a value. Returns the
/// key, the trimmed value and the value's byte offset in `content` so a nested
/// value error can report its exact original column.
fn split_flow_key(content: &str) -> Option<(String, String, usize)> {
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    for (index, ch) in content.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                ':' if depth == 0 && index > 0 => {
                    let rest = &content[index + 1..];
                    let separator = rest.is_empty()
                        || rest.starts_with(char::is_whitespace)
                        || rest.starts_with('"')
                        || rest.starts_with('\'')
                        || rest.starts_with('{')
                        || rest.starts_with('[');
                    if separator {
                        let key = content[..index].trim().trim_matches(['"', '\'']).to_owned();
                        let value = rest.trim_start();
                        let value_offset = index + 1 + (rest.len() - value.len());
                        return Some((key, value.to_owned(), value_offset));
                    }
                }
                _ => {}
            },
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Value {
        documents(text).expect("must parse").remove(0)
    }

    #[test]
    fn reads_the_shape_of_a_kubernetes_manifest() {
        let doc = parse(
            "apiVersion: v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n    a: \"b\"\nspec:\n  rules:\n  - host: ejemplo.com\n    http:\n      paths:\n      - path: /\n        backend:\n          service:\n            name: svc\n            port:\n              number: 80\n",
        );
        assert_eq!(doc.get("kind").and_then(Value::text), Some("Ingress"));
        assert_eq!(
            doc.get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::text),
            Some("web")
        );
        let rule = &doc
            .get("spec")
            .and_then(|s| s.get("rules"))
            .expect("rules")
            .items()[0];
        assert_eq!(rule.get("host").and_then(Value::text), Some("ejemplo.com"));
        let path = &rule
            .get("http")
            .and_then(|h| h.get("paths"))
            .expect("paths")
            .items()[0];
        assert_eq!(
            path.get("backend")
                .and_then(|b| b.get("service"))
                .and_then(|s| s.get("port"))
                .and_then(|p| p.get("number"))
                .and_then(Value::text),
            Some("80")
        );
    }

    #[test]
    fn inline_sequences_and_block_scalars_are_supported() {
        let doc = parse("alpn: [\"h2\", \"http/1.1\"]\ncode: |\n  linea1\n  linea2\nnext: 1\n");
        assert_eq!(doc.get("alpn").expect("alpn").items().len(), 2);
        assert_eq!(
            doc.get("code").and_then(Value::text),
            Some("linea1\nlinea2")
        );
        assert_eq!(doc.get("next").and_then(Value::text), Some("1"));
    }

    #[test]
    fn double_quoted_escapes_are_resolved_and_single_quotes_are_not() {
        let doc = parse("body: \"linea 1\\nlinea 2\\tfin\"\nsingle: 'a\\nb'\nquote: 'it''s'\n");
        assert_eq!(
            doc.get("body").and_then(Value::text),
            Some("linea 1\nlinea 2\tfin")
        );
        assert_eq!(
            doc.get("single").and_then(Value::text),
            Some("a\\nb"),
            "single quotes carry their bytes; YAML does not unescape there"
        );
        assert_eq!(doc.get("quote").and_then(Value::text), Some("it's"));
        assert!(documents("a: \"x\\qy\"\n").is_err(), "unknown escape");
    }

    #[test]
    fn documents_are_split_on_the_marker() {
        let docs = documents("a: 1\n---\nb: 2\n").expect("must parse");
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[1].get("b").and_then(Value::text), Some("2"));
    }

    #[test]
    fn unsupported_constructs_are_errors_not_guesses() {
        assert!(documents("a: &anchor valor\n").is_err());
        assert!(documents("a: {x 1}\n").is_err(), "flow map without colon");
        assert!(documents("a: {x: 1\n").is_err(), "unterminated flow map");
        assert!(documents("a:\n   b: 1\n  c: 2\n").is_err());
    }

    #[test]
    fn flow_mappings_nest_and_keep_colons_in_keys() {
        let doc = parse(
            "address: { address: 127.0.0.1, port_value: 9901 }\n\
             headers: [{ name: \":method\", exact_match: \"POST\" }]\n\
             nested: { a: { b: [1, { c: two }] }, list: [x, y] }\n\
             body: { status: 200, body: { inline_string: \"ok\" } }\n",
        );
        let address = doc.get("address").expect("address");
        assert_eq!(
            address.get("address").and_then(Value::text),
            Some("127.0.0.1")
        );
        assert_eq!(
            address.get("port_value").and_then(Value::text),
            Some("9901")
        );
        let header = &doc.get("headers").expect("headers").items()[0];
        assert_eq!(header.get("name").and_then(Value::text), Some(":method"));
        assert_eq!(
            header.get("exact_match").and_then(Value::text),
            Some("POST")
        );
        let nested = doc.get("nested").expect("nested");
        assert_eq!(
            nested.get("a").and_then(|a| a.get("b")).expect("b").items()[1]
                .get("c")
                .and_then(Value::text),
            Some("two")
        );
        assert_eq!(
            doc.get("body")
                .and_then(|b| b.get("body"))
                .and_then(|b| b.get("inline_string"))
                .and_then(Value::text),
            Some("ok")
        );
    }

    #[test]
    fn colons_inside_values_do_not_split_the_key() {
        let doc = parse("name: type.googleapis.com/envoy\n");
        assert_eq!(
            doc.get("name").and_then(Value::text),
            Some("type.googleapis.com/envoy")
        );
    }
}

#[cfg(test)]
mod typed_scalar_tests {
    use super::*;

    #[test]
    fn plain_and_quoted_scalars_keep_their_yaml_type() {
        let docs = documents(
            "a: true\nb: \"true\"\nc: 10\nd: \"10\"\ne: 5m\nf: null\ng: [1, 2]\nh: {x: 1}\n",
        )
        .expect("yaml parses");
        let map = &docs[0];
        assert!(matches!(map.get("a"), Some(Value::Bool(true))));
        assert!(matches!(map.get("b"), Some(Value::Scalar(text)) if text == "true"));
        assert!(matches!(map.get("c"), Some(Value::Number(text)) if text == "10"));
        assert!(matches!(map.get("d"), Some(Value::Scalar(text)) if text == "10"));
        assert!(matches!(map.get("e"), Some(Value::Scalar(text)) if text == "5m"));
        assert!(matches!(map.get("f"), Some(Value::Null)));
        assert!(matches!(map.get("g"), Some(Value::Seq(_))));
        assert!(matches!(map.get("h"), Some(Value::Map(_))));
        assert_eq!(map.get("a").map(Value::yaml_kind), Some("boolean"));
        assert_eq!(map.get("b").map(Value::yaml_kind), Some("string"));
    }
}
