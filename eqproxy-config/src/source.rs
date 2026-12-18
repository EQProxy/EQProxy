//! Source map: locates keys, table headers and rule entries in the TOML text
//! so every semantic error and warning can cite `file:line:column`.
//!
//! The scan is intentionally shallow: it indexes top-level statements (table
//! headers, `[[array]]` entries and `key = value` pairs) and tracks whether a
//! value continues on later lines, so a key is located even when its value is
//! a multi-line array, inline table or string. Keys inside inline tables are
//! not indexed individually: [`SourceMap::locate`] falls back to the longest
//! resolvable prefix (the key that holds the inline value), which is what an
//! operator edits.

use std::collections::HashMap;

use crate::error::Location;

/// Index of source positions for one TOML document.
#[derive(Debug, Clone, Default)]
pub struct SourceMap {
    /// Canonical path (`listener.web.rules[2].use_backend`) to key or header.
    locations: HashMap<String, Location>,
    /// Array-of-tables path (`listener.web.rules`) to its headers, in order.
    arrays: HashMap<String, Vec<Location>>,
    /// Inline `rules = [...]` declarations: listener path to element count.
    inline_rules: HashMap<String, usize>,
    /// First key or table header of the document.
    root: Option<Location>,
}

impl SourceMap {
    /// Indexes `source`.
    #[must_use]
    pub fn new(source: &str) -> Self {
        let mut map = Self::default();
        let mut table = String::new();
        let mut array_counts: HashMap<String, usize> = HashMap::new();
        let mut value = ValueScan::default();

        for (idx, raw) in source.lines().enumerate() {
            let line_no = idx + 1;
            let clean = !value.in_multiline() && value.depth == 0;
            if !clean {
                value.scan(raw);
                continue;
            }
            let trimmed = raw.trim_start();
            let lead = raw.len() - trimmed.len();
            let col = raw[..lead].chars().count() + 1;
            value.reset();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if map.root.is_none() {
                map.root = Some(Location {
                    line: line_no,
                    column: Some(col),
                });
            }
            if let Some((inner, is_array)) = header_of(trimmed) {
                let segs = parse_key_segments(inner);
                if !segs.is_empty() {
                    let loc = Location {
                        line: line_no,
                        column: Some(col),
                    };
                    let (canonical, array_base) = resolve_table(&segs, is_array, &mut array_counts);
                    if let Some(base) = array_base {
                        map.arrays.entry(base).or_default().push(loc.clone());
                    }
                    map.locations.entry(canonical.clone()).or_insert(loc);
                    table = canonical;
                }
                continue;
            }
            if let Some(eq) = find_top_level_eq(trimmed) {
                let segs = parse_key_segments(&trimmed[..eq]);
                if !segs.is_empty() {
                    let key_path = segs.join(".");
                    let full = if table.is_empty() {
                        key_path
                    } else {
                        format!("{table}.{key_path}")
                    };
                    let loc = Location {
                        line: line_no,
                        column: Some(col),
                    };
                    map.locations.entry(full.clone()).or_insert(loc);
                    let value_text = trimmed[eq + 1..].trim_start();
                    let is_inline_rules = full
                        .strip_prefix("listener.")
                        .and_then(|rest| rest.strip_suffix(".rules"))
                        .is_some_and(|name| !name.contains('.'));
                    if is_inline_rules && let Some(count) = count_inline_array(value_text) {
                        map.inline_rules.insert(full.clone(), count);
                    }
                    value.scan(&trimmed[eq + 1..]);
                }
            }
        }
        map
    }

    /// Location of the first key or table header in the document.
    #[must_use]
    pub fn root(&self) -> Option<Location> {
        self.root.clone()
    }

    /// Location for a field path such as `listener.web.rules[1].use_backend`,
    /// `listener.web.listen` or `maps.foo`. When the exact path is not
    /// indexed (inline array/table element, or a key that does not exist),
    /// the longest resolvable prefix wins: the enclosing table header, the
    /// array entry or the key that holds the inline value. `None` only when
    /// not even the first segment is present in the text.
    #[must_use]
    pub fn locate(&self, field_path: &str) -> Option<Location> {
        let steps = parse_field_path(field_path);
        for len in (1..=steps.len()).rev() {
            let canonical = canonical_path(&steps[..len]);
            if let Some(loc) = self.locations.get(&canonical) {
                return Some(loc.clone());
            }
            if let Some(first) = self.arrays.get(&canonical).and_then(|list| list.first()) {
                return Some(first.clone());
            }
        }
        None
    }

    /// Header of `[listener.<name>]`.
    #[must_use]
    pub fn listener(&self, name: &str) -> Option<Location> {
        self.locations.get(&format!("listener.{name}")).cloned()
    }

    /// Header of `[backend.<name>]`.
    #[must_use]
    pub fn backend(&self, name: &str) -> Option<Location> {
        self.locations.get(&format!("backend.{name}")).cloned()
    }

    /// Locations of `[[listener.<name>.rules]]` entries, in order. An inline
    /// `rules = [...]` array yields one entry per element, all pointing at the
    /// `rules` key (the inline value's line). An empty vector means the scan
    /// could not index the declaration (for example a multi-line inline
    /// array); callers fall back to [`SourceMap::locate`] on
    /// `listener.<name>.rules`.
    #[must_use]
    pub fn rules(&self, listener: &str) -> Vec<Option<Location>> {
        let base = format!("listener.{listener}.rules");
        if let Some(entries) = self.arrays.get(&base) {
            return entries.iter().cloned().map(Some).collect();
        }
        match self.inline_rules.get(&base) {
            Some(count) => self
                .locations
                .get(&base)
                .map_or_default(|loc| vec![Some(loc.clone()); *count]),
            None => Vec::new(),
        }
    }
}

/// State of a value that may span several lines.
#[derive(Debug, Default)]
struct ValueScan {
    /// Open `[` and `{` across lines.
    depth: i32,
    multiline_basic: bool,
    multiline_literal: bool,
}

impl ValueScan {
    fn in_multiline(&self) -> bool {
        self.multiline_basic || self.multiline_literal
    }

    fn reset(&mut self) {
        self.depth = 0;
    }

    /// Scans one line (or the rest of a line) of a value.
    fn scan(&mut self, text: &str) {
        let bytes = text.as_bytes();
        let mut i = 0;
        let mut in_basic = false;
        let mut in_literal = false;
        while i < bytes.len() {
            if self.multiline_basic {
                if text[i..].starts_with("\"\"\"") {
                    self.multiline_basic = false;
                    i += 3;
                } else {
                    i += 1;
                }
                continue;
            }
            if self.multiline_literal {
                if text[i..].starts_with("'''") {
                    self.multiline_literal = false;
                    i += 3;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_basic {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_basic = false;
                }
                i += 1;
                continue;
            }
            if in_literal {
                if bytes[i] == b'\'' {
                    in_literal = false;
                }
                i += 1;
                continue;
            }
            match bytes[i] {
                b'#' => break,
                b'"' => {
                    if text[i..].starts_with("\"\"\"") {
                        self.multiline_basic = true;
                        i += 3;
                    } else {
                        in_basic = true;
                        i += 1;
                    }
                }
                b'\'' => {
                    if text[i..].starts_with("'''") {
                        self.multiline_literal = true;
                        i += 3;
                    } else {
                        in_literal = true;
                        i += 1;
                    }
                }
                b'[' | b'{' => {
                    self.depth += 1;
                    i += 1;
                }
                b']' | b'}' => {
                    self.depth -= 1;
                    i += 1;
                }
                _ => i += 1,
            }
        }
    }
}

/// One step of a field path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Key(String),
    Index(usize),
}

/// Parses `listener.web.rules[1].use_backend` into steps.
fn parse_field_path(path: &str) -> Vec<Step> {
    let mut steps = Vec::new();
    for part in path.split('.') {
        if part.is_empty() {
            continue;
        }
        let mut rest = part;
        if let Some(at) = rest.find('[') {
            let name = &rest[..at];
            if !name.is_empty() {
                steps.push(Step::Key(name.to_owned()));
            }
            rest = &rest[at..];
            while let Some(stripped) = rest.strip_prefix('[') {
                let Some((num, after)) = stripped.split_once(']') else {
                    break;
                };
                if let Ok(index) = num.parse::<usize>() {
                    steps.push(Step::Index(index));
                }
                rest = after;
            }
        } else {
            steps.push(Step::Key(part.to_owned()));
        }
    }
    steps
}

/// Canonical string for a step prefix (`listener.web.rules[1]`).
fn canonical_path(steps: &[Step]) -> String {
    let mut out = String::new();
    for (i, step) in steps.iter().enumerate() {
        match step {
            Step::Key(key) => {
                if i > 0 {
                    out.push('.');
                }
                out.push_str(key);
            }
            Step::Index(index) => {
                out.push('[');
                out.push_str(&index.to_string());
                out.push(']');
            }
        }
    }
    out
}

/// Splits a header line into its inner text and whether it is an array table.
fn header_of(trimmed: &str) -> Option<(&str, bool)> {
    if let Some(rest) = trimmed.strip_prefix("[[") {
        let end = find_outside_quotes(rest, "]]")?;
        return Some((&rest[..end], true));
    }
    let rest = trimmed.strip_prefix('[')?;
    let end = find_outside_quotes(rest, "]")?;
    Some((&rest[..end], false))
}

/// Finds `needle` outside quoted strings.
fn find_outside_quotes(text: &str, needle: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut in_basic = false;
    let mut in_literal = false;
    while i < bytes.len() {
        if in_basic {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_basic = false;
            }
            i += 1;
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
            }
            i += 1;
            continue;
        }
        if text[i..].starts_with(needle) {
            return Some(i);
        }
        match bytes[i] {
            b'"' => in_basic = true,
            b'\'' => in_literal = true,
            _ => {}
        }
        i += 1;
    }
    None
}

/// `=` outside quoted keys.
fn find_top_level_eq(trimmed: &str) -> Option<usize> {
    find_outside_quotes(trimmed, "=")
}

/// Parses a (possibly dotted, possibly quoted) TOML key into segments.
fn parse_key_segments(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.trim().chars().collect();
    let mut segments = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && (chars[i] == '.' || chars[i].is_whitespace()) {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] == '"' {
            i += 1;
            let mut seg = String::new();
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    seg.push(chars[i + 1]);
                    i += 2;
                } else if chars[i] == '"' {
                    i += 1;
                    break;
                } else {
                    seg.push(chars[i]);
                    i += 1;
                }
            }
            segments.push(seg);
        } else if chars[i] == '\'' {
            i += 1;
            let mut seg = String::new();
            while i < chars.len() && chars[i] != '\'' {
                seg.push(chars[i]);
                i += 1;
            }
            i += 1;
            segments.push(seg);
        } else {
            let mut seg = String::new();
            while i < chars.len() && chars[i] != '.' && !chars[i].is_whitespace() {
                seg.push(chars[i]);
                i += 1;
            }
            segments.push(seg);
        }
    }
    segments
}

/// Resolves a table header to its canonical path, applying the current index
/// of every enclosing array-of-tables. Returns the path and, for an
/// `[[array]]` header, the array base that received a new entry.
fn resolve_table(
    segs: &[String],
    is_array: bool,
    array_counts: &mut HashMap<String, usize>,
) -> (String, Option<String>) {
    let mut current = String::new();
    let mut array_base = None;
    for (i, seg) in segs.iter().enumerate() {
        let base = if current.is_empty() {
            seg.clone()
        } else {
            format!("{current}.{seg}")
        };
        let is_last = i + 1 == segs.len();
        if is_last && is_array {
            let count = array_counts.entry(base.clone()).or_insert(0);
            let index = *count;
            *count += 1;
            array_base = Some(base.clone());
            current = format!("{base}[{index}]");
        } else if let Some(count) = array_counts.get(&base) {
            current = if *count == 0 {
                base
            } else {
                format!("{base}[{}]", *count - 1)
            };
        } else {
            current = base;
        }
    }
    (current, array_base)
}

/// Number of elements in a single-line inline array; `None` when the array
/// does not close on this line or the text is not an array.
fn count_inline_array(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    if bytes.first() != Some(&b'[') {
        return None;
    }
    let mut i = 1;
    let mut depth = 1i32;
    let mut elements = 0usize;
    let mut has_content = false;
    let mut in_basic = false;
    let mut in_literal = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_basic {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_basic = false;
            }
            i += 1;
            continue;
        }
        if in_literal {
            if b == b'\'' {
                in_literal = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_basic = true;
                has_content = true;
                i += 1;
            }
            b'\'' => {
                in_literal = true;
                has_content = true;
                i += 1;
            }
            b'#' => break,
            b'[' | b'{' => {
                depth += 1;
                has_content = true;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
            }
            b']' => {
                depth -= 1;
                if depth == 0 {
                    if has_content {
                        elements += 1;
                    }
                    return Some(elements);
                }
                i += 1;
            }
            b',' if depth == 1 => {
                if has_content {
                    elements += 1;
                    has_content = false;
                }
                i += 1;
            }
            b' ' | b'\t' => i += 1,
            _ => {
                has_content = true;
                i += 1;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = concat!(
        "schema_version = 1\n",
        "\n",
        "[listener.web]\n",
        "listen = \"127.0.0.1:8080\"\n",
        "\n",
        "[[listener.web.rules]]\n",
        "name = \"first\"\n",
        "path_prefix = \"/a\"\n",
        "use_backend = \"api\"\n",
        "[listener.web.rules.rewrite]\n",
        "path_prefix_rewrite = \"/b\"\n",
        "\n",
        "[[listener.web.rules]]\n",
        "name = \"second\"\n",
        "cookies = [\n",
        "  { name = \"canary\", exact = \"on\" },\n",
        "]\n",
        "use_backend = \"api\"\n",
        "\n",
        "[maps.tenants]\n",
        "entries = { acme = \"vip\", globex = \"free\" }\n",
        "\n",
        "[backend.api]\n",
        "server = \"127.0.0.1:9000\"\n",
    );

    #[test]
    fn locates_keys_and_table_headers_with_line_and_column() {
        let map = SourceMap::new(SOURCE);
        assert_eq!(
            map.locate("schema_version"),
            Some(Location {
                line: 1,
                column: Some(1)
            })
        );
        assert_eq!(
            map.locate("listener.web"),
            Some(Location {
                line: 3,
                column: Some(1)
            })
        );
        assert_eq!(
            map.locate("listener.web.listen"),
            Some(Location {
                line: 4,
                column: Some(1)
            })
        );
        assert_eq!(
            map.locate("maps.tenants.entries"),
            Some(Location {
                line: 21,
                column: Some(1)
            })
        );
        assert_eq!(
            map.locate("backend.api.server"),
            Some(Location {
                line: 24,
                column: Some(1)
            })
        );
        assert_eq!(map.listener("web").map(|l| l.line), Some(3));
        assert_eq!(map.backend("api").map(|l| l.line), Some(23));
        assert_eq!(map.backend("missing"), None);
        assert_eq!(
            map.locate("schema_version").map(|l| l.column),
            Some(Some(1))
        );
    }

    #[test]
    fn rules_are_returned_in_order_and_nested_tables_follow_their_entry() {
        let map = SourceMap::new(SOURCE);
        let rules: Vec<_> = map.rules("web").into_iter().flatten().collect();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].line, 6);
        assert_eq!(rules[1].line, 13);
        assert_eq!(
            map.locate("listener.web.rules[0].use_backend"),
            Some(Location {
                line: 9,
                column: Some(1)
            })
        );
        assert_eq!(
            map.locate("listener.web.rules[1].name"),
            Some(Location {
                line: 14,
                column: Some(1)
            })
        );
        assert_eq!(
            map.locate("listener.web.rules[1].cookies"),
            Some(Location {
                line: 15,
                column: Some(1)
            })
        );
        // Nested table of the first rule, not the second.
        assert_eq!(
            map.locate("listener.web.rules[0].rewrite.path_prefix_rewrite"),
            Some(Location {
                line: 11,
                column: Some(1)
            })
        );
        assert_eq!(
            map.locate("listener.web.rules[0].rewrite"),
            Some(Location {
                line: 10,
                column: Some(1)
            })
        );
    }

    #[test]
    fn unresolved_paths_fall_back_to_the_longest_resolvable_prefix() {
        let map = SourceMap::new(SOURCE);
        // Inline table member: the key that holds the inline value.
        assert_eq!(
            map.locate("listener.web.rules[1].cookies[0].exact"),
            Some(Location {
                line: 15,
                column: Some(1)
            })
        );
        // Missing key inside a known rule: the rule header.
        assert_eq!(
            map.locate("listener.web.rules[1].does_not_exist"),
            Some(Location {
                line: 13,
                column: Some(1)
            })
        );
        // Missing key inside a known table: the table header.
        assert_eq!(
            map.locate("listener.web.backend"),
            Some(Location {
                line: 3,
                column: Some(1)
            })
        );
        // Out-of-range split index: the split key of the rule.
        assert_eq!(
            map.locate("listener.web.rules[0].split[3].backend"),
            Some(Location {
                line: 6,
                column: Some(1)
            })
        );
        // Not present at all.
        assert_eq!(map.locate("acme.directory"), None);
        assert_eq!(map.locate(""), None);
    }

    #[test]
    fn inline_rules_array_points_every_entry_at_the_rules_key() {
        let source = concat!(
            "[listener.web]\n",
            "listen = \"127.0.0.1:8080\"\n",
            "rules = [\n",
            "  { name = \"a\", path = \"/a\", use_backend = \"api\" },\n",
            "  { name = \"b\", path = \"/b\", use_backend = \"api\" },\n",
            "]\n",
        );
        let map = SourceMap::new(source);
        // Multi-line inline array: the key location is still indexed and
        // rules() stays empty for the caller's fallback.
        assert_eq!(
            map.locate("listener.web.rules"),
            Some(Location {
                line: 3,
                column: Some(1)
            })
        );
        assert_eq!(map.rules("web"), Vec::new());

        let single = "[listener.web]\nlisten = \"127.0.0.1:8080\"\nrules = [{ name = \"a\", path = \"/a\", use_backend = \"api\" }, { name = \"b\", path = \"/b\", use_backend = \"api\" }]\n";
        let map = SourceMap::new(single);
        let rules = map.rules("web");
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().all(|l| l.as_ref().map(|l| l.line) == Some(3)));
        assert_eq!(
            map.locate("listener.web.rules[1].use_backend"),
            Some(Location {
                line: 3,
                column: Some(1)
            })
        );
    }

    #[test]
    fn multiline_values_do_not_hide_later_keys_or_headers() {
        let source = concat!(
            "[listener.web]\n",
            "listen = \"127.0.0.1:8080\"\n",
            "mode = \"http\"\n",
            "[listener.web.tls]\n",
            "certs = [\n",
            "  { cert = \"/a.pem\", key = \"/a.key\" },\n",
            "]\n",
            "[listener.web.rules]\n",
            "rules = [\n",
            "  { name = \"a\" },\n",
            "]\n",
            "[metrics]\n",
            "max_series = 128\n",
        );
        let map = SourceMap::new(source);
        assert_eq!(
            map.locate("listener.web.tls.certs").map(|l| l.line),
            Some(5)
        );
        assert_eq!(map.locate("metrics.max_series").map(|l| l.line), Some(13));
        assert_eq!(map.locate("metrics").map(|l| l.line), Some(12));
        assert_eq!(map.root().map(|l| l.line), Some(1));
    }

    #[test]
    fn quoted_keys_and_dotted_keys_resolve() {
        let source = "[maps.\"my.map\"]\nentries = { acme = \"vip\" }\n[listener.web]\nlisten = \"127.0.0.1:8080\"\n";
        let map = SourceMap::new(source);
        assert_eq!(map.locate("maps.my.map.entries").map(|l| l.line), Some(2));
        let dotted = "listener.web.listen = \"127.0.0.1:8080\"\nlistener.web.mode = \"http\"\n";
        let map = SourceMap::new(dotted);
        assert_eq!(map.locate("listener.web.listen").map(|l| l.line), Some(1));
        assert_eq!(map.locate("listener.web.mode").map(|l| l.line), Some(2));
    }
}
