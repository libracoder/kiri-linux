use std::collections::{BTreeMap, BTreeSet};

use yaml_rust2::parser::{Event, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

use crate::diagnostic::ComposeError;

/// Maximum input Compose YAML size accepted (1 MiB).
pub const MAX_COMPOSE_BYTES: usize = 1024 * 1024;

/// Maximum YAML container nesting depth (enforced across both raw nesting and alias chains).
pub const MAX_YAML_DEPTH: usize = 32;

/// Maximum expanded YAML nodes (defends against billion-laughs alias bombs).
pub const MAX_YAML_NODES: usize = 16_384;

/// Maximum cumulative expanded string bytes across all scalars, aliases, and merges (4 MiB).
pub const MAX_EXPANDED_BYTES: usize = 4 * 1024 * 1024;

/// Maximum byte length of a single YAML mapping key (matches YAML 1.2 implicit key limit).
pub const MAX_YAML_KEY_BYTES: usize = 1024;

/// Normalized YAML node with deterministic map order and bounded alias/merge expansion.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Node {
    Null,
    Bool(bool),
    Int { raw: String, value: i64 },
    Float(String),
    Str(String),
    Seq(Vec<Node>),
    Map(Vec<(String, Node)>),
}

impl Node {
    pub(crate) fn as_map(&self) -> Option<&[(String, Node)]> {
        match self {
            Node::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub(crate) fn as_seq(&self) -> Option<&[Node]> {
        match self {
            Node::Seq(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Node> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// Returns the exact source text of any scalar (preserving leading zeros on integers such as
    /// `"0755"` or `"01234"`).
    pub(crate) fn as_scalar_string(&self) -> Option<String> {
        match self {
            Node::Str(s) => Some(s.clone()),
            Node::Int { raw, .. } => Some(raw.clone()),
            Node::Float(f) => Some(f.clone()),
            Node::Bool(b) => Some(b.to_string()),
            Node::Null | Node::Seq(_) | Node::Map(_) => None,
        }
    }

    fn node_count(&self) -> usize {
        match self {
            Node::Seq(items) => 1 + items.iter().map(Node::node_count).sum::<usize>(),
            Node::Map(entries) => 1 + entries.iter().map(|(_, v)| v.node_count()).sum::<usize>(),
            _ => 1,
        }
    }

    fn byte_size(&self) -> usize {
        match self {
            Node::Null | Node::Bool(_) => 0,
            Node::Int { raw, .. } => raw.len(),
            Node::Float(f) => f.len(),
            Node::Str(s) => s.len(),
            Node::Seq(items) => items.iter().map(Node::byte_size).sum(),
            Node::Map(entries) => entries
                .iter()
                .map(|(k, v)| k.len().saturating_add(v.byte_size()))
                .sum(),
        }
    }

    fn max_depth(&self) -> usize {
        match self {
            Node::Seq(items) => 1 + items.iter().map(Node::max_depth).max().unwrap_or(0),
            Node::Map(entries) => {
                1 + entries
                    .iter()
                    .map(|(_, v)| v.max_depth())
                    .max()
                    .unwrap_or(0)
            }
            _ => 0,
        }
    }
}

enum Frame {
    Seq {
        anchor: usize,
        items: Vec<Node>,
    },
    Map {
        anchor: usize,
        entries: Vec<(String, Node)>,
        seen_keys: BTreeSet<String>,
        seen_merge: bool,
        pending_key: Option<(String, bool)>,
    },
}

struct BoundedLoader {
    stack: Vec<Frame>,
    anchors: BTreeMap<usize, Node>,
    docs: Vec<Node>,
    node_count: usize,
    expanded_bytes: usize,
}

impl BoundedLoader {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            anchors: BTreeMap::new(),
            docs: Vec::new(),
            node_count: 0,
            expanded_bytes: 0,
        }
    }

    fn bump_budget(&mut self, add_nodes: usize, add_bytes: usize) -> Result<(), ComposeError> {
        self.node_count = self.node_count.saturating_add(add_nodes);
        if self.node_count > MAX_YAML_NODES {
            return Err(ComposeError::LimitExceeded(format!(
                "compose YAML exceeds maximum node budget ({MAX_YAML_NODES})"
            )));
        }
        self.expanded_bytes = self.expanded_bytes.saturating_add(add_bytes);
        if self.expanded_bytes > MAX_EXPANDED_BYTES {
            return Err(ComposeError::LimitExceeded(format!(
                "compose YAML exceeds maximum expanded byte budget ({MAX_EXPANDED_BYTES} bytes)"
            )));
        }
        Ok(())
    }

    fn insert_node(
        &mut self,
        node: Node,
        anchor: usize,
        is_plain_merge_key: bool,
        marker: Marker,
    ) -> Result<(), ComposeError> {
        if anchor > 0 {
            self.anchors.insert(anchor, node.clone());
        }
        let Some(top) = self.stack.last_mut() else {
            self.docs.push(node);
            return Ok(());
        };
        match top {
            Frame::Seq { items, .. } => {
                items.push(node);
                Ok(())
            }
            Frame::Map {
                entries,
                seen_keys,
                seen_merge,
                pending_key,
                ..
            } => {
                if let Some((key, is_merge)) = pending_key.take() {
                    if is_merge {
                        if *seen_merge {
                            return Err(ComposeError::Yaml(format!(
                                "duplicate YAML merge key `<<` at line {}",
                                marker.line()
                            )));
                        }
                        *seen_merge = true;
                        apply_merge(
                            entries,
                            seen_keys,
                            node,
                            marker,
                            &mut self.node_count,
                            &mut self.expanded_bytes,
                        )?;
                    } else {
                        if !seen_keys.insert(key.clone()) {
                            return Err(ComposeError::Yaml(format!(
                                "duplicate mapping key {key:?} at line {}",
                                marker.line()
                            )));
                        }
                        entries.push((key, node));
                    }
                    Ok(())
                } else {
                    let Some(key) = node.as_scalar_string() else {
                        return Err(ComposeError::Yaml(format!(
                            "non-scalar mapping key at line {}",
                            marker.line()
                        )));
                    };
                    if key.len() > MAX_YAML_KEY_BYTES {
                        return Err(ComposeError::LimitExceeded(format!(
                            "mapping key at line {} exceeds maximum length ({MAX_YAML_KEY_BYTES} bytes)",
                            marker.line()
                        )));
                    }
                    *pending_key = Some((key, is_plain_merge_key));
                    Ok(())
                }
            }
        }
    }

    fn handle_event(&mut self, ev: Event, marker: Marker) -> Result<(), ComposeError> {
        match ev {
            Event::Nothing
            | Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart
            | Event::DocumentEnd => Ok(()),
            Event::Alias(id) => {
                let Some(cloned) = self.anchors.get(&id).cloned() else {
                    return Err(ComposeError::Yaml(format!(
                        "unknown YAML alias at line {}",
                        marker.line()
                    )));
                };
                if self.stack.len().saturating_add(cloned.max_depth()) > MAX_YAML_DEPTH {
                    return Err(ComposeError::LimitExceeded(format!(
                        "compose YAML alias nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {}",
                        marker.line()
                    )));
                }
                self.bump_budget(cloned.node_count(), cloned.byte_size())?;
                self.insert_node(cloned, 0, false, marker)
            }
            Event::Scalar(val, style, anchor, tag) => {
                if let Some(t) = tag.as_ref()
                    && !is_std_yaml_tag(t, "str")
                {
                    return Err(ComposeError::Yaml(format!(
                        "unsupported YAML tag `{}{}` on scalar at line {} (only standard `!!str` is supported; run `docker compose config` to resolve Compose tags such as `!reset` or `!override`)",
                        t.handle,
                        t.suffix,
                        marker.line()
                    )));
                }
                let is_plain_merge = style == TScalarStyle::Plain
                    && val == "<<"
                    && !tag.as_ref().is_some_and(|t| is_std_yaml_tag(t, "str"));
                self.bump_budget(1, val.len())?;
                let node = parse_scalar(val, style, tag.as_ref());
                self.insert_node(node, anchor, is_plain_merge, marker)
            }
            Event::SequenceStart(anchor, tag) => {
                if let Some(t) = tag.as_ref()
                    && !is_std_yaml_tag(t, "seq")
                {
                    return Err(ComposeError::Yaml(format!(
                        "unsupported YAML tag `{}{}` on sequence at line {} (run `docker compose config` to resolve Compose tags such as `!reset` or `!override`)",
                        t.handle,
                        t.suffix,
                        marker.line()
                    )));
                }
                if self.stack.len() >= MAX_YAML_DEPTH {
                    return Err(ComposeError::LimitExceeded(format!(
                        "compose YAML nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {}",
                        marker.line()
                    )));
                }
                self.bump_budget(1, 0)?;
                self.stack.push(Frame::Seq {
                    anchor,
                    items: Vec::new(),
                });
                Ok(())
            }
            Event::SequenceEnd => {
                if let Some(Frame::Seq { anchor, items }) = self.stack.pop() {
                    self.insert_node(Node::Seq(items), anchor, false, marker)?;
                }
                Ok(())
            }
            Event::MappingStart(anchor, tag) => {
                if let Some(t) = tag.as_ref()
                    && !is_std_yaml_tag(t, "map")
                {
                    return Err(ComposeError::Yaml(format!(
                        "unsupported YAML tag `{}{}` on mapping at line {} (run `docker compose config` to resolve Compose tags such as `!reset` or `!override`)",
                        t.handle,
                        t.suffix,
                        marker.line()
                    )));
                }
                if self.stack.len() >= MAX_YAML_DEPTH {
                    return Err(ComposeError::LimitExceeded(format!(
                        "compose YAML nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {}",
                        marker.line()
                    )));
                }
                self.bump_budget(1, 0)?;
                self.stack.push(Frame::Map {
                    anchor,
                    entries: Vec::new(),
                    seen_keys: BTreeSet::new(),
                    seen_merge: false,
                    pending_key: None,
                });
                Ok(())
            }
            Event::MappingEnd => {
                if let Some(Frame::Map {
                    anchor,
                    entries,
                    seen_merge,
                    ..
                }) = self.stack.pop()
                {
                    let final_entries = if seen_merge {
                        // O(N log N) deduplication: explicit keys after `<<` override merged
                        // keys in place while preserving deterministic insertion order.
                        let mut dedup: Vec<(String, Node)> = Vec::with_capacity(entries.len());
                        let mut index: BTreeMap<String, usize> = BTreeMap::new();
                        for (k, v) in entries {
                            if let Some(&pos) = index.get(&k) {
                                dedup[pos].1 = v;
                            } else {
                                index.insert(k.clone(), dedup.len());
                                dedup.push((k, v));
                            }
                        }
                        dedup
                    } else {
                        entries
                    };
                    self.insert_node(Node::Map(final_entries), anchor, false, marker)?;
                }
                Ok(())
            }
        }
    }
}

fn apply_merge(
    entries: &mut Vec<(String, Node)>,
    seen_keys: &mut BTreeSet<String>,
    merge_val: Node,
    marker: Marker,
    node_count: &mut usize,
    expanded_bytes: &mut usize,
) -> Result<(), ComposeError> {
    let mut sources = Vec::new();
    match merge_val {
        Node::Map(m) => sources.push(m),
        Node::Seq(seq) => {
            for item in seq {
                match item {
                    Node::Map(m) => sources.push(m),
                    _ => {
                        return Err(ComposeError::Yaml(format!(
                            "YAML merge key `<<` sequence must contain mappings (line {})",
                            marker.line()
                        )));
                    }
                }
            }
        }
        _ => {
            return Err(ComposeError::Yaml(format!(
                "YAML merge key `<<` expects a mapping or sequence of mappings (line {})",
                marker.line()
            )));
        }
    }

    let mut present: BTreeSet<String> = entries.iter().map(|(k, _)| k.clone()).collect();
    for src in sources {
        for (k, v) in src {
            if seen_keys.contains(&k) || !present.insert(k.clone()) {
                continue;
            }
            *node_count = node_count.saturating_add(v.node_count());
            if *node_count > MAX_YAML_NODES {
                return Err(ComposeError::LimitExceeded(format!(
                    "compose YAML exceeds maximum node budget ({MAX_YAML_NODES})"
                )));
            }
            *expanded_bytes = expanded_bytes.saturating_add(k.len().saturating_add(v.byte_size()));
            if *expanded_bytes > MAX_EXPANDED_BYTES {
                return Err(ComposeError::LimitExceeded(format!(
                    "compose YAML exceeds maximum expanded byte budget ({MAX_EXPANDED_BYTES} bytes)"
                )));
            }
            entries.push((k, v));
        }
    }
    Ok(())
}

fn is_std_yaml_tag(tag: &Tag, suffix: &str) -> bool {
    tag.handle == "tag:yaml.org,2002:" && tag.suffix == suffix
}

fn parse_scalar(val: String, style: TScalarStyle, tag: Option<&Tag>) -> Node {
    if style != TScalarStyle::Plain {
        return Node::Str(val);
    }
    if let Some(t) = tag
        && is_std_yaml_tag(t, "str")
    {
        return Node::Str(val);
    }
    match val.as_str() {
        "" | "~" | "null" | "Null" | "NULL" => Node::Null,
        "true" | "True" | "TRUE" => Node::Bool(true),
        "false" | "False" | "FALSE" => Node::Bool(false),
        _ => {
            if let Ok(value) = val.parse::<i64>() {
                Node::Int { raw: val, value }
            } else if val.parse::<f64>().is_ok()
                && !val.eq_ignore_ascii_case("nan")
                && !val.eq_ignore_ascii_case("inf")
                && !val.eq_ignore_ascii_case("+inf")
                && !val.eq_ignore_ascii_case("-inf")
                && !val.eq_ignore_ascii_case("infinity")
            {
                Node::Float(val)
            } else {
                Node::Str(val)
            }
        }
    }
}

/// Fast iterative pre-scan guarding against deeply nested block sequences (`- - - ...`),
/// anchor/tag-interleaved block indicators (`&a - &b - ...`), and excessive block indentation
/// before invoking `yaml-rust2`. Flow containers (`[`/`{`) are bounded directly by the iterative
/// `BoundedLoader` and `yaml-rust2`'s built-in scanner recursion limit so plain or quoted scalars
/// containing `[`, `{`, or apostrophes never trigger false positives.
fn precheck_block_nesting(raw: &str) -> Result<(), ComposeError> {
    let mut block_indent_stack: Vec<usize> = Vec::new();
    let mut block_scalar_indent: Option<usize> = None;

    for (line_idx, line) in raw.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);

        // Inside a YAML block scalar (`|` / `>`), lines more indented than the parent key (or
        // blank lines) are raw text and never recurse in the scanner.
        if let Some(parent_indent) = block_scalar_indent {
            let trimmed = line.trim_start_matches(' ');
            if trimmed.is_empty() {
                continue;
            }
            let indent = line.len() - trimmed.len();
            if indent > parent_indent {
                continue;
            }
            block_scalar_indent = None;
        }

        let trimmed_start = line.trim_start_matches(' ');
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed_start.len();
        while block_indent_stack.last().is_some_and(|&top| top > indent) {
            block_indent_stack.pop();
        }
        if block_indent_stack.last() != Some(&indent) {
            block_indent_stack.push(indent);
        }

        // Count inline block indicators (`- `, `? `) on the same line, skipping any interleaved
        // YAML anchors (`&a`) or tags (`!!seq`, `!custom`).
        let mut inline_nested = 0usize;
        let mut rest = trimmed_start;
        loop {
            rest = rest.trim_start_matches([' ', '\t']);
            if rest.starts_with('&') || rest.starts_with('!') {
                if let Some(ws) = rest.find([' ', '\t']) {
                    rest = &rest[ws..];
                    continue;
                }
                break;
            }
            if let Some(after) = rest
                .strip_prefix("- ")
                .or_else(|| rest.strip_prefix("-\t"))
                .or_else(|| rest.strip_prefix("? "))
                .or_else(|| rest.strip_prefix("?\t"))
            {
                inline_nested += 1;
                if block_indent_stack.len().saturating_add(inline_nested) > MAX_YAML_DEPTH {
                    return Err(ComposeError::LimitExceeded(format!(
                        "compose YAML nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {line_no}"
                    )));
                }
                rest = after;
                continue;
            }
            if rest == "-" || rest == "?" {
                inline_nested += 1;
                if block_indent_stack.len().saturating_add(inline_nested) > MAX_YAML_DEPTH {
                    return Err(ComposeError::LimitExceeded(format!(
                        "compose YAML nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {line_no}"
                    )));
                }
            }
            break;
        }
        if block_indent_stack.len() > MAX_YAML_DEPTH {
            return Err(ComposeError::LimitExceeded(format!(
                "compose YAML nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {line_no}"
            )));
        }

        // Strip trailing `# ...` comment (only when preceded by whitespace) to detect block scalar
        // headers (`|`, `>`, `|-`, `|+`, `>2-`, etc.).
        let code = strip_trailing_yaml_comment(line).trim_end_matches([' ', '\t']);
        if ends_with_block_scalar_header(code) {
            block_scalar_indent = Some(indent);
        }
    }
    Ok(())
}

fn strip_trailing_yaml_comment(line: &str) -> &str {
    let mut prev_ws = true;
    for (idx, ch) in line.char_indices() {
        if ch == '#' && prev_ws {
            return &line[..idx];
        }
        prev_ws = ch.is_whitespace();
    }
    line
}

fn ends_with_block_scalar_header(trimmed_end: &str) -> bool {
    let bytes = trimmed_end.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    // Walk backwards over optional chomping (`+`/`-`) and indentation indicator (`1`..=`9`).
    let mut i = bytes.len();
    let mut saw_chomp = false;
    let mut saw_indent = false;
    while i > 0 {
        let b = bytes[i - 1];
        if (b == b'+' || b == b'-') && !saw_chomp {
            saw_chomp = true;
            i -= 1;
        } else if (b'1'..=b'9').contains(&b) && !saw_indent {
            saw_indent = true;
            i -= 1;
        } else {
            break;
        }
    }
    if i == 0 {
        return false;
    }
    let indicator = bytes[i - 1];
    if indicator != b'|' && indicator != b'>' {
        return false;
    }
    if i == 1 {
        return true;
    }
    matches!(bytes[i - 2], b' ' | b'\t' | b':' | b'-')
}

/// Parses a single-document Compose YAML string with strict size, depth, expanded-byte, node,
/// and duplicate-key enforcement.
pub(crate) fn load_compose_yaml(raw: &str) -> Result<Node, ComposeError> {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if raw.len() > MAX_COMPOSE_BYTES {
        return Err(ComposeError::LimitExceeded(format!(
            "compose YAML exceeds maximum size of {MAX_COMPOSE_BYTES} bytes"
        )));
    }
    if raw.contains('\0') {
        return Err(ComposeError::Yaml(
            "compose YAML must not contain NUL bytes".to_owned(),
        ));
    }

    precheck_block_nesting(raw)?;

    let mut parser = Parser::new_from_str(raw);
    let mut loader = BoundedLoader::new();
    loop {
        let (ev, marker) = parser.next_token().map_err(|e| {
            let msg = e.to_string();
            if msg.contains("recursion limit exceeded") {
                ComposeError::LimitExceeded(format!(
                    "compose YAML nesting depth exceeds limit ({MAX_YAML_DEPTH}): {msg}"
                ))
            } else {
                ComposeError::Yaml(msg)
            }
        })?;
        let done = matches!(ev, Event::StreamEnd);
        loader.handle_event(ev, marker)?;
        if done {
            break;
        }
    }

    if loader.docs.is_empty() {
        return Err(ComposeError::Yaml(
            "compose YAML document is empty".to_owned(),
        ));
    }
    if loader.docs.len() > 1 {
        return Err(ComposeError::Yaml(
            "compose YAML must contain a single document".to_owned(),
        ));
    }
    let root = loader.docs.remove(0);
    if root.as_map().is_none() {
        return Err(ComposeError::Yaml(
            "compose YAML root must be a mapping".to_owned(),
        ));
    }
    Ok(root)
}
