use std::collections::{BTreeMap, BTreeSet};

use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

use crate::diagnostic::ComposeError;

/// Maximum input Compose YAML size accepted (1 MiB).
pub const MAX_COMPOSE_BYTES: usize = 1024 * 1024;

/// Maximum YAML container nesting depth.
pub const MAX_YAML_DEPTH: usize = 32;

/// Maximum expanded YAML nodes (defends against billion-laughs alias bombs).
pub const MAX_YAML_NODES: usize = 16_384;

/// Normalized YAML node with deterministic map order and bounded alias/merge expansion.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Node {
    Null,
    Bool(bool),
    Int(i64),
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

    pub(crate) fn as_scalar_string(&self) -> Option<String> {
        match self {
            Node::Str(s) => Some(s.clone()),
            Node::Int(i) => Some(i.to_string()),
            Node::Float(f) => Some(f.clone()),
            Node::Bool(b) => Some(b.to_string()),
            Node::Null | Node::Seq(_) | Node::Map(_) => None,
        }
    }

    pub(crate) fn as_bool_strict(&self) -> Option<bool> {
        match self {
            Node::Bool(b) => Some(*b),
            Node::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    pub(crate) fn as_u32_strict(&self) -> Option<u32> {
        match self {
            Node::Int(i) => u32::try_from(*i).ok(),
            Node::Str(s) => s.trim().parse::<u32>().ok(),
            _ => None,
        }
    }

    pub(crate) fn as_u64_strict(&self) -> Option<u64> {
        match self {
            Node::Int(i) => u64::try_from(*i).ok(),
            Node::Str(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    fn node_count(&self) -> usize {
        match self {
            Node::Seq(items) => 1 + items.iter().map(Node::node_count).sum::<usize>(),
            Node::Map(entries) => 1 + entries.iter().map(|(_, v)| v.node_count()).sum::<usize>(),
            _ => 1,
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
        pending_key: Option<String>,
    },
}

struct BoundedLoader {
    stack: Vec<Frame>,
    anchors: BTreeMap<usize, Node>,
    docs: Vec<Node>,
    node_count: usize,
    error: Option<ComposeError>,
}

impl BoundedLoader {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            anchors: BTreeMap::new(),
            docs: Vec::new(),
            node_count: 0,
            error: None,
        }
    }

    fn bump_nodes(&mut self, add: usize) -> bool {
        self.node_count = self.node_count.saturating_add(add);
        if self.node_count > MAX_YAML_NODES {
            self.error = Some(ComposeError::LimitExceeded(format!(
                "compose YAML exceeds maximum node budget ({MAX_YAML_NODES})"
            )));
            return false;
        }
        true
    }

    fn insert_node(&mut self, node: Node, anchor: usize, marker: Marker) {
        if self.error.is_some() {
            return;
        }
        if anchor > 0 {
            self.anchors.insert(anchor, node.clone());
        }
        let Some(top) = self.stack.last_mut() else {
            self.docs.push(node);
            return;
        };
        match top {
            Frame::Seq { items, .. } => items.push(node),
            Frame::Map {
                entries,
                seen_keys,
                pending_key,
                ..
            } => {
                if let Some(key) = pending_key.take() {
                    if key == "<<" {
                        let _ = apply_merge(
                            entries,
                            seen_keys,
                            node,
                            marker,
                            &mut self.node_count,
                            &mut self.error,
                        );
                    } else {
                        if !seen_keys.insert(key.clone()) {
                            self.error = Some(ComposeError::Yaml(format!(
                                "duplicate mapping key {key:?} at line {}",
                                marker.line()
                            )));
                            return;
                        }
                        entries.push((key, node));
                    }
                } else {
                    let Some(key) = node.as_scalar_string() else {
                        self.error = Some(ComposeError::Yaml(format!(
                            "non-scalar mapping key at line {}",
                            marker.line()
                        )));
                        return;
                    };
                    *pending_key = Some(key);
                }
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
    error: &mut Option<ComposeError>,
) -> bool {
    let mut sources = Vec::new();
    match merge_val {
        Node::Map(m) => sources.push(m),
        Node::Seq(seq) => {
            for item in seq {
                match item {
                    Node::Map(m) => sources.push(m),
                    _ => {
                        *error = Some(ComposeError::Yaml(format!(
                            "YAML merge key `<<` sequence must contain mappings (line {})",
                            marker.line()
                        )));
                        return false;
                    }
                }
            }
        }
        _ => {
            *error = Some(ComposeError::Yaml(format!(
                "YAML merge key `<<` expects a mapping or sequence of mappings (line {})",
                marker.line()
            )));
            return false;
        }
    }
    for src in sources {
        for (k, v) in src {
            if seen_keys.contains(&k) || entries.iter().any(|(ek, _)| ek == &k) {
                continue;
            }
            *node_count = node_count.saturating_add(v.node_count());
            if *node_count > MAX_YAML_NODES {
                *error = Some(ComposeError::LimitExceeded(format!(
                    "compose YAML exceeds maximum node budget ({MAX_YAML_NODES})"
                )));
                return false;
            }
            entries.push((k, v));
        }
    }
    true
}

impl MarkedEventReceiver for BoundedLoader {
    fn on_event(&mut self, ev: Event, marker: Marker) {
        if self.error.is_some() {
            return;
        }
        match ev {
            Event::Nothing
            | Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart
            | Event::DocumentEnd => {}
            Event::Alias(id) => {
                let Some(cloned) = self.anchors.get(&id).cloned() else {
                    self.error = Some(ComposeError::Yaml(format!(
                        "unknown YAML alias at line {}",
                        marker.line()
                    )));
                    return;
                };
                if self.stack.len().saturating_add(cloned.max_depth()) > MAX_YAML_DEPTH {
                    self.error = Some(ComposeError::LimitExceeded(format!(
                        "compose YAML alias nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {}",
                        marker.line()
                    )));
                    return;
                }
                if !self.bump_nodes(cloned.node_count()) {
                    return;
                }
                self.insert_node(cloned, 0, marker);
            }
            Event::Scalar(val, style, anchor, tag) => {
                if !self.bump_nodes(1) {
                    return;
                }
                let node = parse_scalar(val, style, tag.as_ref());
                self.insert_node(node, anchor, marker);
            }
            Event::SequenceStart(anchor, _) => {
                if self.stack.len() >= MAX_YAML_DEPTH {
                    self.error = Some(ComposeError::LimitExceeded(format!(
                        "compose YAML nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {}",
                        marker.line()
                    )));
                    return;
                }
                if !self.bump_nodes(1) {
                    return;
                }
                self.stack.push(Frame::Seq {
                    anchor,
                    items: Vec::new(),
                });
            }
            Event::SequenceEnd => {
                if let Some(Frame::Seq { anchor, items }) = self.stack.pop() {
                    self.insert_node(Node::Seq(items), anchor, marker);
                }
            }
            Event::MappingStart(anchor, _) => {
                if self.stack.len() >= MAX_YAML_DEPTH {
                    self.error = Some(ComposeError::LimitExceeded(format!(
                        "compose YAML nesting depth exceeds limit ({MAX_YAML_DEPTH}) at line {}",
                        marker.line()
                    )));
                    return;
                }
                if !self.bump_nodes(1) {
                    return;
                }
                self.stack.push(Frame::Map {
                    anchor,
                    entries: Vec::new(),
                    seen_keys: BTreeSet::new(),
                    pending_key: None,
                });
            }
            Event::MappingEnd => {
                if let Some(Frame::Map {
                    anchor, entries, ..
                }) = self.stack.pop()
                {
                    // If an explicit key appeared after a `<<` merged key of the same name,
                    // keep the last (explicit) entry in deterministic position.
                    let mut dedup: Vec<(String, Node)> = Vec::with_capacity(entries.len());
                    for (k, v) in entries {
                        if let Some(pos) = dedup.iter().position(|(ek, _)| ek == &k) {
                            dedup[pos].1 = v;
                        } else {
                            dedup.push((k, v));
                        }
                    }
                    self.insert_node(Node::Map(dedup), anchor, marker);
                }
            }
        }
    }
}

fn parse_scalar(val: String, style: TScalarStyle, tag: Option<&Tag>) -> Node {
    if style != TScalarStyle::Plain {
        return Node::Str(val);
    }
    if let Some(t) = tag
        && t.suffix == "str"
    {
        return Node::Str(val);
    }
    match val.as_str() {
        "" | "~" | "null" | "Null" | "NULL" => Node::Null,
        "true" | "True" | "TRUE" => Node::Bool(true),
        "false" | "False" | "FALSE" => Node::Bool(false),
        _ => {
            if let Ok(i) = val.parse::<i64>() {
                Node::Int(i)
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

/// Parses a single-document Compose YAML string with strict size, depth, node, and duplicate-key
/// enforcement.
pub(crate) fn load_compose_yaml(raw: &str) -> Result<Node, ComposeError> {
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

    let mut parser = Parser::new_from_str(raw);
    let mut loader = BoundedLoader::new();
    parser
        .load(&mut loader, true)
        .map_err(|e| ComposeError::Yaml(e.to_string()))?;

    if let Some(err) = loader.error {
        return Err(err);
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
