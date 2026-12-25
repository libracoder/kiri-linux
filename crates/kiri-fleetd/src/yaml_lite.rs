//! The part of YAML a node config needs: nested mappings, lists, plain and quoted scalars, and
//! one-line lists. Anything else is an error with its line number, never a guess.

use serde_json::{Map, Number, Value};

struct Line<'a> {
    no: usize,
    indent: usize,
    text: &'a str,
}

pub(crate) fn parse(input: &str) -> Result<Value, String> {
    let mut lines = Vec::new();
    for (i, raw) in input.lines().enumerate() {
        let no = i + 1;
        let text = strip_comment(raw).trim_end();
        let body = text.trim_start_matches(' ');
        if body.is_empty() || (body == "---" && lines.is_empty()) {
            continue;
        }
        if body.starts_with('\t') {
            return Err(format!("line {no}: YAML indentation must use spaces, not tabs"));
        }
        lines.push(Line { no, indent: text.len() - body.len(), text: body });
    }
    let Some(first) = lines.first() else {
        return Err("the config is empty".into());
    };
    let (indent, mut pos) = (first.indent, 0);
    let value = block(&mut lines, &mut pos, indent, 0)?;
    match lines.get(pos) {
        Some(l) => Err(format!("line {}: unexpected indentation", l.no)),
        None => Ok(value),
    }
}

/// Cuts a `#` comment that starts the line or follows a space, outside quotes.
fn strip_comment(raw: &str) -> &str {
    let mut quote = None;
    let mut prev = ' ';
    for (i, c) in raw.char_indices() {
        match quote {
            Some('"') if prev == '\\' && c == '"' => {}
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if (c == '"' || c == '\'') && matches!(prev, ' ' | '[' | ',') => quote = Some(c),
            None if c == '#' && prev == ' ' => return &raw[..i],
            None => {}
        }
        prev = if prev == '\\' && c == '\\' { ' ' } else { c };
    }
    raw
}

fn is_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn block(lines: &mut [Line<'_>], pos: &mut usize, indent: usize, depth: usize) -> Result<Value, String> {
    if depth > 32 {
        return Err(format!("line {}: nested too deeply", lines[*pos].no));
    }
    if is_item(lines[*pos].text) { list(lines, pos, indent, depth) } else { mapping(lines, pos, indent, depth) }
}

fn list(lines: &mut [Line<'_>], pos: &mut usize, indent: usize, depth: usize) -> Result<Value, String> {
    let mut out = Vec::new();
    while *pos < lines.len() && lines[*pos].indent == indent && is_item(lines[*pos].text) {
        let line = &mut lines[*pos];
        let rest = line.text[1..].trim_start();
        if rest.is_empty() {
            *pos += 1;
            out.push(nested(lines, pos, indent + 1, depth)?);
        } else if is_item(rest) || split_key(rest, line.no)?.is_some() {
            // `- key: value` opens a mapping at the column of `key`.
            line.indent += line.text.len() - rest.len();
            line.text = rest;
            let at = line.indent;
            out.push(block(lines, pos, at, depth + 1)?);
        } else {
            out.push(scalar(rest, line.no)?);
            *pos += 1;
        }
    }
    Ok(Value::Array(out))
}

fn mapping(lines: &mut [Line<'_>], pos: &mut usize, indent: usize, depth: usize) -> Result<Value, String> {
    let mut out = Map::new();
    while *pos < lines.len() && lines[*pos].indent == indent && !is_item(lines[*pos].text) {
        let (no, text) = (lines[*pos].no, lines[*pos].text);
        let (key, rest) = split_key(text, no)?.ok_or_else(|| format!("line {no}: expected 'key: value'"))?;
        *pos += 1;
        let value = if rest.is_empty() {
            // A list may sit at the same column as its key.
            let list_here = lines.get(*pos).is_some_and(|l| l.indent == indent && is_item(l.text));
            nested(lines, pos, indent + usize::from(!list_here), depth)?
        } else {
            scalar(rest, no)?
        };
        if out.insert(key.clone(), value).is_some() {
            return Err(format!("line {no}: '{key}' is set twice"));
        }
    }
    Ok(Value::Object(out))
}

/// The block below a key or dash, or null when nothing is indented under it.
fn nested(lines: &mut [Line<'_>], pos: &mut usize, min_indent: usize, depth: usize) -> Result<Value, String> {
    match lines.get(*pos).map(|l| l.indent) {
        Some(at) if at >= min_indent => block(lines, pos, at, depth + 1),
        _ => Ok(Value::Null),
    }
}

/// Splits `key: rest`. `None` when the text is not a mapping entry.
fn split_key(text: &str, no: usize) -> Result<Option<(String, &str)>, String> {
    if let Some(q) = text.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let Some(end) = closing_quote(text, q) else {
            return Err(format!("line {no}: unclosed quote"));
        };
        let Some(rest) = text[end + 1..].strip_prefix(':') else { return Ok(None) };
        return Ok(Some((unquote(&text[..=end], no)?, rest.trim_start())));
    }
    if text.starts_with('[') || text.starts_with('{') {
        return Ok(None);
    }
    let split = match text.find(": ") {
        Some(i) => Some((&text[..i], text[i + 2..].trim_start())),
        None => text.strip_suffix(':').map(|k| (k, "")),
    };
    match split {
        Some((key, _)) if key.trim().is_empty() => Err(format!("line {no}: empty YAML key before ':'")),
        Some((key, rest)) => Ok(Some((key.trim_end().to_string(), rest))),
        None => Ok(None),
    }
}

fn closing_quote(text: &str, q: char) -> Option<usize> {
    let mut escaped = false;
    let mut chars = text.char_indices().skip(1).peekable();
    while let Some((i, c)) = chars.next() {
        if escaped {
            escaped = false;
        } else if q == '"' && c == '\\' {
            escaped = true;
        } else if c == q {
            if q == '\'' && chars.peek().is_some_and(|(_, n)| *n == q) {
                chars.next();
                continue;
            }
            return Some(i);
        }
    }
    None
}

fn unquote(text: &str, no: usize) -> Result<String, String> {
    if text.starts_with('"') {
        serde_json::from_str(text).map_err(|_| format!("line {no}: invalid quoted text"))
    } else {
        Ok(text[1..text.len() - 1].replace("''", "'"))
    }
}

fn scalar(text: &str, no: usize) -> Result<Value, String> {
    let first = text.chars().next().unwrap_or(' ');
    match first {
        '"' | '\'' => {
            return match closing_quote(text, first) {
                Some(end) if end + 1 == text.len() => unquote(text, no).map(Value::String),
                Some(_) => Err(format!("line {no}: unexpected text after the closing quote")),
                None => Err(format!("line {no}: unclosed quote")),
            };
        }
        '[' => return flow_list(text, no),
        '{' if text == "{}" => return Ok(Value::Object(Map::new())),
        '{' => return Err(format!("line {no}: write this mapping on its own indented lines")),
        '|' | '>' => return Err(format!("line {no}: multi-line text is not supported, use a quoted string")),
        '&' | '*' | '!' | '%' | '@' | '`' => {
            return Err(format!("line {no}: text starting with '{first}' must be quoted"));
        }
        _ => {}
    }
    if text.contains(": ") {
        return Err(format!("line {no}: text containing ': ' must be quoted"));
    }
    Ok(match text {
        "null" | "~" => Value::Null,
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => {
            let numeric = text.starts_with(|c: char| c.is_ascii_digit() || c == '-');
            let int = text.parse::<i64>().ok().filter(|_| numeric).map(Number::from);
            let float = || {
                text.parse::<f64>().ok().filter(|_| numeric && text.contains('.')).and_then(Number::from_f64)
            };
            int.or_else(float).map_or_else(|| Value::String(text.to_string()), Value::Number)
        }
    })
}

fn flow_list(text: &str, no: usize) -> Result<Value, String> {
    let inner = text
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .ok_or_else(|| format!("line {no}: a list in brackets must end on the same line"))?;
    let mut out = Vec::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        let end = match rest.chars().next().filter(|c| matches!(c, '"' | '\'')) {
            Some(q) => closing_quote(rest, q).ok_or_else(|| format!("line {no}: unclosed quote"))? + 1,
            None => rest.find(',').unwrap_or(rest.len()),
        };
        let item = rest[..end].trim();
        if item.is_empty() || item.starts_with(['[', '{']) {
            return Err(format!("line {no}: only plain values fit in a list in brackets"));
        }
        out.push(scalar(item, no)?);
        rest = rest[end..].trim_start();
        if !rest.is_empty() {
            rest = rest
                .strip_prefix(',')
                .ok_or_else(|| format!("line {no}: expected ',' in the list"))?
                .trim_start();
        }
    }
    Ok(Value::Array(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_the_shapes_a_node_config_uses() {
        let text = "---\n# comment\nnode:\n  hostname: edge-01  # inline\n  image: \"Kiri # 0.3: x\"\n  n: 90\nlist:\n- a\n- 'it''s'\nrules:\n  - id: r1\n    ports: [22, \"80, 81\"]\n    on: true\n  - id: r2\nempty:\nnone: {}\nmac: 02:4b:aa\nneg: -4\nrange: 1-2\n";
        assert_eq!(
            parse(text).unwrap(),
            json!({
                "node": { "hostname": "edge-01", "image": "Kiri # 0.3: x", "n": 90 },
                "list": ["a", "it's"],
                "rules": [{ "id": "r1", "ports": [22, "80, 81"], "on": true }, { "id": "r2" }],
                "empty": null, "none": {}, "mac": "02:4b:aa", "neg": -4, "range": "1-2"
            })
        );
    }

    #[test]
    fn refuses_what_it_does_not_understand() {
        for (text, want) in [
            ("a: 1\n\tb: 2", "line 2"),
            ("a: |\n  x", "line 1"),
            ("a: &x 1", "line 1"),
            ("a: {b: 1}", "line 1"),
            ("a: 1\na: 2", "set twice"),
            ("a: 1\n   b: 2", "unexpected indentation"),
            ("a: \"x", "unclosed"),
            ("just words", "line 1"),
            ("a: [1, 2", "line 1"),
            ("", "empty"),
        ] {
            let err = parse(text).unwrap_err();
            assert!(err.contains(want), "{text:?}: {err}");
        }
        assert!(parse(&"- ".repeat(5000)).is_err());
    }
}
