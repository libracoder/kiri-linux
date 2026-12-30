use std::collections::{BTreeMap, BTreeSet};

use crate::diagnostic::{ComposeError, DiagSink, Diagnostic};
use crate::yaml_util::MAX_YAML_KEY_BYTES;

/// Maximum `.env` file size accepted (256 KiB).
pub const MAX_DOTENV_BYTES: usize = 256 * 1024;

/// Maximum expanded output bytes for a single interpolated YAML scalar (64 KiB).
pub const MAX_INTERPOLATED_BYTES: usize = 64 * 1024;

/// Maximum cumulative interpolated bytes across one Compose document (4 MiB).
pub const MAX_TOTAL_INTERPOLATED_BYTES: usize = 4 * 1024 * 1024;

/// Maximum nested `${A:-${B:-c}}` interpolation depth.
const MAX_INTERP_DEPTH: usize = 8;

/// Tracks cumulative interpolated output across an entire Compose document.
#[derive(Debug, Default)]
pub(crate) struct InterpBudget {
    total_bytes: usize,
}

impl InterpBudget {
    pub(crate) fn charge(&mut self, bytes: usize, path: &str) -> Result<(), ComposeError> {
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        if self.total_bytes > MAX_TOTAL_INTERPOLATED_BYTES {
            return Err(ComposeError::LimitExceeded(format!(
                "cumulative interpolated output at {path} exceeds maximum document budget ({MAX_TOTAL_INTERPOLATED_BYTES} bytes)"
            )));
        }
        Ok(())
    }
}

/// Parses a `.env` file into a deterministic `BTreeMap`.
///
/// Supports UTF-8 BOM, CRLF/LF line endings, `#` comments, optional `export ` prefix, unquoted
/// values (with trailing `#` comment stripping after whitespace), single-quoted multiline raw
/// strings (plus `\'` escape compatibility), double-quoted multiline strings with standard
/// escapes (`\n`, `\r`, `\t`, `\"`, `\\`, `\$`), and single-pass `${VAR}` expansion for unquoted
/// and double-quoted values referencing earlier entries. Rejects NUL bytes and invalid keys.
pub fn parse_dotenv(content: &str) -> Result<BTreeMap<String, String>, ComposeError> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    if content.len() > MAX_DOTENV_BYTES {
        return Err(ComposeError::LimitExceeded(format!(
            ".env file exceeds maximum size of {MAX_DOTENV_BYTES} bytes"
        )));
    }
    if content.contains('\0') {
        return Err(ComposeError::InvalidDotenv {
            line: 1,
            message: ".env file must not contain NUL bytes".to_owned(),
        });
    }

    let mut out = BTreeMap::new();
    let mut budget = InterpBudget::default();
    let bytes = content.as_bytes();
    let mut i = 0usize;
    let mut line_no = 1usize;

    while i < bytes.len() {
        // Skip leading horizontal whitespace and empty/comment lines.
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\r') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'\n' {
            i += 1;
            line_no += 1;
            continue;
        }
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let entry_line = line_no;
        // Optional `export` prefix followed by whitespace.
        if content[i..].starts_with("export")
            && bytes.get(i + 6).is_some_and(|b| *b == b' ' || *b == b'\t')
        {
            i += 6;
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
        }

        // Read key up to `=` or newline.
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b'\n' && bytes[i] != b'\r' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(ComposeError::InvalidDotenv {
                line: entry_line,
                message: "expected KEY=VALUE assignment".to_owned(),
            });
        }
        let key = content[key_start..i].trim();
        if !is_valid_env_name(key) {
            return Err(ComposeError::InvalidDotenv {
                line: entry_line,
                message: format!("invalid variable name {key:?}"),
            });
        }
        if key.len() > MAX_YAML_KEY_BYTES {
            return Err(ComposeError::LimitExceeded(format!(
                ".env key at line {entry_line} exceeds maximum length ({MAX_YAML_KEY_BYTES} bytes)"
            )));
        }
        i += 1; // skip `=`

        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }

        let (val, should_expand) = if i < bytes.len() && bytes[i] == b'\'' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    s.push('\'');
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                    s.push('\n');
                    i += 2;
                    line_no += 1;
                    continue;
                }
                let ch = content[i..].chars().next().unwrap();
                if ch == '\n' {
                    line_no += 1;
                }
                s.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err(ComposeError::InvalidDotenv {
                    line: entry_line,
                    message: "unterminated single-quoted value".to_owned(),
                });
            }
            consume_dotenv_trailing(content, &mut i, &mut line_no, entry_line, "single")?;
            (s, false)
        } else if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(ComposeError::InvalidDotenv {
                            line: entry_line,
                            message: "trailing backslash in double-quoted value".to_owned(),
                        });
                    }
                    let esc = content[i..].chars().next().unwrap();
                    i += esc.len_utf8();
                    match esc {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        '$' => s.push_str("$$"),
                        other => {
                            if other == '\n' {
                                line_no += 1;
                            }
                            s.push('\\');
                            s.push(other);
                        }
                    }
                    continue;
                }
                if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                    s.push('\n');
                    i += 2;
                    line_no += 1;
                    continue;
                }
                let ch = content[i..].chars().next().unwrap();
                if ch == '\n' {
                    line_no += 1;
                }
                s.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err(ComposeError::InvalidDotenv {
                    line: entry_line,
                    message: "unterminated double-quoted value".to_owned(),
                });
            }
            consume_dotenv_trailing(content, &mut i, &mut line_no, entry_line, "double")?;
            (s, true)
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            let raw_line = &content[val_start..i];
            if i < bytes.len() && bytes[i] == b'\r' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
                line_no += 1;
            }
            let mut prev_ws = false;
            let mut cut = raw_line.len();
            for (idx, c) in raw_line.char_indices() {
                if c == '#' && prev_ws {
                    cut = idx;
                    break;
                }
                prev_ws = c.is_whitespace();
            }
            (raw_line[..cut].trim_end().to_owned(), true)
        };

        let final_val = if should_expand && val.contains('$') {
            let mut unused_diags = DiagSink::default();
            interpolate_str(
                &val,
                &out,
                &format!(".env:{entry_line}:{key}"),
                &mut budget,
                &mut unused_diags,
            )
            .map_err(|err| match err {
                ComposeError::Yaml(message) => ComposeError::InvalidDotenv {
                    line: entry_line,
                    message,
                },
                other => other,
            })?
        } else {
            if val.len() > MAX_INTERPOLATED_BYTES {
                return Err(ComposeError::LimitExceeded(format!(
                    ".env value for {key:?} at line {entry_line} exceeds maximum size of {MAX_INTERPOLATED_BYTES} bytes"
                )));
            }
            budget.charge(val.len(), &format!(".env:{entry_line}:{key}"))?;
            val
        };
        out.insert(key.to_owned(), final_val);
    }

    Ok(out)
}

fn consume_dotenv_trailing(
    content: &str,
    i: &mut usize,
    line_no: &mut usize,
    entry_line: usize,
    quote_kind: &str,
) -> Result<(), ComposeError> {
    let bytes = content.as_bytes();
    let rest_start = *i;
    while *i < bytes.len() && bytes[*i] != b'\n' && bytes[*i] != b'\r' {
        *i += 1;
    }
    let trailing = content[rest_start..*i].trim();
    if !trailing.is_empty() && !trailing.starts_with('#') {
        return Err(ComposeError::InvalidDotenv {
            line: entry_line,
            message: format!("unexpected characters after closing {quote_kind} quote"),
        });
    }
    if *i < bytes.len() && bytes[*i] == b'\r' {
        *i += 1;
    }
    if *i < bytes.len() && bytes[*i] == b'\n' {
        *i += 1;
        *line_no += 1;
    }
    Ok(())
}

/// Validates a POSIX/Compose environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
pub(crate) fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Performs single-pass Docker Compose variable interpolation on `input`.
///
/// Supports `$$`, `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:+alt}`,
/// `${VAR+alt}`, `${VAR:?err}`, and `${VAR?err}`. Values fetched from `env` are inserted
/// verbatim without re-interpolation. Unset variables referenced without a default emit a
/// non-blocking `unset_variable` warning diagnostic.
pub(crate) fn interpolate_str(
    input: &str,
    env: &BTreeMap<String, String>,
    path: &str,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<String, ComposeError> {
    let mut seen_unset = BTreeSet::new();
    let out = interpolate_depth(input, env, path, 0, &mut seen_unset, diags)?;
    if out.len() > MAX_INTERPOLATED_BYTES {
        return Err(ComposeError::LimitExceeded(format!(
            "scalar value at {path} exceeds maximum size of {MAX_INTERPOLATED_BYTES} bytes"
        )));
    }
    budget.charge(out.len(), path)?;
    Ok(out)
}

fn interpolate_depth(
    input: &str,
    env: &BTreeMap<String, String>,
    path: &str,
    depth: usize,
    seen_unset: &mut BTreeSet<String>,
    diags: &mut DiagSink,
) -> Result<String, ComposeError> {
    if depth > MAX_INTERP_DEPTH {
        return Err(ComposeError::LimitExceeded(format!(
            "variable interpolation nesting at {path} exceeds limit ({MAX_INTERP_DEPTH})"
        )));
    }
    if !input.contains('$') {
        if input.len() > MAX_INTERPOLATED_BYTES {
            return Err(ComposeError::LimitExceeded(format!(
                "scalar value at {path} exceeds maximum size of {MAX_INTERPOLATED_BYTES} bytes"
            )));
        }
        return Ok(input.to_owned());
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len().min(MAX_INTERPOLATED_BYTES));
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'$' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'$' {
                i += 1;
            }
            push_bounded(&mut out, &input[start..i], path)?;
            continue;
        }

        // Handle `$$` -> literal `$`.
        if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            push_bounded(&mut out, "$", path)?;
            i += 2;
            continue;
        }

        // Handle `${...}`.
        if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            let (inner, next_idx) = find_braced_expr(input, i + 2, path)?;
            let expanded = eval_braced_expr(inner, env, path, depth, seen_unset, diags)?;
            push_bounded(&mut out, &expanded, path)?;
            i = next_idx;
            continue;
        }

        // Handle `$VAR`.
        if i + 1 < bytes.len() && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
            let name_start = i + 1;
            let mut end = name_start + 1;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let name = &input[name_start..end];
            if let Some(val) = env.get(name) {
                push_bounded(&mut out, val, path)?;
            } else if seen_unset.insert(name.to_owned()) {
                diags.push(Diagnostic::warning(
                    path,
                    "unset_variable",
                    format!("variable `{name}` is not set; defaulting to empty string"),
                    Some(format!(
                        "Set `{name}` in `.env` or use `${{{name}:-default}}`."
                    )),
                ));
            }
            i = end;
            continue;
        }

        // Bare `$` not followed by an identifier or `{`: preserve verbatim.
        push_bounded(&mut out, "$", path)?;
        i += 1;
    }

    Ok(out)
}

fn push_bounded(out: &mut String, s: &str, path: &str) -> Result<(), ComposeError> {
    if out.len().saturating_add(s.len()) > MAX_INTERPOLATED_BYTES {
        return Err(ComposeError::LimitExceeded(format!(
            "interpolated value at {path} exceeds maximum size of {MAX_INTERPOLATED_BYTES} bytes"
        )));
    }
    out.push_str(s);
    Ok(())
}

fn find_braced_expr<'a>(
    input: &'a str,
    start: usize,
    path: &str,
) -> Result<(&'a str, usize), ComposeError> {
    let bytes = input.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            i += 2;
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return Ok((&input[start..i], i + 1));
            }
        }
        i += 1;
    }
    Err(ComposeError::Yaml(format!(
        "unterminated variable interpolation `${{...` at {path}"
    )))
}

fn eval_braced_expr(
    inner: &str,
    env: &BTreeMap<String, String>,
    path: &str,
    depth: usize,
    seen_unset: &mut BTreeSet<String>,
    diags: &mut DiagSink,
) -> Result<String, ComposeError> {
    let bytes = inner.as_bytes();
    let mut name_end = 0usize;
    while name_end < bytes.len()
        && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
    {
        name_end += 1;
    }
    let var = &inner[..name_end];
    if !is_valid_env_name(var) {
        return Err(ComposeError::Yaml(format!(
            "invalid variable name in `${{{inner}}}` at {path}"
        )));
    }

    let rest = &inner[name_end..];
    if rest.is_empty() {
        if let Some(v) = env.get(var) {
            return Ok(v.clone());
        }
        if seen_unset.insert(var.to_owned()) {
            diags.push(Diagnostic::warning(
                path,
                "unset_variable",
                format!("variable `{var}` is not set; defaulting to empty string"),
                Some(format!(
                    "Set `{var}` in `.env` or use `${{{var}:-default}}`."
                )),
            ));
        }
        return Ok(String::new());
    }

    let (op, arg) = if let Some(a) = rest.strip_prefix(":-") {
        (":-", a)
    } else if let Some(a) = rest.strip_prefix('-') {
        ("-", a)
    } else if let Some(a) = rest.strip_prefix(":+") {
        (":+", a)
    } else if let Some(a) = rest.strip_prefix('+') {
        ("+", a)
    } else if let Some(a) = rest.strip_prefix(":?") {
        (":?", a)
    } else if let Some(a) = rest.strip_prefix('?') {
        ("?", a)
    } else {
        return Err(ComposeError::Yaml(format!(
            "unsupported interpolation operator in `${{{inner}}}` at {path}"
        )));
    };

    let val = env.get(var);
    let is_set = val.is_some();
    let is_non_empty = val.is_some_and(|v| !v.is_empty());

    match op {
        ":-" => {
            if is_non_empty {
                Ok(val.cloned().unwrap_or_default())
            } else {
                interpolate_depth(arg, env, path, depth + 1, seen_unset, diags)
            }
        }
        "-" => {
            if is_set {
                Ok(val.cloned().unwrap_or_default())
            } else {
                interpolate_depth(arg, env, path, depth + 1, seen_unset, diags)
            }
        }
        ":+" => {
            if is_non_empty {
                interpolate_depth(arg, env, path, depth + 1, seen_unset, diags)
            } else {
                Ok(String::new())
            }
        }
        "+" => {
            if is_set {
                interpolate_depth(arg, env, path, depth + 1, seen_unset, diags)
            } else {
                Ok(String::new())
            }
        }
        ":?" => {
            if is_non_empty {
                Ok(val.cloned().unwrap_or_default())
            } else {
                let msg = if arg.is_empty() {
                    "required variable is unset or empty".to_owned()
                } else {
                    interpolate_depth(arg, env, path, depth + 1, seen_unset, diags)?
                };
                Err(ComposeError::MissingVariable {
                    path: path.to_owned(),
                    var: var.to_owned(),
                    message: msg,
                })
            }
        }
        "?" => {
            if is_set {
                Ok(val.cloned().unwrap_or_default())
            } else {
                let msg = if arg.is_empty() {
                    "required variable is unset".to_owned()
                } else {
                    interpolate_depth(arg, env, path, depth + 1, seen_unset, diags)?
                };
                Err(ComposeError::MissingVariable {
                    path: path.to_owned(),
                    var: var.to_owned(),
                    message: msg,
                })
            }
        }
        _ => unreachable!(),
    }
}
