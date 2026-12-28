use std::collections::BTreeMap;

use crate::diagnostic::ComposeError;

/// Maximum `.env` file size accepted (256 KiB).
pub const MAX_DOTENV_BYTES: usize = 256 * 1024;

/// Maximum expanded output bytes for a single interpolated YAML scalar (64 KiB).
pub const MAX_INTERPOLATED_BYTES: usize = 64 * 1024;

/// Maximum nested `${A:-${B:-c}}` interpolation depth.
const MAX_INTERP_DEPTH: usize = 8;

/// Parses a `.env` file into a deterministic `BTreeMap`.
///
/// Supports `#` comments, optional `export ` prefix, unquoted values (with trailing `#` comment
/// stripping after whitespace), single-quoted raw strings, and double-quoted strings with
/// standard escapes (`\n`, `\r`, `\t`, `\"`, `\\`, `\$`). Rejects NUL bytes and invalid keys.
pub fn parse_dotenv(content: &str) -> Result<BTreeMap<String, String>, ComposeError> {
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
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map_or(trimmed, str::trim_start);

        let Some((raw_key, raw_val)) = body.split_once('=') else {
            return Err(ComposeError::InvalidDotenv {
                line: line_no,
                message: "expected KEY=VALUE assignment".to_owned(),
            });
        };
        let key = raw_key.trim();
        if !is_valid_env_name(key) {
            return Err(ComposeError::InvalidDotenv {
                line: line_no,
                message: format!("invalid variable name {key:?}"),
            });
        }
        let val = parse_dotenv_value(raw_val.trim_start(), line_no)?;
        out.insert(key.to_owned(), val);
    }
    Ok(out)
}

fn parse_dotenv_value(raw: &str, line: usize) -> Result<String, ComposeError> {
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some(end) = rest.find('\'') else {
            return Err(ComposeError::InvalidDotenv {
                line,
                message: "unterminated single-quoted value".to_owned(),
            });
        };
        let trailing = rest[end + 1..].trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(ComposeError::InvalidDotenv {
                line,
                message: "unexpected characters after closing single quote".to_owned(),
            });
        }
        return Ok(rest[..end].to_owned());
    }

    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    let Some(esc) = chars.next() else {
                        return Err(ComposeError::InvalidDotenv {
                            line,
                            message: "trailing backslash in double-quoted value".to_owned(),
                        });
                    };
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '$' => out.push('$'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
                other => out.push(other),
            }
        }
        if !closed {
            return Err(ComposeError::InvalidDotenv {
                line,
                message: "unterminated double-quoted value".to_owned(),
            });
        }
        let trailing = chars.as_str().trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(ComposeError::InvalidDotenv {
                line,
                message: "unexpected characters after closing double quote".to_owned(),
            });
        }
        return Ok(out);
    }

    // Unquoted value: strip `# comment` only when preceded by whitespace.
    let mut prev_ws = false;
    for (idx, c) in raw.char_indices() {
        if c == '#' && prev_ws {
            return Ok(raw[..idx].trim_end().to_owned());
        }
        prev_ws = c.is_whitespace();
    }
    Ok(raw.trim_end().to_owned())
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
/// verbatim without re-interpolation.
pub(crate) fn interpolate_str(
    input: &str,
    env: &BTreeMap<String, String>,
    path: &str,
) -> Result<String, ComposeError> {
    interpolate_depth(input, env, path, 0)
}

fn interpolate_depth(
    input: &str,
    env: &BTreeMap<String, String>,
    path: &str,
    depth: usize,
) -> Result<String, ComposeError> {
    if depth > MAX_INTERP_DEPTH {
        return Err(ComposeError::LimitExceeded(format!(
            "variable interpolation nesting at {path} exceeds limit ({MAX_INTERP_DEPTH})"
        )));
    }
    if !input.contains('$') {
        return Ok(input.to_owned());
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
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
            let expanded = eval_braced_expr(inner, env, path, depth)?;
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
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            depth += 1;
            i += 2;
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
        return Ok(env.get(var).cloned().unwrap_or_default());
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
                interpolate_depth(arg, env, path, depth + 1)
            }
        }
        "-" => {
            if is_set {
                Ok(val.cloned().unwrap_or_default())
            } else {
                interpolate_depth(arg, env, path, depth + 1)
            }
        }
        ":+" => {
            if is_non_empty {
                interpolate_depth(arg, env, path, depth + 1)
            } else {
                Ok(String::new())
            }
        }
        "+" => {
            if is_set {
                interpolate_depth(arg, env, path, depth + 1)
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
                    interpolate_depth(arg, env, path, depth + 1)?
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
                    interpolate_depth(arg, env, path, depth + 1)?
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
