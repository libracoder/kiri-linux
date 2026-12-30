use serde::Serialize;

use crate::state::{MAX_EVENT_LINE_BYTES, MAX_EVENT_LOG_LINES};

pub(crate) fn sanitize_logs(lines: &[String]) -> Vec<String> {
    let start = lines.len().saturating_sub(MAX_EVENT_LOG_LINES);
    lines[start..]
        .iter()
        .map(|l| sanitize_diagnostic_line(l))
        .collect()
}

/// Best-effort defense-in-depth sanitizer for container diagnostic log lines and errors.
/// Strips ANSI escape sequences and control characters, redacts common credential patterns
/// in O(1) stack space, and truncates to `MAX_EVENT_LINE_BYTES` at a UTF-8 char boundary.
pub(crate) fn sanitize_diagnostic_line(raw: &str) -> String {
    const MAX_REDACTION_SCAN_BYTES: usize = 8 * 1024;
    let mut cleaned = String::with_capacity(raw.len().min(MAX_EVENT_LINE_BYTES * 2));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        // Strip ANSI CSI escape sequences such as `\x1b[31m`.
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if ch.is_control() || ch.is_whitespace() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
        if cleaned.len() >= MAX_REDACTION_SCAN_BYTES {
            break;
        }
    }
    let redacted = redact_secret_patterns(&cleaned);
    truncate_utf8_bytes(&redacted, MAX_EVENT_LINE_BYTES)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn is_sensitive_key(raw: &str) -> bool {
    let trimmed = raw
        .trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '\\' | '-' | '{' | '}' | '[' | ']' | '(' | ')' | ',' | ':' | ';'
            )
        })
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.contains("password")
        || trimmed.contains("passwd")
        || trimmed.contains("passphrase")
        || trimmed.contains("secret")
        || trimmed.contains("token")
        || trimmed.contains("api_key")
        || trimmed.contains("apikey")
        || trimmed.contains("api-key")
        || trimmed.contains("auth_key")
        || trimmed.contains("auth-key")
        || trimmed.contains("credential")
        || trimmed.contains("private_key")
        || trimmed.contains("private-key")
        || trimmed.contains("access_key")
        || trimmed.contains("access-key")
        || trimmed.ends_with("_pass")
        || trimmed.ends_with("-pass")
        || trimmed == "pass"
        || trimmed == "pwd"
        || trimmed.ends_with("_pwd")
        || trimmed.ends_with("-pwd")
        || trimmed == "authorization"
        || trimmed == "proxy-authorization"
        || trimmed == "cookie"
        || trimmed == "set-cookie"
        || trimmed == "auth"
}

fn is_auth_scheme(raw: &str) -> bool {
    matches!(
        raw.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '\\'))
            .to_ascii_lowercase()
            .as_str(),
        "bearer" | "basic" | "token" | "digest"
    )
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let authority_start = scheme_pos + 3;
        out.push_str(&rest[..authority_start]);
        let after = &rest[authority_start..];
        let token_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}'))
            .unwrap_or(after.len());
        let url_body = &after[..token_end];
        let authority_end = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
        let authority = &url_body[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&url_body[at_pos + 1..]);
        } else if let Some(at_pos) = url_body.rfind('@')
            && !url_body[..at_pos].contains('?')
            && url_body[..at_pos].contains(':')
        {
            // Also handles raw `/` or `#` inside URL passwords (`postgres://user:p/secret@host/db`).
            out.push_str("[REDACTED]@");
            out.push_str(&url_body[at_pos + 1..]);
        } else {
            out.push_str(url_body);
        }
        rest = &after[token_end..];
    }
    out.push_str(rest);
    out
}

/// Scans an optional `(` / `{` / `[` delimited or quote-delimited secret value iteratively
/// (strictly O(1) stack space) and emits `[REDACTED]` into `out`.
fn consume_and_redact_value(
    s: &str,
    mut start: usize,
    out: &mut String,
    structured_ctx: bool,
) -> usize {
    let bytes = s.as_bytes();
    if start >= bytes.len() {
        return start;
    }

    // Iteratively peel leading auth-scheme keywords (e.g. `Bearer`, `Basic`, `Token`, `Digest`)
    // without recursion so untrusted input cannot trigger stack overflow.
    loop {
        if start >= bytes.len() {
            return start;
        }
        if is_key_char(bytes[start]) {
            let mut word_end = start;
            while word_end < bytes.len() && is_key_char(bytes[word_end]) {
                word_end += 1;
            }
            let word = &s[start..word_end];
            if is_auth_scheme(word) {
                let mut ws_end = word_end;
                while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
                    ws_end += 1;
                }
                if ws_end > word_end && ws_end < bytes.len() {
                    out.push_str(word);
                    out.push_str(&s[word_end..ws_end]);
                    // For `Digest ...` header parameters, redact the remainder of the header.
                    if word.eq_ignore_ascii_case("digest") {
                        out.push_str("[REDACTED]");
                        return bytes.len();
                    }
                    start = ws_end;
                    continue;
                }
            }
        }
        break;
    }

    if start >= bytes.len() {
        return start;
    }

    // 1. Escaped quotes with 1+ backslashes (e.g. `\"...\"` or `\\\"...\\\"`, including escaped
    //    quotes inside the value and unterminated strings).
    if bytes[start] == b'\\' {
        let mut bs = 0usize;
        while start + bs < bytes.len() && bytes[start + bs] == b'\\' {
            bs += 1;
        }
        if start + bs < bytes.len() && bytes[start + bs] == b'"' {
            let open_delim = &s[start..start + bs + 1];
            let mut k = start + bs + 1;
            while k < bytes.len() {
                if bytes[k] == b'\\' {
                    let mut run = 0usize;
                    while k + run < bytes.len() && bytes[k + run] == b'\\' {
                        run += 1;
                    }
                    if k + run < bytes.len() && bytes[k + run] == b'"' {
                        if run == bs {
                            out.push_str(open_delim);
                            out.push_str("[REDACTED]");
                            out.push_str(open_delim);
                            return k + run + 1;
                        }
                        k += run + 1;
                        continue;
                    }
                    k += run;
                    continue;
                }
                k += 1;
            }
            out.push_str(open_delim);
            out.push_str("[REDACTED]");
            return bytes.len();
        }
    }

    // 2. Standard quoted strings (`"..."`, `'...'`, `` `...` ``), including doubled quotes
    //    (`'it''secret'`), trailing glued tokens (`""secret`), and unterminated quotes.
    if matches!(bytes[start], b'"' | b'\'' | b'`') {
        let quote = bytes[start];
        let mut k = start + 1;
        let mut escaped = false;
        while k < bytes.len() {
            if escaped {
                escaped = false;
            } else if bytes[k] == b'\\' {
                escaped = true;
            } else if bytes[k] == quote {
                let next = k + 1;
                if next < bytes.len()
                    && !bytes[next].is_ascii_whitespace()
                    && !matches!(bytes[next], b',' | b'}' | b']' | b')' | b';' | b'&')
                {
                    // Continue consuming glued/doubled-quote suffix (`'it''x'`, `""x`).
                    k = next;
                    continue;
                }
                out.push(quote as char);
                out.push_str("[REDACTED]");
                out.push(quote as char);
                return next;
            }
            k += 1;
        }
        out.push(quote as char);
        out.push_str("[REDACTED]");
        return bytes.len();
    }

    // 3. Nested structured values (`[...]`, `{...}`, `$(...)`, `(...)`) consumed iteratively.
    let bracket_start =
        if bytes[start] == b'$' && start + 1 < bytes.len() && bytes[start + 1] == b'(' {
            Some((start + 1, b'(', b')'))
        } else if bytes[start] == b'[' {
            Some((start, b'[', b']'))
        } else if bytes[start] == b'{' {
            Some((start, b'{', b'}'))
        } else if bytes[start] == b'(' {
            Some((start, b'(', b')'))
        } else {
            None
        };
    if let Some((b_idx, open_b, close_b)) = bracket_start {
        let mut depth = 1usize;
        let mut k = b_idx + 1;
        let mut in_quote: Option<u8> = None;
        let mut escaped = false;
        while k < bytes.len() && depth > 0 {
            let b = bytes[k];
            if let Some(q) = in_quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    in_quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_quote = Some(b);
            } else if b == open_b {
                depth += 1;
            } else if b == close_b {
                depth -= 1;
            }
            k += 1;
        }
        out.push_str("[REDACTED]");
        return k;
    }

    // 4. Unquoted scalar value: in structured JSON/dict contexts stop at `,` / `}` / `]`, while
    //    in bare `key=val` tokens keep `,` / `;` / `)` inside the value so `password=abc,secret`
    //    and `password=)secret` are redacted in full.
    let end = s[start..]
        .find(|c: char| {
            c.is_whitespace()
                || if structured_ctx {
                    matches!(c, '&' | ',' | '}' | ']' | ')' | ';' | '"' | '\'' | '\\')
                } else {
                    matches!(c, '&' | '}' | ']' | '"' | '\'' | '\\')
                }
        })
        .map_or(bytes.len(), |rel| start + rel);
    out.push_str("[REDACTED]");
    end
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Scans an optional separator (`=`, `:`, `=>`, `:=`, `: =>`) starting at `s[pos..]`.
/// Returns the byte index after the separator and any trailing whitespace, if present.
fn consume_key_value_separator(s: &str, mut j: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j >= bytes.len() {
        return None;
    }
    let mut consumed = false;
    if bytes[j] == b':' {
        j += 1;
        consumed = true;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b'=' {
            j += 1;
            if j < bytes.len() && bytes[j] == b'>' {
                j += 1;
            }
        }
    } else if bytes[j] == b'=' {
        j += 1;
        consumed = true;
        if j < bytes.len() && bytes[j] == b'>' {
            j += 1;
        }
    }
    if !consumed {
        return None;
    }
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    Some(j)
}

fn redact_secret_patterns(input: &str) -> String {
    const MAX_QUOTED_KEY_BYTES: usize = 256;
    let s = redact_url_credentials(input);
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;

    while i < bytes.len() {
        // 1. Escaped-JSON key with 1..=15 backslashes (`\"key\"` or `\\\"key\\\"`).
        //    Always advances past the full backslash run on mismatch so worst-case time is O(N).
        if bytes[i] == b'\\' {
            let mut bs = 0usize;
            while i + bs < bytes.len() && bytes[i + bs] == b'\\' {
                bs += 1;
            }
            if bs <= 15 && i + bs < bytes.len() && bytes[i + bs] == b'"' {
                let key_start = i + bs + 1;
                let scan_limit = (key_start + MAX_QUOTED_KEY_BYTES).min(bytes.len());
                let mut k = key_start;
                let mut found_end = None;
                while k < scan_limit {
                    if bytes[k] == b'\\' {
                        let mut run = 0usize;
                        while k + run < bytes.len() && bytes[k + run] == b'\\' {
                            run += 1;
                        }
                        if run == bs && k + run < bytes.len() && bytes[k + run] == b'"' {
                            found_end = Some((k, k + run + 1));
                            break;
                        }
                        k += run;
                        continue;
                    }
                    k += 1;
                }
                if let Some((key_end, after_key)) = found_end {
                    let key = &s[key_start..key_end];
                    if is_sensitive_key(key)
                        && let Some(val_start) = consume_key_value_separator(&s, after_key)
                    {
                        out.push_str(&s[i..val_start]);
                        i = consume_and_redact_value(&s, val_start, &mut out, true);
                        continue;
                    }
                }
            }
            out.push_str(&s[i..i + bs]);
            i += bs;
            continue;
        }

        // 2. Quoted key (`"key"`, `'key'`, or `` `key` ``) followed by `:`, `=`, `=>`, or `:=`.
        //    Key search is bounded to MAX_QUOTED_KEY_BYTES so worst-case time is strictly O(N).
        if matches!(bytes[i], b'"' | b'\'' | b'`') {
            let q = bytes[i];
            let key_start = i + 1;
            let scan_limit = (key_start + MAX_QUOTED_KEY_BYTES).min(bytes.len());
            if let Some(rel_end) = bytes[key_start..scan_limit].iter().position(|&b| b == q) {
                let key_end = key_start + rel_end;
                let key = &s[key_start..key_end];
                if is_sensitive_key(key)
                    && let Some(val_start) = consume_key_value_separator(&s, key_end + 1)
                {
                    out.push_str(&s[i..val_start]);
                    i = consume_and_redact_value(&s, val_start, &mut out, true);
                    continue;
                }
            }
        }

        // 3. Bare identifier, CLI flag, auth scheme, or known secret prefix at a word boundary.
        let at_boundary = i == 0 || !is_key_char(bytes[i - 1]);
        if at_boundary && is_key_char(bytes[i]) {
            let mut end = i;
            while end < bytes.len() && is_key_char(bytes[end]) {
                end += 1;
            }
            let word = &s[i..end];
            let lower = word.to_ascii_lowercase();

            // Known standalone token prefixes (sk-, ghp_, github_pat_, xoxb-).
            if lower.starts_with("sk-")
                || lower.starts_with("ghp_")
                || lower.starts_with("github_pat_")
                || lower.starts_with("xoxb-")
            {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }

            // Key followed by separator (`=`, `:`, `=>`, `:=`), braces (`AuthToken{secret}`),
            // or whitespace value (`--password "two words"`, `passwd secret`).
            if is_sensitive_key(word) {
                if let Some(val_start) = consume_key_value_separator(&s, end) {
                    out.push_str(&s[i..val_start]);
                    if matches!(
                        lower.as_str(),
                        "cookie" | "set-cookie" | "authorization" | "proxy-authorization"
                    ) && val_start < bytes.len()
                        && !is_auth_scheme(
                            s[val_start..]
                                .split(|c: char| c.is_whitespace() || c == ':')
                                .next()
                                .unwrap_or(""),
                        )
                    {
                        out.push_str("[REDACTED]");
                        i = bytes.len();
                    } else {
                        i = consume_and_redact_value(&s, val_start, &mut out, false);
                    }
                    continue;
                }
                if end < bytes.len() && matches!(bytes[end], b'{' | b'[' | b'(') {
                    out.push_str(word);
                    i = consume_and_redact_value(&s, end, &mut out, true);
                    continue;
                }
                let mut j = end;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if (word.starts_with('-') || matches!(lower.as_str(), "passwd" | "password"))
                    && j > end
                    && j < bytes.len()
                {
                    out.push_str(&s[i..j]);
                    i = consume_and_redact_value(&s, j, &mut out, false);
                    continue;
                }
            }

            // Auth scheme followed by `:` or whitespace + credential (`Bearer  x`, `Token x`).
            if is_auth_scheme(word) {
                let mut j = end;
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    out.push_str(&s[i..j]);
                    i = consume_and_redact_value(&s, j, &mut out, false);
                    continue;
                }
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j > end && j < bytes.len() {
                    out.push_str(&s[i..j]);
                    if lower == "digest" {
                        out.push_str("[REDACTED]");
                        i = bytes.len();
                    } else {
                        i = consume_and_redact_value(&s, j, &mut out, false);
                    }
                    continue;
                }
            }

            out.push_str(word);
            i = end;
            continue;
        }

        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn command_fingerprint<T: Serialize>(tag: &str, payload: &T) -> String {
    let json = serde_json::to_string(payload).unwrap_or_default();
    let mut bytes = Vec::with_capacity(tag.len() + 1 + json.len());
    bytes.extend_from_slice(tag.as_bytes());
    bytes.push(b':');
    bytes.extend_from_slice(json.as_bytes());
    let digest = sha256_bytes(&bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Pure, dependency-free FIPS 180-4 SHA-256 for deterministic command fingerprinting.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
