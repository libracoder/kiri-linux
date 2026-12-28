use kiri_stacks_proto::{GpuVendor, SpreadStrategy};

/// Parses a Docker Compose duration string (e.g. `30s`, `1.5s`, `1m30s`, `500ms`, `2h`, `0ms`,
/// or plain seconds) into whole seconds (non-zero sub-second values round up to 1s).
/// Rejects negative or `+`-prefixed durations.
pub(crate) fn parse_duration_secs(raw: &str, allow_zero: bool) -> Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return Err(format!("invalid duration {raw:?}"));
    }

    // Plain integer seconds (digits only).
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let plain: u32 = s
            .parse()
            .map_err(|_| format!("duration {raw:?} exceeds u32 seconds"))?;
        if plain == 0 && !allow_zero {
            return Err("duration must be positive".to_owned());
        }
        return Ok(plain);
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ns: u128 = 0;

    while i < bytes.len() {
        let num_start = i;
        let mut saw_dot = false;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            if bytes[i] == b'.' {
                if saw_dot {
                    return Err(format!("invalid duration decimal in {raw:?}"));
                }
                saw_dot = true;
            }
            i += 1;
        }
        let num_str = &s[num_start..i];
        if num_str.is_empty() || num_str == "." {
            return Err(format!("invalid duration {raw:?}"));
        }

        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ns: u128 = match unit {
            "ns" => 1,
            "us" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            _ => return Err(format!("unsupported duration unit {unit:?} in {raw:?}")),
        };

        let part =
            scale_decimal_u128(num_str, mult_ns).map_err(|e| format!("{e} in duration {raw:?}"))?;
        total_ns = total_ns
            .checked_add(part)
            .ok_or_else(|| format!("duration overflow in {raw:?}"))?;
    }

    if total_ns == 0 {
        if allow_zero {
            return Ok(0);
        }
        return Err("duration must be positive".to_owned());
    }
    let secs = total_ns.div_ceil(1_000_000_000);
    u32::try_from(secs).map_err(|_| format!("duration {raw:?} exceeds u32 seconds"))
}

/// Exact decimal scaling: computes `ceil(decimal * scale)` in `u128` without floating-point error.
fn scale_decimal_u128(num_str: &str, scale: u128) -> Result<u128, String> {
    let (whole_str, frac_str) = match num_str.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() && f.is_empty() {
                return Err("empty decimal".to_owned());
            }
            (w, f)
        }
        None => (num_str, ""),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid digits".to_owned());
    }
    let whole: u128 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse()
            .map_err(|_| "number overflow".to_owned())?
    };
    let mut total = whole
        .checked_mul(scale)
        .ok_or_else(|| "value overflow".to_owned())?;

    if !frac_str.is_empty() {
        // Compute ceil(frac * scale / 10^len) using at most 18 fractional digits.
        let mut frac_num: u128 = 0;
        let mut denom: u128 = 1;
        let mut extra_nonzero = false;
        for b in frac_str.bytes() {
            let d = u128::from(b - b'0');
            if denom <= 1_000_000_000_000_000_000 {
                frac_num = frac_num * 10 + d;
                denom *= 10;
            } else if d > 0 {
                extra_nonzero = true;
            }
        }
        let numer = frac_num
            .checked_mul(scale)
            .ok_or_else(|| "fractional overflow".to_owned())?;
        let mut frac_scaled = numer / denom;
        if numer % denom != 0 || extra_nonzero {
            frac_scaled = frac_scaled
                .checked_add(1)
                .ok_or_else(|| "fractional overflow".to_owned())?;
        }
        total = total
            .checked_add(frac_scaled)
            .ok_or_else(|| "value overflow".to_owned())?;
    }
    Ok(total)
}

/// Parses a Compose CPU reservation (`"0.5"`, `".5"`, `"2"`, `"250m"`) into exact millicores
/// without float rounding error.
pub(crate) fn parse_cpu_millicores(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return Err(format!("invalid CPU value {raw:?}"));
    }
    if let Some(milli) = s.strip_suffix('m') {
        if milli.is_empty() || !milli.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid millicore CPU value {raw:?}"));
        }
        let v: u32 = milli
            .parse()
            .map_err(|_| format!("invalid millicore CPU value {raw:?}"))?;
        if v == 0 {
            return Err("CPU reservation must be positive".to_owned());
        }
        return Ok(v);
    }
    if s == "." || s.matches('.').count() > 1 {
        return Err(format!("invalid CPU decimal {raw:?}"));
    }
    let total = scale_decimal_u128(s, 1000).map_err(|e| format!("{e} in CPU value {raw:?}"))?;
    if total == 0 {
        return Err("CPU reservation must be positive".to_owned());
    }
    u32::try_from(total).map_err(|_| format!("CPU value {raw:?} exceeds u32 millicores"))
}

/// Parses a Compose memory string (`512M`, `1.5G`, `512Mi`, `1024k`, `1048576b`) into MiB
/// (rounding up non-zero sub-MiB values to 1 MiB).
pub(crate) fn parse_memory_mib(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return Err(format!("invalid memory value {raw:?}"));
    }
    let mut split = 0usize;
    let mut saw_dot = false;
    for (idx, ch) in s.char_indices() {
        if ch.is_ascii_digit() {
            split = idx + 1;
        } else if ch == '.' && !saw_dot {
            saw_dot = true;
            split = idx + 1;
        } else {
            break;
        }
    }
    let num_str = &s[..split];
    if num_str.is_empty() || num_str == "." {
        return Err(format!("invalid memory value {raw:?}"));
    }
    let unit = s[split..].trim().to_ascii_lowercase();
    let unit_bytes: u128 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "ki" | "kib" => 1024,
        "m" | "mb" | "mi" | "mib" => 1024 * 1024,
        "g" | "gb" | "gi" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "ti" | "tib" => 1024u128 * 1024 * 1024 * 1024,
        _ => return Err(format!("unsupported memory unit {unit:?} in {raw:?}")),
    };
    let bytes = scale_decimal_u128(num_str, unit_bytes)
        .map_err(|e| format!("{e} in memory value {raw:?}"))?;
    if bytes == 0 {
        return Err("memory reservation must be positive".to_owned());
    }
    let mib = bytes.div_ceil(1024 * 1024);
    u64::try_from(mib).map_err(|_| format!("memory value {raw:?} exceeds u64 MiB"))
}

/// Splits a POSIX-style shell command string into argv words.
pub(crate) fn split_shell_words(raw: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = raw.chars();

    while let Some(c) = chars.next() {
        if c == '\0' {
            return Err("command must not contain NUL bytes".to_owned());
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                current.push(c);
            }
            continue;
        }
        if in_double {
            match c {
                '"' => in_double = false,
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err("trailing backslash in double-quoted string".to_owned());
                    };
                    if matches!(next, '"' | '\\' | '$' | '`') {
                        current.push(next);
                    } else {
                        current.push('\\');
                        current.push(next);
                    }
                }
                other => current.push(other),
            }
            continue;
        }

        match c {
            '\'' => {
                in_single = true;
                in_word = true;
            }
            '"' => {
                in_double = true;
                in_word = true;
            }
            '\\' => {
                let Some(next) = chars.next() else {
                    return Err("trailing backslash in command".to_owned());
                };
                if next == '\n' {
                    continue;
                }
                current.push(next);
                in_word = true;
            }
            ch if ch.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            other => {
                current.push(other);
                in_word = true;
            }
        }
    }

    if in_single || in_double {
        return Err("unterminated quote in command string".to_owned());
    }
    if in_word {
        words.push(current);
    }
    Ok(words)
}

/// Parsed Compose port entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedPort {
    pub(crate) container_port: u16,
    pub(crate) has_host_publish: bool,
    pub(crate) is_udp: bool,
}

pub(crate) fn validate_single_port(s: &str, raw: &str, label: &str) -> Result<u16, String> {
    if s.contains('-') {
        return Err(format!(
            "port range {raw:?} is not supported; declare individual ports"
        ));
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} in {raw:?}"));
    }
    let port: u16 = s
        .parse()
        .map_err(|_| format!("invalid {label} in {raw:?}"))?;
    if port == 0 {
        return Err(format!("{label} must be non-zero in {raw:?}"));
    }
    Ok(port)
}

/// Parses a Compose short-syntax `ports:` entry (`"8080"`, `"8080:80"`, `"127.0.0.1:8080:80/tcp"`,
/// `"[::1]:8080:80/tcp"`). Rejects port ranges and malformed host ports.
pub(crate) fn parse_short_port(raw: &str) -> Result<ParsedPort, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("port entry must not be empty".to_owned());
    }
    let (body, proto) = match s.rsplit_once('/') {
        Some((b, p)) => (b, p.to_ascii_lowercase()),
        None => (s, "tcp".to_owned()),
    };
    let is_udp = match proto.as_str() {
        "tcp" => false,
        "udp" => true,
        _ => return Err(format!("unsupported port protocol {proto:?} in {raw:?}")),
    };

    // Handle bracketed IPv6 host prefix `[...]:`.
    let (has_ipv6_host, remainder) = if let Some(rest) = body.strip_prefix('[') {
        let Some((ipv6_host, after_bracket)) = rest.split_once("]:") else {
            return Err(format!("invalid IPv6 port syntax {raw:?}"));
        };
        if ipv6_host.trim().is_empty() {
            return Err(format!("empty IPv6 host in {raw:?}"));
        }
        (true, after_bracket)
    } else {
        (false, body)
    };

    let parts: Vec<&str> = remainder.split(':').collect();
    let (container_str, host_port_opt, has_host_publish) = if has_ipv6_host {
        match parts.as_slice() {
            [host_port, container] => {
                let hp = if host_port.is_empty() {
                    None
                } else {
                    Some(*host_port)
                };
                (*container, hp, true)
            }
            _ => {
                return Err(format!(
                    "IPv6 host port mapping {raw:?} requires `[ip]:host_port:container_port`"
                ));
            }
        }
    } else {
        match parts.as_slice() {
            [container] => (*container, None, false),
            [host_port, container] => {
                let hp = if host_port.is_empty() {
                    None
                } else {
                    Some(*host_port)
                };
                (*container, hp, true)
            }
            [host_ip, host_port, container] => {
                if host_ip.trim().is_empty() {
                    return Err(format!("empty host IP in {raw:?}"));
                }
                let hp = if host_port.is_empty() {
                    None
                } else {
                    Some(*host_port)
                };
                (*container, hp, true)
            }
            _ => return Err(format!("invalid port specification {raw:?}")),
        }
    };

    if let Some(hp) = host_port_opt {
        validate_single_port(hp, raw, "host port")?;
    }
    let container_port = validate_single_port(container_str, raw, "container port")?;

    Ok(ParsedPort {
        container_port,
        has_host_publish,
        is_udp,
    })
}

/// Parses a Compose `expose:` entry (`"8080"`, `"8080/tcp"`).
pub(crate) fn parse_expose_port(raw: &str) -> Result<(u16, bool), String> {
    let s = raw.trim();
    let (port_str, proto) = match s.rsplit_once('/') {
        Some((p, pr)) => (p, pr.to_ascii_lowercase()),
        None => (s, "tcp".to_owned()),
    };
    let is_udp = match proto.as_str() {
        "tcp" => false,
        "udp" => true,
        _ => return Err(format!("unsupported expose protocol {proto:?} in {raw:?}")),
    };
    let port = validate_single_port(port_str, raw, "exposed port")?;
    Ok((port, is_udp))
}

/// Parses a Compose `platform:` string (`linux/amd64`, `linux/arm64`, `linux/arm64/v8`) into a
/// normalized Kiri Stacks architecture token (`amd64`, `arm64`).
pub(crate) fn parse_platform_arch(raw: &str) -> Result<String, String> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "linux/amd64" | "linux/x86_64" | "amd64" => Ok("amd64".to_owned()),
        "linux/arm64" | "linux/arm64/v8" | "linux/aarch64" | "arm64" => Ok("arm64".to_owned()),
        _ => Err(format!(
            "unsupported platform {raw:?}; Kiri Linux supports linux/amd64 and linux/arm64"
        )),
    }
}

/// Parses a GPU vendor name (`nvidia`, `amd`, `intel`).
pub(crate) fn parse_gpu_vendor(raw: &str) -> Result<GpuVendor, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "nvidia" => Ok(GpuVendor::Nvidia),
        "amd" | "rocm" => Ok(GpuVendor::Amd),
        "intel" => Ok(GpuVendor::Intel),
        other => Err(format!(
            "unsupported GPU vendor {other:?}; expected nvidia, amd, or intel"
        )),
    }
}

/// Parsed Swarm placement constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedConstraint {
    Node(String),
    Label(String, String),
    Arch(String),
}

/// Parses a Docker Swarm `deploy.placement.constraints` expression (e.g.
/// `node.hostname == worker-1`, `node.labels.gpu == true`, `node.platform.arch == amd64`).
pub(crate) fn parse_placement_constraint(raw: &str) -> Result<ParsedConstraint, String> {
    let s = raw.trim();
    let Some((lhs, rhs)) = s.split_once("==") else {
        if s.contains("!=") {
            return Err(format!(
                "negated placement constraint {raw:?} (`!=`) is not supported in Phase 1"
            ));
        }
        return Err(format!(
            "placement constraint {raw:?} must use `key == value` syntax"
        ));
    };
    if lhs.contains("!=") {
        return Err(format!(
            "negated placement constraint {raw:?} (`!=`) is not supported in Phase 1"
        ));
    }
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    if rhs.is_empty() {
        return Err(format!("empty value in placement constraint {raw:?}"));
    }

    if lhs == "node.hostname" || lhs == "node.id" {
        return Ok(ParsedConstraint::Node(rhs.to_owned()));
    }
    if let Some(label_key) = lhs.strip_prefix("node.labels.") {
        if label_key.is_empty() {
            return Err(format!("empty label key in placement constraint {raw:?}"));
        }
        return Ok(ParsedConstraint::Label(
            label_key.to_owned(),
            rhs.to_owned(),
        ));
    }
    if lhs == "node.platform.arch" {
        let arch = parse_platform_arch(rhs)?;
        return Ok(ParsedConstraint::Arch(arch));
    }

    Err(format!(
        "unsupported placement constraint {raw:?}; supported keys are node.hostname, node.id, node.labels.<key>, and node.platform.arch"
    ))
}

/// Parses a Swarm `deploy.placement.preferences` `spread` string (e.g. `node.labels.zone`).
pub(crate) fn parse_placement_spread(raw: &str) -> Result<SpreadStrategy, String> {
    let s = raw.trim();
    if s == "node.id" || s == "node.hostname" || s == "node" {
        return Ok(SpreadStrategy::Node);
    }
    if let Some(key) = s.strip_prefix("node.labels.")
        && !key.is_empty()
    {
        return Ok(SpreadStrategy::Label {
            key: key.to_owned(),
        });
    }
    Err(format!(
        "unsupported spread preference {raw:?}; expected `node` or `node.labels.<key>`"
    ))
}

/// Returns true if an environment variable looks like a plaintext secret that should be migrated
/// to a Kiri Stacks secret (`/run/secrets/<name>`).
pub(crate) fn is_likely_secret_env(key: &str, value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }

    // 1. Always inspect URL values for embedded credentials (`scheme://user:pass@host`) regardless
    //    of the key suffix (catches e.g. `DB_HOST=postgres://u:p@h/d` and `#` inside passwords).
    if let Some(idx) = trimmed.find("://") {
        let after = &trimmed[idx + 3..];
        let auth_end = after.find(['/', '?']).unwrap_or(after.len());
        let authority = &after[..auth_end];
        if let Some((userinfo, host_part)) = authority.rsplit_once('@')
            && !host_part.is_empty()
            && let Some((_, pass)) = userinfo.split_once(':')
            && !pass.is_empty()
        {
            return true;
        }
    }

    let upper = key.to_ascii_uppercase();
    // Skip non-secret flags, limits, counts, paths, and booleans.
    if upper.ends_with("_FILE")
        || upper.ends_with("_PATH")
        || upper.ends_with("_HOST")
        || upper.ends_with("_PORT")
        || upper.ends_with("_USER")
        || upper.ends_with("_USERNAME")
        || upper.ends_with("_ENABLED")
        || upper.ends_with("_LIMIT")
        || upper.ends_with("_COUNT")
        || upper.ends_with("_TOKENS")
        || upper.starts_with("ALLOW_EMPTY_")
        || upper.starts_with("MAX_")
        || upper.starts_with("MIN_")
    {
        return false;
    }
    // Skip plain boolean toggle values on config-flag-like names.
    if matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no" | "on" | "off"
    ) {
        return false;
    }

    upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.ends_with("_PASS")
        || upper == "PASS"
        || upper.ends_with("_PWD")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("API_KEY")
        || upper.contains("APIKEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("ACCESS_KEY")
        || upper.contains("CREDENTIAL")
        || upper == "AUTH"
        || upper.ends_with("_KEY")
}

/// Converts an environment variable name (e.g. `POSTGRES_PASSWORD`) into a valid Kiri secret name
/// (`postgres_password`, lowercase alphanumeric + `-`/`_`, max 63 chars).
pub(crate) fn suggest_secret_name(env_key: &str) -> String {
    let mut out = String::new();
    for ch in env_key.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '_' || ch == '-' || ch == '.') && !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
        if out.len() >= 63 {
            break;
        }
    }
    while out.ends_with(['_', '-']) {
        out.pop();
    }
    if out.is_empty() || !out.as_bytes()[0].is_ascii_alphanumeric() {
        return "app_secret".to_owned();
    }
    out
}

/// Normalizes a Compose stack name into a valid DNS-label stack name if possible.
pub(crate) fn normalize_stack_name(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 63 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Single-quotes a string safely for display in shell hints.
pub(crate) fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}
