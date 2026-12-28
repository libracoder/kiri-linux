use kiri_stacks_proto::{GpuVendor, SpreadStrategy};

/// Parses a Docker Compose duration string (e.g. `30s`, `1m30s`, `500ms`, `2h`, or plain seconds)
/// into positive whole seconds (sub-second positive durations round up to 1s).
pub(crate) fn parse_duration_secs(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration must not be empty".to_owned());
    }
    if let Ok(plain) = s.parse::<u32>() {
        if plain == 0 {
            return Err("duration must be positive".to_owned());
        }
        return Ok(plain);
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ns: u128 = 0;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(format!("invalid duration {raw:?}"));
        }
        let val: u128 = s[num_start..i]
            .parse()
            .map_err(|_| format!("invalid duration number in {raw:?}"))?;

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
        let part = val
            .checked_mul(mult_ns)
            .ok_or_else(|| format!("duration overflow in {raw:?}"))?;
        total_ns = total_ns
            .checked_add(part)
            .ok_or_else(|| format!("duration overflow in {raw:?}"))?;
    }

    if total_ns == 0 {
        return Err("duration must be positive".to_owned());
    }
    let secs = total_ns.div_ceil(1_000_000_000);
    u32::try_from(secs).map_err(|_| format!("duration {raw:?} exceeds u32 seconds"))
}

/// Parses a Compose CPU reservation (`"0.5"`, `"2"`, `"250m"`) into exact millicores without float
/// rounding error.
pub(crate) fn parse_cpu_millicores(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("CPU reservation must not be empty".to_owned());
    }
    if let Some(milli) = s.strip_suffix('m') {
        let v: u32 = milli
            .parse()
            .map_err(|_| format!("invalid millicore CPU value {raw:?}"))?;
        if v == 0 {
            return Err("CPU reservation must be positive".to_owned());
        }
        return Ok(v);
    }
    if s.starts_with('-') || s.starts_with('+') {
        return Err(format!("invalid CPU value {raw:?}"));
    }

    let (whole_str, frac_str) = match s.split_once('.') {
        Some((w, f)) => {
            if f.is_empty() || f.contains('.') {
                return Err(format!("invalid CPU decimal {raw:?}"));
            }
            (w, f)
        }
        None => (s, ""),
    };
    if whole_str.is_empty()
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid CPU value {raw:?}"));
    }

    let whole: u64 = whole_str
        .parse()
        .map_err(|_| format!("CPU value overflow in {raw:?}"))?;
    let mut frac_milli: u64 = 0;
    let mut place: u64 = 100;
    let mut extra_nonzero = false;
    for b in frac_str.bytes() {
        let digit = u64::from(b - b'0');
        if place > 0 {
            frac_milli += digit * place;
            place /= 10;
        } else if digit > 0 {
            extra_nonzero = true;
        }
    }
    if extra_nonzero {
        frac_milli += 1;
    }

    let total = whole
        .checked_mul(1000)
        .and_then(|v| v.checked_add(frac_milli))
        .ok_or_else(|| format!("CPU value overflow in {raw:?}"))?;
    if total == 0 {
        return Err("CPU reservation must be positive".to_owned());
    }
    u32::try_from(total).map_err(|_| format!("CPU value {raw:?} exceeds u32 millicores"))
}

/// Parses a Compose memory string (`512M`, `512Mi`, `2G`, `1024k`, `1048576b`) into MiB (rounding
/// up non-zero sub-MiB values to 1 MiB).
pub(crate) fn parse_memory_mib(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return Err(format!("invalid memory value {raw:?}"));
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if split == 0 {
        return Err(format!("invalid memory value {raw:?}"));
    }
    let val: u128 = s[..split]
        .parse()
        .map_err(|_| format!("memory value overflow in {raw:?}"))?;
    if val == 0 {
        return Err("memory reservation must be positive".to_owned());
    }
    let unit = s[split..].trim().to_ascii_lowercase();
    let bytes: u128 = match unit.as_str() {
        "" | "b" => val,
        "k" | "kb" | "ki" | "kib" => val
            .checked_mul(1024)
            .ok_or_else(|| format!("memory overflow in {raw:?}"))?,
        "m" | "mb" | "mi" | "mib" => val
            .checked_mul(1024 * 1024)
            .ok_or_else(|| format!("memory overflow in {raw:?}"))?,
        "g" | "gb" | "gi" | "gib" => val
            .checked_mul(1024 * 1024 * 1024)
            .ok_or_else(|| format!("memory overflow in {raw:?}"))?,
        "t" | "tb" | "ti" | "tib" => val
            .checked_mul(1024u128 * 1024 * 1024 * 1024)
            .ok_or_else(|| format!("memory overflow in {raw:?}"))?,
        _ => return Err(format!("unsupported memory unit {unit:?} in {raw:?}")),
    };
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

/// Parses a Compose short-syntax `ports:` entry (`"8080"`, `"8080:80"`, `"127.0.0.1:8080:80/tcp"`,
/// `"[::1]:8080:80/tcp"`). Rejects port ranges (`8000-8005`).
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

    // Strip optional bracketed IPv6 host prefix `[...]:`.
    let remainder = if let Some(rest) = body.strip_prefix('[') {
        let Some((_, after_bracket)) = rest.split_once("]:") else {
            return Err(format!("invalid IPv6 port syntax {raw:?}"));
        };
        after_bracket
    } else {
        body
    };

    let parts: Vec<&str> = remainder.split(':').collect();
    let (target_str, has_host_publish) = match parts.as_slice() {
        [container] => (*container, false),
        [_host_port, container] => (*container, true),
        [_host_ip, _host_port, container] => (*container, true),
        _ => return Err(format!("invalid port specification {raw:?}")),
    };

    if target_str.contains('-') {
        return Err(format!(
            "port range {raw:?} is not supported; declare individual ports"
        ));
    }
    let container_port: u16 = target_str
        .parse()
        .map_err(|_| format!("invalid container port in {raw:?}"))?;
    if container_port == 0 {
        return Err(format!("container port must be non-zero in {raw:?}"));
    }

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
    if port_str.contains('-') {
        return Err(format!("exposed port range {raw:?} is not supported"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid exposed port {raw:?}"))?;
    if port == 0 {
        return Err("exposed port must be non-zero".to_owned());
    }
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
    if s.contains("!=") {
        return Err(format!(
            "negated placement constraint {raw:?} (`!=`) is not supported in Phase 1"
        ));
    }
    let Some((lhs, rhs)) = s.split_once("==") else {
        return Err(format!(
            "placement constraint {raw:?} must use `key == value` syntax"
        ));
    };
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
    if value.trim().is_empty() {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    // Skip obviously non-secret flags or paths.
    if upper.ends_with("_FILE")
        || upper.ends_with("_PATH")
        || upper.ends_with("_HOST")
        || upper.ends_with("_PORT")
        || upper.ends_with("_USER")
        || upper.ends_with("_USERNAME")
        || upper.ends_with("_ENABLED")
    {
        return false;
    }
    let key_sensitive = upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("API_KEY")
        || upper.contains("APIKEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("ACCESS_KEY")
        || upper == "AUTH"
        || upper.ends_with("_KEY");

    if key_sensitive {
        return true;
    }

    // Connection strings containing embedded credentials (`scheme://user:pass@host`).
    if let Some(idx) = value.find("://") {
        let after = &value[idx + 3..];
        let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let authority = &after[..auth_end];
        if let Some((userinfo, _)) = authority.rsplit_once('@')
            && let Some((_, pass)) = userinfo.split_once(':')
            && !pass.is_empty()
        {
            return true;
        }
    }

    false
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
