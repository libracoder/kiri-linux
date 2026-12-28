use crate::{PROTOCOL_VERSION, ValidationError};

/// Validates that a wire or snapshot protocol version matches [`PROTOCOL_VERSION`].
pub fn check_protocol_version(version: u32) -> Result<(), ValidationError> {
    if version != PROTOCOL_VERSION {
        return Err(ValidationError::UnsupportedProtocolVersion {
            got: version,
            expected: PROTOCOL_VERSION,
        });
    }
    Ok(())
}

/// Validates a DNS-label compatible name (`a-z`, `0-9`, `-`, 1..=63 chars).
pub fn validate_name(kind: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > 63 {
        return Err(ValidationError::InvalidName {
            kind,
            value: value.to_owned(),
            reason: "must be 1 to 63 characters",
        });
    }
    let bytes = value.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return Err(ValidationError::InvalidName {
            kind,
            value: value.to_owned(),
            reason: "must not start or end with '-'",
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ValidationError::InvalidName {
            kind,
            value: value.to_owned(),
            reason: "must contain only lowercase ASCII letters, digits, and '-'",
        });
    }
    Ok(())
}

/// Validates a secret name (`a-z`, `0-9`, `-`, `_`, 1..=63 chars, alphanumeric ends).
pub fn validate_secret_name(value: &str) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > 63 {
        return Err(ValidationError::InvalidName {
            kind: "secret",
            value: value.to_owned(),
            reason: "must be 1 to 63 characters",
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(ValidationError::InvalidName {
            kind: "secret",
            value: value.to_owned(),
            reason: "must start with a lowercase ASCII letter or digit",
        });
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(ValidationError::InvalidName {
            kind: "secret",
            value: value.to_owned(),
            reason: "must end with a lowercase ASCII letter or digit",
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(ValidationError::InvalidName {
            kind: "secret",
            value: value.to_owned(),
            reason: "must contain only lowercase ASCII letters, digits, '-', and '_'",
        });
    }
    Ok(())
}

/// Validates a SHA-256 secret digest (`sha256:<64 lowercase hex chars>`).
pub fn validate_secret_digest(digest: &str) -> Result<(), ValidationError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(ValidationError::InvalidField {
            kind: "secret digest",
            message: "must start with \"sha256:\"".to_owned(),
        });
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ValidationError::InvalidField {
            kind: "secret digest",
            message: "must be \"sha256:\" followed by exactly 64 lowercase hex characters"
                .to_owned(),
        });
    }
    Ok(())
}

/// Validates a public hostname (ASCII DNS labels separated by `.`, rejecting IP literals).
pub fn validate_host(host: &str) -> Result<(), ValidationError> {
    if host.is_empty() || host.len() > 253 {
        return Err(ValidationError::InvalidHost {
            host: host.to_owned(),
            reason: "must be 1 to 253 characters",
        });
    }
    if host.starts_with('.') || host.ends_with('.') || !host.contains('.') {
        return Err(ValidationError::InvalidHost {
            host: host.to_owned(),
            reason: "must be a dot-separated hostname without leading or trailing dots",
        });
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        validate_name("host label", label).map_err(|_| ValidationError::InvalidHost {
            host: host.to_owned(),
            reason: "each label must be 1 to 63 lowercase ASCII letters, digits, or '-'",
        })?;
    }
    // Reject IPv4 literals and all-numeric TLDs per RFC 1123 / ICANN rules.
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ValidationError::InvalidHost {
            host: host.to_owned(),
            reason: "top-level label must not be purely numeric (IP literals are not valid domains)",
        });
    }
    Ok(())
}

/// Validates an OCI image reference (`[registry[:port]/]name[:tag][@sha256:<hex>]`).
pub fn validate_image_ref(image: &str) -> Result<(), &'static str> {
    if image.is_empty() || image.len() > 512 {
        return Err("image must be 1 to 512 characters");
    }
    if image.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("image must not contain whitespace or control characters");
    }
    if image.starts_with([':', '@', '/']) || image.ends_with([':', '@', '/']) {
        return Err("image must not start or end with ':', '@', or '/'");
    }

    let (name_and_tag, digest) = match image.split_once('@') {
        Some((head, dig)) => {
            if dig.contains('@') {
                return Err("image must contain at most one '@digest' suffix");
            }
            (head, Some(dig))
        }
        None => (image, None),
    };

    if let Some(dig) = digest {
        let Some((algo, hex)) = dig.split_once(':') else {
            return Err("image digest must be in '<algorithm>:<hex>' format");
        };
        if algo.is_empty()
            || !algo.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return Err("image digest algorithm is invalid");
        }
        let min_hex = if algo == "sha256" { 64 } else { 32 };
        if hex.len() < min_hex
            || (algo == "sha256" && hex.len() != 64)
            || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("image digest hex payload is invalid");
        }
    }

    if name_and_tag.is_empty() {
        return Err("image name cannot be empty");
    }

    let last_slash = name_and_tag.rfind('/');
    let (repo_part, tag_part) = match name_and_tag.rfind(':') {
        Some(colon_idx) if last_slash.is_none_or(|s| colon_idx > s) => (
            &name_and_tag[..colon_idx],
            Some(&name_and_tag[colon_idx + 1..]),
        ),
        _ => (name_and_tag, None),
    };

    if let Some(tag) = tag_part {
        if tag.is_empty() || tag.len() > 128 {
            return Err("image tag must be 1 to 128 characters");
        }
        if tag.starts_with(['.', '-'])
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err("image tag contains invalid characters");
        }
    }

    if repo_part.is_empty() || repo_part.contains("//") || repo_part.contains("::") {
        return Err("image repository path is malformed");
    }

    let segments: Vec<&str> = repo_part.split('/').collect();
    let mut has_alnum = false;
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() {
            return Err("image repository contains an empty path segment");
        }
        if idx == 0
            && (seg.contains('.') || seg.contains(':') || *seg == "localhost")
            && segments.len() > 1
        {
            // Registry hostname[:port]
            let (host, port) = match seg.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (*seg, None),
            };
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return Err("image registry hostname is invalid");
            }
            if let Some(p) = port {
                let port_num: u16 = p.parse().map_err(|_| "image registry port is invalid")?;
                if port_num == 0 {
                    return Err("image registry port must be non-zero");
                }
            }
        } else {
            if seg.starts_with(['.', '-', '_']) || seg.ends_with(['.', '-', '_']) {
                return Err("image repository segment must start and end with alphanumeric");
            }
            if !seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            }) {
                return Err("image repository segment contains invalid characters");
            }
            if seg.bytes().any(|b| b.is_ascii_alphanumeric()) {
                has_alnum = true;
            }
        }
    }
    if !has_alnum {
        return Err("image repository must contain at least one alphanumeric character");
    }
    Ok(())
}

/// Validates a non-empty single-line identifier or metadata string (no control chars).
pub(crate) fn validate_token_str(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && !value.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

/// Parses an unsigned decimal integer strictly (ASCII digits only, no leading `+`).
fn parse_strict_u32(s: &str) -> Result<u32, &'static str> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid numeric token in cron expression");
    }
    s.parse::<u32>().map_err(|_| "cron numeric value overflow")
}

/// Parsed 5-field UTC cron schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCron {
    minutes: u64, // bits 0..=59
    hours: u32,   // bits 0..=23
    doms: u32,    // bits 1..=31
    dom_wild: bool,
    months: u16, // bits 1..=12
    dows: u8,    // bits 0..=6 (0 = Sunday)
    dow_wild: bool,
}

fn parse_cron_field(
    field: &str,
    min: u32,
    max: u32,
    is_dow: bool,
) -> Result<(u64, bool), &'static str> {
    if field.is_empty() {
        return Err("cron field cannot be empty");
    }
    let wildcard = field == "*" || field.starts_with("*/");
    let mut mask = 0u64;
    for part in field.split(',') {
        if part.is_empty() {
            return Err("cron list contains an empty item");
        }
        let (base, step) = match part.split_once('/') {
            Some((b, s)) => {
                if s.contains('/') {
                    return Err("cron field contains multiple '/'");
                }
                let step_num = parse_strict_u32(s)?;
                if step_num == 0 || step_num > max.max(1) {
                    return Err("cron step out of range");
                }
                (b, Some(step_num))
            }
            None => (part, None),
        };

        let (start, end) = if base == "*" {
            (min, max)
        } else if let Some((start_s, end_s)) = base.split_once('-') {
            if end_s.contains('-') {
                return Err("cron range contains multiple '-'");
            }
            let start = parse_strict_u32(start_s)?;
            let end = parse_strict_u32(end_s)?;
            if start < min || end > max || start > end {
                return Err("cron range out of bounds");
            }
            (start, end)
        } else {
            let val = parse_strict_u32(base)?;
            if val < min || val > max {
                return Err("cron value out of bounds");
            }
            if step.is_some() {
                return Err("cron step requires '*' or a range");
            }
            (val, val)
        };

        let stride = step.unwrap_or(1);
        let mut cur = start;
        while cur <= end {
            let bit = if is_dow && cur == 7 { 0 } else { cur };
            mask |= 1u64 << bit;
            match cur.checked_add(stride) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }
    if mask == 0 {
        return Err("cron field matches no values");
    }
    Ok((mask, wildcard))
}

fn parse_cron_5field(expr: &str) -> Result<ParsedCron, &'static str> {
    if expr.is_empty() || expr.len() > 256 {
        return Err("cron expression must be 1 to 256 characters");
    }
    if !expr
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'*' | b'/' | b'-' | b',' | b' '))
    {
        return Err("cron expression contains unsupported characters");
    }
    let fields: Vec<&str> = expr.split(' ').filter(|f| !f.is_empty()).collect();
    if fields.len() != 5 {
        return Err("cron expression must have exactly 5 space-separated fields");
    }
    let (minutes, _) = parse_cron_field(fields[0], 0, 59, false)?;
    let (hours, _) = parse_cron_field(fields[1], 0, 23, false)?;
    let (doms, dom_wild) = parse_cron_field(fields[2], 1, 31, false)?;
    let (months, _) = parse_cron_field(fields[3], 1, 12, false)?;
    let (dows, dow_wild) = parse_cron_field(fields[4], 0, 7, true)?;

    // Reject impossible fixed month/day combinations such as Feb 31 (0 0 31 2 *).
    if !dom_wild {
        const MAX_DAYS: [u32; 13] = [0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let mut any_valid_date = false;
        for m in 1..=12u32 {
            if (months & (1u64 << m)) == 0 {
                continue;
            }
            for d in 1..=MAX_DAYS[m as usize] {
                if (doms & (1u64 << d)) != 0 {
                    any_valid_date = true;
                    break;
                }
            }
            if any_valid_date {
                break;
            }
        }
        if !any_valid_date {
            return Err("cron month and day-of-month combination never occurs on a calendar");
        }
    }

    Ok(ParsedCron {
        minutes,
        hours: hours as u32,
        doms: doms as u32,
        dom_wild,
        months: months as u16,
        dows: dows as u8,
        dow_wild,
    })
}

/// Validates a standard 5-field UTC cron expression (`min hour dom month dow`).
pub fn validate_cron_5field(expr: &str) -> Result<(), &'static str> {
    parse_cron_5field(expr).map(|_| ())
}

/// Converts days since Unix epoch (1970-01-01) into `(year, month 1..=12, day 1..=31)`.
/// Uses Howard Hinnant's deterministic civil-from-days algorithm.
fn civil_from_days(days_since_epoch: u64) -> (i64, u32, u32) {
    let z = days_since_epoch as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m, d)
}

/// Returns true if a 5-field UTC cron expression matches `epoch_minute` (`utc_ms / 60_000`).
pub fn cron_matches_utc_minute(expr: &str, epoch_minute: u64) -> Result<bool, &'static str> {
    let cron = parse_cron_5field(expr)?;
    let minute = (epoch_minute % 60) as u32;
    let total_hours = epoch_minute / 60;
    let hour = (total_hours % 24) as u32;
    let days = total_hours / 24;
    // 1970-01-01 was a Thursday (4, where 0 = Sunday).
    let dow = ((days + 4) % 7) as u32;
    let (_year, month, dom) = civil_from_days(days);

    if (cron.minutes & (1u64 << minute)) == 0 {
        return Ok(false);
    }
    if (cron.hours & (1u32 << hour)) == 0 {
        return Ok(false);
    }
    if (cron.months & (1u16 << month)) == 0 {
        return Ok(false);
    }

    let dom_match = (cron.doms & (1u32 << dom)) != 0;
    let dow_match = (cron.dows & (1u8 << dow)) != 0;
    let day_matches = if !cron.dom_wild && !cron.dow_wild {
        // Standard Vixie cron semantics: OR when both DOM and DOW are restricted.
        dom_match || dow_match
    } else {
        dom_match && dow_match
    };
    Ok(day_matches)
}

/// Returns true if a GPU CDI ID refers to a specific device rather than an aggregate alias.
pub fn is_specific_gpu_cdi_id(cdi_id: &str) -> bool {
    if !validate_token_str(cdi_id, 256) {
        return false;
    }
    let Some((prefix, device_name)) = cdi_id.split_once('=') else {
        return false;
    };
    if prefix.is_empty() || !prefix.contains('/') || device_name.is_empty() {
        return false;
    }
    !device_name.eq_ignore_ascii_case("all")
}

/// Parses and canonicalizes a backend/mesh IP address, rejecting special/unroutable ranges.
///
/// IPv4-mapped IPv6 addresses (such as `::ffff:127.0.0.1` or `::ffff:169.254.169.254`) are
/// unwrapped to IPv4 before checking so they cannot bypass IPv4 restrictions.
/// Unspecified, multicast, broadcast, and link-local (`169.254.0.0/16`, `fe80::/10`) addresses
/// are always rejected; loopback is rejected unless `allow_loopback` is explicitly true.
pub fn parse_backend_ip(raw: &str, allow_loopback: bool) -> Option<std::net::IpAddr> {
    let parsed: std::net::IpAddr = raw.trim().parse().ok()?;
    let ip = match parsed {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
        v4 => v4,
    };
    let usable = match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
                && (allow_loopback || !v4.is_loopback())
        }
        std::net::IpAddr::V6(v6) => {
            let is_unicast_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_unicast_link_local
                && (allow_loopback || !v6.is_loopback())
        }
    };
    usable.then_some(ip)
}

/// Parses a routable Fleet mesh IP address (rejects loopback, link-local, broadcast, multicast,
/// unspecified, and IPv4-mapped bypasses).
pub fn parse_routable_mesh_ip(raw: &str) -> Option<std::net::IpAddr> {
    parse_backend_ip(raw, false)
}
