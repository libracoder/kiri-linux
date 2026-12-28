//! Versioned protocol types and validation primitives for Kiri Stacks.
//!
//! Kept intentionally small and portable (Serde types and pure validation only,
//! with zero database, TLS, or OS dependencies) so both `kiri-linux` and the
//! cross-platform `kiri` client share one canonical contract.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current Kiri Stacks wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum permitted replica count for a single service in Phase 1.
pub const MAX_REPLICAS: u32 = 1024;

/// Default wire protocol version helper for Serde.
pub const fn default_protocol_version() -> u32 {
    PROTOCOL_VERSION
}

/// Validation error for Stacks specifications and identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    /// Wire protocol version does not match [`PROTOCOL_VERSION`].
    #[error("unsupported protocol version {got} (expected {expected})")]
    UnsupportedProtocolVersion {
        /// Version received on the wire or in a snapshot.
        got: u32,
        /// Version supported by this binary.
        expected: u32,
    },
    /// An identifier (stack, service, volume, or secret name) is invalid.
    #[error("invalid {kind} name {value:?}: {reason}")]
    InvalidName {
        /// Logical kind of identifier.
        kind: &'static str,
        /// The rejected value.
        value: String,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A domain hostname is invalid.
    #[error("invalid domain host {host:?}: {reason}")]
    InvalidHost {
        /// The rejected host string.
        host: String,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A semantic constraint on a service or stack failed.
    #[error("service {service:?}: {message}")]
    InvalidService {
        /// Service name.
        service: String,
        /// Human-readable explanation.
        message: String,
    },
    /// A stack-level constraint failed.
    #[error("invalid stack {stack:?}: {message}")]
    InvalidStack {
        /// Stack name.
        stack: String,
        /// Human-readable explanation.
        message: String,
    },
    /// A secret digest or node inventory payload failed validation.
    #[error("invalid {kind}: {message}")]
    InvalidField {
        /// Logical field name.
        kind: &'static str,
        /// Human-readable explanation.
        message: String,
    },
}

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
fn validate_token_str(value: &str, max_len: usize) -> bool {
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
    device_name != "all"
}

/// Normalized declarative stack specification submitted by a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackSpec {
    /// Stack name (DNS-label safe).
    pub name: String,
    /// Services keyed by service name.
    pub services: BTreeMap<String, ServiceSpec>,
    /// Named persistent volumes declared by the stack.
    #[serde(default)]
    pub volumes: BTreeSet<String>,
    /// External secrets referenced by services in this stack.
    #[serde(default)]
    pub secrets: BTreeSet<String>,
}

impl StackSpec {
    /// Validates the full stack specification against Phase 1 safety invariants.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_name("stack", &self.name)?;
        if self.services.is_empty() {
            return Err(ValidationError::InvalidStack {
                stack: self.name.clone(),
                message: "stack must declare at least one service".to_owned(),
            });
        }
        for vol in &self.volumes {
            validate_name("volume", vol)?;
        }
        for secret in &self.secrets {
            validate_secret_name(secret)?;
        }

        let mut claimed_hosts = BTreeSet::new();
        let mut writable_volumes: BTreeMap<String, String> = BTreeMap::new();
        for (svc_name, svc) in &self.services {
            validate_name("service", svc_name)?;
            svc.validate(svc_name, &self.volumes, &self.secrets)?;
            for domain in &svc.domains {
                if !claimed_hosts.insert(domain.host.clone()) {
                    return Err(ValidationError::InvalidStack {
                        stack: self.name.clone(),
                        message: format!("duplicate domain host {:?} across services", domain.host),
                    });
                }
            }
            for vol in &svc.volumes {
                if !vol.read_only
                    && let Some(prev_svc) =
                        writable_volumes.insert(vol.volume.clone(), svc_name.clone())
                {
                    return Err(ValidationError::InvalidStack {
                        stack: self.name.clone(),
                        message: format!(
                            "writable volume {:?} cannot be mounted by both {:?} and {:?} (single-writer invariant)",
                            vol.volume, prev_svc, svc_name
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Specification for one service within a stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    /// OCI image reference (digest-pinned before worker dispatch).
    pub image: String,
    /// Optional container entrypoint override.
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// Optional container command arguments.
    #[serde(default)]
    pub command: Vec<String>,
    /// Environment variables passed into the container.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Ports exposed inside the Fleet mesh.
    #[serde(default)]
    pub expose: Vec<u16>,
    /// Secret names mounted as read-only tmpfs files under `/run/secrets/<name>`.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Persistent volume mounts.
    #[serde(default)]
    pub volumes: Vec<VolumeMount>,
    /// Arbitrary service metadata labels.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Desired replica count (0 suspends the service).
    #[serde(default = "default_replicas")]
    pub replicas: u32,
    /// Public HTTP/HTTPS domains routed by `kiri-edge`.
    #[serde(default)]
    pub domains: Vec<DomainSpec>,
    /// Readiness healthcheck used to gate rolling updates.
    #[serde(default)]
    pub healthcheck: Option<HealthcheckSpec>,
    /// Optional exclusive whole-GPU request resolved via hook-free CDI.
    #[serde(default)]
    pub gpu: Option<GpuRequirement>,
    /// Placement constraints and spreading preferences.
    #[serde(default)]
    pub placement: PlacementSpec,
    /// Permitted manual scaling bounds.
    #[serde(default)]
    pub scale: Option<ScaleBounds>,
    /// Optional cron schedule (marks this service as a scheduled job).
    #[serde(default)]
    pub schedule: Option<ScheduleSpec>,
    /// Rolling update and rollback policy.
    #[serde(default)]
    pub update: UpdatePolicy,
    /// CPU and memory reservations.
    #[serde(default)]
    pub resources: ResourceSpec,
    /// Optional target architecture (defaults to worker architecture match when omitted).
    #[serde(default)]
    pub arch: Option<String>,
}

const fn default_replicas() -> u32 {
    1
}

impl ServiceSpec {
    /// Returns true if this service mounts any writable persistent volume.
    pub fn has_writable_volume(&self) -> bool {
        self.volumes.iter().any(|v| !v.read_only)
    }

    /// Returns the deduplicated list of writable volume names mounted by this service.
    pub fn writable_volume_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for vol in &self.volumes {
            if !vol.read_only {
                names.insert(vol.volume.clone());
            }
        }
        names.into_iter().collect()
    }

    /// Validates service fields against Phase 1 safety invariants.
    pub fn validate(
        &self,
        service: &str,
        declared_volumes: &BTreeSet<String>,
        declared_secrets: &BTreeSet<String>,
    ) -> Result<(), ValidationError> {
        let err = |msg: String| ValidationError::InvalidService {
            service: service.to_owned(),
            message: msg,
        };

        validate_image_ref(&self.image).map_err(|r| err(r.to_owned()))?;

        if self.entrypoint.iter().any(|a| a.contains('\0')) {
            return Err(err(
                "entrypoint arguments must not contain NUL bytes".to_owned()
            ));
        }
        if self.command.iter().any(|a| a.contains('\0')) {
            return Err(err(
                "command arguments must not contain NUL bytes".to_owned()
            ));
        }

        if self.replicas > MAX_REPLICAS {
            return Err(err(format!(
                "replicas ({}) exceeds maximum allowed ({MAX_REPLICAS})",
                self.replicas
            )));
        }

        for (key, val) in &self.env {
            if key.is_empty() || key.contains(['=', '\0', '\n', '\r']) {
                return Err(err(format!("invalid environment key {key:?}")));
            }
            if val.contains('\0') {
                return Err(err(format!(
                    "environment value for {key:?} must not contain NUL bytes"
                )));
            }
        }

        for &port in &self.expose {
            if port == 0 {
                return Err(err("exposed port must be non-zero".to_owned()));
            }
        }

        for (k, v) in &self.labels {
            if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(err(format!("invalid label key {k:?}")));
            }
            if k.starts_with("io.kiri.") {
                return Err(err(format!(
                    "label key {k:?} uses reserved prefix \"io.kiri.\""
                )));
            }
            if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(err(format!(
                    "label value for {k:?} contains control characters"
                )));
            }
        }

        for secret in &self.secrets {
            validate_secret_name(secret)?;
            if !declared_secrets.contains(secret) {
                return Err(err(format!(
                    "secret {secret:?} is not declared in stack secrets"
                )));
            }
        }

        let mut mount_targets = BTreeSet::new();
        for vol in &self.volumes {
            validate_name("volume", &vol.volume)?;
            if !declared_volumes.contains(&vol.volume) {
                return Err(err(format!(
                    "volume {:?} is not declared in stack volumes",
                    vol.volume
                )));
            }
            if !vol.target.starts_with('/')
                || vol.target == "/"
                || vol.target.contains("//")
                || vol.target.bytes().any(|b| b < 0x20 || b == 0x7f)
                || vol.target.split('/').any(|seg| seg == ".." || seg == ".")
            {
                return Err(err(format!(
                    "volume mount target {:?} must be a normalized non-root absolute path without '//', '..', or control characters",
                    vol.target
                )));
            }
            let normalized = vol.target.trim_end_matches('/');
            if normalized == "/run"
                || normalized == "/run/secrets"
                || normalized.starts_with("/run/secrets/")
            {
                return Err(err(format!(
                    "volume mount target {:?} conflicts with reserved /run/secrets mount path",
                    vol.target
                )));
            }
            if !mount_targets.insert(normalized.to_owned()) {
                return Err(err(format!(
                    "duplicate volume mount target {:?}",
                    vol.target
                )));
            }
        }

        for domain in &self.domains {
            validate_host(&domain.host)?;
            if domain.port == 0 {
                return Err(err(format!(
                    "domain {:?} target port must be non-zero",
                    domain.host
                )));
            }
        }

        if let Some(hc) = &self.healthcheck {
            if hc.interval_secs == 0 || hc.timeout_secs == 0 || hc.retries == 0 {
                return Err(err(
                    "healthcheck interval, timeout, and retries must be positive".to_owned(),
                ));
            }
            match &hc.probe {
                HealthProbe::Http { path, port } => {
                    if !path.starts_with('/')
                        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
                        || *port == 0
                    {
                        return Err(err(
                            "http healthcheck requires a '/' path without whitespace or control characters and a non-zero port"
                                .to_owned(),
                        ));
                    }
                }
                HealthProbe::Tcp { port } => {
                    if *port == 0 {
                        return Err(err("tcp healthcheck requires a non-zero port".to_owned()));
                    }
                }
                HealthProbe::Exec { command } => {
                    if command.is_empty() || command.iter().any(|arg| arg.contains('\0')) {
                        return Err(err(
                            "exec healthcheck requires a non-empty command without NUL bytes"
                                .to_owned(),
                        ));
                    }
                }
            }
        }

        if let Some(gpu) = &self.gpu {
            if gpu.count == 0 {
                return Err(err("gpu.count must be at least 1".to_owned()));
            }
            if let Some(model) = &gpu.model
                && (model.trim().is_empty() || model.bytes().any(|b| b < 0x20 || b == 0x7f))
            {
                return Err(err(
                    "gpu.model must be non-empty without control characters".to_owned(),
                ));
            }
            if let Some(vram) = gpu.min_vram_mib
                && vram == 0
            {
                return Err(err("gpu.min_vram_mib must be positive when set".to_owned()));
            }
        }

        if let Some(node) = &self.placement.node
            && !validate_token_str(node, 128)
        {
            return Err(err(
                "placement.node must be a non-empty identifier without whitespace".to_owned(),
            ));
        }
        for (k, v) in &self.placement.labels {
            if !validate_token_str(k, 128) || !validate_token_str(v, 128) {
                return Err(err(format!("invalid placement label {k:?}={v:?}")));
            }
        }
        if let Some(SpreadStrategy::Label { key }) = &self.placement.spread
            && !validate_token_str(key, 128)
        {
            return Err(err(
                "placement.spread.key must be non-empty without whitespace".to_owned(),
            ));
        }
        if let Some(arch) = &self.arch
            && !validate_token_str(arch, 64)
        {
            return Err(err("arch must be non-empty without whitespace".to_owned()));
        }

        if let Some(bounds) = &self.scale {
            if bounds.min > bounds.max {
                return Err(err(format!(
                    "scale.min ({}) must not exceed scale.max ({})",
                    bounds.min, bounds.max
                )));
            }
            if bounds.max > MAX_REPLICAS {
                return Err(err(format!(
                    "scale.max ({}) exceeds maximum allowed ({MAX_REPLICAS})",
                    bounds.max
                )));
            }
            if self.replicas != 0 && (self.replicas < bounds.min || self.replicas > bounds.max) {
                return Err(err(format!(
                    "replicas ({}) must be 0 or within scale bounds {}..={}",
                    self.replicas, bounds.min, bounds.max
                )));
            }
        }

        if let Some(sched) = &self.schedule {
            validate_cron_5field(&sched.cron).map_err(|r| err(r.to_owned()))?;
            if !self.domains.is_empty() {
                return Err(err(
                    "scheduled jobs cannot declare public domains".to_owned()
                ));
            }
            if self.scale.is_some() {
                return Err(err("scheduled jobs cannot declare scale bounds".to_owned()));
            }
            if self.replicas > 1 {
                return Err(err("scheduled jobs cannot declare replicas > 1".to_owned()));
            }
        }

        if self.update.parallelism == 0 {
            return Err(err("update.parallelism must be at least 1".to_owned()));
        }

        if self.has_writable_volume() {
            if self.placement.node.is_none() {
                return Err(err(
                    "services with writable persistent volumes must pin placement.node in Phase 1"
                        .to_owned(),
                ));
            }
            if self.replicas > 1 {
                return Err(err(
                    "services with writable persistent volumes cannot run more than 1 replica in Phase 1"
                        .to_owned(),
                ));
            }
            if self.update.order != UpdateOrder::StopFirst {
                return Err(err(
                    "services with writable persistent volumes must use update.order = stop-first"
                        .to_owned(),
                ));
            }
        }

        Ok(())
    }
}

/// Persistent volume mount inside a service container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeMount {
    /// Named volume declared in `StackSpec::volumes`.
    pub volume: String,
    /// Absolute container mount path.
    pub target: String,
    /// Whether the mount is read-only.
    #[serde(default)]
    pub read_only: bool,
}

/// Public HTTP/HTTPS ingress route for a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainSpec {
    /// Public hostname routed to this service.
    pub host: String,
    /// Container target port.
    pub port: u16,
    /// TLS mode (`auto` issues/renews via ACME; `off` serves plain HTTP).
    #[serde(default)]
    pub tls: TlsMode,
    /// Whether to send PROXY protocol v2 headers to the backend.
    #[serde(default)]
    pub proxy_protocol: bool,
}

/// TLS behavior on a public domain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// Automatic ACME certificate issuance and renewal.
    #[default]
    Auto,
    /// Plain HTTP without TLS termination.
    Off,
}

/// Readiness healthcheck definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthcheckSpec {
    /// Probe mechanism.
    pub probe: HealthProbe,
    /// Seconds between probe attempts.
    #[serde(default = "default_hc_interval")]
    pub interval_secs: u32,
    /// Seconds before a probe attempt times out.
    #[serde(default = "default_hc_timeout")]
    pub timeout_secs: u32,
    /// Consecutive failures before marking unhealthy.
    #[serde(default = "default_hc_retries")]
    pub retries: u32,
    /// Grace period after container start before failures count.
    #[serde(default)]
    pub start_period_secs: u32,
}

const fn default_hc_interval() -> u32 {
    5
}
const fn default_hc_timeout() -> u32 {
    2
}
const fn default_hc_retries() -> u32 {
    3
}

/// Health probe variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HealthProbe {
    /// HTTP GET expecting a 2xx response.
    Http {
        /// Request path starting with `/`.
        path: String,
        /// Container port.
        port: u16,
    },
    /// TCP connect check.
    Tcp {
        /// Container port.
        port: u16,
    },
    /// Command executed inside the container expecting exit 0.
    Exec {
        /// Command and arguments.
        command: Vec<String>,
    },
}

/// Supported GPU vendors for hook-free CDI scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuVendor {
    /// NVIDIA GPU (`nvidia.com/gpu`).
    Nvidia,
    /// AMD GPU (`amd.com/gpu`).
    Amd,
    /// Intel GPU (`intel.com/gpu`).
    Intel,
}

/// Exclusive whole-GPU scheduling requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuRequirement {
    /// Required GPU vendor.
    pub vendor: GpuVendor,
    /// Optional exact GPU model match.
    #[serde(default)]
    pub model: Option<String>,
    /// Optional minimum VRAM per device in MiB.
    #[serde(default)]
    pub min_vram_mib: Option<u64>,
    /// Number of exclusive physical GPUs required per replica.
    #[serde(default = "default_gpu_count")]
    pub count: u32,
}

const fn default_gpu_count() -> u32 {
    1
}

/// Placement constraints and spread preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementSpec {
    /// Pin to one exact machine ID.
    #[serde(default)]
    pub node: Option<String>,
    /// Exact-match node label requirements (logical AND).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Optional spreading preference across eligible nodes.
    #[serde(default)]
    pub spread: Option<SpreadStrategy>,
}

/// Spreading preference across eligible workers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SpreadStrategy {
    /// Prefer distinct machines.
    Node,
    /// Prefer distinct values of the given node label key (e.g. `zone`).
    Label {
        /// Node label key.
        key: String,
    },
}

/// Permitted manual scaling bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScaleBounds {
    /// Minimum non-zero replica count.
    pub min: u32,
    /// Maximum replica count.
    pub max: u32,
}

/// Scheduled job configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleSpec {
    /// Five-field UTC cron expression.
    pub cron: String,
    /// Behavior if a previous run is still active.
    #[serde(default)]
    pub concurrency: ConcurrencyPolicy,
}

/// Overlap behavior for scheduled jobs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConcurrencyPolicy {
    /// Skip the new run if a previous run is still active.
    #[default]
    Forbid,
    /// Stop the active run before starting the new one.
    Replace,
}

/// Rolling deployment and rollback policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePolicy {
    /// Whether replacements start before old tasks stop.
    #[serde(default)]
    pub order: UpdateOrder,
    /// Maximum tasks rolled simultaneously.
    #[serde(default = "default_parallelism")]
    pub parallelism: u32,
    /// Seconds to observe a new healthy task before considering the step stable.
    #[serde(default = "default_monitor_secs")]
    pub monitor_secs: u32,
    /// Seconds to drain in-flight connections before stopping an old task.
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_secs: u32,
    /// Action when a replacement fails healthchecks or crashes.
    #[serde(default)]
    pub failure_action: FailureAction,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            order: UpdateOrder::StartFirst,
            parallelism: default_parallelism(),
            monitor_secs: default_monitor_secs(),
            drain_timeout_secs: default_drain_secs(),
            failure_action: FailureAction::Rollback,
        }
    }
}

const fn default_parallelism() -> u32 {
    1
}
const fn default_monitor_secs() -> u32 {
    30
}
const fn default_drain_secs() -> u32 {
    30
}

/// Ordering for replacing a running task.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateOrder {
    /// Start and verify the replacement before draining and stopping the old task.
    #[default]
    StartFirst,
    /// Stop the old task before starting the replacement (required for writable pinned volumes).
    StopFirst,
}

/// Rollout failure behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailureAction {
    /// Automatically revert to the previous healthy stack revision.
    #[default]
    Rollback,
    /// Halt rollout without reverting so an operator can inspect the failure.
    Pause,
}

/// Compute resource reservation per replica.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    /// Reserved CPU in millicores (1000 = 1 vCPU).
    #[serde(default)]
    pub cpu_millicores: Option<u32>,
    /// Reserved RAM in MiB.
    #[serde(default)]
    pub memory_mib: Option<u64>,
}

/// Physical GPU inventory reported by a worker from static hook-free CDI specs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuDevice {
    /// Stable physical identity (PCI bus address or GPU UUID) for deduplication.
    pub physical_id: String,
    /// Qualified CDI device identifier (e.g. `nvidia.com/gpu=0`).
    pub cdi_id: String,
    /// GPU vendor.
    pub vendor: GpuVendor,
    /// Human-readable GPU model string.
    pub model: String,
    /// Reported VRAM in MiB (None if unknown).
    #[serde(default)]
    pub vram_mib: Option<u64>,
    /// Must be true for Kiri to schedule onto this device (no CDI host hooks).
    pub hooks_free: bool,
    /// True if the device is bound to `vfio-pci` (ineligible for container scheduling).
    #[serde(default)]
    pub vfio_bound: bool,
}

/// Worker node capacity, health, and scheduling eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Unique Fleet machine ID.
    pub machine_id: String,
    /// Whether the machine is approved in the Fleet.
    pub approved: bool,
    /// Whether scheduling of new tasks is paused on this machine.
    #[serde(default)]
    pub cordoned: bool,
    /// Whether the node's engine and agent health probes are passing.
    pub healthy: bool,
    /// Monotonic UTC timestamp (ms) when this node's lease expires.
    pub lease_expires_at_ms: u64,
    /// CPU architecture (e.g. `amd64`, `arm64`).
    pub arch: String,
    /// Operator-assigned labels (e.g. `region`, `pool`, `zone`).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Total allocatable CPU in millicores.
    pub cpu_millicores_total: u32,
    /// Total allocatable memory in MiB.
    pub memory_mib_total: u64,
    /// Physical GPUs advertised by this worker.
    #[serde(default)]
    pub gpus: Vec<GpuDevice>,
}

impl NodeInfo {
    /// Validates basic node identity and inventory invariants.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !validate_token_str(&self.machine_id, 128) {
            return Err(ValidationError::InvalidField {
                kind: "machine_id",
                message: "must be a non-empty identifier without whitespace or control characters"
                    .to_owned(),
            });
        }
        if !validate_token_str(&self.arch, 64) {
            return Err(ValidationError::InvalidField {
                kind: "arch",
                message: "must be a non-empty identifier without whitespace or control characters"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

/// Versioned secret reference delivered to a worker (never embeds plaintext in specs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    /// Secret name.
    pub name: String,
    /// Monotonically increasing secret version.
    pub version: u64,
    /// Content digest (`sha256:<64 hex>`).
    pub digest: String,
}

/// Authoritative task assignment sent from manager to worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    /// Wire protocol version (`PROTOCOL_VERSION`).
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
    /// Stable task identifier.
    pub task_id: String,
    /// Unique attempt identifier for this execution.
    pub attempt_id: String,
    /// Stack name.
    pub stack: String,
    /// Service name.
    pub service: String,
    /// Stack revision being realized.
    pub revision: u64,
    /// Monotonic assignment generation for deduplication and fencing.
    pub generation: u64,
    /// Monotonic manager epoch for split-brain fencing.
    pub epoch: u64,
    /// Container specification.
    pub spec: ServiceSpec,
    /// Exact qualified CDI device IDs reserved for this task (e.g. `nvidia.com/gpu=0`).
    #[serde(default)]
    pub devices: Vec<String>,
    /// Versioned secret references to mount via tmpfs.
    #[serde(default)]
    pub secrets: Vec<SecretRef>,
    /// Optional lease duration in seconds for stateful fencing.
    #[serde(default)]
    pub lease_secs: Option<u32>,
}

/// Lifecycle state observed by a worker for a task attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskState {
    /// Scheduled on a worker, awaiting launch acknowledgement.
    Assigned,
    /// Image pull or container creation in progress.
    Starting,
    /// Container is running.
    Running,
    /// Container is draining connections prior to shutdown.
    Draining,
    /// Container exited cleanly after stop request or job completion.
    Stopped,
    /// Container crashed, failed startup, or failed healthchecks.
    Failed,
    /// Worker lease expired before termination could be confirmed.
    Lost,
}

impl TaskState {
    /// True if this state is terminal (`Stopped`, `Failed`, or `Lost`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed | Self::Lost)
    }
}

/// Health status reported by a worker for a running container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealthState {
    /// No probe result yet or within `start_period_secs`.
    #[default]
    Unknown,
    /// Readiness probe passing (or no healthcheck configured and container is running).
    Healthy,
    /// Readiness probe failed past retry threshold.
    Unhealthy,
}

/// Observed state reported by a worker back to the manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskObservation {
    /// Task identifier.
    pub task_id: String,
    /// Attempt identifier.
    pub attempt_id: String,
    /// Assignment generation being reported.
    pub generation: u64,
    /// Local container ID once created.
    #[serde(default)]
    pub container_id: Option<String>,
    /// Observed mesh IP address once running.
    #[serde(default)]
    pub mesh_ip: Option<String>,
    /// Observed lifecycle state.
    pub state: TaskState,
    /// Observed health status.
    #[serde(default)]
    pub health: HealthState,
    /// Container exit code if exited.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Whether the kernel OOM killer terminated the container.
    #[serde(default)]
    pub oom_killed: bool,
    /// Optional failure reason.
    #[serde(default)]
    pub error: Option<String>,
    /// Trailing container log lines captured on failure for rollback diagnostics.
    #[serde(default)]
    pub last_logs: Vec<String>,
}

/// Backend target published to `kiri-edge` for a route generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteBackend {
    /// Task identifier.
    pub task_id: String,
    /// Worker machine hosting the backend.
    pub machine_id: String,
    /// Container mesh IP address.
    pub address: String,
    /// Target port.
    pub port: u16,
}

/// Public ingress route published to `kiri-edge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRoute {
    /// Stack name.
    pub stack: String,
    /// Service name.
    pub service: String,
    /// Domain specification.
    pub domain: DomainSpec,
    /// Healthy backend endpoints for this route generation.
    pub backends: Vec<RouteBackend>,
}

/// Structured audit/deployment event emitted by the state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentEvent {
    /// Timestamp in UTC milliseconds.
    pub timestamp_ms: u64,
    /// Stack name.
    pub stack: String,
    /// Optional service name.
    #[serde(default)]
    pub service: Option<String>,
    /// Stack revision associated with this event.
    pub revision: u64,
    /// Event severity/kind.
    pub kind: EventKind,
    /// Human-readable message.
    pub message: String,
    /// Optional failing container exit code.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Optional trailing log lines from a failed replacement.
    #[serde(default)]
    pub last_logs: Vec<String>,
}

/// Structured deployment event category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    /// Deployment started for a new revision.
    DeployStarted,
    /// New route generation published to ingress.
    RoutesPublished,
    /// Deployment completed cleanly.
    DeployCompleted,
    /// Initial revision failed with no prior stable revision.
    DeployFailed,
    /// Rollout failed and automatically reverted to the previous revision.
    AutoRollback,
    /// Rollout paused on failure per policy.
    RolloutPaused,
    /// Manual rollback requested.
    ManualRollback,
    /// Service scaled manually.
    ServiceScaled,
    /// Steady-state task failed or exited unexpectedly and is being replaced.
    TaskReplaced,
    /// Scheduled cron job run dispatched.
    ScheduledRunStarted,
    /// Worker lease expired and tasks were fenced.
    NodeFenced,
    /// Stack removed.
    StackRemoved,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_service() -> ServiceSpec {
        ServiceSpec {
            image: "ghcr.io/example/api:1.0.0".to_owned(),
            entrypoint: Vec::new(),
            command: Vec::new(),
            env: BTreeMap::new(),
            expose: vec![8080],
            secrets: Vec::new(),
            volumes: Vec::new(),
            labels: BTreeMap::new(),
            replicas: 2,
            domains: vec![DomainSpec {
                host: "api.example.com".to_owned(),
                port: 8080,
                tls: TlsMode::Auto,
                proxy_protocol: false,
            }],
            healthcheck: Some(HealthcheckSpec {
                probe: HealthProbe::Http {
                    path: "/healthz".to_owned(),
                    port: 8080,
                },
                interval_secs: 5,
                timeout_secs: 2,
                retries: 3,
                start_period_secs: 10,
            }),
            gpu: None,
            placement: PlacementSpec::default(),
            scale: Some(ScaleBounds { min: 1, max: 6 }),
            schedule: None,
            update: UpdatePolicy::default(),
            resources: ResourceSpec {
                cpu_millicores: Some(500),
                memory_mib: Some(512),
            },
            arch: Some("amd64".to_owned()),
        }
    }

    #[test]
    fn validates_clean_stack_and_roundtrips_json() {
        let mut services = BTreeMap::new();
        services.insert("api".to_owned(), minimal_service());
        let stack = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: BTreeSet::new(),
            secrets: BTreeSet::new(),
        };
        stack.validate().expect("valid stack");

        let json = serde_json::to_string(&stack).expect("serialize");
        let parsed: StackSpec = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, stack);
    }

    #[test]
    fn rejects_writable_volume_without_node_pin_or_stop_first_or_shared_writer() {
        let mut db = minimal_service();
        db.domains.clear();
        db.scale = None;
        db.replicas = 1;
        db.volumes.push(VolumeMount {
            volume: "pgdata".to_owned(),
            target: "/var/lib/postgresql/data".to_owned(),
            read_only: false,
        });

        let mut services = BTreeMap::new();
        services.insert("db".to_owned(), db.clone());
        let mut volumes = BTreeSet::new();
        volumes.insert("pgdata".to_owned());

        let unpinned = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: volumes.clone(),
            secrets: BTreeSet::new(),
        };
        let err = unpinned.validate().unwrap_err().to_string();
        assert!(err.contains("placement.node"), "unexpected error: {err}");

        // Pin node, still StartFirst -> must fail.
        db.placement.node = Some("km-db-1".to_owned());
        let mut services = BTreeMap::new();
        services.insert("db".to_owned(), db.clone());
        let start_first = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: volumes.clone(),
            secrets: BTreeSet::new(),
        };
        let err = start_first.validate().unwrap_err().to_string();
        assert!(err.contains("stop-first"), "unexpected error: {err}");

        // Switch to StopFirst -> valid.
        db.update.order = UpdateOrder::StopFirst;
        let mut services = BTreeMap::new();
        services.insert("db".to_owned(), db.clone());
        let valid = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: volumes.clone(),
            secrets: BTreeSet::new(),
        };
        valid
            .validate()
            .expect("pinned stop-first volume must validate");

        // Two services mounting the same writable volume -> must fail.
        let mut services = BTreeMap::new();
        services.insert("db".to_owned(), db.clone());
        services.insert("db2".to_owned(), db);
        let shared = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes,
            secrets: BTreeSet::new(),
        };
        assert!(
            shared
                .validate()
                .unwrap_err()
                .to_string()
                .contains("single-writer")
        );
    }

    #[test]
    fn rejects_invalid_specs_cron_paths_and_unknown_fields() {
        let base = || minimal_service();

        // Malformed image
        let mut s = base();
        s.image = ":::@@".to_owned();
        assert!(
            s.validate("api", &BTreeSet::new(), &BTreeSet::new())
                .is_err()
        );

        // CRLF in HTTP healthcheck path
        let mut s = base();
        s.healthcheck.as_mut().unwrap().probe = HealthProbe::Http {
            path: "/x HTTP/1.1\r\nHost: evil".to_owned(),
            port: 80,
        };
        assert!(
            s.validate("api", &BTreeSet::new(), &BTreeSet::new())
                .is_err()
        );

        // Path traversal & /run/secrets volume targets
        let vols: BTreeSet<String> = ["pg".to_owned()].into();
        for bad_target in [
            "/",
            "/../etc",
            "/var/../etc",
            "/run/secrets",
            "/run/secrets/db",
        ] {
            let mut s = base();
            s.volumes.push(VolumeMount {
                volume: "pg".to_owned(),
                target: bad_target.to_owned(),
                read_only: true,
            });
            assert!(
                s.validate("api", &vols, &BTreeSet::new()).is_err(),
                "must reject target {bad_target}"
            );
        }

        // Reserved io.kiri.* label
        let mut s = base();
        s.labels
            .insert("io.kiri.task.id".to_owned(), "spoof".to_owned());
        assert!(
            s.validate("api", &BTreeSet::new(), &BTreeSet::new())
                .is_err()
        );

        // Port 0 in expose
        let mut s = base();
        s.expose = vec![0];
        assert!(
            s.validate("api", &BTreeSet::new(), &BTreeSet::new())
                .is_err()
        );

        // Excess replicas
        let mut s = base();
        s.replicas = u32::MAX;
        assert!(
            s.validate("api", &BTreeSet::new(), &BTreeSet::new())
                .is_err()
        );

        // NUL in env value
        let mut s = base();
        s.env.insert("A".to_owned(), "x\0y".to_owned());
        assert!(
            s.validate("api", &BTreeSet::new(), &BTreeSet::new())
                .is_err()
        );

        // IP literal domain
        assert!(validate_host("10.0.0.1").is_err());
        assert!(validate_host("api.example.com").is_ok());

        // Bad cron expressions
        for bad in [
            "+5 * * * *",
            "0 0 31 2 *",
            "0 0 31 4 *",
            "0\t2 * * *",
            "0 2\n* * *",
        ] {
            assert!(
                validate_cron_5field(bad).is_err(),
                "must reject cron {bad:?}"
            );
        }
        assert!(validate_cron_5field("0 2 * * *").is_ok());
        assert!(validate_cron_5field("*/15 0-6 * 2 0,7").is_ok());

        // Cron matching check: 1970-01-01 02:00 UTC = epoch minute 120 (Thursday, dow=4)
        assert!(cron_matches_utc_minute("0 2 * * *", 120).unwrap());
        assert!(!cron_matches_utc_minute("0 2 * * *", 121).unwrap());
        assert!(cron_matches_utc_minute("0 2 1 1 4", 120).unwrap());

        // Unknown fields rejected by serde
        assert!(
            serde_json::from_str::<ServiceSpec>(
                r#"{"image":"nginx","replica":5,"privileged":true}"#
            )
            .is_err()
        );

        // Secret digest validation & underscore secret names
        assert!(validate_secret_name("database_url").is_ok());
        assert!(validate_secret_digest("hunter2").is_err());
        assert!(validate_secret_digest(&format!("sha256:{}", "a".repeat(64))).is_ok());

        // Aggregate GPU CDI alias rejected
        assert!(!is_specific_gpu_cdi_id("nvidia.com/gpu=all"));
        assert!(is_specific_gpu_cdi_id("nvidia.com/gpu=0"));
    }
}
