use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{StackSpec, ValidationError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum blocking `Error` diagnostics retained for one Compose document.
pub(crate) const MAX_ERROR_DIAGNOSTICS: usize = 256;
/// Maximum non-blocking (`Warning` / `Info`) diagnostics retained for one Compose document.
pub(crate) const MAX_NON_ERROR_DIAGNOSTICS: usize = 256;
/// Maximum cumulative bytes retained for `Error` diagnostics (256 KiB).
pub(crate) const MAX_ERROR_DIAG_BYTES: usize = 256 * 1024;
/// Maximum cumulative bytes retained for non-blocking diagnostics (256 KiB).
pub(crate) const MAX_NON_ERROR_DIAG_BYTES: usize = 256 * 1024;
/// Maximum retained byte length for one diagnostic YAML path.
const MAX_DIAG_PATH_BYTES: usize = 256;
/// Maximum retained byte length for one diagnostic message or hint.
const MAX_DIAG_TEXT_BYTES: usize = 512;

/// Bounded diagnostic collector that prevents adversarial inputs from amplifying memory through
/// diagnostic vectors while reserving independent capacity for blocking errors.
#[derive(Debug, Default)]
pub(crate) struct DiagSink {
    diags: Vec<Diagnostic>,
    error_count: usize,
    non_error_count: usize,
    error_bytes: usize,
    non_error_bytes: usize,
    truncated: bool,
}

impl DiagSink {
    pub(crate) fn push(&mut self, mut diag: Diagnostic) {
        truncate_utf8(&mut diag.path, MAX_DIAG_PATH_BYTES);
        truncate_utf8(&mut diag.message, MAX_DIAG_TEXT_BYTES);
        if let Some(hint) = &mut diag.hint {
            truncate_utf8(hint, MAX_DIAG_TEXT_BYTES);
        }
        let diag_bytes = diag.path.len()
            + diag.code.len()
            + diag.message.len()
            + diag.hint.as_ref().map_or(0, String::len);

        if diag.severity == DiagnosticSeverity::Error {
            if self.error_count >= MAX_ERROR_DIAGNOSTICS
                || self.error_bytes.saturating_add(diag_bytes) > MAX_ERROR_DIAG_BYTES
            {
                self.truncated = true;
                return;
            }
            self.error_count += 1;
            self.error_bytes = self.error_bytes.saturating_add(diag_bytes);
        } else {
            if self.non_error_count >= MAX_NON_ERROR_DIAGNOSTICS
                || self.non_error_bytes.saturating_add(diag_bytes) > MAX_NON_ERROR_DIAG_BYTES
            {
                self.truncated = true;
                return;
            }
            self.non_error_count += 1;
            self.non_error_bytes = self.non_error_bytes.saturating_add(diag_bytes);
        }
        self.diags.push(diag);
    }

    pub(crate) fn has_errors(&self) -> bool {
        self.error_count > 0
    }

    pub(crate) fn into_vec(mut self) -> Vec<Diagnostic> {
        if self.truncated {
            self.diags.push(Diagnostic::warning(
                "<root>",
                "diagnostics_truncated",
                "additional diagnostics were omitted because the diagnostic budget was reached",
                Some("Fix the reported issues first and re-run migration analysis.".to_owned()),
            ));
        }
        self.diags
    }
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let keep = max_bytes.saturating_sub(3);
    let mut end = keep.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str("...");
}

/// Severity of a Compose translation or migration diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiagnosticSeverity {
    /// Informational note (behavior difference or automatic normalization).
    Info,
    /// Non-blocking warning (feature ignored or recommended migration step).
    Warning,
    /// Blocking issue that prevents deploying the Compose file as-is.
    Error,
}

/// Structured diagnostic pointing at one exact YAML path inside a Compose file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Diagnostic severity.
    pub severity: DiagnosticSeverity,
    /// Dotted YAML path (e.g. `services.web.build`, `services.db.volumes[0]`).
    pub path: String,
    /// Stable machine-readable diagnostic code (e.g. `unsupported_build`).
    pub code: String,
    /// Human-readable explanation.
    pub message: String,
    /// Actionable migration or fix suggestion.
    pub hint: Option<String>,
}

impl Diagnostic {
    /// Creates an error diagnostic.
    pub fn error(
        path: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            severity: DiagnosticSeverity::Error,
            path: path.into(),
            code: code.into(),
            message: message.into(),
            hint: Some(hint.into()),
        }
    }

    /// Creates a warning diagnostic.
    pub fn warning(
        path: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            severity: DiagnosticSeverity::Warning,
            path: path.into(),
            code: code.into(),
            message: message.into(),
            hint,
        }
    }

    /// Creates an informational diagnostic.
    pub fn info(
        path: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            severity: DiagnosticSeverity::Info,
            path: path.into(),
            code: code.into(),
            message: message.into(),
            hint,
        }
    }
}

/// Plaintext environment variable detected as a likely secret during Compose migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretCandidate {
    /// Service declaring the environment variable.
    pub service: String,
    /// Environment variable name (e.g. `POSTGRES_PASSWORD`).
    pub env_key: String,
    /// Suggested Kiri Stacks secret name (valid secret identifier, e.g. `postgres_password`).
    pub suggested_secret: String,
}

/// Options controlling Compose translation and variable interpolation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TranslateOptions {
    /// Stack name override (takes precedence over top-level `name:` in `compose.yml`).
    pub stack_name: Option<String>,
    /// Environment variables available for `${VAR}` interpolation (from `.env` or shell).
    pub env: BTreeMap<String, String>,
    /// Active Docker Compose profiles (`--profile`). Services declaring `profiles:` are only
    /// included when at least one of their profile names is present here.
    pub profiles: BTreeSet<String>,
}

/// Successful result of translating a Compose file into a validated [`StackSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslateResult {
    /// Validated Kiri Stacks specification ready for deployment or `compute_plan`.
    pub spec: StackSpec,
    /// Non-blocking warnings and informational notes collected during translation.
    pub diagnostics: Vec<Diagnostic>,
    /// Plaintext environment variables that look like secrets.
    pub secret_candidates: Vec<SecretCandidate>,
}

/// Full migration analysis report (never aborts on the first unsupported Compose field).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Validated [`StackSpec`] if zero blocking errors occurred.
    pub spec: Option<StackSpec>,
    /// All diagnostics (errors, warnings, and informational notes) in deterministic order.
    pub diagnostics: Vec<Diagnostic>,
    /// Plaintext environment variables recommended for conversion into Kiri `secrets:`.
    pub secret_candidates: Vec<SecretCandidate>,
}

impl MigrationReport {
    /// Returns true if the Compose file has no blocking errors and produced a valid [`StackSpec`].
    pub fn is_deployable(&self) -> bool {
        self.spec.is_some()
            && !self
                .diagnostics
                .iter()
                .any(|d| d.severity == DiagnosticSeverity::Error)
    }

    /// Returns all blocking error diagnostics.
    pub fn errors(&self) -> Vec<&Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect()
    }
}

/// Fatal or blocking error returned by Compose translation helpers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ComposeError {
    /// Input exceeded a safety bound (file size, nesting depth, node count, or interpolation cap).
    #[error("compose limit exceeded: {0}")]
    LimitExceeded(String),
    /// Invalid YAML syntax or non-mapping document root.
    #[error("invalid compose YAML: {0}")]
    Yaml(String),
    /// Invalid `.env` syntax.
    #[error("invalid .env file at line {line}: {message}")]
    InvalidDotenv {
        /// 1-based line number.
        line: usize,
        /// Explanation.
        message: String,
    },
    /// Required `${VAR:?message}` variable was missing or empty.
    #[error("missing variable {var} at {path}: {message}")]
    MissingVariable {
        /// YAML path where interpolation failed.
        path: String,
        /// Missing variable name.
        var: String,
        /// Error message from the Compose expression.
        message: String,
    },
    /// One or more blocking Compose translation diagnostics were raised.
    #[error("compose file has {} blocking issue(s); first at {}: {}", diagnostics.len(), diagnostics.first().map_or("<root>", |d| d.path.as_str()), diagnostics.first().map_or("unknown", |d| d.message.as_str()))]
    Unsupported {
        /// Blocking diagnostics collected across the document.
        diagnostics: Vec<Diagnostic>,
    },
    /// Resulting `StackSpec` failed Phase 1 invariant validation.
    #[error("invalid stack spec: {0}")]
    Validation(#[from] ValidationError),
}
