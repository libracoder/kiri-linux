use std::collections::BTreeMap;

use kiri_stacks_proto::{StackSpec, ValidationError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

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
