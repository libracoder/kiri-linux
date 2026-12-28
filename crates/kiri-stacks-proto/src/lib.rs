//! Versioned protocol types and validation primitives for Kiri Stacks.
//!
//! Kept intentionally small and portable (Serde types and pure validation only,
//! with zero database, TLS, or OS dependencies) so both `kiri-linux` and the
//! cross-platform `kiri` client share one canonical contract.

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

mod runtime;
mod spec;
#[cfg(test)]
mod tests;
mod validate;

pub use runtime::*;
pub use spec::*;
pub use validate::*;
