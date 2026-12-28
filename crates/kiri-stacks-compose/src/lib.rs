//! Docker Compose and Swarm YAML translator, `x-kiri` extension parser, and migration analyzer
//! for Kiri Stacks.
//!
//! Pure logic only: zero filesystem or `std::env` access. Callers supply `.env` variables
//! explicitly via [`TranslateOptions`] (optionally parsed with [`parse_dotenv`]).
//!
//! Every key in the input Compose document is audited explicitly so unsupported or unsafe fields
//! are never silently dropped.

mod deploy;
mod diagnostic;
mod env;
mod parse_values;
mod render;
mod service_fields;
mod translate;
mod x_kiri;
mod yaml_util;

pub use diagnostic::{
    ComposeError, Diagnostic, DiagnosticSeverity, MigrationReport, SecretCandidate,
    TranslateOptions, TranslateResult,
};
pub use env::{
    MAX_DOTENV_BYTES, MAX_INTERPOLATED_BYTES, MAX_TOTAL_INTERPOLATED_BYTES, parse_dotenv,
};
pub use render::render_compose_yaml;
pub use translate::{analyze_migration, translate_compose};
pub use yaml_util::{
    MAX_COMPOSE_BYTES, MAX_EXPANDED_BYTES, MAX_YAML_DEPTH, MAX_YAML_KEY_BYTES, MAX_YAML_NODES,
};
