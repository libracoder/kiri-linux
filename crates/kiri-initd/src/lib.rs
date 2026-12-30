//! Cross-platform building blocks of `kiri-initd` that other crates may drive in tests:
//! the Kiri Hive worker agent and the `kiri-edge` HTTP reverse proxy. The binary supplies the
//! real Linux container runtime (`hive_runtime.rs`); nothing here needs root or Linux.

pub mod edge_proxy;
pub mod hive_worker;
