//! Kiri Fleet control-plane daemon (`kiri-fleetd`) and embedded live Fleet Web Console.

pub mod acme;
pub mod commands;
pub mod console_api;
pub mod db;
pub mod http;
pub mod netboot;
pub mod observe;
pub mod oidc;
pub mod pg;
pub mod stacks;
mod stacks_http;
pub mod state;
mod vm_console;
mod yaml_lite;
