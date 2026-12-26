//! Subcommand implementations for `kiri-imgbuild`.

pub mod ab_disk;
pub mod hetzner;
pub mod join_kit;
pub mod secure_iso;
pub mod thinkpad_usb;

use crate::{BuildError, BuildResult};

/// Take the next CLI argument value for `flag`, returning a clear error if missing.
pub fn next_arg(args: &[String], i: &mut usize, flag: &str) -> BuildResult<String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| BuildError::msg(format!("missing value for {flag}")))
}

/// Parse an unsigned integer CLI argument value for `flag`.
pub fn next_u64(args: &[String], i: &mut usize, flag: &str) -> BuildResult<u64> {
    let raw = next_arg(args, i, flag)?;
    raw.parse::<u64>()
        .map_err(|_| BuildError::msg(format!("invalid integer for {flag}: '{raw}'")))
}
