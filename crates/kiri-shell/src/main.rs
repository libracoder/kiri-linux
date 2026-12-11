//! kiri-shell: the Kiri Linux desktop UI, a pure-Rust Wayland layer-shell client.
//!
//!   kiri-shell                                   run the live desktop (Linux, wlr-layer-shell)
//!   kiri-shell --preview-png <path> [--state <file>] [--width N] [--height N]
//!                                                render a composite PNG (macOS and Linux)

mod render;
mod state;
#[cfg(target_os = "linux")]
mod wayland;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_WIDTH: u32 = 1280;
const DEFAULT_HEIGHT: u32 = 800;
const MAX_DIMENSION: u32 = 8192;

const USAGE: &str = "\
usage:
  kiri-shell                                   run the live desktop (Linux)
  kiri-shell --preview-png <path> [options]    render a composite preview PNG

options (with --preview-png):
  --state <file>    theme document (default: ~/.config/kiri/shell-state.json)
  --width <N>       canvas width in pixels (default 1280)
  --height <N>      canvas height in pixels (default 800)";

#[derive(Debug, PartialEq)]
enum Command {
    Daemon,
    Preview {
        out: PathBuf,
        state: Option<PathBuf>,
        width: u32,
        height: u32,
    },
    Help,
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let mut out: Option<PathBuf> = None;
    let mut state: Option<PathBuf> = None;
    let mut width = DEFAULT_WIDTH;
    let mut height = DEFAULT_HEIGHT;
    let mut preview_only_flags: Vec<&str> = Vec::new();

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--preview-png" => out = Some(PathBuf::from(next_value(&mut iter, "--preview-png")?)),
            "--state" => {
                preview_only_flags.push("--state");
                state = Some(PathBuf::from(next_value(&mut iter, "--state")?));
            }
            "--width" => {
                preview_only_flags.push("--width");
                width = parse_dimension(next_value(&mut iter, "--width")?, "--width")?;
            }
            "--height" => {
                preview_only_flags.push("--height");
                height = parse_dimension(next_value(&mut iter, "--height")?, "--height")?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    match out {
        Some(out) => Ok(Command::Preview {
            out,
            state,
            width,
            height,
        }),
        None if !preview_only_flags.is_empty() => Err(format!(
            "{} only applies with --preview-png",
            preview_only_flags.join(", ")
        )),
        None => Ok(Command::Daemon),
    }
}

fn next_value<'a, I>(iter: &mut I, flag: &str) -> Result<&'a str, String>
where
    I: Iterator<Item = &'a String>,
{
    iter.next()
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn parse_dimension(value: &str, flag: &str) -> Result<u32, String> {
    match value.parse::<u32>() {
        Ok(n) if (1..=MAX_DIMENSION).contains(&n) => Ok(n),
        _ => Err(format!(
            "{flag} must be between 1 and {MAX_DIMENSION}, got {value:?}"
        )),
    }
}

/// HH:MM in UTC. Preview runs have no timezone database to ask, so this is the honest clock.
fn utc_clock() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let minutes = (secs / 60) % (24 * 60);
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

fn preview(out: &Path, state_path: Option<&Path>, width: u32, height: u32) -> ExitCode {
    let state_file = state_path.map_or_else(state::default_state_path, Path::to_path_buf);
    let state = state::load_state(&state_file, Path::new(state::TELEMETRY_PATH));
    let pixmap = render::render_composite_preview(width, height, &state, &utc_clock());
    match render::write_pixmap_png(&pixmap, out) {
        Ok(()) => {
            println!(
                "kiri-shell: wrote {} ({}x{}, theme {})",
                out.display(),
                width,
                height,
                state.theme_name
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kiri-shell: cannot write {}: {err}", out.display());
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn daemon() -> ExitCode {
    let state_path = state::default_state_path();
    match wayland::run(&state_path, Path::new(state::TELEMETRY_PATH)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("kiri-shell: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn daemon() -> ExitCode {
    eprintln!(
        "kiri-shell: the live desktop needs Linux with a wlr-layer-shell Wayland compositor."
    );
    eprintln!("On this system, render a preview instead: kiri-shell --preview-png kiri-shell.png");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::Preview {
            out,
            state,
            width,
            height,
        }) => preview(&out, state.as_deref(), width, height),
        Ok(Command::Daemon) => daemon(),
        Err(message) => {
            eprintln!("kiri-shell: {message}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn no_arguments_runs_the_daemon() {
        assert_eq!(parse_args(&args(&[])), Ok(Command::Daemon));
    }

    #[test]
    fn preview_takes_defaults_and_overrides() {
        assert_eq!(
            parse_args(&args(&["--preview-png", "out.png"])),
            Ok(Command::Preview {
                out: PathBuf::from("out.png"),
                state: None,
                width: 1280,
                height: 800,
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "--preview-png",
                "out.png",
                "--state",
                "s.json",
                "--width",
                "640",
                "--height",
                "400",
            ])),
            Ok(Command::Preview {
                out: PathBuf::from("out.png"),
                state: Some(PathBuf::from("s.json")),
                width: 640,
                height: 400,
            })
        );
    }

    #[test]
    fn bad_input_is_rejected() {
        assert!(parse_args(&args(&["--preview-png"])).is_err());
        assert!(parse_args(&args(&["--preview-png", "x.png", "--width", "0"])).is_err());
        assert!(parse_args(&args(&["--width", "640"])).is_err());
        assert!(parse_args(&args(&["--bogus"])).is_err());
    }
}
