#![forbid(unsafe_code)]

use std::process::ExitCode;

use kiri_imgbuild::cmd::{ab_disk, hetzner, join_kit, secure_iso, thinkpad_usb};

fn print_top_help() {
    println!(
        "kiri-imgbuild - Pure-Rust Kiri Linux disk, UEFI ISO, A/B bundle, and join-kit builder\n\n\
         Usage:\n\
           kiri-imgbuild <SUBCOMMAND> [OPTIONS]\n\n\
         Subcommands:\n\
           ab-disk          Build a 4-partition GPT A/B disk image (KIRI_BOOT, ROOT_A, ROOT_B, KIRI_STATE)\n\
           secure-iso       Build UEFI Secure Boot ISO, A/B bundle, and cloud GPT .raw.gz (arm64/amd64)\n\
           hetzner          Build Hetzner Cloud x86_64 raw disk, ISO, and 0.2.0/0.2.1 A/B bundles\n\
           thinkpad-usb     Build a 5-partition x86_64 UEFI ThinkPad USB/QEMU disk image\n\
           join-kit         Build portable arm64 + amd64 LAN/homelab join kits\n\
           kernel-resolve   Resolve Alpine 3.21 linux-lts kernel and KVM/VFIO modules\n\
           smoke-initramfs  Build a minimal QEMU boot smoke initramfs.cpio.gz\n\
           gpt-offset       Print byte offset of a 0-based GPT partition index\n\n\
         Run `kiri-imgbuild <SUBCOMMAND> --help` for subcommand-specific options."
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_top_help();
        return ExitCode::SUCCESS;
    }

    let sub = args[0].as_str();
    let rest = &args[1..];
    let res = match sub {
        "ab-disk" => ab_disk::run(rest),
        "secure-iso" => secure_iso::run(rest),
        "hetzner" => hetzner::run_hetzner(rest),
        "thinkpad-usb" => thinkpad_usb::run(rest),
        "join-kit" => join_kit::run(rest),
        "kernel-resolve" => hetzner::run_kernel_resolve(rest),
        "smoke-initramfs" => hetzner::run_smoke_initramfs(rest),
        "gpt-offset" => hetzner::run_gpt_offset(rest),
        other => {
            eprintln!("error: unknown subcommand '{other}' (run `kiri-imgbuild --help`)");
            return ExitCode::FAILURE;
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
