//! `kiri-imgbuild secure-iso`: UEFI Secure Boot ISO, A/B upgrade bundle, and cloud GPT `.raw.gz` builder for arm64 and amd64.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use flate2::Compression;
use serde::Serialize;

use crate::alpine::{
    ApkRecord, fetch_and_extract_apk, filter_available_gpu_modules, gpu_modules_for_arch,
    load_alpine_index, module_key, render_gpu_drivers_conf, render_gpu_modules_conf,
    render_kvm_modprobe_conf, render_kvm_modules_conf, vm_files_with_meta,
};
use crate::bios::{
    BiosBootMode, BiosGrubPayloads, build_bios_grub_payloads, patch_bios_boot_mbr,
    patch_bios_core_img,
};
use crate::cmd::{next_arg, next_u64};
use crate::cpio::{CpioEntry, S_IFDIR, S_IFLNK, S_IFREG, cpio_newc};
use crate::debian::{ArchSpec, arch_spec, ensure_secure_boot_chain};
use crate::ext4::{find_mkfs_ext4, make_ext4};
use crate::fat32::write_fat32_file;
use crate::gpt::{
    BIOS_BOOT_GUID, EFI_SYSTEM_GUID, LINUX_DATA_GUID, MIB, PartitionSpec, compute_layout,
    mib_to_sectors, protective_mbr, verify_bios_boot_disk, verify_raw_disk,
    write_gpt_disk_with_mbr,
};
use crate::iso9660::{IsoOptions, build_iso_image};
use crate::{
    BuildError, BuildResult, TempDirGuard, compress_gzip_bytes, compress_gzip_file,
    create_unique_sibling, log, repo_root, sha256_file, source_date_epoch, write_atomic,
};

const BIOS_BOOT_MIB: u64 = 1;
const KIRI_BOOT_MIB: u64 = 1024;

/// CLI arguments for `kiri-imgbuild secure-iso`.
#[derive(Debug, Clone)]
pub struct SecureIsoArgs {
    pub arch: String,
    pub out: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub initd: Option<PathBuf>,
    pub version: String,
    pub iso_name: Option<String>,
    pub bundle_name: Option<String>,
    pub manifest_name: Option<String>,
    pub cloud_raw_name: Option<String>,
    pub cloud_size_mib: u64,
    pub build: bool,
    pub no_vm_runtime: bool,
    pub with_gpu_drivers: bool,
    pub cmdline_extra: String,
    pub bios_boot: BiosBootMode,
    pub grub_bios_dir: Option<PathBuf>,
}

impl Default for SecureIsoArgs {
    fn default() -> Self {
        Self {
            arch: "arm64".to_string(),
            out: None,
            cache_dir: None,
            initd: None,
            version: "0.2.0-beta.5".to_string(),
            iso_name: None,
            bundle_name: None,
            manifest_name: None,
            cloud_raw_name: None,
            cloud_size_mib: 1536,
            build: false,
            no_vm_runtime: false,
            with_gpu_drivers: false,
            cmdline_extra: String::new(),
            bios_boot: BiosBootMode::Auto,
            grub_bios_dir: None,
        }
    }
}

pub fn print_help() {
    println!(
        "Usage: kiri-imgbuild secure-iso [OPTIONS]\n\n\
         Build UEFI Secure Boot (and hybrid Legacy BIOS on amd64) Kiri Linux ISOs, A/B bundles, and cloud GPT disks.\n\n\
         Options:\n\
           --arch <arm64|amd64>          Target architecture (default: arm64)\n\
           --out <DIR>                   Output directory (default: dist/<arch>)\n\
           --cache-dir <DIR>             Download cache directory\n\
           --initd <PATH>                Pre-built static kiri-initd binary path\n\
           --version <VER>               OS version string (default: 0.2.0-beta.5)\n\
           --iso-name <NAME>             Override output ISO filename\n\
           --bundle-name <NAME>          Also emit an A/B OS upgrade bundle tarball\n\
           --manifest-name <NAME>        Also emit a release manifest JSON alongside --bundle-name\n\
           --cloud-raw-name <NAME>       Also emit a pre-partitioned GPT .raw.gz cloud disk image\n\
           --cloud-size-mib <N>          Virtual disk size in MiB for --cloud-raw-name (default: 1536)\n\
           --bios-boot <auto|require|off> Legacy BIOS (SeaBIOS/i386-pc) boot mode on amd64 (default: auto)\n\
           --grub-bios-dir <DIR>         Override GRUB i386-pc module directory (default: /usr/lib/grub/i386-pc)\n\
           --build                       Compile kiri-initd via cargo zigbuild\n\
           --no-vm-runtime               Omit QEMU/KVM, qemu-img, and UEFI firmware from initramfs\n\
           --with-gpu-drivers            Also bundle open GPU firmware and module autoload hooks\n\
           --cmdline-extra <STR>         Extra kernel command-line parameters\n\
           -h, --help                    Show this help"
    );
}

pub fn run(raw_args: &[String]) -> BuildResult<()> {
    let mut args = SecureIsoArgs::default();
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--arch" => args.arch = next_arg(raw_args, &mut i, "--arch")?,
            "--out" => args.out = Some(PathBuf::from(next_arg(raw_args, &mut i, "--out")?)),
            "--cache-dir" => {
                args.cache_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--cache-dir")?))
            }
            "--initd" => args.initd = Some(PathBuf::from(next_arg(raw_args, &mut i, "--initd")?)),
            "--version" => args.version = next_arg(raw_args, &mut i, "--version")?,
            "--iso-name" => args.iso_name = Some(next_arg(raw_args, &mut i, "--iso-name")?),
            "--bundle-name" => {
                args.bundle_name = Some(next_arg(raw_args, &mut i, "--bundle-name")?)
            }
            "--manifest-name" => {
                args.manifest_name = Some(next_arg(raw_args, &mut i, "--manifest-name")?)
            }
            "--cloud-raw-name" => {
                args.cloud_raw_name = Some(next_arg(raw_args, &mut i, "--cloud-raw-name")?)
            }
            "--cloud-size-mib" => {
                args.cloud_size_mib = next_u64(raw_args, &mut i, "--cloud-size-mib")?
            }
            "--build" => args.build = true,
            "--no-vm-runtime" => args.no_vm_runtime = true,
            "--with-gpu-drivers" => args.with_gpu_drivers = true,
            "--cmdline-extra" => {
                args.cmdline_extra = next_arg(raw_args, &mut i, "--cmdline-extra")?
            }
            "--bios-boot" => {
                let raw = next_arg(raw_args, &mut i, "--bios-boot")?;
                args.bios_boot = BiosBootMode::parse(&raw)?;
            }
            "--grub-bios-dir" => {
                args.grub_bios_dir =
                    Some(PathBuf::from(next_arg(raw_args, &mut i, "--grub-bios-dir")?))
            }
            other => {
                return Err(BuildError::msg(format!(
                    "unknown argument for secure-iso: '{other}'"
                )));
            }
        }
        i += 1;
    }

    let arch = arch_spec(&args.arch)?;
    // Validate BIOS boot toolchain upfront before expensive downloads.
    let bios = build_bios_grub_payloads(args.bios_boot, arch.is_arm64, args.grub_bios_dir.as_deref())?;
    let root = repo_root();
    let t0 = Instant::now();
    let out_dir = args
        .out
        .unwrap_or_else(|| root.join("dist").join(arch.out_subdir));
    let cache_dir = args
        .cache_dir
        .unwrap_or_else(|| root.join("dist").join(arch.cache_subdir));
    fs::create_dir_all(&out_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", out_dir.display()), e))?;
    fs::create_dir_all(&cache_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", cache_dir.display()), e))?;

    let initd_path = match args.initd {
        Some(p) => {
            if !p.is_file() {
                return Err(BuildError::msg(format!(
                    "missing --initd binary: {}",
                    p.display()
                )));
            }
            p
        }
        None => build_initd(&root, &arch, args.build)?,
    };

    let initd_bytes = fs::read(&initd_path)
        .map_err(|e| BuildError::io(format!("read {}", initd_path.display()), e))?;
    let index = load_alpine_index(&cache_dir, arch.alpine_arch, "main")?;
    let sb = ensure_secure_boot_chain(&cache_dir, &arch, args.with_gpu_drivers)?;
    let (initramfs_gz, mut components) = build_initramfs_gz(
        &cache_dir,
        &arch,
        &index,
        &initd_bytes,
        &sb.modules,
        &args.version,
        !args.no_vm_runtime,
        args.with_gpu_drivers,
    )?;
    components.insert("debian_base".to_string(), "12 (bookworm)".to_string());
    components.insert("linux_kernel".to_string(), sb.kernel_version.clone());
    components.insert("linux_kernel_package".to_string(), sb.kernel_package.clone());
    components.insert("shim".to_string(), sb.shim_version.clone());
    components.insert("grub".to_string(), sb.grub_version.clone());
    if let Some(ref b) = bios {
        components.insert("grub_bios".to_string(), b.grub_version.clone());
    }

    let mut extra_iso_inline = BTreeMap::new();
    if let Some(ref b) = bios {
        extra_iso_inline.insert("boot/grub/i386-pc/boot.img".to_string(), b.boot_img.clone());
        extra_iso_inline.insert("boot/grub/i386-pc/core.img".to_string(), b.core_img.clone());
    }

    let iso_name = args.iso_name.as_deref().unwrap_or(arch.iso_name);
    let iso_path = build_iso_image(&IsoOptions {
        out_dir: &out_dir,
        cmdline_extra: &args.cmdline_extra,
        grub_efi: &sb.boot_efi,
        vmlinuz: &sb.vmlinuz,
        initramfs_gz: &initramfs_gz,
        efi_name: arch.efi_boot_name,
        iso_name,
        base_cmdline: arch.base_cmdline,
        arm64: arch.is_arm64,
        extra_efi_files: Some(&sb.extra_efi),
        extra_iso_files: None,
        custom_grub_cfg: None,
        bios_eltorito: bios.as_ref().map(|b| b.eltorito_img.as_slice()),
        extra_inline_files: (!extra_iso_inline.is_empty()).then_some(&extra_iso_inline),
    })?;

    let mut bundle_sha256 = sha256_file(&iso_path)?;
    if let Some(bundle_name) = &args.bundle_name {
        let (bundle_path, manifest_path, digest) = build_ab_bundle(
            &out_dir,
            bundle_name,
            args.manifest_name.as_deref(),
            &args.version,
            &arch,
            &sb.vmlinuz,
            &initramfs_gz,
            &components,
        )?;
        bundle_sha256 = digest.clone();
        let bsize = fs::metadata(&bundle_path)
            .map_err(|e| BuildError::io("stat bundle", e))?
            .len();
        log(&format!(
            "Built {} A/B bundle: {} ({bsize} B, sha256={digest})",
            arch.name,
            bundle_path.display()
        ));
        if let Some(mp) = manifest_path {
            log(&format!("Wrote release manifest: {}", mp.display()));
        }
    }

    if let Some(cloud_raw_name) = &args.cloud_raw_name {
        let gz_path = build_cloud_raw_gz(
            &out_dir,
            cloud_raw_name,
            args.cloud_size_mib,
            &args.cmdline_extra,
            &args.version,
            &arch,
            &sb.boot_efi,
            &sb.extra_efi,
            &sb.vmlinuz,
            &initramfs_gz,
            &bundle_sha256,
            bios.as_ref(),
        )?;
        let csize = fs::metadata(&gz_path)
            .map_err(|e| BuildError::io("stat cloud raw gz", e))?
            .len();
        log(&format!(
            "Built {} cloud GPT raw.gz: {} ({csize} B, sha256={})",
            arch.name,
            gz_path.display(),
            sha256_file(&gz_path)?
        ));
    }

    let iso_size = fs::metadata(&iso_path)
        .map_err(|e| BuildError::io("stat iso", e))?
        .len();
    let boot_mode_label = if bios.is_some() {
        "hybrid BIOS+UEFI Secure Boot ISO"
    } else {
        "UEFI Secure Boot ISO"
    };
    log(&format!(
        "Built {} {boot_mode_label} in {:.1}s: {} ({iso_size} B, sha256={})",
        arch.name,
        t0.elapsed().as_secs_f64(),
        iso_path.display(),
        sha256_file(&iso_path)?
    ));
    Ok(())
}

fn build_initd(root: &Path, arch: &ArchSpec, force_build: bool) -> BuildResult<PathBuf> {
    let initd = root
        .join("target")
        .join(arch.rust_target)
        .join("release")
        .join("kiri-initd");
    if force_build || !initd.is_file() {
        log(&format!(
            "building kiri-initd for {} via cargo zigbuild",
            arch.rust_target
        ));
        let status = Command::new("cargo")
            .args([
                "zigbuild",
                "--locked",
                "--release",
                "--target",
                arch.rust_target,
                "-p",
                "kiri-initd",
            ])
            .current_dir(root)
            .status()
            .map_err(|e| BuildError::io("spawn cargo zigbuild", e))?;
        if !status.success() {
            return Err(BuildError::msg(format!(
                "cargo zigbuild for {} failed ({status})",
                arch.rust_target
            )));
        }
    }
    if !initd.is_file() {
        return Err(BuildError::msg(format!(
            "missing compiled binary: {}",
            initd.display()
        )));
    }
    Ok(initd)
}

#[allow(clippy::too_many_arguments)]
fn build_initramfs_gz(
    cache: &Path,
    arch: &ArchSpec,
    index: &BTreeMap<String, ApkRecord>,
    initd_bytes: &[u8],
    modules: &[(String, Vec<u8>)],
    os_version: &str,
    with_vm_runtime: bool,
    with_gpu_drivers: bool,
) -> BuildResult<(Vec<u8>, BTreeMap<String, String>)> {
    let mut components: BTreeMap<String, String> = BTreeMap::new();
    components.insert("alpine_base".to_string(), "3.21".to_string());
    if let Some(rec) = index.get("busybox-static") {
        components.insert("busybox".to_string(), rec.version.clone());
    }
    if let Some(rec) = index.get("musl") {
        components.insert("musl".to_string(), rec.version.clone());
    }
    let bb_found = fetch_and_extract_apk(cache, index, "busybox-static", |n, is_file, _| {
        is_file && n.ends_with("busybox.static")
    })?;
    let bb_bytes = bb_found
        .into_values()
        .next()
        .ok_or_else(|| BuildError::msg("busybox-static missing busybox.static"))?
        .data;

    let mut tool_files: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
    let mut tool_links: BTreeMap<String, String> = BTreeMap::new();
    for pkg in [
        "musl",
        "libeconf",
        "libblkid",
        "libuuid",
        "libcom_err",
        "e2fsprogs-libs",
        "e2fsprogs",
        "dosfstools",
    ] {
        if !index.contains_key(pkg) {
            continue;
        }
        let extracted = fetch_and_extract_apk(cache, index, pkg, |norm, is_file, is_symlink| {
            (is_file || is_symlink)
                && (norm.starts_with("lib/ld-musl-")
                    || norm.starts_with("lib/libc.musl-")
                    || norm.starts_with("usr/lib/libeconf")
                    || norm.starts_with("usr/lib/libext2fs")
                    || norm.starts_with("usr/lib/libe2p")
                    || norm.starts_with("usr/lib/libcom_err")
                    || norm.starts_with("usr/lib/libblkid")
                    || norm.starts_with("usr/lib/libuuid")
                    || norm.starts_with("lib/libblkid")
                    || norm.starts_with("lib/libuuid")
                    || matches!(
                        norm,
                        "etc/mke2fs.conf"
                            | "sbin/mkfs.ext4"
                            | "usr/sbin/mkfs.ext4"
                            | "sbin/mke2fs"
                            | "usr/sbin/mke2fs"
                            | "sbin/mkfs.vfat"
                            | "usr/sbin/mkfs.vfat"
                            | "sbin/mkfs.fat"
                            | "usr/sbin/mkfs.fat"
                    ))
        })?;
        for (norm, entry) in extracted {
            if entry.is_symlink {
                tool_links.insert(norm, entry.link_target);
            } else if entry.is_file {
                tool_files.insert(norm, (entry.mode & 0o777, entry.data));
            }
        }
    }

    let dir_mode = S_IFDIR | 0o755;
    let file_mode = S_IFREG | 0o644;
    let exec_mode = S_IFREG | 0o755;
    let link_mode = S_IFLNK | 0o777;

    let mut entries: Vec<CpioEntry> = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut add_entry = |path: &str, mode: u32, data: Vec<u8>| {
        if seen_paths.insert(path.to_string()) {
            entries.push(CpioEntry {
                name: path.to_string(),
                mode,
                data,
            });
        }
    };

    for d in [
        "bin",
        "sbin",
        "usr",
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "usr/share",
        "lib",
        "lib/modules",
        "etc",
        "etc/kiri",
        "etc/modules-load.d",
        "etc/modprobe.d",
        "dev",
        "proc",
        "sys",
        "run",
        "tmp",
        "var",
        "var/lib",
        "var/lib/kiri",
        "boot",
        "boot/kiri",
        "mnt",
        "root",
    ] {
        add_entry(d, dir_mode, Vec::new());
    }

    add_entry("init", exec_mode, initd_bytes.to_vec());
    add_entry("sbin/kiri-initd", exec_mode, initd_bytes.to_vec());
    add_entry("bin/busybox", exec_mode, bb_bytes);
    for app in [
        "sh", "ash", "cat", "cp", "dd", "df", "dmesg", "echo", "grep", "ls", "mkdir", "mount",
        "mv", "ping", "ps", "rm", "sleep", "sync", "umount", "uname",
    ] {
        add_entry(&format!("bin/{app}"), link_mode, b"busybox".to_vec());
    }
    for app in ["blkid", "ip", "poweroff", "reboot", "sysctl"] {
        add_entry(
            &format!("sbin/{app}"),
            link_mode,
            b"../bin/busybox".to_vec(),
        );
    }

    for (path, (mode, data)) in &tool_files {
        let m = if *mode == 0 { 0o755 } else { *mode };
        add_entry(path, S_IFREG | m, data.clone());
    }
    for (path, target) in &tool_links {
        add_entry(path, link_mode, target.as_bytes().to_vec());
    }

    if tool_files.contains_key("usr/sbin/mkfs.fat") || tool_links.contains_key("usr/sbin/mkfs.fat")
    {
        add_entry("sbin/mkfs.fat", link_mode, b"../usr/sbin/mkfs.fat".to_vec());
    }
    if tool_files.contains_key("usr/sbin/mkfs.vfat")
        || tool_links.contains_key("usr/sbin/mkfs.vfat")
    {
        add_entry(
            "sbin/mkfs.vfat",
            link_mode,
            b"../usr/sbin/mkfs.vfat".to_vec(),
        );
    }
    if tool_files.contains_key("usr/sbin/mkfs.ext4")
        || tool_links.contains_key("usr/sbin/mkfs.ext4")
    {
        add_entry(
            "sbin/mkfs.ext4",
            link_mode,
            b"../usr/sbin/mkfs.ext4".to_vec(),
        );
    }

    add_entry(
        "etc/modules-load.d/kiri-kvm.conf",
        file_mode,
        render_kvm_modules_conf(arch.alpine_arch),
    );
    add_entry(
        "etc/modprobe.d/kiri-kvm.conf",
        file_mode,
        render_kvm_modprobe_conf(arch.alpine_arch),
    );

    let mut bundled_gpu_firmware: Vec<String> = Vec::new();
    if with_vm_runtime {
        let vm_bundle = vm_files_with_meta(cache, index, arch.alpine_arch, with_gpu_drivers)?;
        if let Some(ver) = vm_bundle.qemu_version {
            components.insert("qemu".to_string(), ver);
        }
        if let Some(ver) = vm_bundle.firmware_version {
            components.insert("uefi_firmware".to_string(), ver);
        }
        let count = vm_bundle.files.len();
        bundled_gpu_firmware = vm_bundle.bundled_gpu_firmware;
        for entry in vm_bundle.files {
            let parts: Vec<&str> = entry.path.split('/').collect();
            if parts.len() > 1 {
                let mut cur = String::new();
                for &part in &parts[..parts.len() - 1] {
                    if !cur.is_empty() {
                        cur.push('/');
                    }
                    cur.push_str(part);
                    add_entry(&cur, dir_mode, Vec::new());
                }
            }
            if entry.is_symlink() {
                add_entry(&entry.path, link_mode, entry.link_target.into_bytes());
            } else {
                add_entry(&entry.path, entry.mode, entry.data);
            }
        }
        log(&format!(
            "Bundled QEMU/KVM + UEFI VM runtime ({}, gpu_drivers={with_gpu_drivers}): {count} files",
            arch.alpine_arch
        ));
    }

    let (gpu_drivers_conf, gpu_modules_conf) =
        render_secure_iso_gpu_configs(arch, with_gpu_drivers, modules, &bundled_gpu_firmware);
    add_entry("etc/kiri/gpu-drivers.conf", file_mode, gpu_drivers_conf);
    if let Some(gpu_mod_conf) = gpu_modules_conf {
        add_entry("etc/modules-load.d/kiri-gpu.conf", file_mode, gpu_mod_conf);
    }

    let load_order: String = modules
        .iter()
        .map(|(fname, _)| format!("{fname}\n"))
        .collect();
    add_entry("lib/modules/load.order", file_mode, load_order.into_bytes());
    for (fname, raw) in modules {
        add_entry(&format!("lib/modules/{fname}"), file_mode, raw.clone());
    }

    let os_label = format!("Kiri Linux {os_version} ({})", arch.name);
    add_entry(
        "etc/kiri/os-version",
        file_mode,
        format!("{os_label}\n").into_bytes(),
    );
    let default_cfg = format!(
        "schema = \"kiri.node/v1\"\n\n\
         [node]\n\
         hostname = \"kiri-{}\"\n\
         image = \"{os_label}\"\n\
         rollback_timeout_secs = 90\n\n\
         [network.interfaces.eth0]\n\
         dhcp = true\n",
        arch.deb_arch
    );
    add_entry("etc/kiri/node.toml", file_mode, default_cfg.into_bytes());
    add_entry(
        "etc/passwd",
        file_mode,
        b"root:x:0:0:root:/root:/bin/sh\n".to_vec(),
    );
    add_entry("etc/group", file_mode, b"root:x:0:\n".to_vec());
    add_entry(
        "etc/hosts",
        file_mode,
        format!("127.0.0.1 localhost kiri-{}\n", arch.deb_arch).into_bytes(),
    );

    let raw_cpio = cpio_newc(&entries)?;
    let initramfs_gz = compress_gzip_bytes(&raw_cpio, 6, 0, Some("initramfs.cpio"))?;
    Ok((initramfs_gz, components))
}

/// Compute truthful GPU driver metadata (`/etc/kiri/gpu-drivers.conf` and optional
/// `/etc/modules-load.d/kiri-gpu.conf`) reporting ONLY the GPU `.ko` modules and firmware packages
/// actually bundled into the ISO initramfs.
pub(crate) fn render_secure_iso_gpu_configs(
    arch: &ArchSpec,
    with_gpu_drivers: bool,
    bundled_modules: &[(String, Vec<u8>)],
    bundled_firmware_packages: &[String],
) -> (Vec<u8>, Option<Vec<u8>>) {
    let requested_gpu = gpu_modules_for_arch(arch.alpine_arch);
    let present_mod_keys: BTreeSet<String> =
        bundled_modules.iter().map(|(f, _)| module_key(f)).collect();
    let available_gpu = if with_gpu_drivers {
        filter_available_gpu_modules(&requested_gpu, &present_mod_keys)
    } else {
        Vec::new()
    };
    let fw_refs: Vec<&str> = if with_gpu_drivers {
        bundled_firmware_packages
            .iter()
            .map(String::as_str)
            .collect()
    } else {
        Vec::new()
    };
    let drivers_conf =
        render_gpu_drivers_conf(with_gpu_drivers, &requested_gpu, &available_gpu, &fw_refs);
    let modules_conf = with_gpu_drivers.then(|| render_gpu_modules_conf(&available_gpu));
    (drivers_conf, modules_conf)
}

#[derive(Debug, Serialize)]
struct ReleaseManifest {
    image: String,
    arch: String,
    bundle_path: String,
    sha256: String,
    size_bytes: u64,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    components: BTreeMap<String, String>,
}

/// Package `vmlinuz`, `initramfs.cpio.gz`, and `os-version` into a deterministic GNU `.tar.gz` bundle.
pub fn write_ab_bundle_tar_gz(
    bundle_path: &Path,
    vmlinuz: &[u8],
    initramfs_gz: &[u8],
    os_version_bytes: &[u8],
) -> BuildResult<String> {
    let mtime = source_date_epoch();
    let (partial, out_file) = create_unique_sibling(bundle_path, false)?;

    let res: BuildResult<()> = (|| {
        let gz = flate2::GzBuilder::new()
            .mtime(mtime.min(u32::MAX as u64) as u32)
            .write(out_file, Compression::new(6));
        let mut tar = tar::Builder::new(gz);
        for (fname, payload) in [
            ("vmlinuz", vmlinuz),
            ("initramfs.cpio.gz", initramfs_gz),
            ("os-version", os_version_bytes),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(mtime);
            let _ = header.set_username("root");
            let _ = header.set_groupname("root");
            header.set_cksum();
            tar.append_data(&mut header, fname, payload)
                .map_err(|e| BuildError::io(format!("append {fname} to bundle"), e))?;
        }
        let gz = tar
            .into_inner()
            .map_err(|e| BuildError::io("finish bundle tar", e))?;
        let out_file = gz
            .finish()
            .map_err(|e| BuildError::io("finish bundle gzip", e))?;
        out_file
            .sync_all()
            .map_err(|e| BuildError::io("sync bundle", e))?;
        Ok(())
    })();

    if let Err(err) = res {
        let _ = fs::remove_file(&partial);
        return Err(err);
    }
    fs::rename(&partial, bundle_path).map_err(|e| {
        let _ = fs::remove_file(&partial);
        BuildError::io(
            format!("rename {} -> {}", partial.display(), bundle_path.display()),
            e,
        )
    })?;
    sha256_file(bundle_path)
}

#[allow(clippy::too_many_arguments)]
fn build_ab_bundle(
    out_dir: &Path,
    bundle_name: &str,
    manifest_name: Option<&str>,
    os_version: &str,
    arch: &ArchSpec,
    vmlinuz: &[u8],
    initramfs_gz: &[u8],
    components: &BTreeMap<String, String>,
) -> BuildResult<(PathBuf, Option<PathBuf>, String)> {
    let bundle_path = out_dir.join(bundle_name);
    let os_version_bytes = format!("Kiri Linux {os_version} ({})\n", arch.name).into_bytes();
    let digest = write_ab_bundle_tar_gz(&bundle_path, vmlinuz, initramfs_gz, &os_version_bytes)?;
    let size_bytes = fs::metadata(&bundle_path)
        .map_err(|e| BuildError::io("stat bundle", e))?
        .len();

    let manifest_path = if let Some(mname) = manifest_name {
        let mp = out_dir.join(mname);
        let manifest = ReleaseManifest {
            image: format!("Kiri Linux {os_version}"),
            arch: arch.name.to_string(),
            bundle_path: format!("/v1/releases/{os_version}/{}/bundle.tar.gz", arch.name),
            sha256: digest.clone(),
            size_bytes,
            components: components.clone(),
        };
        let text = serde_json::to_string_pretty(&manifest)
            .map_err(|e| BuildError::json("serialize manifest", e))?;
        write_atomic(&mp, format!("{text}\n").as_bytes())?;
        Some(mp)
    } else {
        None
    };

    Ok((bundle_path, manifest_path, digest))
}

fn render_cloud_grub_cfg(arch: &ArchSpec, cmdline_extra: &str) -> String {
    let mut base = arch.base_cmdline.to_string();
    let filtered: Vec<&str> = cmdline_extra
        .split_whitespace()
        .filter(|t| !t.starts_with("kiri.slot="))
        .collect();
    if !filtered.is_empty() {
        base.push(' ');
        base.push_str(&filtered.join(" "));
    }
    let term_block = if arch.is_arm64 {
        "terminal_input console\nterminal_output console\n"
    } else {
        "serial --unit=0 --speed=115200\n\
         terminal_input serial console\n\
         terminal_output serial console\n\
         set gfxmode=1280x720x32,1024x768x32,auto\n\
         set gfxpayload=keep\n"
    };
    format!(
        r#"# Generated by kiri-imgbuild. Rewritten by kiri-initd on A/B slot switch.
set timeout=2
set default="0"
set fallback="1"
{term_block}
menuentry "Kiri Linux slot A (active)" --id kiri-slot-a {{
    linux /kiri/slot-a/vmlinuz {base} kiri.slot=a
    initrd /kiri/slot-a/initramfs.cpio.gz
}}

menuentry "Kiri Linux slot B (fallback)" --id kiri-slot-b {{
    linux /kiri/slot-b/vmlinuz {base} kiri.slot=b
    initrd /kiri/slot-b/initramfs.cpio.gz
}}

menuentry "Install Kiri Linux to Disk (Interactive UI)" --id kiri-install {{
    linux /kiri/slot-a/vmlinuz {base} kiri.slot=a kiri.install=1
    initrd /kiri/slot-a/initramfs.cpio.gz
}}
"#
    )
}

pub fn render_cloud_boot_meta(image_tag: &str, bundle_sha256: &str) -> BuildResult<Vec<u8>> {
    let meta = serde_json::json!({
        "active_slot": "A",
        "committed_slot": "A",
        "trial_active": false,
        "boot_attempts": 0,
        "max_attempts": 1,
        "slot_a_image": image_tag,
        "slot_b_image": image_tag,
        "slot_a_sha256": bundle_sha256,
        "slot_b_sha256": bundle_sha256,
    });
    let text = serde_json::to_string_pretty(&meta)
        .map_err(|e| BuildError::json("serialize boot.json", e))?;
    Ok(format!("{text}\n").into_bytes())
}

pub fn cloud_partition_specs() -> Vec<PartitionSpec> {
    vec![
        PartitionSpec {
            name: "BIOS_BOOT".into(),
            type_guid: BIOS_BOOT_GUID,
            ext4_label: None,
            size_mib: Some(BIOS_BOOT_MIB),
        },
        PartitionSpec {
            name: "KIRI_BOOT".into(),
            type_guid: EFI_SYSTEM_GUID,
            ext4_label: None,
            size_mib: Some(KIRI_BOOT_MIB),
        },
        PartitionSpec {
            name: "KIRI_STATE".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("KIRI_STATE".into()),
            size_mib: None,
        },
    ]
}

#[allow(clippy::too_many_arguments)]
fn build_cloud_raw_gz(
    out_dir: &Path,
    cloud_raw_name: &str,
    size_mib: u64,
    cmdline_extra: &str,
    os_version: &str,
    arch: &ArchSpec,
    boot_efi: &[u8],
    extra_efi: &BTreeMap<String, Vec<u8>>,
    vmlinuz: &[u8],
    initramfs_gz: &[u8],
    bundle_sha256: &str,
    bios: Option<&BiosGrubPayloads>,
) -> BuildResult<PathBuf> {
    let specs = cloud_partition_specs();
    let total_sectors = mib_to_sectors(size_mib)?;
    let layout = compute_layout(total_sectors, &specs, 64)?;
    let mkfs = find_mkfs_ext4()?;
    let bios_part = layout
        .partition_by_name("BIOS_BOOT")
        .ok_or_else(|| BuildError::msg("missing BIOS_BOOT"))?;
    let boot_part = layout
        .partition_by_name("KIRI_BOOT")
        .ok_or_else(|| BuildError::msg("missing KIRI_BOOT"))?;
    let state_part = layout
        .partition_by_name("KIRI_STATE")
        .ok_or_else(|| BuildError::msg("missing KIRI_STATE"))?;

    let grub_cfg = render_cloud_grub_cfg(arch, cmdline_extra).into_bytes();
    let forward_cfg = b"search --no-floppy --set=root --label KIRI_BOOT\n\
        configfile ($root)/boot/grub/grub.cfg\n"
        .to_vec();
    let os_label = format!("Kiri Linux {os_version} ({})", arch.name);
    let os_ver_bytes = format!("{os_label}\n").into_bytes();

    let mut esp_files = BTreeMap::new();
    esp_files.insert(
        format!("EFI/BOOT/{}", arch.efi_boot_name),
        boot_efi.to_vec(),
    );
    esp_files.insert("EFI/BOOT/grub.cfg".to_string(), grub_cfg.clone());
    esp_files.insert("EFI/debian/grub.cfg".to_string(), forward_cfg.clone());
    esp_files.insert("boot/grub/grub.cfg".to_string(), grub_cfg);
    esp_files.insert("grub/grub.cfg".to_string(), forward_cfg);
    esp_files.insert(
        "boot.json".to_string(),
        render_cloud_boot_meta(&os_label, bundle_sha256)?,
    );
    esp_files.insert("kiri/slot-a/vmlinuz".to_string(), vmlinuz.to_vec());
    esp_files.insert(
        "kiri/slot-a/initramfs.cpio.gz".to_string(),
        initramfs_gz.to_vec(),
    );
    esp_files.insert("kiri/slot-a/os-version".to_string(), os_ver_bytes.clone());
    esp_files.insert("kiri/slot-b/vmlinuz".to_string(), vmlinuz.to_vec());
    esp_files.insert(
        "kiri/slot-b/initramfs.cpio.gz".to_string(),
        initramfs_gz.to_vec(),
    );
    esp_files.insert("kiri/slot-b/os-version".to_string(), os_ver_bytes);
    for (rel, blob) in extra_efi {
        esp_files.insert(rel.clone(), blob.clone());
    }
    if let Some(b) = bios {
        esp_files.insert("boot/grub/i386-pc/boot.img".to_string(), b.boot_img.clone());
        esp_files.insert("boot/grub/i386-pc/core.img".to_string(), b.core_img.clone());
    }

    let gz_path = out_dir.join(cloud_raw_name);
    let raw_stem = cloud_raw_name
        .strip_suffix(".gz")
        .map(str::to_string)
        .unwrap_or_else(|| format!("{cloud_raw_name}.raw"));

    let tmp = TempDirGuard::new(&format!("kiri-cloud-{}-", arch.name))?;
    let esp_img = tmp.path().join("kiri_boot.fat32");
    log(&format!(
        "formatting {} MiB FAT32 KIRI_BOOT ({})",
        boot_part.size_bytes() / MIB,
        arch.name
    ));
    write_fat32_file(
        &esp_img,
        boot_part.size_bytes(),
        &esp_files,
        "KIRI_BOOT",
        true,
    )?;

    let state_img = tmp.path().join("kiri_state.ext4");
    log(&format!(
        "formatting {} MiB ext4 KIRI_STATE ({})",
        state_part.size_bytes() / MIB,
        arch.name
    ));
    make_ext4(
        &mkfs,
        &state_img,
        state_part.size_bytes(),
        "KIRI_STATE",
        None,
    )?;

    let mut part_imgs = BTreeMap::new();
    let mbr_override = if let Some(b) = bios {
        let patched_mbr = patch_bios_boot_mbr(
            protective_mbr(layout.total_sectors),
            &b.boot_img,
            bios_part.first,
        )?;
        let patched_core = patch_bios_core_img(&b.core_img, bios_part.first, bios_part.size_bytes())?;
        let core_img_path = tmp.path().join("bios_boot.img");
        fs::write(&core_img_path, &patched_core)
            .map_err(|e| BuildError::io("write patched BIOS core.img", e))?;
        part_imgs.insert("BIOS_BOOT".to_string(), core_img_path);
        Some(patched_mbr)
    } else {
        None
    };
    part_imgs.insert("KIRI_BOOT".to_string(), esp_img);
    part_imgs.insert("KIRI_STATE".to_string(), state_img);

    let raw_path = tmp.path().join(&raw_stem);
    write_gpt_disk_with_mbr(&raw_path, &layout, &part_imgs, true, false, mbr_override)?;
    verify_raw_disk(&raw_path, &layout)?;
    if bios.is_some() {
        verify_bios_boot_disk(&raw_path, &layout)?;
    }

    log(&format!("compressing {raw_stem} -> {cloud_raw_name}"));
    compress_gzip_file(&raw_path, &gz_path, 4)?;
    Ok(gz_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::{ARCH_AMD64, ARCH_ARM64, requested_iso_modules};

    #[test]
    fn secure_iso_gpu_module_selection_and_config_truthfulness() {
        // 1. Requested module sets differ cleanly by arch and by --with-gpu-drivers toggle.
        let amd_off = requested_iso_modules(&ARCH_AMD64, false);
        let amd_on = requested_iso_modules(&ARCH_AMD64, true);
        assert!(!amd_off.iter().any(|m| m == "amdgpu" || m == "i915"));
        for m in ["nouveau", "amdgpu", "i915", "xe"] {
            assert!(amd_on.iter().any(|x| x == m), "amd64 missing {m}");
        }

        let arm_off = requested_iso_modules(&ARCH_ARM64, false);
        let arm_on = requested_iso_modules(&ARCH_ARM64, true);
        assert!(!arm_off.iter().any(|m| m == "nouveau" || m == "amdgpu"));
        assert!(arm_on.iter().any(|m| m == "nouveau"));
        assert!(arm_on.iter().any(|m| m == "amdgpu"));
        assert!(!arm_on.iter().any(|m| m == "i915" || m == "xe"));

        // 2. amd64 with only nouveau + i915 present and only nvidia firmware bundled:
        //    must report ONLY actually bundled modules and actually bundled firmware packages.
        let amd_bundled = vec![
            ("drm.ko".to_string(), b"\x7fELF".to_vec()),
            ("nouveau.ko".to_string(), b"\x7fELF".to_vec()),
            ("i915.ko".to_string(), b"\x7fELF".to_vec()),
        ];
        let amd_fw = vec!["linux-firmware-nvidia".to_string()];
        let (amd_drv, amd_mod) =
            render_secure_iso_gpu_configs(&ARCH_AMD64, true, &amd_bundled, &amd_fw);
        let amd_drv_txt = String::from_utf8(amd_drv).unwrap();
        let amd_mod_txt = String::from_utf8(amd_mod.unwrap()).unwrap();
        assert!(amd_drv_txt.contains("enabled=true\n"));
        assert!(amd_drv_txt.contains("requested_modules=nouveau,amdgpu,i915,xe\n"));
        assert!(amd_drv_txt.contains("modules=nouveau,i915\n"));
        assert!(amd_drv_txt.contains("firmware_packages=linux-firmware-nvidia\n"));
        assert!(!amd_drv_txt.contains("linux-firmware-amdgpu"));
        assert!(!amd_drv_txt.contains("linux-firmware-i915"));
        assert!(amd_mod_txt.contains("nouveau\n"));
        assert!(amd_mod_txt.contains("i915\n"));
        assert!(!amd_mod_txt.contains("amdgpu"));
        assert!(!amd_mod_txt.contains("xe"));

        // 3. arm64 with --with-gpu-drivers + --no-vm-runtime (no firmware bundled) and only amdgpu.ko:
        //    must report empty firmware_packages= and never claim x86-only i915/xe or unbundled nouveau.
        let arm_bundled = vec![
            ("amdgpu.ko".to_string(), b"\x7fELF".to_vec()),
            ("i915.ko".to_string(), b"\x7fELF".to_vec()),
        ];
        let (arm_drv, arm_mod) =
            render_secure_iso_gpu_configs(&ARCH_ARM64, true, &arm_bundled, &[]);
        let arm_drv_txt = String::from_utf8(arm_drv).unwrap();
        let arm_mod_txt = String::from_utf8(arm_mod.unwrap()).unwrap();
        assert!(arm_drv_txt.contains("enabled=true\n"));
        assert!(arm_drv_txt.contains("requested_modules=nouveau,amdgpu\n"));
        assert!(arm_drv_txt.contains("modules=amdgpu\n"));
        assert!(arm_drv_txt.contains("firmware_packages=\n"));
        assert!(!arm_drv_txt.contains("linux-firmware-"));
        assert!(arm_mod_txt.contains("amdgpu\n"));
        assert!(!arm_mod_txt.contains("nouveau"));
        assert!(!arm_mod_txt.contains("i915"));

        // 4. Disabled GPU drivers writes enabled=false, empty fields, and omits kiri-gpu.conf.
        let (off_drv, off_mod) =
            render_secure_iso_gpu_configs(&ARCH_AMD64, false, &amd_bundled, &amd_fw);
        let off_drv_txt = String::from_utf8(off_drv).unwrap();
        assert!(off_drv_txt.contains("enabled=false\n"));
        assert!(off_drv_txt.contains("modules=\n"));
        assert!(off_drv_txt.contains("firmware_packages=\n"));
        assert!(off_mod.is_none());
    }

    #[test]
    fn release_manifest_serializes_component_versions_for_changelogs() {
        let mut components = BTreeMap::new();
        components.insert("linux_kernel".to_string(), "6.1.133-1".to_string());
        components.insert(
            "linux_kernel_package".to_string(),
            "linux-image-6.1.0-33-amd64".to_string(),
        );
        components.insert("busybox".to_string(), "1.37.0-r12".to_string());
        let tmp = std::env::temp_dir().join(format!(
            "kiri-secure-iso-manifest-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let (_bundle, manifest_path, _digest) = build_ab_bundle(
            &tmp,
            "test-bundle.tar.gz",
            Some("test-manifest.json"),
            "0.4.0-alpha.2",
            &ARCH_AMD64,
            b"vmlinuz-bytes",
            b"initramfs-bytes",
            &components,
        )
        .unwrap();
        let mp = manifest_path.expect("manifest written");
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&mp).unwrap()).unwrap();
        assert_eq!(parsed["image"], "Kiri Linux 0.4.0-alpha.2");
        assert_eq!(parsed["arch"], "x86_64");
        assert_eq!(parsed["components"]["linux_kernel"], "6.1.133-1");
        assert_eq!(
            parsed["components"]["linux_kernel_package"],
            "linux-image-6.1.0-33-amd64"
        );
        assert_eq!(parsed["components"]["busybox"], "1.37.0-r12");

        let _ = fs::remove_dir_all(&tmp);
    }
}
