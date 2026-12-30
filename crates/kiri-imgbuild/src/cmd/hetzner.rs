//! `kiri-imgbuild hetzner` plus helper subcommands (`kernel-resolve`, `smoke-initramfs`, `gpt-offset`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::alpine::{
    AlpineUserspace, GPU_MODULES, KernelBundle, ensure_alpine_userspace, gpu_firmware_for_arch,
    gpu_modules_for_arch, load_alpine_index, load_alpine_kernel, render_gpu_drivers_conf,
    render_gpu_modules_conf, render_kvm_modprobe_conf, render_kvm_modules_conf, vm_files,
};
use crate::archive::{
    MAX_COMPRESSED_ARCHIVE_BYTES, MAX_ENTRY_BYTES, decompress_gzip, read_bounded, read_file_capped,
};
use crate::bios::{
    BiosBootMode, BiosGrubPayloads, build_bios_grub_payloads, patch_bios_boot_mbr,
    patch_bios_core_img,
};
use crate::cmd::secure_iso::{
    cloud_partition_specs, render_cloud_boot_meta, write_ab_bundle_tar_gz,
};
use crate::cmd::{next_arg, next_u64};
use crate::cpio::{CpioEntry, S_IFDIR, S_IFLNK, S_IFREG, compress_initramfs, cpio_newc};
use crate::debian::ensure_grub_efi_cached;
use crate::ext4::{find_mkfs_ext4, make_ext4};
use crate::fat32::write_fat32_file;
use crate::gpt::{
    MIB, compute_layout, mib_to_sectors, protective_mbr, read_partition_byte_offset,
    verify_bios_boot_disk, verify_raw_disk, write_gpt_disk_with_mbr,
};
use crate::iso9660::{DEFAULT_BASE_CMDLINE, IsoOptions, build_iso_image};
use crate::{
    BuildError, BuildResult, TempDirGuard, compress_gzip_bytes, compress_gzip_file, fetch_url, log,
    maybe_strip_elf, normalize_arch, repo_root, set_mode, sha256_bytes, sha256_file,
    validate_archive_path, verify_elf_x86_64, write_atomic,
};

const MUSL_TARGET: &str = "x86_64-unknown-linux-musl";
const DEFAULT_K3S_VERSION: &str = "v1.31.4+k3s1";
const DEFAULT_CNI_VERSION: &str = "v1.5.1";
const PINNED_CNI_V151_AMD64_SHA256: &str =
    "77baa2f669980a82255ffa2f2717de823992480271ee778aa51a9c60ae89ff9b";
const OS_VERSIONS: &[&str] = &["0.2.0", "0.2.1"];
const DEFAULT_DISK_MIB: u64 = 2560;
const USER_AGENT: &str = "kiri-hetzner-build/1.0";

const CNI_PLUGINS: &[&str] = &[
    "bridge",
    "loopback",
    "host-local",
    "portmap",
    "firewall",
    "tuning",
];

const BUSYBOX_BIN_APPLETS: &[&str] = &[
    "sh", "ash", "cat", "chmod", "chown", "cp", "date", "dd", "df", "dmesg", "echo", "egrep",
    "false", "fgrep", "grep", "gunzip", "gzip", "hostname", "kill", "ln", "ls", "mkdir", "mknod",
    "mktemp", "mount", "mv", "netstat", "pidof", "ping", "ps", "pwd", "rm", "rmdir", "sed",
    "sleep", "stat", "sync", "tar", "touch", "true", "umount", "uname", "zcat",
];

const BUSYBOX_SBIN_APPLETS: &[&str] = &[
    "blkid", "ip", "losetup", "poweroff", "reboot", "route", "swapoff", "sysctl",
];

const BUSYBOX_USR_BIN_APPLETS: &[&str] = &[
    "[",
    "awk",
    "basename",
    "cut",
    "dirname",
    "du",
    "env",
    "expr",
    "find",
    "free",
    "head",
    "id",
    "install",
    "nc",
    "nohup",
    "nsenter",
    "pkill",
    "printf",
    "readlink",
    "realpath",
    "seq",
    "setsid",
    "sha256sum",
    "sort",
    "tail",
    "tee",
    "test",
    "tr",
    "uniq",
    "uptime",
    "wc",
    "wget",
    "which",
    "xargs",
];

const BUSYBOX_USR_SBIN_APPLETS: &[&str] = &["chroot"];

const STANDALONE_CNI_CONFLIST: &str = r#"{
  "cniVersion": "1.0.0",
  "name": "kiri-standalone-bridge",
  "plugins": [
    {
      "type": "bridge",
      "bridge": "cni0",
      "isGateway": true,
      "ipMasq": true,
      "hairpinMode": true,
      "ipam": {
        "type": "host-local",
        "ranges": [[{"subnet": "10.88.0.0/16"}]],
        "routes": [{"dst": "0.0.0.0/0"}]
      }
    },
    {"type": "portmap", "capabilities": {"portMappings": true}},
    {"type": "loopback"}
  ]
}
"#;

/// CLI arguments for `kiri-imgbuild hetzner`.
#[derive(Debug, Clone)]
pub struct HetznerArgs {
    pub out: PathBuf,
    pub cache_dir: PathBuf,
    pub with_gpu_drivers: bool,
    pub build: bool,
    pub cmdline_extra: String,
    pub size_mib: u64,
    pub k3s_version: String,
    pub cni_version: String,
    pub skip_raw_image: bool,
    pub bin_dir: Option<PathBuf>,
    pub initramfs_compress: String,
}

impl Default for HetznerArgs {
    fn default() -> Self {
        let root = repo_root();
        Self {
            out: root.join("dist/hetzner"),
            cache_dir: root.join("dist/x86_64-cache"),
            with_gpu_drivers: false,
            build: false,
            cmdline_extra: String::new(),
            size_mib: DEFAULT_DISK_MIB,
            k3s_version: DEFAULT_K3S_VERSION.to_string(),
            cni_version: DEFAULT_CNI_VERSION.to_string(),
            skip_raw_image: false,
            bin_dir: None,
            initramfs_compress: "zstd".to_string(),
        }
    }
}

pub fn print_help_hetzner() {
    println!(
        "Usage: kiri-imgbuild hetzner [OPTIONS]\n\n\
         Build bootable x86_64 Kiri Linux Hetzner Cloud images, ISO, and 0.2.0/0.2.1 A/B bundles.\n\n\
         Options:\n\
           --out <DIR>                  Output directory (default: dist/hetzner)\n\
           --cache-dir <DIR>            Download cache directory (default: dist/x86_64-cache)\n\
           --with-gpu-drivers           Include GPU firmware and Nouveau/AMDGPU/Intel DRM drivers\n\
           --build                      Compile static x86_64 musl Rust binaries via cargo zigbuild\n\
           --cmdline-extra <STR>        Extra kernel command-line parameters\n\
           --size-mib <N>               Raw GPT disk image size in MiB (default: 2560)\n\
           --k3s-version <VER>          k3s x86_64 version to bundle (default: v1.31.4+k3s1)\n\
           --cni-version <VER>          containernetworking/plugins version (default: v1.5.1)\n\
           --skip-raw-image             Only build 0.2.0 and 0.2.1 release bundles\n\
           --bin-dir <DIR>              Directory containing prebuilt kiri-initd, kiri, kiri-init\n\
           --initramfs-compress <MODE>  zstd|xz|gzip (default: zstd)\n\
           -h, --help                   Show this help"
    );
}

pub fn run_hetzner(raw_args: &[String]) -> BuildResult<()> {
    let mut args = HetznerArgs::default();
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help_hetzner();
                return Ok(());
            }
            "--out" => args.out = PathBuf::from(next_arg(raw_args, &mut i, "--out")?),
            "--cache-dir" => {
                args.cache_dir = PathBuf::from(next_arg(raw_args, &mut i, "--cache-dir")?)
            }
            "--with-gpu-drivers" => args.with_gpu_drivers = true,
            "--build" => args.build = true,
            "--cmdline-extra" => {
                args.cmdline_extra = next_arg(raw_args, &mut i, "--cmdline-extra")?
            }
            "--size-mib" => args.size_mib = next_u64(raw_args, &mut i, "--size-mib")?,
            "--k3s-version" => args.k3s_version = next_arg(raw_args, &mut i, "--k3s-version")?,
            "--cni-version" => args.cni_version = next_arg(raw_args, &mut i, "--cni-version")?,
            "--skip-raw-image" => args.skip_raw_image = true,
            "--bin-dir" => {
                args.bin_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--bin-dir")?))
            }
            "--initramfs-compress" => {
                args.initramfs_compress = next_arg(raw_args, &mut i, "--initramfs-compress")?
            }
            other => {
                return Err(BuildError::msg(format!(
                    "unknown argument for hetzner: '{other}'"
                )));
            }
        }
        i += 1;
    }

    let min_mib = 1 + 1024 + 128;
    if !args.skip_raw_image && args.size_mib < min_mib {
        return Err(BuildError::msg(format!(
            "--size-mib must be at least {min_mib} MiB"
        )));
    }
    if !matches!(args.initramfs_compress.as_str(), "zstd" | "xz" | "gzip") {
        return Err(BuildError::msg(format!(
            "invalid --initramfs-compress '{}' (expected zstd, xz, or gzip)",
            args.initramfs_compress
        )));
    }

    fs::create_dir_all(&args.out)
        .map_err(|e| BuildError::io(format!("mkdir {}", args.out.display()), e))?;
    fs::create_dir_all(&args.cache_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", args.cache_dir.display()), e))?;

    let t0 = Instant::now();
    let (initd_path, kiri_path, kiri_init_path) =
        resolve_local_binaries(args.build, args.bin_dir.as_deref())?;
    log(&format!(
        "reusing musl binaries: kiri-initd ({} B), kiri ({} B), kiri-init ({} B)",
        fs::metadata(&initd_path).map(|m| m.len()).unwrap_or(0),
        fs::metadata(&kiri_path).map(|m| m.len()).unwrap_or(0),
        fs::metadata(&kiri_init_path).map(|m| m.len()).unwrap_or(0),
    ));

    let k3s_path = ensure_k3s_cached(&args.cache_dir, &args.k3s_version)?;
    let cni_plugins = ensure_cni_cached(&args.cache_dir, &args.cni_version)?;

    let alpine_index = load_alpine_index(&args.cache_dir, "x86_64", "main")?;
    let kernel = load_alpine_kernel(
        &args.cache_dir,
        &alpine_index,
        "x86_64",
        args.with_gpu_drivers,
    )?;
    for note in &kernel.notes {
        log(note);
    }
    let mut userspace = ensure_alpine_userspace(&args.cache_dir, &alpine_index)?;
    userspace.extra_files.extend(vm_files(
        &args.cache_dir,
        &alpine_index,
        "x86_64",
        args.with_gpu_drivers,
    )?);

    let initd_bytes = fs::read(&initd_path).map_err(|e| BuildError::io("read kiri-initd", e))?;
    let kiri_bytes = fs::read(&kiri_path).map_err(|e| BuildError::io("read kiri", e))?;
    let kiri_init_bytes =
        fs::read(&kiri_init_path).map_err(|e| BuildError::io("read kiri-init", e))?;
    let k3s_bytes = fs::read(&k3s_path).map_err(|e| BuildError::io("read k3s", e))?;

    let mut releases: BTreeMap<&str, ReleaseBuildResult> = BTreeMap::new();
    for &ver in OS_VERSIONS {
        log(&format!(
            "building Kiri Linux {ver} x86_64 initramfs.cpio.gz and release bundle"
        ));
        let initramfs_gz = build_version_initramfs_gz(
            ver,
            &initd_bytes,
            &kiri_bytes,
            &kiri_init_bytes,
            &k3s_bytes,
            &args.k3s_version,
            &cni_plugins,
            &userspace,
            &kernel,
            &args.initramfs_compress,
            "x86_64",
            args.with_gpu_drivers,
        )?;
        let rel = package_release_bundle(&args.out, ver, &kernel.vmlinuz, &initramfs_gz)?;
        releases.insert(ver, rel);
    }

    let mut artifacts: Vec<(String, PathBuf, String, u64)> = Vec::new();
    for &ver in OS_VERSIONS {
        let rel = &releases[ver];
        artifacts.push((
            format!("release {ver} bundle"),
            rel.bundle_path.clone(),
            rel.sha256.clone(),
            rel.size_bytes,
        ));
        let m_sha = sha256_file(&rel.manifest_path)?;
        let m_sz = fs::metadata(&rel.manifest_path)
            .map_err(|e| BuildError::io("stat manifest", e))?
            .len();
        artifacts.push((
            format!("release {ver} manifest"),
            rel.manifest_path.clone(),
            m_sha,
            m_sz,
        ));
    }

    if !args.skip_raw_image {
        let grub_efi = ensure_grub_efi_cached(&args.cache_dir)?;
        let bios_payloads = build_bios_grub_payloads(BiosBootMode::Auto, false, None)?;
        let rel_020 = &releases["0.2.0"];
        let (raw_path, gz_path) = build_raw_disk_image(
            &args.out,
            args.size_mib,
            &args.cmdline_extra,
            &grub_efi,
            &kernel.vmlinuz,
            rel_020,
            &k3s_path,
            &args.k3s_version,
            bios_payloads.as_ref(),
        )?;
        let disk_label = if bios_payloads.is_some() {
            "raw hybrid BIOS+UEFI GPT disk"
        } else {
            "raw UEFI GPT disk"
        };
        artifacts.push((
            disk_label.to_string(),
            raw_path.clone(),
            sha256_file(&raw_path)?,
            fs::metadata(&raw_path).map(|m| m.len()).unwrap_or(0),
        ));
        artifacts.push((
            "compressed GPT disk".to_string(),
            gz_path.clone(),
            sha256_file(&gz_path)?,
            fs::metadata(&gz_path).map(|m| m.len()).unwrap_or(0),
        ));
        let mut iso_inline_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        if let Some(b) = bios_payloads.as_ref() {
            iso_inline_files.insert("boot/grub/i386-pc/boot.img".to_string(), b.boot_img.clone());
            iso_inline_files.insert("boot/grub/i386-pc/core.img".to_string(), b.core_img.clone());
        }
        let iso_path = build_iso_image(&IsoOptions {
            out_dir: &args.out,
            cmdline_extra: &args.cmdline_extra,
            grub_efi: &grub_efi,
            vmlinuz: &kernel.vmlinuz,
            initramfs_gz: &rel_020.initramfs_gz,
            efi_name: "BOOTX64.EFI",
            iso_name: "kiri-linux-x86_64.iso",
            base_cmdline: DEFAULT_BASE_CMDLINE,
            arm64: false,
            extra_efi_files: None,
            extra_iso_files: None,
            custom_grub_cfg: None,
            bios_eltorito: bios_payloads.as_ref().map(|b| b.eltorito_img.as_slice()),
            extra_inline_files: (!iso_inline_files.is_empty()).then_some(&iso_inline_files),
        })?;
        let iso_label = if bios_payloads.is_some() {
            "bootable hybrid BIOS+UEFI ISO"
        } else {
            "bootable UEFI ISO"
        };
        artifacts.push((
            iso_label.to_string(),
            iso_path.clone(),
            sha256_file(&iso_path)?,
            fs::metadata(&iso_path).map(|m| m.len()).unwrap_or(0),
        ));
    }

    log(&format!(
        "\nBuilt Kiri Linux Hetzner Cloud x86_64 artifacts in {:.1}s ({}):",
        t0.elapsed().as_secs_f64(),
        args.out.display()
    ));
    for (label, path, digest, sz) in artifacts {
        let disp = path
            .strip_prefix(&args.out)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| path.display().to_string());
        log(&format!(
            "  {label:<24} {disp:<44} {sz:>13} B  sha256={digest}"
        ));
    }
    Ok(())
}

fn sanitize_k3s_version(version: &str) -> String {
    version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn resolve_local_binaries(
    do_build: bool,
    bin_dir: Option<&Path>,
) -> BuildResult<(PathBuf, PathBuf, PathBuf)> {
    if let Some(dir) = bin_dir {
        let initd_path = dir.join("kiri-initd");
        let kiri_bin = dir.join("kiri");
        let kiri_init_bin = dir.join("kiri-init");
        verify_elf_x86_64(&initd_path, "kiri-initd")?;
        verify_elf_x86_64(&kiri_bin, "kiri")?;
        verify_elf_x86_64(&kiri_init_bin, "kiri-init")?;
        return Ok((initd_path, kiri_bin, kiri_init_bin));
    }

    let root = repo_root();
    let kiri_repo = root
        .parent()
        .map(|p| p.join("kiri"))
        .unwrap_or_else(|| PathBuf::from("../kiri"));
    let initd_path = root
        .join("target")
        .join(MUSL_TARGET)
        .join("release")
        .join("kiri-initd");

    if do_build || !initd_path.is_file() {
        if !do_build {
            return Err(BuildError::msg(format!(
                "missing prebuilt kiri-initd at {} (pass --build to compile)",
                initd_path.display()
            )));
        }
        log(&format!(
            "building kiri-initd, kiri-fleetd, kirictl for {MUSL_TARGET}"
        ));
        let out = Command::new("cargo")
            .args([
                "zigbuild",
                "--locked",
                "--target",
                MUSL_TARGET,
                "--bin",
                "kiri-initd",
                "--bin",
                "kiri-fleetd",
                "--bin",
                "kirictl",
                "--release",
            ])
            .current_dir(&root)
            .output()
            .map_err(|e| BuildError::io("spawn cargo zigbuild", e))?;
        if !out.status.success() || !initd_path.is_file() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(BuildError::msg(format!(
                "cargo zigbuild in kiri-linux failed:\n{err}"
            )));
        }
    }

    let find_first = |cands: [PathBuf; 2]| cands.into_iter().find(|p| p.is_file());
    let mut kiri_bin = find_first([
        kiri_repo.join("target").join(MUSL_TARGET).join("fast/kiri"),
        kiri_repo
            .join("target")
            .join(MUSL_TARGET)
            .join("release/kiri"),
    ]);
    let mut kiri_init_bin = find_first([
        kiri_repo
            .join("target")
            .join(MUSL_TARGET)
            .join("fast/kiri-init"),
        kiri_repo
            .join("target")
            .join(MUSL_TARGET)
            .join("release/kiri-init"),
    ]);

    if (kiri_bin.is_none() || kiri_init_bin.is_none()) && do_build {
        log(&format!(
            "building kiri and kiri-init in {} for {MUSL_TARGET}",
            kiri_repo.display()
        ));
        let out = Command::new("cargo")
            .args([
                "zigbuild",
                "--locked",
                "--target",
                MUSL_TARGET,
                "--profile",
                "fast",
                "--bin",
                "kiri",
                "--bin",
                "kiri-init",
            ])
            .current_dir(&kiri_repo)
            .output()
            .map_err(|e| BuildError::io("spawn cargo zigbuild in kiri repo", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(BuildError::msg(format!(
                "cargo zigbuild in kiri repo failed:\n{err}"
            )));
        }
        kiri_bin = find_first([
            kiri_repo.join("target").join(MUSL_TARGET).join("fast/kiri"),
            kiri_repo
                .join("target")
                .join(MUSL_TARGET)
                .join("release/kiri"),
        ]);
        kiri_init_bin = find_first([
            kiri_repo
                .join("target")
                .join(MUSL_TARGET)
                .join("fast/kiri-init"),
            kiri_repo
                .join("target")
                .join(MUSL_TARGET)
                .join("release/kiri-init"),
        ]);
    }

    let kiri_bin = kiri_bin.ok_or_else(|| {
        BuildError::msg(format!(
            "missing x86_64 musl kiri binary under {} (pass --build)",
            kiri_repo.join("target").join(MUSL_TARGET).display()
        ))
    })?;
    let kiri_init_bin = kiri_init_bin.ok_or_else(|| {
        BuildError::msg(format!(
            "missing x86_64 musl kiri-init binary under {} (pass --build)",
            kiri_repo.join("target").join(MUSL_TARGET).display()
        ))
    })?;

    verify_elf_x86_64(&initd_path, "kiri-initd")?;
    verify_elf_x86_64(&kiri_bin, "kiri")?;
    verify_elf_x86_64(&kiri_init_bin, "kiri-init")?;
    Ok((initd_path, kiri_bin, kiri_init_bin))
}

fn ensure_k3s_cached(cache: &Path, version: &str) -> BuildResult<PathBuf> {
    let k3s_dest = cache.join("k3s");
    let encoded = version.replace('+', "%2B");
    let sums_url =
        format!("https://github.com/k3s-io/k3s/releases/download/{encoded}/sha256sum-amd64.txt");
    let bin_url = format!("https://github.com/k3s-io/k3s/releases/download/{encoded}/k3s");
    let sums_file = fetch_url(
        &sums_url,
        &cache.join(format!(
            "k3s-{}-sha256sum-amd64.txt",
            version.replace('+', "_")
        )),
        None,
        USER_AGENT,
    )?;

    let sums_txt =
        fs::read_to_string(&sums_file).map_err(|e| BuildError::io("read k3s sha256sum", e))?;
    let mut expected_sha: Option<String> = None;
    for line in sums_txt.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(h), Some(name)) = (parts.next(), parts.next())
            && name.trim_start_matches('*') == "k3s"
        {
            expected_sha = Some(h.to_ascii_lowercase());
            break;
        }
    }
    let expected_sha = expected_sha
        .filter(|s| s.len() == 64)
        .ok_or_else(|| BuildError::msg(format!("could not parse k3s sha256 from {sums_url}")))?;

    fetch_url(&bin_url, &k3s_dest, Some(&expected_sha), USER_AGENT)?;
    set_mode(&k3s_dest, 0o755)?;
    verify_elf_x86_64(&k3s_dest, "k3s")?;
    log(&format!(
        "k3s {version}: cached at {} (sha256={}...)",
        k3s_dest.display(),
        &expected_sha[..16]
    ));
    Ok(k3s_dest)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CniCacheMeta {
    arch: String,
    version: String,
    tgz_sha256: String,
    plugins: BTreeMap<String, String>,
}

fn ensure_cni_cached(cache: &Path, version: &str) -> BuildResult<BTreeMap<String, Vec<u8>>> {
    let arch = "amd64";
    let safe_ver = sanitize_k3s_version(version);
    let cni_dir = cache.join(format!("cni-{arch}-{safe_ver}"));
    fs::create_dir_all(&cni_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", cni_dir.display()), e))?;
    let meta_path = cni_dir.join("cni-meta.json");

    let pinned_sha: Option<&str> = if version == DEFAULT_CNI_VERSION {
        Some(PINNED_CNI_V151_AMD64_SHA256)
    } else {
        None
    };

    if let Ok(meta_txt) = fs::read_to_string(&meta_path)
        && let Ok(meta) = serde_json::from_str::<CniCacheMeta>(&meta_txt)
        && meta.arch == arch
        && meta.version == version
        && pinned_sha.is_none_or(|p| meta.tgz_sha256.eq_ignore_ascii_case(p))
    {
        let mut all_ok = true;
        let mut out = BTreeMap::new();
        for &name in CNI_PLUGINS {
            let p = cni_dir.join(name);
            let Some(expected_bin_sha) = meta.plugins.get(name) else {
                all_ok = false;
                break;
            };
            if !p.is_file() || verify_elf_x86_64(&p, &format!("cni/{name}")).is_err() {
                all_ok = false;
                break;
            }
            let bytes = match fs::read(&p) {
                Ok(b) => b,
                Err(_) => {
                    all_ok = false;
                    break;
                }
            };
            if sha256_bytes(&bytes) != *expected_bin_sha {
                all_ok = false;
                break;
            }
            out.insert(name.to_string(), bytes);
        }
        if all_ok {
            return Ok(out);
        }
    }

    let base =
        format!("https://github.com/containernetworking/plugins/releases/download/{version}");
    let tgz_name = format!("cni-plugins-linux-{arch}-{version}.tgz");
    let expected_sha = if let Some(pinned) = pinned_sha {
        pinned.to_string()
    } else {
        let sha_file = fetch_url(
            &format!("{base}/{tgz_name}.sha256"),
            &cni_dir.join(format!("{tgz_name}.sha256")),
            None,
            USER_AGENT,
        )?;
        let parsed = fs::read_to_string(&sha_file)
            .map_err(|e| BuildError::io("read CNI sha256", e))?
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if parsed.len() != 64 || !parsed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BuildError::msg(format!(
                "invalid CNI sha256 in {}",
                sha_file.display()
            )));
        }
        parsed
    };
    let tgz_path = fetch_url(
        &format!("{base}/{tgz_name}"),
        &cni_dir.join(&tgz_name),
        Some(&expected_sha),
        USER_AGENT,
    )?;

    let raw_gz = read_file_capped(&tgz_path, MAX_COMPRESSED_ARCHIVE_BYTES)?;
    let tar_bytes = decompress_gzip(&raw_gz)?;

    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| BuildError::io("read CNI tar", e))?;
    let mut plugin_digests = BTreeMap::new();
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| BuildError::io("CNI tar entry", e))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let raw_path = entry
            .path()
            .map_err(|e| BuildError::io("CNI tar path", e))?
            .to_string_lossy()
            .into_owned();
        let norm = validate_archive_path(&raw_path)?;
        let bname = norm.rsplit('/').next().unwrap_or(&norm);
        if CNI_PLUGINS.contains(&bname) {
            let data = read_bounded(&mut entry, MAX_ENTRY_BYTES, &format!("read CNI {bname}"))?;
            let target = cni_dir.join(bname);
            write_atomic(&target, &data)?;
            set_mode(&target, 0o755)?;
            plugin_digests.insert(bname.to_string(), sha256_bytes(&data));
        }
    }

    let mut out = BTreeMap::new();
    for &name in CNI_PLUGINS {
        let p = cni_dir.join(name);
        verify_elf_x86_64(&p, &format!("cni/{name}"))?;
        out.insert(
            name.to_string(),
            fs::read(&p).map_err(|e| BuildError::io(format!("read {}", p.display()), e))?,
        );
    }
    let meta = CniCacheMeta {
        arch: arch.to_string(),
        version: version.to_string(),
        tgz_sha256: expected_sha,
        plugins: plugin_digests,
    };
    let meta_txt = serde_json::to_string_pretty(&meta)
        .map_err(|e| BuildError::json("serialize cni-meta.json", e))?;
    write_atomic(&meta_path, format!("{meta_txt}\n").as_bytes())?;

    log(&format!(
        "CNI plugins {version}: cached {}",
        CNI_PLUGINS.join(", ")
    ));
    Ok(out)
}

fn render_init_wrapper(k3s_sanitized_ver: &str) -> Vec<u8> {
    format!(
        r#"#!/bin/sh
if [ -f /.kiri-root-switched ]; then
  (
    i=0
    route_ok=0
    k3s_ok=0
    while [ "$i" -lt 80 ]; do
      if [ "$k3s_ok" -eq 0 ] && [ -d /var/lib/kiri ] && grep -q " /var/lib/kiri " /proc/mounts 2>/dev/null; then
        mkdir -p /var/lib/kiri/bin 2>/dev/null || true
        if [ -x /usr/local/bin/k3s ] && [ ! -s "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}" ]; then
          cp /usr/local/bin/k3s "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}.tmp" 2>/dev/null && \
            chmod 0755 "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}.tmp" 2>/dev/null && \
            mv "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}.tmp" "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}" 2>/dev/null || true
        fi
        k3s_ok=1
      fi
      if [ "$route_ok" -eq 0 ]; then
        if ip route show default 2>/dev/null | grep -q default; then
          route_ok=1
        else
          for d in /sys/class/net/*; do
            n="${{d##*/}}"
            case "$n" in
              lo|wg*|veth*|cni*|flannel*|docker*|br-*|virbr*) continue ;;
            esac
            if ip -4 addr show dev "$n" 2>/dev/null | grep -q "inet "; then
              ip route add 172.31.1.1/32 dev "$n" 2>/dev/null || true
              ip route add default via 172.31.1.1 dev "$n" onlink 2>/dev/null || \
                ip route add default via 172.31.1.1 dev "$n" 2>/dev/null || true
              if ip route show default 2>/dev/null | grep -q default; then
                route_ok=1
              fi
              break
            fi
          done
        fi
      fi
      if [ "$route_ok" -eq 1 ] && [ "$k3s_ok" -eq 1 ]; then
        break
      fi
      sleep 0.25
      i=$((i + 1))
    done
  ) >/dev/null 2>&1 &
fi
exec /sbin/kiri-initd "$@"
"#
    )
    .into_bytes()
}

fn render_node_toml(version: &str) -> Vec<u8> {
    format!(
        "schema = \"kiri.node/v1\"\n\n\
         [node]\n\
         hostname = \"kiri-hetzner\"\n\
         image = \"Kiri Linux {version}\"\n\
         rollback_timeout_secs = 90\n\n\
         [network.interfaces.auto]\n\
         dhcp = true\n\n\
         [workloads.kubernetes]\n\
         enabled = false\n\n\
         [debug]\n\
         break_glass_enabled = true\n\
         max_ttl_secs = 900\n"
    )
    .into_bytes()
}

fn render_os_release(version: &str) -> Vec<u8> {
    format!(
        "NAME=\"Kiri Linux\"\n\
         ID=kiri\n\
         VERSION=\"{version}\"\n\
         VERSION_ID=\"{version}\"\n\
         PRETTY_NAME=\"Kiri Linux {version}\"\n"
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn build_version_initramfs_gz(
    version: &str,
    initd_bytes: &[u8],
    kiri_bytes: &[u8],
    kiri_init_bytes: &[u8],
    k3s_bytes: &[u8],
    k3s_version: &str,
    cni_plugins: &BTreeMap<String, Vec<u8>>,
    userspace: &AlpineUserspace,
    kernel: &KernelBundle,
    initramfs_compress: &str,
    arch: &str,
    with_gpu_drivers: bool,
) -> BuildResult<Vec<u8>> {
    let dir_mode = S_IFDIR | 0o755;
    let file_mode = S_IFREG | 0o644;
    let exec_mode = S_IFREG | 0o755;
    let sym_mode = S_IFLNK | 0o777;

    let mut entries_by_path: BTreeMap<String, CpioEntry> = BTreeMap::new();

    let ensure_dirs = |map: &mut BTreeMap<String, CpioEntry>, rel_dir: &str, mode: u32| {
        let mut cur = String::new();
        for part in rel_dir.split('/').filter(|p| !p.is_empty()) {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(part);
            map.entry(cur.clone()).or_insert_with(|| CpioEntry {
                name: cur.clone(),
                mode,
                data: Vec::new(),
            });
        }
    };

    let add_file = |map: &mut BTreeMap<String, CpioEntry>, path: &str, mode: u32, data: Vec<u8>| {
        if let Some((parent, _)) = path.rsplit_once('/') {
            ensure_dirs(map, parent, dir_mode);
        }
        map.insert(
            path.to_string(),
            CpioEntry {
                name: path.to_string(),
                mode,
                data,
            },
        );
    };

    let add_symlink = |map: &mut BTreeMap<String, CpioEntry>, path: &str, target: &str| {
        if let Some((parent, _)) = path.rsplit_once('/') {
            ensure_dirs(map, parent, dir_mode);
        }
        map.insert(
            path.to_string(),
            CpioEntry {
                name: path.to_string(),
                mode: sym_mode,
                data: target.as_bytes().to_vec(),
            },
        );
    };

    for d in [
        "bin",
        "sbin",
        "etc",
        "etc/kiri",
        "etc/cni",
        "etc/cni/net.d",
        "etc/ssl",
        "etc/ssl/certs",
        "dev",
        "proc",
        "sys",
        "run",
        "run/kiri",
        "lib",
        "lib/modules",
        "opt",
        "opt/cni",
        "opt/cni/bin",
        "usr",
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "usr/local",
        "usr/local/bin",
        "usr/local/sbin",
        "var",
        "var/lib",
        "var/lib/kiri",
        "boot",
        "boot/kiri",
    ] {
        ensure_dirs(&mut entries_by_path, d, dir_mode);
    }
    entries_by_path.insert(
        "tmp".to_string(),
        CpioEntry {
            name: "tmp".to_string(),
            mode: S_IFDIR | 0o1777,
            data: Vec::new(),
        },
    );
    add_symlink(&mut entries_by_path, "lib64", "lib");

    let k3s_san = sanitize_k3s_version(k3s_version);
    add_file(
        &mut entries_by_path,
        "init",
        exec_mode,
        render_init_wrapper(&k3s_san),
    );
    add_file(
        &mut entries_by_path,
        "sbin/kiri-initd",
        exec_mode,
        maybe_strip_elf(initd_bytes, false),
    );

    add_file(
        &mut entries_by_path,
        "etc/kiri/os-version",
        file_mode,
        format!("Kiri Linux {version}\n").into_bytes(),
    );
    add_file(
        &mut entries_by_path,
        "etc/os-release",
        file_mode,
        render_os_release(version),
    );
    add_file(
        &mut entries_by_path,
        "etc/kiri/node.toml",
        file_mode,
        render_node_toml(version),
    );
    add_file(
        &mut entries_by_path,
        "etc/cni/net.d/10-kiri-bridge.conflist",
        file_mode,
        STANDALONE_CNI_CONFLIST.as_bytes().to_vec(),
    );
    add_file(
        &mut entries_by_path,
        "etc/modules-load.d/kiri-kvm.conf",
        file_mode,
        render_kvm_modules_conf(arch),
    );
    add_file(
        &mut entries_by_path,
        "etc/modprobe.d/kiri-kvm.conf",
        file_mode,
        render_kvm_modprobe_conf(arch),
    );
    let available_gpu = if with_gpu_drivers {
        kernel.available_modules(&gpu_modules_for_arch(arch))
    } else {
        Vec::new()
    };
    let available_fw = gpu_firmware_for_arch(arch);
    add_file(
        &mut entries_by_path,
        "etc/kiri/gpu-drivers.conf",
        file_mode,
        render_gpu_drivers_conf(with_gpu_drivers, GPU_MODULES, &available_gpu, &available_fw),
    );
    if with_gpu_drivers {
        add_file(
            &mut entries_by_path,
            "etc/modules-load.d/kiri-gpu.conf",
            file_mode,
            render_gpu_modules_conf(&available_gpu),
        );
    }

    add_file(
        &mut entries_by_path,
        "usr/local/bin/kiri",
        exec_mode,
        maybe_strip_elf(kiri_bytes, false),
    );
    add_file(
        &mut entries_by_path,
        "usr/local/bin/kiri-init",
        exec_mode,
        maybe_strip_elf(kiri_init_bytes, false),
    );
    add_file(
        &mut entries_by_path,
        "usr/local/bin/k3s",
        exec_mode,
        k3s_bytes.to_vec(),
    );
    add_symlink(
        &mut entries_by_path,
        &format!("usr/local/bin/k3s-{k3s_san}"),
        "k3s",
    );
    add_symlink(&mut entries_by_path, "usr/local/bin/kubectl", "k3s");
    add_symlink(&mut entries_by_path, "usr/local/bin/crictl", "k3s");
    add_symlink(&mut entries_by_path, "usr/bin/k3s", "/usr/local/bin/k3s");

    for (name, data) in cni_plugins {
        add_file(
            &mut entries_by_path,
            &format!("opt/cni/bin/{name}"),
            exec_mode,
            maybe_strip_elf(data, false),
        );
    }

    add_file(
        &mut entries_by_path,
        "bin/busybox",
        exec_mode,
        userspace.busybox.clone(),
    );
    for &app in BUSYBOX_BIN_APPLETS {
        add_symlink(&mut entries_by_path, &format!("bin/{app}"), "busybox");
    }
    for &app in BUSYBOX_SBIN_APPLETS {
        add_symlink(&mut entries_by_path, &format!("sbin/{app}"), "/bin/busybox");
    }
    for &app in BUSYBOX_USR_BIN_APPLETS {
        add_symlink(
            &mut entries_by_path,
            &format!("usr/bin/{app}"),
            "/bin/busybox",
        );
    }
    for &app in BUSYBOX_USR_SBIN_APPLETS {
        add_symlink(
            &mut entries_by_path,
            &format!("usr/sbin/{app}"),
            "/bin/busybox",
        );
    }
    add_file(
        &mut entries_by_path,
        "sbin/modprobe",
        exec_mode,
        b"#!/bin/sh\nexit 0\n".to_vec(),
    );

    add_file(
        &mut entries_by_path,
        "usr/bin/curl",
        exec_mode,
        userspace.curl.clone(),
    );
    add_symlink(&mut entries_by_path, "usr/local/bin/curl", "/usr/bin/curl");

    for entry in &userspace.extra_files {
        if entry.is_symlink() {
            add_symlink(&mut entries_by_path, &entry.path, &entry.link_target);
        } else {
            add_file(
                &mut entries_by_path,
                &entry.path,
                entry.mode,
                entry.data.clone(),
            );
        }
    }

    let xtables_target = if entries_by_path.contains_key("sbin/xtables-legacy-multi") {
        "/sbin/xtables-legacy-multi"
    } else if entries_by_path.contains_key("usr/sbin/xtables-legacy-multi") {
        "/usr/sbin/xtables-legacy-multi"
    } else if entries_by_path.contains_key("sbin/xtables-nft-multi") {
        "/sbin/xtables-nft-multi"
    } else {
        "/sbin/xtables-legacy-multi"
    };
    for tool in [
        "iptables",
        "iptables-save",
        "iptables-restore",
        "ip6tables",
        "ip6tables-save",
        "ip6tables-restore",
    ] {
        add_symlink(
            &mut entries_by_path,
            &format!("sbin/{tool}"),
            xtables_target,
        );
        add_symlink(
            &mut entries_by_path,
            &format!("usr/sbin/{tool}"),
            xtables_target,
        );
    }

    let load_order: String = kernel
        .modules
        .iter()
        .map(|(fname, _)| format!("{fname}\n"))
        .collect();
    add_file(
        &mut entries_by_path,
        "lib/modules/load.order",
        file_mode,
        load_order.into_bytes(),
    );
    for (fname, data) in &kernel.modules {
        add_file(
            &mut entries_by_path,
            &format!("lib/modules/{fname}"),
            file_mode,
            maybe_strip_elf(data, true),
        );
    }

    let forbidden: Vec<&String> = entries_by_path
        .keys()
        .filter(|p| {
            p.as_str() != "etc/ssl/certs/ca-certificates.crt"
                && p.as_str() != "etc/ssl/cert.pem"
                && (p.starts_with("etc/kiri/pki") || p.ends_with(".crt") || p.ends_with(".key"))
        })
        .collect();
    if !forbidden.is_empty() {
        return Err(BuildError::msg(format!(
            "zero-PKI fleet initramfs must not contain PKI files: {forbidden:?}"
        )));
    }

    let mut ordered = Vec::with_capacity(entries_by_path.len());
    for entry in entries_by_path.values() {
        if entry.is_dir() {
            ordered.push(entry.clone());
        }
    }
    for entry in entries_by_path.values() {
        if !entry.is_dir() {
            ordered.push(entry.clone());
        }
    }

    let raw_cpio = cpio_newc(&ordered)?;
    compress_initramfs(&raw_cpio, initramfs_compress)
}

struct ReleaseBuildResult {
    bundle_path: PathBuf,
    manifest_path: PathBuf,
    sha256: String,
    size_bytes: u64,
    initramfs_gz: Vec<u8>,
}

fn package_release_bundle(
    out_dir: &Path,
    version: &str,
    vmlinuz: &[u8],
    initramfs_gz: &[u8],
) -> BuildResult<ReleaseBuildResult> {
    let rel_dir = out_dir.join("releases").join(version).join("x86_64");
    fs::create_dir_all(&rel_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", rel_dir.display()), e))?;
    let bundle_path = rel_dir.join("bundle.tar.gz");
    let manifest_path = rel_dir.join("manifest.json");
    let os_version_bytes = format!("Kiri Linux {version}\n").into_bytes();

    let digest = write_ab_bundle_tar_gz(&bundle_path, vmlinuz, initramfs_gz, &os_version_bytes)?;
    let size_bytes = fs::metadata(&bundle_path)
        .map_err(|e| BuildError::io("stat bundle", e))?
        .len();

    let manifest = serde_json::json!({
        "image": format!("Kiri Linux {version}"),
        "arch": "x86_64",
        "bundle_path": format!("/v1/releases/{version}/x86_64/bundle.tar.gz"),
        "sha256": digest,
        "size_bytes": size_bytes,
    });
    let text = serde_json::to_string_pretty(&manifest)
        .map_err(|e| BuildError::json("serialize manifest", e))?;
    fs::write(&manifest_path, format!("{text}\n"))
        .map_err(|e| BuildError::io("write manifest.json", e))?;

    Ok(ReleaseBuildResult {
        bundle_path,
        manifest_path,
        sha256: digest,
        size_bytes,
        initramfs_gz: initramfs_gz.to_vec(),
    })
}

fn render_hetzner_grub_cfg(cmdline_extra: &str) -> String {
    let mut base = DEFAULT_BASE_CMDLINE.to_string();
    let filtered: Vec<&str> = cmdline_extra
        .split_whitespace()
        .filter(|t| !t.starts_with("kiri.slot="))
        .collect();
    if !filtered.is_empty() {
        base.push(' ');
        base.push_str(&filtered.join(" "));
    }
    format!(
        r#"# Generated by kiri-imgbuild. Rewritten by kiri-initd on A/B slot switch.
set timeout=2
set default="0"
set fallback="1"
serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console
set gfxmode=1280x720x32,1024x768x32,auto
set gfxpayload=keep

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

#[allow(clippy::too_many_arguments)]
fn build_raw_disk_image(
    out_dir: &Path,
    size_mib: u64,
    cmdline_extra: &str,
    grub_efi: &[u8],
    vmlinuz: &[u8],
    rel_020: &ReleaseBuildResult,
    k3s_path: &Path,
    k3s_version: &str,
    bios: Option<&BiosGrubPayloads>,
) -> BuildResult<(PathBuf, PathBuf)> {
    let mkfs = find_mkfs_ext4()?;
    let specs = cloud_partition_specs();
    let total_sectors = mib_to_sectors(size_mib)?;
    let layout = compute_layout(total_sectors, &specs, 64)?;
    let bios_part = layout
        .partition_by_name("BIOS_BOOT")
        .ok_or_else(|| BuildError::msg("missing BIOS_BOOT"))?;
    let boot_part = layout
        .partition_by_name("KIRI_BOOT")
        .ok_or_else(|| BuildError::msg("missing KIRI_BOOT"))?;
    let state_part = layout
        .partition_by_name("KIRI_STATE")
        .ok_or_else(|| BuildError::msg("missing KIRI_STATE"))?;

    let grub_cfg = render_hetzner_grub_cfg(cmdline_extra).into_bytes();
    let forward_cfg = b"search --no-floppy --set=root --label KIRI_BOOT\n\
        configfile ($root)/boot/grub/grub.cfg\n"
        .to_vec();
    let os_ver_bytes = b"Kiri Linux 0.2.0\n".to_vec();

    let mut esp_files = BTreeMap::new();
    esp_files.insert("EFI/BOOT/BOOTX64.EFI".to_string(), grub_efi.to_vec());
    esp_files.insert("EFI/BOOT/grub.cfg".to_string(), grub_cfg.clone());
    esp_files.insert("EFI/debian/grub.cfg".to_string(), forward_cfg.clone());
    esp_files.insert("boot/grub/grub.cfg".to_string(), grub_cfg);
    esp_files.insert("grub/grub.cfg".to_string(), forward_cfg);
    esp_files.insert(
        "boot.json".to_string(),
        render_cloud_boot_meta("Kiri Linux 0.2.0", &rel_020.sha256)?,
    );
    esp_files.insert("kiri/slot-a/vmlinuz".to_string(), vmlinuz.to_vec());
    esp_files.insert(
        "kiri/slot-a/initramfs.cpio.gz".to_string(),
        rel_020.initramfs_gz.clone(),
    );
    esp_files.insert("kiri/slot-a/os-version".to_string(), os_ver_bytes.clone());
    esp_files.insert("kiri/slot-b/vmlinuz".to_string(), vmlinuz.to_vec());
    esp_files.insert(
        "kiri/slot-b/initramfs.cpio.gz".to_string(),
        rel_020.initramfs_gz.clone(),
    );
    esp_files.insert("kiri/slot-b/os-version".to_string(), os_ver_bytes);
    if let Some(b) = bios {
        esp_files.insert("boot/grub/i386-pc/boot.img".to_string(), b.boot_img.clone());
        esp_files.insert("boot/grub/i386-pc/core.img".to_string(), b.core_img.clone());
    }

    let raw_path = out_dir.join("kiri-linux-hetzner-x86_64.raw");
    let gz_path = out_dir.join("kiri-linux-hetzner-x86_64.raw.gz");

    let tmp = TempDirGuard::new("kiri-hetzner-disk-")?;
    let esp_img = tmp.path().join("kiri_boot.fat32");
    log(&format!(
        "formatting {} MiB FAT32 KIRI_BOOT partition",
        boot_part.size_bytes() / MIB
    ));
    write_fat32_file(
        &esp_img,
        boot_part.size_bytes(),
        &esp_files,
        "KIRI_BOOT",
        true,
    )?;

    let state_seed = tmp.path().join("state-seed");
    fs::create_dir_all(state_seed.join("bin"))
        .map_err(|e| BuildError::io("mkdir state-seed/bin", e))?;
    let k3s_san = sanitize_k3s_version(k3s_version);
    let seeded_k3s = state_seed.join("bin").join(format!("k3s-{k3s_san}"));
    fs::copy(k3s_path, &seeded_k3s).map_err(|e| BuildError::io("copy k3s seed", e))?;
    set_mode(&seeded_k3s, 0o755)?;

    let state_img = tmp.path().join("kiri_state.ext4");
    log(&format!(
        "formatting {} MiB ext4 KIRI_STATE partition",
        state_part.size_bytes() / MIB
    ));
    make_ext4(
        &mkfs,
        &state_img,
        state_part.size_bytes(),
        "KIRI_STATE",
        Some(&state_seed),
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

    write_gpt_disk_with_mbr(&raw_path, &layout, &part_imgs, true, false, mbr_override)?;
    verify_raw_disk(&raw_path, &layout)?;
    if bios.is_some() {
        verify_bios_boot_disk(&raw_path, &layout)?;
    }

    log("compressing kiri-linux-hetzner-x86_64.raw -> kiri-linux-hetzner-x86_64.raw.gz");
    compress_gzip_file(&raw_path, &gz_path, 4)?;
    Ok((raw_path, gz_path))
}

// ---------------------------------------------------------------- weekly-lts-kernel helpers

pub fn print_help_kernel_resolve() {
    println!(
        "Usage: kiri-imgbuild kernel-resolve --arch <x86_64|aarch64> --cache-dir <DIR> --out-dir <DIR> [OPTIONS]\n\n\
         Resolve Alpine 3.21 linux-lts kernel and KVM/VFIO (+ optional GPU) modules.\n\n\
         Options:\n\
           --arch <ARCH>             Target arch: x86_64|aarch64|amd64|arm64 (default: x86_64)\n\
           --cache-dir <DIR>         Download cache directory (required)\n\
           --out-dir <DIR>           Output directory for vmlinuz-lts-<arch> and smoke-modules-<arch>/ (required)\n\
           --with-gpu-drivers        Include GPU kernel modules\n\
           --github-output <PATH>    Append version, sha256, and module_count to GitHub Actions output file\n\
           -h, --help                Show this help"
    );
}

pub fn run_kernel_resolve(raw_args: &[String]) -> BuildResult<()> {
    let mut arch = "x86_64".to_string();
    let mut cache_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut with_gpu_drivers = false;
    let mut github_output: Option<PathBuf> = None;

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help_kernel_resolve();
                return Ok(());
            }
            "--arch" => arch = next_arg(raw_args, &mut i, "--arch")?,
            "--cache-dir" => {
                cache_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--cache-dir")?))
            }
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--out-dir")?)),
            "--with-gpu-drivers" => with_gpu_drivers = true,
            "--github-output" => {
                github_output = Some(PathBuf::from(next_arg(
                    raw_args,
                    &mut i,
                    "--github-output",
                )?))
            }
            other => {
                return Err(BuildError::msg(format!(
                    "unknown argument for kernel-resolve: '{other}'"
                )));
            }
        }
        i += 1;
    }

    let arch = normalize_arch(&arch)?;
    let cache_dir = cache_dir.ok_or_else(|| BuildError::msg("--cache-dir is required"))?;
    let out_dir = out_dir.ok_or_else(|| BuildError::msg("--out-dir is required"))?;
    fs::create_dir_all(&cache_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", cache_dir.display()), e))?;
    fs::create_dir_all(&out_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", out_dir.display()), e))?;

    let index = load_alpine_index(&cache_dir, arch, "main")?;
    let bundle = load_alpine_kernel(&cache_dir, &index, arch, with_gpu_drivers)?;
    for note in &bundle.notes {
        log(note);
    }

    let vmlinuz_path = out_dir.join(format!("vmlinuz-lts-{arch}"));
    fs::write(&vmlinuz_path, &bundle.vmlinuz)
        .map_err(|e| BuildError::io(format!("write {}", vmlinuz_path.display()), e))?;
    let ksha = sha256_file(&vmlinuz_path)?;

    let ko_stage = out_dir.join(format!("smoke-modules-{arch}"));
    fs::create_dir_all(&ko_stage)
        .map_err(|e| BuildError::io(format!("mkdir {}", ko_stage.display()), e))?;
    let mut load_order = Vec::with_capacity(bundle.modules.len());
    for (fname, data) in &bundle.modules {
        fs::write(ko_stage.join(fname), data)
            .map_err(|e| BuildError::io(format!("write {fname}"), e))?;
        load_order.push(fname.as_str());
    }
    fs::write(
        ko_stage.join("load.order"),
        format!("{}\n", load_order.join("\n")),
    )
    .map_err(|e| BuildError::io("write load.order", e))?;

    if let Some(gh_out) = github_output {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&gh_out)
            .map_err(|e| BuildError::io(format!("open {}", gh_out.display()), e))?;
        writeln!(f, "version={}", bundle.version)
            .and_then(|_| writeln!(f, "sha256={ksha}"))
            .and_then(|_| writeln!(f, "module_count={}", bundle.modules.len()))
            .map_err(|e| BuildError::io(format!("write {}", gh_out.display()), e))?;
    }

    log(&format!(
        "resolved linux-lts {} ({arch}): {} modules, sha256={ksha}",
        bundle.version,
        bundle.modules.len()
    ));
    Ok(())
}

pub fn print_help_smoke_initramfs() {
    println!(
        "Usage: kiri-imgbuild smoke-initramfs --arch <x86_64|aarch64> --init-bin <PATH> --modules-dir <DIR> --output <PATH>\n\n\
         Build a minimal gzip-compressed CPIO initramfs for QEMU boot smoke checks.\n\n\
         Options:\n\
           --arch <ARCH>         Target arch: x86_64|aarch64|amd64|arm64 (default: x86_64)\n\
           --init-bin <PATH>     Path to static kiri-initd binary (required)\n\
           --modules-dir <DIR>   Directory containing .ko modules and load.order (required)\n\
           --output <PATH>       Output .cpio.gz path (required)\n\
           -h, --help            Show this help"
    );
}

pub fn run_smoke_initramfs(raw_args: &[String]) -> BuildResult<()> {
    let mut arch = "x86_64".to_string();
    let mut init_bin: Option<PathBuf> = None;
    let mut modules_dir: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help_smoke_initramfs();
                return Ok(());
            }
            "--arch" => arch = next_arg(raw_args, &mut i, "--arch")?,
            "--init-bin" => {
                init_bin = Some(PathBuf::from(next_arg(raw_args, &mut i, "--init-bin")?))
            }
            "--modules-dir" => {
                modules_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--modules-dir")?))
            }
            "--output" => output = Some(PathBuf::from(next_arg(raw_args, &mut i, "--output")?)),
            other => {
                return Err(BuildError::msg(format!(
                    "unknown argument for smoke-initramfs: '{other}'"
                )));
            }
        }
        i += 1;
    }

    let arch = normalize_arch(&arch)?;
    let init_bin = init_bin.ok_or_else(|| BuildError::msg("--init-bin is required"))?;
    let modules_dir = modules_dir.ok_or_else(|| BuildError::msg("--modules-dir is required"))?;
    let output = output.ok_or_else(|| BuildError::msg("--output is required"))?;

    build_smoke_initramfs(arch, &init_bin, &modules_dir, &output)?;
    log(&format!("wrote smoke initramfs {}", output.display()));
    Ok(())
}

/// Build the minimal QEMU smoke initramfs with valid static IP config (`addresses = ["10.0.2.15/24"]`).
pub fn build_smoke_initramfs(
    arch: &str,
    init_bin: &Path,
    modules_dir: &Path,
    output: &Path,
) -> BuildResult<()> {
    let initd = fs::read(init_bin)
        .map_err(|e| BuildError::io(format!("read {}", init_bin.display()), e))?;

    let mut entries: Vec<CpioEntry> = [
        "dev",
        "proc",
        "sys",
        "run",
        "tmp",
        "etc",
        "etc/kiri",
        "lib",
        "lib/modules",
        "var",
        "var/lib",
        "var/lib/kiri",
        "boot",
        "boot/kiri",
    ]
    .iter()
    .map(|&d| CpioEntry::dir(d, 0o755))
    .collect();

    entries.push(CpioEntry::file("init", 0o755, initd));
    let cfg = format!(
        "schema = \"kiri.node/v1\"\n\n\
         [node]\n\
         hostname = \"kiri-smoke-{arch}\"\n\
         image = \"Kiri Linux LTS smoke\"\n\
         rollback_timeout_secs = 90\n\n\
         [network.interfaces.eth0]\n\
         dhcp = false\n\
         addresses = [\"10.0.2.15/24\"]\n"
    );
    entries.push(CpioEntry::file(
        "etc/kiri/node.toml",
        0o644,
        cfg.into_bytes(),
    ));

    let mut mod_files = Vec::new();
    for entry_res in fs::read_dir(modules_dir)
        .map_err(|e| BuildError::io(format!("readdir {}", modules_dir.display()), e))?
    {
        let entry = entry_res.map_err(|e| BuildError::io("readdir entry", e))?;
        let p = entry.path();
        if p.is_file() {
            mod_files.push(p);
        }
    }
    mod_files.sort();
    for p in mod_files {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| BuildError::msg("invalid module filename"))?;
        let data = fs::read(&p).map_err(|e| BuildError::io(format!("read {}", p.display()), e))?;
        entries.push(CpioEntry::file(format!("lib/modules/{name}"), 0o644, data));
    }

    let raw_cpio = cpio_newc(&entries)?;
    let gz = compress_gzip_bytes(&raw_cpio, 6, 0, None)?;
    write_atomic(output, &gz)
}

pub fn print_help_gpt_offset() {
    println!(
        "Usage: kiri-imgbuild gpt-offset --image <PATH> --partition <INDEX>\n\n\
         Print the byte offset (first_lba * 512) of 0-based GPT partition INDEX.\n\n\
         Options:\n\
           --image <PATH>        Path to GPT disk image (required)\n\
           --partition <INDEX>   0-based GPT partition entry index (e.g. 1 for ROOT_A) (required)\n\
           -h, --help            Show this help"
    );
}

pub fn run_gpt_offset(raw_args: &[String]) -> BuildResult<()> {
    let mut image: Option<PathBuf> = None;
    let mut partition: Option<u64> = None;

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help_gpt_offset();
                return Ok(());
            }
            "--image" => image = Some(PathBuf::from(next_arg(raw_args, &mut i, "--image")?)),
            "--partition" => partition = Some(next_u64(raw_args, &mut i, "--partition")?),
            other => {
                return Err(BuildError::msg(format!(
                    "unknown argument for gpt-offset: '{other}'"
                )));
            }
        }
        i += 1;
    }

    let image = image.ok_or_else(|| BuildError::msg("--image is required"))?;
    let partition = partition.ok_or_else(|| BuildError::msg("--partition is required"))?;
    let offset = read_partition_byte_offset(&image, partition as usize)?;
    println!("{offset}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::decompress_gzip;
    use crate::cpio::cpio_read;

    #[test]
    fn smoke_initramfs_contains_static_ip_for_kiri_initd_validation() {
        let tmp = TempDirGuard::new("kiri-smoke-initrd-").unwrap();
        let init_bin = tmp.path().join("kiri-initd");
        fs::write(&init_bin, b"\x7fELFfake-init").unwrap();
        let mod_dir = tmp.path().join("mods");
        fs::create_dir(&mod_dir).unwrap();
        fs::write(mod_dir.join("load.order"), b"virtio_blk.ko\n").unwrap();
        fs::write(mod_dir.join("virtio_blk.ko"), b"\x7fELFmod").unwrap();
        let out = tmp.path().join("smoke.cpio.gz");

        build_smoke_initramfs("x86_64", &init_bin, &mod_dir, &out).unwrap();
        let raw_cpio = decompress_gzip(&fs::read(&out).unwrap()).unwrap();
        let entries = cpio_read(&raw_cpio).unwrap();
        let cfg = String::from_utf8(entries["etc/kiri/node.toml"].1.clone()).unwrap();
        assert!(cfg.contains("dhcp = false"));
        assert!(cfg.contains("addresses = [\"10.0.2.15/24\"]"));
        assert!(entries.contains_key("lib/modules/virtio_blk.ko"));
    }
}
