//! `kiri-imgbuild ab-disk`: 4-partition GPT A/B disk builder (`KIRI_BOOT`, `ROOT_A`, `ROOT_B`, `KIRI_STATE`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::alpine::{
    GPU_MODULES, gpu_firmware_for_arch, gpu_modules_for_arch, kvm_modules_for_arch,
    load_alpine_index, render_gpu_drivers_conf, render_gpu_modules_conf, render_kvm_modprobe_conf,
    render_kvm_modules_conf, vm_files,
};
use crate::archive::{
    ExtractedEntry, create_confined_parent_dirs, create_symlink_file, normalize_rel_path,
    stage_entries_two_pass, validate_symlink_target, verify_no_symlink_ancestors,
};
use crate::cmd::{next_arg, next_u64};
use crate::ext4::{debugfs_cat, debugfs_require_path, find_debugfs, find_mkfs_ext4, make_ext4};
use crate::gpt::{
    LINUX_DATA_GUID, Layout, MIB, PartitionSpec, SECTOR, compute_layout, mib_to_sectors, read_at,
    verify_gpt_structure, write_gpt_disk,
};
use crate::{
    BuildError, BuildResult, TempDirGuard, normalize_arch, repo_root, set_mode, sha256_bytes,
    sha256_file, write_atomic,
};

pub const DEFAULT_IMAGE_TAG: &str = "Kiri Linux 0.2.0";
pub const DEFAULT_BOOT_MIB: u64 = 32;
pub const DEFAULT_ROOT_MIB: u64 = 64;
pub const VM_RUNTIME_ROOT_MIB: u64 = 512;
pub const VM_GPU_ROOT_MIB: u64 = 768;

/// CLI arguments for `kiri-imgbuild ab-disk`.
#[derive(Debug, Clone)]
pub struct AbDiskArgs {
    pub output: PathBuf,
    pub size_mib: u64,
    pub image_tag: String,
    pub arch: String,
    pub init_bin: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub with_vm_runtime: bool,
    pub with_gpu_drivers: bool,
    pub root_size_mib: Option<u64>,
    pub cache_dir: Option<PathBuf>,
    pub rootfs_overlay: Option<PathBuf>,
    pub emit_manifest: Option<PathBuf>,
    pub verify: bool,
}

impl Default for AbDiskArgs {
    fn default() -> Self {
        Self {
            output: repo_root().join("dist").join("ab-disk.img"),
            size_mib: 2048,
            image_tag: DEFAULT_IMAGE_TAG.to_string(),
            arch: "x86_64".to_string(),
            init_bin: None,
            state_dir: None,
            with_vm_runtime: false,
            with_gpu_drivers: false,
            root_size_mib: None,
            cache_dir: None,
            rootfs_overlay: None,
            emit_manifest: None,
            verify: false,
        }
    }
}

pub fn print_help() {
    println!(
        "Usage: kiri-imgbuild ab-disk [OPTIONS]\n\n\
         Build a Kiri A/B immutable GPT disk image (KIRI_BOOT, ROOT_A, ROOT_B, KIRI_STATE).\n\n\
         Options:\n\
           --output <PATH>           Image path (default: dist/ab-disk.img)\n\
           --size-mib <N>            Total disk size in MiB (default: 2048)\n\
           --image-tag <TAG>         OCI image reference for slot A (default: \"Kiri Linux 0.2.0\")\n\
           --arch <ARCH>             Target architecture: x86_64|amd64|arm64|aarch64 (default: x86_64)\n\
           --init-bin <PATH>         kiri-initd binary to place at /sbin/kiri-initd in ROOT_A\n\
           --state-dir <PATH>        Optional directory tree to pre-seed into KIRI_STATE\n\
           --with-vm-runtime         Bundle QEMU/KVM, qemu-img, and UEFI firmware into ROOT_A\n\
           --with-gpu-drivers        Include opt-in open GPU driver hooks (and firmware with --with-vm-runtime)\n\
           --root-size-mib <N>       ROOT_A/ROOT_B size in MiB (default: 64, 512 VM, 768 VM+GPU)\n\
           --cache-dir <PATH>        Cache directory for Alpine APKs\n\
           --rootfs-overlay <PATH>   Optional directory tree overlaid into ROOT_A\n\
           --emit-manifest <PATH>    Optional JSON manifest output path\n\
           --verify                  Re-read image and verify MBR, GPT CRC32, ext4, and debugfs\n\
           -h, --help                Show this help"
    );
}

pub fn run(raw_args: &[String]) -> BuildResult<()> {
    let mut args = AbDiskArgs::default();
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--output" => args.output = PathBuf::from(next_arg(raw_args, &mut i, "--output")?),
            "--size-mib" => args.size_mib = next_u64(raw_args, &mut i, "--size-mib")?,
            "--image-tag" => args.image_tag = next_arg(raw_args, &mut i, "--image-tag")?,
            "--arch" => args.arch = next_arg(raw_args, &mut i, "--arch")?,
            "--init-bin" => {
                args.init_bin = Some(PathBuf::from(next_arg(raw_args, &mut i, "--init-bin")?))
            }
            "--state-dir" => {
                args.state_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--state-dir")?))
            }
            "--with-vm-runtime" => args.with_vm_runtime = true,
            "--with-gpu-drivers" => args.with_gpu_drivers = true,
            "--root-size-mib" => {
                args.root_size_mib = Some(next_u64(raw_args, &mut i, "--root-size-mib")?)
            }
            "--cache-dir" => {
                args.cache_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--cache-dir")?))
            }
            "--rootfs-overlay" => {
                args.rootfs_overlay = Some(PathBuf::from(next_arg(
                    raw_args,
                    &mut i,
                    "--rootfs-overlay",
                )?))
            }
            "--emit-manifest" => {
                args.emit_manifest = Some(PathBuf::from(next_arg(
                    raw_args,
                    &mut i,
                    "--emit-manifest",
                )?))
            }
            "--verify" => args.verify = true,
            other => {
                return Err(BuildError::msg(format!(
                    "unknown argument for ab-disk: '{other}'"
                )));
            }
        }
        i += 1;
    }

    if args.size_mib < 1 {
        return Err(BuildError::msg("--size-mib must be at least 1"));
    }
    if let Some(p) = &args.init_bin
        && !p.is_file()
    {
        return Err(BuildError::msg(format!(
            "--init-bin {} is not a file",
            p.display()
        )));
    }
    if let Some(p) = &args.state_dir
        && !p.is_dir()
    {
        return Err(BuildError::msg(format!(
            "--state-dir {} is not a directory",
            p.display()
        )));
    }
    if let Some(p) = &args.rootfs_overlay
        && !p.is_dir()
    {
        return Err(BuildError::msg(format!(
            "--rootfs-overlay {} is not a directory",
            p.display()
        )));
    }

    let arch = normalize_arch(&args.arch)?;
    let root_mib = resolved_root_size_mib(
        args.root_size_mib,
        args.with_vm_runtime,
        args.with_gpu_drivers,
    );
    let layout = build_ab_disk(&args, arch, root_mib)?;
    println!(
        "wrote {} ({} MiB, {arch}, GPT with {} partitions)",
        args.output.display(),
        args.size_mib,
        layout.partitions.len()
    );

    if args.verify {
        let notes = verify_ab_disk(
            &args.output,
            find_debugfs().as_deref(),
            root_mib,
            arch,
            args.with_vm_runtime,
            args.with_gpu_drivers,
        )?;
        for line in notes {
            println!("{line}");
        }
        println!("verify: ok");
    }
    Ok(())
}

pub fn resolved_root_size_mib(
    root_size_mib: Option<u64>,
    with_vm_runtime: bool,
    with_gpu_drivers: bool,
) -> u64 {
    if let Some(v) = root_size_mib {
        return v;
    }
    if with_vm_runtime && with_gpu_drivers {
        return VM_GPU_ROOT_MIB;
    }
    if with_vm_runtime {
        return VM_RUNTIME_ROOT_MIB;
    }
    DEFAULT_ROOT_MIB
}

pub fn ab_partition_specs(root_size_mib: u64) -> BuildResult<Vec<PartitionSpec>> {
    if root_size_mib < DEFAULT_ROOT_MIB {
        return Err(BuildError::msg(format!(
            "--root-size-mib must be at least {DEFAULT_ROOT_MIB}"
        )));
    }
    Ok(vec![
        PartitionSpec {
            name: "KIRI_BOOT".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("KIRI_BOOT".into()),
            size_mib: Some(DEFAULT_BOOT_MIB),
        },
        PartitionSpec {
            name: "ROOT_A".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("ROOT_A".into()),
            size_mib: Some(root_size_mib),
        },
        PartitionSpec {
            name: "ROOT_B".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("ROOT_B".into()),
            size_mib: Some(root_size_mib),
        },
        PartitionSpec {
            name: "KIRI_STATE".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("kiri-state".into()),
            size_mib: None,
        },
    ])
}

#[derive(Debug, Serialize)]
struct BootMeta {
    active_slot: &'static str,
    committed_slot: &'static str,
    trial_active: bool,
    boot_attempts: u32,
    max_attempts: u32,
    slot_a_image: String,
    slot_b_image: String,
    slot_a_sha256: String,
    slot_b_sha256: String,
}

#[derive(Debug, Serialize)]
struct DiskManifest {
    image: String,
    arch: String,
    disk_file: String,
    disk_sha256: String,
    disk_size_bytes: u64,
    root_a_sha256: String,
    root_size_mib: u64,
    vm_runtime: bool,
    gpu_drivers: bool,
    kvm_modules: Vec<&'static str>,
    gpu_modules_requested: Vec<&'static str>,
    gpu_modules: Vec<String>,
    uefi_firmware: &'static str,
}

fn apply_rootfs_overlay(root: &Path, overlay: &Path) -> BuildResult<()> {
    let mut deferred_symlinks: Vec<(String, String)> = Vec::new();

    fn copy_dir(
        root: &Path,
        overlay_root: &Path,
        src_dir: &Path,
        deferred_symlinks: &mut Vec<(String, String)>,
    ) -> BuildResult<()> {
        for entry_res in fs::read_dir(src_dir)
            .map_err(|e| BuildError::io(format!("readdir {}", src_dir.display()), e))?
        {
            let entry = entry_res.map_err(|e| BuildError::io("readdir entry", e))?;
            let src = entry.path();
            let rel = src.strip_prefix(overlay_root).map_err(|_| {
                BuildError::msg(format!("overlay path {} outside root", src.display()))
            })?;
            let rel_str = normalize_rel_path(rel)?;
            if rel_str.is_empty() {
                continue;
            }
            let meta = fs::symlink_metadata(&src)
                .map_err(|e| BuildError::io(format!("lstat {}", src.display()), e))?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&src)
                    .map_err(|e| BuildError::io(format!("readlink {}", src.display()), e))?;
                let target_str = target.to_string_lossy().into_owned();
                validate_symlink_target(&rel_str, &target_str)?;
                deferred_symlinks.push((rel_str, target_str));
            } else if meta.is_dir() {
                let dst = create_confined_parent_dirs(root, &rel_str)?;
                verify_no_symlink_ancestors(root, &rel_str, true)?;
                if !dst.is_dir() {
                    fs::create_dir(&dst)
                        .map_err(|e| BuildError::io(format!("mkdir {}", dst.display()), e))?;
                }
                copy_dir(root, overlay_root, &src, deferred_symlinks)?;
            } else if meta.is_file() {
                let dst = create_confined_parent_dirs(root, &rel_str)?;
                verify_no_symlink_ancestors(root, &rel_str, true)?;
                if let Ok(dmeta) = fs::symlink_metadata(&dst) {
                    if dmeta.file_type().is_symlink() {
                        return Err(BuildError::msg(format!(
                            "refusing to overwrite symlink '{}' with regular file",
                            dst.display()
                        )));
                    }
                    fs::remove_file(&dst)
                        .map_err(|e| BuildError::io(format!("remove {}", dst.display()), e))?;
                }
                fs::copy(&src, &dst).map_err(|e| {
                    BuildError::io(format!("copy {} -> {}", src.display(), dst.display()), e)
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    set_mode(&dst, meta.permissions().mode() & 0o777)?;
                }
            } else {
                return Err(BuildError::msg(format!(
                    "refusing unsupported special file '{}' in rootfs overlay",
                    src.display()
                )));
            }
        }
        Ok(())
    }

    copy_dir(root, overlay, overlay, &mut deferred_symlinks)?;

    // Pass 2: materialize validated symlinks only after all directories and regular files exist.
    for (rel_str, target_str) in deferred_symlinks {
        validate_symlink_target(&rel_str, &target_str)?;
        let dst = create_confined_parent_dirs(root, &rel_str)?;
        verify_no_symlink_ancestors(root, &rel_str, false)?;
        if fs::symlink_metadata(&dst).is_ok() {
            fs::remove_file(&dst)
                .map_err(|e| BuildError::io(format!("remove {}", dst.display()), e))?;
        }
        create_symlink_file(&target_str, &dst)?;
    }
    Ok(())
}

fn materialize_vm_runtime(
    root: &Path,
    arch: &str,
    with_gpu_drivers: bool,
    cache_dir: &Path,
) -> BuildResult<()> {
    fs::create_dir_all(cache_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", cache_dir.display()), e))?;
    let alpine_index = load_alpine_index(cache_dir, arch, "main")?;
    let entries = vm_files(cache_dir, &alpine_index, arch, with_gpu_drivers)?;
    let extracted: Vec<ExtractedEntry> = entries.iter().map(|e| e.to_extracted()).collect();
    stage_entries_two_pass(root, &extracted)
}

fn write_root_a_tree(root: &Path, args: &AbDiskArgs, arch: &str) -> BuildResult<()> {
    fs::create_dir_all(root.join("etc/modules-load.d"))
        .map_err(|e| BuildError::io("mkdir etc/modules-load.d", e))?;
    fs::create_dir_all(root.join("etc/modprobe.d"))
        .map_err(|e| BuildError::io("mkdir etc/modprobe.d", e))?;
    fs::create_dir_all(root.join("etc/kiri")).map_err(|e| BuildError::io("mkdir etc/kiri", e))?;

    fs::write(
        root.join("etc/kiri-release"),
        format!("SLOT=A\nIMAGE={}\nARCH={arch}\n", args.image_tag),
    )
    .map_err(|e| BuildError::io("write etc/kiri-release", e))?;

    fs::write(
        root.join("etc/modules-load.d/kiri-kvm.conf"),
        render_kvm_modules_conf(arch),
    )
    .map_err(|e| BuildError::io("write kiri-kvm.conf", e))?;
    fs::write(
        root.join("etc/modprobe.d/kiri-kvm.conf"),
        render_kvm_modprobe_conf(arch),
    )
    .map_err(|e| BuildError::io("write modprobe kiri-kvm.conf", e))?;
    let available_gpu: Vec<String> = if args.with_gpu_drivers {
        gpu_modules_for_arch(arch)
            .into_iter()
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let available_fw = gpu_firmware_for_arch(arch);
    fs::write(
        root.join("etc/kiri/gpu-drivers.conf"),
        render_gpu_drivers_conf(
            args.with_gpu_drivers,
            GPU_MODULES,
            &available_gpu,
            &available_fw,
        ),
    )
    .map_err(|e| BuildError::io("write gpu-drivers.conf", e))?;
    if args.with_gpu_drivers {
        fs::write(
            root.join("etc/modules-load.d/kiri-gpu.conf"),
            render_gpu_modules_conf(&available_gpu),
        )
        .map_err(|e| BuildError::io("write kiri-gpu.conf", e))?;
    }

    if let Some(init_bin) = &args.init_bin {
        fs::create_dir_all(root.join("sbin")).map_err(|e| BuildError::io("mkdir sbin", e))?;
        let dest = root.join("sbin/kiri-initd");
        fs::copy(init_bin, &dest).map_err(|e| BuildError::io("copy kiri-initd", e))?;
        set_mode(&dest, 0o755)?;
    }

    if args.with_vm_runtime {
        let effective_cache = args
            .cache_dir
            .clone()
            .unwrap_or_else(|| repo_root().join("dist").join(format!("{arch}-cache")));
        materialize_vm_runtime(root, arch, args.with_gpu_drivers, &effective_cache)?;
    }

    if let Some(overlay) = &args.rootfs_overlay {
        apply_rootfs_overlay(root, overlay)?;
    }
    Ok(())
}

/// Build the 4-partition GPT A/B disk image and optional JSON manifest.
pub fn build_ab_disk(args: &AbDiskArgs, arch: &str, root_mib: u64) -> BuildResult<Layout> {
    let specs = ab_partition_specs(root_mib)?;
    let total_sectors = mib_to_sectors(args.size_mib)?;
    let layout = compute_layout(total_sectors, &specs, 1)?;
    let mkfs = find_mkfs_ext4()?;
    let part = |name: &str| -> BuildResult<u64> {
        layout
            .partition_by_name(name)
            .map(|p| p.size_bytes())
            .ok_or_else(|| BuildError::msg(format!("missing partition {name}")))
    };

    let tmp = TempDirGuard::new("kiri-ab-build-")?;
    let mut images = BTreeMap::new();

    let root_a_src = tmp.path().join("src-root-a");
    write_root_a_tree(&root_a_src, args, arch)?;
    let root_a_img = tmp.path().join("root_a.img");
    make_ext4(
        &mkfs,
        &root_a_img,
        part("ROOT_A")?,
        "ROOT_A",
        Some(&root_a_src),
    )?;
    images.insert("ROOT_A".to_string(), root_a_img.clone());

    let root_b_src = tmp.path().join("src-root-b");
    fs::create_dir_all(root_b_src.join("etc"))
        .map_err(|e| BuildError::io("mkdir root_b/etc", e))?;
    fs::write(
        root_b_src.join("etc/kiri-release"),
        format!("SLOT=B\nIMAGE=standby\nARCH={arch}\n"),
    )
    .map_err(|e| BuildError::io("write root_b kiri-release", e))?;
    let root_b_img = tmp.path().join("root_b.img");
    make_ext4(
        &mkfs,
        &root_b_img,
        part("ROOT_B")?,
        "ROOT_B",
        Some(&root_b_src),
    )?;
    images.insert("ROOT_B".to_string(), root_b_img);

    let root_a_sha = sha256_file(&root_a_img)?;
    let boot_src = tmp.path().join("src-boot");
    fs::create_dir_all(&boot_src).map_err(|e| BuildError::io("mkdir src-boot", e))?;
    let meta = BootMeta {
        active_slot: "A",
        committed_slot: "A",
        trial_active: false,
        boot_attempts: 0,
        max_attempts: 1,
        slot_a_image: args.image_tag.clone(),
        slot_b_image: String::new(),
        slot_a_sha256: root_a_sha.clone(),
        slot_b_sha256: String::new(),
    };
    let meta_json = serde_json::to_string_pretty(&meta)
        .map_err(|e| BuildError::json("serialize boot.json", e))?;
    fs::write(boot_src.join("boot.json"), format!("{meta_json}\n"))
        .map_err(|e| BuildError::io("write boot.json", e))?;
    let boot_img = tmp.path().join("boot.img");
    make_ext4(
        &mkfs,
        &boot_img,
        part("KIRI_BOOT")?,
        "KIRI_BOOT",
        Some(&boot_src),
    )?;
    images.insert("KIRI_BOOT".to_string(), boot_img);

    let state_img = tmp.path().join("state.img");
    make_ext4(
        &mkfs,
        &state_img,
        part("KIRI_STATE")?,
        "kiri-state",
        args.state_dir.as_deref(),
    )?;
    images.insert("KIRI_STATE".to_string(), state_img);

    write_gpt_disk(&args.output, &layout, &images, false)?;

    if let Some(manifest_path) = &args.emit_manifest {
        let disk_size = fs::metadata(&args.output)
            .map_err(|e| BuildError::io("stat output disk", e))?
            .len();
        let available_gpu: Vec<String> = if args.with_gpu_drivers {
            gpu_modules_for_arch(arch)
                .into_iter()
                .map(str::to_string)
                .collect()
        } else {
            Vec::new()
        };
        let manifest = DiskManifest {
            image: args.image_tag.clone(),
            arch: arch.to_string(),
            disk_file: args
                .output
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("ab-disk.img")
                .to_string(),
            disk_sha256: sha256_file(&args.output)?,
            disk_size_bytes: disk_size,
            root_a_sha256: root_a_sha,
            root_size_mib: root_mib,
            vm_runtime: args.with_vm_runtime,
            gpu_drivers: args.with_gpu_drivers,
            kvm_modules: kvm_modules_for_arch(arch),
            gpu_modules_requested: if args.with_gpu_drivers {
                GPU_MODULES.to_vec()
            } else {
                Vec::new()
            },
            gpu_modules: available_gpu,
            uefi_firmware: if arch == "x86_64" {
                "/usr/share/OVMF/OVMF_CODE.fd"
            } else {
                "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"
            },
        };
        let body = serde_json::to_string_pretty(&manifest)
            .map_err(|e| BuildError::json("serialize manifest", e))?;
        write_atomic(manifest_path, format!("{body}\n").as_bytes())?;
    }

    Ok(layout)
}

/// Re-read and deeply verify a written A/B disk image.
pub fn verify_ab_disk(
    path: &Path,
    debugfs: Option<&Path>,
    root_size_mib: u64,
    arch: &str,
    with_vm_runtime: bool,
    with_gpu_drivers: bool,
) -> BuildResult<Vec<String>> {
    let arch = normalize_arch(arch)?;
    let size = fs::metadata(path)
        .map_err(|e| BuildError::io(format!("stat {}", path.display()), e))?
        .len();
    if !size.is_multiple_of(SECTOR) || size < MIB {
        return Err(BuildError::msg(format!(
            "{} is not a whole-sector disk image",
            path.display()
        )));
    }
    let specs = ab_partition_specs(root_size_mib)?;
    let layout = compute_layout(size / SECTOR, &specs, 1)?;
    let mut notes = verify_gpt_structure(path, &layout)?;

    match debugfs {
        None => notes.push("deep check skipped: debugfs not found".to_string()),
        Some(dfs) => {
            let mut f = File::open(path)
                .map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;
            let tmp = TempDirGuard::new("kiri-ab-verify-")?;
            let root_a_part = layout
                .partition_by_name("ROOT_A")
                .ok_or_else(|| BuildError::msg("missing ROOT_A"))?;
            let boot_part = layout
                .partition_by_name("KIRI_BOOT")
                .ok_or_else(|| BuildError::msg("missing KIRI_BOOT"))?;

            let root_a_bytes = read_at(
                &mut f,
                root_a_part.first * SECTOR,
                root_a_part.size_bytes() as usize,
            )?;
            let root_a_path = tmp.path().join("root_a.img");
            fs::write(&root_a_path, &root_a_bytes)
                .map_err(|e| BuildError::io("write temp root_a.img", e))?;

            let boot_bytes = read_at(
                &mut f,
                boot_part.first * SECTOR,
                boot_part.size_bytes() as usize,
            )?;
            let boot_path = tmp.path().join("boot.img");
            fs::write(&boot_path, &boot_bytes)
                .map_err(|e| BuildError::io("write temp boot.img", e))?;

            let meta_raw = debugfs_cat(dfs, &boot_path, "/boot.json")?;
            let meta: serde_json::Value = serde_json::from_slice(&meta_raw)
                .map_err(|e| BuildError::json("parse /boot.json", e))?;
            let expected_sha = sha256_bytes(&root_a_bytes);
            if meta.get("slot_a_sha256").and_then(|v| v.as_str()) != Some(expected_sha.as_str()) {
                return Err(BuildError::msg(
                    "boot.json slot_a_sha256 does not match the ROOT_A partition bytes",
                ));
            }
            if meta.get("active_slot").and_then(|v| v.as_str()) != Some("A")
                || meta.get("committed_slot").and_then(|v| v.as_str()) != Some("A")
                || meta.get("trial_active").and_then(|v| v.as_bool()) != Some(false)
            {
                return Err(BuildError::msg(
                    "boot.json is not a committed slot A record",
                ));
            }

            let release =
                String::from_utf8_lossy(&debugfs_cat(dfs, &root_a_path, "/etc/kiri-release")?)
                    .into_owned();
            if !release.starts_with("SLOT=A\n") {
                return Err(BuildError::msg(
                    "ROOT_A /etc/kiri-release does not say SLOT=A",
                ));
            }

            let kvm_conf = String::from_utf8_lossy(&debugfs_cat(
                dfs,
                &root_a_path,
                "/etc/modules-load.d/kiri-kvm.conf",
            )?)
            .into_owned();
            if !kvm_conf.contains("vfio_pci")
                || !kvm_conf.contains("vfio_iommu_type1")
                || !kvm_conf.contains("vhost_net")
            {
                return Err(BuildError::msg(
                    "ROOT_A /etc/modules-load.d/kiri-kvm.conf missing KVM/VFIO modules",
                ));
            }

            notes.push("boot.json: committed slot A, slot_a_sha256 matches ROOT_A bytes".into());
            notes.push(
                "ROOT_A: /etc/kiri-release says SLOT=A and /etc/modules-load.d/kiri-kvm.conf ok"
                    .into(),
            );

            if with_gpu_drivers {
                let gpu_conf = String::from_utf8_lossy(&debugfs_cat(
                    dfs,
                    &root_a_path,
                    "/etc/modules-load.d/kiri-gpu.conf",
                )?)
                .into_owned();
                if !gpu_conf.contains("amdgpu") || !gpu_conf.contains("nouveau") {
                    return Err(BuildError::msg(
                        "ROOT_A /etc/modules-load.d/kiri-gpu.conf missing GPU modules",
                    ));
                }
                notes.push("ROOT_A: /etc/modules-load.d/kiri-gpu.conf ok".into());
            }

            if with_vm_runtime {
                let emulator = format!("/usr/bin/qemu-system-{arch}");
                let firmware = if arch == "x86_64" {
                    "/usr/share/OVMF/OVMF_CODE.fd"
                } else {
                    "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"
                };
                for req in [emulator.as_str(), "/usr/bin/qemu-img", firmware] {
                    debugfs_require_path(dfs, &root_a_path, req)?;
                }
                notes.push(format!(
                    "ROOT_A: VM runtime verified ({emulator}, /usr/bin/qemu-img, {firmware})"
                ));
            }
        }
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpt::read_partition_byte_offset;

    #[test]
    fn offline_ab_disk_build_manifest_and_verify() {
        if find_mkfs_ext4().is_err() {
            // Skip cleanly on hosts without e2fsprogs.
            return;
        }
        let tmp = TempDirGuard::new("kiri-ab-unit-").unwrap();
        let img = tmp.path().join("ab.img");
        let manifest = tmp.path().join("ab.json");
        let args = AbDiskArgs {
            output: img.clone(),
            size_mib: 256,
            image_tag: "Kiri Linux Test".to_string(),
            arch: "arm64".to_string(),
            with_gpu_drivers: true,
            emit_manifest: Some(manifest.clone()),
            verify: true,
            ..AbDiskArgs::default()
        };
        let layout = build_ab_disk(&args, "aarch64", DEFAULT_ROOT_MIB).unwrap();
        assert_eq!(layout.partitions.len(), 4);
        assert_eq!(read_partition_byte_offset(&img, 1).unwrap(), 67584 * 512);

        let notes = verify_ab_disk(
            &img,
            find_debugfs().as_deref(),
            DEFAULT_ROOT_MIB,
            "aarch64",
            false,
            true,
        )
        .unwrap();
        assert!(notes.iter().any(|l| l.contains("KIRI_BOOT")));

        let manifest_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
        assert_eq!(manifest_json["arch"], "aarch64");
        assert_eq!(manifest_json["gpu_drivers"], true);
        // ARM64 must NEVER claim x86-only Intel i915/xe drivers are available.
        assert_eq!(
            manifest_json["gpu_modules"],
            serde_json::json!(["nouveau", "amdgpu"])
        );
        assert_eq!(
            manifest_json["gpu_modules_requested"],
            serde_json::json!(["nouveau", "amdgpu", "i915", "xe"])
        );
    }

    #[test]
    fn ab_disk_rejects_size_mib_overflow() {
        let tmp = TempDirGuard::new("kiri-ab-overflow-").unwrap();
        let args = AbDiskArgs {
            output: tmp.path().join("overflow.img"),
            size_mib: 17_592_186_044_672,
            ..AbDiskArgs::default()
        };
        let err = build_ab_disk(&args, "x86_64", DEFAULT_ROOT_MIB).unwrap_err();
        assert!(err.to_string().contains("overflows"));
    }

    #[test]
    fn ab_disk_overlay_blocks_escaping_symlinks() {
        let tmp = TempDirGuard::new("kiri-ab-overlay-").unwrap();
        let root = tmp.path().join("root");
        let overlay = tmp.path().join("overlay");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(overlay.join("usr/bin")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("../../../etc/shadow", overlay.join("usr/bin/bad")).unwrap();
            assert!(apply_rootfs_overlay(&root, &overlay).is_err());
        }
    }
}
