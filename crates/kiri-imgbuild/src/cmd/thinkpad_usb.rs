//! `kiri-imgbuild thinkpad-usb`: 5-partition bare-metal x86_64 ThinkPad UEFI USB/QEMU image builder.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::alpine::{
    KernelBundle, load_alpine_index, load_alpine_kernel_for_modules, module_key, parse_modules_dep,
    resolve_modules,
};
use crate::archive::decompress_gzip;
use crate::cmd::{next_arg, next_u64};
use crate::cpio::{CpioEntry, cpio_newc, cpio_read};
use crate::ext4::{debugfs_cat, find_debugfs, find_mkfs_ext4, make_ext4};
use crate::fat32::{Fat32Reader, make_fat32_bytes};
use crate::gpt::{
    EFI_SYSTEM_GUID, LINUX_DATA_GUID, Layout, MIB, PartitionSpec, SECTOR, compute_layout,
    mib_to_sectors, read_at, verify_gpt_structure, write_gpt_disk_with_mode,
};
use crate::{
    BuildError, BuildResult, TempDirGuard, fetch_url, log, repo_root, set_mode, sha256_bytes,
    sha256_file, write_atomic_sensitive,
};

const INIT_TARGET: &str = "x86_64-unknown-linux-musl";
const DEFAULT_IMAGE_TAG: &str = "Kiri Linux 0.2.0";
/// Pinned Limine v8.x-binary commit and exact SHA-256 of `BOOTX64.EFI`.
pub const LIMINE_EFI_URL: &str = "https://raw.githubusercontent.com/limine-bootloader/limine/aad3edd370955449717a334f0289dee10e2c5f01/BOOTX64.EFI";
pub const LIMINE_EFI_SHA256: &str =
    "51ca2b20ed14bbc678a396cdfb0c1d941acbc155cabebc9bfafabe4cdae1be73";
const USER_AGENT: &str = "kiri-build/1.0";

const KERNEL_CMDLINE: &str = "console=tty0 console=ttyS0,115200 rdinit=/init quiet loglevel=2";
const LIMINE_CONF: &str = r#"timeout: 2

/Kiri Linux (ThinkPad x86_64)
    protocol: linux
    path: boot():/kiri/vmlinuz
    cmdline: console=tty0 console=ttyS0,115200 rdinit=/init quiet loglevel=2
    module_path: boot():/kiri/initramfs.cpio
"#;

const THINKPAD_MODULES: &[&str] = &[
    // Storage
    "nvme",
    "nvme-core",
    "ahci",
    "libahci",
    "sd_mod",
    "scsi_mod",
    "usb-storage",
    "uas",
    "xhci-pci",
    "xhci-hcd",
    "usbcore",
    "usb-common",
    "virtio_blk",
    "virtio_pci",
    "virtio_ring",
    "virtio",
    // Filesystems
    "ext4",
    "jbd2",
    "mbcache",
    "crc16",
    "crc32c_generic",
    "vfat",
    "fat",
    "nls_cp437",
    "nls_iso8859-1",
    "overlay",
    // Network
    "e1000e",
    "igb",
    "igc",
    "r8169",
    "realtek",
    "r8152",
    "cdc_ether",
    "ax88179_178a",
    "virtio_net",
    "net_failover",
    "failover",
    // Display & Input
    "simpledrm",
    "efifb",
    "usbhid",
    "hid",
    "hid-generic",
    "atkbd",
    "i8042",
];

const PKI_NODE_FILES: &[&str] = &["ca.crt", "node.crt", "node.key"];

const ESP_MIB: u64 = 128;
const BOOT_MIB: u64 = 32;
const ROOT_MIB: u64 = 64;

/// CLI arguments for `kiri-imgbuild thinkpad-usb`.
#[derive(Debug, Clone)]
pub struct ThinkpadUsbArgs {
    pub output: PathBuf,
    pub size_mib: u64,
    pub image_tag: String,
    pub kernel: Option<PathBuf>,
    pub modules_dir: Option<PathBuf>,
    pub efi_loader: Option<PathBuf>,
    pub init_bin: Option<PathBuf>,
    pub node_config: PathBuf,
    pub pki_dir: Option<PathBuf>,
    pub cache_dir: PathBuf,
    pub verify: bool,
}

impl Default for ThinkpadUsbArgs {
    fn default() -> Self {
        let root = repo_root();
        Self {
            output: root.join("dist/kiri-thinkpad-x86_64.img"),
            size_mib: 2048,
            image_tag: DEFAULT_IMAGE_TAG.to_string(),
            kernel: None,
            modules_dir: None,
            efi_loader: None,
            init_bin: None,
            node_config: root.join("examples/thinkpad-node.toml"),
            pki_dir: None,
            cache_dir: root.join("dist/x86_64-cache"),
            verify: false,
        }
    }
}

pub fn print_help() {
    println!(
        "Usage: kiri-imgbuild thinkpad-usb [OPTIONS]\n\n\
         Build a bootable Kiri USB/QEMU GPT image for x86_64 UEFI ThinkPads.\n\n\
         Options:\n\
           --output <PATH>       Image path (default: dist/kiri-thinkpad-x86_64.img)\n\
           --size-mib <N>        Total disk size in MiB (default: 2048)\n\
           --image-tag <TAG>     OS image identifier for slot A (default: \"Kiri Linux 0.2.0\")\n\
           --kernel <PATH>       x86_64 vmlinuz to use instead of Alpine linux-lts\n\
           --modules-dir <DIR>   With --kernel: directory of matching .ko/.ko.gz files\n\
           --efi-loader <PATH>   Limine BOOTX64.EFI (default: download and cache)\n\
           --init-bin <PATH>     Prebuilt kiri-initd (default: cargo zigbuild)\n\
           --node-config <PATH>  Node config for /etc/kiri/node.toml (default: examples/thinkpad-node.toml)\n\
           --pki-dir <DIR>       mTLS bundle for /etc/kiri/pki (default: generate one)\n\
           --cache-dir <DIR>     Download cache (default: dist/x86_64-cache)\n\
           --verify              Re-read the image and verify every layer\n\
           -h, --help            Show this help"
    );
}

pub fn run(raw_args: &[String]) -> BuildResult<()> {
    let mut args = ThinkpadUsbArgs::default();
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
            "--kernel" => {
                args.kernel = Some(PathBuf::from(next_arg(raw_args, &mut i, "--kernel")?))
            }
            "--modules-dir" => {
                args.modules_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--modules-dir")?))
            }
            "--efi-loader" => {
                args.efi_loader = Some(PathBuf::from(next_arg(raw_args, &mut i, "--efi-loader")?))
            }
            "--init-bin" => {
                args.init_bin = Some(PathBuf::from(next_arg(raw_args, &mut i, "--init-bin")?))
            }
            "--node-config" => {
                args.node_config = PathBuf::from(next_arg(raw_args, &mut i, "--node-config")?)
            }
            "--pki-dir" => {
                args.pki_dir = Some(PathBuf::from(next_arg(raw_args, &mut i, "--pki-dir")?))
            }
            "--cache-dir" => {
                args.cache_dir = PathBuf::from(next_arg(raw_args, &mut i, "--cache-dir")?)
            }
            "--verify" => args.verify = true,
            other => {
                return Err(BuildError::msg(format!(
                    "unknown argument for thinkpad-usb: '{other}'"
                )));
            }
        }
        i += 1;
    }

    if args.modules_dir.is_some() && args.kernel.is_none() {
        return Err(BuildError::msg(
            "--modules-dir needs --kernel (modules must match the kernel)",
        ));
    }
    if args.size_mib < 1 {
        return Err(BuildError::msg("--size-mib must be at least 1"));
    }
    if let Some(k) = &args.kernel
        && !k.is_file()
    {
        return Err(BuildError::msg(format!(
            "--kernel {} is not a file",
            k.display()
        )));
    }

    let layout = build_thinkpad_usb(&args)?;
    log(&format!(
        "wrote {} ({} MiB, GPT with {} partitions)",
        args.output.display(),
        args.size_mib,
        layout.partitions.len()
    ));

    if args.verify {
        for line in verify_thinkpad_image(&args.output, find_debugfs().as_deref())? {
            log(&line);
        }
        log("verify: ok");
    }
    Ok(())
}

fn thinkpad_partition_specs() -> Vec<PartitionSpec> {
    vec![
        PartitionSpec {
            name: "EFI".into(),
            type_guid: EFI_SYSTEM_GUID,
            ext4_label: None,
            size_mib: Some(ESP_MIB),
        },
        PartitionSpec {
            name: "KIRI_BOOT".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("KIRI_BOOT".into()),
            size_mib: Some(BOOT_MIB),
        },
        PartitionSpec {
            name: "ROOT_A".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("ROOT_A".into()),
            size_mib: Some(ROOT_MIB),
        },
        PartitionSpec {
            name: "ROOT_B".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("ROOT_B".into()),
            size_mib: Some(ROOT_MIB),
        },
        PartitionSpec {
            name: "KIRI_STATE".into(),
            type_guid: LINUX_DATA_GUID,
            ext4_label: Some("kiri-state".into()),
            size_mib: None,
        },
    ]
}

fn collect_ko_files(dir: &Path, out: &mut BTreeMap<String, PathBuf>) -> BuildResult<()> {
    for entry_res in
        fs::read_dir(dir).map_err(|e| BuildError::io(format!("readdir {}", dir.display()), e))?
    {
        let entry = entry_res.map_err(|e| BuildError::io("readdir entry", e))?;
        let p = entry.path();
        if p.is_dir() {
            collect_ko_files(&p, out)?;
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && (name.ends_with(".ko") || name.ends_with(".ko.gz"))
        {
            out.insert(module_key(name), p);
        }
    }
    Ok(())
}

fn kernel_from_paths(kernel: &Path, modules_dir: Option<&Path>) -> BuildResult<KernelBundle> {
    let mut notes = vec![format!("kernel: {}", kernel.display())];
    let mut modules = Vec::new();
    let mut resolved_modules = Vec::new();
    let mut skipped_modules = Vec::new();
    if let Some(mdir) = modules_dir {
        let mut available = BTreeMap::new();
        collect_ko_files(mdir, &mut available)?;
        let files: BTreeMap<String, String> = available
            .iter()
            .map(|(k, p)| {
                let n = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .trim_end_matches(".gz")
                    .to_string();
                (k.clone(), n)
            })
            .collect();
        let dep_file = mdir.join("modules.dep");
        let deps = if dep_file.is_file() {
            let txt =
                fs::read_to_string(&dep_file).map_err(|e| BuildError::io("read modules.dep", e))?;
            parse_modules_dep(&txt).1
        } else {
            BTreeMap::new()
        };
        let (order, missing, _) =
            resolve_modules(THINKPAD_MODULES, &files, &deps, &BTreeSet::new())?;
        for key in &order {
            let src = &available[key];
            let raw =
                fs::read(src).map_err(|e| BuildError::io(format!("read {}", src.display()), e))?;
            let plain = if src
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.ends_with(".gz"))
                .unwrap_or(false)
            {
                decompress_gzip(&raw)?
            } else {
                raw
            };
            modules.push((files[key].clone(), plain));
        }
        resolved_modules = order;
        skipped_modules = missing.clone();
        if !missing.is_empty() {
            notes.push(format!(
                "not found in --modules-dir, skipped: {}",
                missing.join(", ")
            ));
        }
    } else {
        notes.push("no --modules-dir given: the initramfs ships no kernel modules".to_string());
    }
    Ok(KernelBundle {
        version: "custom".to_string(),
        vmlinuz: fs::read(kernel)
            .map_err(|e| BuildError::io(format!("read {}", kernel.display()), e))?,
        modules,
        requested_modules: THINKPAD_MODULES.iter().map(|s| (*s).to_string()).collect(),
        resolved_modules,
        builtin_modules: Vec::new(),
        skipped_modules,
        notes,
    })
}

fn build_init_bin(init_bin: Option<&Path>) -> BuildResult<PathBuf> {
    if let Some(p) = init_bin {
        if !p.is_file() {
            return Err(BuildError::msg(format!(
                "--init-bin {} is not a file",
                p.display()
            )));
        }
        return Ok(p.to_path_buf());
    }
    let root = repo_root();
    log(&format!(
        "building kiri-initd for {INIT_TARGET} (cargo zigbuild --release)"
    ));
    let out = Command::new("cargo")
        .args([
            "zigbuild",
            "--locked",
            "--target",
            INIT_TARGET,
            "--bin",
            "kiri-initd",
            "--release",
        ])
        .current_dir(&root)
        .output()
        .map_err(|e| BuildError::io("spawn cargo zigbuild", e))?;
    let built = root
        .join("target")
        .join(INIT_TARGET)
        .join("release/kiri-initd");
    if !out.status.success() || !built.is_file() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(BuildError::msg(format!(
            "cargo zigbuild failed: {}",
            stderr.trim()
        )));
    }
    Ok(built)
}

fn parse_node_hostname(config: &[u8]) -> BuildResult<String> {
    let text = String::from_utf8_lossy(config);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("hostname") {
            let rest = rest.trim_start();
            if let Some(rhs) = rest.strip_prefix('=') {
                let val = rhs.trim();
                if let Some(inner) = val.strip_prefix('"').and_then(|s| s.split('"').next())
                    && !inner.is_empty()
                {
                    return Ok(inner.to_string());
                }
            }
        }
    }
    Err(BuildError::msg("the node config has no [node] hostname"))
}

fn resolve_pki_target_dir(pki_dir: Option<&Path>, cwd: &Path, root: &Path) -> PathBuf {
    match pki_dir {
        Some(p) if p.is_relative() => cwd.join(p),
        Some(p) => p.to_path_buf(),
        None => root.join("dist/pki-thinkpad"),
    }
}

fn load_pki(pki_dir: Option<&Path>, hostname: &str) -> BuildResult<BTreeMap<String, Vec<u8>>> {
    let root = repo_root();
    let cwd = std::env::current_dir()
        .map_err(|e| BuildError::io("resolve current working directory", e))?;
    let target_dir = resolve_pki_target_dir(pki_dir, &cwd, &root);

    if !target_dir.join("ca.crt").is_file() {
        if pki_dir.is_some() && !target_dir.is_dir() {
            return Err(BuildError::msg(format!(
                "--pki-dir {} is not a directory",
                target_dir.display()
            )));
        }
        log(&format!(
            "generating mTLS PKI in {} with kiri-node pki init",
            target_dir.display()
        ));
        let out = Command::new("cargo")
            .args([
                "run",
                "--locked",
                "-q",
                "--bin",
                "kiri-node",
                "--",
                "pki",
                "init",
                "--dir",
            ])
            .arg(&target_dir)
            .args([
                "--node",
                hostname,
                "--san",
                hostname,
                "--san",
                "localhost",
                "--san",
                "127.0.0.1",
                "--san",
                "10.0.2.15",
            ])
            .current_dir(&root)
            .output()
            .map_err(|e| BuildError::io("spawn kiri-node pki init", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(BuildError::msg(format!(
                "kiri-node pki init failed: {}",
                stderr.trim()
            )));
        }
    }

    let mut files = BTreeMap::new();
    for &name in PKI_NODE_FILES {
        let p = target_dir.join(name);
        if !p.is_file() {
            return Err(BuildError::msg(format!(
                "the mTLS PKI in {} lacks {name}",
                target_dir.display()
            )));
        }
        files.insert(
            name.to_string(),
            fs::read(&p).map_err(|e| BuildError::io(format!("read {}", p.display()), e))?,
        );
    }
    Ok(files)
}

fn build_thinkpad_initramfs(
    init_bin: &Path,
    node_config: &[u8],
    pki: &BTreeMap<String, Vec<u8>>,
    kernel: &KernelBundle,
) -> BuildResult<Vec<u8>> {
    let init_bytes = fs::read(init_bin)
        .map_err(|e| BuildError::io(format!("read {}", init_bin.display()), e))?;

    let mut entries = vec![
        CpioEntry::file("init", 0o755, init_bytes),
        CpioEntry::dir("dev", 0o755),
        CpioEntry::dir("proc", 0o755),
        CpioEntry::dir("run", 0o755),
        CpioEntry::dir("sys", 0o755),
        CpioEntry::dir("tmp", 0o1777),
        CpioEntry::dir("etc", 0o755),
        CpioEntry::dir("etc/kiri", 0o755),
        CpioEntry::dir("etc/kiri/pki", 0o700),
        CpioEntry::file("etc/kiri/node.toml", 0o644, node_config.to_vec()),
        CpioEntry::dir("lib", 0o755),
        CpioEntry::dir("lib/modules", 0o755),
    ];

    for (name, data) in pki {
        let perm = if name.ends_with(".key") { 0o600 } else { 0o644 };
        entries.push(CpioEntry::file(
            format!("etc/kiri/pki/{name}"),
            perm,
            data.clone(),
        ));
    }

    let load_order: String = kernel
        .modules
        .iter()
        .map(|(n, _)| format!("{n}\n"))
        .collect();
    entries.push(CpioEntry::file(
        "lib/modules/load.order",
        0o644,
        load_order.into_bytes(),
    ));
    for (name, data) in &kernel.modules {
        entries.push(CpioEntry::file(
            format!("lib/modules/{name}"),
            0o644,
            data.clone(),
        ));
    }
    cpio_newc(&entries)
}

fn build_thinkpad_usb(args: &ThinkpadUsbArgs) -> BuildResult<Layout> {
    let specs = thinkpad_partition_specs();
    let total_sectors = mib_to_sectors(args.size_mib)?;
    let layout = compute_layout(total_sectors, &specs, 1)?;
    let mkfs = find_mkfs_ext4()?;
    fs::create_dir_all(&args.cache_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", args.cache_dir.display()), e))?;

    let kernel = match &args.kernel {
        Some(k) => kernel_from_paths(k, args.modules_dir.as_deref())?,
        None => {
            let index = load_alpine_index(&args.cache_dir, "x86_64", "main")?;
            load_alpine_kernel_for_modules(
                &args.cache_dir,
                &index,
                "x86_64",
                THINKPAD_MODULES,
                false,
            )?
        }
    };
    for note in &kernel.notes {
        log(note);
    }

    let (efi, efi_source) = match &args.efi_loader {
        Some(p) => (
            fs::read(p).map_err(|e| BuildError::io(format!("read {}", p.display()), e))?,
            p.display().to_string(),
        ),
        None => {
            let cached = fetch_url(
                LIMINE_EFI_URL,
                &args.cache_dir.join("limine/BOOTX64.EFI"),
                Some(LIMINE_EFI_SHA256),
                USER_AGENT,
            )?;
            let bytes =
                fs::read(&cached).map_err(|e| BuildError::io("read cached Limine EFI", e))?;
            let actual = sha256_bytes(&bytes);
            if actual != LIMINE_EFI_SHA256 {
                let _ = fs::remove_file(&cached);
                return Err(BuildError::msg(format!(
                    "Limine BOOTX64.EFI SHA-256 mismatch: expected {LIMINE_EFI_SHA256}, got {actual}"
                )));
            }
            (bytes, LIMINE_EFI_URL.to_string())
        }
    };
    if !efi.starts_with(b"MZ") {
        return Err(BuildError::msg(
            "the EFI loader is not a PE binary (no MZ header)",
        ));
    }
    log(&format!(
        "EFI loader {efi_source} sha256 {}",
        sha256_bytes(&efi)
    ));

    let init_bin = build_init_bin(args.init_bin.as_deref())?;
    if !args.node_config.is_file() {
        return Err(BuildError::msg(format!(
            "--node-config {} is not a file",
            args.node_config.display()
        )));
    }
    let node_config = fs::read(&args.node_config)
        .map_err(|e| BuildError::io(format!("read {}", args.node_config.display()), e))?;
    let hostname = parse_node_hostname(&node_config)?;
    let pki = load_pki(args.pki_dir.as_deref(), &hostname)?;
    let pki_keys: Vec<&str> = pki.keys().map(String::as_str).collect();
    log(&format!("mTLS PKI: {}", pki_keys.join(", ")));

    let initramfs = build_thinkpad_initramfs(&init_bin, &node_config, &pki, &kernel)?;

    let mut esp_files = BTreeMap::new();
    esp_files.insert("EFI/BOOT/BOOTX64.EFI".to_string(), efi);
    esp_files.insert("limine.conf".to_string(), LIMINE_CONF.as_bytes().to_vec());
    esp_files.insert(
        "boot/limine/limine.conf".to_string(),
        LIMINE_CONF.as_bytes().to_vec(),
    );
    esp_files.insert("kiri/vmlinuz".to_string(), kernel.vmlinuz);
    esp_files.insert("kiri/initramfs.cpio".to_string(), initramfs.clone());

    let esp_bytes = make_fat32_bytes(
        layout.partitions[0].size_bytes(),
        &esp_files,
        "KIRI-EFI",
        false,
    )?;
    log(&format!(
        "EFI: FAT32 with {} files, initramfs {} KiB",
        esp_files.len(),
        initramfs.len() / 1024
    ));

    let part_sz = |name: &str| -> BuildResult<u64> {
        layout
            .partition_by_name(name)
            .map(|p| p.size_bytes())
            .ok_or_else(|| BuildError::msg(format!("missing partition {name}")))
    };

    let tmp = TempDirGuard::new("kiri-thinkpad-build-")?;
    let mut images = BTreeMap::new();

    let esp_img = tmp.path().join("esp.img");
    write_atomic_sensitive(&esp_img, &esp_bytes)?;
    images.insert("EFI".to_string(), esp_img);

    let root_a_src = tmp.path().join("src-root-a");
    fs::create_dir_all(root_a_src.join("etc")).map_err(|e| BuildError::io("mkdir etc", e))?;
    fs::write(
        root_a_src.join("etc/kiri-release"),
        format!("SLOT=A\nIMAGE={}\n", args.image_tag),
    )
    .map_err(|e| BuildError::io("write kiri-release", e))?;
    fs::create_dir_all(root_a_src.join("sbin")).map_err(|e| BuildError::io("mkdir sbin", e))?;
    let dst_init = root_a_src.join("sbin/kiri-initd");
    fs::copy(&init_bin, &dst_init).map_err(|e| BuildError::io("copy kiri-initd", e))?;
    set_mode(&dst_init, 0o755)?;
    let root_a_img = tmp.path().join("root_a.img");
    make_ext4(
        &mkfs,
        &root_a_img,
        part_sz("ROOT_A")?,
        "ROOT_A",
        Some(&root_a_src),
    )?;
    images.insert("ROOT_A".to_string(), root_a_img.clone());

    let root_b_src = tmp.path().join("src-root-b");
    fs::create_dir_all(root_b_src.join("etc"))
        .map_err(|e| BuildError::io("mkdir root_b/etc", e))?;
    fs::write(
        root_b_src.join("etc/kiri-release"),
        "SLOT=B\nIMAGE=standby\n",
    )
    .map_err(|e| BuildError::io("write root_b kiri-release", e))?;
    let root_b_img = tmp.path().join("root_b.img");
    make_ext4(
        &mkfs,
        &root_b_img,
        part_sz("ROOT_B")?,
        "ROOT_B",
        Some(&root_b_src),
    )?;
    images.insert("ROOT_B".to_string(), root_b_img);

    let boot_src = tmp.path().join("src-boot");
    fs::create_dir_all(&boot_src).map_err(|e| BuildError::io("mkdir src-boot", e))?;
    let meta = serde_json::json!({
        "active_slot": "A",
        "committed_slot": "A",
        "trial_active": false,
        "boot_attempts": 0,
        "max_attempts": 1,
        "slot_a_image": args.image_tag,
        "slot_b_image": "",
        "slot_a_sha256": sha256_file(&root_a_img)?,
        "slot_b_sha256": "",
    });
    let meta_txt = serde_json::to_string_pretty(&meta)
        .map_err(|e| BuildError::json("serialize boot.json", e))?;
    fs::write(boot_src.join("boot.json"), format!("{meta_txt}\n"))
        .map_err(|e| BuildError::io("write boot.json", e))?;
    let boot_img = tmp.path().join("boot.img");
    make_ext4(
        &mkfs,
        &boot_img,
        part_sz("KIRI_BOOT")?,
        "KIRI_BOOT",
        Some(&boot_src),
    )?;
    images.insert("KIRI_BOOT".to_string(), boot_img);

    let state_img = tmp.path().join("state.img");
    make_ext4(
        &mkfs,
        &state_img,
        part_sz("KIRI_STATE")?,
        "kiri-state",
        None,
    )?;
    images.insert("KIRI_STATE".to_string(), state_img);

    // Final ThinkPad raw disk embeds node.key inside the initramfs on the ESP; create with mode 0600.
    write_gpt_disk_with_mode(&args.output, &layout, &images, false, true)?;
    Ok(layout)
}

fn verify_thinkpad_initramfs(archive: &[u8]) -> BuildResult<Vec<String>> {
    let files = cpio_read(archive)?;
    for req in [
        "init",
        "etc/kiri/node.toml",
        "lib/modules/load.order",
        "etc/kiri/pki/ca.crt",
        "etc/kiri/pki/node.crt",
        "etc/kiri/pki/node.key",
    ] {
        if !files.contains_key(req) {
            return Err(BuildError::msg(format!("initramfs lacks {req}")));
        }
    }
    for forbidden in ["etc/kiri/pki/ca.key", "etc/kiri/pki/client.key"] {
        if files.contains_key(forbidden) {
            return Err(BuildError::msg(format!(
                "initramfs must not contain secret host key {forbidden}"
            )));
        }
    }
    if (files["etc/kiri/pki/node.key"].0 & 0o077) != 0 {
        return Err(BuildError::msg(
            "initramfs node.key is readable by group or others",
        ));
    }
    if !files["init"].1.starts_with(b"\x7fELF") {
        return Err(BuildError::msg("initramfs /init is not an ELF binary"));
    }
    if (files["init"].0 & 0o111) == 0 {
        return Err(BuildError::msg("initramfs /init is not executable"));
    }
    let order_txt = String::from_utf8_lossy(&files["lib/modules/load.order"].1);
    let order: Vec<&str> = order_txt.lines().filter(|l| !l.is_empty()).collect();
    for &name in &order {
        let key = format!("lib/modules/{name}");
        let entry = files.get(&key).ok_or_else(|| {
            BuildError::msg(format!(
                "load.order lists {name}, which is missing from the initramfs"
            ))
        })?;
        if !entry.1.starts_with(b"\x7fELF") {
            return Err(BuildError::msg(format!("{name} is not an ELF module")));
        }
    }
    Ok(vec![format!(
        "initramfs: /init (ELF), /etc/kiri/node.toml, /etc/kiri/pki (keys 0600), \
         /lib/modules/load.order ({} modules, all present)",
        order.len()
    )])
}

/// Re-read and verify GPT, FAT32 ESP, Limine config, CPIO initramfs, and ext4 `boot.json`.
pub fn verify_thinkpad_image(path: &Path, debugfs: Option<&Path>) -> BuildResult<Vec<String>> {
    let size = fs::metadata(path)
        .map_err(|e| BuildError::io(format!("stat {}", path.display()), e))?
        .len();
    if !size.is_multiple_of(SECTOR) || size < MIB {
        return Err(BuildError::msg(format!(
            "{} is not a whole-sector disk image",
            path.display()
        )));
    }
    let specs = thinkpad_partition_specs();
    let layout = compute_layout(size / SECTOR, &specs, 1)?;
    let mut notes = verify_gpt_structure(path, &layout)?;

    let mut f =
        File::open(path).map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;
    let esp = &layout.partitions[0];
    let volume = read_at(&mut f, esp.first * SECTOR, esp.size_bytes() as usize)?;
    let reader = Fat32Reader::new(&volume)?;
    notes.push(format!(
        "FAT32: BPB ok, {} clusters, {} B per cluster, two FATs match",
        reader.boot.clusters,
        u32::from(reader.boot.sectors_per_cluster) * 512
    ));

    let efi = reader.read("EFI/BOOT/BOOTX64.EFI")?;
    if !efi.starts_with(b"MZ") {
        return Err(BuildError::msg("EFI/BOOT/BOOTX64.EFI is not a PE binary"));
    }
    notes.push(format!(
        "EFI/BOOT/BOOTX64.EFI read back ({} KiB, PE header ok)",
        efi.len() / 1024
    ));

    let conf = reader.read("boot/limine/limine.conf")?;
    let conf_root = reader.read("limine.conf")?;
    if conf_root != conf || conf != LIMINE_CONF.as_bytes() {
        return Err(BuildError::msg(
            "limine.conf copies differ from the expected config",
        ));
    }
    let conf_str = String::from_utf8_lossy(&conf);
    if !conf_str.contains("boot():/kiri/vmlinuz")
        || !conf_str.contains("module_path: boot():/kiri/initramfs.cpio")
        || !conf_str.contains(KERNEL_CMDLINE)
    {
        return Err(BuildError::msg("limine.conf contents are invalid"));
    }
    notes.push(
        "boot/limine/limine.conf and limine.conf read back (LFN), boot():/kiri paths ok".into(),
    );

    let vmlinuz = reader.read("kiri/vmlinuz")?;
    if !vmlinuz.starts_with(b"MZ") {
        return Err(BuildError::msg(
            "kiri/vmlinuz does not start with an MZ/bzImage header",
        ));
    }
    notes.push(format!(
        "kiri/vmlinuz read back ({} KiB)",
        vmlinuz.len() / 1024
    ));

    let initramfs = reader.read("kiri/initramfs.cpio")?;
    notes.push(format!(
        "kiri/initramfs.cpio read back ({} KiB)",
        initramfs.len() / 1024
    ));
    notes.extend(verify_thinkpad_initramfs(&initramfs)?);

    match debugfs {
        None => notes.push("boot.json deep check skipped: debugfs not found".into()),
        Some(dfs) => {
            let boot = &layout.partitions[1];
            let root = &layout.partitions[2];
            let root_bytes = read_at(&mut f, root.first * SECTOR, root.size_bytes() as usize)?;
            let boot_bytes = read_at(&mut f, boot.first * SECTOR, boot.size_bytes() as usize)?;
            let tmp = TempDirGuard::new("kiri-thinkpad-verify-")?;
            let boot_img = tmp.path().join("boot.img");
            fs::write(&boot_img, &boot_bytes)
                .map_err(|e| BuildError::io("write temp boot.img", e))?;
            let raw = debugfs_cat(dfs, &boot_img, "/boot.json")?;
            let meta: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|e| BuildError::json("parse /boot.json", e))?;
            if meta.get("slot_a_sha256").and_then(|v| v.as_str())
                != Some(sha256_bytes(&root_bytes).as_str())
            {
                return Err(BuildError::msg(
                    "boot.json slot_a_sha256 does not match the ROOT_A partition bytes",
                ));
            }
            if meta.get("active_slot").and_then(|v| v.as_str()) != Some("A")
                || meta.get("trial_active").and_then(|v| v.as_bool()) != Some(false)
            {
                return Err(BuildError::msg(
                    "boot.json is not a committed slot A record",
                ));
            }
            notes.push("boot.json: committed slot A, slot_a_sha256 matches ROOT_A bytes".into());
        }
    }

    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_pki_dir_resolves_against_caller_cwd_not_repo_root() {
        let cwd = Path::new("/tmp/caller-dir");
        let root = Path::new("/workspace/kiri-linux");

        assert_eq!(
            resolve_pki_target_dir(Some(Path::new("relpki")), cwd, root),
            PathBuf::from("/tmp/caller-dir/relpki")
        );
        assert_eq!(
            resolve_pki_target_dir(Some(Path::new("nested/pki")), cwd, root),
            PathBuf::from("/tmp/caller-dir/nested/pki")
        );
        assert_eq!(
            resolve_pki_target_dir(Some(Path::new("/abs/custom-pki")), cwd, root),
            PathBuf::from("/abs/custom-pki")
        );
        assert_eq!(
            resolve_pki_target_dir(None, cwd, root),
            PathBuf::from("/workspace/kiri-linux/dist/pki-thinkpad")
        );
    }
}
