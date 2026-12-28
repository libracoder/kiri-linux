//! GPUs described by static Container Device Interface (CDI) specs in JSON.
//!
//! Kiri applies a spec itself: device nodes, bind mounts and environment. A spec that needs a
//! hook would have to run a vendor program as root on the host, so such devices are not offered.
//! Every offered device is tied to exactly one physical PCI function that has a real driver.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use kiri_node_proto::observe::GpuTelemetrySample;
use kiri_stacks_proto::{GpuDevice, GpuVendor};
use serde::Deserialize;

/// Directories that hold CDI specs. A device in a later one replaces the same device before it.
pub const CDI_DIRS: [&str; 2] = ["/etc/cdi", "/var/run/cdi"];
const MAX_SPEC_BYTES: u64 = 1024 * 1024;

/// A GPU that can be given to a container, and what the container needs for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdiGpu {
    pub device: GpuDevice,
    pub edits: Edits,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Edits {
    pub env: Vec<(String, String)>,
    /// (host path, container path)
    pub devices: Vec<(String, String)>,
    /// (host path, container path), always mounted read-only
    pub mounts: Vec<(String, String)>,
}

#[derive(Debug, Deserialize)]
struct Spec {
    kind: String,
    #[serde(default, rename = "containerEdits")]
    edits: RawEdits,
    #[serde(default)]
    devices: Vec<RawDevice>,
}

#[derive(Debug, Deserialize)]
struct RawDevice {
    name: String,
    #[serde(default, rename = "containerEdits")]
    edits: RawEdits,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEdits {
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    device_nodes: Vec<RawPath>,
    #[serde(default)]
    mounts: Vec<RawPath>,
    #[serde(default)]
    hooks: Vec<serde_json::Value>,
}

/// A device node (`path`, optional `hostPath`) or a mount (`containerPath`, `hostPath`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPath {
    #[serde(alias = "containerPath")]
    path: String,
    #[serde(default)]
    host_path: Option<String>,
}

fn is_plain_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && !path.contains("//")
        && !path.bytes().any(|b| b < 0x20 || b == 0x7f)
        && !path.split('/').any(|seg| seg == ".." || seg == ".")
}

impl RawEdits {
    /// Adds these edits to `out`, or returns `None` if they cannot be applied safely.
    fn add_to(&self, out: &mut Edits) -> Option<()> {
        if !self.hooks.is_empty() {
            return None;
        }
        for entry in &self.env {
            let (key, value) = entry.split_once('=')?;
            if key.is_empty() || entry.contains('\0') {
                return None;
            }
            out.env.push((key.to_owned(), value.to_owned()));
        }
        for (raw, list) in [
            (&self.device_nodes, &mut out.devices),
            (&self.mounts, &mut out.mounts),
        ] {
            for entry in raw {
                let host = entry.host_path.as_ref().unwrap_or(&entry.path);
                if !is_plain_path(host) || !is_plain_path(&entry.path) {
                    return None;
                }
                list.push((host.clone(), entry.path.clone()));
            }
        }
        out.devices
            .iter()
            .all(|(host, inside)| host.starts_with("/dev/") && inside.starts_with("/dev/"))
            .then_some(())
    }
}

/// Loads every usable GPU from `dirs`. `pci` lists the GPUs the kernel sees and `bdf_of` finds
/// the PCI address behind a device node.
pub fn load(
    dirs: &[&Path],
    pci: &[GpuTelemetrySample],
    bdf_of: impl Fn(&str) -> Option<String>,
) -> Vec<CdiGpu> {
    let mut by_id: BTreeMap<String, Option<CdiGpu>> = BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut files: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        for file in files {
            let small_json = file.extension().is_some_and(|e| e == "json")
                && fs::metadata(&file).is_ok_and(|m| m.is_file() && m.len() <= MAX_SPEC_BYTES);
            if !small_json {
                continue;
            }
            let Some(spec) = fs::read(&file)
                .ok()
                .and_then(|raw| serde_json::from_slice::<Spec>(&raw).ok())
            else {
                eprintln!("cdi: ignored unreadable spec {}", file.display());
                continue;
            };
            for device in &spec.devices {
                let id = format!("{}={}", spec.kind, device.name);
                // An unusable later spec still replaces an earlier one.
                by_id.insert(id.clone(), usable_gpu(&spec, device, &id, pci, &bdf_of));
            }
        }
    }
    // Vendors list one GPU under several names (index and UUID). Offer each GPU once.
    let mut by_physical = BTreeMap::new();
    for gpu in by_id.into_values().flatten() {
        by_physical
            .entry(gpu.device.physical_id.clone())
            .or_insert(gpu);
    }
    by_physical.into_values().collect()
}

fn usable_gpu(
    spec: &Spec,
    device: &RawDevice,
    id: &str,
    pci: &[GpuTelemetrySample],
    bdf_of: impl Fn(&str) -> Option<String>,
) -> Option<CdiGpu> {
    let vendor = match spec.kind.as_str() {
        "nvidia.com/gpu" => GpuVendor::Nvidia,
        "amd.com/gpu" => GpuVendor::Amd,
        "intel.com/gpu" => GpuVendor::Intel,
        _ => return None,
    };
    if !kiri_stacks_proto::is_specific_gpu_cdi_id(id) || id.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return None;
    }
    let mut own = Edits::default();
    device.edits.add_to(&mut own)?;
    // Zero or several PCI functions means a combined entry such as `all`.
    let mut addresses: Vec<String> = own.devices.iter().filter_map(|(h, _)| bdf_of(h)).collect();
    addresses.sort();
    addresses.dedup();
    let [address] = addresses.as_slice() else {
        return None;
    };
    let hardware = pci.iter().find(|g| g.bdf.eq_ignore_ascii_case(address))?;
    if matches!(hardware.driver.as_str(), "vfio-pci" | "unbound") {
        return None;
    }

    let mut edits = Edits::default();
    spec.edits.add_to(&mut edits)?;
    edits.env.extend(own.env);
    edits.devices.extend(own.devices);
    edits.mounts.extend(own.mounts);
    if edits
        .devices
        .iter()
        .chain(&edits.mounts)
        .any(|(host, _)| !Path::new(host).exists())
    {
        return None;
    }
    Some(CdiGpu {
        device: GpuDevice {
            physical_id: address.clone(),
            cdi_id: id.to_owned(),
            vendor,
            model: hardware.model.clone(),
            vram_mib: hardware.vram_total_mib.filter(|m| *m > 0),
            hooks_free: true,
            vfio_bound: false,
        },
        edits,
    })
}

/// PCI address behind `/dev/nvidiaN` or `/dev/dri/*`.
pub fn bdf_of_device_node(path: &str) -> Option<String> {
    let node = path.strip_prefix("/dev/")?;
    if let Some(drm) = node.strip_prefix("dri/") {
        let device = fs::canonicalize(Path::new("/sys/class/drm").join(drm).join("device")).ok()?;
        return Some(device.file_name()?.to_string_lossy().into_owned());
    }
    let minor: u32 = node.strip_prefix("nvidia")?.parse().ok()?;
    fs::read_dir("/proc/driver/nvidia/gpus")
        .ok()?
        .flatten()
        .find(|gpu| {
            fs::read_to_string(gpu.path().join("information"))
                .is_ok_and(|raw| nvidia_minor(&raw) == Some(minor))
        })
        .map(|gpu| gpu.file_name().to_string_lossy().into_owned())
}

fn nvidia_minor(information: &str) -> Option<u32> {
    information
        .lines()
        .find_map(|l| l.strip_prefix("Device Minor:"))?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pci(bdf: &str, driver: &str) -> GpuTelemetrySample {
        serde_json::from_value(serde_json::json!({
            "bdf": bdf, "vendor": "NVIDIA", "model": "NVIDIA L4", "driver": driver,
            "vram_total_mib": 24576,
        }))
        .unwrap()
    }

    #[test]
    fn offers_only_hook_free_devices_tied_to_one_bound_gpu() {
        let dir = std::env::temp_dir().join(format!("kiri-cdi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // `/dev/null` and friends stand in for device nodes, since those have to exist.
        fs::write(
            dir.join("nvidia.json"),
            r#"{"cdiVersion":"0.6.0","kind":"nvidia.com/gpu",
              "containerEdits":{"env":["NVIDIA_VISIBLE_DEVICES=void"],"deviceNodes":[{"path":"/dev/random"}]},
              "devices":[
                {"name":"0","containerEdits":{"deviceNodes":[{"path":"/dev/nvidia0","hostPath":"/dev/null"}]}},
                {"name":"GPU-uuid","containerEdits":{"deviceNodes":[{"path":"/dev/null"}]}},
                {"name":"all","containerEdits":{"deviceNodes":[{"path":"/dev/null"},{"path":"/dev/zero"}]}},
                {"name":"vm","containerEdits":{"deviceNodes":[{"path":"/dev/zero"}]}},
                {"name":"hook","containerEdits":{"deviceNodes":[{"path":"/dev/null"}],"hooks":[{"hookName":"createContainer","path":"/bin/x"}]}},
                {"name":"escape","containerEdits":{"deviceNodes":[{"path":"/dev/../etc/shadow","hostPath":"/dev/null"}]}}
              ]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("other.json"),
            r#"{"kind":"acme.com/nic","devices":[{"name":"0"}]}"#,
        )
        .unwrap();
        fs::write(dir.join("broken.json"), "{").unwrap();
        let hardware = [
            pci("0000:01:00.0", "nvidia"),
            pci("0000:02:00.0", "vfio-pci"),
        ];
        let bdf_of = |node: &str| match node {
            "/dev/null" => Some("0000:01:00.0".to_owned()),
            "/dev/zero" => Some("0000:02:00.0".to_owned()),
            _ => None,
        };
        let gpus = load(&[&dir], &hardware, bdf_of);
        assert_eq!(gpus.len(), 1, "{gpus:?}");
        let gpu = &gpus[0];
        assert_eq!(gpu.device.cdi_id, "nvidia.com/gpu=0");
        assert_eq!(gpu.device.physical_id, "0000:01:00.0");
        assert_eq!(gpu.device.model, "NVIDIA L4");
        assert_eq!(gpu.device.vram_mib, Some(24576));
        assert_eq!(
            gpu.edits.devices,
            [
                ("/dev/random".into(), "/dev/random".into()),
                ("/dev/null".into(), "/dev/nvidia0".into())
            ]
        );
        assert_eq!(
            gpu.edits.env,
            [("NVIDIA_VISIBLE_DEVICES".into(), "void".into())]
        );
        assert!(load(&[&dir], &[], bdf_of).is_empty(), "no such hardware");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_gpu_rejects_aggregate_all_and_empty_device_names() {
        let dir = std::env::temp_dir().join(format!("kiri-cdi-single-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // On a 1-GPU host, `all` resolves to the same single PCI BDF as `card0` and sorts before
        // `card0` in BTreeMap. It must still be rejected so `card0` is advertised.
        fs::write(
            dir.join("amd.json"),
            r#"{"cdiVersion":"0.6.0","kind":"amd.com/gpu",
              "devices":[
                {"name":"","containerEdits":{"deviceNodes":[{"path":"/dev/dri/card0","hostPath":"/dev/null"}]}},
                {"name":"all","containerEdits":{"deviceNodes":[{"path":"/dev/dri/card0","hostPath":"/dev/null"}]}},
                {"name":"ALL","containerEdits":{"deviceNodes":[{"path":"/dev/dri/card0","hostPath":"/dev/null"}]}},
                {"name":"card0","containerEdits":{"deviceNodes":[{"path":"/dev/dri/card0","hostPath":"/dev/null"}]}}
              ]}"#,
        )
        .unwrap();
        let hardware = [pci("0000:03:00.0", "amdgpu")];
        let bdf_of = |node: &str| match node {
            "/dev/null" => Some("0000:03:00.0".to_owned()),
            _ => None,
        };
        let gpus = load(&[&dir], &hardware, bdf_of);
        assert_eq!(gpus.len(), 1, "{gpus:?}");
        assert_eq!(gpus[0].device.cdi_id, "amd.com/gpu=card0");
        assert!(kiri_stacks_proto::is_specific_gpu_cdi_id(
            &gpus[0].device.cdi_id
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_the_nvidia_minor_number() {
        let raw = "Model: \t\t NVIDIA L4\nDevice Minor: \t 3\nGPU Excluded:\t No\n";
        assert_eq!(nvidia_minor(raw), Some(3));
        assert_eq!(nvidia_minor("Model: x\n"), None);
    }
}
