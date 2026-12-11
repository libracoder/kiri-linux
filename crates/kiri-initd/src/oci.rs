//! Pure-Rust OCI Registry v2 image puller and layer unpacker (no dockerd, no containerd).

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageRuntimeConfig {
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub working_dir: String,
}

#[derive(Debug, Clone)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: String,
}

impl ImageRef {
    pub fn parse(raw: &str) -> Self {
        let (name_part, reference) = if let Some((n, d)) = raw.split_once('@') {
            (n, d.to_string())
        } else if let Some((n, t)) = raw.rsplit_once(':') {
            if !t.contains('/') {
                (n, t.to_string())
            } else {
                (raw, "latest".to_string())
            }
        } else {
            (raw, "latest".to_string())
        };

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, rest)) if first.contains('.') || first.contains(':') || first == "localhost" => {
                (first.to_string(), rest.to_string())
            }
            Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
            None => ("registry-1.docker.io".to_string(), format!("library/{name_part}")),
        };

        Self { registry, repository, reference }
    }

    pub fn cache_key(&self) -> String {
        format!("{}_{}_{}", self.registry, self.repository, self.reference)
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
            .collect()
    }
}

fn oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

fn parse_bearer_challenge(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = header.strip_prefix("Bearer ").or_else(|| header.strip_prefix("bearer "))?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in rest.split(',') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else { continue };
        let v = v.trim_matches('"').to_string();
        match k.trim() {
            "realm" => realm = Some(v),
            "service" => service = Some(v),
            "scope" => scope = Some(v),
            _ => {}
        }
    }
    Some((realm?, service, scope))
}

fn fetch_bearer_token(agent: &ureq::Agent, www_auth: &str) -> Result<String, String> {
    let (realm, service, scope) = parse_bearer_challenge(www_auth).ok_or_else(|| format!("unsupported WWW-Authenticate: {www_auth}"))?;
    let mut req = agent.get(&realm);
    if let Some(s) = service {
        req = req.query("service", &s);
    }
    if let Some(sc) = scope {
        req = req.query("scope", &sc);
    }
    let resp = req.call().map_err(|e| format!("token request failed: {e}"))?;
    let body: Value = resp.into_json().map_err(|e| format!("invalid token JSON: {e}"))?;
    body.get("token")
        .or_else(|| body.get("access_token"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "no token in registry auth response".to_string())
}

fn registry_get(agent: &ureq::Agent, url: &str, accept: Option<&str>, token: &mut Option<String>) -> Result<ureq::Response, String> {
    let mut req = agent.get(url);
    if let Some(a) = accept {
        req = req.set("Accept", a);
    }
    if let Some(t) = token.as_deref() {
        req = req.set("Authorization", &format!("Bearer {t}"));
    }
    match req.call() {
        Ok(r) => Ok(r),
        Err(ureq::Error::Status(401, resp)) => {
            let www = resp.header("www-authenticate").unwrap_or("").to_string();
            let new_tok = fetch_bearer_token(agent, &www)?;
            *token = Some(new_tok.clone());
            let mut retry = agent.get(url).set("Authorization", &format!("Bearer {new_tok}"));
            if let Some(a) = accept {
                retry = retry.set("Accept", a);
            }
            retry.call().map_err(|e| format!("GET {url} failed after auth: {e}"))
        }
        Err(e) => Err(format!("GET {url} failed: {e}")),
    }
}

/// Ensures `image_raw` is pulled and unpacked under `store_root/images/<key>/`, returning `(rootfs_path, ImageRuntimeConfig)`.
pub fn ensure_image(store_root: &Path, image_raw: &str) -> Result<(PathBuf, ImageRuntimeConfig), String> {
    let img = ImageRef::parse(image_raw);
    let img_dir = store_root.join("images").join(img.cache_key());
    let rootfs = img_dir.join("rootfs");
    let cfg_file = img_dir.join("config.json");

    if rootfs.is_dir() && cfg_file.is_file() {
        let raw = fs::read_to_string(&cfg_file).map_err(|e| format!("read cached config: {e}"))?;
        let cfg: ImageRuntimeConfig = serde_json::from_str(&raw).map_err(|e| format!("parse cached config: {e}"))?;
        return Ok((rootfs, cfg));
    }

    eprintln!("oci: pulling {image_raw} (arch=linux/{})...", oci_arch());
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(60))
        .build();
    let mut token: Option<String> = None;

    let accept_manifests = [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
    .join(", ");

    let manifest_url = format!("https://{}/v2/{}/manifests/{}", img.registry, img.repository, img.reference);
    let mut manifest: Value = registry_get(&agent, &manifest_url, Some(&accept_manifests), &mut token)?
        .into_json()
        .map_err(|e| format!("parse manifest JSON: {e}"))?;

    // Resolve multi-arch manifest list / OCI index if present.
    if let Some(list) = manifest.get("manifests").and_then(|m| m.as_array()) {
        let want_arch = oci_arch();
        let chosen = list
            .iter()
            .find(|m| {
                m.pointer("/platform/os").and_then(|v| v.as_str()) == Some("linux")
                    && m.pointer("/platform/architecture").and_then(|v| v.as_str()) == Some(want_arch)
            })
            .or_else(|| list.first())
            .and_then(|m| m.get("digest"))
            .and_then(|d| d.as_str())
            .ok_or_else(|| format!("no matching linux/{want_arch} manifest in index"))?
            .to_string();
        let sub_url = format!("https://{}/v2/{}/manifests/{chosen}", img.registry, img.repository);
        manifest = registry_get(&agent, &sub_url, Some(&accept_manifests), &mut token)?
            .into_json()
            .map_err(|e| format!("parse arch manifest JSON: {e}"))?;
    }

    // Fetch image config blob.
    let cfg_digest = manifest
        .pointer("/config/digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "manifest missing config.digest".to_string())?;
    let cfg_url = format!("https://{}/v2/{}/blobs/{cfg_digest}", img.registry, img.repository);
    let cfg_json: Value = registry_get(&agent, &cfg_url, None, &mut token)?
        .into_json()
        .map_err(|e| format!("parse image config JSON: {e}"))?;

    let str_vec = |ptr: &str| -> Vec<String> {
        cfg_json
            .pointer(ptr)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default()
    };
    let runtime_cfg = ImageRuntimeConfig {
        entrypoint: str_vec("/config/Entrypoint"),
        cmd: str_vec("/config/Cmd"),
        env: str_vec("/config/Env"),
        working_dir: cfg_json.pointer("/config/WorkingDir").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    };

    // Unpack layers into a temporary staging directory, then atomically rename.
    let tmp_rootfs = img_dir.join("rootfs.tmp");
    let _ = fs::remove_dir_all(&tmp_rootfs);
    fs::create_dir_all(&tmp_rootfs).map_err(|e| format!("create rootfs dir: {e}"))?;

    let layers = manifest
        .get("layers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "manifest missing layers".to_string())?;

    for (idx, layer) in layers.iter().enumerate() {
        let digest = layer.get("digest").and_then(|v| v.as_str()).ok_or_else(|| "layer missing digest".to_string())?;
        let media = layer.get("mediaType").and_then(|v| v.as_str()).unwrap_or("");
        eprintln!("oci: unpacking layer {}/{} ({digest})", idx + 1, layers.len());
        let blob_url = format!("https://{}/v2/{}/blobs/{digest}", img.registry, img.repository);
        let resp = registry_get(&agent, &blob_url, None, &mut token)?;
        let reader = resp.into_reader();
        if media.contains("gzip") || media.ends_with("+gzip") || media.ends_with(".gzip") || media.contains("tar.gzip") || !media.contains("zstd") {
            unpack_tar(GzDecoder::new(reader), &tmp_rootfs)?;
        } else {
            return Err(format!("unsupported layer mediaType: {media}"));
        }
    }

    let _ = fs::remove_dir_all(&rootfs);
    fs::rename(&tmp_rootfs, &rootfs).map_err(|e| format!("finalize rootfs: {e}"))?;
    fs::write(&cfg_file, serde_json::to_string_pretty(&runtime_cfg).unwrap()).map_err(|e| format!("write cached config: {e}"))?;
    eprintln!("oci: ready {image_raw} -> {}", rootfs.display());
    Ok((rootfs, runtime_cfg))
}

fn unpack_tar<R: Read>(reader: R, dest: &Path) -> Result<(), String> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_unpack_xattrs(false);
    let entries = archive.entries().map_err(|e| format!("tar entries: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("tar entry: {e}"))?;
        let raw_path = entry.path().map_err(|e| format!("tar path: {e}"))?.into_owned();
        let mut rel = PathBuf::new();
        for comp in raw_path.components() {
            if let Component::Normal(p) = comp {
                rel.push(p);
            }
        }
        if rel.as_os_str().is_empty() {
            continue;
        }
        // Handle OCI whiteout files (.wh.<name> and .wh..wh..opq)
        if let Some(fname) = rel.file_name().and_then(|s| s.to_str()) {
            if fname == ".wh..wh..opq" {
                if let Some(parent) = rel.parent() {
                    let target_dir = dest.join(parent);
                    if let Ok(rd) = fs::read_dir(&target_dir) {
                        for item in rd.flatten() {
                            let _ = fs::remove_dir_all(item.path()).or_else(|_| fs::remove_file(item.path()));
                        }
                    }
                }
                continue;
            }
            if let Some(removed) = fname.strip_prefix(".wh.") {
                let target = dest.join(rel.parent().unwrap_or(Path::new(""))).join(removed);
                let _ = fs::remove_dir_all(&target).or_else(|_| fs::remove_file(&target));
                continue;
            }
        }
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        // Remove existing file/symlink before unpacking replacement layer entry.
        if target.symlink_metadata().is_ok() && !entry.header().entry_type().is_dir() {
            let _ = fs::remove_file(&target).or_else(|_| fs::remove_dir_all(&target));
        }
        if let Err(e) = entry.unpack_in(dest) {
            // Non-fatal on special device nodes inside unprivileged/initramfs contexts
            if !entry.header().entry_type().is_character_special() && !entry.header().entry_type().is_block_special() {
                return Err(format!("unpack {}: {e}", rel.display()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_hub_and_ghcr_refs() {
        let a = ImageRef::parse("busybox:latest");
        assert_eq!(a.registry, "registry-1.docker.io");
        assert_eq!(a.repository, "library/busybox");
        assert_eq!(a.reference, "latest");

        let b = ImageRef::parse("ghcr.io/kiri/proxy:0.4.0");
        assert_eq!(b.registry, "ghcr.io");
        assert_eq!(b.repository, "kiri/proxy");
        assert_eq!(b.reference, "0.4.0");
    }
}
