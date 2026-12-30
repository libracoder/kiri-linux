//! Cloud and bare-metal deployment generator (`kirictl deploy ...`).
//!
//! Generates verified user-data, shell deployment scripts, and OpenTofu/Terraform
//! manifests for Hetzner Cloud, AWS EC2, Google Cloud (GCP), DigitalOcean, Azure,
//! Proxmox VE, and bare-metal servers (ISO / PXE).

use std::fs;
use std::path::PathBuf;

pub const DEFAULT_RELEASE_VERSION: &str = "v0.4.0-alpha.1";
const DOCS_DEPLOY_BASE: &str = "https://docs.runkiri.com/kiri-linux/deploy/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Hetzner,
    Aws,
    Gcp,
    DigitalOcean,
    Azure,
    Proxmox,
    BareMetal,
}

impl Provider {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hetzner" | "hcloud" => Some(Self::Hetzner),
            "aws" | "ec2" => Some(Self::Aws),
            "gcp" | "gce" | "google" => Some(Self::Gcp),
            "digitalocean" | "do" => Some(Self::DigitalOcean),
            "azure" | "az" => Some(Self::Azure),
            "proxmox" | "pve" | "kvm" => Some(Self::Proxmox),
            "bare-metal" | "baremetal" | "metal" | "iso" | "pxe" => Some(Self::BareMetal),
            _ => None,
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Hetzner => "hetzner",
            Self::Aws => "aws",
            Self::Gcp => "gcp",
            Self::DigitalOcean => "digitalocean",
            Self::Azure => "azure",
            Self::Proxmox => "proxmox",
            Self::BareMetal => "bare-metal",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Hetzner => "Hetzner Cloud",
            Self::Aws => "AWS EC2",
            Self::Gcp => "Google Cloud (GCP)",
            Self::DigitalOcean => "DigitalOcean",
            Self::Azure => "Microsoft Azure",
            Self::Proxmox => "Proxmox VE / KVM",
            Self::BareMetal => "Bare Metal (ISO / PXE)",
        }
    }

    pub fn default_region(self) -> &'static str {
        match self {
            Self::Hetzner => "nbg1",
            Self::Aws => "eu-central-1",
            Self::Gcp => "europe-west3-a",
            Self::DigitalOcean => "fra1",
            Self::Azure => "westeurope",
            Self::Proxmox => "pve",
            Self::BareMetal => "rack-1",
        }
    }

    pub fn default_instance_type(self, arch: &str) -> &'static str {
        match (self, arch) {
            (Self::Hetzner, "aarch64") => "cax21",
            (Self::Hetzner, _) => "cx23",
            (Self::Aws, "aarch64") => "t4g.medium",
            (Self::Aws, _) => "t3.medium",
            (Self::Gcp, "aarch64") => "t2a-standard-2",
            (Self::Gcp, _) => "e2-standard-2",
            (Self::DigitalOcean, _) => "s-2vcpu-4gb",
            (Self::Azure, "aarch64") => "Standard_D2ps_v5",
            (Self::Azure, _) => "Standard_B2s",
            (Self::Proxmox, _) => "4vcpu-4096mib",
            (Self::BareMetal, _) => "nvme0n1",
        }
    }

    pub fn bootstrap_method(self) -> &'static str {
        match self {
            Self::Hetzner => "Hetzner IMDS user-data or Rescue Mode disk flash",
            Self::Aws => "EC2 AMI import + IMDSv2 user-data",
            Self::Gcp => "Custom GCE image (disk.raw) + metadata user-data",
            Self::DigitalOcean => "Custom Image (cloud.raw.gz) + droplet user-data",
            Self::Azure => "Managed VHD image + IMDS base64 user-data",
            Self::Proxmox => "qm importdisk (cloud.raw) + NoCloud cidata or UEFI ISO",
            Self::BareMetal => "UEFI Secure Boot ISO or kiri-fleetd --netboot PXE",
        }
    }

    pub fn all() -> &'static [Provider] {
        &[
            Self::Hetzner,
            Self::Aws,
            Self::Gcp,
            Self::DigitalOcean,
            Self::Azure,
            Self::Proxmox,
            Self::BareMetal,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanFormat {
    Shell,
    Terraform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserdataFormat {
    Kv,
    Toml,
    Base64,
}

#[derive(Debug, Clone)]
pub struct DeployOptions {
    pub provider: Provider,
    pub cluster_name: String,
    pub nodes: usize,
    pub arch: String,
    pub region: String,
    pub instance_type: String,
    pub fleet_url: String,
    pub ca_fp: String,
    pub join_token: String,
    pub labels: Option<String>,
    pub version: String,
    pub format: PlanFormat,
    pub out_path: Option<PathBuf>,
}

fn print_deploy_usage() {
    println!(
        "{}",
        crate::format_usage(&format!(
            "kirictl deploy: generate cloud & bare-metal deployment scripts, Terraform/OpenTofu, and user-data.

Usage:
  kirictl deploy providers
  kirictl deploy userdata [--fleet <https://host:8443>] [--ca-fp <sha256>] [--join <kjt_...>]
                          [--hostname <name>] [--labels k=v,k2=v2] [--format kv|toml|base64]
  kirictl deploy [plan] <provider> [OPTIONS]

Providers:
  hetzner | aws | gcp | digitalocean | azure | proxmox | bare-metal

Options:
  --name <cluster>         Cluster name (default: prod)
  --nodes <n>              Number of nodes, 1..=64 (default: 3)
  --arch <x86_64|aarch64>  Target CPU architecture (default: x86_64)
  --region <region>        Provider region/location/zone
  --type <size>            Instance/server type (e.g. cx23, t3.medium, e2-standard-2)
  --fleet <url>            Fleet controller HTTPS URL (defaults to active kirictl login)
  --ca-fp <sha256>         Fleet Root CA SHA-256 fingerprint (defaults to active kirictl login)
  --join <token>           Fleet join token (kjt_...)
  --labels <k=v,...>       Comma-separated node labels
  --version <tag>          Kiri Linux release tag (default: {DEFAULT_RELEASE_VERSION})
  --format <shell|terraform> Output format (default: shell)
  --out <path>             Write output to file instead of stdout

Docs: {DOCS_DEPLOY_BASE}"
        ))
    );
}

fn validate_token_chars(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err(format!("{label} must be 1..=128 characters"));
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '\n' | '\r'))
    {
        return Err(format!("{label} contains disallowed shell/control characters"));
    }
    Ok(())
}

fn validate_arch(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => Ok("x86_64".to_string()),
        "aarch64" | "arm64" => Ok("aarch64".to_string()),
        other => Err(format!("unsupported --arch '{other}' (expected x86_64 or aarch64)")),
    }
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn render_userdata(
    fleet_url: &str,
    ca_fp: &str,
    join_token: &str,
    hostname: Option<&str>,
    labels: Option<&str>,
    format: UserdataFormat,
) -> String {
    let kv = {
        let mut s = String::from("#kiri-linux\n");
        s.push_str(&format!("kiri.fleet={fleet_url}\n"));
        s.push_str(&format!("kiri.ca_fp={ca_fp}\n"));
        s.push_str(&format!("kiri.join={join_token}\n"));
        if let Some(h) = hostname.filter(|v| !v.trim().is_empty()) {
            s.push_str(&format!("kiri.hostname={}\n", h.trim()));
        }
        if let Some(l) = labels.filter(|v| !v.trim().is_empty()) {
            s.push_str(&format!("kiri.labels={}\n", l.trim()));
        }
        s
    };

    match format {
        UserdataFormat::Kv => kv,
        UserdataFormat::Base64 => format!("{}\n", encode_base64(kv.as_bytes())),
        UserdataFormat::Toml => {
            let mut s = String::from("[fleet]\n");
            s.push_str(&format!("controller = \"{fleet_url}\"\n"));
            s.push_str(&format!("ca_fingerprint = \"{ca_fp}\"\n"));
            s.push_str(&format!("join_token = \"{join_token}\"\n"));
            if let Some(h) = hostname.filter(|v| !v.trim().is_empty()) {
                s.push_str(&format!("hostname = \"{}\"\n", h.trim()));
            }
            if let Some(l) = labels.filter(|v| !v.trim().is_empty()) {
                s.push_str(&format!("labels = \"{}\"\n", l.trim()));
            }
            s
        }
    }
}

fn cloud_raw_url(version: &str, arch: &str) -> String {
    format!(
        "https://github.com/libracoder/kiri-linux/releases/download/{version}/kiri-linux-{version}-{arch}-cloud.raw.gz"
    )
}

fn iso_url(version: &str, arch: &str) -> String {
    format!(
        "https://github.com/libracoder/kiri-linux/releases/download/{version}/kiri-linux-{version}-{arch}.iso"
    )
}

pub fn render_plan(opts: &DeployOptions) -> String {
    match opts.format {
        PlanFormat::Shell => render_shell_plan(opts),
        PlanFormat::Terraform => render_terraform_plan(opts),
    }
}

fn render_shell_plan(opts: &DeployOptions) -> String {
    let raw_url = cloud_raw_url(&opts.version, &opts.arch);
    let iso = iso_url(&opts.version, &opts.arch);
    let labels = opts
        .labels
        .clone()
        .unwrap_or_else(|| format!("cloud={},cluster={}", opts.provider.slug(), opts.cluster_name));
    let ud = render_userdata(
        &opts.fleet_url,
        &opts.ca_fp,
        &opts.join_token,
        None,
        Some(&labels),
        UserdataFormat::Kv,
    );
    let cluster = &opts.cluster_name;
    let region = &opts.region;
    let itype = &opts.instance_type;
    let nodes = opts.nodes;
    let ver = &opts.version;
    let arch = &opts.arch;

    match opts.provider {
        Provider::Hetzner => format!(
            r#"#!/usr/bin/env bash
# Deploy {nodes}-node Kiri Linux ({ver}, {arch}) cluster '{cluster}' on Hetzner Cloud ({region})
# Docs: {DOCS_DEPLOY_BASE}hetzner/
set -euo pipefail

CLUSTER="{cluster}"
LOCATION="{region}"
SERVER_TYPE="{itype}"
KIRI_FLEET="{fleet}"
KIRI_CA_FP="{ca_fp}"
KIRI_JOIN="{join}"

# 1. Create a Hetzner Cloud Firewall allowing WireGuard mesh (51820/udp), mTLS (7443/tcp), and K8s API (6443/tcp)
hcloud firewall create --name "${{CLUSTER}}-kiri-fw" || true
hcloud firewall add-rule "${{CLUSTER}}-kiri-fw" --direction in --protocol udp --port 51820 --source-ips 0.0.0.0/0 --source-ips ::/0 || true
hcloud firewall add-rule "${{CLUSTER}}-kiri-fw" --direction in --protocol tcp --port 7443 --source-ips 0.0.0.0/0 --source-ips ::/0 || true
hcloud firewall add-rule "${{CLUSTER}}-kiri-fw" --direction in --protocol tcp --port 6443 --source-ips 0.0.0.0/0 --source-ips ::/0 || true

# 2. Provision {nodes} servers, boot Rescue Mode, and flash verified Kiri Linux {ver} ({arch}) to /dev/sda
for i in $(seq 1 {nodes}); do
  NAME="${{CLUSTER}}-node-0${{i}}"
  hcloud server create \
    --name "$NAME" \
    --type "$SERVER_TYPE" \
    --image ubuntu-24.04 \
    --location "$LOCATION" \
    --firewall "${{CLUSTER}}-kiri-fw" \
    --label "kiri-cluster=${{CLUSTER}}"
  hcloud server enable-rescue "$NAME" --type linux64
  hcloud server reboot "$NAME"
done

cat <<'NEXT'
# 3. Once each node enters Rescue Mode, flash the verified Kiri Linux disk image:
#    curl -fsSL https://os.runkiri.com/install.sh | sh -s -- disk /dev/sda \
#      --version {ver} \
#      --fleet "{fleet}" \
#      --ca-fp "{ca_fp}" \
#      --join "{join}" \
#      --labels "{labels}"
#    reboot
#
# 4. Approve the pairing codes and form the HA Kubernetes cluster:
#    kirictl node ls
#    kirictl node approve <id-1> <id-2> <id-3>
#    kirictl cluster create {cluster} --cp <id-1>,<id-2>,<id-3> --runtime kiri
NEXT
"#,
            fleet = opts.fleet_url,
            ca_fp = opts.ca_fp,
            join = opts.join_token,
        ),
        Provider::Aws => {
            let aws_arch = if arch == "aarch64" { "arm64" } else { "x86_64" };
            format!(
                r#"#!/usr/bin/env bash
# Deploy {nodes}-node Kiri Linux ({ver}, {arch}) cluster '{cluster}' on AWS EC2 ({region})
# Docs: {DOCS_DEPLOY_BASE}aws/
set -euo pipefail

export AWS_REGION="{region}"
CLUSTER="{cluster}"
BUCKET="${{KIRI_IMPORT_BUCKET:?Set KIRI_IMPORT_BUCKET to an S3 bucket with vmimport access}}"

# 1. Download and decompress the verified Kiri Linux cloud raw image
curl -fsSLO "{raw_url}"
gunzip -f "kiri-linux-{ver}-{arch}-cloud.raw.gz"
aws s3 cp "kiri-linux-{ver}-{arch}-cloud.raw" "s3://${{BUCKET}}/kiri-linux-{ver}-{arch}.raw"

# 2. Import as an EBS snapshot and register a UEFI-capable AMI
TASK_ID=$(aws ec2 import-snapshot \
  --description "Kiri Linux {ver} ({arch})" \
  --disk-container "Format=raw,UserBucket={{S3Bucket=${{BUCKET}},S3Key=kiri-linux-{ver}-{arch}.raw}}" \
  --query 'ImportTaskId' --output text)
echo "Waiting for snapshot import $TASK_ID ..."
aws ec2 wait snapshot-imported --import-task-ids "$TASK_ID"
SNAP_ID=$(aws ec2 describe-import-snapshot-tasks --import-task-ids "$TASK_ID" \
  --query 'ImportSnapshotTasks[0].SnapshotTaskDetail.SnapshotId' --output text)

AMI_ID=$(aws ec2 register-image \
  --name "kiri-linux-{ver}-{arch}" \
  --architecture "{aws_arch}" \
  --virtualization-type hvm \
  --ena-support \
  --boot-mode uefi-preferred \
  --root-device-name /dev/xvda \
  --block-device-mappings "DeviceName=/dev/xvda,Ebs={{SnapshotId=${{SNAP_ID}},VolumeType=gp3,VolumeSize=20}}" \
  --query 'ImageId' --output text)
echo "Registered AMI: $AMI_ID"

# 3. Write Kiri Linux IMDSv2 user-data and launch {nodes} instances (zero SSH port needed)
cat > /tmp/kiri-userdata.txt <<'USERDATA'
{ud}USERDATA

aws ec2 run-instances \
  --image-id "$AMI_ID" \
  --count {nodes} \
  --instance-type "{itype}" \
  --metadata-options "HttpTokens=required,HttpEndpoint=enabled" \
  --user-data file:///tmp/kiri-userdata.txt \
  --tag-specifications "ResourceType=instance,Tags=[{{Key=Name,Value=${{CLUSTER}}-kiri}}]"

# 4. Approve nodes in Kiri Fleet and create the Kubernetes cluster:
#    kirictl node ls
#    kirictl node approve <id-1> <id-2> <id-3>
#    kirictl cluster create {cluster} --cp <id-1>,<id-2>,<id-3> --runtime kiri
"#
            )
        }
        Provider::Gcp => format!(
            r#"#!/usr/bin/env bash
# Deploy {nodes}-node Kiri Linux ({ver}, {arch}) cluster '{cluster}' on Google Cloud ({region})
# Docs: {DOCS_DEPLOY_BASE}gcp/
set -euo pipefail

PROJECT="${{GCP_PROJECT:?Set GCP_PROJECT}}"
BUCKET="${{GCP_IMAGE_BUCKET:?Set GCP_IMAGE_BUCKET (GCS bucket name)}}"
ZONE="{region}"
CLUSTER="{cluster}"
IMG_NAME="kiri-linux-{ver_slug}-{arch}"

# 1. Package verified Kiri Linux cloud.raw as GCE disk.raw tarball and upload to GCS
curl -fsSLO "{raw_url}"
gunzip -c "kiri-linux-{ver}-{arch}-cloud.raw.gz" > disk.raw
tar --format=oldgnu -Sczf "${{IMG_NAME}}.tar.gz" disk.raw
gcloud storage cp "${{IMG_NAME}}.tar.gz" "gs://${{BUCKET}}/${{IMG_NAME}}.tar.gz"

# 2. Create a custom GCE image
gcloud compute images create "$IMG_NAME" \
  --project "$PROJECT" \
  --source-uri "gs://${{BUCKET}}/${{IMG_NAME}}.tar.gz" \
  --guest-os-features=VIRTIO_SCSI_MULTIQUEUE,GVNIC,UEFI_COMPATIBLE

# 3. Write Kiri Linux metadata user-data and launch {nodes} instances
cat > /tmp/kiri-userdata.txt <<'USERDATA'
{ud}USERDATA

for i in $(seq 1 {nodes}); do
  gcloud compute instances create "${{CLUSTER}}-node-0${{i}}" \
    --project "$PROJECT" \
    --zone "$ZONE" \
    --machine-type "{itype}" \
    --image "$IMG_NAME" \
    --boot-disk-size 20GB \
    --metadata-from-file user-data=/tmp/kiri-userdata.txt \
    --tags kiri-linux
done

# 4. Approve nodes in Kiri Fleet and create the HA Kubernetes cluster:
#    kirictl node ls && kirictl node approve <ids...>
#    kirictl cluster create {cluster} --cp <id-1>,<id-2>,<id-3> --runtime kiri
"#,
            ver_slug = ver.replace('.', "-"),
        ),
        Provider::DigitalOcean => format!(
            r#"#!/usr/bin/env bash
# Deploy {nodes}-node Kiri Linux ({ver}, {arch}) cluster '{cluster}' on DigitalOcean ({region})
# Docs: {DOCS_DEPLOY_BASE}digitalocean/
set -euo pipefail

CLUSTER="{cluster}"
REGION="{region}"

# 1. Import Kiri Linux cloud.raw.gz directly as a DigitalOcean Custom Image
IMG_ID=$(doctl compute image create "kiri-linux-{ver}-{arch}" \
  --image-url "{raw_url}" \
  --region "$REGION" \
  --image-distribution "Unknown" \
  --format ID --no-header)
echo "Importing DigitalOcean custom image ID: $IMG_ID (wait until status=available)"

# 2. Write Kiri Linux user-data and create {nodes} Droplets once image is available
cat > /tmp/kiri-userdata.txt <<'USERDATA'
{ud}USERDATA

for i in $(seq 1 {nodes}); do
  doctl compute droplet create "${{CLUSTER}}-node-0${{i}}" \
    --region "$REGION" \
    --size "{itype}" \
    --image "$IMG_ID" \
    --user-data-file /tmp/kiri-userdata.txt \
    --tag-names "kiri-linux,${{CLUSTER}}"
done

# 3. Approve nodes in Kiri Fleet and create the Kubernetes cluster:
#    kirictl node ls && kirictl node approve <ids...>
#    kirictl cluster create {cluster} --cp <id-1>,<id-2>,<id-3> --runtime kiri
"#
        ),
        Provider::Azure => format!(
            r#"#!/usr/bin/env bash
# Deploy {nodes}-node Kiri Linux ({ver}, {arch}) cluster '{cluster}' on Microsoft Azure ({region})
# Docs: {DOCS_DEPLOY_BASE}azure/
set -euo pipefail

RG="${{AZURE_RG:-{cluster}-kiri-rg}}"
LOCATION="{region}"
CLUSTER="{cluster}"

# 1. Download Kiri Linux raw image and convert to Azure fixed-size VHD (1 MiB aligned)
curl -fsSLO "{raw_url}"
gunzip -f "kiri-linux-{ver}-{arch}-cloud.raw.gz"
qemu-img convert -f raw -o subformat=fixed,force_size -O vpc \
  "kiri-linux-{ver}-{arch}-cloud.raw" "kiri-linux-{ver}-{arch}.vhd"

# 2. Upload VHD to Azure Managed Disk & create a Managed Image (Gen2 UEFI)
az group create --name "$RG" --location "$LOCATION"
# Upload kiri-linux-{ver}-{arch}.vhd into a Storage Account container, then:
# az image create -g "$RG" -n "kiri-linux-{ver}" --os-type Linux --hyper-v-generation V2 --source "<BLOB_VHD_URL>"

# 3. Write Kiri Linux user-data (Azure IMDS exposes it Base64-encoded; kiri-initd decodes automatically)
cat > /tmp/kiri-userdata.txt <<'USERDATA'
{ud}USERDATA

for i in $(seq 1 {nodes}); do
  az vm create \
    --resource-group "$RG" \
    --name "${{CLUSTER}}-node-0${{i}}" \
    --image "kiri-linux-{ver}" \
    --size "{itype}" \
    --user-data /tmp/kiri-userdata.txt \
    --security-type Standard
done
"#
        ),
        Provider::Proxmox => format!(
            r#"#!/usr/bin/env bash
# Deploy {nodes}-node Kiri Linux ({ver}, {arch}) cluster '{cluster}' on Proxmox VE ({region})
# Docs: {DOCS_DEPLOY_BASE}proxmox/
set -euo pipefail

STORAGE="${{PVE_STORAGE:-local-lvm}}"
BRIDGE="${{PVE_BRIDGE:-vmbr0}}"
VMID_BASE="${{PVE_VMID_BASE:-9100}}"
CLUSTER="{cluster}"

# 1. Download verified Kiri Linux cloud raw image
curl -fsSLO "{raw_url}"
gunzip -f "kiri-linux-{ver}-{arch}-cloud.raw.gz"

# 2. Write NoCloud cidata user-data snippet for Proxmox Cloud-Init drive
mkdir -p /var/lib/vz/snippets
cat > "/var/lib/vz/snippets/${{CLUSTER}}-kiri-userdata.yaml" <<'USERDATA'
{ud}USERDATA

# 3. Create {nodes} OVMF UEFI VMs with VirtIO SCSI + NoCloud user-data
for i in $(seq 1 {nodes}); do
  VMID=$((VMID_BASE + i))
  qm create "$VMID" --name "${{CLUSTER}}-node-0${{i}}" --memory 4096 --cores 4 --cpu host \
    --net0 "virtio,bridge=${{BRIDGE}}" --scsihw virtio-scsi-single --bios ovmf \
    --efidisk0 "${{STORAGE}}:1,efitype=4m,pre-enrolled-keys=1" --serial0 socket --vga serial0
  qm importdisk "$VMID" "kiri-linux-{ver}-{arch}-cloud.raw" "$STORAGE"
  qm set "$VMID" --scsi0 "${{STORAGE}}:vm-${{VMID}}-disk-1" --boot order=scsi0
  qm set "$VMID" --ide2 "${{STORAGE}}:cloudinit" --cicustom "user=local:snippets/${{CLUSTER}}-kiri-userdata.yaml"
  qm disk resize "$VMID" scsi0 +20G
  qm start "$VMID"
done

# 4. Approve nodes in Kiri Fleet and create the Kubernetes cluster:
#    kirictl node ls && kirictl node approve <ids...>
#    kirictl cluster create {cluster} --cp <id-1>,<id-2>,<id-3> --runtime kiri
"#
        ),
        Provider::BareMetal => format!(
            r#"#!/usr/bin/env bash
# Deploy {nodes}-node Kiri Linux ({ver}, {arch}) cluster '{cluster}' on Bare Metal (UEFI ISO or PXE)
# Docs: {DOCS_DEPLOY_BASE}bare-metal/
set -euo pipefail

# Option A: UEFI Secure Boot ISO (USB or IPMI/iDRAC/iLO Virtual Media)
curl -fsSLO "{iso}"
# Write to USB: sudo dd if=kiri-linux-{ver}-{arch}.iso of=/dev/sdX bs=4M status=progress conv=fsync
# Boot with UEFI Secure Boot ON and enter your Fleet params in the TUI or http://<node-ip>:8080:
#   kiri.fleet={fleet}
#   kiri.ca_fp={ca_fp}
#   kiri.join={join}
#   kiri.labels={labels}
#   (add kiri.encrypt_state=1 for LUKS2 + TPM 2.0 sealing)

# Option B: Zero-USB PXE / iPXE Network Boot from kiri-fleetd
#   kiri-fleetd --netboot --netboot-token "{join}" --releases-dir ./releases

# Option C: Direct disk flash from any live Linux / Rescue shell
#   curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/{itype} \
#     --version {ver} --fleet "{fleet}" --ca-fp "{ca_fp}" --join "{join}" --labels "{labels}"
"#,
            fleet = opts.fleet_url,
            ca_fp = opts.ca_fp,
            join = opts.join_token,
        ),
    }
}

fn render_terraform_plan(opts: &DeployOptions) -> String {
    let labels = opts
        .labels
        .clone()
        .unwrap_or_else(|| format!("cloud={},cluster={}", opts.provider.slug(), opts.cluster_name));
    let ud = render_userdata(
        &opts.fleet_url,
        &opts.ca_fp,
        &opts.join_token,
        None,
        Some(&labels),
        UserdataFormat::Kv,
    );
    let cluster = &opts.cluster_name;
    let region = &opts.region;
    let itype = &opts.instance_type;
    let nodes = opts.nodes;
    let ver = &opts.version;
    let arch = &opts.arch;

    match opts.provider {
        Provider::Hetzner => format!(
            r#"# OpenTofu / Terraform for Kiri Linux ({ver}, {arch}) on Hetzner Cloud
# Docs: {DOCS_DEPLOY_BASE}hetzner/
# Pre-create a Kiri Linux Hetzner Snapshot (see docs) and pass its ID as var.kiri_snapshot_id.

terraform {{
  required_providers {{
    hcloud = {{
      source  = "hetznercloud/hcloud"
      version = "~> 1.49"
    }}
  }}
}}

variable "hcloud_token" {{
  type      = string
  sensitive = true
}}

variable "kiri_snapshot_id" {{
  type        = string
  description = "Hetzner snapshot ID containing Kiri Linux {ver} ({arch})"
}}

provider "hcloud" {{
  token = var.hcloud_token
}}

resource "hcloud_firewall" "kiri" {{
  name = "{cluster}-kiri-fw"

  rule {{
    direction  = "in"
    protocol   = "udp"
    port       = "51820"
    source_ips = ["0.0.0.0/0", "::/0"]
  }}
  rule {{
    direction  = "in"
    protocol   = "tcp"
    port       = "7443"
    source_ips = ["0.0.0.0/0", "::/0"]
  }}
  rule {{
    direction  = "in"
    protocol   = "tcp"
    port       = "6443"
    source_ips = ["0.0.0.0/0", "::/0"]
  }}
}}

resource "hcloud_server" "kiri_node" {{
  count        = {nodes}
  name         = "{cluster}-node-${{format("%02d", count.index + 1)}}"
  server_type  = "{itype}"
  location     = "{region}"
  image        = var.kiri_snapshot_id
  firewall_ids = [hcloud_firewall.kiri.id]
  user_data    = <<-EOT
{ud}  EOT

  labels = {{
    kiri_cluster = "{cluster}"
  }}
}}
"#
        ),
        Provider::Aws => format!(
            r#"# OpenTofu / Terraform for Kiri Linux ({ver}, {arch}) on AWS EC2
# Docs: {DOCS_DEPLOY_BASE}aws/

terraform {{
  required_providers {{
    aws = {{
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }}
  }}
}}

variable "kiri_ami_id" {{
  type        = string
  description = "Imported Kiri Linux {ver} ({arch}) AMI ID"
}}

provider "aws" {{
  region = "{region}"
}}

resource "aws_security_group" "kiri" {{
  name        = "{cluster}-kiri-sg"
  description = "Kiri Linux WireGuard wg0, mTLS 7443, and Kubernetes API 6443 (zero SSH)"

  ingress {{
    from_port   = 51820
    to_port     = 51820
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
  ingress {{
    from_port   = 7443
    to_port     = 7443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
  ingress {{
    from_port   = 6443
    to_port     = 6443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
  egress {{
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}

resource "aws_instance" "kiri_node" {{
  count                  = {nodes}
  ami                    = var.kiri_ami_id
  instance_type          = "{itype}"
  vpc_security_group_ids = [aws_security_group.kiri.id]

  metadata_options {{
    http_endpoint = "enabled"
    http_tokens   = "required"
  }}

  user_data = <<-EOT
{ud}  EOT

  tags = {{
    Name        = "{cluster}-node-${{format("%02d", count.index + 1)}}"
    KiriCluster = "{cluster}"
  }}
}}
"#
        ),
        Provider::Gcp => format!(
            r#"# OpenTofu / Terraform for Kiri Linux ({ver}, {arch}) on Google Cloud (GCP)
# Docs: {DOCS_DEPLOY_BASE}gcp/

terraform {{
  required_providers {{
    google = {{
      source  = "hashicorp/google"
      version = "~> 6.10"
    }}
  }}
}}

variable "gcp_project" {{
  type = string
}}

variable "kiri_image" {{
  type    = string
  default = "kiri-linux-{ver_slug}-{arch}"
}}

provider "google" {{
  project = var.gcp_project
  zone    = "{region}"
}}

resource "google_compute_instance" "kiri_node" {{
  count        = {nodes}
  name         = "{cluster}-node-${{format("%02d", count.index + 1)}}"
  machine_type = "{itype}"
  tags         = ["kiri-linux"]

  boot_disk {{
    initialize_params {{
      image = var.kiri_image
      size  = 20
    }}
  }}

  network_interface {{
    network = "default"
    access_config {{}}
  }}

  metadata = {{
    user-data = <<-EOT
{ud}    EOT
  }}
}}
"#,
            ver_slug = ver.replace('.', "-"),
        ),
        Provider::DigitalOcean => format!(
            r#"# OpenTofu / Terraform for Kiri Linux ({ver}, {arch}) on DigitalOcean
# Docs: {DOCS_DEPLOY_BASE}digitalocean/

terraform {{
  required_providers {{
    digitalocean = {{
      source  = "digitalocean/digitalocean"
      version = "~> 2.40"
    }}
  }}
}}

variable "kiri_image_id" {{
  type        = string
  description = "DigitalOcean Custom Image ID imported from kiri-linux-{ver}-{arch}-cloud.raw.gz"
}}

resource "digitalocean_droplet" "kiri_node" {{
  count     = {nodes}
  name      = "{cluster}-node-${{format("%02d", count.index + 1)}}"
  region    = "{region}"
  size      = "{itype}"
  image     = var.kiri_image_id
  tags      = ["kiri-linux", "{cluster}"]
  user_data = <<-EOT
{ud}  EOT
}}
"#
        ),
        Provider::Azure => format!(
            r#"# OpenTofu / Terraform for Kiri Linux ({ver}, {arch}) on Microsoft Azure
# Docs: {DOCS_DEPLOY_BASE}azure/
# Upload the fixed VHD as a Gen2 Managed Image and set var.kiri_image_id.

variable "kiri_image_id" {{
  type = string
}}

locals {{
  kiri_user_data_b64 = base64encode(<<-EOT
{ud}  EOT
  )
}}
# Pass `user_data = local.kiri_user_data_b64` to `azurerm_linux_virtual_machine` ({nodes}x {itype} in {region}).
"#
        ),
        Provider::Proxmox => format!(
            r#"# OpenTofu / Terraform for Kiri Linux ({ver}, {arch}) on Proxmox VE (bpg/proxmox)
# Docs: {DOCS_DEPLOY_BASE}proxmox/
# Uses NoCloud user-data snippet; kiri-initd reads /run/kiri-cidata/user-data automatically.

# Example snippet resource:
# resource "proxmox_virtual_environment_file" "kiri_userdata" {{
#   content_type = "snippets"
#   datastore_id = "local"
#   node_name    = "{region}"
#   source_raw {{
#     file_name = "{cluster}-kiri-userdata.yaml"
#     data      = <<-EOT
{ud}#     EOT
#   }}
# }}
# Attach via `initialization {{ user_data_file_id = proxmox_virtual_environment_file.kiri_userdata.id }}` on {nodes} VMs.
"#
        ),
        Provider::BareMetal => format!(
            "# Bare-metal deployments use UEFI Secure Boot ISO or `kiri-fleetd --netboot` PXE.\n# Run `kirictl deploy bare-metal --format shell` for exact commands.\n# Docs: {DOCS_DEPLOY_BASE}bare-metal/\n"
        ),
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        print_deploy_usage();
        return Ok(());
    }

    match args[0].as_str() {
        "providers" | "list" | "ls" => {
            println!("{:<14} {:<24} {:<48} DOCS", "PROVIDER", "NAME", "BOOTSTRAP");
            for &p in Provider::all() {
                println!(
                    "{:<14} {:<24} {:<48} {}{}/",
                    p.slug(),
                    p.display_name(),
                    p.bootstrap_method(),
                    DOCS_DEPLOY_BASE,
                    p.slug()
                );
            }
            Ok(())
        }
        "userdata" | "user-data" => run_userdata(&args[1..]),
        "plan" => {
            if args.len() < 2 {
                return Err("usage: kirictl deploy plan <hetzner|aws|gcp|digitalocean|azure|proxmox|bare-metal> [OPTIONS]".into());
            }
            run_plan(&args[1], &args[2..])
        }
        other => {
            if Provider::parse(other).is_some() {
                run_plan(other, &args[1..])
            } else {
                Err(format!(
                    "unknown deploy target '{other}' (expected providers, userdata, hetzner, aws, gcp, digitalocean, azure, proxmox, or bare-metal)"
                ))
            }
        }
    }
}

fn default_fleet_and_ca() -> (String, String) {
    if let Ok(settings) = crate::fleet_cli::load_default_settings() {
        let fleet = settings
            .fleet_url
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "https://fleet.example.com:8443".to_string());
        let ca_fp = settings
            .ca_fp
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "<FLEET_CA_SHA256>".to_string());
        return (fleet, ca_fp);
    }
    (
        "https://fleet.example.com:8443".to_string(),
        "<FLEET_CA_SHA256>".to_string(),
    )
}

fn run_userdata(args: &[String]) -> Result<(), String> {
    let (mut fleet_url, mut ca_fp) = default_fleet_and_ca();
    let mut join_token = "kjt_<JOIN_TOKEN>".to_string();
    let mut hostname: Option<String> = None;
    let mut labels: Option<String> = None;
    let mut format = UserdataFormat::Kv;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_deploy_usage();
                return Ok(());
            }
            "--fleet" if i + 1 < args.len() => {
                fleet_url = args[i + 1].clone();
                i += 2;
            }
            "--ca-fp" if i + 1 < args.len() => {
                ca_fp = args[i + 1].clone();
                i += 2;
            }
            "--join" | "--token" if i + 1 < args.len() => {
                join_token = args[i + 1].clone();
                i += 2;
            }
            "--hostname" if i + 1 < args.len() => {
                hostname = Some(args[i + 1].clone());
                i += 2;
            }
            "--labels" if i + 1 < args.len() => {
                labels = Some(args[i + 1].clone());
                i += 2;
            }
            "--format" if i + 1 < args.len() => {
                format = match args[i + 1].to_ascii_lowercase().as_str() {
                    "kv" | "env" | "cloud-init" => UserdataFormat::Kv,
                    "toml" => UserdataFormat::Toml,
                    "base64" | "b64" => UserdataFormat::Base64,
                    other => return Err(format!("invalid --format '{other}' (expected kv|toml|base64)")),
                };
                i += 2;
            }
            "--out" | "-o" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => return Err(format!("unknown flag '{other}' for kirictl deploy userdata")),
        }
    }

    validate_token_chars("--fleet", &fleet_url)?;
    validate_token_chars("--ca-fp", &ca_fp)?;
    validate_token_chars("--join", &join_token)?;

    let rendered = render_userdata(
        &fleet_url,
        &ca_fp,
        &join_token,
        hostname.as_deref(),
        labels.as_deref(),
        format,
    );
    if let Some(p) = out_path {
        fs::write(&p, &rendered).map_err(|e| format!("write {}: {e}", p.display()))?;
        eprintln!("wrote user-data to {}", p.display());
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn run_plan(provider_raw: &str, args: &[String]) -> Result<(), String> {
    let provider = Provider::parse(provider_raw).ok_or_else(|| {
        format!(
            "unknown provider '{provider_raw}' (expected hetzner|aws|gcp|digitalocean|azure|proxmox|bare-metal)"
        )
    })?;
    let (mut fleet_url, mut ca_fp) = default_fleet_and_ca();
    let mut cluster_name = "prod".to_string();
    let mut nodes: usize = 3;
    let mut arch = "x86_64".to_string();
    let mut region: Option<String> = None;
    let mut instance_type: Option<String> = None;
    let mut join_token = "kjt_<JOIN_TOKEN>".to_string();
    let mut labels: Option<String> = None;
    let mut version = DEFAULT_RELEASE_VERSION.to_string();
    let mut format = PlanFormat::Shell;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_deploy_usage();
                return Ok(());
            }
            "--name" | "-c" | "--cluster" if i + 1 < args.len() => {
                cluster_name = args[i + 1].clone();
                i += 2;
            }
            "--nodes" | "-n" if i + 1 < args.len() => {
                nodes = args[i + 1]
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --nodes '{}'", args[i + 1]))?;
                i += 2;
            }
            "--arch" if i + 1 < args.len() => {
                arch = validate_arch(&args[i + 1])?;
                i += 2;
            }
            "--region" | "--location" | "--zone" if i + 1 < args.len() => {
                region = Some(args[i + 1].clone());
                i += 2;
            }
            "--type" | "--size" if i + 1 < args.len() => {
                instance_type = Some(args[i + 1].clone());
                i += 2;
            }
            "--fleet" if i + 1 < args.len() => {
                fleet_url = args[i + 1].clone();
                i += 2;
            }
            "--ca-fp" if i + 1 < args.len() => {
                ca_fp = args[i + 1].clone();
                i += 2;
            }
            "--join" | "--token" if i + 1 < args.len() => {
                join_token = args[i + 1].clone();
                i += 2;
            }
            "--labels" if i + 1 < args.len() => {
                labels = Some(args[i + 1].clone());
                i += 2;
            }
            "--version" if i + 1 < args.len() => {
                version = args[i + 1].clone();
                i += 2;
            }
            "--format" if i + 1 < args.len() => {
                format = match args[i + 1].to_ascii_lowercase().as_str() {
                    "shell" | "sh" | "bash" => PlanFormat::Shell,
                    "terraform" | "tf" | "tofu" | "opentofu" => PlanFormat::Terraform,
                    other => {
                        return Err(format!(
                            "invalid --format '{other}' (expected shell or terraform)"
                        ));
                    }
                };
                i += 2;
            }
            "--out" | "-o" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => return Err(format!("unknown flag '{other}' for kirictl deploy")),
        }
    }

    if !(1..=64).contains(&nodes) {
        return Err("--nodes must be between 1 and 64".into());
    }
    validate_token_chars("--name", &cluster_name)?;
    validate_token_chars("--fleet", &fleet_url)?;
    validate_token_chars("--ca-fp", &ca_fp)?;
    validate_token_chars("--join", &join_token)?;
    validate_token_chars("--version", &version)?;

    let region = region.unwrap_or_else(|| provider.default_region().to_string());
    let instance_type =
        instance_type.unwrap_or_else(|| provider.default_instance_type(&arch).to_string());
    validate_token_chars("--region", &region)?;
    validate_token_chars("--type", &instance_type)?;

    let opts = DeployOptions {
        provider,
        cluster_name,
        nodes,
        arch,
        region,
        instance_type,
        fleet_url,
        ca_fp,
        join_token,
        labels,
        version,
        format,
        out_path,
    };

    let rendered = render_plan(&opts);
    if let Some(p) = opts.out_path {
        fs::write(&p, &rendered).map_err(|e| format!("write {}: {e}", p.display()))?;
        eprintln!("wrote {} deploy plan to {}", provider.display_name(), p.display());
    } else {
        print!("{rendered}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_shell_and_terraform_for_all_providers() {
        for &provider in Provider::all() {
            for format in [PlanFormat::Shell, PlanFormat::Terraform] {
                let opts = DeployOptions {
                    provider,
                    cluster_name: "prod-eu".into(),
                    nodes: 3,
                    arch: "x86_64".into(),
                    region: provider.default_region().into(),
                    instance_type: provider.default_instance_type("x86_64").into(),
                    fleet_url: "https://fleet.example.com:8443".into(),
                    ca_fp: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    join_token: "kjt_demo123".into(),
                    labels: None,
                    version: DEFAULT_RELEASE_VERSION.into(),
                    format,
                    out_path: None,
                };
                let out = render_plan(&opts);
                assert!(
                    out.contains(DOCS_DEPLOY_BASE),
                    "provider {:?} ({:?}) missing docs link",
                    provider,
                    format
                );
                assert!(
                    out.contains("kjt_demo123") || matches!((provider, format), (Provider::BareMetal, PlanFormat::Terraform)),
                    "provider {:?} ({:?}) missing join token",
                    provider,
                    format
                );
            }
        }
    }

    #[test]
    fn renders_userdata_in_kv_toml_and_base64() {
        let kv = render_userdata(
            "https://fleet.example.com:8443",
            "deadbeef",
            "kjt_123",
            Some("aws-01"),
            Some("cloud=aws"),
            UserdataFormat::Kv,
        );
        assert!(kv.contains("kiri.fleet=https://fleet.example.com:8443"));
        assert!(kv.contains("kiri.ca_fp=deadbeef"));
        assert!(kv.contains("kiri.join=kjt_123"));
        assert!(kv.contains("kiri.hostname=aws-01"));
        assert!(kv.contains("kiri.labels=cloud=aws"));

        let toml = render_userdata(
            "https://fleet.example.com:8443",
            "deadbeef",
            "kjt_123",
            None,
            None,
            UserdataFormat::Toml,
        );
        assert!(toml.contains("[fleet]"));
        assert!(toml.contains("controller = \"https://fleet.example.com:8443\""));

        let b64 = render_userdata(
            "https://fleet.example.com:8443",
            "deadbeef",
            "kjt_123",
            None,
            None,
            UserdataFormat::Base64,
        );
        assert!(!b64.trim().is_empty());
        assert!(!b64.contains("kiri.fleet="));
    }

    #[test]
    fn rejects_shell_metacharacters_in_deploy_inputs() {
        assert!(validate_token_chars("--name", "prod;rm -rf /").is_err());
        assert!(validate_token_chars("--fleet", "https://fleet$(whoami):8443").is_err());
        assert!(validate_token_chars("--name", "prod-eu-01").is_ok());
    }
}
