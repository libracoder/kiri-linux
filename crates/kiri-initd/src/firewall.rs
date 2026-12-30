//! Declarative host firewall (`[network.firewall]`) enforced atomically via `nftables`
//! (with `iptables-restore` fallback for minimal initramfs images) and guarded by the
//! 90-second rollback watchdog.
//!
//! Owns only the dedicated `table inet kiri_host` (or `KIRI_HOST_IN` / `KIRI_HOST_OUT`
//! chains under iptables), so Kubernetes / k3s / Flannel / CNI rules are never clobbered.

use kiri_node_config::{FirewallAction, FirewallPolicy, FirewallProtocol, FirewallRule, HostFirewallConfig};
use std::fmt::Write as _;

/// Default Kiri mTLS node control port kept reachable when `allow_kiri_control = true`.
pub const DEFAULT_MTLS_CONTROL_PORT: u16 = 7443;

/// Firewall backend that applied the active host policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum FirewallBackend {
    Disabled,
    Nftables,
    Iptables,
    DryRun,
}

impl FirewallBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Nftables => "nftables",
            Self::Iptables => "iptables",
            Self::DryRun => "dry-run",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Ingress,
    Egress,
}

/// Renders an atomic `nft -f -` transaction script for `table inet kiri_host`.
///
/// The leading `table inet kiri_host` + `delete table inet kiri_host` pair is valid even
/// when the table does not yet exist, guaranteeing an atomic single-transaction replacement
/// with zero packet gap.
#[cfg(test)]
pub fn render_nft_ruleset(fw: &HostFirewallConfig, mesh_port: u16, control_port: u16) -> Result<String, String> {
    render_nft_ruleset_for_iface(fw, mesh_port, control_port, "wg0")
}

/// Renders an atomic `nft -f -` transaction script allowing Kiri mesh traffic only on `mesh_iface`
/// (`wg0` on Kiri OS, `kiri-wg0` in `--host` mode so an admin's own `wg0` VPN is untouched).
pub fn render_nft_ruleset_for_iface(
    fw: &HostFirewallConfig,
    mesh_port: u16,
    control_port: u16,
    mesh_iface: &str,
) -> Result<String, String> {
    validate_token(mesh_iface, "mesh interface")?;
    let mut out = String::new();
    out.push_str("table inet kiri_host\n");
    out.push_str("delete table inet kiri_host\n");
    if !fw.enabled {
        return Ok(out);
    }

    let in_policy = fw.default_input.as_str();
    let out_policy = fw.default_output.as_str();

    out.push_str("table inet kiri_host {\n");
    let _ = writeln!(out, "    chain input {{");
    let _ = writeln!(out, "        type filter hook input priority 0; policy {in_policy};");
    out.push_str("        iifname \"lo\" accept\n");
    out.push_str("        ct state established,related accept\n");
    out.push_str("        ct state invalid drop\n");
    if fw.allow_kiri_control {
        if control_port > 0 {
            let _ = writeln!(out, "        tcp dport {control_port} accept comment \"kiri-mtls\"");
        }
        if mesh_port > 0 {
            let _ = writeln!(out, "        udp dport {mesh_port} accept comment \"kiri-wireguard\"");
        }
        let _ = writeln!(out, "        iifname \"{mesh_iface}\" accept comment \"kiri-mesh\"");
    }
    for rule in &fw.ingress {
        let line = render_nft_rule(rule, Direction::Ingress)?;
        let _ = writeln!(out, "        {line}");
    }
    out.push_str("    }\n");

    let _ = writeln!(out, "    chain output {{");
    let _ = writeln!(out, "        type filter hook output priority 0; policy {out_policy};");
    out.push_str("        oifname \"lo\" accept\n");
    out.push_str("        ct state established,related accept\n");
    if fw.allow_kiri_control {
        let _ = writeln!(out, "        oifname \"{mesh_iface}\" accept comment \"kiri-mesh\"");
        if mesh_port > 0 {
            let _ = writeln!(out, "        udp sport {mesh_port} accept comment \"kiri-wireguard\"");
        }
    }
    for rule in &fw.egress {
        let line = render_nft_rule(rule, Direction::Egress)?;
        let _ = writeln!(out, "        {line}");
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    Ok(out)
}

fn render_nft_rule(rule: &FirewallRule, dir: Direction) -> Result<String, String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(iface) = &rule.interface {
        validate_token(iface, "interface")?;
        let kw = match dir {
            Direction::Ingress => "iifname",
            Direction::Egress => "oifname",
        };
        parts.push(format!("{kw} \"{iface}\""));
    }
    if let Some(cidr) = &rule.cidr {
        let (family, _) = parse_cidr_family(cidr)?;
        let addr_kw = match dir {
            Direction::Ingress => "saddr",
            Direction::Egress => "daddr",
        };
        parts.push(format!("{family} {addr_kw} {cidr}"));
    }
    match rule.protocol {
        FirewallProtocol::Tcp => {
            if let Some(port_expr) = format_nft_port(rule.port, rule.port_end)? {
                parts.push(format!("tcp dport {port_expr}"));
            } else {
                parts.push("meta l4proto tcp".into());
            }
        }
        FirewallProtocol::Udp => {
            if let Some(port_expr) = format_nft_port(rule.port, rule.port_end)? {
                parts.push(format!("udp dport {port_expr}"));
            } else {
                parts.push("meta l4proto udp".into());
            }
        }
        FirewallProtocol::Icmp => {
            if rule.port.is_some() || rule.port_end.is_some() {
                return Err("port is not allowed with protocol icmp".into());
            }
            parts.push("meta l4proto { icmp, icmpv6 }".into());
        }
        FirewallProtocol::Any => {
            if rule.port.is_some() || rule.port_end.is_some() {
                return Err("port is not allowed with protocol any".into());
            }
        }
    }
    parts.push(rule.action.as_str().to_string());
    if let Some(name) = &rule.name {
        validate_comment(name)?;
        parts.push(format!("comment \"{name}\""));
    }
    Ok(parts.join(" "))
}

fn format_nft_port(port: Option<u16>, port_end: Option<u16>) -> Result<Option<String>, String> {
    match (port, port_end) {
        (None, None) => Ok(None),
        (Some(0), _) | (_, Some(0)) => Err("port 0 is invalid".into()),
        (None, Some(_)) => Err("port_end requires port".into()),
        (Some(p), None) => Ok(Some(p.to_string())),
        (Some(s), Some(e)) if e < s => Err(format!("port_end ({e}) < port ({s})")),
        (Some(s), Some(e)) if s == e => Ok(Some(s.to_string())),
        (Some(s), Some(e)) => Ok(Some(format!("{s}-{e}"))),
    }
}

/// Renders an IPv4 `iptables-restore --noflush` ruleset using dedicated `KIRI_HOST_IN` and
/// `KIRI_HOST_OUT` chains so existing k3s / CNI rules in `INPUT` and `OUTPUT` remain intact.
#[cfg(test)]
pub fn render_iptables_restore(fw: &HostFirewallConfig, mesh_port: u16, control_port: u16) -> Result<String, String> {
    render_iptables_restore_for_iface(fw, mesh_port, control_port, "wg0")
}

/// Renders an IPv4 `iptables-restore --noflush` ruleset allowing Kiri mesh traffic only on `mesh_iface`.
pub fn render_iptables_restore_for_iface(
    fw: &HostFirewallConfig,
    mesh_port: u16,
    control_port: u16,
    mesh_iface: &str,
) -> Result<String, String> {
    validate_token(mesh_iface, "mesh interface")?;
    let mut out = String::new();
    out.push_str("*filter\n");
    out.push_str(":KIRI_HOST_IN - [0:0]\n");
    out.push_str(":KIRI_HOST_OUT - [0:0]\n");
    out.push_str("-F KIRI_HOST_IN\n");
    out.push_str("-F KIRI_HOST_OUT\n");

    if fw.enabled {
        out.push_str("-A KIRI_HOST_IN -i lo -j ACCEPT\n");
        out.push_str("-A KIRI_HOST_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n");
        out.push_str("-A KIRI_HOST_IN -m conntrack --ctstate INVALID -j DROP\n");
        if fw.allow_kiri_control {
            if control_port > 0 {
                let _ = writeln!(out, "-A KIRI_HOST_IN -p tcp --dport {control_port} -j ACCEPT");
            }
            if mesh_port > 0 {
                let _ = writeln!(out, "-A KIRI_HOST_IN -p udp --dport {mesh_port} -j ACCEPT");
            }
            let _ = writeln!(out, "-A KIRI_HOST_IN -i {mesh_iface} -j ACCEPT");
        }
        for rule in &fw.ingress {
            if let Some(line) = render_iptables_rule("KIRI_HOST_IN", rule, Direction::Ingress)? {
                let _ = writeln!(out, "{line}");
            }
        }
        if fw.default_input == FirewallPolicy::Drop {
            out.push_str("-A KIRI_HOST_IN -j DROP\n");
        } else {
            out.push_str("-A KIRI_HOST_IN -j RETURN\n");
        }

        out.push_str("-A KIRI_HOST_OUT -o lo -j ACCEPT\n");
        out.push_str("-A KIRI_HOST_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n");
        if fw.allow_kiri_control {
            let _ = writeln!(out, "-A KIRI_HOST_OUT -o {mesh_iface} -j ACCEPT");
            if mesh_port > 0 {
                let _ = writeln!(out, "-A KIRI_HOST_OUT -p udp --sport {mesh_port} -j ACCEPT");
            }
        }
        for rule in &fw.egress {
            if let Some(line) = render_iptables_rule("KIRI_HOST_OUT", rule, Direction::Egress)? {
                let _ = writeln!(out, "{line}");
            }
        }
        if fw.default_output == FirewallPolicy::Drop {
            out.push_str("-A KIRI_HOST_OUT -j DROP\n");
        } else {
            out.push_str("-A KIRI_HOST_OUT -j RETURN\n");
        }
    } else {
        out.push_str("-A KIRI_HOST_IN -j RETURN\n");
        out.push_str("-A KIRI_HOST_OUT -j RETURN\n");
    }

    out.push_str("COMMIT\n");
    Ok(out)
}

fn render_iptables_rule(chain: &str, rule: &FirewallRule, dir: Direction) -> Result<Option<String>, String> {
    let mut parts = vec![format!("-A {chain}")];
    if let Some(iface) = &rule.interface {
        validate_token(iface, "interface")?;
        let flag = match dir {
            Direction::Ingress => "-i",
            Direction::Egress => "-o",
        };
        parts.push(format!("{flag} {iface}"));
    }
    if let Some(cidr) = &rule.cidr {
        let (family, _) = parse_cidr_family(cidr)?;
        if family == "ip6" {
            // IPv6-only rules are skipped in the IPv4 iptables fallback.
            return Ok(None);
        }
        let flag = match dir {
            Direction::Ingress => "-s",
            Direction::Egress => "-d",
        };
        parts.push(format!("{flag} {cidr}"));
    }
    match rule.protocol {
        FirewallProtocol::Tcp => {
            parts.push("-p tcp".into());
            append_iptables_port(&mut parts, rule.port, rule.port_end)?;
        }
        FirewallProtocol::Udp => {
            parts.push("-p udp".into());
            append_iptables_port(&mut parts, rule.port, rule.port_end)?;
        }
        FirewallProtocol::Icmp => parts.push("-p icmp".into()),
        FirewallProtocol::Any => {}
    }
    let target = match rule.action {
        FirewallAction::Accept => "ACCEPT",
        FirewallAction::Drop => "DROP",
        FirewallAction::Reject => "REJECT",
    };
    parts.push(format!("-j {target}"));
    Ok(Some(parts.join(" ")))
}

fn append_iptables_port(parts: &mut Vec<String>, port: Option<u16>, port_end: Option<u16>) -> Result<(), String> {
    match (port, port_end) {
        (None, None) => Ok(()),
        (Some(0), _) | (_, Some(0)) => Err("port 0 is invalid".into()),
        (None, Some(_)) => Err("port_end requires port".into()),
        (Some(p), None) => {
            parts.push(format!("--dport {p}"));
            Ok(())
        }
        (Some(s), Some(e)) if e < s => Err(format!("port_end ({e}) < port ({s})")),
        (Some(s), Some(e)) if s == e => {
            parts.push(format!("--dport {s}"));
            Ok(())
        }
        (Some(s), Some(e)) => {
            parts.push(format!("--dport {s}:{e}"));
            Ok(())
        }
    }
}

fn parse_cidr_family(cidr: &str) -> Result<(&'static str, u8), String> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| format!("CIDR '{cidr}' missing '/prefix'"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("CIDR '{cidr}' has invalid prefix"))?;
    if ip_str.parse::<std::net::Ipv4Addr>().is_ok() && prefix <= 32 {
        Ok(("ip", prefix))
    } else if ip_str.parse::<std::net::Ipv6Addr>().is_ok() && prefix <= 128 {
        Ok(("ip6", prefix))
    } else {
        Err(format!("CIDR '{cidr}' is not a valid IPv4 or IPv6 CIDR"))
    }
}

fn validate_token(val: &str, field: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 15
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid {field} '{val}'"));
    }
    Ok(())
}

fn validate_comment(val: &str) -> Result<(), String> {
    if val.len() > 64
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' ' | b'.'))
    {
        return Err(format!("invalid firewall rule comment '{val}'"));
    }
    Ok(())
}

/// Applies `fw` atomically to the Linux kernel via `nft` (primary) or `iptables-restore`
/// (fallback). Off Linux, validates rendering and returns [`FirewallBackend::DryRun`].
#[allow(dead_code)]
pub fn apply_host_firewall(
    fw: &HostFirewallConfig,
    mesh_port: u16,
    control_port: u16,
) -> Result<FirewallBackend, String> {
    apply_host_firewall_for_iface(fw, mesh_port, control_port, "wg0")
}

/// Applies `fw` atomically using `mesh_iface` (`wg0` on Kiri OS, `kiri-wg0` in `--host` mode).
pub fn apply_host_firewall_for_iface(
    fw: &HostFirewallConfig,
    mesh_port: u16,
    control_port: u16,
    mesh_iface: &str,
) -> Result<FirewallBackend, String> {
    let nft_script = render_nft_ruleset_for_iface(fw, mesh_port, control_port, mesh_iface)?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = render_iptables_restore_for_iface(fw, mesh_port, control_port, mesh_iface)?;
        let _ = nft_script;
        Ok(if fw.enabled {
            FirewallBackend::DryRun
        } else {
            FirewallBackend::Disabled
        })
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(nft_bin) = find_binary(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"]) {
            run_with_stdin(&nft_bin, &["-f", "-"], &nft_script)?;
            return Ok(if fw.enabled {
                FirewallBackend::Nftables
            } else {
                FirewallBackend::Disabled
            });
        }

        if let (Some(ipt_bin), Some(ipt_restore)) = (
            find_binary(&[
                "/usr/sbin/iptables",
                "/sbin/iptables",
                "/usr/bin/iptables",
                "/var/lib/kiri/bin/iptables",
            ]),
            find_binary(&[
                "/usr/sbin/iptables-restore",
                "/sbin/iptables-restore",
                "/usr/bin/iptables-restore",
                "/var/lib/kiri/bin/iptables-restore",
            ]),
        ) {
            let script = render_iptables_restore_for_iface(fw, mesh_port, control_port, mesh_iface)?;
            run_with_stdin(&ipt_restore, &["--noflush"], &script)?;
            ensure_iptables_jump(&ipt_bin, "INPUT", "KIRI_HOST_IN", fw.enabled)?;
            ensure_iptables_jump(&ipt_bin, "OUTPUT", "KIRI_HOST_OUT", fw.enabled)?;
            return Ok(if fw.enabled {
                FirewallBackend::Iptables
            } else {
                FirewallBackend::Disabled
            });
        }

        if !fw.enabled {
            return Ok(FirewallBackend::Disabled);
        }
        Err("cannot apply [network.firewall]: neither `nft` nor `iptables-restore` was found on this host".into())
    }
}

#[cfg(target_os = "linux")]
fn find_binary(candidates: &[&str]) -> Option<std::path::PathBuf> {
    for c in candidates {
        let p = std::path::Path::new(c);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn run_with_stdin(bin: &std::path::Path, args: &[&str], stdin_data: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_data.as_bytes())
            .map_err(|e| format!("write stdin to {}: {e}", bin.display()))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait {}: {e}", bin.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{} failed ({}): {}", bin.display(), output.status, stderr.trim()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_iptables_jump(ipt: &std::path::Path, parent: &str, target: &str, enabled: bool) -> Result<(), String> {
    use std::process::Command;
    let check = Command::new(ipt)
        .args(["-C", parent, "-j", target])
        .status()
        .map_err(|e| format!("iptables -C failed: {e}"))?;
    if enabled && !check.success() {
        let add = Command::new(ipt)
            .args(["-I", parent, "1", "-j", target])
            .output()
            .map_err(|e| format!("iptables -I failed: {e}"))?;
        if !add.status.success() {
            return Err(format!(
                "iptables -I {parent} -j {target} failed: {}",
                String::from_utf8_lossy(&add.stderr).trim()
            ));
        }
    } else if !enabled && check.success() {
        let _ = Command::new(ipt).args(["-D", parent, "-j", target]).status();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_fw() -> HostFirewallConfig {
        HostFirewallConfig {
            enabled: true,
            default_input: FirewallPolicy::Drop,
            default_output: FirewallPolicy::Accept,
            allow_kiri_control: true,
            ingress: vec![
                FirewallRule {
                    name: Some("https".into()),
                    action: FirewallAction::Accept,
                    protocol: FirewallProtocol::Tcp,
                    port: Some(443),
                    port_end: None,
                    cidr: Some("0.0.0.0/0".into()),
                    interface: Some("eth0".into()),
                },
                FirewallRule {
                    name: Some("nodeports".into()),
                    action: FirewallAction::Accept,
                    protocol: FirewallProtocol::Tcp,
                    port: Some(30000),
                    port_end: Some(32767),
                    cidr: Some("10.100.0.0/16".into()),
                    interface: None,
                },
                FirewallRule {
                    name: Some("ipv6-ping".into()),
                    action: FirewallAction::Accept,
                    protocol: FirewallProtocol::Icmp,
                    port: None,
                    port_end: None,
                    cidr: Some("fd00::/8".into()),
                    interface: None,
                },
            ],
            egress: vec![FirewallRule {
                name: Some("block-smtp".into()),
                action: FirewallAction::Reject,
                protocol: FirewallProtocol::Tcp,
                port: Some(25),
                port_end: None,
                cidr: None,
                interface: None,
            }],
        }
    }

    #[test]
    fn renders_atomic_nftables_ruleset_preserving_kiri_control() {
        let script = render_nft_ruleset(&sample_fw(), 51820, DEFAULT_MTLS_CONTROL_PORT).unwrap();
        assert!(script.starts_with("table inet kiri_host\ndelete table inet kiri_host\ntable inet kiri_host {\n"));
        assert!(script.contains("type filter hook input priority 0; policy drop;"));
        assert!(script.contains("tcp dport 7443 accept comment \"kiri-mtls\""));
        assert!(script.contains("udp dport 51820 accept comment \"kiri-wireguard\""));
        assert!(script.contains("iifname \"wg0\" accept comment \"kiri-mesh\""));
        assert!(script.contains("iifname \"eth0\" ip saddr 0.0.0.0/0 tcp dport 443 accept comment \"https\""));
        assert!(script.contains("ip saddr 10.100.0.0/16 tcp dport 30000-32767 accept comment \"nodeports\""));
        assert!(script.contains("ip6 saddr fd00::/8 meta l4proto { icmp, icmpv6 } accept comment \"ipv6-ping\""));
        assert!(script.contains("tcp dport 25 reject comment \"block-smtp\""));
    }

    #[test]
    fn disabled_firewall_deletes_only_kiri_host_table() {
        let fw = HostFirewallConfig::default();
        let script = render_nft_ruleset(&fw, 51820, DEFAULT_MTLS_CONTROL_PORT).unwrap();
        assert_eq!(script, "table inet kiri_host\ndelete table inet kiri_host\n");
    }

    #[test]
    fn renders_iptables_restore_fallback_with_isolated_chains() {
        let ipt = render_iptables_restore(&sample_fw(), 51820, DEFAULT_MTLS_CONTROL_PORT).unwrap();
        assert!(ipt.contains(":KIRI_HOST_IN - [0:0]"));
        assert!(ipt.contains("-A KIRI_HOST_IN -p tcp --dport 7443 -j ACCEPT"));
        assert!(ipt.contains("-A KIRI_HOST_IN -i eth0 -s 0.0.0.0/0 -p tcp --dport 443 -j ACCEPT"));
        assert!(ipt.contains("-A KIRI_HOST_IN -s 10.100.0.0/16 -p tcp --dport 30000:32767 -j ACCEPT"));
        assert!(!ipt.contains("fd00::/8"), "IPv6 rule must be skipped in IPv4 iptables fallback");
        assert!(ipt.contains("-A KIRI_HOST_IN -j DROP"));
        assert!(ipt.contains("-A KIRI_HOST_OUT -p tcp --dport 25 -j REJECT"));
        assert!(ipt.contains("COMMIT"));
    }

    #[test]
    fn rejects_injection_in_interface_or_comment() {
        let mut fw = sample_fw();
        fw.ingress[0].interface = Some("eth0; drop".into());
        assert!(render_nft_ruleset(&fw, 51820, 7443).is_err());

        let mut fw2 = sample_fw();
        fw2.ingress[0].name = Some("bad\"quote".into());
        assert!(render_nft_ruleset(&fw2, 51820, 7443).is_err());
    }
}
