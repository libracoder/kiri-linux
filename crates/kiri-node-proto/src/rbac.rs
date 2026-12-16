//! Role model for mTLS control clients.
//!
//! A client's role comes from its certificate (see `tls::extract_client_role`), and `kiri-initd`
//! checks it with [`ClientRole::permits`] before running a request. Authorization is deny by
//! default: an operation that no table entry grants is refused.

use crate::Request;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Role carried by a client certificate. Declaration order is not a permission hierarchy; use
/// [`ClientRole::permits_op`] to decide access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientRole {
    /// Read-only: status, config, config diffs, logs and the audit trail.
    Viewer,
    /// Everything a viewer can do, plus mutating configuration and upgrades.
    Operator,
    /// Everything a viewer can do, plus emergency break-glass debug sessions.
    BreakGlass,
    /// Full access, including the operator and break-glass operations and privileged actions.
    Admin,
}

/// Operations every role may run.
const READ_OPS: &[&str] = &["get-status", "get-config", "diff-config", "get-logs", "get-audit-log", "etcd-list-snapshots"];
/// Operations that change node configuration or software (operator and admin).
const OPERATOR_OPS: &[&str] = &["apply-config", "confirm-transaction", "stage-upgrade", "etcd-snapshot"];
/// Operations that open an emergency debug session (break-glass and admin).
const BREAK_GLASS_OPS: &[&str] = &["open-break-glass", "exec-break-glass"];
/// Privileged operations (admin only).
const ADMIN_OPS: &[&str] = &["rotate-certs", "get-kubeconfig", "reboot", "rollback", "etcd-restore", "etcd-remove-member"];

impl ClientRole {
    /// Every role, in declaration order.
    pub const ALL: [Self; 4] = [Self::Viewer, Self::Operator, Self::BreakGlass, Self::Admin];

    /// The role's name as used in certificate file names and the `kiri-role:` subject tag.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::BreakGlass => "break-glass",
            Self::Admin => "admin",
        }
    }

    /// Parses a role name exactly as [`ClientRole::as_str`] produces it. Matching is case-sensitive.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "break-glass" => Some(Self::BreakGlass),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Whether this role may run `req`.
    pub fn permits(self, req: &Request) -> bool {
        self.permits_op(op_name(req))
    }

    /// Whether this role may run the operation named `op_name` (kebab-case, as in the wire `op` tag).
    /// Unknown names are refused for every role, including admin.
    pub fn permits_op(self, op_name: &str) -> bool {
        if READ_OPS.contains(&op_name) {
            return true;
        }
        match self {
            Self::Viewer => false,
            Self::Operator => OPERATOR_OPS.contains(&op_name),
            Self::BreakGlass => BREAK_GLASS_OPS.contains(&op_name),
            Self::Admin => {
                OPERATOR_OPS.contains(&op_name) || BREAK_GLASS_OPS.contains(&op_name) || ADMIN_OPS.contains(&op_name)
            }
        }
    }
}

impl fmt::Display for ClientRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The wire operation name of a request (the serde `op` tag), as used by [`ClientRole::permits_op`].
pub fn op_name(req: &Request) -> &'static str {
    match req {
        Request::GetStatus => "get-status",
        Request::GetConfig => "get-config",
        Request::DiffConfig { .. } => "diff-config",
        Request::ApplyConfig { .. } => "apply-config",
        Request::ConfirmTransaction => "confirm-transaction",
        Request::StageUpgrade { .. } => "stage-upgrade",
        Request::OpenBreakGlass { .. } => "open-break-glass",
        Request::ExecBreakGlass { .. } => "exec-break-glass",
        Request::GetAuditLog { .. } => "get-audit-log",
        Request::GetLogs { .. } => "get-logs",
        Request::RotateCerts { .. } => "rotate-certs",
        Request::GetKubeconfig => "get-kubeconfig",
        Request::Rollback => "rollback",
        Request::Reboot => "reboot",
        Request::EtcdSnapshot { .. } => "etcd-snapshot",
        Request::EtcdListSnapshots => "etcd-list-snapshots",
        Request::EtcdRestore { .. } => "etcd-restore",
        Request::EtcdRemoveMember { .. } => "etcd-remove-member",
    }
}

/// Describes which roles may run `req`, for error messages sent back to the client.
pub fn required_role_description(req: &Request) -> &'static str {
    let op = op_name(req);
    if READ_OPS.contains(&op) {
        "any role"
    } else if OPERATOR_OPS.contains(&op) {
        "operator or admin"
    } else if BREAK_GLASS_OPS.contains(&op) {
        "break-glass or admin"
    } else {
        "admin"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame, write_frame};
    use kiri_node_config::NodeConfig;

    /// A minimal valid node config; optional sections take their serde defaults.
    fn sample_config() -> NodeConfig {
        serde_json::from_value(serde_json::json!({
            "schema": "kiri.node/v1",
            "node": { "hostname": "kiri-node-01", "image": "ghcr.io/kiri/linux:0.2.0" }
        }))
        .expect("minimal config parses")
    }

    /// One sample of every `Request` variant, with the operation name it must map to.
    fn samples() -> Vec<(Request, &'static str)> {
        vec![
            (Request::GetStatus, "get-status"),
            (Request::GetConfig, "get-config"),
            (Request::DiffConfig { desired: sample_config() }, "diff-config"),
            (Request::ApplyConfig { desired: sample_config(), dry_run: false }, "apply-config"),
            (Request::ConfirmTransaction, "confirm-transaction"),
            (Request::StageUpgrade { oci_ref: "ghcr.io/kiri/linux:0.2.0".into() }, "stage-upgrade"),
            (Request::OpenBreakGlass { ttl_secs: 60, reason: "incident".into() }, "open-break-glass"),
            (Request::ExecBreakGlass { session_id: "s1".into(), command: vec!["ls".into()] }, "exec-break-glass"),
            (Request::GetAuditLog { tail: 10 }, "get-audit-log"),
            (Request::GetLogs { name: "kubelet".into(), tail: 10 }, "get-logs"),
            (
                Request::RotateCerts {
                    ca_cert_pem: None,
                    node_cert_pem: "cert".into(),
                    node_key_pem: "key".into(),
                },
                "rotate-certs",
            ),
            (Request::GetKubeconfig, "get-kubeconfig"),
            (Request::Rollback, "rollback"),
            (Request::Reboot, "reboot"),
            (Request::EtcdSnapshot { name: Some("daily".into()) }, "etcd-snapshot"),
            (Request::EtcdListSnapshots, "etcd-list-snapshots"),
            (Request::EtcdRestore { snapshot: "daily".into() }, "etcd-restore"),
            (Request::EtcdRemoveMember { node_name: "cp-2".into() }, "etcd-remove-member"),
        ]
    }

    /// Explicit access grid: one row per request, columns are viewer, operator, break-glass, admin.
    fn grid() -> Vec<(&'static str, [bool; 4])> {
        vec![
            ("get-status", [true, true, true, true]),
            ("get-config", [true, true, true, true]),
            ("diff-config", [true, true, true, true]),
            ("get-logs", [true, true, true, true]),
            ("get-audit-log", [true, true, true, true]),
            ("apply-config", [false, true, false, true]),
            ("confirm-transaction", [false, true, false, true]),
            ("stage-upgrade", [false, true, false, true]),
            ("open-break-glass", [false, false, true, true]),
            ("exec-break-glass", [false, false, true, true]),
            ("rotate-certs", [false, false, false, true]),
            ("get-kubeconfig", [false, false, false, true]),
            ("rollback", [false, false, false, true]),
            ("reboot", [false, false, false, true]),
            ("etcd-list-snapshots", [true, true, true, true]),
            ("etcd-snapshot", [false, true, false, true]),
            ("etcd-restore", [false, false, false, true]),
            ("etcd-remove-member", [false, false, false, true]),
        ]
    }

    #[test]
    fn every_request_variant_maps_to_its_wire_op_name() {
        for (req, expected) in samples() {
            assert_eq!(op_name(&req), expected);
            let json = serde_json::to_value(&req).unwrap();
            assert_eq!(json["op"], expected, "serde tag must equal op_name for {req:?}");
        }
    }

    #[test]
    fn every_role_request_combination_matches_the_grid() {
        let grid = grid();
        for (req, op) in samples() {
            let row = grid.iter().find(|(name, _)| *name == op).expect("grid covers every request");
            for (idx, role) in ClientRole::ALL.iter().enumerate() {
                assert_eq!(role.permits(&req), row.1[idx], "{role} on {op}");
                assert_eq!(role.permits(&req), role.permits_op(op), "permits and permits_op disagree for {role} on {op}");
            }
        }
    }

    #[test]
    fn viewer_is_read_only() {
        for (req, op) in samples() {
            let read = matches!(
                op,
                "get-status" | "get-config" | "diff-config" | "get-logs" | "get-audit-log" | "etcd-list-snapshots"
            );
            assert_eq!(ClientRole::Viewer.permits(&req), read, "viewer on {op}");
        }
    }

    #[test]
    fn operator_has_viewer_rights_plus_config_and_upgrades_only() {
        assert!(ClientRole::Operator.permits(&Request::ApplyConfig { desired: sample_config(), dry_run: true }));
        assert!(ClientRole::Operator.permits(&Request::ConfirmTransaction));
        assert!(ClientRole::Operator.permits(&Request::StageUpgrade { oci_ref: "x".into() }));
        assert!(!ClientRole::Operator.permits(&Request::OpenBreakGlass { ttl_secs: 1, reason: "r".into() }));
        assert!(!ClientRole::Operator.permits(&Request::ExecBreakGlass { session_id: "s".into(), command: vec![] }));
    }

    #[test]
    fn break_glass_has_viewer_rights_plus_debug_sessions_only() {
        assert!(ClientRole::BreakGlass.permits(&Request::OpenBreakGlass { ttl_secs: 1, reason: "r".into() }));
        assert!(ClientRole::BreakGlass.permits(&Request::ExecBreakGlass { session_id: "s".into(), command: vec![] }));
        assert!(!ClientRole::BreakGlass.permits(&Request::ApplyConfig { desired: sample_config(), dry_run: false }));
        assert!(!ClientRole::BreakGlass.permits(&Request::StageUpgrade { oci_ref: "x".into() }));
        assert!(!ClientRole::BreakGlass.permits(&Request::ConfirmTransaction));
    }

    #[test]
    fn admin_permits_every_known_operation() {
        for (req, op) in samples() {
            assert!(ClientRole::Admin.permits(&req), "admin on {op}");
        }
        for op in ADMIN_OPS.iter().chain(OPERATOR_OPS).chain(BREAK_GLASS_OPS).chain(READ_OPS) {
            assert!(ClientRole::Admin.permits_op(op), "admin on {op}");
        }
    }

    #[test]
    fn privileged_ops_are_admin_only() {
        for op in ["rotate-certs", "get-kubeconfig", "reboot", "rollback"] {
            assert!(!ClientRole::Viewer.permits_op(op), "viewer on {op}");
            assert!(!ClientRole::Operator.permits_op(op), "operator on {op}");
            assert!(!ClientRole::BreakGlass.permits_op(op), "break-glass on {op}");
            assert!(ClientRole::Admin.permits_op(op), "admin on {op}");
        }
    }

    #[test]
    fn permits_op_matches_the_grid_for_named_operations() {
        for (op, allowed) in grid() {
            for (idx, role) in ClientRole::ALL.iter().enumerate() {
                assert_eq!(role.permits_op(op), allowed[idx], "{role} on {op}");
            }
        }
    }

    #[test]
    fn unknown_operation_names_are_refused_for_every_role() {
        for op in ["", "bogus", "GET-STATUS", "get_status", "rotate-certs ", "shutdown"] {
            for role in ClientRole::ALL {
                assert!(!role.permits_op(op), "{role} must not run unknown op {op:?}");
            }
        }
    }

    #[test]
    fn role_names_round_trip() {
        for role in ClientRole::ALL {
            assert_eq!(ClientRole::parse(role.as_str()), Some(role));
            assert_eq!(role.to_string(), role.as_str());
        }
        assert_eq!(ClientRole::Viewer.as_str(), "viewer");
        assert_eq!(ClientRole::Operator.as_str(), "operator");
        assert_eq!(ClientRole::BreakGlass.as_str(), "break-glass");
        assert_eq!(ClientRole::Admin.as_str(), "admin");
    }

    #[test]
    fn role_parsing_is_strict() {
        for bad in ["", "Admin", "ADMIN", "break_glass", "breakglass", "kiri-role:admin", " admin", "root"] {
            assert_eq!(ClientRole::parse(bad), None, "{bad:?} must not parse");
        }
    }

    #[test]
    fn role_serializes_in_kebab_case() {
        assert_eq!(serde_json::to_string(&ClientRole::BreakGlass).unwrap(), "\"break-glass\"");
        assert_eq!(serde_json::to_string(&ClientRole::Viewer).unwrap(), "\"viewer\"");
        let back: ClientRole = serde_json::from_str("\"break-glass\"").unwrap();
        assert_eq!(back, ClientRole::BreakGlass);
    }

    #[test]
    fn required_role_descriptions_match_the_grid() {
        for (req, op) in samples() {
            let expected = match op {
                "get-status" | "get-config" | "diff-config" | "get-logs" | "get-audit-log" | "etcd-list-snapshots" => "any role",
                "apply-config" | "confirm-transaction" | "stage-upgrade" | "etcd-snapshot" => "operator or admin",
                "open-break-glass" | "exec-break-glass" => "break-glass or admin",
                _ => "admin",
            };
            assert_eq!(required_role_description(&req), expected, "{op}");
        }
    }

    #[test]
    fn role_survives_the_wire_frame_codec() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &Request::ExecBreakGlass { session_id: "s".into(), command: vec!["id".into()] }).unwrap();
        let req: Request = read_frame(&mut std::io::Cursor::new(buf)).unwrap();
        assert!(ClientRole::BreakGlass.permits(&req));
        assert!(!ClientRole::Viewer.permits(&req));
    }
}
