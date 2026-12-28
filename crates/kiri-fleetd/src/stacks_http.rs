//! HTTP route handlers for Kiri Stacks (`/api/v1/stacks*`, `/api/v1/stack-nodes*`,
//! `/api/v1/stack-routes`, `/api/v1/secrets*`, and machine-authenticated `/v1/stacks/worker/sync`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use crate::http::{HttpRequest, HttpResponse, parse_query_params};
use crate::stacks::{
    ComposeInput, PutSecretRequest, StackDeployRequest, StackRollbackRequest, StackScaleRequest,
    WorkerSyncRequest,
};
use crate::state::{FleetStore, Principal, TeamRole};

fn resolve_body_or_header_key(body_key: Option<String>, req: &HttpRequest) -> Option<String> {
    if let Some(k) = body_key
        && !k.trim().is_empty()
    {
        return Some(k.trim().to_owned());
    }
    req.headers
        .get("idempotency-key")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Handles authenticated `/api/v1/*` routes belonging to Kiri Stacks.
/// Returns `Some(HttpResponse)` if the route was handled, or `None` to fall through.
pub(crate) fn dispatch_stacks_admin(
    store: &FleetStore,
    req: &HttpRequest,
    segs: &[&str],
    principal: &Principal,
) -> Option<HttpResponse> {
    let actor = principal.name.as_str();
    match (req.method.as_str(), segs) {
        ("GET", ["stacks"]) => Some(HttpResponse::json(200, &store.stacks_list())),
        ("POST", ["stacks"]) => {
            let mut body: StackDeployRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return Some(HttpResponse::error(
                        400,
                        format!("invalid stack deploy payload: {e}"),
                    ));
                }
            };
            body.idempotency_key = resolve_body_or_header_key(body.idempotency_key, req);
            Some(match store.stacks_deploy(actor, body) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            })
        }
        ("POST", ["stacks", "plan"]) => {
            let body: ComposeInput = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return Some(HttpResponse::error(
                        400,
                        format!("invalid stack plan payload: {e}"),
                    ));
                }
            };
            Some(HttpResponse::json(200, &store.stacks_plan(body)))
        }
        ("POST", ["stacks", "migrate"]) => {
            let body: ComposeInput = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return Some(HttpResponse::error(
                        400,
                        format!("invalid stack migrate payload: {e}"),
                    ));
                }
            };
            Some(HttpResponse::json(200, &store.stacks_migrate(body)))
        }
        ("GET", ["stacks", name]) => {
            let include_secret_digests = principal.role >= TeamRole::Operator;
            Some(match store.stack_detail(name, include_secret_digests) {
                Some(detail) => HttpResponse::json(200, &detail),
                None => HttpResponse::error(404, format!("stack {name:?} not found")),
            })
        }
        ("POST", ["stacks", name, "scale"]) => {
            let body: StackScaleRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return Some(HttpResponse::error(
                        400,
                        format!("invalid scale payload: {e}"),
                    ));
                }
            };
            let idempotency_key = resolve_body_or_header_key(body.idempotency_key, req);
            Some(
                match store.stacks_scale(actor, name, &body.service, body.replicas, idempotency_key)
                {
                    Ok(resp) => HttpResponse::json(200, &resp),
                    Err((s, m)) => HttpResponse::error(s, m),
                },
            )
        }
        ("POST", ["stacks", name, "rollback"]) => {
            let body: StackRollbackRequest = if req.body.is_empty() {
                StackRollbackRequest::default()
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return Some(HttpResponse::error(
                            400,
                            format!("invalid rollback payload: {e}"),
                        ));
                    }
                }
            };
            let idempotency_key = resolve_body_or_header_key(body.idempotency_key, req);
            Some(
                match store.stacks_rollback(actor, name, body.target_revision, idempotency_key) {
                    Ok(resp) => HttpResponse::json(200, &resp),
                    Err((s, m)) => HttpResponse::error(s, m),
                },
            )
        }
        ("DELETE", ["stacks", name]) => {
            let qparams = parse_query_params(&req.query);
            let query_key = qparams
                .get("idempotency_key")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let idempotency_key = resolve_body_or_header_key(query_key, req);
            Some(match store.stacks_remove(actor, name, idempotency_key) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            })
        }
        ("GET", ["stack-nodes"]) => Some(HttpResponse::json(200, &store.stacks_nodes())),
        ("POST", ["stack-nodes", node_id, "cordon"]) => {
            Some(match store.stacks_set_node_cordon(actor, node_id, true) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            })
        }
        ("POST", ["stack-nodes", node_id, "uncordon"]) => {
            Some(match store.stacks_set_node_cordon(actor, node_id, false) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            })
        }
        ("POST", ["stack-nodes", node_id, "fence"]) => {
            Some(match store.stacks_confirm_node_fenced(actor, node_id) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            })
        }
        ("GET", ["stack-routes"]) => Some(HttpResponse::json(200, &store.stacks_routes())),
        ("GET", ["secrets"]) => {
            let include_digest = principal.role >= TeamRole::Operator;
            Some(HttpResponse::json(
                200,
                &store.stacks_list_secrets(include_digest),
            ))
        }
        ("PUT", ["secrets", name]) => {
            let body: PutSecretRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return Some(HttpResponse::error(
                        400,
                        format!("invalid secret payload: {e}"),
                    ));
                }
            };
            let bytes = match (body.value, body.value_b64) {
                (Some(_), Some(_)) => {
                    return Some(HttpResponse::error(
                        400,
                        "provide either `value` or `value_b64`, not both",
                    ));
                }
                (Some(s), None) => s.into_bytes(),
                (None, Some(b64)) => match B64.decode(b64.trim()) {
                    Ok(b) => b,
                    Err(e) => {
                        return Some(HttpResponse::error(
                            400,
                            format!("invalid base64 in `value_b64`: {e}"),
                        ));
                    }
                },
                (None, None) => {
                    return Some(HttpResponse::error(
                        400,
                        "secret payload requires `value` or `value_b64`",
                    ));
                }
            };
            Some(match store.stacks_put_secret(actor, name, &bytes) {
                Ok(meta) => HttpResponse::json(200, &meta),
                Err((s, m)) => HttpResponse::error(s, m),
            })
        }
        ("DELETE", ["secrets", name]) => Some(match store.stacks_delete_secret(actor, name) {
            Ok(()) => HttpResponse::json(200, &serde_json::json!({ "ok": true })),
            Err((s, m)) => HttpResponse::error(s, m),
        }),
        _ => None,
    }
}

/// Machine-authenticated worker sync route (`POST /v1/stacks/worker/sync`).
pub(crate) fn dispatch_stacks_worker_sync(
    store: &FleetStore,
    req: &HttpRequest,
    bearer: Option<&str>,
) -> HttpResponse {
    if req.method != "POST" {
        return HttpResponse::error(405, "method not allowed");
    }
    let Some(machine_id) = req
        .headers
        .get("x-kiri-machine-id")
        .or_else(|| req.headers.get("x-machine-id"))
    else {
        return HttpResponse::error(401, "missing X-Kiri-Machine-Id header");
    };
    let Some(token) = bearer else {
        return HttpResponse::error(401, "missing Bearer machine token");
    };
    if !store.verify_machine_credentials(machine_id, token) {
        return HttpResponse::error(401, "unauthorized: invalid machine credentials");
    }
    // Only approved, non-revoked machines may participate in Kiri Stacks scheduling or receive secrets.
    if !store.is_machine_approved_active(machine_id) {
        return HttpResponse::error(
            403,
            "forbidden: machine must be approved and active to sync Kiri Stacks",
        );
    }

    let body: WorkerSyncRequest = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => {
            return HttpResponse::error(400, format!("invalid worker sync payload: {e}"));
        }
    };
    match store.stacks_worker_sync(machine_id, body) {
        Ok(resp) => HttpResponse::json(200, &resp),
        Err((s, m)) => HttpResponse::error(s, m),
    }
}
