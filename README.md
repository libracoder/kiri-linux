# Kiri Linux

An immutable, API-driven Linux workload host written in Rust.

We borrowed the core philosophy from **Talos Linux** (read-only rootfs, zero SSH drift, declarative mTLS control API) and designed Kiri Linux to fix the biggest operational pain points teams hit in production:

- **Containers, KVM VMs, and Kubernetes as peers:** Run OCI containers, native KVM virtual machines (`kiri-vmm`), and optional Kubernetes from one declarative config without KubeVirt overhead.
- **Open OCI image distribution:** OS releases, kernels, and system extensions are standard signed OCI images on GHCR, `kiri-registry`, or any private registry. No locked-down Image Factory.
- **Heartbeat-gated A/B rollback:** Upgrades write to an inactive read-only `erofs` slot. If a new image or network change fails to re-establish its control-plane heartbeat before the watchdog expires, the node automatically rolls back to the last healthy slot.
- **Ephemeral break-glass debugging:** No persistent SSH, plus optional cryptographically signed, time-boxed, audited debug sessions for 3 AM emergencies.
- **Typed, diffable config:** Schema-validated `kiri.node/v1` TOML with server-side dry-run and semantic diffs before apply.
- **Native desktop UX:** Managed directly over mTLS in Kiri Deck, with optional Kiri Cloud + WireGuard mesh for teams and NAT-behind fleets.

See [DESIGN.md](DESIGN.md) for the full technical design and virtio-first roadmap.

## Workspace layout

| Crate | Purpose |
|---|---|
| `crates/kiri-node-config` | Versioned `kiri.node/v1` schema, validation, semantic diff engine, and secret redaction |
| `crates/kiri-node-proto` | Transport-agnostic framed control protocol (Unix / vsock / mTLS) |
| `crates/kiri-initd` | Rust PID 1 / node daemon: declarative reconciler, A/B rollback state machine, and API server |
| `crates/kiri-node-ctl` | `kiri-node` CLI for validating, diffing, inspecting, and applying node configs |

## Quick start

```sh
cargo test

# Validate the sample node config
cargo run --bin kiri-node -- config validate examples/edge-node.toml

# Run the local node daemon over a Unix socket (dev mode)
cargo run --bin kiri-initd -- --config examples/edge-node.toml --socket /tmp/kiri-node.sock

# Inspect status and dry-run apply from another terminal
cargo run --bin kiri-node -- status --socket /tmp/kiri-node.sock
cargo run --bin kiri-node -- apply --socket /tmp/kiri-node.sock examples/edge-node.toml --dry-run
```

## License

Apache-2.0. See [LICENSE](LICENSE).
