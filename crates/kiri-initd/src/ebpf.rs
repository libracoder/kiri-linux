//! Pillar 5: eBPF `cgroup_skb` firewall and live per-container traffic telemetry.
//!
//! Two layers live in this file:
//!
//! - A portable eBPF instruction encoder ([`BpfInsn`] and [`build_cgroup_skb_prog`]). It compiles
//!   on every platform, so the instruction stream is unit-tested on macOS as well as on Linux.
//! - Linux-only `bpf(2)` wrappers ([`CgroupEbpfGuard`]) that create the statistics array map,
//!   load both programs with the kernel verifier log attached, and attach them to a container
//!   cgroup with `BPF_F_ALLOW_MULTI`.
//!
//! The programs stay inside the verifier-friendly subset of eBPF: every map lookup is followed by
//! a null check, each counter is a plain 64-bit load, add, store, jumps only go forward, and all
//! stack accesses fall inside the 512-byte frame.
#![allow(dead_code)]

use kiri_node_config::ContainerNetworkPolicy;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------------------------
// Kernel ABI constants (linux/bpf.h, linux/bpf_common.h)
// ---------------------------------------------------------------------------------------------

const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_MAP_GET_NEXT_KEY: u32 = 4;
const BPF_PROG_LOAD: u32 = 5;
const BPF_PROG_ATTACH: u32 = 8;
const BPF_PROG_DETACH: u32 = 9;

const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
pub const BPF_CGROUP_INET_INGRESS: u32 = 0;
pub const BPF_CGROUP_INET_EGRESS: u32 = 1;
pub const BPF_F_ALLOW_MULTI: u32 = 2;
const BPF_ANY: u64 = 0;

const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_MAP_UPDATE_ELEM: i32 = 2;
const BPF_FUNC_SKB_LOAD_BYTES: i32 = 26;

/// Direction tag stored in [`FlowKey::direction`] for ingress packets.
pub const FLOW_DIR_INGRESS: u8 = 0;
/// Direction tag stored in [`FlowKey::direction`] for egress packets.
pub const FLOW_DIR_EGRESS: u8 = 1;
/// Maximum number of concurrent 5-tuple entries in the eBPF flow hash map.
pub const FLOW_MAP_MAX_ENTRIES: u32 = 4096;

// Instruction classes, sizes, modes and operations (linux/bpf_common.h).
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;

const BPF_W: u8 = 0x00;
const BPF_H: u8 = 0x08;
const BPF_B: u8 = 0x10;
const BPF_DW: u8 = 0x18;

const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;

const BPF_ADD: u8 = 0x00;
const BPF_AND: u8 = 0x50;
const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JNE: u8 = 0x50;
const BPF_MOV: u8 = 0xb0;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R6: u8 = 6;
const R7: u8 = 7;
const R8: u8 = 8;
const R9: u8 = 9;
const R10: u8 = 10;

/// Size of the eBPF stack frame in bytes (the kernel limit).
const STACK_BYTES: i16 = 512;

/// Map slot layout shared by the programs and the userspace reader.
pub const SLOT_RX_PACKETS: u32 = 0;
pub const SLOT_RX_BYTES: u32 = 1;
pub const SLOT_TX_PACKETS: u32 = 2;
pub const SLOT_TX_BYTES: u32 = 3;
pub const SLOT_DROPPED: u32 = 4;
pub const SLOT_POLICY_FLAGS: u32 = 5;
/// Number of array entries in the statistics map.
pub const MAP_ENTRIES: u32 = 6;

/// Size of the verifier log buffer passed to `BPF_PROG_LOAD`.
const LOG_BUF_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------------------------
// Instruction encoding
// ---------------------------------------------------------------------------------------------

/// One eBPF instruction, byte-compatible with the kernel's `struct bpf_insn`.
///
/// `regs` packs the two register numbers as `(src << 4) | (dst & 0x0f)`, which is the little-endian
/// bit layout used by both aarch64 and x86_64.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (src << 4) | (dst & 0x0f),
            off,
            imm,
        }
    }

    pub const fn dst(self) -> u8 {
        self.regs & 0x0f
    }

    pub const fn src(self) -> u8 {
        self.regs >> 4
    }

    /// Serializes the instruction exactly as the kernel reads it on little-endian hosts.
    pub fn to_bytes(self) -> [u8; 8] {
        let off = self.off.to_le_bytes();
        let imm = self.imm.to_le_bytes();
        [self.code, self.regs, off[0], off[1], imm[0], imm[1], imm[2], imm[3]]
    }
}

fn mov64_reg(dst: u8, src: u8) -> BpfInsn {
    BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0)
}

fn add64_imm(dst: u8, imm: i32) -> BpfInsn {
    BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm)
}

fn add64_reg(dst: u8, src: u8) -> BpfInsn {
    BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, dst, src, 0, 0)
}

fn and64_imm(dst: u8, imm: i32) -> BpfInsn {
    BpfInsn::new(BPF_ALU64 | BPF_AND | BPF_K, dst, 0, 0, imm)
}

fn mov64_imm(dst: u8, imm: i32) -> BpfInsn {
    BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm)
}

/// `dst = *(size *)(src + off)`
fn ldx(size: u8, dst: u8, src: u8, off: i16) -> BpfInsn {
    BpfInsn::new(BPF_LDX | size | BPF_MEM, dst, src, off, 0)
}

/// `*(size *)(dst + off) = src`
fn stx(size: u8, dst: u8, src: u8, off: i16) -> BpfInsn {
    BpfInsn::new(BPF_STX | size | BPF_MEM, dst, src, off, 0)
}

/// `*(size *)(dst + off) = imm`
fn st_imm(size: u8, dst: u8, off: i16, imm: i32) -> BpfInsn {
    BpfInsn::new(BPF_ST | size | BPF_MEM, dst, 0, off, imm)
}

fn call(helper: i32) -> BpfInsn {
    BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, helper)
}

fn exit() -> BpfInsn {
    BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
}

// ---------------------------------------------------------------------------------------------
// Program builder
// ---------------------------------------------------------------------------------------------

/// Traffic direction a program observes. Each direction owns one packet and one byte slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Ingress,
    Egress,
}

impl Direction {
    pub const fn packet_slot(self) -> u32 {
        match self {
            Self::Ingress => SLOT_RX_PACKETS,
            Self::Egress => SLOT_TX_PACKETS,
        }
    }

    pub const fn bytes_slot(self) -> u32 {
        self.packet_slot() + 1
    }

    pub const fn attach_type(self) -> u32 {
        match self {
            Self::Ingress => BPF_CGROUP_INET_INGRESS,
            Self::Egress => BPF_CGROUP_INET_EGRESS,
        }
    }
}

/// Small assembler with symbolic forward labels, so jump offsets are never computed by hand.
#[derive(Default)]
struct Asm {
    insns: Vec<BpfInsn>,
    labels: Vec<(&'static str, usize)>,
    fixups: Vec<(usize, &'static str)>,
}

impl Asm {
    fn emit(&mut self, insn: BpfInsn) {
        self.insns.push(insn);
    }

    /// Emits the two-slot `LD_IMM64` that loads a map file descriptor into `dst`.
    fn emit_map_fd(&mut self, dst: u8, map_fd: i32) {
        self.emit(BpfInsn::new(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, map_fd));
        self.emit(BpfInsn::new(0, 0, 0, 0, 0));
    }

    fn label(&mut self, name: &'static str) {
        self.labels.push((name, self.insns.len()));
    }

    /// Emits `if reg == 0 goto label`.
    fn jump_if_zero(&mut self, reg: u8, label: &'static str) {
        self.jump_if_eq(reg, 0, label);
    }

    /// Emits `if reg == imm goto label`.
    fn jump_if_eq(&mut self, reg: u8, imm: i32, label: &'static str) {
        self.fixups.push((self.insns.len(), label));
        self.emit(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, reg, 0, 0, imm));
    }

    /// Emits `if reg != imm goto label`.
    fn jump_if_ne(&mut self, reg: u8, imm: i32, label: &'static str) {
        self.fixups.push((self.insns.len(), label));
        self.emit(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, reg, 0, 0, imm));
    }

    /// Emits an unconditional forward jump `goto label`.
    fn jump_always(&mut self, label: &'static str) {
        self.fixups.push((self.insns.len(), label));
        self.emit(BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, 0, 0));
    }

    /// Emits `r0 = map[slot]` followed by the mandatory null check that jumps to `on_null`.
    fn lookup_slot(&mut self, map_fd: i32, slot: u32, on_null: &'static str) {
        let key = i32::try_from(slot).expect("map slot fits in i32");
        self.emit(st_imm(BPF_W, R10, -4, key));
        self.emit_map_fd(R1, map_fd);
        self.emit(mov64_reg(R2, R10));
        self.emit(add64_imm(R2, -4));
        self.emit(call(BPF_FUNC_MAP_LOOKUP_ELEM));
        self.jump_if_zero(R0, on_null);
    }

    /// Resolves forward labels and returns the finished instruction stream.
    fn finish(mut self) -> Vec<BpfInsn> {
        for (at, name) in self.fixups {
            let target = self
                .labels
                .iter()
                .find(|(label, _)| *label == name)
                .map(|(_, pos)| *pos)
                .expect("every jump label is defined");
            let off = target as i64 - (at as i64 + 1);
            self.insns[at].off = i16::try_from(off).expect("forward jump fits in i16");
        }
        self.insns
    }
}

/// Builds one `BPF_PROG_TYPE_CGROUP_SKB` program for `direction`.
///
/// The program counts the packet and its `skb->len` into the direction's slots, then applies the
/// verdict: `1` (allow) or `0` (drop). A drop also increments `SLOT_DROPPED`. A null map lookup
/// never changes the verdict; it only skips that counter update, so telemetry cannot break traffic
/// and the enforced policy still applies.
///
/// Register use: `r6` keeps the context, `r7` keeps `skb->len` across helper calls, and `r8` is a
/// scratch register for the 64-bit read-modify-write.
pub fn build_cgroup_skb_prog(map_fd: i32, direction: Direction, allow_direction: bool) -> Vec<BpfInsn> {
    let mut asm = Asm::default();

    asm.emit(mov64_reg(R6, R1)); // r6 = skb
    asm.emit(ldx(BPF_W, R7, R6, 0)); // r7 = skb->len (u32 at offset 0)

    // Packet counter: *(u64 *)map[packet_slot] += 1
    asm.lookup_slot(map_fd, direction.packet_slot(), "policy");
    asm.emit(ldx(BPF_DW, R8, R0, 0));
    asm.emit(add64_imm(R8, 1));
    asm.emit(stx(BPF_DW, R0, R8, 0));

    // Byte counter: *(u64 *)map[bytes_slot] += skb->len
    asm.lookup_slot(map_fd, direction.bytes_slot(), "policy");
    asm.emit(ldx(BPF_DW, R8, R0, 0));
    asm.emit(add64_reg(R8, R7));
    asm.emit(stx(BPF_DW, R0, R8, 0));

    // Verdict.
    asm.label("policy");
    if allow_direction {
        asm.emit(mov64_imm(R0, 1)); // ALLOW
        asm.emit(exit());
    } else {
        // Drop counter: *(u64 *)map[SLOT_DROPPED] += 1
        asm.lookup_slot(map_fd, SLOT_DROPPED, "deny");
        asm.emit(ldx(BPF_DW, R8, R0, 0));
        asm.emit(add64_imm(R8, 1));
        asm.emit(stx(BPF_DW, R0, R8, 0));
        asm.label("deny");
        asm.emit(mov64_imm(R0, 0)); // DROP
        asm.emit(exit());
    }

    asm.finish()
}

// ---------------------------------------------------------------------------------------------
// Zero-instrumentation L4 cgroup flow tracker (observation-only, always returns 1 / ALLOW)
// ---------------------------------------------------------------------------------------------

/// 5-tuple + direction key shared between the eBPF flow hash map and userspace.
///
/// `src_ip`, `dst_ip`, `src_port`, and `dst_port` store raw packet header bytes in network byte
/// order. Use [`FlowKey::src_ipv4`], [`FlowKey::dst_ipv4`], [`FlowKey::src_port_host`], and
/// [`FlowKey::dst_port_host`] to read them in host form.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub direction: u8,
    pub _pad: u16,
}

impl FlowKey {
    pub fn src_ipv4(self) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(self.src_ip.to_ne_bytes())
    }

    pub fn dst_ipv4(self) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(self.dst_ip.to_ne_bytes())
    }

    pub fn src_port_host(self) -> u16 {
        u16::from_be(self.src_port)
    }

    pub fn dst_port_host(self) -> u16 {
        u16::from_be(self.dst_port)
    }
}

/// Per-flow packet and byte counters stored in the `BPF_MAP_TYPE_HASH` flow map.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlowValue {
    pub packets: u64,
    pub bytes: u64,
    pub dropped: u64,
}

/// Builds a verifier-safe `BPF_PROG_TYPE_CGROUP_SKB` flow observation program for `direction`.
///
/// The program reads the 20-byte IPv4 header via `bpf_skb_load_bytes` (helper 26) starting at
/// offset 0 (L3 header in `cgroup_skb`), optionally loads the 4-byte TCP/UDP port pair at offset
/// 20 when `ihl == 5`, builds a zero-padded [`FlowKey`] on the stack, updates or inserts the
/// corresponding [`FlowValue`] in `flow_map_fd`, and unconditionally returns `1` (ALLOW).
///
/// Stack frame layout (64 bytes total, well within the 512-byte kernel limit):
/// - `[r10 - 64 .. r10 - 44)`: 20-byte IPv4 header buffer (`ver_ihl` at -64, `proto` at -55,
///   `src_ip` at -52, `dst_ip` at -48)
/// - `[r10 - 44 .. r10 - 40)`: 4-byte L4 ports buffer (`src_port` at -44, `dst_port` at -42)
/// - `[r10 - 40 .. r10 - 16)`: 24-byte initial [`FlowValue`] for map insertion
/// - `[r10 - 16 .. r10)`: 16-byte [`FlowKey`]
pub fn build_cgroup_flow_tracker_prog(flow_map_fd: i32, direction: u8) -> Vec<BpfInsn> {
    let mut asm = Asm::default();

    // Save skb context in r6 and skb->len (u32 at offset 0 of struct __sk_buff) in r7.
    asm.emit(mov64_reg(R6, R1));
    asm.emit(ldx(BPF_W, R7, R6, 0));

    // Read 20-byte IPv4 header: bpf_skb_load_bytes(skb, 0, r10 - 64, 20).
    asm.emit(mov64_reg(R1, R6));
    asm.emit(mov64_imm(R2, 0));
    asm.emit(mov64_reg(R3, R10));
    asm.emit(add64_imm(R3, -64));
    asm.emit(mov64_imm(R4, 20));
    asm.emit(call(BPF_FUNC_SKB_LOAD_BYTES));
    asm.jump_if_ne(R0, 0, "allow");

    // Verify IPv4 version nibble: (ver_ihl & 0xf0) == 0x40.
    asm.emit(ldx(BPF_B, R8, R10, -64));
    asm.emit(mov64_reg(R9, R8));
    asm.emit(and64_imm(R8, 0xf0));
    asm.jump_if_ne(R8, 0x40, "allow");

    // Zero-initialize the 16-byte FlowKey at [r10 - 16 .. r10) so padding and ports start at 0.
    asm.emit(st_imm(BPF_DW, R10, -16, 0));
    asm.emit(st_imm(BPF_DW, R10, -8, 0));

    // Populate src_ip (-16), dst_ip (-12), proto (-4), and direction (-3).
    asm.emit(ldx(BPF_W, R1, R10, -52));
    asm.emit(stx(BPF_W, R10, R1, -16));
    asm.emit(ldx(BPF_W, R1, R10, -48));
    asm.emit(stx(BPF_W, R10, R1, -12));
    asm.emit(ldx(BPF_B, R8, R10, -55));
    asm.emit(stx(BPF_B, R10, R8, -4));
    asm.emit(st_imm(BPF_B, R10, -3, i32::from(direction)));

    // Load TCP (6) or UDP (17) ports when standard 20-byte IPv4 header (ihl == 5).
    asm.emit(and64_imm(R9, 0x0f));
    asm.jump_if_ne(R9, 5, "lookup");
    asm.jump_if_eq(R8, 6, "load_ports");
    asm.jump_if_ne(R8, 17, "lookup");

    asm.label("load_ports");
    asm.emit(mov64_reg(R1, R6));
    asm.emit(mov64_imm(R2, 20));
    asm.emit(mov64_reg(R3, R10));
    asm.emit(add64_imm(R3, -44));
    asm.emit(mov64_imm(R4, 4));
    asm.emit(call(BPF_FUNC_SKB_LOAD_BYTES));
    asm.jump_if_ne(R0, 0, "lookup");
    asm.emit(ldx(BPF_H, R1, R10, -44));
    asm.emit(stx(BPF_H, R10, R1, -8));
    asm.emit(ldx(BPF_H, R1, R10, -42));
    asm.emit(stx(BPF_H, R10, R1, -6));

    // Look up FlowKey in flow_map_fd.
    asm.label("lookup");
    asm.emit_map_fd(R1, flow_map_fd);
    asm.emit(mov64_reg(R2, R10));
    asm.emit(add64_imm(R2, -16));
    asm.emit(call(BPF_FUNC_MAP_LOOKUP_ELEM));
    asm.jump_if_zero(R0, "insert");

    // Existing entry: increment packets (+1) and bytes (+skb->len) in place.
    asm.emit(ldx(BPF_DW, R8, R0, 0));
    asm.emit(add64_imm(R8, 1));
    asm.emit(stx(BPF_DW, R0, R8, 0));
    asm.emit(ldx(BPF_DW, R8, R0, 8));
    asm.emit(add64_reg(R8, R7));
    asm.emit(stx(BPF_DW, R0, R8, 8));
    asm.jump_always("allow");

    // Missing entry: initialize FlowValue { packets: 1, bytes: skb->len, dropped: 0 } and insert.
    asm.label("insert");
    asm.emit(st_imm(BPF_DW, R10, -40, 1));
    asm.emit(stx(BPF_DW, R10, R7, -32));
    asm.emit(st_imm(BPF_DW, R10, -24, 0));
    asm.emit_map_fd(R1, flow_map_fd);
    asm.emit(mov64_reg(R2, R10));
    asm.emit(add64_imm(R2, -16));
    asm.emit(mov64_reg(R3, R10));
    asm.emit(add64_imm(R3, -40));
    asm.emit(mov64_imm(R4, BPF_ANY as i32));
    asm.emit(call(BPF_FUNC_MAP_UPDATE_ELEM));

    // Observation-only: always allow packet.
    asm.label("allow");
    asm.emit(mov64_imm(R0, 1));
    asm.emit(exit());

    asm.finish()
}

// ---------------------------------------------------------------------------------------------
// Portable helpers
// ---------------------------------------------------------------------------------------------

/// Snapshot of one container's traffic counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContainerNetStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub dropped_packets: u64,
}

/// Maps the raw values of slots `0..=4` onto [`ContainerNetStats`].
pub fn stats_from_slots(values: [u64; 5]) -> ContainerNetStats {
    ContainerNetStats {
        rx_packets: values[SLOT_RX_PACKETS as usize],
        rx_bytes: values[SLOT_RX_BYTES as usize],
        tx_packets: values[SLOT_TX_PACKETS as usize],
        tx_bytes: values[SLOT_TX_BYTES as usize],
        dropped_packets: values[SLOT_DROPPED as usize],
    }
}

/// Bit set in `SLOT_POLICY_FLAGS` when ingress is allowed.
pub const POLICY_FLAG_INGRESS: u64 = 1 << 0;
/// Bit set in `SLOT_POLICY_FLAGS` when egress is allowed.
pub const POLICY_FLAG_EGRESS: u64 = 1 << 1;

/// Returns the policy flags written to `SLOT_POLICY_FLAGS` for `policy`.
pub fn policy_flags(policy: &ContainerNetworkPolicy) -> u64 {
    let mut flags = 0;
    if policy.allow_ingress {
        flags |= POLICY_FLAG_INGRESS;
    }
    if policy.allow_egress {
        flags |= POLICY_FLAG_EGRESS;
    }
    flags
}

/// Rejects policy fields this firewall cannot enforce yet.
///
/// The programs decide per direction only. Port rules need packet header parsing, so a config that
/// asks for them fails here instead of being silently ignored.
pub fn check_supported_policy(policy: &ContainerNetworkPolicy) -> Result<(), String> {
    if !policy.deny_egress_ports.is_empty() || !policy.allow_ingress_ports.is_empty() {
        return Err(
            "port-level network policy (deny_egress_ports / allow_ingress_ports) is not enforced by the eBPF firewall yet"
                .to_string(),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// bpf(2) attribute layouts (linux/bpf.h). Used on every platform so their sizes are unit-tested.
// ---------------------------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct MapElemAttr {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct ProgAttachAttr {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
    replace_bpf_fd: u32,
}

// ---------------------------------------------------------------------------------------------
// Linux: bpf(2) syscall wrappers and the cgroup guard
// ---------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod sys {
    use super::*;
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;

    /// Issues `bpf(cmd, attr, sizeof(attr))` and returns the raw syscall result (a new fd for
    /// `BPF_MAP_CREATE` and `BPF_PROG_LOAD`, zero for the rest).
    pub fn bpf<T>(cmd: u32, attr: &mut T) -> io::Result<libc::c_long> {
        let size = std::mem::size_of::<T>() as libc::c_uint;
        // SAFETY: `attr` is a live, properly aligned `#[repr(C)]` value that outlives the call,
        // and `size` is its exact size. The kernel copies at most `size` bytes from it.
        let rc = unsafe { libc::syscall(libc::SYS_bpf, libc::c_long::from(cmd), attr as *mut T, size) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc)
        }
    }

    pub fn close_fd(fd: i32) {
        if fd >= 0 {
            // SAFETY: `fd` is an owned descriptor created by this module and not closed before.
            unsafe {
                libc::close(fd);
            }
        }
    }

    pub fn create_stats_map() -> Result<i32, String> {
        let mut name = [0u8; 16];
        name[..b"kiri_net_stats".len()].copy_from_slice(b"kiri_net_stats");
        let mut attr = MapCreateAttr {
            map_type: BPF_MAP_TYPE_ARRAY,
            key_size: 4,
            value_size: 8,
            max_entries: MAP_ENTRIES,
            map_name: name,
            ..Default::default()
        };
        let fd = bpf(BPF_MAP_CREATE, &mut attr).map_err(|e| format!("BPF_MAP_CREATE failed: {e}"))?;
        i32::try_from(fd).map_err(|_| "BPF_MAP_CREATE returned an invalid fd".to_string())
    }

    pub fn create_flow_map() -> Result<i32, String> {
        let mut name = [0u8; 16];
        name[..b"kiri_flow_map".len()].copy_from_slice(b"kiri_flow_map");
        let mut attr = MapCreateAttr {
            map_type: BPF_MAP_TYPE_HASH,
            key_size: std::mem::size_of::<FlowKey>() as u32,
            value_size: std::mem::size_of::<FlowValue>() as u32,
            max_entries: FLOW_MAP_MAX_ENTRIES,
            map_name: name,
            ..Default::default()
        };
        let fd = bpf(BPF_MAP_CREATE, &mut attr).map_err(|e| format!("BPF_MAP_CREATE(flow_map) failed: {e}"))?;
        i32::try_from(fd).map_err(|_| "BPF_MAP_CREATE(flow_map) returned an invalid fd".to_string())
    }

    pub fn flow_map_get_next_key(map_fd: i32, prev: Option<&FlowKey>) -> Option<FlowKey> {
        let mut next = FlowKey::default();
        let mut attr = MapElemAttr {
            map_fd: map_fd as u32,
            key: prev.map_or(0, |k| k as *const FlowKey as u64),
            value: &mut next as *mut FlowKey as u64,
            flags: 0,
            ..Default::default()
        };
        bpf(BPF_MAP_GET_NEXT_KEY, &mut attr).ok().map(|_| next)
    }

    pub fn flow_map_lookup(map_fd: i32, key: &FlowKey) -> Option<FlowValue> {
        let mut value = FlowValue::default();
        let mut attr = MapElemAttr {
            map_fd: map_fd as u32,
            key: key as *const FlowKey as u64,
            value: &mut value as *mut FlowValue as u64,
            flags: 0,
            ..Default::default()
        };
        bpf(BPF_MAP_LOOKUP_ELEM, &mut attr).ok().map(|_| value)
    }

    pub fn load_program(insns: &[BpfInsn], expected_attach_type: u32) -> Result<i32, String> {
        let license = b"GPL\0";
        let insn_cnt = u32::try_from(insns.len()).map_err(|_| "program too large".to_string())?;
        // Fast path: load with log_level = 0 (no verifier log allocation on success).
        let mut fast_attr = ProgLoadAttr {
            prog_type: BPF_PROG_TYPE_CGROUP_SKB,
            insn_cnt,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            expected_attach_type,
            ..Default::default()
        };
        if let Ok(fd) = bpf(BPF_PROG_LOAD, &mut fast_attr) {
            return i32::try_from(fd).map_err(|_| "BPF_PROG_LOAD returned an invalid fd".to_string());
        }

        // Slow path: re-run with log_level = 1 to capture the exact kernel verifier diagnostic.
        let mut log = vec![0u8; LOG_BUF_BYTES];
        let mut attr = ProgLoadAttr {
            prog_type: BPF_PROG_TYPE_CGROUP_SKB,
            insn_cnt,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 1,
            log_size: LOG_BUF_BYTES as u32,
            log_buf: log.as_mut_ptr() as u64,
            expected_attach_type,
            ..Default::default()
        };
        match bpf(BPF_PROG_LOAD, &mut attr) {
            Ok(fd) => i32::try_from(fd).map_err(|_| "BPF_PROG_LOAD returned an invalid fd".to_string()),
            Err(err) => {
                let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
                let text = String::from_utf8_lossy(&log[..end]);
                if text.trim().is_empty() {
                    Err(format!("BPF_PROG_LOAD failed: {err}"))
                } else {
                    Err(format!("BPF_PROG_LOAD failed: {err}\nverifier log:\n{text}"))
                }
            }
        }
    }

    pub fn map_update(map_fd: i32, slot: u32, value: u64) -> Result<(), String> {
        let key = slot;
        let mut attr = MapElemAttr {
            map_fd: map_fd as u32,
            key: &key as *const u32 as u64,
            value: &value as *const u64 as u64,
            flags: BPF_ANY,
            ..Default::default()
        };
        bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ()).map_err(|e| format!("BPF_MAP_UPDATE_ELEM failed: {e}"))
    }

    pub fn map_lookup(map_fd: i32, slot: u32) -> Option<u64> {
        let key = slot;
        let mut value: u64 = 0;
        let mut attr = MapElemAttr {
            map_fd: map_fd as u32,
            key: &key as *const u32 as u64,
            value: &mut value as *mut u64 as u64,
            flags: 0,
            ..Default::default()
        };
        bpf(BPF_MAP_LOOKUP_ELEM, &mut attr).ok().map(|_| value)
    }

    pub fn open_cgroup(path: &Path) -> Result<i32, String> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "cgroup path contains a NUL byte".to_string())?;
        // SAFETY: `c_path` is a valid NUL-terminated string that lives across the call.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            Err(format!("open {}: {}", path.display(), io::Error::last_os_error()))
        } else {
            Ok(fd)
        }
    }

    pub fn attach(cgroup_fd: i32, prog_fd: i32, attach_type: u32) -> Result<(), String> {
        let mut attr = ProgAttachAttr {
            target_fd: cgroup_fd as u32,
            attach_bpf_fd: prog_fd as u32,
            attach_type,
            attach_flags: BPF_F_ALLOW_MULTI,
            replace_bpf_fd: 0,
        };
        bpf(BPF_PROG_ATTACH, &mut attr).map(|_| ()).map_err(|e| format!("BPF_PROG_ATTACH failed: {e}"))
    }

    pub fn detach(cgroup_fd: i32, prog_fd: i32, attach_type: u32) -> Result<(), String> {
        let mut attr = ProgAttachAttr {
            target_fd: cgroup_fd as u32,
            attach_bpf_fd: prog_fd as u32,
            attach_type,
            ..Default::default()
        };
        bpf(BPF_PROG_DETACH, &mut attr).map(|_| ()).map_err(|e| format!("BPF_PROG_DETACH failed: {e}"))
    }
}

/// Owns one container's eBPF firewall: the statistics map, both programs, and their cgroup
/// attachments. Dropping the guard detaches the programs and closes every descriptor.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct CgroupEbpfGuard {
    map_fd: i32,
    ingress_prog_fd: i32,
    egress_prog_fd: i32,
    cgroup_fd: i32,
    cgroup_dir: PathBuf,
    ingress_attached: bool,
    egress_attached: bool,
}

#[cfg(target_os = "linux")]
impl CgroupEbpfGuard {
    /// Creates the statistics map, loads and attaches the ingress and egress programs for `policy`.
    pub fn attach(cgroup_dir: &Path, policy: &ContainerNetworkPolicy) -> Result<Self, String> {
        check_supported_policy(policy)?;
        let mut guard = Self {
            map_fd: -1,
            ingress_prog_fd: -1,
            egress_prog_fd: -1,
            cgroup_fd: -1,
            cgroup_dir: cgroup_dir.to_path_buf(),
            ingress_attached: false,
            egress_attached: false,
        };
        // Any early return drops `guard`, which detaches what was attached and closes the rest.
        guard.map_fd = sys::create_stats_map()?;
        sys::map_update(guard.map_fd, SLOT_POLICY_FLAGS, policy_flags(policy))?;
        guard.ingress_prog_fd = sys::load_program(&build_cgroup_skb_prog(guard.map_fd, Direction::Ingress, policy.allow_ingress), Direction::Ingress.attach_type())?;
        guard.egress_prog_fd = sys::load_program(&build_cgroup_skb_prog(guard.map_fd, Direction::Egress, policy.allow_egress), Direction::Egress.attach_type())?;
        guard.cgroup_fd = sys::open_cgroup(cgroup_dir)?;
        sys::attach(guard.cgroup_fd, guard.ingress_prog_fd, Direction::Ingress.attach_type())?;
        guard.ingress_attached = true;
        sys::attach(guard.cgroup_fd, guard.egress_prog_fd, Direction::Egress.attach_type())?;
        guard.egress_attached = true;
        Ok(guard)
    }

    /// Reads slots `0..=4` of the statistics map. Unreadable slots count as zero.
    pub fn read_stats(&self) -> ContainerNetStats {
        let mut values = [0u64; 5];
        for (slot, value) in values.iter_mut().enumerate() {
            *value = sys::map_lookup(self.map_fd, slot as u32).unwrap_or(0);
        }
        stats_from_slots(values)
    }

    /// Detaches both programs and closes every descriptor. Best effort: errors are ignored because
    /// this also runs from `Drop`, where nothing can report them.
    pub fn detach(&mut self) {
        if self.ingress_attached {
            let _ = sys::detach(self.cgroup_fd, self.ingress_prog_fd, Direction::Ingress.attach_type());
            self.ingress_attached = false;
        }
        if self.egress_attached {
            let _ = sys::detach(self.cgroup_fd, self.egress_prog_fd, Direction::Egress.attach_type());
            self.egress_attached = false;
        }
        for fd in [&mut self.ingress_prog_fd, &mut self.egress_prog_fd, &mut self.cgroup_fd, &mut self.map_fd] {
            sys::close_fd(*fd);
            *fd = -1;
        }
    }

    /// The cgroup directory this guard is attached to.
    pub fn cgroup_dir(&self) -> &Path {
        &self.cgroup_dir
    }
}

#[cfg(target_os = "linux")]
impl Drop for CgroupEbpfGuard {
    fn drop(&mut self) {
        self.detach();
    }
}

/// Non-Linux stand-in: the firewall cannot be attached, and no statistics are ever recorded.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct CgroupEbpfGuard {
    cgroup_dir: PathBuf,
}

#[cfg(not(target_os = "linux"))]
impl CgroupEbpfGuard {
    pub fn attach(cgroup_dir: &Path, policy: &ContainerNetworkPolicy) -> Result<Self, String> {
        check_supported_policy(policy)?;
        Err(format!(
            "cgroup eBPF firewall for {} requires Linux (cgroup_skb programs are loaded by the Linux kernel)",
            cgroup_dir.display()
        ))
    }

    pub fn read_stats(&self) -> ContainerNetStats {
        ContainerNetStats::default()
    }

    pub fn detach(&mut self) {}

    pub fn cgroup_dir(&self) -> &Path {
        &self.cgroup_dir
    }
}

/// Host-wide eBPF `cgroup_skb` flow collector attached to `/sys/fs/cgroup` with `BPF_F_ALLOW_MULTI`.
///
/// Tracks IPv4 TCP/UDP/ICMP 5-tuples into a `BPF_MAP_TYPE_HASH` map without dropping or modifying
/// traffic. Dropping the collector detaches both programs and closes all file descriptors.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct CgroupFlowCollector {
    map_fd: i32,
    ingress_prog_fd: i32,
    egress_prog_fd: i32,
    cgroup_fd: i32,
    cgroup_dir: PathBuf,
    ingress_attached: bool,
    egress_attached: bool,
}

#[cfg(target_os = "linux")]
impl CgroupFlowCollector {
    /// Attaches ingress and egress flow tracking programs to `/sys/fs/cgroup`.
    pub fn attach_root() -> Result<Self, String> {
        Self::attach(Path::new("/sys/fs/cgroup"))
    }

    /// Creates the flow hash map, loads ingress + egress programs, and attaches them to `cgroup_dir`.
    pub fn attach(cgroup_dir: &Path) -> Result<Self, String> {
        let mut collector = Self {
            map_fd: -1,
            ingress_prog_fd: -1,
            egress_prog_fd: -1,
            cgroup_fd: -1,
            cgroup_dir: cgroup_dir.to_path_buf(),
            ingress_attached: false,
            egress_attached: false,
        };
        // Any early return drops `collector`, detaching attached programs and closing open fds.
        collector.map_fd = sys::create_flow_map()?;
        let ingress_insns = build_cgroup_flow_tracker_prog(collector.map_fd, FLOW_DIR_INGRESS);
        let egress_insns = build_cgroup_flow_tracker_prog(collector.map_fd, FLOW_DIR_EGRESS);
        collector.ingress_prog_fd = sys::load_program(&ingress_insns, BPF_CGROUP_INET_INGRESS)?;
        collector.egress_prog_fd = sys::load_program(&egress_insns, BPF_CGROUP_INET_EGRESS)?;
        collector.cgroup_fd = sys::open_cgroup(cgroup_dir)?;
        sys::attach(collector.cgroup_fd, collector.ingress_prog_fd, BPF_CGROUP_INET_INGRESS)?;
        collector.ingress_attached = true;
        sys::attach(collector.cgroup_fd, collector.egress_prog_fd, BPF_CGROUP_INET_EGRESS)?;
        collector.egress_attached = true;
        Ok(collector)
    }

    /// Snapshots all active entries in the eBPF flow hash map using `BPF_MAP_GET_NEXT_KEY` +
    /// `BPF_MAP_LOOKUP_ELEM`.
    pub fn snapshot_flows(&self) -> Vec<(FlowKey, FlowValue)> {
        if self.map_fd < 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut prev: Option<FlowKey> = None;
        for _ in 0..FLOW_MAP_MAX_ENTRIES {
            let Some(next) = sys::flow_map_get_next_key(self.map_fd, prev.as_ref()) else {
                break;
            };
            if let Some(val) = sys::flow_map_lookup(self.map_fd, &next) {
                out.push((next, val));
            }
            prev = Some(next);
        }
        out
    }

    /// Detaches both programs and closes every descriptor.
    pub fn detach(&mut self) {
        if self.ingress_attached {
            let _ = sys::detach(self.cgroup_fd, self.ingress_prog_fd, BPF_CGROUP_INET_INGRESS);
            self.ingress_attached = false;
        }
        if self.egress_attached {
            let _ = sys::detach(self.cgroup_fd, self.egress_prog_fd, BPF_CGROUP_INET_EGRESS);
            self.egress_attached = false;
        }
        for fd in [&mut self.ingress_prog_fd, &mut self.egress_prog_fd, &mut self.cgroup_fd, &mut self.map_fd] {
            sys::close_fd(*fd);
            *fd = -1;
        }
    }

    pub fn cgroup_dir(&self) -> &Path {
        &self.cgroup_dir
    }
}

#[cfg(target_os = "linux")]
impl Drop for CgroupFlowCollector {
    fn drop(&mut self) {
        self.detach();
    }
}

/// Non-Linux stand-in: eBPF flow collection is unavailable so callers fall back to `/proc/net`.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct CgroupFlowCollector {
    cgroup_dir: PathBuf,
}

#[cfg(not(target_os = "linux"))]
impl CgroupFlowCollector {
    pub fn attach_root() -> Result<Self, String> {
        Self::attach(Path::new("/sys/fs/cgroup"))
    }

    pub fn attach(cgroup_dir: &Path) -> Result<Self, String> {
        Err(format!(
            "cgroup eBPF flow collector for {} requires Linux",
            cgroup_dir.display()
        ))
    }

    pub fn snapshot_flows(&self) -> Vec<(FlowKey, FlowValue)> {
        Vec::new()
    }

    pub fn detach(&mut self) {}

    pub fn cgroup_dir(&self) -> &Path {
        &self.cgroup_dir
    }
}

// ---------------------------------------------------------------------------------------------
// Tests: a small eBPF interpreter checks the emitted programs instruction by instruction.
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const STACK_LEN: usize = STACK_BYTES as usize;

    /// Userspace stand-in for the statistics array map.
    struct SimArrayMap {
        fd: i32,
        values: Vec<u64>,
    }

    impl SimArrayMap {
        fn new(fd: i32, entries: usize) -> Self {
            Self { fd, values: vec![0; entries] }
        }

        fn stats_map() -> Self {
            Self::new(42, MAP_ENTRIES as usize)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Reg {
        Uninit,
        Scalar(u64),
        /// Pointer to the `__sk_buff` context (r1 on entry).
        Ctx,
        /// Pointer into the stack, as an absolute byte offset in `0..=512`.
        Stack(i64),
        /// File descriptor of a map, from `LD_IMM64` with `BPF_PSEUDO_MAP_FD`.
        MapFd(i32),
        /// Non-null pointer to the value of array entry `slot`.
        MapValue { slot: usize },
    }

    const CTX_LEN: usize = 16;

    /// Runs `prog` for one packet of `skb_len` bytes. Returns the verdict in r0.
    /// Rejects anything the kernel verifier would reject: uninitialised reads, out-of-bounds
    /// memory, backward jumps, unknown map fds, and dereferences of possibly-null pointers.
    fn run(prog: &[BpfInsn], skb_len: u32, map: &mut SimArrayMap) -> Result<u64, String> {
        let mut regs = [Reg::Uninit; 11];
        regs[1] = Reg::Ctx;
        regs[10] = Reg::Stack(STACK_LEN as i64);
        let mut stack: [Option<u8>; STACK_LEN] = [None; STACK_LEN];
        let mut ctx = [0u8; CTX_LEN];
        ctx[..4].copy_from_slice(&skb_len.to_le_bytes());

        let mut pc = 0usize;
        for _ in 0..4096 {
            let insn = *prog.get(pc).ok_or_else(|| format!("pc {pc} out of range"))?;
            let dst = insn.dst() as usize;
            let src = insn.src() as usize;
            if dst > 10 || src > 10 {
                return Err(format!("pc {pc}: invalid register"));
            }
            let mut next = pc + 1;
            match insn.code {
                c if c == BPF_LD | BPF_DW | BPF_IMM => {
                    if insn.src() != BPF_PSEUDO_MAP_FD {
                        return Err(format!("pc {pc}: unsupported LD_IMM64 source"));
                    }
                    if insn.imm != map.fd {
                        return Err(format!("pc {pc}: unknown map fd {}", insn.imm));
                    }
                    let second = prog.get(pc + 1).ok_or_else(|| "LD_IMM64 missing second slot".to_string())?;
                    if second.code != 0 || second.regs != 0 || second.off != 0 || second.imm != 0 {
                        return Err(format!("pc {pc}: malformed LD_IMM64 second slot"));
                    }
                    write_reg(&mut regs, dst, Reg::MapFd(insn.imm))?;
                    next = pc + 2;
                }
                c if c == BPF_ALU64 | BPF_MOV | BPF_X => {
                    let value = read_reg(&regs, src, pc)?;
                    write_reg(&mut regs, dst, value)?;
                }
                c if c == BPF_ALU64 | BPF_MOV | BPF_K => {
                    write_reg(&mut regs, dst, Reg::Scalar(insn.imm as i64 as u64))?;
                }
                c if c == BPF_ALU64 | BPF_ADD | BPF_K => {
                    let value = add(read_reg(&regs, dst, pc)?, insn.imm as i64, pc)?;
                    write_reg(&mut regs, dst, value)?;
                }
                c if c == BPF_ALU64 | BPF_ADD | BPF_X => {
                    let rhs = match read_reg(&regs, src, pc)? {
                        Reg::Scalar(v) => v as i64,
                        _ => return Err(format!("pc {pc}: pointer arithmetic with a register is not modelled")),
                    };
                    let value = add(read_reg(&regs, dst, pc)?, rhs, pc)?;
                    write_reg(&mut regs, dst, value)?;
                }
                c if c == BPF_LDX | BPF_W | BPF_MEM || c == BPF_LDX | BPF_DW | BPF_MEM => {
                    let size = if c == BPF_LDX | BPF_W | BPF_MEM { 4 } else { 8 };
                    let value = load(&regs, &stack, &ctx, &map.values, insn.off, size, src, pc)?;
                    write_reg(&mut regs, dst, Reg::Scalar(value))?;
                }
                c if c == BPF_STX | BPF_W | BPF_MEM || c == BPF_STX | BPF_DW | BPF_MEM => {
                    let size = if c == BPF_STX | BPF_W | BPF_MEM { 4 } else { 8 };
                    let value = match read_reg(&regs, src, pc)? {
                        Reg::Scalar(v) => v,
                        _ => return Err(format!("pc {pc}: storing a pointer is not modelled")),
                    };
                    store(&regs, &mut stack, &mut map.values, insn.off, size, dst, value, pc)?;
                }
                c if c == BPF_ST | BPF_W | BPF_MEM => {
                    store(&regs, &mut stack, &mut map.values, insn.off, 4, dst, insn.imm as i64 as u64, pc)?;
                }
                c if c == BPF_JMP | BPF_JEQ | BPF_K => {
                    if insn.off < 0 {
                        return Err(format!("pc {pc}: backward jump"));
                    }
                    let taken = match read_reg(&regs, dst, pc)? {
                        Reg::Scalar(v) => v == insn.imm as i64 as u64,
                        Reg::Uninit => return Err(format!("pc {pc}: compare of uninitialised r{dst}")),
                        _ => false,
                    };
                    if taken {
                        next = pc + 1 + insn.off as usize;
                    }
                }
                c if c == BPF_JMP | BPF_CALL => {
                    if insn.imm != BPF_FUNC_MAP_LOOKUP_ELEM {
                        return Err(format!("pc {pc}: unsupported helper {}", insn.imm));
                    }
                    let fd = match regs[1] {
                        Reg::MapFd(fd) => fd,
                        _ => return Err(format!("pc {pc}: r1 is not a map")),
                    };
                    if fd != map.fd {
                        return Err(format!("pc {pc}: lookup on unknown map"));
                    }
                    let key_addr = match regs[2] {
                        Reg::Stack(addr) => addr,
                        _ => return Err(format!("pc {pc}: r2 must point to the stack")),
                    };
                    let key_bytes = read_stack(&stack, key_addr, 4, pc)?;
                    let key = u32::from_le_bytes([key_bytes[0], key_bytes[1], key_bytes[2], key_bytes[3]]) as usize;
                    regs[0] = if key < map.values.len() { Reg::MapValue { slot: key } } else { Reg::Scalar(0) };
                    for r in regs.iter_mut().take(6).skip(1) {
                        *r = Reg::Uninit;
                    }
                }
                c if c == BPF_JMP | BPF_EXIT => {
                    return match regs[0] {
                        Reg::Scalar(v) => Ok(v),
                        _ => Err(format!("pc {pc}: r0 is not a scalar at exit")),
                    };
                }
                other => return Err(format!("pc {pc}: unsupported opcode {other:#04x}")),
            }
            pc = next;
        }
        Err("step limit exceeded".to_string())
    }

    fn read_reg(regs: &[Reg; 11], reg: usize, pc: usize) -> Result<Reg, String> {
        match regs[reg] {
            Reg::Uninit => Err(format!("pc {pc}: read of uninitialised r{reg}")),
            value => Ok(value),
        }
    }

    fn write_reg(regs: &mut [Reg; 11], reg: usize, value: Reg) -> Result<(), String> {
        if reg == 10 {
            return Err("r10 (frame pointer) is read-only".to_string());
        }
        regs[reg] = value;
        Ok(())
    }

    fn add(base: Reg, delta: i64, pc: usize) -> Result<Reg, String> {
        match base {
            Reg::Scalar(v) => Ok(Reg::Scalar((v as i64).wrapping_add(delta) as u64)),
            Reg::Stack(addr) => Ok(Reg::Stack(addr + delta)),
            _ => Err(format!("pc {pc}: arithmetic on this pointer type is not allowed")),
        }
    }

    fn read_stack(stack: &[Option<u8>; STACK_LEN], addr: i64, len: usize, pc: usize) -> Result<Vec<u8>, String> {
        if addr < 0 || addr as usize + len > STACK_LEN {
            return Err(format!("pc {pc}: stack access out of the 512-byte frame"));
        }
        let start = addr as usize;
        stack[start..start + len]
            .iter()
            .map(|b| b.ok_or_else(|| format!("pc {pc}: read of uninitialised stack byte")))
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn load(
        regs: &[Reg; 11],
        stack: &[Option<u8>; STACK_LEN],
        ctx: &[u8; CTX_LEN],
        values: &[u64],
        off: i16,
        size: usize,
        base_reg: usize,
        pc: usize,
    ) -> Result<u64, String> {
        let bytes: Vec<u8> = match read_reg(regs, base_reg, pc)? {
            Reg::Ctx => {
                let start = off as usize;
                if off < 0 || start + size > CTX_LEN {
                    return Err(format!("pc {pc}: context access out of bounds"));
                }
                ctx[start..start + size].to_vec()
            }
            Reg::Stack(addr) => read_stack(stack, addr + off as i64, size, pc)?,
            Reg::MapValue { slot } => {
                if off < 0 || off as usize + size > 8 {
                    return Err(format!("pc {pc}: map value access out of bounds"));
                }
                values[slot].to_le_bytes()[off as usize..off as usize + size].to_vec()
            }
            _ => return Err(format!("pc {pc}: load through a non-pointer")),
        };
        let mut buf = [0u8; 8];
        buf[..size].copy_from_slice(&bytes);
        Ok(u64::from_le_bytes(buf))
    }

    #[allow(clippy::too_many_arguments)]
    fn store(
        regs: &[Reg; 11],
        stack: &mut [Option<u8>; STACK_LEN],
        values: &mut [u64],
        off: i16,
        size: usize,
        base_reg: usize,
        value: u64,
        pc: usize,
    ) -> Result<(), String> {
        let bytes = value.to_le_bytes();
        match read_reg(regs, base_reg, pc)? {
            Reg::Stack(addr) => {
                let start = addr + off as i64;
                if start < 0 || start as usize + size > STACK_LEN {
                    return Err(format!("pc {pc}: stack store out of the 512-byte frame"));
                }
                for (i, slot) in stack[start as usize..start as usize + size].iter_mut().enumerate() {
                    *slot = Some(bytes[i]);
                }
                Ok(())
            }
            Reg::MapValue { slot } => {
                if off < 0 || off as usize + size > 8 {
                    return Err(format!("pc {pc}: map value store out of bounds"));
                }
                let mut current = values[slot].to_le_bytes();
                let start = off as usize;
                current[start..start + size].copy_from_slice(&bytes[..size]);
                values[slot] = u64::from_le_bytes(current);
                Ok(())
            }
            _ => Err(format!("pc {pc}: store through an invalid pointer")),
        }
    }

    /// Verifier-style structural checks that hold for every program this module emits.
    fn static_check(prog: &[BpfInsn]) -> Result<(), String> {
        if prog.last().map(|i| i.code) != Some(BPF_JMP | BPF_EXIT) {
            return Err("program does not end with EXIT".to_string());
        }
        // Mark the second slot of each LD_IMM64 so no jump can land inside it.
        let mut second_slot = vec![false; prog.len()];
        let mut pc = 0;
        while pc < prog.len() {
            let insn = prog[pc];
            if insn.dst() > 10 || insn.src() > 10 {
                return Err(format!("pc {pc}: register out of range"));
            }
            if insn.code == BPF_LD | BPF_DW | BPF_IMM {
                if pc + 1 >= prog.len() {
                    return Err(format!("pc {pc}: truncated LD_IMM64"));
                }
                second_slot[pc + 1] = true;
                pc += 2;
            } else {
                pc += 1;
            }
        }
        let mut pc = 0;
        while pc < prog.len() {
            let insn = prog[pc];
            let class = insn.code & 0x07;
            let writes_dst = matches!(class, 0x01 | 0x04 | 0x07) || insn.code == BPF_LD | BPF_DW | BPF_IMM;
            if writes_dst && insn.dst() == 10 {
                return Err(format!("pc {pc}: writes the read-only frame pointer"));
            }
            if class == 0x05 && insn.code & 0xf0 != BPF_CALL && insn.code & 0xf0 != BPF_EXIT {
                if insn.off < 0 {
                    return Err(format!("pc {pc}: backward jump"));
                }
                let target = pc + 1 + insn.off as usize;
                if target >= prog.len() || second_slot[target] {
                    return Err(format!("pc {pc}: jump target {target} is outside the program"));
                }
            }
            pc += if insn.code == BPF_LD | BPF_DW | BPF_IMM { 2 } else { 1 };
        }
        Ok(())
    }

    fn all_programs() -> Vec<(Direction, bool, Vec<BpfInsn>)> {
        let mut out = Vec::new();
        for direction in [Direction::Ingress, Direction::Egress] {
            for allow in [true, false] {
                out.push((direction, allow, build_cgroup_skb_prog(42, direction, allow)));
            }
        }
        out
    }

    #[test]
    fn bpf_insn_is_eight_bytes_with_kernel_layout() {
        assert_eq!(std::mem::size_of::<BpfInsn>(), 8);
        assert_eq!(BpfInsn::new(0xbf, 6, 1, -4, 0x1234_5678).to_bytes(), [0xbf, 0x16, 0xfc, 0xff, 0x78, 0x56, 0x34, 0x12]);
    }

    #[test]
    fn regs_packs_src_high_nibble_and_dst_low_nibble() {
        let insn = BpfInsn::new(0x18, 3, 1, 0, 9);
        assert_eq!(insn.regs, 0x13);
        assert_eq!(insn.dst(), 3);
        assert_eq!(insn.src(), 1);
        // Dst bits above the nibble are masked off instead of corrupting src.
        assert_eq!(BpfInsn::new(0, 0x1f, 0, 0, 0).regs & 0xf0, 0);
    }

    #[test]
    fn instruction_encodings_match_linux_headers() {
        assert_eq!(mov64_reg(R6, R1).code, 0xbf);
        assert_eq!(ldx(BPF_W, R7, R6, 0).code, 0x61);
        assert_eq!(ldx(BPF_DW, R8, R0, 0).code, 0x79);
        assert_eq!(stx(BPF_DW, R0, R8, 0).code, 0x7b);
        assert_eq!(st_imm(BPF_W, R10, -4, 0).code, 0x62);
        assert_eq!(add64_imm(R2, -4).code, 0x07);
        assert_eq!(add64_reg(R8, R7).code, 0x0f);
        assert_eq!(mov64_imm(R0, 1).code, 0xb7);
        assert_eq!(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, R0, 0, 0, 0).code, 0x15);
        assert_eq!(call(1).code, 0x85);
        assert_eq!(exit().code, 0x95);
        assert_eq!(BpfInsn::new(BPF_LD | BPF_DW | BPF_IMM, R1, BPF_PSEUDO_MAP_FD, 0, 7).code, 0x18);
    }

    #[test]
    fn map_fd_load_uses_pseudo_map_fd_and_two_slots() {
        let mut asm = Asm::default();
        asm.emit_map_fd(R1, 9);
        assert_eq!(asm.insns.len(), 2);
        assert_eq!(asm.insns[0].src(), BPF_PSEUDO_MAP_FD);
        assert_eq!(asm.insns[0].imm, 9);
        assert_eq!(asm.insns[1], BpfInsn::new(0, 0, 0, 0, 0));
    }

    #[test]
    fn stats_slot_layout_is_stable() {
        assert_eq!(MAP_ENTRIES, 6);
        assert_eq!(
            [SLOT_RX_PACKETS, SLOT_RX_BYTES, SLOT_TX_PACKETS, SLOT_TX_BYTES, SLOT_DROPPED, SLOT_POLICY_FLAGS],
            [0, 1, 2, 3, 4, 5]
        );
        assert_eq!(Direction::Ingress.bytes_slot(), SLOT_RX_BYTES);
        assert_eq!(Direction::Egress.packet_slot(), SLOT_TX_PACKETS);
        assert_eq!(Direction::Egress.bytes_slot(), SLOT_TX_BYTES);
        assert_eq!(Direction::Ingress.attach_type(), BPF_CGROUP_INET_INGRESS);
        assert_eq!(Direction::Egress.attach_type(), BPF_CGROUP_INET_EGRESS);
    }

    #[test]
    fn every_generated_program_passes_structural_checks() {
        for (direction, allow, prog) in all_programs() {
            static_check(&prog).unwrap_or_else(|e| panic!("{direction:?} allow={allow}: {e}"));
        }
    }

    #[test]
    fn every_map_lookup_is_followed_by_a_null_check_on_r0() {
        for (_, _, prog) in all_programs() {
            let calls: Vec<usize> = prog.iter().enumerate().filter(|(_, i)| i.code == BPF_JMP | BPF_CALL).map(|(pc, _)| pc).collect();
            assert!(!calls.is_empty());
            for pc in calls {
                let check = prog[pc + 1];
                assert_eq!(check.code, BPF_JMP | BPF_JEQ | BPF_K, "lookup at {pc} must be followed by a branch");
                assert_eq!(check.dst(), R0);
                assert_eq!(check.imm, 0);
            }
        }
    }

    #[test]
    fn program_begins_by_saving_ctx_and_reading_skb_len() {
        let prog = build_cgroup_skb_prog(42, Direction::Ingress, true);
        assert_eq!(prog[0], mov64_reg(R6, R1));
        // skb->len is the first field of struct __sk_buff: u32 at offset 0.
        assert_eq!(prog[1], BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, R7, R6, 0, 0));
        assert_eq!(prog[1].off, 0);
    }

    #[test]
    fn packet_key_is_stored_on_the_stack_before_each_lookup() {
        let prog = build_cgroup_skb_prog(42, Direction::Egress, true);
        // Stack key store for the packet slot: *(u32 *)(r10 - 4) = 2.
        assert_eq!(prog[2], st_imm(BPF_W, R10, -4, SLOT_TX_PACKETS as i32));
        // Its lookup uses r2 = r10 - 4.
        assert_eq!(prog[5], mov64_reg(R2, R10));
        assert_eq!(prog[6], add64_imm(R2, -4));
        assert_eq!(prog[7], call(BPF_FUNC_MAP_LOOKUP_ELEM));
    }

    #[test]
    fn map_fd_is_embedded_in_every_lookup() {
        let prog = build_cgroup_skb_prog(1234, Direction::Ingress, false);
        let loads: Vec<&BpfInsn> = prog.iter().filter(|i| i.code == BPF_LD | BPF_DW | BPF_IMM).collect();
        assert!(loads.len() >= 3);
        assert!(loads.iter().all(|i| i.imm == 1234 && i.src() == BPF_PSEUDO_MAP_FD && i.dst() == R1));
    }

    #[test]
    fn ingress_allow_counts_packets_and_bytes_and_returns_one() {
        let prog = build_cgroup_skb_prog(42, Direction::Ingress, true);
        let mut map = SimArrayMap::stats_map();
        assert_eq!(run(&prog, 1500, &mut map), Ok(1));
        assert_eq!(run(&prog, 64, &mut map), Ok(1));
        assert_eq!(map.values[SLOT_RX_PACKETS as usize], 2);
        assert_eq!(map.values[SLOT_RX_BYTES as usize], 1564);
        assert_eq!(map.values[SLOT_TX_PACKETS as usize], 0);
        assert_eq!(map.values[SLOT_TX_BYTES as usize], 0);
        assert_eq!(map.values[SLOT_DROPPED as usize], 0);
    }

    #[test]
    fn egress_allow_counts_tx_slots_and_returns_one() {
        let prog = build_cgroup_skb_prog(42, Direction::Egress, true);
        let mut map = SimArrayMap::stats_map();
        assert_eq!(run(&prog, 900, &mut map), Ok(1));
        assert_eq!(map.values[SLOT_TX_PACKETS as usize], 1);
        assert_eq!(map.values[SLOT_TX_BYTES as usize], 900);
        assert_eq!(map.values[SLOT_RX_PACKETS as usize], 0);
        assert_eq!(map.values[SLOT_RX_BYTES as usize], 0);
        assert_eq!(map.values[SLOT_DROPPED as usize], 0);
    }

    #[test]
    fn ingress_deny_increments_dropped_and_returns_zero() {
        let prog = build_cgroup_skb_prog(42, Direction::Ingress, false);
        let mut map = SimArrayMap::stats_map();
        assert_eq!(run(&prog, 1200, &mut map), Ok(0));
        assert_eq!(run(&prog, 1200, &mut map), Ok(0));
        assert_eq!(map.values[SLOT_RX_PACKETS as usize], 2);
        assert_eq!(map.values[SLOT_RX_BYTES as usize], 2400);
        assert_eq!(map.values[SLOT_DROPPED as usize], 2);
        assert_eq!(map.values[SLOT_TX_PACKETS as usize], 0);
    }

    #[test]
    fn egress_deny_increments_dropped_and_returns_zero() {
        let prog = build_cgroup_skb_prog(42, Direction::Egress, false);
        let mut map = SimArrayMap::stats_map();
        assert_eq!(run(&prog, 77, &mut map), Ok(0));
        assert_eq!(map.values[SLOT_TX_PACKETS as usize], 1);
        assert_eq!(map.values[SLOT_TX_BYTES as usize], 77);
        assert_eq!(map.values[SLOT_DROPPED as usize], 1);
        assert_eq!(map.values[SLOT_RX_PACKETS as usize], 0);
    }

    #[test]
    fn zero_length_packets_are_counted_without_changing_bytes() {
        let prog = build_cgroup_skb_prog(42, Direction::Ingress, true);
        let mut map = SimArrayMap::stats_map();
        assert_eq!(run(&prog, 0, &mut map), Ok(1));
        assert_eq!(map.values[SLOT_RX_PACKETS as usize], 1);
        assert_eq!(map.values[SLOT_RX_BYTES as usize], 0);
    }

    #[test]
    fn missing_map_entry_skips_counter_but_keeps_the_verdict() {
        // A map with only two entries: slot 2 and slot 3 lookups return NULL.
        let mut small = SimArrayMap::new(42, 2);
        let allow = build_cgroup_skb_prog(42, Direction::Egress, true);
        assert_eq!(run(&allow, 500, &mut small), Ok(1));
        assert_eq!(small.values, vec![0, 0]);

        // Deny with a null dropped-counter lookup still drops.
        let deny = build_cgroup_skb_prog(42, Direction::Egress, false);
        assert_eq!(run(&deny, 500, &mut small), Ok(0));
        assert_eq!(small.values, vec![0, 0]);
    }

    #[test]
    fn lookup_on_unknown_map_fd_is_rejected() {
        let prog = build_cgroup_skb_prog(7, Direction::Ingress, true);
        let mut map = SimArrayMap::stats_map();
        let err = run(&prog, 10, &mut map).unwrap_err();
        assert!(err.contains("unknown map fd 7"), "{err}");
    }

    #[test]
    fn overwriting_the_key_store_is_caught_as_uninitialised_read() {
        let mut prog = build_cgroup_skb_prog(42, Direction::Ingress, true);
        // Replace the key store with an unrelated move: the stack key is never written.
        prog[2] = mov64_imm(R0, 0);
        let mut map = SimArrayMap::stats_map();
        let err = run(&prog, 10, &mut map).unwrap_err();
        assert!(err.contains("uninitialised stack byte"), "{err}");
    }

    #[test]
    fn dereferencing_a_possibly_null_lookup_is_rejected() {
        // Lookup on a zero-entry map yields NULL. Loading through r0 without the branch must fail.
        let prog = vec![
            st_imm(BPF_W, R10, -4, 0),
            BpfInsn::new(BPF_LD | BPF_DW | BPF_IMM, R1, BPF_PSEUDO_MAP_FD, 0, 42),
            BpfInsn::new(0, 0, 0, 0, 0),
            mov64_reg(R2, R10),
            add64_imm(R2, -4),
            call(BPF_FUNC_MAP_LOOKUP_ELEM),
            ldx(BPF_DW, R8, R0, 0),
            mov64_imm(R0, 1),
            exit(),
        ];
        let mut map = SimArrayMap::new(42, 0);
        let err = run(&prog, 0, &mut map).unwrap_err();
        assert!(err.contains("load through a non-pointer"), "{err}");
    }

    #[test]
    fn static_check_rejects_backward_and_out_of_range_jumps() {
        let back = vec![BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, R0, 0, -2, 0), mov64_imm(R0, 1), exit()];
        assert!(static_check(&back).unwrap_err().contains("backward"));
        let far = vec![BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, R0, 0, 9, 0), mov64_imm(R0, 1), exit()];
        assert!(static_check(&far).unwrap_err().contains("outside"));
        let no_exit = vec![mov64_imm(R0, 1)];
        assert!(static_check(&no_exit).unwrap_err().contains("EXIT"));
        let writes_fp = vec![mov64_imm(R10, 1), exit()];
        assert!(static_check(&writes_fp).unwrap_err().contains("frame pointer"));
    }

    #[test]
    fn interpreter_rejects_stack_access_outside_the_frame() {
        let prog = vec![
            BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, R10, 0, 0, 1),
            st_imm(BPF_W, R10, 4, 1),
            mov64_imm(R0, 1),
            exit(),
        ];
        let mut map = SimArrayMap::stats_map();
        assert!(run(&prog, 0, &mut map).unwrap_err().contains("out of the 512-byte frame"));
    }

    #[test]
    fn interpreter_rejects_context_reads_past_the_end() {
        let prog = vec![mov64_reg(R6, R1), ldx(BPF_DW, R7, R6, 12), mov64_imm(R0, 1), exit()];
        let mut map = SimArrayMap::stats_map();
        assert!(run(&prog, 0, &mut map).unwrap_err().contains("context access out of bounds"));
    }

    #[test]
    fn stats_slots_map_onto_named_fields() {
        let stats = stats_from_slots([1, 2, 3, 4, 5]);
        assert_eq!(
            stats,
            ContainerNetStats { rx_packets: 1, rx_bytes: 2, tx_packets: 3, tx_bytes: 4, dropped_packets: 5 }
        );
        assert_eq!(stats_from_slots([0; 5]), ContainerNetStats::default());
    }

    #[test]
    fn policy_flags_reflect_each_direction() {
        let mut policy = ContainerNetworkPolicy::default();
        assert_eq!(policy_flags(&policy), POLICY_FLAG_INGRESS | POLICY_FLAG_EGRESS);
        policy.allow_egress = false;
        assert_eq!(policy_flags(&policy), POLICY_FLAG_INGRESS);
        policy.allow_ingress = false;
        assert_eq!(policy_flags(&policy), 0);
    }

    #[test]
    fn port_rules_are_refused_until_enforced() {
        let mut policy = ContainerNetworkPolicy::default();
        assert!(check_supported_policy(&policy).is_ok());
        policy.deny_egress_ports = vec![25];
        assert!(check_supported_policy(&policy).unwrap_err().contains("port-level"));
        policy.deny_egress_ports.clear();
        policy.allow_ingress_ports = vec![443];
        assert!(check_supported_policy(&policy).unwrap_err().contains("port-level"));
    }

    #[test]
    fn bpf_attribute_layouts_match_the_kernel_sizes() {
        assert_eq!(std::mem::size_of::<MapCreateAttr>(), 44);
        assert_eq!(std::mem::size_of::<MapElemAttr>(), 32);
        assert_eq!(std::mem::size_of::<ProgLoadAttr>(), 72);
        assert_eq!(std::mem::size_of::<ProgAttachAttr>(), 20);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn attach_reports_that_linux_is_required() {
        let policy = ContainerNetworkPolicy::default();
        let err = CgroupEbpfGuard::attach(Path::new("/sys/fs/cgroup/kiri/c1"), &policy).unwrap_err();
        assert!(err.contains("requires Linux"), "{err}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attach_to_missing_cgroup_fails_cleanly() {
        let policy = ContainerNetworkPolicy::default();
        // Fails without CAP_BPF (EPERM) or at the cgroup open; either way it must not panic or leak.
        assert!(CgroupEbpfGuard::attach(Path::new("/nonexistent/kiri-cgroup"), &policy).is_err());
        assert!(CgroupFlowCollector::attach(Path::new("/nonexistent/kiri-cgroup")).is_err());
    }

    // -----------------------------------------------------------------------------------------
    // Flow tracker bytecode & interpreter tests
    // -----------------------------------------------------------------------------------------

    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    struct SimFlowMap {
        fd: i32,
        entries: HashMap<FlowKey, FlowValue>,
    }

    impl SimFlowMap {
        fn new(fd: i32) -> Self {
            Self {
                fd,
                entries: HashMap::new(),
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FlowReg {
        Uninit,
        Scalar(u64),
        Ctx,
        Stack(i64),
        MapFd(i32),
        MapValue(FlowKey),
    }

    fn decode_flow_key(bytes: &[u8]) -> FlowKey {
        assert_eq!(bytes.len(), 16);
        FlowKey {
            src_ip: u32::from_ne_bytes(bytes[0..4].try_into().unwrap()),
            dst_ip: u32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
            src_port: u16::from_ne_bytes(bytes[8..10].try_into().unwrap()),
            dst_port: u16::from_ne_bytes(bytes[10..12].try_into().unwrap()),
            proto: bytes[12],
            direction: bytes[13],
            _pad: u16::from_ne_bytes(bytes[14..16].try_into().unwrap()),
        }
    }

    fn decode_flow_value(bytes: &[u8]) -> FlowValue {
        assert_eq!(bytes.len(), 24);
        FlowValue {
            packets: u64::from_ne_bytes(bytes[0..8].try_into().unwrap()),
            bytes: u64::from_ne_bytes(bytes[8..16].try_into().unwrap()),
            dropped: u64::from_ne_bytes(bytes[16..24].try_into().unwrap()),
        }
    }

    fn run_flow_prog(prog: &[BpfInsn], packet: &[u8], skb_len: u32, map: &mut SimFlowMap) -> Result<u64, String> {
        let mut regs = [FlowReg::Uninit; 11];
        regs[1] = FlowReg::Ctx;
        regs[10] = FlowReg::Stack(STACK_LEN as i64);
        let mut stack: [Option<u8>; STACK_LEN] = [None; STACK_LEN];
        let mut ctx = [0u8; CTX_LEN];
        ctx[..4].copy_from_slice(&skb_len.to_le_bytes());

        let mut pc = 0usize;
        for _ in 0..4096 {
            let insn = *prog.get(pc).ok_or_else(|| format!("pc {pc} out of range"))?;
            let dst = insn.dst() as usize;
            let src = insn.src() as usize;
            if dst > 10 || src > 10 {
                return Err(format!("pc {pc}: invalid register"));
            }
            let mut next = pc + 1;
            match insn.code {
                c if c == BPF_LD | BPF_DW | BPF_IMM => {
                    if insn.src() != BPF_PSEUDO_MAP_FD || insn.imm != map.fd {
                        return Err(format!("pc {pc}: invalid map fd load"));
                    }
                    regs[dst] = FlowReg::MapFd(insn.imm);
                    next = pc + 2;
                }
                c if c == BPF_ALU64 | BPF_MOV | BPF_X => {
                    let val = match regs[src] {
                        FlowReg::Uninit => return Err(format!("pc {pc}: read uninit r{src}")),
                        v => v,
                    };
                    regs[dst] = val;
                }
                c if c == BPF_ALU64 | BPF_MOV | BPF_K => {
                    regs[dst] = FlowReg::Scalar(insn.imm as i64 as u64);
                }
                c if c == BPF_ALU64 | BPF_ADD | BPF_K => {
                    regs[dst] = match regs[dst] {
                        FlowReg::Scalar(v) => FlowReg::Scalar((v as i64).wrapping_add(insn.imm as i64) as u64),
                        FlowReg::Stack(addr) => FlowReg::Stack(addr + insn.imm as i64),
                        _ => return Err(format!("pc {pc}: invalid add imm")),
                    };
                }
                c if c == BPF_ALU64 | BPF_ADD | BPF_X => {
                    let rhs = match regs[src] {
                        FlowReg::Scalar(v) => v,
                        _ => return Err(format!("pc {pc}: invalid add rhs")),
                    };
                    regs[dst] = match regs[dst] {
                        FlowReg::Scalar(v) => FlowReg::Scalar(v.wrapping_add(rhs)),
                        _ => return Err(format!("pc {pc}: invalid add lhs")),
                    };
                }
                c if c == BPF_ALU64 | BPF_AND | BPF_K => {
                    regs[dst] = match regs[dst] {
                        FlowReg::Scalar(v) => FlowReg::Scalar(v & (insn.imm as i64 as u64)),
                        _ => return Err(format!("pc {pc}: invalid and imm")),
                    };
                }
                c if (c & 0x07) == BPF_LDX && (c & 0xe0) == BPF_MEM => {
                    let size = match c & 0x18 {
                        BPF_B => 1,
                        BPF_H => 2,
                        BPF_W => 4,
                        BPF_DW => 8,
                        _ => unreachable!(),
                    };
                    let bytes: Vec<u8> = match regs[src] {
                        FlowReg::Ctx => {
                            let start = insn.off as usize;
                            if insn.off < 0 || start + size > CTX_LEN {
                                return Err(format!("pc {pc}: ctx load out of bounds"));
                            }
                            ctx[start..start + size].to_vec()
                        }
                        FlowReg::Stack(addr) => read_stack(&stack, addr + insn.off as i64, size, pc)?,
                        FlowReg::MapValue(key) => {
                            let val = map.entries.get(&key).ok_or_else(|| format!("pc {pc}: missing map value"))?;
                            let mut raw = [0u8; 24];
                            raw[0..8].copy_from_slice(&val.packets.to_ne_bytes());
                            raw[8..16].copy_from_slice(&val.bytes.to_ne_bytes());
                            raw[16..24].copy_from_slice(&val.dropped.to_ne_bytes());
                            let start = insn.off as usize;
                            if insn.off < 0 || start + size > 24 {
                                return Err(format!("pc {pc}: map value load out of bounds"));
                            }
                            raw[start..start + size].to_vec()
                        }
                        _ => return Err(format!("pc {pc}: load through non-pointer")),
                    };
                    let mut buf = [0u8; 8];
                    buf[..size].copy_from_slice(&bytes);
                    regs[dst] = FlowReg::Scalar(u64::from_le_bytes(buf));
                }
                c if ((c & 0x07) == BPF_STX || (c & 0x07) == BPF_ST) && (c & 0xe0) == BPF_MEM => {
                    let size = match c & 0x18 {
                        BPF_B => 1,
                        BPF_H => 2,
                        BPF_W => 4,
                        BPF_DW => 8,
                        _ => unreachable!(),
                    };
                    let val = if (c & 0x07) == BPF_STX {
                        match regs[src] {
                            FlowReg::Scalar(v) => v,
                            _ => return Err(format!("pc {pc}: store non-scalar")),
                        }
                    } else {
                        insn.imm as i64 as u64
                    };
                    let bytes = val.to_le_bytes();
                    match regs[dst] {
                        FlowReg::Stack(addr) => {
                            let start = addr + insn.off as i64;
                            if start < 0 || start as usize + size > STACK_LEN {
                                return Err(format!("pc {pc}: stack store out of bounds"));
                            }
                            for (i, slot) in stack[start as usize..start as usize + size].iter_mut().enumerate() {
                                *slot = Some(bytes[i]);
                            }
                        }
                        FlowReg::MapValue(key) => {
                            let entry = map.entries.get_mut(&key).ok_or_else(|| format!("pc {pc}: missing map entry"))?;
                            let mut raw = [0u8; 24];
                            raw[0..8].copy_from_slice(&entry.packets.to_ne_bytes());
                            raw[8..16].copy_from_slice(&entry.bytes.to_ne_bytes());
                            raw[16..24].copy_from_slice(&entry.dropped.to_ne_bytes());
                            let start = insn.off as usize;
                            if insn.off < 0 || start + size > 24 {
                                return Err(format!("pc {pc}: map store out of bounds"));
                            }
                            raw[start..start + size].copy_from_slice(&bytes[..size]);
                            *entry = decode_flow_value(&raw);
                        }
                        _ => return Err(format!("pc {pc}: store through invalid pointer")),
                    }
                }
                c if c == BPF_JMP | BPF_JA => {
                    if insn.off < 0 {
                        return Err(format!("pc {pc}: backward jump"));
                    }
                    next = pc + 1 + insn.off as usize;
                }
                c if c == BPF_JMP | BPF_JEQ | BPF_K || c == BPF_JMP | BPF_JNE | BPF_K => {
                    if insn.off < 0 {
                        return Err(format!("pc {pc}: backward jump"));
                    }
                    let want_eq = c == BPF_JMP | BPF_JEQ | BPF_K;
                    let is_eq = match regs[dst] {
                        FlowReg::Scalar(v) => v == insn.imm as i64 as u64,
                        FlowReg::MapValue(_) => false,
                        FlowReg::Uninit => return Err(format!("pc {pc}: compare uninit r{dst}")),
                        _ => false,
                    };
                    if is_eq == want_eq {
                        next = pc + 1 + insn.off as usize;
                    }
                }
                c if c == BPF_JMP | BPF_CALL => {
                    match insn.imm {
                        BPF_FUNC_SKB_LOAD_BYTES => {
                            if !matches!(regs[1], FlowReg::Ctx) {
                                return Err(format!("pc {pc}: skb_load_bytes r1 must be ctx"));
                            }
                            let off = match regs[2] {
                                FlowReg::Scalar(v) => v as usize,
                                _ => return Err(format!("pc {pc}: skb_load_bytes r2 must be scalar")),
                            };
                            let dst_stack = match regs[3] {
                                FlowReg::Stack(addr) => addr,
                                _ => return Err(format!("pc {pc}: skb_load_bytes r3 must be stack")),
                            };
                            let len = match regs[4] {
                                FlowReg::Scalar(v) => v as usize,
                                _ => return Err(format!("pc {pc}: skb_load_bytes r4 must be scalar")),
                            };
                            if dst_stack < 0 || dst_stack as usize + len > STACK_LEN {
                                return Err(format!("pc {pc}: skb_load_bytes stack out of bounds"));
                            }
                            if off + len <= packet.len() {
                                for (i, b) in packet[off..off + len].iter().enumerate() {
                                    stack[dst_stack as usize + i] = Some(*b);
                                }
                                regs[0] = FlowReg::Scalar(0);
                            } else {
                                regs[0] = FlowReg::Scalar((-14i64) as u64); // -EFAULT
                            }
                        }
                        BPF_FUNC_MAP_LOOKUP_ELEM => {
                            if regs[1] != FlowReg::MapFd(map.fd) {
                                return Err(format!("pc {pc}: lookup on unknown map"));
                            }
                            let key_addr = match regs[2] {
                                FlowReg::Stack(addr) => addr,
                                _ => return Err(format!("pc {pc}: lookup r2 must be stack")),
                            };
                            let key_bytes = read_stack(&stack, key_addr, 16, pc)?;
                            let key = decode_flow_key(&key_bytes);
                            regs[0] = if map.entries.contains_key(&key) {
                                FlowReg::MapValue(key)
                            } else {
                                FlowReg::Scalar(0)
                            };
                        }
                        BPF_FUNC_MAP_UPDATE_ELEM => {
                            if regs[1] != FlowReg::MapFd(map.fd) {
                                return Err(format!("pc {pc}: update on unknown map"));
                            }
                            let key_addr = match regs[2] {
                                FlowReg::Stack(addr) => addr,
                                _ => return Err(format!("pc {pc}: update r2 must be stack")),
                            };
                            let val_addr = match regs[3] {
                                FlowReg::Stack(addr) => addr,
                                _ => return Err(format!("pc {pc}: update r3 must be stack")),
                            };
                            let key = decode_flow_key(&read_stack(&stack, key_addr, 16, pc)?);
                            let val = decode_flow_value(&read_stack(&stack, val_addr, 24, pc)?);
                            map.entries.insert(key, val);
                            regs[0] = FlowReg::Scalar(0);
                        }
                        other => return Err(format!("pc {pc}: unsupported helper {other}")),
                    }
                    for r in regs.iter_mut().take(6).skip(1) {
                        *r = FlowReg::Uninit;
                    }
                }
                c if c == BPF_JMP | BPF_EXIT => {
                    return match regs[0] {
                        FlowReg::Scalar(v) => Ok(v),
                        _ => Err(format!("pc {pc}: r0 is not scalar at exit")),
                    };
                }
                other => return Err(format!("pc {pc}: unsupported opcode {other:#04x}")),
            }
            pc = next;
        }
        Err("step limit exceeded".to_string())
    }

    fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    #[test]
    fn flow_abi_structs_have_exact_kernel_layout() {
        assert_eq!(std::mem::size_of::<FlowKey>(), 16);
        assert_eq!(std::mem::offset_of!(FlowKey, src_ip), 0);
        assert_eq!(std::mem::offset_of!(FlowKey, dst_ip), 4);
        assert_eq!(std::mem::offset_of!(FlowKey, src_port), 8);
        assert_eq!(std::mem::offset_of!(FlowKey, dst_port), 10);
        assert_eq!(std::mem::offset_of!(FlowKey, proto), 12);
        assert_eq!(std::mem::offset_of!(FlowKey, direction), 13);
        assert_eq!(std::mem::offset_of!(FlowKey, _pad), 14);

        assert_eq!(std::mem::size_of::<FlowValue>(), 24);
        assert_eq!(std::mem::offset_of!(FlowValue, packets), 0);
        assert_eq!(std::mem::offset_of!(FlowValue, bytes), 8);
        assert_eq!(std::mem::offset_of!(FlowValue, dropped), 16);
    }

    #[test]
    fn flow_tracker_prog_passes_structural_and_helper_checks() {
        for dir in [FLOW_DIR_INGRESS, FLOW_DIR_EGRESS] {
            let prog = build_cgroup_flow_tracker_prog(77, dir);
            static_check(&prog).unwrap_or_else(|e| panic!("dir={dir}: {e}"));

            // Check stack offsets stay inside [-512, 0) and helper IDs are only expected helpers.
            let mut helpers = Vec::new();
            for insn in &prog {
                let class = insn.code & 0x07;
                if (class == BPF_LDX || class == BPF_STX || class == BPF_ST)
                    && ((class == BPF_LDX && insn.src() == R10) || (class != BPF_LDX && insn.dst() == R10))
                {
                    assert!(
                        insn.off < 0 && insn.off >= -STACK_BYTES,
                        "stack offset {} out of bounds",
                        insn.off
                    );
                }
                if insn.code == BPF_JMP | BPF_CALL {
                    helpers.push(insn.imm);
                }
            }
            assert_eq!(
                helpers,
                vec![
                    BPF_FUNC_SKB_LOAD_BYTES,
                    BPF_FUNC_SKB_LOAD_BYTES,
                    BPF_FUNC_MAP_LOOKUP_ELEM,
                    BPF_FUNC_MAP_UPDATE_ELEM,
                ]
            );
            // Final two instructions must return 1 (ALLOW).
            let len = prog.len();
            assert_eq!(prog[len - 2], mov64_imm(R0, 1));
            assert_eq!(prog[len - 1], exit());
        }
    }

    #[test]
    fn flow_tracker_records_tcp_udp_icmp_and_always_allows() {
        let mut map = SimFlowMap::new(99);
        let egress = build_cgroup_flow_tracker_prog(99, FLOW_DIR_EGRESS);
        let ingress = build_cgroup_flow_tracker_prog(99, FLOW_DIR_INGRESS);

        let tcp_pkt = make_ipv4_packet(Ipv4Addr::new(10, 42, 0, 10), Ipv4Addr::new(10, 42, 0, 20), 6, 51234, 443);
        assert_eq!(run_flow_prog(&egress, &tcp_pkt, 128, &mut map), Ok(1));
        assert_eq!(run_flow_prog(&egress, &tcp_pkt, 256, &mut map), Ok(1));

        let udp_pkt = make_ipv4_packet(Ipv4Addr::new(10, 42, 0, 20), Ipv4Addr::new(8, 8, 8, 8), 17, 45000, 53);
        assert_eq!(run_flow_prog(&ingress, &udp_pkt, 80, &mut map), Ok(1));

        // ICMP has no TCP/UDP ports, so ports remain 0.
        let icmp_pkt = make_ipv4_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2), 1, 999, 888);
        assert_eq!(run_flow_prog(&egress, &icmp_pkt, 64, &mut map), Ok(1));

        assert_eq!(map.entries.len(), 3);

        let tcp_entry = map
            .entries
            .iter()
            .find(|(k, _)| k.proto == 6)
            .expect("tcp flow recorded");
        assert_eq!(tcp_entry.0.src_ipv4(), Ipv4Addr::new(10, 42, 0, 10));
        assert_eq!(tcp_entry.0.dst_ipv4(), Ipv4Addr::new(10, 42, 0, 20));
        assert_eq!(tcp_entry.0.src_port_host(), 51234);
        assert_eq!(tcp_entry.0.dst_port_host(), 443);
        assert_eq!(tcp_entry.0.direction, FLOW_DIR_EGRESS);
        assert_eq!(tcp_entry.0._pad, 0);
        assert_eq!(*tcp_entry.1, FlowValue { packets: 2, bytes: 384, dropped: 0 });

        let udp_entry = map
            .entries
            .iter()
            .find(|(k, _)| k.proto == 17)
            .expect("udp flow recorded");
        assert_eq!(udp_entry.0.dst_port_host(), 53);
        assert_eq!(udp_entry.0.direction, FLOW_DIR_INGRESS);
        assert_eq!(*udp_entry.1, FlowValue { packets: 1, bytes: 80, dropped: 0 });

        let icmp_entry = map
            .entries
            .iter()
            .find(|(k, _)| k.proto == 1)
            .expect("icmp flow recorded");
        assert_eq!(icmp_entry.0.src_port_host(), 0);
        assert_eq!(icmp_entry.0.dst_port_host(), 0);
        assert_eq!(*icmp_entry.1, FlowValue { packets: 1, bytes: 64, dropped: 0 });
    }

    #[test]
    fn flow_tracker_ignores_ipv6_and_truncated_packets_safely() {
        let mut map = SimFlowMap::new(99);
        let prog = build_cgroup_flow_tracker_prog(99, FLOW_DIR_EGRESS);

        // IPv6 packet (version nibble 6): skipped cleanly, still returns 1.
        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        assert_eq!(run_flow_prog(&prog, &ipv6, 40, &mut map), Ok(1));

        // Truncated packet (< 20 bytes): bpf_skb_load_bytes returns error, still returns 1.
        let tiny = vec![0x45u8; 10];
        assert_eq!(run_flow_prog(&prog, &tiny, 10, &mut map), Ok(1));

        assert!(map.entries.is_empty());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn flow_collector_reports_linux_required_off_linux() {
        let err = CgroupFlowCollector::attach_root().unwrap_err();
        assert!(err.contains("requires Linux"), "{err}");
    }
}
