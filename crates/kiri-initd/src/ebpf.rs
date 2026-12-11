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
const BPF_PROG_LOAD: u32 = 5;
const BPF_PROG_ATTACH: u32 = 8;
const BPF_PROG_DETACH: u32 = 9;

const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
pub const BPF_CGROUP_INET_INGRESS: u32 = 0;
pub const BPF_CGROUP_INET_EGRESS: u32 = 1;
pub const BPF_F_ALLOW_MULTI: u32 = 2;
const BPF_ANY: u64 = 0;

const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;

// Instruction classes, sizes, modes and operations (linux/bpf_common.h).
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;

const BPF_W: u8 = 0x00;
const BPF_DW: u8 = 0x18;

const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;

const BPF_ADD: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_MOV: u8 = 0xb0;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R6: u8 = 6;
const R7: u8 = 7;
const R8: u8 = 8;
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
        self.fixups.push((self.insns.len(), label));
        self.emit(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, reg, 0, 0, 0));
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
    }
}
