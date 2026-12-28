//! Container hardening for a workload's init: capability bounding, `PR_SET_NO_NEW_PRIVS`, and a
//! default seccomp BPF filter that returns EPERM for syscalls reaching outside the container.
//!
//! Call order in the container init: mounts and pivot_root first, then `drop_capabilities`,
//! then `apply_default_seccomp`, then execve. Non-Linux builds get no-op stubs so the tests run
//! on macOS.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("kiri-initd seccomp filter supports only aarch64 and x86_64");

// Capability numbers from linux/capability.h.
pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
#[cfg(test)]
const CAP_SYS_CHROOT: u32 = 18;

/// Capabilities a default container keeps. Everything else leaves the bounding set, so it can
/// never come back through execve. `CAP_SYS_CHROOT` is intentionally excluded to prevent chroot
/// escapes even when falling back from `pivot_root`.
const KEEP_CAPS: [u32; 9] = [
    CAP_CHOWN,
    CAP_DAC_OVERRIDE,
    CAP_FOWNER,
    CAP_FSETID,
    CAP_KILL,
    CAP_SETGID,
    CAP_SETUID,
    CAP_SETPCAP,
    CAP_NET_BIND_SERVICE,
];

/// Highest capability number probed when clearing the bounding set. Kernels reject unknown
/// numbers with EINVAL, which is ignored.
const CAP_PROBE_MAX: u32 = 63;

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// `AUDIT_ARCH_*` values from linux/audit.h.
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;

/// x86-64 numbers x32 syscalls from this bit upward; they would slip past the deny list.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
const SECCOMP_DATA_ARGS0_LO: u32 = 16;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
#[cfg(target_arch = "x86_64")]
const BPF_JGE_K: u16 = 0x35;
const BPF_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const EPERM: u32 = 1;
const ENOSYS: u32 = 38;

/// Bitmask covering all Linux `CLONE_NEW*` namespace creation flags passed to `clone(2)`:
/// `CLONE_NEWTIME` (0x80), `CLONE_NEWNS` (0x0002_0000), `CLONE_NEWCGROUP` (0x0200_0000),
/// `CLONE_NEWUTS` (0x0400_0000), `CLONE_NEWIPC` (0x0800_0000), `CLONE_NEWUSER` (0x1000_0000),
/// `CLONE_NEWPID` (0x2000_0000), and `CLONE_NEWNET` (0x4000_0000).
pub const CLONE_NEW_NAMESPACE_MASK: u32 = 0x7E02_0080;

/// Architecture-independent Linux syscall numbers (Linux 5.1+ unified numbering).
const SYS_IO_URING_SETUP: i64 = 425;
pub(crate) const SYS_OPEN_TREE: i64 = 428;
pub(crate) const SYS_MOVE_MOUNT: i64 = 429;
const SYS_FSOPEN: i64 = 430;
const SYS_FSCONFIG: i64 = 431;
const SYS_FSMOUNT: i64 = 432;
const SYS_FSPICK: i64 = 433;
const SYS_CLONE3: i64 = 435;
const SYS_MOUNT_SETATTR: i64 = 442;

#[cfg(target_arch = "aarch64")]
const SYS_CLONE_NR: u32 = 220;
#[cfg(target_arch = "x86_64")]
const SYS_CLONE_NR: u32 = 56;

#[cfg(target_os = "linux")]
const PR_SET_SECCOMP: libc::c_int = 22;
#[cfg(target_os = "linux")]
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

/// One classic BPF instruction (`struct sock_filter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const fn stmt(code: u16, k: u32) -> Insn {
    Insn { code, jt: 0, jf: 0, k }
}

const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Insn {
    Insn { code, jt, jf, k }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Bitmask of the capabilities a default container keeps.
fn keep_mask() -> u64 {
    KEEP_CAPS.iter().fold(0u64, |mask, cap| mask | (1u64 << cap))
}

/// Builds a seccomp program that kills the process on an unexpected architecture, returns EPERM
/// for x32 syscalls (x86-64 only) and for every syscall in `denied`, and allows everything else.
///
/// Layout: LD arch; JEQ arch (skip kill); RET KILL; LD nr; [JGE x32]; JEQ each denied nr;
/// RET ALLOW; RET ERRNO(EPERM). Every jump that matches goes to the final RET ERRNO.
#[cfg(test)]
pub fn build_filter(audit_arch: u32, denied: &[i64]) -> Result<Vec<Insn>, String> {
    let mut prog = Vec::with_capacity(denied.len() + 8);
    let mut to_errno: Vec<usize> = Vec::with_capacity(denied.len() + 1);

    prog.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH));
    prog.push(jump(BPF_JEQ_K, audit_arch, 1, 0));
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    prog.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR));

    #[cfg(target_arch = "x86_64")]
    {
        to_errno.push(prog.len());
        prog.push(jump(BPF_JGE_K, X32_SYSCALL_BIT, 0, 0));
    }

    for nr in denied {
        let nr = u32::try_from(*nr).map_err(|_| format!("syscall number {nr} does not fit a BPF immediate"))?;
        to_errno.push(prog.len());
        prog.push(jump(BPF_JEQ_K, nr, 0, 0));
    }

    prog.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    let errno_index = prog.len();
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | EPERM));

    for index in to_errno {
        let offset = errno_index - index - 1;
        prog[index].jt = u8::try_from(offset).map_err(|_| format!("filter jump of {offset} instructions is too long"))?;
    }
    Ok(prog)
}

/// Builds the full hardened container seccomp filter:
/// - Kills on unexpected `audit_arch`.
/// - Returns `EPERM` on x32 syscalls (`x86_64` only).
/// - Returns `ENOSYS` on `clone3` (435) so runtimes fall back cleanly to `clone(2)`.
/// - Inspects `clone(2)` `args[0]` low 32-bit flags word with `BPF_JSET_K` and returns `EPERM`
///   whenever any `CLONE_NEW*` namespace bit (`CLONE_NEW_NAMESPACE_MASK`) is set, closing the
///   user-namespace escape bypass around `unshare`/`mount`.
/// - Returns `EPERM` for every syscall in `denied`, and allows everything else.
pub fn build_container_filter(
    audit_arch: u32,
    denied: &[i64],
    clone_nr: u32,
    clone3_nr: u32,
) -> Result<Vec<Insn>, String> {
    let mut prog = Vec::with_capacity(denied.len() + 14);
    let mut to_eperm: Vec<usize> = Vec::with_capacity(denied.len() + 2);
    let mut to_enosys: Vec<usize> = Vec::with_capacity(1);
    let mut to_allow: Vec<usize> = Vec::with_capacity(1);

    prog.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH));
    prog.push(jump(BPF_JEQ_K, audit_arch, 1, 0));
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    prog.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR));

    #[cfg(target_arch = "x86_64")]
    {
        to_eperm.push(prog.len());
        prog.push(jump(BPF_JGE_K, X32_SYSCALL_BIT, 0, 0));
    }

    // clone3 -> ENOSYS so libc/goroutines fall back to clone(2) where flags are filtered.
    to_enosys.push(prog.len());
    prog.push(jump(BPF_JEQ_K, clone3_nr, 0, 0));

    // If nr == clone, load args[0] low word and reject any CLONE_NEW* namespace bit with EPERM.
    prog.push(jump(BPF_JEQ_K, clone_nr, 0, 3));
    prog.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS0_LO));
    to_eperm.push(prog.len());
    prog.push(jump(BPF_JSET_K, CLONE_NEW_NAMESPACE_MASK, 0, 0));
    to_allow.push(prog.len());
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));

    for nr in denied {
        let nr = u32::try_from(*nr).map_err(|_| format!("syscall number {nr} does not fit a BPF immediate"))?;
        to_eperm.push(prog.len());
        prog.push(jump(BPF_JEQ_K, nr, 0, 0));
    }

    let _allow_index = prog.len();
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    let enosys_index = prog.len();
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | ENOSYS));
    let eperm_index = prog.len();
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | EPERM));

    for index in to_enosys {
        let offset = enosys_index - index - 1;
        prog[index].jt = u8::try_from(offset).map_err(|_| format!("enosys jump of {offset} instructions is too long"))?;
    }
    for index in to_eperm {
        let offset = eperm_index - index - 1;
        prog[index].jt = u8::try_from(offset).map_err(|_| format!("eperm jump of {offset} instructions is too long"))?;
    }
    let _ = to_allow;
    Ok(prog)
}

/// `kexec_file_load` is absent from some libc builds, so its number is set per architecture.
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: i64 = 294;
#[cfg(target_arch = "x86_64")]
const SYS_KEXEC_FILE_LOAD: i64 = 320;

/// Syscalls that reach outside the container's namespaces or the kernel's trust boundary.
#[cfg(target_os = "linux")]
fn denied_syscalls() -> Vec<i64> {
    [
        libc::SYS_kexec_load,
        SYS_KEXEC_FILE_LOAD,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_add_key,
        libc::SYS_keyctl,
        libc::SYS_request_key,
        libc::SYS_acct,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_open_by_handle_at,
        libc::SYS_unshare,
        libc::SYS_setns,
        // Modern mount API & high-risk kernel attack surface syscalls.
        SYS_OPEN_TREE,
        SYS_MOVE_MOUNT,
        SYS_FSOPEN,
        SYS_FSCONFIG,
        SYS_FSMOUNT,
        SYS_FSPICK,
        SYS_MOUNT_SETATTR,
        SYS_IO_URING_SETUP,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
    ]
    .to_vec()
}

/// Drops every capability outside the default container set from the bounding set, then limits
/// the effective, permitted and inheritable sets to that set. Fails closed: returns an error if
/// any capability drop or `capset` call fails so the caller refuses to exec the workload.
#[cfg(target_os = "linux")]
pub fn drop_capabilities() -> Result<(), String> {
    let keep = keep_mask();
    // The bounding set goes first: PR_CAPBSET_DROP needs CAP_SETPCAP, which is still held here.
    for cap in 0..=CAP_PROBE_MAX {
        if keep & (1u64 << cap) != 0 {
            continue;
        }
        // SAFETY: PR_CAPBSET_DROP takes plain integer arguments.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap), 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINVAL) {
                return Err(format!("drop capability {cap} from bounding set failed: {err}"));
            }
        }
    }

    let header = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let data = [
        CapData { effective: keep as u32, permitted: keep as u32, inheritable: keep as u32 },
        CapData { effective: (keep >> 32) as u32, permitted: (keep >> 32) as u32, inheritable: (keep >> 32) as u32 },
    ];
    // SAFETY: header and the two data structs match the v3 capset layout and outlive the call.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if rc != 0 {
        return Err(format!("capset to the default container set failed: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Sets PR_SET_NO_NEW_PRIVS and installs the default seccomp filter. Returns an error if either
/// step fails; the caller must then not exec the workload.
#[cfg(target_os = "linux")]
pub fn apply_default_seccomp() -> Result<(), String> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) } != 0 {
        return Err(format!("PR_SET_NO_NEW_PRIVS failed: {}", std::io::Error::last_os_error()));
    }

    let prog = build_container_filter(AUDIT_ARCH, &denied_syscalls(), SYS_CLONE_NR, SYS_CLONE3 as u32)?;
    let filters: Vec<libc::sock_filter> = prog.iter().map(|i| libc::sock_filter { code: i.code, jt: i.jt, jf: i.jf, k: i.k }).collect();
    let len = u16::try_from(filters.len()).map_err(|_| "seccomp program is too long".to_string())?;
    let fprog = libc::sock_fprog { len, filter: filters.as_ptr() as *mut libc::sock_filter };

    // SAFETY: fprog points at the filter array, both live for the duration of the call, which
    // copies the program into the kernel.
    let rc = unsafe { libc::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog as *const libc::sock_fprog as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    if rc != 0 {
        return Err(format!("installing seccomp filter failed: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn drop_capabilities() -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_default_seccomp() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the filter the way the kernel does for one syscall + `args[0]` low word and returns the action value.
    fn run_with_arg0(prog: &[Insn], arch: u32, nr: u32, arg0_lo: u32) -> u32 {
        let mut acc = 0u32;
        let mut pc = 0usize;
        loop {
            let insn = prog[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        SECCOMP_DATA_NR => nr,
                        SECCOMP_DATA_ARCH => arch,
                        SECCOMP_DATA_ARGS0_LO => arg0_lo,
                        other => panic!("unexpected load offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JEQ_K => {
                    let taken = if acc == insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(taken);
                }
                #[cfg(target_arch = "x86_64")]
                BPF_JGE_K => {
                    let taken = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(taken);
                }
                BPF_JSET_K => {
                    let taken = if (acc & insn.k) != 0 { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(taken);
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    fn run(prog: &[Insn], arch: u32, nr: u32) -> u32 {
        run_with_arg0(prog, arch, nr, 0)
    }

    const FAKE_DENIED: [i64; 3] = [101, 202, 303];
    const ERRNO_EPERM: u32 = SECCOMP_RET_ERRNO | EPERM;

    #[test]
    fn audit_arch_matches_build_target() {
        let expected = if cfg!(target_arch = "aarch64") { 0xC000_00B7 } else { 0xC000_003E };
        assert_eq!(AUDIT_ARCH, expected);
    }

    #[test]
    fn filter_length_matches_layout() {
        let prog = build_filter(AUDIT_ARCH, &FAKE_DENIED).unwrap();
        let x32_extra = if cfg!(target_arch = "x86_64") { 1 } else { 0 };
        // arch load, arch check, kill, nr load, [x32 check], denied list, allow, errno
        assert_eq!(prog.len(), 4 + x32_extra + FAKE_DENIED.len() + 2);
        assert_eq!(prog[2].code, BPF_RET_K);
        assert_eq!(prog[2].k, SECCOMP_RET_KILL_PROCESS);
        assert_eq!(prog.last().unwrap().k, ERRNO_EPERM);
    }

    #[test]
    fn jump_offsets_land_on_errno_return() {
        let prog = build_filter(AUDIT_ARCH, &FAKE_DENIED).unwrap();
        let errno_index = prog.len() - 1;
        for (i, insn) in prog.iter().enumerate() {
            if insn.code == BPF_JEQ_K && insn.k != AUDIT_ARCH {
                assert_eq!(i + 1 + usize::from(insn.jt), errno_index, "denied jump at {i}");
                assert_eq!(insn.jf, 0);
            }
        }
    }

    #[test]
    fn denied_syscalls_return_eperm_and_others_are_allowed() {
        let prog = build_filter(AUDIT_ARCH, &FAKE_DENIED).unwrap();
        for nr in FAKE_DENIED {
            assert_eq!(run(&prog, AUDIT_ARCH, nr as u32), ERRNO_EPERM, "nr {nr}");
        }
        assert_eq!(run(&prog, AUDIT_ARCH, 0), SECCOMP_RET_ALLOW);
        assert_eq!(run(&prog, AUDIT_ARCH, 100), SECCOMP_RET_ALLOW);
        assert_eq!(run(&prog, AUDIT_ARCH, 304), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn wrong_architecture_is_killed() {
        let prog = build_filter(AUDIT_ARCH, &FAKE_DENIED).unwrap();
        let other_arch = if AUDIT_ARCH == 0xC000_00B7 { 0xC000_003E } else { 0xC000_00B7 };
        assert_eq!(run(&prog, other_arch, 0), SECCOMP_RET_KILL_PROCESS);
        assert_eq!(run(&prog, other_arch, 101), SECCOMP_RET_KILL_PROCESS);
    }

    #[test]
    fn empty_denied_list_allows_everything_for_matching_arch() {
        let prog = build_filter(AUDIT_ARCH, &[]).unwrap();
        assert_eq!(run(&prog, AUDIT_ARCH, 101), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn rejects_negative_syscall_numbers() {
        assert!(build_filter(AUDIT_ARCH, &[-1]).is_err());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_syscalls_are_denied_on_x86_64() {
        let prog = build_filter(AUDIT_ARCH, &FAKE_DENIED).unwrap();
        assert_eq!(run(&prog, AUDIT_ARCH, X32_SYSCALL_BIT | 1), ERRNO_EPERM);
    }

    // Dangerous capabilities that must leave the bounding set (linux/capability.h numbers).
    const CAP_NET_ADMIN: u32 = 12;
    const CAP_SYS_MODULE: u32 = 16;
    const CAP_SYS_RAWIO: u32 = 17;
    const CAP_SYS_PTRACE: u32 = 19;
    const CAP_SYS_ADMIN: u32 = 21;
    const CAP_SYS_BOOT: u32 = 22;
    const CAP_SYS_TIME: u32 = 25;
    const CAP_PERFMON: u32 = 38;
    const CAP_BPF: u32 = 39;

    #[test]
    fn keep_set_excludes_dangerous_capabilities() {
        let keep = keep_mask();
        for cap in [CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_BOOT, CAP_SYS_PTRACE, CAP_SYS_TIME, CAP_SYS_RAWIO, CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN, CAP_SYS_CHROOT] {
            assert_eq!(keep & (1u64 << cap), 0, "capability {cap} must not be kept");
        }
        for cap in [CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_FSETID, CAP_KILL, CAP_SETGID, CAP_SETUID, CAP_SETPCAP, CAP_NET_BIND_SERVICE] {
            assert_ne!(keep & (1u64 << cap), 0, "capability {cap} must be kept");
        }
        assert_eq!(keep.count_ones() as usize, KEEP_CAPS.len());
    }

    #[test]
    fn container_filter_blocks_clone_namespaces_clone3_and_modern_mount_syscalls() {
        let denied = [
            SYS_OPEN_TREE,
            SYS_MOVE_MOUNT,
            SYS_FSOPEN,
            SYS_FSCONFIG,
            SYS_FSMOUNT,
            SYS_FSPICK,
            SYS_MOUNT_SETATTR,
            SYS_IO_URING_SETUP,
        ];
        let prog = build_container_filter(AUDIT_ARCH, &denied, SYS_CLONE_NR, SYS_CLONE3 as u32).unwrap();
        let errno_enosys = SECCOMP_RET_ERRNO | ENOSYS;
        // clone3 must return ENOSYS so runtimes fall back to clone(2).
        assert_eq!(run_with_arg0(&prog, AUDIT_ARCH, SYS_CLONE3 as u32, 0), errno_enosys);
        // clone(CLONE_NEWUSER | CLONE_NEWNS) must be blocked with EPERM.
        assert_eq!(run_with_arg0(&prog, AUDIT_ARCH, SYS_CLONE_NR, 0x1002_0000), ERRNO_EPERM);
        assert_eq!(run_with_arg0(&prog, AUDIT_ARCH, SYS_CLONE_NR, 0x0000_0080), ERRNO_EPERM); // CLONE_NEWTIME
        // Normal thread / fork clone flags must still be allowed.
        let thread_flags = 0x003D_0F00; // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
        assert_eq!(run_with_arg0(&prog, AUDIT_ARCH, SYS_CLONE_NR, thread_flags), SECCOMP_RET_ALLOW);
        assert_eq!(run_with_arg0(&prog, AUDIT_ARCH, SYS_CLONE_NR, 17), SECCOMP_RET_ALLOW); // SIGCHLD fork
        // Modern mount + io_uring syscalls must return EPERM.
        for nr in denied {
            assert_eq!(run(&prog, AUDIT_ARCH, nr as u32), ERRNO_EPERM, "nr {nr}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_denied_list_fits_jump_range_and_has_expected_size() {
        let denied = denied_syscalls();
        assert_eq!(denied.len(), 32);
        let prog = build_container_filter(AUDIT_ARCH, &denied, SYS_CLONE_NR, SYS_CLONE3 as u32).unwrap();
        assert_eq!(run(&prog, AUDIT_ARCH, libc::SYS_bpf as u32), ERRNO_EPERM);
        assert_eq!(run(&prog, AUDIT_ARCH, libc::SYS_unshare as u32), ERRNO_EPERM);
        assert_eq!(run(&prog, AUDIT_ARCH, SYS_FSOPEN as u32), ERRNO_EPERM);
        assert_eq!(run(&prog, AUDIT_ARCH, SYS_IO_URING_SETUP as u32), ERRNO_EPERM);
        assert_eq!(run_with_arg0(&prog, AUDIT_ARCH, SYS_CLONE_NR, 0x1002_0000), ERRNO_EPERM);
        assert_eq!(run_with_arg0(&prog, AUDIT_ARCH, SYS_CLONE3 as u32, 0), SECCOMP_RET_ERRNO | ENOSYS);
        assert_eq!(run(&prog, AUDIT_ARCH, libc::SYS_read as u32), SECCOMP_RET_ALLOW);
        assert_eq!(run(&prog, AUDIT_ARCH, libc::SYS_write as u32), SECCOMP_RET_ALLOW);
    }
}
