//! Cross-platform private file writer for keys, tokens, and credentials.
//!
//! - For regular files, resolves symlinked destinations to their target path, creates a unique
//!   sibling temporary file with `create_new(true)`, applies restrictive permissions directly to
//!   the open file handle before writing any secret bytes (mode `0600` on Unix; a protected NTFS
//!   DACL granting full access only to the current user, `SYSTEM`, and `Administrators` with
//!   inheritance stripped on Windows via `SetSecurityInfo` with `WRITE_DAC`), syncs, and
//!   atomically renames into place. Existing destination files are never truncated if permission
//!   enforcement fails, and pre-existing temporary siblings are never removed on collision.
//! - For device / stream paths (such as `/dev/stdout`, `/dev/fd/*`, `/proc/self/fd/*`, or pipes),
//!   writes directly without attempting temp-file replacement or failing on `sync_all`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns `true` for OS stream/device paths (like `/dev/stdout` redirected to a regular file)
/// where creating a sibling temp file in the device directory would fail.
fn is_direct_stream_path(path: &Path) -> bool {
    #[cfg(unix)]
    {
        if let Some(s) = path.to_str() {
            if matches!(s, "/dev/stdout" | "/dev/stderr" | "/dev/null" | "/dev/tty")
                || s.starts_with("/dev/fd/")
                || s.starts_with("/proc/self/fd/")
            {
                return true;
            }
            if let Some(rest) = s.strip_prefix("/proc/")
                && let Some((pid, tail)) = rest.split_once('/')
                && !pid.is_empty()
                && pid.bytes().all(|b| b.is_ascii_digit())
                && tail.starts_with("fd/")
            {
                return true;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    false
}

/// Tightens permissions on an open file handle so only the current user (plus SYSTEM and
/// Administrators on Windows) can read or write it.
fn restrict_private_handle(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        restrict_windows_handle_acl(file.as_raw_handle())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Ok(())
    }
}

fn resolve_symlink_target(path: &Path) -> io::Result<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut cur = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link_target = fs::read_link(&cur)?;
                cur = if link_target.is_absolute() {
                    link_target
                } else {
                    cur.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(link_target)
                };
            }
            Ok(_) => return Ok(cur),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(cur),
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("too many symlink levels resolving {}", path.display()),
    ))
}

/// Writes `bytes` to `path`, creating parent directories if needed and locking down permissions
/// on a sibling temporary file handle before any secret bytes are written or swapped into place.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Device paths (including `/dev/stdout` redirected to a file) and non-regular destinations
    // (such as pipes or character devices) cannot be atomically replaced via rename or fsync'd.
    if is_direct_stream_path(path)
        || fs::metadata(path).is_ok_and(|meta| !meta.is_file())
    {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.write_all(bytes)?;
        file.flush()?;
        return Ok(());
    }

    // Preserve symlinked destinations (including chained and dangling symlinks such as a
    // symlinked `~/.kiri/config.toml`) by atomically updating the final resolved target file
    // rather than replacing any symlink along the chain.
    let target = resolve_symlink_target(path)?;

    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let (tmp, mut file) = create_unique_sibling_tmp(&target)?;
    let write_res = (|| -> io::Result<()> {
        // Enforce permissions on the open handle before writing any secret bytes so there is no
        // pathname TOCTOU and any failure leaves an existing destination file completely intact.
        restrict_private_handle(&file)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &target)?;
        Ok(())
    })();

    if write_res.is_err() {
        // Only reached after `create_new(true)` succeeded, so `tmp` belongs exclusively to us.
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn create_unique_sibling_tmp(target: &Path) -> io::Result<(PathBuf, File)> {
    const MAX_ATTEMPTS: usize = 64;
    let pid = std::process::id();
    let base_name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "kiri-secret".into());

    for _ in 0..MAX_ATTEMPTS {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut name = base_name.clone();
        name.push(format!(".tmp.{pid}.{seq}"));
        let tmp = target.with_file_name(name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // `SetSecurityInfo(..., DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION)`
            // requires `WRITE_DAC` on the handle; Rust's `.write(true)` alone requests `GENERIC_WRITE`
            // without `WRITE_DAC`.
            const GENERIC_WRITE: u32 = 0x4000_0000;
            const WRITE_DAC: u32 = 0x0004_0000;
            opts.access_mode(GENERIC_WRITE | WRITE_DAC);
        }
        match opts.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary sibling file after 64 attempts",
    ))
}

#[cfg(windows)]
fn restrict_windows_handle_acl(handle: *mut std::ffi::c_void) -> io::Result<()> {
    use std::ffi::c_void;
    use std::mem::{align_of, size_of};
    use std::ptr;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    const _: () = assert!(align_of::<usize>() >= align_of::<TokenUser>());

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_info_class: u32,
            token_info: *mut c_void,
            token_info_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    fn current_user_sid() -> io::Result<String> {
        let mut token: *mut c_void = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a valid pseudo-handle; token is closed below.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(io::Error::last_os_error());
        }
        let res = (|| -> io::Result<String> {
            let mut needed: u32 = 0;
            // SAFETY: querying required buffer size with null buffer and zero length.
            unsafe {
                GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
            }
            let min_bytes = size_of::<TokenUser>();
            if (needed as usize) < min_bytes {
                return Err(io::Error::last_os_error());
            }
            let words = (needed as usize).div_ceil(size_of::<usize>());
            let mut buf = vec![0usize; words];
            let buf_bytes = u32::try_from(buf.len().saturating_mul(size_of::<usize>()))
                .map_err(|_| io::Error::other("Windows TokenUser buffer size overflow"))?;
            let mut returned: u32 = 0;
            // SAFETY: `buf` is usize-aligned (>= align_of::<TokenUser>()) and has `buf_bytes` capacity.
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TOKEN_USER_CLASS,
                    buf.as_mut_ptr().cast(),
                    buf_bytes,
                    &mut returned,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if (returned as usize) < min_bytes {
                return Err(io::Error::other("Windows TokenUser buffer shorter than TokenUser"));
            }
            // SAFETY: `buf` is aligned for `TokenUser` and GetTokenInformation wrote at least `size_of::<TokenUser>()` bytes.
            let sid = unsafe { (*(buf.as_ptr().cast::<TokenUser>())).user.sid };
            if sid.is_null() {
                return Err(io::Error::other("Windows TokenUser SID was null"));
            }
            let mut str_ptr: *mut u16 = ptr::null_mut();
            // SAFETY: sid points into `buf` which stays alive; str_ptr is freed via LocalFree.
            let ok = unsafe { ConvertSidToStringSidW(sid, &mut str_ptr) };
            if ok == 0 || str_ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let sid_str = {
                // SAFETY: ConvertSidToStringSidW writes a NUL-terminated UTF-16 string.
                let mut len = 0usize;
                unsafe {
                    while *str_ptr.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(str_ptr, len);
                    let s = String::from_utf16_lossy(slice);
                    LocalFree(str_ptr.cast());
                    s
                }
            };
            Ok(sid_str)
        })();
        // SAFETY: token is a valid handle returned by OpenProcessToken.
        unsafe {
            CloseHandle(token);
        }
        res
    }

    let sid = current_user_sid()?;
    // D:P = protected DACL (strips inherited ACEs); FA = FILE_ALL_ACCESS.
    let sddl: Vec<u16> = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut sd: *mut c_void = ptr::null_mut();
    // SAFETY: valid NUL-terminated SDDL string; sd is freed via LocalFree below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }
    let apply_res = (|| -> io::Result<()> {
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut c_void = ptr::null_mut();
        // SAFETY: sd is a valid self-relative security descriptor from SDDL conversion.
        let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::other("Windows security descriptor missing DACL"));
        }
        // SAFETY: `handle` is an open file handle owned by the caller with WRITE_DAC and `dacl` points inside live `sd`.
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    })();
    // SAFETY: sd was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(sd);
    }
    apply_res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_private_file_tightens_existing_permissive_file() {
        let dir = std::env::temp_dir().join(format!("kiri-proto-priv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret.key");
        fs::write(&path, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        write_private_file(&path, b"top-secret").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "top-secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Verify no leftover temp files remain beside the destination.
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(entries.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_private_file_preserves_symlinks_and_avoids_tmp_collision() {
        let dir = std::env::temp_dir().join(format!("kiri-proto-priv-edge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Pre-existing temp sibling matching next counter value must never be deleted on collision.
        let path = dir.join("config.toml");
        let next_seq = TMP_COUNTER.load(Ordering::Relaxed);
        let colliding = dir.join(format!("config.toml.tmp.{}.{next_seq}", std::process::id()));
        fs::write(&colliding, "do-not-delete").unwrap();
        write_private_file(&path, b"fresh-data").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "fresh-data");
        assert_eq!(fs::read_to_string(&colliding).unwrap(), "do-not-delete");

        // 2. Writing through a symlink preserves the symlink and updates its target cleanly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_target = dir.join("real-target.toml");
            let link_path = dir.join("linked-config.toml");
            fs::write(&real_target, "before").unwrap();
            symlink(&real_target, &link_path).unwrap();
            write_private_file(&link_path, b"after").unwrap();
            assert!(fs::symlink_metadata(&link_path).unwrap().file_type().is_symlink());
            assert_eq!(fs::read_to_string(&real_target).unwrap(), "after");
            // Dangling symlink creates target cleanly while preserving the symlink.
            let dangling_target = dir.join("not-yet-created.toml");
            let dangling_link = dir.join("dangling-config.toml");
            symlink(&dangling_target, &dangling_link).unwrap();
            write_private_file(&dangling_link, b"created").unwrap();
            assert!(fs::symlink_metadata(&dangling_link).unwrap().file_type().is_symlink());
            assert_eq!(fs::read_to_string(&dangling_target).unwrap(), "created");
            // Chained dangling symlinks (`c1 -> mid -> final`) preserve every link in the chain.
            let chain_final = dir.join("chain-final.toml");
            let chain_mid = dir.join("chain-mid.toml");
            let chain_head = dir.join("chain-head.toml");
            symlink(&chain_final, &chain_mid).unwrap();
            symlink(&chain_mid, &chain_head).unwrap();
            write_private_file(&chain_head, b"chained").unwrap();
            assert!(fs::symlink_metadata(&chain_head).unwrap().file_type().is_symlink());
            assert!(fs::symlink_metadata(&chain_mid).unwrap().file_type().is_symlink());
            assert_eq!(fs::read_to_string(&chain_final).unwrap(), "chained");
            // Device paths like /dev/null succeed without attempting temp rename.
            write_private_file(Path::new("/dev/null"), b"ok").unwrap();
            assert!(is_direct_stream_path(Path::new("/dev/stdout")));
            assert!(is_direct_stream_path(Path::new("/dev/fd/1")));
            assert!(is_direct_stream_path(Path::new("/proc/self/fd/1")));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
