use crate::linux as sys;
use std::{fs::{self, File, OpenOptions}, io::{Read, Write}, mem::size_of,
    os::{fd::{AsRawFd, FromRawFd, OwnedFd}, unix::fs::{FileTypeExt, OpenOptionsExt}}, path::{Path, PathBuf}};

const EXEC_ONLY: u64 = 1 << 0;
const READ_NO_EXEC: u64 = (1 << 2) | (1 << 3);
const READ: u64 = EXEC_ONLY | READ_NO_EXEC;
const HANDLED: u64 = (1 << 16) - 1; // All filesystem rights through ABI 5.
const WRITE_DIR: u64 = HANDLED & !((1 << 6) | (1 << 11) | (1 << 15));
const WRITE_DIR_NO_EXEC: u64 = WRITE_DIR & !EXEC_ONLY;
const WRITE_DEVICE: u64 = (1 << 1) | (1 << 2) | (1 << 14);
const SECUREBITS: u64 = 1 | 2 | 4 | 8 | 32 | 64 | 128;

#[repr(C, packed)]
struct PathRule { access: u64, parent_fd: i32 }
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Filter { code: u16, jt: u8, jf: u8, k: u32 }
#[repr(C)]
struct Program { len: u16, filter: *const Filter }
fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> Filter { Filter { code, jt, jf, k } }

fn seccomp_program() -> Vec<Filter> {
    let mut p = vec![
        instruction(0x20, 0, 0, 4), // load seccomp_data.arch
        instruction(0x15, 1, 0, sys::AUDIT_ARCH),
        instruction(0x06, 0, 0, 0x80000000), // kill wrong architecture/compat ABI
        instruction(0x20, 0, 0, 0), // load syscall number
        instruction(0x35, 0, 1, 0x40000000), // also reject x32 syscall numbers
        instruction(0x06, 0, 0, 0x80000000),
        instruction(0x15, 0, 1, 435), // clone3: libc may fall back to clone
        instruction(0x06, 0, 0, 0x00050000 | 38), // ENOSYS
    ];
    for number in sys::DENIED_SYSCALLS.iter().chain(sys::COMMON_DENIED) {
        p.push(instruction(0x15, 0, 1, *number));
        p.push(instruction(0x06, 0, 0, 0x00050000 | 1)); // EPERM
    }
    // Limit socket families so transports such as VSOCK cannot bypass the
    // disconnected IP namespace. UNIX sockets remain available for local IPC.
    p.extend([
        instruction(0x15, 1, 0, sys::SYS_SOCKET),
        instruction(0x15, 0, 6, sys::SYS_SOCKETPAIR),
        instruction(0x20, 0, 0, 16),
        instruction(0x15, 3, 0, 1), // AF_UNIX
        instruction(0x15, 2, 0, 2), // AF_INET
        instruction(0x15, 1, 0, 10), // AF_INET6
        instruction(0x06, 0, 0, 0x00050000 | 1),
        instruction(0x06, 0, 0, 0x7fff0000),
        instruction(0x15, 0, 4, sys::SYS_PRCTL),
        instruction(0x20, 0, 0, 16),
        instruction(0x15, 0, 1, 1), // PR_SET_PDEATHSIG must remain locked
        instruction(0x06, 0, 0, 0x00050000 | 1),
        instruction(0x06, 0, 0, 0x7fff0000),
        instruction(0x15, 0, 3, sys::SYS_CLONE),
        instruction(0x20, 0, 0, 16), // low 32 bits of clone flags, both native ABIs
        instruction(0x45, 0, 1, 0x7e020000), // namespace creation flags
        instruction(0x06, 0, 0, 0x00050000 | 1),
        instruction(0x06, 0, 0, 0x7fff0000), // allow remaining calls
    ]);
    p
}

fn apply_seccomp() -> Result<(), String> {
    let filter = seccomp_program();
    let program = Program { len: filter.len() as u16, filter: filter.as_ptr() };
    sys::checked(unsafe { sys::syscall(sys::SYS_SECCOMP, 1_u32, 0_u32, &program) },
        "install required seccomp filter")?;
    if sys::prctl_checked(21, 0, "verify seccomp")? != 2 {
        return Err("seccomp filter mode was not enabled".into());
    }
    // A harmless unshare(0) would succeed without a filter. It must be denied.
    let result = unsafe { sys::syscall(sys::SYS_UNSHARE, 0_u64) };
    if result != -1 || std::io::Error::last_os_error().raw_os_error() != Some(1) {
        return Err("seccomp unshare(0) enforcement probe failed".into());
    }
    Ok(())
}

fn landlock_rule(ruleset: &OwnedFd, path: &Path, access: u64) -> Result<(), String> {
    let file = OpenOptions::new().read(true).custom_flags(0x200000).open(path)
        .map_err(|e| format!("open Landlock path {}: {e}", path.display()))?;
    let rule = PathRule { access, parent_fd: file.as_raw_fd() };
    sys::checked(unsafe { sys::syscall(sys::SYS_LANDLOCK_ADD, ruleset.as_raw_fd(), 1_u32, &rule, 0_u32) },
        &format!("add Landlock rule {}", path.display()))?;
    Ok(())
}

pub const MIN_LANDLOCK_ABI: i64 = 5;

pub fn landlock_abi() -> Result<i64, String> {
    sys::checked(unsafe {
        sys::syscall(sys::SYS_LANDLOCK_CREATE, std::ptr::null::<u8>(), 0_usize, 1_u32)
    }, "query required Landlock support")
}

fn apply_landlock(writable: &[PathBuf], allow_exec: &[PathBuf]) -> Result<(), String> {
    let abi = landlock_abi()?;
    if abi < MIN_LANDLOCK_ABI { return Err(format!("Landlock ABI 5 or newer required; kernel reports {abi}")); }
    let mask = HANDLED;
    let fd = sys::checked(unsafe {
        sys::syscall(sys::SYS_LANDLOCK_CREATE, &mask, size_of::<u64>(), 0_u32)
    }, "create Landlock filesystem ruleset")?;
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let restrict_exec = !allow_exec.is_empty();
    landlock_rule(&ruleset, Path::new("/"), if restrict_exec { READ_NO_EXEC } else { READ })?;
    for path in writable {
        if !fs::metadata(path).is_ok_and(|m| m.is_dir()) {
            return Err(format!("writable path {} must exist and be a directory", path.display()));
        }
        landlock_rule(
            &ruleset,
            path,
            if restrict_exec { WRITE_DIR_NO_EXEC } else { WRITE_DIR },
        )?;
    }
    if restrict_exec {
        for path in allow_exec {
            if !fs::metadata(path).is_ok_and(|m| m.is_file()) {
                return Err(format!(
                    "allowed command {} must exist and be a regular file",
                    path.display()
                ));
            }
            landlock_rule(&ruleset, path, EXEC_ONLY)?;
        }
        // Permit ELF dynamic linkers (e.g. ld-musl-*.so.1, ld-linux-*.so.2) so
        // allowlisted dynamically linked binaries can start without granting
        // EXECUTE to arbitrary binaries in /bin, /usr/bin, or writable dirs.
        for lib_dir in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
            let Ok(entries) = fs::read_dir(lib_dir) else { continue };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if s.starts_with("ld-") && s.contains(".so") {
                    let path = entry.path();
                    if fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                        landlock_rule(&ruleset, &path, EXEC_ONLY)?;
                    }
                }
            }
        }
    }
    for device in ["null", "zero", "random", "urandom"] {
        landlock_rule(&ruleset, &Path::new("/dev").join(device), WRITE_DEVICE)?;
    }
    sys::checked(unsafe { sys::syscall(sys::SYS_LANDLOCK_RESTRICT, ruleset.as_raw_fd(), 0_u32) },
        "enforce Landlock filesystem policy")?;
    Ok(())
}

fn drop_capabilities(last: u32) -> Result<(), String> {
    sys::prctl_checked(28, SECUREBITS, "lock securebits against UID-0 capability restoration")?;
    sys::prctl_checked(47, 4, "clear ambient capabilities")?;
    for cap in 0..=last {
        sys::prctl_checked(24, cap.into(), "drop capability bounding set")?;
    }
    let header = sys::CapHeader { version: 0x20080522, pid: 0 };
    let data = [sys::CapData::default(); 2];
    sys::checked(unsafe { sys::capset(&header, data.as_ptr()) } as i64,
        "clear effective, permitted and inheritable capabilities")?;
    Ok(())
}

fn verify_capabilities(last: u32) -> Result<(), String> {
    let mut header = sys::CapHeader { version: 0x20080522, pid: 0 };
    let mut data = [sys::CapData::default(); 2];
    sys::checked(unsafe { sys::capget(&mut header, data.as_mut_ptr()) } as i64, "read capabilities")?;
    if data != [sys::CapData::default(); 2] { return Err("capabilities remain after dropping".into()); }
    for cap in 0..=last {
        if sys::prctl_checked(23, cap.into(), "verify capability bounding set")? != 0 {
            return Err("nonempty capability bounding set".into());
        }
        let ambient = unsafe { sys::prctl(47, 1_u64, cap as u64, 0_u64, 0_u64) };
        sys::checked(ambient as i64, "verify ambient capabilities")?;
        if ambient != 0 { return Err("nonempty ambient capability set".into()); }
    }
    if sys::prctl_checked(27, 0, "verify securebits")? as u64 != SECUREBITS {
        return Err("securebits verification failed".into());
    }
    Ok(())
}

pub fn apply(
    writable: &[PathBuf],
    allow_exec: &[PathBuf],
    keep_control_fd: Option<i32>,
) -> Result<(), String> {
    // Nothing except stdin/stdout/stderr may retain a handle into the host.
    for fd in 0..3 {
        if let Ok(metadata) = fs::metadata(format!("/proc/self/fd/{fd}")) {
            if metadata.is_dir() || metadata.file_type().is_socket() {
                return Err("inherited standard stream is a directory or socket; sockets can bypass network isolation".into());
            }
        }
    }
    let first_close = match keep_control_fd {
        Some(3) => 4_u32,
        None => 3_u32,
        Some(other) => return Err(format!("internal session control descriptor on unexpected fd {other}")),
    };
    sys::checked(unsafe { sys::syscall(sys::SYS_CLOSE_RANGE, first_close, u32::MAX, 0_u32) },
        "close inherited descriptors (close_range required)")?;
    let last: u32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .map_err(|e| format!("read supported capabilities: {e}"))?.trim().parse()
        .map_err(|_| "invalid cap_last_cap".to_string())?;
    if last > 63 { return Err("kernel capability range exceeds supported capset format".into()); }
    sys::prctl_checked(38, 1, "set no_new_privs")?;
    if sys::prctl_checked(39, 0, "verify no_new_privs")? != 1 {
        return Err("no_new_privs verification failed".into());
    }
    drop_capabilities(last)?;
    verify_capabilities(last)?;
    apply_landlock(writable, allow_exec)?;
    apply_seccomp()?;
    let mut parent_death_signal = 0_i32;
    sys::checked(unsafe {
        sys::prctl(2, &mut parent_death_signal, 0_u64, 0_u64, 0_u64)
    } as i64, "verify setup child's parent-death signal")?;
    if parent_death_signal != 9 {
        return Err("setup child must retain SIGKILL parent-death protection".into());
    }
    // Confirm useful device I/O still works after all restrictions are installed.
    File::open("/dev/zero").and_then(|mut f| f.read_exact(&mut [0_u8; 1]))
        .map_err(|e| format!("restricted /dev/zero probe: {e}"))?;
    OpenOptions::new().write(true).open("/dev/null").and_then(|mut f| f.write_all(b"probe"))
        .map_err(|e| format!("restricted /dev/null probe: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn evaluate(arch: u32, nr: u32, argument0: u32) -> u32 {
        let p = seccomp_program();
        let mut a = 0;
        let mut pc = 0;
        loop {
            let i = p[pc];
            match i.code {
                0x20 => a = match i.k { 0 => nr, 4 => arch, 16 => argument0, _ => panic!("offset") },
                0x15 | 0x35 | 0x45 => {
                    let yes = match i.code { 0x15 => a == i.k, 0x35 => a >= i.k, _ => a & i.k != 0 };
                    pc += if yes { i.jt } else { i.jf } as usize;
                }
                0x06 => return i.k,
                _ => panic!("instruction"),
            }
            pc += 1;
        }
    }
    #[test]
    fn filter_rejects_other_abis_and_sensitive_calls() {
        assert_eq!(evaluate(0, 0, 0), 0x80000000);
        assert_eq!(evaluate(sys::AUDIT_ARCH, 0x40000000, 0), 0x80000000);
        for n in sys::DENIED_SYSCALLS.iter().chain(sys::COMMON_DENIED) {
            assert_eq!(evaluate(sys::AUDIT_ARCH, *n, 0), 0x00050001, "syscall {n}");
        }
        assert_eq!(evaluate(sys::AUDIT_ARCH, 435, 0), 0x00050026);
    }
    #[test]
    fn filter_permits_normal_clone_but_rejects_each_namespace_flag() {
        assert_eq!(evaluate(sys::AUDIT_ARCH, sys::SYS_CLONE, 17), 0x7fff0000);
        assert_eq!(evaluate(sys::AUDIT_ARCH, sys::SYS_CLONE, 0x100 | 0x10000), 0x7fff0000);
        for flag in [0x20000, 0x2000000, 0x4000000, 0x8000000, 0x10000000, 0x20000000, 0x40000000] {
            assert_eq!(evaluate(sys::AUDIT_ARCH, sys::SYS_CLONE, flag), 0x00050001);
        }
    }
    #[test]
    fn kernel_struct_layouts_match_the_linux_uapi() {
        assert_eq!(size_of::<PathRule>(), 12);
        assert_eq!(size_of::<Filter>(), 8);
        assert_eq!(size_of::<Program>(), 16);
        assert_eq!(size_of::<sys::CapHeader>(), 8);
        assert_eq!(size_of::<sys::CapData>(), 12);
        assert_eq!(size_of::<sys::PollFd>(), 8);
    }
    #[test]
    fn filter_restricts_socket_families() {
        for syscall in [sys::SYS_SOCKET, sys::SYS_SOCKETPAIR] {
            for family in [1, 2, 10] {
                assert_eq!(evaluate(sys::AUDIT_ARCH, syscall, family), 0x7fff0000);
            }
            for family in [0, 16, 17, 40, 44, u32::MAX] {
                assert_eq!(evaluate(sys::AUDIT_ARCH, syscall, family), 0x00050001);
            }
        }
    }
    #[test]
    fn filter_locks_parent_death_signal_but_allows_other_prctl_operations() {
        assert_eq!(evaluate(sys::AUDIT_ARCH, sys::SYS_PRCTL, 1), 0x00050001);
        for option in [2, 21, 23, 27, 38, 39, 47] {
            assert_eq!(evaluate(sys::AUDIT_ARCH, sys::SYS_PRCTL, option), 0x7fff0000);
        }
    }

}
