//! Linux UAPI used by the single-threaded setup child. No code here runs in a
//! post-fork callback: the child is a freshly exec'd copy of this executable.
use std::{ffi::{c_char, c_int, c_long, c_ulong, c_void, CString, OsStr}, io,
    os::unix::ffi::OsStrExt, path::Path};

#[cfg(not(all(target_os = "linux", target_endian = "little", any(target_arch = "aarch64", target_arch = "x86_64"))))]
compile_error!("supported targets are little-endian Linux aarch64 and x86_64");

pub const SYS_CLOSE_RANGE: c_long = 436;
pub const SYS_LANDLOCK_CREATE: c_long = 444;
pub const SYS_LANDLOCK_ADD: c_long = 445;
pub const SYS_LANDLOCK_RESTRICT: c_long = 446;
#[cfg(target_arch = "aarch64")]
pub const SYS_PIVOT_ROOT: c_long = 41;
#[cfg(target_arch = "x86_64")]
pub const SYS_PIVOT_ROOT: c_long = 155;
#[cfg(target_arch = "aarch64")]
pub const SYS_SECCOMP: c_long = 277;
#[cfg(target_arch = "x86_64")]
pub const SYS_SECCOMP: c_long = 317;
#[cfg(target_arch = "aarch64")]
pub const AUDIT_ARCH: u32 = 0xc00000b7;
#[cfg(target_arch = "x86_64")]
pub const AUDIT_ARCH: u32 = 0xc000003e;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLONE: u32 = 220;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLONE: u32 = 56;
#[cfg(target_arch = "aarch64")]
pub const SYS_UNSHARE: c_long = 97;
#[cfg(target_arch = "x86_64")]
pub const SYS_UNSHARE: c_long = 272;

#[cfg(target_arch = "aarch64")]
pub const SYS_SOCKET: u32 = 198;
#[cfg(target_arch = "x86_64")]
pub const SYS_SOCKET: u32 = 41;
#[cfg(target_arch = "aarch64")]
pub const SYS_SOCKETPAIR: u32 = 199;
#[cfg(target_arch = "x86_64")]
pub const SYS_SOCKETPAIR: u32 = 53;
#[cfg(target_arch = "aarch64")]
pub const SYS_PRCTL: u32 = 167;
#[cfg(target_arch = "x86_64")]
pub const SYS_PRCTL: u32 = 157;

// Architecture-specific privileged/debug/kernel-management interfaces.
#[cfg(target_arch = "aarch64")]
pub const DENIED_SYSCALLS: &[u32] = &[
    18, 39, 40, 41, 51, 60, 89, 97, 104, 105, 106, 116, 117, 142, 217, 218, 219,
    224, 225, 241, 262, 264, 265, 268, 270, 271, 273, 280, 282, 294,
];
#[cfg(target_arch = "x86_64")]
pub const DENIED_SYSCALLS: &[u32] = &[
    101, 103, 155, 161, 163, 165, 166, 167, 168, 169, 172, 173, 175, 176, 179, 212,
    246, 248, 249, 250, 272, 298, 300, 303, 304, 308, 310, 311, 313, 320, 321, 323,
];
pub const COMMON_DENIED: &[u32] = &[
    425, 426, 427, // io_uring
    428, 429, 430, 431, 432, 433, // new mount API
    440, 442, 443, 447, 467, // process_madvise, mount_setattr, quotactl_fd, memfd_secret, open_tree_attr
];

unsafe extern "C" {
    pub fn syscall(number: c_long, ...) -> c_long;
    pub fn prctl(option: c_int, ...) -> c_int;
    pub fn getpid() -> c_int;
    fn mount(source: *const c_char, target: *const c_char, kind: *const c_char,
        flags: c_ulong, data: *const c_void) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
    pub fn capset(header: *const CapHeader, data: *const CapData) -> c_int;
    pub fn capget(header: *mut CapHeader, data: *mut CapData) -> c_int;
}

#[repr(C)]
pub struct CapHeader { pub version: u32, pub pid: i32 }
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct CapData { pub effective: u32, pub permitted: u32, pub inheritable: u32 }

pub fn string(value: &OsStr) -> Result<CString, String> {
    CString::new(value.as_bytes()).map_err(|_| "path contains a NUL byte".into())
}
pub fn checked(result: c_long, operation: &str) -> Result<c_long, String> {
    if result < 0 { Err(format!("{operation}: {}", io::Error::last_os_error())) }
    else { Ok(result) }
}
pub fn mount_fs(source: Option<&OsStr>, target: &Path, kind: Option<&str>, flags: c_ulong,
    data: Option<&str>) -> Result<(), String> {
    let source = source.map(string).transpose()?;
    let target_c = string(target.as_os_str())?;
    let kind = kind.map(|s| CString::new(s).unwrap());
    let data = data.map(|s| CString::new(s).unwrap());
    checked(unsafe { mount(
        source.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()), target_c.as_ptr(),
        kind.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()), flags,
        data.as_ref().map_or(std::ptr::null(), |s| s.as_ptr().cast()),
    ) } as c_long, &format!("mount {}", target.display()))?;
    Ok(())
}
pub fn detach(target: &Path) -> Result<(), String> {
    let target_c = string(target.as_os_str())?;
    checked(unsafe { umount2(target_c.as_ptr(), 2) } as c_long,
        &format!("detach {}", target.display()))?;
    Ok(())
}
pub fn make_bind_readonly(target: &Path) -> Result<(), String> {
    // A user namespace cannot clear locked flags inherited from the host mount.
    // Preserve them when adding read-only, as libmount did in the old bootstrap.
    let mounts = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("inspect bind mount flags: {e}"))?;
    let target = target.to_str().ok_or("internal mount path must be UTF-8")?;
    let options = mounts.lines().filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        (fields.get(4) == Some(&target)).then(|| fields[5])
    }).last().ok_or("new bind mount missing from mountinfo")?;
    let mut flags = 4096 | 32 | 1;
    for option in options.split(',') {
        flags |= match option {
            "nosuid" => 2, "nodev" => 4, "noexec" => 8,
            "noatime" => 1024, "nodiratime" => 2048, "relatime" => 1 << 21,
            _ => 0,
        };
    }
    mount_fs(None, Path::new(target), None, flags, None)
}
pub fn prctl_checked(option: c_int, argument: c_ulong, operation: &str) -> Result<i32, String> {
    checked(unsafe { prctl(option, argument, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) } as c_long,
        operation).map(|n| n as i32)
}
