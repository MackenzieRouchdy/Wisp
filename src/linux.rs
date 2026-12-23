//! Linux UAPI used by the parent and single-threaded setup child. No code here
//! runs in a post-fork callback: the child is a freshly exec'd copy of this executable.
use std::{ffi::{c_char, c_int, c_long, c_ulong, c_void, CString, OsStr, OsString}, io,
    os::{fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd}, unix::ffi::{OsStrExt, OsStringExt}},
    path::Path};

#[cfg(not(all(target_os = "linux", target_endian = "little", any(target_arch = "aarch64", target_arch = "x86_64"))))]
compile_error!("supported targets are little-endian Linux aarch64 and x86_64");

pub const SYS_PIDFD_OPEN: c_long = 434;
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

pub const AT_FDCWD: c_int = -100;
pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_CREAT: c_int = 0o100;
pub const O_EXCL: c_int = 0o200;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;
pub const O_PATH: c_int = 0o10000000;
pub const POLLIN: i16 = 0x1;
pub const POLLPRI: i16 = 0x2;
pub const POLLERR: i16 = 0x8;
pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;
pub const WNOHANG: c_int = 1;
pub const CLONE_NEWNS: c_int = 0x0002_0000;
pub const CLONE_NEWUTS: c_int = 0x0400_0000;
pub const CLONE_NEWIPC: c_int = 0x0800_0000;
pub const CLONE_NEWUSER: c_int = 0x1000_0000;
pub const CLONE_NEWPID: c_int = 0x2000_0000;
pub const CLONE_NEWNET: c_int = 0x4000_0000;
#[cfg(target_arch = "aarch64")]
pub const O_DIRECTORY: c_int = 0o40000;
#[cfg(target_arch = "x86_64")]
pub const O_DIRECTORY: c_int = 0o200000;
#[cfg(target_arch = "aarch64")]
pub const O_NOFOLLOW: c_int = 0o100000;
#[cfg(target_arch = "x86_64")]
pub const O_NOFOLLOW: c_int = 0o400000;

unsafe extern "C" {
    pub fn syscall(number: c_long, ...) -> c_long;
    pub fn prctl(option: c_int, ...) -> c_int;
    pub fn getpid() -> c_int;
    pub fn getppid() -> c_int;
    pub fn geteuid() -> u32;
    pub fn getegid() -> u32;
    pub fn fork() -> c_int;
    pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    pub fn _exit(status: c_int) -> !;
    fn mount(source: *const c_char, target: *const c_char, kind: *const c_char,
        flags: c_ulong, data: *const c_void) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
    pub fn capset(header: *const CapHeader, data: *const CapData) -> c_int;
    pub fn capget(header: *mut CapHeader, data: *mut CapData) -> c_int;
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: u32) -> c_int;
    fn symlinkat(target: *const c_char, newdirfd: c_int, linkpath: *const c_char) -> c_int;
    fn readlinkat(dirfd: c_int, pathname: *const c_char, buf: *mut c_char, bufsiz: usize) -> isize;
    fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn fchmod(fd: c_int, mode: u32) -> c_int;
    fn chmod(pathname: *const c_char, mode: u32) -> c_int;
    fn fgetxattr(fd: c_int, name: *const c_char, value: *mut c_void, size: usize) -> isize;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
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

pub fn openat_fd(dir: Option<BorrowedFd<'_>>, name: &OsStr, flags: c_int, mode: u32) -> io::Result<OwnedFd> {
    let dirfd = dir.map_or(AT_FDCWD, |fd| fd.as_raw_fd());
    let name_c = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let fd = unsafe { openat(dirfd, name_c.as_ptr(), flags | O_CLOEXEC, mode) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

pub fn mkdirat_fd(dir: BorrowedFd<'_>, name: &OsStr, mode: u32) -> io::Result<()> {
    let name_c = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    if unsafe { mkdirat(dir.as_raw_fd(), name_c.as_ptr(), mode) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn symlinkat_fd(target: &OsStr, dir: BorrowedFd<'_>, link_name: &OsStr) -> io::Result<()> {
    let target_c = CString::new(target.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "symlink target contains a NUL byte"))?;
    let name_c = CString::new(link_name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    if unsafe { symlinkat(target_c.as_ptr(), dir.as_raw_fd(), name_c.as_ptr()) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn readlinkat_os(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<OsString> {
    let name_c = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let mut size = 256_usize;
    loop {
        let mut buf = vec![0_u8; size];
        let n = unsafe { readlinkat(dir.as_raw_fd(), name_c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(OsString::from_vec(buf));
        }
        if size >= 65536 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "symlink target too long"));
        }
        size *= 2;
    }
}

pub fn fchmod_fd(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    if unsafe { fchmod(fd.as_raw_fd(), mode) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn chmod_proc_fd(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    let path = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
    if unsafe { chmod(path.as_ptr(), mode) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn fhas_xattr(fd: BorrowedFd<'_>, name: &str) -> io::Result<bool> {
    let name_c = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "xattr name contains a NUL byte"))?;
    let res = unsafe { fgetxattr(fd.as_raw_fd(), name_c.as_ptr(), std::ptr::null_mut(), 0) };
    if res >= 0 {
        Ok(true)
    } else {
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(61) | Some(95) => Ok(false), // ENODATA, EOPNOTSUPP/ENOTSUP
            _ => Err(err),
        }
    }
}

/// Try to acquire a non-blocking exclusive `flock`. Returns `Ok(true)` if
/// acquired, `Ok(false)` if another live process holds the lock (`EWOULDBLOCK`).
pub fn try_flock_exclusive(fd: BorrowedFd<'_>) -> io::Result<bool> {
    if unsafe { flock(fd.as_raw_fd(), LOCK_EX | LOCK_NB) } == 0 {
        Ok(true)
    } else {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            Ok(false)
        } else {
            Err(err)
        }
    }
}

pub fn unlinkat_fd(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
    let name_c = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    if unsafe { unlinkat(dir.as_raw_fd(), name_c.as_ptr(), 0) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as c_long, 0 as c_long) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd as c_int) })
    }
}

pub fn pipe_nonblock() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    if unsafe { pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }
}

pub fn pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }
}

pub fn unshare_namespaces(flags: c_int) -> Result<(), String> {
    checked(unsafe { syscall(SYS_UNSHARE, flags as c_long) }, "unshare namespaces")?;
    Ok(())
}

pub fn waitpid_checked(pid: c_int, options: c_int) -> io::Result<Option<c_int>> {
    loop {
        let mut status: c_int = 0;
        let res = unsafe { waitpid(pid, &mut status, options) };
        if res < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if res == 0 {
            return Ok(None);
        }
        return Ok(Some(status));
    }
}

pub fn poll_fds(fds: &mut [PollFd], timeout_ms: c_int) -> io::Result<usize> {
    let res = unsafe { poll(fds.as_mut_ptr(), fds.len() as c_ulong, timeout_ms) };
    if res < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(res as usize)
    }
}
