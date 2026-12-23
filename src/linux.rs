//! Linux UAPI used by the single-threaded supervisor and its forked namespace
//! helper / PID 1 setup child. The supervisor must remain single-threaded before
//! calling `child::spawn_native` so post-fork setup is safe without re-execing.
use std::{
    ffi::{c_char, c_int, c_long, c_ulong, c_void, CString, OsStr, OsString},
    io,
    net::{SocketAddr, TcpStream},
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::Path,
    time::{Duration, Instant},
};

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
pub const SYS_RENAMEAT2: c_long = 276;
#[cfg(target_arch = "x86_64")]
pub const SYS_RENAMEAT2: c_long = 316;
#[cfg(target_arch = "aarch64")]
pub const SYS_IOCTL: c_long = 29;
#[cfg(target_arch = "x86_64")]
pub const SYS_IOCTL: c_long = 16;
const RENAME_NOREPLACE: c_long = 1;
const FICLONE: c_long = 0x4004_9409;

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
pub const AT_REMOVEDIR: c_int = 0x200;
pub const PR_SET_DUMPABLE: c_int = 4;
pub const PR_GET_DUMPABLE: c_int = 3;
pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_CREAT: c_int = 0o100;
pub const O_EXCL: c_int = 0o200;
pub const O_TRUNC: c_int = 0o1000;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;
pub const O_PATH: c_int = 0o10000000;
pub const POLLIN: i16 = 0x1;
pub const POLLPRI: i16 = 0x2;
pub const POLLOUT: i16 = 0x4;
pub const POLLERR: i16 = 0x8;
pub const POLLHUP: i16 = 0x10;
pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;
pub const WNOHANG: c_int = 1;
pub const CLONE_NEWNS: c_int = 0x0002_0000;
pub const CLONE_NEWUTS: c_int = 0x0400_0000;
pub const CLONE_NEWIPC: c_int = 0x0800_0000;
pub const CLONE_NEWUSER: c_int = 0x1000_0000;
pub const CLONE_NEWPID: c_int = 0x2000_0000;
pub const CLONE_NEWNET: c_int = 0x4000_0000;
pub const TMPFS_MAGIC: i64 = 0x0102_1994;
pub const AF_UNIX: c_int = 1;
pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = 10;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_NONBLOCK: c_int = 0o4000;
pub const SOCK_CLOEXEC: c_int = 0o2000000;
pub const SOL_SOCKET: c_int = 1;
pub const SO_ERROR: c_int = 4;
pub const SCM_RIGHTS: c_int = 1;
pub const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;
pub const EINPROGRESS: c_int = 115;
pub const SIGKILL: c_int = 9;
pub const ECHILD: c_int = 10;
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
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn setsid() -> c_int;
    pub fn setpgid(pid: c_int, pgid: c_int) -> c_int;
    pub fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    pub fn _exit(status: c_int) -> !;
    fn mount(source: *const c_char, target: *const c_char, kind: *const c_char,
        flags: c_ulong, data: *const c_void) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
    pub fn capset(header: *const CapHeader, data: *const CapData) -> c_int;
    pub fn capget(header: *mut CapHeader, data: *mut CapData) -> c_int;
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: u32) -> c_int;
    fn symlinkat(target: *const c_char, newdirfd: c_int, linkpath: *const c_char) -> c_int;
    fn linkat(olddirfd: c_int, oldpath: *const c_char, newdirfd: c_int, newpath: *const c_char, flags: c_int) -> c_int;
    fn readlinkat(dirfd: c_int, pathname: *const c_char, buf: *mut c_char, bufsiz: usize) -> isize;
    fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn fchmod(fd: c_int, mode: u32) -> c_int;
    fn chmod(pathname: *const c_char, mode: u32) -> c_int;
    fn fgetxattr(fd: c_int, name: *const c_char, value: *mut c_void, size: usize) -> isize;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn connect(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn getsockopt(sockfd: c_int, level: c_int, optname: c_int, optval: *mut c_void, optlen: *mut u32) -> c_int;
    fn socketpair(domain: c_int, kind: c_int, protocol: c_int, sv: *mut c_int) -> c_int;
    fn dup3(oldfd: c_int, newfd: c_int, flags: c_int) -> c_int;
    fn sendmsg(sockfd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn recvmsg(sockfd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn fstatfs(fd: c_int, buf: *mut StatFs) -> c_int;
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
#[derive(Clone, Copy, Default, Debug)]
pub struct StatFs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

#[repr(C)]
pub struct MsgHdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: u32,
    pub msg_iov: *mut IoVec,
    pub msg_iovlen: usize,
    pub msg_control: *mut c_void,
    pub msg_controllen: usize,
    pub msg_flags: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CMsgHdr {
    pub cmsg_len: usize,
    pub cmsg_level: c_int,
    pub cmsg_type: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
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
    }).next_back().ok_or("new bind mount missing from mountinfo")?;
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

/// `linkat(2)` without `AT_SYMLINK_FOLLOW`: a symlink at `old` is linked
/// itself, never followed.
pub fn linkat_fd(old_dir: BorrowedFd<'_>, old: &OsStr, new_dir: BorrowedFd<'_>, new: &OsStr) -> io::Result<()> {
    let old_c = CString::new(old.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let new_c = CString::new(new.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    if unsafe { linkat(old_dir.as_raw_fd(), old_c.as_ptr(), new_dir.as_raw_fd(), new_c.as_ptr(), 0) } < 0 {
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

/// Read the value of extended attribute `name` on `fd`, or `None` if unset or
/// unsupported. Values larger than 256 bytes are reported as an error.
pub fn fxattr_value(fd: BorrowedFd<'_>, name: &str) -> io::Result<Option<Vec<u8>>> {
    let name_c = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "xattr name contains a NUL byte"))?;
    let mut buf = [0_u8; 256];
    let res = unsafe { fgetxattr(fd.as_raw_fd(), name_c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if res >= 0 {
        return Ok(Some(buf[..res as usize].to_vec()));
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(61) | Some(95) => Ok(None), // ENODATA, EOPNOTSUPP/ENOTSUP
        _ => Err(err),
    }
}

/// `renameat2(..., RENAME_NOREPLACE)`: fails with EEXIST instead of replacing.
pub fn rename_noreplace(
    old_dir: BorrowedFd<'_>,
    old: &OsStr,
    new_dir: BorrowedFd<'_>,
    new: &OsStr,
) -> io::Result<()> {
    let old_c = CString::new(old.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let new_c = CString::new(new.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let res = unsafe {
        syscall(
            SYS_RENAMEAT2,
            old_dir.as_raw_fd() as c_long,
            old_c.as_ptr(),
            new_dir.as_raw_fd() as c_long,
            new_c.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if res < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Share `src`'s data blocks with `dst` (reflink). Fails on filesystems without
/// reflink support; callers fall back to copying.
pub fn ficlone(dst: BorrowedFd<'_>, src: BorrowedFd<'_>) -> io::Result<()> {
    let res = unsafe {
        syscall(SYS_IOCTL, dst.as_raw_fd() as c_long, FICLONE, src.as_raw_fd() as c_long)
    };
    if res < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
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

pub fn rmdirat_fd(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
    let name_c = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    if unsafe { unlinkat(dir.as_raw_fd(), name_c.as_ptr(), AT_REMOVEDIR) } < 0 {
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

pub fn fstatfs_fd(fd: BorrowedFd<'_>) -> io::Result<StatFs> {
    let mut buf = StatFs::default();
    if unsafe { fstatfs(fd.as_raw_fd(), &mut buf) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(buf)
    }
}

pub fn socketpair_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut sv = [0 as c_int; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv.as_mut_ptr()) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) })
    }
}

/// Move `fd` onto `target_fd` (atomically with `O_CLOEXEC`), closing the original
/// descriptor if it differed from `target_fd`.
pub fn move_fd_cloexec(fd: OwnedFd, target_fd: c_int) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() == target_fd {
        return Ok(fd);
    }
    if unsafe { dup3(fd.as_raw_fd(), target_fd, O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    drop(fd);
    Ok(unsafe { OwnedFd::from_raw_fd(target_fd) })
}

#[repr(C)]
union CMsgBuf {
    hdr: CMsgHdr,
    bytes: [u8; 24],
}

pub fn send_fd(sock: BorrowedFd<'_>, fd_to_send: BorrowedFd<'_>) -> io::Result<()> {
    let mut marker = [b'U'; 1];
    let mut iov = IoVec {
        iov_base: marker.as_mut_ptr().cast(),
        iov_len: marker.len(),
    };
    let cmsg_hdr_size = std::mem::size_of::<CMsgHdr>();
    let cmsg_len = cmsg_hdr_size + std::mem::size_of::<c_int>();
    let mut cbuf = CMsgBuf { bytes: [0; 24] };
    unsafe {
        cbuf.hdr = CMsgHdr {
            cmsg_len,
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        };
        let raw_fd = fd_to_send.as_raw_fd();
        std::ptr::copy_nonoverlapping(
            (&raw_fd as *const c_int).cast::<u8>(),
            cbuf.bytes.as_mut_ptr().add(cmsg_hdr_size),
            std::mem::size_of::<c_int>(),
        );
    }
    let msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: unsafe { cbuf.bytes.as_mut_ptr().cast() },
        msg_controllen: std::mem::size_of::<CMsgBuf>(),
        msg_flags: 0,
    };
    loop {
        let n = unsafe { sendmsg(sock.as_raw_fd(), &msg, 0) };
        if n == 1 {
            return Ok(());
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Err(io::Error::from_raw_os_error(5));
    }
}

pub fn recv_fd(sock: BorrowedFd<'_>) -> io::Result<Option<OwnedFd>> {
    let mut marker = [0_u8; 1];
    let mut iov = IoVec {
        iov_base: marker.as_mut_ptr().cast(),
        iov_len: marker.len(),
    };
    let cmsg_hdr_size = std::mem::size_of::<CMsgHdr>();
    let expected_cmsg_len = cmsg_hdr_size + std::mem::size_of::<c_int>();
    let mut cbuf = CMsgBuf { bytes: [0; 24] };
    let mut msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: unsafe { cbuf.bytes.as_mut_ptr().cast() },
        msg_controllen: std::mem::size_of::<CMsgBuf>(),
        msg_flags: 0,
    };
    loop {
        let n = unsafe { recvmsg(sock.as_raw_fd(), &mut msg, MSG_CMSG_CLOEXEC) };
        if n == 0 {
            return Ok(None);
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if msg.msg_controllen < expected_cmsg_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing SCM_RIGHTS descriptor in message",
            ));
        }
        let hdr = unsafe { cbuf.hdr };
        if hdr.cmsg_level != SOL_SOCKET
            || hdr.cmsg_type != SCM_RIGHTS
            || hdr.cmsg_len < expected_cmsg_len
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected control message while receiving descriptor",
            ));
        }
        let mut raw_fd: c_int = -1;
        unsafe {
            std::ptr::copy_nonoverlapping(
                cbuf.bytes.as_ptr().add(cmsg_hdr_size),
                (&mut raw_fd as *mut c_int).cast::<u8>(),
                std::mem::size_of::<c_int>(),
            );
        }
        if raw_fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid file descriptor received",
            ));
        }
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(raw_fd) }));
    }
}

pub fn connect_nonblock_interruptible(
    addr: SocketAddr,
    wake_fd: BorrowedFd<'_>,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    let raw = unsafe { socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let res = match addr {
        SocketAddr::V4(v4) => {
            let sa = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: v4.ip().octets(),
                sin_zero: [0; 8],
            };
            unsafe {
                connect(
                    fd.as_raw_fd(),
                    (&sa as *const SockAddrIn).cast(),
                    std::mem::size_of::<SockAddrIn>() as u32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = SockAddrIn6 {
                sin6_family: AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                connect(
                    fd.as_raw_fd(),
                    (&sa as *const SockAddrIn6).cast(),
                    std::mem::size_of::<SockAddrIn6>() as u32,
                )
            }
        }
    };
    if res == 0 {
        return Ok(TcpStream::from(fd));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(EINPROGRESS) {
        return Err(err);
    }

    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out"));
        }
        let mut fds = [
            PollFd {
                fd: fd.as_raw_fd(),
                events: POLLOUT,
                revents: 0,
            },
            PollFd {
                fd: wake_fd.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            },
        ];
        let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        match poll_fds(&mut fds, ms) {
            Ok(0) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out"));
            }
            Ok(_) => {
                if fds[1].revents != 0 {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "proxy shutdown"));
                }
                if fds[0].revents != 0 {
                    let mut so_err: c_int = 0;
                    let mut len = std::mem::size_of::<c_int>() as u32;
                    if unsafe {
                        getsockopt(
                            fd.as_raw_fd(),
                            SOL_SOCKET,
                            SO_ERROR,
                            (&mut so_err as *mut c_int).cast(),
                            &mut len,
                        )
                    } < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if so_err == 0 {
                        return Ok(TcpStream::from(fd));
                    }
                    return Err(io::Error::from_raw_os_error(so_err));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;

    #[test]
    fn uapi_struct_sizes_match_linux_64bit() {
        assert_eq!(std::mem::size_of::<StatFs>(), 120);
        assert_eq!(std::mem::size_of::<IoVec>(), 16);
        assert_eq!(std::mem::size_of::<MsgHdr>(), 56);
        assert_eq!(std::mem::size_of::<CMsgHdr>(), 16);
        assert_eq!(std::mem::size_of::<CMsgBuf>(), 24);
        assert_eq!(std::mem::size_of::<SockAddrIn>(), 16);
        assert_eq!(std::mem::size_of::<SockAddrIn6>(), 28);
    }

    #[test]
    fn nonblock_connect_succeeds_and_respects_wake_pipe() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (wake_r, _wake_w) = pipe_nonblock().unwrap();
        let stream = connect_nonblock_interruptible(addr, wake_r.as_fd(), Duration::from_secs(2)).unwrap();
        let _accepted = listener.accept().unwrap();
        drop(stream);
    }

    #[test]
    fn scm_rights_roundtrip_and_eof() {
        let (a, b) = socketpair_cloexec().unwrap();
        let (pr, pw) = pipe_cloexec().unwrap();
        send_fd(b.as_fd(), pr.as_fd()).unwrap();
        drop(pr);
        drop(b);

        let received = recv_fd(a.as_fd()).unwrap().expect("expected fd");
        assert!(recv_fd(a.as_fd()).unwrap().is_none(), "expected EOF after peer close");

        let mut writer = std::fs::File::from(pw);
        writer.write_all(b"ping").unwrap();
        drop(writer);
        let mut reader = std::fs::File::from(received);
        let mut buf = String::new();
        reader.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "ping");
    }

    #[test]
    fn fstatfs_succeeds_on_tmp_dir() {
        let fd = openat_fd(None, std::ffi::OsStr::new("/tmp"), O_RDONLY | O_DIRECTORY, 0).unwrap();
        let st = fstatfs_fd(fd.as_fd()).unwrap();
        assert!(st.f_bsize > 0);
    }
}
