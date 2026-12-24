use crate::{
    cli::EnvVar,
    hardening,
    linux as sys,
    network,
    session, signals,
};
use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{
            fs::{symlink, FileTypeExt, PermissionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

pub struct Spec<'a> {
    pub rootfs: &'a Path,
    pub run_dir: &'a Path,
    pub has_inputs: bool,
    pub disk: u64,
    pub disk_inodes: u64,
    pub export_upper: bool,
    pub net_proxy: bool,
    /// Whether the workload may use loopback. The interface is also up for the
    /// proxy; if this is false then, only the proxy's port is reachable.
    pub loopback: bool,
    pub session_mode: bool,
    pub parent_network: &'a Path,
    pub workdir: &'a Path,
    pub env: &'a [EnvVar],
    pub writable: &'a [PathBuf],
    pub readonly: &'a [PathBuf],
    pub allow_exec: &'a [PathBuf],
    pub check: bool,
    /// Run Wisp's own sandboxed importer (`crate::oci::sandboxed_main`) as the
    /// workload instead of executing `command[0]`: the forked workload keeps
    /// running Wisp's code, under every restriction PID 1 already applied.
    pub inprocess: bool,
    pub command: &'a [OsString],
}

fn contextual<T>(result: io::Result<T>, what: &str) -> Result<T, String> {
    result.map_err(|e| format!("{what}: {e}"))
}

fn read_byte(fd: i32) -> io::Result<Option<u8>> {
    let mut byte = [0_u8; 1];
    loop {
        let n = unsafe { sys::read(fd, byte.as_mut_ptr().cast(), 1) };
        if n == 1 {
            return Ok(Some(byte[0]));
        }
        if n == 0 {
            return Ok(None);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn write_byte(fd: i32, byte: u8) -> io::Result<()> {
    let buf = [byte];
    loop {
        let n = unsafe { sys::write(fd, buf.as_ptr().cast(), 1) };
        if n == 1 {
            return Ok(());
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        } else {
            return Err(io::Error::from_raw_os_error(5));
        }
    }
}

pub struct SpawnResult {
    pub helper_pid: i32,
    pub upper_sock: Option<OwnedFd>,
    pub proxy_sock: Option<OwnedFd>,
    pub session_sock: Option<OwnedFd>,
}

/// Fork the namespace helper from the single-threaded supervisor, join the
/// sandbox cgroup before unsharing namespaces and writing UID/GID maps, then
/// fork PID 1 to mount the bounded tmpfs-backed overlay, apply hardening, and
/// either exec the workload or run the persistent PID-1 session loop.
pub fn spawn_native(spec: &Spec<'_>, cgroup_procs: File) -> Result<SpawnResult, String> {
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    let (cg_ready_r, cg_ready_w) =
        sys::pipe_cloexec().map_err(|e| format!("create cgroup sync pipe: {e}"))?;
    let (upper_parent, upper_child) = if spec.export_upper {
        let (p, c) = sys::socketpair_cloexec()
            .map_err(|e| format!("create overlay export socketpair: {e}"))?;
        (Some(p), Some(c))
    } else {
        (None, None)
    };
    let (proxy_parent, proxy_child) = if spec.net_proxy {
        let (p, c) = sys::socketpair_cloexec()
            .map_err(|e| format!("create network proxy socketpair: {e}"))?;
        (Some(p), Some(c))
    } else {
        (None, None)
    };
    let (session_parent, session_child) = if spec.session_mode {
        let (p, c) = sys::socketpair_cloexec()
            .map_err(|e| format!("create session control socketpair: {e}"))?;
        (Some(p), Some(c))
    } else {
        (None, None)
    };
    let parent_pid = unsafe { sys::getpid() };
    let helper_pid = unsafe { sys::fork() };
    if helper_pid < 0 {
        return Err(format!("fork namespace helper: {}", io::Error::last_os_error()));
    }
    if helper_pid == 0 {
        drop(cg_ready_r);
        drop(upper_parent);
        drop(proxy_parent);
        drop(session_parent);
        run_helper(
            spec,
            parent_pid,
            cgroup_procs,
            cg_ready_w,
            upper_child,
            proxy_child,
            session_child,
        );
    }
    drop(cgroup_procs);
    drop(cg_ready_w);
    drop(upper_child);
    drop(proxy_child);
    drop(session_child);
    let synced = read_byte(cg_ready_r.as_raw_fd());
    drop(cg_ready_r);
    match synced {
        Ok(Some(b'O')) => Ok(SpawnResult {
            helper_pid,
            upper_sock: upper_parent,
            proxy_sock: proxy_parent,
            session_sock: session_parent,
        }),
        _ => {
            drop(upper_parent);
            drop(proxy_parent);
            drop(session_parent);
            let _ = sys::waitpid_checked(helper_pid, 0);
            Err("cannot assign child to cgroup before namespace setup".into())
        }
    }
}

/// Up to three helper descriptors plus the accompanying `u32` from `pack_helper_fds`.
type PackedHelperFds = (Option<OwnedFd>, Option<OwnedFd>, Option<OwnedFd>, u32);

fn pack_helper_fds(
    a: Option<OwnedFd>,
    b: Option<OwnedFd>,
    c: Option<OwnedFd>,
) -> io::Result<PackedHelperFds> {
    let mut slots = [a, b, c];
    let max_fd = slots
        .iter()
        .flatten()
        .map(|fd| fd.as_raw_fd())
        .max()
        .unwrap_or(5)
        .max(5);
    // Stage above all active FDs first so moving into 3, 4, 5 never collides.
    for (idx, slot) in slots.iter_mut().enumerate() {
        if let Some(fd) = slot.take() {
            *slot = Some(sys::move_fd_cloexec(fd, max_fd + 1 + idx as i32)?);
        }
    }
    let mut next_target = 3_i32;
    for slot in slots.iter_mut() {
        if let Some(fd) = slot.take() {
            *slot = Some(sys::move_fd_cloexec(fd, next_target)?);
            next_target += 1;
        }
    }
    let [a, b, c] = slots;
    Ok((a, b, c, next_target as u32))
}

fn run_helper(
    spec: &Spec<'_>,
    parent_pid: i32,
    cgroup_procs: File,
    cg_ready_w: OwnedFd,
    upper_child: Option<OwnedFd>,
    proxy_child: Option<OwnedFd>,
    session_child: Option<OwnedFd>,
) -> ! {
    // Arm SIGKILL on supervisor death and confirm parent did not die before prctl.
    if unsafe { sys::prctl(1, 9_u64, 0_u64, 0_u64, 0_u64) } < 0
        || unsafe { sys::getppid() } != parent_pid
    {
        unsafe { sys::_exit(125) };
    }
    // Leave the caller's session and process group so nothing inside the
    // sandbox can signal the supervisor or caller with kill(0, ...) or
    // PRIO_PGRP, or reach the caller's controlling terminal. Fail closed.
    if unsafe { sys::setsid() } < 0 {
        eprintln!("wisp: create new session for helper: {}", io::Error::last_os_error());
        unsafe { sys::_exit(125) };
    }
    signals::reset_defaults();
    // Join the configured cgroup BEFORE unsharing namespaces or allocating mounts.
    if write_byte(cgroup_procs.as_raw_fd(), b'0').is_err() {
        eprintln!("wisp: cannot assign helper to cgroup: {}", io::Error::last_os_error());
        unsafe { sys::_exit(125) };
    }
    drop(cgroup_procs);
    if write_byte(cg_ready_w.as_raw_fd(), b'O').is_err() {
        unsafe { sys::_exit(125) };
    }
    drop(cg_ready_w);
    // Close all parent-only descriptors (including RunRecord flock and signal
    // pipes) and any extra inherited FDs before unsharing namespaces.
    let Ok((upper_child, proxy_child, session_child, first_close_fd)) =
        pack_helper_fds(upper_child, proxy_child, session_child)
    else {
        eprintln!("wisp: prepare helper IPC sockets: {}", io::Error::last_os_error());
        unsafe { sys::_exit(125) };
    };
    if unsafe { sys::syscall(sys::SYS_CLOSE_RANGE, first_close_fd, u32::MAX, 0_u32) } < 0 {
        eprintln!("wisp: close inherited descriptors: {}", io::Error::last_os_error());
        unsafe { sys::_exit(125) };
    }

    let uid = unsafe { sys::geteuid() };
    let gid = unsafe { sys::getegid() };
    let flags = sys::CLONE_NEWUSER
        | sys::CLONE_NEWNS
        | sys::CLONE_NEWPID
        | sys::CLONE_NEWIPC
        | sys::CLONE_NEWUTS
        | sys::CLONE_NEWNET;
    if let Err(err) = sys::unshare_namespaces(flags) {
        eprintln!("wisp: {err}");
        unsafe { sys::_exit(125) };
    }
    if let Err(err) = write_id_maps(uid, gid) {
        eprintln!("wisp: {err}");
        unsafe { sys::_exit(125) };
    }

    let Ok((ready_r, ready_w)) = sys::pipe_cloexec() else {
        eprintln!("wisp: create pid1 ready pipe: {}", io::Error::last_os_error());
        unsafe { sys::_exit(125) };
    };
    let Ok((go_r, go_w)) = sys::pipe_cloexec() else {
        eprintln!("wisp: create pid1 go pipe: {}", io::Error::last_os_error());
        unsafe { sys::_exit(125) };
    };
    let pid1 = unsafe { sys::fork() };
    if pid1 < 0 {
        eprintln!("wisp: fork sandbox PID 1: {}", io::Error::last_os_error());
        unsafe { sys::_exit(125) };
    }
    if pid1 == 0 {
        drop(ready_r);
        drop(go_w);
        if unsafe { sys::prctl(1, 9_u64, 0_u64, 0_u64, 0_u64) } < 0 {
            eprintln!("wisp: set PID 1 parent-death signal: {}", io::Error::last_os_error());
            unsafe { sys::_exit(125) };
        }
        // Confirm helper is still alive AFTER arming PR_SET_PDEATHSIG (in a new
        // PID namespace getppid() is 0, so use a 1-byte handshake instead).
        if write_byte(ready_w.as_raw_fd(), b'R').is_err() {
            unsafe { sys::_exit(125) };
        }
        drop(ready_w);
        if !matches!(read_byte(go_r.as_raw_fd()), Ok(Some(b'G'))) {
            unsafe { sys::_exit(125) };
        }
        drop(go_r);
        // Give the sandbox its own session too, so kill(0, ...) or PRIO_PGRP
        // from inside reaches only sandbox processes, never the helper.
        if unsafe { sys::setsid() } < 0 {
            eprintln!("wisp: create new session for PID 1: {}", io::Error::last_os_error());
            unsafe { sys::_exit(125) };
        }
        // PID 1 is a fork of the supervisor and never execs, so its argv and
        // environment memory still hold the caller's. Wipe them before any
        // workload can read /proc/1/cmdline or /proc/1/environ.
        if let Err(error) = scrub_inherited_args_and_env() {
            eprintln!("wisp: {error}");
            unsafe { sys::_exit(125) };
        }
        match setup_and_exec(spec, upper_child, proxy_child, session_child) {
            Ok(()) => unsafe { sys::_exit(0) },
            Err(error) => {
                eprintln!("wisp: child setup: {error}");
                unsafe { sys::_exit(125) };
            }
        }
    }

    drop(upper_child);
    drop(proxy_child);
    drop(session_child);
    drop(ready_w);
    drop(go_r);
    if matches!(read_byte(ready_r.as_raw_fd()), Ok(Some(b'R'))) {
        let _ = write_byte(go_w.as_raw_fd(), b'G');
    }
    drop(ready_r);
    drop(go_w);

    match sys::waitpid_checked(pid1, 0) {
        Ok(Some(raw_status)) => {
            let status = ExitStatus::from_raw(raw_status);
            let code = status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
            unsafe { sys::_exit(code) };
        }
        _ => unsafe { sys::_exit(125) },
    }
}

/// Zero the argv and environment strings that PID 1 inherited from the host
/// supervisor. The kernel serves `/proc/PID/cmdline` and `/proc/PID/environ`
/// straight from this memory, so clearing Rust's copies is not enough.
fn scrub_inherited_args_and_env() -> Result<(), String> {
    let stat = fs::read_to_string("/proc/self/stat")
        .map_err(|e| format!("read PID 1 stat to scrub inherited argv: {e}"))?;
    let rest = stat
        .rfind(')')
        .map(|i| &stat[i + 1..])
        .ok_or("malformed /proc/self/stat")?;
    // Fields after the comm start at field 3; arg_start is field 48.
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let field = |n: usize| -> Result<usize, String> {
        fields
            .get(n - 3)
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or_else(|| format!("missing /proc/self/stat field {n}"))
    };
    let regions = [(field(48)?, field(49)?), (field(50)?, field(51)?)];
    for (start, end) in regions {
        if start == 0 || end < start || end - start > 64 * 1024 * 1024 {
            return Err("unexpected argv/environment layout; refusing to start".into());
        }
        // SAFETY: [start, end) is this process's own initial argv/envp string
        // area on the writable stack, as reported by the kernel. Rust owns
        // copies of everything it parsed from it.
        unsafe { std::ptr::write_bytes(start as *mut u8, 0, end - start) };
    }
    Ok(())
}

/// Make PID 1 non-dumpable so same-UID processes in the sandbox fail the
/// ptrace access check for `/proc/1/{environ,fd,exe,mem,...}`. Workloads
/// regain their own dumpability on exec; PID 1 never execs.
fn lock_down_pid1() -> Result<(), String> {
    sys::prctl_checked(sys::PR_SET_DUMPABLE, 0, "make sandbox PID 1 non-dumpable")?;
    if sys::prctl_checked(sys::PR_GET_DUMPABLE, 0, "verify sandbox PID 1 is non-dumpable")? != 0 {
        return Err("sandbox PID 1 is still dumpable".into());
    }
    Ok(())
}

/// Stay as a trusted init: fork the workload, reap everything, and exit with
/// the workload's status once it ends. PID 1 keeps its SIGKILL parent-death
/// signal because it never execs or starts threads, so supervisor death always
/// tears the namespace down, whatever the workload does to its own state.
fn run_trusted_init(start: impl FnOnce() -> i32) -> ! {
    let child = unsafe { sys::fork() };
    if child < 0 {
        eprintln!("wisp: fork workload: {}", io::Error::last_os_error());
        unsafe { sys::_exit(125) };
    }
    if child == 0 {
        // Exit directly via _exit so parent cleanup never runs.
        let code = start();
        unsafe { sys::_exit(code) };
    }
    // Reap every child until the workload itself ends; orphans reparent here.
    let code = loop {
        let mut raw: i32 = 0;
        let pid = unsafe { sys::waitpid(-1, &mut raw, 0) };
        if pid < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break 125;
        }
        if pid == child {
            let status = ExitStatus::from_raw(raw);
            break status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
        }
    };
    // Same end as when the workload itself was PID 1: nothing outlives it.
    unsafe {
        let _ = sys::kill(-1, sys::SIGKILL);
    }
    while let Ok(Some(_)) = sys::waitpid_checked(-1, 0) {}
    unsafe { sys::_exit(code) };
}

fn write_id_maps(uid: u32, gid: u32) -> Result<(), String> {
    fs::write("/proc/self/setgroups", "deny")
        .map_err(|e| format!("disable setgroups in user namespace: {e}"))?;
    fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"))
        .map_err(|e| format!("write user namespace uid_map: {e}"))?;
    fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"))
        .map_err(|e| format!("write user namespace gid_map: {e}"))?;
    Ok(())
}

fn apply_readonly_mounts(paths: &[PathBuf]) -> Result<(), String> {
    for path in paths {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            format!("--readonly path {} does not exist inside sandbox: {e}", path.display())
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "--readonly path {} must not be a symlink",
                path.display()
            ));
        }
        if !meta.is_file() && !meta.is_dir() {
            return Err(format!(
                "--readonly path {} must be a regular file or directory",
                path.display()
            ));
        }
        sys::mount_fs(Some(path.as_os_str()), path, None, 4096, None)?;
        sys::make_bind_readonly(path)?;
        // Fail closed: confirm the kernel reports the mountpoint as read-only.
        let mounts = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("verify readonly mount {}: {e}", path.display()))?;
        let target = path.to_str().ok_or("--readonly path must be UTF-8")?;
        let is_ro = mounts
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields.get(4) == Some(&target)).then(|| fields[5])
            })
            .next_back()
            .is_some_and(|opts| opts.split(',').any(|o| o == "ro"));
        if !is_ro {
            return Err(format!(
                "--readonly mount {} failed read-only verification",
                path.display()
            ));
        }
    }
    Ok(())
}

fn setup_and_exec(
    spec: &Spec<'_>,
    upper_sock: Option<OwnedFd>,
    proxy_sock: Option<OwnedFd>,
    session_sock: Option<OwnedFd>,
) -> Result<(), String> {
    if unsafe { sys::getpid() } != 1 {
        return Err("internal setup must run as PID 1 in a fresh PID namespace".into());
    }
    if !spec.session_mode && spec.command.is_empty() != spec.check {
        return Err("invalid internal workload arguments".into());
    }
    network::verify(spec.parent_network, false)?;

    let interface_up = spec.loopback || proxy_sock.is_some();
    if interface_up {
        network::bring_up_loopback()?;
    }

    let proxy_port = if let Some(sock) = proxy_sock {
        // Bind the proxy listener, then hand its FD to the host supervisor and
        // drop the child's copy before hardening.
        let (listener, port) = network::bind_proxy_listener()?;
        sys::send_fd(sock.as_fd(), listener.as_fd())
            .map_err(|e| format!("send proxy listener descriptor to supervisor: {e}"))?;
        drop(listener);
        drop(sock);
        Some(port)
    } else {
        None
    };

    // All mounts occur before any capability is dropped. The host-loaded Rust
    // process continues running across pivot_root without a libc in the rootfs.
    sys::mount_fs(None, Path::new("/"), None, (1 << 18) | 16384, None)?;
    let lower = spec.run_dir.join("lower");
    let scratch = spec.run_dir.join("scratch");
    let merged = spec.run_dir.join("merged");
    sys::mount_fs(Some(spec.rootfs.as_os_str()), &lower, None, 4096, None)?;
    sys::make_bind_readonly(&lower)?;

    // Back the overlay upper and work directories with a size- and inode-capped
    // tmpfs inside this mount namespace so all writable paths share one strict
    // disk quota, pages are charged to the sandbox cgroup, and nothing untrusted
    // is written to host /tmp. Keep exec enabled so scripts/binaries in /tmp or
    // /workspace can run while enforcing nosuid and nodev.
    let scratch_opts = format!("size={},nr_inodes={},mode=700", spec.disk, spec.disk_inodes);
    sys::mount_fs(Some("tmpfs".as_ref()), &scratch, Some("tmpfs"), 2 | 4, Some(&scratch_opts))?;
    let scratch_fd = sys::openat_fd(
        None,
        scratch.as_os_str(),
        sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
        0,
    )
    .map_err(|e| format!("open scratch tmpfs for verification: {e}"))?;
    let st = sys::fstatfs_fd(scratch_fd.as_fd())
        .map_err(|e| format!("verify scratch tmpfs limits: {e}"))?;
    drop(scratch_fd);
    if st.f_type != sys::TMPFS_MAGIC {
        return Err(format!(
            "scratch mount is not tmpfs (magic {:#x})",
            st.f_type
        ));
    }
    let block_size = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else if st.f_bsize > 0 {
        st.f_bsize as u64
    } else {
        return Err("scratch tmpfs reported zero block size".into());
    };
    let actual_bytes = st
        .f_blocks
        .checked_mul(block_size)
        .ok_or("scratch tmpfs size readback overflow")?;
    if actual_bytes != spec.disk {
        return Err(format!(
            "scratch disk limit verification failed: requested {}, got {actual_bytes}",
            spec.disk
        ));
    }
    if st.f_files != spec.disk_inodes {
        return Err(format!(
            "scratch inode limit verification failed: requested {}, got {}",
            spec.disk_inodes, st.f_files
        ));
    }

    let upper = scratch.join("upper");
    let work = scratch.join("work");
    contextual(fs::create_dir(&upper), "prepare overlay upper directory")?;
    contextual(fs::create_dir(&work), "prepare overlay work directory")?;
    if let Some(sock) = upper_sock {
        let upper_fd = sys::openat_fd(
            None,
            upper.as_os_str(),
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
            0,
        )
        .map_err(|e| format!("open overlay upper for export: {e}"))?;
        sys::send_fd(sock.as_fd(), upper_fd.as_fd())
            .map_err(|e| format!("send overlay upper descriptor to supervisor: {e}"))?;
        drop(upper_fd);
        drop(sock);
    }

    let lowerdir = if spec.has_inputs {
        format!(
            "{}:{}",
            spec.run_dir.join("inputs").display(),
            lower.display()
        )
    } else {
        format!("{}", lower.display())
    };
    let options = format!(
        "userxattr,lowerdir={lowerdir},upperdir={},workdir={}",
        upper.display(),
        work.display()
    );
    sys::mount_fs(Some("overlay".as_ref()), &merged, Some("overlay"), 0, Some(&options))?;
    // Procfs is mounted while the original procfs is still reachable.
    sys::mount_fs(Some("proc".as_ref()), &merged.join("proc"), Some("proc"), 2 | 4 | 8, None)?;
    sys::mount_fs(
        Some("tmpfs".as_ref()),
        &merged.join("dev"),
        Some("tmpfs"),
        2 | 8,
        Some("size=1m,nr_inodes=64,mode=755"),
    )?;
    for name in ["null", "zero", "random", "urandom"] {
        let source = Path::new("/dev").join(name);
        let target = merged.join("dev").join(name);
        contextual(File::create(&target), "prepare device mountpoint")?;
        sys::mount_fs(Some(source.as_os_str()), &target, None, 4096, None)?;
        // Retain usable device access; don't add nodev to these bind mounts.
        sys::mount_fs(None, &target, None, 4096 | 32 | 2 | 8, None)?;
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        contextual(symlink(target, merged.join("dev").join(name)), "link standard streams in /dev")?;
    }
    // POSIX shared memory and semaphores. Backed by the scratch tmpfs so that it
    // counts against the same disk, inode and memory limits.
    let shm = scratch.join("shm");
    let shm_target = merged.join("dev/shm");
    contextual(fs::create_dir(&shm), "prepare /dev/shm storage")?;
    contextual(fs::set_permissions(&shm, fs::Permissions::from_mode(0o1777)), "prepare /dev/shm storage")?;
    contextual(fs::create_dir(&shm_target), "prepare /dev/shm mountpoint")?;
    sys::mount_fs(Some(shm.as_os_str()), &shm_target, None, 4096, None)?;
    sys::mount_fs(None, &shm_target, None, 4096 | 32 | 2 | 4 | 8, None)?;
    contextual(env::set_current_dir(&merged), "enter merged filesystem")?;
    let old = format!(".oldroot-{}", spec.run_dir.file_name().unwrap().to_string_lossy());
    contextual(fs::create_dir(&old), "create old-root mountpoint")?;
    let dot = sys::string(".".as_ref())?;
    let old_c = sys::string(old.as_ref())?;
    sys::checked(
        unsafe { sys::syscall(sys::SYS_PIVOT_ROOT, dot.as_ptr(), old_c.as_ptr()) },
        "pivot_root",
    )?;
    contextual(env::set_current_dir("/"), "enter new root")?;
    let old = Path::new("/").join(old);
    sys::detach(&old)?;
    contextual(fs::remove_dir(old), "remove old-root mountpoint")?;
    // These defaults exist even if absent from the base. Additional writable
    // paths must already exist; typos must not silently create directories.
    for name in ["/tmp", "/workspace"] {
        contextual(fs::create_dir_all(name), "prepare default writable directory")?;
    }
    for name in ["null", "zero", "random", "urandom"] {
        let path = Path::new("/dev").join(name);
        let metadata = contextual(fs::metadata(&path), "inspect mounted device")?;
        if !metadata.file_type().is_char_device() {
            return Err(format!("{} is not a character device", path.display()));
        }
        let mut file = contextual(File::open(&path), "open mounted device")?;
        let mut byte = [0_u8; 1];
        let n = contextual(file.read(&mut byte), "read mounted device")?;
        if (name == "null" && n != 0) || (name != "null" && n != 1) {
            return Err(format!("{} failed device I/O probe", path.display()));
        }
    }
    contextual(
        OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .and_then(|mut f| f.write_all(b"probe")),
        "write mounted /dev/null",
    )?;

    apply_readonly_mounts(spec.readonly)?;

    // Move session_sock (if any) to fd 3 right before hardening so close_range(4, MAX)
    // preserves ONLY our internal O_CLOEXEC control socket and closes everything else.
    let session_sock = match session_sock {
        Some(sock) => Some(
            sys::move_fd_cloexec(sock, 3)
                .map_err(|e| format!("prepare session control descriptor: {e}"))?,
        ),
        None => None,
    };

    hardening::apply(
        spec.writable,
        spec.allow_exec,
        session_sock.as_ref().map(|_| 3),
        proxy_port.filter(|_| !spec.loopback),
    )?;
    network::verify(spec.parent_network, interface_up)?;
    if spec.workdir != Path::new("/") {
        contextual(
            env::set_current_dir(spec.workdir),
            &format!("enter workdir {}", spec.workdir.display()),
        )?;
    }
    lock_down_pid1()?;
    if let Some(sock) = session_sock {
        return session::run_pid1_loop(sock, spec.workdir, spec.env, proxy_port);
    }
    if spec.check {
        return Ok(());
    }
    // Never execute workload code before every required protection succeeds.
    let mut cmd = Command::new(&spec.command[0]);
    cmd.args(&spec.command[1..])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C");
    if let Some(port) = proxy_port {
        let http_url = format!("http://127.0.0.1:{port}");
        let socks_url = format!("socks5h://127.0.0.1:{port}");
        cmd.env("HTTP_PROXY", &http_url)
            .env("HTTPS_PROXY", &http_url)
            .env("ALL_PROXY", &socks_url)
            .env("http_proxy", &http_url)
            .env("https_proxy", &http_url)
            .env("all_proxy", &socks_url)
            .env("NO_PROXY", "localhost,127.0.0.1,::1")
            .env("no_proxy", "localhost,127.0.0.1,::1");
    }
    for entry in spec.env {
        cmd.env(&entry.key, &entry.value);
    }
    if spec.inprocess {
        let args = spec.command.to_vec();
        run_trusted_init(move || crate::oci::sandboxed_main(&args));
    }
    let program = spec.command[0].clone();
    run_trusted_init(move || {
        let error = cmd.exec();
        // Match shell conventions without treating a missing workload as a
        // setup failure.
        eprintln!("wisp: cannot execute {program:?}: {error}");
        if error.kind() == io::ErrorKind::NotFound { 127 } else { 126 }
    });
}
