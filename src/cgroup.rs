use crate::{cli::Limits, linux as sys};
use std::{fs::{self, File, OpenOptions}, io::{self, Read, Seek, SeekFrom},
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::{Path, PathBuf}, process::Command, time::{Duration, Instant}};

unsafe extern "C" {
    fn prctl(option: std::ffi::c_int, ...) -> std::ffi::c_int;
    fn getppid() -> std::ffi::c_int;
    fn write(fd: std::ffi::c_int, buf: *const std::ffi::c_void, count: usize) -> isize;
}

pub struct Cgroup { path: PathBuf }

pub fn resolve_parent(parent: Option<&Path>) -> Result<PathBuf, String> {
    let parent = match parent {
        Some(path) => path.to_path_buf(),
        None => {
            let membership = fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("cannot detect cgroup v2: {e}"))?;
            let relative = membership.lines().find_map(|s| s.strip_prefix("0::"))
                .ok_or("cgroup v2 unified hierarchy is required")?;
            Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'))
        }
    };
    let parent = fs::canonicalize(&parent).map_err(|e| format!("cannot resolve cgroup parent {}: {e}", parent.display()))?;
    if !parent.starts_with("/sys/fs/cgroup") {
        return Err("--cgroup-parent must be under the cgroup v2 mount /sys/fs/cgroup".into());
    }
    let enabled = fs::read_to_string(parent.join("cgroup.subtree_control"))
        .map_err(|e| format!("cannot inspect delegated controllers: {e}"))?;
    for required in ["cpu", "memory", "pids"] {
        if !enabled.split_whitespace().any(|c| c == required) {
            return Err(format!("{required} controller is not enabled for children of {}; use a delegated cgroup with cpu, memory and pids enabled", parent.display()));
        }
    }
    Ok(parent)
}

pub fn stop_path(path: &Path) -> Result<(), String> {
    let mut events_file = File::open(path.join("cgroup.events"))
        .map_err(|e| format!("cannot check cgroup cleanup: {e}"))?;
    let mut events = String::new();
    events_file.read_to_string(&mut events)
        .map_err(|e| format!("cannot check cgroup cleanup: {e}"))?;
    if events.lines().any(|line| line == "populated 0") { return Ok(()); }
    fs::write(path.join("cgroup.kill"), "1")
        .map_err(|e| format!("cannot kill sandbox cgroup: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut fds = [sys::PollFd {
        fd: events_file.as_raw_fd(),
        events: sys::POLLPRI | sys::POLLERR,
        revents: 0,
    }];
    loop {
        events.clear();
        events_file.seek(SeekFrom::Start(0))
            .and_then(|_| events_file.read_to_string(&mut events))
            .map_err(|e| format!("cannot check cgroup cleanup: {e}"))?;
        if events.lines().any(|line| line == "populated 0") { break; }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("sandbox cgroup did not become empty after kill".into());
        }
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        match sys::poll_fds(&mut fds, timeout_ms) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(format!("cannot poll cgroup.events: {err}")),
        }
    }
    Ok(())
}

pub fn recover_path(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("cannot inspect cgroup {}: {err}", path.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!("recorded cgroup {} is not a directory", path.display()));
            }
        }
    }
    stop_path(path)?;
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot remove cgroup {}: {err}", path.display())),
    }
}

impl Cgroup {
    pub fn create_in(parent: &Path, name: &str, limits: &Limits) -> Result<Self, String> {
        let path = parent.join(name);
        fs::create_dir(&path).map_err(|e| format!("cannot create cgroup in {}: {e}; a writable delegated cgroup is required", parent.display()))?;
        let group = Self { path };
        group.configure("memory.max", &limits.memory.to_string())?;
        group.configure("memory.swap.max", &limits.swap.to_string())?;
        group.configure("memory.oom.group", "1")?;
        group.configure("pids.max", &limits.pids.to_string())?;
        group.configure("cpu.max", &format!("{} 100000", limits.cpu_percent * 1000))?;
        for name in ["cgroup.events", "memory.peak", "memory.events", "pids.events", "cpu.stat"] {
            fs::read_to_string(group.path.join(name)).map_err(|e| format!("required cgroup interface {name} unavailable: {e}"))?;
        }
        // Exercise the kill interface while the newly created group is empty.
        group.kill()?;
        group.membership_file()?;
        Ok(group)
    }

    fn configure(&self, name: &str, value: &str) -> Result<(), String> {
        let path = self.path.join(name);
        fs::write(&path, value).map_err(|e| format!("cannot configure {name}: {e}"))?;
        let actual = fs::read_to_string(&path).map_err(|e| format!("cannot verify {name}: {e}"))?;
        if actual.split_whitespace().collect::<Vec<_>>() != value.split_whitespace().collect::<Vec<_>>() {
            return Err(format!("{name} verification failed: requested {value}, got {}", actual.trim()));
        }
        Ok(())
    }

    fn membership_file(&self) -> Result<File, String> {
        OpenOptions::new().write(true).open(self.path.join("cgroup.procs"))
            .map_err(|e| format!("cannot open cgroup.procs for child assignment: {e}"))
    }

    pub fn attach_before_exec(&self, command: &mut Command) -> Result<(), String> {
        let membership = self.membership_file()?;
        let parent_pid = std::process::id() as i32;
        // Command::spawn's error pipe synchronizes the parent with this callback.
        // The forked child joins the configured group before execing ANY setup
        // utility. Only direct Linux syscall wrappers and stack values are
        // used after fork; no allocation or general Rust runtime work occurs.
        unsafe {
            command.pre_exec(move || {
                // Kill this helper if its supervising wisp dies, including
                // SIGKILL. Check getppid to cover death before prctl was set.
                if prctl(1, 9_u64, 0_u64, 0_u64, 0_u64) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if getppid() != parent_pid { return Err(io::Error::from_raw_os_error(32)); }
                let count = write(membership.as_raw_fd(), b"0".as_ptr().cast(), 1);
                if count == 1 { Ok(()) }
                else if count < 0 { Err(io::Error::last_os_error()) }
                else { Err(io::Error::from_raw_os_error(5)) }
            });
        }
        Ok(())
    }

    pub fn kill(&self) -> Result<(), String> {
        fs::write(self.path.join("cgroup.kill"), "1")
            .map_err(|e| format!("cannot kill sandbox cgroup: {e}"))
    }

    pub fn stats(&self) -> Result<String, String> {
        let mut result = String::new();
        for name in ["memory.peak", "memory.events", "pids.events", "cpu.stat"] {
            let value = fs::read_to_string(self.path.join(name)).map_err(|e| format!("cannot read {name}: {e}"))?;
            result.push_str(&format!("{name}: {}\n", value.trim().replace('\n', "; ")));
        }
        Ok(result)
    }

    pub fn stop(&self) -> Result<(), String> {
        stop_path(&self.path)
    }

    pub fn cleanup(&self) -> Result<(), String> {
        self.stop()?;
        match fs::remove_dir(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("cannot remove cgroup {}: {err}", self.path.display())),
        }
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        if self.path.exists() {
            if let Err(error) = self.cleanup() { eprintln!("wisp: cleanup: {error}"); }
        }
    }
}
