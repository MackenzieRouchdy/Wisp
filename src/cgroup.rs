use crate::{cli::Limits, delegation, linux as sys};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupStats {
    pub memory_peak_bytes: u64,
    pub memory_events: BTreeMap<String, u64>,
    pub pids_events: BTreeMap<String, u64>,
    pub cpu_stat: BTreeMap<String, u64>,
    pub raw_text: String,
}

impl CgroupStats {
    pub fn oom_killed(&self) -> bool {
        self.memory_events.get("oom_kill").copied().unwrap_or(0) > 0
            || self.memory_events.get("oom_group_kill").copied().unwrap_or(0) > 0
    }
}

fn parse_kv_u64(text: &str, name: &str) -> Result<BTreeMap<String, u64>, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let key = parts
            .next()
            .ok_or_else(|| format!("malformed line in {name}"))?;
        let val = parts
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| format!("invalid counter for {key} in {name}"))?;
        map.insert(key.to_owned(), val);
    }
    Ok(map)
}

pub struct Cgroup { path: PathBuf }

/// The cgroup to create sandboxes in. Without an explicit parent this is the
/// current cgroup if it is ready, else a new systemd scope this process joins.
pub fn resolve_parent(parent: Option<&Path>) -> Result<PathBuf, String> {
    find_parent(parent).map_err(|e| match parent {
        Some(_) => e,
        None => format!("{e}; run `wisp doctor` for the fix, or pass --cgroup-parent"),
    })
}

/// `resolve_parent` without the advice, for `wisp doctor` itself.
pub fn find_parent(parent: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = parent {
        return usable_parent(path);
    }
    let current = delegation::current_cgroup()?;
    usable_parent(&current).or_else(|_| {
        delegation::enter_scope()
            .and_then(|scope| usable_parent(&scope))
            .map_err(|e| format!("cannot get a delegated cgroup: {e}"))
    })
}

fn usable_parent(parent: &Path) -> Result<PathBuf, String> {
    let parent = fs::canonicalize(parent).map_err(|e| format!("cannot resolve cgroup parent {}: {e}", parent.display()))?;
    if !parent.starts_with("/sys/fs/cgroup") {
        return Err("--cgroup-parent must be under the cgroup v2 mount /sys/fs/cgroup".into());
    }
    let enabled = fs::read_to_string(parent.join("cgroup.subtree_control"))
        .map_err(|e| format!("cannot inspect delegated controllers: {e}"))?;
    if let Some(required) = delegation::missing_controllers(&enabled).first() {
        return Err(format!("{required} controller is not enabled for children of {}; use a delegated cgroup with cpu, memory and pids enabled", parent.display()));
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

    pub fn membership_file(&self) -> Result<File, String> {
        OpenOptions::new().write(true).open(self.path.join("cgroup.procs"))
            .map_err(|e| format!("cannot open cgroup.procs for child assignment: {e}"))
    }

    pub fn kill(&self) -> Result<(), String> {
        fs::write(self.path.join("cgroup.kill"), "1")
            .map_err(|e| format!("cannot kill sandbox cgroup: {e}"))
    }

    pub fn read_stats(&self) -> Result<CgroupStats, String> {
        let peak_raw = fs::read_to_string(self.path.join("memory.peak"))
            .map_err(|e| format!("cannot read memory.peak: {e}"))?;
        let mem_raw = fs::read_to_string(self.path.join("memory.events"))
            .map_err(|e| format!("cannot read memory.events: {e}"))?;
        let pids_raw = fs::read_to_string(self.path.join("pids.events"))
            .map_err(|e| format!("cannot read pids.events: {e}"))?;
        let cpu_raw = fs::read_to_string(self.path.join("cpu.stat"))
            .map_err(|e| format!("cannot read cpu.stat: {e}"))?;

        let memory_peak_bytes = peak_raw
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid memory.peak value: {}", peak_raw.trim()))?;
        let memory_events = parse_kv_u64(&mem_raw, "memory.events")?;
        let pids_events = parse_kv_u64(&pids_raw, "pids.events")?;
        let cpu_stat = parse_kv_u64(&cpu_raw, "cpu.stat")?;

        let mut raw_text = String::new();
        for (name, value) in [
            ("memory.peak", &peak_raw),
            ("memory.events", &mem_raw),
            ("pids.events", &pids_raw),
            ("cpu.stat", &cpu_raw),
        ] {
            raw_text.push_str(&format!("{name}: {}\n", value.trim().replace('\n', "; ")));
        }
        Ok(CgroupStats {
            memory_peak_bytes,
            memory_events,
            pids_events,
            cpu_stat,
            raw_text,
        })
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
