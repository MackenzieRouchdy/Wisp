//! A delegated cgroup for runs that were not given one.
//!
//! A login shell's cgroup has no controllers enabled for children, and the
//! kernel does not let a process join a cgroup outside its own delegated
//! subtree. So a cgroup prepared earlier by some other command would not help
//! an SSH session: the Wisp process itself has to move. Only systemd can do
//! that without root, so Wisp asks the user's systemd manager for a transient
//! scope that holds this process. Every limit is still required: if any step
//! fails, the run fails. systemd removes the scope when its last process exits.

use crate::linux as sys;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
pub const NOT_DELEGATED: &str = "the user systemd manager does not delegate these controllers";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const MOVE_TIMEOUT: Duration = Duration::from_secs(5);

/// This process's cgroup v2 path, relative to the hierarchy root.
fn membership() -> Result<String, String> {
    let text = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("cannot detect cgroup v2: {e}"))?;
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
        .ok_or_else(|| "cgroup v2 unified hierarchy is required".into())
}

pub fn current_cgroup() -> Result<PathBuf, String> {
    Ok(Path::new(CGROUP_ROOT).join(membership()?.trim_start_matches('/')))
}

/// The required controllers that a `cgroup.controllers` or
/// `cgroup.subtree_control` file does not list.
pub fn missing_controllers(listed: &str) -> Vec<&'static str> {
    CONTROLLERS
        .into_iter()
        .filter(|required| !listed.split_whitespace().any(|c| c == *required))
        .collect()
}

fn start_scope(unit: &str) -> Result<(), String> {
    let pid = std::process::id().to_string();
    let mut command = Command::new("busctl");
    command
        .args(["--user", "--quiet", "--timeout=5", "call"])
        .args(["org.freedesktop.systemd1", "/org/freedesktop/systemd1"])
        .args(["org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))"])
        .args([unit, "fail", "4"])
        .args(["Description", "s", "Wisp sandbox"])
        .args(["PIDs", "au", "1", &pid])
        .args(["DelegateControllers", "as", "3"])
        .args(CONTROLLERS)
        .args(["CollectMode", "s", "inactive-or-failed"])
        .arg("0")
        .stdin(Stdio::null());
    // cron jobs, CI steps and `su` shells often lack the session variables even
    // though the user's manager is running at its fixed address.
    if env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() && env::var_os("XDG_RUNTIME_DIR").is_none() {
        let uid = unsafe { sys::geteuid() };
        command.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path=/run/user/{uid}/bus"));
    }
    let output = command.output().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => "busctl (part of systemd) is not installed".to_owned(),
        _ => format!("cannot run busctl: {e}"),
    })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reason = stderr.lines().map(str::trim).rfind(|line| !line.is_empty());
    Err(format!("the user systemd manager refused: {}", reason.unwrap_or("no reason given")))
}

/// Move this process into a new delegated scope and return the scope's cgroup,
/// ready to be used as a cgroup parent.
pub fn enter_scope() -> Result<PathBuf, String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("cannot name the scope: {e}"))?
        .as_nanos();
    let unit = format!("wisp-{}-{nonce}.scope", std::process::id());
    start_scope(&unit)?;
    // The reply only says that the job was queued. Wait for the move itself.
    let deadline = Instant::now() + MOVE_TIMEOUT;
    while Path::new(&membership()?).file_name().is_none_or(|name| name != unit.as_str()) {
        if Instant::now() >= deadline {
            return Err(format!("systemd did not move this process into {unit}"));
        }
        thread::sleep(Duration::from_millis(1));
    }
    let scope = current_cgroup()?;
    let available = fs::read_to_string(scope.join("cgroup.controllers"))
        .map_err(|e| format!("cannot read the scope's controllers: {e}"))?;
    let missing = missing_controllers(&available);
    if !missing.is_empty() {
        return Err(format!("{NOT_DELEGATED}: {}", missing.join(", ")));
    }
    // A cgroup with processes in it cannot enable controllers for children.
    let manager = scope.join("manager");
    fs::create_dir(&manager).map_err(|e| format!("cannot create {}: {e}", manager.display()))?;
    fs::write(manager.join("cgroup.procs"), std::process::id().to_string())
        .map_err(|e| format!("cannot join {}: {e}", manager.display()))?;
    fs::write(scope.join("cgroup.subtree_control"), "+cpu +memory +pids")
        .map_err(|e| format!("cannot enable controllers in {}: {e}", scope.display()))?;
    Ok(scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_missing_controllers_by_whole_name() {
        assert!(missing_controllers("cpuset cpu io memory pids\n").is_empty());
        assert_eq!(missing_controllers("cpuset memory pids"), ["cpu"]);
        assert_eq!(missing_controllers(""), CONTROLLERS);
    }
}
