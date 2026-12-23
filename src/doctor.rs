//! `wisp doctor`: test each thing Wisp needs from the host and name the fix.
//!
//! Checks try the real operation where they can (create a user namespace, make
//! a limited cgroup) instead of guessing from versions. The last one runs
//! `wisp --check` on an empty rootfs, so "ready" means a sandbox really started.

use crate::{cgroup, cli::Limits, delegation, hardening, linux as sys, protocol, report::push_json_str, setup::Host};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    Fail,
    Skip,
}

struct Check {
    name: &'static str,
    status: Status,
    detail: String,
    fix: Option<String>,
}

impl Check {
    fn new(name: &'static str, result: Result<String, (String, String)>) -> Self {
        match result {
            Ok(detail) => Self { name, status: Status::Ok, detail, fix: None },
            Err((detail, fix)) => Self { name, status: Status::Fail, detail, fix: Some(fix) },
        }
    }
}

fn landlock() -> Result<String, (String, String)> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let release = release.trim();
    match hardening::landlock_abi() {
        Ok(abi) if abi >= hardening::MIN_LANDLOCK_ABI => Ok(format!("ABI {abi} (Linux {release})")),
        Ok(abi) => Err((
            format!("ABI {abi} on Linux {release}; Wisp needs ABI {}", hardening::MIN_LANDLOCK_ABI),
            "upgrade to Linux 6.10 or newer".into(),
        )),
        Err(err) => Err((
            format!("not available on Linux {release} ({err})"),
            "use Linux 6.10 or newer; if it already is, add landlock to the lsm= kernel boot parameter".into(),
        )),
    }
}

fn seccomp() -> Result<String, (String, String)> {
    match fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail") {
        Ok(actions) if ["errno", "kill_process"].iter().all(|a| actions.split_whitespace().any(|b| b == *a)) => {
            Ok("filters supported".into())
        }
        _ => Err(("seccomp filters are not available".into(), "use a kernel built with CONFIG_SECCOMP_FILTER".into())),
    }
}

/// Create a user and mount namespace in a child process. Ubuntu allows the
/// `unshare` but then denies the mount, so both are tried.
fn try_user_namespace() -> Result<(), String> {
    let (uid, gid) = unsafe { (sys::geteuid(), sys::getegid()) };
    let pid = unsafe { sys::fork() };
    if pid < 0 {
        return Err("cannot fork".into());
    }
    if pid == 0 {
        let code = if sys::unshare_namespaces(sys::CLONE_NEWUSER | sys::CLONE_NEWNS).is_err() {
            1
        } else if fs::write("/proc/self/setgroups", "deny").is_err()
            || fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")).is_err()
            || fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")).is_err()
        {
            2
        } else if sys::mount_fs(None, Path::new("/"), None, MS_REC | MS_PRIVATE, None).is_err() {
            3
        } else {
            0
        };
        unsafe { sys::_exit(code) };
    }
    match sys::waitpid_checked(pid, 0) {
        Ok(Some(0)) => Ok(()),
        Ok(Some(raw)) if raw == 1 << 8 => Err("creating one is not permitted".into()),
        Ok(Some(raw)) if raw == 2 << 8 => Err("mapping this user into one is not permitted".into()),
        Ok(Some(raw)) if raw == 3 << 8 => Err("they can be created, but mounting inside one is not permitted".into()),
        _ => Err("the probe process failed".into()),
    }
}

const MS_REC: std::ffi::c_ulong = 0x4000;
const MS_PRIVATE: std::ffi::c_ulong = 0x4_0000;

fn sudo_setup(host: &Host) -> String {
    format!("run: sudo {} setup", host.exe.display())
}

fn user_namespaces(host: &Host) -> Result<String, (String, String)> {
    let Err(problem) = try_user_namespace() else { return Ok("can create and mount inside one".into()) };
    let is_zero = |path: &str| fs::read_to_string(path).is_ok_and(|v| v.trim() == "0");
    let (cause, fix) = if is_zero("/proc/sys/user/max_user_namespaces") {
        ("; user.max_user_namespaces is 0", "run: sudo sysctl -w user.max_user_namespaces=15000 (add it to /etc/sysctl.d to keep it)".into())
    } else if is_zero("/proc/sys/kernel/unprivileged_userns_clone") {
        ("; kernel.unprivileged_userns_clone is 0", "run: sudo sysctl -w kernel.unprivileged_userns_clone=1 (add it to /etc/sysctl.d to keep it)".into())
    } else if host.apparmor_restricts() {
        ("; AppArmor blocks programs without a profile", sudo_setup(host))
    } else {
        ("", "if this is a container, its runtime blocks user namespaces: run Wisp on the host or in a VM".into())
    };
    Err((format!("{problem}{cause}"), fix))
}

/// Find a cgroup parent the way a run does, and create a limited group in it.
fn cgroups(host: &Host, parent: Option<&Path>) -> Result<(String, PathBuf), (String, String)> {
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Err(("cgroup v2 is not mounted at /sys/fs/cgroup".into(),
            "boot with systemd.unified_cgroup_hierarchy=1, or use a newer distribution".into()));
    }
    let found = cgroup::find_parent(parent).and_then(|path| {
        let name = format!("wisp-doctor-{}", std::process::id());
        cgroup::Cgroup::create_in(&path, &name, &Limits::default())?.cleanup()?;
        Ok(path)
    });
    match found {
        Ok(path) if parent.is_some() => Ok(("cpu, memory and pids limits work in --cgroup-parent".into(), path)),
        Ok(path) => Ok(("cpu, memory and pids limits work".into(), path)),
        Err(err) => {
            let fix = if parent.is_some() {
                "pass a writable cgroup with cpu, memory and pids in cgroup.subtree_control, or omit --cgroup-parent".into()
            } else if !host.has_systemd() {
                "without systemd, create a delegated cgroup as root and pass --cgroup-parent (see RESOURCE_LIMITS.md)".into()
            } else if host.has_user_manager() && !host.has_user_bus() {
                "install the user D-Bus service (package dbus-user-session on Debian and Ubuntu), then log in again".into()
            } else if host.plan().is_ok_and(|changes| !changes.is_empty()) {
                sudo_setup(host)
            } else if err.contains(delegation::NOT_DELEGATED) {
                "reboot, or log out of every session and back in: your systemd manager started before the controllers were delegated".into()
            } else {
                "check `systemctl --user status`, or pass --cgroup-parent (see RESOURCE_LIMITS.md)".into()
            };
            Err((err, fix))
        }
    }
}

struct TempRootfs(PathBuf);

impl Drop for TempRootfs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn self_test(host: &Host, parent: &Path) -> Result<String, (String, String)> {
    let report_it = || "please report this output at https://github.com/MackenzieRouchdy/Wisp/issues".to_owned();
    let run = || -> Result<(), String> {
        let rootfs = TempRootfs(PathBuf::from("/tmp").join(format!("wisp-doctor-{}", std::process::id())));
        // `create_dir` refuses an existing path, so a planted one is not used.
        fs::create_dir(&rootfs.0).map_err(|e| format!("cannot create {}: {e}", rootfs.0.display()))?;
        for name in ["proc", "dev", "tmp", "workspace"] {
            fs::create_dir(rootfs.0.join(name)).map_err(|e| format!("cannot prepare a test rootfs: {e}"))?;
        }
        let output = Command::new(&host.exe)
            .arg("--rootfs").arg(&rootfs.0)
            .arg("--cgroup-parent").arg(parent)
            .arg("--check")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", host.exe.display()))?;
        if output.status.success() {
            return Ok(());
        }
        Err(String::from_utf8_lossy(&output.stderr).trim().replace('\n', "; "))
    };
    run().map(|()| "started and checked a sandbox".into()).map_err(|err| (err, report_it()))
}

fn to_json(checks: &[Check]) -> String {
    let mut out = format!("{{\"schema\":{},\"kind\":\"doctor\",\"ok\":{},\"checks\":[", protocol::DOCTOR, all_ok(checks));
    for (i, check) in checks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(&mut out, check.name);
        out.push_str(",\"status\":");
        push_json_str(&mut out, match check.status {
            Status::Ok => "ok",
            Status::Fail => "fail",
            Status::Skip => "skip",
        });
        out.push_str(",\"detail\":");
        push_json_str(&mut out, &check.detail);
        out.push_str(",\"fix\":");
        match &check.fix {
            Some(fix) => push_json_str(&mut out, fix),
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn all_ok(checks: &[Check]) -> bool {
    checks.iter().all(|c| c.status == Status::Ok)
}

fn print(checks: &[Check]) {
    for check in checks {
        let mark = match check.status {
            Status::Ok => "ok  ",
            Status::Fail => "FAIL",
            Status::Skip => "skip",
        };
        println!("{mark}  {:<16} {}", check.name, check.detail);
        if let Some(fix) = &check.fix {
            println!("      {:<16} fix: {fix}", "");
        }
    }
    println!("\n{}", if all_ok(checks) { "Wisp is ready on this host." } else { "Wisp cannot run on this host yet." });
}

/// Returns whether every check passed.
pub fn main(parent: Option<&Path>, json: bool) -> Result<bool, String> {
    let mut host = Host::current()?;
    // Doctor tests the user running it, even under sudo.
    host.uid = unsafe { sys::geteuid() };
    let mut checks = vec![
        Check::new("landlock", landlock()),
        Check::new("seccomp", seccomp()),
        Check::new("user-namespaces", user_namespaces(&host)),
    ];
    let mut usable_parent = None;
    checks.push(Check::new("cgroups", cgroups(&host, parent).map(|(detail, path)| {
        usable_parent = Some(path);
        detail
    })));
    checks.push(match usable_parent {
        Some(path) if all_ok(&checks) => Check::new("sandbox", self_test(&host, &path)),
        _ => Check { name: "sandbox", status: Status::Skip, detail: "needs the checks above to pass".into(), fix: None },
    });
    if json {
        println!("{}", to_json(&checks));
    } else {
        print(&checks);
        if env::var_os("SUDO_UID").is_some() && host.uid == 0 {
            println!("Note: this tested root. Run it without sudo to test your own user.");
        }
    }
    Ok(all_ok(&checks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_matches_the_documented_example() {
        let checks = [
            Check::new("landlock", Ok("ABI 7 (Linux 6.17.0)".into())),
            Check::new("seccomp", Ok("filters supported".into())),
            Check::new("user-namespaces", Err((
                "they can be created, but mounting inside one is not permitted; AppArmor blocks programs without a profile".into(),
                "run: sudo /usr/local/bin/wisp setup".into(),
            ))),
            Check::new("cgroups", Ok("cpu, memory and pids limits work".into())),
            Check { name: "sandbox", status: Status::Skip, detail: "needs the checks above to pass".into(), fix: None },
        ];
        let actual = to_json(&checks);
        assert_eq!(actual, include_str!("../protocol/examples/doctor.json").trim_end());
        crate::json::parse(&actual).unwrap();
        assert!(!all_ok(&checks));
    }
}
