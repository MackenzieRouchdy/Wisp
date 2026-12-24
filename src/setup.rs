//! `wisp setup`: the host changes that need root and only need doing once.
//!
//! Three things a default install can lack: permission to create user
//! namespaces (Ubuntu's AppArmor restriction), the cpu controller in the
//! user's systemd manager (older systemd), and a running user manager (hosts
//! with no login session). Without root, `wisp setup` only prints the changes.
//! Policy an administrator set on purpose, such as a sysctl that turns user
//! namespaces off, is reported by `wisp doctor` and never changed here.

use crate::{delegation::missing_controllers, linux as sys};
use std::{
    env, fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    process::Command,
};

const MARKER: &str = "# Written by `wisp setup`.";
const APPARMOR_SYSCTL: &str = "proc/sys/kernel/apparmor_restrict_unprivileged_userns";
const APPARMOR_PROFILE: &str = "etc/apparmor.d/wisp";
const DELEGATE_DROP_IN: &str = "etc/systemd/system/user@.service.d/50-wisp-delegate.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    AppArmorProfile,
    UserManager,
    Delegation,
}

/// What the plan is computed from. `root` is `/` except in tests.
pub struct Host {
    pub root: PathBuf,
    pub uid: u32,
    pub exe: PathBuf,
}

impl Host {
    /// The host as seen by the user who will run Wisp: under sudo, the caller.
    pub fn current() -> Result<Self, String> {
        let euid = unsafe { sys::geteuid() };
        let uid = match env::var("SUDO_UID") {
            Ok(raw) if euid == 0 => raw.parse().map_err(|_| format!("invalid SUDO_UID {raw:?}"))?,
            _ => euid,
        };
        let exe = env::current_exe().map_err(|e| format!("cannot locate the wisp binary: {e}"))?;
        Ok(Self { root: "/".into(), uid, exe })
    }

    /// Ubuntu 23.10+: only programs with an AppArmor profile get capabilities
    /// in a user namespace.
    pub fn apparmor_restricts(&self) -> bool {
        fs::read_to_string(self.root.join(APPARMOR_SYSCTL)).is_ok_and(|v| v.trim() == "1")
    }

    pub fn has_systemd(&self) -> bool {
        self.root.join("run/systemd/system").is_dir()
    }

    fn manager_cgroup(&self) -> PathBuf {
        let uid = self.uid;
        self.root.join(format!("sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"))
    }

    pub fn has_user_manager(&self) -> bool {
        self.manager_cgroup().is_dir()
    }

    pub fn has_user_bus(&self) -> bool {
        self.root.join(format!("run/user/{}/bus", self.uid)).exists()
    }

    fn delegation_missing(&self) -> Vec<&'static str> {
        fs::read_to_string(self.manager_cgroup().join("cgroup.controllers"))
            .map_or_else(|_| Vec::new(), |text| missing_controllers(&text))
    }

    fn apparmor_profile(&self) -> Result<String, String> {
        // The path is a pattern in AppArmor's syntax, so refuse anything that
        // could match other files or end the rule.
        let path = self.exe.to_str().filter(|p| {
            p.starts_with('/') && p.chars().all(|c| c.is_ascii_alphanumeric() || "/._+-".contains(c))
        });
        let path = path.ok_or_else(|| {
            format!("{} cannot be named in an AppArmor profile; move wisp to a plain path such as /usr/local/bin/wisp",
                self.exe.display())
        })?;
        Ok(format!(
            "{MARKER}\n# Lets this one binary create user namespaces. It adds no other restriction.\n\
abi <abi/4.0>,\ninclude <tunables/global>\n\n\
profile wisp {path} flags=(unconfined) {{\n  userns,\n}}\n"
        ))
    }

    /// The changes this host still needs, in the order to make them.
    pub fn plan(&self) -> Result<Vec<Change>, String> {
        let mut changes = Vec::new();
        if self.apparmor_restricts() {
            let wanted = self.apparmor_profile()?;
            if fs::read_to_string(self.root.join(APPARMOR_PROFILE)).ok().as_deref() != Some(&wanted) {
                changes.push(Change::AppArmorProfile);
            }
        }
        if self.has_systemd() {
            if !self.has_user_manager() {
                changes.push(Change::UserManager);
            } else if !self.delegation_missing().is_empty() {
                changes.push(Change::Delegation);
            }
        }
        Ok(changes)
    }

    fn describe(&self, change: Change) -> String {
        match change {
            Change::AppArmorProfile => format!(
                "Allow {} to create user namespaces\n    writes /{APPARMOR_PROFILE} and loads it with apparmor_parser",
                self.exe.display()
            ),
            Change::UserManager => format!(
                "Keep a systemd user manager running for uid {0}\n    runs loginctl enable-linger {0}, then starts user@{0}.service",
                self.uid
            ),
            Change::Delegation => format!(
                "Let user sessions limit cpu, memory and pids\n    writes /{DELEGATE_DROP_IN} (applies to every user) and reloads systemd"
            ),
        }
    }

    fn apply(&self, change: Change) -> Result<(), String> {
        match change {
            Change::AppArmorProfile => {
                self.write_owned(APPARMOR_PROFILE, &self.apparmor_profile()?)?;
                command("apparmor_parser", &["-r", &format!("/{APPARMOR_PROFILE}")])
            }
            Change::UserManager => {
                command("loginctl", &["enable-linger", &self.uid.to_string()])?;
                command("systemctl", &["start", &format!("user@{}.service", self.uid)])
            }
            Change::Delegation => {
                // The list rootless container tools document; a shorter one
                // could take cpuset or io away from them.
                let text = format!("{MARKER}\n[Service]\nDelegate=cpu cpuset io memory pids\n");
                self.write_owned(DELEGATE_DROP_IN, &text)?;
                command("systemctl", &["daemon-reload"])
            }
        }
    }

    /// Replace a file only if it is missing or an earlier `wisp setup` wrote it.
    fn write_owned(&self, relative: &str, text: &str) -> Result<(), String> {
        let path = self.root.join(relative);
        match fs::read_to_string(&path) {
            Ok(old) if !old.starts_with(MARKER) => {
                return Err(format!("{} exists and was not written by wisp setup; it was left alone", path.display()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        }
        let failed = |e: io::Error| format!("cannot write {}: {e}", path.display());
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(failed)?;
        }
        fs::write(&path, text).map_err(failed)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).map_err(failed)
    }
}

fn command(program: &str, args: &[&str]) -> Result<(), String> {
    let line = format!("{program} {}", args.join(" "));
    let output = Command::new(program).args(args).output().map_err(|e| format!("cannot run {line}: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!("{line} failed: {}", String::from_utf8_lossy(&output.stderr).trim()))
}

/// Returns whether the host needs nothing more from `wisp setup`.
pub fn main(dry_run: bool) -> Result<bool, String> {
    let host = Host::current()?;
    let exe = host.exe.display();
    let is_root = unsafe { sys::geteuid() } == 0;
    let mut changes = host.plan()?;
    if !is_root || dry_run {
        if changes.is_empty() {
            println!("Nothing to set up. Run `wisp doctor` to test this host.");
            return Ok(true);
        }
        println!("Changes this host needs:");
        for change in &changes {
            println!("  - {}", host.describe(*change));
        }
        println!("\nNothing was changed. To make these changes:\n  sudo {exe} setup");
        return Ok(false);
    }

    // The file can be right while the kernel's copy is missing, so always reload.
    if host.apparmor_restricts() && !changes.contains(&Change::AppArmorProfile) {
        changes.insert(0, Change::AppArmorProfile);
    }
    if changes.is_empty() {
        println!("Nothing to set up.");
    }
    let mut done = Vec::new();
    while let Some(change) = changes.iter().copied().find(|c| !done.contains(c)) {
        println!("- {}", host.describe(change));
        host.apply(change)?;
        done.push(change);
        // Delegation can only be read once a user manager runs, so look again.
        for next in host.plan()? {
            if !changes.contains(&next) {
                changes.push(next);
            }
        }
    }
    if done.contains(&Change::AppArmorProfile) && fs::metadata(&host.exe).is_ok_and(|m| m.uid() != 0) {
        println!("\nNote: {exe} is not owned by root. Whoever can replace it can also create user\n\
namespaces. On a shared machine, install wisp in /usr/local/bin and run setup from there.");
    }
    if done.contains(&Change::Delegation) {
        println!("\nThen reboot, or log out of every session and back in: a systemd manager that is\n\
already running keeps its old list of controllers.");
    }
    println!("\nNow run `wisp doctor` as the user who will run Wisp, without sudo.");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(Host);

    impl Fake {
        fn new(name: &str) -> Self {
            let root = env::temp_dir().join(format!("wisp-setup-test-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self(Host { root, uid: 1000, exe: "/usr/local/bin/wisp".into() })
        }
        fn file(&self, path: &str, text: &str) {
            let path = self.0.root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fn controllers(&self, text: &str) {
            self.file("sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/cgroup.controllers", text);
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0.root);
        }
    }

    #[test]
    fn a_ready_host_needs_nothing() {
        let fake = Fake::new("ready");
        fake.file("run/systemd/system/x", "");
        fake.file(APPARMOR_SYSCTL, "0\n");
        fake.controllers("cpuset cpu io memory pids\n");
        assert_eq!(fake.0.plan().unwrap(), []);
    }

    #[test]
    fn plans_only_what_is_missing() {
        let fake = Fake::new("missing");
        assert_eq!(fake.0.plan().unwrap(), [], "no systemd: nothing setup can do");
        fake.file("run/systemd/system/x", "");
        assert_eq!(fake.0.plan().unwrap(), [Change::UserManager]);
        fake.controllers("memory pids\n");
        fake.file(APPARMOR_SYSCTL, "1\n");
        assert_eq!(fake.0.plan().unwrap(), [Change::AppArmorProfile, Change::Delegation]);
        fake.file(APPARMOR_PROFILE, &fake.0.apparmor_profile().unwrap());
        assert_eq!(fake.0.plan().unwrap(), [Change::Delegation]);
    }

    #[test]
    fn a_moved_binary_needs_a_new_profile() {
        let mut fake = Fake::new("moved");
        fake.file(APPARMOR_SYSCTL, "1\n");
        fake.file(APPARMOR_PROFILE, &fake.0.apparmor_profile().unwrap());
        fake.0.exe = "/opt/wisp/wisp".into();
        assert_eq!(fake.0.plan().unwrap(), [Change::AppArmorProfile]);
    }

    #[test]
    fn refuses_paths_that_are_apparmor_patterns() {
        let mut fake = Fake::new("pattern");
        for path in ["/home/*/wisp", "/opt/a b/wisp", "/opt/{a,b}/wisp", "/opt/wisp (deleted)", "/opt/@{HOME}/wisp"] {
            fake.0.exe = path.into();
            assert!(fake.0.apparmor_profile().is_err(), "{path}");
        }
    }

    #[test]
    fn never_replaces_a_file_it_did_not_write() {
        let fake = Fake::new("owned");
        fake.file(APPARMOR_PROFILE, "profile theirs {}\n");
        assert!(fake.0.write_owned(APPARMOR_PROFILE, "x").unwrap_err().contains("left alone"));
        assert_eq!(fs::read_to_string(fake.0.root.join(APPARMOR_PROFILE)).unwrap(), "profile theirs {}\n");
        fake.0.write_owned(DELEGATE_DROP_IN, &format!("{MARKER}\none\n")).unwrap();
        fake.0.write_owned(DELEGATE_DROP_IN, &format!("{MARKER}\ntwo\n")).unwrap();
        assert!(fs::read_to_string(fake.0.root.join(DELEGATE_DROP_IN)).unwrap().ends_with("two\n"));
    }
}
