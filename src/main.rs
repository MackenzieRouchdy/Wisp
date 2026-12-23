mod artifacts;
mod cgroup;
mod cli;
mod child;
mod hardening;
mod linux;
mod network;
mod signals;
mod state;

use cli::{Action, Config, USAGE, parse_args};
use std::{
    env, fs, io,
    os::{
        fd::AsRawFd,
        unix::{fs::DirBuilderExt, process::ExitStatusExt},
    },
    path::PathBuf,
    process::{Command, ExitCode, ExitStatus},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

// Mounts exist only in the child's mount namespace. The parent waits for that
// namespace to disappear before removing the overlay's backing directories.
struct RunDirectory(PathBuf, bool);

fn generate_run_id() -> Result<String, String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| format!("cannot generate run directory name: {err}"))?
        .as_nanos();
    Ok(format!("wisp-{}-{nonce}", std::process::id()))
}

impl RunDirectory {
    fn create_at(path: PathBuf) -> Result<Self, String> {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|err| format!("cannot create run directory: {err}"))?;
        let directory = Self(path, true);
        for name in ["lower", "upper", "work", "merged"] {
            fs::create_dir(directory.0.join(name))
                .map_err(|err| format!("cannot prepare overlay directories: {err}"))?;
        }
        Ok(directory)
    }

    #[cfg(test)]
    fn create() -> Result<Self, String> {
        // Use /tmp so the overlay option paths contain no commas or colons.
        Self::create_at(PathBuf::from("/tmp").join(generate_run_id()?))
    }

    fn cleanup(&self) -> Result<(), String> {
        state::restore_and_remove_run_dir(&self.0)
    }
}

impl Drop for RunDirectory {
    fn drop(&mut self) {
        // Also attempt cleanup if setup fails before the explicit cleanup call.
        if self.1 {
            let _ = self.cleanup();
        } else {
            eprintln!("wisp: retaining {} because sandbox termination was not confirmed", self.0.display());
        }
    }
}

fn run(config: Config) -> Result<ExitStatus, String> {
    let signals = signals::Guard::install()?;
    // Canonicalization also makes paths beginning with '-' safe for mount.
    let rootfs = fs::canonicalize(&config.rootfs)
        .map_err(|err| format!("cannot resolve rootfs {}: {err}", config.rootfs.display()))?;
    if !rootfs.is_dir() || rootfs.parent().is_none() {
        return Err("rootfs must be a directory other than the host root /".into());
    }
    for name in ["proc", "dev"] {
        if !fs::symlink_metadata(rootfs.join(name)).is_ok_and(|entry| entry.is_dir()) {
            return Err(format!(
                "rootfs must contain a real /{name} directory (not a symlink)"
            ));
        }
    }

    let prepared_exports = artifacts::validate_exports(&config.exports, &config.inputs, &rootfs)?;
    let cgroup_parent = cgroup::resolve_parent(config.cgroup_parent.as_deref())?;
    let run_id = generate_run_id()?;
    // Use /tmp so the overlay option paths contain no commas or colons.
    let run_dir = PathBuf::from("/tmp").join(&run_id);
    let cgroup_path = cgroup_parent.join(&run_id);
    // Record and flock state BEFORE creating the run directory or cgroup so any
    // SIGKILL or crash after this point can be recovered by `wisp --recover`.
    let record = state::RunRecord::create(
        config.state_dir.as_deref(),
        &run_id,
        &run_dir,
        &cgroup_path,
    )?;

    let outcome = (|| -> Result<ExitStatus, String> {
        let mut directory = RunDirectory::create_at(run_dir.clone())?;
        artifacts::stage_inputs(
            &config.inputs,
            &directory.0.join("upper"),
            &rootfs,
            &config.writable,
        )?;
        let group = cgroup::Cgroup::create_in(&cgroup_parent, &run_id, &config.limits)?;
        let mut command = Command::new("unshare");
        command
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--propagation",
                "private",
                "--pid",
                "--fork",
                "--kill-child=KILL",
                "--ipc",
                "--uts",
                "--net",
                "--",
            ])
            .arg(env::current_exe().map_err(|e| format!("resolve wisp executable: {e}"))?)
            .arg("--sandbox-child")
            .arg(&rootfs)
            .arg(&directory.0)
            .arg(network::namespace_id()?)
            .arg(config.writable.len().to_string())
            .args(&config.writable)
            .arg(if config.check { "check" } else { "run" })
            .arg("--")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C")
            .args(config.command);
        group.attach_before_exec(&mut command)?;
        let deadline = Instant::now() + config.limits.timeout;
        // Stdio remains inherited. The child joins the configured cgroup in
        // pre_exec; spawn cannot return success before that assignment succeeds.
        if let Some(signal) = signals.pending() {
            group.cleanup()?;
            directory.cleanup()?;
            return Ok(ExitStatus::from_raw((128 + signal) << 8));
        }
        let mut child = command
            .spawn()
            .map_err(|err| format!("cannot assign child to cgroup or start unshare: {err}"))?;
        directory.1 = false;
        let pidfd = linux::pidfd_open(child.id())
            .map_err(|err| format!("cannot open pidfd for sandbox child: {err}"))?;
        let mut interrupted = false;
        let result = (|| -> Result<ExitStatus, String> {
            let mut fds = [
                linux::PollFd {
                    fd: pidfd.as_raw_fd(),
                    events: linux::POLLIN,
                    revents: 0,
                },
                linux::PollFd {
                    fd: signals.wake_fd().as_raw_fd(),
                    events: linux::POLLIN,
                    revents: 0,
                },
            ];
            loop {
                if let Some(signal) = signals.pending() {
                    interrupted = true;
                    group.kill()?;
                    child.wait().map_err(|e| format!("cannot reap interrupted child: {e}"))?;
                    eprintln!("wisp: interrupted by signal {signal}");
                    return Ok(ExitStatus::from_raw((128 + signal) << 8));
                }
                if let Some(status) = child.try_wait().map_err(|e| format!("cannot wait for child: {e}"))? {
                    return Ok(status);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    group.kill()?;
                    child.wait().map_err(|e| format!("cannot reap timed-out child: {e}"))?;
                    eprintln!("wisp: wall-clock timeout exceeded");
                    return Ok(ExitStatus::from_raw(124 << 8));
                }
                let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
                match linux::poll_fds(&mut fds, timeout_ms) {
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(format!("cannot poll sandbox child: {err}")),
                }
            }
        })();
        // Kill remaining descendants and verify the cgroup is empty before reading
        // exported artifacts or removing backing files.
        group.stop()?;
        directory.1 = true;
        let stats = if config.stats { Some(group.stats()) } else { None };
        group.cleanup()?;
        let _ = child.wait();
        let export_result = if !config.check && !interrupted && !prepared_exports.is_empty() {
            match &result {
                Ok(status) => artifacts::export_all(
                    &prepared_exports,
                    &directory.0.join("upper"),
                    &rootfs,
                    &config.export_limits,
                    !status.success(),
                ),
                Err(_) => Ok(()),
            }
        } else {
            Ok(())
        };
        directory.cleanup()?;
        if let Some(stats) = stats {
            eprintln!("{}", stats?);
        }
        export_result?;
        let status = result?;
        if config.check && status.success() {
            eprintln!("wisp: preflight checks passed");
        }
        Ok(status)
    })();

    // Remove the state record ONLY if both cgroup and backing storage are gone.
    // If cleanup failed (e.g. unkillable tasks), retain the record for `wisp --recover`.
    if !cgroup_path.exists() && !run_dir.exists() {
        let remove_res = record.remove();
        if outcome.is_ok() {
            remove_res?;
        }
    }
    outcome
}

fn main() -> ExitCode {
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--sandbox-child")) {
        return match child::entry(env::args_os().skip(2)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("wisp: child setup: {error}");
                ExitCode::from(125)
            }
        };
    }
    let config = match parse_args(env::args_os().skip(1)) {
        Ok(Action::Run(config)) => *config,
        Ok(Action::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Action::Recover { state_dir }) => {
            return match state::recover(state_dir.as_deref()) {
                Ok(report) => {
                    println!(
                        "recovered={} active={} failed={}",
                        report.recovered, report.active, report.failed
                    );
                    if report.failed == 0 {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(125)
                    }
                }
                Err(err) => {
                    eprintln!("wisp: recover: {err}");
                    ExitCode::from(125)
                }
            };
        }
        Err(err) => {
            eprintln!("wisp: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(config) {
        Ok(status) => ExitCode::from(
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8,
        ),
        Err(err) => {
            eprintln!("wisp: {err}");
            ExitCode::from(125)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn preserves_command_arguments_literally() {
        let args = [
            "--rootfs",
            "/tmp/a rootfs",
            "--",
            "/bin/echo",
            "hello world",
            "",
            "$(id); *",
            "--help",
        ];
        let Action::Run(config) = parse_args(args.map(OsString::from)).unwrap() else {
            panic!("expected Action::Run");
        };
        assert_eq!(config.rootfs, PathBuf::from("/tmp/a rootfs"));
        assert_eq!(
            config.command,
            args[3..].iter().map(OsString::from).collect::<Vec<_>>()
        );
    }

    #[test]
    fn preserves_non_utf8_paths_and_arguments() {
        let path = OsString::from_vec(b"/tmp/rootfs-\xff".to_vec());
        let argument = OsString::from_vec(vec![0xff]);
        let Action::Run(config) = parse_args(vec![
            "--rootfs".into(),
            path.clone(),
            "--".into(),
            "/bin/echo".into(),
            argument.clone(),
        ])
        .unwrap()
        else {
            panic!("expected Action::Run");
        };
        assert_eq!(config.rootfs, PathBuf::from(path));
        assert_eq!(config.command[1], argument);
    }

    #[test]
    fn rejects_incomplete_or_ambiguous_invocations() {
        for args in [
            vec![],
            vec!["--rootfs"],
            vec!["--rootfs", "--", "/bin/sh"],
            vec!["--rootfs", "/tmp/rootfs", "/bin/sh"],
            vec!["--rootfs", "/tmp/rootfs", "--"],
            vec!["--rootfs", "/tmp/rootfs", "--", ""],
            vec!["--help", "unexpected"],
        ] {
            assert!(
                parse_args(args.iter().map(OsString::from)).is_err(),
                "{args:?}"
            );
        }
    }

    #[test]
    fn help_does_not_require_a_rootfs() {
        for flag in ["--help", "-h"] {
            assert_eq!(parse_args([OsString::from(flag)]).unwrap(), Action::Help);
        }
    }

    #[test]
    fn cleanup_handles_restrictive_directories_without_following_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let outside = RunDirectory::create().unwrap();
        let marker = outside.0.join("keep");
        fs::write(&marker, "unchanged").unwrap();
        let directory = RunDirectory::create().unwrap();
        let upper = directory.0.join("upper");
        symlink(&outside.0, upper.join("outside-link")).unwrap();
        fs::create_dir(upper.join("locked")).unwrap();
        fs::write(upper.join("locked/file"), "temporary").unwrap();
        fs::set_permissions(upper.join("locked"), fs::Permissions::from_mode(0)).unwrap();
        fs::set_permissions(directory.0.join("work"), fs::Permissions::from_mode(0)).unwrap();

        directory.cleanup().unwrap();
        assert!(!directory.0.exists());
        assert_eq!(fs::read_to_string(marker).unwrap(), "unchanged");
        assert_eq!(
            fs::metadata(&outside.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

}
