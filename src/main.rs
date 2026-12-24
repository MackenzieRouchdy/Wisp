mod artifacts;
mod cgroup;
mod cli;
mod child;
mod delegation;
mod doctor;
mod eval;
mod fsops;
mod hardening;
mod json;
mod linux;
mod network;
mod oci;
mod protocol;
mod proxy;
mod report;
mod rootfs_export;
mod session;
mod setup;
mod signals;
mod state;

use cli::{Action, Config, USAGE, parse_args};
use network::NetworkPolicy;
use std::{
    env, fs, io,
    os::{
        fd::{AsFd, AsRawFd},
        unix::{fs::DirBuilderExt, process::ExitStatusExt},
    },
    path::PathBuf,
    process::{ExitCode, ExitStatus},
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
    fn create_at(path: PathBuf, with_inputs: bool) -> Result<Self, String> {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|err| format!("cannot create run directory: {err}"))?;
        let directory = Self(path, true);
        for name in ["lower", "scratch", "merged"] {
            fs::create_dir(directory.0.join(name))
                .map_err(|err| format!("cannot prepare overlay directories: {err}"))?;
        }
        if with_inputs {
            fs::create_dir(directory.0.join("inputs"))
                .map_err(|err| format!("cannot prepare input staging directory: {err}"))?;
        }
        Ok(directory)
    }

    #[cfg(test)]
    fn create() -> Result<Self, String> {
        // Use /tmp so the overlay option paths contain no commas or colons.
        Self::create_at(PathBuf::from("/tmp").join(generate_run_id()?), true)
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
    let started = Instant::now();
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
    let prepared_report = config
        .report
        .as_deref()
        .map(|path| report::validate_path(path, &rootfs, &config.inputs, &prepared_exports))
        .transpose()?;
    let rootfs_dest = config
        .export_rootfs
        .as_deref()
        .map(|dest| {
            rootfs_export::validate_destination(
                dest,
                &rootfs,
                &config.inputs,
                &prepared_exports,
                config.report.as_deref(),
            )
        })
        .transpose()?;
    let mut rootfs_export_stats: Option<rootfs_export::RootfsExportStats> = None;
    let want_stats = config.stats || config.stats_json || prepared_report.is_some();
    let run_id = generate_run_id()?;
    let mut interrupted_signal: Option<i32> = None;
    let mut timed_out = false;
    let mut collected_stats: Option<cgroup::CgroupStats> = None;
    let mut export_stats = artifacts::ExportStats::default();
    let mut network_stats = proxy::NetworkStats::default();
    let mut eval_result: Option<eval::EvalResult> = None;
    let network_mode = config.network.mode_name();

    let run_result = (|| -> Result<ExitStatus, String> {
        let cgroup_parent = cgroup::resolve_parent(config.cgroup_parent.as_deref())?;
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
            let has_inputs = !config.inputs.is_empty();
            let mut directory = RunDirectory::create_at(run_dir.clone(), has_inputs)?;
            let inputs_dir = has_inputs.then(|| directory.0.join("inputs"));
            if let Some(ref inputs_root) = inputs_dir {
                artifacts::stage_inputs(
                    &config.inputs,
                    inputs_root,
                    &rootfs,
                    &config.writable,
                )?;
            }
            let group = cgroup::Cgroup::create_in(&cgroup_parent, &run_id, &config.limits)?;
            let parent_network = network::namespace_id()?;
            let membership = group.membership_file()?;
            let deadline = Instant::now() + config.limits.timeout;
            if let Some(signal) = signals.pending() {
                interrupted_signal = Some(signal);
                group.cleanup()?;
                directory.cleanup()?;
                return Ok(ExitStatus::from_raw((128 + signal) << 8));
            }
            let export_upper =
                !config.check
                    && (!prepared_exports.is_empty() || config.eval.is_some() || rootfs_dest.is_some());
            let net_proxy = config.network.is_proxy();
            let spec = child::Spec {
                rootfs: &rootfs,
                run_dir: &directory.0,
                has_inputs,
                disk: config.limits.disk,
                disk_inodes: config.limits.disk_inodes,
                export_upper,
                net_proxy,
                loopback: config.loopback_enabled(),
                session_mode: false,
                parent_network: &parent_network,
                workdir: &config.workdir,
                env: &config.env,
                writable: &config.writable,
                readonly: &config.readonly,
                allow_exec: &config.allow_cmd,
                check: config.check,
                inprocess: config.internal_unpack,
                command: &config.command,
            };
            let child::SpawnResult {
                helper_pid,
                upper_sock,
                proxy_sock,
                session_sock: _,
            } = child::spawn_native(&spec, membership)?;
            directory.1 = false;
            // Start the host-side proxy ONLY after `spawn_native` returns so the
            // supervisor remains strictly single-threaded across `fork(2)`.
            let mut proxy_server = match (&config.network, proxy_sock) {
                (NetworkPolicy::Proxy(proxy_cfg), Some(sock)) => {
                    match proxy::ProxyServer::start(sock, proxy_cfg.clone()) {
                        Ok(server) => Some(server),
                        Err(err) => {
                            let _ = group.stop();
                            let _ = linux::waitpid_checked(helper_pid, 0);
                            directory.1 = true;
                            let _ = group.cleanup();
                            let _ = directory.cleanup();
                            return Err(err);
                        }
                    }
                }
                _ => None,
            };
            let pidfd = linux::pidfd_open(helper_pid as u32)
                .map_err(|err| format!("cannot open pidfd for sandbox child: {err}"))?;
            let mut reaped = false;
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
                        interrupted_signal = Some(signal);
                        group.kill()?;
                        linux::waitpid_checked(helper_pid, 0)
                            .map_err(|e| format!("cannot reap interrupted child: {e}"))?;
                        reaped = true;
                        eprintln!("wisp: interrupted by signal {signal}");
                        return Ok(ExitStatus::from_raw((128 + signal) << 8));
                    }
                    if let Some(raw_status) = linux::waitpid_checked(helper_pid, linux::WNOHANG)
                        .map_err(|e| format!("cannot wait for child: {e}"))?
                    {
                        reaped = true;
                        return Ok(ExitStatus::from_raw(raw_status));
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        timed_out = true;
                        group.kill()?;
                        linux::waitpid_checked(helper_pid, 0)
                            .map_err(|e| format!("cannot reap timed-out child: {e}"))?;
                        reaped = true;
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
            // Kill remaining descendants and verify the cgroup is empty before
            // stopping the proxy, reading exported artifacts, or removing files.
            group.stop()?;
            if let Some(server) = proxy_server.take() {
                network_stats = server.stop();
            }
            directory.1 = true;
            // Receive the pinned tmpfs upper_fd (if exports were requested) now that
            // all sandbox processes are dead so the socket peer is guaranteed closed.
            let upper_fd = if export_upper && interrupted_signal.is_none() {
                match upper_sock {
                    Some(sock) => linux::recv_fd(sock.as_fd())
                        .map_err(|e| format!("receive overlay upper descriptor: {e}"))?,
                    None => None,
                }
            } else {
                drop(upper_sock);
                None
            };
            let stats_res = if want_stats {
                Some(group.read_stats())
            } else {
                None
            };
            group.cleanup()?;
            if !reaped {
                let _ = linux::waitpid_checked(helper_pid, 0);
            }
            if let Some(Ok(parsed)) = stats_res.as_ref() {
                collected_stats = Some(parsed.clone());
            }
            if let Some(ref ev) = config.eval {
                if !config.check && interrupted_signal.is_none() {
                    eval_result = Some(eval::run_fresh_eval(
                        ev,
                        &rootfs,
                        &cgroup_parent,
                        config.state_dir.as_deref(),
                        config.loopback,
                        &config.limits,
                        &config.inputs,
                        inputs_dir.as_deref(),
                        upper_fd.as_ref().map(|f| f.as_fd()),
                        &config.export_limits,
                    ));
                }
            }
            let export_result = if !config.check
                && !prepared_exports.is_empty()
                && interrupted_signal.is_none()
            {
                match (&result, upper_fd.as_ref()) {
                    (Ok(status), Some(fd)) => artifacts::export_all(
                        &prepared_exports,
                        fd.as_fd(),
                        &rootfs,
                        inputs_dir.as_deref(),
                        &config.export_limits,
                        !status.success(),
                    )
                    .map(|counts| export_stats = counts),
                    (Ok(status), None) if status.success() => {
                        Err("overlay upper directory unavailable for export".into())
                    }
                    _ => Ok(()),
                }
            } else {
                Ok(())
            };
            // A derived rootfs is only written after a successful command, so a
            // failed or timed-out setup never produces a base for later runs.
            let rootfs_result = match (&rootfs_dest, &result) {
                (Some(dest), Ok(status))
                    if export_result.is_ok() && interrupted_signal.is_none() && status.success() =>
                {
                    match upper_fd.as_ref() {
                        // Collect one sandbox directory only: no base, no inputs.
                        Some(fd) if config.export_subtree.is_some() => {
                            let sub = config.export_subtree.as_deref().unwrap_or(std::path::Path::new("/"));
                            rootfs_export::open_subtree(fd.as_fd(), sub).and_then(|sub_fd| {
                                rootfs_export::build(dest, None, None, Some(sub_fd.as_fd()), &config.rootfs_limits)
                            })
                            .map(|stats| rootfs_export_stats = Some(stats))
                        }
                        Some(fd) => rootfs_export::build(
                            dest,
                            Some(&rootfs),
                            inputs_dir.as_deref(),
                            Some(fd.as_fd()),
                            &config.rootfs_limits,
                        )
                        .map(|stats| rootfs_export_stats = Some(stats)),
                        None => Err("overlay upper directory unavailable for --export-rootfs".into()),
                    }
                }
                (Some(_), Ok(_)) => {
                    eprintln!("wisp: --export-rootfs skipped: the command did not exit successfully");
                    Ok(())
                }
                _ => Ok(()),
            };
            drop(upper_fd);
            directory.cleanup()?;
            if let Some(stats_res) = stats_res {
                let parsed = stats_res?;
                if config.stats {
                    eprintln!("{}", parsed.raw_text);
                }
            }
            export_result?;
            rootfs_result?;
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
    })();

    if config.stats_json || prepared_report.is_some() {
        let wall_ms = started.elapsed().as_secs_f64() * 1000.0;
        let oom_killed = collected_stats
            .as_ref()
            .is_some_and(cgroup::CgroupStats::oom_killed);
        let (status_str, exit_code, signal, error_msg) = match &run_result {
            Err(err) => ("error", 125, None, Some(err.as_str())),
            Ok(status) => {
                if let Some(sig) = interrupted_signal {
                    ("interrupted", 128 + sig, Some(sig), None)
                } else if timed_out {
                    ("timeout", 124, None, None)
                } else if oom_killed {
                    let code = status
                        .code()
                        .unwrap_or_else(|| 128 + status.signal().unwrap_or(9));
                    ("oom", code, status.signal(), None)
                } else if let Some(sig) = status.signal() {
                    ("signaled", 128 + sig, Some(sig), None)
                } else {
                    ("exited", status.code().unwrap_or(125), None, None)
                }
            }
        };
        let json = report::RunReport {
            run_id: &run_id,
            status: status_str,
            exit_code,
            signal,
            timed_out,
            oom_killed,
            wall_ms,
            error: error_msg,
            cgroup: collected_stats.as_ref(),
            exports: export_stats,
            rootfs_export: rootfs_export_stats.as_ref(),
            network_mode,
            network: network_stats,
            commands: None,
            eval: eval_result.as_ref(),
        }
        .to_json();
        if config.stats_json {
            eprintln!("{json}");
        }
        if let Some(ref rep) = prepared_report {
            let write_res = rep.write(&json);
            if run_result.is_ok() {
                write_res?;
            } else if let Err(err) = write_res {
                eprintln!("wisp: {err}");
            }
        }
    }
    run_result
}

/// Exit 0 when the host is ready, 1 when it needs a change, 125 on failure.
fn host_command(name: &str, result: Result<bool, String>) -> ExitCode {
    match result {
        Ok(ready) => ExitCode::from(u8::from(!ready)),
        Err(err) => {
            eprintln!("wisp: {name}: {err}");
            ExitCode::from(125)
        }
    }
}

fn main() -> ExitCode {
    let config = match parse_args(env::args_os().skip(1)) {
        Ok(Action::Run(config)) => *config,
        Ok(Action::Session(config)) => {
            return match session::run_stdin_session(*config) {
                Ok(code) => ExitCode::from(code as u8),
                Err(err) => {
                    eprintln!("wisp: session: {err}");
                    ExitCode::from(125)
                }
            };
        }
        Ok(Action::Start { id, config }) => {
            return match session::start_detached(id, *config) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("wisp: start: {err}");
                    ExitCode::from(125)
                }
            };
        }
        Ok(Action::Exec(exec)) => {
            return match session::run_exec_client(exec) {
                Ok(code) => ExitCode::from(code as u8),
                Err(err) => {
                    eprintln!("wisp: exec: {err}");
                    ExitCode::from(125)
                }
            };
        }
        Ok(Action::Stop {
            id,
            state_dir,
            json,
        }) => {
            return match session::run_stop_client(id, state_dir, json) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("wisp: stop: {err}");
                    ExitCode::from(125)
                }
            };
        }
        Ok(Action::Doctor { cgroup_parent, json }) => {
            return host_command("doctor", doctor::main(cgroup_parent.as_deref(), json));
        }
        Ok(Action::Setup { dry_run }) => return host_command("setup", setup::main(dry_run)),
        Ok(Action::Import(config)) => return ExitCode::from(oci::main(*config)),
        Ok(Action::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Action::Version { json }) => {
            if json {
                println!("{}", protocol::version_json(env!("CARGO_PKG_VERSION")));
            } else {
                println!("wisp {}", env!("CARGO_PKG_VERSION"));
            }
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
    fn version_stands_alone() {
        for flag in ["--version", "-V"] {
            assert_eq!(parse_args([OsString::from(flag)]).unwrap(), Action::Version { json: false });
            assert_eq!(
                parse_args([OsString::from(flag), OsString::from("--json")]).unwrap(),
                Action::Version { json: true }
            );
            assert!(parse_args([OsString::from(flag), OsString::from("--rootfs")]).is_err());
            assert!(parse_args([flag, "--json", "--json"].map(OsString::from)).is_err());
        }
    }

    #[test]
    fn cleanup_handles_restrictive_directories_without_following_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let outside = RunDirectory::create().unwrap();
        let marker = outside.0.join("keep");
        fs::write(&marker, "unchanged").unwrap();
        let directory = RunDirectory::create().unwrap();
        let staged = directory.0.join("inputs");
        symlink(&outside.0, staged.join("outside-link")).unwrap();
        fs::create_dir(staged.join("locked")).unwrap();
        fs::write(staged.join("locked/file"), "temporary").unwrap();
        fs::set_permissions(staged.join("locked"), fs::Permissions::from_mode(0o0)).unwrap();
        fs::set_permissions(directory.0.join("scratch"), fs::Permissions::from_mode(0o0)).unwrap();

        directory.cleanup().unwrap();
        assert!(!directory.0.exists());
        assert_eq!(fs::read_to_string(marker).unwrap(), "unchanged");
        assert_eq!(
            fs::metadata(&outside.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

}
