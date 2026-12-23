//! Multi-command persistent sandbox sessions:
//! - PID 1 locked-down command runner (`run_pid1_loop`)
//! - Interactive JSON-lines stdin/stdout session (`run_stdin_session`)
//! - Detached UNIX-socket sessions (`start_detached`, `run_exec_client`, `run_stop_client`)
use crate::{
    artifacts, cgroup, child,
    cli::{
        Config, EnvVar, EvalMode, EvalSandbox, ExecConfig, check_allowed_command,
        normalize_sandbox_path,
    },
    eval::{self, EvalResult},
    linux as sys, network,
    proxy::ProxyServer,
    report, rootfs_export, signals, state,
};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{DirBuilderExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TAG_EXEC: u8 = 1;
const TAG_EXEC_DONE: u8 = 2;
const TAG_SHUTDOWN: u8 = 3;

const TAG_CLIENT_EXEC: u8 = 10;
const TAG_CLIENT_STOP: u8 = 11;
const TAG_CLIENT_STDIN: u8 = 12;
const TAG_CLIENT_STDIN_EOF: u8 = 13;
const TAG_CLIENT_STDOUT: u8 = 14;
const TAG_CLIENT_STDERR: u8 = 15;
const TAG_CLIENT_RESULT: u8 = 16;
const TAG_CLIENT_ERROR: u8 = 17;

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;
const PIPE_CHUNK: usize = 4096;

#[derive(Debug, Clone)]
pub struct CommandAudit {
    pub cmd: Vec<String>,
    pub workdir: String,
    pub status: String,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub wall_ms: f64,
    pub eval: Option<EvalResult>,
}

impl CommandAudit {
    pub fn push_json(&self, out: &mut String) {
        use std::fmt::Write;
        out.push_str("{\"cmd\":[");
        for (i, arg) in self.cmd.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            report::push_json_str(out, arg);
        }
        out.push_str("],\"workdir\":");
        report::push_json_str(out, &self.workdir);
        out.push_str(",\"status\":");
        report::push_json_str(out, &self.status);
        let _ = write!(out, ",\"exit_code\":{}", self.exit_code);
        match self.signal {
            Some(sig) => {
                let _ = write!(out, ",\"signal\":{sig}");
            }
            None => out.push_str(",\"signal\":null"),
        }
        let _ = write!(
            out,
            ",\"timed_out\":{},\"wall_ms\":{:.3}",
            self.timed_out,
            if self.wall_ms.is_finite() && self.wall_ms >= 0.0 {
                self.wall_ms
            } else {
                0.0
            }
        );
        if let Some(ev) = &self.eval {
            out.push_str(",\"eval\":");
            ev.push_json(out);
        }
        out.push('}');
    }
}

#[derive(Debug, Clone)]
pub struct CommandResult {
    pub status: String,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub wall_ms: f64,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub eval: Option<EvalResult>,
}

impl CommandResult {
    pub fn to_json(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(256);
        out.push_str("{\"status\":");
        report::push_json_str(&mut out, &self.status);
        let _ = write!(out, ",\"exit_code\":{}", self.exit_code);
        match self.signal {
            Some(sig) => {
                let _ = write!(out, ",\"signal\":{sig}");
            }
            None => out.push_str(",\"signal\":null"),
        }
        let _ = write!(
            out,
            ",\"timed_out\":{},\"wall_ms\":{:.3},\"stdout\":",
            self.timed_out,
            if self.wall_ms.is_finite() && self.wall_ms >= 0.0 {
                self.wall_ms
            } else {
                0.0
            }
        );
        report::push_json_str(&mut out, &self.stdout);
        out.push_str(",\"stderr\":");
        report::push_json_str(&mut out, &self.stderr);
        match &self.error {
            Some(err) => {
                out.push_str(",\"error\":");
                report::push_json_str(&mut out, err);
            }
            None => out.push_str(",\"error\":null"),
        }
        match &self.eval {
            Some(ev) => {
                out.push_str(",\"eval\":");
                ev.push_json(&mut out);
            }
            None => out.push_str(",\"eval\":null"),
        }
        out.push('}');
        out
    }
}

struct ExecRequest {
    cmd: Vec<OsString>,
    workdir: PathBuf,
    env: Vec<EnvVar>,
    timeout: Duration,
}

fn write_all_fd(fd: i32, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = unsafe { sys::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

fn read_exact_fd(fd: i32, mut buf: &mut [u8]) -> io::Result<bool> {
    let mut read_any = false;
    while !buf.is_empty() {
        let n = unsafe { sys::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            if !read_any {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated control frame",
            ));
        }
        read_any = true;
        buf = &mut buf[n as usize..];
    }
    Ok(true)
}

fn write_frame_fd(fd: i32, tag: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control frame too large",
        ));
    }
    let mut header = [0_u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    write_all_fd(fd, &header)?;
    if !payload.is_empty() {
        write_all_fd(fd, payload)?;
    }
    Ok(())
}

fn read_frame_fd(fd: i32) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0_u8; 5];
    if !read_exact_fd(fd, &mut header)? {
        return Ok(None);
    }
    let tag = header[0];
    let len = u32::from_le_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized control frame",
        ));
    }
    let mut payload = vec![0_u8; len];
    if len > 0 && !read_exact_fd(fd, &mut payload)? {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated frame payload",
        ));
    }
    Ok(Some((tag, payload)))
}

fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn take_bytes<'a>(cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    if cursor.len() < 4 {
        return None;
    }
    let len = u32::from_le_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
    *cursor = &cursor[4..];
    if cursor.len() < len {
        return None;
    }
    let slice = &cursor[..len];
    *cursor = &cursor[len..];
    Some(slice)
}

fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    if cursor.len() < 4 {
        return None;
    }
    let val = u32::from_le_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]);
    *cursor = &cursor[4..];
    Some(val)
}

fn take_u64(cursor: &mut &[u8]) -> Option<u64> {
    if cursor.len() < 8 {
        return None;
    }
    let val = u64::from_le_bytes([
        cursor[0], cursor[1], cursor[2], cursor[3], cursor[4], cursor[5], cursor[6], cursor[7],
    ]);
    *cursor = &cursor[8..];
    Some(val)
}

fn encode_exec_payload(req: &ExecRequest) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    push_bytes(&mut buf, req.workdir.as_os_str().as_bytes());
    buf.extend_from_slice(&(req.timeout.as_millis() as u64).to_le_bytes());
    buf.extend_from_slice(&(req.cmd.len() as u32).to_le_bytes());
    for arg in &req.cmd {
        push_bytes(&mut buf, arg.as_bytes());
    }
    buf.extend_from_slice(&(req.env.len() as u32).to_le_bytes());
    for e in &req.env {
        push_bytes(&mut buf, e.key.as_bytes());
        push_bytes(&mut buf, e.value.as_bytes());
    }
    buf
}

fn decode_exec_payload(mut data: &[u8]) -> Option<ExecRequest> {
    let workdir = PathBuf::from(OsString::from_vec(take_bytes(&mut data)?.to_vec()));
    let timeout_ms = take_u64(&mut data)?;
    let argc = take_u32(&mut data)? as usize;
    if argc == 0 || argc > 4096 {
        return None;
    }
    let mut cmd = Vec::with_capacity(argc);
    for _ in 0..argc {
        cmd.push(OsString::from_vec(take_bytes(&mut data)?.to_vec()));
    }
    let envc = take_u32(&mut data)? as usize;
    if envc > 1024 {
        return None;
    }
    let mut env = Vec::with_capacity(envc);
    for _ in 0..envc {
        let key = OsString::from_vec(take_bytes(&mut data)?.to_vec());
        let value = OsString::from_vec(take_bytes(&mut data)?.to_vec());
        env.push(EnvVar { key, value });
    }
    Some(ExecRequest {
        cmd,
        workdir,
        env,
        timeout: Duration::from_millis(timeout_ms.max(1)),
    })
}

fn reap_all_descendants() {
    // Inside a PID namespace, kill(-1, SIGKILL) from PID 1 terminates every
    // other process in the namespace while sparing PID 1 itself.
    unsafe {
        let _ = sys::kill(-1, sys::SIGKILL);
    }
    loop {
        match sys::waitpid_checked(-1, 0) {
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(err) if err.raw_os_error() == Some(sys::ECHILD) => break,
            Err(_) => break,
        }
    }
}

/// Persistent locked-down PID 1 loop inside the sandbox. Already hardened with
/// dropped capabilities, `no_new_privs`, Landlock, seccomp, and isolated netns.
pub fn run_pid1_loop(
    session_sock: OwnedFd,
    default_workdir: &Path,
    base_env: &[EnvVar],
    proxy_port: Option<u16>,
) -> Result<(), String> {
    // PID 1 still holds the supervisor's stdin/stdout/stderr. Commands must
    // never reach them (for example through /proc/1/fd), or they could read
    // session requests or forge result lines, so point them at /dev/null.
    let null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(|e| format!("open /dev/null for session PID 1: {e}"))?;
    for fd in 0..3 {
        if unsafe { sys::dup2(null.as_raw_fd(), fd) } < 0 {
            return Err(format!(
                "detach session PID 1 from host stdio: {}",
                io::Error::last_os_error()
            ));
        }
    }
    drop(null);
    // Signal readiness to the host supervisor after all hardening succeeded.
    write_all_fd(session_sock.as_raw_fd(), b"R")
        .map_err(|e| format!("signal session PID 1 ready: {e}"))?;

    loop {
        let frame = match read_frame_fd(session_sock.as_raw_fd()) {
            Ok(Some(f)) => f,
            Ok(None) => {
                reap_all_descendants();
                return Ok(());
            }
            Err(_) => {
                reap_all_descendants();
                return Ok(());
            }
        };
        let (tag, payload) = frame;
        if tag == TAG_SHUTDOWN {
            reap_all_descendants();
            return Ok(());
        }
        if tag != TAG_EXEC {
            reap_all_descendants();
            return Err(format!("unexpected session control frame tag {tag}"));
        }
        let Some(req) = decode_exec_payload(&payload) else {
            return Err("invalid session exec payload".into());
        };
        let Ok(Some(stdin_r)) = sys::recv_fd(session_sock.as_fd()) else {
            return Err("missing stdin pipe for session command".into());
        };
        let Ok(Some(stdout_w)) = sys::recv_fd(session_sock.as_fd()) else {
            return Err("missing stdout pipe for session command".into());
        };
        let Ok(Some(stderr_w)) = sys::recv_fd(session_sock.as_fd()) else {
            return Err("missing stderr pipe for session command".into());
        };

        let child_pid = unsafe { sys::fork() };
        if child_pid < 0 {
            let err = io::Error::last_os_error();
            let _ = write_all_fd(
                stderr_w.as_raw_fd(),
                format!("wisp: fork session command: {err}\n").as_bytes(),
            );
            drop(stdin_r);
            drop(stdout_w);
            drop(stderr_w);
            let mut resp = [0_u8; 5];
            resp[1..5].copy_from_slice(&(125_i32 << 8).to_le_bytes());
            let _ = write_frame_fd(session_sock.as_raw_fd(), TAG_EXEC_DONE, &resp);
            continue;
        }
        if child_pid == 0 {
            unsafe {
                let _ = sys::setpgid(0, 0);
                if sys::dup2(stdin_r.as_raw_fd(), 0) < 0
                    || sys::dup2(stdout_w.as_raw_fd(), 1) < 0
                    || sys::dup2(stderr_w.as_raw_fd(), 2) < 0
                {
                    sys::_exit(125);
                }
                // Close session_sock (fd 3) and all other FDs above 2 so the
                // workload never sees our internal control channel.
                if sys::syscall(sys::SYS_CLOSE_RANGE, 3_u32, u32::MAX, 0_u32) < 0 {
                    sys::_exit(125);
                }
            }
            let target_dir = if req.workdir.as_os_str().is_empty() {
                default_workdir
            } else {
                &req.workdir
            };
            if let Err(err) = env::set_current_dir(target_dir) {
                eprintln!("wisp: enter workdir {}: {err}", target_dir.display());
                unsafe { sys::_exit(125) };
            }
            let mut cmd = Command::new(&req.cmd[0]);
            cmd.args(&req.cmd[1..])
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
            for e in base_env {
                cmd.env(&e.key, &e.value);
            }
            for e in &req.env {
                cmd.env(&e.key, &e.value);
            }
            let err = cmd.exec();
            eprintln!("wisp: cannot execute {:?}: {err}", req.cmd[0]);
            unsafe {
                sys::_exit(if err.kind() == io::ErrorKind::NotFound {
                    127
                } else {
                    126
                })
            };
        }

        // PID 1 closes child-side stdio immediately so host sees EOF on exit.
        drop(stdin_r);
        drop(stdout_w);
        drop(stderr_w);

        let Ok(child_pidfd) = sys::pidfd_open(child_pid as u32) else {
            reap_all_descendants();
            return Err("pidfd_open failed inside session PID 1".into());
        };
        let mut cancelled = false;
        let mut raw_status: i32 = 125 << 8;
        loop {
            let mut fds = [
                sys::PollFd {
                    fd: child_pidfd.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                },
                sys::PollFd {
                    fd: session_sock.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                },
            ];
            match sys::poll_fds(&mut fds, -1) {
                Ok(_) => {
                    if fds[1].revents != 0 {
                        let mut b = [0_u8; 1];
                        let n = unsafe {
                            sys::read(session_sock.as_raw_fd(), b.as_mut_ptr().cast(), 1)
                        };
                        cancelled = true;
                        reap_all_descendants();
                        if n <= 0 {
                            return Ok(());
                        }
                        raw_status = 124 << 8;
                        break;
                    }
                    if fds[0].revents != 0 {
                        if let Ok(Some(st)) = sys::waitpid_checked(child_pid, 0) {
                            raw_status = st;
                        }
                        // Ensure zero stray background processes survive between commands.
                        reap_all_descendants();
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    reap_all_descendants();
                    return Ok(());
                }
            }
        }

        let mut resp = [0_u8; 5];
        resp[0] = u8::from(cancelled);
        resp[1..5].copy_from_slice(&raw_status.to_le_bytes());
        if write_frame_fd(session_sock.as_raw_fd(), TAG_EXEC_DONE, &resp).is_err() {
            reap_all_descendants();
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------------------
// Host-side Session Engine
// ---------------------------------------------------------------------------

struct RunDirGuard(PathBuf, bool);

impl Drop for RunDirGuard {
    fn drop(&mut self) {
        if self.1 {
            let _ = state::restore_and_remove_run_dir(&self.0);
        }
    }
}

struct SessionHost {
    config: Config,
    rootfs: PathBuf,
    cgroup_parent: PathBuf,
    run_id: String,
    run_dir_path: PathBuf,
    cgroup_path: PathBuf,
    record: Option<state::RunRecord>,
    run_dir: RunDirGuard,
    inputs_dir: Option<PathBuf>,
    prepared_exports: Vec<artifacts::PreparedExport>,
    prepared_report: Option<report::PreparedReport>,
    rootfs_dest: Option<PathBuf>,
    group: cgroup::Cgroup,
    helper_pid: i32,
    pidfd: OwnedFd,
    session_sock: OwnedFd,
    upper_fd: Option<OwnedFd>,
    proxy_server: Option<ProxyServer>,
    signals: signals::Guard,
    started: Instant,
    session_deadline: Instant,
    last_activity: Instant,
    audit_log: Vec<CommandAudit>,
    final_eval: Option<EvalResult>,
    sandbox_dead: bool,
}

fn generate_run_id() -> Result<String, String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("generate run id: {e}"))?
        .as_nanos();
    Ok(format!("wisp-{}-{nonce}", std::process::id()))
}

impl SessionHost {
    fn start(config: Config) -> Result<Self, String> {
        let started = Instant::now();
        let signals = signals::Guard::install()?;
        let rootfs = fs::canonicalize(&config.rootfs)
            .map_err(|e| format!("cannot resolve rootfs {}: {e}", config.rootfs.display()))?;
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
        let prepared_exports =
            artifacts::validate_exports(&config.exports, &config.inputs, &rootfs)?;
        let prepared_report = config
            .report
            .as_deref()
            .map(|p| report::validate_path(p, &rootfs, &config.inputs, &prepared_exports))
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

        let cgroup_parent = cgroup::resolve_parent(config.cgroup_parent.as_deref())?;
        let run_id = generate_run_id()?;
        let run_dir_path = PathBuf::from("/tmp").join(&run_id);
        let cgroup_path = cgroup_parent.join(&run_id);

        let record = state::RunRecord::create(
            config.state_dir.as_deref(),
            &run_id,
            &run_dir_path,
            &cgroup_path,
        )?;

        fs::DirBuilder::new()
            .mode(0o700)
            .create(&run_dir_path)
            .map_err(|e| format!("cannot create run directory: {e}"))?;
        let mut run_dir = RunDirGuard(run_dir_path.clone(), true);
        for name in ["lower", "scratch", "merged"] {
            fs::create_dir(run_dir_path.join(name))
                .map_err(|e| format!("cannot prepare overlay directories: {e}"))?;
        }
        let has_inputs = !config.inputs.is_empty();
        let inputs_dir = if has_inputs {
            let dir = run_dir_path.join("inputs");
            fs::create_dir(&dir)
                .map_err(|e| format!("cannot prepare input staging directory: {e}"))?;
            artifacts::stage_inputs(&config.inputs, &dir, &rootfs, &config.writable)?;
            Some(dir)
        } else {
            None
        };

        let group = cgroup::Cgroup::create_in(&cgroup_parent, &run_id, &config.limits)?;
        let parent_network = network::namespace_id()?;
        let membership = group.membership_file()?;

        let need_upper = !prepared_exports.is_empty()
            || rootfs_dest.is_some()
            || config
                .eval
                .as_ref()
                .is_some_and(|e| e.sandbox == EvalSandbox::Fresh);

        // When --allow-cmd is set AND --eval-sandbox same is configured, Landlock
        // must permit executing the trusted evaluator binary while the supervisor
        // continues to restrict untrusted commands strictly to `config.allow_cmd`.
        let mut allow_exec = config.allow_cmd.clone();
        if !allow_exec.is_empty() {
            if let Some(ev) = &config.eval {
                if ev.sandbox == EvalSandbox::Same && !allow_exec.contains(&ev.cmd) {
                    allow_exec.push(ev.cmd.clone());
                }
            }
        }

        let spec = child::Spec {
            rootfs: &rootfs,
            run_dir: &run_dir_path,
            has_inputs,
            disk: config.limits.disk,
            disk_inodes: config.limits.disk_inodes,
            export_upper: need_upper,
            net_proxy: config.network.is_proxy(),
            session_mode: true,
            parent_network: &parent_network,
            workdir: &config.workdir,
            env: &config.env,
            writable: &config.writable,
            readonly: &config.readonly,
            allow_exec: &allow_exec,
            check: false,
            command: &[],
        };

        let child::SpawnResult {
            helper_pid,
            upper_sock,
            proxy_sock,
            session_sock,
        } = match child::spawn_native(&spec, membership) {
            Ok(res) => res,
            Err(err) => {
                let _ = group.cleanup();
                drop(run_dir);
                let _ = record.remove();
                return Err(err);
            }
        };
        run_dir.1 = false;

        let pidfd = sys::pidfd_open(helper_pid as u32)
            .map_err(|e| format!("open pidfd for session helper: {e}"))?;
        let session_sock =
            session_sock.ok_or_else(|| "missing session control socket".to_string())?;

        // Start proxy thread AFTER spawn_native returns (fork-safe).
        let proxy_server = match (&config.network, proxy_sock) {
            (network::NetworkPolicy::Proxy(proxy_cfg), Some(sock)) => {
                Some(ProxyServer::start(sock, proxy_cfg.clone())?)
            }
            _ => None,
        };

        // Wait for PID 1 ready byte ('R') (and receive upper_fd if requested),
        // failing cleanly if PID 1 aborts during setup.
        let startup_deadline = Instant::now() + Duration::from_secs(10);
        let mut upper_fd: Option<OwnedFd> = None;
        let mut upper_sock = upper_sock;
        loop {
            if signals.pending().is_some() {
                let _ = group.stop();
                let _ = sys::waitpid_checked(helper_pid, 0);
                run_dir.1 = true;
                let _ = group.cleanup();
                return Err("session startup interrupted".into());
            }
            let remaining = startup_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = group.stop();
                let _ = sys::waitpid_checked(helper_pid, 0);
                run_dir.1 = true;
                let _ = group.cleanup();
                return Err("session startup timed out".into());
            }
            let mut fds = vec![
                sys::PollFd {
                    fd: session_sock.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                },
                sys::PollFd {
                    fd: pidfd.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                },
                sys::PollFd {
                    fd: signals.wake_fd().as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                },
            ];
            let upper_idx = if let Some(ref us) = upper_sock {
                fds.push(sys::PollFd {
                    fd: us.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                });
                Some(fds.len() - 1)
            } else {
                None
            };
            let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            match sys::poll_fds(&mut fds, ms) {
                Ok(_) => {
                    if let Some(idx) = upper_idx {
                        if fds[idx].revents != 0 {
                            if let Some(sock) = upper_sock.take() {
                                upper_fd = sys::recv_fd(sock.as_fd()).ok().flatten();
                            }
                        }
                    }
                    if fds[0].revents != 0 {
                        let mut b = [0_u8; 1];
                        let n = unsafe {
                            sys::read(session_sock.as_raw_fd(), b.as_mut_ptr().cast(), 1)
                        };
                        if n == 1 && b[0] == b'R' {
                            if let Some(sock) = upper_sock.take() {
                                upper_fd = sys::recv_fd(sock.as_fd()).ok().flatten();
                            }
                            break;
                        }
                        let _ = group.stop();
                        let _ = sys::waitpid_checked(helper_pid, 0);
                        run_dir.1 = true;
                        let _ = group.cleanup();
                        return Err("session sandbox exited during setup".into());
                    }
                    if fds[1].revents != 0 {
                        let _ = group.stop();
                        let _ = sys::waitpid_checked(helper_pid, 0);
                        run_dir.1 = true;
                        let _ = group.cleanup();
                        return Err("session sandbox exited during setup".into());
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = group.stop();
                    let _ = sys::waitpid_checked(helper_pid, 0);
                    run_dir.1 = true;
                    let _ = group.cleanup();
                    return Err(format!("poll session startup: {err}"));
                }
            }
        }
        if need_upper && upper_fd.is_none() {
            let _ = group.stop();
            let _ = sys::waitpid_checked(helper_pid, 0);
            run_dir.1 = true;
            let _ = group.cleanup();
            return Err("session overlay upper directory unavailable".into());
        }

        let now = Instant::now();
        let session_deadline = started + config.limits.timeout;
        Ok(Self {
            config,
            rootfs,
            cgroup_parent,
            run_id,
            run_dir_path,
            cgroup_path,
            record: Some(record),
            run_dir,
            inputs_dir,
            prepared_exports,
            prepared_report,
            rootfs_dest,
            group,
            helper_pid,
            pidfd,
            session_sock,
            upper_fd,
            proxy_server,
            signals,
            started,
            session_deadline,
            last_activity: now,
            audit_log: Vec::new(),
            final_eval: None,
            sandbox_dead: false,
        })
    }

    fn time_until_expiry(&self) -> Duration {
        let now = Instant::now();
        let ttl = self.session_deadline.saturating_duration_since(now);
        let idle = (self.last_activity + self.config.idle_timeout).saturating_duration_since(now);
        ttl.min(idle)
    }

    fn exec_command<F>(
        &mut self,
        req: ExecRequest,
        mut stdin_bytes: Option<&[u8]>,
        mut client_stdin_fd: Option<i32>,
        mut on_output: F,
        bypass_allow_cmd: bool,
        run_each_eval: bool,
    ) -> CommandResult
    where
        F: FnMut(bool, &[u8]),
    {
        let cmd_started = Instant::now();
        self.last_activity = cmd_started;

        let cmd_strings: Vec<String> = req
            .cmd
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let workdir_str = if req.workdir.as_os_str().is_empty() {
            self.config.workdir.to_string_lossy().into_owned()
        } else {
            req.workdir.to_string_lossy().into_owned()
        };

        if !bypass_allow_cmd {
            if let Err(err) = check_allowed_command(&req.cmd[0], &self.config.allow_cmd) {
                let wall_ms = cmd_started.elapsed().as_secs_f64() * 1000.0;
                on_output(false, format!("wisp: {err}\n").as_bytes());
                self.audit_log.push(CommandAudit {
                    cmd: cmd_strings,
                    workdir: workdir_str,
                    status: "denied".into(),
                    exit_code: 126,
                    signal: None,
                    timed_out: false,
                    wall_ms,
                    eval: None,
                });
                return CommandResult {
                    status: "denied".into(),
                    exit_code: 126,
                    signal: None,
                    timed_out: false,
                    wall_ms,
                    stdout: String::new(),
                    stderr: format!("wisp: {err}\n"),
                    error: Some(err),
                    eval: None,
                };
            }
        }

        if self.sandbox_dead {
            return CommandResult {
                status: "error".into(),
                exit_code: 125,
                signal: None,
                timed_out: false,
                wall_ms: 0.0,
                stdout: String::new(),
                stderr: String::new(),
                error: Some("session sandbox is no longer running".into()),
                eval: None,
            };
        }

        let (Ok((in_r, in_w)), Ok((out_r, out_w)), Ok((err_r, err_w))) =
            (sys::pipe_cloexec(), sys::pipe_cloexec(), sys::pipe_cloexec())
        else {
            return CommandResult {
                status: "error".into(),
                exit_code: 125,
                signal: None,
                timed_out: false,
                wall_ms: 0.0,
                stdout: String::new(),
                stderr: String::new(),
                error: Some("cannot create command stdio pipes".into()),
                eval: None,
            };
        };

        let payload = encode_exec_payload(&req);
        if write_frame_fd(self.session_sock.as_raw_fd(), TAG_EXEC, &payload).is_err()
            || sys::send_fd(self.session_sock.as_fd(), in_r.as_fd()).is_err()
            || sys::send_fd(self.session_sock.as_fd(), out_w.as_fd()).is_err()
            || sys::send_fd(self.session_sock.as_fd(), err_w.as_fd()).is_err()
        {
            self.sandbox_dead = true;
            return CommandResult {
                status: "error".into(),
                exit_code: 125,
                signal: None,
                timed_out: false,
                wall_ms: cmd_started.elapsed().as_secs_f64() * 1000.0,
                stdout: String::new(),
                stderr: String::new(),
                error: Some("failed to dispatch command to session PID 1".into()),
                eval: None,
            };
        }
        drop(in_r);
        drop(out_w);
        drop(err_w);

        let mut in_w = Some(in_w);
        if stdin_bytes.is_none() && client_stdin_fd.is_none() {
            in_w = None;
        } else if let Some(b) = stdin_bytes {
            if b.is_empty() {
                in_w = None;
                stdin_bytes = None;
            }
        }
        let mut stdin_pos = 0_usize;
        let mut out_open = true;
        let mut err_open = true;
        let mut done_received = false;
        let mut cancel_sent = false;
        let mut timed_out = false;
        let mut raw_status: i32 = 125 << 8;
        let mut out_buf: Vec<u8> = Vec::new();
        let mut err_buf: Vec<u8> = Vec::new();
        let mut scratch = [0_u8; PIPE_CHUNK];
        let cmd_deadline = (cmd_started + req.timeout).min(self.session_deadline);

        while !done_received || out_open || err_open {
            if self.signals.pending().is_some() {
                if !cancel_sent {
                    let _ = write_all_fd(self.session_sock.as_raw_fd(), b"K");
                }
                break;
            }
            let now = Instant::now();
            if now >= cmd_deadline && !cancel_sent {
                timed_out = true;
                cancel_sent = true;
                in_w = None;
                let _ = write_all_fd(self.session_sock.as_raw_fd(), b"K");
            }

            let mut fds: Vec<sys::PollFd> = Vec::with_capacity(6);
            let out_idx = if out_open {
                fds.push(sys::PollFd {
                    fd: out_r.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                });
                Some(fds.len() - 1)
            } else {
                None
            };
            let err_idx = if err_open {
                fds.push(sys::PollFd {
                    fd: err_r.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                });
                Some(fds.len() - 1)
            } else {
                None
            };
            let sock_idx = if !done_received {
                fds.push(sys::PollFd {
                    fd: self.session_sock.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                });
                Some(fds.len() - 1)
            } else {
                None
            };
            let pid_idx = {
                fds.push(sys::PollFd {
                    fd: self.pidfd.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                });
                fds.len() - 1
            };
            let sig_idx = {
                fds.push(sys::PollFd {
                    fd: self.signals.wake_fd().as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                });
                fds.len() - 1
            };
            let in_idx = if let (Some(w), Some(_)) = (&in_w, stdin_bytes) {
                fds.push(sys::PollFd {
                    fd: w.as_raw_fd(),
                    events: sys::POLLOUT,
                    revents: 0,
                });
                Some(fds.len() - 1)
            } else {
                None
            };
            let cli_in_idx = if in_w.is_some() {
                if let Some(cfd) = client_stdin_fd {
                    fds.push(sys::PollFd {
                        fd: cfd,
                        events: sys::POLLIN,
                        revents: 0,
                    });
                    Some(fds.len() - 1)
                } else {
                    None
                }
            } else {
                None
            };

            let timeout_ms = if cancel_sent {
                500
            } else {
                cmd_deadline
                    .saturating_duration_since(now)
                    .as_millis()
                    .clamp(1, 500) as i32
            };

            match sys::poll_fds(&mut fds, timeout_ms) {
                Ok(_) => {
                    if fds[sig_idx].revents != 0 {
                        continue;
                    }
                    if let Some(idx) = in_idx {
                        if fds[idx].revents != 0 {
                            if let (Some(w), Some(bytes)) = (in_w.as_ref(), stdin_bytes) {
                                let chunk_end = (stdin_pos + PIPE_CHUNK).min(bytes.len());
                                let n = unsafe {
                                    sys::write(
                                        w.as_raw_fd(),
                                        bytes[stdin_pos..chunk_end].as_ptr().cast(),
                                        chunk_end - stdin_pos,
                                    )
                                };
                                if n > 0 {
                                    stdin_pos += n as usize;
                                    if stdin_pos >= bytes.len() {
                                        in_w = None;
                                    }
                                } else {
                                    in_w = None;
                                }
                            }
                        }
                    }
                    if let Some(idx) = cli_in_idx {
                        if fds[idx].revents != 0 {
                            if let Some(cfd) = client_stdin_fd {
                                match read_frame_fd(cfd) {
                                    Ok(Some((TAG_CLIENT_STDIN, data))) => {
                                        if let Some(ref w) = in_w {
                                            if write_all_fd(w.as_raw_fd(), &data).is_err() {
                                                in_w = None;
                                                client_stdin_fd = None;
                                            }
                                        }
                                    }
                                    _ => {
                                        in_w = None;
                                        client_stdin_fd = None;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(idx) = out_idx {
                        if fds[idx].revents != 0 {
                            let n = unsafe {
                                sys::read(
                                    out_r.as_raw_fd(),
                                    scratch.as_mut_ptr().cast(),
                                    scratch.len(),
                                )
                            };
                            if n > 0 {
                                let slice = &scratch[..n as usize];
                                on_output(true, slice);
                                if out_buf.len() < MAX_CAPTURE_BYTES {
                                    let take =
                                        slice.len().min(MAX_CAPTURE_BYTES - out_buf.len());
                                    out_buf.extend_from_slice(&slice[..take]);
                                }
                            } else {
                                out_open = false;
                            }
                        }
                    }
                    if let Some(idx) = err_idx {
                        if fds[idx].revents != 0 {
                            let n = unsafe {
                                sys::read(
                                    err_r.as_raw_fd(),
                                    scratch.as_mut_ptr().cast(),
                                    scratch.len(),
                                )
                            };
                            if n > 0 {
                                let slice = &scratch[..n as usize];
                                on_output(false, slice);
                                if err_buf.len() < MAX_CAPTURE_BYTES {
                                    let take =
                                        slice.len().min(MAX_CAPTURE_BYTES - err_buf.len());
                                    err_buf.extend_from_slice(&slice[..take]);
                                }
                            } else {
                                err_open = false;
                            }
                        }
                    }
                    if let Some(idx) = sock_idx {
                        if fds[idx].revents != 0 {
                            match read_frame_fd(self.session_sock.as_raw_fd()) {
                                Ok(Some((TAG_EXEC_DONE, data))) if data.len() == 5 => {
                                    if data[0] != 0 {
                                        timed_out = true;
                                    }
                                    raw_status =
                                        i32::from_le_bytes([data[1], data[2], data[3], data[4]]);
                                    done_received = true;
                                    in_w = None;
                                }
                                _ => {
                                    self.sandbox_dead = true;
                                    done_received = true;
                                    in_w = None;
                                }
                            }
                        }
                    }
                    if fds[pid_idx].revents != 0 {
                        self.sandbox_dead = true;
                        done_received = true;
                        in_w = None;
                        if !out_open && !err_open {
                            break;
                        }
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }

        let wall_ms = cmd_started.elapsed().as_secs_f64() * 1000.0;
        self.last_activity = Instant::now();
        let exit_status = ExitStatus::from_raw(raw_status);
        let (status_str, exit_code, sig) = if timed_out {
            ("timeout".to_owned(), 124, None)
        } else if self.sandbox_dead {
            let oom = self
                .group
                .read_stats()
                .ok()
                .is_some_and(|s| s.oom_killed());
            if oom {
                ("oom".to_owned(), 137, Some(9))
            } else {
                ("error".to_owned(), 125, None)
            }
        } else if let Some(s) = exit_status.signal() {
            ("signaled".to_owned(), 128 + s, Some(s))
        } else {
            ("exited".to_owned(), exit_status.code().unwrap_or(125), None)
        };

        let eval_res = if run_each_eval
            && !self.sandbox_dead
            && self
                .config
                .eval
                .as_ref()
                .is_some_and(|e| e.mode == EvalMode::Each)
        {
            Some(self.run_configured_eval())
        } else {
            None
        };

        if !bypass_allow_cmd {
            self.audit_log.push(CommandAudit {
                cmd: cmd_strings,
                workdir: workdir_str,
                status: status_str.clone(),
                exit_code,
                signal: sig,
                timed_out,
                wall_ms,
                eval: eval_res.clone(),
            });
        }

        CommandResult {
            status: status_str,
            exit_code,
            signal: sig,
            timed_out,
            wall_ms,
            stdout: String::from_utf8_lossy(&out_buf).into_owned(),
            stderr: String::from_utf8_lossy(&err_buf).into_owned(),
            error: if self.sandbox_dead {
                Some("session sandbox terminated".into())
            } else {
                None
            },
            eval: eval_res,
        }
    }

    fn run_configured_eval(&mut self) -> EvalResult {
        let Some(ev) = self.config.eval.clone() else {
            return EvalResult::error("no evaluator configured".into(), 0.0);
        };
        match ev.sandbox {
            EvalSandbox::Fresh => eval::run_fresh_eval(
                &ev,
                &self.rootfs,
                &self.cgroup_parent,
                self.config.state_dir.as_deref(),
                &self.config.limits,
                &self.config.inputs,
                self.inputs_dir.as_deref(),
                self.upper_fd.as_ref().map(|f| f.as_fd()),
                &self.config.export_limits,
            ),
            EvalSandbox::Same => {
                let mut cmd = Vec::with_capacity(1 + ev.args.len());
                cmd.push(ev.cmd.into_os_string());
                cmd.extend(ev.args);
                let res = self.exec_command(
                    ExecRequest {
                        cmd,
                        workdir: ev.workdir,
                        env: Vec::new(),
                        timeout: ev.timeout,
                    },
                    None,
                    None,
                    |_, _| {},
                    true,
                    false,
                );
                EvalResult {
                    status: res.status,
                    exit_code: res.exit_code,
                    signal: res.signal,
                    timed_out: res.timed_out,
                    wall_ms: res.wall_ms,
                    stdout: res.stdout,
                    stderr: res.stderr,
                    error: res.error,
                }
            }
        }
    }

    fn shutdown(mut self, status_override: Option<&str>, interrupted_sig: Option<i32>) -> Result<String, String> {
        // Run end-of-session evaluator before tearing down the sandbox (unless interrupted).
        if interrupted_sig.is_none()
            && !self.sandbox_dead
            && self
                .config
                .eval
                .as_ref()
                .is_some_and(|e| e.mode == EvalMode::End)
        {
            self.final_eval = Some(self.run_configured_eval());
        }

        let _ = write_frame_fd(self.session_sock.as_raw_fd(), TAG_SHUTDOWN, &[]);
        let stop_res = self.group.stop();
        let network_stats = self
            .proxy_server
            .take()
            .map(ProxyServer::stop)
            .unwrap_or_default();
        self.run_dir.1 = true;

        let stats = self.group.read_stats().ok();
        let cg_cleanup = self.group.cleanup();
        let _ = sys::waitpid_checked(self.helper_pid, 0);

        let mut export_stats = artifacts::ExportStats::default();
        let mut export_err: Option<String> = None;
        let mut rootfs_export_stats: Option<rootfs_export::RootfsExportStats> = None;
        if !self.prepared_exports.is_empty() && interrupted_sig.is_none() {
            if let Some(fd) = self.upper_fd.as_ref() {
                match artifacts::export_all(
                    &self.prepared_exports,
                    fd.as_fd(),
                    &self.rootfs,
                    self.inputs_dir.as_deref(),
                    &self.config.export_limits,
                    false,
                ) {
                    Ok(counts) => export_stats = counts,
                    Err(err) => export_err = Some(err),
                }
            }
        }
        // As in one-shot runs, only a session that ended normally produces a
        // derived rootfs: not after a signal, a session timeout or a dead PID 1.
        if let Some(dest) = self.rootfs_dest.as_deref() {
            if export_err.is_none()
                && interrupted_sig.is_none()
                && status_override.is_none()
                && !self.sandbox_dead
            {
                match self.upper_fd.as_ref() {
                    Some(fd) => match rootfs_export::build(
                        dest,
                        &self.rootfs,
                        self.inputs_dir.as_deref(),
                        Some(fd.as_fd()),
                        &self.config.rootfs_limits,
                    ) {
                        Ok(stats) => rootfs_export_stats = Some(stats),
                        Err(err) => export_err = Some(err),
                    },
                    None => {
                        export_err =
                            Some("overlay upper directory unavailable for --export-rootfs".into())
                    }
                }
            } else if export_err.is_none() {
                eprintln!("wisp: --export-rootfs skipped: the session did not end normally");
            }
        }
        drop(self.upper_fd.take());

        let dir_cleanup = state::restore_and_remove_run_dir(&self.run_dir_path);
        self.run_dir.1 = false;
        if !self.cgroup_path.exists() && !self.run_dir_path.exists() {
            if let Some(rec) = self.record.take() {
                let _ = rec.remove();
            }
        }

        let wall_ms = self.started.elapsed().as_secs_f64() * 1000.0;
        let oom_killed = stats.as_ref().is_some_and(cgroup::CgroupStats::oom_killed);
        let first_err = export_err
            .or_else(|| stop_res.err())
            .or_else(|| cg_cleanup.err())
            .or_else(|| dir_cleanup.err());
        let (status_str, exit_code, signal) = if let Some(sig) = interrupted_sig {
            ("interrupted", 128 + sig, Some(sig))
        } else if first_err.is_some() {
            ("error", 125, None)
        } else if let Some(st) = status_override {
            (st, if st == "timeout" { 124 } else { 0 }, None)
        } else if oom_killed {
            ("oom", 137, Some(9))
        } else {
            ("exited", 0, None)
        };

        let json = report::RunReport {
            run_id: &self.run_id,
            status: status_str,
            exit_code,
            signal,
            timed_out: status_str == "timeout",
            oom_killed,
            wall_ms,
            error: first_err.as_deref(),
            cgroup: stats.as_ref(),
            exports: export_stats,
            rootfs_export: rootfs_export_stats.as_ref(),
            network_mode: self.config.network.mode_name(),
            network: network_stats,
            commands: Some(&self.audit_log),
            eval: self.final_eval.as_ref(),
        }
        .to_json();

        if self.config.stats {
            if let Some(ref st) = stats {
                eprintln!("{}", st.raw_text);
            }
        }
        if self.config.stats_json {
            eprintln!("{json}");
        }
        if let Some(ref rep) = self.prepared_report {
            rep.write(&json)?;
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(json)
    }
}

// ---------------------------------------------------------------------------
// Frontend 1: `wisp session` (interactive stdin/stdout JSON lines)
// ---------------------------------------------------------------------------

pub fn run_stdin_session(config: Config) -> Result<i32, String> {
    let mut host = SessionHost::start(config)?;
    let mut stdin_buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut status_override: Option<&str> = None;
    let mut interrupted_sig: Option<i32> = None;

    'outer: loop {
        if let Some(sig) = host.signals.pending() {
            interrupted_sig = Some(sig);
            break;
        }
        let wait = host.time_until_expiry();
        if wait.is_zero() {
            status_override = Some("timeout");
            break;
        }

        // Process any already-buffered lines first.
        while let Some(nl) = stdin_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = stdin_buf.drain(..=nl).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match parse_session_json_line(trimmed, &host.config.workdir) {
                Ok(SessionCommand::Close) => break 'outer,
                Ok(SessionCommand::Exec { req, stdin }) => {
                    let res = host.exec_command(
                        req,
                        stdin.as_deref(),
                        None,
                        |_, _| {},
                        false,
                        true,
                    );
                    let mut out = io::stdout().lock();
                    let _ = writeln!(out, "{}", res.to_json());
                    let _ = out.flush();
                    if host.sandbox_dead {
                        break 'outer;
                    }
                }
                Err(err) => {
                    let res = CommandResult {
                        status: "error".into(),
                        exit_code: 2,
                        signal: None,
                        timed_out: false,
                        wall_ms: 0.0,
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(err),
                        eval: None,
                    };
                    let mut out = io::stdout().lock();
                    let _ = writeln!(out, "{}", res.to_json());
                    let _ = out.flush();
                }
            }
        }

        let mut fds = [
            sys::PollFd {
                fd: 0,
                events: sys::POLLIN,
                revents: 0,
            },
            sys::PollFd {
                fd: host.pidfd.as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
            sys::PollFd {
                fd: host.signals.wake_fd().as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
        ];
        let ms = wait.as_millis().clamp(1, i32::MAX as u128) as i32;
        match sys::poll_fds(&mut fds, ms) {
            Ok(0) => {
                status_override = Some("timeout");
                break;
            }
            Ok(_) => {
                if fds[2].revents != 0 {
                    interrupted_sig = host.signals.pending();
                    break;
                }
                if fds[1].revents != 0 {
                    host.sandbox_dead = true;
                    break;
                }
                if fds[0].revents != 0 {
                    let n = unsafe { sys::read(0, chunk.as_mut_ptr().cast(), chunk.len()) };
                    if n <= 0 {
                        // Process any trailing partial line before EOF.
                        if !stdin_buf.is_empty() {
                            stdin_buf.push(b'\n');
                            continue;
                        }
                        break;
                    }
                    stdin_buf.extend_from_slice(&chunk[..n as usize]);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let summary_json = host.shutdown(status_override, interrupted_sig)?;
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{summary_json}");
    let _ = out.flush();
    if let Some(sig) = interrupted_sig {
        Ok(128 + sig)
    } else if status_override == Some("timeout") {
        Ok(124)
    } else {
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// Frontend 2: `wisp start` / `wisp exec` / `wisp stop` (detached UNIX socket)
// ---------------------------------------------------------------------------

fn session_socket_path(state_dir: Option<&Path>, id: &str, create_dir: bool) -> Result<PathBuf, String> {
    let dir = state::sessions_dir(state_dir, create_dir)?;
    Ok(dir.join(format!("{id}.sock")))
}

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn start_detached(id: String, config: Config) -> Result<(), String> {
    let sock_path = session_socket_path(config.state_dir.as_deref(), &id, true)?;
    if sock_path.exists() {
        match UnixStream::connect(&sock_path) {
            Ok(_) => {
                return Err(format!("session '{id}' is already running"));
            }
            Err(_) => {
                let _ = fs::remove_file(&sock_path);
            }
        }
    }

    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    let (ready_r, ready_w) =
        sys::pipe_cloexec().map_err(|e| format!("create start sync pipe: {e}"))?;

    let pid = unsafe { sys::fork() };
    if pid < 0 {
        return Err(format!("fork session daemon: {}", io::Error::last_os_error()));
    }
    if pid == 0 {
        drop(ready_r);
        unsafe {
            let _ = sys::setsid();
        }
        let mut ready_w = Some(ready_w);
        let res = run_detached_daemon(&sock_path, config, &mut ready_w);
        if let Err(err) = res {
            if let Some(w) = ready_w.take() {
                let msg = format!("ERR:{err}\n");
                let _ = write_all_fd(w.as_raw_fd(), msg.as_bytes());
            }
            unsafe { sys::_exit(125) };
        }
        unsafe { sys::_exit(0) };
    }

    drop(ready_w);
    let mut resp = String::new();
    let mut reader = File::from(ready_r);
    let _ = reader.read_to_string(&mut resp);
    if let Some(err) = resp.strip_prefix("ERR:") {
        let _ = sys::waitpid_checked(pid, 0);
        return Err(err.trim().to_owned());
    }
    if resp.trim() != "OK" {
        let _ = sys::waitpid_checked(pid, 0);
        return Err("detached session failed to initialize".into());
    }
    println!("id={id} socket={}", sock_path.display());
    Ok(())
}

fn redirect_stdio_to_devnull() {
    if let Ok(fd) = sys::openat_fd(None, std::ffi::OsStr::new("/dev/null"), sys::O_RDWR, 0) {
        unsafe {
            let _ = sys::dup2(fd.as_raw_fd(), 0);
            let _ = sys::dup2(fd.as_raw_fd(), 1);
            let _ = sys::dup2(fd.as_raw_fd(), 2);
        }
    }
}

fn run_detached_daemon(
    sock_path: &Path,
    config: Config,
    ready_w: &mut Option<OwnedFd>,
) -> Result<(), String> {
    // Detach stdio BEFORE spawning the sandbox helper/PID 1 so neither the
    // daemon nor its sandbox children keep the caller's stdout/stderr pipes open.
    redirect_stdio_to_devnull();

    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("bind session socket {}: {e}", sock_path.display()))?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod session socket {}: {e}", sock_path.display()))?;
    let _sock_guard = SocketGuard(sock_path.to_path_buf());
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set session socket nonblocking: {e}"))?;

    let mut host = SessionHost::start(config)?;
    if let Some(w) = ready_w.take() {
        write_all_fd(w.as_raw_fd(), b"OK\n")
            .map_err(|e| format!("notify start parent: {e}"))?;
        drop(w);
    }

    let mut status_override: Option<&str> = None;
    let mut interrupted_sig: Option<i32> = None;
    let mut stop_reply_client: Option<UnixStream> = None;

    loop {
        if let Some(sig) = host.signals.pending() {
            interrupted_sig = Some(sig);
            break;
        }
        let wait = host.time_until_expiry();
        if wait.is_zero() {
            status_override = Some("timeout");
            break;
        }
        let mut fds = [
            sys::PollFd {
                fd: listener.as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
            sys::PollFd {
                fd: host.pidfd.as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
            sys::PollFd {
                fd: host.signals.wake_fd().as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
        ];
        let ms = wait.as_millis().clamp(1, i32::MAX as u128) as i32;
        match sys::poll_fds(&mut fds, ms) {
            Ok(0) => {
                status_override = Some("timeout");
                break;
            }
            Ok(_) => {
                if fds[2].revents != 0 {
                    interrupted_sig = host.signals.pending();
                    break;
                }
                if fds[1].revents != 0 {
                    host.sandbox_dead = true;
                    break;
                }
                if fds[0].revents != 0 {
                    let Ok((stream, _)) = listener.accept() else {
                        continue;
                    };
                    let _ = stream.set_nonblocking(false);
                    let cfd = stream.as_raw_fd();
                    let Ok(Some((tag, payload))) = read_frame_fd(cfd) else {
                        continue;
                    };
                    match tag {
                        TAG_CLIENT_STOP => {
                            stop_reply_client = Some(stream);
                            break;
                        }
                        TAG_CLIENT_EXEC => {
                            let Some(req) = decode_exec_payload(&payload) else {
                                let _ = write_frame_fd(
                                    cfd,
                                    TAG_CLIENT_ERROR,
                                    b"invalid exec request",
                                );
                                continue;
                            };
                            let res = host.exec_command(
                                req,
                                None,
                                Some(cfd),
                                |is_stdout, bytes| {
                                    let frame_tag = if is_stdout {
                                        TAG_CLIENT_STDOUT
                                    } else {
                                        TAG_CLIENT_STDERR
                                    };
                                    let _ = write_frame_fd(cfd, frame_tag, bytes);
                                },
                                false,
                                true,
                            );
                            let _ = write_frame_fd(
                                cfd,
                                TAG_CLIENT_RESULT,
                                res.to_json().as_bytes(),
                            );
                            if host.sandbox_dead {
                                break;
                            }
                        }
                        _ => {
                            let _ =
                                write_frame_fd(cfd, TAG_CLIENT_ERROR, b"unknown client request");
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    drop(listener);
    drop(_sock_guard);
    let summary_res = host.shutdown(status_override, interrupted_sig);
    if let Some(client) = stop_reply_client {
        match &summary_res {
            Ok(json) => {
                let _ = write_frame_fd(client.as_raw_fd(), TAG_CLIENT_RESULT, json.as_bytes());
            }
            Err(err) => {
                let _ = write_frame_fd(client.as_raw_fd(), TAG_CLIENT_ERROR, err.as_bytes());
            }
        }
    }
    summary_res.map(|_| ())
}

pub fn run_exec_client(exec: ExecConfig) -> Result<i32, String> {
    let sock_path = session_socket_path(exec.state_dir.as_deref(), &exec.id, false)?;
    let stream = UnixStream::connect(&sock_path).map_err(|e| {
        format!(
            "cannot connect to session '{}' ({}): {e}",
            exec.id,
            sock_path.display()
        )
    })?;
    let sfd = stream.as_raw_fd();
    let req = ExecRequest {
        cmd: exec.command,
        workdir: exec.workdir.unwrap_or_default(),
        env: exec.env,
        timeout: exec.timeout,
    };
    let payload = encode_exec_payload(&req);
    write_frame_fd(sfd, TAG_CLIENT_EXEC, &payload)
        .map_err(|e| format!("send exec request to session '{}': {e}", exec.id))?;

    // Determine whether stdin is readable (avoid relaying if stdin is /dev/null or EOF).
    let mut stdin_open = true;
    let mut stdin_buf = [0_u8; PIPE_CHUNK];

    loop {
        let mut fds = Vec::with_capacity(2);
        fds.push(sys::PollFd {
            fd: sfd,
            events: sys::POLLIN,
            revents: 0,
        });
        if stdin_open {
            fds.push(sys::PollFd {
                fd: 0,
                events: sys::POLLIN,
                revents: 0,
            });
        }
        match sys::poll_fds(&mut fds, -1) {
            Ok(_) => {
                if stdin_open && fds.len() > 1 && fds[1].revents != 0 {
                    let n = unsafe { sys::read(0, stdin_buf.as_mut_ptr().cast(), stdin_buf.len()) };
                    if n > 0 {
                        if write_frame_fd(sfd, TAG_CLIENT_STDIN, &stdin_buf[..n as usize]).is_err() {
                            stdin_open = false;
                        }
                    } else {
                        let _ = write_frame_fd(sfd, TAG_CLIENT_STDIN_EOF, &[]);
                        stdin_open = false;
                    }
                }
                if fds[0].revents != 0 {
                    match read_frame_fd(sfd)
                        .map_err(|e| format!("read response from session '{}': {e}", exec.id))?
                    {
                        Some((TAG_CLIENT_STDOUT, data)) => {
                            if !exec.json {
                                let _ = io::stdout().write_all(&data);
                                let _ = io::stdout().flush();
                            }
                        }
                        Some((TAG_CLIENT_STDERR, data)) => {
                            if !exec.json {
                                let _ = io::stderr().write_all(&data);
                                let _ = io::stderr().flush();
                            }
                        }
                        Some((TAG_CLIENT_RESULT, data)) => {
                            let text = String::from_utf8_lossy(&data);
                            if exec.json {
                                println!("{text}");
                            }
                            let exit_code = extract_json_i32(&text, "exit_code").unwrap_or(125);
                            return Ok(exit_code);
                        }
                        Some((TAG_CLIENT_ERROR, data)) => {
                            return Err(String::from_utf8_lossy(&data).into_owned());
                        }
                        None => {
                            return Err(format!("session '{}' closed unexpectedly", exec.id));
                        }
                        Some((tag, _)) => {
                            return Err(format!("unexpected response frame {tag}"));
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("poll exec client: {err}")),
        }
    }
}

pub fn run_stop_client(id: String, state_dir: Option<PathBuf>, json: bool) -> Result<(), String> {
    let sock_path = session_socket_path(state_dir.as_deref(), &id, false)?;
    let stream = UnixStream::connect(&sock_path).map_err(|e| {
        format!(
            "cannot connect to session '{id}' ({}): {e}",
            sock_path.display()
        )
    })?;
    let sfd = stream.as_raw_fd();
    write_frame_fd(sfd, TAG_CLIENT_STOP, &[])
        .map_err(|e| format!("send stop request to session '{id}': {e}"))?;
    match read_frame_fd(sfd).map_err(|e| format!("read stop response from session '{id}': {e}"))? {
        Some((TAG_CLIENT_RESULT, data)) => {
            if json {
                println!("{}", String::from_utf8_lossy(&data));
            }
            Ok(())
        }
        Some((TAG_CLIENT_ERROR, data)) => Err(String::from_utf8_lossy(&data).into_owned()),
        _ => Err(format!("session '{id}' closed without stop summary")),
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency JSON Parser for `wisp session` input lines
// ---------------------------------------------------------------------------

enum SessionCommand {
    Close,
    Exec {
        req: ExecRequest,
        stdin: Option<Vec<u8>>,
    },
}

#[derive(Debug, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true").map(|()| JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false").map(|()| JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null").map(|()| JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err("invalid JSON value".into()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal".into())
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let start = self.pos;
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| b.is_ascii_digit())
        {
            self.pos += 1;
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|b| b.is_ascii_digit())
            {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|b| b.is_ascii_digit())
            {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid JSON number")?;
        if is_float {
            s.parse::<f64>()
                .map(JsonVal::Float)
                .map_err(|_| "invalid JSON float".into())
        } else {
            s.parse::<i64>()
                .map(JsonVal::Int)
                .map_err(|_| "invalid JSON integer".into())
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected JSON string".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or("unterminated JSON escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("truncated \\u escape".into());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| "invalid \\u escape")?;
                        let code =
                            u32::from_str_radix(hex, 16).map_err(|_| "invalid \\u escape")?;
                        self.pos += 4;
                        let ch = char::from_u32(code).ok_or("invalid Unicode scalar in \\u")?;
                        out.push(ch);
                    }
                    _ => return Err("unknown JSON escape sequence".into()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".into());
            } else {
                // Handle UTF-8 multi-byte characters directly from slice.
                self.pos -= 1;
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string")?;
                let ch = rest.chars().next().ok_or("unterminated JSON string")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        self.pos += 1; // '['
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            let key = self.parse_string()?;
            if self.peek() != Some(b':') {
                return Err("expected ':' in JSON object".into());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
    }
}

fn parse_session_json_line(line: &str, default_workdir: &Path) -> Result<SessionCommand, String> {
    let mut parser = JsonParser::new(line);
    let val = parser.parse_value()?;
    if parser.peek().is_some() {
        return Err("trailing data after JSON object".into());
    }
    let JsonVal::Obj(map) = val else {
        return Err("session input line must be a JSON object".into());
    };
    if let Some(JsonVal::Str(op)) = map.get("op") {
        if op == "close" {
            return Ok(SessionCommand::Close);
        }
        if op != "exec" {
            return Err(format!("unknown session op {op:?}"));
        }
    }
    let Some(JsonVal::Arr(raw_cmd)) = map.get("cmd") else {
        return Err("session request requires 'cmd' array or 'op':'close'".into());
    };
    if raw_cmd.is_empty() {
        return Err("'cmd' array must not be empty".into());
    }
    let mut cmd = Vec::with_capacity(raw_cmd.len());
    for item in raw_cmd {
        let JsonVal::Str(s) = item else {
            return Err("'cmd' elements must be strings".into());
        };
        if s.as_bytes().contains(&0) {
            return Err("'cmd' argument contains NUL byte".into());
        }
        cmd.push(OsString::from(s));
    }
    let workdir = match map.get("workdir") {
        None | Some(JsonVal::Null) => default_workdir.to_path_buf(),
        Some(JsonVal::Str(w)) => {
            if w == "/" {
                PathBuf::from("/")
            } else {
                normalize_sandbox_path(Path::new(w), "workdir")?
            }
        }
        _ => return Err("'workdir' must be a string".into()),
    };
    let mut env = Vec::new();
    match map.get("env") {
        None | Some(JsonVal::Null) => {}
        Some(JsonVal::Obj(em)) => {
            for (k, v) in em {
                let JsonVal::Str(vs) = v else {
                    return Err("'env' values must be strings".into());
                };
                if k.is_empty() || k.as_bytes().contains(&0) || vs.as_bytes().contains(&0) {
                    return Err("invalid 'env' entry".into());
                }
                env.push(EnvVar {
                    key: OsString::from(k),
                    value: OsString::from(vs),
                });
            }
        }
        _ => return Err("'env' must be an object".into()),
    }
    let stdin = match map.get("stdin") {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) => Some(s.as_bytes().to_vec()),
        _ => return Err("'stdin' must be a string".into()),
    };
    let timeout = match map.get("timeout_ms") {
        None | Some(JsonVal::Null) => Duration::from_secs(30),
        Some(JsonVal::Int(ms)) if *ms > 0 && *ms <= 86_400_000 => {
            Duration::from_millis(*ms as u64)
        }
        _ => return Err("'timeout_ms' must be an integer between 1 and 86400000".into()),
    };
    Ok(SessionCommand::Exec {
        req: ExecRequest {
            cmd,
            workdir,
            env,
            timeout,
        },
        stdin,
    })
}

fn extract_json_i32(json: &str, key: &str) -> Option<i32> {
    let mut p = JsonParser::new(json);
    let JsonVal::Obj(map) = p.parse_value().ok()? else {
        return None;
    };
    match map.get(key) {
        Some(JsonVal::Int(n)) => i32::try_from(*n).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_session_json_requests() {
        let SessionCommand::Close =
            parse_session_json_line(r#"{"op":"close"}"#, Path::new("/")).unwrap()
        else {
            panic!("expected Close");
        };
        let SessionCommand::Exec { req, stdin } = parse_session_json_line(
            r#"{"cmd":["/bin/sh","-c","echo \"hi\""],"workdir":"/workspace","env":{"A":"1"},"stdin":"in\n","timeout_ms":1500}"#,
            Path::new("/"),
        )
        .unwrap()
        else {
            panic!("expected Exec");
        };
        assert_eq!(req.cmd, vec![OsString::from("/bin/sh"), "-c".into(), "echo \"hi\"".into()]);
        assert_eq!(req.workdir, PathBuf::from("/workspace"));
        assert_eq!(req.env, vec![EnvVar { key: "A".into(), value: "1".into() }]);
        assert_eq!(stdin, Some(b"in\n".to_vec()));
        assert_eq!(req.timeout, Duration::from_millis(1500));

        assert!(parse_session_json_line("not json", Path::new("/")).is_err());
        assert!(parse_session_json_line(r#"{"cmd":[]}"#, Path::new("/")).is_err());
        assert!(parse_session_json_line(r#"{"cmd":["/bin/true"],"timeout_ms":0}"#, Path::new("/")).is_err());
    }

    #[test]
    fn encodes_and_decodes_exec_payload_roundtrip() {
        let req = ExecRequest {
            cmd: vec![OsString::from("/bin/echo"), OsString::from("hello")],
            workdir: PathBuf::from("/workspace"),
            env: vec![EnvVar {
                key: "K".into(),
                value: "V".into(),
            }],
            timeout: Duration::from_millis(2345),
        };
        let encoded = encode_exec_payload(&req);
        let decoded = decode_exec_payload(&encoded).unwrap();
        assert_eq!(decoded.cmd, req.cmd);
        assert_eq!(decoded.workdir, req.workdir);
        assert_eq!(decoded.env, req.env);
        assert_eq!(decoded.timeout, req.timeout);
    }
}
