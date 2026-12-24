use crate::network::{self, AllowRule, NetworkPolicy, ProxyConfig};
use std::{
    ffi::OsString,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub const USAGE: &str = "Usage: wisp --rootfs <directory> [options] -- <command> [arguments...]\n\
       wisp --rootfs <directory> [options] --check\n\
       wisp session --rootfs <directory> [options]\n\
       wisp start --id <id> --rootfs <directory> [options]\n\
       wisp exec <id> [--state-dir PATH] [--workdir PATH] [--env KEY=VALUE]... [--timeout-ms MS] [--json] -- <command> [arguments...]\n\
       wisp stop <id> [--state-dir PATH] [--json]\n\
       wisp import --image <path> --out <directory> [--ref NAME] [--json] [--report PATH] [limits]\n\
       wisp --recover [--state-dir <directory>]\n\
       wisp doctor [--cgroup-parent PATH] [--json]    Test this host and name the fix for each problem\n\
       wisp setup [--dry-run]    Make the one-time host changes that need root (without root: only list them)\n\
\n\
Options (all limits are enforced; unavailable features are errors):\n\
  --cgroup-parent PATH     Delegated cgroup v2 directory (default: current cgroup, else a systemd user scope)\n\
  --state-dir PATH         Directory for crash-recovery run state and sessions\n\
  --memory BYTES           Memory limit; supports KiB, MiB, GiB (default: 512MiB)\n\
  --swap BYTES             Additional swap allowance (default: 0)\n\
  --disk BYTES             Scratch overlay size limit; supports KiB, MiB, GiB (default: 256MiB)\n\
  --disk-inodes COUNT      Maximum inodes in scratch overlay (default: 16384)\n\
  --pids COUNT             Maximum processes/threads, including setup (default: 128)\n\
  --cpu-percent PERCENT    CPU quota; 100 = one CPU (default: 100)\n\
  --timeout-ms MS          Wall-clock limit (default: 30000 one-shot/exec, 300000 session)\n\
  --idle-timeout-ms MS     Session idle timeout before automatic stop (session/start; default: 300000)\n\
  --writable PATH          Add a writable directory (repeatable; default: /tmp, /workspace)\n\
  --readonly PATH          Protect a sandbox file/directory read-only via bind mount (repeatable)\n\
  --allow-cmd PATH         Restrict executable entrypoints and Landlock EXECUTE (repeatable)\n\
  --workdir PATH           Initial working directory inside sandbox (default: /)\n\
  --image-config PATH      Use a wisp-image.json from wisp import for default env, workdir and command\n\
  --env KEY=VALUE          Set a sandbox environment variable (repeatable; host env is never inherited)\n\
  --input HOST:SANDBOX     Stage a host file/directory into the sandbox overlay (repeatable)\n\
  --export SANDBOX:HOST    Export a sandbox file/directory after exit or timeout (repeatable)\n\
  --max-export-bytes BYTES Maximum total bytes copied by --export (default: 256MiB)\n\
  --max-export-files COUNT Maximum total entries copied by --export (default: 4096)\n\
  --export-rootfs DIR      After the run, write --rootfs plus inputs and changes as a new rootfs at DIR\n\
  --max-rootfs-bytes BYTES Maximum total bytes written by --export-rootfs (default: 4GiB)\n\
  --max-rootfs-files COUNT Maximum total entries written by --export-rootfs (default: 200000)\n\
  --net MODE               Network mode: deny (default) or proxy (HTTP/HTTPS/SOCKS5 allowlist)\n\
  --loopback on|off        Networking between programs inside the sandbox (default: off with --net deny, on with --net proxy)\n\
  --net-allow HOST[:PORT]  Allow outbound proxy target (repeatable; default port 443; supports *.domain.tld)\n\
  --net-allow-private      Allow proxy connections to private/loopback/link-local IPs (default: blocked)\n\
  --max-net-bytes BYTES    Maximum total proxied bytes per run (default: 64MiB)\n\
  --max-net-conns COUNT    Maximum total proxied connections per run (default: 64)\n\
  --eval-cmd PATH          Evaluator executable path inside sandbox\n\
  --eval-arg ARG           Argument passed to --eval-cmd (repeatable)\n\
  --eval-mode MODE         When to run evaluator: end (default) or each (after every session command)\n\
  --eval-sandbox MODE      Where to run evaluator: fresh (default, clean --net deny sandbox) or same\n\
  --eval-input HOST:SANDBOX Hidden test/file staged only into fresh evaluator sandbox (repeatable)\n\
  --eval-path PATH         Sandbox path snapshotted into fresh evaluator (repeatable; default: /workspace)\n\
  --eval-workdir PATH      Working directory for evaluator (default: --workdir)\n\
  --eval-timeout-ms MS     Wall-clock limit per evaluator run (default: 10000)\n\
  --stats                  Print cgroup usage/events to stderr after exit\n\
  --stats-json             Print structured JSON run summary to stderr after exit\n\
  --report PATH            Write structured JSON run summary to PATH (refuses symlinks)\n\
  --check                  Exercise limits, filesystem, hardening, and network isolation\n\
  --recover                Clean up orphaned cgroups, storage, and session sockets\n\
  -h, --help               Show this help\n\
  -V, --version [--json]   Show the Wisp version (--json: also format versions and features)\n\
Import options (wisp import; images are read from disk, never pulled):\n\
  --image PATH             OCI image layout directory, or a tar from docker save, podman save or an OCI layout\n\
  --out DIR                Write DIR/rootfs and DIR/wisp-image.json (a repeat import of the same image does nothing)\n\
  --ref NAME               Choose an image by ref name annotation or RepoTag when the input holds several\n\
  --max-image-bytes BYTES  Maximum total size of the stored layers (default: 4GiB)\n\
  --max-rootfs-bytes BYTES, --max-rootfs-files COUNT  Limits on the unpacked rootfs (defaults: 4GiB, 200000)\n\
  --json                   Print the import summary as JSON on stdout\n\
  --sandbox                Parse and unpack inside a Wisp sandbox (needs a delegated cgroup, like a run)\n\
  --cgroup-parent, --state-dir, --memory, --disk, --timeout-ms  Sandbox settings for --sandbox\n\
                           (defaults: --disk = --max-rootfs-bytes + 64MiB, --memory = --disk + 512MiB, 600000 ms)\n\
Each run uses a disposable overlay over a trusted base rootfs.\n\
Requires Linux, rootless overlayfs, and delegated cpu/memory/pids\n\
controllers. No limits are silently disabled. Networking defaults to deny;\n\
capabilities are dropped and no_new_privs, seccomp, Landlock ABI >= 5 are required.\n\
Exit status: command status, 124 timeout, 125 setup/cleanup error, 128+signal interruption, 2 usage error.";

#[derive(Debug, PartialEq, Clone)]
pub struct Limits {
    pub memory: u64,
    pub swap: u64,
    pub disk: u64,
    pub disk_inodes: u64,
    pub pids: u64,
    pub cpu_percent: u64,
    pub timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory: 512 * 1024 * 1024,
            swap: 0,
            disk: 256 * 1024 * 1024,
            disk_inodes: 16_384,
            pids: 128,
            cpu_percent: 100,
            timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct Transfer {
    pub host: PathBuf,
    pub sandbox: PathBuf,
}

#[derive(Debug, PartialEq, Clone)]
pub struct ExportLimits {
    pub max_bytes: u64,
    pub max_files: u64,
}

impl Default for ExportLimits {
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024 * 1024,
            max_files: 4096,
        }
    }
}

impl ExportLimits {
    /// Defaults for `--export-rootfs`, which copies a whole base image.
    pub fn rootfs_default() -> Self {
        Self {
            max_bytes: 4 * 1024 * 1024 * 1024,
            max_files: 200_000,
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct EnvVar {
    pub key: OsString,
    pub value: OsString,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum EvalMode {
    End,
    Each,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum EvalSandbox {
    Fresh,
    Same,
}

#[derive(Debug, PartialEq, Clone)]
pub struct EvalConfig {
    pub cmd: PathBuf,
    pub args: Vec<OsString>,
    pub mode: EvalMode,
    pub sandbox: EvalSandbox,
    pub inputs: Vec<Transfer>,
    pub paths: Vec<PathBuf>,
    pub workdir: PathBuf,
    pub timeout: Duration,
}

#[derive(Debug, PartialEq, Clone)]
pub struct Config {
    pub rootfs: PathBuf,
    pub command: Vec<OsString>,
    pub cgroup_parent: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub limits: Limits,
    pub idle_timeout: Duration,
    pub check: bool,
    pub stats: bool,
    pub stats_json: bool,
    pub report: Option<PathBuf>,
    pub workdir: PathBuf,
    pub env: Vec<EnvVar>,
    pub writable: Vec<PathBuf>,
    pub readonly: Vec<PathBuf>,
    pub allow_cmd: Vec<PathBuf>,
    pub inputs: Vec<Transfer>,
    pub exports: Vec<Transfer>,
    pub export_limits: ExportLimits,
    pub export_rootfs: Option<PathBuf>,
    pub rootfs_limits: ExportLimits,
    pub network: NetworkPolicy,
    /// `--loopback`, or `None` for the default of the network mode.
    pub loopback: Option<bool>,
    pub eval: Option<EvalConfig>,
    /// Internal (`wisp import --sandbox`): run Wisp's importer as the workload.
    pub internal_unpack: bool,
    /// Internal: `--export-rootfs` collects only this sandbox directory.
    pub export_subtree: Option<PathBuf>,
}

impl Config {
    /// Whether programs in the sandbox may reach each other over loopback.
    pub fn loopback_enabled(&self) -> bool {
        self.loopback.unwrap_or(self.network.is_proxy())
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct ExecConfig {
    pub id: String,
    pub state_dir: Option<PathBuf>,
    pub workdir: Option<PathBuf>,
    pub env: Vec<EnvVar>,
    pub timeout: Duration,
    pub json: bool,
    pub command: Vec<OsString>,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Help,
    Version { json: bool },
    Recover {
        state_dir: Option<PathBuf>,
    },
    Run(Box<Config>),
    Session(Box<Config>),
    Start {
        id: String,
        config: Box<Config>,
    },
    Exec(ExecConfig),
    Import(Box<crate::oci::ImportConfig>),
    Doctor {
        cgroup_parent: Option<PathBuf>,
        json: bool,
    },
    Setup {
        dry_run: bool,
    },
    Stop {
        id: String,
        state_dir: Option<PathBuf>,
        json: bool,
    },
}

fn number(value: &OsString, flag: &str, allow_zero: bool) -> Result<u64, String> {
    let number = value
        .to_str()
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| format!("{flag} requires an unsigned integer"))?;
    if number == 0 && !allow_zero {
        return Err(format!("{flag} must be greater than zero"));
    }
    Ok(number)
}

fn bytes(value: &OsString, flag: &str, allow_zero: bool) -> Result<u64, String> {
    let text = value.to_str().ok_or_else(|| format!("invalid {flag} value"))?;
    let (digits, multiplier) = [
        ("KiB", 1024_u64),
        ("MiB", 1024 * 1024),
        ("GiB", 1024 * 1024 * 1024),
    ]
    .into_iter()
    .find_map(|(suffix, scale)| text.strip_suffix(suffix).map(|n| (n, scale)))
    .unwrap_or((text, 1));
    number(&digits.into(), flag, allow_zero)?
        .checked_mul(multiplier)
        .ok_or_else(|| format!("{flag} is too large"))
}

fn split_pair(value: &OsString, flag: &str, syntax: &str) -> Result<(PathBuf, PathBuf), String> {
    let raw = value.as_bytes();
    if raw.contains(&0) {
        return Err(format!("{flag} path contains a NUL byte"));
    }
    let mut parts = raw.split(|&b| b == b':');
    let first = parts.next().unwrap_or_default();
    let second = parts
        .next()
        .ok_or_else(|| format!("{flag} requires {syntax}"))?;
    if parts.next().is_some() {
        return Err(format!("{flag} requires {syntax} (paths cannot contain ':')"));
    }
    if first.is_empty() || second.is_empty() {
        return Err(format!("{flag} requires non-empty {syntax}"));
    }
    Ok((
        PathBuf::from(OsString::from_vec(first.to_vec())),
        PathBuf::from(OsString::from_vec(second.to_vec())),
    ))
}

pub fn normalize_sandbox_path(path: &Path, flag: &str) -> Result<PathBuf, String> {
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(format!("{flag} path contains a NUL byte"));
    }
    if !path.is_absolute() {
        return Err(format!("{flag} sandbox path must be absolute"));
    }
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                return Err(format!("{flag} sandbox path must not contain .."));
            }
            Component::Prefix(_) => return Err(format!("invalid {flag} sandbox path")),
        }
    }
    if normalized == Path::new("/") {
        return Err(format!("{flag} sandbox path cannot be /"));
    }
    if normalized == Path::new("/proc")
        || normalized.starts_with("/proc")
        || normalized == Path::new("/dev")
        || normalized.starts_with("/dev")
    {
        return Err(format!("{flag} sandbox path cannot target /proc or /dev"));
    }
    Ok(normalized)
}

pub fn validate_session_id(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("session id must be 1 to 64 ASCII characters".into());
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("session id must start with an ASCII letter or digit".into());
    }
    if raw.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("session id may contain only [a-zA-Z0-9._-] without '..'".into());
    }
    Ok(raw.to_owned())
}

pub fn split_env(value: &OsString) -> Result<EnvVar, String> {
    let raw = value.as_bytes();
    if raw.contains(&0) {
        return Err("--env contains a NUL byte".into());
    }
    let pos = raw
        .iter()
        .position(|&b| b == b'=')
        .ok_or("--env requires KEY=VALUE")?;
    if pos == 0 {
        return Err("--env key must not be empty".into());
    }
    Ok(EnvVar {
        key: OsString::from_vec(raw[..pos].to_vec()),
        value: OsString::from_vec(raw[pos + 1..].to_vec()),
    })
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

pub fn check_allowed_command(cmd0: &OsString, allow_cmd: &[PathBuf]) -> Result<(), String> {
    if allow_cmd.is_empty() {
        return Ok(());
    }
    let path = Path::new(cmd0);
    let normalized = normalize_sandbox_path(path, "command").map_err(|_| {
        format!(
            "command {:?} is not allowed (must be an absolute allowlisted path)",
            cmd0
        )
    })?;
    if allow_cmd.iter().any(|allowed| allowed == &normalized) {
        Ok(())
    } else {
        Err(format!(
            "command {} is not permitted by --allow-cmd policy",
            normalized.display()
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseMode {
    OneShot,
    Session,
    Start,
}

fn parse_exec_args(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let raw_id = args
        .next()
        .ok_or("wisp exec requires <id> followed by -- <command>")?;
    let id_str = raw_id
        .to_str()
        .ok_or("session id must be valid UTF-8")?;
    if id_str.starts_with('-') {
        return Err("wisp exec expects <id> as its first argument".into());
    }
    let id = validate_session_id(id_str)?;
    let mut state_dir = None;
    let mut workdir = None;
    let mut env_vars = Vec::new();
    let mut timeout = Duration::from_secs(30);
    let mut json = false;
    let mut command = Vec::new();
    let mut seen = std::collections::HashSet::new();

    while let Some(flag) = args.next() {
        if flag == "--" {
            command.extend(args);
            break;
        }
        let flag = flag.to_str().ok_or("option names must be UTF-8")?;
        if flag != "--env" && !seen.insert(flag.to_owned()) {
            return Err(format!("duplicate option {flag}"));
        }
        match flag {
            "--json" => json = true,
            "--state-dir" | "--workdir" | "--env" | "--timeout-ms" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                if value.is_empty() || value == "--" {
                    return Err(format!("missing value for {flag}"));
                }
                match flag {
                    "--state-dir" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--state-dir path contains a NUL byte".into());
                        }
                        state_dir = Some(PathBuf::from(value));
                    }
                    "--workdir" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--workdir path contains a NUL byte".into());
                        }
                        let path = PathBuf::from(value);
                        if !path.is_absolute()
                            || path.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            return Err(
                                "--workdir must be an absolute sandbox path without ..".into()
                            );
                        }
                        workdir = Some(path);
                    }
                    "--env" => env_vars.push(split_env(&value)?),
                    "--timeout-ms" => {
                        let ms = number(&value, flag, false)?;
                        if ms > 86_400_000 {
                            return Err("--timeout-ms must be at most 86400000 (one day)".into());
                        }
                        timeout = Duration::from_millis(ms);
                    }
                    _ => unreachable!(),
                }
            }
            _ => return Err(format!("unknown option {flag} for wisp exec; command must follow --")),
        }
    }
    if command.first().is_none_or(|arg| arg.is_empty()) {
        return Err("wisp exec requires a command after --".into());
    }
    Ok(Action::Exec(ExecConfig {
        id,
        state_dir,
        workdir,
        env: env_vars,
        timeout,
        json,
        command,
    }))
}

fn parse_stop_args(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let raw_id = args.next().ok_or("wisp stop requires <id>")?;
    let id_str = raw_id
        .to_str()
        .ok_or("session id must be valid UTF-8")?;
    if id_str.starts_with('-') {
        return Err("wisp stop expects <id> as its first argument".into());
    }
    let id = validate_session_id(id_str)?;
    let mut state_dir = None;
    let mut json = false;
    let mut seen = std::collections::HashSet::new();
    while let Some(flag) = args.next() {
        let flag = flag.to_str().ok_or("option names must be UTF-8")?;
        if !seen.insert(flag.to_owned()) {
            return Err(format!("duplicate option {flag}"));
        }
        match flag {
            "--json" => json = true,
            "--state-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                if value.is_empty() || value.as_bytes().contains(&0) {
                    return Err("invalid --state-dir value".into());
                }
                state_dir = Some(PathBuf::from(value));
            }
            _ => return Err(format!("unknown option {flag} for wisp stop")),
        }
    }
    Ok(Action::Stop {
        id,
        state_dir,
        json,
    })
}

fn parse_import_args(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let mut image = None;
    let mut out = None;
    let mut reference = None;
    let mut limits = ExportLimits::rootfs_default();
    let mut max_image_bytes = crate::oci::default_max_image_bytes();
    let mut json = false;
    let mut report = None;
    let mut sandbox = false;
    let mut options = crate::oci::SandboxOptions {
        timeout_ms: crate::oci::sandbox_default_timeout_ms(),
        ..Default::default()
    };
    let mut seen = std::collections::HashSet::new();
    while let Some(flag) = args.next() {
        let flag = flag.to_str().ok_or("option names must be UTF-8")?;
        if !seen.insert(flag.to_owned()) {
            return Err(format!("duplicate option {flag}"));
        }
        if flag == "--json" || flag == "--sandbox" {
            json |= flag == "--json";
            sandbox |= flag == "--sandbox";
            continue;
        }
        if !matches!(
            flag,
            "--image"
                | "--out"
                | "--ref"
                | "--max-image-bytes"
                | "--max-rootfs-bytes"
                | "--max-rootfs-files"
                | "--report"
                | "--cgroup-parent"
                | "--state-dir"
                | "--memory"
                | "--disk"
                | "--timeout-ms"
        ) {
            return Err(format!("unknown option {flag} for wisp import"));
        }
        let value = args.next().ok_or_else(|| format!("missing value for {flag}"))?;
        if value.is_empty() || value == "--" {
            return Err(format!("missing value for {flag}"));
        }
        if value.as_bytes().contains(&0) {
            return Err(format!("{flag} contains a NUL byte"));
        }
        match flag {
            "--image" => image = Some(PathBuf::from(value)),
            "--out" => out = Some(PathBuf::from(value)),
            "--report" => report = Some(PathBuf::from(value)),
            "--ref" => reference = Some(value.into_string().map_err(|_| "--ref must be valid UTF-8")?),
            "--max-image-bytes" => max_image_bytes = bytes(&value, flag, false)?,
            "--max-rootfs-bytes" => limits.max_bytes = bytes(&value, flag, false)?,
            "--max-rootfs-files" => limits.max_files = number(&value, flag, false)?,
            "--cgroup-parent" => options.cgroup_parent = Some(PathBuf::from(value)),
            "--state-dir" => options.state_dir = Some(PathBuf::from(value)),
            "--memory" => options.memory = Some(bytes(&value, flag, false)?),
            "--disk" => options.disk = Some(bytes(&value, flag, false)?),
            "--timeout-ms" => {
                let ms = number(&value, flag, false)?;
                if ms > 86_400_000 {
                    return Err("--timeout-ms must be at most 86400000 (one day)".into());
                }
                options.timeout_ms = ms;
            }
            _ => unreachable!(),
        }
    }
    let sandbox_only = ["--cgroup-parent", "--state-dir", "--memory", "--disk", "--timeout-ms"];
    if !sandbox {
        if let Some(flag) = sandbox_only.iter().find(|f| seen.contains(**f)) {
            return Err(format!("{flag} for wisp import requires --sandbox"));
        }
    }
    Ok(Action::Import(Box::new(crate::oci::ImportConfig {
        image: image.ok_or("wisp import requires --image <path>")?,
        out: out.ok_or("wisp import requires --out <directory>")?,
        reference,
        limits,
        max_image_bytes,
        json,
        report,
        sandbox: sandbox.then_some(options),
    })))
}

fn parse_doctor_args(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let mut cgroup_parent = None;
    let mut json = false;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--json") if !json => json = true,
            Some("--cgroup-parent") if cgroup_parent.is_none() => {
                let value = args.next().filter(|v| !v.is_empty());
                cgroup_parent = Some(PathBuf::from(value.ok_or("missing value for --cgroup-parent")?));
            }
            _ => return Err(format!("unknown or duplicate option {flag:?} for wisp doctor")),
        }
    }
    Ok(Action::Doctor { cgroup_parent, json })
}

pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Action, String> {
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|arg| arg == "--help" || arg == "-h") {
        args.next();
        return if args.next().is_none() {
            Ok(Action::Help)
        } else {
            Err("--help must be used on its own".into())
        };
    }
    if args.peek().is_some_and(|arg| arg == "--version" || arg == "-V") {
        args.next();
        let json = args.next_if(|arg| arg == "--json").is_some();
        return if args.next().is_none() {
            Ok(Action::Version { json })
        } else {
            Err("--version takes no options except --json".into())
        };
    }

    let mode = match args.peek().and_then(|a| a.to_str()) {
        Some("session") => {
            args.next();
            ParseMode::Session
        }
        Some("start") => {
            args.next();
            ParseMode::Start
        }
        Some("exec") => {
            args.next();
            return parse_exec_args(args);
        }
        Some("stop") => {
            args.next();
            return parse_stop_args(args);
        }
        Some("doctor") => {
            args.next();
            return parse_doctor_args(args);
        }
        Some("setup") => {
            args.next();
            let dry_run = args.next_if(|arg| arg == "--dry-run").is_some();
            return match args.next() {
                None => Ok(Action::Setup { dry_run }),
                Some(_) => Err("wisp setup takes no options except --dry-run".into()),
            };
        }
        Some("import") => {
            args.next();
            return parse_import_args(args);
        }
        _ => ParseMode::OneShot,
    };

    let mut session_id: Option<String> = None;
    let mut rootfs = None;
    let mut cgroup_parent = None;
    let mut state_dir = None;
    let mut limits = Limits::default();
    if mode != ParseMode::OneShot {
        limits.timeout = Duration::from_secs(300);
    }
    let mut idle_timeout = Duration::from_secs(300);
    let mut saw_idle_timeout = false;
    let mut export_limits = ExportLimits::default();
    let mut export_rootfs: Option<PathBuf> = None;
    let mut rootfs_limits = ExportLimits::rootfs_default();
    let mut saw_rootfs_limits = false;
    let mut check = false;
    let mut recover = false;
    let mut stats = false;
    let mut stats_json = false;
    let mut report = None;
    let mut workdir = PathBuf::from("/");
    let mut saw_workdir = false;
    let mut internal_unpack = false;
    let mut export_subtree: Option<PathBuf> = None;
    let mut image_config: Option<PathBuf> = None;
    let mut env_vars: Vec<EnvVar> = Vec::new();
    let mut saw_double_dash = false;
    let mut command = Vec::new();
    let mut writable = vec![PathBuf::from("/tmp"), PathBuf::from("/workspace")];
    let mut readonly: Vec<PathBuf> = Vec::new();
    let mut allow_cmd: Vec<PathBuf> = Vec::new();
    let mut inputs: Vec<Transfer> = Vec::new();
    let mut exports: Vec<Transfer> = Vec::new();
    let mut net_mode_proxy = false;
    let mut loopback: Option<bool> = None;
    let mut net_allow: Vec<AllowRule> = Vec::new();
    let mut net_allow_private = false;
    let mut max_net_bytes: Option<u64> = None;
    let mut max_net_conns: Option<u64> = None;

    let mut eval_cmd: Option<PathBuf> = None;
    let mut eval_args: Vec<OsString> = Vec::new();
    let mut eval_mode: Option<EvalMode> = None;
    let mut eval_sandbox: Option<EvalSandbox> = None;
    let mut eval_inputs: Vec<Transfer> = Vec::new();
    let mut eval_paths: Vec<PathBuf> = Vec::new();
    let mut eval_workdir: Option<PathBuf> = None;
    let mut eval_timeout: Option<Duration> = None;

    let mut seen = std::collections::HashSet::new();
    while let Some(flag) = args.next() {
        if flag == "--" {
            saw_double_dash = true;
            command.extend(args);
            break;
        }
        let flag = flag.to_str().ok_or("option names must be UTF-8")?;
        if !matches!(
            flag,
            "--writable"
                | "--readonly"
                | "--allow-cmd"
                | "--input"
                | "--export"
                | "--env"
                | "--net-allow"
                | "--eval-arg"
                | "--eval-input"
                | "--eval-path"
        ) && !seen.insert(flag.to_owned())
        {
            return Err(format!("duplicate option {flag}"));
        }
        match flag {
            "--check" => check = true,
            "--recover" => recover = true,
            "--stats" => stats = true,
            "--stats-json" => stats_json = true,
            "--net-allow-private" => net_allow_private = true,
            // Undocumented: used only by `wisp import --sandbox`.
            "--internal-unpack" => internal_unpack = true,
            "--id"
            | "--rootfs"
            | "--cgroup-parent"
            | "--state-dir"
            | "--memory"
            | "--swap"
            | "--disk"
            | "--disk-inodes"
            | "--pids"
            | "--cpu-percent"
            | "--timeout-ms"
            | "--idle-timeout-ms"
            | "--writable"
            | "--readonly"
            | "--allow-cmd"
            | "--workdir"
            | "--image-config"
            | "--internal-export-subtree"
            | "--env"
            | "--report"
            | "--input"
            | "--export"
            | "--max-export-bytes"
            | "--max-export-files"
            | "--export-rootfs"
            | "--max-rootfs-bytes"
            | "--max-rootfs-files"
            | "--net"
            | "--loopback"
            | "--net-allow"
            | "--max-net-bytes"
            | "--max-net-conns"
            | "--eval-cmd"
            | "--eval-arg"
            | "--eval-mode"
            | "--eval-sandbox"
            | "--eval-input"
            | "--eval-path"
            | "--eval-workdir"
            | "--eval-timeout-ms" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                if value.is_empty() && flag != "--eval-arg" {
                    return Err(format!("missing value for {flag}"));
                }
                if value == "--" && flag != "--eval-arg" {
                    return Err(format!("missing value for {flag}"));
                }
                match flag {
                    "--id" => {
                        let s = value.to_str().ok_or("--id must be valid UTF-8")?;
                        session_id = Some(validate_session_id(s)?);
                    }
                    "--net" => {
                        if value == "deny" {
                            net_mode_proxy = false;
                        } else if value == "proxy" {
                            net_mode_proxy = true;
                        } else {
                            return Err(
                                "--net supports only deny or proxy; host networking is not implemented"
                                    .into(),
                            );
                        }
                    }
                    "--loopback" => {
                        loopback = Some(match value.to_str() {
                            Some("on") => true,
                            Some("off") => false,
                            _ => return Err("--loopback must be on or off".into()),
                        });
                    }
                    "--net-allow" => {
                        let raw = value
                            .to_str()
                            .ok_or("--net-allow requires a valid ASCII host[:port]")?;
                        net_allow.push(network::parse_allow_rule(raw)?);
                    }
                    "--max-net-bytes" => max_net_bytes = Some(bytes(&value, flag, false)?),
                    "--max-net-conns" => max_net_conns = Some(number(&value, flag, false)?),
                    "--writable" => {
                        let path = PathBuf::from(value);
                        if !path.is_absolute()
                            || path.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            return Err(
                                "--writable must be an absolute sandbox path without ..".into()
                            );
                        }
                        writable.push(path);
                    }
                    "--readonly" => {
                        let normalized = normalize_sandbox_path(&PathBuf::from(value), flag)?;
                        if !readonly.contains(&normalized) {
                            readonly.push(normalized);
                        }
                    }
                    "--allow-cmd" => {
                        let normalized = normalize_sandbox_path(&PathBuf::from(value), flag)?;
                        if !allow_cmd.contains(&normalized) {
                            allow_cmd.push(normalized);
                        }
                    }
                    "--workdir" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--workdir path contains a NUL byte".into());
                        }
                        let path = PathBuf::from(value);
                        if !path.is_absolute()
                            || path.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            return Err(
                                "--workdir must be an absolute sandbox path without ..".into()
                            );
                        }
                        workdir = path;
                        saw_workdir = true;
                    }
                    "--internal-export-subtree" => {
                        export_subtree = Some(normalize_sandbox_path(&PathBuf::from(value), flag)?);
                    }
                    "--image-config" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--image-config path contains a NUL byte".into());
                        }
                        image_config = Some(PathBuf::from(value));
                    }
                    "--env" => env_vars.push(split_env(&value)?),
                    "--report" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--report path contains a NUL byte".into());
                        }
                        report = Some(PathBuf::from(value));
                    }
                    "--input" => {
                        let (host, raw_sandbox) = split_pair(&value, flag, "HOST:SANDBOX")?;
                        let sandbox = normalize_sandbox_path(&raw_sandbox, flag)?;
                        if inputs
                            .iter()
                            .any(|existing| paths_overlap(&existing.sandbox, &sandbox))
                        {
                            return Err(format!(
                                "--input sandbox path {} overlaps another --input target",
                                sandbox.display()
                            ));
                        }
                        inputs.push(Transfer { host, sandbox });
                    }
                    "--export" => {
                        let (raw_sandbox, host) = split_pair(&value, flag, "SANDBOX:HOST")?;
                        let sandbox = normalize_sandbox_path(&raw_sandbox, flag)?;
                        exports.push(Transfer { host, sandbox });
                    }
                    "--max-export-bytes" => export_limits.max_bytes = bytes(&value, flag, false)?,
                    "--max-export-files" => {
                        export_limits.max_files = number(&value, flag, false)?
                    }
                    "--export-rootfs" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--export-rootfs path contains a NUL byte".into());
                        }
                        export_rootfs = Some(PathBuf::from(value));
                    }
                    "--max-rootfs-bytes" => {
                        rootfs_limits.max_bytes = bytes(&value, flag, false)?;
                        saw_rootfs_limits = true;
                    }
                    "--max-rootfs-files" => {
                        rootfs_limits.max_files = number(&value, flag, false)?;
                        saw_rootfs_limits = true;
                    }
                    "--rootfs" => rootfs = Some(PathBuf::from(value)),
                    "--cgroup-parent" => cgroup_parent = Some(PathBuf::from(value)),
                    "--state-dir" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--state-dir path contains a NUL byte".into());
                        }
                        state_dir = Some(PathBuf::from(value));
                    }
                    "--memory" => limits.memory = bytes(&value, flag, false)?,
                    "--swap" => limits.swap = bytes(&value, flag, true)?,
                    "--disk" => limits.disk = bytes(&value, flag, false)?,
                    "--disk-inodes" => limits.disk_inodes = number(&value, flag, false)?,
                    "--pids" => limits.pids = number(&value, flag, false)?,
                    "--cpu-percent" => {
                        limits.cpu_percent = number(&value, flag, false)?;
                        if limits.cpu_percent > 100_000 {
                            return Err("--cpu-percent must be at most 100000".into());
                        }
                    }
                    "--timeout-ms" => {
                        let ms = number(&value, flag, false)?;
                        if ms > 86_400_000 {
                            return Err("--timeout-ms must be at most 86400000 (one day)".into());
                        }
                        limits.timeout = Duration::from_millis(ms);
                    }
                    "--idle-timeout-ms" => {
                        let ms = number(&value, flag, false)?;
                        if ms > 86_400_000 {
                            return Err(
                                "--idle-timeout-ms must be at most 86400000 (one day)".into()
                            );
                        }
                        idle_timeout = Duration::from_millis(ms);
                        saw_idle_timeout = true;
                    }
                    "--eval-cmd" => {
                        eval_cmd = Some(normalize_sandbox_path(&PathBuf::from(value), flag)?);
                    }
                    "--eval-arg" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--eval-arg contains a NUL byte".into());
                        }
                        eval_args.push(value);
                    }
                    "--eval-mode" => {
                        eval_mode = Some(match value.to_str() {
                            Some("end") => EvalMode::End,
                            Some("each") => EvalMode::Each,
                            _ => return Err("--eval-mode supports only end or each".into()),
                        });
                    }
                    "--eval-sandbox" => {
                        eval_sandbox = Some(match value.to_str() {
                            Some("fresh") => EvalSandbox::Fresh,
                            Some("same") => EvalSandbox::Same,
                            _ => return Err("--eval-sandbox supports only fresh or same".into()),
                        });
                    }
                    "--eval-input" => {
                        let (host, raw_sandbox) = split_pair(&value, flag, "HOST:SANDBOX")?;
                        let sandbox = normalize_sandbox_path(&raw_sandbox, flag)?;
                        if eval_inputs
                            .iter()
                            .any(|existing| paths_overlap(&existing.sandbox, &sandbox))
                        {
                            return Err(format!(
                                "--eval-input sandbox path {} overlaps another --eval-input target",
                                sandbox.display()
                            ));
                        }
                        eval_inputs.push(Transfer { host, sandbox });
                    }
                    "--eval-path" => {
                        let normalized = normalize_sandbox_path(&PathBuf::from(value), flag)?;
                        if !eval_paths.contains(&normalized) {
                            eval_paths.push(normalized);
                        }
                    }
                    "--eval-workdir" => {
                        if value.as_bytes().contains(&0) {
                            return Err("--eval-workdir path contains a NUL byte".into());
                        }
                        let path = PathBuf::from(value);
                        if !path.is_absolute()
                            || path.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            return Err(
                                "--eval-workdir must be an absolute sandbox path without .."
                                    .into(),
                            );
                        }
                        eval_workdir = Some(path);
                    }
                    "--eval-timeout-ms" => {
                        let ms = number(&value, flag, false)?;
                        if ms > 86_400_000 {
                            return Err(
                                "--eval-timeout-ms must be at most 86400000 (one day)".into()
                            );
                        }
                        eval_timeout = Some(Duration::from_millis(ms));
                    }
                    _ => unreachable!(),
                }
            }
            _ => return Err(format!("unknown option {flag}; command must follow --")),
        }
    }

    if recover {
        if mode != ParseMode::OneShot {
            return Err("--recover cannot be combined with session subcommands".into());
        }
        let disallowed = saw_double_dash
            || check
            || stats
            || stats_json
            || report.is_some()
            || rootfs.is_some()
            || cgroup_parent.is_some()
            || session_id.is_some()
            || saw_idle_timeout
            || !inputs.is_empty()
            || !exports.is_empty()
            || export_rootfs.is_some()
            || !env_vars.is_empty()
            || !readonly.is_empty()
            || !allow_cmd.is_empty()
            || !net_allow.is_empty()
            || net_allow_private
            || max_net_bytes.is_some()
            || max_net_conns.is_some()
            || net_mode_proxy
            || eval_cmd.is_some()
            || !eval_args.is_empty()
            || eval_mode.is_some()
            || eval_sandbox.is_some()
            || !eval_inputs.is_empty()
            || !eval_paths.is_empty()
            || eval_workdir.is_some()
            || eval_timeout.is_some()
            || writable.len() > 2
            || seen.iter().any(|f| f != "--recover" && f != "--state-dir");
        if disallowed {
            return Err("--recover accepts only optional --state-dir".into());
        }
        return Ok(Action::Recover { state_dir });
    }

    if mode != ParseMode::Start && session_id.is_some() {
        return Err("--id is only valid with wisp start".into());
    }
    if mode == ParseMode::OneShot && saw_idle_timeout {
        return Err("--idle-timeout-ms is only valid with wisp session or wisp start".into());
    }
    if mode != ParseMode::OneShot && (check || saw_double_dash || !command.is_empty()) {
        return Err("wisp session/start does not accept --check or an inline command after --".into());
    }

    if (internal_unpack || export_subtree.is_some()) && mode != ParseMode::OneShot {
        return Err("internal import options are only valid for one-shot runs".into());
    }
    if export_subtree.is_some() && export_rootfs.is_none() {
        return Err("--internal-export-subtree requires --export-rootfs".into());
    }
    if internal_unpack && check {
        return Err("--internal-unpack cannot be combined with --check".into());
    }
    if export_rootfs.is_none() && saw_rootfs_limits {
        return Err("--max-rootfs-bytes and --max-rootfs-files require --export-rootfs".into());
    }
    if check && export_rootfs.is_some() {
        return Err("--export-rootfs cannot be combined with --check".into());
    }

    if stats && stats_json {
        return Err("--stats and --stats-json cannot be combined".into());
    }

    let network = if net_mode_proxy {
        if net_allow.is_empty() {
            return Err("--net proxy requires at least one --net-allow rule".into());
        }
        let defaults = ProxyConfig::default();
        NetworkPolicy::Proxy(ProxyConfig {
            allow: net_allow,
            allow_private: net_allow_private,
            max_bytes: max_net_bytes.unwrap_or(defaults.max_bytes),
            max_conns: max_net_conns.unwrap_or(defaults.max_conns),
        })
    } else {
        if !net_allow.is_empty() {
            return Err("--net-allow requires --net proxy".into());
        }
        if net_allow_private {
            return Err("--net-allow-private requires --net proxy".into());
        }
        if max_net_bytes.is_some() {
            return Err("--max-net-bytes requires --net proxy".into());
        }
        if max_net_conns.is_some() {
            return Err("--max-net-conns requires --net proxy".into());
        }
        NetworkPolicy::Deny
    };

    if let Some(path) = &image_config {
        // Image defaults fill in only what the caller did not give.
        let defaults = crate::oci::load_image_defaults(path)?;
        let mut merged: Vec<EnvVar> = defaults
            .env
            .into_iter()
            .filter(|image_var| !env_vars.iter().any(|v| v.key == image_var.key))
            .collect();
        merged.append(&mut env_vars);
        env_vars = merged;
        if !saw_workdir {
            if let Some(dir) = defaults.working_dir {
                workdir = dir;
            }
        }
        if mode == ParseMode::OneShot && !check && command.is_empty() && !saw_double_dash {
            if defaults.command.is_empty() {
                return Err(format!(
                    "missing command after --, and {} has no Entrypoint or Cmd",
                    path.display()
                ));
            }
            command = defaults.command;
        }
    }

    let eval = if let Some(cmd) = eval_cmd {
        let e_mode = eval_mode.unwrap_or(EvalMode::End);
        let e_sandbox = eval_sandbox.unwrap_or(EvalSandbox::Fresh);
        if mode == ParseMode::OneShot && e_sandbox == EvalSandbox::Same {
            return Err("--eval-sandbox same requires wisp session or wisp start".into());
        }
        if e_sandbox == EvalSandbox::Same && (!eval_inputs.is_empty() || !eval_paths.is_empty()) {
            return Err("--eval-input and --eval-path require --eval-sandbox fresh".into());
        }
        let paths = if eval_paths.is_empty() {
            vec![PathBuf::from("/workspace")]
        } else {
            eval_paths
        };
        Some(EvalConfig {
            cmd,
            args: eval_args,
            mode: e_mode,
            sandbox: e_sandbox,
            inputs: eval_inputs,
            paths,
            workdir: eval_workdir.unwrap_or_else(|| workdir.clone()),
            timeout: eval_timeout.unwrap_or(Duration::from_secs(10)),
        })
    } else {
        if !eval_args.is_empty()
            || eval_mode.is_some()
            || eval_sandbox.is_some()
            || !eval_inputs.is_empty()
            || !eval_paths.is_empty()
            || eval_workdir.is_some()
            || eval_timeout.is_some()
        {
            return Err("evaluator options require --eval-cmd".into());
        }
        None
    };

    let rootfs = rootfs.ok_or("expected --rootfs <directory>")?;

    if mode == ParseMode::OneShot {
        if check && !command.is_empty() {
            return Err("--check cannot be combined with a command".into());
        }
        if !check && command.first().is_none_or(|arg| arg.is_empty()) {
            return Err("missing command after --".into());
        }
        if !check && !allow_cmd.is_empty() {
            check_allowed_command(&command[0], &allow_cmd)?;
        }
    }

    let config = Box::new(Config {
        rootfs,
        command,
        cgroup_parent,
        state_dir,
        limits,
        idle_timeout,
        check,
        stats,
        stats_json,
        report,
        workdir,
        env: env_vars,
        writable,
        readonly,
        allow_cmd,
        inputs,
        exports,
        export_limits,
        export_rootfs,
        rootfs_limits,
        network,
        loopback,
        eval,
        internal_unpack,
        export_subtree,
    });

    match mode {
        ParseMode::OneShot => Ok(Action::Run(config)),
        ParseMode::Session => Ok(Action::Session(config)),
        ParseMode::Start => {
            let id = session_id.ok_or("wisp start requires --id <id>")?;
            Ok(Action::Start { id, config })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(args: &[&str]) -> Result<Action, String> {
        parse_args(args.iter().map(OsString::from))
    }
    fn parse_run(args: &[&str]) -> Config {
        match parse(args).unwrap() {
            Action::Run(config) => *config,
            other => panic!("expected Run, got {other:?}"),
        }
    }
    #[test]
    fn parses_limits_and_check() {
        let c = parse_run(&[
            "--rootfs",
            "/base",
            "--memory",
            "64MiB",
            "--swap",
            "1GiB",
            "--disk",
            "32MiB",
            "--disk-inodes",
            "2048",
            "--pids",
            "32",
            "--cpu-percent",
            "50",
            "--timeout-ms",
            "1500",
            "--cgroup-parent",
            "/delegated",
            "--state-dir",
            "/tmp/wisp-state",
            "--stats",
            "--check",
        ]);
        assert_eq!(
            c.limits,
            Limits {
                memory: 64 * 1024 * 1024,
                swap: 1024 * 1024 * 1024,
                disk: 32 * 1024 * 1024,
                disk_inodes: 2048,
                pids: 32,
                cpu_percent: 50,
                timeout: Duration::from_millis(1500),
            }
        );
        assert!(c.check && c.stats);
        assert_eq!(c.cgroup_parent, Some("/delegated".into()));
        assert_eq!(c.state_dir, Some("/tmp/wisp-state".into()));
    }
    #[test]
    fn parses_doctor_and_setup() {
        assert_eq!(parse(&["doctor"]), Ok(Action::Doctor { cgroup_parent: None, json: false }));
        assert_eq!(
            parse(&["doctor", "--json", "--cgroup-parent", "/sys/fs/cgroup/x"]),
            Ok(Action::Doctor { cgroup_parent: Some("/sys/fs/cgroup/x".into()), json: true })
        );
        assert_eq!(parse(&["setup"]), Ok(Action::Setup { dry_run: false }));
        assert_eq!(parse(&["setup", "--dry-run"]), Ok(Action::Setup { dry_run: true }));
        for bad in [&["doctor", "--fix"][..], &["doctor", "--json", "--json"], &["doctor", "--cgroup-parent"],
            &["setup", "--yes"], &["setup", "--dry-run", "x"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parses_recover_and_rejects_mixed_recover_flags() {
        assert_eq!(
            parse(&["--recover"]).unwrap(),
            Action::Recover { state_dir: None }
        );
        assert_eq!(
            parse(&["--recover", "--state-dir", "/tmp/state"]).unwrap(),
            Action::Recover {
                state_dir: Some("/tmp/state".into())
            }
        );
        for args in [
            vec!["--recover", "--rootfs", "/base"],
            vec!["--recover", "--check"],
            vec!["--recover", "--", "/bin/true"],
            vec!["--recover", "--memory", "64MiB"],
            vec!["--recover", "--stats"],
            vec!["--recover", "--recover"],
            vec!["--recover", "--readonly", "/workspace/a"],
            vec!["--recover", "--allow-cmd", "/bin/true"],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }
    #[test]
    fn rejects_invalid_limits() {
        for (flag, value) in [
            ("--memory", "0"),
            ("--memory", "18446744073709551615GiB"),
            ("--disk", "0"),
            ("--disk", "18446744073709551615GiB"),
            ("--disk", "1MB"),
            ("--disk-inodes", "0"),
            ("--disk-inodes", "-1"),
            ("--pids", "-1"),
            ("--pids", "0"),
            ("--cpu-percent", "0"),
            ("--cpu-percent", "100001"),
            ("--timeout-ms", "0"),
            ("--timeout-ms", "86400001"),
            ("--memory", "1MB"),
        ] {
            assert!(
                parse(&["--rootfs", "/base", flag, value, "--check"]).is_err(),
                "{flag} {value}"
            );
        }
        assert!(
            parse(&["--rootfs", "/base", "--memory", "1MiB", "--memory", "2MiB", "--check"])
                .is_err()
        );
        assert!(
            parse(&["--rootfs", "/base", "--disk", "1MiB", "--disk", "2MiB", "--check"]).is_err()
        );
        assert!(
            parse(&[
                "--rootfs",
                "/base",
                "--disk-inodes",
                "16",
                "--disk-inodes",
                "32",
                "--check"
            ])
            .is_err()
        );
        assert!(parse(&["--rootfs", "/base", "--check", "--", "/bin/true"]).is_err());
    }
    #[test]
    fn loopback_is_independent_of_the_network_mode() {
        let proxy = ["--net", "proxy", "--net-allow", "example.com"];
        for (net, flag, expected) in [
            (&[][..], None, false),
            (&[][..], Some("on"), true),
            (&[][..], Some("off"), false),
            (&proxy[..], None, true),
            (&proxy[..], Some("on"), true),
            (&proxy[..], Some("off"), false),
        ] {
            let mut args = vec!["--rootfs", "/base", "--check"];
            args.extend(net);
            args.extend(flag.iter().flat_map(|value| ["--loopback", *value]));
            let config = parse_run(&args);
            assert_eq!(config.loopback_enabled(), expected, "{args:?}");
            assert_eq!(config.network.is_proxy(), !net.is_empty());
        }
        for bad in [&["--loopback"][..], &["--loopback", "yes"], &["--loopback", "on", "--loopback", "on"]] {
            let args = [&["--rootfs", "/base", "--check"], bad].concat();
            assert!(parse(&args).is_err(), "{args:?}");
        }
        assert!(parse(&["--recover", "--loopback", "on"]).is_err());
    }
    #[test]
    fn writable_paths_are_explicit_absolute_and_repeatable() {
        let config = parse_run(&[
            "--rootfs",
            "/base",
            "--writable",
            "/etc",
            "--writable",
            "/opt",
            "--check",
        ]);
        assert_eq!(
            config.writable,
            vec![
                PathBuf::from("/tmp"),
                "/workspace".into(),
                "/etc".into(),
                "/opt".into()
            ]
        );
        for path in ["relative", "/workspace/../etc"] {
            assert!(parse(&["--rootfs", "/base", "--writable", path, "--check"]).is_err());
        }
    }
    #[test]
    fn networking_defaults_to_deny_and_validates_proxy_options() {
        let default = parse(&["--rootfs", "/base", "--check"]).unwrap();
        assert_eq!(
            default,
            parse(&["--rootfs", "/base", "--net", "deny", "--check"]).unwrap()
        );
        for mode in ["host", "allow:example.com", "", "none"] {
            assert!(parse(&["--rootfs", "/base", "--net", mode, "--check"]).is_err());
        }
        assert!(
            parse(&["--rootfs", "/base", "--net", "deny", "--net", "deny", "--check"]).is_err()
        );
        assert!(parse(&["--rootfs", "/base", "--net", "proxy", "--check"]).is_err());
        for args in [
            vec!["--rootfs", "/base", "--net-allow", "example.com", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--net",
                "deny",
                "--net-allow",
                "example.com",
                "--check",
            ],
            vec!["--rootfs", "/base", "--net-allow-private", "--check"],
            vec!["--rootfs", "/base", "--max-net-bytes", "1MiB", "--check"],
            vec!["--rootfs", "/base", "--max-net-conns", "10", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--net",
                "proxy",
                "--net-allow",
                "example.com",
                "--max-net-bytes",
                "0",
                "--check",
            ],
            vec![
                "--rootfs",
                "/base",
                "--net",
                "proxy",
                "--net-allow",
                "example.com",
                "--max-net-conns",
                "0",
                "--check",
            ],
            vec![
                "--rootfs",
                "/base",
                "--net",
                "proxy",
                "--net-allow",
                "*.com",
                "--check",
            ],
            vec!["--recover", "--net", "proxy", "--net-allow", "example.com"],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
        let cfg = parse_run(&[
            "--rootfs",
            "/base",
            "--net",
            "proxy",
            "--net-allow",
            "pypi.org",
            "--net-allow",
            "*.github.com:443",
            "--net-allow",
            "198.51.100.1:80",
            "--net-allow-private",
            "--max-net-bytes",
            "4MiB",
            "--max-net-conns",
            "12",
            "--check",
        ]);
        assert_eq!(
            cfg.network,
            NetworkPolicy::Proxy(ProxyConfig {
                allow: vec![
                    network::parse_allow_rule("pypi.org").unwrap(),
                    network::parse_allow_rule("*.github.com:443").unwrap(),
                    network::parse_allow_rule("198.51.100.1:80").unwrap(),
                ],
                allow_private: true,
                max_bytes: 4 * 1024 * 1024,
                max_conns: 12,
            })
        );
    }
    #[test]
    fn parses_repeatable_inputs_exports_and_export_limits() {
        let config = parse_run(&[
            "--rootfs",
            "/base",
            "--input",
            "/host/a.txt:/workspace/a.txt",
            "--input",
            "/host/dir:/inputs/./dir/",
            "--export",
            "/workspace/out:/host/out",
            "--export",
            "/tmp/log.txt:/host/log.txt",
            "--max-export-bytes",
            "8MiB",
            "--max-export-files",
            "250",
            "--check",
        ]);
        assert_eq!(
            config.inputs,
            vec![
                Transfer {
                    host: "/host/a.txt".into(),
                    sandbox: "/workspace/a.txt".into()
                },
                Transfer {
                    host: "/host/dir".into(),
                    sandbox: "/inputs/dir".into()
                },
            ]
        );
        assert_eq!(
            config.exports,
            vec![
                Transfer {
                    host: "/host/out".into(),
                    sandbox: "/workspace/out".into()
                },
                Transfer {
                    host: "/host/log.txt".into(),
                    sandbox: "/tmp/log.txt".into()
                },
            ]
        );
        assert_eq!(
            config.export_limits,
            ExportLimits {
                max_bytes: 8 * 1024 * 1024,
                max_files: 250
            }
        );
    }
    #[test]
    fn parses_export_rootfs_and_its_limits() {
        let config = parse_run(&["--rootfs", "/base", "--", "/bin/true"]);
        assert_eq!(config.export_rootfs, None);
        assert_eq!(config.rootfs_limits, ExportLimits::rootfs_default());
        let config = parse_run(&[
            "--rootfs",
            "/base",
            "--export-rootfs",
            "/host/derived",
            "--max-rootfs-bytes",
            "1GiB",
            "--max-rootfs-files",
            "5000",
            "--",
            "/bin/true",
        ]);
        assert_eq!(config.export_rootfs, Some(PathBuf::from("/host/derived")));
        assert_eq!(
            config.rootfs_limits,
            ExportLimits {
                max_bytes: 1024 * 1024 * 1024,
                max_files: 5000
            }
        );
        for args in [
            vec!["--rootfs", "/base", "--max-rootfs-bytes", "1GiB", "--", "/bin/true"],
            vec!["--rootfs", "/base", "--max-rootfs-files", "10", "--", "/bin/true"],
            vec!["--rootfs", "/base", "--export-rootfs", "/host/d", "--check"],
            vec!["--rootfs", "/base", "--export-rootfs", "", "--", "/bin/true"],
            vec!["--recover", "--export-rootfs", "/host/d"],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }
    #[test]
    fn rejects_invalid_inputs_exports_and_limits() {
        for args in [
            vec!["--rootfs", "/base", "--input", "/only-one-part", "--check"],
            vec!["--rootfs", "/base", "--input", ":/workspace/a", "--check"],
            vec!["--rootfs", "/base", "--input", "/host/a:", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--input",
                "/host/a:b:/workspace/a",
                "--check",
            ],
            vec![
                "--rootfs",
                "/base",
                "--input",
                "/host/a:relative",
                "--check",
            ],
            vec!["--rootfs", "/base", "--input", "/host/a:/", "--check"],
            vec!["--rootfs", "/base", "--input", "/host/a:/proc/1", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--input",
                "/host/a:/dev/null",
                "--check",
            ],
            vec![
                "--rootfs",
                "/base",
                "--input",
                "/host/a:/workspace/../etc/passwd",
                "--check",
            ],
            vec![
                "--rootfs",
                "/base",
                "--input",
                "/host/a:/workspace/x",
                "--input",
                "/host/b:/workspace/x/y",
                "--check",
            ],
            vec!["--rootfs", "/base", "--export", "/only-one-part", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--export",
                "relative:/host/out",
                "--check",
            ],
            vec!["--rootfs", "/base", "--export", "/:/host/out", "--check"],
            vec!["--rootfs", "/base", "--export", "/proc:/host/out", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--export",
                "/dev/null:/host/out",
                "--check",
            ],
            vec![
                "--rootfs",
                "/base",
                "--export",
                "/workspace/../etc:/host/out",
                "--check",
            ],
            vec!["--rootfs", "/base", "--max-export-bytes", "0", "--check"],
            vec!["--rootfs", "/base", "--max-export-files", "0", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--max-export-bytes",
                "1MiB",
                "--max-export-bytes",
                "2MiB",
                "--check",
            ],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn parses_workdir_env_and_json_reporting() {
        let config = parse_run(&[
            "--rootfs",
            "/base",
            "--workdir",
            "/workspace",
            "--env",
            "HOME=/tmp",
            "--env",
            "EXPR=a=b=c",
            "--env",
            "EMPTY=",
            "--stats-json",
            "--report",
            "/tmp/run.json",
            "--check",
        ]);
        assert_eq!(config.workdir, PathBuf::from("/workspace"));
        assert_eq!(
            config.env,
            vec![
                EnvVar {
                    key: "HOME".into(),
                    value: "/tmp".into()
                },
                EnvVar {
                    key: "EXPR".into(),
                    value: "a=b=c".into()
                },
                EnvVar {
                    key: "EMPTY".into(),
                    value: "".into()
                },
            ]
        );
        assert!(config.stats_json && !config.stats);
        assert_eq!(config.report, Some(PathBuf::from("/tmp/run.json")));

        let def = parse_run(&["--rootfs", "/base", "--check"]);
        assert_eq!(def.workdir, PathBuf::from("/"));
        assert!(def.env.is_empty());
        assert!(!def.stats_json && def.report.is_none());

        for args in [
            vec!["--rootfs", "/base", "--workdir", "relative", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--workdir",
                "/workspace/../etc",
                "--check",
            ],
            vec![
                "--rootfs",
                "/base",
                "--workdir",
                "/tmp",
                "--workdir",
                "/workspace",
                "--check",
            ],
            vec!["--rootfs", "/base", "--env", "NOEQUALS", "--check"],
            vec!["--rootfs", "/base", "--env", "=value", "--check"],
            vec!["--rootfs", "/base", "--stats", "--stats-json", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--report",
                "/tmp/a.json",
                "--report",
                "/tmp/b.json",
                "--check",
            ],
            vec!["--recover", "--workdir", "/workspace"],
            vec!["--recover", "--env", "FOO=bar"],
            vec!["--recover", "--stats-json"],
            vec!["--recover", "--report", "/tmp/a.json"],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn parses_sessions_readonly_allow_cmd_and_eval_options() {
        let Action::Session(sess) = parse(&[
            "session",
            "--rootfs",
            "/base",
            "--idle-timeout-ms",
            "5000",
            "--readonly",
            "/workspace/tests",
            "--allow-cmd",
            "/bin/echo",
            "--eval-cmd",
            "/bin/sh",
            "--eval-arg",
            "-c",
            "--eval-arg",
            "exit 0",
            "--eval-mode",
            "each",
            "--eval-sandbox",
            "fresh",
            "--eval-input",
            "/host/hidden:/tests",
            "--eval-path",
            "/workspace/src",
            "--eval-timeout-ms",
            "2500",
        ])
        .unwrap()
        else {
            panic!("expected Session");
        };
        assert_eq!(sess.idle_timeout, Duration::from_millis(5000));
        assert_eq!(sess.readonly, vec![PathBuf::from("/workspace/tests")]);
        assert_eq!(sess.allow_cmd, vec![PathBuf::from("/bin/echo")]);
        let ev = sess.eval.unwrap();
        assert_eq!(ev.cmd, PathBuf::from("/bin/sh"));
        assert_eq!(ev.args, vec![OsString::from("-c"), OsString::from("exit 0")]);
        assert_eq!(ev.mode, EvalMode::Each);
        assert_eq!(ev.sandbox, EvalSandbox::Fresh);
        assert_eq!(ev.paths, vec![PathBuf::from("/workspace/src")]);
        assert_eq!(ev.timeout, Duration::from_millis(2500));

        let Action::Start { id, config } = parse(&[
            "start",
            "--id",
            "bench_1",
            "--rootfs",
            "/base",
            "--eval-cmd",
            "/bin/true",
            "--eval-sandbox",
            "same",
        ])
        .unwrap()
        else {
            panic!("expected Start");
        };
        assert_eq!(id, "bench_1");
        assert_eq!(config.eval.unwrap().sandbox, EvalSandbox::Same);

        let Action::Exec(exec) = parse(&[
            "exec",
            "bench_1",
            "--workdir",
            "/workspace",
            "--env",
            "A=1",
            "--timeout-ms",
            "1200",
            "--json",
            "--",
            "/bin/echo",
            "hi",
        ])
        .unwrap()
        else {
            panic!("expected Exec");
        };
        assert_eq!(exec.id, "bench_1");
        assert_eq!(exec.workdir, Some(PathBuf::from("/workspace")));
        assert_eq!(exec.timeout, Duration::from_millis(1200));
        assert!(exec.json);
        assert_eq!(exec.command, vec![OsString::from("/bin/echo"), OsString::from("hi")]);

        assert_eq!(
            parse(&["stop", "bench_1", "--json"]).unwrap(),
            Action::Stop {
                id: "bench_1".into(),
                state_dir: None,
                json: true,
            }
        );

        // One-shot --allow-cmd rejects disallowed command at parse time.
        assert!(parse(&[
            "--rootfs",
            "/base",
            "--allow-cmd",
            "/bin/echo",
            "--",
            "/bin/sh",
            "-c",
            "id"
        ])
        .is_err());
        assert!(parse(&[
            "--rootfs",
            "/base",
            "--allow-cmd",
            "/bin/echo",
            "--",
            "/bin/echo",
            "ok"
        ])
        .is_ok());

        for bad in [
            vec!["start", "--rootfs", "/base"],
            vec!["start", "--id", "../bad", "--rootfs", "/base"],
            vec!["start", "--id", "bad/id", "--rootfs", "/base"],
            vec!["session", "--rootfs", "/base", "--", "/bin/true"],
            vec!["session", "--rootfs", "/base", "--check"],
            vec!["exec", "bench_1"],
            vec!["exec", "bench_1", "--"],
            vec!["stop"],
            vec!["--rootfs", "/base", "--readonly", "/", "--check"],
            vec!["--rootfs", "/base", "--readonly", "/proc/1", "--check"],
            vec!["--rootfs", "/base", "--allow-cmd", "relative", "--check"],
            vec!["--rootfs", "/base", "--eval-mode", "each", "--check"],
            vec![
                "--rootfs",
                "/base",
                "--eval-cmd",
                "/bin/true",
                "--eval-sandbox",
                "same",
                "--check",
            ],
            vec![
                "session",
                "--rootfs",
                "/base",
                "--eval-cmd",
                "/bin/true",
                "--eval-sandbox",
                "same",
                "--eval-input",
                "/host/a:/tests",
            ],
            vec!["--rootfs", "/base", "--idle-timeout-ms", "1000", "--check"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }
}
