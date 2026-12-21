use std::{ffi::OsString, path::PathBuf, time::Duration};

pub const USAGE: &str = "Usage: wisp --rootfs <directory> [options] -- <command> [arguments...]\n\
       wisp --rootfs <directory> [options] --check\n\
\n\
Options (all limits are enforced; unavailable features are errors):\n\
  --cgroup-parent PATH     Delegated cgroup v2 directory (default: current cgroup)\n\
  --memory BYTES           Memory limit; supports KiB, MiB, GiB (default: 512MiB)\n\
  --swap BYTES             Additional swap allowance (default: 0)\n\
  --pids COUNT             Maximum processes/threads, including setup (default: 128)\n\
  --cpu-percent PERCENT    CPU quota; 100 = one CPU (default: 100)\n\
  --timeout-ms MS          Wall-clock limit including setup (default: 30000)\n\
  --writable PATH          Add a writable directory (repeatable; default: /tmp, /workspace)\n\
  --net deny              Isolate networking (default: deny; only supported mode)\n\
  --stats                  Print cgroup usage/events to stderr after exit\n\
  --check                  Exercise limits, filesystem, hardening, and network isolation\n\
  -h, --help               Show this help\n\
Each run uses a disposable overlay over a trusted base rootfs.\n\
Requires Linux, rootless overlayfs, util-linux, and delegated cpu/memory/pids\n\
controllers. No limits are silently disabled. External networking is denied;\n\
capabilities are dropped and no_new_privs, seccomp, Landlock ABI >= 5 are required.\n\
This runtime is experimental; network allowlists and a complete security review are pending.\n\
Exit status: command status, 124 timeout, 125 setup/cleanup error, 128+signal interruption, 2 usage error.";

#[derive(Debug, PartialEq, Clone)]
pub struct Limits {
    pub memory: u64,
    pub swap: u64,
    pub pids: u64,
    pub cpu_percent: u64,
    pub timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { memory: 512 * 1024 * 1024, swap: 0, pids: 128, cpu_percent: 100,
            timeout: Duration::from_secs(30) }
    }
}

#[derive(Debug, PartialEq)]
pub struct Config {
    pub rootfs: PathBuf,
    pub command: Vec<OsString>,
    pub cgroup_parent: Option<PathBuf>,
    pub limits: Limits,
    pub check: bool,
    pub stats: bool,
    pub writable: Vec<PathBuf>,
}

fn number(value: &OsString, flag: &str, allow_zero: bool) -> Result<u64, String> {
    let number = value.to_str().and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| format!("{flag} requires an unsigned integer"))?;
    if number == 0 && !allow_zero { return Err(format!("{flag} must be greater than zero")); }
    Ok(number)
}

fn bytes(value: &OsString, flag: &str, allow_zero: bool) -> Result<u64, String> {
    let text = value.to_str().ok_or_else(|| format!("invalid {flag} value"))?;
    let (digits, multiplier) = [("KiB", 1024_u64), ("MiB", 1024 * 1024), ("GiB", 1024 * 1024 * 1024)]
        .into_iter().find_map(|(suffix, scale)| text.strip_suffix(suffix).map(|n| (n, scale)))
        .unwrap_or((text, 1));
    number(&digits.into(), flag, allow_zero)?.checked_mul(multiplier)
        .ok_or_else(|| format!("{flag} is too large"))
}

pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Option<Config>, String> {
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|arg| arg == "--help" || arg == "-h") {
        args.next();
        return if args.next().is_none() { Ok(None) } else { Err("--help must be used on its own".into()) };
    }
    let mut rootfs = None;
    let mut cgroup_parent = None;
    let mut limits = Limits::default();
    let mut check = false;
    let mut stats = false;
    let mut command = Vec::new();
    let mut writable = vec![PathBuf::from("/tmp"), PathBuf::from("/workspace")];
    let mut seen = std::collections::HashSet::new();
    while let Some(flag) = args.next() {
        if flag == "--" { command.extend(args); break; }
        let flag = flag.to_str().ok_or("option names must be UTF-8")?;
        if flag != "--writable" && !seen.insert(flag.to_owned()) { return Err(format!("duplicate option {flag}")); }
        match flag {
            "--check" => check = true,
            "--stats" => stats = true,
            "--rootfs" | "--cgroup-parent" | "--memory" | "--swap" | "--pids" |
            "--cpu-percent" | "--timeout-ms" | "--writable" | "--net" => {
                let value = args.next().ok_or_else(|| format!("missing value for {flag}"))?;
                if value.is_empty() || value == "--" { return Err(format!("missing value for {flag}")); }
                match flag {
                    "--net" => {
                        if value != "deny" {
                            return Err("--net supports only deny; host networking and allowlists are not implemented".into());
                        }
                    }
                    "--writable" => {
                        let path = PathBuf::from(value);
                        if !path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                            return Err("--writable must be an absolute sandbox path without ..".into());
                        }
                        writable.push(path);
                    }
                    "--rootfs" => rootfs = Some(PathBuf::from(value)),
                    "--cgroup-parent" => cgroup_parent = Some(PathBuf::from(value)),
                    "--memory" => limits.memory = bytes(&value, flag, false)?,
                    "--swap" => limits.swap = bytes(&value, flag, true)?,
                    "--pids" => limits.pids = number(&value, flag, false)?,
                    "--cpu-percent" => {
                        limits.cpu_percent = number(&value, flag, false)?;
                        if limits.cpu_percent > 100_000 { return Err("--cpu-percent must be at most 100000".into()); }
                    }
                    "--timeout-ms" => {
                        let ms = number(&value, flag, false)?;
                        if ms > 86_400_000 { return Err("--timeout-ms must be at most 86400000 (one day)".into()); }
                        limits.timeout = Duration::from_millis(ms);
                    }
                    _ => unreachable!(),
                }
            }
            _ => return Err(format!("unknown option {flag}; command must follow --")),
        }
    }
    let rootfs = rootfs.ok_or("expected --rootfs <directory>")?;
    if check && !command.is_empty() { return Err("--check cannot be combined with a command".into()); }
    if !check && command.first().is_none_or(|arg| arg.is_empty()) {
        return Err("missing command after --".into());
    }
    Ok(Some(Config { rootfs, command, cgroup_parent, limits, check, stats, writable }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(args: &[&str]) -> Result<Option<Config>, String> {
        parse_args(args.iter().map(OsString::from))
    }
    #[test]
    fn parses_limits_and_check() {
        let c = parse(&["--rootfs", "/base", "--memory", "64MiB", "--swap", "1GiB", "--pids", "32",
            "--cpu-percent", "50", "--timeout-ms", "1500", "--cgroup-parent", "/delegated", "--stats", "--check"])
            .unwrap().unwrap();
        assert_eq!(c.limits, Limits { memory: 64*1024*1024, swap: 1024*1024*1024, pids: 32,
            cpu_percent: 50, timeout: Duration::from_millis(1500) });
        assert!(c.check && c.stats);
        assert_eq!(c.cgroup_parent, Some("/delegated".into()));
    }
    #[test]
    fn rejects_invalid_limits() {
        for (flag, value) in [("--memory", "0"), ("--memory", "18446744073709551615GiB"),
            ("--pids", "-1"), ("--pids", "0"), ("--cpu-percent", "0"), ("--cpu-percent", "100001"),
            ("--timeout-ms", "0"), ("--timeout-ms", "86400001"), ("--memory", "1MB")] {
            assert!(parse(&["--rootfs", "/base", flag, value, "--check"]).is_err(), "{flag} {value}");
        }
        assert!(parse(&["--rootfs", "/base", "--memory", "1MiB", "--memory", "2MiB", "--check"]).is_err());
        assert!(parse(&["--rootfs", "/base", "--check", "--", "/bin/true"]).is_err());
    }
    #[test]
    fn writable_paths_are_explicit_absolute_and_repeatable() {
        let config = parse(&["--rootfs", "/base", "--writable", "/etc", "--writable", "/opt", "--check"])
            .unwrap().unwrap();
        assert_eq!(config.writable, vec![PathBuf::from("/tmp"), "/workspace".into(), "/etc".into(), "/opt".into()]);
        for path in ["relative", "/workspace/../etc"] {
            assert!(parse(&["--rootfs", "/base", "--writable", path, "--check"]).is_err());
        }
    }
    #[test]
    fn networking_defaults_to_deny_and_rejects_other_modes() {
        let default = parse(&["--rootfs", "/base", "--check"]).unwrap();
        assert_eq!(default, parse(&["--rootfs", "/base", "--net", "deny", "--check"]).unwrap());
        for mode in ["host", "allow:example.com", "", "none"] {
            assert!(parse(&["--rootfs", "/base", "--net", mode, "--check"]).is_err());
        }
        assert!(parse(&["--rootfs", "/base", "--net", "deny", "--net", "deny", "--check"]).is_err());
    }

}
