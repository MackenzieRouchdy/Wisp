//! Zero-dependency structured JSON run summary for `--stats-json` and `--report`.
use crate::{
    artifacts::{ExportStats, PreparedExport},
    cgroup::CgroupStats,
    cli::Transfer,
    eval::EvalResult,
    linux as sys,
    proxy::NetworkStats,
    session::CommandAudit,
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    io::{self, Write},
    os::fd::AsFd,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone)]
pub struct PreparedReport {
    parent: PathBuf,
    name: OsString,
    full_path: PathBuf,
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

pub fn validate_path(
    path: &Path,
    rootfs: &Path,
    inputs: &[Transfer],
    exports: &[PreparedExport],
) -> Result<PreparedReport, String> {
    let name = path
        .file_name()
        .ok_or_else(|| format!("invalid --report path {}", path.display()))?;
    if name == "." || name == ".." {
        return Err(format!("invalid --report path {}", path.display()));
    }
    let raw_parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(raw_parent)
        .map_err(|e| format!("cannot resolve --report parent {}: {e}", raw_parent.display()))?;
    if !parent.is_dir() {
        return Err(format!(
            "--report parent {} must be a directory",
            parent.display()
        ));
    }
    let full_path = parent.join(name);
    if paths_overlap(&full_path, rootfs) {
        return Err(format!(
            "--report path {} cannot overlap --rootfs",
            full_path.display()
        ));
    }
    for input in inputs {
        if let Ok(resolved) = fs::canonicalize(&input.host) {
            if paths_overlap(&full_path, &resolved) {
                return Err(format!(
                    "--report path {} cannot overlap --input source {}",
                    full_path.display(),
                    resolved.display()
                ));
            }
        }
    }
    for export in exports {
        if paths_overlap(&full_path, &export.dest) {
            return Err(format!(
                "--report path {} cannot overlap --export destination {}",
                full_path.display(),
                export.dest.display()
            ));
        }
    }
    match fs::symlink_metadata(&full_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "cannot inspect --report path {}: {err}",
                full_path.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "--report path {} must not be a symlink",
                    full_path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "--report path {} must be a regular file",
                    full_path.display()
                ));
            }
        }
    }
    Ok(PreparedReport {
        parent,
        name: name.to_os_string(),
        full_path,
    })
}

impl PreparedReport {
    pub fn write(&self, json_line: &str) -> Result<(), String> {
        let parent_fd = sys::openat_fd(
            None,
            self.parent.as_os_str(),
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
            0,
        )
        .map_err(|e| format!("open --report parent {}: {e}", self.parent.display()))?;
        let file_fd = sys::openat_fd(
            Some(parent_fd.as_fd()),
            &self.name,
            sys::O_WRONLY | sys::O_CREAT | sys::O_TRUNC | sys::O_NOFOLLOW,
            0o600,
        )
        .map_err(|e| format!("open --report file {}: {e}", self.full_path.display()))?;
        let mut file = File::from(file_fd);
        if !file
            .metadata()
            .map_err(|e| format!("stat --report file {}: {e}", self.full_path.display()))?
            .is_file()
        {
            return Err(format!(
                "--report path {} is not a regular file",
                self.full_path.display()
            ));
        }
        file.write_all(json_line.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.flush())
            .map_err(|e| format!("write --report file {}: {e}", self.full_path.display()))
    }
}

#[derive(Debug, Clone)]
pub struct RunReport<'a> {
    pub run_id: &'a str,
    pub status: &'a str,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub oom_killed: bool,
    pub wall_ms: f64,
    pub error: Option<&'a str>,
    pub cgroup: Option<&'a CgroupStats>,
    pub exports: ExportStats,
    pub rootfs_export: Option<&'a crate::rootfs_export::RootfsExportStats>,
    pub network_mode: &'a str,
    pub network: NetworkStats,
    pub commands: Option<&'a [CommandAudit]>,
    pub eval: Option<&'a EvalResult>,
}

pub fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_u64_map(out: &mut String, map: &BTreeMap<String, u64>) {
    use std::fmt::Write;
    out.push('{');
    for (idx, (key, val)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, key);
        let _ = write!(out, ":{val}");
    }
    out.push('}');
}

impl RunReport<'_> {
    pub fn to_json(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(512);
        // A session summary is the run report of a session: it lists its commands.
        let kind = if self.commands.is_some() { "session" } else { "run" };
        let _ = write!(out, "{{\"schema\":{},\"kind\":\"{kind}\",\"run_id\":", crate::protocol::REPORT);
        push_json_str(&mut out, self.run_id);
        out.push_str(",\"status\":");
        push_json_str(&mut out, self.status);
        let _ = write!(out, ",\"exit_code\":{}", self.exit_code);
        match self.signal {
            Some(sig) => {
                let _ = write!(out, ",\"signal\":{sig}");
            }
            None => out.push_str(",\"signal\":null"),
        }
        let _ = write!(
            out,
            ",\"timed_out\":{},\"oom_killed\":{},\"wall_ms\":{:.3}",
            self.timed_out,
            self.oom_killed,
            if self.wall_ms.is_finite() && self.wall_ms >= 0.0 {
                self.wall_ms
            } else {
                0.0
            }
        );
        match self.error {
            Some(err) => {
                out.push_str(",\"error\":");
                push_json_str(&mut out, err);
            }
            None => out.push_str(",\"error\":null"),
        }
        match self.cgroup {
            Some(cg) => {
                let _ = write!(
                    out,
                    ",\"cgroup\":{{\"memory_peak_bytes\":{},\"memory_events\":",
                    cg.memory_peak_bytes
                );
                push_u64_map(&mut out, &cg.memory_events);
                out.push_str(",\"pids_events\":");
                push_u64_map(&mut out, &cg.pids_events);
                out.push_str(",\"cpu_stat\":");
                push_u64_map(&mut out, &cg.cpu_stat);
                out.push('}');
            }
            None => out.push_str(",\"cgroup\":null"),
        }
        let _ = write!(
            out,
            ",\"exports\":{{\"entries\":{},\"bytes\":{}}},\"network\":{{\"mode\":",
            self.exports.entries, self.exports.bytes
        );
        push_json_str(&mut out, self.network_mode);
        let _ = write!(
            out,
            ",\"connections_allowed\":{},\"connections_denied\":{},\"bytes_sent\":{},\"bytes_received\":{}}}",
            self.network.connections_allowed,
            self.network.connections_denied,
            self.network.bytes_sent,
            self.network.bytes_received
        );
        if let Some(rootfs) = self.rootfs_export {
            out.push_str(",\"rootfs_export\":");
            rootfs.push_json(&mut out);
        }
        if let Some(cmds) = self.commands {
            out.push_str(",\"commands\":[");
            for (i, c) in cmds.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                c.push_json(&mut out);
            }
            out.push(']');
        }
        if let Some(ev) = self.eval {
            out.push_str(",\"eval\":");
            ev.push_json(&mut out);
        }
        out.push('}');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::symlink,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn golden(name: &str) -> &'static str {
        match name {
            "run" => include_str!("../protocol/examples/run-report.json"),
            "session" => include_str!("../protocol/examples/session-summary.json"),
            _ => unreachable!(),
        }
        .trim_end()
    }

    fn quiet_network() -> NetworkStats {
        NetworkStats { connections_allowed: 0, connections_denied: 0, bytes_sent: 0, bytes_received: 0 }
    }

    #[test]
    fn run_report_matches_the_documented_example() {
        let map = |pairs: &[(&str, u64)]| pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect();
        let cg = CgroupStats {
            memory_peak_bytes: 3_145_728,
            memory_events: map(&[("high", 0), ("max", 0), ("oom", 0), ("oom_kill", 0)]),
            pids_events: map(&[("max", 0)]),
            cpu_stat: map(&[("usage_usec", 8100), ("user_usec", 5200), ("system_usec", 2900)]),
            raw_text: String::new(),
        };
        let json = RunReport {
            run_id: "wisp-4242-1766500000000000000",
            status: "exited",
            exit_code: 0,
            signal: None,
            timed_out: false,
            oom_killed: false,
            wall_ms: 41.25,
            error: None,
            cgroup: Some(&cg),
            exports: ExportStats { entries: 1, bytes: 12 },
            rootfs_export: None,
            network_mode: "deny",
            network: quiet_network(),
            commands: None,
            eval: None,
        }
        .to_json();
        assert_eq!(json, golden("run"));
    }

    #[test]
    fn session_summary_matches_the_documented_example() {
        let command = |cmd: &[&str], status: &str, exit_code, wall_ms| CommandAudit {
            cmd: cmd.iter().map(|s| (*s).to_owned()).collect(),
            workdir: "/workspace".into(),
            status: status.into(),
            exit_code,
            signal: None,
            timed_out: false,
            wall_ms,
            eval: None,
        };
        let commands = [
            command(&["/bin/sh", "-c", "echo hi"], "exited", 0, 3.5),
            command(&["/usr/bin/curl", "https://example.com"], "denied", 126, 0.1),
        ];
        let eval = EvalResult {
            status: "exited".into(),
            exit_code: 0,
            signal: None,
            timed_out: false,
            wall_ms: 120.0,
            stdout: "5 passed\n".into(),
            stderr: String::new(),
            error: None,
        };
        let json = RunReport {
            run_id: "wisp-4243-1766500000000000000",
            status: "exited",
            exit_code: 0,
            signal: None,
            timed_out: false,
            oom_killed: false,
            wall_ms: 950.0,
            error: None,
            cgroup: None,
            exports: ExportStats::default(),
            rootfs_export: None,
            network_mode: "deny",
            network: quiet_network(),
            commands: Some(&commands),
            eval: Some(&eval),
        }
        .to_json();
        assert_eq!(json, golden("session"));
    }

    #[test]
    fn formats_valid_escaped_json_report() {
        let mut memory_events = BTreeMap::new();
        memory_events.insert("oom_kill".into(), 1);
        let mut pids_events = BTreeMap::new();
        pids_events.insert("max".into(), 0);
        let mut cpu_stat = BTreeMap::new();
        cpu_stat.insert("usage_usec".into(), 1234);
        let cg = CgroupStats {
            memory_peak_bytes: 4096,
            memory_events,
            pids_events,
            cpu_stat,
            raw_text: String::new(),
        };
        let rep = RunReport {
            run_id: "wisp-1-2",
            status: "oom",
            exit_code: 137,
            signal: Some(9),
            timed_out: false,
            oom_killed: true,
            wall_ms: 12.5,
            error: Some("quote \" and \\ and \nline\x01"),
            cgroup: Some(&cg),
            exports: ExportStats { entries: 2, bytes: 512 },
            rootfs_export: None,
            network_mode: "proxy",
            network: NetworkStats {
                connections_allowed: 3,
                connections_denied: 1,
                bytes_sent: 120,
                bytes_received: 450,
            },
            commands: None,
            eval: None,
        };
        let json = rep.to_json();
        assert_eq!(
            json,
            "{\"schema\":1,\"kind\":\"run\",\"run_id\":\"wisp-1-2\",\"status\":\"oom\",\"exit_code\":137,\"signal\":9,\"timed_out\":false,\"oom_killed\":true,\"wall_ms\":12.500,\"error\":\"quote \\\" and \\\\ and \\nline\\u0001\",\"cgroup\":{\"memory_peak_bytes\":4096,\"memory_events\":{\"oom_kill\":1},\"pids_events\":{\"max\":0},\"cpu_stat\":{\"usage_usec\":1234}},\"exports\":{\"entries\":2,\"bytes\":512},\"network\":{\"mode\":\"proxy\",\"connections_allowed\":3,\"connections_denied\":1,\"bytes_sent\":120,\"bytes_received\":450}}"
        );
    }

    #[test]
    fn validates_report_path_and_refuses_symlinks_and_overlaps() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = PathBuf::from(format!("/tmp/wisp-report-test-{}-{nonce}", std::process::id()));
        fs::create_dir_all(tmp.join("rootfs")).unwrap();
        let rootfs = fs::canonicalize(tmp.join("rootfs")).unwrap();

        let target = tmp.join("victim.txt");
        fs::write(&target, "keep").unwrap();
        let link = tmp.join("link.json");
        symlink(&target, &link).unwrap();

        assert!(validate_path(&link, &rootfs, &[], &[]).is_err());
        assert!(validate_path(&rootfs.join("rep.json"), &rootfs, &[], &[]).is_err());
        assert!(validate_path(&tmp, &rootfs, &[], &[]).is_err());

        let good = tmp.join("ok.json");
        let prep = validate_path(&good, &rootfs, &[], &[]).unwrap();
        prep.write("{\"schema\":1}").unwrap();
        assert_eq!(fs::read_to_string(&good).unwrap(), "{\"schema\":1}\n");
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

        let _ = fs::remove_dir_all(&tmp);
    }
}
