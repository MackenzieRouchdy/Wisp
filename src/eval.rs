//! Authoritative evaluator runner for `--eval-cmd` (`--eval-mode end|each`,
//! `--eval-sandbox fresh|same`).
use crate::{
    artifacts,
    cli::{EvalConfig, ExportLimits, Limits, Transfer},
    report, state,
};
use std::{
    fs,
    os::{
        fd::BorrowedFd,
        unix::{fs::DirBuilderExt, process::ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::Command,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const MAX_EVAL_CAPTURE: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct EvalResult {
    pub status: String,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub wall_ms: f64,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
}

impl EvalResult {
    pub fn error(message: String, wall_ms: f64) -> Self {
        Self {
            status: "error".into(),
            exit_code: 125,
            signal: None,
            timed_out: false,
            wall_ms,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(message),
        }
    }

    pub fn push_json(&self, out: &mut String) {
        use std::fmt::Write;
        out.push_str("{\"status\":");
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
            ",\"timed_out\":{},\"wall_ms\":{:.3},\"stdout\":",
            self.timed_out,
            if self.wall_ms.is_finite() && self.wall_ms >= 0.0 {
                self.wall_ms
            } else {
                0.0
            }
        );
        report::push_json_str(out, &self.stdout);
        out.push_str(",\"stderr\":");
        report::push_json_str(out, &self.stderr);
        match &self.error {
            Some(err) => {
                out.push_str(",\"error\":");
                report::push_json_str(out, err);
            }
            None => out.push_str(",\"error\":null"),
        }
        out.push('}');
    }
}

struct TempEvalDir(PathBuf);

impl Drop for TempEvalDir {
    fn drop(&mut self) {
        let _ = state::restore_and_remove_run_dir(&self.0);
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn copy_merge(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("inspect evaluator staging source {}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)
            .map_err(|e| format!("read symlink {}: {e}", src.display()))?;
        let _ = fs::remove_file(dst);
        std::os::unix::fs::symlink(&target, dst)
            .map_err(|e| format!("copy symlink {} -> {}: {e}", src.display(), dst.display()))?;
        return Ok(());
    }
    if meta.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create parent {}: {e}", parent.display()))?;
        }
        let _ = fs::remove_file(dst);
        fs::copy(src, dst)
            .map_err(|e| format!("copy file {} -> {}: {e}", src.display(), dst.display()))?;
        let _ = fs::set_permissions(dst, meta.permissions());
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)
            .map_err(|e| format!("create dir {}: {e}", dst.display()))?;
        for entry in fs::read_dir(src)
            .map_err(|e| format!("read dir {}: {e}", src.display()))?
        {
            let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
            copy_merge(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    Err(format!(
        "unsupported file type in evaluator staging: {}",
        src.display()
    ))
}

fn truncate_utf8(bytes: &[u8], max_bytes: usize) -> String {
    let slice = if bytes.len() > max_bytes {
        &bytes[..max_bytes]
    } else {
        bytes
    };
    String::from_utf8_lossy(slice).into_owned()
}

/// Run the configured evaluator in a **fresh, isolated `--net deny` sandbox**
/// by spawning our own `wisp` binary (100% fork-safe even while a proxy thread
/// is running). Stages:
/// 1. Original `--input` files under each `--eval-path` (untouched baseline)
/// 2. Candidate edits exported from `upper_fd` for each `--eval-path`
/// 3. Hidden `--eval-input` files layered last so candidate edits cannot tamper
///    with hidden tests.
#[allow(clippy::too_many_arguments)]
pub fn run_fresh_eval(
    eval: &EvalConfig,
    rootfs: &Path,
    cgroup_parent: &Path,
    state_dir: Option<&Path>,
    limits: &Limits,
    orig_inputs: &[Transfer],
    orig_inputs_dir: Option<&Path>,
    upper_fd: Option<BorrowedFd<'_>>,
    export_limits: &ExportLimits,
) -> EvalResult {
    let started = Instant::now();
    match run_fresh_eval_inner(
        eval,
        rootfs,
        cgroup_parent,
        state_dir,
        limits,
        orig_inputs,
        orig_inputs_dir,
        upper_fd,
        export_limits,
        started,
    ) {
        Ok(res) => res,
        Err(err) => EvalResult::error(err, started.elapsed().as_secs_f64() * 1000.0),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_fresh_eval_inner(
    eval: &EvalConfig,
    rootfs: &Path,
    cgroup_parent: &Path,
    state_dir: Option<&Path>,
    limits: &Limits,
    orig_inputs: &[Transfer],
    orig_inputs_dir: Option<&Path>,
    upper_fd: Option<BorrowedFd<'_>>,
    export_limits: &ExportLimits,
    started: Instant,
) -> Result<EvalResult, String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock error: {e}"))?
        .as_nanos();
    let stage_root = PathBuf::from(format!("/tmp/wisp-eval-{}-{nonce}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage_root)
        .map_err(|e| format!("create evaluator staging dir: {e}"))?;
    let _guard = TempEvalDir(stage_root.clone());

    let mut staged_inputs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut covered_eval_inputs = vec![false; eval.inputs.len()];

    for (idx, eval_path) in eval.paths.iter().enumerate() {
        let rel = eval_path.strip_prefix("/").unwrap_or(eval_path);
        let merged_cand = stage_root.join(format!("cand-{idx}"));
        let mut has_content = false;

        // 1. Untouched baseline files from original `--input` staging dir (if any).
        if let Some(orig_dir) = orig_inputs_dir {
            let baseline_src = orig_dir.join(rel);
            if fs::symlink_metadata(&baseline_src).is_ok() {
                copy_merge(&baseline_src, &merged_cand)?;
                has_content = true;
            }
        }

        // 2. Candidate edits exported safely from the session's pinned `upper_fd`.
        if let Some(fd) = upper_fd {
            let exp_dest = stage_root.join(format!("exp-{idx}"));
            let transfer = Transfer {
                host: exp_dest.clone(),
                sandbox: eval_path.clone(),
            };
            let prepared = artifacts::validate_exports(&[transfer], &[], rootfs)?;
            artifacts::export_all(
                &prepared,
                fd,
                rootfs,
                orig_inputs_dir,
                export_limits,
                true,
            )?;
            if fs::symlink_metadata(&exp_dest).is_ok() {
                copy_merge(&exp_dest, &merged_cand)?;
                has_content = true;
            }
        }

        // 3. Any `--eval-input` targeting inside `eval_path` overwrites candidate
        //    files so hidden tests always win.
        for (ei, einp) in eval.inputs.iter().enumerate() {
            if einp.sandbox == *eval_path || einp.sandbox.starts_with(eval_path) {
                let sub = einp.sandbox.strip_prefix(eval_path).unwrap_or(Path::new(""));
                let dst = if sub.as_os_str().is_empty() {
                    merged_cand.clone()
                } else {
                    merged_cand.join(sub)
                };
                copy_merge(&einp.host, &dst)?;
                covered_eval_inputs[ei] = true;
                has_content = true;
            }
        }

        if has_content {
            staged_inputs.push((merged_cand, eval_path.clone()));
        }
    }

    // Add original `--input`s outside `eval.paths` and `eval.inputs`.
    for orig in orig_inputs {
        let overlaps_eval_path = eval
            .paths
            .iter()
            .any(|p| paths_overlap(&orig.sandbox, p));
        let overlaps_eval_input = eval
            .inputs
            .iter()
            .any(|e| paths_overlap(&orig.sandbox, &e.sandbox));
        if !overlaps_eval_path && !overlaps_eval_input {
            staged_inputs.push((orig.host.clone(), orig.sandbox.clone()));
        }
    }

    // Add remaining `--eval-input`s outside `eval.paths`.
    for (ei, einp) in eval.inputs.iter().enumerate() {
        if !covered_eval_inputs[ei] {
            staged_inputs.push((einp.host.clone(), einp.sandbox.clone()));
        }
    }

    let exe = std::env::current_exe()
        .map_err(|e| format!("resolve current wisp binary for evaluator: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg("--rootfs")
        .arg(rootfs)
        .arg("--cgroup-parent")
        .arg(cgroup_parent)
        .arg("--memory")
        .arg(limits.memory.to_string())
        .arg("--swap")
        .arg(limits.swap.to_string())
        .arg("--disk")
        .arg(limits.disk.to_string())
        .arg("--disk-inodes")
        .arg(limits.disk_inodes.to_string())
        .arg("--pids")
        .arg(limits.pids.to_string())
        .arg("--cpu-percent")
        .arg(limits.cpu_percent.to_string())
        .arg("--timeout-ms")
        .arg(eval.timeout.as_millis().max(1).to_string())
        .arg("--net")
        .arg("deny")
        .arg("--workdir")
        .arg(&eval.workdir);
    if let Some(sd) = state_dir {
        cmd.arg("--state-dir").arg(sd);
    }
    for (host, sandbox) in &staged_inputs {
        let mut pair = host.as_os_str().to_os_string();
        pair.push(":");
        pair.push(sandbox.as_os_str());
        cmd.arg("--input").arg(pair);
    }
    cmd.arg("--").arg(&eval.cmd).args(&eval.args);

    let output = cmd
        .output()
        .map_err(|e| format!("spawn fresh evaluator sandbox: {e}"))?;
    let wall_ms = started.elapsed().as_secs_f64() * 1000.0;
    let status = output.status;
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    let timed_out = code == 124;
    let status_str = if timed_out {
        "timeout"
    } else if status.signal().is_some() {
        "signaled"
    } else if code == 125 {
        "error"
    } else {
        "exited"
    };

    Ok(EvalResult {
        status: status_str.into(),
        exit_code: code,
        signal: status.signal(),
        timed_out,
        wall_ms,
        stdout: truncate_utf8(&output.stdout, MAX_EVAL_CAPTURE),
        stderr: truncate_utf8(&output.stderr, MAX_EVAL_CAPTURE),
        error: if code == 125 {
            Some(truncate_utf8(&output.stderr, 4096).trim().to_owned())
        } else {
            None
        },
    })
}
