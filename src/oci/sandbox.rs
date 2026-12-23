//! `wisp import --sandbox`: the importer runs inside a Wisp sandbox instead of
//! in the host process. Wisp starts itself as an ordinary one-shot sandbox
//! (`--net deny`, cgroup limits, seccomp, Landlock, no capabilities) whose
//! rootfs is an empty directory and whose only input is the image, staged
//! read-only at `/image`. The workload is Wisp's own importer, run in-process
//! by the sandbox's forked workload (`--internal-unpack`), so no binary needs
//! to exist inside the sandbox. It writes `/tmp/out/rootfs`,
//! `/tmp/out/wisp-image.json` and `/tmp/out/result.json`.
//!
//! The host then collects only `/tmp/out` with the `--export-rootfs`
//! sanitizer (no symlink is followed, special files are dropped, set-id bits
//! are stripped, size and entry limits apply) and re-validates the two small
//! JSON files before rewriting `wisp-image.json` itself. In this mode the host
//! never decompresses, untars or parses image content: a bug those parsers
//! have is contained in the sandbox.
use super::{
    IMAGE_CONFIG, ImportConfig, ImportSummary, ROOTFS, ZSTD_HINT, already_imported, build, image_config_json,
    layout::{self, Compression, Digest, ImageMeta, Plan, Source},
    preverify, read_limited, resolve_paths, staging_name, unpack,
};
use crate::{
    fsops, json::{self, JsonVal},
    linux as sys,
};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::DirBuilderExt, process::ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

/// Where the sandboxed importer reads the image and writes its result.
const SANDBOX_IMAGE: &str = "/image";
const SANDBOX_OUT: &str = "/tmp/out";
const RESULT: &str = "result.json";
const MAX_RESULT: u64 = 256 * 1024;
const MAX_TEXT: usize = 64 * 1024;
const MAX_LIST: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SandboxOptions {
    pub cgroup_parent: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    /// Defaults derive from the import limits: the unpacked image lives in the
    /// sandbox's tmpfs, whose pages count against its memory limit.
    pub memory: Option<u64>,
    pub disk: Option<u64>,
    pub timeout_ms: u64,
}

pub fn default_timeout_ms() -> u64 {
    600_000
}

// ---------------------------------------------------------------------------
// Inside the sandbox
// ---------------------------------------------------------------------------

/// Entry point of the sandboxed workload. `args` are the command after `--`:
/// `wisp-unpack MODE IMAGE OUT MAX_BYTES MAX_FILES MAX_IMAGE_BYTES [REF]`,
/// where MODE is `unpack` or `plan` (write only `wisp-image.json`).
pub fn sandboxed_main(args: &[OsString]) -> i32 {
    match sandboxed_inner(args) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("wisp: import: {err}");
            125
        }
    }
}

fn sandboxed_inner(args: &[OsString]) -> Result<(), String> {
    let text = |i: usize| args.get(i).and_then(|a| a.to_str()).ok_or("invalid sandboxed importer arguments");
    let num = |i: usize| text(i)?.parse::<u64>().map_err(|_| "invalid sandboxed importer arguments");
    let mode = text(1)?;
    let image = Path::new(text(2)?);
    let out = Path::new(text(3)?);
    let limits = crate::cli::ExportLimits { max_bytes: num(4)?, max_files: num(5)? };
    let max_image_bytes = num(6)?;
    let reference = args.get(7).map(|r| r.to_str().ok_or("invalid --ref")).transpose()?;
    if !matches!(mode, "unpack" | "plan") {
        return Err("invalid sandboxed importer mode".into());
    }

    let source = Source::open(image)?;
    let plan = layout::plan(&source, reference)?;
    if plan.layers.iter().any(|l| l.compression == Compression::Zstd) {
        return Err(ZSTD_HINT.into());
    }
    fs::DirBuilder::new()
        .mode(0o755)
        .create(out)
        .map_err(|e| format!("create {}: {e}", out.display()))?;
    write_new(&out.join(IMAGE_CONFIG), image_config_json(&plan).as_bytes())?;
    if mode == "plan" {
        return Ok(());
    }
    if let Some(user) = &plan.meta.user {
        eprintln!(
            "wisp: import: the image config sets User {user:?}; Wisp ignores it and runs commands as UID 0 inside the sandbox"
        );
    }
    preverify(&source, &plan, max_image_bytes)?;
    let rootfs_path = out.join(ROOTFS);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&rootfs_path)
        .map_err(|e| format!("create {}: {e}", rootfs_path.display()))?;
    let rootfs = sys::openat_fd(None, rootfs_path.as_os_str(), sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0)
        .map_err(|e| format!("open {}: {e}", rootfs_path.display()))?;
    let stats = build(&source, &plan, rootfs, &limits)?;
    let summary = super::summary(out, &plan, false, stats);
    write_new(&out.join(RESULT), summary.to_json(0.0).as_bytes())
}

fn write_new(path: &Path, data: &[u8]) -> Result<(), String> {
    let fd = sys::openat_fd(None, path.as_os_str(), sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW, 0o644)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    File::from(fd).write_all(data).map_err(|e| format!("write {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// On the host: validate what the sandbox produced
// ---------------------------------------------------------------------------

fn bounded_str(value: &JsonVal, what: &str) -> Result<String, String> {
    let s = value.as_str().ok_or_else(|| format!("{what} must be a string"))?;
    if s.len() > MAX_TEXT || s.contains('\0') {
        return Err(format!("{what} is too long or contains a NUL byte"));
    }
    Ok(s.to_owned())
}

fn opt_str(doc: &JsonVal, key: &str) -> Result<Option<String>, String> {
    match doc.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(v) => bounded_str(v, key).map(Some),
    }
}

fn opt_list(doc: &JsonVal, key: &str) -> Result<Option<Vec<String>>, String> {
    match doc.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Arr(items)) if items.len() <= MAX_LIST => {
            items.iter().map(|v| bounded_str(v, key)).collect::<Result<Vec<_>, _>>().map(Some)
        }
        Some(_) => Err(format!("{key} must be a list of at most {MAX_LIST} strings")),
    }
}

fn format_name(value: Option<&str>) -> Result<&'static str, String> {
    match value {
        Some("oci") => Ok("oci"),
        Some("docker-archive") => Ok("docker-archive"),
        _ => Err("unknown image format".into()),
    }
}

/// Check a `wisp-image.json` the sandbox wrote and rebuild it from the
/// checked values, so no byte of the sandbox's own file is kept.
fn validate_record(text: &str) -> Result<Plan, String> {
    let doc = json::parse(text)?;
    if doc.get("schema").and_then(JsonVal::as_i64) != Some(super::SCHEMA) {
        return Err("wrong schema".into());
    }
    let digest = |key: &str| -> Result<Option<Digest>, String> {
        match doc.get(key) {
            None | Some(JsonVal::Null) => Ok(None),
            Some(v) => Digest::parse(v.as_str().ok_or("digest must be a string")?).map(Some),
        }
    };
    let meta = ImageMeta {
        architecture: opt_str(&doc, "architecture")?.unwrap_or_default(),
        os: opt_str(&doc, "os")?.unwrap_or_default(),
        env: opt_list(&doc, "env")?.unwrap_or_default(),
        working_dir: opt_str(&doc, "working_dir")?,
        entrypoint: opt_list(&doc, "entrypoint")?,
        cmd: opt_list(&doc, "cmd")?,
        user: opt_str(&doc, "user")?,
    };
    if meta.os != "linux" || meta.architecture != layout::host_arch() {
        return Err("image is not for this platform".into());
    }
    Ok(Plan {
        format: format_name(doc.get("format").and_then(JsonVal::as_str))?,
        config_digest: digest("config_digest")?.ok_or("missing config_digest")?,
        manifest_digest: digest("manifest_digest")?,
        meta,
        layers: Vec::new(),
    })
}

fn count(doc: &JsonVal, key: &str) -> Result<u64, String> {
    doc.get(key)
        .and_then(JsonVal::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| format!("{key} must be a non-negative integer"))
}

/// Read the sandbox's unpack statistics. They are reported, never acted on.
fn validate_result(text: &str) -> Result<(usize, unpack::UnpackStats), String> {
    let doc = json::parse(text)?;
    let layers = usize::try_from(count(&doc, "layers")?).map_err(|_| "layers out of range")?;
    let dropped = doc.get("dropped").ok_or("missing dropped")?;
    let mut stats = unpack::UnpackStats {
        entries: count(&doc, "entries")?,
        bytes: count(&doc, "bytes")?,
        dropped_count: count(dropped, "count")?,
        dropped: Vec::new(),
    };
    for item in dropped.get("paths").and_then(JsonVal::as_array).ok_or("missing dropped paths")?.iter().take(100) {
        let kind = match item.get("type").and_then(JsonVal::as_str) {
            Some("char device") => "char device",
            Some("block device") => "block device",
            Some("fifo") => "fifo",
            Some("unsupported entry") => "unsupported entry",
            _ => return Err("unknown dropped entry type".into()),
        };
        let path = bounded_str(item.get("path").ok_or("missing dropped path")?, "dropped path")?;
        stats.dropped.push((kind, path));
    }
    Ok((layers, stats))
}

fn open_in(dir: &OwnedFd, name: &str, flags: i32) -> Result<OwnedFd, String> {
    sys::openat_fd(Some(dir.as_fd()), OsStr::new(name), flags | sys::O_NOFOLLOW, 0)
        .map_err(|e| format!("sandboxed import output has no usable {name}: {e}"))
}

fn read_member(dir: &OwnedFd, name: &str, limit: u64) -> Result<String, String> {
    let file = File::from(open_in(dir, name, sys::O_RDONLY | sys::O_NONBLOCK)?);
    if !file.metadata().map_err(|e| format!("stat {name}: {e}"))?.is_file() {
        return Err(format!("sandboxed import output {name} is not a regular file"));
    }
    read_limited(file, limit, name)
}

/// Check the collected output directory and leave it as `rootfs/` plus a
/// `wisp-image.json` written by the host. Returns the validated record.
fn finish_output(stage: &OwnedFd, with_rootfs: bool) -> Result<(Plan, usize, unpack::UnpackStats), String> {
    let record = validate_record(&read_member(stage, IMAGE_CONFIG, super::MAX_IMAGE_CONFIG)?)
        .map_err(|e| format!("sandboxed import wrote an invalid {IMAGE_CONFIG}: {e}"))?;
    let mut layers = 0;
    let mut stats = unpack::UnpackStats::default();
    if with_rootfs {
        (layers, stats) = validate_result(&read_member(stage, RESULT, MAX_RESULT)?)
            .map_err(|e| format!("sandboxed import wrote an invalid {RESULT}: {e}"))?;
        let rootfs = open_in(stage, ROOTFS, sys::O_RDONLY | sys::O_DIRECTORY)?;
        // Wisp mounts over /proc and /dev, so they must be real directories.
        for name in ["proc", "dev"] {
            fsops::ensure_dir_at(rootfs.as_fd(), OsStr::new(name), 0o755)?;
        }
    }
    // Keep only what Wisp itself wrote and checked.
    let mut names = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(stage)))
        .map_err(|e| format!("read sandboxed import output: {e}"))?
    {
        names.push(entry.map_err(|e| format!("read sandboxed import output: {e}"))?.file_name());
    }
    for name in names {
        if !(with_rootfs && name.as_bytes() == ROOTFS.as_bytes()) {
            fsops::remove_at(stage.as_fd(), &name)?;
        }
    }
    let fd = sys::openat_fd(
        Some(stage.as_fd()),
        OsStr::new(IMAGE_CONFIG),
        sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW,
        0o644,
    )
    .map_err(|e| format!("create {IMAGE_CONFIG}: {e}"))?;
    File::from(fd)
        .write_all(image_config_json(&record).as_bytes())
        .map_err(|e| format!("write {IMAGE_CONFIG}: {e}"))?;
    sys::fchmod_fd(stage.as_fd(), 0o755).map_err(|e| format!("set mode of output directory: {e}"))?;
    Ok((record, layers, stats))
}

// ---------------------------------------------------------------------------
// On the host: run the sandbox
// ---------------------------------------------------------------------------

/// The empty rootfs the sandbox starts from, removed on drop.
struct BaseDir(PathBuf);

impl BaseDir {
    fn create() -> Result<Self, String> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("clock error: {e}"))?
            .as_nanos();
        let path = PathBuf::from(format!("/tmp/wisp-import-root-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("create sandbox rootfs {}: {e}", path.display()))?;
        let base = Self(path);
        for name in ["proc", "dev", "tmp"] {
            fs::DirBuilder::new()
                .mode(0o755)
                .create(base.0.join(name))
                .map_err(|e| format!("prepare sandbox rootfs: {e}"))?;
        }
        Ok(base)
    }
}

impl Drop for BaseDir {
    fn drop(&mut self) {
        if let Ok(tmp) = sys::openat_fd(None, OsStr::new("/tmp"), sys::O_RDONLY | sys::O_DIRECTORY, 0) {
            if let Some(name) = self.0.file_name() {
                let _ = fsops::remove_at(tmp.as_fd(), name);
            }
        }
    }
}

struct Run<'a> {
    config: &'a ImportConfig,
    options: &'a SandboxOptions,
    base: &'a Path,
    image: &'a Path,
}

impl Run<'_> {
    /// Run the importer in a sandbox and collect `/tmp/out` at `dest`.
    fn execute(&self, mode: &str, dest: &Path) -> Result<(), String> {
        let limits = &self.config.limits;
        let disk = self.options.disk.unwrap_or_else(|| limits.max_bytes.saturating_add(64 << 20));
        let memory = self.options.memory.unwrap_or_else(|| disk.saturating_add(512 << 20));
        if self.image.as_os_str().as_bytes().contains(&b':') {
            return Err("--sandbox cannot stage an --image path that contains ':'".into());
        }
        let mut input = self.image.as_os_str().to_os_string();
        input.push(":");
        input.push(SANDBOX_IMAGE);
        let exe = std::env::current_exe().map_err(|e| format!("resolve the wisp binary: {e}"))?;
        let mut cmd = Command::new(exe);
        cmd.arg("--rootfs").arg(self.base);
        if let Some(parent) = &self.options.cgroup_parent {
            cmd.arg("--cgroup-parent").arg(parent);
        }
        if let Some(state) = &self.options.state_dir {
            cmd.arg("--state-dir").arg(state);
        }
        cmd.args(["--memory", &memory.to_string(), "--swap", "0", "--disk", &disk.to_string()])
            .args(["--disk-inodes", &limits.max_files.saturating_add(1024).to_string()])
            .args(["--pids", "16", "--cpu-percent", "100", "--net", "deny"])
            .args(["--timeout-ms", &self.options.timeout_ms.to_string()])
            .arg("--input")
            .arg(input)
            .arg("--export-rootfs")
            .arg(dest)
            .args(["--max-rootfs-bytes", &limits.max_bytes.saturating_add(4 << 20).to_string()])
            .args(["--max-rootfs-files", &limits.max_files.saturating_add(16).to_string()])
            .args(["--internal-unpack", "--internal-export-subtree", SANDBOX_OUT, "--"])
            .args(["wisp-unpack", mode, SANDBOX_IMAGE, SANDBOX_OUT])
            .args([
                limits.max_bytes.to_string(),
                limits.max_files.to_string(),
                self.config.max_image_bytes.to_string(),
            ]);
        if let Some(reference) = &self.config.reference {
            cmd.arg(reference);
        }
        let output = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("start the import sandbox: {e}"))?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let status = output.status;
        if status.success() {
            let _ = io::stderr().write_all(&output.stderr);
            return Ok(());
        }
        // The importer's own error is the last "wisp: import:" line; Wisp's
        // note that the export was skipped after a failure is noise here.
        let lines: Vec<&str> = stderr
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.contains("--export-rootfs skipped"))
            .collect();
        let last = lines
            .iter()
            .rposition(|l| l.starts_with("wisp: import: "))
            .or_else(|| lines.len().checked_sub(1));
        for (i, line) in lines.iter().enumerate() {
            if Some(i) != last {
                eprintln!("{line}");
            }
        }
        let last = last.map_or("", |i| lines[i]);
        let reason = last.strip_prefix("wisp: import: ").or_else(|| last.strip_prefix("wisp: ")).unwrap_or(last);
        if reason.contains("No space left on device") {
            return Err(format!("{reason}: the sandbox scratch disk is full (raise --disk)"));
        }
        Err(if status.code() == Some(124) {
            format!("the import sandbox timed out (raise --timeout-ms): {reason}")
        } else if status.code() == Some(137) || status.signal().is_some() {
            format!("the import sandbox was killed, most likely by its memory limit (raise --memory): {reason}")
        } else if reason.is_empty() {
            format!("the import sandbox failed with {status}")
        } else {
            reason.to_owned()
        })
    }
}

pub fn run_import_sandboxed(config: &ImportConfig, options: &SandboxOptions) -> Result<ImportSummary, String> {
    let (full, parent, name, image) = resolve_paths(config)?;
    let parent_fd = sys::openat_fd(None, parent.as_os_str(), sys::O_RDONLY | sys::O_DIRECTORY, 0)
        .map_err(|e| format!("open --out parent {}: {e}", parent.display()))?;
    let base = BaseDir::create()?;
    let run = Run { config, options, base: &base.0, image: &image };
    let exists = match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("inspect --out {}: {e}", full.display())),
        Ok(_) => true,
    };
    let staging = staging_name(&name)?;
    let result = (|| -> Result<ImportSummary, String> {
        // When --out exists, only read the image's metadata (in the sandbox)
        // to learn whether it already holds this image.
        run.execute(if exists { "plan" } else { "unpack" }, &parent.join(&staging))?;
        let stage = sys::openat_fd(Some(parent_fd.as_fd()), &staging, sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0)
            .map_err(|e| format!("open sandboxed import output: {e}"))?;
        let (record, layers, stats) = finish_output(&stage, !exists)?;
        let digest = record.config_digest.full();
        let summary = |cached: bool, stats: unpack::UnpackStats| ImportSummary {
            out: full.clone(),
            format: record.format,
            config_digest: digest.clone(),
            manifest_digest: record.manifest_digest.as_ref().map(Digest::full),
            cached,
            layers,
            stats,
            user_ignored: record.meta.user.clone(),
        };
        if exists {
            already_imported(&parent_fd, &name, &full, &digest)?;
            return Ok(summary(true, Default::default()));
        }
        match sys::rename_noreplace(parent_fd.as_fd(), &staging, parent_fd.as_fd(), &name) {
            Ok(()) => Ok(summary(false, stats)),
            Err(e) if e.raw_os_error() == Some(17) => {
                already_imported(&parent_fd, &name, &full, &digest)?;
                Ok(summary(true, stats))
            }
            Err(e) => Err(format!("move import into place at {}: {e}", full.display())),
        }
    })();
    // Whatever happened, nothing but a finished import stays behind.
    if fs::symlink_metadata(parent.join(&staging)).is_ok() {
        if let Err(e) = fsops::remove_at(parent_fd.as_fd(), &staging) {
            eprintln!("wisp: import: could not remove partial output {}: {e}", parent.join(&staging).display());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sandbox_records_strictly() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let good = format!(
            r#"{{"schema":1,"format":"oci","config_digest":"{digest}","manifest_digest":null,"architecture":"{}","os":"linux","env":["A=1"],"working_dir":"/w","entrypoint":null,"cmd":["sh"],"user":"x"}}"#,
            layout::host_arch()
        );
        let plan = validate_record(&good).unwrap();
        assert_eq!(plan.config_digest.full(), digest);
        assert_eq!(plan.meta.cmd, Some(vec!["sh".to_string()]));
        // The host rewrites the record from checked values only.
        assert_eq!(validate_record(&image_config_json(&plan)).unwrap().meta, plan.meta);
        for bad in [
            good.replace("\"oci\"", "\"zip\""),
            good.replace(&digest, "sha256:../x"),
            good.replace("\"linux\"", "\"windows\""),
            good.replace("\"schema\":1", "\"schema\":2"),
            good.replace("[\"A=1\"]", "[1]"),
            good.replace("\"/w\"", "\"a\\u0000b\""),
        ] {
            assert!(validate_record(&bad).is_err(), "{bad}");
        }
        let result = r#"{"layers":2,"entries":5,"bytes":10,"dropped":{"count":1,"paths":[{"type":"fifo","path":"/run/f"}]}}"#;
        let (layers, stats) = validate_result(result).unwrap();
        assert_eq!((layers, stats.entries, stats.dropped[0].0), (2, 5, "fifo"));
        assert!(validate_result(&result.replace("fifo", "socket")).is_err());
        assert!(validate_result(&result.replace("\"bytes\":10", "\"bytes\":-1")).is_err());
    }
}
