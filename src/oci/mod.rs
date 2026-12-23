//! `wisp import`: turn an OCI image already on disk into a plain rootfs
//! folder that `--rootfs` can use, plus a small `wisp-image.json` that
//! `--image-config` reads for the image's default environment, working
//! directory and command. There is no registry client: fetch images with
//! `skopeo`, `crane`, `docker save` or `podman save` first.
//!
//! The output directory holds `rootfs/` and `wisp-image.json`. It is built
//! under a private staging name and renamed into place, so a failed import
//! leaves nothing behind. Importing the same image (same config digest) to
//! the same directory again does nothing.
mod inflate;
mod layout;
mod sandbox;
mod sha256;
mod tar;
mod unpack;

pub use sandbox::{SandboxOptions, default_timeout_ms as sandbox_default_timeout_ms, sandboxed_main};

use crate::{
    cli::{EnvVar, ExportLimits},
    fsops, json,
    linux as sys,
    report::push_json_str,
};
use layout::{Compression, Digest, LayerRef, Plan, Source};
use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const IMAGE_CONFIG: &str = "wisp-image.json";
const ROOTFS: &str = "rootfs";
const SCHEMA: i64 = crate::protocol::IMAGE_CONFIG as i64;
const MAX_IMAGE_CONFIG: u64 = 1024 * 1024;
/// Uncompressed tar bytes allowed per entry beyond its file data: headers,
/// pax records and block padding.
const PER_ENTRY_OVERHEAD: u64 = 4096;
/// Extra uncompressed bytes allowed per layer: end marker and record padding.
const PER_LAYER_OVERHEAD: u64 = 1024 * 1024;
const ZSTD_HINT: &str = "zstd-compressed layers are not supported; convert the image to gzip first, \
for example: skopeo copy --dest-compress-format gzip oci:SRC oci:DEST";

#[derive(Debug, Clone, PartialEq)]
pub struct ImportConfig {
    pub image: PathBuf,
    pub out: PathBuf,
    pub reference: Option<String>,
    pub limits: ExportLimits,
    pub max_image_bytes: u64,
    pub json: bool,
    pub report: Option<PathBuf>,
    /// `--sandbox`: parse and unpack the image inside a Wisp sandbox.
    pub sandbox: Option<SandboxOptions>,
}

pub fn default_max_image_bytes() -> u64 {
    4 * 1024 * 1024 * 1024
}

#[derive(Debug, Clone, Default)]
pub struct ImportSummary {
    pub out: PathBuf,
    pub format: &'static str,
    pub config_digest: String,
    pub manifest_digest: Option<String>,
    pub cached: bool,
    pub layers: usize,
    pub stats: unpack::UnpackStats,
    pub user_ignored: Option<String>,
}

fn push_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn push_opt_list(out: &mut String, items: Option<&[String]>) {
    match items {
        Some(items) => push_str_list(out, items),
        None => out.push_str("null"),
    }
}

impl ImportSummary {
    pub fn rootfs(&self) -> PathBuf {
        self.out.join(ROOTFS)
    }

    pub fn image_config(&self) -> PathBuf {
        self.out.join(IMAGE_CONFIG)
    }

    pub fn to_json(&self, wall_ms: f64) -> String {
        let mut out = format!("{{\"schema\":{},\"kind\":\"import\",\"status\":", crate::protocol::IMPORT);
        push_json_str(&mut out, if self.cached { "cached" } else { "imported" });
        out.push_str(",\"rootfs\":");
        push_json_str(&mut out, &self.rootfs().to_string_lossy());
        out.push_str(",\"image_config\":");
        push_json_str(&mut out, &self.image_config().to_string_lossy());
        out.push_str(",\"format\":");
        push_json_str(&mut out, self.format);
        out.push_str(",\"config_digest\":");
        push_json_str(&mut out, &self.config_digest);
        out.push_str(",\"manifest_digest\":");
        push_opt_str(&mut out, self.manifest_digest.as_deref());
        let s = &self.stats;
        let _ = write!(
            out,
            ",\"cached\":{},\"layers\":{},\"entries\":{},\"bytes\":{},\"dropped\":{{\"count\":{},\"paths\":[",
            self.cached, self.layers, s.entries, s.bytes, s.dropped_count
        );
        for (i, (kind, path)) in s.dropped.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"type\":");
            push_json_str(&mut out, kind);
            out.push_str(",\"path\":");
            push_json_str(&mut out, path);
            out.push('}');
        }
        out.push_str("]},\"user_ignored\":");
        push_opt_str(&mut out, self.user_ignored.as_deref());
        let _ = write!(out, ",\"wall_ms\":{wall_ms:.3}}}");
        out
    }
}

pub fn error_json(err: &str, wall_ms: f64) -> String {
    let mut out = format!("{{\"schema\":{},\"kind\":\"import\",\"status\":\"error\",\"error\":", crate::protocol::IMPORT);
    push_json_str(&mut out, err);
    let _ = write!(out, ",\"wall_ms\":{wall_ms:.3}}}");
    out
}

/// What `--image-config` applies to a run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ImageDefaults {
    pub config_digest: String,
    pub env: Vec<EnvVar>,
    pub working_dir: Option<PathBuf>,
    /// Entrypoint followed by Cmd, as Docker would run them with no arguments.
    pub command: Vec<OsString>,
}

fn image_config_json(plan: &Plan) -> String {
    let m = &plan.meta;
    let mut out = format!("{{\"schema\":{SCHEMA},\"format\":");
    push_json_str(&mut out, plan.format);
    out.push_str(",\"config_digest\":");
    push_json_str(&mut out, &plan.config_digest.full());
    out.push_str(",\"manifest_digest\":");
    push_opt_str(&mut out, plan.manifest_digest.as_ref().map(Digest::full).as_deref());
    out.push_str(",\"architecture\":");
    push_json_str(&mut out, &m.architecture);
    out.push_str(",\"os\":");
    push_json_str(&mut out, &m.os);
    out.push_str(",\"env\":");
    push_str_list(&mut out, &m.env);
    out.push_str(",\"working_dir\":");
    push_opt_str(&mut out, m.working_dir.as_deref());
    out.push_str(",\"entrypoint\":");
    push_opt_list(&mut out, m.entrypoint.as_deref());
    out.push_str(",\"cmd\":");
    push_opt_list(&mut out, m.cmd.as_deref());
    out.push_str(",\"user\":");
    push_opt_str(&mut out, m.user.as_deref());
    out.push_str("}\n");
    out
}

fn read_limited(file: File, limit: u64, what: &str) -> Result<String, String> {
    let mut data = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("read {what}: {e}"))?;
    if data.len() as u64 > limit {
        return Err(format!("{what} is too large"));
    }
    String::from_utf8(data).map_err(|_| format!("{what} is not UTF-8"))
}

fn str_list(doc: &json::JsonVal, key: &str, what: &str) -> Result<Vec<String>, String> {
    match doc.get(key) {
        None | Some(json::JsonVal::Null) => Ok(Vec::new()),
        Some(json::JsonVal::Arr(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| format!("{what}: {key} must hold strings")))
            .collect(),
        Some(_) => Err(format!("{what}: {key} must be a list")),
    }
}

fn check_text(value: &str, what: &str) -> Result<(), String> {
    if value.contains('\0') {
        return Err(format!("{what} contains a NUL byte"));
    }
    Ok(())
}

/// Read a `wisp-image.json` written by `wisp import`.
pub fn load_image_defaults(path: &Path) -> Result<ImageDefaults, String> {
    let what = format!("--image-config {}", path.display());
    let fd = sys::openat_fd(None, path.as_os_str(), sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK, 0)
        .map_err(|e| format!("open {what}: {e}"))?;
    let file = File::from(fd);
    if !file.metadata().map_err(|e| format!("stat {what}: {e}"))?.is_file() {
        return Err(format!("{what} must be a regular file"));
    }
    let doc = json::parse(&read_limited(file, MAX_IMAGE_CONFIG, &what)?).map_err(|e| format!("{what}: {e}"))?;
    if doc.get("schema").and_then(json::JsonVal::as_i64) != Some(SCHEMA) {
        return Err(format!("{what} is not a wisp-image.json (schema {SCHEMA}) written by wisp import"));
    }
    let config_digest = doc
        .get("config_digest")
        .and_then(json::JsonVal::as_str)
        .ok_or_else(|| format!("{what} has no config_digest"))?
        .to_owned();
    let mut env = Vec::new();
    for item in str_list(&doc, "env", &what)? {
        check_text(&item, &what)?;
        // "NAME" without "=" means "inherit from the host" in Docker; Wisp never
        // passes host variables in, so such entries are skipped.
        let Some((key, value)) = item.split_once('=') else {
            continue;
        };
        if key.is_empty() {
            return Err(format!("{what} has an env entry with an empty name"));
        }
        env.push(EnvVar { key: key.into(), value: value.into() });
    }
    let working_dir = match doc.get("working_dir").and_then(json::JsonVal::as_str) {
        None | Some("") => None,
        Some(dir) => {
            check_text(dir, &what)?;
            let path = PathBuf::from(dir);
            if !path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                return Err(format!("{what}: working_dir {dir:?} must be absolute and without .."));
            }
            Some(path)
        }
    };
    let mut command = Vec::new();
    for item in str_list(&doc, "entrypoint", &what)?.into_iter().chain(str_list(&doc, "cmd", &what)?) {
        check_text(&item, &what)?;
        command.push(OsString::from(item));
    }
    Ok(ImageDefaults { config_digest, env, working_dir, command })
}

/// Resolve `--out DIR` to DIR under its canonical parent.
fn resolve_out(out: &Path) -> Result<(PathBuf, PathBuf, OsString), String> {
    let name = out
        .file_name()
        .filter(|n| *n != "." && *n != "..")
        .ok_or_else(|| format!("invalid --out {}", out.display()))?;
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).map_err(|e| format!("cannot resolve --out parent {}: {e}", parent.display()))?;
    if !parent.is_dir() {
        return Err(format!("--out parent {} must be a directory", parent.display()));
    }
    Ok((parent.join(name), parent, name.to_os_string()))
}

pub fn resolve_out_path(out: &Path) -> Result<PathBuf, String> {
    resolve_out(out).map(|(full, _, _)| full)
}

/// `Ok(true)` when `dir` already holds this image; an error when it holds
/// something else.
fn already_imported(parent: &OwnedFd, name: &OsStr, full: &Path, config_digest: &str) -> Result<bool, String> {
    let other = || {
        format!(
            "--out {} already exists and is not an import of this image; choose another --out or remove it",
            full.display()
        )
    };
    let dir = sys::openat_fd(Some(parent.as_fd()), name, sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0)
        .map_err(|_| other())?;
    let fd = sys::openat_fd(Some(dir.as_fd()), OsStr::new(IMAGE_CONFIG), sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK, 0)
        .map_err(|_| other())?;
    let text = read_limited(File::from(fd), MAX_IMAGE_CONFIG, IMAGE_CONFIG).map_err(|_| other())?;
    let doc = json::parse(&text).map_err(|_| other())?;
    let same = doc.get("config_digest").and_then(json::JsonVal::as_str) == Some(config_digest);
    let has_rootfs = sys::openat_fd(Some(dir.as_fd()), OsStr::new(ROOTFS), sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0).is_ok();
    if same && has_rootfs { Ok(true) } else { Err(other()) }
}

/// Fails once more than `remaining` bytes have been read.
struct Limit<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for Limit<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uncompressed layer data exceeds the import limits (--max-rootfs-bytes, --max-rootfs-files)",
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

type Raw<'a> = BufReader<sha256::HashingReader<Box<dyn Read + 'a>>>;

enum Decoded<'a> {
    Gzip(Box<inflate::GzipReader<Raw<'a>>>),
    Plain(Raw<'a>),
}

impl Read for Decoded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Decoded::Gzip(r) => r.read(buf),
            Decoded::Plain(r) => r.read(buf),
        }
    }
}

impl<'a> Decoded<'a> {
    fn into_raw(self) -> Raw<'a> {
        match self {
            Decoded::Gzip(r) => r.into_inner(),
            Decoded::Plain(r) => r,
        }
    }
}

fn check_digest(actual: &str, expected: &Digest, what: &str) -> Result<(), String> {
    if actual != expected.0 {
        return Err(format!("{what} does not match its digest {} (got sha256:{actual})", expected.full()));
    }
    Ok(())
}

fn apply_layer(
    source: &Source,
    layer: &LayerRef,
    number: usize,
    unpacker: &mut unpack::Unpacker,
    budget: &mut u64,
) -> Result<(), String> {
    let what = format!("layer {number} ({})", layer.name);
    let (blob, _) = source.open_blob(&layer.name, layer.size)?;
    let mut raw: Raw<'_> = BufReader::with_capacity(256 * 1024, sha256::HashingReader::new(blob));
    let head = raw.fill_buf().map_err(|e| format!("read {what}: {e}"))?;
    let decoded = if head.starts_with(&[0x1f, 0x8b]) {
        Decoded::Gzip(Box::new(inflate::GzipReader::new(raw)))
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Err(ZSTD_HINT.into());
    } else {
        Decoded::Plain(raw)
    };
    let limited = Limit { inner: decoded, remaining: *budget };
    let diff = sha256::HashingReader::new(limited);
    let mut diff = unpacker.apply_layer(diff).map_err(|e| format!("{what}: {e}"))?;
    // Read the rest of the stream (padding, and the gzip trailer checks).
    io::copy(&mut diff, &mut io::sink()).map_err(|e| format!("read {what}: {e}"))?;
    let (diff_hex, _, limited) = diff.into_parts();
    *budget = limited.remaining;
    let (raw_hex, _, _) = limited.inner.into_raw().into_inner().into_parts();
    if let Some(digest) = &layer.digest {
        check_digest(&raw_hex, digest, &what)?;
    }
    if let Some(diff_id) = &layer.diff_id {
        if diff_id.0 != diff_hex {
            return Err(format!(
                "{what}: uncompressed content does not match the config's diff_id {}",
                diff_id.full()
            ));
        }
    }
    Ok(())
}

fn build(source: &Source, plan: &Plan, rootfs: OwnedFd, limits: &ExportLimits) -> Result<unpack::UnpackStats, String> {
    let mut unpacker = unpack::Unpacker::new(rootfs, limits);
    let mut budget = limits
        .max_bytes
        .saturating_add(limits.max_files.saturating_mul(PER_ENTRY_OVERHEAD))
        .saturating_add(PER_LAYER_OVERHEAD.saturating_mul(plan.layers.len() as u64));
    for (i, layer) in plan.layers.iter().enumerate() {
        apply_layer(source, layer, i + 1, &mut unpacker, &mut budget)?;
    }
    unpacker.finish()
}

fn preverify(source: &Source, plan: &Plan, max_image_bytes: u64) -> Result<(), String> {
    let mut total: u64 = 0;
    for (i, layer) in plan.layers.iter().enumerate() {
        let (blob, size) = source.open_blob(&layer.name, layer.size)?;
        total = total.saturating_add(size);
        if total > max_image_bytes {
            return Err(format!("image layers total more than --max-image-bytes ({max_image_bytes} bytes)"));
        }
        // Check stored digests before any layer byte reaches the unpacker.
        if let Some(digest) = &layer.digest {
            let (hex, _) = sha256::hash_reader(blob).map_err(|e| format!("read layer {}: {e}", i + 1))?;
            check_digest(&hex, digest, &format!("layer {} ({})", i + 1, layer.name))?;
        }
    }
    Ok(())
}

fn summary(full: &Path, plan: &Plan, cached: bool, stats: unpack::UnpackStats) -> ImportSummary {
    ImportSummary {
        out: full.to_path_buf(),
        format: plan.format,
        config_digest: plan.config_digest.full(),
        manifest_digest: plan.manifest_digest.as_ref().map(Digest::full),
        cached,
        layers: plan.layers.len(),
        stats,
        user_ignored: plan.meta.user.clone(),
    }
}

/// Resolve `--out` and `--image` and check that they do not overlap.
fn resolve_paths(config: &ImportConfig) -> Result<(PathBuf, PathBuf, OsString, PathBuf), String> {
    let (full, parent, name) = resolve_out(&config.out)?;
    let image = fs::canonicalize(&config.image)
        .map_err(|e| format!("cannot resolve --image {}: {e}", config.image.display()))?;
    if full == image || full.starts_with(&image) || image.starts_with(&full) {
        return Err("--out cannot overlap --image".into());
    }
    Ok((full, parent, name, image))
}

fn staging_name(name: &OsStr) -> Result<OsString, String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock error: {e}"))?
        .as_nanos();
    let mut staging = OsString::from(".");
    staging.push(name);
    staging.push(format!(".wisp-partial-{}-{nonce}", std::process::id()));
    Ok(staging)
}

pub fn run_import(config: &ImportConfig) -> Result<ImportSummary, String> {
    match &config.sandbox {
        Some(options) => sandbox::run_import_sandboxed(config, options),
        None => run_import_host(config),
    }
}

/// Parse and unpack in this process (the default).
fn run_import_host(config: &ImportConfig) -> Result<ImportSummary, String> {
    let (full, parent, name, image) = resolve_paths(config)?;
    let source = Source::open(&image)?;
    let plan = layout::plan(&source, config.reference.as_deref())?;
    if plan.layers.iter().any(|l| l.compression == Compression::Zstd) {
        return Err(ZSTD_HINT.into());
    }
    let parent_fd = sys::openat_fd(None, parent.as_os_str(), sys::O_RDONLY | sys::O_DIRECTORY, 0)
        .map_err(|e| format!("open --out parent {}: {e}", parent.display()))?;
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspect --out {}: {e}", full.display())),
        Ok(_) => {
            already_imported(&parent_fd, &name, &full, &plan.config_digest.full())?;
            return Ok(summary(&full, &plan, true, Default::default()));
        }
    }
    if let Some(user) = &plan.meta.user {
        eprintln!(
            "wisp: import: the image config sets User {user:?}; Wisp ignores it and runs commands as UID 0 inside the sandbox"
        );
    }
    preverify(&source, &plan, config.max_image_bytes)?;

    let staging = staging_name(&name)?;
    sys::mkdirat_fd(parent_fd.as_fd(), &staging, 0o700)
        .map_err(|e| format!("create staging directory in {}: {e}", parent.display()))?;
    let result = (|| -> Result<unpack::UnpackStats, String> {
        let stage = sys::openat_fd(Some(parent_fd.as_fd()), &staging, sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0)
            .map_err(|e| format!("open staging directory: {e}"))?;
        sys::mkdirat_fd(stage.as_fd(), OsStr::new(ROOTFS), 0o700).map_err(|e| format!("create rootfs directory: {e}"))?;
        let rootfs = sys::openat_fd(Some(stage.as_fd()), OsStr::new(ROOTFS), sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0)
            .map_err(|e| format!("open rootfs directory: {e}"))?;
        let stats = build(&source, &plan, rootfs, &config.limits)?;
        let fd = sys::openat_fd(
            Some(stage.as_fd()),
            OsStr::new(IMAGE_CONFIG),
            sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW,
            0o644,
        )
        .map_err(|e| format!("create {IMAGE_CONFIG}: {e}"))?;
        File::from(fd)
            .write_all(image_config_json(&plan).as_bytes())
            .map_err(|e| format!("write {IMAGE_CONFIG}: {e}"))?;
        sys::fchmod_fd(stage.as_fd(), 0o755).map_err(|e| format!("set mode of output directory: {e}"))?;
        Ok(stats)
    })();
    let outcome = result.and_then(|stats| {
        match sys::rename_noreplace(parent_fd.as_fd(), &staging, parent_fd.as_fd(), &name) {
            Ok(()) => Ok(summary(&full, &plan, false, stats)),
            // Another import finished first: fine if it is the same image.
            Err(e) if e.raw_os_error() == Some(17) => {
                already_imported(&parent_fd, &name, &full, &plan.config_digest.full())?;
                Ok(summary(&full, &plan, true, stats))
            }
            Err(e) => Err(format!("move import into place at {}: {e}", full.display())),
        }
    });
    if outcome.as_ref().map_or(true, |s| s.cached) {
        if let Err(e) = fsops::remove_at(parent_fd.as_fd(), &staging) {
            eprintln!("wisp: import: could not remove partial output {}: {e}", parent.join(&staging).display());
        }
    }
    outcome
}

/// Run `wisp import` and print its result. Returns the process exit code.
pub fn main(config: ImportConfig) -> u8 {
    let started = Instant::now();
    let prepared_report = match config.report.as_deref().map(|path| {
        let out = resolve_out_path(&config.out)?;
        crate::report::validate_path(path, &out, &[], &[])
    }) {
        Some(Err(err)) => {
            eprintln!("wisp: import: {err}");
            return 125;
        }
        Some(Ok(report)) => Some(report),
        None => None,
    };
    let result = run_import(&config);
    let wall_ms = started.elapsed().as_secs_f64() * 1000.0;
    let json_line = match &result {
        Ok(summary) => summary.to_json(wall_ms),
        Err(err) => error_json(err, wall_ms),
    };
    if let Some(report) = &prepared_report {
        if let Err(err) = report.write(&json_line) {
            eprintln!("wisp: import: {err}");
            if result.is_ok() {
                return 125;
            }
        }
    }
    match result {
        Ok(summary) => {
            if config.json {
                println!("{json_line}");
            } else {
                println!(
                    "{} config={} rootfs={} image_config={}",
                    if summary.cached { "cached" } else { "imported" },
                    summary.config_digest,
                    summary.rootfs().display(),
                    summary.image_config().display()
                );
            }
            0
        }
        Err(err) => {
            eprintln!("wisp: import: {err}");
            125
        }
    }
}

#[cfg(test)]
mod tests {
    use super::tar::build::Tar;
    use super::*;
    use crate::cli::{Action, parse_args};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let path = PathBuf::from(format!("/tmp/wisp-import-test-{tag}-{}-{nonce}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let parent = sys::openat_fd(None, OsStr::new("/tmp"), sys::O_RDONLY | sys::O_DIRECTORY, 0).unwrap();
            let _ = fsops::remove_at(parent.as_fd(), self.0.file_name().unwrap());
        }
    }

    fn sha(data: &[u8]) -> String {
        let mut h = sha256::Sha256::default();
        h.update(data);
        sha256::hex(&h.finish())
    }

    /// gzip with stored (uncompressed) deflate blocks: enough to exercise
    /// the gzip path, CRC and size checks without a compressor.
    fn gzip_stored(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[][..]] } else { data.chunks(65_535).collect() };
        for (i, chunk) in chunks.iter().enumerate() {
            out.push(u8::from(i + 1 == chunks.len()));
            out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&inflate::crc32_update(0, data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    struct Layer {
        tar: Vec<u8>,
        gzip: bool,
    }

    fn config_json(diff_ids: &[String], arch: &str, extra: &str) -> String {
        let ids: Vec<String> = diff_ids.iter().map(|d| format!("\"sha256:{d}\"")).collect();
        format!(
            r#"{{"architecture":"{arch}","os":"linux","config":{{"Env":["PATH=/usr/bin:/bin","FROM_IMAGE=1"],"WorkingDir":"/app","Entrypoint":["/bin/sh","-c"],"Cmd":["echo hi"]{extra}}},"rootfs":{{"type":"layers","diff_ids":[{}]}}}}"#,
            ids.join(",")
        )
    }

    fn write_blob(dir: &Path, data: &[u8]) -> String {
        let hex = sha(data);
        fs::create_dir_all(dir.join("blobs/sha256")).unwrap();
        fs::write(dir.join("blobs/sha256").join(&hex), data).unwrap();
        hex
    }

    /// Write one image manifest (layers + config) into an OCI layout; returns
    /// its index descriptor.
    fn add_image(dir: &Path, layers: &[Layer], arch: &str, extra: &str, ref_name: Option<&str>) -> String {
        let mut descs = Vec::new();
        let mut diff_ids = Vec::new();
        for layer in layers {
            diff_ids.push(sha(&layer.tar));
            let (blob, media) = if layer.gzip {
                (gzip_stored(&layer.tar), "application/vnd.oci.image.layer.v1.tar+gzip")
            } else {
                (layer.tar.clone(), "application/vnd.oci.image.layer.v1.tar")
            };
            let hex = write_blob(dir, &blob);
            descs.push(format!(r#"{{"mediaType":"{media}","digest":"sha256:{hex}","size":{}}}"#, blob.len()));
        }
        let config = config_json(&diff_ids, arch, extra);
        let config_hex = write_blob(dir, config.as_bytes());
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{config_hex}","size":{}}},"layers":[{}]}}"#,
            config.len(),
            descs.join(",")
        );
        let manifest_hex = write_blob(dir, manifest.as_bytes());
        let annotations = ref_name
            .map(|r| format!(r#","annotations":{{"org.opencontainers.image.ref.name":"{r}"}}"#))
            .unwrap_or_default();
        format!(
            r#"{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{manifest_hex}","size":{},"platform":{{"os":"linux","architecture":"{arch}"}}{annotations}}}"#,
            manifest.len()
        )
    }

    fn write_index(dir: &Path, manifests: &[String]) {
        fs::write(dir.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        fs::write(dir.join("index.json"), format!(r#"{{"schemaVersion":2,"manifests":[{}]}}"#, manifests.join(","))).unwrap();
    }

    fn base_layers() -> Vec<Layer> {
        let base = Tar::new()
            .dir("bin", 0o755)
            .file("bin/busybox", b"#!busybox", 0o755)
            .link(b'2', "bin/sh", "busybox")
            .dir("etc", 0o755)
            .file("etc/os-release", b"ID=test\n", 0o644)
            .file("etc/motd", b"hello", 0o644)
            .special(b'3', "dev/console")
            .finish();
        let upper = Tar::new().file("etc/.wh.motd", b"", 0o644).dir("app", 0o755).file("app/main", b"run", 0o755).finish();
        vec![Layer { tar: base, gzip: true }, Layer { tar: upper, gzip: false }]
    }

    fn config(image: &Path, out: &Path) -> ImportConfig {
        ImportConfig {
            image: image.to_path_buf(),
            out: out.to_path_buf(),
            reference: None,
            limits: ExportLimits::rootfs_default(),
            max_image_bytes: default_max_image_bytes(),
            json: false,
            report: None,
            sandbox: None,
        }
    }

    fn no_partial(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().contains("wisp-partial"))
    }

    #[test]
    fn import_outputs_match_the_documented_examples() {
        let digest = |c: char| Digest::parse(&format!("sha256:{}", c.to_string().repeat(64))).unwrap();
        let summary = ImportSummary {
            out: PathBuf::from("/srv/images/python"),
            format: "oci",
            config_digest: digest('1').full(),
            manifest_digest: Some(digest('2').full()),
            cached: false,
            layers: 3,
            stats: unpack::UnpackStats {
                entries: 4211,
                bytes: 127_401_984,
                dropped_count: 1,
                dropped: vec![("char device", "/dev/console".into())],
            },
            user_ignored: Some("nobody".into()),
        };
        assert_eq!(summary.to_json(1520.0), include_str!("../../protocol/examples/import-summary.json").trim_end());
        let err = format!("layer 2 (blobs/sha256/{}) does not match its digest", "3".repeat(64));
        assert_eq!(error_json(&err, 12.0), include_str!("../../protocol/examples/import-error.json").trim_end());

        let plan = Plan {
            format: "oci",
            config_digest: digest('1'),
            manifest_digest: Some(digest('2')),
            meta: layout::ImageMeta {
                architecture: "amd64".into(),
                os: "linux".into(),
                env: vec!["PATH=/usr/local/bin:/usr/bin:/bin".into(), "LANG=C.UTF-8".into()],
                working_dir: Some("/app".into()),
                entrypoint: None,
                cmd: Some(vec!["python3".into()]),
                user: Some("nobody".into()),
            },
            layers: Vec::new(),
        };
        assert_eq!(image_config_json(&plan), include_str!("../../protocol/examples/wisp-image.json"));
    }

    #[test]
    fn imports_an_oci_layout_and_reuses_it() {
        let tmp = TempDir::new("oci");
        let image = tmp.0.join("image");
        let desc = add_image(&image, &base_layers(), layout::host_arch(), r#","User":"nobody""#, None);
        write_index(&image, &[desc]);
        let out = tmp.0.join("out");
        let summary = run_import(&config(&image, &out)).unwrap();
        assert!(!summary.cached);
        assert_eq!(summary.layers, 2);
        assert_eq!(summary.user_ignored.as_deref(), Some("nobody"));
        assert_eq!(summary.stats.dropped, vec![("char device", "/dev/console".to_string())]);
        let rootfs = out.join("rootfs");
        assert_eq!(fs::read_to_string(rootfs.join("etc/os-release")).unwrap(), "ID=test\n");
        assert!(!rootfs.join("etc/motd").exists());
        assert_eq!(fs::read_link(rootfs.join("bin/sh")).unwrap(), PathBuf::from("busybox"));
        assert_eq!(fs::read_to_string(rootfs.join("app/main")).unwrap(), "run");
        assert!(rootfs.join("proc").is_dir() && rootfs.join("dev").is_dir());
        assert!(no_partial(&tmp.0));
        let json = summary.to_json(1.0);
        assert!(json.contains("\"status\":\"imported\"") && json.contains("\"user_ignored\":\"nobody\""), "{json}");

        let defaults = load_image_defaults(&out.join(IMAGE_CONFIG)).unwrap();
        assert_eq!(defaults.config_digest, summary.config_digest);
        assert_eq!(defaults.working_dir, Some(PathBuf::from("/app")));
        assert_eq!(defaults.command, ["/bin/sh", "-c", "echo hi"].map(OsString::from));
        assert_eq!(defaults.env[1], EnvVar { key: "FROM_IMAGE".into(), value: "1".into() });

        // The same image again: nothing to do. A different image: refused.
        let again = run_import(&config(&image, &out)).unwrap();
        assert!(again.cached && again.config_digest == summary.config_digest);
        let other = tmp.0.join("other");
        let desc = add_image(&other, &base_layers(), layout::host_arch(), r#","User":"other""#, None);
        write_index(&other, &[desc]);
        let err = run_import(&config(&other, &out)).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert!(run_import(&config(&image, &image.join("inside"))).is_err(), "--out inside --image");
    }

    #[test]
    fn applies_image_defaults_to_runs() {
        let tmp = TempDir::new("defaults");
        let image = tmp.0.join("image");
        write_index(&image, &[add_image(&image, &base_layers(), layout::host_arch(), "", None)]);
        let out = tmp.0.join("out");
        run_import(&config(&image, &out)).unwrap();
        let cfg_path = out.join(IMAGE_CONFIG);
        let cfg = cfg_path.to_str().unwrap();
        let run = |extra: &[&str]| {
            let mut args = vec!["--rootfs", "/r", "--image-config", cfg];
            args.extend_from_slice(extra);
            match parse_args(args.into_iter().map(OsString::from)) {
                Ok(Action::Run(config)) => config,
                other => panic!("{other:?}"),
            }
        };
        let c = run(&[]);
        assert_eq!(c.command, ["/bin/sh", "-c", "echo hi"].map(OsString::from));
        assert_eq!(c.workdir, PathBuf::from("/app"));
        assert_eq!(c.env.len(), 2);
        let c = run(&["--workdir", "/w", "--env", "FROM_IMAGE=mine", "--", "/bin/true"]);
        assert_eq!(c.command, [OsString::from("/bin/true")]);
        assert_eq!(c.workdir, PathBuf::from("/w"));
        assert_eq!(c.env.iter().filter(|v| v.key == "FROM_IMAGE").map(|v| v.value.clone()).collect::<Vec<_>>(), ["mine"]);
        let c = run(&["--check"]);
        assert!(c.check && c.command.is_empty());
        assert!(parse_args(["--rootfs", "/r", "--image-config", "/nonexistent.json"].map(OsString::from)).is_err());
        let bogus = tmp.0.join("bogus.json");
        fs::write(&bogus, r#"{"config_digest":"x"}"#).unwrap();
        assert!(load_image_defaults(&bogus).unwrap_err().contains("schema"));
    }

    #[test]
    fn rejects_tampered_or_unsupported_images_and_leaves_nothing() {
        // A layer blob that no longer matches its digest.
        let tmp = TempDir::new("tamper");
        let image = tmp.0.join("image");
        write_index(&image, &[add_image(&image, &base_layers(), layout::host_arch(), "", None)]);
        let layer_hex = sha(&gzip_stored(&base_layers()[0].tar));
        let blob = image.join("blobs/sha256").join(&layer_hex);
        let mut bytes = fs::read(&blob).unwrap();
        let at = bytes.len() / 2;
        bytes[at] ^= 1;
        fs::write(&blob, bytes).unwrap();
        let err = run_import(&config(&image, &tmp.0.join("out"))).unwrap_err();
        assert!(err.contains("digest"), "{err}");
        assert!(!tmp.0.join("out").exists() && no_partial(&tmp.0));

        // A config whose diff_id does not match the layer content.
        let tmp = TempDir::new("diffid");
        let image = tmp.0.join("image");
        let layer = Tar::new().file("f", b"x", 0o644).finish();
        let layer_blob = write_blob(&image, &layer);
        let config_doc = config_json(&["0".repeat(64)], layout::host_arch(), "");
        let config_hex = write_blob(&image, config_doc.as_bytes());
        let manifest = format!(
            r#"{{"config":{{"digest":"sha256:{config_hex}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:{layer_blob}","size":{}}}]}}"#,
            config_doc.len(),
            layer.len()
        );
        let manifest_hex = write_blob(&image, manifest.as_bytes());
        write_index(&image, &[format!(r#"{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{manifest_hex}","size":{}}}"#, manifest.len())]);
        let err = run_import(&config(&image, &tmp.0.join("out"))).unwrap_err();
        assert!(err.contains("diff_id"), "{err}");
        assert!(!tmp.0.join("out").exists() && no_partial(&tmp.0));

        // zstd layers are refused with the conversion hint; so is another platform.
        let tmp = TempDir::new("zstd");
        let image = tmp.0.join("image");
        let desc = add_image(&image, &base_layers(), layout::host_arch(), "", None);
        let manifest_path = image.join("blobs/sha256").join(&desc[desc.find("sha256:").unwrap() + 7..][..64]);
        let manifest = fs::read_to_string(&manifest_path).unwrap().replace("tar+gzip", "tar+zstd");
        let manifest_hex = write_blob(&image, manifest.as_bytes());
        write_index(&image, &[format!(r#"{{"digest":"sha256:{manifest_hex}","size":{},"mediaType":"application/vnd.oci.image.manifest.v1+json"}}"#, manifest.len())]);
        let err = run_import(&config(&image, &tmp.0.join("out"))).unwrap_err();
        assert!(err.contains("--dest-compress-format gzip"), "{err}");
        let tmp = TempDir::new("arch");
        let image = tmp.0.join("image");
        write_index(&image, &[add_image(&image, &base_layers(), "s390x", "", None)]);
        let err = run_import(&config(&image, &tmp.0.join("out"))).unwrap_err();
        assert!(err.contains("found: linux/s390x"), "{err}");

        // Limits stop an oversized image before anything is kept.
        let tmp = TempDir::new("limits");
        let image = tmp.0.join("image");
        write_index(&image, &[add_image(&image, &base_layers(), layout::host_arch(), "", None)]);
        let mut small = config(&image, &tmp.0.join("out"));
        small.max_image_bytes = 100;
        assert!(run_import(&small).unwrap_err().contains("--max-image-bytes"));
        let mut small = config(&image, &tmp.0.join("out"));
        small.limits.max_files = 3;
        assert!(run_import(&small).unwrap_err().contains("--max-rootfs-files"));
        assert!(!tmp.0.join("out").exists() && no_partial(&tmp.0));
    }

    #[test]
    fn chooses_images_by_platform_and_ref() {
        let tmp = TempDir::new("refs");
        let image = tmp.0.join("image");
        let a = add_image(&image, &base_layers(), layout::host_arch(), r#","Labels":{"n":"a"}"#, Some("a"));
        let b = add_image(&image, &base_layers(), layout::host_arch(), r#","Labels":{"n":"b"}"#, Some("b"));
        let foreign = add_image(&image, &base_layers(), "s390x", "", Some("a"));
        write_index(&image, &[a, b, foreign]);
        let err = run_import(&config(&image, &tmp.0.join("out"))).unwrap_err();
        assert!(err.contains("--ref (a, b)"), "{err}");
        let mut pick = config(&image, &tmp.0.join("out-b"));
        pick.reference = Some("b".into());
        let summary = run_import(&pick).unwrap();
        assert!(!summary.cached);
        let mut missing = config(&image, &tmp.0.join("out-c"));
        missing.reference = Some("c".into());
        assert!(run_import(&missing).unwrap_err().contains("named \"c\""));
    }

    #[test]
    fn imports_docker_save_archives() {
        let tmp = TempDir::new("docker");
        let layers = base_layers();
        let diff_ids: Vec<String> = layers.iter().map(|l| sha(&l.tar)).collect();
        let config_doc = config_json(&diff_ids, layout::host_arch(), "");
        let config_hex = sha(config_doc.as_bytes());
        let manifest = format!(
            r#"[{{"Config":"{config_hex}.json","RepoTags":["test:1"],"Layers":["l1/layer.tar","l2/layer.tar"]}}]"#
        );
        let archive = Tar::new()
            .file("manifest.json", manifest.as_bytes(), 0o644)
            .file(&format!("{config_hex}.json"), config_doc.as_bytes(), 0o644)
            .dir("l1", 0o755)
            .file("l1/layer.tar", &layers[0].tar, 0o644)
            .file("l2/layer.tar", &layers[1].tar, 0o644)
            .finish();
        let path = tmp.0.join("image.tar");
        fs::write(&path, &archive).unwrap();
        let summary = run_import(&config(&path, &tmp.0.join("out"))).unwrap();
        assert_eq!(summary.format, "docker-archive");
        assert_eq!(summary.config_digest, format!("sha256:{config_hex}"));
        assert_eq!(fs::read_to_string(tmp.0.join("out/rootfs/etc/os-release")).unwrap(), "ID=test\n");
        let mut tagged = config(&path, &tmp.0.join("out2"));
        tagged.reference = Some("nope:2".into());
        assert!(run_import(&tagged).is_err());
        // A config that does not match the digest in its own name is refused.
        let forged = Tar::new()
            .file("manifest.json", manifest.as_bytes(), 0o644)
            .file(&format!("{config_hex}.json"), config_doc.replace("/app", "/evil").as_bytes(), 0o644)
            .file("l1/layer.tar", &layers[0].tar, 0o644)
            .file("l2/layer.tar", &layers[1].tar, 0o644)
            .finish();
        fs::write(&path, &forged).unwrap();
        assert!(run_import(&config(&path, &tmp.0.join("out3"))).unwrap_err().contains("digest"));
        fs::write(&path, gzip_stored(&archive)).unwrap();
        assert!(run_import(&config(&path, &tmp.0.join("out4"))).unwrap_err().contains("gunzip"));
    }
}
