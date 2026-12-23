//! `--export-rootfs`: after a run, write a new self-contained rootfs folder that
//! holds what the sandbox saw at the end: the base `--rootfs`, then the staged
//! `--input` layer, then the overlay upper layer (the workload's changes).
//!
//! The upper layer is hostile. Every step walks one entry at a time through
//! directory descriptors with `O_NOFOLLOW`, symlinks are recreated verbatim and
//! never followed, special files are dropped (and reported), set-id bits and
//! extended attributes are not copied, and the output is built under a private
//! staging name and renamed into place with `RENAME_NOREPLACE`.
use crate::{
    artifacts::PreparedExport,
    cli::{ExportLimits, Transfer},
    fsops, linux as sys,
};
use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs::{self, File, FileTimes},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_DEPTH: usize = 256;
const MAX_REPORTED_DROPS: usize = 100;
const COPY_CHUNK_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootfsExportStats {
    pub path: PathBuf,
    pub entries: u64,
    pub bytes: u64,
    pub dropped_count: u64,
    /// The first `MAX_REPORTED_DROPS` dropped entries: (kind, sandbox path).
    pub dropped: Vec<(&'static str, PathBuf)>,
}

impl RootfsExportStats {
    pub fn push_json(&self, out: &mut String) {
        use std::fmt::Write;
        out.push_str("{\"path\":");
        crate::report::push_json_str(out, &self.path.to_string_lossy());
        let _ = write!(
            out,
            ",\"entries\":{},\"bytes\":{},\"dropped\":{{\"count\":{},\"paths\":[",
            self.entries, self.bytes, self.dropped_count
        );
        for (i, (kind, path)) in self.dropped.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"type\":");
            crate::report::push_json_str(out, kind);
            out.push_str(",\"path\":");
            crate::report::push_json_str(out, &path.to_string_lossy());
            out.push('}');
        }
        out.push_str("]}}");
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

/// Check `--export-rootfs DIR` before the run starts. DIR must not exist, its
/// parent must, and it must not overlap the base, an input source, an export
/// destination or the report file. Returns DIR under its canonical parent.
pub fn validate_destination(
    dest: &Path,
    rootfs: &Path,
    inputs: &[Transfer],
    exports: &[PreparedExport],
    report: Option<&Path>,
) -> Result<PathBuf, String> {
    let name = dest
        .file_name()
        .filter(|n| *n != "." && *n != "..")
        .ok_or_else(|| format!("invalid --export-rootfs destination {}", dest.display()))?;
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).map_err(|e| {
        format!("cannot resolve --export-rootfs parent {}: {e}", parent.display())
    })?;
    if !parent.is_dir() {
        return Err(format!("--export-rootfs parent {} must be a directory", parent.display()));
    }
    let full = parent.join(name);
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => return Err(format!("--export-rootfs destination {} already exists", full.display())),
        Err(e) => return Err(format!("inspect --export-rootfs destination {}: {e}", full.display())),
    }
    let canonical_rootfs = fs::canonicalize(rootfs)
        .map_err(|e| format!("cannot resolve --rootfs {}: {e}", rootfs.display()))?;
    if paths_overlap(&full, &canonical_rootfs) {
        return Err(format!("--export-rootfs destination {} cannot overlap --rootfs", full.display()));
    }
    for input in inputs {
        let src = fs::canonicalize(&input.host)
            .map_err(|e| format!("cannot resolve --input host path {}: {e}", input.host.display()))?;
        if paths_overlap(&full, &src) {
            return Err(format!(
                "--export-rootfs destination {} cannot overlap --input source {}",
                full.display(),
                src.display()
            ));
        }
    }
    for export in exports {
        if paths_overlap(&full, &export.dest) {
            return Err(format!(
                "--export-rootfs destination {} cannot overlap --export destination {}",
                full.display(),
                export.dest.display()
            ));
        }
    }
    if let Some(report) = report {
        let report_parent = match report.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let (Ok(rp), Some(rn)) = (fs::canonicalize(report_parent), report.file_name()) {
            if paths_overlap(&full, &rp.join(rn)) {
                return Err(format!(
                    "--export-rootfs destination {} cannot overlap --report",
                    full.display()
                ));
            }
        }
    }
    Ok(full)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layer {
    Base,
    Inputs,
    Upper,
}

struct Builder {
    remaining_bytes: u64,
    remaining_files: u64,
    stats: RootfsExportStats,
    /// Final mode and mtime for each directory, applied after every layer, so
    /// a read-only directory in one layer cannot block writes from the next.
    dir_meta: HashMap<Vec<OsString>, (u32, Option<SystemTime>)>,
}

fn display_path(rel: &[OsString], name: &OsStr) -> PathBuf {
    let mut p = PathBuf::from("/");
    for part in rel {
        p.push(part);
    }
    p.push(name);
    p
}

fn special_kind(ft: fs::FileType) -> &'static str {
    if ft.is_fifo() {
        "fifo"
    } else if ft.is_socket() {
        "socket"
    } else if ft.is_block_device() {
        "block device"
    } else if ft.is_char_device() {
        "char device"
    } else {
        "unknown"
    }
}

fn is_xattr_whiteout(fd: BorrowedFd<'_>) -> Result<bool, String> {
    sys::fhas_xattr(fd, "user.overlay.whiteout")
        .map_err(|e| format!("inspect overlay whiteout xattr: {e}"))
}

fn is_opaque(fd: BorrowedFd<'_>) -> Result<bool, String> {
    let value = sys::fxattr_value(fd, "user.overlay.opaque")
        .map_err(|e| format!("inspect overlay opaque xattr: {e}"))?;
    Ok(value.as_deref() == Some(b"y"))
}

fn times_of(meta: &fs::Metadata) -> Option<FileTimes> {
    let modified = meta.modified().ok()?;
    let mut times = FileTimes::new().set_modified(modified);
    if let Ok(accessed) = meta.accessed() {
        times = times.set_accessed(accessed);
    }
    Some(times)
}

impl Builder {
    fn take_entry(&mut self) -> Result<(), String> {
        if self.remaining_files == 0 {
            return Err("--export-rootfs entry limit (--max-rootfs-files) exceeded".into());
        }
        self.remaining_files -= 1;
        self.stats.entries += 1;
        Ok(())
    }

    fn take_bytes(&mut self, count: u64) -> Result<(), String> {
        if count > self.remaining_bytes {
            return Err("--export-rootfs size limit (--max-rootfs-bytes) exceeded".into());
        }
        self.remaining_bytes -= count;
        self.stats.bytes += count;
        Ok(())
    }

    fn drop_special(&mut self, kind: &'static str, path: PathBuf) {
        eprintln!("wisp: export-rootfs: dropped {kind} {}", path.display());
        self.stats.dropped_count += 1;
        if self.stats.dropped.len() < MAX_REPORTED_DROPS {
            self.stats.dropped.push((kind, path));
        }
    }

    fn copy_file(&mut self, src: &mut File, dst: &mut File, size: u64, label: &Path) -> Result<(), String> {
        if sys::ficlone(dst.as_fd(), src.as_fd()).is_ok() {
            return self.take_bytes(size);
        }
        let mut buf = vec![0_u8; COPY_CHUNK_BYTES];
        loop {
            let n = src.read(&mut buf).map_err(|e| format!("read {}: {e}", label.display()))?;
            if n == 0 {
                return Ok(());
            }
            self.take_bytes(n as u64)?;
            dst.write_all(&buf[..n])
                .map_err(|e| format!("write {}: {e}", label.display()))?;
        }
    }

    /// Merge one layer's directory `src` into the output directory `dst`.
    fn apply_dir(
        &mut self,
        src: BorrowedFd<'_>,
        dst: BorrowedFd<'_>,
        rel: &mut Vec<OsString>,
        layer: Layer,
    ) -> Result<(), String> {
        if rel.len() > MAX_DEPTH {
            return Err(format!("--export-rootfs: directory nesting exceeds {MAX_DEPTH}"));
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(format!("/proc/self/fd/{}", src.as_raw_fd()))
            .map_err(|e| format!("--export-rootfs: read directory {}: {e}", display_path(rel, OsStr::new("")).display()))?
        {
            names.push(entry.map_err(|e| format!("--export-rootfs: read directory entry: {e}"))?.file_name());
        }
        names.sort();
        for name in names {
            self.apply_entry(src, dst, rel, &name, layer)?;
        }
        Ok(())
    }

    fn apply_entry(
        &mut self,
        src: BorrowedFd<'_>,
        dst: BorrowedFd<'_>,
        rel: &mut Vec<OsString>,
        name: &OsStr,
        layer: Layer,
    ) -> Result<(), String> {
        let path = display_path(rel, name);
        let ctx = |what: &str, e: io::Error| format!("--export-rootfs: {what} {}: {e}", path.display());
        // O_PATH never opens the object itself, so a FIFO cannot block here.
        let opath = sys::openat_fd(Some(src), name, sys::O_PATH | sys::O_NOFOLLOW, 0)
            .map_err(|e| ctx("inspect", e))?;
        let meta = File::from(opath.try_clone().map_err(|e| ctx("inspect", e))?)
            .metadata()
            .map_err(|e| ctx("stat", e))?;
        let ft = meta.file_type();
        let mode = meta.mode();

        if layer == Layer::Upper && ft.is_char_device() && meta.rdev() == 0 {
            // Overlay whiteout: the sandbox deleted this path.
            return fsops::remove_at(dst, name);
        }
        if ft.is_symlink() {
            let target = sys::readlinkat_os(src, name).map_err(|e| ctx("read symlink", e))?;
            self.take_entry()?;
            fsops::remove_at(dst, name)?;
            return sys::symlinkat_fd(&target, dst, name).map_err(|e| ctx("create symlink", e));
        }
        if ft.is_file() {
            if layer == Layer::Upper && mode & 0o400 == 0 {
                sys::chmod_proc_fd(opath.as_fd(), (mode & 0o777) | 0o400)
                    .map_err(|e| ctx("restore read access to", e))?;
            }
            let src_fd = sys::openat_fd(Some(src), name, sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK, 0)
                .map_err(|e| ctx("open", e))?;
            let mut src_file = File::from(src_fd);
            let opened = src_file.metadata().map_err(|e| ctx("stat", e))?;
            if !opened.is_file() {
                return Err(format!("--export-rootfs: {} changed type during export", path.display()));
            }
            if layer == Layer::Upper && is_xattr_whiteout(src_file.as_fd())? {
                return fsops::remove_at(dst, name);
            }
            self.take_entry()?;
            fsops::remove_at(dst, name)?;
            let out = sys::openat_fd(
                Some(dst),
                name,
                sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW,
                0o600,
            )
            .map_err(|e| ctx("create", e))?;
            let mut out = File::from(out);
            self.copy_file(&mut src_file, &mut out, opened.len(), &path)?;
            // Strip set-id and sticky bits; keep the rest of the mode.
            sys::fchmod_fd(out.as_fd(), mode & 0o777).map_err(|e| ctx("set mode of", e))?;
            if let Some(times) = times_of(&meta) {
                out.set_times(times).map_err(|e| ctx("set times of", e))?;
            }
            return Ok(());
        }
        if ft.is_dir() {
            if layer == Layer::Upper && mode & 0o500 != 0o500 {
                sys::chmod_proc_fd(opath.as_fd(), (mode & 0o777) | 0o700)
                    .map_err(|e| ctx("restore access to", e))?;
            }
            let child_src = sys::openat_fd(Some(src), name, sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0)
                .map_err(|e| ctx("open directory", e))?;
            self.take_entry()?;
            if layer == Layer::Upper && is_opaque(child_src.as_fd())? {
                // An opaque directory hides everything below it in lower layers.
                fsops::remove_at(dst, name)?;
            }
            let child_dst = fsops::ensure_dir_at(dst, name, 0o700)?;
            rel.push(name.to_os_string());
            self.dir_meta
                .insert(rel.clone(), (mode & 0o777, meta.modified().ok()));
            let res = self.apply_dir(child_src.as_fd(), child_dst.as_fd(), rel, layer);
            rel.pop();
            return res;
        }
        // FIFOs, sockets and device nodes do not belong in a saved rootfs. Drop
        // them, remove anything a lower layer had there, and report it.
        self.drop_special(special_kind(ft), path);
        fsops::remove_at(dst, name)
    }

    /// Apply the recorded directory modes and times, children first.
    fn finish_dirs(&self, dir: BorrowedFd<'_>, rel: &mut Vec<OsString>) -> Result<(), String> {
        let mut names = Vec::new();
        for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .map_err(|e| format!("--export-rootfs: read output directory: {e}"))?
        {
            names.push(entry.map_err(|e| format!("--export-rootfs: read output entry: {e}"))?.file_name());
        }
        for name in names {
            let Ok(child) = sys::openat_fd(Some(dir), &name, sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0) else {
                continue; // not a directory (or a symlink): nothing to finish
            };
            rel.push(name);
            let res = self.finish_dirs(child.as_fd(), rel).and_then(|()| self.finish_one(child, rel));
            rel.pop();
            res?;
        }
        Ok(())
    }

    fn finish_one(&self, dir: OwnedFd, rel: &[OsString]) -> Result<(), String> {
        let (mode, mtime) = self.dir_meta.get(rel).copied().unwrap_or((0o755, None));
        sys::fchmod_fd(dir.as_fd(), mode)
            .map_err(|e| format!("--export-rootfs: set directory mode: {e}"))?;
        if let Some(mtime) = mtime {
            File::from(dir)
                .set_times(FileTimes::new().set_modified(mtime))
                .map_err(|e| format!("--export-rootfs: set directory times: {e}"))?;
        }
        Ok(())
    }
}

/// Open the directory at sandbox path `sub` inside the overlay upper layer,
/// one component at a time and never following a symlink.
pub fn open_subtree(upper: BorrowedFd<'_>, sub: &Path) -> Result<OwnedFd, String> {
    let mut dir = upper
        .try_clone_to_owned()
        .map_err(|e| format!("--export-rootfs: {e}"))?;
    for component in sub.components() {
        if let std::path::Component::Normal(name) = component {
            dir = sys::openat_fd(Some(dir.as_fd()), name, sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0)
                .map_err(|e| format!("--export-rootfs: open {} in the sandbox changes: {e}", sub.display()))?;
        }
    }
    Ok(dir)
}

fn open_dir(path: &Path) -> Result<OwnedFd, String> {
    sys::openat_fd(None, path.as_os_str(), sys::O_RDONLY | sys::O_DIRECTORY, 0)
        .map_err(|e| format!("--export-rootfs: open {}: {e}", path.display()))
}

/// Build the derived rootfs at `dest` (as returned by `validate_destination`).
/// With no `rootfs`, only `inputs_dir` and `upper` are merged (used to collect
/// one sandbox directory, such as a sandboxed `wisp import` result).
/// On any error the partial output is removed and nothing appears at `dest`.
pub fn build(
    dest: &Path,
    rootfs: Option<&Path>,
    inputs_dir: Option<&Path>,
    upper: Option<BorrowedFd<'_>>,
    limits: &ExportLimits,
) -> Result<RootfsExportStats, String> {
    let parent = dest.parent().ok_or("--export-rootfs destination has no parent")?;
    let name = dest.file_name().ok_or("--export-rootfs destination has no name")?;
    let parent_fd = open_dir(parent)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock error: {e}"))?
        .as_nanos();
    let mut staging = OsString::from(".");
    staging.push(name);
    staging.push(format!(".wisp-partial-{}-{nonce}", std::process::id()));
    sys::mkdirat_fd(parent_fd.as_fd(), &staging, 0o700)
        .map_err(|e| format!("--export-rootfs: create staging directory in {}: {e}", parent.display()))?;

    let result = (|| -> Result<RootfsExportStats, String> {
        let out = sys::openat_fd(
            Some(parent_fd.as_fd()),
            &staging,
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
            0,
        )
        .map_err(|e| format!("--export-rootfs: open staging directory: {e}"))?;
        let mut builder = Builder {
            remaining_bytes: limits.max_bytes,
            remaining_files: limits.max_files,
            stats: RootfsExportStats { path: dest.to_path_buf(), ..Default::default() },
            dir_meta: HashMap::new(),
        };
        let base = rootfs.map(open_dir).transpose()?;
        let root_fd = match (&base, upper) {
            (Some(base), _) => base.try_clone(),
            (None, Some(upper)) => upper.try_clone_to_owned(),
            (None, None) => return Err("--export-rootfs: nothing to export".into()),
        }
        .map_err(|e| format!("--export-rootfs: {e}"))?;
        let root_meta = File::from(root_fd)
            .metadata()
            .map_err(|e| format!("--export-rootfs: stat export root: {e}"))?;
        builder
            .dir_meta
            .insert(Vec::new(), (root_meta.mode() & 0o777, root_meta.modified().ok()));
        let mut rel = Vec::new();
        if let Some(base) = &base {
            builder.apply_dir(base.as_fd(), out.as_fd(), &mut rel, Layer::Base)?;
        }
        if let Some(inputs) = inputs_dir {
            let inputs = open_dir(inputs)?;
            builder.apply_dir(inputs.as_fd(), out.as_fd(), &mut rel, Layer::Inputs)?;
        }
        if let Some(upper) = upper {
            builder.apply_dir(upper, out.as_fd(), &mut rel, Layer::Upper)?;
        }
        builder.finish_dirs(out.as_fd(), &mut rel)?;
        builder.finish_one(out, &rel)?;
        Ok(builder.stats)
    })();

    let result = result.and_then(|stats| {
        sys::rename_noreplace(parent_fd.as_fd(), &staging, parent_fd.as_fd(), name)
            .map_err(|e| format!("--export-rootfs: move into place at {}: {e}", dest.display()))?;
        Ok(stats)
    });
    if result.is_err() {
        if let Err(e) = fsops::remove_at(parent_fd.as_fd(), &staging) {
            eprintln!(
                "wisp: export-rootfs: could not remove partial output {}: {e}",
                parent.join(&staging).display()
            );
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixListener,
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let path = PathBuf::from(format!(
                "/tmp/wisp-rootfs-test-{tag}-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            if let (Some(parent), Some(name)) = (self.0.parent(), self.0.file_name()) {
                let parent = open_dir(parent).unwrap();
                let _ = fsops::remove_at(parent.as_fd(), name);
            }
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn run(tmp: &TempDir, limits: &ExportLimits) -> Result<RootfsExportStats, String> {
        let dest = validate_destination(&tmp.0.join("out"), &tmp.0.join("base"), &[], &[], None)?;
        let upper = open_dir(&tmp.0.join("upper")).unwrap();
        let inputs = tmp.0.join("inputs");
        build(
            &dest,
            Some(&tmp.0.join("base")),
            inputs.exists().then_some(inputs.as_path()),
            Some(upper.as_fd()),
            limits,
        )
    }

    fn no_partial_output(tmp: &TempDir) -> bool {
        fs::read_dir(&tmp.0)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().contains("wisp-partial"))
    }

    #[test]
    fn merges_layers_without_following_symlinks() {
        let tmp = TempDir::new("merge");
        let canary = tmp.0.join("canary");
        fs::create_dir_all(&canary).unwrap();
        for dir in ["base/etc", "base/bin", "base/old/deep", "base/ro", "upper/etc", "upper/ro"] {
            fs::create_dir_all(tmp.0.join(dir)).unwrap();
        }
        fs::create_dir_all(tmp.0.join("inputs")).unwrap();
        fs::write(tmp.0.join("base/etc/conf"), "base").unwrap();
        fs::write(tmp.0.join("base/old/deep/f"), "gone").unwrap();
        fs::write(tmp.0.join("base/was-file"), "x").unwrap();
        symlink("/bin/busybox", tmp.0.join("base/bin/sh")).unwrap();
        // An input-layer symlink must not redirect the upper layer's write.
        symlink(&canary, tmp.0.join("inputs/redirect")).unwrap();
        fs::create_dir_all(tmp.0.join("upper/redirect")).unwrap();
        fs::write(tmp.0.join("upper/redirect/payload"), "evil").unwrap();
        // Replacements: file contents, file -> dir, dir tree -> symlink.
        fs::write(tmp.0.join("upper/etc/conf"), "upper").unwrap();
        fs::create_dir_all(tmp.0.join("upper/was-file")).unwrap();
        symlink("../../outside", tmp.0.join("upper/old")).unwrap();
        // A read-only base directory still receives upper files and keeps its mode.
        fs::write(tmp.0.join("upper/ro/new"), "n").unwrap();
        fs::set_permissions(tmp.0.join("base/ro"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(tmp.0.join("upper/ro"), fs::Permissions::from_mode(0o555)).unwrap();
        // Set-id bits are stripped.
        fs::write(tmp.0.join("upper/suid"), "s").unwrap();
        fs::set_permissions(tmp.0.join("upper/suid"), fs::Permissions::from_mode(0o4755)).unwrap();

        let stats = run(&tmp, &ExportLimits::rootfs_default()).unwrap();
        let out = tmp.0.join("out");
        assert_eq!(fs::read_dir(&canary).unwrap().count(), 0, "write followed a symlink");
        assert_eq!(fs::read_to_string(out.join("redirect/payload")).unwrap(), "evil");
        assert_eq!(fs::read_to_string(out.join("etc/conf")).unwrap(), "upper");
        assert!(out.join("was-file").is_dir());
        assert_eq!(fs::read_link(out.join("old")).unwrap(), PathBuf::from("../../outside"));
        assert_eq!(fs::read_link(out.join("bin/sh")).unwrap(), PathBuf::from("/bin/busybox"));
        assert_eq!(fs::read_to_string(out.join("ro/new")).unwrap(), "n");
        assert_eq!(mode(&out.join("ro")), 0o555);
        assert_eq!(mode(&out.join("suid")), 0o755);
        assert_eq!(stats.dropped_count, 0);
        assert!(no_partial_output(&tmp));
        fs::set_permissions(out.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(tmp.0.join("base/ro"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(tmp.0.join("upper/ro"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn drops_and_reports_special_files() {
        let tmp = TempDir::new("special");
        fs::create_dir_all(tmp.0.join("base/run")).unwrap();
        fs::create_dir_all(tmp.0.join("upper/run")).unwrap();
        fs::write(tmp.0.join("base/run/svc.sock"), "lower file").unwrap();
        let _listener = UnixListener::bind(tmp.0.join("upper/run/svc.sock")).unwrap();
        let stats = run(&tmp, &ExportLimits::rootfs_default()).unwrap();
        assert!(fs::symlink_metadata(tmp.0.join("out/run/svc.sock")).is_err());
        assert_eq!(stats.dropped_count, 1);
        assert_eq!(stats.dropped, vec![("socket", PathBuf::from("/run/svc.sock"))]);
        let mut json = String::new();
        stats.push_json(&mut json);
        assert!(json.contains("\"dropped\":{\"count\":1,\"paths\":[{\"type\":\"socket\",\"path\":\"/run/svc.sock\"}]}"), "{json}");
    }

    #[test]
    fn limits_and_existing_destinations_leave_nothing_behind() {
        let tmp = TempDir::new("limits");
        fs::create_dir_all(tmp.0.join("base/a")).unwrap();
        fs::create_dir_all(tmp.0.join("upper")).unwrap();
        for i in 0..10 {
            fs::write(tmp.0.join(format!("base/a/{i}")), "data").unwrap();
        }
        let err = run(&tmp, &ExportLimits { max_bytes: 1 << 20, max_files: 3 }).unwrap_err();
        assert!(err.contains("--max-rootfs-files"), "{err}");
        let err = run(&tmp, &ExportLimits { max_bytes: 8, max_files: 100 }).unwrap_err();
        assert!(err.contains("--max-rootfs-bytes"), "{err}");
        assert!(!tmp.0.join("out").exists());
        assert!(no_partial_output(&tmp));

        // DIR appearing between validation and the final rename is not replaced.
        let dest = validate_destination(&tmp.0.join("out"), &tmp.0.join("base"), &[], &[], None).unwrap();
        fs::create_dir(&dest).unwrap();
        fs::write(dest.join("keep"), "mine").unwrap();
        let upper = open_dir(&tmp.0.join("upper")).unwrap();
        let err = build(&dest, Some(&tmp.0.join("base")), None, Some(upper.as_fd()), &ExportLimits::rootfs_default())
            .unwrap_err();
        assert!(err.contains("move into place"), "{err}");
        assert_eq!(fs::read_to_string(dest.join("keep")).unwrap(), "mine");
        assert!(no_partial_output(&tmp));
        assert!(validate_destination(&dest, &tmp.0.join("base"), &[], &[], None).is_err());
        assert!(validate_destination(&tmp.0.join("base/sub"), &tmp.0.join("base"), &[], &[], None).is_err());
    }
}
