//! Apply image layers, in order, to an empty rootfs directory. Layers are
//! hostile input. Every path is checked (no absolute paths, no `..`), every
//! step walks one component at a time through directory descriptors with
//! `O_NOFOLLOW` (so a symlink from any layer can never redirect a write),
//! only newly created inodes are ever written, set-id bits and extended
//! attributes are not kept, device nodes and FIFOs are dropped and reported,
//! and every byte and entry counts against the import limits.
use super::tar::{Entry, Kind, TarReader};
use crate::{cli::ExportLimits, fsops, linux as sys};
use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs::{self, File, FileTimes},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_DEPTH: usize = 256;
const NAME_MAX: usize = 255;
const MAX_REPORTED_DROPS: usize = 100;
const WHITEOUT: &[u8] = b".wh.";
const OPAQUE: &[u8] = b".wh..wh..opq";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnpackStats {
    pub entries: u64,
    pub bytes: u64,
    pub dropped_count: u64,
    /// The first `MAX_REPORTED_DROPS` dropped entries: (kind, image path).
    pub dropped: Vec<(&'static str, String)>,
}

/// A path inside the image, as validated components (empty = the root).
type Rel = Vec<Vec<u8>>;

fn join(rel: &[Vec<u8>]) -> Vec<u8> {
    rel.join(&b'/')
}

fn show(rel: &[Vec<u8>]) -> String {
    format!("/{}", String::from_utf8_lossy(&join(rel)))
}

fn os(name: &[u8]) -> &OsStr {
    OsStr::from_bytes(name)
}

/// Split a layer path into safe components. Leading `./` and repeated or
/// trailing slashes are fine; absolute paths, `..`, NUL bytes, overlong names
/// and excessive depth are not.
pub fn components(path: &[u8]) -> Result<Rel, String> {
    let shown = String::from_utf8_lossy(path);
    if path.first() == Some(&b'/') {
        return Err(format!("layer entry {shown:?} has an absolute path"));
    }
    if path.contains(&0) {
        return Err(format!("layer entry {shown:?} contains a NUL byte"));
    }
    let mut parts = Vec::new();
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => return Err(format!("layer entry {shown:?} contains ..")),
            name if name.len() > NAME_MAX => return Err(format!("layer entry {shown:?} has a name over {NAME_MAX} bytes")),
            name => parts.push(name.to_vec()),
        }
    }
    if parts.len() > MAX_DEPTH {
        return Err(format!("layer entry {shown:?} is nested deeper than {MAX_DEPTH}"));
    }
    Ok(parts)
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::CharDevice => "char device",
        Kind::BlockDevice => "block device",
        Kind::Fifo => "fifo",
        _ => "unsupported entry",
    }
}

fn mtime_of(seconds: i64) -> Option<SystemTime> {
    let secs = u64::try_from(seconds).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

fn list(dir: BorrowedFd<'_>) -> Result<Vec<OsString>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(|e| format!("read directory: {e}"))? {
        names.push(entry.map_err(|e| format!("read directory entry: {e}"))?.file_name());
    }
    names.sort();
    Ok(names)
}

fn open_dir_at(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<OwnedFd> {
    sys::openat_fd(Some(dir), name, sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW, 0)
}

pub struct Unpacker {
    root: OwnedFd,
    remaining_bytes: u64,
    remaining_files: u64,
    pub stats: UnpackStats,
    /// Final mode and mtime of each directory, applied once every layer is
    /// in, so a read-only directory never blocks a later layer's write.
    dir_meta: HashMap<Vec<u8>, (u32, Option<SystemTime>)>,
    /// Paths (and their parents) written by the layer being applied.
    /// Whiteouts and opaque markers only hide content from earlier layers.
    touched: HashSet<Vec<u8>>,
}

impl Unpacker {
    pub fn new(root: OwnedFd, limits: &ExportLimits) -> Self {
        Self {
            root,
            remaining_bytes: limits.max_bytes,
            remaining_files: limits.max_files,
            stats: UnpackStats::default(),
            dir_meta: HashMap::new(),
            touched: HashSet::new(),
        }
    }

    fn take_entry(&mut self) -> Result<(), String> {
        if self.remaining_files == 0 {
            return Err("image has more entries than --max-rootfs-files allows".into());
        }
        self.remaining_files -= 1;
        self.stats.entries += 1;
        Ok(())
    }

    fn take_bytes(&mut self, count: u64) -> Result<(), String> {
        if count > self.remaining_bytes {
            return Err("image is larger than --max-rootfs-bytes allows".into());
        }
        self.remaining_bytes -= count;
        self.stats.bytes += count;
        Ok(())
    }

    fn drop_entry(&mut self, kind: &'static str, rel: &[Vec<u8>]) {
        let path = show(rel);
        eprintln!("wisp: import: dropped {kind} {path}");
        self.stats.dropped_count += 1;
        if self.stats.dropped.len() < MAX_REPORTED_DROPS {
            self.stats.dropped.push((kind, path));
        }
    }

    fn touch(&mut self, rel: &[Vec<u8>]) {
        for end in 1..=rel.len() {
            self.touched.insert(join(&rel[..end]));
        }
    }

    /// Forget recorded directory metadata at and below `rel`.
    fn forget(&mut self, rel: &[Vec<u8>]) {
        let key = join(rel);
        let mut prefix = key.clone();
        prefix.push(b'/');
        self.dir_meta.retain(|k, _| *k != key && !k.starts_with(&prefix));
    }

    /// Walk to the directory `rel`, creating missing directories. A symlink
    /// or a non-directory on the way is an error: the layer would write
    /// through it, and following it could leave the rootfs.
    fn walk_create(&self, rel: &[Vec<u8>]) -> Result<OwnedFd, String> {
        let mut dir = self.root.try_clone().map_err(|e| format!("open rootfs: {e}"))?;
        for (i, part) in rel.iter().enumerate() {
            dir = match open_dir_at(dir.as_fd(), os(part)) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(fsops::ENOENT) => {
                    sys::mkdirat_fd(dir.as_fd(), os(part), 0o700)
                        .map_err(|e| format!("create directory {}: {e}", show(&rel[..=i])))?;
                    open_dir_at(dir.as_fd(), os(part)).map_err(|e| format!("open directory {}: {e}", show(&rel[..=i])))?
                }
                Err(e) if matches!(e.raw_os_error(), Some(fsops::ELOOP) | Some(fsops::ENOTDIR)) => {
                    return Err(format!(
                        "layer writes below {}, which is a symlink or a file; Wisp does not follow links while unpacking",
                        show(&rel[..=i])
                    ));
                }
                Err(e) => return Err(format!("open directory {}: {e}", show(&rel[..=i]))),
            };
        }
        Ok(dir)
    }

    /// Walk to the existing directory `rel`, or `None` if part of it is missing.
    fn walk_existing(&self, rel: &[Vec<u8>]) -> Result<Option<OwnedFd>, String> {
        let mut dir = self.root.try_clone().map_err(|e| format!("open rootfs: {e}"))?;
        for (i, part) in rel.iter().enumerate() {
            dir = match open_dir_at(dir.as_fd(), os(part)) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(fsops::ENOENT) => return Ok(None),
                Err(e) if matches!(e.raw_os_error(), Some(fsops::ELOOP) | Some(fsops::ENOTDIR)) => {
                    return Err(format!("layer path passes through {}, which is a symlink or a file", show(&rel[..=i])));
                }
                Err(e) => return Err(format!("open directory {}: {e}", show(&rel[..=i]))),
            };
        }
        Ok(Some(dir))
    }

    /// Remove everything below `dir` that this layer did not write.
    fn prune_untouched(&mut self, dir: BorrowedFd<'_>, rel: &mut Rel) -> Result<(), String> {
        if rel.len() > MAX_DEPTH {
            return Err(format!("directory nesting exceeds {MAX_DEPTH}"));
        }
        for name in list(dir)? {
            rel.push(name.as_bytes().to_vec());
            let result = if !self.touched.contains(&join(rel)) {
                self.forget(rel);
                fsops::remove_at(dir, &name)
            } else {
                match open_dir_at(dir, &name) {
                    Ok(child) => self.prune_untouched(child.as_fd(), rel),
                    Err(_) => Ok(()), // a file or symlink this layer wrote
                }
            };
            rel.pop();
            result?;
        }
        Ok(())
    }

    fn whiteout(&mut self, parent: &[Vec<u8>], name: &[u8]) -> Result<(), String> {
        let Some(dir) = self.walk_existing(parent)? else {
            return Ok(()); // nothing below a missing directory to hide
        };
        let mut rel = parent.to_vec();
        rel.push(name.to_vec());
        if self.touched.contains(&join(&rel)) {
            // Written by this same layer: only content from earlier layers
            // under it is hidden.
            if let Ok(child) = open_dir_at(dir.as_fd(), os(name)) {
                self.prune_untouched(child.as_fd(), &mut rel)?;
            }
            return Ok(());
        }
        self.forget(&rel);
        fsops::remove_at(dir.as_fd(), os(name))
    }

    fn opaque(&mut self, parent: &[Vec<u8>]) -> Result<(), String> {
        let dir = self.walk_create(parent)?;
        self.touch(parent);
        let mut rel = parent.to_vec();
        self.prune_untouched(dir.as_fd(), &mut rel)
    }

    fn write_file<R: Read>(&mut self, tar: &mut TarReader<R>, dir: BorrowedFd<'_>, name: &[u8], entry: &Entry, rel: &[Vec<u8>]) -> Result<(), String> {
        let path = show(rel);
        fsops::remove_at(dir, os(name))?;
        let fd = sys::openat_fd(Some(dir), os(name), sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW, 0o600)
            .map_err(|e| format!("create {path}: {e}"))?;
        let mut out = File::from(fd);
        let mut buf = vec![0_u8; 128 * 1024];
        loop {
            let n = tar.read_data(&mut buf).map_err(|e| format!("read layer data for {path}: {e}"))?;
            if n == 0 {
                break;
            }
            self.take_bytes(n as u64)?;
            out.write_all(&buf[..n]).map_err(|e| format!("write {path}: {e}"))?;
        }
        // Keep permission bits only: no set-id or sticky bits.
        sys::fchmod_fd(out.as_fd(), entry.mode & 0o777).map_err(|e| format!("set mode of {path}: {e}"))?;
        if let Some(time) = mtime_of(entry.mtime) {
            out.set_times(FileTimes::new().set_modified(time)).map_err(|e| format!("set times of {path}: {e}"))?;
        }
        Ok(())
    }

    fn hardlink(&mut self, dir: BorrowedFd<'_>, name: &[u8], entry: &Entry, rel: &[Vec<u8>]) -> Result<(), String> {
        let path = show(rel);
        let target = components(&entry.link).map_err(|e| format!("hardlink {path}: {e}"))?;
        let (target_name, target_parent) = target
            .split_last()
            .ok_or_else(|| format!("hardlink {path} has an empty target"))?;
        if target == rel {
            return Err(format!("hardlink {path} points at itself"));
        }
        let target_dir = self
            .walk_existing(target_parent)?
            .ok_or_else(|| format!("hardlink {path}: target {} does not exist", show(&target)))?;
        let probe = sys::openat_fd(Some(target_dir.as_fd()), os(target_name), sys::O_PATH | sys::O_NOFOLLOW, 0)
            .map_err(|e| format!("hardlink {path}: target {}: {e}", show(&target)))?;
        let meta = File::from(probe).metadata().map_err(|e| format!("hardlink {path}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("hardlink {path}: target {} is not a regular file", show(&target)));
        }
        fsops::remove_at(dir, os(name))?;
        // linkat without AT_SYMLINK_FOLLOW never follows the target name.
        sys::linkat_fd(target_dir.as_fd(), os(target_name), dir, os(name))
            .map_err(|e| format!("hardlink {path} to {}: {e}", show(&target)))
    }

    fn apply_entry<R: Read>(&mut self, tar: &mut TarReader<R>, entry: &Entry) -> Result<(), String> {
        self.take_entry()?;
        let rel = components(&entry.path)?;
        let Some((name, parent)) = rel.split_last() else {
            // The image root itself ("./"): keep its permissions.
            if entry.kind == Kind::Dir {
                self.dir_meta.insert(Vec::new(), (entry.mode & 0o777, mtime_of(entry.mtime)));
            }
            return Ok(());
        };
        if name.as_slice() == OPAQUE {
            return self.opaque(parent);
        }
        if let Some(hidden) = name.strip_prefix(WHITEOUT) {
            if hidden.starts_with(WHITEOUT) || hidden.is_empty() {
                return Ok(()); // other AUFS metadata (.wh..wh.plnk and the like)
            }
            return self.whiteout(parent, hidden);
        }
        let dir = self.walk_create(parent)?;
        self.touch(&rel);
        match entry.kind {
            Kind::Dir => {
                if open_dir_at(dir.as_fd(), os(name)).is_err() {
                    fsops::remove_at(dir.as_fd(), os(name))?;
                    sys::mkdirat_fd(dir.as_fd(), os(name), 0o700).map_err(|e| format!("create directory {}: {e}", show(&rel)))?;
                }
                self.dir_meta.insert(join(&rel), (entry.mode & 0o777, mtime_of(entry.mtime)));
                Ok(())
            }
            Kind::File => {
                self.forget(&rel);
                self.write_file(tar, dir.as_fd(), name, entry, &rel)
            }
            Kind::Symlink => {
                if entry.link.is_empty() || entry.link.contains(&0) {
                    return Err(format!("symlink {} has an invalid target", show(&rel)));
                }
                self.forget(&rel);
                fsops::remove_at(dir.as_fd(), os(name))?;
                // The target is stored verbatim; it is never followed here.
                sys::symlinkat_fd(os(&entry.link), dir.as_fd(), os(name)).map_err(|e| format!("create symlink {}: {e}", show(&rel)))
            }
            Kind::Hardlink => {
                self.forget(&rel);
                self.hardlink(dir.as_fd(), name, entry, &rel)
            }
            Kind::CharDevice | Kind::BlockDevice | Kind::Fifo | Kind::Other(_) => {
                self.drop_entry(kind_name(entry.kind), &rel);
                self.forget(&rel);
                fsops::remove_at(dir.as_fd(), os(name))
            }
        }
    }

    /// Apply one layer's tar stream. Returns the reader after the archive's
    /// end marker so the caller can drain and verify the rest of the stream.
    pub fn apply_layer<R: Read>(&mut self, reader: R) -> Result<R, String> {
        self.touched.clear();
        let mut tar = TarReader::new(reader);
        while let Some(entry) = tar.next_entry().map_err(|e| format!("read layer: {e}"))? {
            self.apply_entry(&mut tar, &entry)
                .map_err(|e| format!("{e} (entry {:?})", String::from_utf8_lossy(&entry.path)))?;
        }
        self.touched.clear();
        Ok(tar.into_inner())
    }

    /// Make sure `/proc` and `/dev` are real directories (Wisp mounts over
    /// them), then apply every directory's recorded mode and time.
    pub fn finish(mut self) -> Result<UnpackStats, String> {
        for name in ["proc", "dev"] {
            fsops::ensure_dir_at(self.root.as_fd(), OsStr::new(name), 0o700)?;
            self.dir_meta.entry(name.as_bytes().to_vec()).or_insert((0o755, None));
        }
        let root = self.root.try_clone().map_err(|e| format!("open rootfs: {e}"))?;
        let mut rel = Vec::new();
        self.finish_dirs(root.as_fd(), &mut rel)?;
        self.finish_one(root, &rel)?;
        Ok(self.stats)
    }

    fn finish_dirs(&self, dir: BorrowedFd<'_>, rel: &mut Rel) -> Result<(), String> {
        for name in list(dir)? {
            let Ok(child) = open_dir_at(dir, &name) else {
                continue; // not a directory
            };
            rel.push(name.into_vec());
            let result = self.finish_dirs(child.as_fd(), rel).and_then(|()| self.finish_one(child, rel));
            rel.pop();
            result?;
        }
        Ok(())
    }

    fn finish_one(&self, dir: OwnedFd, rel: &[Vec<u8>]) -> Result<(), String> {
        let (mode, mtime) = self.dir_meta.get(&join(rel)).copied().unwrap_or((0o755, None));
        sys::fchmod_fd(dir.as_fd(), mode).map_err(|e| format!("set mode of {}: {e}", show(rel)))?;
        if let Some(mtime) = mtime {
            File::from(dir)
                .set_times(FileTimes::new().set_modified(mtime))
                .map_err(|e| format!("set times of {}: {e}", show(rel)))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tar::build::Tar;
    use super::*;
    use std::{
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::{Path, PathBuf},
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let path = PathBuf::from(format!("/tmp/wisp-unpack-test-{tag}-{}-{nonce}", std::process::id()));
            fs::create_dir_all(path.join("root")).unwrap();
            Self(path)
        }
        fn root(&self) -> PathBuf {
            self.0.join("root")
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let parent = sys::openat_fd(None, OsStr::new("/tmp"), sys::O_RDONLY | sys::O_DIRECTORY, 0).unwrap();
            let _ = fsops::remove_at(parent.as_fd(), self.0.file_name().unwrap());
        }
    }

    fn unpacker(tmp: &TempDir, limits: &ExportLimits) -> Unpacker {
        let root = sys::openat_fd(None, tmp.root().as_os_str(), sys::O_RDONLY | sys::O_DIRECTORY, 0).unwrap();
        Unpacker::new(root, limits)
    }

    fn unpack(tmp: &TempDir, layers: &[Vec<u8>]) -> Result<UnpackStats, String> {
        let mut u = unpacker(tmp, &ExportLimits::rootfs_default());
        for layer in layers {
            u.apply_layer(&layer[..])?;
        }
        u.finish()
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    #[test]
    fn rejects_unsafe_paths() {
        assert_eq!(components(b"./usr//bin/").unwrap(), vec![b"usr".to_vec(), b"bin".to_vec()]);
        assert!(components(b"./").unwrap().is_empty());
        for bad in [&b"/etc/passwd"[..], b"a/../../x", b"..", b"a/\0b"] {
            assert!(components(bad).is_err(), "{bad:?}");
        }
        assert!(components(&[b'x'; 256]).is_err());
        assert!(components("a/".repeat(MAX_DEPTH + 1).as_bytes()).is_err());
    }

    #[test]
    fn applies_layers_with_whiteouts_and_opaque_directories() {
        let tmp = TempDir::new("layers");
        let base = Tar::new()
            .dir("etc", 0o755)
            .file("etc/keep", b"base", 0o644)
            .file("etc/gone", b"x", 0o644)
            .dir("opt/app", 0o755)
            .file("opt/app/old", b"old", 0o644)
            .dir("opt/app/sub", 0o755)
            .file("opt/app/sub/old", b"old", 0o644)
            .link(b'2', "bin", "usr/bin")
            .dir("ro", 0o555)
            .file("suid", b"s", 0o4755)
            .finish();
        let upper = Tar::new()
            .file("etc/keep", b"upper", 0o600)
            .file("etc/.wh.gone", b"", 0o644)
            .file("opt/app/new", b"new", 0o644)
            .file("opt/app/sub/new", b"new", 0o644)
            // Opaque after same-layer entries: they stay, earlier content goes.
            .file("opt/app/.wh..wh..opq", b"", 0o644)
            .file("ro/added", b"a", 0o644)
            .file("nowhere/.wh.thing", b"", 0o644)
            .finish();
        let stats = unpack(&tmp, &[base, upper]).unwrap();
        let root = tmp.root();
        assert_eq!(fs::read_to_string(root.join("etc/keep")).unwrap(), "upper");
        assert_eq!(mode(&root.join("etc/keep")), 0o600);
        assert!(!root.join("etc/gone").exists());
        let mut app: Vec<_> = fs::read_dir(root.join("opt/app")).unwrap().map(|e| e.unwrap().file_name()).collect();
        app.sort();
        assert_eq!(app, ["new", "sub"]);
        assert_eq!(fs::read_dir(root.join("opt/app/sub")).unwrap().count(), 1);
        assert_eq!(fs::read_link(root.join("bin")).unwrap(), PathBuf::from("usr/bin"));
        assert_eq!(fs::read_to_string(root.join("ro/added")).unwrap(), "a");
        assert_eq!(mode(&root.join("ro")), 0o555);
        assert_eq!(mode(&root.join("suid")), 0o755, "set-id bits are stripped");
        assert!(root.join("proc").is_dir() && root.join("dev").is_dir());
        assert_eq!(stats.dropped_count, 0);
        fs::set_permissions(root.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn never_writes_through_symlinks_or_outside_the_root() {
        let tmp = TempDir::new("escape");
        let canary = tmp.0.join("canary");
        fs::create_dir(&canary).unwrap();
        let canary_s = canary.to_str().unwrap().to_owned();
        // A symlink to a host directory, then a file "through" it.
        let through = Tar::new().link(b'2', "escape", &canary_s).file("escape/payload", b"evil", 0o644).finish();
        let err = unpack(&tmp, &[through]).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(fs::read_dir(&canary).unwrap().count(), 0);
        // The same across layers.
        let tmp = TempDir::new("escape2");
        let first = Tar::new().link(b'2', "lib", &canary_s).finish();
        let second = Tar::new().file("lib/x", b"evil", 0o644).finish();
        assert!(unpack(&tmp, &[first, second]).is_err());
        assert_eq!(fs::read_dir(&canary).unwrap().count(), 0);
        // Whiteouts never delete through a symlink either.
        fs::write(canary.join("victim"), "keep").unwrap();
        let tmp = TempDir::new("escape3");
        let first = Tar::new().link(b'2', "lnk", &canary_s).finish();
        let second = Tar::new().file("lnk/.wh.victim", b"", 0o644).finish();
        assert!(unpack(&tmp, &[first, second]).is_err());
        assert_eq!(fs::read_to_string(canary.join("victim")).unwrap(), "keep");
        // Absolute and .. paths are refused outright.
        for path in ["/abs", "a/../../up"] {
            let tmp = TempDir::new("paths");
            assert!(unpack(&tmp, &[Tar::new().file(path, b"x", 0o644).finish()]).is_err(), "{path}");
        }
        // A symlink entry may point anywhere: it is stored, never followed.
        let tmp = TempDir::new("store");
        unpack(&tmp, &[Tar::new().link(b'2', "abs", "/etc/shadow").link(b'2', "up", "../../..").finish()]).unwrap();
        assert_eq!(fs::read_link(tmp.root().join("up")).unwrap(), PathBuf::from("../../.."));
    }

    #[test]
    fn hardlinks_stay_inside_the_root() {
        let tmp = TempDir::new("hardlinks");
        let canary = tmp.0.join("host-file");
        fs::write(&canary, "host").unwrap();
        let ok = Tar::new().file("bin/busybox", b"bb", 0o755).link(b'1', "bin/sh", "bin/busybox").finish();
        unpack(&tmp, &[ok]).unwrap();
        let a = fs::metadata(tmp.root().join("bin/busybox")).unwrap();
        let b = fs::metadata(tmp.root().join("bin/sh")).unwrap();
        assert_eq!(a.ino(), b.ino());
        let canary_s = canary.to_str().unwrap().to_owned();
        let cases = [
            Tar::new().link(b'1', "x", &canary_s).finish(),
            Tar::new().link(b'1', "x", "../host-file").finish(),
            Tar::new().link(b'1', "x", "missing").finish(),
            Tar::new().link(b'2', "lnk", &canary_s).link(b'1', "x", "lnk").finish(),
            Tar::new().dir("d", 0o755).link(b'1', "x", "d").finish(),
            Tar::new().link(b'1', "x", "x").finish(),
        ];
        for (i, layer) in cases.into_iter().enumerate() {
            let tmp = TempDir::new("hardlink-bad");
            assert!(unpack(&tmp, &[layer]).is_err(), "case {i}");
        }
        assert_eq!(fs::read_to_string(&canary).unwrap(), "host");
        assert_eq!(fs::metadata(&canary).unwrap().nlink(), 1);
    }

    #[test]
    fn drops_devices_and_enforces_limits() {
        let tmp = TempDir::new("drops");
        let layer = Tar::new()
            .dir("dev", 0o755)
            .special(b'3', "dev/null")
            .special(b'4', "dev/sda")
            .special(b'6', "run/fifo")
            .finish();
        let stats = unpack(&tmp, &[layer]).unwrap();
        assert_eq!(stats.dropped_count, 3);
        assert_eq!(stats.dropped[0], ("char device", "/dev/null".to_string()));
        assert!(fs::read_dir(tmp.root().join("dev")).unwrap().next().is_none());
        assert!(!tmp.root().join("run/fifo").exists());

        let big = Tar::new().file("big", &[7; 4096], 0o644).finish();
        let tmp = TempDir::new("bytes");
        let mut u = unpacker(&tmp, &ExportLimits { max_bytes: 1000, max_files: 100 });
        assert!(u.apply_layer(&big[..]).unwrap_err().contains("--max-rootfs-bytes"));
        let many = (0..20).fold(Tar::new(), |t, i| t.file(&format!("f{i}"), b"", 0o644)).finish();
        let tmp = TempDir::new("files");
        let mut u = unpacker(&tmp, &ExportLimits { max_bytes: 1 << 20, max_files: 10 });
        assert!(u.apply_layer(&many[..]).unwrap_err().contains("--max-rootfs-files"));
    }

    #[test]
    fn replaces_entries_of_other_types() {
        let tmp = TempDir::new("replace");
        let first = Tar::new()
            .dir("a", 0o755)
            .file("a/inner", b"x", 0o644)
            .file("b", b"file", 0o644)
            .link(b'2', "c", "/somewhere")
            .finish();
        let second = Tar::new().file("a", b"now a file", 0o644).dir("b", 0o750).dir("c", 0o755).finish();
        unpack(&tmp, &[first, second]).unwrap();
        let root = tmp.root();
        assert_eq!(fs::read_to_string(root.join("a")).unwrap(), "now a file");
        assert!(root.join("b").is_dir() && mode(&root.join("b")) == 0o750);
        assert!(fs::symlink_metadata(root.join("c")).unwrap().is_dir());
        // Writes into a directory that a lower layer made unwritable still land.
        let tmp = TempDir::new("perm");
        let first = Tar::new().dir("locked", 0o500).finish();
        let second = Tar::new().file("locked/f", b"in", 0o400).finish();
        unpack(&tmp, &[first, second]).unwrap();
        assert_eq!(fs::read_to_string(tmp.root().join("locked/f")).unwrap(), "in");
        fs::set_permissions(tmp.root().join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        // Replacing /proc with a symlink does not survive: Wisp needs a real directory.
        let tmp = TempDir::new("proc");
        unpack(&tmp, &[Tar::new().link(b'2', "proc", "/").finish()]).unwrap();
        assert!(fs::symlink_metadata(tmp.root().join("proc")).unwrap().is_dir());
    }
}
