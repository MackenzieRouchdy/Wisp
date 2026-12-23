//! Host-side filesystem helpers that never follow symlinks. Every operation
//! names a single entry relative to an already-open directory descriptor and
//! uses `O_NOFOLLOW`, so links left in a tree by a workload (or by an earlier
//! layer) cannot redirect a write outside it.
use crate::linux as sys;
use std::{
    ffi::OsStr,
    fs, io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path},
};

pub const ENOENT: i32 = 2;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const ELOOP: i32 = 40;

pub fn err_at(action: &str, name: &OsStr, e: io::Error) -> String {
    format!("{action} {} in evaluator staging: {e}", Path::new(name).display())
}

/// Remove whatever `name` is in `dir` (file, symlink or whole directory tree)
/// without following any symlink.
pub fn remove_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<(), String> {
    match sys::unlinkat_fd(dir, name) {
        Ok(()) => return Ok(()),
        Err(e) if e.raw_os_error() == Some(ENOENT) => return Ok(()),
        Err(e) if e.raw_os_error() == Some(EISDIR) => {}
        Err(e) => return Err(err_at("remove", name, e)),
    }
    // The directory may have had its permissions removed; restore owner
    // access through an O_PATH handle (never following a symlink) first.
    let path_fd = sys::openat_fd(Some(dir), name, sys::O_PATH | sys::O_NOFOLLOW, 0)
        .map_err(|e| err_at("inspect directory", name, e))?;
    sys::chmod_proc_fd(path_fd.as_fd(), 0o700)
        .map_err(|e| err_at("restore access to directory", name, e))?;
    drop(path_fd);
    let sub = sys::openat_fd(
        Some(dir),
        name,
        sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
        0,
    )
    .map_err(|e| err_at("open directory", name, e))?;
    let entries = fs::read_dir(format!("/proc/self/fd/{}", sub.as_raw_fd()))
        .map_err(|e| err_at("read directory", name, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| err_at("read directory", name, e))?;
        remove_at(sub.as_fd(), &entry.file_name())?;
    }
    drop(sub);
    sys::rmdirat_fd(dir, name).map_err(|e| err_at("remove directory", name, e))
}

/// Open `name` in `dir` as a real directory, creating it, or replacing a
/// non-directory (including a symlink) that is there. Never follows symlinks.
pub fn ensure_dir_at(dir: BorrowedFd<'_>, name: &OsStr, mode: u32) -> Result<OwnedFd, String> {
    let flags = sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW;
    match sys::openat_fd(Some(dir), name, flags, 0) {
        Ok(fd) => return Ok(fd),
        Err(e) if e.raw_os_error() == Some(ENOENT) => {}
        Err(e) if matches!(e.raw_os_error(), Some(ELOOP) | Some(ENOTDIR)) => {
            remove_at(dir, name)?;
        }
        Err(e) => return Err(err_at("open directory", name, e)),
    }
    sys::mkdirat_fd(dir, name, mode).map_err(|e| err_at("create directory", name, e))?;
    sys::openat_fd(Some(dir), name, flags, 0).map_err(|e| err_at("open directory", name, e))
}

/// Merge `src` into `dir/name`. Sources are read with lstat semantics, and
/// every destination step goes through a directory fd with `O_NOFOLLOW`, so a
/// symlink from an earlier layer can never redirect a later layer's write
/// outside the staging tree.
fn copy_merge_at(src: &Path, dir: BorrowedFd<'_>, name: &OsStr) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("inspect evaluator staging source {}: {e}", src.display()))?;
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        let target = fs::read_link(src)
            .map_err(|e| format!("read symlink {}: {e}", src.display()))?;
        remove_at(dir, name)?;
        sys::symlinkat_fd(target.as_os_str(), dir, name)
            .map_err(|e| err_at("create symlink", name, e))?;
        return Ok(());
    }
    if file_type.is_file() {
        let mut input = fs::OpenOptions::new()
            .read(true)
            .custom_flags(sys::O_NOFOLLOW)
            .open(src)
            .map_err(|e| format!("open {}: {e}", src.display()))?;
        remove_at(dir, name)?;
        let out = sys::openat_fd(
            Some(dir),
            name,
            sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW,
            0o600,
        )
        .map_err(|e| err_at("create file", name, e))?;
        let mut output = fs::File::from(out);
        io::copy(&mut input, &mut output).map_err(|e| err_at("copy file", name, e))?;
        sys::fchmod_fd(output.as_fd(), meta.mode() & 0o777)
            .map_err(|e| err_at("set mode of", name, e))?;
        return Ok(());
    }
    if file_type.is_dir() {
        let sub = ensure_dir_at(dir, name, 0o755)?;
        for entry in fs::read_dir(src)
            .map_err(|e| format!("read dir {}: {e}", src.display()))?
        {
            let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
            copy_merge_at(&entry.path(), sub.as_fd(), &entry.file_name())?;
        }
        return Ok(());
    }
    Err(format!(
        "unsupported file type in evaluator staging: {}",
        src.display()
    ))
}

/// Merge `src` into `stage_root/<rel>`, creating (and replacing non-directory
/// entries on) the intermediate components without following symlinks.
pub fn copy_merge(src: &Path, stage_root: &Path, rel: &Path) -> Result<(), String> {
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::CurDir => {}
            _ => {
                return Err(format!(
                    "evaluator staging path {} must be relative and normal",
                    rel.display()
                ))
            }
        }
    }
    let last = parts.pop().ok_or("empty evaluator staging path")?;
    let mut dir = sys::openat_fd(
        None,
        stage_root.as_os_str(),
        sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
        0,
    )
    .map_err(|e| format!("open evaluator staging dir: {e}"))?;
    for part in &parts {
        dir = ensure_dir_at(dir.as_fd(), part, 0o755)?;
    }
    copy_merge_at(src, dir.as_fd(), &last)
}
