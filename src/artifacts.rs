//! Safe host-to-sandbox input staging and post-exit sandbox-to-host artifact
//! export. All sandbox reads operate on `upper/` only after the sandbox cgroup
//! is empty (`populated 0`), walking component-by-component with `O_NOFOLLOW`
//! directory FDs so untrusted symlinks can never escape onto the host.
use crate::{
    cli::{ExportLimits, Transfer},
    linux as sys,
};
use std::{
    collections::{HashMap, VecDeque},
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

const MAX_DEPTH: usize = 64;
const MAX_SYMLINK_HOPS: usize = 40;
const COPY_CHUNK_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportStats {
    pub entries: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct PreparedExport {
    pub sandbox: PathBuf,
    pub dest: PathBuf,
    pub preexisted_empty_dir: bool,
}

struct Budget {
    remaining_bytes: u64,
    remaining_files: u64,
}

impl Budget {
    fn new(limits: &ExportLimits) -> Self {
        Self {
            remaining_bytes: limits.max_bytes,
            remaining_files: limits.max_files,
        }
    }

    fn take_entry(&mut self) -> Result<(), String> {
        if self.remaining_files == 0 {
            return Err("export entry limit (--max-export-files) exceeded".into());
        }
        self.remaining_files -= 1;
        Ok(())
    }

    fn take_bytes(&mut self, count: u64) -> Result<(), String> {
        if count > self.remaining_bytes {
            return Err("export size limit (--max-export-bytes) exceeded".into());
        }
        self.remaining_bytes -= count;
        Ok(())
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn sandbox_components(sandbox: &Path) -> Result<Vec<OsString>, String> {
    let mut parts = Vec::new();
    for component in sandbox.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => parts.push(name.to_os_string()),
            _ => {
                return Err(format!(
                    "invalid normalized sandbox path {}",
                    sandbox.display()
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err("sandbox path cannot be /".into());
    }
    Ok(parts)
}

fn sanitize_file_mode(mode: u32) -> u32 {
    // Strip setuid, setgid, sticky, and group/world write; guarantee owner rw.
    (mode & 0o0755) | 0o0600
}

fn sanitize_dir_mode(mode: u32) -> u32 {
    // Strip setuid, setgid, sticky, and group/world write; guarantee owner rwx.
    (mode & 0o0755) | 0o0700
}

fn read_dir_names(dir_fd: BorrowedFd<'_>) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()))? {
        names.push(entry?.file_name());
    }
    names.sort();
    Ok(names)
}

fn opath_metadata(fd: BorrowedFd<'_>) -> io::Result<fs::Metadata> {
    // Duplicate is unnecessary: borrow via File without closing on drop.
    let file = unsafe { std::mem::ManuallyDrop::new(File::from_raw_fd_borrowed(fd)) };
    file.metadata()
}

trait BorrowedFile {
    unsafe fn from_raw_fd_borrowed(fd: BorrowedFd<'_>) -> File;
}
impl BorrowedFile for File {
    unsafe fn from_raw_fd_borrowed(fd: BorrowedFd<'_>) -> File {
        use std::os::fd::FromRawFd;
        unsafe { File::from_raw_fd(fd.as_raw_fd()) }
    }
}

fn is_char_whiteout(meta: &fs::Metadata) -> bool {
    meta.file_type().is_char_device() && meta.rdev() == 0
}

fn is_xattr_whiteout(file: &File) -> Result<bool, String> {
    for attr in ["user.overlay.whiteout", "trusted.overlay.whiteout"] {
        if sys::fhas_xattr(file.as_fd(), attr)
            .map_err(|e| format!("inspect overlay whiteout xattr {attr}: {e}"))?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_single_relative_symlink(
    parent_rel: &[OsString],
    target: &Path,
    label: &str,
) -> Result<(), String> {
    if target.as_os_str().is_empty() {
        return Err(format!("{label}: empty symlink target"));
    }
    if target.is_absolute() {
        return Err(format!(
            "{label}: absolute symlink target {} is not allowed",
            target.display()
        ));
    }
    let mut depth = parent_rel.len();
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                if depth == 0 {
                    return Err(format!(
                        "{label}: symlink target {} escapes root",
                        target.display()
                    ));
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "{label}: absolute symlink target {} is not allowed",
                    target.display()
                ));
            }
        }
    }
    Ok(())
}

/// Verify that no symlink — including multi-hop chains through other symlinks —
/// can ever escape above the exported/staged root or form a symlink loop.
fn verify_symlink_chains(
    symlinks: &HashMap<Vec<OsString>, PathBuf>,
    label: &str,
) -> Result<(), String> {
    for (link_path, target) in symlinks {
        let mut cur: Vec<OsString> = link_path[..link_path.len() - 1].to_vec();
        let mut queue: VecDeque<OsString> = VecDeque::new();
        push_target_front(&mut queue, target, label)?;
        let mut hops = 0usize;
        while let Some(part) = queue.pop_front() {
            if part == "." {
                continue;
            }
            if part == ".." {
                if cur.pop().is_none() {
                    return Err(format!(
                        "{label}: symlink chain from {} escapes root",
                        PathBuf::from_iter(link_path).display()
                    ));
                }
                continue;
            }
            cur.push(part);
            if let Some(next_target) = symlinks.get(&cur) {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(format!(
                        "{label}: symlink loop detected from {}",
                        PathBuf::from_iter(link_path).display()
                    ));
                }
                cur.pop();
                push_target_front(&mut queue, next_target, label)?;
            }
        }
    }
    Ok(())
}

fn push_target_front(
    queue: &mut VecDeque<OsString>,
    target: &Path,
    label: &str,
) -> Result<(), String> {
    let mut components = Vec::new();
    for component in target.components() {
        match component {
            Component::CurDir => components.push(OsString::from(".")),
            Component::ParentDir => components.push(OsString::from("..")),
            Component::Normal(name) => components.push(name.to_os_string()),
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "{label}: absolute symlink target {} is not allowed",
                    target.display()
                ));
            }
        }
    }
    for part in components.into_iter().rev() {
        queue.push_front(part);
    }
    Ok(())
}

fn copy_file_bounded(
    src: &mut File,
    dst: &mut File,
    mut budget: Option<&mut Budget>,
    label: &str,
) -> Result<(), String> {
    let mut buf = [0_u8; COPY_CHUNK_BYTES];
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| format!("read {label}: {e}"))?;
        if n == 0 {
            break;
        }
        if let Some(b) = budget.as_deref_mut() {
            b.take_bytes(n as u64)?;
        }
        dst.write_all(&buf[..n])
            .map_err(|e| format!("write {label}: {e}"))?;
    }
    Ok(())
}

pub fn validate_exports(
    exports: &[Transfer],
    inputs: &[Transfer],
    rootfs: &Path,
) -> Result<Vec<PreparedExport>, String> {
    let mut canonical_inputs = Vec::with_capacity(inputs.len());
    for input in inputs {
        let resolved = fs::canonicalize(&input.host).map_err(|e| {
            format!(
                "cannot resolve --input host path {}: {e}",
                input.host.display()
            )
        })?;
        canonical_inputs.push(resolved);
    }

    let mut prepared: Vec<PreparedExport> = Vec::with_capacity(exports.len());
    for export in exports {
        let name = export.host.file_name().ok_or_else(|| {
            format!(
                "invalid --export host destination {}",
                export.host.display()
            )
        })?;
        if name == "." || name == ".." {
            return Err(format!(
                "invalid --export host destination {}",
                export.host.display()
            ));
        }
        let raw_parent = match export.host.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let canonical_parent = fs::canonicalize(raw_parent).map_err(|e| {
            format!(
                "cannot resolve --export destination parent {}: {e}",
                raw_parent.display()
            )
        })?;
        if !canonical_parent.is_dir() {
            return Err(format!(
                "--export destination parent {} must be a directory",
                canonical_parent.display()
            ));
        }
        let dest = canonical_parent.join(name);
        if paths_overlap(&dest, rootfs) {
            return Err(format!(
                "--export destination {} cannot overlap --rootfs",
                dest.display()
            ));
        }
        for input_path in &canonical_inputs {
            if paths_overlap(&dest, input_path) {
                return Err(format!(
                    "--export destination {} cannot overlap --input source {}",
                    dest.display(),
                    input_path.display()
                ));
            }
        }
        for prev in &prepared {
            if paths_overlap(&dest, &prev.dest) {
                return Err(format!(
                    "--export destination {} overlaps another --export destination {}",
                    dest.display(),
                    prev.dest.display()
                ));
            }
        }
        let preexisted_empty_dir = match fs::symlink_metadata(&dest) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(format!(
                    "cannot inspect --export destination {}: {err}",
                    dest.display()
                ));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "--export destination {} must not be a symlink",
                        dest.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "--export destination {} already exists",
                        dest.display()
                    ));
                }
                let mut entries = fs::read_dir(&dest).map_err(|e| {
                    format!(
                        "cannot inspect --export destination {}: {e}",
                        dest.display()
                    )
                })?;
                if entries.next().transpose().map_err(|e| {
                    format!(
                        "cannot read --export destination {}: {e}",
                        dest.display()
                    )
                })?.is_some() {
                    return Err(format!(
                        "--export destination {} already exists and is not empty",
                        dest.display()
                    ));
                }
                true
            }
        };
        prepared.push(PreparedExport {
            sandbox: export.sandbox.clone(),
            dest,
            preexisted_empty_dir,
        });
    }
    Ok(prepared)
}

fn check_no_rootfs_symlink_ancestors(rootfs: &Path, components: &[OsString]) -> Result<(), String> {
    let mut current = rootfs.to_path_buf();
    for part in &components[..components.len() - 1] {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(format!(
                    "cannot inspect rootfs path {}: {err}",
                    current.display()
                ));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "sandbox path traverses symlink {} in base rootfs",
                        current.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "sandbox path parent {} is not a directory in base rootfs",
                        current.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn ensure_upper_parent(upper_root: &Path, components: &[OsString]) -> Result<OwnedFd, String> {
    let mut dir_fd = sys::openat_fd(
        None,
        upper_root.as_os_str(),
        sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
        0,
    )
    .map_err(|e| format!("open overlay upper directory: {e}"))?;
    for part in &components[..components.len() - 1] {
        match sys::mkdirat_fd(dir_fd.as_fd(), part, 0o755) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "create staged parent directory {}: {err}",
                    Path::new(part).display()
                ));
            }
        }
        dir_fd = sys::openat_fd(
            Some(dir_fd.as_fd()),
            part,
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
            0,
        )
        .map_err(|e| {
            format!(
                "open staged parent directory {}: {e}",
                Path::new(part).display()
            )
        })?;
    }
    Ok(dir_fd)
}

pub fn stage_inputs(
    inputs: &[Transfer],
    upper_root: &Path,
    rootfs: &Path,
    writable: &[PathBuf],
) -> Result<(), String> {
    for input in inputs {
        let canonical_host = fs::canonicalize(&input.host).map_err(|e| {
            format!(
                "cannot resolve --input host path {}: {e}",
                input.host.display()
            )
        })?;
        let meta = fs::metadata(&canonical_host).map_err(|e| {
            format!(
                "cannot inspect --input host path {}: {e}",
                canonical_host.display()
            )
        })?;
        if !meta.is_file() && !meta.is_dir() {
            return Err(format!(
                "--input host path {} must be a regular file or directory",
                canonical_host.display()
            ));
        }
        if meta.is_file() && writable.iter().any(|w| w == &input.sandbox) {
            return Err(format!(
                "cannot stage regular file onto writable directory {}",
                input.sandbox.display()
            ));
        }
        let components = sandbox_components(&input.sandbox)?;
        check_no_rootfs_symlink_ancestors(rootfs, &components)?;
        let parent_fd = ensure_upper_parent(upper_root, &components)?;
        let final_name = components.last().unwrap();
        if meta.is_file() {
            let mut src = File::open(&canonical_host).map_err(|e| {
                format!(
                    "cannot open --input file {}: {e}",
                    canonical_host.display()
                )
            })?;
            let dst_fd = sys::openat_fd(
                Some(parent_fd.as_fd()),
                final_name,
                sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW,
                0o600,
            )
            .map_err(|e| format!("stage --input file {}: {e}", input.sandbox.display()))?;
            let mut dst = File::from(dst_fd);
            copy_file_bounded(&mut src, &mut dst, None, "--input file")?;
            sys::fchmod_fd(dst.as_fd(), sanitize_file_mode(meta.mode()))
                .map_err(|e| format!("set permissions on staged file: {e}"))?;
        } else {
            let src_dir = sys::openat_fd(
                None,
                canonical_host.as_os_str(),
                sys::O_RDONLY | sys::O_DIRECTORY,
                0,
            )
            .map_err(|e| {
                format!(
                    "cannot open --input directory {}: {e}",
                    canonical_host.display()
                )
            })?;
            match sys::mkdirat_fd(parent_fd.as_fd(), final_name, 0o700) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(format!(
                        "create staged directory {}: {err}",
                        input.sandbox.display()
                    ));
                }
            }
            let dst_dir = sys::openat_fd(
                Some(parent_fd.as_fd()),
                final_name,
                sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
                0,
            )
            .map_err(|e| {
                format!(
                    "open staged directory {}: {e}",
                    input.sandbox.display()
                )
            })?;
            let mut symlinks = HashMap::new();
            let mut rel = Vec::new();
            copy_dir_tree(
                src_dir.as_fd(),
                dst_dir.as_fd(),
                &mut rel,
                0,
                &mut symlinks,
                None,
                false,
                "--input",
            )?;
            verify_symlink_chains(&symlinks, "--input")?;
            sys::fchmod_fd(dst_dir.as_fd(), sanitize_dir_mode(meta.mode()))
                .map_err(|e| format!("set permissions on staged directory: {e}"))?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn copy_dir_tree(
    src_dir: BorrowedFd<'_>,
    dst_dir: BorrowedFd<'_>,
    rel_path: &mut Vec<OsString>,
    depth: usize,
    symlinks: &mut HashMap<Vec<OsString>, PathBuf>,
    mut budget: Option<&mut Budget>,
    from_overlay_upper: bool,
    label: &str,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("{label}: directory nesting exceeds limit ({MAX_DEPTH})"));
    }
    let names = read_dir_names(src_dir)
        .map_err(|e| format!("{label}: read directory entries: {e}"))?;
    for name in names {
        let entry_opath = sys::openat_fd(Some(src_dir), &name, sys::O_PATH | sys::O_NOFOLLOW, 0)
            .map_err(|e| format!("{label}: inspect entry {}: {e}", Path::new(&name).display()))?;
        let meta = opath_metadata(entry_opath.as_fd())
            .map_err(|e| format!("{label}: stat entry {}: {e}", Path::new(&name).display()))?;
        let ftype = meta.file_type();
        if from_overlay_upper && is_char_whiteout(&meta) {
            continue;
        }
        if ftype.is_symlink() {
            let target_os = sys::readlinkat_os(src_dir, &name)
                .map_err(|e| format!("{label}: read symlink {}: {e}", Path::new(&name).display()))?;
            let target = PathBuf::from(&target_os);
            validate_single_relative_symlink(rel_path, &target, label)?;
            if let Some(b) = budget.as_deref_mut() {
                b.take_entry()?;
            }
            sys::symlinkat_fd(&target_os, dst_dir, &name)
                .map_err(|e| format!("{label}: create symlink {}: {e}", Path::new(&name).display()))?;
            let mut link_rel = rel_path.clone();
            link_rel.push(name);
            symlinks.insert(link_rel, target);
        } else if ftype.is_file() {
            let orig_mode = meta.mode();
            if from_overlay_upper && (orig_mode & 0o400) == 0 {
                sys::chmod_proc_fd(entry_opath.as_fd(), (orig_mode & 0o777) | 0o400)
                    .map_err(|e| format!("{label}: restore file read access: {e}"))?;
            }
            let src_fd = sys::openat_fd(Some(src_dir), &name, sys::O_RDONLY | sys::O_NOFOLLOW, 0)
                .map_err(|e| format!("{label}: open file {}: {e}", Path::new(&name).display()))?;
            let mut src_file = File::from(src_fd);
            if !src_file
                .metadata()
                .map_err(|e| format!("{label}: verify file {}: {e}", Path::new(&name).display()))?
                .is_file()
            {
                return Err(format!("{label}: entry {} is not a regular file", Path::new(&name).display()));
            }
            if from_overlay_upper && is_xattr_whiteout(&src_file)? {
                continue;
            }
            if let Some(b) = budget.as_deref_mut() {
                b.take_entry()?;
            }
            let dst_fd = sys::openat_fd(
                Some(dst_dir),
                &name,
                sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW,
                0o600,
            )
            .map_err(|e| format!("{label}: create file {}: {e}", Path::new(&name).display()))?;
            let mut dst_file = File::from(dst_fd);
            copy_file_bounded(&mut src_file, &mut dst_file, budget.as_deref_mut(), label)?;
            sys::fchmod_fd(dst_file.as_fd(), sanitize_file_mode(orig_mode))
                .map_err(|e| format!("{label}: set file permissions: {e}"))?;
        } else if ftype.is_dir() {
            if let Some(b) = budget.as_deref_mut() {
                b.take_entry()?;
            }
            let orig_mode = meta.mode();
            if from_overlay_upper && (orig_mode & 0o500) != 0o500 {
                sys::chmod_proc_fd(entry_opath.as_fd(), (orig_mode & 0o777) | 0o700)
                    .map_err(|e| format!("{label}: restore directory access: {e}"))?;
            }
            let child_src = sys::openat_fd(
                Some(src_dir),
                &name,
                sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
                0,
            )
            .map_err(|e| format!("{label}: open directory {}: {e}", Path::new(&name).display()))?;
            sys::mkdirat_fd(dst_dir, &name, 0o700)
                .map_err(|e| format!("{label}: create directory {}: {e}", Path::new(&name).display()))?;
            let child_dst = sys::openat_fd(
                Some(dst_dir),
                &name,
                sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
                0,
            )
            .map_err(|e| format!("{label}: open destination directory {}: {e}", Path::new(&name).display()))?;
            rel_path.push(name);
            let res = copy_dir_tree(
                child_src.as_fd(),
                child_dst.as_fd(),
                rel_path,
                depth + 1,
                symlinks,
                budget.as_deref_mut(),
                from_overlay_upper,
                label,
            );
            rel_path.pop();
            res?;
            sys::fchmod_fd(child_dst.as_fd(), sanitize_dir_mode(orig_mode))
                .map_err(|e| format!("{label}: set directory permissions: {e}"))?;
        } else {
            return Err(format!(
                "{label}: refusing to transfer special file {}",
                Path::new(&name).display()
            ));
        }
    }
    Ok(())
}

enum UpperLookup {
    Untouched,
    Deleted,
    File { file: File, mode: u32 },
    Dir { fd: OwnedFd, mode: u32 },
}

fn lookup_in_upper(upper_fd: BorrowedFd<'_>, components: &[OsString]) -> Result<UpperLookup, String> {
    let mut owned_dir: Option<OwnedFd> = None;

    for (idx, part) in components.iter().enumerate() {
        let cur_dir = owned_dir.as_ref().map_or(upper_fd, |fd| fd.as_fd());
        let is_last = idx + 1 == components.len();
        let entry_opath = match sys::openat_fd(
            Some(cur_dir),
            part,
            sys::O_PATH | sys::O_NOFOLLOW,
            0,
        ) {
            Ok(fd) => fd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(UpperLookup::Untouched),
            Err(err) => {
                return Err(format!(
                    "--export: inspect sandbox path component {}: {err}",
                    Path::new(part).display()
                ));
            }
        };
        let meta = opath_metadata(entry_opath.as_fd()).map_err(|e| {
            format!(
                "--export: stat sandbox path component {}: {e}",
                Path::new(part).display()
            )
        })?;
        let ftype = meta.file_type();
        if is_char_whiteout(&meta) {
            return Ok(UpperLookup::Deleted);
        }
        if ftype.is_symlink() {
            return Err(format!(
                "--export: refusing to traverse or export symlink at {}",
                Path::new(part).display()
            ));
        }
        if !is_last {
            if ftype.is_file() {
                return Ok(UpperLookup::Deleted);
            }
            if !ftype.is_dir() {
                return Err(format!(
                    "--export: non-directory component {} in export path",
                    Path::new(part).display()
                ));
            }
            let mode = meta.mode();
            if (mode & 0o500) != 0o500 {
                sys::chmod_proc_fd(entry_opath.as_fd(), (mode & 0o777) | 0o700)
                    .map_err(|e| format!("--export: restore directory access: {e}"))?;
            }
            owned_dir = Some(
                sys::openat_fd(
                    Some(cur_dir),
                    part,
                    sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
                    0,
                )
                .map_err(|e| format!("--export: open sandbox directory: {e}"))?,
            );
        } else if ftype.is_file() {
            let mode = meta.mode();
            if (mode & 0o400) == 0 {
                sys::chmod_proc_fd(entry_opath.as_fd(), (mode & 0o777) | 0o400)
                    .map_err(|e| format!("--export: restore file read access: {e}"))?;
            }
            let file = File::from(
                sys::openat_fd(Some(cur_dir), part, sys::O_RDONLY | sys::O_NOFOLLOW, 0)
                    .map_err(|e| format!("--export: open sandbox file: {e}"))?,
            );
            if !file
                .metadata()
                .map_err(|e| format!("--export: stat sandbox file: {e}"))?
                .is_file()
            {
                return Err("--export: target is not a regular file".into());
            }
            if is_xattr_whiteout(&file)? {
                return Ok(UpperLookup::Deleted);
            }
            return Ok(UpperLookup::File { file, mode });
        } else if ftype.is_dir() {
            let mode = meta.mode();
            if (mode & 0o500) != 0o500 {
                sys::chmod_proc_fd(entry_opath.as_fd(), (mode & 0o777) | 0o700)
                    .map_err(|e| format!("--export: restore directory access: {e}"))?;
            }
            let fd = sys::openat_fd(
                Some(cur_dir),
                part,
                sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
                0,
            )
            .map_err(|e| format!("--export: open sandbox directory: {e}"))?;
            return Ok(UpperLookup::Dir { fd, mode });
        } else {
            return Err(format!(
                "--export: refusing to export special file at {}",
                Path::new(part).display()
            ));
        }
    }
    unreachable!()
}

fn rootfs_has_real_dir(rootfs: &Path, components: &[OsString]) -> bool {
    let mut current = rootfs.to_path_buf();
    for part in components {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            _ => return false,
        }
    }
    true
}

fn remove_tree_no_follow(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    remove_tree_no_follow(&entry.path());
                }
            }
            let _ = fs::remove_dir(path);
        } else {
            let _ = fs::remove_file(path);
        }
    }
}

fn rollback_dest(export: &PreparedExport) {
    if export.preexisted_empty_dir {
        if let Ok(entries) = fs::read_dir(&export.dest) {
            for entry in entries.flatten() {
                remove_tree_no_follow(&entry.path());
            }
        }
    } else {
        remove_tree_no_follow(&export.dest);
    }
}

fn export_one(
    export: &PreparedExport,
    upper_fd: BorrowedFd<'_>,
    rootfs: &Path,
    inputs_dir: Option<&Path>,
    budget: &mut Budget,
    allow_missing: bool,
) -> Result<(), String> {
    let components = sandbox_components(&export.sandbox)?;
    let dest_parent = export.dest.parent().ok_or("export destination missing parent")?;
    let dest_name = export.dest.file_name().ok_or("export destination missing filename")?;
    let dest_parent_fd = sys::openat_fd(
        None,
        dest_parent.as_os_str(),
        sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
        0,
    )
    .map_err(|e| format!("open --export parent directory {}: {e}", dest_parent.display()))?;

    match lookup_in_upper(upper_fd, &components)? {
        UpperLookup::Untouched => {
            if rootfs_has_real_dir(rootfs, &components)
                || inputs_dir.is_some_and(|dir| rootfs_has_real_dir(dir, &components))
            {
                budget.take_entry()?;
                if !export.preexisted_empty_dir {
                    sys::mkdirat_fd(dest_parent_fd.as_fd(), dest_name, 0o700).map_err(|e| {
                        format!(
                            "create --export directory {}: {e}",
                            export.dest.display()
                        )
                    })?;
                }
                Ok(())
            } else if allow_missing {
                eprintln!(
                    "wisp: export skipped for {}: not created before exit",
                    export.sandbox.display()
                );
                Ok(())
            } else {
                Err(format!(
                    "--export path {} was not created in the sandbox",
                    export.sandbox.display()
                ))
            }
        }
        UpperLookup::Deleted => {
            if allow_missing {
                eprintln!(
                    "wisp: export skipped for {}: removed before exit",
                    export.sandbox.display()
                );
                Ok(())
            } else {
                Err(format!(
                    "--export path {} was removed in the sandbox",
                    export.sandbox.display()
                ))
            }
        }
        UpperLookup::File { mut file, mode } => {
            if export.preexisted_empty_dir {
                return Err(format!(
                    "--export {} is a file, but host destination {} is a directory",
                    export.sandbox.display(),
                    export.dest.display()
                ));
            }
            budget.take_entry()?;
            let dst_fd = sys::openat_fd(
                Some(dest_parent_fd.as_fd()),
                dest_name,
                sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW,
                0o600,
            )
            .map_err(|e| format!("create --export file {}: {e}", export.dest.display()))?;
            let mut dst = File::from(dst_fd);
            let result = copy_file_bounded(&mut file, &mut dst, Some(budget), "--export")
                .and_then(|()| {
                    sys::fchmod_fd(dst.as_fd(), sanitize_file_mode(mode))
                        .map_err(|e| format!("set permissions on exported file: {e}"))
                });
            if result.is_err() {
                drop(dst);
                rollback_dest(export);
            }
            result
        }
        UpperLookup::Dir { fd: src_dir, mode } => {
            budget.take_entry()?;
            if !export.preexisted_empty_dir {
                sys::mkdirat_fd(dest_parent_fd.as_fd(), dest_name, 0o700).map_err(|e| {
                    format!(
                        "create --export directory {}: {e}",
                        export.dest.display()
                    )
                })?;
            }
            let result = (|| -> Result<(), String> {
                let dst_dir = sys::openat_fd(
                    Some(dest_parent_fd.as_fd()),
                    dest_name,
                    sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
                    0,
                )
                .map_err(|e| {
                    format!(
                        "open --export directory {}: {e}",
                        export.dest.display()
                    )
                })?;
                let mut symlinks = HashMap::new();
                let mut rel = Vec::new();
                copy_dir_tree(
                    src_dir.as_fd(),
                    dst_dir.as_fd(),
                    &mut rel,
                    0,
                    &mut symlinks,
                    Some(budget),
                    true,
                    "--export",
                )?;
                verify_symlink_chains(&symlinks, "--export")?;
                sys::fchmod_fd(dst_dir.as_fd(), sanitize_dir_mode(mode))
                    .map_err(|e| format!("set permissions on exported directory: {e}"))?;
                Ok(())
            })();
            if result.is_err() {
                rollback_dest(export);
            }
            result
        }
    }
}

pub fn export_all(
    exports: &[PreparedExport],
    upper_fd: BorrowedFd<'_>,
    rootfs: &Path,
    inputs_dir: Option<&Path>,
    limits: &ExportLimits,
    allow_missing: bool,
) -> Result<ExportStats, String> {
    if exports.is_empty() {
        return Ok(ExportStats::default());
    }
    let mut budget = Budget::new(limits);
    let mut completed: Vec<&PreparedExport> = Vec::new();
    for export in exports {
        if let Err(err) = export_one(export, upper_fd, rootfs, inputs_dir, &mut budget, allow_missing) {
            for prev in completed {
                rollback_dest(prev);
            }
            return Err(err);
        }
        completed.push(export);
    }
    Ok(ExportStats {
        entries: limits.max_files - budget.remaining_files,
        bytes: limits.max_bytes - budget.remaining_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::symlink,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn export_from_path(
        exports: &[PreparedExport],
        upper_root: &Path,
        rootfs: &Path,
        limits: &ExportLimits,
        allow_missing: bool,
    ) -> Result<ExportStats, String> {
        let fd = sys::openat_fd(
            None,
            upper_root.as_os_str(),
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
            0,
        )
        .map_err(|e| format!("open test upper directory: {e}"))?;
        export_all(exports, fd.as_fd(), rootfs, None, limits, allow_missing)
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = PathBuf::from(format!(
                "/tmp/wisp-artifacts-test-{tag}-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            remove_tree_no_follow(&self.0);
        }
    }

    #[test]
    fn preserves_safe_relative_symlinks_and_rejects_escapes_and_chains() {
        let tmp = TempDir::new("symlinks");
        let rootfs = tmp.0.join("rootfs");
        let upper = tmp.0.join("upper");
        fs::create_dir_all(rootfs.join("workspace")).unwrap();
        fs::create_dir_all(upper.join("workspace/sub")).unwrap();
        fs::write(upper.join("workspace/data.txt"), "hello").unwrap();
        symlink("../data.txt", upper.join("workspace/sub/good-link")).unwrap();
        symlink("sub/good-link", upper.join("workspace/chain-ok")).unwrap();

        let dest = tmp.0.join("out-ok");
        let exports = vec![Transfer {
            host: dest.clone(),
            sandbox: "/workspace".into(),
        }];
        let prepared = validate_exports(&exports, &[], &rootfs).unwrap();
        export_from_path(&prepared, &upper, &rootfs, &ExportLimits::default(), false).unwrap();
        assert_eq!(fs::read_to_string(dest.join("data.txt")).unwrap(), "hello");
        assert_eq!(
            fs::read_link(dest.join("sub/good-link")).unwrap(),
            PathBuf::from("../data.txt")
        );
        assert_eq!(
            fs::read_link(dest.join("chain-ok")).unwrap(),
            PathBuf::from("sub/good-link")
        );

        // Absolute symlink must be rejected and partial destination rolled back.
        let upper_abs = tmp.0.join("upper-abs");
        fs::create_dir_all(upper_abs.join("workspace")).unwrap();
        fs::write(upper_abs.join("workspace/ok.txt"), "ok").unwrap();
        symlink("/etc/passwd", upper_abs.join("workspace/evil")).unwrap();
        let dest_abs = tmp.0.join("out-abs");
        let prepared = validate_exports(
            &[Transfer { host: dest_abs.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        assert!(export_from_path(&prepared, &upper_abs, &rootfs, &ExportLimits::default(), false).is_err());
        assert!(!dest_abs.exists());

        // Relative escape symlink must be rejected.
        let upper_rel = tmp.0.join("upper-rel");
        fs::create_dir_all(upper_rel.join("workspace/a")).unwrap();
        symlink("../../etc/passwd", upper_rel.join("workspace/a/escape")).unwrap();
        let dest_rel = tmp.0.join("out-rel");
        let prepared = validate_exports(
            &[Transfer { host: dest_rel.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        assert!(export_from_path(&prepared, &upper_rel, &rootfs, &ExportLimits::default(), false).is_err());
        assert!(!dest_rel.exists());

        // Multi-hop symlink chain escape (a/sub -> .., a/escape -> sub/..) must be rejected!
        let upper_chain = tmp.0.join("upper-chain");
        fs::create_dir_all(upper_chain.join("workspace/a")).unwrap();
        symlink("..", upper_chain.join("workspace/a/sub")).unwrap();
        symlink("sub/..", upper_chain.join("workspace/a/escape")).unwrap();
        let dest_chain = tmp.0.join("out-chain");
        let prepared = validate_exports(
            &[Transfer { host: dest_chain.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        let err = export_from_path(&prepared, &upper_chain, &rootfs, &ExportLimits::default(), false)
            .unwrap_err();
        assert!(err.contains("symlink chain"), "{err}");
        assert!(!dest_chain.exists());

        // Symlink loop must be rejected.
        let upper_loop = tmp.0.join("upper-loop");
        fs::create_dir_all(upper_loop.join("workspace")).unwrap();
        symlink("b", upper_loop.join("workspace/a")).unwrap();
        symlink("a", upper_loop.join("workspace/b")).unwrap();
        let dest_loop = tmp.0.join("out-loop");
        let prepared = validate_exports(
            &[Transfer { host: dest_loop.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        let err = export_from_path(&prepared, &upper_loop, &rootfs, &ExportLimits::default(), false)
            .unwrap_err();
        assert!(err.contains("symlink loop"), "{err}");
        assert!(!dest_loop.exists());

        // Top-level symlink export must be rejected.
        let upper_top = tmp.0.join("upper-top");
        fs::create_dir_all(upper_top.join("workspace")).unwrap();
        symlink("other.txt", upper_top.join("workspace/result.txt")).unwrap();
        let dest_top = tmp.0.join("out-top.txt");
        let prepared = validate_exports(
            &[Transfer { host: dest_top.clone(), sandbox: "/workspace/result.txt".into() }],
            &[],
            &rootfs,
        ).unwrap();
        assert!(export_from_path(&prepared, &upper_top, &rootfs, &ExportLimits::default(), false).is_err());
        assert!(!dest_top.exists());
    }

    #[test]
    fn enforces_byte_and_entry_limits_and_sanitizes_permissions() {
        let tmp = TempDir::new("limits");
        let rootfs = tmp.0.join("rootfs");
        let upper = tmp.0.join("upper");
        fs::create_dir_all(rootfs.join("workspace")).unwrap();
        fs::create_dir_all(upper.join("workspace/locked")).unwrap();
        let file = upper.join("workspace/locked/script.sh");
        fs::write(&file, "0123456789abcdef").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o4777)).unwrap();
        fs::set_permissions(upper.join("workspace/locked"), fs::Permissions::from_mode(0o000)).unwrap();

        // Byte limit exceeded -> fails and rolls back.
        let dest_small = tmp.0.join("out-small");
        let prepared = validate_exports(
            &[Transfer { host: dest_small.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        let err = export_from_path(
            &prepared,
            &upper,
            &rootfs,
            &ExportLimits { max_bytes: 8, max_files: 64 },
            false,
        ).unwrap_err();
        assert!(err.contains("--max-export-bytes"), "{err}");
        assert!(!dest_small.exists());

        // Entry limit exceeded -> fails and rolls back.
        let dest_few = tmp.0.join("out-few");
        let prepared = validate_exports(
            &[Transfer { host: dest_few.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        let err = export_from_path(
            &prepared,
            &upper,
            &rootfs,
            &ExportLimits { max_bytes: 1024, max_files: 2 },
            false,
        ).unwrap_err();
        assert!(err.contains("--max-export-files"), "{err}");
        assert!(!dest_few.exists());

        // Sufficient limits -> succeeds, handles 000 dir, strips setuid/group/world write.
        let dest_ok = tmp.0.join("out-ok");
        let prepared = validate_exports(
            &[Transfer { host: dest_ok.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        export_from_path(
            &prepared,
            &upper,
            &rootfs,
            &ExportLimits { max_bytes: 1024, max_files: 64 },
            false,
        ).unwrap();
        let out_file = dest_ok.join("locked/script.sh");
        assert_eq!(fs::read_to_string(&out_file).unwrap(), "0123456789abcdef");
        let mode = fs::metadata(&out_file).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o0755);
    }

    #[test]
    fn stages_inputs_and_validates_export_destinations() {
        let tmp = TempDir::new("inputs");
        let rootfs = tmp.0.join("rootfs");
        let upper = tmp.0.join("upper");
        fs::create_dir_all(rootfs.join("workspace")).unwrap();
        fs::create_dir_all(&upper).unwrap();

        let src_dir = tmp.0.join("src-dir");
        fs::create_dir_all(src_dir.join("nested")).unwrap();
        fs::write(src_dir.join("nested/a.txt"), "alpha").unwrap();
        symlink("../nested/a.txt", src_dir.join("nested/link.txt")).unwrap();
        let src_file = tmp.0.join("single.txt");
        fs::write(&src_file, "beta").unwrap();

        let inputs = vec![
            Transfer { host: src_dir.clone(), sandbox: "/workspace/repo".into() },
            Transfer { host: src_file.clone(), sandbox: "/inputs/single.txt".into() },
        ];
        stage_inputs(&inputs, &upper, &rootfs, &[PathBuf::from("/tmp"), PathBuf::from("/workspace")]).unwrap();
        assert_eq!(fs::read_to_string(upper.join("workspace/repo/nested/a.txt")).unwrap(), "alpha");
        assert_eq!(fs::read_to_string(upper.join("inputs/single.txt")).unwrap(), "beta");
        assert_eq!(
            fs::read_link(upper.join("workspace/repo/nested/link.txt")).unwrap(),
            PathBuf::from("../nested/a.txt")
        );

        // Cannot stage a file onto a writable directory.
        let bad = vec![Transfer { host: src_file.clone(), sandbox: "/workspace".into() }];
        assert!(stage_inputs(&bad, &upper, &rootfs, &[PathBuf::from("/workspace")]).is_err());

        // Export destination checks: reject overlap with input, non-empty dir, and symlink dest.
        assert!(validate_exports(
            &[Transfer { host: src_dir.clone(), sandbox: "/workspace".into() }],
            &inputs,
            &rootfs,
        ).is_err());
        let non_empty = tmp.0.join("non-empty");
        fs::create_dir_all(&non_empty).unwrap();
        fs::write(non_empty.join("existing"), "keep").unwrap();
        assert!(validate_exports(
            &[Transfer { host: non_empty, sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).is_err());
        let empty = tmp.0.join("empty");
        fs::create_dir_all(&empty).unwrap();
        let prepared = validate_exports(
            &[Transfer { host: empty.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        assert!(prepared[0].preexisted_empty_dir);
    }

    #[test]
    fn blocks_ancestor_symlinks_special_files_and_rolls_back_all_exports() {
        unsafe extern "C" {
            fn mkfifo(pathname: *const std::ffi::c_char, mode: u32) -> std::ffi::c_int;
        }
        let tmp = TempDir::new("adversarial");
        let rootfs = tmp.0.join("rootfs");
        let upper = tmp.0.join("upper");
        fs::create_dir_all(rootfs.join("workspace")).unwrap();
        fs::create_dir_all(upper.join("workspace")).unwrap();

        // Ancestor symlink in upper/ must be rejected even if the final component is a normal file.
        let secret_dir = tmp.0.join("host-secret");
        fs::create_dir_all(&secret_dir).unwrap();
        fs::write(secret_dir.join("key.txt"), "top-secret").unwrap();
        symlink(&secret_dir, upper.join("workspace/sub")).unwrap();
        let dest_anc = tmp.0.join("out-anc.txt");
        let prepared = validate_exports(
            &[Transfer { host: dest_anc.clone(), sandbox: "/workspace/sub/key.txt".into() }],
            &[],
            &rootfs,
        ).unwrap();
        assert!(export_from_path(&prepared, &upper, &rootfs, &ExportLimits::default(), true).is_err());
        assert!(!dest_anc.exists());

        // FIFO inside export tree must be rejected and pre-existing empty dir rolled back cleanly.
        let upper_fifo = tmp.0.join("upper-fifo");
        fs::create_dir_all(upper_fifo.join("workspace")).unwrap();
        fs::write(upper_fifo.join("workspace/a.txt"), "ok").unwrap();
        let fifo_path = upper_fifo.join("workspace/z-pipe");
        let fifo_c = sys::string(fifo_path.as_os_str()).unwrap();
        assert_eq!(unsafe { mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let pre_empty = tmp.0.join("pre-empty");
        fs::create_dir_all(&pre_empty).unwrap();
        let dest_first = tmp.0.join("first-out.txt");
        fs::write(upper_fifo.join("ok.txt"), "good").unwrap();
        let prepared = validate_exports(
            &[
                Transfer { host: dest_first.clone(), sandbox: "/ok.txt".into() },
                Transfer { host: pre_empty.clone(), sandbox: "/workspace".into() },
            ],
            &[],
            &rootfs,
        ).unwrap();
        assert!(export_from_path(&prepared, &upper_fifo, &rootfs, &ExportLimits::default(), false).is_err());
        assert!(!dest_first.exists(), "first export should roll back when second export fails");
        assert!(pre_empty.is_dir());
        assert_eq!(fs::read_dir(&pre_empty).unwrap().count(), 0);
    }

    #[test]
    fn handles_missing_untouched_and_whiteout_entries() {
        unsafe extern "C" {
            fn lsetxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *const std::ffi::c_void,
                size: usize,
                flags: std::ffi::c_int,
            ) -> std::ffi::c_int;
        }
        let tmp = TempDir::new("missing-whiteout");
        let rootfs = tmp.0.join("rootfs");
        let upper = tmp.0.join("upper");
        fs::create_dir_all(rootfs.join("workspace")).unwrap();
        fs::create_dir_all(&upper).unwrap();

        // Untouched rootfs dir exports as empty directory.
        let dest_empty = tmp.0.join("empty-ws");
        let prepared = validate_exports(
            &[Transfer { host: dest_empty.clone(), sandbox: "/workspace".into() }],
            &[],
            &rootfs,
        ).unwrap();
        export_from_path(&prepared, &upper, &rootfs, &ExportLimits::default(), false).unwrap();
        assert!(dest_empty.is_dir());
        assert_eq!(fs::read_dir(&dest_empty).unwrap().count(), 0);

        // Missing file fails when allow_missing=false, skips cleanly when allow_missing=true.
        let dest_missing = tmp.0.join("missing.txt");
        let prepared = validate_exports(
            &[Transfer { host: dest_missing.clone(), sandbox: "/workspace/missing.txt".into() }],
            &[],
            &rootfs,
        ).unwrap();
        assert!(export_from_path(&prepared, &upper, &rootfs, &ExportLimits::default(), false).is_err());
        assert!(!dest_missing.exists());
        export_from_path(&prepared, &upper, &rootfs, &ExportLimits::default(), true).unwrap();
        assert!(!dest_missing.exists());

        // Whiteout xattr (user.overlay.whiteout) is skipped during dir export and treated as deleted.
        fs::create_dir_all(upper.join("workspace")).unwrap();
        fs::write(upper.join("workspace/keep.txt"), "kept").unwrap();
        let wh = upper.join("workspace/deleted.txt");
        fs::write(&wh, "").unwrap();
        let wh_c = sys::string(wh.as_os_str()).unwrap();
        let attr_c = std::ffi::CString::new("user.overlay.whiteout").unwrap();
        let rc = unsafe { lsetxattr(wh_c.as_ptr(), attr_c.as_ptr(), std::ptr::null(), 0, 0) };
        if rc == 0 {
            let dest_ws = tmp.0.join("ws-wh");
            let prepared = validate_exports(
                &[Transfer { host: dest_ws.clone(), sandbox: "/workspace".into() }],
                &[],
                &rootfs,
            ).unwrap();
            export_from_path(&prepared, &upper, &rootfs, &ExportLimits::default(), false).unwrap();
            assert_eq!(fs::read_to_string(dest_ws.join("keep.txt")).unwrap(), "kept");
            assert!(!dest_ws.join("deleted.txt").exists());

            let dest_del = tmp.0.join("deleted-direct.txt");
            let prepared_del = validate_exports(
                &[Transfer { host: dest_del.clone(), sandbox: "/workspace/deleted.txt".into() }],
                &[],
                &rootfs,
            ).unwrap();
            assert!(export_from_path(&prepared_del, &upper, &rootfs, &ExportLimits::default(), false).is_err());
            assert!(!dest_del.exists());
        }
    }
}
