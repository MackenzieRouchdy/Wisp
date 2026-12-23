//! Persistent crash/SIGKILL recovery state.
//!
//! Each `wisp` supervisor creates a per-run `.state` file inside a private
//! `0700` state directory and holds an exclusive `flock` on it (`O_CLOEXEC`)
//! BEFORE creating its `/tmp/wisp-*` overlay directory or cgroup. While the
//! supervisor lives, `wisp --recover` sees `EWOULDBLOCK` and leaves the run
//! alone. If the supervisor dies via `SIGKILL` or crash, the kernel releases
//! the `flock`, allowing `wisp --recover` to kill and verify emptiness of the
//! orphaned cgroup before removing its backing storage and `.state` record.
use crate::{cgroup, linux as sys};
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub recovered: usize,
    pub active: usize,
    pub failed: usize,
}

pub struct RunRecord {
    dir_fd: OwnedFd,
    file_name: OsString,
    _lock_file: File,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRecord {
    run_id: String,
    run_dir: PathBuf,
    cgroup: PathBuf,
}

fn current_euid() -> u32 {
    unsafe { sys::geteuid() }
}

fn self_start_time() -> String {
    fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|text| {
            let after_comm = text.rsplit_once(')')?.1;
            after_comm.split_whitespace().nth(19).map(str::to_owned)
        })
        .unwrap_or_else(|| "0".into())
}

pub fn default_state_dir() -> PathBuf {
    let uid = current_euid();
    if let Some(runtime) = env::var_os("XDG_RUNTIME_DIR") {
        let base = PathBuf::from(runtime);
        if base.is_absolute()
            && fs::symlink_metadata(&base)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink() && m.uid() == uid)
        {
            return base.join("wisp");
        }
    }
    PathBuf::from(format!("/tmp/wisp-state-{uid}"))
}

fn verify_state_dir_fd(fd: BorrowedFd<'_>, path: &Path) -> Result<(), String> {
    use std::os::fd::FromRawFd;
    let file = unsafe { std::mem::ManuallyDrop::new(File::from_raw_fd(fd.as_raw_fd())) };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat state directory {}: {e}", path.display()))?;
    if !meta.is_dir() {
        return Err(format!("state path {} is not a directory", path.display()));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(format!(
            "state directory {} is not owned by current user (uid {euid})",
            path.display()
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(format!(
            "state directory {} must not have group or world permissions (expected 0700)",
            path.display()
        ));
    }
    Ok(())
}

fn open_state_dir(explicit: Option<&Path>, create: bool) -> Result<Option<(PathBuf, OwnedFd)>, String> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => default_state_dir(),
    };
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "cannot create state directory {}: {err}",
                    path.display()
                ));
            }
        }
    }
    let fd = match sys::openat_fd(
        None,
        path.as_os_str(),
        sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
        0,
    ) {
        Ok(fd) => fd,
        Err(err) if !create && err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "cannot open state directory {}: {err}",
                path.display()
            ));
        }
    };
    verify_state_dir_fd(fd.as_fd(), &path)?;
    Ok(Some((path, fd)))
}

fn is_valid_run_id(id: &str) -> bool {
    id.starts_with("wisp-")
        && id.len() > "wisp-".len()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_record_paths(record: &ParsedRecord, expected_id: &str) -> Result<(), String> {
    if !is_valid_run_id(&record.run_id) || record.run_id != expected_id {
        return Err(format!("invalid run_id '{}' in state record", record.run_id));
    }
    let expected_run_dir = Path::new("/tmp").join(&record.run_id);
    if record.run_dir != expected_run_dir {
        return Err(format!(
            "state record run_dir {} does not match expected {}",
            record.run_dir.display(),
            expected_run_dir.display()
        ));
    }
    if !record.cgroup.starts_with("/sys/fs/cgroup")
        || record
            .cgroup
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || record.cgroup.file_name().and_then(|n| n.to_str()) != Some(record.run_id.as_str())
    {
        return Err(format!(
            "state record cgroup {} is outside /sys/fs/cgroup or does not match {}",
            record.cgroup.display(),
            record.run_id
        ));
    }
    Ok(())
}

fn parse_record(contents: &str, expected_id: &str) -> Result<ParsedRecord, String> {
    let mut version = None;
    let mut run_id = None;
    let mut run_dir = None;
    let mut cgroup = None;
    for line in contents.lines() {
        let Some((key, val)) = line.split_once('=') else {
            return Err("malformed line in state record".into());
        };
        match key {
            "version" => version = Some(val),
            "run_id" => run_id = Some(val.to_owned()),
            "run_dir" => run_dir = Some(PathBuf::from(val)),
            "cgroup" => cgroup = Some(PathBuf::from(val)),
            "pid" | "starttime" => {}
            _ => return Err(format!("unknown key '{key}' in state record")),
        }
    }
    if version != Some("1") {
        return Err("unsupported or missing version in state record".into());
    }
    let record = ParsedRecord {
        run_id: run_id.ok_or("missing run_id in state record")?,
        run_dir: run_dir.ok_or("missing run_dir in state record")?,
        cgroup: cgroup.ok_or("missing cgroup in state record")?,
    };
    validate_record_paths(&record, expected_id)?;
    Ok(record)
}

pub fn restore_and_remove_run_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("cannot inspect run directory {}: {err}", path.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing to remove non-directory run path {}",
                    path.display()
                ));
            }
        }
    }
    restore_directory_access(path)
        .and_then(|()| fs::remove_dir_all(path))
        .map_err(|err| format!("cannot remove run directory {}: {err}", path.display()))
}

pub fn restore_directory_access(path: &Path) -> io::Result<()> {
    // Overlayfs creates work/work with mode 000. Commands can also create
    // inaccessible upper directories. Repair only directories in this run's
    // backing storage, after confirmation of emptiness, without following symlinks.
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            restore_directory_access(&entry.path())?;
        }
    }
    Ok(())
}

impl RunRecord {
    pub fn create(
        state_dir: Option<&Path>,
        run_id: &str,
        run_dir: &Path,
        cgroup: &Path,
    ) -> Result<Self, String> {
        if !is_valid_run_id(run_id) {
            return Err(format!("invalid run id {run_id}"));
        }
        let run_dir_str = run_dir
            .to_str()
            .ok_or("internal run directory must be UTF-8")?;
        let cgroup_str = cgroup
            .to_str()
            .ok_or("cgroup path must be UTF-8 for crash-recovery tracking")?;
        if run_dir_str.contains(['\n', '\r']) || cgroup_str.contains(['\n', '\r']) {
            return Err("run or cgroup path contains a newline".into());
        }
        let (_, dir_fd) = open_state_dir(state_dir, true)?.expect("create=true returns Some");
        let file_name = OsString::from(format!("{run_id}.state"));
        let fd = sys::openat_fd(
            Some(dir_fd.as_fd()),
            &file_name,
            sys::O_RDWR | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW,
            0o600,
        )
        .map_err(|e| format!("cannot create run state record: {e}"))?;
        let mut lock_file = File::from(fd);
        let locked = sys::try_flock_exclusive(lock_file.as_fd())
            .map_err(|e| format!("cannot lock run state record: {e}"))?;
        if !locked {
            return Err("unexpected lock contention on fresh run state record".into());
        }
        let body = format!(
            "version=1\nrun_id={run_id}\npid={}\nstarttime={}\nrun_dir={run_dir_str}\ncgroup={cgroup_str}\n",
            std::process::id(),
            self_start_time()
        );
        if let Err(err) = lock_file
            .write_all(body.as_bytes())
            .and_then(|()| lock_file.flush())
        {
            let _ = sys::unlinkat_fd(dir_fd.as_fd(), &file_name);
            return Err(format!("cannot write run state record: {err}"));
        }
        Ok(Self {
            dir_fd,
            file_name,
            _lock_file: lock_file,
        })
    }

    /// Unlink the state record after both cgroup and run storage are confirmed clean.
    pub fn remove(self) -> Result<(), String> {
        match sys::unlinkat_fd(self.dir_fd.as_fd(), &self.file_name) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("cannot remove run state record: {err}")),
        }
    }
}

pub fn sessions_dir(explicit: Option<&Path>, create: bool) -> Result<PathBuf, String> {
    let Some((state_path, _fd)) = open_state_dir(explicit, create)? else {
        let fallback = match explicit {
            Some(p) => p.to_path_buf(),
            None => default_state_dir(),
        };
        return Ok(fallback.join("sessions"));
    };
    let dir = state_path.join("sessions");
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "cannot create sessions directory {}: {err}",
                    dir.display()
                ));
            }
        }
        let fd = sys::openat_fd(
            None,
            dir.as_os_str(),
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
            0,
        )
        .map_err(|e| format!("cannot open sessions directory {}: {e}", dir.display()))?;
        verify_state_dir_fd(fd.as_fd(), &dir)?;
    }
    Ok(dir)
}

pub fn recover(state_dir: Option<&Path>) -> Result<RecoveryReport, String> {
    let Some((state_path, dir_fd)) = open_state_dir(state_dir, false)? else {
        return Ok(RecoveryReport::default());
    };
    let mut entries = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()))
        .map_err(|e| format!("cannot list state directory: {e}"))?
    {
        let entry = entry.map_err(|e| format!("cannot read state directory entry: {e}"))?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| s.ends_with(".state")) {
            entries.push(name);
        }
    }
    entries.sort();

    let mut report = RecoveryReport::default();
    for name in entries {
        let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".state")) else {
            continue;
        };
        let fd = match sys::openat_fd(Some(dir_fd.as_fd()), &name, sys::O_RDWR | sys::O_NOFOLLOW, 0) {
            Ok(fd) => fd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                eprintln!("wisp: recover: cannot open {}: {err}", Path::new(&name).display());
                report.failed += 1;
                continue;
            }
        };
        let mut file = File::from(fd);
        match file.metadata() {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                eprintln!(
                    "wisp: recover: skipping non-regular state file {}",
                    Path::new(&name).display()
                );
                report.failed += 1;
                continue;
            }
            Err(err) => {
                eprintln!("wisp: recover: cannot stat {}: {err}", Path::new(&name).display());
                report.failed += 1;
                continue;
            }
        }
        match sys::try_flock_exclusive(file.as_fd()) {
            Ok(false) => {
                report.active += 1;
                continue;
            }
            Ok(true) => {}
            Err(err) => {
                eprintln!("wisp: recover: cannot lock {}: {err}", Path::new(&name).display());
                report.failed += 1;
                continue;
            }
        }
        let mut contents = String::new();
        if let Err(err) = file.read_to_string(&mut contents) {
            eprintln!("wisp: recover: cannot read {}: {err}", Path::new(&name).display());
            report.failed += 1;
            continue;
        }
        if contents.trim().is_empty() {
            // Supervisor died before writing record contents (before creating cgroup/run_dir).
            if let Err(err) = sys::unlinkat_fd(dir_fd.as_fd(), &name) {
                eprintln!(
                    "wisp: recover: cannot remove empty state file {}: {err}",
                    Path::new(&name).display()
                );
                report.failed += 1;
            } else {
                report.recovered += 1;
            }
            continue;
        }
        let record = match parse_record(&contents, stem) {
            Ok(record) => record,
            Err(err) => {
                eprintln!("wisp: recover: {}: {err}", Path::new(&name).display());
                report.failed += 1;
                continue;
            }
        };
        // CRITICAL ORDERING: confirm cgroup is empty and removed BEFORE touching backing storage.
        if let Err(err) = cgroup::recover_path(&record.cgroup) {
            eprintln!(
                "wisp: recover: {} (retaining backing storage): {err}",
                record.run_id
            );
            report.failed += 1;
            continue;
        }
        if let Err(err) = restore_and_remove_run_dir(&record.run_dir) {
            eprintln!("wisp: recover: {}: {err}", record.run_id);
            report.failed += 1;
            continue;
        }
        if let Err(err) = sys::unlinkat_fd(dir_fd.as_fd(), &name) {
            eprintln!("wisp: recover: remove state record {}: {err}", record.run_id);
            report.failed += 1;
            continue;
        }
        report.recovered += 1;
    }

    // Prune stale detached-session sockets whose supervisor is no longer listening.
    let sess_dir = state_path.join("sessions");
    if let Ok(read_dir) = fs::read_dir(&sess_dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("sock") {
                continue;
            }
            if std::os::unix::net::UnixStream::connect(&path).is_err() {
                let _ = fs::remove_file(&path);
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::symlink,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn unique_nonce() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = PathBuf::from(format!(
                "/tmp/wisp-state-test-{tag}-{}-{}",
                std::process::id(),
                unique_nonce()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            if self.0.exists() {
                let _ = restore_directory_access(&self.0);
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn skips_active_locked_runs_and_recovers_dropped_orphans() {
        let state_dir = TempDir::new("active-orphan");
        let run_id = format!("wisp-{}-{}", std::process::id(), unique_nonce());
        let run_dir = PathBuf::from("/tmp").join(&run_id);
        let fake_cgroup = PathBuf::from("/sys/fs/cgroup/wisp-nonexistent-test").join(&run_id);
        let outside = TempDir::new("outside");
        let outside_marker = outside.0.join("keep");
        fs::write(&outside_marker, "untouched").unwrap();

        let record = RunRecord::create(Some(&state_dir.0), &run_id, &run_dir, &fake_cgroup).unwrap();
        fs::create_dir_all(run_dir.join("upper/locked")).unwrap();
        fs::write(run_dir.join("upper/locked/file"), "temp").unwrap();
        symlink(&outside.0, run_dir.join("upper/outside-link")).unwrap();
        fs::set_permissions(run_dir.join("upper/locked"), fs::Permissions::from_mode(0o0)).unwrap();

        // While the lock is held, recovery must report active=1 and leave run_dir intact.
        let while_live = recover(Some(&state_dir.0)).unwrap();
        assert_eq!(while_live, RecoveryReport { recovered: 0, active: 1, failed: 0 });
        assert!(run_dir.exists());

        // Dropping RunRecord without remove() simulates SIGKILL releasing the flock.
        drop(record);
        let after_crash = recover(Some(&state_dir.0)).unwrap();
        assert_eq!(after_crash, RecoveryReport { recovered: 1, active: 0, failed: 0 });
        assert!(!run_dir.exists());
        assert_eq!(fs::read_dir(&state_dir.0).unwrap().count(), 0);
        assert_eq!(fs::read_to_string(&outside_marker).unwrap(), "untouched");
    }

    #[test]
    fn rejects_tampered_state_records_and_insecure_state_dirs() {
        let state_dir = TempDir::new("tampered");
        let victim = TempDir::new("victim");
        let victim_file = victim.0.join("important");
        fs::write(&victim_file, "do-not-delete").unwrap();

        // Tampered record pointing run_dir at an arbitrary directory must fail and never delete it.
        let run_id = format!("wisp-{}-tamper", std::process::id());
        let state_file = state_dir.0.join(format!("{run_id}.state"));
        fs::write(
            &state_file,
            format!(
                "version=1\nrun_id={run_id}\npid=1\nstarttime=1\nrun_dir={}\ncgroup=/sys/fs/cgroup/{run_id}\n",
                victim.0.display()
            ),
        )
        .unwrap();
        let report = recover(Some(&state_dir.0)).unwrap();
        assert_eq!(report, RecoveryReport { recovered: 0, active: 0, failed: 1 });
        assert_eq!(fs::read_to_string(&victim_file).unwrap(), "do-not-delete");
        assert!(state_file.exists());

        // Empty truncated state file is cleaned cleanly.
        let empty_file = state_dir.0.join("wisp-1-empty.state");
        fs::write(&empty_file, "").unwrap();
        let report2 = recover(Some(&state_dir.0)).unwrap();
        assert_eq!(report2, RecoveryReport { recovered: 1, active: 0, failed: 1 });
        assert!(!empty_file.exists());

        // State directory with group/world permissions must be rejected.
        let loose_dir = TempDir::new("loose");
        fs::set_permissions(&loose_dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(recover(Some(&loose_dir.0)).is_err());

        // Symlinked state directory must be rejected.
        let link_parent = TempDir::new("link-parent");
        let link_path = link_parent.0.join("link");
        symlink(&state_dir.0, &link_path).unwrap();
        assert!(recover(Some(&link_path)).is_err());
    }
}
