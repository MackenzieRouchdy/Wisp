use crate::{hardening, linux as sys, network};
use std::{env, ffi::OsString, fs::{self, File, OpenOptions}, io::{Read, Write},
    os::unix::{fs::FileTypeExt, process::CommandExt}, path::{Path, PathBuf}, process::Command};

fn contextual<T>(result: std::io::Result<T>, what: &str) -> Result<T, String> {
    result.map_err(|e| format!("{what}: {e}"))
}

pub fn entry(args: impl Iterator<Item = OsString>) -> Result<(), String> {
    if unsafe { sys::getpid() } != 1 {
        return Err("internal setup must run as PID 1 in a fresh PID namespace".into());
    }
    let mut args = args;
    let rootfs = PathBuf::from(args.next().ok_or("internal setup missing rootfs")?);
    let run = PathBuf::from(args.next().ok_or("internal setup missing run directory")?);
    let parent_network = PathBuf::from(args.next().ok_or("internal setup missing parent network namespace")?);
    network::verify(&parent_network)?;
    let count: usize = args.next().and_then(|s| s.to_str().and_then(|s| s.parse().ok()))
        .ok_or("internal setup missing writable-path count")?;
    let writable: Vec<PathBuf> = args.by_ref().take(count).map(PathBuf::from).collect();
    let check = match args.next().as_deref() {
        Some(mode) if mode == "check" => true,
        Some(mode) if mode == "run" => false,
        _ => return Err("invalid internal setup mode".into()),
    };
    if writable.len() != count || args.next().as_deref() != Some(std::ffi::OsStr::new("--")) {
        return Err("invalid internal setup arguments".into());
    }
    let command: Vec<_> = args.collect();
    if command.is_empty() != check { return Err("invalid internal workload arguments".into()); }

    // All mounts occur before any capability is dropped. The host-loaded Rust
    // process continues running across pivot_root without a libc in the rootfs.
    sys::mount_fs(None, Path::new("/"), None, (1 << 18) | 16384, None)?;
    let lower = run.join("lower");
    let merged = run.join("merged");
    sys::mount_fs(Some(rootfs.as_os_str()), &lower, None, 4096, None)?;
    sys::make_bind_readonly(&lower)?;
    let options = format!("userxattr,lowerdir={},upperdir={},workdir={}",
        lower.display(), run.join("upper").display(), run.join("work").display());
    sys::mount_fs(Some("overlay".as_ref()), &merged, Some("overlay"), 0, Some(&options))?;
    // Procfs is mounted while the original procfs is still reachable.
    sys::mount_fs(Some("proc".as_ref()), &merged.join("proc"), Some("proc"), 2 | 4 | 8, None)?;
    sys::mount_fs(Some("tmpfs".as_ref()), &merged.join("dev"), Some("tmpfs"), 2 | 8,
        Some("size=1m,nr_inodes=64,mode=755"))?;
    for name in ["null", "zero", "random", "urandom"] {
        let source = Path::new("/dev").join(name);
        let target = merged.join("dev").join(name);
        contextual(File::create(&target), "prepare device mountpoint")?;
        sys::mount_fs(Some(source.as_os_str()), &target, None, 4096, None)?;
        // Retain usable device access; don't add nodev to these bind mounts.
        sys::mount_fs(None, &target, None, 4096 | 32 | 2 | 8, None)?;
    }
    contextual(env::set_current_dir(&merged), "enter merged filesystem")?;
    let old = format!(".oldroot-{}", run.file_name().unwrap().to_string_lossy());
    contextual(fs::create_dir(&old), "create old-root mountpoint")?;
    let dot = sys::string(".".as_ref())?;
    let old_c = sys::string(old.as_ref())?;
    sys::checked(unsafe { sys::syscall(sys::SYS_PIVOT_ROOT, dot.as_ptr(), old_c.as_ptr()) }, "pivot_root")?;
    contextual(env::set_current_dir("/"), "enter new root")?;
    let old = Path::new("/").join(old);
    sys::detach(&old)?;
    contextual(fs::remove_dir(old), "remove old-root mountpoint")?;
    // These defaults exist even if absent from the base. Additional writable
    // paths must already exist; typos must not silently create directories.
    for name in ["/tmp", "/workspace"] {
        contextual(fs::create_dir_all(name), "prepare default writable directory")?;
    }
    for name in ["null", "zero", "random", "urandom"] {
        let path = Path::new("/dev").join(name);
        let metadata = contextual(fs::metadata(&path), "inspect mounted device")?;
        if !metadata.file_type().is_char_device() {
            return Err(format!("{} is not a character device", path.display()));
        }
        let mut file = contextual(File::open(&path), "open mounted device")?;
        let mut byte = [0_u8; 1];
        let n = contextual(file.read(&mut byte), "read mounted device")?;
        if (name == "null" && n != 0) || (name != "null" && n != 1) {
            return Err(format!("{} failed device I/O probe", path.display()));
        }
    }
    contextual(OpenOptions::new().write(true).open("/dev/null")
        .and_then(|mut f| f.write_all(b"probe")), "write mounted /dev/null")?;

    hardening::apply(&writable)?;
    network::verify(&parent_network)?;
    if check { return Ok(()); }
    // Never execute workload code before every required protection succeeds.
    let error = Command::new(&command[0]).args(&command[1..]).exec();
    // Match shell conventions without treating a missing workload as a setup
    // failure. The Rust child exits directly so it does not run parent cleanup.
    eprintln!("wisp: cannot execute {:?}: {error}", command[0]);
    std::process::exit(if error.kind() == std::io::ErrorKind::NotFound { 127 } else { 126 });
}
