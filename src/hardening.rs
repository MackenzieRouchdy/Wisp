use crate::linux as sys;
use std::{fs::{self, File, OpenOptions}, io::{Read, Write}, mem::size_of,
    os::{fd::{AsRawFd, FromRawFd, OwnedFd}, unix::fs::{FileTypeExt, OpenOptionsExt}}, path::{Path, PathBuf}};

const READ: u64 = (1 << 0) | (1 << 2) | (1 << 3);
const HANDLED: u64 = (1 << 16) - 1; // All filesystem rights through ABI 5.
const WRITE_DIR: u64 = HANDLED & !((1 << 6) | (1 << 11) | (1 << 15));
const WRITE_DEVICE: u64 = (1 << 1) | (1 << 2) | (1 << 14);
const SECUREBITS: u64 = 1 | 2 | 4 | 8 | 32 | 64 | 128;

fn drop_capabilities(last: u32) -> Result<(), String> {
    sys::prctl_checked(28, SECUREBITS, "lock securebits against UID-0 capability restoration")?;
    sys::prctl_checked(47, 4, "clear ambient capabilities")?;
    for cap in 0..=last {
        sys::prctl_checked(24, cap.into(), "drop capability bounding set")?;
    }
    let header = sys::CapHeader { version: 0x20080522, pid: 0 };
    let data = [sys::CapData::default(); 2];
    sys::checked(unsafe { sys::capset(&header, data.as_ptr()) } as i64,
        "clear effective, permitted and inheritable capabilities")?;
    Ok(())
}

fn verify_capabilities(last: u32) -> Result<(), String> {
    let mut header = sys::CapHeader { version: 0x20080522, pid: 0 };
    let mut data = [sys::CapData::default(); 2];
    sys::checked(unsafe { sys::capget(&mut header, data.as_mut_ptr()) } as i64, "read capabilities")?;
    if data != [sys::CapData::default(); 2] { return Err("capabilities remain after dropping".into()); }
    for cap in 0..=last {
        if sys::prctl_checked(23, cap.into(), "verify capability bounding set")? != 0 {
            return Err("nonempty capability bounding set".into());
        }
        let ambient = unsafe { sys::prctl(47, 1_u64, cap as u64, 0_u64, 0_u64) };
        sys::checked(ambient as i64, "verify ambient capabilities")?;
        if ambient != 0 { return Err("nonempty ambient capability set".into()); }
    }
    if sys::prctl_checked(27, 0, "verify securebits")? as u64 != SECUREBITS {
        return Err("securebits verification failed".into());
    }
    Ok(())
}

pub fn apply(_writable: &[PathBuf]) -> Result<(), String> {
    // Nothing except stdin/stdout/stderr may retain a handle into the host.
    for fd in 0..3 {
        if let Ok(metadata) = fs::metadata(format!("/proc/self/fd/{fd}")) {
            if metadata.is_dir() || metadata.file_type().is_socket() {
                return Err("inherited standard stream is a directory or socket; sockets can bypass network isolation".into());
            }
        }
    }
    sys::checked(unsafe { sys::syscall(sys::SYS_CLOSE_RANGE, 3_u32, u32::MAX, 0_u32) },
        "close inherited descriptors (close_range required)")?;
    let last: u32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .map_err(|e| format!("read supported capabilities: {e}"))?.trim().parse()
        .map_err(|_| "invalid cap_last_cap".to_string())?;
    if last > 63 { return Err("kernel capability range exceeds supported capset format".into()); }
    sys::prctl_checked(38, 1, "set no_new_privs")?;
    if sys::prctl_checked(39, 0, "verify no_new_privs")? != 1 {
        return Err("no_new_privs verification failed".into());
    }
    drop_capabilities(last)?;
    verify_capabilities(last)?;
    let mut parent_death_signal = 0_i32;
    sys::checked(unsafe {
        sys::prctl(2, &mut parent_death_signal, 0_u64, 0_u64, 0_u64)
    } as i64, "verify setup child's parent-death signal")?;
    if parent_death_signal != 9 {
        return Err("setup child must retain SIGKILL parent-death protection".into());
    }
    // Confirm useful device I/O still works after all restrictions are installed.
    File::open("/dev/zero").and_then(|mut f| f.read_exact(&mut [0_u8; 1]))
        .map_err(|e| format!("restricted /dev/zero probe: {e}"))?;
    OpenOptions::new().write(true).open("/dev/null").and_then(|mut f| f.write_all(b"probe"))
        .map_err(|e| format!("restricted /dev/null probe: {e}"))?;
    Ok(())
}

