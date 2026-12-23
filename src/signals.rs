//! The handler only records a signal and writes one byte to a non-blocking
//! self-pipe so `poll()` wakes immediately without sleep polling or signal races.
//! Normal parent code kills/reaps the cgroup and removes backing storage; no
//! cleanup runs in signal context.
use crate::linux as sys;
use std::{
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    sync::atomic::{AtomicI32, Ordering},
};

static PENDING: AtomicI32 = AtomicI32::new(0);
static WAKE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn record(number: i32) {
    let _ = PENDING.compare_exchange(0, number, Ordering::SeqCst, Ordering::SeqCst);
    let fd = WAKE_WRITE_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let byte = [number as u8];
        let _ = unsafe { sys::write(fd, byte.as_ptr().cast(), 1) };
    }
}
unsafe extern "C" {
    // Function pointers and these POSIX sentinel values use pointer-sized
    // representation on the supported Linux ARM64/x86-64 targets.
    fn signal(number: i32, handler: usize) -> usize;
}

pub struct Guard {
    previous: Vec<(i32, usize)>,
    wake_read: OwnedFd,
    _wake_write: OwnedFd,
}
impl Guard {
    pub fn install() -> Result<Self, String> {
        let (wake_read, wake_write) = sys::pipe_nonblock()
            .map_err(|e| format!("cannot create signal wakeup pipe: {e}"))?;
        PENDING.store(0, Ordering::SeqCst);
        WAKE_WRITE_FD.store(wake_write.as_raw_fd(), Ordering::Release);
        let mut guard = Self {
            previous: Vec::new(),
            wake_read,
            _wake_write: wake_write,
        };
        for number in [1, 2, 15] { // SIGHUP, SIGINT, SIGTERM
            let previous = unsafe { signal(number, record as *const () as usize) };
            if previous == usize::MAX {
                return Err(format!("cannot install signal handler: {}", std::io::Error::last_os_error()));
            }
            guard.previous.push((number, previous));
        }
        Ok(guard)
    }
    pub fn pending(&self) -> Option<i32> {
        match PENDING.load(Ordering::SeqCst) { 0 => None, signal => Some(signal) }
    }
    pub fn wake_fd(&self) -> BorrowedFd<'_> {
        self.wake_read.as_fd()
    }
}

/// Reset catchable signal handlers to `SIG_DFL` in forked children so the
/// sandbox helper and workload do not inherit the parent's wakeup handler.
pub fn reset_defaults() {
    WAKE_WRITE_FD.store(-1, Ordering::SeqCst);
    PENDING.store(0, Ordering::SeqCst);
    for number in [1, 2, 15] {
        unsafe { signal(number, 0); } // SIG_DFL
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        for &(number, previous) in &self.previous {
            unsafe { signal(number, previous); }
        }
        // Clear write FD before `_wake_write` closes so no late signal writes to a closed FD.
        WAKE_WRITE_FD.store(-1, Ordering::SeqCst);
    }
}
