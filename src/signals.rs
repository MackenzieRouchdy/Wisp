//! The handler only records a signal. Normal parent code kills/reaps the
//! cgroup and removes backing storage; no cleanup runs in signal context.
use std::sync::atomic::{AtomicI32, Ordering};

static PENDING: AtomicI32 = AtomicI32::new(0);
extern "C" fn record(number: i32) {
    let _ = PENDING.compare_exchange(0, number, Ordering::SeqCst, Ordering::SeqCst);
}
unsafe extern "C" {
    // Function pointers and these POSIX sentinel values use pointer-sized
    // representation on the supported Linux ARM64/x86-64 targets.
    fn signal(number: i32, handler: usize) -> usize;
}

pub struct Guard { previous: Vec<(i32, usize)> }
impl Guard {
    pub fn install() -> Result<Self, String> {
        PENDING.store(0, Ordering::SeqCst);
        let mut guard = Self { previous: Vec::new() };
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
}
impl Drop for Guard {
    fn drop(&mut self) {
        for &(number, previous) in &self.previous {
            unsafe { signal(number, previous); }
        }
    }
}
