//! Default-deny IP networking: a fresh netns with only a down loopback device.
use std::{ffi::{c_int, c_ulong}, fs, net::UdpSocket, os::fd::AsRawFd, path::PathBuf};

#[repr(C)]
struct InterfaceRequest { name: [u8; 16], data: [u8; 24] }
unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

pub fn namespace_id() -> Result<PathBuf, String> {
    fs::read_link("/proc/self/ns/net")
        .map_err(|e| format!("cannot inspect network namespace: {e}"))
}

pub fn verify(parent_namespace: &std::path::Path) -> Result<(), String> {
    if namespace_id()? == *parent_namespace {
        return Err("network isolation unavailable: child still shares the parent's network namespace".into());
    }
    let devices = fs::read_to_string("/proc/self/net/dev")
        .map_err(|e| format!("cannot inspect isolated network interfaces: {e}"))?;
    let names: Vec<_> = devices.lines().filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim()).collect();
    if names != ["lo"] {
        return Err(format!("deny networking requires only loopback; found {names:?}"));
    }
    // Loopback deliberately stays down. Verify the kernel state, not an
    // assumption about kernel netns defaults. The socket is dropped on return.
    let socket = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("cannot inspect loopback state: {e}"))?;
    let mut request = InterfaceRequest { name: [0; 16], data: [0; 24] };
    request.name[..2].copy_from_slice(b"lo");
    if unsafe { ioctl(socket.as_raw_fd(), 0x8913 as c_ulong, &mut request) } < 0 {
        return Err(format!("cannot query loopback flags: {}", std::io::Error::last_os_error()));
    }
    let flags = u16::from_ne_bytes([request.data[0], request.data[1]]);
    if flags & 1 != 0 { return Err("deny networking requires loopback to remain down".into()); }
    let routes = fs::read_to_string("/proc/self/net/route")
        .map_err(|e| format!("cannot inspect isolated IP routes: {e}"))?;
    if routes.lines().skip(1).any(|line| !line.trim().is_empty()) {
        return Err("deny networking requires an empty IPv4 routing table".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn ifreq_layout_matches_supported_64_bit_linux_abis() {
        assert_eq!(std::mem::size_of::<super::InterfaceRequest>(), 40);
    }
}
