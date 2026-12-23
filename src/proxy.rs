//! Host-mediated HTTP, HTTPS (`CONNECT`), and SOCKS5 allowlist proxy.
//!
//! Receives a listening TCP socket bound to `127.0.0.1:<port>` inside the
//! sandbox's isolated network namespace via `SCM_RIGHTS`. Accepted client
//! sockets communicate over the sandbox's private loopback while upstream
//! dials occur in the host network namespace after allowlist and private-IP
//! verification.
use crate::{
    linux as sys,
    network::{self, ProxyConfig, TargetHost},
};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_CONCURRENT_CONNS: u64 = 32;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const RELAY_BUF_SIZE: usize = 16 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECT_CANDIDATES: usize = 4;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetworkStats {
    pub connections_allowed: u64,
    pub connections_denied: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

struct ProxyState {
    config: ProxyConfig,
    shutdown: AtomicBool,
    wake_r: OwnedFd,
    active_conns: AtomicU64,
    total_conns: AtomicU64,
    connections_allowed: AtomicU64,
    connections_denied: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    bytes_reserved: AtomicU64,
}

impl ProxyState {
    fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    fn wake_fd(&self) -> BorrowedFd<'_> {
        self.wake_r.as_fd()
    }

    fn reserve_bytes(&self, amount: u64) -> bool {
        if amount == 0 {
            return true;
        }
        let max = self.config.max_bytes;
        let mut cur = self.bytes_reserved.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(amount) else {
                return false;
            };
            if next > max {
                return false;
            }
            match self.bytes_reserved.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn snapshot_stats(&self) -> NetworkStats {
        NetworkStats {
            connections_allowed: self.connections_allowed.load(Ordering::Relaxed),
            connections_denied: self.connections_denied.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
        }
    }
}

pub struct ProxyServer {
    state: Arc<ProxyState>,
    wake_w: OwnedFd,
    acceptor: Option<JoinHandle<()>>,
}

impl ProxyServer {
    /// Spawn the host-side proxy acceptor thread after `child::spawn_native`
    /// returns (so the supervisor remains single-threaded before `fork`).
    pub fn start(proxy_sock: OwnedFd, config: ProxyConfig) -> Result<Self, String> {
        let (wake_r, wake_w) =
            sys::pipe_nonblock().map_err(|e| format!("create proxy wake pipe: {e}"))?;
        let state = Arc::new(ProxyState {
            config,
            shutdown: AtomicBool::new(false),
            wake_r,
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            connections_allowed: AtomicU64::new(0),
            connections_denied: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            bytes_reserved: AtomicU64::new(0),
        });
        let thread_state = Arc::clone(&state);
        let acceptor = thread::Builder::new()
            .name("wisp-proxy".into())
            .spawn(move || acceptor_loop(proxy_sock, thread_state))
            .map_err(|e| format!("spawn proxy thread: {e}"))?;
        Ok(Self {
            state,
            wake_w,
            acceptor: Some(acceptor),
        })
    }

    pub fn stop(mut self) -> NetworkStats {
        self.shutdown_and_join();
        self.state.snapshot_stats()
    }

    fn shutdown_and_join(&mut self) {
        self.state.shutdown.store(true, Ordering::Release);
        let byte = [1_u8; 1];
        let _ = unsafe { sys::write(self.wake_w.as_raw_fd(), byte.as_ptr().cast(), 1) };
        if let Some(handle) = self.acceptor.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

struct ActiveConnGuard(Arc<ProxyState>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

fn receive_listener_fd(proxy_sock: &OwnedFd, state: &ProxyState) -> Option<OwnedFd> {
    loop {
        if state.is_shutdown() {
            return None;
        }
        let mut fds = [
            sys::PollFd {
                fd: proxy_sock.as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
            sys::PollFd {
                fd: state.wake_fd().as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
        ];
        match sys::poll_fds(&mut fds, -1) {
            Ok(_) => {
                if fds[1].revents != 0 || state.is_shutdown() {
                    return None;
                }
                if fds[0].revents != 0 {
                    return sys::recv_fd(proxy_sock.as_fd()).ok().flatten();
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

fn acceptor_loop(proxy_sock: OwnedFd, state: Arc<ProxyState>) {
    let Some(listener_fd) = receive_listener_fd(&proxy_sock, &state) else {
        return;
    };
    drop(proxy_sock);
    let listener = TcpListener::from(listener_fd);
    if listener.set_nonblocking(true).is_err() {
        return;
    }

    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let max_concurrent = state.config.max_conns.min(MAX_CONCURRENT_CONNS);

    while !state.is_shutdown() {
        workers.retain(|h| !h.is_finished());
        let mut fds = [
            sys::PollFd {
                fd: listener.as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
            sys::PollFd {
                fd: state.wake_fd().as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
        ];
        match sys::poll_fds(&mut fds, -1) {
            Ok(_) => {
                if fds[1].revents != 0 || state.is_shutdown() {
                    break;
                }
                if fds[0].revents == 0 {
                    continue;
                }
                loop {
                    if state.is_shutdown() {
                        break;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let seen = state.total_conns.fetch_add(1, Ordering::AcqRel) + 1;
                            if seen > state.config.max_conns {
                                state.connections_denied.fetch_add(1, Ordering::Relaxed);
                                drop(stream);
                                continue;
                            }
                            let active = state.active_conns.fetch_add(1, Ordering::AcqRel) + 1;
                            if active > max_concurrent {
                                state.active_conns.fetch_sub(1, Ordering::AcqRel);
                                state.connections_denied.fetch_add(1, Ordering::Relaxed);
                                drop(stream);
                                continue;
                            }
                            let worker_state = Arc::clone(&state);
                            match thread::Builder::new()
                                .name("wisp-proxy-conn".into())
                                .spawn(move || {
                                    let _guard = ActiveConnGuard(Arc::clone(&worker_state));
                                    handle_client(stream, &worker_state);
                                }) {
                                Ok(handle) => workers.push(handle),
                                Err(_) => {
                                    state.active_conns.fetch_sub(1, Ordering::AcqRel);
                                    state.connections_denied.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    drop(listener);
    for worker in workers {
        let _ = worker.join();
    }
}

fn poll_single_interruptible(
    fd: BorrowedFd<'_>,
    events: i16,
    state: &ProxyState,
    deadline: Instant,
) -> io::Result<()> {
    loop {
        if state.is_shutdown() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "proxy shutdown"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "proxy I/O timeout"));
        }
        let mut fds = [
            sys::PollFd {
                fd: fd.as_raw_fd(),
                events,
                revents: 0,
            },
            sys::PollFd {
                fd: state.wake_fd().as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
        ];
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        match sys::poll_fds(&mut fds, timeout_ms) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::TimedOut, "proxy I/O timeout")),
            Ok(_) => {
                if fds[1].revents != 0 || state.is_shutdown() {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "proxy shutdown"));
                }
                if fds[0].revents != 0 {
                    return Ok(());
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn read_some_interruptible(
    stream: &mut TcpStream,
    buf: &mut [u8],
    state: &ProxyState,
    deadline: Instant,
) -> io::Result<usize> {
    loop {
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                poll_single_interruptible(stream.as_fd(), sys::POLLIN, state, deadline)?;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn read_exact_interruptible(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    state: &ProxyState,
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let n = read_some_interruptible(stream, buf, state, deadline)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF"));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

fn write_all_interruptible(
    stream: &mut TcpStream,
    mut buf: &[u8],
    state: &ProxyState,
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        match stream.write(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")),
            Ok(n) => buf = &buf[n..],
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                poll_single_interruptible(stream.as_fd(), sys::POLLOUT, state, deadline)?;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn handle_client(mut client: TcpStream, state: &ProxyState) {
    if client.set_nonblocking(true).is_err() {
        return;
    }
    let _ = client.set_nodelay(true);
    let deadline = Instant::now() + HEADER_TIMEOUT;
    let mut first = [0_u8; 1];
    if read_exact_interruptible(&mut client, &mut first, state, deadline).is_err() {
        return;
    }
    match first[0] {
        0x05 => handle_socks5(client, state, deadline),
        b'A'..=b'Z' => handle_http(client, first[0], state, deadline),
        _ => {}
    }
}

enum ConnectError {
    Denied,
    Refused,
    Unreachable,
}

fn resolve_and_connect(
    target: &TargetHost,
    port: u16,
    state: &ProxyState,
) -> Result<TcpStream, ConnectError> {
    if port == 0 || !state.config.is_allowed(target, port) {
        state.connections_denied.fetch_add(1, Ordering::Relaxed);
        return Err(ConnectError::Denied);
    }

    let candidates: Vec<SocketAddr> = match target {
        TargetHost::Ip(ip) => vec![SocketAddr::new(*ip, port)],
        TargetHost::Domain(host) => match (host.as_str(), port).to_socket_addrs() {
            Ok(iter) => iter.collect(),
            Err(_) => return Err(ConnectError::Unreachable),
        },
    };
    if candidates.is_empty() {
        return Err(ConnectError::Unreachable);
    }

    let allowed_addrs: Vec<SocketAddr> = candidates
        .into_iter()
        .filter(|addr| !network::is_blocked_ip(addr.ip(), state.config.allow_private))
        .take(MAX_CONNECT_CANDIDATES)
        .collect();
    if allowed_addrs.is_empty() {
        state.connections_denied.fetch_add(1, Ordering::Relaxed);
        return Err(ConnectError::Denied);
    }

    let mut last_refused = false;
    for addr in allowed_addrs {
        match sys::connect_nonblock_interruptible(addr, state.wake_fd(), CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                state.connections_allowed.fetch_add(1, Ordering::Relaxed);
                return Ok(stream);
            }
            Err(err) => {
                if err.kind() == io::ErrorKind::Interrupted || state.is_shutdown() {
                    return Err(ConnectError::Unreachable);
                }
                if err.kind() == io::ErrorKind::ConnectionRefused {
                    last_refused = true;
                }
            }
        }
    }
    if last_refused {
        Err(ConnectError::Refused)
    } else {
        Err(ConnectError::Unreachable)
    }
}

fn send_socks5_reply(
    client: &mut TcpStream,
    rep: u8,
    state: &ProxyState,
    deadline: Instant,
) -> bool {
    // Always report 0.0.0.0:0 as BND.ADDR/BND.PORT to avoid leaking host IPs.
    let reply = [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    write_all_interruptible(client, &reply, state, deadline).is_ok()
}

fn handle_socks5(mut client: TcpStream, state: &ProxyState, deadline: Instant) {
    let mut nmethods = [0_u8; 1];
    if read_exact_interruptible(&mut client, &mut nmethods, state, deadline).is_err() {
        return;
    }
    let count = nmethods[0] as usize;
    if count == 0 {
        return;
    }
    let mut methods = vec![0_u8; count];
    if read_exact_interruptible(&mut client, &mut methods, state, deadline).is_err() {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = write_all_interruptible(&mut client, &[0x05, 0xFF], state, deadline);
        return;
    }
    if write_all_interruptible(&mut client, &[0x05, 0x00], state, deadline).is_err() {
        return;
    }

    let mut req = [0_u8; 4];
    if read_exact_interruptible(&mut client, &mut req, state, deadline).is_err() {
        return;
    }
    if req[0] != 0x05 || req[2] != 0x00 {
        send_socks5_reply(&mut client, 0x01, state, deadline);
        return;
    }
    let cmd = req[1];
    let atyp = req[3];

    let target = match atyp {
        0x01 => {
            let mut addr = [0_u8; 4];
            if read_exact_interruptible(&mut client, &mut addr, state, deadline).is_err() {
                return;
            }
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(addr)))
        }
        0x03 => {
            let mut len = [0_u8; 1];
            if read_exact_interruptible(&mut client, &mut len, state, deadline).is_err() {
                return;
            }
            let mut host_bytes = vec![0_u8; len[0] as usize];
            if read_exact_interruptible(&mut client, &mut host_bytes, state, deadline).is_err() {
                return;
            }
            let Ok(host_str) = std::str::from_utf8(&host_bytes) else {
                send_socks5_reply(&mut client, 0x01, state, deadline);
                return;
            };
            let Some(parsed) = network::parse_target_host(host_str) else {
                send_socks5_reply(&mut client, 0x02, state, deadline);
                return;
            };
            parsed
        }
        0x04 => {
            let mut addr = [0_u8; 16];
            if read_exact_interruptible(&mut client, &mut addr, state, deadline).is_err() {
                return;
            }
            TargetHost::Ip(network::normalize_ip(IpAddr::V6(Ipv6Addr::from(addr))))
        }
        _ => {
            send_socks5_reply(&mut client, 0x08, state, deadline);
            return;
        }
    };

    let mut port_bytes = [0_u8; 2];
    if read_exact_interruptible(&mut client, &mut port_bytes, state, deadline).is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_bytes);

    if cmd != 0x01 {
        send_socks5_reply(&mut client, 0x07, state, deadline);
        return;
    }

    let upstream = match resolve_and_connect(&target, port, state) {
        Ok(stream) => stream,
        Err(ConnectError::Denied) => {
            send_socks5_reply(&mut client, 0x02, state, deadline);
            return;
        }
        Err(ConnectError::Refused) => {
            send_socks5_reply(&mut client, 0x05, state, deadline);
            return;
        }
        Err(ConnectError::Unreachable) => {
            send_socks5_reply(&mut client, 0x04, state, deadline);
            return;
        }
    };

    if !send_socks5_reply(&mut client, 0x00, state, Instant::now() + HEADER_TIMEOUT) {
        return;
    }
    relay(client, upstream, Vec::new(), state);
}

fn send_http_error(
    client: &mut TcpStream,
    status: &str,
    state: &ProxyState,
    deadline: Instant,
) {
    let response = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    let _ = write_all_interruptible(client, response.as_bytes(), state, deadline);
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<(TargetHost, u16)> {
    if authority.is_empty()
        || !authority.is_ascii()
        || authority
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let ip_part = &rest[..end];
        let after = &rest[end + 1..];
        let v6 = ip_part.parse::<Ipv6Addr>().ok()?;
        let port = if after.is_empty() {
            default_port?
        } else {
            let p = after.strip_prefix(':')?.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        return Some((TargetHost::Ip(network::normalize_ip(IpAddr::V6(v6))), port));
    }
    let colons = authority.bytes().filter(|&b| b == b':').count();
    if colons > 1 {
        return None;
    }
    let (host_str, port) = match authority.split_once(':') {
        Some((h, p)) => {
            let p = p.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            (h, p)
        }
        None => (authority, default_port?),
    };
    let host = network::parse_target_host(host_str)?;
    Some((host, port))
}

fn parse_http_uri(target: &str) -> Option<(TargetHost, u16, String, String)> {
    if target.len() < 8 || !target[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &target[7..];
    if rest.contains('#') || rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let path_part = &rest[split_idx..];
    let origin_path = if path_part.is_empty() {
        "/".to_owned()
    } else if path_part.starts_with('?') {
        format!("/{path_part}")
    } else {
        path_part.to_owned()
    };
    let (host, port) = parse_authority(authority, Some(80))?;
    let canonical_host_header = match (&host, port) {
        (TargetHost::Domain(d), 80) => d.clone(),
        (TargetHost::Domain(d), p) => format!("{d}:{p}"),
        (TargetHost::Ip(IpAddr::V4(v4)), 80) => v4.to_string(),
        (TargetHost::Ip(IpAddr::V4(v4)), p) => format!("{v4}:{p}"),
        (TargetHost::Ip(IpAddr::V6(v6)), 80) => format!("[{v6}]"),
        (TargetHost::Ip(IpAddr::V6(v6)), p) => format!("[{v6}]:{p}"),
    };
    Some((host, port, origin_path, canonical_host_header))
}

fn handle_http(mut client: TcpStream, first_byte: u8, state: &ProxyState, deadline: Instant) {
    let mut buf = Vec::with_capacity(1024);
    buf.push(first_byte);
    let mut header_end = None;
    let mut scratch = [0_u8; 2048];
    while header_end.is_none() {
        if buf.len() >= MAX_HEADER_BYTES {
            send_http_error(&mut client, "431 Request Header Fields Too Large", state, deadline);
            return;
        }
        let max_read = (MAX_HEADER_BYTES - buf.len()).min(scratch.len());
        let Ok(n) = read_some_interruptible(&mut client, &mut scratch[..max_read], state, deadline)
        else {
            return;
        };
        if n == 0 {
            return;
        }
        let prev_len = buf.len();
        buf.extend_from_slice(&scratch[..n]);
        let search_start = prev_len.saturating_sub(3);
        if let Some(pos) = buf[search_start..].windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(search_start + pos + 4);
        }
    }
    let header_end = header_end.unwrap();
    let header_bytes = &buf[..header_end - 4];
    let trailing = buf[header_end..].to_vec();

    let Ok(header_text) = std::str::from_utf8(header_bytes) else {
        send_http_error(&mut client, "400 Bad Request", state, deadline);
        return;
    };
    let mut lines = header_text.split("\r\n");
    let Some(request_line) = lines.next() else {
        send_http_error(&mut client, "400 Bad Request", state, deadline);
        return;
    };
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        send_http_error(&mut client, "400 Bad Request", state, deadline);
        return;
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        send_http_error(&mut client, "505 HTTP Version Not Supported", state, deadline);
        return;
    }

    if method == "CONNECT" {
        let Some((host, port)) = parse_authority(target, None) else {
            send_http_error(&mut client, "400 Bad Request", state, deadline);
            return;
        };
        let upstream = match resolve_and_connect(&host, port, state) {
            Ok(stream) => stream,
            Err(ConnectError::Denied) => {
                send_http_error(&mut client, "403 Forbidden", state, deadline);
                return;
            }
            Err(ConnectError::Refused | ConnectError::Unreachable) => {
                send_http_error(&mut client, "502 Bad Gateway", state, deadline);
                return;
            }
        };
        if write_all_interruptible(
            &mut client,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            state,
            Instant::now() + HEADER_TIMEOUT,
        )
        .is_err()
        {
            return;
        }
        relay(client, upstream, trailing, state);
        return;
    }

    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
    ) {
        send_http_error(&mut client, "405 Method Not Allowed", state, deadline);
        return;
    }

    let Some((host, port, origin_path, host_header_val)) = parse_http_uri(target) else {
        send_http_error(&mut client, "400 Bad Request", state, deadline);
        return;
    };

    let mut raw_headers: Vec<(&str, &str)> = Vec::new();
    let mut connection_tokens: Vec<String> = Vec::new();
    let mut saw_host_header = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            send_http_error(&mut client, "400 Bad Request", state, deadline);
            return;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            send_http_error(&mut client, "400 Bad Request", state, deadline);
            return;
        }
        if name.eq_ignore_ascii_case("host") {
            if saw_host_header {
                send_http_error(&mut client, "400 Bad Request", state, deadline);
                return;
            }
            saw_host_header = true;
            let Some((h_host, h_port)) = parse_authority(value, Some(port)) else {
                send_http_error(&mut client, "400 Bad Request", state, deadline);
                return;
            };
            if h_host != host || h_port != port {
                send_http_error(&mut client, "400 Bad Request", state, deadline);
                return;
            }
            continue;
        }
        if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection")
        {
            for tok in value.split(',') {
                let tok = tok.trim();
                if !tok.is_empty() {
                    connection_tokens.push(tok.to_ascii_lowercase());
                }
            }
            continue;
        }
        raw_headers.push((name, value));
    }

    let upstream = match resolve_and_connect(&host, port, state) {
        Ok(stream) => stream,
        Err(ConnectError::Denied) => {
            send_http_error(&mut client, "403 Forbidden", state, deadline);
            return;
        }
        Err(ConnectError::Refused | ConnectError::Unreachable) => {
            send_http_error(&mut client, "502 Bad Gateway", state, deadline);
            return;
        }
    };

    let mut outbound = Vec::with_capacity(header_bytes.len() + trailing.len() + 64);
    outbound.extend_from_slice(method.as_bytes());
    outbound.push(b' ');
    outbound.extend_from_slice(origin_path.as_bytes());
    outbound.push(b' ');
    outbound.extend_from_slice(version.as_bytes());
    outbound.extend_from_slice(b"\r\nHost: ");
    outbound.extend_from_slice(host_header_val.as_bytes());
    outbound.extend_from_slice(b"\r\n");

    for (name, value) in raw_headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-authorization" | "keep-alive" | "te" | "trailer" | "upgrade"
        ) || connection_tokens.iter().any(|tok| tok == &lower)
        {
            continue;
        }
        outbound.extend_from_slice(name.as_bytes());
        outbound.extend_from_slice(b": ");
        outbound.extend_from_slice(value.as_bytes());
        outbound.extend_from_slice(b"\r\n");
    }
    outbound.extend_from_slice(b"Connection: close\r\n\r\n");
    outbound.extend_from_slice(&trailing);

    relay(client, upstream, outbound, state);
}

struct HalfBuf {
    data: Vec<u8>,
    pos: usize,
}

impl HalfBuf {
    fn new(initial: Vec<u8>) -> Self {
        Self {
            data: initial,
            pos: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn pending(&self) -> &[u8] {
        &self.data[self.pos..]
    }

    fn advance(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.data.len() {
            self.data.clear();
            self.pos = 0;
        }
    }

    fn set(&mut self, bytes: &[u8]) {
        self.data.clear();
        self.data.extend_from_slice(bytes);
        self.pos = 0;
    }
}

fn relay(
    mut client: TcpStream,
    mut upstream: TcpStream,
    initial_c2u: Vec<u8>,
    state: &ProxyState,
) {
    if !state.reserve_bytes(initial_c2u.len() as u64) {
        return;
    }
    let mut c2u = HalfBuf::new(initial_c2u);
    let mut u2c = HalfBuf::new(Vec::new());
    let mut client_eof = false;
    let mut upstream_eof = false;
    let mut upstream_write_closed = false;
    let mut client_write_closed = false;
    let mut scratch = [0_u8; RELAY_BUF_SIZE];

    while !state.is_shutdown() {
        // Flush any buffered client->upstream bytes.
        while !c2u.is_empty() {
            match upstream.write(c2u.pending()) {
                Ok(0) => return,
                Ok(n) => {
                    c2u.advance(n);
                    state.bytes_sent.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
        if client_eof && c2u.is_empty() && !upstream_write_closed {
            let _ = upstream.shutdown(Shutdown::Write);
            upstream_write_closed = true;
        }

        // Flush any buffered upstream->client bytes.
        while !u2c.is_empty() {
            match client.write(u2c.pending()) {
                Ok(0) => return,
                Ok(n) => {
                    u2c.advance(n);
                    state.bytes_received.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
        if upstream_eof && u2c.is_empty() && !client_write_closed {
            let _ = client.shutdown(Shutdown::Write);
            client_write_closed = true;
        }

        if upstream_write_closed && client_write_closed {
            break;
        }

        let mut client_events: i16 = 0;
        if !client_eof && c2u.is_empty() {
            client_events |= sys::POLLIN;
        }
        if !u2c.is_empty() {
            client_events |= sys::POLLOUT;
        }

        let mut upstream_events: i16 = 0;
        if !upstream_eof && u2c.is_empty() {
            upstream_events |= sys::POLLIN;
        }
        if !c2u.is_empty() {
            upstream_events |= sys::POLLOUT;
        }

        let mut fds = [
            sys::PollFd {
                fd: client.as_raw_fd(),
                events: client_events,
                revents: 0,
            },
            sys::PollFd {
                fd: upstream.as_raw_fd(),
                events: upstream_events,
                revents: 0,
            },
            sys::PollFd {
                fd: state.wake_fd().as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
        ];

        match sys::poll_fds(&mut fds, -1) {
            Ok(_) => {
                if fds[2].revents != 0 || state.is_shutdown() {
                    break;
                }
                if (fds[0].revents & (sys::POLLIN | sys::POLLHUP | sys::POLLERR)) != 0
                    && !client_eof
                    && c2u.is_empty()
                {
                    match client.read(&mut scratch) {
                        Ok(0) => client_eof = true,
                        Ok(n) => {
                            if !state.reserve_bytes(n as u64) {
                                break;
                            }
                            c2u.set(&scratch[..n]);
                        }
                        Err(err)
                            if err.kind() == io::ErrorKind::WouldBlock
                                || err.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                if (fds[1].revents & (sys::POLLIN | sys::POLLHUP | sys::POLLERR)) != 0
                    && !upstream_eof
                    && u2c.is_empty()
                {
                    match upstream.read(&mut scratch) {
                        Ok(0) => upstream_eof = true,
                        Ok(n) => {
                            if !state.reserve_bytes(n as u64) {
                                break;
                            }
                            u2c.set(&scratch[..n]);
                        }
                        Err(err)
                            if err.kind() == io::ErrorKind::WouldBlock
                                || err.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::parse_allow_rule;

    fn start_test_proxy(config: ProxyConfig) -> (ProxyServer, SocketAddr) {
        let (parent_sock, child_sock) = sys::socketpair_cloexec().unwrap();
        let server = ProxyServer::start(parent_sock, config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        sys::send_fd(child_sock.as_fd(), listener.as_fd()).unwrap();
        drop(listener);
        drop(child_sock);
        (server, addr)
    }

    fn spawn_http_origin(body: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut req = [0_u8; 1024];
                let n = stream.read(&mut req).unwrap_or(0);
                let first_line = std::str::from_utf8(&req[..n])
                    .unwrap_or("")
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len() + first_line.len() + 1,
                    format!("{first_line}|{body}")
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        addr
    }

    fn spawn_echo_origin() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0_u8; 1024];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        });
        addr
    }

    #[test]
    fn http_https_connect_and_socks5_allowlist_work_end_to_end() {
        let http_origin = spawn_http_origin("hello-origin");
        let echo_origin = spawn_echo_origin();

        let config = ProxyConfig {
            allow: vec![
                parse_allow_rule(&format!("127.0.0.1:{}", http_origin.port())).unwrap(),
                parse_allow_rule(&format!("127.0.0.1:{}", echo_origin.port())).unwrap(),
                parse_allow_rule(&format!("localhost:{}", echo_origin.port())).unwrap(),
            ],
            allow_private: true,
            max_bytes: 1024 * 1024,
            max_conns: 16,
        };
        let (proxy, proxy_addr) = start_test_proxy(config);

        // 1. Plain HTTP GET to allowed origin.
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        write!(
            c,
            "GET http://127.0.0.1:{}/test?a=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Connection: keep-alive\r\n\r\n",
            http_origin.port(),
            http_origin.port()
        )
        .unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"), "{resp}");
        assert!(resp.contains("GET /test?a=1 HTTP/1.1|hello-origin"), "{resp}");

        // 2. Plain HTTP GET to disallowed host returns 403.
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        write!(c, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{resp}");

        // 3. HTTPS CONNECT tunnel to allowed echo server.
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        write!(
            c,
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_origin.port(),
            echo_origin.port()
        )
        .unwrap();
        let mut hdr = [0_u8; 39];
        c.read_exact(&mut hdr).unwrap();
        assert_eq!(&hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        c.write_all(b"tunnel-payload").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut echoed = String::new();
        c.read_to_string(&mut echoed).unwrap();
        assert_eq!(echoed, "tunnel-payload");

        // 4. HTTPS CONNECT to disallowed port returns 403.
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        write!(c, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n").unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{resp}");

        // 5. SOCKS5 CONNECT with DOMAINNAME ("localhost") to allowed echo server.
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greet = [0_u8; 2];
        c.read_exact(&mut greet).unwrap();
        assert_eq!(greet, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x03, 9];
        req.extend_from_slice(b"localhost");
        req.extend_from_slice(&echo_origin.port().to_be_bytes());
        c.write_all(&req).unwrap();
        let mut rep = [0_u8; 10];
        c.read_exact(&mut rep).unwrap();
        assert_eq!(rep, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        c.write_all(b"socks5-domain-ok").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut echoed = String::new();
        c.read_to_string(&mut echoed).unwrap();
        assert_eq!(echoed, "socks5-domain-ok");

        // 6. SOCKS5 CONNECT to disallowed host returns 0x02 (not allowed by ruleset).
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        c.read_exact(&mut greet).unwrap();
        let mut req = vec![0x05, 0x01, 0x00, 0x03, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&443_u16.to_be_bytes());
        c.write_all(&req).unwrap();
        c.read_exact(&mut rep).unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x02);

        let stats = proxy.stop();
        assert_eq!(stats.connections_allowed, 3);
        assert_eq!(stats.connections_denied, 3);
        assert!(stats.bytes_sent > 0 && stats.bytes_received > 0);
    }

    #[test]
    fn blocks_private_and_loopback_ips_by_default_even_if_allowlisted() {
        let echo_origin = spawn_echo_origin();
        let config = ProxyConfig {
            allow: vec![
                parse_allow_rule(&format!("127.0.0.1:{}", echo_origin.port())).unwrap(),
                parse_allow_rule(&format!("localhost:{}", echo_origin.port())).unwrap(),
                parse_allow_rule("169.254.169.254:80").unwrap(),
            ],
            allow_private: false,
            max_bytes: 1024 * 1024,
            max_conns: 16,
        };
        let (proxy, proxy_addr) = start_test_proxy(config);

        for target in [
            format!("127.0.0.1:{}", echo_origin.port()),
            format!("localhost:{}", echo_origin.port()),
            "169.254.169.254:80".into(),
        ] {
            let mut c = TcpStream::connect(proxy_addr).unwrap();
            write!(c, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{target}: {resp}");
        }

        let stats = proxy.stop();
        assert_eq!(stats.connections_allowed, 0);
        assert_eq!(stats.connections_denied, 3);
    }

    #[test]
    fn enforces_max_net_bytes_and_max_net_conns() {
        let echo_origin = spawn_echo_origin();
        let config = ProxyConfig {
            allow: vec![parse_allow_rule(&format!("127.0.0.1:{}", echo_origin.port())).unwrap()],
            allow_private: true,
            max_bytes: 16,
            max_conns: 2,
        };
        let (proxy, proxy_addr) = start_test_proxy(config);

        // Connection 1: send 32 bytes through tunnel (exceeds 16-byte cap).
        let mut c1 = TcpStream::connect(proxy_addr).unwrap();
        write!(
            c1,
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_origin.port(),
            echo_origin.port()
        )
        .unwrap();
        let mut hdr = [0_u8; 39];
        c1.read_exact(&mut hdr).unwrap();
        let _ = c1.write_all(&[b'A'; 32]);
        let mut echoed = Vec::new();
        let _ = c1.read_to_end(&mut echoed);
        assert!(echoed.len() <= 16, "received {} bytes", echoed.len());

        // Connection 2: succeeds up to handshake, then Connection 3 is dropped/denied.
        let mut c2 = TcpStream::connect(proxy_addr).unwrap();
        write!(c2, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).unwrap();
        assert!(r2.starts_with("HTTP/1.1 403 Forbidden"));

        let mut c3 = TcpStream::connect(proxy_addr).unwrap();
        let _ = c3.write_all(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n\r\n");
        let mut r3 = Vec::new();
        let _ = c3.read_to_end(&mut r3);
        assert!(r3.is_empty(), "excess connection should be closed immediately");

        let stats = proxy.stop();
        assert_eq!(stats.connections_allowed, 1);
        assert_eq!(stats.connections_denied, 2);
        assert!(stats.bytes_sent + stats.bytes_received <= 16);
    }
}
