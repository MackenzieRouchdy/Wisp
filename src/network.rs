//! Network isolation policy: default-deny netns, or host-mediated proxy over
//! an isolated loopback interface passed across the namespace boundary.
use std::{
    ffi::{c_int, c_ulong},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCSIFFLAGS: c_ulong = 0x8914;
const IFF_UP: u16 = 0x1;

#[repr(C)]
struct InterfaceRequest {
    name: [u8; 16],
    data: [u8; 24],
}

unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    ExactDomain(String),
    WildcardDomain(String),
    Ip(IpAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowRule {
    pub host: HostPattern,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub allow: Vec<AllowRule>,
    pub allow_private: bool,
    pub max_bytes: u64,
    pub max_conns: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            allow_private: false,
            max_bytes: 64 * 1024 * 1024,
            max_conns: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NetworkPolicy {
    #[default]
    Deny,
    Proxy(ProxyConfig),
}

impl NetworkPolicy {
    pub fn mode_name(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Proxy(_) => "proxy",
        }
    }

    pub fn is_proxy(&self) -> bool {
        matches!(self, Self::Proxy(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    Deny,
    ProxyLoopbackUp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetHost {
    Domain(String),
    Ip(IpAddr),
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }
    true
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }
    let lowered = raw.to_ascii_lowercase();
    let trimmed = lowered.strip_suffix('.').unwrap_or(&lowered);
    if is_valid_domain(trimmed) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

pub fn parse_target_host(raw: &str) -> Option<TargetHost> {
    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }
    if let Some(bracketed) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let v6 = bracketed.parse::<Ipv6Addr>().ok()?;
        return Some(TargetHost::Ip(normalize_ip(IpAddr::V6(v6))));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(TargetHost::Ip(normalize_ip(ip)));
    }
    normalize_domain(raw).map(TargetHost::Domain)
}

pub fn parse_allow_rule(raw: &str) -> Result<AllowRule, String> {
    if raw.is_empty() || !raw.is_ascii() {
        return Err("--net-allow requires a valid ASCII host[:port]".into());
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(format!("invalid --net-allow rule {raw:?}"));
    }

    let (host_str, port_str) = if let Some(rest) = raw.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("unclosed '[' in --net-allow rule {raw:?}"))?;
        let ip_part = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err(format!("invalid --net-allow rule {raw:?}"));
        };
        let v6 = ip_part
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("invalid IPv6 address in --net-allow rule {raw:?}"))?;
        let port = parse_port(port, raw)?;
        return Ok(AllowRule {
            host: HostPattern::Ip(normalize_ip(IpAddr::V6(v6))),
            port,
        });
    } else {
        let colons = raw.bytes().filter(|&b| b == b':').count();
        if colons > 1 {
            return Err(format!(
                "IPv6 addresses in --net-allow must be bracketed (e.g. [2001:db8::1]:443): {raw:?}"
            ));
        }
        match raw.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (raw, None),
        }
    };

    let port = parse_port(port_str, raw)?;
    if host_str.is_empty() {
        return Err(format!("missing host in --net-allow rule {raw:?}"));
    }

    if let Ok(v4) = host_str.parse::<Ipv4Addr>() {
        return Ok(AllowRule {
            host: HostPattern::Ip(IpAddr::V4(v4)),
            port,
        });
    }

    if let Some(wild) = host_str.strip_prefix("*.") {
        let suffix = normalize_domain(wild)
            .ok_or_else(|| format!("invalid wildcard domain in --net-allow rule {raw:?}"))?;
        if !suffix.contains('.') {
            return Err(format!(
                "wildcard --net-allow rule must include at least two domain labels (e.g. *.example.com): {raw:?}"
            ));
        }
        return Ok(AllowRule {
            host: HostPattern::WildcardDomain(suffix),
            port,
        });
    }

    if host_str.contains('*') {
        return Err(format!(
            "wildcards in --net-allow are only supported as a leading '*.' prefix: {raw:?}"
        ));
    }

    let domain = normalize_domain(host_str)
        .ok_or_else(|| format!("invalid host in --net-allow rule {raw:?}"))?;
    Ok(AllowRule {
        host: HostPattern::ExactDomain(domain),
        port,
    })
}

fn parse_port(port_str: Option<&str>, raw: &str) -> Result<u16, String> {
    match port_str {
        None => Ok(443),
        Some(p) => {
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in --net-allow rule {raw:?}"))?;
            if port == 0 {
                return Err(format!("port must be between 1 and 65535 in --net-allow rule {raw:?}"));
            }
            Ok(port)
        }
    }
}

impl AllowRule {
    pub fn matches(&self, target: &TargetHost, port: u16) -> bool {
        if self.port != port {
            return false;
        }
        match (&self.host, target) {
            (HostPattern::Ip(allowed), TargetHost::Ip(actual)) => {
                normalize_ip(*allowed) == normalize_ip(*actual)
            }
            (HostPattern::ExactDomain(allowed), TargetHost::Domain(actual)) => allowed == actual,
            (HostPattern::WildcardDomain(suffix), TargetHost::Domain(actual)) => {
                actual.len() > suffix.len() + 1
                    && actual.ends_with(suffix.as_str())
                    && actual.as_bytes()[actual.len() - suffix.len() - 1] == b'.'
            }
            _ => false,
        }
    }
}

impl ProxyConfig {
    pub fn is_allowed(&self, target: &TargetHost, port: u16) -> bool {
        self.allow.iter().any(|rule| rule.matches(target, port))
    }
}

/// Returns `true` if `ip` is loopback, private, link-local, metadata, multicast,
/// unspecified, or reserved, and therefore blocked for outbound proxy connections
/// unless `allow_private` is explicitly enabled.
pub fn is_blocked_ip(ip: IpAddr, allow_private: bool) -> bool {
    if allow_private {
        return false;
    }
    match normalize_ip(ip) {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    // 0.0.0.0/8 (this network / unspecified)
    a == 0
        // 10.0.0.0/8 (RFC1918)
        || a == 10
        // 100.64.0.0/10 (CGNAT / shared address space)
        || (a == 100 && (b & 0xc0) == 64)
        // 127.0.0.0/8 (loopback)
        || a == 127
        // 169.254.0.0/16 (link-local, cloud metadata 169.254.169.254)
        || (a == 169 && b == 254)
        // 172.16.0.0/12 (RFC1918)
        || (a == 172 && (b & 0xf0) == 16)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 192 && b == 0 && c == 0)
        // 192.168.0.0/16 (RFC1918)
        || (a == 192 && b == 168)
        // 198.18.0.0/15 (benchmarking)
        || (a == 198 && (b & 0xfe) == 18)
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
        || a >= 224
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    // :: and ::1 and deprecated IPv4-compatible ::/96
    if seg[0..6] == [0; 6] {
        return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96 — check embedded IPv4
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0; 4] {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }
    // NAT64 local-use prefix 64:ff9b:1::/48
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        return true;
    }
    // Discard-only 100::/64
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return true;
    }
    // Unique local fc00::/7
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local fe80::/10 and deprecated site-local fec0::/10
    if (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Multicast ff00::/8
    if (seg[0] & 0xff00) == 0xff00 {
        return true;
    }
    false
}

pub fn namespace_id() -> Result<PathBuf, String> {
    fs::read_link("/proc/self/ns/net")
        .map_err(|e| format!("cannot inspect network namespace: {e}"))
}

fn query_lo_flags() -> Result<u16, String> {
    let socket =
        UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("cannot inspect loopback state: {e}"))?;
    let mut request = InterfaceRequest {
        name: [0; 16],
        data: [0; 24],
    };
    request.name[..2].copy_from_slice(b"lo");
    if unsafe { ioctl(socket.as_raw_fd(), SIOCGIFFLAGS, &mut request) } < 0 {
        return Err(format!(
            "cannot query loopback flags: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(u16::from_ne_bytes([request.data[0], request.data[1]]))
}

/// Bring up the isolated `lo` interface inside the child network namespace so
/// the sandbox can connect to the host-held loopback proxy listener. Must be
/// called before capabilities are dropped.
pub fn bring_up_loopback() -> Result<(), String> {
    let socket = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("cannot configure loopback interface: {e}"))?;
    let mut request = InterfaceRequest {
        name: [0; 16],
        data: [0; 24],
    };
    request.name[..2].copy_from_slice(b"lo");
    if unsafe { ioctl(socket.as_raw_fd(), SIOCGIFFLAGS, &mut request) } < 0 {
        return Err(format!(
            "cannot query loopback flags: {}",
            std::io::Error::last_os_error()
        ));
    }
    let flags = u16::from_ne_bytes([request.data[0], request.data[1]]) | IFF_UP;
    let bytes = flags.to_ne_bytes();
    request.data[0] = bytes[0];
    request.data[1] = bytes[1];
    if unsafe { ioctl(socket.as_raw_fd(), SIOCSIFFLAGS, &mut request) } < 0 {
        return Err(format!(
            "cannot bring up isolated loopback interface: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Bind a TCP listener on the isolated loopback interface (`127.0.0.1:0`) to
/// hand off to the host supervisor via `SCM_RIGHTS`.
pub fn bind_proxy_listener() -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("cannot bind isolated proxy listener on 127.0.0.1: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("cannot read isolated proxy listener port: {e}"))?
        .port();
    if port == 0 {
        return Err("isolated proxy listener bound to port 0".into());
    }
    Ok((listener, port))
}

pub fn verify(parent_namespace: &Path, mode: VerifyMode) -> Result<(), String> {
    if namespace_id()? == *parent_namespace {
        return Err(
            "network isolation unavailable: child still shares the parent's network namespace"
                .into(),
        );
    }
    let devices = fs::read_to_string("/proc/self/net/dev")
        .map_err(|e| format!("cannot inspect isolated network interfaces: {e}"))?;
    let names: Vec<_> = devices
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim())
        .collect();
    if names != ["lo"] {
        return Err(format!(
            "isolated networking requires only loopback; found {names:?}"
        ));
    }
    let flags = query_lo_flags()?;
    match mode {
        VerifyMode::Deny => {
            if flags & IFF_UP != 0 {
                return Err("deny networking requires loopback to remain down".into());
            }
        }
        VerifyMode::ProxyLoopbackUp => {
            if flags & IFF_UP == 0 {
                return Err("proxy networking requires isolated loopback to be up".into());
            }
        }
    }
    let routes = fs::read_to_string("/proc/self/net/route")
        .map_err(|e| format!("cannot inspect isolated IP routes: {e}"))?;
    if routes.lines().skip(1).any(|line| !line.trim().is_empty()) {
        return Err("isolated networking requires an empty IPv4 routing table".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifreq_layout_matches_supported_64_bit_linux_abis() {
        assert_eq!(std::mem::size_of::<InterfaceRequest>(), 40);
    }

    #[test]
    fn parses_and_matches_allow_rules() {
        let exact = parse_allow_rule("PyPI.org").unwrap();
        assert_eq!(
            exact,
            AllowRule {
                host: HostPattern::ExactDomain("pypi.org".into()),
                port: 443,
            }
        );
        assert!(exact.matches(&parse_target_host("pypi.org").unwrap(), 443));
        assert!(exact.matches(&parse_target_host("PYPI.ORG.").unwrap(), 443));
        assert!(!exact.matches(&parse_target_host("pypi.org").unwrap(), 80));
        assert!(!exact.matches(&parse_target_host("sub.pypi.org").unwrap(), 443));

        let wild = parse_allow_rule("*.GitHub.com:8443").unwrap();
        assert_eq!(
            wild,
            AllowRule {
                host: HostPattern::WildcardDomain("github.com".into()),
                port: 8443,
            }
        );
        assert!(wild.matches(&parse_target_host("api.github.com").unwrap(), 8443));
        assert!(wild.matches(&parse_target_host("a.b.github.com").unwrap(), 8443));
        assert!(!wild.matches(&parse_target_host("github.com").unwrap(), 8443));
        assert!(!wild.matches(&parse_target_host("notgithub.com").unwrap(), 8443));
        assert!(!wild.matches(&parse_target_host("api.github.com").unwrap(), 443));

        let v4 = parse_allow_rule("198.51.100.10:80").unwrap();
        assert!(v4.matches(&parse_target_host("198.51.100.10").unwrap(), 80));
        assert!(v4.matches(&parse_target_host("::ffff:198.51.100.10").unwrap(), 80));
        assert!(!v4.matches(&parse_target_host("198.51.100.11").unwrap(), 80));

        let v6 = parse_allow_rule("[2001:db8::1]:443").unwrap();
        assert!(v6.matches(&parse_target_host("[2001:db8::1]").unwrap(), 443));
        assert!(v6.matches(&parse_target_host("2001:db8::1").unwrap(), 443));
        assert!(!v6.matches(&parse_target_host("2001:db8::2").unwrap(), 443));
    }

    #[test]
    fn rejects_invalid_allow_rules() {
        for bad in [
            "",
            ":443",
            "example.com:0",
            "example.com:70000",
            "example.com:abc",
            "*",
            "*.*",
            "*.com",
            "*.com:443",
            "foo*.example.com",
            "a.*.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "a..b.com",
            "https://example.com",
            "example.com/path",
            "user@example.com",
            "2001:db8::1",
            "[2001:db8::1",
            "[not-an-ip]:443",
            "example.com:443:80",
            "bad host.com",
        ] {
            assert!(parse_allow_rule(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn blocks_private_loopback_metadata_and_reserved_ips() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_blocked_ip(ip, false), "should block {blocked}");
            assert!(!is_blocked_ip(ip, true), "allow_private should permit {blocked}");
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "198.51.100.10",
            "2001:4860:4860::8888",
            "2606:2800:220:1:248:1893:25c8:1946",
            "::ffff:93.184.216.34",
            "64:ff9b::93.184.216.34",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_blocked_ip(ip, false), "should allow public {allowed}");
        }
    }
}
