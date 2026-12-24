# Network isolation and host-mediated proxy

Every run uses a fresh network namespace (`CLONE_NEWNET`). `--net deny` is the
default. `--net proxy` provides opt-in, allowlisted outbound access over HTTP,
HTTPS (`CONNECT`), and SOCKS5 mediated by the host supervisor while keeping the
sandbox's network namespace completely disconnected from the host network.
`--net host`, unknown modes, and duplicate `--net` options are rejected. The
caller's network configuration is never modified.

## Default-deny mode (`--net deny`)

```sh
wisp --rootfs /path/to/alpine \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-group \
  --net deny --check
```

The child has only its own loopback interface, left down unless
[`--loopback on`](#loopback---loopback-onoff) is given. There is
no bridge, connected external interface, address setup, or default route. IP
networking is then unavailable even between processes inside that sandbox. UNIX
socket pairs and other local IPC remain available. Local hostname resolution
using `/etc/hosts` can still work; it does not establish network connectivity.

## Allowlisted proxy mode (`--net proxy`)

```sh
wisp --rootfs /path/to/alpine \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-group \
  --net proxy \
  --net-allow pypi.org \
  --net-allow '*.github.com:443' \
  --max-net-bytes 64MiB --max-net-conns 64 \
  -- /usr/bin/curl -fsS https://pypi.org/simple/
```

- **Fail-closed allowlist:** `--net proxy` requires at least one repeatable
  `--net-allow HOST[:PORT]` rule (default port `443`). Wildcard subdomains
  (`*.example.com`, requiring at least two domain labels) match one or more
  subdomains without matching the apex domain. IPv4 literals and bracketed IPv6
  literals (`[2001:db8::1]:443`) are matched literally.
- **Zero-mount loopback handoff:** Before dropping capabilities, sandbox PID 1
  brings up only its isolated `lo` interface, binds a TCP listener on
  `127.0.0.1:0` inside the child netns, sends that listener descriptor to the
  host supervisor over an `SCM_RIGHTS` socketpair, and closes its own copy
  before applying hardening. Because Linux binds sockets to their creation
  netns, the host supervisor accepts connections from the sandbox's private
  loopback while dialing upstream in the host netns. No proxy process runs
  inside the sandbox cgroup and no host socket is mounted into the rootfs.
- **Protocols on one listener:** The host proxy dispatches by first byte between
  SOCKS5 (`0x05`, `CONNECT` only, `ATYP` IPv4/IPv6/DOMAINNAME, returning zeroed
  bound addresses so host IPs are not leaked) and HTTP/1.x (`CONNECT` tunnels
  for HTTPS and origin-rewritten plain HTTP with `Connection: close` and
  hop-by-hop header stripping). Wisp injects `HTTP_PROXY`, `HTTPS_PROXY`,
  `ALL_PROXY=socks5h://...` (and lowercase equivalents plus `NO_PROXY`) into
  the sandbox environment.
- **Host-side DNS & SSRF/rebinding protection:** DNS resolution occurs on the
  host. After resolution and immediately before `connect()`, Wisp blocks
  loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, CGNAT, link-local /
  cloud metadata (`169.254.0.0/16`, `fe80::/10`), multicast, unspecified,
  reserved ranges, and IPv4-mapped / NAT64 equivalents—even if listed in
  `--net-allow`—unless the caller explicitly opts in with `--net-allow-private`.
- **Bounded usage & reporting:** `--max-net-bytes` (default `64MiB`) and
  `--max-net-conns` (default `64`, capped at 32 concurrent tunnels) bound
  proxied traffic. `--stats-json` and `--report` record `network.mode`,
  `connections_allowed`, `connections_denied`, `bytes_sent`, and
  `bytes_received`.
- **Limitations:** Only proxy-aware workloads use the proxy. Direct IP/UDP
  packets bypassing the proxy still fail with `ENETUNREACH` (and direct
  connections to host loopback ports fail with `ECONNREFUSED`). HTTPS tunnels
  are end-to-end encrypted without MITM inspection, so filtering is by host and
  port rather than URL path.

## Loopback (`--loopback on|off`)

Loopback lets programs inside one sandbox talk to each other over `localhost`,
for example a test suite and the server it starts. It is a separate setting from
`--net`, and every combination works:

| | `--loopback off` | `--loopback on` |
| --- | --- | --- |
| `--net deny` | No IP networking at all (**default**) | `localhost` only |
| `--net proxy` | Only the allowlisted targets | `localhost` and the allowlisted targets (**default**) |

Each sandbox has its own loopback interface in its own network namespace, so
`--loopback on` reaches neither the host's `localhost` nor another sandbox. The
name `localhost` needs an entry in the rootfs's `/etc/hosts`; many images lack
one because their usual runtime adds it. A fresh evaluator sandbox gets the same
`--loopback` setting when one was given.

With `--net proxy --loopback off` the interface must still be up, because the
proxy is reached through it. Landlock then allows TCP connections to the proxy's
port only and refuses every TCP `bind`, and seccomp refuses IP sockets other than
TCP (such as UDP and MPTCP). This limits how programs in the sandbox talk to each
other over IP; it is not a boundary between them, since they still share files,
pipes and UNIX sockets.

## Checks before execution

The namespace helper passes `CLONE_NEWNET` to `unshare(2)` and keeps the
parent's network namespace identifier for PID 1. Before mount setup, PID 1
verifies that its namespace differs from the parent's, only `lo` exists, `lo` is
down, and `/proc/self/net/route` is empty. With `--loopback on` or
`--net proxy`, PID 1 then brings up `lo`; for the proxy it also hands off the
listener FD and drops its copy before hardening. After
hardening and before executing the workload, PID 1 verifies again that its
namespace differs from the parent's, only `lo` exists (up for
`--loopback on` or `--net proxy`, else down), and the IPv4 route table remains empty. `--check` exercises the same
path.

Namespace creation, inspection, or policy verification failure aborts startup.
The implementation never falls back to host networking.

## Complementary protections

- Capability dropping prevents interface administration and raw IP sockets.
- Seccomp blocks `setns`, `unshare`, and namespace creation through `clone`;
  `clone3` returns `ENOSYS`.
- Seccomp limits socket/socketpair families to UNIX, IPv4, and IPv6. Other
  transports, including VSOCK, packet sockets, and netlink, return `EPERM`.
- All inherited descriptors above 2 are closed before workload execution.
  Standard streams that are sockets or directories are rejected. Otherwise a
  socket created in the host namespace could retain connectivity after entering
  the child namespace.

Allowed UNIX sockets can only reach resources visible in the sandbox's
filesystem or its own abstract UNIX socket namespace. Host abstract sockets are
isolated by the network namespace. Standard streams remain caller-authorized
I/O: pipes and output files are allowed, and a trusted caller can intentionally
relay data through them. This policy is not an information-flow guarantee over
such channels.

## Verification

`cargo test --bin wisp` covers CLI parsing and validation, allowlist matching
(exact domains, wildcards, IPv4/IPv6), private/loopback/metadata IP blocking,
end-to-end HTTP/HTTPS/SOCKS5 proxying, byte/connection limits, socket-family
filter decisions, and UAPI structure layouts.

The delegated `checks/verify_runtime.py` suite compiles `network_probe.c` and
runs both deny-mode checks and proxy-mode checks:
- **Deny mode:** verifies a different namespace, failed connections to a real
  host loopback TCP listener, a real host abstract UNIX listener, IPv4/IPv6
  destinations, private addresses, metadata IP, DNS over UDP/TCP, raw/VSOCK/
  packet sockets, closure of an inherited host socket, rejection of socket
  stdio, and working local UNIX socket pairs.
- **Proxy mode:** verifies `--net proxy --check`, fail-closed rejection without
  `--net-allow`, end-to-end HTTP, HTTPS `CONNECT`, and SOCKS5 (domain & IPv4)
  forwarding to real host listeners with `--net-allow-private`, denial of
  non-allowlisted hosts/ports, default blocking of loopback/localhost/metadata
  even when listed without `--net-allow-private`, continued isolation from host
  loopback/abstract sockets/external routes, byte/connection cap enforcement,
  and JSON report network counters.

An inherited test filter prevents `unshare(CLONE_NEWNET)` and verifies that the
workload is never executed and no temporary cgroup or overlay storage leaks.
This failure injection affects only the test process tree.

References: [network namespaces](https://man7.org/linux/man-pages/man7/network_namespaces.7.html),
[VSOCK](https://man7.org/linux/man-pages/man7/vsock.7.html),
[RFC 1928 (SOCKS5)](https://datatracker.ietf.org/doc/html/rfc1928),
[RFC 9110 (HTTP Semantics)](https://datatracker.ietf.org/doc/html/rfc9110).
