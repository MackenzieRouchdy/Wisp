# Default-deny networking

Every run uses a fresh network namespace. `--net deny` is the default and is
currently the only supported mode. `--net host`, allowlists, unknown modes, and
duplicate network options are rejected. The caller's network configuration is
not modified.

```sh
cargo run -- --rootfs /path/to/alpine \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-group \
  --net deny --check
```

The child has only its own loopback interface, deliberately left down. There is
no bridge, connected external interface, address setup, or default route. IP
networking is unavailable even between processes inside that sandbox. UNIX
socket pairs and other local IPC remain available. Local hostname resolution
using `/etc/hosts` can still work; it does not establish network connectivity.

## Checks before execution

The parent includes `--net` in the required `unshare` options and passes its own
network namespace identifier to the Rust setup child. Before mount setup, the
child verifies that its namespace differs from the parent's. It inspects its
own `/proc/self/net/dev`, checks that the only interface is `lo`, queries its
flags with `SIOCGIFFLAGS`, and requires loopback to be down and the IPv4 route
table to be empty. It repeats these checks after hardening and before executing
the workload. `--check` exercises the same path.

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

`cargo test` covers default/explicit deny parsing, rejection of unsupported
modes, socket-family filter decisions, and the ioctl structure layout.

The delegated `checks/verify_runtime.py` suite compiles `network_probe.c` and
runs it in both default and explicit deny mode. It checks a different namespace,
failed connections to a real host loopback TCP listener, a real host abstract
UNIX listener, IPv4/IPv6 destinations, private addresses, and the metadata IP.
It also checks DNS over UDP/TCP, Alpine's DNS utility, raw/VSOCK/packet sockets,
closure of an inherited host socket, rejection of socket stdio, and working
local UNIX socket pairs. Test addresses use documentation ranges; no external
service or reachable metadata endpoint is required. If IPv6 is disabled on the
kernel, inability to create an IPv6 socket is also an acceptable denial.

An inherited test filter prevents `unshare(CLONE_NEWNET)` and verifies that the
workload is never executed and no temporary cgroup or overlay storage leaks.
This failure injection affects only the test process tree.

Allowlist/proxy modes are not implemented. Broad adversarial coverage, crash
recovery, independent review, and x86-64 runtime validation remain pending.

References: [network namespaces](https://man7.org/linux/man-pages/man7/network_namespaces.7.html),
[VSOCK](https://man7.org/linux/man-pages/man7/vsock.7.html).
