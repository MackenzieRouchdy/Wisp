# Child hardening

Wisp performs namespace creation, UID/GID mapping, mount setup, `pivot_root`,
hardening, and execution directly in Rust with no external host utilities or
shell scripts inside the rootfs. Setup runs before changing roots, so a
glibc-linked `wisp` can prepare an Alpine/musl rootfs.

Every normal run and `--check` requires all four protections below. There is no
option that silently disables a protection. `--check` performs the native setup
and hardening and then exits without executing any rootfs program.

## Execution order

1. The parent installs catchable-signal handlers and configures a cgroup and
   temporary overlay directories.
2. The forked helper requests SIGKILL if its parent dies, checks the parent PID to
   cover the setup race, starts a new session (`setsid`) so nothing in the
   sandbox shares the caller's process group, session, or controlling terminal,
   joins the cgroup, and closes inherited descriptors
   above 2 before calling `unshare(2)` and writing `/proc/self/{setgroups,uid_map,gid_map}`.
3. The helper forks PID 1 in the new namespaces (including a fresh network
   namespace), completes a handshake confirming SIGKILL parent-death protection,
   and verifies isolated interfaces/routes before filesystem setup and again
   after hardening. PID 1 zeroes the argv and environment memory it inherited
   from the supervisor, so `/proc/1/cmdline` and `/proc/1/environ` are empty.
4. The child mounts the read-only base, a size- and inode-bounded `tmpfs`
   scratch layer (verified via `fstatfs`), overlayfs, procfs, and minimal devices.
5. It pivots into the overlay and detaches the old host root.
6. It rejects directory/socket descriptors in standard streams and closes all inherited
   descriptors above 2 using `close_range`.
7. It enables and verifies `no_new_privs`.
8. It locks securebits, clears ambient capabilities, drops the bounding set,
   clears effective/permitted/inheritable capabilities, and verifies the result.
9. It creates and enforces the Landlock filesystem ruleset.
10. It installs and verifies seccomp, including an `unshare(0)` denial probe.
11. It verifies SIGKILL parent-death protection, checks device I/O after
    restriction, and makes itself non-dumpable (`PR_SET_DUMPABLE 0`) so
    sandboxed processes cannot open `/proc/1/{environ,fd,exe,mem}`.
12. PID 1 stays a trusted init: it forks the requested command, reaps every
    process, and when the command exits kills what is left and exits with the
    command's status. PID 1 never execs or starts threads, so its SIGKILL
    parent-death signal cannot be shed by anything the workload does.

The child starts with a clean environment containing only a fixed `PATH` and
`LANG=C`, plus any explicit `--env KEY=VALUE` overrides supplied by the caller
(host environment variables are never inherited). The initial working directory
is `/` unless `--workdir /sandbox/path` selects an existing directory inside the
pivoted rootfs. The parent does not receive these restrictions. Stdin/stdout/stderr are
intentionally inherited; they can carry access granted by the caller, such as
an already-open output file. Socket streams are rejected to prevent inherited
host connectivity. Do not supply sensitive descriptors as streams.

## Filesystem policy

The mounted rootfs is readable and executable. Writes, creation, deletion,
renaming/linking, and truncation are allowed beneath `/tmp` and `/workspace`.
These two directories are prepared in the temporary overlay if absent.

Use repeatable `--writable /absolute/sandbox/path` options to grant additional
writable directories. Additional paths must exist and be directories. Relative
paths and paths containing `..` are rejected. Granting `/` permits changes
throughout the rootfs view and deliberately broadens the policy; it still does
not mutate the original base layer. Landlock rules resolve filesystem objects,
so a symlink under `/workspace` cannot grant write access to `/etc`.

Use repeatable `--readonly /absolute/sandbox/path` options to protect specific
files or subdirectories inside writable directories (for example
`/workspace/tests`) with self-bind read-only mounts (`MS_BIND | MS_REMOUNT | MS_RDONLY`),
verified against `/proc/self/mountinfo` before capabilities are dropped. Use
repeatable `--allow-cmd /absolute/sandbox/path` options to restrict both
entrypoint dispatch and Landlock `EXECUTE` rights (removing `EXECUTE` from `/`
and writable paths while permitting only the allowlisted binaries and ELF
dynamic linkers `ld-*.so*`).

In persistent session mode (`wisp session` / `wisp start`), PID 1 points its
own standard streams at `/dev/null`, retains its
internal `O_CLOEXEC` control socket on descriptor 3 across hardening and closes
all descriptors above 2 (`close_range(3, MAX, 0)`) in every forked command
child before `exec`, so sandboxed commands never see the control channel. After
each command exits or times out, PID 1 sends `kill(-1, SIGKILL)` inside the PID
namespace and reaps all descendants so zero background processes survive
between commands.

Only the four provided device files and `/dev/shm` receive separate write
permissions. `/dev/shm` is a `nosuid,nodev,noexec` directory on the scratch
`tmpfs`, so it shares the `--disk`, `--disk-inodes` and memory limits. `/dev/fd`,
`/dev/stdin`, `/dev/stdout` and `/dev/stderr` are links into `/proc/self/fd` and
grant nothing that path did not. The
policy never grants creation of character/block devices or driver-specific
device ioctls. Landlock ABI 5 or newer is mandatory; the ruleset handles all
filesystem rights through ABI 5, including cross-directory references,
truncation, and device ioctl restrictions. Newer ABI features are not claimed.

Landlock does not mediate every filesystem operation: metadata operations such
as chmod are outside this policy's coverage. It is not a guarantee that all
metadata outside writable directories is immutable. Files readable within the
rootfs are intentionally accessible; do not put secrets in the base image.

`--export-rootfs DIR` runs only after the cgroup is empty and the command
succeeded. It builds the new tree under a private `.DIR.wisp-partial-*` name in
DIR's parent and renames it into place with `RENAME_NOREPLACE`, removing the
partial tree on any error. The base, input and upper layers are merged one entry
at a time through directory descriptors with `O_NOFOLLOW`: a symlink from an
earlier layer is replaced, never written through. Overlay whiteouts and opaque
directories are applied as deletions. FIFOs, sockets and device nodes are
inspected with `O_PATH` only (never opened) and dropped with a report. Set-id and
sticky bits and all extended attributes are discarded, and byte and entry limits
apply to the whole output.

## Syscall policy

The fixed seccomp profile denies selected mount/root-changing, namespace,
ptrace, BPF, module/kernel-management, perf, keyring, process-memory, userfaultfd,
and io_uring interfaces. It validates the native syscall architecture and kills
compatibility-ABI calls, including x32 syscall numbers. Native `clone` permits
normal processes/threads but rejects namespace flags. `clone3` returns `ENOSYS`
so compatible libc implementations can fall back to `clone`. Socket families
are limited to UNIX, IPv4, and IPv6; VSOCK, packet, and netlink sockets are denied.
The filter also rejects `prctl(PR_SET_PDEATHSIG, ...)`. The workload's own
parent-death signal is not relied on: the trusted PID 1 holds it and never
execs, and its death ends the whole PID namespace.

This is a denylist, not a complete syscall allowlist or a proof against kernel
bugs. New interfaces require review. The syscall numbers and structures are
currently implemented for little-endian Linux ARM64 and x86-64; other targets
fail compilation. CI runs the kernel suite on ARM64 and x86-64 VMs, which
exercises selected denied syscalls on each architecture rather than every entry
in the syscall tables. Bare-metal machines have not been tested.

## Checks and remaining work

`cargo test --bin wisp` checks option handling, Linux UAPI structure sizes, filter decisions
for denied calls/alternate ABIs, namespace-flag filtering, and cleanup.

The opt-in `checks/verify_runtime.py` suite runs within a delegated environment
as described in `RESOURCE_LIMITS.md`. Its static C probes verify empty capability
sets after exec, failed attempts to restore privileges, seccomp syscall denials,
Landlock path/truncation/link restrictions, working fork/exec/threads, descriptor
and environment cleanup, plus the resource/device/overlay behavior. An inherited
test filter blocks Landlock or seccomp installation to verify startup aborts
without executing the workload. It changes no host-wide security settings.

Default-deny network isolation (`--net deny`) and an opt-in host-mediated
HTTP/HTTPS/SOCKS5 allowlist proxy (`--net proxy`) are enforced; see
`NETWORKING.md`. Broader adversarial coverage, bare-metal validation, and
independent review remain pending. Catchable signals and `SIGKILL` recovery via `wisp --recover`
are tested; see `SECURITY_TESTS.md`. This is
an experimental runtime, not a verified boundary for hostile multi-tenant use.
All workloads share the host kernel; protection against kernel zero-days is
outside the design.

References: [Landlock](https://docs.kernel.org/userspace-api/landlock.html),
[seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html),
[capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html),
[no_new_privs](https://docs.kernel.org/userspace-api/no_new_privs.html),
[parent-death signals](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html).
