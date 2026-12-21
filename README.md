# Wisp

A rootless Linux sandbox in Rust for short-lived, disposable command execution.
Wisp is being built for benchmark and evaluation runners that need isolated
processes without a daemon or an image-management stack.

**Experimental.** Required isolation controls fail closed, but passing the test
suite does not establish production security. Workloads share the host kernel.
There are no published performance comparisons yet.

## What works

- Rootless user, PID, mount, IPC, UTS, and network namespaces.
- A read-only base rootfs plus a fresh overlay for each run; changes are discarded.
- Private `/proc` and four selected devices: null, zero, random, and urandom.
- Configurable cgroup v2 memory/swap, CPU, and task limits, plus a wall-clock timeout.
- Capability removal, locked privilege restoration, `no_new_privs`, seccomp BPF,
  and Landlock filesystem restrictions.
- Default-deny networking, including checks for inherited socket access.
- Cleanup on normal exit, timeout, INT/TERM/HUP, and tested descendant containment
  after supervisor death. SIGKILL still requires external recovery of artifacts.
- One-command security checks with disposable fixtures and JSON reports.
- A latency benchmark runner for Wisp, nsjail, and bubblewrap, with raw JSON
  results and explicit policy differences; see [Benchmarks](BENCHMARKS.md).

## Architecture

```text
Host (Parent Process)                              Sandbox (Child Process)
─────────────────────                              ───────────────────────
1. Prepare temporary overlay directories
2. Create cgroup v2 (CPU/RAM/PIDs)
3. Spawn setup helper                ───────────►  4. Helper joins cgroup before setup
                                                   5. unshare: create namespaces + UID/GID maps
                                                   6. Fork sandbox setup child as PID 1
                                                   7. Mount overlayfs, private /proc, minimal /dev
                                                   8. pivot_root; detach old host root
                                                   9. Close extra inherited file descriptors
                                                  10. Set no_new_privs; drop capabilities
                                                  11. Apply Landlock and seccomp restrictions
                                                  12. exec the command (same child process)
13. Wait for exit; enforce timeout   ◄───────────  (Runs isolated until exit or termination)
14. Kill remaining tasks; confirm cgroup empty
15. Read optional stats; remove cgroup + storage
```

The helper joins the cgroup before executing `unshare`, so resource limits
cover setup as well as the command. `unshare` creates the namespaces and UID/GID
maps, then forks the Rust setup child. `exec` replaces that child's program;
it preserves the same process and restrictions. All processes share the host
Linux kernel.

## Build and check

Requires Linux on ARM64 or x86-64, Rust 1.85+, and util-linux `unshare`.
Real-kernel testing has been performed on ARM64 only.

```sh
cargo build --release
./target/release/wisp --help
cargo test --bin wisp
```

Run the complete suite against a **trusted unpacked Alpine rootfs**:

```sh
python3 src/checks/security.py --rootfs /path/to/alpine
```

The driver checks prerequisites, builds offline in temporary storage, runs unit
checks, and creates a temporary delegated user systemd service for the kernel
suite. It copies the supplied rootfs into a fixture and does not modify the
original. The report defaults to `security-report.json`. Python 3.9+, static C
libc/pthread development files, and suitable kernel features are required. See
[Security tests](SECURITY_TESTS.md) for existing-delegation and Cargo options.

## Run a command

Wisp needs a writable delegated cgroup v2 subtree with CPU, memory, and PID
controllers enabled. A normal login scope often does not provide this. Wisp
reports that condition instead of disabling limits. See
[Resource limits](RESOURCE_LIMITS.md#delegation-on-a-systemd-user-session) for a
transient user-service example.

Within that delegated environment:

```sh
wisp --rootfs /path/to/alpine \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-group \
  --memory 256MiB --swap 0 --pids 64 --cpu-percent 50 --timeout-ms 5000 \
  --net deny --stats -- /bin/sh -c 'echo hello > /workspace/result.txt'
```

The result exists only for that run; artifact export is not implemented yet.
Writes are allowed under `/tmp` and `/workspace`. Use repeatable
`--writable /sandbox/path` arguments to grant additional existing directories.
These grants refer to paths inside the sandbox, not host bind mounts.

Replace the workload with `--check` to exercise setup and all required controls
without executing a rootfs program. Network deny is the default and currently
the only network mode.

## Status and limits

The current suite passes **15 unit tests and 17 grouped real-kernel cases** on
ARM64 Linux. It covers resource exhaustion, selected forbidden syscalls, path
restrictions, host file/proc visibility, networking, interruption, and cleanup.
Full coverage is documented rather than implied by the case count.

Wisp does not protect against Linux kernel vulnerabilities. It has not received
an independent security review. The syscall profile is a denylist; Landlock
covers selected filesystem operations, not every metadata change. Disk usage,
all kernel resource pressure, and the supervisor's own resources are not fully
bounded. The base rootfs and caller configuration are trusted. Do not deploy it
as a boundary for hostile multi-tenant workloads based on these tests alone.

OCI image import/configuration, workspace mounts, artifact export, network
allowlists, broad compatibility testing, and persistent crash recovery remain
future work. The initial latency benchmark runner is available; broader runtime
comparisons, memory/throughput measurements, and published performance results
remain future work.

## Documentation

- [Threat model](THREAT_MODEL.md)
- [Security tests and prerequisites](SECURITY_TESTS.md)
- [Resource limits and delegation](RESOURCE_LIMITS.md)
- [Child hardening](HARDENING.md)
- [Network isolation](NETWORKING.md)
- [Benchmark plan](BENCHMARKS.md)
