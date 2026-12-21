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

```mermaid
flowchart TB
    subgraph host["Host Linux — one shared kernel"]
        caller["Unprivileged caller"]
        parent["Wisp parent / supervisor<br/>Validate configuration; create and verify cgroup limits<br/>Wait for exit; enforce timeout and cancellation<br/>Outside the per-run cgroup"]
        base["Trusted base rootfs<br/>Read-only lower layer"]
        backing["Temporary backing storage<br/>Fresh upper, work and merged directories per run"]

        subgraph limits["Per-run cgroup v2 — CPU, memory/swap and PID limits"]
            helper["Child helper → unshare<br/>Already in the cgroup before unshare executes"]

            subgraph sandbox["Sandbox child view — private user, PID, mount, IPC, UTS and network namespaces"]
                child["Rust setup child<br/>PID 1 inside; mapped UID/GID 0<br/>Verify network isolation"]
                mounts["Mount overlayfs, private /proc<br/>and minimal /dev"]
                pivot["pivot_root into the overlay<br/>Detach the old host root"]
                hardening["Close extra inherited file descriptors<br/>Set no_new_privs; drop capabilities<br/>Apply Landlock path rules and seccomp filter"]
                command["Requested command<br/>Same process and PID 1 after exec"]
                descendants["Optional workload descendants<br/>Inherit namespaces, cgroup and restrictions"]
            end
        end

        cleanup["Parent finishes the run<br/>Kill remaining tasks; verify cgroup is empty<br/>Read optional stats; remove cgroup and backing storage"]

        caller -->|"invoke wisp"| parent
        parent -->|"prepare"| backing
        parent -->|"fork; helper joins cgroup before exec"| helper
        helper -->|"create namespaces and UID/GID maps; fork"| child
        child --> mounts
        base -.->|"read-only lower layer"| mounts
        backing -.->|"disposable writable layer"| mounts
        mounts --> pivot
        pivot --> hardening
        hardening -->|"exec replaces the program"| command
        command -->|"fork / spawn"| descendants
        command -->|"exit status via unshare"| cleanup
        parent -.->|"timeout or cancellation"| cleanup
    end
```

The boxes show containment; the arrows show setup and lifecycle steps. The
helper joins the cgroup **before** executing `unshare`, so namespace creation
and filesystem setup are already subject to resource limits. The setup,
mount, pivot, hardening, and command nodes represent stages of the same sandbox
child. `exec` replaces its program while preserving its PID, namespaces,
cgroup membership, and restrictions.

UID/GID 0 is mapped inside the user namespace; the workload has no host-root
privileges and its capabilities are dropped before execution. Its network
namespace has only a down loopback interface and no external connectivity.
The parent supervises the run from outside the per-run cgroup. All processes
still use the host kernel.

The Rust setup child starts before changing roots, so Wisp can use an Alpine
rootfs even when Wisp itself is linked against the host's glibc. `unshare` handles
namespace creation and UID/GID maps; mount setup and hardening use native Linux
interfaces. No daemon is started.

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
