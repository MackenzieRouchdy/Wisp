# Wisp

A rootless Linux sandbox in Rust for short-lived, disposable command execution.
Wisp is being built for benchmark and evaluation runners that need isolated
processes without a daemon or an image-management stack.

**Experimental.** Required isolation controls fail closed, but passing the test
suite does not establish production security. Workloads share the host kernel.
Benchmark numbers below are development-VM measurements on ARM64 Linux; bare-metal
x86-64 and ARM64 numbers remain future work.

## What works

- Rootless user, PID, mount, IPC, UTS, and network namespaces.
- A read-only base rootfs plus a fresh size- and inode-bounded `tmpfs`-backed
  overlay for each run (`--disk`, `--disk-inodes`); optional repeatable
  `--input` staging in a read-only lower layer and bounded post-exit `--export`
  artifact extraction via a pinned upper directory descriptor.
- `--export-rootfs DIR`: save the base rootfs plus a run's inputs and changes
  as a new rootfs folder, so a setup step (installing packages, for example)
  runs once and later sandboxes start from its result.
- Private `/proc` and four selected devices: null, zero, random, and urandom.
- Configurable cgroup v2 memory/swap, CPU, and task limits, scratch disk/inode
  limits, and a wall-clock timeout.
- Capability removal, locked privilege restoration, `no_new_privs`, seccomp BPF,
  and Landlock filesystem restrictions.
- Default-deny networking (`--net deny`), plus an optional host-mediated
  allowlist proxy (`--net proxy` with repeatable `--net-allow HOST[:PORT]`)
  supporting HTTP, HTTPS (`CONNECT`), and SOCKS5 over an isolated loopback
  listener handed off via `SCM_RIGHTS`, with host-side DNS, SSRF/private-IP
  blocking, and `--max-net-bytes` / `--max-net-conns` caps.
- Cleanup on normal exit, timeout, INT/TERM/HUP, tested descendant containment
  after supervisor death, and `wisp --recover` using `flock`-locked run records
  to reclaim cgroups and backing storage left behind after `SIGKILL` or crashes.
- Configurable `--workdir`, repeatable explicit `--env KEY=VALUE` (host env is
  never inherited), and machine-readable JSON run summaries via `--stats-json`
  or `--report PATH` (including OOM, timeout, signal, cgroup counters, network
  totals, export totals, session command audit logs, and evaluator results).
- Multi-command persistent sessions via a locked-down PID 1 runner:
  interactive JSON-lines `wisp session` (stdin/stdout) and detached
  `wisp start` / `wisp exec` / `wisp stop` (private `0600` UNIX socket with
  `--idle-timeout-ms` and `wisp --recover` cleanup), with per-command
  timeouts, stray-descendant reaping, and session command audit logs.
- Optional `--readonly PATH` kernel-enforced read-only bind mounts inside
  writable directories (e.g. `/workspace/tests`) and `--allow-cmd PATH`
  supervisor + Landlock `EXECUTE` restriction.
- Built-in evaluator hooks (`--eval-cmd`, `--eval-mode end|each`,
  `--eval-sandbox fresh|same`, `--eval-input`, `--eval-path`) to run grading
  either once at session end or directly after every command, optionally in a
  fresh `--net deny` sandbox with hidden tests.
- One-command security checks with disposable fixtures and JSON reports.
- A latency benchmark runner for Wisp, nsjail, and bubblewrap, with raw JSON
  results and explicit policy differences; see [Benchmarks](BENCHMARKS.md).

## Architecture

```mermaid
%%{init: {"theme": "neutral", "themeVariables": {"fontFamily": "monospace"}, "sequence": {"mirrorActors": false}}}%%
sequenceDiagram
    autonumber
    participant Parent as Host (Parent Process)
    participant Child as Sandbox (Child Process)

    activate Parent
    Parent->>Parent: Record flock-locked crash-recovery state
    Parent->>Parent: Prepare temporary overlay directories<br/>and stage optional --input files
    Parent->>Parent: Create cgroup v2 (CPU/RAM/PIDs)
    Parent->>Child: Spawn setup helper
    activate Child
    Child->>Child: Helper joins cgroup before setup
    Child->>Child: unshare(2): create namespaces<br/>and write UID/GID maps
    Child->>Child: Fork sandbox setup child as PID 1
    Child->>Child: Mount bounded tmpfs scratch, overlayfs,<br/>private /proc, and minimal /dev
    Child->>Child: pivot_root and detach old host root
    Child->>Child: Close extra inherited file descriptors
    Child->>Child: Set no_new_privs and drop capabilities
    Child->>Child: Apply Landlock and seccomp restrictions
    Child->>Child: PID 1 forks and execs the command,<br/>then reaps as a trusted init
    Note over Parent: Wait for exit and enforce timeout
    Note over Child: Runs isolated until exit or termination
    Child-->>Parent: Exit status or termination
    deactivate Child
    Parent->>Parent: Kill remaining tasks<br/>and confirm cgroup empty
    Parent->>Parent: Export optional --export artifacts<br/>from overlay upper/ (bounded, O_NOFOLLOW)
    Parent->>Parent: Read optional stats<br/>and remove cgroup, storage, and state record
    deactivate Parent
```

The helper joins the cgroup before calling `unshare(2)`, so resource limits
cover setup as well as the command. The helper creates all namespaces and writes
the UID/GID maps directly in Rust, then forks PID 1 (without spawning an
external `unshare` binary or re-execing Wisp). PID 1 forks the command, which
inherits every restriction, and stays behind as a trusted init. All processes share the host
Linux kernel.

## Build and check

Requires Linux on ARM64 or x86-64 and Rust 1.85+ (zero external crates or host
sandbox utilities). CI runs the real-kernel suite on GitHub-hosted ARM64 and
x86-64 VMs; bare-metal machines have not been tested.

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
  --memory 256MiB --swap 0 --disk 256MiB --pids 64 --cpu-percent 50 --timeout-ms 5000 \
  --workdir /workspace --env HOME=/tmp --env PYTHONUNBUFFERED=1 \
  --input /path/to/host/data:/inputs/data \
  --export /workspace:/path/to/host/out \
  --net deny --report /tmp/run.json -- /bin/sh -c 'cat /inputs/data > result.txt'
```

`--input HOST:SANDBOX` copies host files or directories into a disposable
read-only lower overlay layer before startup (without mutating the host source,
base rootfs, or consuming the workload's `--disk` quota unless modified); inputs
placed outside writable paths are automatically read-only under Landlock.
`--export SANDBOX:HOST` copies files or directories created or modified in the
bounded `tmpfs` overlay upper layer out to a fresh or empty host destination
after the sandbox cgroup is confirmed empty (including on non-zero exit and
timeout, skipped on catchable signal interruption). Exports enforce
`--max-export-bytes` (default `256MiB`) and `--max-export-files` (default
`4096`), strip dangerous permission bits, skip overlay whiteouts, reject special
files, and preserve only relative symlinks whose full resolution stays inside
the exported tree.

`--export-rootfs DIR` writes a complete new rootfs at `DIR` after the command
exits successfully: the base `--rootfs`, then the `--input` files, then
everything the workload changed, with deletions applied. Pass `DIR` as
`--rootfs` to later runs or sessions. It is a plain folder; keep several to
roll back or branch. `DIR` must not exist yet, and nothing is written if the
command fails, times out or is interrupted. Sessions export when they close.
Limits are `--max-rootfs-bytes` (default `4GiB`) and `--max-rootfs-files`
(default `200000`). Files are reflinked where the filesystem supports it.

```sh
# Install once...
wisp --rootfs ./alpine --writable / --timeout-ms 120000 \
  --net proxy --net-allow cdn.alpinelinux.org \
  --export-rootfs ./alpine-python -- /sbin/apk add --no-cache python3
# ...then start every sandbox from the result.
wisp --rootfs ./alpine-python -- /usr/bin/python3 -c 'print("ready")'
```

A derived rootfs is content the workload wrote. Treat it as trusted only if you
trust the setup run: a bad package installed there is in every later sandbox.
FIFOs, sockets and device nodes are dropped (each one is reported on stderr and
under `rootfs_export.dropped` in the JSON report), set-id bits and extended
attributes are not copied, and symlinks are kept exactly as written, including
absolute ones. Inside a sandbox those resolve against the sandbox root, but on
the host they point at the real filesystem, so host tools must not follow
symlinks inside a derived rootfs.

Writes are allowed under `/tmp` and `/workspace`. Use repeatable
`--writable /sandbox/path` arguments to grant additional existing directories.
These grants refer to paths inside the sandbox, not host bind mounts.
Use `--workdir /sandbox/path` to set the initial working directory (default `/`)
and repeatable `--env KEY=VALUE` options to pass explicit variables without
inheriting the host environment. Use `--stats-json` (to stderr) or
`--report PATH` (to a regular file, keeping stdout and stderr strictly workload
output) for structured JSON summaries covering status (`exited`, `oom`,
`timeout`, `interrupted`, `signaled`, `error`), wall-clock time, cgroup
counters, and export byte/entry counts.

Replace the workload with `--check` to exercise setup and all required controls
without executing a rootfs program. Run `wisp --recover [--state-dir PATH]` to
reclaim orphaned cgroups and `/tmp/wisp-*` storage left behind if a supervisor
was killed with `SIGKILL` or crashed; active runs hold an exclusive `flock` and
are left untouched. Networking defaults to `--net deny`; opt into allowlisted
outbound access with `--net proxy --net-allow HOST[:PORT]` (supporting HTTP,
HTTPS `CONNECT`, and SOCKS5, blocking private/loopback/metadata IPs by default
unless `--net-allow-private` is passed).

## Benchmarks and dataset validation

All results below were measured on a **4-vCPU Apple Virtualization `aarch64`
Linux VM** (kernel `7.3.0-11-generic`, Alpine 3.25.1 rootfs, warm filesystem
caches). Treat these as development-VM diagnostics rather than bare-metal claims;
see [Benchmarks](BENCHMARKS.md) and [src/benchmarks/README.md](src/benchmarks/README.md)
for methodology, policy differences, and raw JSON snapshots.

### Sequential startup + teardown latency (500 interleaved runs)

| Workload | Runtime | p50 | p95 | p99 | Failures |
| --- | --- | ---: | ---: | ---: | ---: |
| `noop` (`/bin/busybox true`) | **wisp** | **1.865 ms** | 9.969 ms | 13.450 ms | 0 / 500 |
| `noop` (`/bin/busybox true`) | bubblewrap | 2.265 ms | 10.822 ms | 14.150 ms | 0 / 500 |
| `workspace` (disposable write + read) | **wisp** | **2.081 ms** | 10.998 ms | 13.178 ms | 0 / 500 |
| `workspace` (disposable write + read) | bubblewrap | 2.540 ms | 11.440 ms | 13.745 ms | 0 / 500 |

### Real code-grading correctness & compatibility

Differential checks compare verdicts inside Wisp (`--net deny`, Landlock ABI ≥ 5,
seccomp BPF, zero capabilities, cgroup v2 + `tmpfs` limits) against a baseline:

| Dataset | Scope & baseline | Verdict match | Sandbox errors | Peak throughput | Leftovers |
| --- | --- | --- | ---: | ---: | ---: |
| **HumanEval+** | 164 canonical (full EvalPlus inputs) + 5 negative probes vs. host | **169 / 169 (100.0%)** | 0 | 44.9 sol/s | 0 / 0 |
| **MBPP+** | 378 canonical (full EvalPlus inputs) + 5 negative probes vs. host | **382 / 383 (99.7%)**\* | 0 | 54.0 sol/s | 0 / 0 |
| **CodeContests (Python 3)** | 98 real submissions (49 correct + 49 incorrect, stdin/stdout) vs. host | **98 / 98 (100.0%)** | 0 | 58.9 sub/s | 0 / 0 |
| **CodeContests (C++)** | 40 real submissions (`g++ -O2` compiled inside sandbox) vs. `bubblewrap` | **40 / 40 (100.0%)** | 0 | 5.8 sub/s (8w) | 0 / 0 |
| **BigCodeBench (`v0.1.4`)** | 100 scientific Python tasks (`numpy`/`pandas`/`matplotlib`/`scipy`/`sklearn`/`seaborn`/`flask`/`django`) vs. `bubblewrap` | **100 / 100 (100.0%)** (86 pass, 14 fail) | 0 | — | 0 / 0 |
| **MultiPL-E (`HumanEval_0`)** | Pass & fail verification on Node.js 26.15.1, Go 1.27.5 (`go test`), C++ (GCC 15.2.0) | **6 / 6 (100.0%)** | 0 | — | 0 / 0 |

\* The single MBPP+ mismatch (`Mbpp/255`) was an intentional cgroup OOM inside Wisp (`--memory 256MiB`, exit `137`) while the uncapped host passed.

### Concurrent HumanEval+ throughput: Wisp vs. bubblewrap (164 problems/level)

| Runtime | Concurrency | Throughput | p50 | p95 | p99 | Passed | Leftovers |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **wisp** | 1 | **16.4 sol/s** | 21.4 ms | 75.0 ms | 923.1 ms | 164 / 164 | 0 / 0 |
| bubblewrap | 1 | 16.1 sol/s | 22.6 ms | 75.0 ms | 944.8 ms | 164 / 164 | 0 / 0 |
| **wisp** | 8 | **41.7 sol/s** | 50.4 ms | 142.1 ms | 1504.5 ms | 164 / 164 | 0 / 0 |
| bubblewrap | 8 | 41.5 sol/s | 51.8 ms | 157.2 ms | 1697.7 ms | 164 / 164 | 0 / 0 |
| **wisp** | 32 | 43.0 sol/s | 214.9 ms | 600.8 ms | 2412.9 ms | 164 / 164 | 0 / 0 |
| bubblewrap | 32 | **43.9 sol/s** | 207.9 ms | 450.0 ms | 2465.7 ms | 164 / 164 | 0 / 0 |

Policy note: Wisp enforces a bounded `tmpfs` overlay, native per-run cgroup v2
teardown, seccomp BPF, Landlock ABI ≥ 5, and `--net deny` natively; the
`bubblewrap` profile uses read-only bind mounts with harness-managed cgroups and
no custom seccomp or Landlock. An `isolate` adapter is also implemented in
[src/benchmarks/humaneval_plus.py](src/benchmarks/humaneval_plus.py) for bare-metal hosts with `isolate` installed.

## Status and limits

The current suite passes **41 unit tests and 25 grouped real-kernel cases** on
ARM64 and x86-64 Linux VMs. It covers resource exhaustion (PIDs, memory, CPU, scratch disk
bytes and inodes), selected forbidden syscalls, path restrictions, `--readonly`
bind mounts, `--allow-cmd` Landlock `EXECUTE` enforcement, host file/proc
visibility, workdir/env/JSON reporting, input staging, bounded artifact export
and symlink-escape rejection, deny-mode and host-mediated proxy networking,
interactive `wisp session` and detached `wisp start`/`exec`/`stop` sessions
with `--eval-mode each|end` (`fresh` and `same` sandboxes), interruption, and
crash recovery. Full coverage is documented rather than implied by the case
count.

Wisp does not protect against Linux kernel vulnerabilities. It has not received
an independent security review. The syscall profile is a denylist; Landlock
covers selected filesystem operations, not every metadata change. All kernel
resource pressure outside cgroup/tmpfs accounting and the supervisor's own
resources are not fully bounded. The base rootfs and caller configuration are
trusted. Do not deploy it as a boundary for hostile multi-tenant workloads based
on these tests alone.

OCI image import/configuration, live workspace bind mounts, persistent
disk-backed quotas, and bare-metal x86-64/ARM64 benchmark comparisons (including
`nsjail`, `isolate`, Docker, and `gVisor`) remain future work.

## Documentation

- [Threat model](THREAT_MODEL.md)
- [Security tests and prerequisites](SECURITY_TESTS.md)
- [Resource limits and delegation](RESOURCE_LIMITS.md)
- [Child hardening](HARDENING.md)
- [Network isolation](NETWORKING.md)
- [Benchmark plan](BENCHMARKS.md)

## License

Licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in Wisp by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
