# Wisp command-latency benchmarks

This first benchmark measures sequential execution plus teardown for Wisp,
nsjail, and bubblewrap. It writes raw samples, failures, p50/p95/p99 latency,
commands, binary/source hashes, and host metadata to JSON. It does not yet
measure memory overhead, concurrency, real applications, or cold-cache startup.

From the repository root:

```sh
python3 src/benchmarks/benchmark.py --rootfs /path/to/alpine
```

From `src`, use `python3 benchmarks/benchmark.py`. The default report is
`src/benchmarks/results/latency.json` (ignored by Git). Python 3.9+, Linux,
unprivileged namespaces, and cgroup v2 with delegated CPU/memory/PID controllers
are required. Wisp additionally requires its normal hardening prerequisites.
Install nsjail and bubblewrap separately; the runner does not install tools or
download rootfs images. Run as your regular user.

Wisp is built **offline in release mode** in temporary storage before timing.
The supplied Alpine rootfs is copied once, before timing, and is never written
by the runner. `/workspace` is added to the copy if needed. Every runtime uses
that same fixture. Its file contents, modes, and symlink targets are hashed
before and after execution; a changed fixture invalidates the benchmark.

By default, a temporary user systemd service provides delegation. Only that new
service's subtree is configured; no persistent unit or host controllers are
changed. The service has a watchdog and `KillMode=control-group`. To reuse an
existing delegated subtree with `cpu memory pids` already enabled:

```sh
python3 src/benchmarks/benchmark.py --rootfs /path/to/alpine \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-group
```

## Selecting tools and workloads

All three runtimes are selected by default. Missing executables and failed
preflights are recorded explicitly; they never become successful latency samples.
An incomplete comparison returns nonzero, while preserving results for working
runtimes. Select a subset to make a successful, intentionally smaller comparison:

```sh
python3 src/benchmarks/benchmark.py --rootfs /path/to/alpine \
  --runtime wisp --runtime bubblewrap --iterations 1000 --warmup 10 \
  --workload noop --workload workspace --seed 42 \
  --report /tmp/wisp-bubblewrap-latency.json
```

`noop` executes `/bin/busybox true`. `workspace` starts `/bin/sh`, checks that a
marker from a previous run does not exist, writes a small file under `/workspace`,
and reads it back. Preflight performs two disposable-write/device/proc/UID
checks per runtime. Warmups are separate from measured runs. The runtime order
is shuffled each round with a recorded seed; execution is sequential.

Use `--wisp /path/to/release/wisp`, `--nsjail /path/to/nsjail`, or
`--bubblewrap /path/to/bwrap` to select binaries. A supplied Wisp binary is
labelled `external/unknown`; the runner cannot infer its build profile.

Resource options are `--memory-mib` (512), `--pids` (128), `--cpu-percent` (100),
and `--timeout-ms` (5000). Swap allowance is always zero. The runner never
silently disables limits when delegation or required interfaces are missing.

## What is included in the numbers

Timing starts before per-run preparation and ends after the runtime exits and
its resource cleanup finishes. Build, service startup, fixture copying/hashing,
preflight, warmups, validation scans, and JSON output are outside the timing
window. Python subprocess creation and waiting are included for all profiles.
The clock is `perf_counter_ns`; JSON stores milliseconds without rounding.
Percentiles use nearest rank over successful measured runs. Every attempted
run records its elapsed time, exit status, expected-output check, timeout flag,
and captured diagnostics. A failure stops further collection for that runtime;
other working runtimes continue. Raw preflight and warmup results are retained.

These runs have **warm filesystem caches**. Each starts a new sandbox, but that
does not make it a cold-cache benchmark. Small sample counts are smoke tests;
use at least 1,000 samples for an initial tail-latency investigation and repeat
on an otherwise idle host. p99 from a small sample is not a reliable conclusion.
Do not publish VM development measurements as bare-metal results.

## Policy differences

| Profile | Filesystem | Hardening | Resource accounting |
| --- | --- | --- | --- |
| Wisp | Native bounded tmpfs-backed overlay, discarded on exit | Native capability removal, no_new_privs, seccomp, Landlock | Native per-run cgroup; host supervisor excluded |
| nsjail | Read-only base, tmpfs `/tmp` and `/workspace` | Default capability removal/no_new_privs and rlimits; no custom seccomp or Landlock | Harness cgroup includes supervisor and setup |
| bubblewrap | Read-only base, tmpfs `/tmp` and `/workspace` | Capabilities dropped, bubblewrap no_new_privs; no custom seccomp or Landlock | Harness cgroup includes supervisor and setup |

All use user/PID/mount/IPC/UTS/network isolation, UID/GID 0 inside, private proc,
four selected devices, a cleared environment, and the same requested CPU,
memory, swap, and PID caps. Wisp and nsjail keep loopback down; bubblewrap can
enable isolated loopback. The competitor cgroups are created, configured with
readback verification, joined **before executing runtime code**, killed if
needed, checked for emptiness, and removed by the single-threaded Python driver.
That Python code and its pre-exec callback are included in competitor timings.
Wisp performs the corresponding operations in Rust. These differences must
accompany any table: the profiles are not equivalent security configurations,
and the harness is not a minimal native implementation of competitor limits.

The workloads are fixed, trusted microbenchmarks. These competitor adapters
have not received Wisp's adversarial test coverage. This runner is not a service
for arbitrary untrusted commands. On interruption, owned processes and Wisp
artifacts are recovered when possible. SIGKILL/host failure can leave temporary
storage or cgroups, particularly with externally supplied delegation.

The nsjail arguments follow its [upstream CLI](https://github.com/google/nsjail/blob/master/cmdline.cc).
Older versions can fail preflight rather than running an altered policy.
See also [bubblewrap's policy model](https://github.com/containers/bubblewrap#sandbox-security).

## HumanEval+ / MBPP+ correctness and throughput

Run differential correctness (host Python vs. Wisp) plus concurrent grading
throughput at 1, 8, and 32 workers against a local `.jsonl` or `.jsonl.gz`
dataset and a trusted Linux rootfs containing `python3`:

```sh
python3 src/benchmarks/humaneval_plus.py \
  --rootfs /path/to/python-rootfs \
  --dataset /path/to/HumanEvalPlus.jsonl.gz
```

Options include `--python /usr/bin/python3` (path inside the rootfs),
repeatable `--runtime wisp|bubblewrap|isolate` for side-by-side throughput
comparisons, `--limit N` for quick smoke tests, repeatable `--concurrency N`,
`--skip-correctness`, `--skip-throughput`, `--no-negative-probes`, and
`--cgroup-parent PATH`. Reports default to
`src/benchmarks/results/humaneval_plus.json`.

## CodeContests correctness and throughput

Grade real correct and incorrect CodeContests submissions (stdin/stdout, with
per-problem time and memory limits) on host vs. Wisp and measure concurrent
throughput:

```sh
python3 src/benchmarks/code_contests.py \
  --rootfs /path/to/python-rootfs \
  --dataset /path/to/code_contests_test.jsonl.gz \
  --lang python3
```

Pass `--lang cpp` (with `g++` in the rootfs) to compile and grade C++
submissions inside Wisp as well. Reports default to
`src/benchmarks/results/code_contests.json`.

## Validation and remaining work

```sh
python3 -m unittest discover -s src/benchmarks -p 'test_*.py' -v
```

The unit checks cover percentile/failure accounting, repeatable balanced order,
timeout and output validation, fixture hashing, literal argument handling,
input-rootfs protection, and stale-report failure handling. Real execution is
verified separately by running the script against an Alpine fixture.

Next: validate nsjail on an installed host, add crun/Docker/Podman adapters,
measure RSS/PSS and concurrent throughput, add a fixed Python test workload,
and collect reproducible results on real Linux hardware. Harbor integration
remains separate work.
