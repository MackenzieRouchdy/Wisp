# Benchmark status

The first benchmark runner measures sequential command execution plus teardown
for Wisp, nsjail, and bubblewrap. No comparative performance results have been
published. Wisp is experimental; reduced startup time or runner overhead has
not yet been established. Development-VM runs validate the harness and must not
be presented as bare-metal performance results.

## Run the latency comparison

From the repository root, with a trusted unpacked Alpine rootfs:

```sh
python3 src/benchmarks/benchmark.py --rootfs /path/to/alpine
```

The runner builds Wisp offline in release mode, copies the rootfs, creates a
transient delegated user systemd service, and runs preflight, warmups, and 100
measured runs per runtime. It writes raw samples, failures, nearest-rank
p50/p95/p99 latency, exact commands, binary/source hashes, and host metadata to
`src/benchmarks/results/latency.json`. Missing tools and failed checks produce
an explicitly incomplete comparison and a nonzero exit status. No runtime or
rootfs is downloaded or installed.

For a longer run with both short-command and disposable-workspace workloads:

```sh
python3 src/benchmarks/benchmark.py --rootfs /path/to/alpine \
  --iterations 1000 --warmup 10 --workload noop --workload workspace \
  --seed 42 --report /tmp/wisp-latency.json
```

Select a subset with repeatable `--runtime wisp`, `--runtime nsjail`, or
`--runtime bubblewrap`. Use `--cgroup-parent` for existing delegation instead of
a new service. See [benchmark instructions](src/benchmarks/README.md) for
prerequisites, binary selection, timing boundaries, policy differences, and
unit checks. Wisp's mandatory protections remain enabled. Competitor profiles
have a read-only base plus writable tmpfs directories and harness-managed
resource cgroups; they are not equivalent security configurations.

Security-suite durations include fixture preparation and probes; they are not
sandbox startup benchmarks. Cgroup usage includes trusted setup work.

## Remaining comparisons and measurements

Extend the same rootfs/workload comparison to Docker, Podman, gVisor (`runsc`),
and direct OCI runtimes such as crun. Document differences in networking,
resource limits, syscall/path policy, filesystem mode, and image preparation.
Separate image pulls/builds from cached-rootfs execution.

| Metric | Status |
| --- | --- |
| Execution plus teardown | Runner provides warm-cache sequential p50/p95/p99 and raw failures; cold-cache measurements remain future work |
| Memory | Supervisor/runtime RSS/PSS overhead plus workload usage remains future work |
| Throughput | Fixed concurrent run counts with successful completion and full cleanup remains future work |
| Real workload overhead | Fixed test/build workload with the same dependencies and limits remains future work |

Published results must include the hardware, virtualization status, kernel and
runtime versions, CPU/power settings, backing filesystem, sample counts, warmup
policy, exact commands, failure rates, and raw results. Final claims should be
measured on a real Linux host and distinguished from development-VM measurements.
Verified Harbor integration remains future work.

## Optimization notes (development-VM diagnostics)

These notes track runtime overhead reductions observed with the local benchmark
harness on an Apple Virtualization `aarch64` Linux VM (not bare-metal claims):

- **Event-driven exit and cgroup teardown (`pidfd_open` + `poll` + `cgroup.events` `POLLPRI`):**
  Replaced the 5 ms `thread::sleep` polling loops in `src/main.rs` and
  `src/cgroup.rs` with `pidfd_open` + `poll` paired with a non-blocking signal
  wakeup pipe in `src/signals.rs`, and `POLLPRI` polling on `cgroup.events`.
  In interleaved 500-iteration VM runs (`--workload noop --workload workspace --seed 42`),
  this removed ~2.5–4.0 ms of relative sleep-polling overhead against `bubblewrap`
  (bringing Wisp from ~2–3 ms behind `bubblewrap` to ~0.2–0.5 ms ahead at p50/mean
  under this harness's policy profiles).
- **Native Rust namespace creation (`unshare(2)` + direct PID 1 `fork`, zero re-exec):**
  Replaced spawning external `util-linux` `unshare` and re-execing `wisp --sandbox-child`
  with direct `fork()` + `unshare(2)` + `/proc/self/{setgroups,uid_map,gid_map}` +
  PID 1 `fork()` in `src/child.rs` (keeping cgroup join before `unshare(2)` and
  handshake-verified `PR_SET_PDEATHSIG(SIGKILL)` across PID 1). In interleaved
  500-iteration VM runs (`--workload noop --workload workspace --seed 42`), Wisp
  dropped to **1.874 ms p50** (`noop`, vs `bubblewrap` 2.267 ms) and
  **2.144 ms p50** (`workspace`, vs `bubblewrap` 2.808 ms), eliminating two
  `execve` hops and the `util-linux` runtime dependency.
- **Bounded `tmpfs`-backed overlay scratch (`--disk` + `--disk-inodes` + `fstatfs` verification):**
  Moved overlay `upper/` and `work/` onto an in-namespace size- and inode-capped
  `tmpfs` (with `SCM_RIGHTS` `upper_fd` handoff only when `--export` is used).
  In a clean-tree 500-iteration VM run on commit `748d380` (`--workload noop --workload workspace --seed 42`,
  0/500 failures), Wisp recorded **1.865 ms p50 / 9.969 ms p95 / 13.450 ms p99**
  (`noop`, vs `bubblewrap` 2.265 / 10.822 / 14.150 ms) and
  **2.081 ms p50 / 10.998 ms p95 / 13.178 ms p99**
  (`workspace`, vs `bubblewrap` 2.540 / 11.440 / 13.745 ms).

Raw development-VM JSON snapshots for this progression are archived under
`src/benchmarks/results/`:

- [2026-12-21-baseline-1000.json](src/benchmarks/results/2026-12-21-baseline-1000.json)
- [2026-12-22-event-poll-500.json](src/benchmarks/results/2026-12-22-event-poll-500.json)
- [2026-12-22-native-ns-500.json](src/benchmarks/results/2026-12-22-native-ns-500.json)
- [2026-12-22-bounded-disk-500.json](src/benchmarks/results/2026-12-22-bounded-disk-500.json)
