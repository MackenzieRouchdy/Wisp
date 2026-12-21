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
