# Benchmark status

No comparative performance results have been published. Wisp is an experimental
runtime, and reduced startup time or runner overhead has not yet been established.
Security-suite durations include fixture preparation and probes; they are not
sandbox startup benchmarks. Cgroup usage includes trusted setup work.

## Planned comparisons

Use the same rootfs contents and workloads to compare Wisp with Docker, Podman,
gVisor (`runsc`), and direct lightweight runtimes such as crun and bubblewrap.
Document differences in networking, resource limits, syscall/path policy,
filesystem mode, and image preparation rather than implying identical isolation.
Separate image pulls/builds from cached-rootfs execution.

| Metric | Planned measurement |
| --- | --- |
| Startup plus teardown | Repeated short commands; p50/p95/p99; both cold and warm conditions |
| Memory | Supervisor/runtime overhead plus workload usage, with clear accounting boundaries |
| Throughput | Fixed concurrent run counts with successful completion and full cleanup |
| Real workload overhead | A fixed test/build workload using the same dependencies and limits |

Published results must include the hardware, virtualization status, kernel and
runtime versions, CPU/power settings, backing filesystem, sample counts, warmup
policy, exact commands, failure rates, and raw results. Final claims should be
measured on a real Linux host and distinguished from development-VM measurements.

A one-command benchmark runner and verified Harbor integration remain future work.
