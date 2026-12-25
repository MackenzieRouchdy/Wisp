# Benchmark results

## Benchmarks and dataset validation

All results below were measured on a **4-vCPU Apple Virtualization `aarch64`
Linux VM** (kernel `7.3.0-11-generic`, Alpine 3.25.1 rootfs, warm filesystem
caches). Treat these as development-VM diagnostics rather than bare-metal claims;
see [Benchmarks](../BENCHMARKS.md) and [src/benchmarks/README.md](../src/benchmarks/README.md)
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
[src/benchmarks/humaneval_plus.py](../src/benchmarks/humaneval_plus.py) for bare-metal hosts with `isolate` installed.

