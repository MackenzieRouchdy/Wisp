# Reproducible security checks

From the repository root, run:

```sh
python3 src/checks/security.py --rootfs /path/to/alpine
```

From `src`, use `python3 checks/security.py --rootfs /path/to/alpine`.

The command checks tools and the trusted Alpine fixture, tests static C/pthread
linking and execution, builds the Rust launcher offline in temporary storage,
runs its fast unit tests, and starts a temporary delegated user systemd service.
It prepares a disposable copy of the supplied rootfs, compiles the bounded C
probes, and runs all kernel tests. The input rootfs is not changed or downloaded.
No sudo, system service, persistent controller changes, or external network
service is required. The transient service has a two-minute watchdog and is
collected after completion.

A successful run currently reports 71 unit tests and 31 grouped kernel cases.
The grouped cases contain multiple assertions and syscall/path/socket checks;
the case count is not a count of all possible attacks.

## Requirements and failure behavior

- Linux with unprivileged user, mount, PID, IPC, UTS, and network namespaces.
- Rootless overlayfs on the temporary backing filesystem, procfs, and tmpfs.
- cgroup v2 with delegated CPU, memory, and PID controllers, writable child
  cgroups, `cgroup.kill`, swap limits, OOM grouping, and the queried statistics.
- `no_new_privs`, capability/securebits operations, `close_range`, seccomp BPF,
  and Landlock ABI 5 or newer.
- Python 3.9+, Cargo/Rust (edition 2024 support), a C
  compiler with static libc and pthread support, and a trusted Alpine rootfs
  with BusyBox/nslookup. The runtime itself does not require Alpine, but these
  fixtures and assertions do.
- An active user systemd manager with delegation, or an explicitly supplied
  prepared cgroup parent. Its subtree must be reserved for these checks.

Unavailable prerequisites or required protections cause a nonzero result.
Python assertions must be enabled: `-O` and `PYTHONOPTIMIZE` are rejected.
The suite does not run stress probes after a failed runtime preflight.
CI runs the suite on GitHub-hosted ARM64 and x86-64 VMs for every pull request
and update to `main`; see `.github/workflows/ci.yml`. Bare-metal machines have
not been tested.

On systems without a suitable user systemd session, prepare delegation as
explained in `RESOURCE_LIMITS.md` and run inside that delegated environment:

```sh
python3 src/checks/security.py --rootfs /path/to/alpine \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-group
```

`--binary /path/to/wisp` tests an existing build and records that unit tests
were not run by the driver. Full unit tests are otherwise automatic. Use
`--report /path/to/report.json` to choose the report location outside the input
rootfs. The default is `security-report.json` in the working directory.

## Cargo entry point

The real-kernel suite is also registered as a Cargo integration test:

```sh
WISP_TEST_ROOTFS=/path/to/alpine \
  cargo test --test security -- --nocapture
```

Cargo builds the Wisp runtime and the integration test launches the same driver with
that binary. Optionally set `WISP_TEST_CGROUP` for existing delegation and
`WISP_SECURITY_REPORT` for the JSON report path. This integration test is
not ignored: missing configuration or prerequisites fail. `cargo test` includes
it and therefore needs the same environment. For fast unit checks only, use:

```sh
cargo test --bin wisp
```

## Coverage

| Case | Required observation |
| --- | --- |
| Runtime preflight | Limits read back exactly; namespace/mount/hardening setup succeeds |
| Networking (deny) | Own netns; real host TCP and abstract UNIX listeners inaccessible; IPv4/IPv6, DNS, LAN/metadata and alternate socket transports denied |
| Loopback | `--loopback on` carries TCP and UDP over IPv4/IPv6 inside one sandbox, while host listeners, external addresses and a server in another sandbox stay unreachable; a fresh evaluator gets the same setting. `--net proxy --loopback off` reaches the proxy port only: other ports, listeners, UDP and MPTCP are refused |
| Networking (proxy) | `--net proxy` requires `--net-allow`; HTTP, HTTPS `CONNECT`, and SOCKS5 (domain & IPv4) forward allowlisted targets and deny others; loopback/localhost/metadata stay blocked by default even when listed; direct bypasses and host abstract sockets remain blocked; `--max-net-bytes`, `--max-net-conns`, and JSON network counters are enforced |
| Host file/proc access | A real host sentinel remains hidden through absolute paths, symlinks, `..`, `/proc/self/root`, `/proc/1/root`; host process environment is absent |
| Privileges and kernel surface | All capability sets empty after exec, including a setuid-marked exec; attempts to regain privileges or clear parent-death protection fail; selected syscalls denied; normal fork/exec/threads still work |
| File descriptors/environment | Extra inherited file/socket descriptors closed; socket stdio rejected; host environment sentinel removed |
| Filesystem policy | Writes/truncate/remove/rename outside allowed paths denied, including symlink and traversal attempts; explicitly granted writable paths work |
| Invocation | Arguments remain literal; stdin works; command and missing-executable statuses propagate |
| Workdir, env, and JSON reports | `--workdir` enters existing sandbox dirs and fails closed on missing ones; repeatable `--env` sets explicit values without leaking host env; `--stats-json` and `--report` emit structured JSON for normal exit, exports, OOM, and timeout while refusing symlink report paths |
| Devices and overlay | Exactly four working devices plus the standard-stream links and a `/dev/shm` that is writable, not executable and bounded by `--disk`; changes disappear; complete base fixture contents/modes remain unchanged |
| Input staging and export | Repeatable `--input` stages host files/dirs without mutating host sources (read-only outside writable paths); repeatable `--export` copies artifacts on normal exit, non-zero exit, and timeout, skips overlay whiteouts, sanitizes permissions, preserves safe relative symlinks, and skips export on `SIGTERM` |
| Adversarial export | Absolute symlinks, relative escapes, multi-hop symlink chains, ancestor symlinks, FIFOs, sparse-file bombs (`--max-export-bytes`), and entry floods (`--max-export-files`) abort with full rollback |
| Derived rootfs (`--export-rootfs`) | The new rootfs applies file changes, deletions and opaque directories, keeps symlinks verbatim without following them (host canary untouched), drops a planted FIFO with a stderr and JSON report, strips set-id bits, leaves the base rootfs unchanged and no partial output, boots as `--rootfs`, writes nothing after a failed command, and exports from a closed session |
| Image import (`wisp import`) | An OCI layout built from the suite rootfs (gzip layers, a whiteout, a set-id file, a block device and a FIFO) imports with set-id bits stripped and devices dropped and reported, a repeat import reports `cached`, and the result boots with `--image-config` (image `Cmd`, `Env` and `WorkingDir` applied) with the hardening state intact. Layers that write through a symlink (in the same or an earlier layer), use `..` or absolute paths, hardlink outside the image, or whiteout through a symlink fail with nothing written (host canary untouched, link count unchanged); a 64 MiB zero-file layer stops at `--max-rootfs-bytes 16MiB`; a tampered blob fails its digest check. With `--sandbox`, the same image produces an identical rootfs and `wisp-image.json`, a repeat reports `cached`, hostile layers fail with the canary untouched, and no cgroup, storage or sandbox rootfs is left behind |
| PID exhaustion | At most 64 fork attempts reach a configured 16-task limit and increment PID-limit events |
| Memory exhaustion | Bounded 128 MiB allocation under a 32 MiB cap produces cgroup OOM events |
| CPU and timeout | CPU statistics report throttling; wall-clock timeout kills the group |
| Scratch disk and inodes | Bounded writes under `--disk 2MiB` and file creation under `--disk-inodes 32` fail with `ENOSPC`; scripts in `/workspace` remain executable; read-only `--input` larger than `--disk` succeeds without consuming scratch quota |
| Missing/altered limits | Disabled controllers or kernel-rounded settings (`--memory 1`, `--disk 1`) fail before a marker workload can run |
| Setup failures | Missing writable directory or invalid device directory aborts and cleans prepared resources |
| Missing hardening | Process-local test filters deny Landlock/seccomp installation; marker workload never runs |
| Missing network namespace | Process-local filter denies `unshare(CLONE_NEWNET)`; marker workload never runs |
| Descendants | Four detached children that ignore termination signals disappear on normal PID-1 exit and group timeout |
| Catchable interruption | SIGINT/SIGTERM/SIGHUP return 130/143/129, stop detached descendants and remove cgroup/storage |
| Startup cancellation | SIGTERM after backing-directory creation cleans partially prepared state; exact interrupted instruction is scheduling dependent |
| Uncatchable termination | SIGKILL stops descendants through the helper parent-death chain; `wisp --recover` reclaims the orphaned cgroup, backing storage, and state record while leaving a concurrent live sandbox in the same `--state-dir` untouched |
| Read-only mounts & command allowlist | `--readonly` bind mounts reject write/truncate/unlink inside `/workspace` while siblings remain writable; `--allow-cmd` blocks unauthorized entrypoints at the supervisor and blocks other binaries and newly written scripts via Landlock `EXECUTE` |
| Interactive `wisp session` | Stdin/stdout JSON session preserves `/workspace` across commands, reaps stray background processes, survives per-command timeouts, enforces `--allow-cmd` and `--readonly`, runs `--eval-mode each --eval-sandbox fresh` with hidden `--eval-input`, and writes command audit logs |
| Detached `wisp start`/`exec`/`stop` | Private `0600` UNIX-socket sessions stream stdout/stderr live, hide the control FD (`security-probe fds`), support `--export` and `--eval-mode end` (`fresh` with hidden tests) as well as `--eval-mode each --eval-sandbox same`, and clean up sockets/cgroups/storage on stop |

The table splits some grouped cases to explain individual assertions.
Networking uses documentation addresses and a host-local listener; it needs no
reachable internet or metadata endpoint. Local UNIX socket pairs must still work.

## Reports and cleanup

The JSON report records status, completed case names/times, failure traceback,
kernel/architecture, base release, compiler/Rust versions where available, binary
hash, and hashes of the Rust/Python/C test sources. It records the failing status
rather than reusing an older report. Builds and fixture copies are temporary;
user services and controllers exist only within the new delegated unit.

The suite guardian tracks the Wisp runtimes it starts. On a test exception or host
watchdog timeout it kills only those wisps/groups, waits for emptiness, and
removes their backing directories without following directory symlinks. It
checks for leaks after individual cases. SIGKILL recovery is an explicit test
step, not a claim that a killed process can execute cleanup. Seccomp blocks
`PR_SET_PDEATHSIG` changes after setup, and preflight requires the setup child to
retain SIGKILL parent-death protection. The namespace init is Wisp's own PID 1,
which never execs, so descendants cannot disable its death protection. The kernel must
confirm emptiness before storage is removed. If processes remain unkillable or
permissions prevent cleanup, the run fails and artifacts may remain for manual
inspection. Killing the entire test runner/service with SIGKILL or crashing the
host can also leave fixtures or backing files.

These tests exercise concrete failure cases; they do not prove the sandbox
cannot escape. Kernel vulnerabilities, hardware side channels, exhaustive syscall
coverage, fuzzing, and independent review are outside this suite's current claim.
See `THREAT_MODEL.md` for the intended boundary and remaining work.
