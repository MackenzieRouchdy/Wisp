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
- `wisp import`: unpack an OCI image that is already on disk (an OCI layout
  from `skopeo`, or a `docker save` / `podman save` tar) into a plain rootfs
  folder, with every layer digest checked and hostile layer entries refused or
  dropped. `--image-config` then supplies the image's default env, working
  directory and command. There is no registry client; see [Images](#images).
- Private `/proc` and a minimal `/dev`: null, zero, random and urandom, links to
  the standard streams, and a `/dev/shm` that counts against `--disk`.
- Configurable cgroup v2 memory/swap, CPU, and task limits, scratch disk/inode
  limits, and a wall-clock timeout.
- Capability removal, locked privilege restoration, `no_new_privs`, seccomp BPF,
  and Landlock filesystem restrictions.
- Default-deny networking (`--net deny`), plus an optional host-mediated
  allowlist proxy (`--net proxy` with repeatable `--net-allow HOST[:PORT]`)
  supporting HTTP, HTTPS (`CONNECT`), and SOCKS5 over an isolated loopback
  listener handed off via `SCM_RIGHTS`, with host-side DNS, SSRF/private-IP
  blocking, and `--max-net-bytes` / `--max-net-conns` caps.
- `--loopback on|off`: whether programs inside one sandbox can talk to each other
  over localhost, independent of `--net`.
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

## Install

Each [release](https://github.com/MackenzieRouchdy/Wisp/releases) has a static
Linux binary for x86-64 and for ARM64. It runs on any distribution, since it
needs no libc on the host. Next to each archive is the JSON report from the
kernel security suite run against that exact binary (its `binary_sha256` field
names the binary it tested), and `SHA256SUMS` covers every file:

```sh
version=v0.4.0 arch=$(uname -m)   # x86_64 or aarch64
base=https://github.com/MackenzieRouchdy/Wisp/releases/download/$version
curl -fLO "$base/wisp-$version-$arch-linux.tar.gz" -fLO "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "wisp-$version-$arch-linux.tar.gz"
./wisp-$version-$arch-linux/wisp --version
```

Or build from source with `cargo install --locked --git https://github.com/MackenzieRouchdy/Wisp --tag $version`.
Changes between releases are in [CHANGELOG.md](CHANGELOG.md). Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Check your host

```sh
wisp doctor        # test everything Wisp needs, and start a real sandbox
```

Each failed check comes with its fix. Some hosts need a one-time change made as
root, most often Ubuntu, where AppArmor stops programs from using user
namespaces. `wisp setup` lists the changes your host needs without making them,
and `sudo wisp setup` makes them:

| If the host has | `sudo wisp setup` does |
| --- | --- |
| AppArmor blocking user namespaces | Writes and loads `/etc/apparmor.d/wisp`, which allows them for this `wisp` binary only |
| No systemd user manager for you | Runs `loginctl enable-linger` for the user who called `sudo` |
| A user manager without the cpu, memory or pids controller | Writes `/etc/systemd/system/user@.service.d/50-wisp-delegate.conf`, for all users; needs a reboot or a full logout |

The AppArmor profile names the binary's path, so run setup again if you move it.
Setup does not change kernel settings an administrator turned off, and does not
replace files it did not write. `wisp doctor --json` is for scripts; both
commands exit 0 when the host is ready and 1 when it is not.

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

```sh
wisp --rootfs /path/to/alpine -- /bin/echo hello
```

Limits need a cgroup v2 subtree with the CPU, memory and PID controllers
delegated to you. When the current cgroup is not one, Wisp asks your systemd
user manager for a temporary scope and runs there; if it cannot get one, the run
fails instead of running without limits. Pass `--cgroup-parent` to use a cgroup
you prepared, for example on hosts without systemd or to save the few
milliseconds each scope costs. See
[Resource limits](RESOURCE_LIMITS.md#where-the-cgroup-comes-from).

With more options:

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

## Images

Wisp does not pull images. Fetch one with a tool that already handles
registries, authentication and TLS, then import it from disk. `--image` takes
an OCI image layout directory, or a tar of one, or a `docker save` /
`podman save` archive. When the input holds several images, choose one with
`--ref` (the `org.opencontainers.image.ref.name` annotation or a `RepoTags`
entry). The manifest for this host's architecture is chosen from a multi-arch
index.

```sh
skopeo copy docker://docker.io/library/python:3.12-slim oci:./python-image:3.12-slim
wisp import --image ./python-image --out ./python
# or: docker save python:3.12-slim -o python.tar && wisp import --image python.tar --out ./python

wisp --rootfs ./python/rootfs --image-config ./python/wisp-image.json \
  -- python3 -c 'print("ready")'
```

`--out DIR` gets `DIR/rootfs` and `DIR/wisp-image.json`. Importing the same
image (same config digest) to the same `DIR` again does nothing, so a script
can always run the import first. A different image at an existing `DIR` is
refused. The output is built under a private staging name and moved into
place, so a failed import leaves nothing behind. `--json` prints a summary on
stdout and `--report PATH` writes it to a file.

Layers are untrusted input. Before unpacking, the size and sha256 digest of
every blob is checked against its descriptor, and each layer's uncompressed
content is checked against the config's `diff_ids`. While unpacking:

- Entries with absolute paths or `..` are refused, and so is any entry that
  would be written below a symlink, or a hardlink whose target is outside the
  image or is not a regular file. Nothing is ever written through a link: the
  whole import fails instead.
- Device nodes and FIFOs are dropped and reported (stderr and
  `dropped` in the summary). Set-id and sticky bits, extended attributes
  (including file capabilities) and file ownership are not kept: everything
  belongs to the caller, who is UID 0 inside the sandbox.
- OCI whiteouts (`.wh.NAME`) and opaque directories (`.wh..wh..opq`) hide
  content from earlier layers only.
- `--max-rootfs-bytes` (default `4GiB`) and `--max-rootfs-files` (default
  `200000`) bound the unpacked result, and `--max-image-bytes` (default `4GiB`)
  bounds the stored layers, so a small compressed layer cannot fill the disk.
- `/proc` and `/dev` are created as real directories if the image lacks them.

Layers may be uncompressed or gzip-compressed. zstd layers are refused; convert
them with `skopeo copy --dest-compress-format gzip`. Wisp's gzip and tar
readers, SHA-256 and JSON parser are its own code, since it uses no crates.

By default the import runs in the `wisp` process itself, as you, so Wisp's
gzip, tar and JSON code reads the untrusted layers on the host. Add `--sandbox`
to run that code inside a Wisp sandbox instead:

```sh
wisp import --sandbox --cgroup-parent /sys/fs/cgroup/path/to/delegated-group \
  --image ./python-image --out ./python
```

Wisp then starts itself as a normal one-shot sandbox (`--net deny`, cgroup
limits, seccomp, Landlock, no capabilities) whose rootfs is empty and whose only
input is the image, staged read-only. Inside, the sandbox's workload runs Wisp's
importer, so no extra binary or helper rootfs is needed. The result is collected
with the `--export-rootfs` sanitizer, and the host checks the two small JSON
files the sandbox wrote and rewrites `wisp-image.json` itself. The host never
decompresses, untars or parses image content, so a bug in those parsers stays
inside the sandbox. The output is the same as without `--sandbox`.

The cost: `--sandbox` needs a delegated cgroup like any run, the image is copied
into the run's staging area first, and the unpacked image sits in the sandbox's
`tmpfs` (charged to its memory limit) before it is copied out. It is a little
slower: about 1.75 s instead of 1.5 s for `python:3.12-slim` on the test VM.
`--cgroup-parent`, `--state-dir`, `--memory`, `--disk` and `--timeout-ms` set
the sandbox; the defaults are `--disk` = `--max-rootfs-bytes` + 64 MiB,
`--memory` = `--disk` + 512 MiB, and 10 minutes. When `--out` already exists,
the image's metadata is read in a sandbox too, to decide whether it is the same
image.

`--image-config FILE` works with one-shot runs, `wisp session` and `wisp start`.
The image's `Env` entries come first, and each `--env` replaces the image value
of the same name. Its `WorkingDir` is used unless `--workdir` is given. For a
one-shot run with no command after `--`, Wisp runs the image's `Entrypoint`
followed by its `Cmd`. Unlike `docker run`, a command given after `--` replaces
both, so the command is always exactly what you typed. The image's `User` is
ignored (Wisp maps a single UID, so commands run as UID 0 inside the sandbox
with every capability removed); the import says so on stderr and records it as
`user_ignored`. Treat an imported rootfs like any base rootfs: it is trusted
once you pass it as `--rootfs`, so import only images you would run.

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

The current suite passes **89 unit tests and 31 grouped real-kernel cases** on
ARM64 and x86-64 Linux VMs. It covers resource exhaustion (PIDs, memory, CPU, scratch disk
bytes and inodes), selected forbidden syscalls, path restrictions, `--readonly`
bind mounts, `--allow-cmd` Landlock `EXECUTE` enforcement, host file/proc
visibility, workdir/env/JSON reporting, input staging, bounded artifact export
and symlink-escape rejection, OCI image import with hostile and tampered layers, deny-mode and host-mediated proxy networking,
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

Registry pulls, image builds, zstd layers, image `User` handling, live workspace bind mounts, persistent
disk-backed quotas, and bare-metal x86-64/ARM64 benchmark comparisons (including
`nsjail`, `isolate`, Docker, and `gVisor`) remain future work.

## Documentation

- [Changelog](CHANGELOG.md)
- [Machine interface for SDKs and harnesses](PROTOCOL.md)
- [Python SDK](python/README.md)
- [Security policy and vulnerability reporting](SECURITY.md)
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
