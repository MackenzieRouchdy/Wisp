# Changelog

All notable changes to Wisp are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version
(0.x.0) may change command-line flags or report fields; a patch version
(0.x.y) only fixes bugs and security issues.

The release workflow publishes the section whose heading matches the tag, so
each release needs a `## [X.Y.Z]` heading here before it is tagged.

## [Unreleased]

## [0.4.1] - 2026-12-24

### Fixed

- Sandboxes now have `/dev/shm`, `/dev/fd`, `/dev/stdin`, `/dev/stdout` and
  `/dev/stderr`. Without them, Python's `multiprocessing` and shell process
  substitution failed. `/dev/shm` counts against `--disk`.
- Python SDK (`wisp-sandbox` 0.2.1): `Session.kill()` works while Python is
  exiting, for example from a `__del__` method. Before, it could raise an
  error, wait ten seconds or crash Python, sometimes without stopping `wisp`
  itself.

## [0.4.0] - 2026-12-24

### Added

- `--loopback on|off`: whether programs inside a sandbox can reach each other
  over localhost, independent of `--net`. The defaults are unchanged: off with
  `--net deny`, on with `--net proxy`. `wisp --version --json` lists the
  `loopback` feature, and the Python SDK has `Network(loopback=...)` from
  `wisp-sandbox` 0.2.0.
- A workflow that publishes the Python SDK to PyPI as `wisp-sandbox` from a
  `python-vX.Y.Z` tag. The SDK has its own version number. Its packages now
  include the license texts.

### Fixed

- Python SDK: Ctrl-C during a command or session, and `Session.kill()`, now
  close the pipes to the stopped `wisp` process at once. Before, they stayed
  open until Python freed the object.

## [0.3.0] - 2026-12-23

### Added

- `wisp doctor`: tests everything Wisp needs from the host, starts a real
  sandbox, and names the fix for each failure. `--json` prints a new `doctor`
  object (see [PROTOCOL.md](PROTOCOL.md)).
- `wisp setup`: lists the one-time host changes that need root (an AppArmor
  profile for the `wisp` binary, cgroup delegation, a systemd user manager);
  `sudo wisp setup` makes them.
- Without `--cgroup-parent`, a run whose current cgroup is not delegated now
  gets a transient systemd user scope. Before, it failed. If no scope is
  available it still fails, and limits are never skipped.
- `python/`: `wisp-sandbox`, a Python SDK (Python 3.11+, no dependencies) that
  drives the `wisp` binary through the interface in PROTOCOL.md: one-shot
  runs, sessions, detached sessions, image import, recovery, and a verified
  release download. It requires Wisp 0.2.0 or newer. It is not on PyPI yet;
  install it from a checkout. See [python/README.md](python/README.md).
- CI runs the SDK's unit tests on Python 3.11 and 3.14, and its integration
  tests against the real binary in the kernel security job on x86-64 and
  ARM64, with both the runner's Python and Python 3.11.

## [0.2.0] - 2026-12-23

### Added

- [PROTOCOL.md](PROTOCOL.md): the machine interface for SDKs and harnesses,
  covering run reports, session requests and results, session summaries,
  import output, `wisp-image.json` and exit codes, with stability rules. Its
  examples live in `protocol/examples/` and are checked by the tests.
- `wisp --version --json`: the version, architecture, the schema version of
  each format, and a list of optional features.
- A `"kind"` field in every JSON object Wisp writes for programs: `run`,
  `session`, `command`, `import` or `version`.
- `"schema":1` in session command results (`wisp session` lines and
  `wisp exec --json`), which had no schema field, and in the `wisp import`
  summary and error report.

These are additions only: every schema stays at version 1, and clients that
ignore unknown fields need no change.

## [0.1.0] - 2026-12-23

First tagged release. Wisp is experimental: required isolation controls fail
closed, but passing its test suite does not establish production security, and
workloads share the host kernel. See [THREAT_MODEL.md](THREAT_MODEL.md).

Release archives hold a static Linux binary for x86-64 or ARM64, and each
comes with the JSON report from the kernel security suite run against that
exact binary.

### Isolation

- Rootless user, PID, mount, IPC, UTS and network namespaces, created natively
  with no external `unshare` and no daemon.
- A read-only base rootfs (`--rootfs`) under a fresh, size- and inode-bounded
  `tmpfs` overlay for each run (`--disk`, `--disk-inodes`).
- Private `/proc` and only four devices: null, zero, random and urandom.
- All capabilities dropped, privilege restoration locked, `no_new_privs`,
  a seccomp BPF filter, and Landlock filesystem rules (ABI 5 or later
  required).
- `--readonly PATH` read-only bind mounts inside writable directories, and
  `--allow-cmd PATH` to restrict which programs may run (supervisor check plus
  Landlock `EXECUTE`).
- A locked-down PID 1 that reaps orphans and is torn down with its
  supervisor.

### Resource limits

- cgroup v2 memory, swap, CPU and task limits, plus scratch disk and inode
  limits and a wall-clock `--timeout-ms`. No limit is ever silently skipped.

### Networking

- Default-deny networking (`--net deny`).
- `--net proxy` with repeatable `--net-allow HOST[:PORT]`: a host-side
  HTTP, HTTPS (`CONNECT`) and SOCKS5 allowlist proxy with host-side DNS,
  private-address blocking, and `--max-net-bytes` / `--max-net-conns` caps.

### Files in and out

- Repeatable `--input HOST:SANDBOX` staging in a read-only lower layer, and
  bounded `--export SANDBOX:HOST` extraction after exit or timeout.
- `--export-rootfs DIR` to save a run's result as a new rootfs, so a setup
  step runs once and later sandboxes start from it.
- `wisp import --image PATH --out DIR` to unpack an OCI image layout or a
  `docker save` / `podman save` archive from disk into a rootfs, with every
  digest checked and hostile layer entries refused or dropped. `--sandbox`
  runs the importer inside a Wisp sandbox. `--image-config` applies the
  image's default env, working directory and command to a run. There is no
  registry client.

### Sessions and evaluation

- `wisp session` (JSON lines on stdin/stdout) and detached
  `wisp start` / `wisp exec` / `wisp stop` for several commands in one
  sandbox, with per-command timeouts, stray-process reaping and audit logs.
- Evaluator hooks (`--eval-cmd`, `--eval-mode end|each`,
  `--eval-sandbox fresh|same`, `--eval-input`, `--eval-path`) that grade work
  at session end or after every command, optionally in a fresh `--net deny`
  sandbox with hidden tests.

### Operations

- Cleanup on normal exit, timeout and INT/TERM/HUP, and `wisp --recover` to
  reclaim cgroups, storage and session sockets left by `SIGKILL` or a crash.
- `--workdir`, explicit `--env KEY=VALUE` (the host environment is never
  passed in), and JSON run reports through `--stats-json` or `--report PATH`.
- `wisp --check` to exercise limits, filesystem rules, hardening and network
  isolation on the current host.
- `wisp --version`.

### Testing and benchmarks

- A real-kernel security suite (`src/checks/security.py`), run in CI on x86-64
  and ARM64, with JSON reports.
- Latency and throughput benchmark harnesses comparing Wisp with nsjail and
  bubblewrap, and HumanEval+, MBPP+, BigCodeBench and CodeContests grading
  harnesses. See [BENCHMARKS.md](BENCHMARKS.md).

[0.4.1]: https://github.com/MackenzieRouchdy/Wisp/releases/tag/v0.4.1
[0.4.0]: https://github.com/MackenzieRouchdy/Wisp/releases/tag/v0.4.0
[0.3.0]: https://github.com/MackenzieRouchdy/Wisp/releases/tag/v0.3.0
[0.2.0]: https://github.com/MackenzieRouchdy/Wisp/releases/tag/v0.2.0
[0.1.0]: https://github.com/MackenzieRouchdy/Wisp/releases/tag/v0.1.0
