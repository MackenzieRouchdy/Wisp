# Configurable resource limits

Every run enforces memory, swap, scratch disk bytes/inodes, PID, CPU, and
wall-clock limits. There is no fallback that runs a workload with missing limits.

```sh
cargo run -- --rootfs /path/to/alpine \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-group \
  --memory 256MiB --swap 0 --pids 64 \
  --cpu-percent 50 --timeout-ms 5000 --stats \
  -- /bin/sh -c 'echo hello'
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--memory` | `512MiB` | `memory.max`, including sandbox setup, scratch `tmpfs`, and descendants |
| `--swap` | `0` | Additional swap allowance via `memory.swap.max` |
| `--disk` | `256MiB` | Scratch overlay `tmpfs` byte limit (`size=`), verified via `fstatfs` |
| `--disk-inodes` | `16384` | Scratch overlay `tmpfs` inode limit (`nr_inodes=`), verified via `fstatfs` |
| `--pids` | `128` | Processes and threads, including setup helpers |
| `--cpu-percent` | `100` | CPU quota: 100 is one CPU; 50 is half a CPU |
| `--timeout-ms` | `30000` | Elapsed time, including setup; expiry kills the whole cgroup |
| `--cgroup-parent` | Current cgroup, else a systemd user scope | Delegated directory where a per-run child cgroup is created |
| `--state-dir` | `$XDG_RUNTIME_DIR/wisp` or `/tmp/wisp-state-$UID` | Private `0700` directory storing `flock`-locked crash-recovery records |
| `--writable` | `/tmp`, `/workspace` | Grant additional writable sandbox directories (repeatable) |
| `--workdir` | `/` | Initial working directory inside the sandbox (must exist) |
| `--env` | `PATH`, `LANG=C` | Set an explicit sandbox `KEY=VALUE` variable (repeatable; host env is never inherited) |
| `--input` | None | Stage a host file or directory into the overlay (`HOST:SANDBOX`, repeatable) |
| `--export` | None | Copy sandbox overlay artifacts out after exit or timeout (`SANDBOX:HOST`, repeatable) |
| `--max-export-bytes` | `256MiB` | Total regular-file bytes allowed across all `--export` destinations |
| `--max-export-files` | `4096` | Total entries (files, directories, symlinks) allowed across all `--export` destinations |
| `--net` | `deny` | Require a fresh disconnected network namespace; only deny is supported |
| `--stats` | Off | Print human-readable cgroup usage/events to stderr after exit |
| `--stats-json` | Off | Print structured JSON run summary (status, OOM/timeout, cgroup, exports) to stderr |
| `--report` | None | Write structured JSON run summary to a regular file (refuses symlinks/overlaps) |
| `--recover` | Off | Reclaim orphaned cgroups and backing storage from crashed/`SIGKILL`ed runs |

Memory, swap, and disk accept integer bytes or the case-sensitive suffixes
`KiB`, `MiB`, and `GiB`. Use page-aligned memory and disk values such as whole
MiB: the runtime rejects limits whose kernel readback (`memory.max` or
`fstatfs` on the scratch `tmpfs`) differs from the requested value. Scratch
writes are backed by an in-namespace `tmpfs` (`nosuid,nodev`) for the overlay's
upper/work layers, so all writable paths share one byte and inode cap, scratch
pages are also accounted under `memory.max`, and untrusted workload writes
never land on host `/tmp`. Read-only `--input` files live in a separate lower
overlay layer and do not consume the scratch `--disk` budget unless modified.
CPU percent accepts integers from 1 through 100000, using a 100 ms period.
Timeouts range from 1 ms through one day. Other than swap, zero limits are
rejected. Ancestor cgroups may impose stricter limits; a requested quota is an
upper bound, not a reservation. Statistics include setup work.

## Preflight

Use the same configuration with `--check` instead of a workload:

```sh
cargo run -- --rootfs /path/to/alpine \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-group \
  --memory 256MiB --pids 64 --cpu-percent 50 --timeout-ms 5000 --check
```

The runtime validates arguments and rootfs directories; requires enabled CPU,
memory, and PID controllers; creates a fresh cgroup; writes and reads back every
limit; and checks the required statistics and kill interfaces. The child joins
that group before any namespace or mount setup tool executes. A failed cgroup
assignment aborts startup.

The trusted Rust setup then exercises namespaces, the read-only base bind,
the bounded `tmpfs` scratch mount (with `fstatfs` size/inode readback
verification), overlayfs, private procfs, and the four device mounts, including
device I/O. It requires `no_new_privs`, empty capability sets, seccomp, Landlock
ABI >= 5, and an isolated network namespace with only a down loopback interface.
Every normal run performs these checks before executing the requested command.
`--check` performs the same setup and exits without executing a rootfs program.
No external host setup utilities are required. See `HARDENING.md`
for the filesystem policy and protection details.

The synchronization uses a pipe between the supervisor and its forked namespace
helper: the helper writes `0` to a pre-opened `cgroup.procs` descriptor and
signals readiness before calling `unshare(2)`, so namespace creation and all
descendants inherit the limits. The Rust parent remains outside the sandbox
cgroup.

No preflight can guarantee that the host remains unchanged afterward. Kernel
failures during actual setup still abort execution. This is not a complete
security boundary: network allowlists, broader security tests, and independent
review are pending. Scratch writes are bounded in RAM/tmpfs by `--disk`,
`--disk-inodes`, and `--memory`; host-staged `--input` copies and `--export`
outputs (capped by `--max-export-bytes` and `--max-export-files`) still reside
on host storage. The parent itself is not subject to the per-sandbox limits.
Cleanup runs on completion, timeout, handled setup errors, and SIGINT/SIGTERM/
SIGHUP interruption. Interruptions return 128 plus the signal number. SIGKILL
cannot execute cleanup: the helper parent-death chain stops descendants on the
tested host, and `wisp --recover [--state-dir PATH]` uses `flock`-locked state
records to kill/verify empty cgroups and remove leftover backing storage without
touching live runs. If process termination cannot be confirmed, backing storage
and the state record are retained rather than deleted.
See `SECURITY_TESTS.md` and `THREAT_MODEL.md`.

## Where the cgroup comes from

A regular login shell's cgroup has no controllers enabled for children. The
kernel also stops a process from joining a cgroup outside its own delegated
subtree, so Wisp cannot simply create one elsewhere. Without `--cgroup-parent`:

1. If the current cgroup has `cpu memory pids` in `cgroup.subtree_control`, Wisp
   uses it.
2. Otherwise Wisp calls the systemd user manager through `busctl` to start a
   transient scope, `wisp-PID-TIME.scope`, that holds the `wisp` process. It
   moves itself into a `manager` child, enables the controllers, and creates the
   sandbox's cgroup next to it. systemd removes the scope when Wisp exits.
3. If that fails, so does the run, with exit status 125. Limits are never
   dropped. `wisp doctor` explains what is missing.

The scope added about 5 ms per run on the development VM. A harness that starts
many short sandboxes can avoid that with a session, or by passing
`--cgroup-parent`.

An explicitly supplied parent must be on `/sys/fs/cgroup`, have writable child
cgroups, and have `cpu memory pids` enabled in `cgroup.subtree_control`. Wisp
must also have permission to migrate its child from its current cgroup into that
subtree. It never falls back to a scope when `--cgroup-parent` is given.

## Delegation on a systemd user session

To prepare a parent for many runs, start a transient user service. On
systemd versions supporting controller-specific delegation:

```sh
systemd-run --user --wait --pipe --collect \
  -p 'Delegate=cpu memory pids' \
  /bin/sh -c '
    set -eu
    relative=$(sed -n "s/^0:://p" /proc/self/cgroup)
    parent="/sys/fs/cgroup$relative"
    mkdir "$parent/manager"
    echo $$ > "$parent/manager/cgroup.procs"
    echo "+cpu +memory +pids" > "$parent/cgroup.subtree_control"
    exec /absolute/path/to/wisp --rootfs /path/to/alpine \
      --cgroup-parent "$parent" --check
  '
```

The service's shell moves into `manager` before enabling controllers, satisfying
the cgroup v2 rule that internal domain cgroups cannot contain processes. The
user systemd manager must itself have the required controllers delegated by the
host; `sudo wisp setup` arranges that where it is missing.

## Checks

```sh
cargo test --bin wisp
python3 src/checks/security.py --rootfs /path/to/alpine
```

The first command runs fast unit checks. The second builds in temporary storage,
prepares delegation and disposable fixtures, and runs the bounded real-kernel
suite with a JSON report. `cargo test --test security` is also available with
`WISP_TEST_ROOTFS` set. It is not ignored: `cargo test` now includes that
integration test and needs the same configuration. See `SECURITY_TESTS.md` for
prerequisites, coverage, reports, and existing-delegation options.

Exit statuses are the workload's status, `124` for timeout, `125` for wisp
errors, `128 + signal` for handled interruption, and `2` for invalid CLI
arguments. `--stats` and `--stats-json` print to stderr (and cannot be
combined); `--report PATH` writes JSON to a file so both stdout and stderr
remain the workload's.

Kernel reference: https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html
