# Wisp's machine interface

This is the contract for programs that drive Wisp, such as an SDK or an
evaluation harness: the JSON Wisp reads and writes, where it goes, and what the
exit codes mean. Anything not described here, including the wording of
messages on stderr and the human-readable (non-`--json`) output, may change in
any release.

Every example below is a real output line, checked byte for byte by the unit
tests against the files in [`protocol/examples/`](protocol/examples/). Most
examples are shown pretty-printed here for reading; Wisp itself writes each
object on **one line**, ending in a newline.

## Stability rules

- Every JSON object Wisp writes for programs carries `"schema"`, the version
  of its format, and `"kind"`, which object it is: `run`, `session`,
  `command`, `import`, `doctor` or `version`. `wisp-image.json` is a file rather than a
  message, so it has `schema` but no `kind`.
- **Within one schema version Wisp only adds things:** new fields, new
  `features`, new optional request fields. Clients must ignore fields they do
  not recognize.
- Removing or renaming a field, changing its type or meaning, or removing a
  `status` value bumps that format's schema version, and the
  [changelog](CHANGELOG.md) says so. Before 1.0 such a change ships only in a
  minor release (0.x.0), never in a patch release.
- A new `status` value is a change clients can see, so it is also listed in
  the changelog. Clients should treat an unknown `status` like `error`.
- Fields documented as possibly `null` are always present. Fields documented
  as *optional* are left out when they do not apply.
- Numbers are integers, except `wall_ms`, which is milliseconds with three
  decimals. Strings are valid UTF-8; invalid bytes in captured output are
  replaced with U+FFFD.

Formats written by Wisp 0.1.0 had no `kind` field, and session command results
had no `schema` field. Clients that need to read them should treat a missing
`kind` as described in each section below.

## Finding out what a binary supports

```sh
wisp --version          # wisp 0.1.0
wisp --version --json
```

```json
{
  "schema": 1,
  "kind": "version",
  "version": "0.1.0",
  "arch": "x86_64",
  "schemas": {"report": 1, "command": 1, "session_input": 1, "import": 1, "image_config": 1, "version": 1, "doctor": 1},
  "features": ["detached-session", "doctor", "eval", "export", "export-rootfs", "image-config", "import",
               "import-sandbox", "input", "loopback", "net-proxy", "session", "setup"]
}
```

`schemas` gives the version of each format this binary writes (or, for
`session_input`, reads). A client should refuse to drive a binary whose
schema for a format it needs is newer than the one it was written for.
`features` names optional features; names are only ever added. `arch` is
`x86_64` or `aarch64`. Wisp 0.1.0 has `--version` but not `--json`; there the
command fails with exit code 2.

## Checking the host

`wisp doctor --json` prints one object. Its exit code is 0 when `ok` is true, 1
when it is false, and 125 when the checks could not be run.

| Field | Meaning |
| --- | --- |
| `ok` | Whether every check has status `ok`. |
| `checks` | In order: `name`, `status` (`ok`, `fail`, or `skip` when an earlier failure makes it pointless), `detail`, and `fix` (`null` unless it failed). |

`detail` and `fix` are for people and may change; new check names may be added.
See [`doctor.json`](protocol/examples/doctor.json).

## Exit codes

| Command | Exit code |
| --- | --- |
| `wisp ... -- CMD` (one-shot run) | The command's own exit status, or: **124** wall-clock timeout, **125** Wisp setup or cleanup error, **126** command could not be executed, **127** command not found, **128+N** command killed by signal N or Wisp interrupted by signal N. A memory-limit kill is usually 137 (`128+9`); the report says `oom`. |
| `wisp session` | **0** session ended normally, **124** session timeout, **125** error, **128+N** interrupted by signal N. Command results are in the output, not the exit code. |
| `wisp start` | **0** session started, **125** error. |
| `wisp exec ID` | The command's `exit_code` (see [command results](#session-command-results)), or **125** if the session could not be reached. |
| `wisp stop ID` | **0** stopped, **125** error. |
| `wisp import` | **0** imported or already present, **125** error. |
| `wisp --recover` | **0** nothing failed, **125** something could not be recovered. |
| any | **2** usage error: unknown option, bad value, or a missing required option. Nothing was run. |

The report is the reliable source for *why* a run ended: exit code 137 can be
a memory-limit kill or a command that ran `kill -9` on itself.

## Where the JSON goes

| What | How to get it |
| --- | --- |
| [Run report](#run-reports) | `--report PATH` writes one line to a file (created mode 0600, never through a symlink). `--stats-json` writes the same line to stderr. |
| [Session command result](#session-command-results) | `wisp session`: one line on stdout per request. `wisp exec ID --json`: one line on stdout. |
| [Session summary](#session-summary) | `wisp session`: the last line on stdout. `wisp stop ID --json`: one line on stdout. `--report PATH` on `wisp session` or `wisp start`: written to the file. |
| [Import summary](#import-summary) | `wisp import --json`: one line on stdout, only on success. `--report PATH`: written to the file on success and on failure. |
| [`wisp-image.json`](#wisp-imagejson) | Written by `wisp import` to `DIR/wisp-image.json`; read by `--image-config`. |

With `--report` or `--json`, stdout carries only the JSON (or, for one-shot
runs, only the command's own stdout); diagnostics go to stderr.

## Run reports

`kind` is `run`. A missing `kind` (Wisp 0.1.0) means a run report when there
is no `commands` field, and a session summary when there is.

```json
{
  "schema": 1,
  "kind": "run",
  "run_id": "wisp-4242-1766500000000000000",
  "status": "exited",
  "exit_code": 0,
  "signal": null,
  "timed_out": false,
  "oom_killed": false,
  "wall_ms": 41.250,
  "error": null,
  "cgroup": {
    "memory_peak_bytes": 3145728,
    "memory_events": {"high": 0, "max": 0, "oom": 0, "oom_kill": 0},
    "pids_events": {"max": 0},
    "cpu_stat": {"system_usec": 2900, "usage_usec": 8100, "user_usec": 5200}
  },
  "exports": {"entries": 1, "bytes": 12},
  "network": {"mode": "deny", "connections_allowed": 0, "connections_denied": 0, "bytes_sent": 0, "bytes_received": 0}
}
```

| Field | Meaning |
| --- | --- |
| `run_id` | Unique id of this run; also names its cgroup and state record. |
| `status` | `exited`, `signaled`, `timeout`, `oom`, `interrupted` (Wisp itself got a signal) or `error` (Wisp failed; see `error`). |
| `exit_code` | The process exit code Wisp returns, as in [Exit codes](#exit-codes). |
| `signal` | The signal number when `status` is `signaled`, `oom` or `interrupted`, else `null`. |
| `timed_out`, `oom_killed` | Whether the wall-clock limit or the memory limit ended the run. |
| `wall_ms` | Time from start to the end of cleanup. |
| `error` | Wisp's error message when `status` is `error`, else `null`. |
| `cgroup` | `null` if the cgroup could not be read. `memory_events`, `pids_events` and `cpu_stat` copy the kernel's `memory.events`, `pids.events` and `cpu.stat` keys, sorted by name; the set of keys depends on the kernel. |
| `exports` | Totals copied out by `--export`. |
| `network` | `mode` is `deny` or `proxy`; the counters are for the proxy and stay 0 under `deny`. |
| `rootfs_export` | *Optional*, present after a successful `--export-rootfs`: `path`, `entries`, `bytes` and `dropped` (as in the [import summary](#import-summary)). |
| `eval` | *Optional*, present when `--eval-cmd` ran: an [evaluator result](#evaluator-results). |

## Sessions

`wisp session` keeps one sandbox alive and runs a command for each request
line it reads on stdin. Write one JSON object per line; blank lines are
skipped. Each request gets exactly one [command result](#session-command-results)
line on stdout, in order, before the next request is read. The session ends
on `{"op":"close"}`, at end of input, on the session timeout or idle timeout,
on a signal, or when the sandbox dies (for example by hitting the memory
limit). It then writes a [session summary](#session-summary) as its last line.

### Session requests

```jsonl
{"cmd":["/bin/sh","-c","echo hi"]}
{"op":"exec","cmd":["/usr/bin/python3","main.py"],"workdir":"/workspace","env":{"PYTHONUNBUFFERED":"1"},"stdin":"input line\n","timeout_ms":5000}
{"op":"close"}
```

| Field | Meaning |
| --- | --- |
| `op` | `exec` (the default) or `close`. Anything else is an error. |
| `cmd` | Required for `exec`: the program and its arguments, as a non-empty list of strings. It is run directly, not through a shell. |
| `workdir` | Absolute sandbox path to run in. Default: the session's `--workdir`. |
| `env` | Object of extra variables. A command's environment starts with `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LANG=C` (plus the proxy variables under `--net proxy`), then the session's `--env`, then these, each overriding the last. The host environment is never passed in. |
| `stdin` | Text fed to the command's stdin, which is then closed. Without it the command sees end of file at once. |
| `timeout_ms` | Per-command wall-clock limit, 1 to 86400000. Default: 30000. |

No string may contain a NUL byte. A line that is not valid gets an `error`
result with `exit_code` 2, and the session keeps running.

### Session command results

`kind` is `command`. A missing `kind` (Wisp 0.1.0) means a command result
when there is no `run_id` field.

```json
{"schema":1,"kind":"command","status":"exited","exit_code":0,"signal":null,"timed_out":false,"wall_ms":3.500,"stdout":"hi\n","stderr":"","error":null,"eval":null}
```

A request that could not be parsed:

```json
{"schema":1,"kind":"command","status":"error","exit_code":2,"signal":null,"timed_out":false,"wall_ms":0.000,"stdout":"","stderr":"","error":"'cmd' array must not be empty","eval":null}
```

| Field | Meaning |
| --- | --- |
| `status` | `exited`, `signaled`, `timeout` (exit code 124; the session keeps running), `oom` (137; the sandbox died, so the session ends), `denied` (126; blocked by `--allow-cmd`) or `error`. |
| `exit_code` | The command's exit code, or the code given above. For `error`: **2** bad request, **125** Wisp could not run it. |
| `signal` | Signal number for `signaled` and `oom`, else `null`. |
| `stdout`, `stderr` | Captured output, at most 1 MiB each. |
| `error` | Wisp's message for `error` and `denied`, else `null`. |
| `eval` | With `--eval-mode each`: the [evaluator result](#evaluator-results) for this command; else `null`. |

### Session summary

`kind` is `session`. It is a [run report](#run-reports) with one more field:

| Field | Meaning |
| --- | --- |
| `commands` | One audit record per command, in order: `cmd`, `workdir`, `status`, `exit_code`, `signal`, `timed_out`, `wall_ms`, and `eval` when one ran. Output is not repeated here. |
| `status` | As for a run report. A session that ended normally is `exited` with `exit_code` 0, whatever its commands returned; a session timeout is `timeout`. |

See [`session-summary.json`](protocol/examples/session-summary.json).

### Detached sessions

`wisp start --id ID ...` starts the same session in the background and prints
one line, `id=ID socket=PATH`, then exits 0. `wisp exec ID [--json] -- CMD...`
runs one command in it. With `--json` it prints the command result; without
it, it streams the command's stdout and stderr and exits with its code.
`wisp exec` takes `--workdir`, repeatable `--env KEY=VALUE` and `--timeout-ms`,
which mean the same as the request fields above. `wisp stop ID --json` ends
the session and prints its summary. The socket's wire format is internal and
is not part of this contract.

## Evaluator results

The `eval` object in run reports, command results and session summaries:

```json
{"status":"exited","exit_code":0,"signal":null,"timed_out":false,"wall_ms":120.000,"stdout":"5 passed\n","stderr":"","error":null}
```

`status` is `exited`, `signaled`, `timeout` or `error`. The evaluator's own
`exit_code` is its verdict: Wisp does not interpret it.

## Import summary

`kind` is `import`.

```json
{
  "schema": 1,
  "kind": "import",
  "status": "imported",
  "rootfs": "/srv/images/python/rootfs",
  "image_config": "/srv/images/python/wisp-image.json",
  "format": "oci",
  "config_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
  "manifest_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
  "cached": false,
  "layers": 3,
  "entries": 4211,
  "bytes": 127401984,
  "dropped": {"count": 1, "paths": [{"type": "char device", "path": "/dev/console"}]},
  "user_ignored": "nobody",
  "wall_ms": 1520.000
}
```

| Field | Meaning |
| --- | --- |
| `status` | `imported`, or `cached` when `--out` already held this image and nothing was written. |
| `format` | `oci` or `docker-archive`. |
| `config_digest` | The image config's digest: the image's identity. `manifest_digest` is `null` for `docker-archive`. |
| `layers`, `entries`, `bytes` | What was unpacked; 0 when `cached`. |
| `dropped` | Entries left out: `count` of all of them, and `paths` for at most the first 100, each with `type` `char device`, `block device`, `fifo` or `unsupported entry`. |
| `user_ignored` | The image's `User`, which Wisp does not apply, or `null`. |

On failure the `--report` file holds:

```json
{"schema":1,"kind":"import","status":"error","error":"layer 2 (blobs/sha256/3333333333333333333333333333333333333333333333333333333333333333) does not match its digest","wall_ms":12.000}
```

## `wisp-image.json`

Written next to the imported `rootfs/`; pass it to `--image-config`.

```json
{"schema":1,"format":"oci","config_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","manifest_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","architecture":"amd64","os":"linux","env":["PATH=/usr/local/bin:/usr/bin:/bin","LANG=C.UTF-8"],"working_dir":"/app","entrypoint":null,"cmd":["python3"],"user":"nobody"}
```

`env` holds the image's `KEY=VALUE` entries. `working_dir` and `user` may be
`null`. `entrypoint` and `cmd` are lists or `null`; a run with no command uses
`entrypoint` followed by `cmd`. `architecture` uses OCI names (`amd64`,
`arm64`). `--image-config` refuses any other `schema`.
