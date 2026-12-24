# wisp-sandbox: Python SDK for Wisp

Run untrusted code in [Wisp](https://github.com/MackenzieRouchdy/Wisp), a rootless Linux sandbox, from
Python. The SDK drives the `wisp` binary and reads the JSON described in
[PROTOCOL.md](https://github.com/MackenzieRouchdy/Wisp/blob/main/PROTOCOL.md). All isolation is enforced by the binary; the SDK
adds none and takes none away.

- Python 3.11 or newer, standard library only.
- Runs sandboxes only on Linux, with Wisp 0.2.0 or newer. The package imports
  anywhere, so type checking and tests work on other systems.
- Package name `wisp-sandbox`, import name `wisp_sandbox` (the name `wisp` is
  taken on PyPI).

## Install

```sh
pip install wisp-sandbox
```

Or from a checkout of the repository: `pip install ./python`.

The SDK needs the `wisp` binary. It looks for an explicit `path=`, then
`$WISP_BIN`, then `wisp` on `PATH`. To download a release and check it
against the release's `SHA256SUMS`:

```python
import wisp_sandbox as wisp
path = wisp.install("v0.4.1", "/opt/wisp")   # returns /opt/wisp/wisp
```

Then run `wisp doctor` once to check the host; it names the fix for anything
missing. `wisp doctor` needs Wisp 0.3.0, which also gets its own cgroup from
systemd. With 0.2.0, or without systemd, pass `cgroup_parent=`; see
[RESOURCE_LIMITS.md](https://github.com/MackenzieRouchdy/Wisp/blob/main/RESOURCE_LIMITS.md).

## Use

```python
import wisp_sandbox as wisp

w = wisp.Wisp()   # checks the binary once; takes cgroup_parent= if you prepared one

# One command in a fresh sandbox.
res = w.run(["python3", "-c", "print(2 + 2)"], rootfs="./alpine",
            limits=wisp.Limits(memory="256MiB", timeout_ms=5000))
res.status, res.exit_code, res.stdout     # ("exited", 0, b"4\n")

# Many commands in one sandbox.
with w.session(rootfs="./alpine", inputs={"./task": "/workspace"}, workdir="/workspace") as s:
    s.exec(["pip", "install", "-e", "."], timeout_ms=60_000)
    result = s.exec(["pytest", "-q"], env={"CI": "1"})
print(s.summary.commands)                 # one audit record per command

# Images, from an OCI layout or a `docker save` tar already on disk.
image = w.import_image("./python-image", out="./images/python", sandbox=True)
w.run(["python3", "-V"], rootfs=image)    # also applies the image's env, workdir and command
```

`run`, `session` and `start` take a `SandboxConfig`, or its fields as keyword
arguments: `limits` (`Limits`), `network` (`Network`, default deny; `Network(loopback=True)` lets programs
in the sandbox talk to each other over localhost and needs Wisp 0.4.0), `env`,
`workdir`, `writable`, `readonly`, `allow_cmd`, `inputs`, `exports`,
`export_rootfs`, `eval` (`Eval`), `cgroup_parent` and `state_dir`.

Detached sessions outlive the Python process:

```python
d = w.start("job-42", rootfs="./alpine")
d.exec(["make", "test"])
summary = w.attach("job-42").stop()
```

## Results and errors

A command that fails, times out, is denied by `allow_cmd` or is killed by
the memory limit is a **result**: check `status` (`exited`, `signaled`,
`timeout`, `oom`, `denied`) and `exit_code`. When a session's sandbox runs
out of memory, that command's status is `oom` and the session ends.

Exceptions mean Wisp itself could not do what was asked. All derive from
`WispError`:

- `WispNotFoundError`, `UnsupportedPlatformError`, `IncompatibleWispError`:
  no usable binary.
- `UsageError`: Wisp rejected the options (exit code 2); nothing ran.
- `SetupError`: Wisp failed to set up or clean up; `report` holds its run
  report when one was written.
- `SessionClosedError`: the session has ended; `summary` holds its summary.
- `ImageImportError`, `InstallError`, `ProtocolError`.

## Safety

- Commands are always lists; the SDK never builds a shell command line.
- Only the `env` you pass reaches the sandbox. The host environment is never
  forwarded (the `wisp` process itself inherits it, but Wisp drops it).
- The SDK never leaves a `wisp` process behind: on an exception or Ctrl-C it
  sends SIGTERM (so Wisp cleans up), then SIGKILL. `Wisp.recover()` reclaims
  anything left by a crash.

## Tests

From a checkout of the repository:

```sh
cd python/tests && python3 -m unittest      # any OS: a fake wisp replays ../protocol/examples
python3 python/tests/integration/run_integration.py --binary target/release/wisp --rootfs /path/to/alpine
```

The integration tests need Linux, a user systemd session (or
`--cgroup-parent`), and an unpacked Alpine minirootfs.
