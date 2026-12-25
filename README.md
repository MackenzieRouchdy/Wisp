# Wisp

[![CI](https://github.com/MackenzieRouchdy/Wisp/actions/workflows/ci.yml/badge.svg)](https://github.com/MackenzieRouchdy/Wisp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/wisp-sandbox)](https://pypi.org/project/wisp-sandbox/)
[![License: MIT or Apache-2.0](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue)](#license)

**Run commands from AI agents and evals in a disposable Linux sandbox, without Docker.**

Wisp unpacks a container image once, then starts a fresh sandbox from it for each
task. It needs no daemon and does not run as root. Sandboxes have no network
access unless you list the hosts they may reach.

![Terminal demo: a script runs in a sandbox, its network request is blocked, one allowed host works, and deleted files are back in the next sandbox](docs/demo.gif)

> **Experimental.** Wisp shares the host's Linux kernel and has not had an
> independent security review. Do not rely on it to separate hostile tenants.
> See [Security](#security).

## Quickstart

You need Linux on x86-64 or ARM64, Python 3.11+, and
[skopeo](https://github.com/containers/skopeo) to download an image.

**1. Install the Python package and the `wisp` binary** (in a virtual environment):

```sh
pip install wisp-sandbox
python3 -c 'import wisp_sandbox as wisp; print(wisp.install("v0.4.1", "./bin"))'
export PATH="$PWD/bin:$PATH"
```

**2. Check your machine:**

```sh
wisp doctor
```

If something is missing, `doctor` names the fix. Ubuntu often needs a one-time
`sudo wisp setup`; run `wisp setup` first to see what it would change. With the
binary in `./bin`, use `sudo ./bin/wisp setup`.

**3. Get an image and run something in it:**

```sh
skopeo copy docker://docker.io/library/python:3.12-slim oci:./python-image:3.12-slim
wisp import --image ./python-image --out ./python

wisp --rootfs ./python/rootfs --image-config ./python/wisp-image.json \
  -- python3 -c 'print("hello from the sandbox")'
```

Only want the command line? Download a static binary from
[Releases](https://github.com/MackenzieRouchdy/Wisp/releases).

## Use it from Python

```python
import wisp_sandbox as wisp

w = wisp.Wisp()
image = w.import_image("./python-image", out="./python")

# One command in a fresh sandbox
result = w.run(["python3", "-c", "print(2 + 2)"], rootfs=image,
               limits=wisp.Limits(memory="256MiB", timeout_ms=5000))
print(result.status, result.exit_code, result.stdout)   # exited 0 b'4\n'

# Several commands that share files, such as one agent task
with w.session(rootfs=image, inputs={"./task": "/workspace"}, workdir="/workspace") as s:
    s.exec(["python3", "main.py"], timeout_ms=60_000)
    s.exec(["python3", "-m", "unittest"])
```

A command that fails, times out or runs out of memory is a result, not an
exception. See the [Python SDK docs](python/README.md).

## What you get

- **Disposable files.** The image stays read-only, and changes disappear unless you export them.
- **No network by default.** Allow specific hosts with `--net proxy --net-allow pypi.org`.
- **Limits** on memory, CPU, processes, disk and time.
- **Sessions** for agents that run many commands in one sandbox.
- **Snapshots.** Install packages once with `--export-rootfs`, then start every sandbox from the result.
- **Grading hooks** that can run hidden tests in a separate, clean sandbox.
- **JSON reports** covering exit status, timeouts, memory kills and resource use.
- **It fails closed.** If a required protection is unavailable, the command does not run.

## How it compares

| | Wisp | Docker | bubblewrap | gVisor (`runsc`) |
| --- | --- | --- | --- | --- |
| Needs a daemon | No | Yes | No | Not itself; often used through Docker |
| Runs without root | Yes; some hosts need one-time setup as root | In [rootless mode][docker-rootless] | Yes | [Yes, with limitations][gvisor-rootless] |
| Runs container images | Yes, after import | Yes | No | Through Docker or similar; alone, it runs [unpacked bundles][gvisor-oci] |
| Network by default | Off | [On][docker-network] | Shared with host | Own network stack; access depends on setup |
| CPU, memory and process limits | On by default | [Off by default][docker-limits] | No | Through cgroups, set by the container config |
| Separate kernel between workload and host | No | No | No | [**Yes**][gvisor-kernel] |
| Maturity | **New, experimental** | Established | Established | Established |

bubblewrap is a toolkit for building sandboxes, so its protections [depend on the
options you pass][bubblewrap-security].

[docker-rootless]: https://docs.docker.com/engine/security/rootless/
[docker-network]: https://docs.docker.com/engine/network/
[docker-limits]: https://docs.docker.com/engine/containers/resource_constraints/
[gvisor-rootless]: https://gvisor.dev/docs/user_guide/rootless/
[gvisor-oci]: https://gvisor.dev/docs/user_guide/quick_start/oci/
[gvisor-kernel]: https://gvisor.dev/docs/
[bubblewrap-security]: https://github.com/containers/bubblewrap#sandbox-security

**Choose something else if** you need strong isolation from hostile code (gVisor
or a VM), image builds or registry pulls (Docker or Podman), or macOS or Windows
support.

## Results

**Same grades as Docker on a SWE-bench sample.** We graded 12 SWE-bench Verified
tasks, one per repository, with and without the known fix. Docker and Wisp gave
the same outcome for all 2,925 graded tests. This used x86-64 GitHub Actions
machines and no model.

| Median start time | Wisp | Docker | Singularity |
| --- | ---: | ---: | ---: |
| First start, including image download | 57 s | **26 s** | **25 s** |
| Later starts | **0.10 s** | 0.28 s | 22 s |

**About 2 ms for a trivial command.** Start, run and cleanup took 1.87 ms at the
median, against 2.27 ms for bubblewrap, over 500 runs each in an ARM64 VM. The two
were not configured with identical protections, and bare metal is untested.

Raw runs: [SWE-bench](https://github.com/MackenzieRouchdy/Wisp/actions/runs/51657551621)
([rerun of three tasks](https://github.com/MackenzieRouchdy/Wisp/actions/runs/51659506655)).
More results and methods: [docs/RESULTS.md](docs/RESULTS.md).

## Security

Each sandbox combines Linux namespaces, cgroup v2 limits, a seccomp filter,
Landlock file rules and removal of all capabilities. CI tests these on real
ARM64 and x86-64 kernels, and each release includes its test report.

Wisp does **not** protect against Linux kernel vulnerabilities, and its seccomp
filter is a denylist. It treats the image you run as trusted. When importing an
image from someone else, add `--sandbox` so that unpacking is isolated too. Read
the [threat model](THREAT_MODEL.md) before using Wisp for anything sensitive.

**Please try to break it.** Report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md).

## Documentation

- **Using Wisp:** [full guide](docs/GUIDE.md) · [Python SDK](python/README.md) · [networking](NETWORKING.md) · [resource limits](RESOURCE_LIMITS.md)
- **Integrating:** [JSON protocol](PROTOCOL.md)
- **Security:** [threat model](THREAT_MODEL.md) · [hardening](HARDENING.md) · [security tests](SECURITY_TESTS.md)
- **Project:** [changelog](CHANGELOG.md) · [benchmark methods](BENCHMARKS.md)

## Contributing

Bug reports are welcome, especially `wisp doctor` failures: include its output,
your distribution and your kernel version. To build and test from source, see
the [guide](docs/GUIDE.md#build-and-check).

## License

Licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your
option. Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in Wisp by you, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.
