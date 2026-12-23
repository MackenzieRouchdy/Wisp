"""Run the SDK integration tests against a real ``wisp`` binary.

    python3 python/tests/integration/run_integration.py --binary target/release/wisp --rootfs /path/to/alpine

Wisp needs a delegated cgroup v2 subtree. Without --cgroup-parent this script
starts itself again as a transient user systemd service with cpu, memory and
pids delegated (the same approach as src/checks/security.py), moves itself
into a child cgroup and gives the service's cgroup to the tests.
"""

import argparse
import os
import subprocess
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent


def delegated_parent():
    membership = Path("/proc/self/cgroup").read_text()
    relative = next((line[3:] for line in membership.splitlines() if line.startswith("0::")), None)
    if relative is None:
        raise RuntimeError("cgroup v2 unified hierarchy is required")
    parent = (Path("/sys/fs/cgroup") / relative.lstrip("/")).resolve(strict=True)
    if not str(parent).startswith("/sys/fs/cgroup/") or not parent.name.startswith(f"wisp-sdk-{os.getuid()}-"):
        raise RuntimeError("delegated stage must run in the transient wisp-sdk service")
    available = (parent / "cgroup.controllers").read_text().split()
    if not {"cpu", "memory", "pids"}.issubset(available):
        raise RuntimeError(f"user service was not delegated cpu/memory/pids: {available}")
    manager = parent / "manager"
    manager.mkdir()
    (manager / "cgroup.procs").write_text(str(os.getpid()))
    (parent / "cgroup.subtree_control").write_text("+cpu +memory +pids")
    return parent


def run_tests(binary, rootfs, parent):
    env = dict(os.environ, WISP_BIN=str(binary), WISP_TEST_ROOTFS=str(rootfs), WISP_TEST_CGROUP=str(parent),
               WISP_SDK_INTEGRATION="1")
    return subprocess.run([sys.executable, "-m", "unittest", "discover", "-v", "-s", str(HERE), "-p", "test_*.py"],
                          env=env, timeout=600).returncode


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--rootfs", type=Path, required=True, help="trusted unpacked Alpine minirootfs")
    parser.add_argument("--cgroup-parent", type=Path)
    parser.add_argument("--delegated-stage", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    binary, rootfs = args.binary.resolve(strict=True), args.rootfs.resolve(strict=True)
    if args.delegated_stage:
        return run_tests(binary, rootfs, delegated_parent())
    if args.cgroup_parent is not None:
        return run_tests(binary, rootfs, args.cgroup_parent.resolve(strict=True))
    unit = f"wisp-sdk-{os.getuid()}-{uuid.uuid4().hex}.service"
    command = ["systemd-run", "--user", "--wait", "--pipe", "--collect", "--unit", unit,
               "-p", "Delegate=cpu memory pids", "-p", "RuntimeMaxSec=600", "-p", "TimeoutStopSec=5",
               "-p", "KillMode=control-group", "--",
               sys.executable, "-u", str(Path(__file__).resolve()), "--delegated-stage",
               "--binary", str(binary), "--rootfs", str(rootfs)]
    try:
        return subprocess.run(command, timeout=660).returncode
    except BaseException:
        subprocess.run(["systemctl", "--user", "stop", unit], timeout=10, check=False)
        raise


if __name__ == "__main__":
    sys.exit(main())
