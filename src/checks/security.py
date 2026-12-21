#!/usr/bin/env python3
"""Build, delegate, and run the real-kernel security suite in one command."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rootfs', type=Path, required=True, help='trusted unpacked Alpine rootfs; never modified')
    parser.add_argument('--binary', type=Path, help='test an existing wisp instead of building and running unit tests')
    parser.add_argument('--cgroup-parent', type=Path, help='use an existing enabled delegated cgroup instead of a transient service')
    parser.add_argument('--report', type=Path, default=Path('security-report.json'), help='JSON output (default: security-report.json)')
    parser.add_argument('--delegated-stage', action='store_true', help=argparse.SUPPRESS)
    return parser.parse_args()


def require_environment(args):
    if sys.platform != 'linux' or platform.machine() not in ['aarch64', 'arm64', 'x86_64']:
        raise RuntimeError('requires Linux ARM64 or x86-64; kernel execution has been validated on ARM64')
    if sys.flags.optimize:
        raise RuntimeError('do not use Python -O or PYTHONOPTIMIZE: assertions must be enabled')
    required = ['cc', 'unshare']
    if args.binary is None:
        required += ['cargo', 'rustc']
    if args.cgroup_parent is None and not args.delegated_stage:
        required += ['systemd-run', 'systemctl']
    missing = [name for name in required if shutil.which(name) is None]
    if missing:
        raise RuntimeError('missing required tools: ' + ', '.join(missing))
    args.rootfs = args.rootfs.resolve(strict=True)
    if args.rootfs == Path('/'):
        raise RuntimeError('host / cannot be used as a test rootfs')
    for name in ['proc', 'dev', 'bin', 'etc']:
        path = args.rootfs / name
        if not path.is_dir() or path.is_symlink():
            raise RuntimeError(f'rootfs requires a real {name} directory')
    for name in ['bin/busybox', 'etc/alpine-release']:
        if not (args.rootfs / name).is_file():
            raise RuntimeError(f'suite requires an Alpine rootfs containing {name}')
    args.report = args.report.resolve()
    if args.binary is not None:
        args.binary = args.binary.resolve(strict=True)
        if not os.access(args.binary, os.X_OK):
            raise RuntimeError(f'wisp is not executable: {args.binary}')
    if args.cgroup_parent is not None:
        args.cgroup_parent = args.cgroup_parent.resolve(strict=True)


def write_report(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix=path.name + '.', delete=False) as out:
        temporary = Path(out.name)
        json.dump(data, out, indent=2)
        out.write('\n')
    temporary.replace(path)


def delegated_parent():
    membership = Path('/proc/self/cgroup').read_text()
    relative = next((line[3:] for line in membership.splitlines() if line.startswith('0::')), None)
    if relative is None:
        raise RuntimeError('cgroup v2 unified hierarchy is required')
    parent = (Path('/sys/fs/cgroup') / relative.lstrip('/')).resolve(strict=True)
    if not parent.is_relative_to('/sys/fs/cgroup') or parent == Path('/sys/fs/cgroup'):
        raise RuntimeError('refusing to configure the hierarchy root')
    if not (parent.name.startswith(f'wisp-security-{os.getuid()}-') and parent.name.endswith('.service')):
        raise RuntimeError('internal delegation setup requires the newly created security test service')
    available = (parent / 'cgroup.controllers').read_text().split()
    if not {'cpu', 'memory', 'pids'}.issubset(available):
        raise RuntimeError(f'user service was not delegated cpu/memory/pids: {available}')
    # Only the new transient service's own subtree is configured.
    manager = parent / 'manager'
    manager.mkdir()
    (manager / 'cgroup.procs').write_text(str(os.getpid()))
    (parent / 'cgroup.subtree_control').write_text('+cpu +memory +pids')
    return parent


def verify(binary, rootfs, parent, report):
    process = subprocess.Popen([sys.executable, '-u', str(HERE / 'verify_runtime.py'), str(binary),
                                str(rootfs), str(parent), str(report)])
    try:
        return process.wait(timeout=120)
    except BaseException:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
        raise


def main():
    args = arguments()
    def cancel(number, frame):
        for interrupted in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]:
            signal.signal(interrupted, signal.SIG_IGN)
        raise KeyboardInterrupt(f'security driver interrupted by signal {number}')
    for number in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]:
        signal.signal(number, cancel)
    started = time.monotonic()
    report = args.report.resolve()
    safe_report = not report.is_relative_to(args.rootfs.resolve())
    metadata = {'driver_schema': 1, 'kernel': platform.release(), 'architecture': platform.machine()}
    try:
        if not safe_report:
            raise RuntimeError('--report must be outside the input rootfs')
        require_environment(args)
        metadata['rootfs_release'] = (args.rootfs / 'etc/alpine-release').read_text().strip()
        metadata['compiler'] = subprocess.check_output(['cc', '--version'], text=True).splitlines()[0]
        if args.delegated_stage:
            if args.binary is None:
                raise RuntimeError('internal delegated stage requires an existing binary')
            return verify(args.binary, args.rootfs, delegated_parent(), args.report)

        with tempfile.TemporaryDirectory(prefix='wisp-security-build-') as temporary:
            build = Path(temporary)
            # Exercise static libc + pthread linking and local execution first.
            subprocess.run(['cc', '-static', '-pthread', '-x', 'c', '-', '-o', str(build / 'compiler-check')],
                           input='int main(void) { return 0; }\n', text=True, check=True, timeout=30)
            subprocess.run([str(build / 'compiler-check')], check=True, timeout=5)
            if args.binary is None:
                base = ['cargo', '--offline']
                options = ['--manifest-path', str(REPO / 'Cargo.toml'), '--target-dir', str(build / 'target')]
                subprocess.run([*base, 'test', '--bin', 'wisp', *options], check=True, timeout=90)
                metadata['unit_tests'] = 'pass'
                metadata['rustc'] = subprocess.check_output(['rustc', '--version'], text=True).strip()
                subprocess.run([*base, 'build', *options], check=True, timeout=90)
                binary = build / 'target/debug/wisp'
            else:
                binary = args.binary
                metadata['unit_tests'] = 'not run: external binary supplied'
            runtime_report = build / 'runtime-report.json'
            if args.cgroup_parent is not None:
                status = verify(binary, args.rootfs, args.cgroup_parent, runtime_report)
            else:
                unit = f'wisp-security-{os.getuid()}-{uuid.uuid4().hex}.service'
                command = ['systemd-run', '--user', '--wait', '--pipe', '--collect', '--unit', unit,
                           '-p', 'Delegate=cpu memory pids', '-p', 'RuntimeMaxSec=120',
                           '-p', 'TimeoutStopSec=5', '-p', 'KillMode=control-group', '--',
                           sys.executable, '-u', str(Path(__file__).resolve()), '--delegated-stage',
                           '--rootfs', str(args.rootfs), '--binary', str(binary), '--report', str(runtime_report)]
                try:
                    status = subprocess.run(command, timeout=140).returncode
                except BaseException:
                    subprocess.run(['systemctl', '--user', 'stop', unit], timeout=10, check=False)
                    raise
            if not runtime_report.exists():
                raise RuntimeError('suite could not start; check the user systemd session/delegation or supply --cgroup-parent')
            data = json.loads(runtime_report.read_text())
            data.update(metadata)
            data['total_seconds'] = round(time.monotonic() - started, 4)
            if status != 0:
                data['status'] = 'fail'
            write_report(args.report, data)
            print(f'Security suite {data["status"]}: {len(data.get("cases", []))} completed cases; report: {args.report}', flush=True)
            return 0 if data['status'] == 'pass' and status == 0 else 1
    except BaseException as error:
        failure = {**metadata, 'status': 'fail', 'error': f'{type(error).__name__}: {error}',
                   'total_seconds': round(time.monotonic() - started, 4)}
        if safe_report:
            try:
                write_report(report, failure)
            except OSError as report_error:
                print(f'Cannot write report: {report_error}', file=sys.stderr)
        print(f'Security suite failed: {failure["error"]}\nReport: {report if safe_report else "not written: path is inside rootfs"}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
