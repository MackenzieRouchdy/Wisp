#!/usr/bin/env python3
"""Differential correctness and concurrent throughput harness for HumanEval+ / MBPP+ in Wisp."""
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from contextlib import contextmanager
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE.parent / 'checks'))
from suite_support import remove_storage

HOST_ENV = {'PATH': os.environ.get('PATH', '/usr/sbin:/usr/bin:/sbin:/bin'), 'LANG': 'C'}
SANDBOX_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'}
RUNTIMES = ('wisp', 'bubblewrap', 'isolate')
DEFAULT_CONCURRENCIES = (1, 8, 32)
VERDICT_ORDER = ('pass', 'fail', 'timeout', 'oom', 'sandbox_error')


def positive(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError('must be greater than zero')
    return number


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rootfs', required=True, type=Path,
                        help='trusted unpacked Linux rootfs containing python3; copied before running')
    parser.add_argument('--dataset', required=True, type=Path,
                        help='local HumanEval/HumanEval+/MBPP/MBPP+ .jsonl or .jsonl.gz file')
    parser.add_argument('--python', default='/usr/bin/python3',
                        help='python3 binary path inside the sandbox rootfs (default: /usr/bin/python3)')
    parser.add_argument('--host-python', default=sys.executable,
                        help='host python3 binary for differential baseline (default: current interpreter)')
    parser.add_argument('--baseline', choices=('host', 'bubblewrap'), default='host',
                        help='differential baseline for correctness (default: host; use bubblewrap for rootfs-only libs)')
    parser.add_argument('--concurrency', action='append', type=positive,
                        help='repeat to set throughput concurrency levels (default: 1, 8, 32)')
    parser.add_argument('--runtime', action='append', choices=RUNTIMES,
                        help='repeat to select throughput runtimes (default: wisp)')
    parser.add_argument('--limit', type=positive,
                        help='cap number of dataset problems loaded (useful for smoke tests)')
    parser.add_argument('--skip-correctness', action='store_true',
                        help='skip host-vs-Wisp differential correctness pass')
    parser.add_argument('--skip-throughput', action='store_true',
                        help='skip concurrent Wisp throughput benchmark')
    parser.add_argument('--no-negative-probes', action='store_true',
                        help='skip synthetic failure/timeout/OOM/PID-limit probes')
    parser.add_argument('--no-evalplus-inputs', action='store_true',
                        help='only run test/check() even if EvalPlus base_input/plus_input fields exist')
    parser.add_argument('--memory-mib', type=positive, default=256)
    parser.add_argument('--disk-mib', type=positive, default=64)
    parser.add_argument('--disk-inodes', type=positive, default=4096)
    parser.add_argument('--pids', type=positive, default=32)
    parser.add_argument('--cpu-percent', type=positive, default=100)
    parser.add_argument('--timeout-ms', type=positive, default=5000)
    parser.add_argument('--wisp', type=Path,
                        help='existing wisp binary; otherwise build release offline in temporary storage')
    parser.add_argument('--bubblewrap', type=Path, help='default: bwrap on PATH')
    parser.add_argument('--isolate', type=Path, help='default: isolate on PATH')
    parser.add_argument('--isolate-box-base', type=int, default=0,
                        help='starting isolate --box-id for concurrent workers (default: 0)')
    parser.add_argument('--cgroup-parent', type=Path,
                        help='existing delegated subtree; otherwise create a transient user service')
    parser.add_argument('--report', type=Path, default=HERE / 'results' / 'humaneval_plus.json')
    parser.add_argument('--delegated-stage', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--unit-name', help=argparse.SUPPRESS)
    parser.add_argument('--build-profile', default='external/unknown', help=argparse.SUPPRESS)
    parser.add_argument('--run-id', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.skip_correctness and args.skip_throughput:
        parser.error('cannot set both --skip-correctness and --skip-throughput')
    if args.timeout_ms > 86400000 or args.cpu_percent > 100000:
        parser.error('timeout <= one day; cpu-percent <= 100000')
    if not args.python.startswith('/'):
        parser.error('--python must be an absolute path inside the sandbox rootfs')
    if args.isolate_box_base < 0:
        parser.error('--isolate-box-base must be nonnegative')
    args.runtime = list(dict.fromkeys(args.runtime or ['wisp']))
    args.concurrency = list(dict.fromkeys(args.concurrency or DEFAULT_CONCURRENCIES))
    return args


def sha256(path):
    with path.open('rb') as source:
        digest = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
        return digest.hexdigest()


def capture(command):
    try:
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=10, env=HOST_ENV, stdin=subprocess.DEVNULL)
        return {'returncode': result.returncode, 'output': result.stdout.strip()[:8192]}
    except (OSError, subprocess.SubprocessError) as error:
        return {'error': str(error)}


def write_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', dir=path.parent, prefix=path.name + '.', delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(report, stream, indent=2)
        stream.write('\n')
    temporary.replace(path)


def current_report(path, run_id):
    try:
        data = json.loads(path.read_text())
        return data if data.get('run_id') == run_id else None
    except (OSError, ValueError, AttributeError):
        return None


def load_dataset(path, limit=None):
    opener = gzip.open if path.suffix == '.gz' else open
    problems = []
    with opener(path, 'rt', encoding='utf-8') as stream:
        for line_no, raw in enumerate(stream, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError as error:
                raise ValueError(f'{path}:{line_no}: invalid JSON: {error}') from error
            if 'task_id' not in item:
                raise ValueError(f'{path}:{line_no}: missing task_id')
            problems.append(item)
            if limit is not None and len(problems) >= limit:
                break
    if not problems:
        raise ValueError(f'dataset contains no problems: {path}')
    return problems


def build_problem_script(item, *, include_evalplus_inputs=True):
    """Build a self-contained Python grading script for a HumanEval(+)/MBPP(+)/BigCodeBench row."""
    if 'code_prompt' in item and 'test' in item:
        prompt = item.get('code_prompt', '')
        solution = item.get('canonical_solution', '')
        test_code = item['test']
        parts = [
            prompt,
            solution,
            '',
            test_code,
            '',
            'if __name__ == "__main__":',
            '    import unittest',
            '    unittest.main(verbosity=0)',
        ]
        return '\n'.join(parts) + '\n'

    if 'test' in item and 'entry_point' in item:
        prompt = item.get('prompt', '')
        solution = item.get('canonical_solution', '')
        entry_point = item['entry_point']
        test_code = item['test']
        parts = [
            prompt,
            solution,
            '',
            test_code,
            '',
            f'check({entry_point})',
        ]
        if include_evalplus_inputs and (item.get('base_input') or item.get('plus_input')):
            inputs = list(item.get('base_input') or []) + list(item.get('plus_input') or [])
            # Cap inline literal size only if malformed; normal EvalPlus rows are compact JSON.
            parts.extend([
                '',
                'import json as _wisp_json',
                f'_wisp_inputs = _wisp_json.loads({json.dumps(json.dumps(inputs))})',
                'for _wisp_args in _wisp_inputs:',
                f'    {entry_point}(*_wisp_args)',
            ])
        return '\n'.join(parts) + '\n'

    if 'assertion' in item and 'entry_point' in item:
        prompt = item.get('prompt', '')
        solution = item.get('canonical_solution', '')
        entry_point = item['entry_point']
        assertion_code = item['assertion']
        parts = [prompt, '', solution, '', assertion_code]
        if include_evalplus_inputs and (item.get('base_input') or item.get('plus_input')):
            inputs = list(item.get('base_input') or []) + list(item.get('plus_input') or [])
            parts.extend([
                '',
                'import json as _wisp_json',
                f'_wisp_inputs = _wisp_json.loads({json.dumps(json.dumps(inputs))})',
                'for _wisp_args in _wisp_inputs:',
                f'    {entry_point}(*_wisp_args)',
            ])
        return '\n'.join(parts) + '\n'

    if 'test_list' in item:
        setup = item.get('test_setup_code', '')
        solution = item.get('code') or item.get('canonical_solution', '')
        tests = list(item.get('test_list') or []) + list(item.get('challenge_test_list') or [])
        parts = [setup, '', solution, '', *tests]
        return '\n'.join(parts) + '\n'

    raise ValueError(f'unsupported dataset schema for task {item.get("task_id")!r}')


def negative_probes(memory_mib, pids):
    """Synthetic probes that verify failure, timeout, OOM, and PID-limit verdicts."""
    oom_bytes = max(memory_mib * 2, memory_mib + 64) * 1024 * 1024
    thread_count = max(pids * 2, pids + 16)
    return [
        {
            'task_id': 'probe/wrong_answer',
            'kind': 'differential',
            'expected': 'fail',
            'script': 'assert 1 == 2, "intentional wrong answer"\n',
        },
        {
            'task_id': 'probe/syntax_error',
            'kind': 'differential',
            'expected': 'fail',
            'script': 'def broken(:\n    pass\n',
        },
        {
            'task_id': 'probe/timeout',
            'kind': 'differential',
            'expected': 'timeout',
            'script': 'while True:\n    pass\n',
        },
        {
            'task_id': 'probe/oom',
            'kind': 'sandbox_limit',
            'expected': 'oom',
            'script': (
                f'buf = bytearray({oom_bytes})\n'
                'for i in range(0, len(buf), 4096):\n'
                '    buf[i] = 1\n'
                'print(len(buf))\n'
            ),
        },
        {
            'task_id': 'probe/pids_limit',
            'kind': 'sandbox_limit',
            'expected': 'fail',
            'script': (
                'import threading, time\n'
                'threads = []\n'
                f'for _ in range({thread_count}):\n'
                '    t = threading.Thread(target=time.sleep, args=(10,))\n'
                '    t.daemon = True\n'
                '    t.start()\n'
                '    threads.append(t)\n'
                'print("unexpectedly spawned all threads")\n'
            ),
        },
    ]


def classify_host(returncode, timed_out):
    if timed_out:
        return 'timeout'
    return 'pass' if returncode == 0 else 'fail'


def classify_wisp(returncode, timed_out, wisp_report):
    if returncode == 125:
        return 'sandbox_error'
    status = (wisp_report or {}).get('status')
    if status == 'oom':
        return 'oom'
    if timed_out or status == 'timeout' or returncode == 124:
        return 'timeout'
    if returncode == 0 and (status in (None, 'exited')):
        return 'pass'
    return 'fail'


def wisp_command(binary, rootfs, parent, script_path, report_path, args):
    return [
        str(binary),
        '--rootfs', str(rootfs),
        '--cgroup-parent', str(parent),
        '--memory', f'{args.memory_mib}MiB',
        '--swap', '0',
        '--disk', f'{args.disk_mib}MiB',
        '--disk-inodes', str(args.disk_inodes),
        '--pids', str(args.pids),
        '--cpu-percent', str(args.cpu_percent),
        '--timeout-ms', str(args.timeout_ms),
        '--net', 'deny',
        '--env', 'HOME=/tmp',
        '--env', 'XDG_CACHE_HOME=/tmp',
        '--env', 'MPLCONFIGDIR=/tmp',
        '--env', 'MPLBACKEND=Agg',
        '--env', 'PYTHONDONTWRITEBYTECODE=1',
        '--workdir', '/workspace',
        '--input', f'{script_path}:/workspace/run.py',
        '--report', str(report_path),
        '--', args.python, '/workspace/run.py',
    ]


def bubblewrap_command(binary, rootfs, script_path, args):
    cmd = [
        str(binary),
        '--unshare-user', '--uid', '0', '--gid', '0',
        '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-net',
        '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
        '--clearenv',
        '--setenv', 'PATH', SANDBOX_ENV['PATH'],
        '--setenv', 'LANG', 'C',
        '--setenv', 'HOME', '/tmp',
        '--setenv', 'XDG_CACHE_HOME', '/tmp',
        '--setenv', 'MPLCONFIGDIR', '/tmp',
        '--setenv', 'MPLBACKEND', 'Agg',
        '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
        '--ro-bind', str(rootfs), '/',
        '--proc', '/proc',
        '--tmpfs', '/dev',
        '--tmpfs', '/tmp',
        '--tmpfs', '/workspace',
        '--ro-bind', str(script_path), '/workspace/run.py',
        '--chdir', '/workspace',
    ]
    for device in ('null', 'zero', 'random', 'urandom'):
        cmd += ['--dev-bind', f'/dev/{device}', f'/dev/{device}']
    cmd += ['--', args.python, '/workspace/run.py']
    return cmd


def isolate_command(binary, box_id, meta_path, args):
    timeout_s = max(0.1, args.timeout_ms / 1000)
    mem_kib = args.memory_mib * 1024
    return [
        str(binary),
        '--cg',
        f'--box-id={box_id}',
        f'--processes={args.pids}',
        f'--cg-mem={mem_kib}',
        f'--wall-time={timeout_s:.3f}',
        f'--time={timeout_s:.3f}',
        f'--meta={meta_path}',
        '--env=HOME=/tmp',
        '--env=PYTHONDONTWRITEBYTECODE=1',
        '--run', '--', args.host_python, '/box/run.py',
    ]


def parse_isolate_meta(text):
    meta = {}
    for line in text.splitlines():
        if ':' in line:
            key, value = line.split(':', 1)
            meta[key.strip()] = value.strip()
    return meta


def classify_isolate(returncode, timed_out, meta):
    if timed_out or meta.get('status') == 'TO':
        return 'timeout'
    if meta.get('cg-oom-killed') == '1':
        return 'oom'
    if meta.get('status') == 'XX':
        return 'sandbox_error'
    if returncode == 0 and 'status' not in meta:
        return 'pass'
    return 'fail'


@contextmanager
def competitor_group(parent, args):
    path = parent / f'wisp-he-bwrap-{os.getpid()}-{uuid.uuid4().hex}'
    path.mkdir()
    try:
        limits = {
            'memory.max': str(args.memory_mib * 1024 * 1024),
            'memory.swap.max': '0',
            'memory.oom.group': '1',
            'pids.max': str(args.pids),
            'cpu.max': f'{args.cpu_percent * 1000} 100000',
        }
        for name, value in limits.items():
            (path / name).write_text(value)
            if (path / name).read_text().split() != value.split():
                raise RuntimeError(f'{name} readback differs from requested value')
        yield path
    finally:
        try:
            if 'populated 1' in (path / 'cgroup.events').read_text():
                (path / 'cgroup.kill').write_text('1')
                deadline = time.monotonic() + 3
                while 'populated 1' in (path / 'cgroup.events').read_text():
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f'cannot confirm competitor cgroup is empty: {path}')
                    time.sleep(0.005)
        finally:
            try:
                path.rmdir()
            except OSError:
                pass


def run_bubblewrap(script_path, rootfs, parent, args):
    command = bubblewrap_command(args.bubblewrap, rootfs, script_path, args)
    started = time.perf_counter_ns()
    timed_out = False
    returncode = None
    stderr = ''
    oom_killed = False
    try:
        with competitor_group(parent, args) as group:
            descriptor = os.open(group / 'cgroup.procs', os.O_WRONLY)
            def join():
                if os.write(descriptor, b'0') != 1:
                    raise OSError('short cgroup assignment write')
                os.close(descriptor)
            try:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=SANDBOX_ENV,
                    preexec_fn=join,
                    pass_fds=(descriptor,),
                    start_new_session=True,
                )
            finally:
                os.close(descriptor)
            try:
                _, stderr_out = process.communicate(timeout=args.timeout_ms / 1000)
                returncode = process.returncode
                stderr = (stderr_out or '')[:4096]
            except subprocess.TimeoutExpired:
                timed_out = True
                (group / 'cgroup.kill').write_text('1')
                _, stderr_out = process.communicate(timeout=3)
                stderr = (stderr_out or '')[:4096]
            try:
                events = (group / 'memory.events').read_text()
                for line in events.splitlines():
                    if line.startswith('oom_kill ') and int(line.split()[1]) > 0:
                        oom_killed = True
            except OSError:
                pass
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        return {'verdict': 'sandbox_error', 'returncode': None, 'timed_out': False,
                'elapsed_ms': elapsed_ms, 'stderr': f'{type(error).__name__}: {error}'}
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    if oom_killed:
        verdict = 'oom'
    elif timed_out:
        verdict = 'timeout'
    elif returncode == 0:
        verdict = 'pass'
    else:
        verdict = 'fail'
    return {
        'verdict': verdict,
        'returncode': returncode,
        'timed_out': timed_out,
        'elapsed_ms': elapsed_ms,
        'stderr': stderr,
    }


def run_isolate(script_path, meta_path, box_id, args):
    started = time.perf_counter_ns()
    timed_out = False
    returncode = None
    stderr = ''
    meta = {}
    try:
        init = subprocess.run(
            [str(args.isolate), '--cg', f'--box-id={box_id}', '--init'],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=HOST_ENV, timeout=10,
        )
        if init.returncode != 0:
            raise RuntimeError(f'isolate --init failed: {init.stderr.strip()}')
        box_dir = Path(init.stdout.strip()) / 'box'
        shutil.copyfile(script_path, box_dir / 'run.py')
        try:
            run = subprocess.run(
                isolate_command(args.isolate, box_id, meta_path, args),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=HOST_ENV, timeout=args.timeout_ms / 1000 + 5,
            )
            returncode = run.returncode
            stderr = (run.stderr or '')[:4096]
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            subprocess.run(
                [str(args.isolate), '--cg', f'--box-id={box_id}', '--cleanup'],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=HOST_ENV, timeout=10, check=False,
            )
        if meta_path.is_file():
            meta = parse_isolate_meta(meta_path.read_text())
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        return {'verdict': 'sandbox_error', 'returncode': None, 'timed_out': False,
                'elapsed_ms': elapsed_ms, 'stderr': f'{type(error).__name__}: {error}'}
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    return {
        'verdict': classify_isolate(returncode, timed_out, meta),
        'returncode': returncode,
        'timed_out': timed_out,
        'elapsed_ms': elapsed_ms,
        'stderr': stderr,
    }


def _throughput_worker(runtime, task_id, script_path, artifact_path, box_id, rootfs, parent, args):
    """Single-threaded worker entry point for ProcessPoolExecutor."""
    if runtime == 'wisp':
        command = wisp_command(args.wisp, rootfs, parent, script_path, artifact_path, args)
        started = time.perf_counter_ns()
        timed_out = False
        returncode = None
        stderr = ''
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=SANDBOX_ENV,
        )
        child_pid = process.pid
        try:
            _, stderr_out = process.communicate(timeout=args.timeout_ms / 1000 + 5)
            returncode = process.returncode
            stderr = (stderr_out or '')[:4096]
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            _, stderr_out = process.communicate(timeout=3)
            stderr = (stderr_out or '')[:4096]
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        wisp_report = None
        try:
            if artifact_path.is_file():
                wisp_report = json.loads(artifact_path.read_text())
        except (OSError, ValueError):
            wisp_report = None
        row = {
            'task_id': task_id,
            'child_pid': child_pid,
            'verdict': classify_wisp(returncode, timed_out, wisp_report),
            'returncode': returncode,
            'timed_out': timed_out,
            'elapsed_ms': elapsed_ms,
            'stderr': stderr,
        }
        return row
    if runtime == 'bubblewrap':
        row = run_bubblewrap(script_path, rootfs, parent, args)
        row['task_id'] = task_id
        return row
    if runtime == 'isolate':
        row = run_isolate(script_path, artifact_path, box_id, args)
        row['task_id'] = task_id
        return row
    raise ValueError(f'unknown runtime: {runtime}')


class ResourceTracker:
    """Thread-safe tracker for Wisp child PIDs and post-phase leak verification."""
    def __init__(self, parent):
        self.parent = parent
        self._lock = threading.Lock()
        self._pids = set()
        self._active = set()
        self._groups_before = set(parent.iterdir())
        self._storage_before = set(Path('/tmp').glob('wisp-[0-9]*'))

    def register(self, process):
        with self._lock:
            self._pids.add(process.pid)
            self._active.add(process)

    def unregister(self, process):
        with self._lock:
            self._active.discard(process)

    def _owned(self, path):
        match = re.fullmatch(r'wisp-(\d+)-(\d+)', path.name)
        if not match:
            return False
        with self._lock:
            return int(match[1]) in self._pids

    def leftovers(self):
        groups = [p for p in self.parent.iterdir() if p not in self._groups_before and self._owned(p)]
        storage = [p for p in Path('/tmp').glob('wisp-[0-9]*')
                   if p not in self._storage_before and self._owned(p)]
        return groups, storage

    def recover(self):
        with self._lock:
            active = list(self._active)
        for proc in active:
            if proc.poll() is None:
                proc.kill()
        groups, storage = self.leftovers()
        for group in groups:
            try:
                (group / 'cgroup.kill').write_text('1')
            except FileNotFoundError:
                pass
        for proc in active:
            try:
                proc.wait(timeout=3)
            except subprocess.SubprocessError:
                pass
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            populated = False
            for group in groups:
                try:
                    if 'populated 1' in (group / 'cgroup.events').read_text():
                        populated = True
                except FileNotFoundError:
                    pass
            if not populated:
                break
            time.sleep(0.01)
        for group in groups:
            try:
                group.rmdir()
            except OSError:
                pass
        for path in storage:
            if path.exists() and path.stat().st_uid == os.getuid():
                remove_storage(path)


def run_host(script_path, args):
    started = time.perf_counter_ns()
    timed_out = False
    returncode = None
    stderr = ''
    try:
        result = subprocess.run(
            [args.host_python, str(script_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**HOST_ENV, 'PYTHONDONTWRITEBYTECODE': '1'},
            timeout=args.timeout_ms / 1000,
        )
        returncode = result.returncode
        stderr = result.stderr[:4096]
    except subprocess.TimeoutExpired as error:
        timed_out = True
        stderr = (error.stderr or '')[:4096] if isinstance(error.stderr, str) else ''
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    return {
        'verdict': classify_host(returncode, timed_out),
        'returncode': returncode,
        'timed_out': timed_out,
        'elapsed_ms': elapsed_ms,
        'stderr': stderr,
    }


def run_wisp(script_path, report_path, rootfs, parent, args, tracker):
    command = wisp_command(args.wisp, rootfs, parent, script_path, report_path, args)
    started = time.perf_counter_ns()
    timed_out = False
    returncode = None
    stderr = ''
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=SANDBOX_ENV,
    )
    tracker.register(process)
    try:
        _, stderr_out = process.communicate(timeout=args.timeout_ms / 1000 + 5)
        returncode = process.returncode
        stderr = stderr_out[:4096]
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        _, stderr_out = process.communicate(timeout=3)
        stderr = (stderr_out or '')[:4096]
    finally:
        tracker.unregister(process)
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    wisp_report = None
    try:
        if report_path.is_file():
            wisp_report = json.loads(report_path.read_text())
    except (OSError, ValueError):
        wisp_report = None
    verdict = classify_wisp(returncode, timed_out, wisp_report)
    row = {
        'verdict': verdict,
        'returncode': returncode,
        'timed_out': timed_out,
        'elapsed_ms': elapsed_ms,
        'wisp_status': (wisp_report or {}).get('status'),
        'wisp_wall_ms': (wisp_report or {}).get('wall_ms'),
        'stderr': stderr,
    }
    return row


def summarize_latencies(rows):
    latencies = sorted(row['elapsed_ms'] for row in rows if row['verdict'] != 'sandbox_error')
    verdicts = {name: sum(1 for row in rows if row['verdict'] == name) for name in VERDICT_ORDER}
    summary = {'attempted': len(rows), 'verdicts': verdicts}
    if latencies:
        for percent in (50, 95, 99):
            summary[f'p{percent}_ms'] = latencies[math.ceil(percent / 100 * len(latencies)) - 1]
        summary['mean_ms'] = sum(latencies) / len(latencies)
    return summary


def validate(args):
    if sys.platform != 'linux' or os.getuid() == 0:
        raise RuntimeError('run as an unprivileged Linux user')
    args.rootfs = args.rootfs.resolve(strict=True)
    args.dataset = args.dataset.resolve(strict=True)
    args.report = args.report.resolve()
    if args.rootfs == Path('/') or args.report.is_relative_to(args.rootfs):
        raise RuntimeError('rootfs must not be /; report must be outside the source rootfs')
    if args.report.suffix != '.json':
        raise RuntimeError('--report must name a .json file')
    for name in ('proc', 'dev', 'tmp', 'bin', 'etc'):
        path = args.rootfs / name
        if not path.is_dir() or path.is_symlink():
            raise RuntimeError(f'rootfs requires a real /{name} directory')
    py_path = args.rootfs / args.python.lstrip('/')
    if not (py_path.is_file() or py_path.is_symlink()):
        raise RuntimeError(f'rootfs does not contain {args.python}')
    if args.wisp is not None:
        args.wisp = args.wisp.resolve(strict=True)
    for name, exe in (('bubblewrap', 'bwrap'), ('isolate', 'isolate')):
        value = getattr(args, name)
        if value is not None:
            setattr(args, name, value.resolve())
        else:
            found = shutil.which(exe)
            setattr(args, name, Path(found).resolve() if found else None)
    if args.cgroup_parent is not None:
        args.cgroup_parent = args.cgroup_parent.resolve(strict=True)


def runtime_policies():
    return {
        'wisp': 'Rootless user/PID/mount/IPC/UTS/net namespaces, bounded tmpfs overlay, '
                'native per-run cgroup v2 (supervisor outside cgroup), zero capabilities, '
                'no_new_privs, seccomp denylist, Landlock ABI >= 5.',
        'bubblewrap': 'Rootless namespaces + --cap-drop ALL, read-only rootfs bind + tmpfs '
                      '/tmp and /workspace, harness-managed cgroup v2 per run (includes bwrap '
                      'setup); no custom seccomp or Landlock.',
        'isolate': 'IOI contest sandbox (--cg mode, requires setuid-root installation); uses '
                   'host Python inside isolate box with cgroup memory/process/wall-time limits; '
                   'not rootless and does not use the custom Alpine rootfs.',
    }


def delegated_parent(unit):
    relative = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
                    if line.startswith('0::'))
    parent = (Path('/sys/fs/cgroup') / relative.lstrip('/')).resolve(strict=True)
    if not unit or not unit.startswith(f'wisp-humaneval-{os.getuid()}-') or parent.name != unit:
        raise RuntimeError('only the newly created benchmark service may configure delegation')
    manager = parent / 'manager'
    manager.mkdir()
    (manager / 'cgroup.procs').write_text(str(os.getpid()))
    (parent / 'cgroup.subtree_control').write_text('+cpu +memory +pids')
    return parent


def check_parent(parent):
    if not parent.is_relative_to('/sys/fs/cgroup') or parent == Path('/sys/fs/cgroup'):
        raise RuntimeError('requires a delegated subtree under /sys/fs/cgroup')
    controllers = (parent / 'cgroup.subtree_control').read_text().split()
    if not {'cpu', 'memory', 'pids'}.issubset(controllers):
        raise RuntimeError('delegated parent must enable cpu, memory, and pids')


def host_metadata():
    return {
        'kernel': platform.release(),
        'architecture': platform.machine(),
        'logical_cpus': os.cpu_count(),
        'virtualization': capture(['systemd-detect-virt']),
        'git_revision': capture(['git', '-C', str(REPO), 'rev-parse', 'HEAD']),
        'python': sys.version,
    }


def run_benchmark(args, report):
    parent = delegated_parent(args.unit_name) if args.delegated_stage else args.cgroup_parent
    check_parent(parent)
    report['cgroup_parent'] = str(parent)
    report['host'] = host_metadata()
    report['policies'] = runtime_policies()
    problems = load_dataset(args.dataset, limit=args.limit)
    report['dataset'] = {
        'path': str(args.dataset),
        'sha256': sha256(args.dataset),
        'problem_count': len(problems),
    }

    with tempfile.TemporaryDirectory(prefix='wisp-humaneval-') as temporary:
        temp_root = Path(temporary)
        rootfs = temp_root / 'rootfs'
        shutil.copytree(args.rootfs, rootfs, symlinks=True)
        for name in ('tmp', 'workspace'):
            path = rootfs / name
            if path.is_symlink():
                raise RuntimeError(f'fixture /{name} must not be a symlink')
            path.mkdir(exist_ok=True)

        scripts_dir = temp_root / 'scripts'
        scripts_dir.mkdir()
        prepared = []
        for idx, item in enumerate(problems):
            script_path = scripts_dir / f'problem_{idx:04d}.py'
            script_path.write_text(
                build_problem_script(item, include_evalplus_inputs=not args.no_evalplus_inputs),
                encoding='utf-8',
            )
            prepared.append({'task_id': str(item['task_id']), 'script_path': script_path})

        tracker = ResourceTracker(parent)
        try:
            if not args.skip_correctness:
                print(f'Running correctness check ({args.baseline} vs wisp) on {len(prepared)} dataset problems...',
                      flush=True)
                mismatches = []
                sandbox_errors = 0
                matched = 0
                both_pass = 0
                both_fail = 0
                total = 0
                reports_dir = temp_root / 'correctness_reports'
                reports_dir.mkdir()

                for idx, entry in enumerate(prepared):
                    total += 1
                    if args.baseline == 'bubblewrap':
                        base_res = run_bubblewrap(entry['script_path'], rootfs, parent, args)
                    else:
                        base_res = run_host(entry['script_path'], args)
                    wisp_res = run_wisp(entry['script_path'], reports_dir / f'p_{idx:04d}.json',
                                        rootfs, parent, args, tracker)
                    if wisp_res['verdict'] == 'sandbox_error':
                        sandbox_errors += 1
                    if base_res['verdict'] == wisp_res['verdict']:
                        matched += 1
                        if wisp_res['verdict'] == 'pass':
                            both_pass += 1
                        else:
                            both_fail += 1
                    else:
                        mismatches.append({
                            'task_id': entry['task_id'],
                            'baseline_verdict': base_res['verdict'],
                            'wisp_verdict': wisp_res['verdict'],
                            'wisp_returncode': wisp_res['returncode'],
                            'baseline_stderr': base_res['stderr'][:512],
                            'wisp_stderr': wisp_res['stderr'][:512],
                        })

                probe_results = []
                if not args.no_negative_probes:
                    probes_dir = temp_root / 'probes'
                    probes_dir.mkdir()
                    for idx, probe in enumerate(negative_probes(args.memory_mib, args.pids)):
                        total += 1
                        script_path = probes_dir / f'probe_{idx:02d}.py'
                        script_path.write_text(probe['script'], encoding='utf-8')
                        wisp_res = run_wisp(script_path, reports_dir / f'probe_{idx:02d}.json',
                                            rootfs, parent, args, tracker)
                        if wisp_res['verdict'] == 'sandbox_error':
                            sandbox_errors += 1
                        if probe['kind'] == 'differential':
                            host_res = run_host(script_path, args)
                            expected = host_res['verdict']
                        else:
                            expected = probe['expected']
                        ok = wisp_res['verdict'] == expected
                        if ok:
                            matched += 1
                        else:
                            mismatches.append({
                                'task_id': probe['task_id'],
                                'expected_verdict': expected,
                                'wisp_verdict': wisp_res['verdict'],
                                'wisp_returncode': wisp_res['returncode'],
                                'wisp_stderr': wisp_res['stderr'],
                            })
                        probe_results.append({
                            'task_id': probe['task_id'],
                            'expected': expected,
                            'wisp_verdict': wisp_res['verdict'],
                            'matched': ok,
                        })

                groups, storage = tracker.leftovers()
                report['correctness'] = {
                    'baseline': args.baseline,
                    'total': total,
                    'matched': matched,
                    'both_pass': both_pass,
                    'both_fail': both_fail,
                    'mismatches': mismatches,
                    'sandbox_errors': sandbox_errors,
                    'probes': probe_results,
                    'leftover_cgroups': len(groups),
                    'leftover_tmp': len(storage),
                    'status': 'pass' if not mismatches and sandbox_errors == 0 and not groups and not storage else 'fail',
                }
                write_report(args.report, report)

            if not args.skip_throughput:
                report['throughput_by_runtime'] = {}
                for runtime in args.runtime:
                    binary = getattr(args, runtime)
                    if binary is None or not binary.is_file() or not os.access(binary, os.X_OK):
                        print(f'{runtime}: missing executable ({binary or runtime}); skipping', flush=True)
                        report['throughput_by_runtime'][runtime] = {
                            'status': 'missing',
                            'error': f'executable not found: {binary or runtime}',
                        }
                        continue
                    rt_results = {}
                    for workers in args.concurrency:
                        print(f'Running throughput [{runtime}] at concurrency={workers} ({len(prepared)} problems)...',
                              flush=True)
                        phase_dir = temp_root / f'throughput_{runtime}_{workers}'
                        phase_dir.mkdir()
                        groups_before = set(parent.iterdir())
                        storage_before = set(Path('/tmp').glob('wisp-[0-9]*'))
                        rows = []
                        wall_start = time.perf_counter()
                        with ProcessPoolExecutor(max_workers=workers) as pool:
                            futures = [
                                pool.submit(
                                    _throughput_worker,
                                    runtime,
                                    entry['task_id'],
                                    entry['script_path'],
                                    phase_dir / f'p_{idx:04d}.meta',
                                    args.isolate_box_base + (idx % workers),
                                    rootfs,
                                    parent,
                                    args,
                                )
                                for idx, entry in enumerate(prepared)
                            ]
                            for future in as_completed(futures):
                                rows.append(future.result())
                        wall_s = time.perf_counter() - wall_start
                        new_groups = [p for p in parent.iterdir() if p not in groups_before]
                        child_pids = {r['child_pid'] for r in rows if 'child_pid' in r}
                        new_storage = [
                            p for p in Path('/tmp').glob('wisp-[0-9]*')
                            if p not in storage_before
                            and (m := re.fullmatch(r'wisp-(\d+)-(\d+)', p.name))
                            and int(m[1]) in child_pids
                        ]
                        summary = summarize_latencies(rows)
                        summary.update({
                            'runtime': runtime,
                            'concurrency': workers,
                            'wall_s': wall_s,
                            'solutions_per_sec': len(rows) / wall_s if wall_s > 0 else 0.0,
                            'leftover_cgroups': len(new_groups),
                            'leftover_tmp': len(new_storage),
                        })
                        rt_results[str(workers)] = summary
                        report['throughput_by_runtime'][runtime] = rt_results
                        if runtime == 'wisp':
                            report['throughput'] = rt_results
                        write_report(args.report, report)
        finally:
            tracker.recover()

    correctness_ok = args.skip_correctness or report.get('correctness', {}).get('status') == 'pass'
    throughput_ok = args.skip_throughput or all(
        isinstance(rt_map, dict) and rt_map.get('status') != 'missing' and all(
            entry['verdicts']['sandbox_error'] == 0
            and entry['leftover_cgroups'] == 0
            and entry['leftover_tmp'] == 0
            for entry in rt_map.values()
        )
        for rt_map in report.get('throughput_by_runtime', {}).values()
    )
    report['status'] = 'pass' if correctness_ok and throughput_ok else 'fail'


def print_summary(report):
    if 'correctness' in report:
        c = report['correctness']
        pct = (100.0 * c['matched'] / c['total']) if c['total'] else 0.0
        print(f'\nCorrectness ({c["total"]} total):')
        print(f'  verdict_match:  {c["matched"]} / {c["total"]} ({pct:.1f}%)')
        print(f'  sandbox_errors: {c["sandbox_errors"]}')
        print(f'  leftovers:      cgroups={c["leftover_cgroups"]}, tmp={c["leftover_tmp"]}')
        for m in c['mismatches'][:10]:
            print(f'  MISMATCH {m["task_id"]}: {m}')
    if 'throughput_by_runtime' in report:
        print('\nThroughput comparison:')
        print('Runtime      Conc   Sol/s    p50 ms   p95 ms   p99 ms   Pass         Leftovers')
        for runtime, rt_map in report['throughput_by_runtime'].items():
            if isinstance(rt_map, dict) and rt_map.get('status') == 'missing':
                print(f'{runtime:12}    -   missing ({rt_map.get("error", "")})')
                continue
            for workers, stats in rt_map.items():
                p50 = f'{stats["p50_ms"]:7.1f}' if 'p50_ms' in stats else '      -'
                p95 = f'{stats["p95_ms"]:7.1f}' if 'p95_ms' in stats else '      -'
                p99 = f'{stats["p99_ms"]:7.1f}' if 'p99_ms' in stats else '      -'
                passed = f'{stats["verdicts"]["pass"]}/{stats["attempted"]}'
                leftovers = f'{stats["leftover_cgroups"]}/{stats["leftover_tmp"]}'
                print(f'{runtime:12} {int(workers):4d}  {stats["solutions_per_sec"]:6.1f}  '
                      f'{p50}  {p95}  {p99}   {passed:<12} {leftovers}')


def delegate(args):
    unit = f'wisp-humaneval-{os.getuid()}-{uuid.uuid4().hex}.service'
    budget = max(600, math.ceil((args.timeout_ms / 1000 + 2) * 500))
    command = [
        'systemd-run', '--user', '--wait', '--pipe', '--collect', '--unit', unit,
        '-p', 'Delegate=cpu memory pids', '-p', f'RuntimeMaxSec={budget}',
        '-p', 'TimeoutStopSec=5', '-p', 'KillMode=control-group', '--',
        sys.executable, '-u', str(Path(__file__).resolve()),
        '--delegated-stage', '--unit-name', unit,
        '--rootfs', str(args.rootfs), '--dataset', str(args.dataset),
        '--python', args.python, '--host-python', args.host_python,
        '--baseline', args.baseline,
        '--report', str(args.report), '--build-profile', args.build_profile,
        '--run-id', args.run_id,
    ]
    for option in ('memory_mib', 'disk_mib', 'disk_inodes', 'pids', 'cpu_percent', 'timeout_ms',
                   'isolate_box_base'):
        command += ['--' + option.replace('_', '-'), str(getattr(args, option))]
    for runtime in args.runtime:
        command += ['--runtime', runtime]
    for value in args.concurrency:
        command += ['--concurrency', str(value)]
    if args.limit is not None:
        command += ['--limit', str(args.limit)]
    for name in RUNTIMES:
        if getattr(args, name) is not None:
            command += ['--' + name, str(getattr(args, name))]
    for flag in ('skip_correctness', 'skip_throughput', 'no_negative_probes', 'no_evalplus_inputs'):
        if getattr(args, flag):
            command.append('--' + flag.replace('_', '-'))
    try:
        result = subprocess.run(command, timeout=budget + 15)
        data = current_report(args.report, args.run_id)
        if data is None:
            raise RuntimeError('benchmark service did not write a report; check user systemd delegation')
        if data['status'] == 'running':
            data.update(status='fail', error=f'benchmark service exited before completion: {result.returncode}')
            write_report(args.report, data)
        return 0 if result.returncode == 0 and data['status'] == 'pass' else 1
    except BaseException:
        subprocess.run(['systemctl', '--user', 'stop', unit], timeout=10, check=False)
        raise


def main(argv=None):
    args = arguments(argv)
    args.run_id = args.run_id or uuid.uuid4().hex
    report = {
        'schema': 1,
        'run_id': args.run_id,
        'status': 'running',
        'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'configuration': {
            'runtimes': args.runtime,
            'python': args.python,
            'concurrency': args.concurrency,
            'limit': args.limit,
            'memory_mib': args.memory_mib,
            'disk_mib': args.disk_mib,
            'disk_inodes': args.disk_inodes,
            'pids': args.pids,
            'cpu_percent': args.cpu_percent,
            'timeout_ms': args.timeout_ms,
        },
    }
    safe_report = (
        args.report.resolve().suffix == '.json'
        and not args.report.resolve().is_relative_to(args.rootfs.resolve())
    )
    try:
        validate(args)
        with tempfile.TemporaryDirectory(prefix='wisp-humaneval-build-') as temporary:
            if ('wisp' in args.runtime or not args.skip_correctness) and args.wisp is None:
                print('Building Wisp in release mode (offline, outside timing)...', flush=True)
                target = Path(temporary) / 'target'
                subprocess.run(
                    ['cargo', 'build', '--offline', '--release',
                     '--manifest-path', str(REPO / 'Cargo.toml'),
                     '--target-dir', str(target)],
                    check=True,
                    timeout=120,
                )
                args.wisp = target / 'release/wisp'
                args.build_profile = 'release'
            if args.cgroup_parent is None and not args.delegated_stage:
                return delegate(args)
            run_benchmark(args, report)
        print_summary(report)
        write_report(args.report, report)
        print(f'\nHumanEval+ harness {report["status"]}; report: {args.report}', flush=True)
        return 0 if report['status'] == 'pass' else 1
    except BaseException as error:
        saved = current_report(args.report.resolve(), args.run_id) if safe_report else None
        if saved is not None:
            report = saved
        report.update(status='fail', error=f'{type(error).__name__}: {error}')
        if safe_report:
            write_report(args.report.resolve(), report)
        print(f'HumanEval+ harness failed: {report["error"]}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    def cancel(number, frame):
        for interrupted in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(interrupted, signal.SIG_IGN)
        raise KeyboardInterrupt(f'harness interrupted by signal {number}')
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, cancel)
    raise SystemExit(main())
