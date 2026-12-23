#!/usr/bin/env python3
"""Differential correctness and concurrent throughput harness for CodeContests in Wisp."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import hashlib
import json
import math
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
sys.path.insert(0, str(HERE))
from humaneval_plus import (
    HOST_ENV,
    ResourceTracker,
    SANDBOX_ENV,
    capture,
    check_parent,
    competitor_group,
    current_report,
    host_metadata,
    positive,
    sha256,
    write_report,
)

LANG_CODES = {'cpp': 2, 'python3': 3}
VERDICTS = (
    'accepted',
    'wrong_answer',
    'timeout',
    'oom',
    'runtime_error',
    'compile_error',
    'sandbox_error',
)
DEFAULT_CONCURRENCIES = (1, 8, 32)


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rootfs', required=True, type=Path,
                        help='trusted unpacked Linux rootfs with python3 (and g++ if --lang cpp)')
    parser.add_argument('--dataset', required=True, type=Path,
                        help='local CodeContests .jsonl or .jsonl.gz file')
    parser.add_argument('--lang', action='append', choices=sorted(LANG_CODES),
                        help='languages to grade (repeatable; default: python3)')
    parser.add_argument('--python', default='/usr/bin/python3',
                        help='python3 binary path inside the sandbox rootfs')
    parser.add_argument('--gxx', default='/usr/bin/g++',
                        help='g++ binary path inside the sandbox rootfs (used when --lang cpp)')
    parser.add_argument('--host-python', default=sys.executable)
    parser.add_argument('--host-gxx', default='g++')
    parser.add_argument('--baseline', choices=('host', 'bubblewrap'), default='host',
                        help='differential baseline (use bubblewrap when compiler is only in rootfs)')
    parser.add_argument('--bubblewrap', type=Path, help='default: bwrap on PATH')
    parser.add_argument('--max-correct', type=int, default=1,
                        help='max correct solutions sampled per problem/language (default: 1)')
    parser.add_argument('--max-incorrect', type=int, default=1,
                        help='max incorrect solutions sampled per problem/language (default: 1)')
    parser.add_argument('--max-tests', type=positive, default=5,
                        help='max test cases evaluated per submission (default: 5)')
    parser.add_argument('--limit', type=positive, help='cap number of problems loaded')
    parser.add_argument('--concurrency', action='append', type=positive,
                        help='throughput concurrency levels (default: 1, 8, 32)')
    parser.add_argument('--skip-correctness', action='store_true')
    parser.add_argument('--skip-throughput', action='store_true')
    parser.add_argument('--min-timeout-ms', type=positive, default=1000)
    parser.add_argument('--max-timeout-ms', type=positive, default=5000)
    parser.add_argument('--min-memory-mib', type=positive, default=64)
    parser.add_argument('--max-memory-mib', type=positive, default=512)
    parser.add_argument('--disk-mib', type=positive, default=64)
    parser.add_argument('--disk-inodes', type=positive, default=4096)
    parser.add_argument('--pids', type=positive, default=32)
    parser.add_argument('--cpu-percent', type=positive, default=100)
    parser.add_argument('--wisp', type=Path)
    parser.add_argument('--cgroup-parent', type=Path)
    parser.add_argument('--report', type=Path, default=HERE / 'results' / 'code_contests.json')
    parser.add_argument('--delegated-stage', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--unit-name', help=argparse.SUPPRESS)
    parser.add_argument('--build-profile', default='external/unknown', help=argparse.SUPPRESS)
    parser.add_argument('--run-id', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.skip_correctness and args.skip_throughput:
        parser.error('cannot set both --skip-correctness and --skip-throughput')
    if args.max_correct < 0 or args.max_incorrect < 0 or (args.max_correct + args.max_incorrect) == 0:
        parser.error('max-correct and max-incorrect must be nonnegative with sum > 0')
    if args.min_timeout_ms > args.max_timeout_ms or args.min_memory_mib > args.max_memory_mib:
        parser.error('min limits must not exceed max limits')
    args.lang = list(dict.fromkeys(args.lang or ['python3']))
    args.concurrency = list(dict.fromkeys(args.concurrency or DEFAULT_CONCURRENCIES))
    return args


def load_problems(path, limit=None):
    opener = gzip.open if path.suffix == '.gz' else open
    problems = []
    with opener(path, 'rt', encoding='utf-8') as stream:
        for line_no, raw in enumerate(stream, 1):
            line = raw.strip()
            if not line:
                continue
            item = json.loads(line)
            if 'name' not in item:
                raise ValueError(f'{path}:{line_no}: missing problem name')
            problems.append(item)
            if limit is not None and len(problems) >= limit:
                break
    if not problems:
        raise ValueError(f'dataset contains no problems: {path}')
    return problems


def extract_tests(problem, max_tests):
    cases = []
    for key in ('public_tests', 'private_tests', 'generated_tests'):
        bucket = problem.get(key) or {}
        inputs = bucket.get('input') or []
        outputs = bucket.get('output') or []
        for stdin_text, expected in zip(inputs, outputs):
            cases.append((stdin_text, expected))
            if len(cases) >= max_tests:
                return cases
    return cases


def problem_limits(problem, args):
    tl = problem.get('time_limit') or {}
    raw_ms = int(tl.get('seconds', 2) or 2) * 1000 + int(tl.get('nanos', 0) or 0) // 1_000_000
    if raw_ms <= 0:
        raw_ms = 2000
    timeout_ms = max(args.min_timeout_ms, min(args.max_timeout_ms, raw_ms))

    raw_mem = int(problem.get('memory_limit_bytes', 0) or 0)
    raw_mib = math.ceil(raw_mem / (1024 * 1024)) if raw_mem > 0 else 256
    memory_mib = max(args.min_memory_mib, min(args.max_memory_mib, raw_mib))
    return timeout_ms, memory_mib


def extract_submissions(problems, args):
    submissions = []
    for p_idx, problem in enumerate(problems):
        tests = extract_tests(problem, args.max_tests)
        if not tests:
            continue
        timeout_ms, memory_mib = problem_limits(problem, args)
        for label, key, cap in (
            ('correct', 'solutions', args.max_correct),
            ('incorrect', 'incorrect_solutions', args.max_incorrect),
        ):
            if cap <= 0:
                continue
            bucket = problem.get(key) or {}
            langs = bucket.get('language') or []
            codes = bucket.get('solution') or []
            for lang_name in args.lang:
                code_num = LANG_CODES[lang_name]
                taken = 0
                for s_idx, (lang, code) in enumerate(zip(langs, codes)):
                    if lang != code_num or not code or not code.strip():
                        continue
                    submissions.append({
                        'id': f'{problem["name"]}#{lang_name}#{label}#{taken}',
                        'problem_index': p_idx,
                        'problem_name': problem['name'],
                        'lang': lang_name,
                        'expected_label': label,
                        'code': code,
                        'tests': tests,
                        'timeout_ms': timeout_ms,
                        'memory_mib': memory_mib,
                    })
                    taken += 1
                    if taken >= cap:
                        break
    return submissions


def normalize_output(text):
    lines = [line.rstrip() for line in text.replace('\r\n', '\n').split('\n')]
    while lines and lines[-1] == '':
        lines.pop()
    return '\n'.join(lines)


def classify_case_wisp(returncode, timed_out, wisp_report, stdout, expected):
    if returncode == 125:
        return 'sandbox_error'
    status = (wisp_report or {}).get('status')
    if status == 'oom':
        return 'oom'
    if timed_out or status == 'timeout' or returncode == 124:
        return 'timeout'
    if returncode != 0:
        return 'runtime_error'
    return 'accepted' if normalize_output(stdout) == normalize_output(expected) else 'wrong_answer'


def classify_case_host(returncode, timed_out, stdout, expected):
    if timed_out:
        return 'timeout'
    if returncode != 0:
        return 'runtime_error'
    return 'accepted' if normalize_output(stdout) == normalize_output(expected) else 'wrong_answer'


def wisp_exec_command(binary, rootfs, parent, source_host, source_sandbox, report_path,
                      memory_mib, timeout_ms, args, cmd):
    return [
        str(binary),
        '--rootfs', str(rootfs),
        '--cgroup-parent', str(parent),
        '--memory', f'{memory_mib}MiB',
        '--swap', '0',
        '--disk', f'{args.disk_mib}MiB',
        '--disk-inodes', str(args.disk_inodes),
        '--pids', str(args.pids),
        '--cpu-percent', str(args.cpu_percent),
        '--timeout-ms', str(timeout_ms),
        '--net', 'deny',
        '--env', 'HOME=/tmp',
        '--env', 'PYTHONDONTWRITEBYTECODE=1',
        '--input', f'{source_host}:{source_sandbox}',
        '--report', str(report_path),
        '--', *cmd,
    ]


def grade_submission_host(sub, work_dir, args):
    started = time.perf_counter_ns()
    if sub['lang'] == 'python3':
        src = work_dir / 'solution.py'
        src.write_text(sub['code'], encoding='utf-8')
        run_cmd = [args.host_python, str(src)]
    else:
        src = work_dir / 'solution.cpp'
        bin_path = work_dir / 'solution'
        src.write_text(sub['code'], encoding='utf-8')
        comp = subprocess.run(
            [args.host_gxx, '-O2', '-std=gnu++17', str(src), '-o', str(bin_path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=HOST_ENV, timeout=15,
        )
        if comp.returncode != 0:
            return {
                'verdict': 'compile_error',
                'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
                'stderr': comp.stderr[:2048],
            }
        run_cmd = [str(bin_path)]

    verdict = 'accepted'
    last_stderr = ''
    for stdin_text, expected in sub['tests']:
        timed_out = False
        returncode = None
        stdout = ''
        try:
            res = subprocess.run(
                run_cmd,
                input=stdin_text,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={**HOST_ENV, 'PYTHONDONTWRITEBYTECODE': '1'},
                timeout=sub['timeout_ms'] / 1000,
            )
            returncode = res.returncode
            stdout = res.stdout
            last_stderr = res.stderr[:2048]
        except subprocess.TimeoutExpired:
            timed_out = True
        verdict = classify_case_host(returncode, timed_out, stdout, expected)
        if verdict != 'accepted':
            break
    return {
        'verdict': verdict,
        'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
        'stderr': last_stderr,
    }


def _bwrap_cmd(bwrap, rootfs, bind_host, bind_sandbox, cmd, extra_binds=()):
    result = [
        str(bwrap),
        '--unshare-user', '--uid', '0', '--gid', '0',
        '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-net',
        '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
        '--clearenv',
        '--setenv', 'PATH', SANDBOX_ENV['PATH'],
        '--setenv', 'LANG', 'C',
        '--setenv', 'HOME', '/tmp',
        '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
        '--ro-bind', str(rootfs), '/',
        '--proc', '/proc',
        '--tmpfs', '/dev',
        '--tmpfs', '/tmp',
        '--tmpfs', '/workspace',
        '--ro-bind', str(bind_host), bind_sandbox,
        '--chdir', '/workspace',
    ]
    for host_p, box_p in extra_binds:
        result += ['--bind', str(host_p), box_p]
    for device in ('null', 'zero', 'random', 'urandom'):
        result += ['--dev-bind', f'/dev/{device}', f'/dev/{device}']
    return [*result, '--', *cmd]


def grade_submission_bubblewrap(sub, work_dir, rootfs, parent, args):
    started = time.perf_counter_ns()
    if sub['lang'] == 'python3':
        src = work_dir / 'solution.py'
        src.write_text(sub['code'], encoding='utf-8')
        sandbox_src = '/workspace/solution.py'
        cmd = [args.python, sandbox_src]
    else:
        src = work_dir / 'solution.cpp'
        src.write_text(sub['code'], encoding='utf-8')
        out_dir = work_dir / 'compiled'
        out_dir.mkdir()
        comp_cmd = _bwrap_cmd(
            args.bubblewrap, rootfs, src, '/workspace/solution.cpp',
            [args.gxx, '-O2', '-std=gnu++17', '/workspace/solution.cpp', '-o', '/workspace/out/solution'],
            extra_binds=((out_dir, '/workspace/out'),),
        )
        comp = subprocess.run(
            comp_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=SANDBOX_ENV, timeout=20,
        )
        if comp.returncode != 0 or not (out_dir / 'solution').is_file():
            return {
                'verdict': 'compile_error',
                'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
                'stderr': comp.stderr[:2048],
            }
        src = out_dir / 'solution'
        sandbox_src = '/workspace/solution'
        cmd = [sandbox_src]

    verdict = 'accepted'
    last_stderr = ''
    for stdin_text, expected in sub['tests']:
        run_cmd = _bwrap_cmd(args.bubblewrap, rootfs, src, sandbox_src, cmd)
        timed_out = False
        returncode = None
        stdout = ''
        try:
            res = subprocess.run(
                run_cmd,
                input=stdin_text,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=SANDBOX_ENV,
                timeout=sub['timeout_ms'] / 1000,
            )
            returncode = res.returncode
            stdout = res.stdout
            last_stderr = res.stderr[:2048]
        except subprocess.TimeoutExpired:
            timed_out = True
        verdict = classify_case_host(returncode, timed_out, stdout, expected)
        if verdict != 'accepted':
            break
    return {
        'verdict': verdict,
        'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
        'stderr': last_stderr,
    }


def grade_submission_wisp(sub, work_dir, rootfs, parent, args, tracker):
    started = time.perf_counter_ns()
    if sub['lang'] == 'python3':
        src = work_dir / 'solution.py'
        src.write_text(sub['code'], encoding='utf-8')
        sandbox_src = '/workspace/solution.py'
        cmd = [args.python, sandbox_src]
    else:
        # Compile C++ inside Wisp and export the binary, then run it on each test case.
        src = work_dir / 'solution.cpp'
        src.write_text(sub['code'], encoding='utf-8')
        export_dir = work_dir / 'compiled'
        comp_report = work_dir / 'compile_report.json'
        comp_cmd = [
            str(args.wisp),
            '--rootfs', str(rootfs),
            '--cgroup-parent', str(parent),
            '--memory', f'{max(sub["memory_mib"], 512)}MiB',
            '--swap', '0',
            '--disk', f'{max(args.disk_mib, 128)}MiB',
            '--disk-inodes', str(args.disk_inodes),
            '--pids', str(max(args.pids, 64)),
            '--cpu-percent', str(args.cpu_percent),
            '--timeout-ms', '15000',
            '--net', 'deny',
            '--env', 'HOME=/tmp',
            '--input', f'{src}:/workspace/solution.cpp',
            '--export', f'/workspace/out:{export_dir}',
            '--report', str(comp_report),
            '--', '/bin/sh', '-ec',
            f'mkdir -p /workspace/out && {args.gxx} -O2 -std=gnu++17 /workspace/solution.cpp -o /workspace/out/solution',
        ]
        proc = subprocess.Popen(comp_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, env=SANDBOX_ENV)
        tracker.register(proc)
        try:
            _, comp_err = proc.communicate(timeout=20)
            comp_rc = proc.returncode
        finally:
            tracker.unregister(proc)
        if comp_rc == 125:
            return {'verdict': 'sandbox_error', 'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
                    'stderr': comp_err[:2048]}
        if comp_rc != 0 or not (export_dir / 'solution').is_file():
            return {'verdict': 'compile_error', 'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
                    'stderr': comp_err[:2048]}
        src = export_dir / 'solution'
        sandbox_src = '/workspace/solution'
        cmd = [sandbox_src]

    verdict = 'accepted'
    last_stderr = ''
    for t_idx, (stdin_text, expected) in enumerate(sub['tests']):
        report_path = work_dir / f'report_{t_idx}.json'
        wisp_cmd = wisp_exec_command(
            args.wisp, rootfs, parent, src, sandbox_src, report_path,
            sub['memory_mib'], sub['timeout_ms'], args, cmd,
        )
        timed_out = False
        returncode = None
        stdout = ''
        proc = subprocess.Popen(
            wisp_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=SANDBOX_ENV,
        )
        tracker.register(proc)
        try:
            stdout, stderr_out = proc.communicate(input=stdin_text, timeout=sub['timeout_ms'] / 1000 + 5)
            returncode = proc.returncode
            last_stderr = (stderr_out or '')[:2048]
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            _, stderr_out = proc.communicate(timeout=3)
            last_stderr = (stderr_out or '')[:2048]
        finally:
            tracker.unregister(proc)

        wisp_report = None
        try:
            if report_path.is_file():
                wisp_report = json.loads(report_path.read_text())
        except (OSError, ValueError):
            wisp_report = None
        verdict = classify_case_wisp(returncode, timed_out, wisp_report, stdout, expected)
        if verdict != 'accepted':
            break

    return {
        'verdict': verdict,
        'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
        'stderr': last_stderr,
    }


def _bwrap_cmd(bwrap, rootfs, bind_host, bind_sandbox, cmd, extra_binds=()):
    result = [
        str(bwrap),
        '--unshare-user', '--uid', '0', '--gid', '0',
        '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-net',
        '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
        '--clearenv',
        '--setenv', 'PATH', SANDBOX_ENV['PATH'],
        '--setenv', 'LANG', 'C',
        '--setenv', 'HOME', '/tmp',
        '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
        '--ro-bind', str(rootfs), '/',
        '--proc', '/proc',
        '--tmpfs', '/dev',
        '--tmpfs', '/tmp',
        '--tmpfs', '/workspace',
        '--ro-bind', str(bind_host), bind_sandbox,
        '--chdir', '/workspace',
    ]
    for host_p, box_p in extra_binds:
        result += ['--bind', str(host_p), box_p]
    for device in ('null', 'zero', 'random', 'urandom'):
        result += ['--dev-bind', f'/dev/{device}', f'/dev/{device}']
    return [*result, '--', *cmd]


def grade_submission_bubblewrap(sub, work_dir, rootfs, parent, args):
    started = time.perf_counter_ns()
    if sub['lang'] == 'python3':
        src = work_dir / 'solution.py'
        src.write_text(sub['code'], encoding='utf-8')
        sandbox_src = '/workspace/solution.py'
        cmd = [args.python, sandbox_src]
    else:
        src = work_dir / 'solution.cpp'
        src.write_text(sub['code'], encoding='utf-8')
        out_dir = work_dir / 'compiled'
        out_dir.mkdir()
        comp_cmd = _bwrap_cmd(
            args.bubblewrap, rootfs, src, '/workspace/solution.cpp',
            [args.gxx, '-O2', '-std=gnu++17', '/workspace/solution.cpp', '-o', '/workspace/out/solution'],
            extra_binds=((out_dir, '/workspace/out'),),
        )
        comp = subprocess.run(
            comp_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=SANDBOX_ENV, timeout=20,
        )
        if comp.returncode != 0 or not (out_dir / 'solution').is_file():
            return {
                'verdict': 'compile_error',
                'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
                'stderr': comp.stderr[:2048],
            }
        src = out_dir / 'solution'
        sandbox_src = '/workspace/solution'
        cmd = [sandbox_src]

    verdict = 'accepted'
    last_stderr = ''
    for stdin_text, expected in sub['tests']:
        run_cmd = _bwrap_cmd(args.bubblewrap, rootfs, src, sandbox_src, cmd)
        timed_out = False
        returncode = None
        stdout = ''
        try:
            res = subprocess.run(
                run_cmd,
                input=stdin_text,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=SANDBOX_ENV,
                timeout=sub['timeout_ms'] / 1000,
            )
            returncode = res.returncode
            stdout = res.stdout
            last_stderr = res.stderr[:2048]
        except subprocess.TimeoutExpired:
            timed_out = True
        verdict = classify_case_host(returncode, timed_out, stdout, expected)
        if verdict != 'accepted':
            break
    return {
        'verdict': verdict,
        'elapsed_ms': (time.perf_counter_ns() - started) / 1_000_000,
        'stderr': last_stderr,
    }


def summarize_submissions(rows):
    latencies = sorted(r['elapsed_ms'] for r in rows if r['verdict'] != 'sandbox_error')
    verdicts = {v: sum(1 for r in rows if r['verdict'] == v) for v in VERDICTS}
    summary = {'attempted': len(rows), 'verdicts': verdicts}
    if latencies:
        for pct in (50, 95, 99):
            summary[f'p{pct}_ms'] = latencies[math.ceil(pct / 100 * len(latencies)) - 1]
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
    if 'python3' in args.lang:
        py = args.rootfs / args.python.lstrip('/')
        if not (py.is_file() or py.is_symlink()):
            raise RuntimeError(f'rootfs does not contain {args.python}')
    if 'cpp' in args.lang:
        gxx = args.rootfs / args.gxx.lstrip('/')
        if not (gxx.is_file() or gxx.is_symlink()):
            raise RuntimeError(f'rootfs does not contain {args.gxx}')
    if args.wisp is not None:
        args.wisp = args.wisp.resolve(strict=True)
    if args.bubblewrap is not None:
        args.bubblewrap = args.bubblewrap.resolve(strict=True)
    else:
        found = shutil.which('bwrap')
        args.bubblewrap = Path(found).resolve() if found else None
    if args.baseline == 'bubblewrap' and args.bubblewrap is None:
        raise RuntimeError('--baseline bubblewrap requires bwrap on PATH or --bubblewrap PATH')
    if args.cgroup_parent is not None:
        args.cgroup_parent = args.cgroup_parent.resolve(strict=True)


def delegated_parent(unit):
    relative = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
                    if line.startswith('0::'))
    parent = (Path('/sys/fs/cgroup') / relative.lstrip('/')).resolve(strict=True)
    if not unit or not unit.startswith(f'wisp-codecontests-{os.getuid()}-') or parent.name != unit:
        raise RuntimeError('only the newly created benchmark service may configure delegation')
    manager = parent / 'manager'
    manager.mkdir()
    (manager / 'cgroup.procs').write_text(str(os.getpid()))
    (parent / 'cgroup.subtree_control').write_text('+cpu +memory +pids')
    return parent


def run_benchmark(args, report):
    parent = delegated_parent(args.unit_name) if args.delegated_stage else args.cgroup_parent
    check_parent(parent)
    report['cgroup_parent'] = str(parent)
    report['host'] = host_metadata()
    problems = load_problems(args.dataset, limit=args.limit)
    submissions = extract_submissions(problems, args)
    if not submissions:
        raise RuntimeError('no matching submissions found in dataset for requested languages')
    report['dataset'] = {
        'path': str(args.dataset),
        'sha256': sha256(args.dataset),
        'problem_count': len(problems),
        'submission_count': len(submissions),
        'correct_submissions': sum(1 for s in submissions if s['expected_label'] == 'correct'),
        'incorrect_submissions': sum(1 for s in submissions if s['expected_label'] == 'incorrect'),
    }

    with tempfile.TemporaryDirectory(prefix='wisp-codecontests-') as temporary:
        temp_root = Path(temporary)
        rootfs = temp_root / 'rootfs'
        shutil.copytree(args.rootfs, rootfs, symlinks=True)
        for name in ('tmp', 'workspace'):
            path = rootfs / name
            if path.is_symlink():
                raise RuntimeError(f'fixture /{name} must not be a symlink')
            path.mkdir(exist_ok=True)

        tracker = ResourceTracker(parent)
        try:
            if not args.skip_correctness:
                print(f'Running differential correctness on {len(submissions)} submissions...', flush=True)
                matched = 0
                wisp_oom_enforced = 0
                sandbox_errors = 0
                mismatches = []
                wisp_verdicts = {v: 0 for v in VERDICTS}
                label_stats = {
                    'correct': {'total': 0, 'accepted': 0},
                    'incorrect': {'total': 0, 'rejected': 0},
                }

                for idx, sub in enumerate(submissions):
                    h_dir = temp_root / 'host' / f's_{idx:04d}'
                    w_dir = temp_root / 'wisp' / f's_{idx:04d}'
                    h_dir.mkdir(parents=True)
                    w_dir.mkdir(parents=True)
                    if args.baseline == 'bubblewrap':
                        h_res = grade_submission_bubblewrap(sub, h_dir, rootfs, parent, args)
                    else:
                        h_res = grade_submission_host(sub, h_dir, args)
                    w_res = grade_submission_wisp(sub, w_dir, rootfs, parent, args, tracker)
                    wisp_verdicts[w_res['verdict']] += 1
                    if w_res['verdict'] == 'sandbox_error':
                        sandbox_errors += 1

                    lbl = sub['expected_label']
                    label_stats[lbl]['total'] += 1
                    if lbl == 'correct' and w_res['verdict'] == 'accepted':
                        label_stats[lbl]['accepted'] += 1
                    if lbl == 'incorrect' and w_res['verdict'] not in ('accepted', 'sandbox_error'):
                        label_stats[lbl]['rejected'] += 1

                    if h_res['verdict'] == w_res['verdict']:
                        matched += 1
                    elif w_res['verdict'] == 'oom':
                        # Host has no cgroup memory limit; Wisp enforcing problem memory_limit_bytes is expected.
                        wisp_oom_enforced += 1
                    else:
                        mismatches.append({
                            'id': sub['id'],
                            'expected_label': lbl,
                            'host_verdict': h_res['verdict'],
                            'wisp_verdict': w_res['verdict'],
                            'wisp_stderr': w_res['stderr'][:512],
                        })

                groups, storage = tracker.leftovers()
                report['correctness'] = {
                    'total': len(submissions),
                    'matched': matched,
                    'wisp_oom_enforced': wisp_oom_enforced,
                    'mismatches': mismatches,
                    'sandbox_errors': sandbox_errors,
                    'wisp_verdicts': wisp_verdicts,
                    'label_stats': label_stats,
                    'leftover_cgroups': len(groups),
                    'leftover_tmp': len(storage),
                    'status': 'pass' if not mismatches and sandbox_errors == 0 and not groups and not storage else 'fail',
                }
                write_report(args.report, report)

            if not args.skip_throughput:
                report['throughput'] = {}
                for workers in args.concurrency:
                    print(f'Running throughput at concurrency={workers} ({len(submissions)} submissions)...',
                          flush=True)
                    phase_dir = temp_root / f'throughput_{workers}'
                    phase_dir.mkdir()
                    rows = []
                    wall_start = time.perf_counter()

                    def worker(idx_sub):
                        idx, sub = idx_sub
                        s_dir = phase_dir / f's_{idx:04d}'
                        s_dir.mkdir()
                        res = grade_submission_wisp(sub, s_dir, rootfs, parent, args, tracker)
                        res['id'] = sub['id']
                        return res

                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        futures = [pool.submit(worker, pair) for pair in enumerate(submissions)]
                        for future in as_completed(futures):
                            rows.append(future.result())

                    wall_s = time.perf_counter() - wall_start
                    groups, storage = tracker.leftovers()
                    summary = summarize_submissions(rows)
                    summary.update({
                        'concurrency': workers,
                        'wall_s': wall_s,
                        'submissions_per_sec': len(rows) / wall_s if wall_s > 0 else 0.0,
                        'leftover_cgroups': len(groups),
                        'leftover_tmp': len(storage),
                    })
                    report['throughput'][str(workers)] = summary
                    write_report(args.report, report)
        finally:
            tracker.recover()

    correctness_ok = args.skip_correctness or report.get('correctness', {}).get('status') == 'pass'
    throughput_ok = args.skip_throughput or all(
        entry['verdicts']['sandbox_error'] == 0
        and entry['leftover_cgroups'] == 0
        and entry['leftover_tmp'] == 0
        for entry in report.get('throughput', {}).values()
    )
    report['status'] = 'pass' if correctness_ok and throughput_ok else 'fail'


def print_summary(report):
    if 'correctness' in report:
        c = report['correctness']
        eff_match = c['matched'] + c['wisp_oom_enforced']
        pct = (100.0 * eff_match / c['total']) if c['total'] else 0.0
        print(f'\nCodeContests Correctness ({c["total"]} submissions):')
        print(f'  host_vs_wisp_match: {c["matched"]} / {c["total"]} '
              f'(+ {c["wisp_oom_enforced"]} Wisp-enforced OOM = {pct:.1f}%)')
        print(f'  wisp_verdicts:      {c["wisp_verdicts"]}')
        print(f'  label_stats:        correct_accepted={c["label_stats"]["correct"]["accepted"]}/'
              f'{c["label_stats"]["correct"]["total"]}, '
              f'incorrect_rejected={c["label_stats"]["incorrect"]["rejected"]}/'
              f'{c["label_stats"]["incorrect"]["total"]}')
        print(f'  sandbox_errors:     {c["sandbox_errors"]}')
        print(f'  leftovers:          cgroups={c["leftover_cgroups"]}, tmp={c["leftover_tmp"]}')
        for m in c['mismatches'][:10]:
            print(f'  MISMATCH {m["id"]}: host={m["host_verdict"]} wisp={m["wisp_verdict"]}')
    if 'throughput' in report:
        print('\nCodeContests Throughput (Wisp):')
        for workers, stats in report['throughput'].items():
            p50 = f'{stats["p50_ms"]:.1f}ms' if 'p50_ms' in stats else '-'
            p95 = f'{stats["p95_ms"]:.1f}ms' if 'p95_ms' in stats else '-'
            p99 = f'{stats["p99_ms"]:.1f}ms' if 'p99_ms' in stats else '-'
            print(f'  concurrency={int(workers):2d} : {stats["submissions_per_sec"]:6.1f} sub/s  '
                  f'(p50={p50}, p95={p95}, p99={p99}, '
                  f'leftovers={stats["leftover_cgroups"]}/{stats["leftover_tmp"]})')


def delegate(args):
    unit = f'wisp-codecontests-{os.getuid()}-{uuid.uuid4().hex}.service'
    budget = 1800
    command = [
        'systemd-run', '--user', '--wait', '--pipe', '--collect', '--unit', unit,
        '-p', 'Delegate=cpu memory pids', '-p', f'RuntimeMaxSec={budget}',
        '-p', 'TimeoutStopSec=5', '-p', 'KillMode=control-group', '--',
        sys.executable, '-u', str(Path(__file__).resolve()),
        '--delegated-stage', '--unit-name', unit,
        '--rootfs', str(args.rootfs), '--dataset', str(args.dataset),
        '--python', args.python, '--gxx', args.gxx,
        '--host-python', args.host_python, '--host-gxx', args.host_gxx,
        '--baseline', args.baseline,
        '--report', str(args.report), '--build-profile', args.build_profile,
        '--run-id', args.run_id,
    ]
    for opt in ('max_correct', 'max_incorrect', 'max_tests',
                'min_timeout_ms', 'max_timeout_ms', 'min_memory_mib', 'max_memory_mib',
                'disk_mib', 'disk_inodes', 'pids', 'cpu_percent'):
        command += ['--' + opt.replace('_', '-'), str(getattr(args, opt))]
    for lang in args.lang:
        command += ['--lang', lang]
    for value in args.concurrency:
        command += ['--concurrency', str(value)]
    if args.limit is not None:
        command += ['--limit', str(args.limit)]
    if args.wisp is not None:
        command += ['--wisp', str(args.wisp)]
    if args.bubblewrap is not None:
        command += ['--bubblewrap', str(args.bubblewrap)]
    for flag in ('skip_correctness', 'skip_throughput'):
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
            'langs': args.lang,
            'max_correct': args.max_correct,
            'max_incorrect': args.max_incorrect,
            'max_tests': args.max_tests,
            'concurrency': args.concurrency,
            'limit': args.limit,
            'min_timeout_ms': args.min_timeout_ms,
            'max_timeout_ms': args.max_timeout_ms,
            'min_memory_mib': args.min_memory_mib,
            'max_memory_mib': args.max_memory_mib,
        },
    }
    safe_report = (
        args.report.resolve().suffix == '.json'
        and not args.report.resolve().is_relative_to(args.rootfs.resolve())
    )
    try:
        validate(args)
        with tempfile.TemporaryDirectory(prefix='wisp-codecontests-build-') as temporary:
            if args.wisp is None:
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
        print(f'\nCodeContests harness {report["status"]}; report: {args.report}', flush=True)
        return 0 if report['status'] == 'pass' else 1
    except BaseException as error:
        saved = current_report(args.report.resolve(), args.run_id) if safe_report else None
        if saved is not None:
            report = saved
        report.update(status='fail', error=f'{type(error).__name__}: {error}')
        if safe_report:
            write_report(args.report.resolve(), report)
        print(f'CodeContests harness failed: {report["error"]}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    def cancel(number, frame):
        for interrupted in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(interrupted, signal.SIG_IGN)
        raise KeyboardInterrupt(f'harness interrupted by signal {number}')
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, cancel)
    raise SystemExit(main())
