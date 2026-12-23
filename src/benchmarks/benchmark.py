#!/usr/bin/env python3
"""Measure sequential command execution plus cleanup in Wisp, nsjail, and bubblewrap."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE.parent / 'checks'))
from suite_support import Suite

RUNTIMES = ('wisp', 'nsjail', 'bubblewrap')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'}
WORKLOADS = {
    'noop': (['/bin/busybox', 'true'], ''),
    'workspace': (['/bin/sh', '-ec',
                   'test ! -e /workspace/benchmark-marker; '
                   'printf benchmark > /workspace/benchmark-marker; '
                   'cat /workspace/benchmark-marker'], 'benchmark'),
}
PREFLIGHT = ['/bin/sh', '-ec',
             'test "$(id -u)" = 0; test -r /proc/self/status; '
             'test ! -e /workspace/benchmark-marker; '
             'printf benchmark > /workspace/benchmark-marker; '
             'printf benchmark > /tmp/benchmark-marker; '
             'test -c /dev/null; test -c /dev/zero; '
             'head -c 1 /dev/zero > /dev/null; printf ready']


def positive(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError('must be greater than zero')
    return number


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rootfs', required=True, type=Path, help='trusted unpacked Alpine rootfs; copied before timing')
    parser.add_argument('--runtime', action='append', choices=RUNTIMES, help='repeat to select runtimes; default: all three')
    parser.add_argument('--workload', action='append', choices=WORKLOADS, help='default: noop; workspace also verifies disposable writes')
    parser.add_argument('--iterations', type=positive, default=100, help='measured runs per runtime/workload (default: 100)')
    parser.add_argument('--warmup', type=int, default=5, help='unmeasured runs per runtime/workload (default: 5)')
    parser.add_argument('--seed', type=int, default=1, help='seed for shuffled runtime order within each round')
    parser.add_argument('--memory-mib', type=positive, default=512)
    parser.add_argument('--pids', type=positive, default=128)
    parser.add_argument('--cpu-percent', type=positive, default=100)
    parser.add_argument('--timeout-ms', type=positive, default=5000)
    parser.add_argument('--wisp', type=Path, help='existing binary; otherwise build release offline in temporary storage')
    parser.add_argument('--nsjail', type=Path, help='default: nsjail on PATH')
    parser.add_argument('--bubblewrap', type=Path, help='default: bwrap on PATH')
    parser.add_argument('--cgroup-parent', type=Path, help='existing delegated subtree; otherwise create a transient user service')
    parser.add_argument('--report', type=Path, default=HERE / 'results' / 'latency.json')
    parser.add_argument('--delegated-stage', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--unit-name', help=argparse.SUPPRESS)
    parser.add_argument('--build-profile', default='external/unknown', help=argparse.SUPPRESS)
    parser.add_argument('--run-id', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.warmup < 0 or args.timeout_ms > 86400000 or args.cpu_percent > 100000:
        parser.error('warmup must be nonnegative; timeout <= one day; cpu-percent <= 100000')
    args.runtime = list(dict.fromkeys(args.runtime or RUNTIMES))
    args.workload = list(dict.fromkeys(args.workload or ['noop']))
    return args


def capture(command):
    try:
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=10, env=ENV, stdin=subprocess.DEVNULL)
        return {'returncode': result.returncode, 'output': result.stdout.strip()[:8192]}
    except (OSError, subprocess.SubprocessError) as error:
        return {'error': str(error)}


def sha256(path):
    with path.open('rb') as source:
        digest = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
        return digest.hexdigest()


def tree_digest(root):
    """Hash paths, modes, symlink targets, and regular-file contents, without following links."""
    digest = hashlib.sha256()
    for path in sorted(root.rglob('*')):
        record = [str(path.relative_to(root)), path.lstat().st_mode]
        if path.is_symlink():
            record.append(os.readlink(path))
        elif path.is_file():
            record.append(sha256(path))
        digest.update(json.dumps(record, ensure_ascii=True).encode() + b'\n')
    return digest.hexdigest()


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


def summarize(rows):
    successful = sorted(row['elapsed_ms'] for row in rows if row['status'] == 'pass')
    result = {'attempted': len(rows), 'successful': len(successful),
              'failed': len(rows) - len(successful),
              'failure_rate': (len(rows) - len(successful)) / len(rows) if rows else None}
    # Never turn a fast setup failure into a latency observation.
    if successful:
        result.update({f'p{percent}_ms': successful[math.ceil(percent / 100 * len(successful)) - 1]
                       for percent in (50, 95, 99)})
        result['mean_ms'] = sum(successful) / len(successful)
    return result


def schedule(names, iterations, rng):
    for iteration in range(iterations):
        order = list(names)
        rng.shuffle(order)
        for name in order:
            yield iteration, name


def validate(args):
    if sys.platform != 'linux' or os.getuid() == 0:
        raise RuntimeError('run as an unprivileged Linux user')
    args.rootfs = args.rootfs.resolve(strict=True)
    args.report = args.report.resolve()
    if args.rootfs == Path('/') or args.report.is_relative_to(args.rootfs):
        raise RuntimeError('rootfs must not be /; report must be outside the source rootfs')
    if args.report.suffix != '.json':
        raise RuntimeError('--report must name a .json file')
    for name in ('proc', 'dev', 'tmp', 'bin', 'etc'):
        path = args.rootfs / name
        if not path.is_dir() or path.is_symlink():
            raise RuntimeError(f'rootfs requires a real /{name} directory')
    for name in ('bin/busybox', 'etc/alpine-release'):
        if not (args.rootfs / name).is_file():
            raise RuntimeError(f'latency workloads require Alpine with /{name}')
    for name, executable in (('wisp', 'wisp'), ('nsjail', 'nsjail'), ('bubblewrap', 'bwrap')):
        value = getattr(args, name)
        if value is not None:
            setattr(args, name, value.resolve())
        elif name != 'wisp':
            found = shutil.which(executable)
            setattr(args, name, Path(found).resolve() if found else None)
    if args.cgroup_parent is not None:
        args.cgroup_parent = args.cgroup_parent.resolve(strict=True)


def delegated_parent(unit):
    relative = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
                    if line.startswith('0::'))
    parent = (Path('/sys/fs/cgroup') / relative.lstrip('/')).resolve(strict=True)
    if not unit or not unit.startswith(f'wisp-benchmark-{os.getuid()}-') or parent.name != unit:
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


@contextmanager
def competitor_group(parent, args):
    """External limits include the competitor supervisor; all lifecycle work is timed."""
    path = parent / f'wisp-benchmark-run-{os.getpid()}-{uuid.uuid4().hex}'
    path.mkdir()
    try:
        limits = {'memory.max': str(args.memory_mib * 1024 * 1024), 'memory.swap.max': '0',
                  'memory.oom.group': '1', 'pids.max': str(args.pids),
                  'cpu.max': f'{args.cpu_percent * 1000} 100000'}
        for name, value in limits.items():
            (path / name).write_text(value)
            if (path / name).read_text().split() != value.split():
                raise RuntimeError(f'{name} readback differs from requested value')
        (path / 'cgroup.kill').write_text('1')
        yield path
    finally:
        if 'populated 1' in (path / 'cgroup.events').read_text():
            (path / 'cgroup.kill').write_text('1')
            deadline = time.monotonic() + 3
            while 'populated 1' in (path / 'cgroup.events').read_text():
                if time.monotonic() >= deadline:
                    raise RuntimeError(f'cannot confirm benchmark cgroup is empty: {path}')
                time.sleep(0.005)
        path.rmdir()


def command_for(name, binary, rootfs, parent, args, workload):
    if name == 'wisp':
        return [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                '--memory', f'{args.memory_mib}MiB', '--swap', '0', '--pids', str(args.pids),
                '--cpu-percent', str(args.cpu_percent), '--timeout-ms', str(args.timeout_ms),
                '--net', 'deny', '--', *workload]
    devices = ('null', 'zero', 'random', 'urandom')
    if name == 'bubblewrap':
        result = [str(binary), '--unshare-user', '--uid', '0', '--gid', '0',
                  '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-net',
                  '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                  '--clearenv', '--setenv', 'PATH', ENV['PATH'], '--setenv', 'LANG', 'C',
                  '--ro-bind', str(rootfs), '/', '--proc', '/proc', '--tmpfs', '/dev',
                  '--tmpfs', '/tmp', '--tmpfs', '/workspace', '--chdir', '/']
        for device in devices:
            result += ['--dev-bind', f'/dev/{device}', f'/dev/{device}']
    else:
        result = [str(binary), '--mode', 'o', '--quiet', '--chroot', str(rootfs),
                  '--user', f'0:{os.getuid()}:1', '--group', f'0:{os.getgid()}:1',
                  '--cwd', '/', '--iface_no_lo', '--disable_clone_newcgroup',
                  '--time_limit', str(math.ceil(args.timeout_ms / 1000)),
                  '--env', f'PATH={ENV["PATH"]}', '--env', 'LANG=C',
                  '--tmpfsmount', '/tmp', '--tmpfsmount', '/workspace',
                  '--mount', 'none:/dev:tmpfs:size=1048576']
        for device in devices:
            result += ['--bindmount', f'/dev/{device}:/dev/{device}']
    return [*result, '--', *workload]


def invoke(name, command, expected, parent, args, suite):
    started = time.perf_counter_ns()
    row = {'status': 'fail', 'returncode': None, 'timed_out': False}
    process = None
    try:
        if name == 'wisp':
            result = suite.execute(command, capture_output=True, text=True, env=ENV,
                                   stdin=subprocess.DEVNULL, timeout=args.timeout_ms / 1000 + 3)
        else:
            with competitor_group(parent, args) as group:
                descriptor = os.open(group / 'cgroup.procs', os.O_WRONLY)
                # This driver is single-threaded. Join before any runtime code executes.
                def join():
                    if os.write(descriptor, b'0') != 1:
                        raise OSError('short cgroup assignment write')
                    os.close(descriptor)
                try:
                    process = suite.start(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True, env=ENV,
                                          preexec_fn=join, pass_fds=(descriptor,), start_new_session=True)
                finally:
                    os.close(descriptor)
                try:
                    stdout, stderr = process.communicate(timeout=args.timeout_ms / 1000)
                except BaseException:
                    (group / 'cgroup.kill').write_text('1')
                    process.communicate(timeout=3)
                    raise
                result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        row.update(returncode=result.returncode, stdout=result.stdout[:8192], stderr=result.stderr[:8192])
        row['status'] = 'pass' if result.returncode == 0 and result.stdout == expected else 'fail'
        if result.returncode == 124:
            row['timed_out'] = True
    except (OSError, subprocess.SubprocessError) as error:
        row['error'] = f'{type(error).__name__}: {error}'
        row['timed_out'] = isinstance(error, subprocess.TimeoutExpired)
    finally:
        row['elapsed_ms'] = (time.perf_counter_ns() - started) / 1_000_000
    # Validation is outside the latency window. Leftovers invalidate the run.
    if suite.groups() or suite.storage():
        suite.recover()
        raise RuntimeError('sandbox leaked resources; recovered owned resources and aborted benchmark')
    return row


def host_metadata(rootfs):
    cpuinfo = Path('/proc/cpuinfo').read_text()
    cpu_models = sorted({line.split(':', 1)[1].strip() for line in cpuinfo.splitlines()
                         if line.startswith(('model name', 'Hardware', 'CPU implementer', 'CPU part'))})
    governors = sorted({p.read_text().strip() for p in
                        Path('/sys/devices/system/cpu').glob('cpu[0-9]*/cpufreq/scaling_governor')})
    sources = sorted((REPO / 'src').glob('*.rs')) + [Path(__file__).resolve(), REPO / 'Cargo.toml',
                                                  HERE.parent / 'checks/suite_support.py']
    return {'kernel': platform.release(), 'architecture': platform.machine(), 'cpu_models': cpu_models,
            'logical_cpus': os.cpu_count(), 'cpu_governors': governors or ['unavailable'],
            'cpu_affinity': sorted(os.sched_getaffinity(0)), 'load_average': os.getloadavg(),
            'memory_kib': next(line for line in Path('/proc/meminfo').read_text().splitlines()
                               if line.startswith('MemTotal:')),
            'virtualization': capture(['systemd-detect-virt']),
            'rootfs_filesystem': capture(['findmnt', '--json', '-T', str(rootfs)]),
            'temporary_filesystem': capture(['findmnt', '--json', '-T', '/tmp']),
            'git_revision': capture(['git', '-C', str(REPO), 'rev-parse', 'HEAD']),
            'git_status': capture(['git', '-C', str(REPO), 'status', '--porcelain']),
            'source_sha256': {str(path.relative_to(REPO)): sha256(path) for path in sources},
            'python': sys.version, 'rustc': capture(['rustc', '--version']),
            'unshare': capture(['unshare', '--version'])}


def cgroup_ancestry(parent):
    # Ancestor limits can be tighter than the requested per-run limits.
    result = []
    for path in (parent, *parent.parents):
        if not path.is_relative_to('/sys/fs/cgroup'):
            break
        entry = {'path': str(path)}
        for name in ('cpu.max', 'memory.max', 'memory.swap.max', 'pids.max', 'cpuset.cpus.effective'):
            try:
                entry[name] = (path / name).read_text().strip()
            except OSError as error:
                entry[name] = f'unavailable: {error}'
        result.append(entry)
    return result


def policies():
    return {
        'common': 'Same copied Alpine rootfs; private user/PID/mount/IPC/UTS/network namespaces; '
                  'UID/GID 0 inside; four devices; /tmp and /workspace writable; cleared environment. '
                  'CPU/memory/swap/PID caps are mandatory; no silently weakened fallback.',
        'wisp': 'Native per-run bounded tmpfs-backed overlay and cgroup; capabilities removed, '
                'no_new_privs, seccomp denylist and Landlock required. Supervisor is outside the '
                'resource cgroup. Loopback stays down. Native wall timeout includes setup.',
        'nsjail': 'Read-only base and tmpfs writable directories; no overlay. Default capability '
                  'removal, no_new_privs and rlimits; no custom seccomp policy or Landlock. '
                  'Loopback stays down. Harness cgroup includes supervisor and setup; '
                  'creation/readback/assignment/termination/removal are timed.',
        'bubblewrap': 'Read-only base and tmpfs writable directories; no overlay. Capabilities '
                      'removed; bubblewrap no_new_privs; no custom seccomp policy or Landlock. '
                      'Isolated loopback may be up. Harness cgroup includes supervisor and setup; '
                      'creation/readback/assignment/termination/removal are timed.',
        'comparison': 'Different policies and filesystem implementations: these are configured '
                      'execution costs, not equivalent-security rankings. Python competitor '
                      'cgroup management and preexec callback contribute overhead.'}


def benchmark(args, report):
    parent = delegated_parent(args.unit_name) if args.delegated_stage else args.cgroup_parent
    check_parent(parent)
    report['cgroup_parent'] = str(parent)
    report['ancestor_limits'] = cgroup_ancestry(parent)
    report['host'] = host_metadata(args.rootfs)
    report['policies'] = policies()
    with tempfile.TemporaryDirectory(prefix='wisp-benchmark-fixture-') as temporary:
        rootfs = Path(temporary) / 'rootfs'
        shutil.copytree(args.rootfs, rootfs, symlinks=True)
        for name in ('tmp', 'workspace'):
            path = rootfs / name
            if path.is_symlink():
                raise RuntimeError(f'fixture /{name} must not be a symlink')
            path.mkdir(exist_ok=True)
            (path / 'benchmark-marker').unlink(missing_ok=True)
        baseline = tree_digest(rootfs)
        report['rootfs'] = {'input': str(args.rootfs), 'fixture_sha256': baseline,
                            'alpine_release': (rootfs / 'etc/alpine-release').read_text().strip(),
                            'preparation': 'copy source, ensure /workspace, remove benchmark-marker in tmp/workspace'}
        with Suite(parent) as suite:
            for name in args.runtime:
                binary = getattr(args, name)
                entry = report['runtimes'][name] = {'status': 'missing', 'samples': [], 'warmups': [], 'preflight': []}
                if binary is None or not binary.is_file() or not os.access(binary, os.X_OK):
                    entry['error'] = f'executable not found: {binary or name}'
                    print(f'{name}: missing executable', flush=True)
                    continue
                entry.update(binary=str(binary), binary_sha256=sha256(binary),
                             identification=capture([str(binary), '--version' if name == 'bubblewrap' else '--help']),
                             build_profile=args.build_profile if name == 'wisp' else 'external/unknown',
                             commands={work: command_for(name, binary, rootfs, parent, args, WORKLOADS[work][0])
                                       for work in args.workload})
                # Twice: the second invocation also checks that previous writes disappeared.
                for _ in range(2):
                    command = command_for(name, binary, rootfs, parent, args, PREFLIGHT)
                    row = invoke(name, command, 'ready', parent, args, suite)
                    entry['preflight'].append(row)
                    if row['status'] != 'pass':
                        break
                entry['status'] = 'ready' if len(entry['preflight']) == 2 and all(
                    row['status'] == 'pass' for row in entry['preflight']) else 'preflight_failed'
                print(f'{name}: {entry["status"]}', flush=True)
            rng = random.Random(args.seed)
            for work in args.workload:
                for phase, count in (('warmups', args.warmup), ('samples', args.iterations)):
                    for iteration, name in schedule(args.runtime, count, rng):
                        entry = report['runtimes'][name]
                        if entry['status'] != 'ready':
                            continue
                        row = invoke(name, entry['commands'][work], WORKLOADS[work][1], parent, args, suite)
                        row.update(workload=work, iteration=iteration, sequence=len(report['execution_order']))
                        entry[phase].append(row)
                        report['execution_order'].append({'runtime': name, 'phase': phase,
                                                          'workload': work, 'iteration': iteration})
                        if row['status'] != 'pass':
                            entry['status'] = f'{phase}_failed'
                        # Bound report I/O for long runs. Failures are checkpointed immediately.
                        if row['status'] != 'pass' or (iteration + 1) % 25 == 0:
                            write_report(args.report, report)
            for name, entry in report['runtimes'].items():
                entry['summary'] = {work: summarize([row for row in entry['samples'] if row['workload'] == work])
                                    for work in args.workload}
                expected = args.iterations * len(args.workload)
                if entry['status'] == 'ready':
                    entry['status'] = 'pass' if len(entry['samples']) == expected else 'incomplete'
        report['rootfs']['fixture_unchanged'] = tree_digest(rootfs) == baseline
        if not report['rootfs']['fixture_unchanged']:
            raise RuntimeError('benchmark modified the fixture base; measurements invalid')
    report['status'] = 'pass' if all(entry['status'] == 'pass' for entry in report['runtimes'].values()) else 'incomplete'


def print_summary(report):
    print('\nRuntime      Workload     Passed/attempted   p50 ms   p95 ms   p99 ms   Status')
    for name, entry in report['runtimes'].items():
        for work in report['configuration']['workloads']:
            stats = entry.get('summary', {}).get(work, {})
            values = ' '.join(f'{stats[key]:8.3f}' if key in stats else '       -'
                              for key in ('p50_ms', 'p95_ms', 'p99_ms'))
            print(f'{name:12} {work:12} {stats.get("successful", 0):4}/{stats.get("attempted", 0):<10} '
                  f'{values}   {entry["status"]}')


def delegate(args):
    unit = f'wisp-benchmark-{os.getuid()}-{uuid.uuid4().hex}.service'
    budget = math.ceil((args.iterations + args.warmup + 2) * len(args.runtime) * len(args.workload)
                       * (args.timeout_ms / 1000 + 5) + 120)
    command = ['systemd-run', '--user', '--wait', '--pipe', '--collect', '--unit', unit,
               '-p', 'Delegate=cpu memory pids', '-p', f'RuntimeMaxSec={budget}',
               '-p', 'TimeoutStopSec=5', '-p', 'KillMode=control-group', '--',
               sys.executable, '-u', str(Path(__file__).resolve()), '--delegated-stage', '--unit-name', unit,
               '--rootfs', str(args.rootfs), '--report', str(args.report), '--build-profile', args.build_profile,
               '--run-id', args.run_id]
    for option in ('iterations', 'warmup', 'seed', 'memory_mib', 'pids', 'cpu_percent', 'timeout_ms'):
        command += ['--' + option.replace('_', '-'), str(getattr(args, option))]
    for option in ('runtime', 'workload'):
        for value in getattr(args, option):
            command += ['--' + option, value]
    for name in RUNTIMES:
        if getattr(args, name) is not None:
            command += ['--' + name, str(getattr(args, name))]
    try:
        result = subprocess.run(command, timeout=budget + 15)
        # A previous report must never be mistaken for this invocation's output.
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
    report = {'schema': 1, 'run_id': args.run_id, 'status': 'running',
              'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
              'runtimes': {}, 'execution_order': [],
              'configuration': {'runtimes': args.runtime, 'workloads': args.workload,
                                'iterations': args.iterations, 'warmup': args.warmup, 'seed': args.seed,
                                'memory_mib': args.memory_mib, 'swap_bytes': 0, 'pids': args.pids,
                                'cpu_percent': args.cpu_percent, 'timeout_ms': args.timeout_ms},
              'measurement': {'clock': 'perf_counter_ns', 'unit': 'milliseconds',
                              'scope': 'sequential execution from launch preparation through cleanup; '
                                       'excludes build, fixture copy/hash, service creation, preflight, warmups, report I/O',
                              'cache': 'warm filesystem caches; no cache flush or cold-start claim',
                              'order': 'seeded shuffle each round, sequential; no concurrency measurement',
                              'percentiles': 'nearest rank, successful measured runs only; failures preserved',
                              'limitations': 'no RSS/PSS, throughput, or real-workload benchmark yet'}}
    safe_report = args.report.resolve().suffix == '.json' and not args.report.resolve().is_relative_to(args.rootfs.resolve())
    try:
        validate(args)
        with tempfile.TemporaryDirectory(prefix='wisp-benchmark-build-') as temporary:
            if 'wisp' in args.runtime and args.wisp is None:
                print('Building Wisp in release mode (offline, outside timing)...', flush=True)
                target = Path(temporary) / 'target'
                subprocess.run(['cargo', 'build', '--offline', '--release', '--manifest-path', str(REPO / 'Cargo.toml'),
                                '--target-dir', str(target)], check=True, timeout=120)
                args.wisp = target / 'release/wisp'
                args.build_profile = 'release'
            if args.cgroup_parent is None and not args.delegated_stage:
                return delegate(args)
            benchmark(args, report)
        print_summary(report)
        write_report(args.report, report)
        print(f'\nBenchmark {report["status"]}; report: {args.report}', flush=True)
        return 0 if report['status'] == 'pass' else 1
    except BaseException as error:
        # Preserve a delegated worker's checkpoint when its service was interrupted.
        saved = current_report(args.report.resolve(), args.run_id) if safe_report else None
        if saved is not None and len(saved.get('execution_order', [])) > len(report['execution_order']):
            report = saved
        report.update(status='fail', error=f'{type(error).__name__}: {error}')
        if safe_report:
            write_report(args.report.resolve(), report)
        print(f'Benchmark failed: {report["error"]}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    def cancel(number, frame):
        for interrupted in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(interrupted, signal.SIG_IGN)
        raise KeyboardInterrupt(f'benchmark interrupted by signal {number}')
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, cancel)
    raise SystemExit(main())
