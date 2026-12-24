"""Opt-in kernel checks; requires a delegated cgroup and a C compiler with static libc.
Usage: python3 checks/verify_runtime.py BINARY ALPINE_ROOTFS CGROUP_PARENT
"""
import gzip
import hashlib
import io
import json
import platform
import select
import signal
import time
import traceback
from suite_support import Suite
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading

CASES = []
LAST_CASE = time.monotonic()

def passed(name):
    global LAST_CASE
    now = time.monotonic()
    CASES.append({'name': name, 'status': 'pass', 'seconds': round(now - LAST_CASE, 4)})
    LAST_CASE = now
    print('PASS: ' + name, flush=True)

def snapshot(root):
    result = {}
    for path in root.rglob('*'):
        if path.is_symlink():
            value = ('link', os.readlink(path))
        elif path.is_file():
            value = ('file', hashlib.sha256(path.read_bytes()).hexdigest())
        elif path.is_dir():
            value = ('dir',)
        else:
            value = ('special',)
        result[str(path.relative_to(root))] = (path.lstat().st_mode, value)
    return result

def run_checks(binary, base, parent):
    with tempfile.TemporaryDirectory(prefix='wisp-resource-test-') as temporary:
        rootfs = Path(temporary) / 'alpine rootfs'
        shutil.copytree(base, rootfs, symlinks=True)
        for name in ['resource-probe', 'security-probe', 'network-probe', 'setuid-probe']:
            (rootfs / 'bin' / name).unlink(missing_ok=True)
        subprocess.run(['cc', '-static', '-O2', str(Path(__file__).with_name('resource_probe.c')),
                        '-o', str(rootfs / 'bin/resource-probe')], check=True)
        subprocess.run(['cc', '-static', '-pthread', '-O2', str(Path(__file__).with_name('security_probe.c')),
                        '-o', str(rootfs / 'bin/security-probe')], check=True)
        subprocess.run(['cc', '-static', '-O2', str(Path(__file__).with_name('network_probe.c')),
                        '-o', str(rootfs / 'bin/network-probe')], check=True)
        shutil.copyfile(rootfs / 'bin/security-probe', rootfs / 'bin/setuid-probe')
        (rootfs / 'bin/setuid-probe').chmod(0o4755)
        (rootfs / 'etc/resolv.conf').unlink(missing_ok=True)
        (rootfs / 'etc/resolv.conf').write_text('nameserver 192.0.2.53\noptions attempts:1 timeout:1\n')
        (rootfs / 'dev/base-only-marker').unlink(missing_ok=True)
        (rootfs / 'dev/base-only-marker').write_text('must be hidden in sandbox')
        failure_helper = Path(temporary) / 'deny-feature'
        subprocess.run(['cc', '-O2', str(Path(__file__).with_name('deny_feature.c')), '-o', str(failure_helper)], check=True)
        host_marker = Path(temporary) / 'host-only-marker'
        host_marker.write_text('host sentinel: must not be visible in the sandbox')
        state_dir = Path(temporary) / 'wisp-state'
        baseline = snapshot(rootfs)
        with Suite(parent) as suite:

            def invoke(command=(), *, flags=(), expected=0, stdin=None, pass_fds=(), timeout_ms=2000, **popen):
                args = [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                        '--state-dir', str(state_dir),
                        '--memory', '32MiB', '--pids', '16', '--cpu-percent', '25',
                        '--timeout-ms', str(timeout_ms), '--stats', *flags]
                if command:
                    args += ['--', *command]
                p = suite.execute(args, input=stdin, text=True, capture_output=True, timeout=8, pass_fds=pass_fds,
                                  **popen)
                assert p.returncode == expected, (args, p.returncode, p.stdout, p.stderr)
                assert not suite.groups(), 'cgroup leaked'
                assert not suite.storage(), 'overlay storage leaked'
                if state_dir.exists():
                    assert not list(state_dir.glob('*.state')), 'state record leaked'
                return p

            invoke(flags=['--check'])
            version = json.loads(subprocess.run([str(binary), '--version', '--json'], capture_output=True,
                                                text=True, timeout=5, check=True).stdout)
            assert version['kind'] == 'version' and version['schemas']['report'] == 1, version
            assert version['arch'] == platform.machine() and 'import' in version['features'], version
            passed('configured preflight, assignment, and cleanup')
            # A host listener makes isolation observable: a closed host port alone
            # would not establish that host networking is inaccessible.
            with socket.socket() as host_tcp, socket.socket(socket.AF_UNIX) as host_unix:
                host_tcp.bind(('127.0.0.1', 0))
                host_tcp.listen()
                abstract_name = f'wisp-network-check-{os.getpid()}'
                host_unix.bind('\0' + abstract_name)
                host_unix.listen()
                for flags in [[], ['--net', 'deny'], ['--loopback', 'off']]:
                    p = invoke(['/bin/network-probe', str(host_tcp.getsockname()[1]), abstract_name], flags=flags)
                    assert f'namespace={os.readlink("/proc/self/ns/net")}' not in p.stdout
                    assert 'network_denied=1' in p.stdout
                invoke(flags=['--loopback', 'on', '--check'])
                for flags in [['--loopback', 'on'], ['--net', 'deny', '--loopback', 'on']]:
                    p = invoke(['/bin/network-probe', 'loopback', str(host_tcp.getsockname()[1]), abstract_name], flags=flags)
                    assert f'namespace={os.readlink("/proc/self/ns/net")}' not in p.stdout
                    assert 'loopback_verified=1' in p.stdout
                # A fresh evaluator sandbox gets the same setting.
                eval_rep = Path(temporary) / 'loopback-eval.json'
                for setting, code in [('on', 0), ('off', 1)]:
                    invoke(['/bin/true'], flags=['--loopback', setting, '--report', str(eval_rep),
                        '--eval-cmd', '/bin/network-probe', '--eval-arg', 'loopback',
                        '--eval-arg', str(host_tcp.getsockname()[1]), '--eval-arg', abstract_name])
                    verdict = json.loads(eval_rep.read_text())['eval']
                    assert verdict['exit_code'] == code, verdict
                # A server in one sandbox is reachable there, but not from another sandbox.
                server = suite.start([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                    '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16', '--timeout-ms', '10000',
                    '--loopback', 'on', '--', '/bin/sh', '-c',
                    'nc -lk -p 5555 -e /bin/echo served & '
                    'until test "$(nc -w 1 127.0.0.1 5555 </dev/null 2>/dev/null)" = served; do sleep 0.05; done; '
                    'echo ready; read -r line'],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                readable, _, _ = select.select([server.stdout], [], [], 5)
                assert readable and server.stdout.readline().strip() == 'ready', 'loopback server never became reachable'
                p = suite.execute([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                    '--state-dir', str(state_dir), '--loopback', 'on', '--',
                    '/bin/network-probe', 'loopback', '5555', abstract_name], capture_output=True, text=True, timeout=8)
                assert p.returncode == 0 and 'loopback_verified=1' in p.stdout, (p.returncode, p.stdout, p.stderr)
                assert server.poll() is None
                server.communicate('done\n', timeout=5)
                assert server.returncode == 0 and not suite.groups() and not suite.storage()
                dns = invoke(['/bin/busybox', 'nslookup', '-timeout=1', '-retry=1',
                              'sandbox-network-test.invalid', '192.0.2.53'], expected=1)
                assert any(message in dns.stdout + dns.stderr for message in ['Network unreachable', 'Network is unreachable']), (dns.stdout, dns.stderr)
                # Extra inherited sockets are closed before the workload is executed.
                invoke(['/bin/security-probe', 'fds'], pass_fds=[host_tcp.fileno()])
            # Even stdio must not smuggle a host socket into the isolated netns.
            stream, peer = socket.socketpair()
            with stream, peer:
                p = suite.execute([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                    '--', '/bin/echo', 'MUST_NOT_EXECUTE'], stdout=stream, stderr=subprocess.PIPE, text=True, timeout=8)
                assert p.returncode == 125 and 'standard stream is a directory or socket' in p.stderr
                assert not suite.groups()
                assert not suite.storage()
            passed('isolated netns, host TCP/abstract sockets, IPv4/IPv6, LAN/metadata, DNS, raw/VSOCK sockets, and inherited sockets')

            # Host-mediated HTTP, HTTPS CONNECT, and SOCKS5 allowlist proxy checks.
            invoke(flags=['--net', 'proxy', '--net-allow', 'example.com:443', '--check'])
            p = suite.execute([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                               '--state-dir', str(state_dir), '--net', 'proxy', '--check'],
                              capture_output=True, text=True, timeout=8)
            assert p.returncode == 2 and '--net-allow' in p.stderr, (p.returncode, p.stderr)

            proxy_stop = threading.Event()
            http_srv = socket.socket()
            http_srv.bind(('127.0.0.1', 0))
            http_srv.listen(8)
            http_srv.settimeout(0.1)
            echo_srv = socket.socket()
            echo_srv.bind(('127.0.0.1', 0))
            echo_srv.listen(8)
            echo_srv.settimeout(0.1)
            blocked_srv = socket.socket()
            blocked_srv.bind(('127.0.0.1', 0))
            blocked_srv.listen(8)
            proxy_unix = socket.socket(socket.AF_UNIX)
            proxy_abstract = f'wisp-proxy-check-{os.getpid()}'
            proxy_unix.bind('\0' + proxy_abstract)
            proxy_unix.listen(4)

            def serve_http():
                while not proxy_stop.is_set():
                    try:
                        conn, _ = http_srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(2)
                        try:
                            _ = conn.recv(1024)
                            body = b'wisp-proxy-http-ok'
                            conn.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
                        except OSError:
                            pass

            def serve_echo():
                while not proxy_stop.is_set():
                    try:
                        conn, _ = echo_srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(2)
                        try:
                            while True:
                                chunk = conn.recv(1024)
                                if not chunk:
                                    break
                                conn.sendall(chunk)
                        except OSError:
                            pass

            t_http = threading.Thread(target=serve_http, daemon=True)
            t_echo = threading.Thread(target=serve_echo, daemon=True)
            t_http.start()
            t_echo.start()
            try:
                http_port = http_srv.getsockname()[1]
                echo_port = echo_srv.getsockname()[1]
                blocked_port = blocked_srv.getsockname()[1]
                proxy_rep = Path(temporary) / 'proxy-report.json'
                p = suite.execute(
                    [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                     '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                     '--timeout-ms', '4000', '--net', 'proxy', '--net-allow-private',
                     '--net-allow', f'127.0.0.1:{http_port}',
                     '--net-allow', f'127.0.0.1:{echo_port}',
                     '--net-allow', f'localhost:{echo_port}',
                     '--report', str(proxy_rep), '--',
                     '/bin/network-probe', 'proxy', str(http_port), str(echo_port),
                     str(blocked_port), proxy_abstract],
                    capture_output=True, text=True, timeout=8,
                )
                assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
                assert f'namespace={os.readlink("/proc/self/ns/net")}' not in p.stdout
                assert 'proxy_verified=1' in p.stdout, p.stdout
                pdoc = json.loads(proxy_rep.read_text())
                assert pdoc['network']['mode'] == 'proxy', pdoc
                assert pdoc['network']['connections_allowed'] == 4, pdoc
                assert pdoc['network']['connections_denied'] == 4, pdoc
                assert pdoc['network']['bytes_sent'] > 0 and pdoc['network']['bytes_received'] > 0, pdoc

                # Loopback stays available with the proxy unless it is turned off.
                private = ['--net', 'proxy', '--net-allow-private', '--net-allow', f'127.0.0.1:{http_port}']
                invoke(flags=[*private, '--loopback', 'off', '--check'])
                p = invoke(['/bin/network-probe', 'proxy-only', str(http_port), str(blocked_port)],
                           flags=[*private, '--loopback', 'off'], timeout_ms=4000)
                assert 'proxy_only_verified=1' in p.stdout, p.stdout
                for flags in [private, [*private, '--loopback', 'on']]:
                    p = invoke(['/bin/network-probe', 'loopback', str(blocked_port), proxy_abstract], flags=flags, timeout_ms=4000)
                    assert 'loopback_verified=1' in p.stdout, p.stdout

                # Without --net-allow-private, loopback/localhost/metadata stay blocked even if listed.
                priv_rep = Path(temporary) / 'proxy-private-report.json'
                p = suite.execute(
                    [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                     '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                     '--timeout-ms', '4000', '--net', 'proxy',
                     '--net-allow', f'127.0.0.1:{echo_port}',
                     '--net-allow', f'localhost:{echo_port}',
                     '--net-allow', '169.254.169.254:80',
                     '--report', str(priv_rep), '--',
                     '/bin/network-probe', 'proxy-private-blocked', str(echo_port), proxy_abstract],
                    capture_output=True, text=True, timeout=8,
                )
                assert p.returncode == 0 and 'private_blocked=1' in p.stdout, (p.returncode, p.stdout, p.stderr)
                priv_doc = json.loads(priv_rep.read_text())
                assert priv_doc['network']['connections_allowed'] == 0, priv_doc
                assert priv_doc['network']['connections_denied'] == 4, priv_doc

                # Enforce --max-net-bytes and --max-net-conns end-to-end.
                lim_rep = Path(temporary) / 'proxy-limits-report.json'
                p = suite.execute(
                    [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                     '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                     '--timeout-ms', '4000', '--net', 'proxy', '--net-allow-private',
                     '--net-allow', f'127.0.0.1:{echo_port}',
                     '--max-net-bytes', '16', '--max-net-conns', '1',
                     '--report', str(lim_rep), '--',
                     '/bin/network-probe', 'proxy-limits', str(echo_port)],
                    capture_output=True, text=True, timeout=8,
                )
                assert p.returncode == 0 and 'proxy_limits_ok=1' in p.stdout, (p.returncode, p.stdout, p.stderr)
                lim_doc = json.loads(lim_rep.read_text())
                assert lim_doc['network']['bytes_sent'] + lim_doc['network']['bytes_received'] <= 16, lim_doc
                assert lim_doc['network']['connections_allowed'] == 1, lim_doc
                assert lim_doc['network']['connections_denied'] >= 1, lim_doc
                assert not suite.groups() and not suite.storage()
            finally:
                proxy_stop.set()
                http_srv.close()
                echo_srv.close()
                blocked_srv.close()
                proxy_unix.close()
                t_http.join(timeout=2)
                t_echo.join(timeout=2)
            passed('host-mediated HTTP/HTTPS/SOCKS5 proxy allowlist, private-IP blocking, and byte/connection caps')
            invoke(['/bin/security-probe', 'hostpaths', str(host_marker), str(os.getpid())])
            assert host_marker.read_text() == 'host sentinel: must not be visible in the sandbox'
            passed('host files and host proc are hidden through absolute paths, symlinks, traversal and proc root links')
            for mode in ['state', 'inherit', 'setuid-exec', 'syscalls', 'files', 'pid1']:
                invoke(['/bin/security-probe', mode])
            with tempfile.TemporaryFile() as inherited:
                os.environ['SANDBOX_HOST_SECRET_TEST'] = 'must not leak'
                invoke(['/bin/security-probe', 'fds'], pass_fds=[inherited.fileno()])
                del os.environ['SANDBOX_HOST_SECRET_TEST']
            invoke(['/bin/sh', '-c', 'echo custom > /etc/allowed'], flags=['--writable', '/etc'])
            passed('capability/privilege locks, seccomp, Landlock, fork/exec/thread inheritance, and FD/environment cleanup')
            # Wisp's own init is PID 1; the command is its child.
            p = invoke(['/bin/sh', '-ec', 'test "$$" -ne 1; test "$PPID" -eq 1; test "$(id -u)" -eq 0'])
            assert p.stdout == ''
            p = invoke(['/bin/busybox', 'printf', '<%s>', 'hello world', '', '$(id); *', '--help'])
            assert p.stdout == '<hello world><><$(id); *><--help>'
            assert invoke(['/bin/cat'], stdin='input\n').stdout == 'input\n'
            invoke(['/bin/sh', '-c', 'exit 42'], expected=42)
            invoke(['/missing-command'], expected=127)
            passed('namespaces, arguments, stdin, and exit statuses')
            # The sandbox has its own session and process group: kill(0, ...) from
            # the workload must reach neither the supervisor nor its caller, so the
            # timeout still fires and the supervisor survives. A new session keeps
            # this runner safe if that regresses.
            started = time.monotonic()
            invoke(['/bin/sh', '-c', 'kill -STOP 0; sleep 30'], timeout_ms=1000, expected=124,
                   start_new_session=True)
            assert time.monotonic() - started < 4, 'timeout delayed by kill(0, SIGSTOP)'
            invoke(['/bin/sh', '-c', 'kill -KILL 0; sleep 30'], expected=137, start_new_session=True)
            passed('workload process-group signals cannot stop or kill the supervisor')

            # --workdir, --env, --stats-json, and --report structured JSON output.
            os.environ['SANDBOX_HOST_SECRET_TEST'] = 'must not leak'
            try:
                p = invoke(
                    ['/bin/sh', '-ec', 'printf "%s|%s|%s|%s|%s|%s" "$(pwd)" "$HOME" "$EXPR" "${EMPTY-unset}" "$LANG" "${SANDBOX_HOST_SECRET_TEST-clean}"'],
                    flags=['--workdir', '/workspace', '--env', 'HOME=/tmp', '--env', 'EXPR=a=b=c',
                           '--env', 'EMPTY=', '--env', 'LANG=C.UTF-8'],
                )
                assert p.stdout == '/workspace|/tmp|a=b=c||C.UTF-8|clean', p.stdout
            finally:
                del os.environ['SANDBOX_HOST_SECRET_TEST']
            assert 'MUST_NOT_EXECUTE' not in invoke(
                ['/bin/sh', '-c', 'echo MUST_NOT_EXECUTE'],
                flags=['--workdir', '/missing-workdir'],
                expected=125,
            ).stdout
            invoke(flags=['--workdir', '/missing-workdir', '--check'], expected=125)
            rep_dir = Path(temporary) / 'report-test'
            rep_dir.mkdir()
            rep_ok = rep_dir / 'ok.json'
            rep_export = rep_dir / 'exported.txt'
            p = suite.execute(
                [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                 '--workdir', '/workspace', '--export', f'/workspace/out.txt:{rep_export}',
                 '--report', str(rep_ok), '--', '/bin/sh', '-ec', 'printf "hello" > out.txt; printf "pure-stdout"'],
                capture_output=True, text=True, timeout=8,
            )
            assert p.returncode == 0 and p.stdout == 'pure-stdout' and p.stderr == '', (p.returncode, p.stdout, p.stderr)
            doc = json.loads(rep_ok.read_text())
            assert doc['schema'] == 1 and doc['kind'] == 'run' and doc['status'] == 'exited' and doc['exit_code'] == 0, doc
            assert doc['timed_out'] is False and doc['oom_killed'] is False and doc['error'] is None, doc
            assert doc['wall_ms'] >= 0 and doc['cgroup']['memory_peak_bytes'] > 0, doc
            assert doc['exports'] == {'entries': 1, 'bytes': 5}, doc
            assert rep_export.read_text() == 'hello'
            p = suite.execute(
                [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                 '--stats-json', '--', '/bin/echo', 'stdout-only'],
                capture_output=True, text=True, timeout=8,
            )
            assert p.returncode == 0 and p.stdout == 'stdout-only\n', (p.returncode, p.stdout, p.stderr)
            stderr_doc = json.loads(p.stderr.strip())
            assert stderr_doc['schema'] == 1 and stderr_doc['status'] == 'exited' and stderr_doc['exit_code'] == 0, stderr_doc
            rep_oom = rep_dir / 'oom.json'
            p = suite.execute(
                [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                 '--report', str(rep_oom), '--', '/bin/resource-probe', 'memory'],
                capture_output=True, text=True, timeout=8,
            )
            assert p.returncode == 137, (p.returncode, p.stderr)
            oom_doc = json.loads(rep_oom.read_text())
            assert oom_doc['status'] == 'oom' and oom_doc['oom_killed'] is True and oom_doc['exit_code'] == 137, oom_doc
            assert oom_doc['cgroup']['memory_events']['oom_kill'] > 0, oom_doc
            rep_to = rep_dir / 'timeout.json'
            p = suite.execute(
                [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                 '--timeout-ms', '200', '--report', str(rep_to), '--', '/bin/resource-probe', 'cpu'],
                capture_output=True, text=True, timeout=8,
            )
            assert p.returncode == 124, (p.returncode, p.stderr)
            to_doc = json.loads(rep_to.read_text())
            assert to_doc['status'] == 'timeout' and to_doc['timed_out'] is True and to_doc['exit_code'] == 124, to_doc
            rep_link = rep_dir / 'symlink.json'
            rep_link.symlink_to(host_marker)
            p = suite.execute(
                [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--report', str(rep_link), '--', '/bin/echo', 'MUST_NOT_EXECUTE'],
                capture_output=True, text=True, timeout=8,
            )
            assert p.returncode == 125 and 'must not be a symlink' in p.stderr and 'MUST_NOT_EXECUTE' not in p.stdout
            assert host_marker.read_text() == 'host sentinel: must not be visible in the sandbox'
            assert not suite.groups() and not suite.storage()
            passed('workdir, explicit env, and structured JSON reporting across exit, export, OOM, timeout, and symlink checks')
            invoke(['/bin/sh', '-c', '''set -eu
                test "$(ls /dev)" = "$(printf 'fd\nnull\nrandom\nshm\nstderr\nstdin\nstdout\nurandom\nzero')"
                for d in null zero random urandom; do test -c /dev/$d; done
                printf discarded > /dev/null
                test "$(wc -c < /dev/null)" -eq 0
                test "$(od -An -tx1 -N16 /dev/zero | tr -d ' \n')" = 00000000000000000000000000000000
                test "$(head -c 32 /dev/random | wc -c)" -eq 32
                test "$(head -c 32 /dev/urandom | wc -c)" -eq 32
                printf changed > /etc/alpine-release
                mkdir /run-only; touch /run-only/file; chmod 000 /run-only
            '''], flags=['--writable', '/'])
            # Standard-stream links and shared memory, without any --writable option.
            p = invoke(['/bin/sh', '-c', '''set -eu
                echo out > /dev/stdout; echo err > /dev/stderr
                test "$(echo in | cat /dev/stdin)" = in
                test "$(echo in | cat /dev/fd/0)" = in
                echo data > /dev/shm/file; test "$(cat /dev/shm/file)" = data
                printf '#!/bin/sh\n' > /dev/shm/run; chmod +x /dev/shm/run; ! /dev/shm/run 2>/dev/null
                ! touch /dev/new 2>/dev/null
                ! ln -sf /tmp /dev/fd 2>/dev/null
                ! dd if=/dev/zero of=/dev/shm/big bs=1M count=3 2>/dev/null
            '''], flags=['--disk', '2MiB'])
            assert p.stdout == 'out\n' and p.stderr.startswith('err\n'), (p.stdout, p.stderr)
            invoke(['/bin/sh', '-c', 'test ! -e /dev/shm/file && test ! -e /run-only && ! grep -q changed /etc/alpine-release'])
            assert snapshot(rootfs) == baseline
            passed('minimal devices, disposable changes, and unchanged base')

            # Input staging and repeatable artifact export (normal, non-zero, timeout, whiteouts).
            io_dir = Path(temporary) / 'artifacts-test'
            io_dir.mkdir()
            in_dir = io_dir / 'host-input-dir'
            (in_dir / 'nested').mkdir(parents=True)
            (in_dir / 'nested/data.txt').write_text('seed-data')
            (in_dir / 'nested/link.txt').symlink_to('../nested/data.txt')
            in_file = io_dir / 'readonly-input.txt'
            in_file.write_text('readonly-seed')
            out_ws = io_dir / 'out-ws'
            out_tmp = io_dir / 'out-summary.txt'
            invoke(flags=['--input', f'{in_dir}:/workspace/in', '--input', f'{in_file}:/inputs/ro.txt',
                          '--export', f'/workspace/out:{out_ws}', '--export', f'/tmp/summary.txt:{out_tmp}', '--check'])
            assert not out_ws.exists() and not out_tmp.exists()
            invoke(['/bin/sh', '-c', '''set -eu
                test "$(cat /inputs/ro.txt)" = readonly-seed
                ! sh -c 'echo nope >> /inputs/ro.txt' 2>/dev/null
                test "$(cat /workspace/in/nested/data.txt)" = seed-data
                test "$(cat /workspace/in/nested/link.txt)" = seed-data
                printf modified > /workspace/in/nested/data.txt
                mkdir -p /workspace/out/sub /workspace/out/locked
                printf "result-body" > /workspace/out/sub/result.txt
                chmod 4777 /workspace/out/sub/result.txt
                ln -s sub/result.txt /workspace/out/latest.txt
                printf "locked-body" > /workspace/out/locked/file.txt
                chmod 000 /workspace/out/locked/file.txt /workspace/out/locked
                rm -f /etc/resolv.conf
                printf "done" > /tmp/summary.txt
            '''], flags=['--writable', '/etc',
                         '--input', f'{in_dir}:/workspace/in',
                         '--input', f'{in_file}:/inputs/ro.txt',
                         '--export', f'/workspace/out:{out_ws}',
                         '--export', f'/tmp/summary.txt:{out_tmp}',
                         '--export', f'/etc:{io_dir / "out-etc"}'])
            assert (in_dir / 'nested/data.txt').read_text() == 'seed-data'
            assert (out_ws / 'sub/result.txt').read_text() == 'result-body'
            assert ((out_ws / 'sub/result.txt').lstat().st_mode & 0o7777) == 0o0755
            assert os.readlink(out_ws / 'latest.txt') == 'sub/result.txt'
            assert (out_ws / 'locked/file.txt').read_text() == 'locked-body'
            assert out_tmp.read_text() == 'done'
            assert not (io_dir / 'out-etc/resolv.conf').exists(), 'overlay whiteout leaked into export'
            # Non-zero exit and timeout still export partial artifacts and skip uncreated ones.
            fail_out = io_dir / 'fail-out'
            fail_missing = io_dir / 'fail-missing.txt'
            invoke(['/bin/sh', '-c', 'printf partial > /workspace/partial.log; exit 7'],
                   flags=['--export', f'/workspace:{fail_out}', '--export', f'/workspace/never.txt:{fail_missing}'],
                   expected=7)
            assert (fail_out / 'partial.log').read_text() == 'partial'
            assert not fail_missing.exists()
            timeout_out = io_dir / 'timeout-out'
            invoke(['/bin/sh', '-c', 'printf before-timeout > /workspace/trace.txt; sleep 5'],
                   flags=['--export', f'/workspace:{timeout_out}'],
                   expected=124, timeout_ms=300)
            assert (timeout_out / 'trace.txt').read_text() == 'before-timeout'
            # Signal interruption skips export and leaves no partial destination.
            sig_out = io_dir / 'sigterm-out'
            proc = suite.start([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                                '--memory', '32MiB', '--pids', '16', '--timeout-ms', '10000',
                                '--export', f'/workspace:{sig_out}', '--',
                                '/bin/sh', '-c', 'printf interrupted > /workspace/nope.txt; echo ready; sleep 10'],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            readable, _, _ = select.select([proc.stdout], [], [], 3)
            assert readable and proc.stdout.readline().strip() == 'ready'
            proc.send_signal(signal.SIGTERM)
            _, stderr = proc.communicate(timeout=5)
            assert proc.returncode == 143, (proc.returncode, stderr)
            assert not sig_out.exists()
            assert not suite.groups() and not suite.storage()
            assert snapshot(rootfs) == baseline
            passed('input staging and repeatable artifact export across exit, failure, timeout, and whiteouts')

            # Adversarial export checks: symlink escapes, chains, ancestor links, FIFOs, sparse bombs.
            for name, cmd, extra_flags in [
                ('abs-link', f'ln -s "{host_marker}" /workspace/leak.txt', []),
                ('rel-link', 'mkdir -p /workspace/a && ln -s ../../etc/passwd /workspace/a/escape', []),
                ('chain-link', 'mkdir -p /workspace/a && ln -s .. /workspace/a/sub && ln -s sub/.. /workspace/a/escape', []),
                ('fifo', 'mkfifo /workspace/pipe', []),
                ('sparse-bomb', 'truncate -s 4M /workspace/bomb', ['--max-export-bytes', '64KiB']),
                ('entry-flood', 'mkdir -p /workspace/d && touch /workspace/d/1 /workspace/d/2 /workspace/d/3', ['--max-export-files', '3']),
            ]:
                bad_dest = io_dir / f'bad-{name}'
                p = invoke(['/bin/sh', '-c', cmd],
                           flags=[*extra_flags, '--export', f'/workspace:{bad_dest}'], expected=125)
                assert not bad_dest.exists(), (name, p.stderr)
            anc_dest = io_dir / 'bad-ancestor.txt'
            invoke(['/bin/sh', '-c', f'ln -s "{host_marker.parent}" /workspace/sub'],
                   flags=['--export', f'/workspace/sub/{host_marker.name}:{anc_dest}'], expected=125)
            assert not anc_dest.exists()
            assert host_marker.read_text() == 'host sentinel: must not be visible in the sandbox'
            passed('export rejects symlink traversal, symlink chains, special files, and size/entry floods')
            p = invoke(['/bin/resource-probe', 'pids'])
            assert 'pid_limit_reached=1' in p.stdout
            assert 'pids.events: max 0' not in p.stderr
            passed('bounded PID exhaustion is contained')
            p = invoke(['/bin/resource-probe', 'memory'], expected=137)
            events = next(line for line in p.stderr.splitlines() if line.startswith('memory.events:'))
            memory_fields = dict(part.strip().split() for part in events[len('memory.events: '):].split(';'))
            assert int(memory_fields['oom_kill']) > 0, p.stderr
            passed('bounded memory exhaustion triggers cgroup OOM')
            p = invoke(['/bin/resource-probe', 'cpu'], expected=124)
            stats = next(line for line in p.stderr.splitlines() if line.startswith('cpu.stat:'))
            fields = dict(part.strip().split() for part in stats[len('cpu.stat: '):].split(';'))
            assert int(fields['nr_throttled']) > 0, stats
            passed('CPU quota throttles; timeout kills the group')
            p = invoke(['/bin/resource-probe', 'disk'], flags=['--disk', '2MiB'])
            assert 'disk_limit_reached=1' in p.stdout, p.stdout
            p = invoke(['/bin/resource-probe', 'inodes'], flags=['--disk-inodes', '32'])
            assert 'inode_limit_reached=1' in p.stdout, p.stdout
            p = invoke(['/bin/sh', '-c', 'printf "#!/bin/sh\\necho exec-ok\\n" > /workspace/run.sh && chmod 700 /workspace/run.sh && /workspace/run.sh'],
                       flags=['--disk', '2MiB'])
            assert p.stdout.strip() == 'exec-ok', p.stdout
            big_input = io_dir / 'big-input.bin'
            big_input.write_bytes(b'x' * (2 * 1024 * 1024))
            p = invoke(['/bin/sh', '-c', 'wc -c < /inputs/big.bin'],
                       flags=['--disk', '1MiB', '--input', f'{big_input}:/inputs/big.bin'])
            assert p.stdout.strip() == str(2 * 1024 * 1024), p.stdout
            passed('bounded scratch disk bytes and inodes enforce ENOSPC without counting read-only inputs')
            # Missing controllers and kernel-rounded settings must fail closed.
            not_enabled = parent / 'test-no-controllers'
            not_enabled.mkdir()
            try:
                p = suite.execute([str(binary), '--rootfs', str(rootfs),
                    '--cgroup-parent', str(not_enabled), '--', '/bin/echo', 'MUST_NOT_EXECUTE'],
                    capture_output=True, text=True, timeout=8)
                assert p.returncode == 125 and 'MUST_NOT_EXECUTE' not in p.stdout
                assert 'controller is not enabled' in p.stderr
            finally:
                not_enabled.rmdir()
            p = suite.execute([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                '--memory', '1', '--', '/bin/echo', 'MUST_NOT_EXECUTE'],
                capture_output=True, text=True, timeout=8)
            assert p.returncode == 125 and 'verification failed' in p.stderr, p.stderr
            assert 'MUST_NOT_EXECUTE' not in p.stdout
            p = suite.execute([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                '--disk', '1', '--', '/bin/echo', 'MUST_NOT_EXECUTE'],
                capture_output=True, text=True, timeout=8)
            assert p.returncode == 125 and 'verification failed' in p.stderr, p.stderr
            assert 'MUST_NOT_EXECUTE' not in p.stdout
            assert not suite.groups()
            assert not suite.storage()
            passed('missing controllers and altered limit readback fail closed')
            # A later setup failure must not execute a command or leak mounts/cgroups.
            assert 'MUST_NOT_EXECUTE' not in invoke(['/bin/sh', '-c', 'echo MUST_NOT_EXECUTE'], flags=['--writable', '/missing-path'], expected=125).stdout
            (rootfs / 'dev').rename(rootfs / 'dev-saved')
            (rootfs / 'dev').symlink_to('dev-saved')
            assert 'MUST_NOT_EXECUTE' not in invoke(['/bin/sh', '-c', 'echo MUST_NOT_EXECUTE'], expected=125).stdout
            passed('unavailable setup features fail before workload execution')
            (rootfs / 'dev').unlink()
            (rootfs / 'dev-saved').rename(rootfs / 'dev')
            for feature, message in [('landlock', 'enforce Landlock'), ('seccomp', 'install required seccomp')]:
                p = suite.execute([str(failure_helper), feature, str(binary), '--rootfs', str(rootfs),
                    '--cgroup-parent', str(parent), '--', '/bin/echo', 'MUST_NOT_EXECUTE'],
                    capture_output=True, text=True, timeout=8)
                assert p.returncode == 125 and message in p.stderr, (feature, p.returncode, p.stderr)
                assert 'MUST_NOT_EXECUTE' not in p.stdout
                assert not suite.groups()
                assert not suite.storage()
            passed('unavailable Landlock or seccomp aborts startup without executing the workload')
            p = suite.execute([str(failure_helper), 'network', str(binary), '--rootfs', str(rootfs),
                '--cgroup-parent', str(parent), '--', '/bin/echo', 'MUST_NOT_EXECUTE'],
                capture_output=True, text=True, timeout=8)
            assert p.returncode != 0 and 'unshare' in p.stderr, (p.returncode, p.stderr)
            assert 'MUST_NOT_EXECUTE' not in p.stdout
            assert not suite.groups()
            assert not suite.storage()
            passed('unavailable network namespace aborts startup without executing the workload')

            invoke(['/bin/resource-probe', 'orphans'])
            invoke(['/bin/resource-probe', 'tree'], expected=124)
            passed('leftover detached descendants are removed on normal exit and timeout')

            def begin_tree():
                args = [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                        '--state-dir', str(state_dir),
                        '--memory', '32MiB', '--pids', '16', '--timeout-ms', '10000',
                        '--', '/bin/resource-probe', 'tree']
                return suite.start(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

            def ready(process):
                readable, _, _ = select.select([process.stdout], [], [], 3)
                assert readable and process.stdout.readline().strip() == 'tree-ready', 'payload never became ready'

            for number in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]:
                process = begin_tree()
                ready(process)
                process.send_signal(number)
                stdout, stderr = process.communicate(timeout=5)
                assert process.returncode == 128 + number, (number, process.returncode, stderr)
                assert 'interrupted by signal' in stderr
                assert not suite.groups() and not suite.storage()
            passed('SIGINT, SIGTERM and SIGHUP kill detached descendants and clean all resources')

            process = begin_tree()
            deadline = time.monotonic() + 3
            while not list(Path('/tmp').glob(f'wisp-{process.pid}-*')):
                assert process.poll() is None and time.monotonic() < deadline, 'startup never created run storage'
                time.sleep(0.0005)
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 143, (process.returncode, stderr)
            assert not suite.groups() and not suite.storage()
            passed('startup cancellation cleans partially prepared resources')

            process = begin_tree()
            ready(process)
            killed_pid = process.pid
            process.kill()
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == -signal.SIGKILL
            # Check containment BEFORE recovery: descendants must stop on their
            # own without any external kill sent to the sandbox cgroup.
            suite.wait_empty(suite.groups())
            assert list(state_dir.glob(f'wisp-{killed_pid}-*.state')), 'missing crash state record'
            # Start a second live sandbox in the same state-dir and verify
            # `wisp --recover` reclaims ONLY the SIGKILLed orphan.
            live = suite.start([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                                '--state-dir', str(state_dir),
                                '--memory', '32MiB', '--pids', '16', '--timeout-ms', '10000',
                                '--', '/bin/sh', '-c', 'echo live-ready; IFS= read -r line; echo "got:$line"'],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            readable, _, _ = select.select([live.stdout], [], [], 3)
            assert readable and live.stdout.readline().strip() == 'live-ready'
            rec = subprocess.run([str(binary), '--recover', '--state-dir', str(state_dir)],
                                 capture_output=True, text=True, timeout=8)
            assert rec.returncode == 0, (rec.returncode, rec.stdout, rec.stderr)
            assert rec.stdout.strip() == 'recovered=1 active=1 failed=0', (rec.stdout, rec.stderr)
            assert not list(Path('/tmp').glob(f'wisp-{killed_pid}-*'))
            assert not [g for g in suite.groups() if g.name.startswith(f'wisp-{killed_pid}-')]
            # The live run must remain healthy and clean up its own record on exit.
            live_out, live_err = live.communicate(input='ok\n', timeout=5)
            assert live.returncode == 0 and live_out.strip() == 'got:ok', (live.returncode, live_out, live_err)
            assert not suite.groups() and not suite.storage()
            assert not list(state_dir.glob('*.state'))
            passed('SIGKILL stops descendants; wisp --recover reclaims orphans while leaving live runs intact')

            # A workload that execs from a non-leader thread loses its own
            # parent-death signal; containment must still hold through PID 1.
            process = suite.start([str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                                   '--state-dir', str(state_dir),
                                   '--memory', '32MiB', '--pids', '16', '--timeout-ms', '10000',
                                   '--', '/bin/security-probe', 'threadexec'],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            ready(process)
            process.kill()
            process.communicate(timeout=5)
            suite.wait_empty(suite.groups())
            rec = subprocess.run([str(binary), '--recover', '--state-dir', str(state_dir)],
                                 capture_output=True, text=True, timeout=8)
            assert rec.returncode == 0 and rec.stdout.strip() == 'recovered=1 active=0 failed=0', (rec.stdout, rec.stderr)
            assert not suite.groups() and not suite.storage()
            passed('SIGKILL containment holds after the workload execs from a thread')

            # --readonly mounts inside writable /workspace and --allow-cmd Landlock EXECUTE.
            ro_dir = Path(temporary) / 'readonly-test'
            (ro_dir / 'tests').mkdir(parents=True)
            (ro_dir / 'tests/check.txt').write_text('immutable-test')
            (ro_dir / 'locked.txt').write_text('immutable-file')
            invoke(
                ['/bin/sh', '-ec', '''
                    test "$(cat /workspace/tests/check.txt)" = immutable-test
                    test "$(cat /workspace/locked.txt)" = immutable-file
                    ! sh -c 'echo hack > /workspace/tests/check.txt' 2>/dev/null
                    ! sh -c 'touch /workspace/tests/new' 2>/dev/null
                    ! rm -f /workspace/tests/check.txt 2>/dev/null
                    ! sh -c 'echo hack > /workspace/locked.txt' 2>/dev/null
                    ! rm -f /workspace/locked.txt 2>/dev/null
                    printf ok > /workspace/editable.txt
                    test "$(cat /workspace/editable.txt)" = ok
                '''],
                flags=[
                    '--input', f'{ro_dir / "tests"}:/workspace/tests',
                    '--input', f'{ro_dir / "locked.txt"}:/workspace/locked.txt',
                    '--readonly', '/workspace/tests',
                    '--readonly', '/workspace/locked.txt',
                ],
            )
            # --allow-cmd blocks unauthorized entrypoints at CLI and other binaries/scripts via Landlock EXECUTE.
            p = invoke(['/bin/echo', 'allowed-ok'], flags=['--allow-cmd', '/bin/echo'])
            assert p.stdout.strip() == 'allowed-ok', p.stdout
            p = suite.execute(
                [str(binary), '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--allow-cmd', '/bin/echo', '--', '/bin/sh', '-c', 'echo nope'],
                capture_output=True, text=True, timeout=8,
            )
            assert p.returncode == 2 and 'not permitted by --allow-cmd' in p.stderr, (p.returncode, p.stderr)
            invoke(
                ['/bin/sh', '-ec', '''
                    printf '#!/bin/sh\necho evil\n' > /workspace/evil.sh
                    chmod 700 /workspace/evil.sh
                    ! /workspace/evil.sh 2>/dev/null
                    ! /bin/resource-probe pids 2>/dev/null
                '''],
                flags=['--allow-cmd', '/bin/sh'],
            )
            passed('--readonly bind mounts and --allow-cmd supervisor + Landlock EXECUTE enforcement')

            # Persistent `wisp session` (stdin/stdout JSON) with --eval-mode each (--eval-sandbox fresh),
            # --allow-cmd, --readonly, stray process reaping, and per-command timeout survival.
            eval_dir = Path(temporary) / 'eval-fixtures'
            eval_dir.mkdir()
            hidden_script = eval_dir / 'grade.sh'
            hidden_script.write_text('#!/bin/sh\ntest "$(cat /workspace/answer.txt 2>/dev/null)" = "42" && echo GRADE_PASS\n')
            hidden_script.chmod(0o755)
            pub_file = eval_dir / 'public.txt'
            pub_file.write_text('public-seed')
            sess_report = eval_dir / 'session-report.json'

            sess_input = '\n'.join([
                json.dumps({'cmd': ['/bin/sh', '-c', 'printf 10 > /workspace/answer.txt; sleep 30 &']}),
                json.dumps({'cmd': ['/bin/sh', '-c', 'cat /workspace/answer.txt; ! sh -c "echo x > /workspace/public.txt" 2>/dev/null; printf 42 > /workspace/answer.txt']}),
                json.dumps({'cmd': ['/bin/echo', 'blocked-cmd']}),
                json.dumps({'cmd': ['/bin/sh', '-c', 'sleep 5'], 'timeout_ms': 150}),
                json.dumps({'cmd': ['/bin/sh', '-c', 'cat /workspace/answer.txt']}),
                json.dumps({'op': 'close'}),
            ]) + '\n'
            p = suite.execute(
                [str(binary), 'session', '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                 '--workdir', '/workspace', '--allow-cmd', '/bin/sh',
                 '--input', f'{pub_file}:/workspace/public.txt',
                 '--readonly', '/workspace/public.txt',
                 '--eval-cmd', '/bin/sh', '--eval-arg', '/tests/grade.sh',
                 '--eval-mode', 'each', '--eval-sandbox', 'fresh',
                 '--eval-input', f'{hidden_script}:/tests/grade.sh',
                 '--report', str(sess_report)],
                input=sess_input, capture_output=True, text=True, timeout=15,
            )
            assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
            lines = [json.loads(line) for line in p.stdout.strip().splitlines()]
            assert len(lines) == 6, lines
            assert all(l['schema'] == 1 and l['kind'] == 'command' for l in lines[:5]), lines
            assert lines[5]['schema'] == 1 and lines[5]['kind'] == 'session', lines[5]
            # Cmd 1: wrote 10, eval failed (1 != 42).
            assert lines[0]['exit_code'] == 0 and lines[0]['eval']['exit_code'] == 1, lines[0]
            # Cmd 2: saw 10, wrote 42, fresh hidden evaluator passed!
            assert lines[1]['exit_code'] == 0 and lines[1]['stdout'] == '10', lines[1]
            assert lines[1]['eval']['exit_code'] == 0 and 'GRADE_PASS' in lines[1]['eval']['stdout'], lines[1]
            # Cmd 3: denied by --allow-cmd.
            assert lines[2]['status'] == 'denied' and lines[2]['exit_code'] == 126, lines[2]
            # Cmd 4: per-command timeout without killing session.
            assert lines[3]['status'] == 'timeout' and lines[3]['exit_code'] == 124, lines[3]
            # Cmd 5: session survived timeout and still holds state!
            assert lines[4]['exit_code'] == 0 and lines[4]['stdout'] == '42' and lines[4]['eval']['exit_code'] == 0, lines[4]
            # Final summary & report audit log.
            sdoc = json.loads(sess_report.read_text())
            assert sdoc['kind'] == 'session' and sdoc['status'] == 'exited' and len(sdoc['commands']) == 5, sdoc
            assert not suite.groups() and not suite.storage()
            assert not list(state_dir.glob('*.state'))
            passed('interactive wisp session with state persistence, per-command timeout, stray reaping, --allow-cmd, and --eval-mode each (fresh)')

            # Session PID 1 is a fork of the supervisor. Commands must not read its
            # environment or argv, write its stdout, or chmod its executable.
            bin_copy = Path(temporary) / 'wisp-copy'
            shutil.copyfile(binary, bin_copy)
            bin_copy.chmod(0o755)
            sentinel = 'wisp-session-host-sentinel'
            sess_input = '\n'.join([
                json.dumps({'cmd': ['/bin/security-probe', 'pid1']}),
                json.dumps({'cmd': ['/bin/sh', '-c',
                                    'echo INJECTED-LINE >> /proc/1/fd/1; echo INJECTED-LINE >> /proc/1/fd/2; '
                                    'chmod 700 /proc/1/exe; cat /proc/1/environ /proc/1/cmdline; true']}),
                json.dumps({'op': 'close'}),
            ]) + '\n'
            p = suite.execute(
                [str(bin_copy), 'session', '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                 '--env', f'MARK={sentinel}-argv'],
                input=sess_input, capture_output=True, text=True, timeout=15,
                env={**os.environ, 'WISP_SESSION_SENTINEL': sentinel},
            )
            assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
            out_lines = p.stdout.strip().splitlines()
            assert len(out_lines) == 3, out_lines
            lines = [json.loads(line) for line in out_lines]
            assert lines[0]['exit_code'] == 0, lines[0]
            # An injected line would arrive as its own stdout/stderr line; the summary
            # line legitimately echoes the command text.
            assert 'INJECTED-LINE' not in out_lines and 'INJECTED-LINE' not in p.stderr, (p.stdout, p.stderr)
            assert sentinel not in lines[1]['stdout'], lines[1]
            assert bin_copy.stat().st_mode & 0o7777 == 0o755, oct(bin_copy.stat().st_mode)
            bin_copy.unlink()
            assert not suite.groups() and not suite.storage()
            passed('session PID 1 environment, argv, stdio and executable are unreachable from commands')

            # Fresh-eval staging merges the caller's inputs with candidate files. A
            # directory symlink in the inputs must not redirect a candidate write
            # out of the staging tree onto the host.
            merge_in = Path(temporary) / 'merge-input'
            (merge_in / 'a').mkdir(parents=True)
            (merge_in / 'a' / 'up').symlink_to('..')
            canary = Path(temporary) / 'merge-canary'
            canary.mkdir()
            # From staging cand-N, a/up/a/up/../.. climbs to /tmp when a/up is the input link.
            escape = os.path.relpath(canary, '/tmp')
            merge_report = Path(temporary) / 'merge-report.json'
            invoke(['/bin/sh', '-ec', f'''
                    cd /workspace
                    rm a/up
                    mkdir -p a/up/evil
                    printf MERGE-ESCAPE > a/up/evil/FILE
                    ln -s a/up/a/up/../../{escape} evil
                '''],
                flags=['--input', f'{merge_in}:/workspace', '--eval-cmd', '/bin/true',
                       '--report', str(merge_report)],
                timeout_ms=4000)
            assert list(canary.iterdir()) == [], list(canary.iterdir())
            assert json.loads(merge_report.read_text())['eval'] is not None
            passed('fresh-eval staging never follows input symlinks onto the host')

            # --export-rootfs writes base + changes as a new rootfs that boots on its own.
            derived = Path(temporary) / 'derived-rootfs'
            derived_report = Path(temporary) / 'derived-report.json'
            rootfs_canary = Path(temporary) / 'rootfs-canary'
            rootfs_canary.mkdir()
            p = invoke(['/bin/sh', '-ec', f'''
                    printf derived > /etc/derived-marker
                    rm /etc/motd
                    rm -rf /etc/apk/keys
                    mkdir /etc/apk/keys
                    printf k > /etc/apk/keys/only
                    mkfifo /tmp/planted-fifo
                    printf s > /usr/local/bin/suid-tool
                    chmod 4755 /usr/local/bin/suid-tool
                    ln -s /etc/passwd /workspace/abs-link
                    ln -s {rootfs_canary} /workspace/host-link
                '''],
                flags=['--writable', '/', '--export-rootfs', str(derived), '--report', str(derived_report)],
                timeout_ms=8000)
            assert 'dropped fifo /tmp/planted-fifo' in p.stderr, p.stderr
            doc = json.loads(derived_report.read_text())['rootfs_export']
            assert doc['path'] == str(derived) and doc['entries'] > 0, doc
            assert doc['dropped'] == {'count': 1, 'paths': [{'type': 'fifo', 'path': '/tmp/planted-fifo'}]}, doc
            assert (derived / 'etc/derived-marker').read_text() == 'derived'
            assert not (derived / 'etc/motd').exists() and (rootfs / 'etc/motd').exists()
            assert sorted(os.listdir(derived / 'etc/apk/keys')) == ['only']
            assert not os.path.lexists(derived / 'tmp/planted-fifo')
            assert (derived / 'usr/local/bin/suid-tool').stat().st_mode & 0o7777 == 0o755
            assert os.readlink(derived / 'workspace/abs-link') == '/etc/passwd'
            assert os.readlink(derived / 'workspace/host-link') == str(rootfs_canary)
            assert list(rootfs_canary.iterdir()) == []
            assert not [n for n in os.listdir(temporary) if 'wisp-partial' in n]
            assert snapshot(rootfs) == baseline, 'base rootfs changed'
            # The derived rootfs boots as --rootfs and shows the setup's changes.
            p = suite.execute(
                [str(binary), '--rootfs', str(derived), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                 '--', '/bin/sh', '-ec', 'cat /etc/derived-marker; test ! -e /etc/motd; ls /etc/apk/keys'],
                capture_output=True, text=True, timeout=8)
            assert p.returncode == 0 and p.stdout == 'derivedonly\n', (p.returncode, p.stdout, p.stderr)
            # A failed setup writes nothing.
            failed = Path(temporary) / 'derived-failed'
            p = invoke(['/bin/sh', '-c', 'printf x > /workspace/f; exit 3'], expected=3,
                       flags=['--export-rootfs', str(failed)])
            assert not failed.exists() and '--export-rootfs skipped' in p.stderr, p.stderr
            # Sessions export at close.
            sess_derived = Path(temporary) / 'derived-session'
            p = suite.execute(
                [str(binary), 'session', '--rootfs', str(rootfs), '--cgroup-parent', str(parent),
                 '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16',
                 '--export-rootfs', str(sess_derived)],
                input=json.dumps({'cmd': ['/bin/sh', '-c', 'printf s > /workspace/from-session']}) + '\n'
                + json.dumps({'op': 'close'}) + '\n',
                capture_output=True, text=True, timeout=30)
            assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
            assert (sess_derived / 'workspace/from-session').read_text() == 's'
            assert not suite.groups() and not suite.storage()
            passed('--export-rootfs builds a sanitized, bootable rootfs and writes nothing on failure')

            # wisp import: an OCI layout made from the suite rootfs (gzip layers, a
            # whiteout, a set-id file and devices) imports, boots with --image-config,
            # and keeps every protection; hostile layers never write outside the output.
            import_dir = Path(temporary) / 'import'
            import_dir.mkdir()
            import_canary = import_dir / 'canary'
            import_canary.mkdir()
            (import_canary / 'victim').write_text('keep')
            arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]

            def layer(*members):
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as tf:
                    for item in members:
                        if callable(item):
                            item(tf)
                            continue
                        info, data = item
                        info.mtime = 1700000000
                        tf.addfile(info, io.BytesIO(data) if data is not None else None)
                return buf.getvalue()

            def entry(name, kind=tarfile.REGTYPE, data=b'', mode=0o644, link=''):
                info = tarfile.TarInfo(name)
                info.type, info.mode, info.linkname = kind, mode, link
                info.size = len(data) if kind == tarfile.REGTYPE else 0
                return info, (data if kind == tarfile.REGTYPE else None)

            def make_image(name, layers, cmd=('/bin/sh',)):
                image = import_dir / name
                (image / 'blobs/sha256').mkdir(parents=True)
                def blob(data):
                    digest = hashlib.sha256(data).hexdigest()
                    (image / 'blobs/sha256' / digest).write_bytes(data)
                    return {'digest': 'sha256:' + digest, 'size': len(data)}
                descs = [{'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip', **blob(gzip.compress(raw, mtime=0))}
                         for raw in layers]
                config = json.dumps({'architecture': arch, 'os': 'linux',
                                     'config': {'Env': ['PATH=/usr/bin:/bin', 'FROM_IMAGE=yes'], 'WorkingDir': '/etc',
                                                'Cmd': list(cmd), 'User': 'nobody'},
                                     'rootfs': {'type': 'layers',
                                                'diff_ids': ['sha256:' + hashlib.sha256(raw).hexdigest() for raw in layers]}}).encode()
                manifest = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                                       'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', **blob(config)},
                                       'layers': descs}).encode()
                (image / 'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')
                (image / 'index.json').write_text(json.dumps({'schemaVersion': 2, 'manifests': [
                    {'mediaType': 'application/vnd.oci.image.manifest.v1+json', **blob(manifest)}]}))
                return image

            def run_import(image, out, *flags, expected=0):
                p = subprocess.run([str(binary), 'import', '--image', str(image), '--out', str(out), '--json', *flags],
                                   capture_output=True, text=True, timeout=60)
                assert p.returncode == expected, (p.returncode, p.stdout, p.stderr)
                assert not [n for n in os.listdir(import_dir) if 'wisp-partial' in n]
                return p

            base_layer = layer(lambda tf: tf.add(str(rootfs), arcname='.'))
            upper_layer = layer(entry('etc/.wh.motd'), entry('etc/from-layer', data=b'layer2'),
                                entry('dev/sda', tarfile.BLKTYPE), entry('run/fifo', tarfile.FIFOTYPE),
                                entry('usr/local/bin/suid-tool', data=b's', mode=0o4755))
            good = make_image('good', [base_layer, upper_layer])
            imported = import_dir / 'good-out'
            doc = json.loads(run_import(good, imported).stdout)
            assert doc['schema'] == 1 and doc['kind'] == 'import', doc
            assert doc['status'] == 'imported' and doc['layers'] == 2 and doc['user_ignored'] == 'nobody', doc
            assert {d['path'] for d in doc['dropped']['paths']} == {'/dev/sda', '/run/fifo'}, doc
            new_root = imported / 'rootfs'
            assert (new_root / 'usr/local/bin/suid-tool').stat().st_mode & 0o7777 == 0o755
            assert (new_root / 'bin/setuid-probe').stat().st_mode & 0o7777 == 0o755
            assert not (new_root / 'etc/motd').exists() and (new_root / 'etc/from-layer').read_text() == 'layer2'
            assert json.loads(run_import(good, imported).stdout)['status'] == 'cached'
            p = suite.execute(
                [str(binary), '--rootfs', str(new_root), '--image-config', str(imported / 'wisp-image.json'),
                 '--cgroup-parent', str(parent), '--state-dir', str(state_dir), '--memory', '32MiB', '--pids', '16'],
                input='cat from-layer; test ! -e motd; echo " $(pwd) $FROM_IMAGE"; /bin/security-probe state >&2\n',
                capture_output=True, text=True, timeout=8)
            assert p.returncode == 0 and p.stdout == 'layer2 /etc yes\n', (p.returncode, p.stdout, p.stderr)
            assert not suite.groups() and not suite.storage()

            hostile = {
                'symlink-then-write': [layer(entry('escape', tarfile.SYMTYPE, link=str(import_canary)),
                                             entry('escape/payload', data=b'evil'))],
                'dotdot': [layer(entry('../../outside', data=b'evil'))],
                'absolute': [layer(entry(str(import_canary / 'abs'), data=b'evil'))],
                'hardlink-out': [layer(entry('hl', tarfile.LNKTYPE, link=str(import_canary / 'victim')))],
                'hardlink-dotdot': [layer(entry('hl', tarfile.LNKTYPE, link='../canary/victim'))],
                'whiteout-through-link': [layer(entry('lnk', tarfile.SYMTYPE, link=str(import_canary))),
                                          layer(entry('lnk/.wh.victim'))],
                'cross-layer-symlink': [layer(entry('lib', tarfile.SYMTYPE, link=str(import_canary))),
                                        layer(entry('lib/payload', data=b'evil'))],
            }
            for name, layers in hostile.items():
                out = import_dir / f'{name}-out'
                p = run_import(make_image(name, layers), out, expected=125)
                assert not out.exists(), name
                assert json.loads(p.stdout or '{}') == {} and 'wisp: import:' in p.stderr, (name, p.stderr)
            assert sorted(os.listdir(import_canary)) == ['victim'] and (import_canary / 'victim').read_text() == 'keep'
            assert (import_canary / 'victim').stat().st_nlink == 1
            assert not (import_dir / 'outside').exists() and not (Path(temporary) / 'outside').exists()
            # --sandbox: the same import with parsing and unpacking inside a Wisp sandbox.
            sandboxed = ['--sandbox', '--cgroup-parent', str(parent), '--state-dir', str(state_dir), '--timeout-ms', '60000']
            sb_out = import_dir / 'good-sandboxed'
            sb_doc = json.loads(run_import(make_image('good-sb', [base_layer, upper_layer]), sb_out, *sandboxed).stdout)
            assert sb_doc['status'] == 'imported' and sb_doc['config_digest'] == doc['config_digest'], sb_doc
            assert {d['path'] for d in sb_doc['dropped']['paths']} == {'/dev/sda', '/run/fifo'}, sb_doc
            assert snapshot(sb_out / 'rootfs') == snapshot(new_root), 'sandboxed import differs from host import'
            assert (sb_out / 'wisp-image.json').read_text() == (imported / 'wisp-image.json').read_text()
            assert json.loads(run_import(make_image('good-sb2', [base_layer, upper_layer]), sb_out, *sandboxed).stdout)['status'] == 'cached'
            assert not suite.groups() and not suite.storage()
            for name in ['symlink-then-write', 'hardlink-out', 'whiteout-through-link']:
                out = import_dir / f'{name}-sandboxed'
                p = run_import(import_dir / name, out, *sandboxed, expected=125)
                assert not out.exists() and 'wisp: import:' in p.stderr, (name, p.stderr)
            assert sorted(os.listdir(import_canary)) == ['victim'] and (import_canary / 'victim').read_text() == 'keep'
            assert not suite.groups() and not suite.storage()
            assert not [n for n in os.listdir('/tmp') if n.startswith(f'wisp-import-root-')], 'sandbox rootfs leaked'
            # A small compressed layer that unpacks past the size limit (a tar bomb).
            bomb = make_image('bomb', [layer(entry('zeros', data=bytes(64 << 20)))])
            p = run_import(bomb, import_dir / 'bomb-out', '--max-rootfs-bytes', '16MiB', expected=125)
            assert '--max-rootfs-bytes' in p.stderr and not (import_dir / 'bomb-out').exists(), p.stderr
            # Tampered blobs are refused before anything is unpacked.
            blob_path = next(p for p in (good / 'blobs/sha256').iterdir() if p.stat().st_size == len(gzip.compress(upper_layer, mtime=0)))
            tampered = bytearray(blob_path.read_bytes())
            tampered[len(tampered) // 2] ^= 1
            blob_path.write_bytes(bytes(tampered))
            p = run_import(good, import_dir / 'tampered-out', expected=125)
            assert 'digest' in p.stderr and not (import_dir / 'tampered-out').exists(), p.stderr
            passed('wisp import unpacks OCI layers safely (in-process and --sandbox), boots with --image-config, and refuses hostile or tampered layers')

            # Detached `wisp start` / `wisp exec` / `wisp stop` with --eval-mode end (fresh + export)
            # and --eval-mode each (--eval-sandbox same).
            det_export = eval_dir / 'detached-answer.txt'
            det_report = eval_dir / 'detached-report.json'
            p = suite.execute(
                [str(binary), 'start', '--id', 'bench-det', '--rootfs', str(rootfs),
                 '--cgroup-parent', str(parent), '--state-dir', str(state_dir),
                 '--memory', '32MiB', '--pids', '16', '--idle-timeout-ms', '30000',
                 '--export', f'/workspace/answer.txt:{det_export}',
                 '--eval-cmd', '/bin/sh', '--eval-arg', '/tests/grade.sh',
                 '--eval-mode', 'end', '--eval-sandbox', 'fresh',
                 '--eval-input', f'{hidden_script}:/tests/grade.sh',
                 '--report', str(det_report)],
                capture_output=True, text=True, timeout=10,
            )
            assert p.returncode == 0 and 'id=bench-det ' in p.stdout, (p.returncode, p.stdout, p.stderr)
            try:
                p1 = subprocess.run(
                    [str(binary), 'exec', 'bench-det', '--state-dir', str(state_dir), '--',
                     '/bin/sh', '-c', 'printf 42 > /workspace/answer.txt; echo live-out'],
                    capture_output=True, text=True, timeout=8,
                )
                assert p1.returncode == 0 and p1.stdout == 'live-out\n', (p1.returncode, p1.stdout, p1.stderr)
                p2 = subprocess.run(
                    [str(binary), 'exec', 'bench-det', '--state-dir', str(state_dir),
                     '--workdir', '/workspace', '--env', 'TAG=ok', '--json', '--',
                     '/bin/sh', '-c', 'printf "%s:%s" "$(cat answer.txt)" "$TAG"'],
                    capture_output=True, text=True, timeout=8,
                )
                assert p2.returncode == 0, (p2.returncode, p2.stdout, p2.stderr)
                e2 = json.loads(p2.stdout.strip())
                assert e2['stdout'] == '42:ok' and e2['eval'] is None, e2
                # Verify session control FD is NOT leaked to commands inside detached sessions.
                p3 = subprocess.run(
                    [str(binary), 'exec', 'bench-det', '--state-dir', str(state_dir), '--',
                     '/bin/security-probe', 'fds'],
                    capture_output=True, text=True, timeout=8,
                )
                assert p3.returncode == 0, (p3.returncode, p3.stdout, p3.stderr)
            finally:
                pstop = subprocess.run(
                    [str(binary), 'stop', 'bench-det', '--state-dir', str(state_dir), '--json'],
                    capture_output=True, text=True, timeout=10,
                )
            assert pstop.returncode == 0, (pstop.returncode, pstop.stdout, pstop.stderr)
            stop_doc = json.loads(pstop.stdout.strip())
            assert stop_doc['eval']['exit_code'] == 0 and 'GRADE_PASS' in stop_doc['eval']['stdout'], stop_doc
            assert det_export.read_text() == '42'
            det_rep_doc = json.loads(det_report.read_text())
            assert len(det_rep_doc['commands']) == 3 and det_rep_doc['eval']['exit_code'] == 0, det_rep_doc

            # Same-sandbox evaluator (`--eval-mode each --eval-sandbox same`).
            p = suite.execute(
                [str(binary), 'start', '--id', 'bench-same', '--rootfs', str(rootfs),
                 '--cgroup-parent', str(parent), '--state-dir', str(state_dir),
                 '--memory', '32MiB', '--pids', '16',
                 '--eval-cmd', '/bin/sh', '--eval-arg', '-c',
                 '--eval-arg', 'test "$(cat /workspace/val.txt 2>/dev/null)" = "ok" && echo SAME_OK',
                 '--eval-mode', 'each', '--eval-sandbox', 'same'],
                capture_output=True, text=True, timeout=10,
            )
            assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
            try:
                pe1 = subprocess.run(
                    [str(binary), 'exec', 'bench-same', '--state-dir', str(state_dir), '--json', '--',
                     '/bin/sh', '-c', 'printf no > /workspace/val.txt'],
                    capture_output=True, text=True, timeout=8,
                )
                assert json.loads(pe1.stdout.strip())['eval']['exit_code'] == 1, pe1.stdout
                pe2 = subprocess.run(
                    [str(binary), 'exec', 'bench-same', '--state-dir', str(state_dir), '--json', '--',
                     '/bin/sh', '-c', 'printf ok > /workspace/val.txt'],
                    capture_output=True, text=True, timeout=8,
                )
                e_same = json.loads(pe2.stdout.strip())
                assert e_same['eval']['exit_code'] == 0 and 'SAME_OK' in e_same['eval']['stdout'], e_same
            finally:
                pstop2 = subprocess.run(
                    [str(binary), 'stop', 'bench-same', '--state-dir', str(state_dir)],
                    capture_output=True, text=True, timeout=10,
                )
                assert pstop2.returncode == 0, (pstop2.returncode, pstop2.stderr)
            assert not suite.groups() and not suite.storage()
            assert not list(state_dir.glob('*.state'))
            passed('detached wisp start/exec/stop with live streaming, hidden FD isolation, export, --eval-mode end (fresh), and --eval-mode each (same)')


def main():
    if sys.flags.optimize:
        raise SystemExit('security checks require Python assertions; do not use -O or PYTHONOPTIMIZE')
    if len(sys.argv) not in [4, 5]:
        raise SystemExit('usage: verify_runtime.py BINARY ALPINE_ROOTFS CGROUP_PARENT [REPORT.json]')
    binary, base, parent = (Path(arg).resolve() for arg in sys.argv[1:4])
    def cancel(number, frame):
        for interrupted in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]:
            signal.signal(interrupted, signal.SIG_IGN)
        raise KeyboardInterrupt(f'security runner interrupted by signal {number}')
    for number in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]:
        signal.signal(number, cancel)
    report = {'schema': 1, 'kernel': platform.release(), 'architecture': platform.machine(),
              'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'rootfs': str(base), 'cgroup_parent': str(parent), 'cases': CASES}
    source = Path(__file__).resolve().parent.parent
    files = [*source.glob('*.rs'), *source.joinpath('oci').glob('*.rs'), *source.joinpath('checks').glob('*.py'), *source.joinpath('checks').glob('*.c'), *source.joinpath('checks').glob('*.rs')]
    report['source_sha256'] = {str(path.relative_to(source)): hashlib.sha256(path.read_bytes()).hexdigest()
                               for path in sorted(files)}
    started = time.monotonic()
    status = 0
    try:
        run_checks(binary, base, parent)
        report['status'] = 'pass'
    except BaseException:
        report['status'] = 'fail'
        report['error'] = traceback.format_exc()
        print(report['error'], file=sys.stderr)
        status = 1
    finally:
        report['seconds'] = round(time.monotonic() - started, 4)
        if len(sys.argv) == 5:
            Path(sys.argv[4]).write_text(json.dumps(report, indent=2) + '\n')
    return status

if __name__ == '__main__':
    raise SystemExit(main())
