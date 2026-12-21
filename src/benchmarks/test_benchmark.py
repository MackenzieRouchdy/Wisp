"""Checks for measurement correctness that do not require namespaces or cgroups."""
import argparse
import contextlib
import io
import json
from pathlib import Path
import random
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import benchmark as bench


class MeasurementTests(unittest.TestCase):
    def test_fast_failures_never_improve_percentiles(self):
        rows = [{'status': 'pass', 'elapsed_ms': value} for value in range(1, 101)]
        rows += [{'status': 'fail', 'elapsed_ms': 0.001}] * 100
        summary = bench.summarize(rows)
        self.assertEqual((summary['p50_ms'], summary['p95_ms'], summary['p99_ms']), (50, 95, 99))
        self.assertEqual(summary['failure_rate'], 0.5)
        self.assertEqual(summary['successful'], 100)

    def test_failed_or_unattempted_runs_have_no_latency(self):
        for rows in ([], [{'status': 'fail', 'elapsed_ms': 0.01}]):
            self.assertFalse(any(key.startswith('p50') for key in bench.summarize(rows)))

    def test_schedule_is_reproducible_and_balanced_in_each_round(self):
        first = list(bench.schedule(bench.RUNTIMES, 10, random.Random(42)))
        self.assertEqual(first, list(bench.schedule(bench.RUNTIMES, 10, random.Random(42))))
        self.assertNotEqual(first, list(bench.schedule(bench.RUNTIMES, 10, random.Random(43))))
        for iteration in range(10):
            self.assertCountEqual([name for index, name in first if index == iteration], bench.RUNTIMES)

    def test_unexpected_success_output_is_a_failed_measurement(self):
        suite = Mock()
        suite.execute.return_value = subprocess.CompletedProcess([], 0, 'wrong output', '')
        suite.groups.return_value = []
        suite.storage.return_value = []
        row = bench.invoke('wisp', ['/wisp'], 'expected output', Path('/unused'),
                           argparse.Namespace(timeout_ms=1000), suite)
        self.assertEqual(row['status'], 'fail')
        self.assertEqual(row['stdout'], 'wrong output')

    def test_watchdog_timeout_is_recorded_without_a_success_latency(self):
        suite = Mock()
        suite.execute.side_effect = subprocess.TimeoutExpired(['/wisp'], 1)
        suite.groups.return_value = []
        suite.storage.return_value = []
        row = bench.invoke('wisp', ['/wisp'], '', Path('/unused'),
                           argparse.Namespace(timeout_ms=1000), suite)
        self.assertTrue(row['timed_out'])
        self.assertEqual(row['status'], 'fail')
        self.assertNotIn('p50_ms', bench.summarize([row]))

    def test_fixture_hash_detects_changes_and_does_not_follow_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = root / 'fixture'
            fixture.mkdir()
            file = fixture / 'file'
            file.write_text('before')
            external = root / 'external'
            external.write_text('before')
            (fixture / 'link').symlink_to(external)
            before = bench.tree_digest(fixture)
            external.write_text('after')
            self.assertEqual(bench.tree_digest(fixture), before)
            file.write_text('after')
            self.assertNotEqual(bench.tree_digest(fixture), before)

    def test_arguments_with_shell_metacharacters_remain_literal(self):
        args = bench.arguments(['--rootfs', '/tmp/root fs;$(id)'])
        payload = ['/bin/echo', 'hello; $(id)', '']
        for name in bench.RUNTIMES:
            command = bench.command_for(name, Path('/tmp/runtime with spaces'), args.rootfs,
                                        Path('/delegated'), args, payload)
            self.assertEqual(command[0], '/tmp/runtime with spaces')
            self.assertEqual(command[-3:], payload)
            self.assertIn(str(args.rootfs), command)

    def test_invalid_report_location_does_not_touch_input_rootfs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = root / 'sentinel.json'
            report.write_text('preserve me')
            with contextlib.redirect_stderr(io.StringIO()):
                status = bench.main(['--rootfs', str(root), '--report', str(report), '--runtime', 'bubblewrap'])
            self.assertEqual(status, 1)
            self.assertEqual(report.read_text(), 'preserve me')

    def test_failed_delegation_replaces_an_old_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'rootfs'
            root.mkdir()
            for directory in ('proc', 'dev', 'tmp', 'bin', 'etc'):
                (root / directory).mkdir()
            (root / 'bin/busybox').write_text('fixture')
            (root / 'etc/alpine-release').write_text('fixture')
            report = Path(temporary) / 'report.json'
            report.write_text('{"status":"pass"}')
            with patch.object(bench, 'delegate', side_effect=RuntimeError('no delegation')), \
                    contextlib.redirect_stderr(io.StringIO()):
                status = bench.main(['--rootfs', str(root), '--runtime', 'bubblewrap', '--report', str(report)])
            self.assertEqual(status, 1)
            self.assertEqual(json.loads(report.read_text())['status'], 'fail')

    def test_service_exit_preserves_partial_samples_and_marks_report_failed(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.json'
            args = bench.arguments(['--rootfs', '/unused', '--runtime', 'bubblewrap', '--report', str(report)])
            args.run_id = 'this-invocation'
            rows = [{'status': 'pass', 'elapsed_ms': 12.3}]
            partial = {'run_id': args.run_id, 'status': 'running', 'runtimes': {'bubblewrap': {'samples': rows}}}
            def service(command, **kwargs):
                report.write_text(json.dumps(partial))
                return subprocess.CompletedProcess(command, 137)
            with patch.object(bench.subprocess, 'run', side_effect=service):
                self.assertEqual(bench.delegate(args), 1)
            data = json.loads(report.read_text())
            self.assertEqual(data['status'], 'fail')
            self.assertEqual(data['runtimes']['bubblewrap']['samples'], rows)

    def test_previous_invocations_report_is_never_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.json'
            report.write_text(json.dumps({'run_id': 'old', 'status': 'pass'}))
            args = bench.arguments(['--rootfs', '/unused', '--runtime', 'bubblewrap', '--report', str(report)])
            args.run_id = 'new'
            with patch.object(bench.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)):
                with self.assertRaisesRegex(RuntimeError, 'did not write a report'):
                    bench.delegate(args)


if __name__ == '__main__':
    unittest.main()
