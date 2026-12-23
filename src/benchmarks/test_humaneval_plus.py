"""Unit tests for the HumanEval+ / MBPP+ differential correctness and throughput harness."""
import gzip
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import humaneval_plus as he


class DatasetAndScriptTests(unittest.TestCase):
    def test_load_jsonl_and_gzip_with_limit(self):
        rows = [
            {'task_id': 'HumanEval/0', 'prompt': 'def f(x):\n', 'canonical_solution': '    return x + 1\n',
             'entry_point': 'f', 'test': 'def check(c):\n    assert c(1) == 2\n'},
            {'task_id': 'HumanEval/1', 'prompt': 'def g(x):\n', 'canonical_solution': '    return x * 2\n',
             'entry_point': 'g', 'test': 'def check(c):\n    assert c(3) == 6\n'},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / 'data.jsonl'
            plain.write_text('\n'.join(json.dumps(r) for r in rows) + '\n', encoding='utf-8')
            self.assertEqual(len(he.load_dataset(plain)), 2)
            self.assertEqual(len(he.load_dataset(plain, limit=1)), 1)

            gz = Path(tmp) / 'data.jsonl.gz'
            with gzip.open(gz, 'wt', encoding='utf-8') as stream:
                for row in rows:
                    stream.write(json.dumps(row) + '\n')
            loaded = he.load_dataset(gz)
            self.assertEqual([r['task_id'] for r in loaded], ['HumanEval/0', 'HumanEval/1'])

    def test_build_humaneval_plus_script_executes_cleanly(self):
        item = {
            'task_id': 'HumanEval/0',
            'prompt': 'def add(a, b):\n',
            'canonical_solution': '    return a + b\n',
            'entry_point': 'add',
            'test': 'def check(candidate):\n    assert candidate(1, 2) == 3\n',
            'base_input': [[1, 2], [0, 0]],
            'plus_input': [[-5, 5], [100, 23]],
        }
        script = he.build_problem_script(item, include_evalplus_inputs=True)
        ns = {}
        exec(compile(script, '<humaneval>', 'exec'), ns)
        self.assertIn('_wisp_inputs', ns)
        self.assertEqual(len(ns['_wisp_inputs']), 4)

    def test_build_mbpp_script_executes_cleanly(self):
        item = {
            'task_id': 'Mbpp/1',
            'test_setup_code': 'OFFSET = 1',
            'code': 'def inc(x):\n    return x + OFFSET\n',
            'test_list': ['assert inc(2) == 3'],
            'challenge_test_list': ['assert inc(-1) == 0'],
        }
        script = he.build_problem_script(item)
        exec(compile(script, '<mbpp>', 'exec'), {})

    def test_build_mbpp_plus_assertion_script_executes_cleanly(self):
        item = {
            'task_id': 'Mbpp/2',
            'prompt': '"""Double x."""',
            'canonical_solution': 'def dbl(x):\n    return x * 2\n',
            'entry_point': 'dbl',
            'assertion': 'assert dbl(2) == 4\nassert dbl(-3) == -6\n',
            'base_input': [[2], [-3]],
            'plus_input': [[0], [100]],
        }
        script = he.build_problem_script(item, include_evalplus_inputs=True)
        ns = {}
        exec(compile(script, '<mbpp_plus>', 'exec'), ns)
        self.assertEqual(len(ns['_wisp_inputs']), 4)

    def test_build_bigcodebench_script_executes_unittest(self):
        item = {
            'task_id': 'BigCodeBench/0',
            'code_prompt': 'def task_func(x):\n',
            'canonical_solution': '    return x * 3\n',
            'entry_point': 'task_func',
            'test': (
                'import unittest\n'
                'class TestCases(unittest.TestCase):\n'
                '    def test_basic(self):\n'
                '        self.assertEqual(task_func(4), 12)\n'
            ),
        }
        script = he.build_problem_script(item)
        self.assertIn('unittest.main(verbosity=0)', script)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bcb.py'
            path.write_text(script, encoding='utf-8')
            args = he.arguments(['--rootfs', '/unused', '--dataset', '/unused.jsonl'])
            self.assertEqual(he.run_host(path, args)['verdict'], 'pass')


class VerdictAndSummaryTests(unittest.TestCase):
    def test_classify_wisp_verdicts(self):
        self.assertEqual(he.classify_wisp(0, False, {'status': 'exited'}), 'pass')
        self.assertEqual(he.classify_wisp(1, False, {'status': 'exited'}), 'fail')
        self.assertEqual(he.classify_wisp(137, False, {'status': 'oom'}), 'oom')
        self.assertEqual(he.classify_wisp(124, False, {'status': 'timeout'}), 'timeout')
        self.assertEqual(he.classify_wisp(None, True, None), 'timeout')
        self.assertEqual(he.classify_wisp(125, False, {'status': 'error'}), 'sandbox_error')

    def test_classify_host_verdicts(self):
        self.assertEqual(he.classify_host(0, False), 'pass')
        self.assertEqual(he.classify_host(1, False), 'fail')
        self.assertEqual(he.classify_host(None, True), 'timeout')

    def test_summarize_latencies_excludes_sandbox_errors_from_percentiles(self):
        rows = [{'verdict': 'pass', 'elapsed_ms': float(i)} for i in range(1, 101)]
        rows.append({'verdict': 'sandbox_error', 'elapsed_ms': 0.01})
        summary = he.summarize_latencies(rows)
        self.assertEqual(summary['attempted'], 101)
        self.assertEqual(summary['verdicts']['pass'], 100)
        self.assertEqual(summary['verdicts']['sandbox_error'], 1)
        self.assertEqual((summary['p50_ms'], summary['p95_ms'], summary['p99_ms']), (50.0, 95.0, 99.0))

    def test_wisp_command_includes_required_limits_and_input(self):
        args = he.arguments([
            '--rootfs', '/tmp/py-rootfs',
            '--dataset', '/tmp/he.jsonl',
            '--memory-mib', '128',
            '--disk-mib', '32',
            '--disk-inodes', '2048',
            '--pids', '16',
            '--timeout-ms', '3000',
        ])
        cmd = he.wisp_command(
            Path('/tmp/wisp'), Path('/tmp/py-rootfs'), Path('/sys/fs/cgroup/test'),
            Path('/tmp/run.py'), Path('/tmp/report.json'), args,
        )
        self.assertEqual(cmd[0], '/tmp/wisp')
        self.assertIn('--net', cmd)
        self.assertEqual(cmd[cmd.index('--net') + 1], 'deny')
        self.assertIn('--input', cmd)
        self.assertEqual(cmd[cmd.index('--input') + 1], '/tmp/run.py:/workspace/run.py')
        self.assertEqual(cmd[-2:], ['/usr/bin/python3', '/workspace/run.py'])

    def test_negative_probes_scale_with_limits(self):
        probes = he.negative_probes(memory_mib=256, pids=32)
        ids = [p['task_id'] for p in probes]
        self.assertEqual(
            ids,
            ['probe/wrong_answer', 'probe/syntax_error', 'probe/timeout', 'probe/oom', 'probe/pids_limit'],
        )
        oom_probe = next(p for p in probes if p['task_id'] == 'probe/oom')
        self.assertIn(str(512 * 1024 * 1024), oom_probe['script'])

    def test_bubblewrap_and_isolate_commands_and_meta_classification(self):
        args = he.arguments([
            '--rootfs', '/tmp/py-rootfs',
            '--dataset', '/tmp/he.jsonl',
            '--runtime', 'wisp', '--runtime', 'bubblewrap', '--runtime', 'isolate',
            '--memory-mib', '128', '--pids', '16', '--timeout-ms', '2500',
        ])
        bwrap_cmd = he.bubblewrap_command(Path('/usr/bin/bwrap'), Path('/tmp/py-rootfs'), Path('/tmp/run.py'), args)
        self.assertEqual(bwrap_cmd[0], '/usr/bin/bwrap')
        self.assertIn('--unshare-net', bwrap_cmd)
        self.assertIn('--cap-drop', bwrap_cmd)
        self.assertEqual(bwrap_cmd[-2:], ['/usr/bin/python3', '/workspace/run.py'])

        iso_cmd = he.isolate_command(Path('/usr/bin/isolate'), 3, Path('/tmp/p.meta'), args)
        self.assertEqual(iso_cmd[0], '/usr/bin/isolate')
        self.assertIn('--box-id=3', iso_cmd)
        self.assertIn('--cg-mem=131072', iso_cmd)
        self.assertIn('--processes=16', iso_cmd)

        self.assertEqual(he.classify_isolate(0, False, he.parse_isolate_meta('time:0.02\n')), 'pass')
        self.assertEqual(he.classify_isolate(1, False, he.parse_isolate_meta('status:RE\nexitcode:1\n')), 'fail')
        self.assertEqual(he.classify_isolate(1, False, he.parse_isolate_meta('status:TO\n')), 'timeout')
        self.assertEqual(he.classify_isolate(1, False, he.parse_isolate_meta('status:SG\ncg-oom-killed:1\n')), 'oom')
        self.assertEqual(he.classify_isolate(1, False, he.parse_isolate_meta('status:XX\n')), 'sandbox_error')

    def test_run_host_executes_pass_fail_and_timeout(self):
        args = he.arguments(['--rootfs', '/unused', '--dataset', '/unused.jsonl', '--timeout-ms', '500'])
        with tempfile.TemporaryDirectory() as tmp:
            ok_script = Path(tmp) / 'ok.py'
            ok_script.write_text('assert 2 + 2 == 4\n', encoding='utf-8')
            self.assertEqual(he.run_host(ok_script, args)['verdict'], 'pass')

            bad_script = Path(tmp) / 'bad.py'
            bad_script.write_text('assert 1 == 2\n', encoding='utf-8')
            self.assertEqual(he.run_host(bad_script, args)['verdict'], 'fail')

            slow_script = Path(tmp) / 'slow.py'
            slow_script.write_text('import time; time.sleep(5)\n', encoding='utf-8')
            self.assertEqual(he.run_host(slow_script, args)['verdict'], 'timeout')


if __name__ == '__main__':
    unittest.main()
