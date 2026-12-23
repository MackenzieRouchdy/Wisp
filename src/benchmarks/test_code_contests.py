"""Unit tests for the CodeContests differential correctness and throughput harness."""
import gzip
import json
from pathlib import Path
import tempfile
import unittest

import code_contests as cc


def sample_problem():
    return {
        'name': '1000_A. Sample',
        'time_limit': {'seconds': 2, 'nanos': 500_000_000},
        'memory_limit_bytes': 256 * 1024 * 1024,
        'public_tests': {'input': ['1 2\n', '10 20\n'], 'output': ['3\n', '30\n']},
        'private_tests': {'input': ['0 0\n'], 'output': ['0\n']},
        'generated_tests': {'input': [], 'output': []},
        'solutions': {
            'language': [3, 2],
            'solution': [
                'a, b = map(int, input().split())\nprint(a + b)\n',
                '#include <iostream>\nint main(){int a,b;std::cin>>a>>b;std::cout<<a+b<<"\\n";}\n',
            ],
        },
        'incorrect_solutions': {
            'language': [3],
            'solution': ['a, b = map(int, input().split())\nprint(a - b)\n'],
        },
    }


class CodeContestsUnitTests(unittest.TestCase):
    def test_load_and_extract_submissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            gz = Path(tmp) / 'cc.jsonl.gz'
            with gzip.open(gz, 'wt', encoding='utf-8') as stream:
                stream.write(json.dumps(sample_problem()) + '\n')
            problems = cc.load_problems(gz)
            self.assertEqual(len(problems), 1)
            args = cc.arguments([
                '--rootfs', '/unused', '--dataset', str(gz),
                '--lang', 'python3', '--lang', 'cpp',
                '--max-correct', '1', '--max-incorrect', '1', '--max-tests', '2',
            ])
            subs = cc.extract_submissions(problems, args)
            self.assertEqual(len(subs), 3)
            self.assertEqual(subs[0]['timeout_ms'], 2500)
            self.assertEqual(subs[0]['memory_mib'], 256)
            self.assertEqual(len(subs[0]['tests']), 2)

    def test_normalize_output_ignores_trailing_spaces_and_blank_lines(self):
        self.assertEqual(cc.normalize_output('3  \r\n4\t\n\n'), '3\n4')

    def test_verdict_classification(self):
        self.assertEqual(cc.classify_case_wisp(0, False, {'status': 'exited'}, '3 \n', '3\n'), 'accepted')
        self.assertEqual(cc.classify_case_wisp(0, False, {'status': 'exited'}, '4\n', '3\n'), 'wrong_answer')
        self.assertEqual(cc.classify_case_wisp(137, False, {'status': 'oom'}, '', '3\n'), 'oom')
        self.assertEqual(cc.classify_case_wisp(124, False, {'status': 'timeout'}, '', '3\n'), 'timeout')
        self.assertEqual(cc.classify_case_wisp(1, False, {'status': 'exited'}, '', '3\n'), 'runtime_error')
        self.assertEqual(cc.classify_case_wisp(125, False, {'status': 'error'}, '', '3\n'), 'sandbox_error')

    def test_grade_submission_host_accepts_and_rejects(self):
        args = cc.arguments(['--rootfs', '/unused', '--dataset', '/unused.jsonl'])
        subs = cc.extract_submissions([sample_problem()], args)
        with tempfile.TemporaryDirectory() as tmp:
            correct_sub = next(s for s in subs if s['expected_label'] == 'correct')
            wrong_sub = next(s for s in subs if s['expected_label'] == 'incorrect')
            self.assertEqual(cc.grade_submission_host(correct_sub, Path(tmp), args)['verdict'], 'accepted')
            self.assertEqual(cc.grade_submission_host(wrong_sub, Path(tmp), args)['verdict'], 'wrong_answer')


if __name__ == '__main__':
    unittest.main()
