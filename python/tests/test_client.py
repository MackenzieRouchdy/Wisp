import os
import subprocess
import sys
import unittest
from unittest import mock

from support import REQUIRE_LINUX, FakeWispTest
import wisp_sandbox as wisp


class Discovery(FakeWispTest):
    def test_explicit_path_then_env_then_path(self):
        self.assertEqual(wisp.find_wisp(self.binary), self.binary)
        with mock.patch.dict(os.environ, {"WISP_BIN": self.binary}):
            self.assertEqual(wisp.find_wisp(), self.binary)
        with mock.patch.dict(os.environ, {"PATH": self.tmp}):
            os.environ.pop("WISP_BIN", None)
            self.assertEqual(wisp.find_wisp(), self.binary)

    def test_missing_binary(self):
        with self.assertRaises(wisp.WispNotFoundError):
            wisp.find_wisp(os.path.join(self.tmp, "nope"))
        with mock.patch.dict(os.environ, {"PATH": self.tmp + "/empty"}):
            os.environ.pop("WISP_BIN", None)
            with self.assertRaises(wisp.WispNotFoundError):
                wisp.find_wisp()

    def test_refuses_non_linux(self):
        with mock.patch("wisp_sandbox.client._require_linux", REQUIRE_LINUX), \
                mock.patch.object(sys, "platform", "darwin"):
            with self.assertRaises(wisp.UnsupportedPlatformError):
                wisp.Wisp(self.binary)


class Interrupt(FakeWispTest):
    def test_interrupted_run_leaves_no_process_or_pipes(self):
        w = self.wisp()
        started = []

        def interrupted(proc, *args, **kwargs):
            started.append(proc)
            raise KeyboardInterrupt

        with mock.patch.object(subprocess.Popen, "communicate", interrupted):
            with self.assertRaises(KeyboardInterrupt):
                w.run(["/bin/cat"], rootfs="/r", stdin=b"x")
        (proc,) = started
        self.assertIsNotNone(proc.poll())
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            self.assertTrue(pipe.closed)


class Compatibility(FakeWispTest):
    def test_accepts_a_compatible_binary(self):
        w = self.wisp(require_features=["session", "import"])
        self.assertEqual(w.version.version, "0.2.0")
        self.assertTrue(w.has_feature("eval"))

    def test_refuses_0_1_0(self):
        self.set_scenario("old")
        with self.assertRaisesRegex(wisp.IncompatibleWispError, "0.2.0 or newer"):
            self.wisp()

    def test_refuses_newer_formats(self):
        self.set_scenario("newschema")
        with self.assertRaisesRegex(wisp.IncompatibleWispError, "report"):
            self.wisp()

    def test_refuses_missing_features(self):
        with self.assertRaisesRegex(wisp.IncompatibleWispError, "time-travel"):
            self.wisp(require_features=["time-travel"])


class Runs(FakeWispTest):
    def test_run_returns_output_and_report(self):
        res = self.wisp().run(["/bin/echo", "hi"], rootfs="/srv/alpine", stdin="in\n",
                              limits=wisp.Limits(memory="64MiB"), env={"A": "1"})
        self.assertEqual(res.stdout, b"hi\nin\n")
        self.assertEqual(res.stderr, b"from the command\n")
        self.assertTrue(res.ok)
        self.assertEqual(res.report.run_id, "wisp-4242-1766500000000000000")
        argv = self.calls()[-1]
        self.assertEqual(argv[argv.index("--") + 1:], ["/bin/echo", "hi"])
        self.assertIn("--report", argv)
        self.assertEqual(argv[argv.index("--memory") + 1], "64MiB")
        # Only the variables given are passed in, never the host environment.
        self.assertEqual([argv[i + 1] for i, a in enumerate(argv) if a == "--env"], ["A=1"])

    def test_defaults_from_the_client_apply(self):
        self.wisp(cgroup_parent="/sys/fs/cgroup/x", state_dir=self.tmp).run(["/bin/true"], rootfs="/r")
        argv = self.calls()[-1]
        self.assertEqual(argv[argv.index("--cgroup-parent") + 1], "/sys/fs/cgroup/x")
        self.assertEqual(argv[argv.index("--state-dir") + 1], self.tmp)

    def test_shell_strings_are_refused(self):
        with self.assertRaises(TypeError):
            self.wisp().run("echo hi", rootfs="/r")

    def test_usage_error(self):
        w = self.wisp()
        self.set_scenario("usage")
        with self.assertRaises(wisp.UsageError) as ctx:
            w.run(["/bin/true"], rootfs="/r")
        self.assertEqual(ctx.exception.exit_code, 2)

    def test_setup_error_carries_the_report(self):
        w = self.wisp()
        self.set_scenario("setup")
        with self.assertRaises(wisp.SetupError) as ctx:
            w.run(["/bin/true"], rootfs="/r")
        self.assertIn("not delegated", str(ctx.exception))
        self.assertEqual(ctx.exception.report["status"], "error")


class Images(FakeWispTest):
    def test_import(self):
        image = self.wisp().import_image(self.tmp, os.path.join(self.tmp, "out"), ref="py", sandbox=True,
                                         memory="1GiB")
        self.assertEqual(image.rootfs, "/srv/images/python/rootfs")
        self.assertEqual(image.result.layers, 3)
        argv = self.calls()[-1]
        self.assertEqual(argv[:1], ["import"])
        for flag in ("--sandbox", "--json", "--report"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--memory") + 1], "1GiB")

    def test_sandbox_options_need_sandbox(self):
        with self.assertRaises(ValueError):
            self.wisp().import_image(self.tmp, os.path.join(self.tmp, "out"), memory="1GiB")

    def test_import_failure_uses_the_report(self):
        w = self.wisp()
        self.set_scenario("importfail")
        with self.assertRaisesRegex(wisp.ImageImportError, "does not match its digest"):
            w.import_image(self.tmp, os.path.join(self.tmp, "out"))


class Detached(FakeWispTest):
    def test_start_exec_stop(self):
        w = self.wisp(state_dir=self.tmp)
        s = w.start("job-1", rootfs="/r")
        self.assertTrue(s.socket.endswith("job-1.sock"))
        self.assertTrue(s.exec(["/bin/true"], env={"A": "1"}, timeout_ms=1000).ok)
        exec_argv = self.calls()[-1]
        self.assertEqual(exec_argv[:2], ["exec", "job-1"])
        self.assertIn("--json", exec_argv)
        summary = s.stop()
        self.assertEqual(summary.kind, "session")
        self.assertIs(s.stop(), summary)
        self.assertEqual(self.calls()[-1][:2], ["stop", "job-1"])

    def test_recover(self):
        self.assertEqual(self.wisp().recover(), wisp.RecoveryReport(recovered=1, active=0, failed=0))


if __name__ == "__main__":
    unittest.main()
