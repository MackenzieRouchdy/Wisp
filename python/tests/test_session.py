import json
import threading
import unittest

from support import FakeWispTest
import wisp_sandbox as wisp


class Sessions(FakeWispTest):
    def test_exec_sends_the_documented_request(self):
        with self.wisp().session(rootfs="/r") as s:
            res = s.exec(["/usr/bin/python3", "main.py"], stdin="input line\n", env={"PYTHONUNBUFFERED": "1"},
                         workdir="/workspace", timeout_ms=5000)
            sent = json.loads(res.stdout)  # the fake echoes the request
            self.assertEqual(sent, {"cmd": ["/usr/bin/python3", "main.py"], "workdir": "/workspace",
                                    "env": {"PYTHONUNBUFFERED": "1"}, "stdin": "input line\n", "timeout_ms": 5000})
            self.assertEqual(json.loads(s.exec(["/bin/true"]).stdout), {"cmd": ["/bin/true"]})
        self.assertEqual(s.summary.kind, "session")
        self.assertTrue(s.closed)
        self.assertEqual(self.calls()[-1][0], "session")

    def test_close_is_idempotent_and_exec_after_close_raises(self):
        s = self.wisp().session(rootfs="/r")
        summary = s.close()
        self.assertIs(s.close(), summary)
        with self.assertRaises(wisp.SessionClosedError) as ctx:
            s.exec(["/bin/true"])
        self.assertIs(ctx.exception.summary, summary)

    def test_oom_ends_the_session(self):
        w = self.wisp()
        self.set_scenario("oom")
        with w.session(rootfs="/r") as s:
            res = s.exec(["/bin/hog"])
            self.assertEqual((res.status, res.exit_code), ("oom", 137))
            self.assertIsNotNone(s.summary)
            with self.assertRaises(wisp.SessionClosedError):
                s.exec(["/bin/true"])

    def test_sandbox_dying_mid_request(self):
        w = self.wisp()
        self.set_scenario("dead")
        s = w.session(rootfs="/r")
        with self.assertRaises(wisp.SessionClosedError) as ctx:
            s.exec(["/bin/true"])
        self.assertEqual(ctx.exception.summary.kind, "session")

    def test_rejected_options_are_a_usage_error(self):
        w = self.wisp()
        self.set_scenario("usage")
        s = w.session(rootfs="/r")
        with self.assertRaises(wisp.UsageError):
            s.exec(["/bin/true"])

    def test_one_request_at_a_time_across_threads(self):
        with self.wisp().session(rootfs="/r") as s:
            results = []

            def work(i):
                results.append(json.loads(s.exec(["/bin/echo", str(i)]).stdout)["cmd"][1])

            threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(sorted(results), [str(i) for i in range(8)])

    def test_bad_arguments_are_refused_before_sending(self):
        with self.wisp().session(rootfs="/r") as s:
            for kwargs in ({"timeout_ms": 0}, {"workdir": "rel"}, {"env": {"": "x"}}, {"stdin": "a\0b"}):
                with self.assertRaises(ValueError):
                    s.exec(["/bin/true"], **kwargs)
            with self.assertRaises(TypeError):
                s.exec("echo hi")

    def test_interrupt_kills_instead_of_waiting(self):
        s = self.wisp().session(rootfs="/r")
        with self.assertRaises(KeyboardInterrupt):
            with s:
                raise KeyboardInterrupt
        self.assertIsNotNone(s._proc.poll())
        self.assert_pipes_closed(s)

    def test_kill_closes_the_pipes_and_ends_the_session(self):
        s = self.wisp().session(rootfs="/r")
        s.exec(["/bin/true"])
        s.kill()
        self.assert_pipes_closed(s)
        s.kill()  # safe to repeat
        self.assertTrue(s.closed)
        with self.assertRaises(wisp.WispError):
            s.exec(["/bin/true"])

    def assert_pipes_closed(self, s):
        for name in ("stdin", "stdout", "stderr"):
            self.assertTrue(getattr(s._proc, name).closed, name)


if __name__ == "__main__":
    unittest.main()
