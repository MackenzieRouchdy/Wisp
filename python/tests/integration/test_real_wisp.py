"""SDK against a real ``wisp`` binary. Run through run_integration.py, which
sets WISP_BIN, WISP_TEST_ROOTFS and WISP_TEST_CGROUP (a delegated cgroup)."""

import gzip
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import wisp_sandbox as wisp  # noqa: E402

ENABLED = os.environ.get("WISP_SDK_INTEGRATION") == "1"
ROOTFS = os.environ.get("WISP_TEST_ROOTFS", "")
CGROUP = os.environ.get("WISP_TEST_CGROUP", "")
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, "unknown")


def child_cgroups():
    if not CGROUP:
        return []
    return sorted(p.name for p in Path(CGROUP).iterdir() if p.is_dir() and p.name != "manager")


@unittest.skipUnless(ENABLED, "run through run_integration.py")
class RealWisp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="wisp-sdk-it-"))
        cls.state = cls.tmp / "state"
        cls.state.mkdir(mode=0o700)
        cls.w = wisp.Wisp(cgroup_parent=CGROUP, state_dir=cls.state, require_features=["session", "import"])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def tearDown(self):
        # Every run, session and import must leave no cgroup behind.
        self.assertEqual(child_cgroups(), [])

    def run_sh(self, script, **kwargs):
        return self.w.run(["/bin/sh", "-c", script], rootfs=ROOTFS, **kwargs)

    # -- one-shot runs -------------------------------------------------------------

    def test_run_output_exit_code_and_report(self):
        res = self.run_sh("echo out; echo err >&2; exit 3")
        self.assertEqual((res.status, res.exit_code, res.ok), ("exited", 3, False))
        self.assertEqual(res.stdout, b"out\n")
        self.assertEqual(res.stderr, b"err\n")
        self.assertEqual(res.report.kind, "run")
        self.assertGreater(res.report.memory_peak_bytes, 0)

    def test_stdin_env_and_no_host_environment(self):
        os.environ["WISP_SDK_HOST_SECRET"] = "leak"
        try:
            res = self.w.run(["/bin/sh", "-c", 'cat; echo "$A"; env'], rootfs=ROOTFS, stdin="from stdin\n",
                             env={"A": "set"})
        finally:
            del os.environ["WISP_SDK_HOST_SECRET"]
        text = res.stdout_text()
        self.assertTrue(text.startswith("from stdin\nset\n"), text)
        self.assertNotIn("WISP_SDK_HOST_SECRET", text)

    def test_loopback_setting(self):
        script = ("nc -l -p 5555 -e /bin/echo served & sleep 0.3; "
                  "nc -w 1 127.0.0.1 5555 </dev/null || echo unreachable")
        for loopback, expected in ((True, b"served\n"), (False, b"unreachable\n"), (None, b"unreachable\n")):
            with self.subTest(loopback=loopback):
                res = self.run_sh(script, network=wisp.Network(loopback=loopback))
                self.assertEqual(res.stdout, expected, res.stderr)

    def test_timeout_and_memory_limit_are_results(self):
        res = self.run_sh("sleep 5", limits=wisp.Limits(timeout_ms=300))
        self.assertEqual((res.status, res.exit_code, res.timed_out), ("timeout", 124, True))
        res = self.run_sh('x=$(head -c 67108864 /dev/zero | tr "\\0" a); echo ${#x}',
                          limits=wisp.Limits(memory="32MiB", swap=0))
        self.assertTrue(res.oom_killed, res.report.raw)
        self.assertEqual(res.status, "oom")

    def test_inputs_and_exports(self):
        task = self.tmp / "task"
        task.mkdir(exist_ok=True)
        (task / "in.txt").write_text("21")
        out = self.tmp / "answer.txt"
        res = self.run_sh('echo $(( $(cat /task/in.txt) * 2 )) > /workspace/answer.txt',
                          inputs={task: "/task"}, exports={"/workspace/answer.txt": out})
        self.assertTrue(res.ok, res.stderr)
        self.assertEqual(out.read_text(), "42\n")

    def test_wisp_failures_raise(self):
        with self.assertRaises(wisp.WispError):
            self.w.run(["/bin/true"], rootfs=self.tmp / "no-such-rootfs")
        with self.assertRaises(wisp.UsageError):
            self.w.run(["/bin/true"], rootfs=ROOTFS, limits=wisp.Limits(memory=0))

    # -- sessions ------------------------------------------------------------------------

    def test_session_keeps_state_and_survives_a_command_timeout(self):
        with self.w.session(rootfs=ROOTFS, workdir="/workspace") as s:
            self.assertTrue(s.exec(["/bin/sh", "-c", "echo 7 > state"]).ok)
            slow = s.exec(["/bin/sleep", "5"], timeout_ms=300)
            self.assertEqual((slow.status, slow.exit_code), ("timeout", 124))
            again = s.exec(["/bin/cat", "state"], env={"X": "1"})
            self.assertEqual(again.stdout, "7\n")
        self.assertEqual(s.summary.kind, "session")
        self.assertEqual([c.status for c in s.summary.commands], ["exited", "timeout", "exited"])

    def test_session_allow_cmd_and_oom_end(self):
        with self.w.session(rootfs=ROOTFS, allow_cmd=["/bin/sh"],
                            limits=wisp.Limits(memory="32MiB", swap=0)) as s:
            self.assertEqual(s.exec(["/bin/cat", "/etc/hostname"]).status, "denied")
            res = s.exec(["/bin/sh", "-c", 'x=$(head -c 67108864 /dev/zero | tr "\\0" a)'])
            self.assertEqual(res.status, "oom")
            with self.assertRaises(wisp.SessionClosedError):
                s.exec(["/bin/sh", "-c", "true"])
        self.assertEqual(s.summary.status, "oom")

    def test_detached_session(self):
        d = self.w.start("sdk-it", rootfs=ROOTFS)
        try:
            self.assertTrue(d.exec(["/bin/sh", "-c", "echo hi > /tmp/f"]).ok)
            self.assertEqual(d.exec(["/bin/cat", "/tmp/f"]).stdout, "hi\n")
        finally:
            summary = d.stop()
        self.assertEqual(len(summary.commands), 2)

    # -- images and recovery --------------------------------------------------------------

    def oci_layout(self):
        """A one-layer OCI layout made from the test rootfs, with Cmd and Env set."""
        image = self.tmp / "image"
        if image.exists():
            return image
        blobs = image / "blobs" / "sha256"
        blobs.mkdir(parents=True)

        def blob(data):
            digest = hashlib.sha256(data).hexdigest()
            (blobs / digest).write_bytes(data)
            return {"digest": "sha256:" + digest, "size": len(data)}

        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
            tar.add(ROOTFS, arcname=".", filter=lambda t: None if t.isdev() or t.isfifo() else t)
        layer = raw.getvalue()
        config = json.dumps({"architecture": ARCH, "os": "linux",
                             "config": {"Env": ["FROM_IMAGE=yes"], "WorkingDir": "/etc",
                                        "Cmd": ["/bin/sh", "-c", 'echo "$FROM_IMAGE $(pwd)"']},
                             "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}})
        manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                               "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                                          **blob(config.encode())},
                               "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                                           **blob(gzip.compress(layer, mtime=0))}]})
        (image / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        (image / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [
            {"mediaType": "application/vnd.oci.image.manifest.v1+json", **blob(manifest.encode())}]}))
        return image

    def test_import_and_run_with_image_defaults(self):
        out = self.tmp / "imported"
        image = self.w.import_image(self.oci_layout(), out)
        self.assertEqual(image.result.status, "imported")
        self.assertEqual(self.w.import_image(self.oci_layout(), out).result.status, "cached")
        self.assertEqual(wisp.Image.from_dir(out).config_digest, image.config_digest)
        res = self.w.run(["/bin/sh", "-c", 'echo "$FROM_IMAGE $(pwd)"'], rootfs=image)
        self.assertEqual(res.stdout, b"yes /etc\n")

    def test_sandboxed_import_matches(self):
        image = self.w.import_image(self.oci_layout(), self.tmp / "imported-sandboxed", sandbox=True)
        self.assertEqual(image.result.status, "imported")
        with self.assertRaises(wisp.ImageImportError):
            self.w.import_image(self.tmp / "no-such-image", self.tmp / "never")
        self.assertFalse((self.tmp / "never").exists())

    def test_recover_finds_nothing_to_do(self):
        self.assertEqual(self.w.recover().failed, 0)


if __name__ == "__main__":
    unittest.main()
