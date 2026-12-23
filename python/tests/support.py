"""Shared setup: a fake ``wisp`` on disk and the protocol examples."""

import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(HERE)), "protocol", "examples")

import wisp_sandbox  # noqa: E402

#: The real platform check, saved before any test replaces it.
REQUIRE_LINUX = wisp_sandbox.client._require_linux


def example(name):
    with open(os.path.join(EXAMPLES, name), encoding="utf-8") as f:
        return f.read().strip()


class FakeWispTest(unittest.TestCase):
    """Runs the SDK against tests/fake_wisp.py, on any operating system."""

    scenario = ""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wisp-sdk-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.binary = os.path.join(self.tmp, "wisp")
        with open(os.path.join(HERE, "fake_wisp.py"), encoding="utf-8") as f:
            body = f.read()
        with open(self.binary, "w", encoding="utf-8") as f:
            f.write(f"#!{sys.executable}\n{body}")
        os.chmod(self.binary, 0o755)
        self.log = os.path.join(self.tmp, "argv.log")
        env = {"FAKE_WISP_EXAMPLES": EXAMPLES, "FAKE_WISP_LOG": self.log, "FAKE_WISP_SCENARIO": self.scenario}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        # The SDK refuses to run anything off Linux; the fake binary runs anywhere.
        linux = mock.patch("wisp_sandbox.client._require_linux", lambda: None)
        linux.start()
        self.addCleanup(linux.stop)

    def set_scenario(self, name):
        os.environ["FAKE_WISP_SCENARIO"] = name

    def wisp(self, **kwargs):
        return wisp_sandbox.Wisp(self.binary, **kwargs)

    def calls(self):
        try:
            with open(self.log, encoding="utf-8") as f:
                return [json.loads(line) for line in f]
        except FileNotFoundError:
            return []
