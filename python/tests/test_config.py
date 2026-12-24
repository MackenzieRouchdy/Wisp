import os
import unittest

import support  # noqa: F401  (puts the package on sys.path)
from wisp_sandbox import Eval, Image, Limits, Network, SandboxConfig
from wisp_sandbox.config import merge


class Flags(unittest.TestCase):
    def test_minimal(self):
        self.assertEqual(SandboxConfig(rootfs="/srv/alpine").flags(session=False), ["--rootfs", "/srv/alpine"])

    def test_everything(self):
        cfg = SandboxConfig(
            rootfs="/srv/alpine",
            limits=Limits(memory="256MiB", swap=0, disk=1 << 20, disk_inodes=100, pids=32, cpu_percent=50,
                          timeout_ms=5000, idle_timeout_ms=60000),
            network=Network(mode="proxy", allow=["pypi.org:443"], allow_private=True, max_bytes="1MiB", max_conns=4),
            env={"A": "1", "B": "x=y"},
            workdir="/workspace",
            writable=["/out"],
            readonly=["/workspace/tests"],
            allow_cmd=["/usr/bin/python3"],
            inputs={"/host/task": "/workspace"},
            exports={"/workspace/out.txt": "/host/out.txt"},
            max_export_bytes="2MiB",
            max_export_files=10,
            eval=Eval(cmd="/grader", args=["--strict", ""], mode="each", sandbox="fresh",
                      inputs={"/host/tests": "/tests"}, paths=["/workspace"], workdir="/tests", timeout_ms=2000),
            cgroup_parent="/sys/fs/cgroup/user.slice/wisp",
            state_dir="/var/lib/wisp-state",
        )
        flags = cfg.flags(session=True)
        for expected in (
            ["--rootfs", "/srv/alpine"],
            ["--memory", "256MiB"], ["--swap", "0"], ["--disk", "1048576"], ["--pids", "32"],
            ["--timeout-ms", "5000"], ["--idle-timeout-ms", "60000"],
            ["--net", "proxy"], ["--net-allow", "pypi.org:443"], ["--max-net-conns", "4"],
            ["--env", "A=1"], ["--env", "B=x=y"], ["--workdir", "/workspace"],
            ["--readonly", "/workspace/tests"], ["--allow-cmd", "/usr/bin/python3"],
            ["--input", "/host/task:/workspace"], ["--export", "/workspace/out.txt:/host/out.txt"],
            ["--eval-cmd", "/grader"], ["--eval-arg", "--strict"], ["--eval-arg", ""], ["--eval-mode", "each"],
            ["--eval-input", "/host/tests:/tests"], ["--state-dir", "/var/lib/wisp-state"],
        ):
            joined = "\0".join(flags)
            self.assertIn("\0".join(expected), joined, expected)
        self.assertIn("--net-allow-private", flags)

    def test_loopback_is_independent_of_the_network_mode(self):
        deny = ["--rootfs", "/r"]
        proxy = [*deny, "--net", "proxy"]
        allow = ["--net-allow", "example.com"]
        for loopback, flag in ((None, []), (True, ["--loopback", "on"]), (False, ["--loopback", "off"])):
            self.assertEqual(SandboxConfig(rootfs="/r", network=Network(loopback=loopback)).flags(session=True),
                             deny + flag)
            network = Network(mode="proxy", allow=["example.com"], loopback=loopback)
            self.assertEqual(SandboxConfig(rootfs="/r", network=network).flags(session=True), proxy + flag + allow)

    def test_relative_host_paths_become_absolute(self):
        flags = SandboxConfig(rootfs="alpine", inputs={"task": "/workspace"}).flags(session=False)
        self.assertEqual(flags[1], os.path.abspath("alpine"))
        self.assertEqual(flags[3], os.path.abspath("task") + ":/workspace")

    def test_image_supplies_its_config(self):
        image = Image(rootfs="/img/rootfs", image_config="/img/wisp-image.json", config_digest="sha256:" + "1" * 64)
        self.assertEqual(SandboxConfig(rootfs=image).flags(session=False),
                         ["--rootfs", "/img/rootfs", "--image-config", "/img/wisp-image.json"])


class Validation(unittest.TestCase):
    def bad(self, **kwargs):
        with self.assertRaises((ValueError, TypeError)):
            SandboxConfig(**{"rootfs": "/r", **kwargs}).flags(session=False)

    def test_rejects_mistakes_before_running(self):
        self.bad(workdir="relative")
        self.bad(inputs={"/a:b": "/x"})
        self.bad(env={"A=B": "1"})
        self.bad(env={"A": "nul\0"})
        self.bad(limits=Limits(memory="lots"))
        self.bad(limits=Limits(memory=-1))
        self.bad(limits=Limits(pids=True))
        self.bad(limits=Limits(idle_timeout_ms=1000))  # sessions only
        self.bad(network=Network(allow=["example.com"]))  # needs mode="proxy"
        self.bad(network=Network(mode="host"))
        self.bad(network=Network(loopback="on"))
        self.bad(eval=Eval(cmd="grader"))
        with self.assertRaises(ValueError):
            SandboxConfig().flags(session=False)  # no rootfs

    def test_merge_applies_overrides_and_rejects_unknown_options(self):
        base = SandboxConfig(rootfs="/r", workdir="/w")
        self.assertEqual(merge(base, {"workdir": "/x"}).workdir, "/x")
        self.assertEqual(base.workdir, "/w")
        with self.assertRaises(TypeError):
            merge(base, {"memory": "1MiB"})


if __name__ == "__main__":
    unittest.main()
