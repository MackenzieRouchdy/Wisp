import hashlib
import io
import os
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock

import support  # noqa: F401
import wisp_sandbox as wisp
from wisp_sandbox import _install as inst

NAME = "wisp-v0.2.0-x86_64-linux"


def archive(binary=b"\x7fELF fake", member="wisp"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(f"{NAME}/{member}")
        info.size = len(binary)
        tar.addfile(info, io.BytesIO(binary))
    return buf.getvalue()


class Install(unittest.TestCase):
    def setUp(self):
        self.dest = tempfile.mkdtemp(prefix="wisp-sdk-install-")
        self.addCleanup(shutil.rmtree, self.dest, True)

    def fetch(self, tarball, sums=None):
        digest = hashlib.sha256(tarball).hexdigest()
        files = {
            "SHA256SUMS": (sums if sums is not None else f"{digest}  {NAME}.tar.gz\n").encode(),
            f"{NAME}.tar.gz": tarball,
        }
        return mock.patch.object(inst, "_fetch", lambda url, timeout: files[url.rsplit("/", 1)[1]])

    def test_installs_a_verified_binary(self):
        with self.fetch(archive()):
            path = wisp.install("v0.2.0", self.dest, arch="x86_64")
        self.assertEqual(path, os.path.join(self.dest, "wisp"))
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"\x7fELF fake")
        self.assertTrue(os.access(path, os.X_OK))

    def test_checksum_mismatch_writes_nothing(self):
        with self.fetch(archive(), sums="0" * 64 + f"  {NAME}.tar.gz\n"):
            with self.assertRaisesRegex(wisp.InstallError, "sha256"):
                wisp.install("v0.2.0", self.dest, arch="x86_64")
        self.assertEqual(os.listdir(self.dest), [])

    def test_archive_without_the_binary(self):
        with self.fetch(archive(member="other")):
            with self.assertRaises(wisp.InstallError):
                wisp.install("v0.2.0", self.dest, arch="x86_64")

    def test_rejects_bad_versions_and_arches(self):
        with self.assertRaises(ValueError):
            wisp.install("latest", self.dest)
        with self.assertRaises(wisp.InstallError):
            wisp.install("v0.2.0", self.dest, arch="riscv64")


if __name__ == "__main__":
    unittest.main()
