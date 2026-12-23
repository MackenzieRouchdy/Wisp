"""Download a Wisp release binary and verify it against the release's SHA256SUMS.

The checksum file comes from the same GitHub release as the archive, so this
catches corrupt and truncated downloads, not a compromised release. Nothing is
downloaded unless ``install`` is called.
"""

from __future__ import annotations

import hashlib
import io
import os
import platform
import re
import tarfile
import tempfile
import urllib.request
from typing import Dict, Optional

from .config import PathLike
from .errors import InstallError

RELEASES = "https://github.com/MackenzieRouchdy/Wisp/releases/download"
_ARCHES = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}
_MAX_DOWNLOAD = 64 * 1024 * 1024


def _fetch(url: str, timeout: float) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 (https only, below)
            data = response.read(_MAX_DOWNLOAD + 1)
    except OSError as exc:
        raise InstallError(f"download {url}: {exc}") from None
    if len(data) > _MAX_DOWNLOAD:
        raise InstallError(f"download {url}: larger than expected")
    return data


def _sums(text: str) -> Dict[str, str]:
    out = {}
    for line in text.splitlines():
        m = re.match(r"^([0-9a-f]{64}) [ *]?(\S+)$", line.strip())
        if m:
            out[m.group(2)] = m.group(1)
    return out


def install(version: str, dest: PathLike, *, arch: Optional[str] = None, timeout: float = 60) -> str:
    """Download ``wisp`` ``version`` (for example ``"v0.2.0"``) into ``dest`` and return its path.

    The archive's SHA-256 must match the release's ``SHA256SUMS``; otherwise
    nothing is written. An existing ``dest/wisp`` is replaced atomically.
    """
    if not re.match(r"^v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$", version):
        raise ValueError(f"version must look like 'v0.2.0', got {version!r}")
    machine = _ARCHES.get((arch or platform.machine()).lower())
    if machine is None:
        raise InstallError(f"no Wisp release for architecture {arch or platform.machine()!r}")
    if not RELEASES.startswith("https://"):
        raise InstallError("release downloads must use https")
    name = f"wisp-{version}-{machine}-linux"
    base = f"{RELEASES}/{version}"
    sums = _sums(_fetch(f"{base}/SHA256SUMS", timeout).decode("utf-8", "replace"))
    expected = sums.get(f"{name}.tar.gz")
    if expected is None:
        raise InstallError(f"SHA256SUMS for {version} does not list {name}.tar.gz")
    archive = _fetch(f"{base}/{name}.tar.gz", timeout)
    actual = hashlib.sha256(archive).hexdigest()
    if actual != expected:
        raise InstallError(f"{name}.tar.gz has sha256 {actual}, but SHA256SUMS says {expected}")

    wanted = f"{name}/wisp"
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        try:
            member = tar.getmember(wanted)
        except KeyError:
            raise InstallError(f"{name}.tar.gz has no {wanted}") from None
        if not member.isfile():
            raise InstallError(f"{wanted} in the archive is not a regular file")
        extracted = tar.extractfile(member)
        if extracted is None:
            raise InstallError(f"cannot read {wanted} from the archive")
        binary = extracted.read()

    target_dir = os.path.abspath(os.fspath(dest))
    os.makedirs(target_dir, exist_ok=True)
    target = os.path.join(target_dir, "wisp")
    fd, tmp = tempfile.mkstemp(prefix=".wisp-", dir=target_dir)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(binary)
        os.chmod(tmp, 0o755)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    return target
