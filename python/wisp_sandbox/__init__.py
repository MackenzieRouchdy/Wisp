"""Python SDK for Wisp, a rootless Linux sandbox.

    import wisp_sandbox as wisp

    w = wisp.Wisp()                                   # finds and checks the wisp binary
    result = w.run(["python3", "-c", "print(2+2)"], rootfs="./alpine")
    print(result.status, result.exit_code, result.stdout_text())

    with w.session(rootfs="./alpine") as s:
        s.exec(["sh", "-c", "echo 1 > /tmp/x"])
        print(s.exec(["cat", "/tmp/x"]).stdout)

The SDK only drives the ``wisp`` binary; all isolation is enforced there. Its
contract is PROTOCOL.md in the Wisp repository.
"""

from .client import MIN_WISP_VERSION, DetachedSession, RecoveryReport, Wisp, find_wisp
from .config import Eval, Image, Limits, Network, SandboxConfig
from .errors import (
    ImageImportError,
    IncompatibleWispError,
    InstallError,
    ProtocolError,
    SessionClosedError,
    SetupError,
    UnsupportedPlatformError,
    UsageError,
    WispError,
    WispNotFoundError,
)
from ._install import install
from .results import (
    CommandAudit,
    CommandResult,
    DroppedEntry,
    EvalResult,
    ImportResult,
    RunReport,
    RunResult,
    VersionInfo,
)
from .session import Session

__version__ = "0.2.0"

__all__ = [
    "MIN_WISP_VERSION",
    "CommandAudit",
    "CommandResult",
    "DetachedSession",
    "DroppedEntry",
    "Eval",
    "EvalResult",
    "Image",
    "ImageImportError",
    "ImportResult",
    "IncompatibleWispError",
    "InstallError",
    "Limits",
    "Network",
    "ProtocolError",
    "RecoveryReport",
    "RunReport",
    "RunResult",
    "SandboxConfig",
    "Session",
    "SessionClosedError",
    "SetupError",
    "UnsupportedPlatformError",
    "UsageError",
    "VersionInfo",
    "Wisp",
    "WispError",
    "WispNotFoundError",
    "find_wisp",
    "install",
]
