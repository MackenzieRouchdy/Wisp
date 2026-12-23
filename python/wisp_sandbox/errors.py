"""Exceptions raised by the SDK.

A command that fails, times out or is killed for using too much memory is a
*result*, not an exception: graders expect those outcomes. Exceptions mean
that Wisp itself could not do what was asked.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class WispError(Exception):
    """Base class for every error the SDK raises."""

    def __init__(self, message: str, *, stderr: str = "", exit_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.stderr = stderr
        self.exit_code = exit_code


class WispNotFoundError(WispError):
    """No usable ``wisp`` binary was found."""


class UnsupportedPlatformError(WispError):
    """Wisp runs only on Linux."""


class IncompatibleWispError(WispError):
    """The binary's formats or features are not ones this SDK understands."""


class UsageError(WispError):
    """Wisp rejected the command line (exit code 2). Nothing was run."""


class SetupError(WispError):
    """Wisp failed to set up, run or clean up the sandbox.

    ``report`` holds the run report when Wisp wrote one.
    """

    def __init__(self, message: str, *, report: Optional[Dict[str, Any]] = None, stderr: str = "",
                 exit_code: Optional[int] = None) -> None:
        super().__init__(message, stderr=stderr, exit_code=exit_code)
        self.report = report


class ProtocolError(WispError):
    """Wisp wrote output that does not follow PROTOCOL.md."""


class SessionClosedError(WispError):
    """The session has ended; ``summary`` holds its summary when known."""

    def __init__(self, message: str, *, summary: Any = None, stderr: str = "") -> None:
        super().__init__(message, stderr=stderr)
        self.summary = summary


class ImageImportError(WispError):
    """``wisp import`` failed."""


class InstallError(WispError):
    """Downloading or verifying a Wisp release failed."""
