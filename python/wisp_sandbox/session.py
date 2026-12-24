"""``wisp session``: one sandbox, many commands, over JSON lines.

The protocol is strictly request/response: each request line gets exactly one
result line, in order. The session's last line is its summary. See
PROTOCOL.md, "Sessions".
"""

from __future__ import annotations

import json
import queue
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Sequence, Union

from . import results as r
# client.py imports this module last, so these exist by now. Importing them inside the
# methods would fail when a session is stopped while Python is exiting.
from .client import GRACE_SECONDS, _check_cmd, _close_pipe, _last_line, terminate
from .config import SandboxConfig, _sandbox_path
from .errors import SessionClosedError, SetupError, UsageError, WispError

if TYPE_CHECKING:
    from .client import Wisp

_DEFAULT_COMMAND_MS = 30_000
_STDERR_KEEP = 64 * 1024


class Session:
    """A running ``wisp session``.

    Use it as a context manager; leaving the block closes the session and
    stores its summary in ``summary``. Only one command runs at a time, so a
    session can be shared between threads.
    """

    def __init__(self, wisp: "Wisp", config: SandboxConfig) -> None:
        self._grace = GRACE_SECONDS
        self._eval_ms = 0
        if config.eval is not None and config.eval.mode == "each":
            self._eval_ms = config.eval.timeout_ms if config.eval.timeout_ms is not None else 10_000
        self._close_ms = (config.eval.timeout_ms or 10_000) if config.eval is not None else 0
        self._lock = threading.Lock()
        self.summary: Optional[r.RunReport] = None
        self._lines: "queue.Queue[Optional[str]]" = queue.Queue()
        self._eof = False
        self._stderr: List[str] = []
        self._stderr_size = 0
        argv = [wisp.path, "session", *config.flags(session=True)]
        self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self._readers = [
            threading.Thread(target=self._read_stdout, name="wisp-session-stdout", daemon=True),
            threading.Thread(target=self._read_stderr, name="wisp-session-stderr", daemon=True),
        ]
        for thread in self._readers:
            thread.start()

    # -- background readers ------------------------------------------------

    def _read_stdout(self) -> None:
        assert self._proc.stdout is not None
        for raw in self._proc.stdout:
            self._lines.put(raw.decode("utf-8", "replace"))
        self._lines.put(None)

    def _read_stderr(self) -> None:
        assert self._proc.stderr is not None
        for raw in self._proc.stderr:
            text = raw.decode("utf-8", "replace")
            self._stderr.append(text)
            self._stderr_size += len(text)
            while self._stderr_size > _STDERR_KEEP and len(self._stderr) > 1:
                self._stderr_size -= len(self._stderr.pop(0))

    @property
    def stderr(self) -> str:
        """Wisp's own diagnostics (the last 64 KiB). Command output is in each result."""
        return "".join(self._stderr)

    @property
    def closed(self) -> bool:
        return self.summary is not None or self._proc.poll() is not None

    # -- protocol --------------------------------------------------------------

    def _next(self, timeout: float) -> Optional[Dict[str, Any]]:
        """The next object on stdout, or ``None`` at end of output."""
        while True:
            if self._eof:
                return None
            try:
                line = self._lines.get(timeout=timeout)
            except queue.Empty:
                self.kill()
                raise WispError(f"wisp session did not answer within {timeout:.0f}s; it was stopped",
                                stderr=self.stderr) from None
            if line is None:
                self._eof = True
                return None
            if line.strip():
                return r.decode(line, "command", "session")

    def _finish(self, timeout: float) -> Optional[r.RunReport]:
        """Read up to the session summary and reap the process."""
        if self.summary is None:
            while True:
                obj = self._next(timeout)
                if obj is None:
                    break
                if obj["kind"] == "session":
                    self.summary = r.RunReport.from_json(obj)
                    break
        try:
            self._proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.kill()
        self._release()
        return self.summary

    def _release(self) -> None:
        """Close the pipes of a ``wisp`` process that has exited."""
        _close_pipe(self._proc.stdin)
        if sys.is_finalizing():
            # Python is exiting. The readers are frozen, so joining them
            # or closing the pipes they read would fail or block; both go away with Python.
            return
        for thread, pipe in zip(self._readers, (self._proc.stdout, self._proc.stderr)):
            thread.join(5)
            # Closing a pipe that is still being read would block.
            if not thread.is_alive():
                _close_pipe(pipe)

    def _closed_error(self) -> WispError:
        if self.summary is not None:
            return SessionClosedError(f"the session has ended ({self.summary.status})", summary=self.summary,
                                      stderr=self.stderr)
        # No summary: the session never started, or Wisp failed.
        code = self._proc.returncode
        if code == 2:
            return UsageError(f"wisp session rejected the options: {_last_line(self.stderr)}", stderr=self.stderr,
                              exit_code=code)
        return SetupError(f"wisp session failed (exit code {code}): {_last_line(self.stderr)}", stderr=self.stderr,
                          exit_code=code)

    def exec(self, cmd: Sequence[str], *, stdin: Union[str, bytes, None] = None,
             env: Optional[Mapping[str, str]] = None, workdir: Optional[str] = None,
             timeout_ms: Optional[int] = None) -> r.CommandResult:
        """Run one command and return its result.

        A failing, timed-out or denied command is a normal result. If the
        sandbox runs out of memory the result has status ``oom`` and the
        session ends; later calls raise ``SessionClosedError``.
        """
        request: Dict[str, Any] = {"cmd": _check_cmd(cmd)}
        if workdir is not None:
            request["workdir"] = _sandbox_path(workdir, "workdir")
        if env:
            for key, value in env.items():
                if not isinstance(key, str) or not isinstance(value, str) or not key or "\0" in key + value:
                    raise ValueError(f"invalid env entry {key!r}")
            request["env"] = dict(env)
        if stdin is not None:
            # The protocol carries stdin as text.
            request["stdin"] = stdin.decode("utf-8") if isinstance(stdin, bytes) else stdin
            if "\0" in request["stdin"]:
                raise ValueError("stdin must not contain NUL bytes")
        if timeout_ms is not None:
            if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not 0 < timeout_ms <= 86_400_000:
                raise ValueError("timeout_ms must be an integer from 1 to 86400000")
            request["timeout_ms"] = timeout_ms
        wait = ((timeout_ms or _DEFAULT_COMMAND_MS) + self._eval_ms) / 1000 + self._grace
        line = (json.dumps(request, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            if self.summary is not None:
                raise self._closed_error()
            try:
                assert self._proc.stdin is not None
                self._proc.stdin.write(line)
                self._proc.stdin.flush()
            except (BrokenPipeError, ValueError):
                self._finish(self._grace)
                raise self._closed_error() from None
            obj = self._next(wait)
            if obj is None:
                self._finish(self._grace)
                raise self._closed_error()
            if obj["kind"] == "session":
                self.summary = r.RunReport.from_json(obj)
                self._finish(self._grace)
                raise self._closed_error()
            result = r.CommandResult.from_json(obj)
            if result.status == "oom":
                # The sandbox is gone; Wisp writes the summary next.
                self._finish(self._grace)
            return result

    def close(self, timeout: Optional[float] = None) -> r.RunReport:
        """End the session (``{"op":"close"}``) and return its summary."""
        with self._lock:
            if self.summary is not None:
                return self.summary
            wait = timeout if timeout is not None else self._close_ms / 1000 + self._grace
            try:
                assert self._proc.stdin is not None
                self._proc.stdin.write(b'{"op":"close"}\n')
                self._proc.stdin.flush()
                self._proc.stdin.close()
            except (BrokenPipeError, ValueError, OSError):
                pass
            summary = self._finish(wait)
            if summary is None:
                raise self._closed_error()
            return summary

    def kill(self) -> None:
        """Stop the session at once. Wisp still cleans up its sandbox."""
        terminate(self._proc)
        self._release()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None and not issubclass(exc_type, Exception):
            # Ctrl-C or interpreter exit: do not wait on the sandbox.
            self.kill()
            return
        try:
            self.close()
        except BaseException:
            self.kill()
            if exc_type is None:
                raise
