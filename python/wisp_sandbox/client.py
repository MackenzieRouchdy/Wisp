"""The ``Wisp`` client: find the binary, check it, and run sandboxes."""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import IO, Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from . import results as r
from .config import Image, PathLike, SandboxConfig, Size, _count, _size, _text, env_flags, merge
from .errors import (
    ImageImportError,
    IncompatibleWispError,
    ProtocolError,
    SessionClosedError,
    SetupError,
    UnsupportedPlatformError,
    UsageError,
    WispError,
    WispNotFoundError,
)

#: Oldest Wisp release this SDK can drive (the first with ``--version --json``).
MIN_WISP_VERSION = (0, 2, 0)
#: Extra seconds the SDK waits beyond Wisp's own limits before giving up on it.
GRACE_SECONDS = 30.0
_TERM_SECONDS = 10.0


def _require_linux() -> None:
    if not sys.platform.startswith("linux"):
        raise UnsupportedPlatformError(f"Wisp requires Linux; this is {sys.platform}")


def find_wisp(path: Optional[PathLike] = None) -> str:
    """Locate the ``wisp`` binary: ``path``, then ``$WISP_BIN``, then ``$PATH``."""
    candidates: List[Tuple[str, str]] = []
    if path is not None:
        candidates.append(("path", os.fspath(path)))
    elif os.environ.get("WISP_BIN"):
        candidates.append(("WISP_BIN", os.environ["WISP_BIN"]))
    else:
        found = shutil.which("wisp")
        if found is None:
            raise WispNotFoundError(
                "no wisp binary found: pass path=, set WISP_BIN, put wisp on PATH, "
                "or download one with wisp_sandbox.install()"
            )
        candidates.append(("PATH", found))
    source, candidate = candidates[0]
    full = os.path.abspath(candidate)
    if not os.path.isfile(full) or not os.access(full, os.X_OK):
        raise WispNotFoundError(f"wisp binary from {source} is not an executable file: {full}")
    return full


def _parse_version(text: str) -> Tuple[int, int, int]:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", text)
    if m is None:
        raise ProtocolError(f"unparseable wisp version {text!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _check_cmd(cmd: Sequence[str]) -> List[str]:
    if isinstance(cmd, (str, bytes)):
        raise TypeError("cmd must be a list of arguments, not a string (Wisp never runs a shell for you)")
    args = list(cmd)
    if not args:
        raise ValueError("cmd must not be empty")
    for arg in args:
        if not isinstance(arg, str) or "\0" in arg:
            raise ValueError("cmd arguments must be strings without NUL bytes")
    return args


def terminate(proc: "subprocess.Popen[Any]", grace: float = _TERM_SECONDS) -> None:
    """Stop a ``wisp`` process: SIGTERM first so it cleans up, then SIGKILL."""
    if proc.poll() is not None:
        return
    try:
        proc.send_signal(signal.SIGTERM)
        proc.wait(grace)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    except ProcessLookupError:
        pass


def _close_pipe(pipe: Optional[IO[bytes]]) -> None:
    if pipe is not None:
        try:
            pipe.close()
        except OSError:
            pass  # unsent input for a process that has exited


def _communicate(argv: List[str], *, stdin: Optional[bytes], timeout: Optional[float]) -> Tuple[int, bytes, bytes]:
    """Run ``wisp`` to completion. Never leaves it running: on any exception,
    including Ctrl-C, it is terminated and reaped before the exception continues."""
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
    except subprocess.TimeoutExpired:
        terminate(proc)
        out, err = proc.communicate()
        raise WispError(
            f"wisp did not finish within {timeout:.0f}s (its own limits should have stopped it first)",
            stderr=err.decode("utf-8", "replace"),
        ) from None
    except BaseException:
        terminate(proc)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            _close_pipe(pipe)
        raise
    return proc.returncode, out, err


def _read_small(path: str, limit: int = 16 * 1024 * 1024) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            data = f.read(limit + 1)
    except FileNotFoundError:
        return None
    if len(data) > limit:
        raise ProtocolError(f"{path} is larger than expected")
    return data.decode("utf-8")


def _safety_timeout(config: SandboxConfig, default_ms: int) -> float:
    ms = config.limits.timeout_ms if config.limits.timeout_ms is not None else default_ms
    if config.eval is not None:
        ms += config.eval.timeout_ms if config.eval.timeout_ms is not None else 10_000
    return ms / 1000 + GRACE_SECONDS


@dataclass(frozen=True)
class RecoveryReport:
    recovered: int
    active: int
    failed: int


class Wisp:
    """A checked ``wisp`` binary and defaults shared by every sandbox it starts.

    ``cgroup_parent`` and ``state_dir`` apply to every run, session and
    sandboxed import unless a config sets its own.
    """

    def __init__(self, path: Optional[PathLike] = None, *, cgroup_parent: Optional[PathLike] = None,
                 state_dir: Optional[PathLike] = None, require_features: Iterable[str] = ()) -> None:
        _require_linux()
        self.path = find_wisp(path)
        self.cgroup_parent = cgroup_parent
        self.state_dir = state_dir
        self.version = self._check_version(tuple(require_features))

    # -- compatibility ---------------------------------------------------

    def _check_version(self, required: Tuple[str, ...]) -> r.VersionInfo:
        code, out, err = _communicate([self.path, "--version", "--json"], stdin=None, timeout=15)
        if code == 2:
            raise IncompatibleWispError(
                f"{self.path} has no 'wisp --version --json'; Wisp "
                f"{'.'.join(map(str, MIN_WISP_VERSION))} or newer is required",
                stderr=err.decode("utf-8", "replace"), exit_code=code)
        if code != 0:
            raise WispError(f"'{self.path} --version --json' failed with exit code {code}",
                            stderr=err.decode("utf-8", "replace"), exit_code=code)
        try:
            info = r.VersionInfo.from_json(r.decode(out.decode("utf-8"), "version"))
        except ProtocolError as exc:
            raise IncompatibleWispError(f"cannot use {self.path}: {exc}") from None
        if _parse_version(info.version) < MIN_WISP_VERSION:
            raise IncompatibleWispError(f"Wisp {info.version} is too old; this SDK needs "
                                        f"{'.'.join(map(str, MIN_WISP_VERSION))} or newer")
        for name, supported in r.SUPPORTED_SCHEMAS.items():
            have = info.schemas.get(name)
            if have not in supported:
                raise IncompatibleWispError(
                    f"Wisp {info.version} writes {name} format version {have}; this SDK understands "
                    f"{', '.join(map(str, supported))}. Upgrade the SDK.")
        missing = [f for f in required if f not in info.features]
        if missing:
            raise IncompatibleWispError(f"Wisp {info.version} lacks feature(s): {', '.join(missing)}")
        return info

    def has_feature(self, name: str) -> bool:
        return name in self.version.features

    # -- helpers ---------------------------------------------------------------

    def _config(self, config: Optional[SandboxConfig], options: Dict[str, Any]) -> SandboxConfig:
        merged = merge(config, options)
        defaults: Dict[str, Any] = {}
        if merged.cgroup_parent is None and self.cgroup_parent is not None:
            defaults["cgroup_parent"] = self.cgroup_parent
        if merged.state_dir is None and self.state_dir is not None:
            defaults["state_dir"] = self.state_dir
        return merge(merged, defaults) if defaults else merged

    def _state_flags(self, state_dir: Optional[PathLike]) -> List[str]:
        chosen = state_dir if state_dir is not None else self.state_dir
        return [] if chosen is None else ["--state-dir", os.path.abspath(_text(chosen, "state_dir"))]

    # -- one-shot runs -----------------------------------------------------------

    def run(self, cmd: Sequence[str], config: Optional[SandboxConfig] = None, *,
            stdin: Union[bytes, str, None] = None, timeout: Optional[float] = None, **options: Any) -> r.RunResult:
        """Run ``cmd`` in a fresh sandbox and return its output and report.

        A command that fails, times out or runs out of memory is a normal
        result. ``SetupError`` means Wisp itself failed; ``UsageError`` means
        Wisp rejected the options. ``options`` are ``SandboxConfig`` fields.
        """
        args = _check_cmd(cmd)
        cfg = self._config(config, options)
        data = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
        with tempfile.TemporaryDirectory(prefix="wisp-sdk-") as tmp:
            report_path = os.path.join(tmp, "report.json")
            argv = [self.path, *cfg.flags(session=False), "--report", report_path, "--", *args]
            code, out, err = _communicate(argv, stdin=data, timeout=timeout or _safety_timeout(cfg, 30_000))
            text = _read_small(report_path)
        stderr = err.decode("utf-8", "replace")
        if text is None:
            if code == 2:
                raise UsageError(f"wisp rejected the options: {_last_line(stderr)}", stderr=stderr, exit_code=code)
            raise SetupError(f"wisp failed before writing a report: {_last_line(stderr)}", stderr=stderr,
                             exit_code=code)
        report = r.RunReport.from_json(r.decode(text, "run"))
        if report.status == "error":
            raise SetupError(f"wisp failed: {report.error}", report=report.raw, stderr=stderr, exit_code=code)
        return r.RunResult(stdout=out, stderr=err, report=report)

    # -- sessions ------------------------------------------------------------------

    def session(self, config: Optional[SandboxConfig] = None, **options: Any) -> "Session":
        """Start ``wisp session``: one sandbox, many commands. Use it as a context manager."""
        from .session import Session

        cfg = self._config(config, options)
        return Session(self, cfg)

    def start(self, session_id: str, config: Optional[SandboxConfig] = None, **options: Any) -> "DetachedSession":
        """Start a detached session that outlives this process (``wisp start``)."""
        _check_id(session_id)
        cfg = self._config(config, options)
        argv = [self.path, "start", "--id", session_id, *cfg.flags(session=True)]
        code, out, err = _communicate(argv, stdin=None, timeout=120)
        _raise_for_cli(code, err, "wisp start")
        line = out.decode("utf-8", "replace").strip()
        m = re.match(r"^id=(\S+) socket=(.+)$", line)
        if m is None or m.group(1) != session_id:
            raise ProtocolError(f"unexpected 'wisp start' output {line!r}")
        state = cfg.state_dir if cfg.state_dir is not None else None
        return DetachedSession(self, session_id, socket=m.group(2), state_dir=state)

    def attach(self, session_id: str, *, state_dir: Optional[PathLike] = None) -> "DetachedSession":
        """A handle to a detached session started earlier (no check that it is running)."""
        _check_id(session_id)
        return DetachedSession(self, session_id, socket=None,
                               state_dir=state_dir if state_dir is not None else self.state_dir)

    # -- images ----------------------------------------------------------------------

    def import_image(self, image: PathLike, out: PathLike, *, ref: Optional[str] = None, sandbox: bool = False,
                     max_image_bytes: Optional[Size] = None, max_rootfs_bytes: Optional[Size] = None,
                     max_rootfs_files: Optional[int] = None, memory: Optional[Size] = None,
                     disk: Optional[Size] = None, timeout_ms: Optional[int] = None,
                     cgroup_parent: Optional[PathLike] = None, state_dir: Optional[PathLike] = None,
                     timeout: Optional[float] = None) -> Image:
        """Unpack an on-disk OCI layout or ``docker save`` archive with ``wisp import``.

        Returns an ``Image`` usable as ``rootfs=``; its ``result`` holds the
        import summary. Importing the same image to the same ``out`` again is
        cheap and reports ``cached``. ``sandbox=True`` parses the image inside
        a Wisp sandbox (needs a delegated cgroup, like any run).
        """
        argv = [self.path, "import", "--image", os.path.abspath(_text(image, "image")),
                "--out", os.path.abspath(_text(out, "out")), "--json"]
        if ref is not None:
            argv += ["--ref", _text(ref, "ref")]
        for flag, value in (("--max-image-bytes", max_image_bytes), ("--max-rootfs-bytes", max_rootfs_bytes)):
            if value is not None:
                argv += [flag, _size(value, flag)]
        if max_rootfs_files is not None:
            argv += ["--max-rootfs-files", _count(max_rootfs_files, "max_rootfs_files", minimum=1)]
        sandbox_opts: List[str] = []
        if sandbox:
            parent = cgroup_parent if cgroup_parent is not None else self.cgroup_parent
            if parent is not None:
                sandbox_opts += ["--cgroup-parent", _text(parent, "cgroup_parent")]
            sandbox_opts += self._state_flags(state_dir)
            for flag, value in (("--memory", memory), ("--disk", disk)):
                if value is not None:
                    sandbox_opts += [flag, _size(value, flag)]
            if timeout_ms is not None:
                sandbox_opts += ["--timeout-ms", _count(timeout_ms, "timeout_ms", minimum=1)]
            argv += ["--sandbox", *sandbox_opts]
        elif any(v is not None for v in (memory, disk, timeout_ms, cgroup_parent, state_dir)):
            raise ValueError("memory, disk, timeout_ms, cgroup_parent and state_dir need sandbox=True")
        with tempfile.TemporaryDirectory(prefix="wisp-sdk-") as tmp:
            report_path = os.path.join(tmp, "import.json")
            argv += ["--report", report_path]
            wait = timeout or ((timeout_ms or 600_000) / 1000 + GRACE_SECONDS)
            code, stdout, err = _communicate(argv, stdin=None, timeout=wait)
            report = _read_small(report_path)
        stderr = err.decode("utf-8", "replace")
        if code == 0:
            result = r.ImportResult.from_json(r.decode(stdout.decode("utf-8"), "import"))
            return Image(rootfs=result.rootfs, image_config=result.image_config,
                         config_digest=result.config_digest, result=result)
        if code == 2:
            raise UsageError(f"wisp import rejected the options: {_last_line(stderr)}", stderr=stderr,
                             exit_code=code)
        message = _last_line(stderr)
        if report is not None:
            obj = r.decode(report, "import")
            if obj.get("status") == "error" and isinstance(obj.get("error"), str):
                message = obj["error"]
        raise ImageImportError(f"wisp import failed: {message}", stderr=stderr, exit_code=code)

    # -- maintenance -------------------------------------------------------------------

    def recover(self, *, state_dir: Optional[PathLike] = None) -> RecoveryReport:
        """Clean up cgroups, storage and sockets left by crashed runs (``wisp --recover``)."""
        code, out, err = _communicate([self.path, "--recover", *self._state_flags(state_dir)], stdin=None,
                                      timeout=120)
        m = re.search(r"recovered=(\d+) active=(\d+) failed=(\d+)", out.decode("utf-8", "replace"))
        if m is None:
            _raise_for_cli(code, err, "wisp --recover")
            raise ProtocolError("unexpected 'wisp --recover' output")
        return RecoveryReport(int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _last_line(text: str) -> str:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("wisp:"):
            return line
    return lines[-1] if lines else "(no message)"


def _raise_for_cli(code: int, err: bytes, what: str) -> None:
    if code == 0:
        return
    stderr = err.decode("utf-8", "replace")
    if code == 2:
        raise UsageError(f"{what} rejected the options: {_last_line(stderr)}", stderr=stderr, exit_code=code)
    raise WispError(f"{what} failed (exit code {code}): {_last_line(stderr)}", stderr=stderr, exit_code=code)


def _check_id(session_id: str) -> None:
    if not isinstance(session_id, str) or not session_id or "\0" in session_id:
        raise ValueError("session ids must be non-empty strings")


class DetachedSession:
    """A session running in the background, driven with ``wisp exec`` and ``wisp stop``."""

    def __init__(self, wisp: Wisp, session_id: str, *, socket: Optional[str],
                 state_dir: Optional[PathLike]) -> None:
        self._wisp = wisp
        self.id = session_id
        self.socket = socket
        self._state_dir = state_dir
        self.summary: Optional[r.RunReport] = None

    def _state(self) -> List[str]:
        return [] if self._state_dir is None else ["--state-dir", os.path.abspath(_text(self._state_dir, "state_dir"))]

    def exec(self, cmd: Sequence[str], *, stdin: Union[bytes, str, None] = None,
             env: Optional[Mapping[str, str]] = None, workdir: Optional[str] = None,
             timeout_ms: Optional[int] = None, timeout: Optional[float] = None) -> r.CommandResult:
        """Run one command in the session (``wisp exec --json``)."""
        args = _check_cmd(cmd)
        argv = [self._wisp.path, "exec", self.id, *self._state(), "--json"]
        if workdir is not None:
            argv += ["--workdir", _text(workdir, "workdir")]
        argv += env_flags(env)
        if timeout_ms is not None:
            argv += ["--timeout-ms", _count(timeout_ms, "timeout_ms", minimum=1)]
        argv += ["--", *args]
        data = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
        wait = timeout or ((timeout_ms or 30_000) / 1000 + GRACE_SECONDS)
        code, out, err = _communicate(argv, stdin=data, timeout=wait)
        text = out.decode("utf-8").strip()
        if text:
            return r.CommandResult.from_json(r.decode(text, "command"))
        stderr = err.decode("utf-8", "replace")
        if code == 2:
            raise UsageError(f"wisp exec rejected the options: {_last_line(stderr)}", stderr=stderr, exit_code=code)
        raise SessionClosedError(f"session {self.id!r} is not reachable: {_last_line(stderr)}", stderr=stderr)

    def stop(self, *, timeout: float = 120) -> r.RunReport:
        """End the session and return its summary (``wisp stop --json``)."""
        if self.summary is not None:
            return self.summary
        code, out, err = _communicate([self._wisp.path, "stop", self.id, *self._state(), "--json"], stdin=None,
                                      timeout=timeout)
        _raise_for_cli(code, err, "wisp stop")
        self.summary = r.RunReport.from_json(r.decode(out.decode("utf-8").strip(), "session"))
        return self.summary


# Imported at the end to avoid a cycle; re-exported for type checkers.
from .session import Session  # noqa: E402
