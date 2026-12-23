"""Typed views of the JSON objects described in PROTOCOL.md.

Parsing is strict about what the SDK relies on (``schema``, ``kind``, field
types, ``status`` values) and ignores fields it does not know, as the protocol
requires. Every result keeps the decoded object in ``raw`` so callers can read
fields added by newer Wisp versions.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .errors import ProtocolError

#: Format versions this SDK understands, by the names ``wisp --version --json`` uses.
SUPPORTED_SCHEMAS: Dict[str, Tuple[int, ...]] = {
    "report": (1,),
    "command": (1,),
    "session_input": (1,),
    "import": (1,),
    "image_config": (1,),
    "version": (1,),
}

RUN_STATUSES = ("exited", "signaled", "timeout", "oom", "interrupted", "error")
COMMAND_STATUSES = ("exited", "signaled", "timeout", "oom", "denied", "error")
EVAL_STATUSES = ("exited", "signaled", "timeout", "error")
IMPORT_STATUSES = ("imported", "cached", "error")

_FORMAT_OF_KIND = {"run": "report", "session": "report", "command": "command", "import": "import",
                   "version": "version"}


def decode(text: str, *kinds: str) -> Dict[str, Any]:
    """Parse one JSON line and check its ``schema`` and ``kind``."""
    try:
        obj = json.loads(text)
    except ValueError as exc:
        raise ProtocolError(f"wisp wrote invalid JSON: {exc}: {text[:200]!r}") from None
    if not isinstance(obj, dict):
        raise ProtocolError(f"wisp wrote a JSON {type(obj).__name__}, expected an object")
    kind = obj.get("kind")
    if kind not in kinds:
        raise ProtocolError(f"expected a {' or '.join(kinds)} object, got kind {kind!r}")
    schema = obj.get("schema")
    supported = SUPPORTED_SCHEMAS[_FORMAT_OF_KIND[kind]]
    if not isinstance(schema, int) or isinstance(schema, bool) or schema not in supported:
        raise ProtocolError(f"{kind} object has schema {schema!r}; this SDK supports {supported}")
    return obj


def _get(obj: Dict[str, Any], key: str, types: Any, *, nullable: bool = False, default: Any = ...) -> Any:
    if key not in obj:
        if default is not ...:
            return default
        raise ProtocolError(f"missing field {key!r}")
    value = obj[key]
    if value is None and nullable:
        return None
    # bool is a subclass of int; never accept it where a number is expected.
    if isinstance(value, bool) and bool not in (types if isinstance(types, tuple) else (types,)):
        raise ProtocolError(f"field {key!r} has the wrong type")
    if not isinstance(value, types):
        raise ProtocolError(f"field {key!r} has the wrong type")
    return value


def _status(obj: Dict[str, Any], allowed: Tuple[str, ...]) -> str:
    status = _get(obj, "status", str)
    if status not in allowed:
        # PROTOCOL.md: treat an unknown status like an error.
        raise ProtocolError(f"unknown status {status!r} (this SDK knows {', '.join(allowed)})")
    return status


@dataclass(frozen=True)
class EvalResult:
    """The evaluator's outcome. Its ``exit_code`` is the verdict; Wisp does not interpret it."""

    status: str
    exit_code: int
    signal: Optional[int]
    timed_out: bool
    wall_ms: float
    stdout: str
    stderr: str
    error: Optional[str]
    raw: Dict[str, Any] = field(repr=False, compare=False)

    @property
    def passed(self) -> bool:
        return self.status == "exited" and self.exit_code == 0

    @classmethod
    def from_json(cls, obj: Any) -> Optional["EvalResult"]:
        if obj is None:
            return None
        if not isinstance(obj, dict):
            raise ProtocolError("eval must be an object or null")
        return cls(
            status=_status(obj, EVAL_STATUSES),
            exit_code=_get(obj, "exit_code", int),
            signal=_get(obj, "signal", int, nullable=True),
            timed_out=_get(obj, "timed_out", bool),
            wall_ms=float(_get(obj, "wall_ms", (int, float))),
            stdout=_get(obj, "stdout", str),
            stderr=_get(obj, "stderr", str),
            error=_get(obj, "error", str, nullable=True),
            raw=obj,
        )


@dataclass(frozen=True)
class CommandResult:
    """The result of one command in a session."""

    status: str
    exit_code: int
    signal: Optional[int]
    timed_out: bool
    wall_ms: float
    stdout: str
    stderr: str
    error: Optional[str]
    eval: Optional[EvalResult]
    raw: Dict[str, Any] = field(repr=False, compare=False)

    @property
    def ok(self) -> bool:
        """True when the command exited with status 0."""
        return self.status == "exited" and self.exit_code == 0

    @classmethod
    def from_json(cls, obj: Dict[str, Any]) -> "CommandResult":
        return cls(
            status=_status(obj, COMMAND_STATUSES),
            exit_code=_get(obj, "exit_code", int),
            signal=_get(obj, "signal", int, nullable=True),
            timed_out=_get(obj, "timed_out", bool),
            wall_ms=float(_get(obj, "wall_ms", (int, float))),
            stdout=_get(obj, "stdout", str),
            stderr=_get(obj, "stderr", str),
            error=_get(obj, "error", str, nullable=True),
            eval=EvalResult.from_json(obj.get("eval")),
            raw=obj,
        )


@dataclass(frozen=True)
class CommandAudit:
    """One command's entry in a session summary (output is not repeated)."""

    cmd: List[str]
    workdir: str
    status: str
    exit_code: int
    signal: Optional[int]
    timed_out: bool
    wall_ms: float
    eval: Optional[EvalResult]

    @classmethod
    def from_json(cls, obj: Any) -> "CommandAudit":
        if not isinstance(obj, dict):
            raise ProtocolError("commands entries must be objects")
        cmd = _get(obj, "cmd", list)
        if not all(isinstance(a, str) for a in cmd):
            raise ProtocolError("cmd must hold strings")
        return cls(
            cmd=cmd,
            workdir=_get(obj, "workdir", str),
            status=_status(obj, COMMAND_STATUSES),
            exit_code=_get(obj, "exit_code", int),
            signal=_get(obj, "signal", int, nullable=True),
            timed_out=_get(obj, "timed_out", bool),
            wall_ms=float(_get(obj, "wall_ms", (int, float))),
            eval=EvalResult.from_json(obj.get("eval")),
        )


@dataclass(frozen=True)
class RunReport:
    """A run report (``kind`` ``run``) or session summary (``kind`` ``session``)."""

    kind: str
    run_id: str
    status: str
    exit_code: int
    signal: Optional[int]
    timed_out: bool
    oom_killed: bool
    wall_ms: float
    error: Optional[str]
    cgroup: Optional[Dict[str, Any]]
    exports: Dict[str, Any]
    network: Dict[str, Any]
    rootfs_export: Optional[Dict[str, Any]]
    eval: Optional[EvalResult]
    commands: Optional[List[CommandAudit]]
    raw: Dict[str, Any] = field(repr=False, compare=False)

    @property
    def memory_peak_bytes(self) -> Optional[int]:
        return None if self.cgroup is None else self.cgroup.get("memory_peak_bytes")

    @classmethod
    def from_json(cls, obj: Dict[str, Any]) -> "RunReport":
        commands = obj.get("commands")
        if obj["kind"] == "session" and not isinstance(commands, list):
            raise ProtocolError("session summary has no commands list")
        return cls(
            kind=obj["kind"],
            run_id=_get(obj, "run_id", str),
            status=_status(obj, RUN_STATUSES),
            exit_code=_get(obj, "exit_code", int),
            signal=_get(obj, "signal", int, nullable=True),
            timed_out=_get(obj, "timed_out", bool),
            oom_killed=_get(obj, "oom_killed", bool),
            wall_ms=float(_get(obj, "wall_ms", (int, float))),
            error=_get(obj, "error", str, nullable=True),
            cgroup=_get(obj, "cgroup", dict, nullable=True),
            exports=_get(obj, "exports", dict),
            network=_get(obj, "network", dict),
            rootfs_export=_get(obj, "rootfs_export", dict, default=None),
            eval=EvalResult.from_json(obj.get("eval")),
            commands=None if commands is None else [CommandAudit.from_json(c) for c in commands],
            raw=obj,
        )


@dataclass(frozen=True)
class RunResult:
    """A one-shot run: the command's own output plus Wisp's report."""

    stdout: bytes
    stderr: bytes
    report: RunReport

    @property
    def status(self) -> str:
        return self.report.status

    @property
    def exit_code(self) -> int:
        return self.report.exit_code

    @property
    def timed_out(self) -> bool:
        return self.report.timed_out

    @property
    def oom_killed(self) -> bool:
        return self.report.oom_killed

    @property
    def eval(self) -> Optional[EvalResult]:
        return self.report.eval

    @property
    def ok(self) -> bool:
        return self.report.status == "exited" and self.report.exit_code == 0

    def stdout_text(self, errors: str = "replace") -> str:
        return self.stdout.decode("utf-8", errors)

    def stderr_text(self, errors: str = "replace") -> str:
        return self.stderr.decode("utf-8", errors)


@dataclass(frozen=True)
class DroppedEntry:
    type: str
    path: str


@dataclass(frozen=True)
class ImportResult:
    """A successful ``wisp import``."""

    status: str
    rootfs: str
    image_config: str
    format: str
    config_digest: str
    manifest_digest: Optional[str]
    cached: bool
    layers: int
    entries: int
    bytes: int
    dropped_count: int
    dropped: List[DroppedEntry]
    user_ignored: Optional[str]
    wall_ms: float
    raw: Dict[str, Any] = field(repr=False, compare=False)

    @classmethod
    def from_json(cls, obj: Dict[str, Any]) -> "ImportResult":
        status = _status(obj, IMPORT_STATUSES)
        if status == "error":
            raise ProtocolError("an import error object is not an import result")
        dropped = _get(obj, "dropped", dict)
        paths = dropped.get("paths")
        if not isinstance(paths, list):
            raise ProtocolError("dropped.paths must be a list")
        entries = []
        for item in paths:
            if not isinstance(item, dict):
                raise ProtocolError("dropped.paths entries must be objects")
            entries.append(DroppedEntry(type=_get(item, "type", str), path=_get(item, "path", str)))
        return cls(
            status=status,
            rootfs=_get(obj, "rootfs", str),
            image_config=_get(obj, "image_config", str),
            format=_get(obj, "format", str),
            config_digest=_get(obj, "config_digest", str),
            manifest_digest=_get(obj, "manifest_digest", str, nullable=True),
            cached=_get(obj, "cached", bool),
            layers=_get(obj, "layers", int),
            entries=_get(obj, "entries", int),
            bytes=_get(obj, "bytes", int),
            dropped_count=_get(dropped, "count", int),
            dropped=entries,
            user_ignored=_get(obj, "user_ignored", str, nullable=True),
            wall_ms=float(_get(obj, "wall_ms", (int, float))),
            raw=obj,
        )


@dataclass(frozen=True)
class VersionInfo:
    """What ``wisp --version --json`` reports."""

    version: str
    arch: str
    schemas: Dict[str, int]
    features: Tuple[str, ...]
    raw: Dict[str, Any] = field(repr=False, compare=False)

    @classmethod
    def from_json(cls, obj: Dict[str, Any]) -> "VersionInfo":
        schemas = _get(obj, "schemas", dict)
        if not all(isinstance(k, str) and isinstance(v, int) for k, v in schemas.items()):
            raise ProtocolError("schemas must map names to integers")
        features = _get(obj, "features", list)
        if not all(isinstance(f, str) for f in features):
            raise ProtocolError("features must be strings")
        return cls(
            version=_get(obj, "version", str),
            arch=_get(obj, "arch", str),
            schemas=dict(schemas),
            features=tuple(features),
            raw=obj,
        )
