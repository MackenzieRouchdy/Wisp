"""Typed sandbox settings and their translation into ``wisp`` flags.

The SDK checks obvious mistakes before starting a process, but the binary has
the final say: every value is passed through and Wisp refuses anything it
does not accept, with exit code 2.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

PathLike = Union[str, "os.PathLike[str]"]
#: A byte count: an integer, or a string such as ``"256MiB"`` (KiB, MiB and GiB are understood).
Size = Union[int, str]

_SIZE = re.compile(r"^[0-9]+(KiB|MiB|GiB)?$")


def _size(value: Size, name: str) -> str:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a byte count")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"{name} must not be negative")
        return str(value)
    if isinstance(value, str) and _SIZE.match(value):
        return value
    raise ValueError(f"{name} must be an integer or a string like '256MiB', got {value!r}")


def _count(value: int, name: str, *, minimum: int = 0) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer of at least {minimum}")
    return str(value)


def _text(value: PathLike, name: str) -> str:
    text = os.fspath(value)
    if not isinstance(text, str):
        raise TypeError(f"{name} must be a str path")
    if not text or "\0" in text:
        raise ValueError(f"{name} must be non-empty and contain no NUL byte")
    return text


def _sandbox_path(value: PathLike, name: str) -> str:
    text = _text(value, name)
    if not text.startswith("/"):
        raise ValueError(f"{name} {text!r} must be an absolute sandbox path")
    return text


def _pair(left: str, right: str, name: str) -> str:
    # Wisp splits these on ':', so neither side may contain one.
    if ":" in left or ":" in right:
        raise ValueError(f"{name} paths must not contain ':' ({left!r}, {right!r})")
    return f"{left}:{right}"


def env_flags(env: Optional[Mapping[str, str]], flag: str = "--env") -> List[str]:
    """``--env KEY=VALUE`` flags. Only the variables given are passed; the host environment never is."""
    out: List[str] = []
    for key, value in (env or {}).items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise TypeError("env keys and values must be strings")
        if not key or "=" in key or "\0" in key or "\0" in value:
            raise ValueError(f"invalid env entry {key!r}")
        out += [flag, f"{key}={value}"]
    return out


@dataclass
class Limits:
    """Resource limits. ``None`` keeps Wisp's default (see ``wisp --help``)."""

    memory: Optional[Size] = None
    swap: Optional[Size] = None
    disk: Optional[Size] = None
    disk_inodes: Optional[int] = None
    pids: Optional[int] = None
    cpu_percent: Optional[int] = None
    #: Wall-clock limit for the run, or for the whole session.
    timeout_ms: Optional[int] = None
    #: Sessions only: stop after this long without a command.
    idle_timeout_ms: Optional[int] = None

    def flags(self, *, session: bool) -> List[str]:
        out: List[str] = []
        for name, flag in (("memory", "--memory"), ("swap", "--swap"), ("disk", "--disk")):
            value = getattr(self, name)
            if value is not None:
                out += [flag, _size(value, name)]
        for name, flag, minimum in (("disk_inodes", "--disk-inodes", 1), ("pids", "--pids", 1),
                                    ("cpu_percent", "--cpu-percent", 1), ("timeout_ms", "--timeout-ms", 1)):
            value = getattr(self, name)
            if value is not None:
                out += [flag, _count(value, name, minimum=minimum)]
        if self.idle_timeout_ms is not None:
            if not session:
                raise ValueError("idle_timeout_ms applies only to sessions")
            out += ["--idle-timeout-ms", _count(self.idle_timeout_ms, "idle_timeout_ms", minimum=1)]
        return out


@dataclass
class Network:
    """Network policy. The default denies all network access."""

    mode: str = "deny"
    #: ``HOST[:PORT]`` entries the proxy may reach (``mode="proxy"`` only).
    allow: Sequence[str] = ()
    allow_private: bool = False
    max_bytes: Optional[Size] = None
    max_conns: Optional[int] = None
    #: Whether programs in the sandbox may reach each other over localhost, in any mode.
    #: ``None`` keeps Wisp's default: off for ``"deny"``, on for ``"proxy"``. Setting it needs a
    #: ``wisp`` with the ``loopback`` feature.
    loopback: Optional[bool] = None

    def flags(self) -> List[str]:
        if self.mode not in ("deny", "proxy"):
            raise ValueError("network mode must be 'deny' or 'proxy'")
        if self.loopback not in (None, True, False):
            raise ValueError("loopback must be True, False or None")
        loopback = [] if self.loopback is None else ["--loopback", "on" if self.loopback else "off"]
        if self.mode == "deny":
            if self.allow or self.allow_private or self.max_bytes is not None or self.max_conns is not None:
                raise ValueError("network allow settings need mode='proxy'")
            return loopback
        out = ["--net", "proxy", *loopback]
        for host in self.allow:
            out += ["--net-allow", _text(host, "network allow entry")]
        if self.allow_private:
            out.append("--net-allow-private")
        if self.max_bytes is not None:
            out += ["--max-net-bytes", _size(self.max_bytes, "max_bytes")]
        if self.max_conns is not None:
            out += ["--max-net-conns", _count(self.max_conns, "max_conns", minimum=1)]
        return out


@dataclass
class Eval:
    """An evaluator that grades the work (see ``--eval-*`` in ``wisp --help``)."""

    cmd: str
    args: Sequence[str] = ()
    #: ``"end"`` (once, when the run or session ends) or ``"each"`` (after every session command).
    mode: Optional[str] = None
    #: ``"fresh"`` (a clean ``--net deny`` sandbox) or ``"same"``.
    sandbox: Optional[str] = None
    #: Hidden files staged only into a fresh evaluator: host path -> sandbox path.
    inputs: Mapping[str, str] = field(default_factory=dict)
    #: Sandbox paths copied into a fresh evaluator.
    paths: Sequence[str] = ()
    workdir: Optional[str] = None
    timeout_ms: Optional[int] = None

    def flags(self) -> List[str]:
        out = ["--eval-cmd", _sandbox_path(self.cmd, "eval cmd")]
        for arg in self.args:
            # Wisp accepts empty evaluator arguments (and ones such as "--").
            if not isinstance(arg, str) or "\0" in arg:
                raise ValueError("eval args must be strings without NUL bytes")
            out += ["--eval-arg", arg]
        if self.mode is not None:
            if self.mode not in ("end", "each"):
                raise ValueError("eval mode must be 'end' or 'each'")
            out += ["--eval-mode", self.mode]
        if self.sandbox is not None:
            if self.sandbox not in ("fresh", "same"):
                raise ValueError("eval sandbox must be 'fresh' or 'same'")
            out += ["--eval-sandbox", self.sandbox]
        for host, inside in self.inputs.items():
            out += ["--eval-input", _pair(os.path.abspath(_text(host, "eval input")),
                                          _sandbox_path(inside, "eval input"), "eval input")]
        for path in self.paths:
            out += ["--eval-path", _sandbox_path(path, "eval path")]
        if self.workdir is not None:
            out += ["--eval-workdir", _sandbox_path(self.workdir, "eval workdir")]
        if self.timeout_ms is not None:
            out += ["--eval-timeout-ms", _count(self.timeout_ms, "eval timeout_ms", minimum=1)]
        return out


@dataclass
class SandboxConfig:
    """Everything that describes a sandbox, for one-shot runs and sessions.

    ``rootfs`` is a trusted base filesystem folder, or an ``Image`` from
    ``Wisp.import_image``, which also applies the image's defaults.
    """

    rootfs: Union[PathLike, "Image", None] = None
    limits: Limits = field(default_factory=Limits)
    network: Network = field(default_factory=Network)
    #: Variables set in the sandbox. The host environment is never passed in.
    env: Mapping[str, str] = field(default_factory=dict)
    workdir: Optional[str] = None
    writable: Sequence[str] = ()
    readonly: Sequence[str] = ()
    allow_cmd: Sequence[str] = ()
    #: Host path -> sandbox path, staged read-only before the run.
    inputs: Mapping[PathLike, str] = field(default_factory=dict)
    #: Sandbox path -> host path, copied out after the run.
    exports: Mapping[str, PathLike] = field(default_factory=dict)
    max_export_bytes: Optional[Size] = None
    max_export_files: Optional[int] = None
    #: Save the result as a new rootfs folder at this host path.
    export_rootfs: Optional[PathLike] = None
    max_rootfs_bytes: Optional[Size] = None
    max_rootfs_files: Optional[int] = None
    #: A ``wisp-image.json``; set automatically when ``rootfs`` is an ``Image``.
    image_config: Optional[PathLike] = None
    eval: Optional[Eval] = None
    cgroup_parent: Optional[PathLike] = None
    state_dir: Optional[PathLike] = None

    def flags(self, *, session: bool) -> List[str]:
        """The ``wisp`` options for this sandbox (everything before ``--``)."""
        if self.rootfs is None:
            raise ValueError("a rootfs is required")
        image_config = self.image_config
        rootfs = self.rootfs
        if isinstance(rootfs, Image):
            if image_config is None:
                image_config = rootfs.image_config
            rootfs = rootfs.rootfs
        out = ["--rootfs", os.path.abspath(_text(rootfs, "rootfs"))]
        if image_config is not None:
            out += ["--image-config", os.path.abspath(_text(image_config, "image_config"))]
        if self.cgroup_parent is not None:
            out += ["--cgroup-parent", _text(self.cgroup_parent, "cgroup_parent")]
        if self.state_dir is not None:
            out += ["--state-dir", os.path.abspath(_text(self.state_dir, "state_dir"))]
        out += self.limits.flags(session=session)
        out += self.network.flags()
        if self.workdir is not None:
            out += ["--workdir", _sandbox_path(self.workdir, "workdir")]
        out += env_flags(self.env)
        for flag, paths in (("--writable", self.writable), ("--readonly", self.readonly),
                            ("--allow-cmd", self.allow_cmd)):
            for path in paths:
                out += [flag, _sandbox_path(path, flag[2:])]
        for host, inside in self.inputs.items():
            out += ["--input", _pair(os.path.abspath(_text(host, "input")), _sandbox_path(inside, "input"),
                                     "input")]
        for inside, host in self.exports.items():
            out += ["--export", _pair(_sandbox_path(inside, "export"), os.path.abspath(_text(host, "export")),
                                      "export")]
        if self.max_export_bytes is not None:
            out += ["--max-export-bytes", _size(self.max_export_bytes, "max_export_bytes")]
        if self.max_export_files is not None:
            out += ["--max-export-files", _count(self.max_export_files, "max_export_files", minimum=1)]
        if self.export_rootfs is not None:
            out += ["--export-rootfs", os.path.abspath(_text(self.export_rootfs, "export_rootfs"))]
        if self.max_rootfs_bytes is not None:
            out += ["--max-rootfs-bytes", _size(self.max_rootfs_bytes, "max_rootfs_bytes")]
        if self.max_rootfs_files is not None:
            out += ["--max-rootfs-files", _count(self.max_rootfs_files, "max_rootfs_files", minimum=1)]
        if self.eval is not None:
            out += self.eval.flags()
        return out


@dataclass(frozen=True)
class Image:
    """An imported image: a rootfs folder plus the image's ``wisp-image.json``."""

    rootfs: str
    image_config: str
    config_digest: str
    #: The ``wisp import`` summary, when this image came from ``Wisp.import_image``.
    result: Optional[Any] = field(default=None, compare=False, repr=False)

    @classmethod
    def from_dir(cls, path: PathLike) -> "Image":
        """An image imported earlier into ``path`` (the ``--out`` directory)."""
        import json

        root = os.path.abspath(_text(path, "image directory"))
        config = os.path.join(root, "wisp-image.json")
        with open(config, encoding="utf-8") as f:
            digest = json.load(f).get("config_digest")
        if not isinstance(digest, str):
            raise ValueError(f"{config} has no config_digest")
        return cls(rootfs=os.path.join(root, "rootfs"), image_config=config, config_digest=digest)


def merge(config: Optional[SandboxConfig], overrides: Dict[str, object]) -> SandboxConfig:
    """A copy of ``config`` with keyword overrides applied."""
    import dataclasses

    base = config if config is not None else SandboxConfig()
    known = {f.name for f in dataclasses.fields(SandboxConfig)}
    unknown = sorted(set(overrides) - known)
    if unknown:
        raise TypeError(f"unknown sandbox option(s): {', '.join(unknown)}")
    return dataclasses.replace(base, **overrides)
