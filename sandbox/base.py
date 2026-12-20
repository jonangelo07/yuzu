"""The one interface the AI layer talks to.

Everything above this file (guided runner, pentest mode, debug mode, build
mode) only ever calls these methods. Whether a Docker container, a gVisor
container or a full QEMU/Firecracker VM sits underneath is a backend detail.
"""
from __future__ import annotations

import abc
import enum
from dataclasses import dataclass, field
from pathlib import Path


class NetworkProfile(str, enum.Enum):
    """Network access is decided when the sandbox starts, never by the AI."""

    NONE = "none"  # no network at all: debugging, building, file analysis
    LAB = "lab"    # only the isolated lab network where your own targets live
    OPEN = "open"  # normal internet: installing packages, fetching deps


@dataclass(frozen=True)
class SandboxConfig:
    image: str
    network: NetworkProfile = NetworkProfile.NONE
    memory: str = "2g"
    cpus: float = 2.0
    pids_limit: int = 512
    # Extra Linux capabilities on top of "none". Example: ("NET_RAW",) lets
    # nmap do SYN scans. Every capability added is attack surface, so the
    # default is empty.
    extra_caps: tuple[str, ...] = ()
    user: str = "1000:1000"  # never root inside the sandbox
    workdir: str = "/work"
    # Optional stronger isolation: "runsc" (gVisor) gives each sandbox its own
    # user-space kernel instead of sharing the host kernel.
    runtime: str | None = None
    lab_network_name: str = "yuzu-lab"
    labels: dict[str, str] = field(default_factory=dict)


@dataclass
class ExecResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


class SandboxError(RuntimeError):
    pass


class Sandbox(abc.ABC):
    """Lifecycle: start -> exec/copy_in/copy_out/snapshot/reset ... -> destroy."""

    def __init__(self, config: SandboxConfig):
        self.config = config

    @abc.abstractmethod
    def start(self) -> None: ...

    @abc.abstractmethod
    def exec(self, command: str, timeout_s: int = 120) -> ExecResult:
        """Run a shell command inside the sandbox as the unprivileged user."""

    @abc.abstractmethod
    def copy_in(self, host_path: Path, dest_dir: str | None = None) -> str:
        """Copy a file or folder from your PC into the sandbox. Returns the path inside."""

    @abc.abstractmethod
    def copy_out(self, sandbox_path: str, host_dest: Path) -> Path:
        """Copy a file out. Treat everything that comes out as untrusted."""

    @abc.abstractmethod
    def snapshot(self, name: str) -> str:
        """Save the current state so you can rewind to it."""

    @abc.abstractmethod
    def reset(self, snapshot: str | None = None) -> None:
        """Throw the sandbox away and restart from a snapshot (or the clean image)."""

    @abc.abstractmethod
    def destroy(self) -> None:
        """Remove the sandbox and everything it created."""

    def __enter__(self) -> "Sandbox":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.destroy()
