"""Docker backend: a hardened, disposable container per session.

Hardening applied to every container:
  * runs as an unprivileged user (never root)
  * all Linux capabilities dropped; only ones you list are added back
  * no-new-privileges, so setuid binaries can't escalate
  * memory, CPU and process-count limits (stops fork bombs and runaway jobs)
  * network decided by the profile at start time:
      NONE -> --network none
      LAB  -> an --internal Docker network with no route to the internet
      OPEN -> the normal bridge network
  * files move in and out as tar streams, extracted with path-traversal
    protection on the host side

Containers share the host kernel. That is fine for pentesting labs, building
and debugging, but NOT a strong enough wall for detonating real malware. Use
runtime="runsc" (gVisor) or a VM backend for that.
"""
from __future__ import annotations

import io
import shlex
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path

from .base import (
    ExecResult,
    NetworkProfile,
    Sandbox,
    SandboxConfig,
    SandboxError,
)

MAX_OUTPUT_BYTES = 200_000  # keep huge outputs from flooding the AI's context

# In a windowed .exe, every docker call would otherwise flash a console window.
NO_WINDOW = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}


def _docker(*args: str, input: bytes | None = None, check: bool = True,
            timeout: int | None = 120) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(["docker", *args], input=input, capture_output=True,
                              timeout=timeout, **NO_WINDOW)
    except FileNotFoundError:
        raise SandboxError("Docker isn't installed or isn't on PATH. Install Docker Desktop.")
    if check and proc.returncode != 0:
        raise SandboxError(
            f"docker {args[0]} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc


def _trim(data: bytes) -> tuple[str, bool]:
    if len(data) > MAX_OUTPUT_BYTES:
        return data[:MAX_OUTPUT_BYTES].decode(errors="replace"), True
    return data.decode(errors="replace"), False


def docker_status() -> tuple[bool, str]:
    """(ready, message) for showing in the UI."""
    try:
        proc = _docker("info", "--format", "{{.ServerVersion}}", check=False, timeout=20)
    except SandboxError as e:
        return False, str(e)
    except subprocess.TimeoutExpired:
        return False, "Docker didn't answer. Is Docker Desktop still starting?"
    if proc.returncode != 0:
        return False, "Docker is installed but not running. Start Docker Desktop."
    return True, f"Docker {proc.stdout.decode().strip()}"


def image_exists(image: str) -> bool:
    try:
        return _docker("image", "inspect", image, check=False, timeout=20).returncode == 0
    except (SandboxError, subprocess.TimeoutExpired):
        return False


class DockerSandbox(Sandbox):
    def __init__(self, config: SandboxConfig):
        super().__init__(config)
        self.session_id = uuid.uuid4().hex[:12]
        self.container = f"yuzu-sbx-{self.session_id}"
        self._snapshots: dict[str, str] = {}
        self._running_image = config.image

    # ---------- lifecycle ----------

    def _network_args(self) -> list[str]:
        profile = self.config.network
        if profile is NetworkProfile.NONE:
            return ["--network", "none"]
        if profile is NetworkProfile.LAB:
            self._ensure_lab_network()
            return ["--network", self.config.lab_network_name]
        return ["--network", "bridge"]

    def _ensure_lab_network(self) -> None:
        name = self.config.lab_network_name
        found = _docker("network", "ls", "-q", "--filter", f"name=^{name}$").stdout.strip()
        if not found:
            # --internal: containers on this network can reach each other but
            # have no route out. Put your own vulnerable targets on it.
            _docker("network", "create", "--internal", name)
        else:
            internal = _docker("network", "inspect", "-f", "{{.Internal}}", name).stdout.strip()
            if internal != b"true":
                raise SandboxError(
                    f"network '{name}' exists but is not --internal; refusing to use it as a lab")

    def _run_args(self, image: str) -> list[str]:
        c = self.config
        args = [
            "run", "-d",
            "--name", self.container,
            "--hostname", "sandbox",
            "--user", c.user,
            "--workdir", c.workdir,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", str(c.pids_limit),
            "--memory", c.memory,
            "--memory-swap", c.memory,  # no extra swap beyond the limit
            "--cpus", str(c.cpus),
            "--label", f"yuzu.session={self.session_id}",
            "--label", f"yuzu.network={c.network.value}",
        ]
        for cap in c.extra_caps:
            args += ["--cap-add", cap]
        for k, v in c.labels.items():
            args += ["--label", f"{k}={v}"]
        if c.runtime:
            args += ["--runtime", c.runtime]
        args += self._network_args()
        args += ["--entrypoint", "sleep", image, "infinity"]
        return args

    def start(self) -> None:
        self._start_from(self.config.image)
        # make sure the working folder exists and belongs to the sandbox user
        self.exec(f"mkdir -p {shlex.quote(self.config.workdir)}")

    def _start_from(self, image: str) -> None:
        _docker(*self._run_args(image))
        self._running_image = image

    def destroy(self) -> None:
        _docker("rm", "-f", self.container, check=False)
        for image in self._snapshots.values():
            _docker("rmi", "-f", image, check=False)
        self._snapshots.clear()

    # ---------- commands ----------

    def exec(self, command: str, timeout_s: int = 120) -> ExecResult:
        # `timeout` runs inside the sandbox so a hung command really dies,
        # rather than only the docker client on the host giving up.
        wrapped = f"timeout -s KILL {int(timeout_s)} sh -c {shlex.quote(command)}"
        started = time.monotonic()
        try:
            proc = _docker("exec", "-w", self.config.workdir, self.container,
                           "sh", "-c", wrapped, check=False, timeout=timeout_s + 15)
        except subprocess.TimeoutExpired:
            return ExecResult(command, -1, "", "host-side timeout", time.monotonic() - started,
                              timed_out=True)
        out, t1 = _trim(proc.stdout)
        err, t2 = _trim(proc.stderr)
        return ExecResult(
            command=command,
            exit_code=proc.returncode,
            stdout=out,
            stderr=err,
            duration_s=round(time.monotonic() - started, 3),
            timed_out=proc.returncode in (124, 137),  # `timeout` exits 124 or 137 depending on version
            truncated=t1 or t2,
        )

    # ---------- files ----------

    def copy_in(self, host_path: Path, dest_dir: str | None = None) -> str:
        host_path = Path(host_path).resolve()
        if not host_path.exists():
            raise SandboxError(f"{host_path} does not exist")
        dest_dir = dest_dir or self.config.workdir

        buf = io.BytesIO()

        def clean(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
            # host symlinks and device files never go into the sandbox
            if not (info.isfile() or info.isdir()):
                return None
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            return info

        with tarfile.open(fileobj=buf, mode="w") as tar:
            tar.add(str(host_path), arcname=host_path.name, filter=clean)

        # extract as the sandbox user, so the files belong to it and can be edited
        _docker("exec", "-i", self.container, "sh", "-c",
                f"mkdir -p {shlex.quote(dest_dir)} && tar -x --no-same-owner -C {shlex.quote(dest_dir)}",
                input=buf.getvalue())
        return f"{dest_dir.rstrip('/')}/{host_path.name}"

    def copy_out(self, sandbox_path: str, host_dest: Path) -> Path:
        host_dest = Path(host_dest)
        host_dest.mkdir(parents=True, exist_ok=True)
        parent, name = sandbox_path.rstrip("/").rsplit("/", 1)
        proc = _docker("exec", self.container, "tar", "-c", "-C", parent or "/", name)
        with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r") as tar:
            # "data" filter blocks ../ paths, absolute paths, links out of the
            # folder, device files and setuid bits: the sandbox can't use a
            # crafted tar to write anywhere else on your machine.
            tar.extractall(host_dest, filter="data")
        return host_dest / name

    # ---------- snapshots ----------

    def snapshot(self, name: str) -> str:
        image = f"yuzu-snap:{self.session_id}-{name}"
        _docker("commit", "--pause=true", self.container, image)
        self._snapshots[name] = image
        return name

    def reset(self, snapshot: str | None = None) -> None:
        if snapshot is not None and snapshot not in self._snapshots:
            raise SandboxError(f"no snapshot named '{snapshot}'")
        image = self._snapshots[snapshot] if snapshot else self.config.image
        _docker("rm", "-f", self.container, check=False)
        self._start_from(image)

    @property
    def snapshots(self) -> list[str]:
        return list(self._snapshots)
