"""The only place that runs untrusted code. See docs/SECURITY-MODEL.md for the threat model.

The container gets its input as a tar stream on stdin and works in a size-limited tmpfs, so no host
directory is mounted at all. Output comes back over stdout and is treated as untrusted text.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .config import SandboxConfig

DEFAULT_IMAGE = "slopshield-sandbox:latest"
MAX_OUTPUT = 4_000_000


class SandboxUnavailable(RuntimeError):
    """No container engine that meets the isolation requirements."""


@dataclass(frozen=True)
class Engine:
    binary: str
    runtime: str | None
    rootless: bool

    @property
    def description(self) -> str:
        name = Path(self.binary).name
        if self.runtime:
            return f"{name} with gVisor ({self.runtime})"
        return f"{name}, {'rootless' if self.rootless else 'root daemon, no gVisor'}, seccomp"


@dataclass
class SandboxResult:
    exit_code: int
    output: str
    timed_out: bool = False
    truncated: bool = False
    seconds: float = 0.0
    argv: list[str] = field(default_factory=list)


def _info(binary: str) -> dict[str, object] | str:
    """What the engine says about itself, or why it can't be used, with the next step."""
    name = Path(binary).name
    try:
        done = subprocess.run(
            [binary, "info", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"installed at {binary}, but it does not answer. Restart it and try again"
    except OSError as exc:
        return f"installed at {binary}, but it can't be started ({exc})"
    try:
        data = json.loads(done.stdout)
    except json.JSONDecodeError:
        data = None
    if done.returncode == 0 and isinstance(data, dict) and not data.get("ServerErrors"):
        return data
    said = done.stderr + " ".join(str(e) for e in (data or {}).get("ServerErrors") or [])
    if "permission denied" in said.lower():
        return "installed, but this user may not use it (permission denied on its socket)"
    if name == "docker":
        start = "open Docker Desktop and wait for 'Engine running'" if sys.platform in (
            "darwin", "win32") else "start it, for example with: systemctl --user start docker"  # fmt: skip
        return f"installed, but not running; {start}"
    return "installed, but not running; start it, for example with: podman machine start"


def judge_engine(binary: str, info: dict[str, object], allow_rootful: bool) -> Engine | str:
    """An Engine if ``info`` meets the requirements, else the reason it doesn't."""
    if "podman" in Path(binary).name:
        host = info.get("host")
        security = host.get("security") if isinstance(host, dict) else None
        if not isinstance(security, dict) or not isinstance(host, dict):
            return "podman info has no security section"
        if not security.get("seccompEnabled"):
            return "podman has no seccomp support"
        rootless = bool(security.get("rootless"))
        runtime_info = host.get("ociRuntime")
        current = runtime_info.get("name") if isinstance(runtime_info, dict) else None
        runtime = "runsc" if current == "runsc" else None
    else:
        if info.get("ServerErrors") or not info.get("ServerVersion"):
            return "the Docker daemon is not reachable"
        options = info.get("SecurityOptions")
        names = " ".join(str(o) for o in options) if isinstance(options, list) else ""
        if "seccomp" not in names or "unconfined" in names:
            return "the Docker daemon has no default seccomp profile"
        rootless = "rootless" in names
        runtimes = info.get("Runtimes")
        runtime = "runsc" if isinstance(runtimes, dict) and "runsc" in runtimes else None
    if runtime is None and not rootless and not allow_rootful:
        return (
            "it runs as root and gVisor is not installed. Install gVisor, use rootless "
            "Docker/Podman, or accept weaker isolation with sandbox.allow_rootful: true"
        )
    return Engine(binary, runtime, rootless)


def find_engine(allow_rootful: bool = False) -> Engine:
    """Prefer any engine with gVisor, then rootless, then (only if allowed) a root daemon."""
    allow_rootful = allow_rootful or os.environ.get("SLOPSHIELD_ALLOW_ROOTFUL") == "1"
    chosen = os.environ.get("SLOPSHIELD_ENGINE")
    problems: list[str] = []
    engines: list[Engine] = []
    for name in [chosen] if chosen else ["docker", "podman"]:
        binary = shutil.which(name)
        if binary is None:
            problems.append(f"{name}: not installed")
            continue
        info = _info(binary)
        if isinstance(info, str):
            problems.append(f"{name}: {info}")
            continue
        verdict = judge_engine(binary, info, allow_rootful)
        if isinstance(verdict, Engine):
            engines.append(verdict)
        else:
            problems.append(f"{name}: {verdict}")
    if not engines:
        raise SandboxUnavailable("; ".join(problems))
    return min(engines, key=lambda e: (e.runtime is None, not e.rootless))


def image_exists(engine: Engine, image: str) -> bool:
    done = subprocess.run(
        [engine.binary, "image", "inspect", image], capture_output=True, check=False
    )
    return done.returncode == 0


def build_argv(engine: Engine, image: str, config: SandboxConfig, name: str) -> list[str]:
    argv = [engine.binary, "run", "--rm", "-i", "--name", name, "--pull", "never"]
    if engine.runtime:
        argv += ["--runtime", engine.runtime]
    argv += [
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", "65534:65534",
        "--pids-limit", str(config.pids),
        "--memory", config.memory,
        "--memory-swap", config.memory,
        "--cpus", str(config.cpus),
        "--ulimit", "core=0",
        "--ulimit", "nofile=1024:1024",
        "--ipc", "private",
        "--log-driver", "none",
        "--tmpfs", f"/work:rw,exec,nosuid,nodev,size={config.workspace_size},mode=1777",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=256m,mode=1777",  # noqa: S108
        "--workdir", "/work",
        "--entrypoint", "/bin/sh",
        image,
        "-c", "tar -xf - -C /work --no-same-owner && exec sh /work/.slopshield/main.sh",
    ]  # fmt: skip
    return argv


def run(
    engine: Engine, image: str, bundle: Path, config: SandboxConfig, *, timeout: float
) -> SandboxResult:
    """Unpack ``bundle`` in a fresh container and run its .slopshield/main.sh."""
    name = f"slopshield-{uuid.uuid4().hex[:12]}"
    argv = build_argv(engine, image, config, name)
    chunks: list[bytes] = []
    state = {"size": 0, "truncated": False}
    started = time.monotonic()

    def kill() -> None:
        # Never wait for this: the engine can only stop a container whose output is being read.
        subprocess.Popen(
            [engine.binary, "kill", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    with bundle.open("rb") as stdin:
        process = subprocess.Popen(
            argv, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        stream = process.stdout
        assert stream is not None  # noqa: S101 - PIPE was requested

        def drain() -> None:
            # Keep reading after the limit and throw the rest away. A full pipe would block the
            # engine, and then not even the time limit could stop the container.
            while chunk := stream.read1(65536):  # type: ignore[attr-defined]
                if state["size"] < MAX_OUTPUT:
                    chunks.append(chunk)
                    state["size"] += len(chunk)
                elif not state["truncated"]:
                    state["truncated"] = True
                    kill()

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        except BaseException:
            kill()
            process.kill()
            raise
        reader.join(timeout=10)
        stream.close()
    return SandboxResult(
        exit_code=process.returncode,
        output=b"".join(chunks).decode("utf-8", "replace"),
        timed_out=timed_out,
        truncated=bool(state["truncated"]),
        seconds=time.monotonic() - started,
        argv=argv,
    )
