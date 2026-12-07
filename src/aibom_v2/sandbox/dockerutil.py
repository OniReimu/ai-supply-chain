"""Thin wrappers around the ``docker`` and ``git`` command lines.

The harness shells out; there is no Docker SDK dependency. Child processes get
a minimal environment: nothing from the host environment reaches a container
(``docker run`` passes only what ``-e`` names) and nothing but what is listed
here reaches the ``docker`` and ``git`` clients themselves.
"""

from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone

LABEL_RUN = "aibom.sandbox.run"
LABEL_PID = "aibom.sandbox.harness_pid"
NAME_PREFIX = "aibom-"

_DOCKER_CLIENT_VARS = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")


class DockerError(RuntimeError):
    def __init__(self, argv: list[str], returncode: int, stderr: str) -> None:
        super().__init__(f"{' '.join(argv[:6])} ...: exit {returncode}: {stderr.strip()[-2000:]}")
        self.argv = argv
        self.returncode = returncode
        self.stderr = stderr


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def client_env() -> dict[str, str]:
    return {k: os.environ[k] for k in _DOCKER_CLIENT_VARS if k in os.environ}


def docker(*args: str, check: bool = True, timeout: float | None = 120, input: str | None = None) -> subprocess.CompletedProcess:
    argv = ["docker", *args]
    proc = subprocess.run(argv, env=client_env(), capture_output=True, text=True, timeout=timeout, input=input)
    if check and proc.returncode != 0:
        raise DockerError(argv, proc.returncode, proc.stderr)
    return proc


def labels(run_id: str) -> list[str]:
    return ["--label", f"{LABEL_RUN}={run_id}", "--label", f"{LABEL_PID}={os.getpid()}"]


def require_prefixed(name: str) -> str:
    if not name.startswith(NAME_PREFIX):
        raise ValueError(f"refusing to touch a Docker object without the {NAME_PREFIX!r} prefix: {name!r}")
    return name
