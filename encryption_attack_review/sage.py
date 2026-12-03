"""SageMath through Docker (optional external tool).

Sage is the one dependency that gives point counting, anomalous-curve detection
and pairings -- none of which is practical to re-implement here. Ubuntu 24.04 no
longer ships a ``sagemath`` package, so the supported route is the official
Docker image::

    docker pull sagemath/sagemath:latest

Every call starts a container, so results are cached per process where it matters.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

__all__ = ["available", "run_sage", "version"]

IMAGE = "sagemath/sagemath:latest"

_AVAILABLE: bool | None = None


def _docker() -> str | None:
    return shutil.which("docker")


def available() -> bool:
    """Whether a running Docker daemon with the Sage image can be used."""
    global _AVAILABLE
    if _AVAILABLE is not None:
        return _AVAILABLE
    docker = _docker()
    if docker is None:
        _AVAILABLE = False
        return False
    try:
        probe = subprocess.run(
            [docker, "image", "inspect", IMAGE],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        _AVAILABLE = False
        return False
    _AVAILABLE = probe.returncode == 0
    return _AVAILABLE


def run_sage(code: str, timeout: float = 900.0) -> str:
    """Execute ``code`` with Sage in a throwaway container and return its stdout.

    The image wraps its arguments in ``bash``, so ``sage -c "<code>"`` breaks on
    parentheses; the code is written to a script and mounted instead.
    """
    docker = _docker()
    if docker is None or not available():
        raise RuntimeError(
            "SageMath is not available. Fetch the image with: "
            f"docker pull {IMAGE}"
        )
    with tempfile.TemporaryDirectory() as directory:
        script = Path(directory) / "task.sage"
        script.write_text(code, encoding="utf-8")
        mount = f"{Path(directory).resolve()}:/work"
        completed = subprocess.run(
            [docker, "run", "--rm", "-v", mount, IMAGE, "sage", "/work/task.sage"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    if completed.returncode != 0:
        raise RuntimeError(f"Sage failed: {(completed.stderr or completed.stdout)[-800:]}")
    return completed.stdout


def version() -> str:
    """Sage version string, e.g. ``SageMath version 10.10``."""
    output = run_sage("print(version())")
    return output.strip().splitlines()[-1]
