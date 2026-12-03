"""Measure GNFS with CADO-NFS instead of modelling it.

CADO-NFS is an external tool: either on ``PATH``, or built under ``~/src/cado-nfs``.
On systems where it lives in another environment (for example a Linux VM on Windows),
the wrapper can shell out through ``wsl``.

CADO's automatic parameter selection needs the process to run inside its own
directory, so every invocation does ``cd <cado-dir> && ./cado-nfs.py`` and passes
an explicit ``parameters/factor/params.cN`` chosen by the number of digits.

When the tool is absent -- or present but not built yet -- :func:`available`
returns ``False`` and the CLI says so instead of pretending to measure anything.
"""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

__all__ = ["GnfsResult", "available", "factor_with_cado"]

WSL_DIR = "~/src/cado-nfs"
LOCAL_DIR = Path.home() / "src" / "cado-nfs"

_PROBE: bool | None = None
_PARAMS: list[int] | None = None


@dataclass
class GnfsResult:
    n: int
    factors: list[int]
    seconds: float
    output: str


def _wsl(command: str) -> list[str]:
    return ["wsl", "-e", "bash", "-lc", command]


def _candidates() -> list[tuple[str, str]]:
    """(kind, cado directory) pairs to try."""
    found: list[tuple[str, str]] = []
    exe = shutil.which("cado-nfs.py")
    if exe:
        found.append(("native", str(Path(exe).resolve().parent)))
    if platform.system() == "Windows" and shutil.which("wsl"):
        found.append(("wsl", WSL_DIR))
    if LOCAL_DIR.exists():
        found.append(("local", str(LOCAL_DIR)))
    return found


def _invoke(kind: str, directory: str, arguments: str, timeout: float) -> subprocess.CompletedProcess:
    if kind == "wsl":
        command = f"cd {directory} && ./cado-nfs.py {arguments}"
        return subprocess.run(_wsl(command), capture_output=True, text=True, timeout=timeout)
    return subprocess.run(
        [str(Path(directory) / "cado-nfs.py")] + arguments.split(),
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=directory,
    )


def _pick() -> tuple[str, str] | None:
    for kind, directory in _candidates():
        try:
            completed = _invoke(kind, directory, "--help", timeout=120)
        except (OSError, subprocess.SubprocessError):
            continue
        text = (completed.stdout or "") + (completed.stderr or "")
        if "cado" in text.lower():
            return kind, directory
    return None


def _param_sizes(kind: str, directory: str) -> list[int]:
    global _PARAMS
    if _PARAMS is not None:
        return _PARAMS
    if kind == "wsl":
        listing = f"ls {directory}/parameters/factor/params.c* 2>/dev/null"
        completed = subprocess.run(_wsl(listing), capture_output=True, text=True, timeout=120)
        text = completed.stdout
    else:
        pattern = Path(directory) / "parameters" / "factor"
        text = "\n".join(str(path) for path in pattern.glob("params.c*"))
    sizes = sorted({int(match.group(1)) for match in re.finditer(r"params\.c(\d+)", text)})
    _PARAMS = sizes
    return sizes


def _param_argument(kind: str, directory: str, n: int) -> str:
    sizes = _param_sizes(kind, directory)
    digits = len(str(n))
    chosen = next((size for size in sizes if size >= digits), sizes[-1] if sizes else None)
    if chosen is None:
        raise RuntimeError("no CADO-NFS parameter files found under parameters/factor")
    return f"parameters/factor/params.c{chosen}"


def _extract_factors(output: str, n: int) -> list[int]:
    """Read the factorisation from CADO's output, falling back to trial extraction."""
    explicit = re.search(r"=\s*(\d+(?:\s*\*\s*\d+)+)\s*$", output, re.MULTILINE)
    if explicit:
        return [int(part) for part in explicit.group(1).split("*")]

    candidates = sorted({int(value) for value in re.findall(r"\d{2,}", output)})
    remaining = n
    factors: list[int] = []
    for candidate in candidates:
        while 1 < candidate < remaining and remaining % candidate == 0:
            factors.append(candidate)
            remaining //= candidate
    if remaining > 1:
        factors.append(remaining)
    return factors


def _probe() -> bool:
    """A built ``polyselect`` binary is the signal: the script alone ships before any build."""
    global _PROBE
    if _PROBE is not None:
        return _PROBE
    picked = _pick()
    if picked is None:
        _PROBE = False
        return False
    kind, directory = picked
    if kind == "wsl":
        command = (
            f"for f in {directory}/build/*/polyselect/polyselect; do "
            f"[ -x \"$f\" ] && echo BUILT; done"
        )
        completed = subprocess.run(_wsl(command), capture_output=True, text=True, timeout=120)
        _PROBE = "BUILT" in (completed.stdout or "")
    else:
        _PROBE = any(Path(directory).glob("build/*/polyselect/polyselect"))
    return _PROBE


def available() -> bool:
    """Whether a *working* CADO-NFS installation can be found."""
    return _probe()


def factor_with_cado(n: int, timeout: float = 1800.0) -> GnfsResult:
    """Factor ``n`` with CADO-NFS and return the measured wall-clock time."""
    if n < 4:
        raise ValueError("n must be composite")
    picked = _pick()
    if picked is None or not _probe():
        raise RuntimeError(
            "CADO-NFS is not usable. Build it with scripts/build_cado.sh, or install a "
            "distribution package and put cado-nfs.py on PATH."
        )
    kind, directory = picked
    if len(str(n)) < 20:
        raise ValueError(
            "CADO-NFS is not reliable below ~20 digits (its NFS parameter files start at c30 "
            "and tiny inputs crash polyselect). Use the built-in attacks instead: "
            "`python -m encryption_attack_review evaluate`."
        )
    started = time.perf_counter()
    arguments = (
        f"{n} {_param_argument(kind, directory, n)} "
        "slaves.hostnames=localhost slaves.nrclients=1"
    )
    completed = _invoke(kind, directory, arguments, timeout)
    seconds = time.perf_counter() - started
    output = (completed.stdout or "") + (completed.stderr or "")
    factors = _extract_factors(output, n)
    product = 1
    for factor in factors:
        product *= factor
    if product != n:
        raise RuntimeError(f"CADO-NFS did not return a complete factorisation: {output[-500:]}")
    if len(factors) == 1 and factors[0] == n:
        raise RuntimeError("CADO-NFS returned no nontrivial factorisation (is n prime?)")
    return GnfsResult(n=n, factors=factors, seconds=seconds, output=output)
