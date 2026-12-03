"""Scan this repository for committed secrets with gitleaks.

Two passes:

* **history** -- every commit reachable from any ref (``gitleaks git``),
* **worktree** -- the files currently on disk (``gitleaks dir``).

Secrets are redacted in the output, so a report can be pasted into an issue
without leaking what it found. Exit status is 0 when clean, 1 when something is
found, and 2 when gitleaks itself is unavailable or failed to run.

Usage::

    python scripts/scan_secrets.py
    python scripts/scan_secrets.py --report results/gitleaks.json
    python scripts/scan_secrets.py --no-history     # working tree only

Installation: https://github.com/gitleaks/gitleaks/releases (a single binary; on
Windows, ``winget install gitleaks`` or scoop also work). The script looks for
``gitleaks`` on ``PATH`` or in ``GITLEAKS``.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def find_gitleaks() -> str | None:
    override = os.environ.get("GITLEAKS")
    if override and Path(override).exists():
        return override
    return shutil.which("gitleaks")


def supports_subcommands(executable: str) -> bool:
    """gitleaks >= 8.19 uses ``git``/``dir``; older releases use ``detect``."""
    completed = subprocess.run(
        [executable, "--help"], capture_output=True, text=True, timeout=120
    )
    text = (completed.stdout or "") + (completed.stderr or "")
    return "\n  git " in text or "\n  dir " in text


def run(executable: str, args: list[str]) -> tuple[int, str]:
    completed = subprocess.run(
        [executable, *args], capture_output=True, text=True, timeout=1800
    )
    output = (completed.stdout or "") + (completed.stderr or "")
    return completed.returncode, output


def scan_history(executable: str, report: Path | None, modern: bool) -> tuple[int, str]:
    if modern:
        args = ["git", str(REPO_ROOT), "--redact", "--no-banner"]
    else:
        args = ["detect", "--source", str(REPO_ROOT), "--redact", "--no-banner"]
    if report is not None:
        args += ["--report-format", "json", "--report-path", str(report)]
    return run(executable, args)


def scan_worktree(executable: str, report: Path | None, modern: bool) -> tuple[int, str]:
    if modern:
        args = ["dir", str(REPO_ROOT), "--redact", "--no-banner"]
    else:
        args = ["detect", "--source", str(REPO_ROOT), "--no-git", "--redact", "--no-banner"]
    if report is not None:
        args += ["--report-format", "json", "--report-path", str(report)]
    return run(executable, args)


def count_leaks(report: Path | None) -> int | None:
    if report is None or not report.exists():
        return None
    try:
        data = json.loads(report.read_text(encoding="utf-8") or "[]")
    except (OSError, json.JSONDecodeError):
        return None
    return len(data) if isinstance(data, list) else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan the repository for secrets with gitleaks")
    parser.add_argument(
        "--report",
        type=Path,
        help="write a JSON report here (one file per pass gets a suffix)",
    )
    parser.add_argument(
        "--no-history", action="store_true", help="scan only the working tree"
    )
    parser.add_argument(
        "--history-only", action="store_true", help="scan only the git history"
    )
    args = parser.parse_args(argv)

    executable = find_gitleaks()
    if executable is None:
        print("gitleaks not found.", file=sys.stderr)
        print("Install it: https://github.com/gitleaks/gitleaks/releases", file=sys.stderr)
        print("or set GITLEAKS to the binary path.", file=sys.stderr)
        return 2

    modern = supports_subcommands(executable)
    version = run(executable, ["version"])[1].strip().splitlines()
    print(f"gitleaks: {version[-1] if version else 'unknown'}")
    print(f"target:   {REPO_ROOT}")
    print()

    status = 0
    total = 0

    if not args.no_history:
        history_report = None
        if args.report:
            history_report = args.report.with_name(f"{args.report.stem}-history{args.report.suffix}")
            history_report.parent.mkdir(parents=True, exist_ok=True)
        code, output = scan_history(executable, history_report, modern)
        found = count_leaks(history_report)
        print("== history ==")
        print(output.strip() or "(no output)")
        print(f"-> {'clean' if code == 0 else 'FINDINGS'}"
              + (f" ({found} entries)" if found is not None else ""))
        print()
        if code != 0:
            status = 1
            total += found or 1

    if not args.history_only:
        worktree_report = None
        if args.report:
            worktree_report = args.report.with_name(f"{args.report.stem}-worktree{args.report.suffix}")
            worktree_report.parent.mkdir(parents=True, exist_ok=True)
        code, output = scan_worktree(executable, worktree_report, modern)
        found = count_leaks(worktree_report)
        print("== working tree ==")
        print(output.strip() or "(no output)")
        print(f"-> {'clean' if code == 0 else 'FINDINGS'}"
              + (f" ({found} entries)" if found is not None else ""))
        print()
        if code != 0:
            status = 1
            total += found or 1

    if status == 0:
        print("No secrets detected.")
    else:
        print(f"Secrets detected: {total} entr{'y' if total == 1 else 'ies'}. "
              "Rotate the credential first, then rewrite history if it was committed.")
    return status


if __name__ == "__main__":
    sys.exit(main())
