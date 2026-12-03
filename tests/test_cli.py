"""CLI surface: parser wiring and the read-only commands."""

from __future__ import annotations

import pytest

from encryption_attack_review.cli import build_parser, main


def test_parser_exposes_all_commands() -> None:
    parser = build_parser()
    actions = [a for a in parser._actions if a.dest == "command"]
    assert actions
    names = set(actions[0].choices)  # type: ignore[index]
    assert {"init", "list", "attack", "shor", "estimate", "claims", "reproduce", "ecc", "bench"} <= names


def test_claims_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["claims"]) == 0
    output = capsys.readouterr().out
    assert "rsa2048-ai-break" in output
    assert "nsa-advisory" in output


def test_estimate_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["estimate"]) == 0
    assert "RSA-2048" in capsys.readouterr().out


def test_reproduce_single_claim(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["reproduce", "ecc-broken"]) == 0
    output = capsys.readouterr().out
    assert "P-256" in output


def test_unknown_claim_exit_code() -> None:
    assert main(["reproduce", "nope"]) == 1
