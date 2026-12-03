"""The claim registry: every claim must have a verdict and a check."""

from __future__ import annotations

from encryption_attack_review.claims import CLAIMS, render_claims, run_checks


def test_ids_are_unique() -> None:
    ids = [claim.id for claim in CLAIMS]
    assert len(ids) == len(set(ids))


def test_every_claim_has_a_check() -> None:
    for claim in CLAIMS:
        checks = run_checks(claim.id)
        assert checks, f"{claim.id} has no reproduction check"
        assert all(check.detail for check in checks)


def test_shor_check_reports_the_gap() -> None:
    checks = run_checks("shor-rsa2048")
    assert checks
    assert checks[0].verdict == "confirmed"
    assert "6144" in checks[0].detail


def test_gnfs_check_compares_against_2048() -> None:
    checks = run_checks("rsa896-record")
    assert checks
    assert "2048" in checks[0].detail


def test_unknown_claim_has_no_checks() -> None:
    assert run_checks("does-not-exist") == []


def test_render_contains_every_claim() -> None:
    text = render_claims()
    for claim in CLAIMS:
        assert claim.id in text
