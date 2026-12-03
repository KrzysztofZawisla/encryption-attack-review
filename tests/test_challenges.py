"""End-to-end: build the ladder and break the rungs that should break."""

from __future__ import annotations

import pytest

from encryption_attack_review.challenges import Challenge, attack_challenge, build_ladder, load_ladder


@pytest.fixture(scope="module")
def ladder(tmp_path_factory: pytest.TempPathFactory) -> list[Challenge]:
    root = tmp_path_factory.mktemp("ladder")
    return build_ladder(root, seed=424242)


def _by_name(ladder: list[Challenge], name: str) -> Challenge:
    return next(challenge for challenge in ladder if challenge.name == name)


@pytest.mark.slow
def test_ladder_shape(ladder: list[Challenge]) -> None:
    assert len(ladder) == 9
    assert {challenge.hint for challenge in ladder} >= {"toy", "fermat", "none", "coppersmith"}


@pytest.mark.slow
def test_all_rungs_are_consistent(ladder: list[Challenge]) -> None:
    """Every rung with a payload must have a public modulus and a flag hash."""
    for challenge in ladder:
        assert challenge.n > 1
        if challenge.hint != "toy":
            assert challenge.blob is not None
            assert int(challenge.blob["kek"]["n"], 16) == challenge.n
            assert challenge.flag_sha256


@pytest.mark.slow
def test_toy_rung_breaks_quantumly(ladder: list[Challenge]) -> None:
    report = attack_challenge(_by_name(ladder, "toy-n119"))
    assert report.ok
    assert "Shor" in (report.method or "")


@pytest.mark.slow
def test_fermat_rung_breaks(ladder: list[Challenge]) -> None:
    report = attack_challenge(_by_name(ladder, "fermat-1024"))
    assert report.ok
    assert "Fermat" in (report.method or "")
    assert report.flag and report.flag.startswith("FLAG{")


@pytest.mark.slow
def test_coppersmith_rung_breaks(ladder: list[Challenge]) -> None:
    report = attack_challenge(_by_name(ladder, "coppersmith-1024"))
    assert report.ok
    assert "Coppersmith" in (report.method or "")


@pytest.mark.slow
def test_secure_rung_survives(ladder: list[Challenge]) -> None:
    report = attack_challenge(_by_name(ladder, "secure-2048"))
    assert not report.ok
    assert report.method is None


@pytest.mark.slow
def test_ladder_reloads_from_disk(ladder: list[Challenge], tmp_path_factory: pytest.TempPathFactory) -> None:
    root = ladder[0].path.parent  # type: ignore[union-attr]
    reloaded = load_ladder(root)
    assert len(reloaded) == len(ladder)
    assert {c.name for c in reloaded} == {c.name for c in ladder}
