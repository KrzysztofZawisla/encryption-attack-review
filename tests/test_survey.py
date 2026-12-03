"""The arXiv survey: rendering without touching the network."""

from __future__ import annotations

from encryption_attack_review.arxiv import Paper
from encryption_attack_review.survey import render_survey


def _paper(identifier: str, title: str, year: str, theme: str) -> Paper:
    return Paper(
        id=f"http://arxiv.org/abs/{identifier}v1",
        title=title,
        authors=["A. Author"],
        published=f"{year}-01-01T00:00:00Z",
        updated=f"{year}-01-01T00:00:00Z",
        abstract="Krotki abstrakt do testu.",
        categories=["quant-ph"],
        url=f"https://arxiv.org/abs/{identifier}v1",
        themes=[theme],
    )


def test_render_groups_by_theme() -> None:
    papers = [
        _paper("2601.00001", "Factor RSA with fewer qubits", "2026", "RSA-quantum"),
        _paper("2601.00002", "Elliptic curve discrete logarithms", "2026", "ECC-classical"),
    ]
    text = render_survey(papers)
    assert "## RSA-quantum (1)" in text
    assert "## ECC-classical (1)" in text
    assert "Factor RSA with fewer qubits" in text
    assert "arXiv:2601.00001" in text


def test_render_sorts_newest_first() -> None:
    papers = [
        _paper("2401.00001", "Starsze", "2024", "RSA-classical"),
        _paper("2601.00002", "Nowsze", "2026", "RSA-classical"),
    ]
    text = render_survey(papers)
    assert text.index("Nowsze") < text.index("Starsze")


def test_render_respects_limit() -> None:
    papers = [_paper(f"2601.0000{i}", f"Paper {i}", "2026", "custom") for i in range(5)]
    text = render_survey(papers, limit_per_theme=2)
    assert "in the JSON cache" in text
