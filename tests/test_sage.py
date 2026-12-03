"""SageMath through Docker (skipped when unavailable)."""

from __future__ import annotations

import pytest

from encryption_attack_review.sage import available, run_sage, version


@pytest.mark.skipif(not available(), reason="SageMath image is not available")
def test_sage_version() -> None:
    assert "SageMath" in version()


@pytest.mark.skipif(not available(), reason="SageMath image is not available")
def test_sage_counts_points() -> None:
    output = run_sage("print(EllipticCurve(GF(1009), [1, 0]).cardinality())")
    assert output.strip().splitlines()[-1] == "1040"
