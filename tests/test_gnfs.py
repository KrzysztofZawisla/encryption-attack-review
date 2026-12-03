"""GNFS measurement through CADO-NFS (skipped when the tool is absent)."""

from __future__ import annotations

import pytest

from encryption_attack_review.gnfs import available, factor_with_cado

# ~24 digits: small enough to finish in seconds, large enough for CADO's NFS.
SEMIPRIME = 1_000_000_000_039 * 1_000_000_000_061


@pytest.mark.skipif(not available(), reason="CADO-NFS is not available")
def test_cado_factors_a_small_semiprime() -> None:
    result = factor_with_cado(SEMIPRIME, timeout=900)
    assert sorted(result.factors) == sorted([1_000_000_000_039, 1_000_000_000_061])
    assert result.seconds >= 0
