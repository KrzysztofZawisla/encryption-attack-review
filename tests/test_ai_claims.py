"""The totient-regression claim: small relative error is not knowledge."""

from __future__ import annotations

from encryption_attack_review.ai_claims import totient_regression


def test_regression_just_learns_phi_equals_n() -> None:
    fit = totient_regression(bits=256, samples=40, seed=2)
    assert 0.99 < fit.slope < 1.01


def test_absolute_error_stays_at_sqrt_scale() -> None:
    fit = totient_regression(bits=256, samples=40, seed=2)
    # phi = n - (p+q) + 1, so |n - phi| is about sqrt(n): half the bits.
    assert fit.mean_absolute_error_bits >= fit.bits / 2 - 4
    assert fit.mean_absolute_error_bits <= fit.bits / 2 + 6


def test_relative_error_is_below_float_precision() -> None:
    fit = totient_regression(bits=512, samples=20, seed=2)
    assert fit.log2_relative_error < -fit.float_precision_bits
