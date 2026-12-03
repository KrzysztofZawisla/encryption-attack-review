"""Falsification harness for AI-flavoured cryptanalysis claims.

The arXiv survey turned up a 2025 paper claiming that linear regression can
approximate Euler's totient ``phi(n)`` for RSA moduli "within a small relative
error margin".  That is the kind of headline that gets read as "AI is learning
to break RSA".  This module tests the claim directly.

The result is a metric artefact.  For ``n = p*q`` the totient is
``n - (p + q) + 1``, so predicting ``phi ~ n`` already has relative error
``~2/sqrt(n)`` -- for a 512-bit modulus that is ``2^-255``, far below the 53-bit
precision of a float, which is why the regression reports a relative error of
exactly zero.  Factoring needs ``p + q`` *exactly*, and the absolute error stays
at ``~2^(bits/2)``.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

import numpy as np

from .numtheory import random_prime

__all__ = ["TotientFit", "totient_regression"]


@dataclass
class TotientFit:
    bits: int
    samples: int
    slope: float
    intercept: float
    mean_absolute_error_bits: float
    log2_relative_error: float
    float_precision_bits: int


def totient_regression(bits: int = 256, samples: int = 200, seed: int = 0) -> TotientFit:
    """Fit ``phi ~ a*n + b`` on random RSA moduli and score the fit.

    Reports the *absolute* error in bits, because the relative error is below
    float precision for any realistic modulus -- which is exactly the point.
    """
    rng = random.Random(seed)
    moduli: list[int] = []
    totients: list[int] = []
    for _ in range(samples):
        p = random_prime(bits // 2, rng)
        q = random_prime(bits // 2, rng)
        while q == p:
            q = random_prime(bits // 2, rng)
        moduli.append(p * q)
        totients.append((p - 1) * (q - 1))

    scale = float(1 << bits)
    x = np.array([n / scale for n in moduli])
    y = np.array([phi / scale for phi in totients])
    slope, intercept = np.polyfit(x, y, 1)

    errors = [abs(n - phi) for n, phi in zip(moduli, totients)]
    mean_error_bits = sum(e.bit_length() for e in errors) / len(errors)
    # |phi_hat - phi| / phi ~ 2^(mean_error_bits - bits)
    log2_relative = mean_error_bits - bits

    return TotientFit(
        bits=bits,
        samples=samples,
        slope=float(slope),
        intercept=float(intercept),
        mean_absolute_error_bits=mean_error_bits,
        log2_relative_error=log2_relative,
        float_precision_bits=53,
    )
