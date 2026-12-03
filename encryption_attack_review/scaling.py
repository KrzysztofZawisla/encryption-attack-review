"""Cost models that turn "is this claim plausible?" into arithmetic.

Two different questions live here:

* **How hard is RSA-n classically?**  GNFS with the standard
  ``L_n[1/3, 1.923]`` heuristic, calibrated on the RSA-250 record.
* **How hard is it for this repository's simulator?**  A dense statevector
  needs ``2**(3L)`` amplitudes, which stops being funny around 30 bits.

Anything the models cannot answer is reported as unknown rather than guessed.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass

from .numtheory import pollard_rho_brent, random_prime

__all__ = [
    "GNFS_EXPONENT",
    "RSA250_BITS",
    "RSA250_CORE_YEARS",
    "benchmark_rho",
    "gnfs_core_years",
    "gnfs_ratio",
    "rho_exponent_fit",
    "shor_gap",
]

#: GNFS heuristic exponent: cost ~ exp(c * (ln n)^(1/3) * (ln ln n)^(2/3)).
GNFS_EXPONENT = 1.923

#: Calibration point: RSA-250 (829 bits) took about 2,700 core-years in 2020.
RSA250_BITS = 829
RSA250_CORE_YEARS = 2700.0

SECONDS_PER_YEAR = 365.25 * 24 * 3600


def _l_value(n_bits: int) -> float:
    """``exp(c * (ln n)^(1/3) * (ln ln n)^(2/3))`` computed in log space."""
    ln_n = n_bits * math.log(2.0)
    return math.exp(GNFS_EXPONENT * ln_n ** (1.0 / 3.0) * math.log(ln_n) ** (2.0 / 3.0))


def gnfs_ratio(n_bits: int, reference_bits: int = RSA250_BITS) -> float:
    """How many times more work a ``n_bits`` modulus is than the reference."""
    return _l_value(n_bits) / _l_value(reference_bits)


def gnfs_core_years(
    n_bits: int,
    reference_bits: int = RSA250_BITS,
    reference_core_years: float = RSA250_CORE_YEARS,
) -> float:
    """Estimated classical GNFS effort, extrapolated from a measured record."""
    return reference_core_years * gnfs_ratio(n_bits, reference_bits)


def shor_gap(n_bits: int) -> dict[str, float | int]:
    """What this simulator would need to factor an ``n_bits`` modulus."""
    qubits = 3 * n_bits
    amplitudes = 2.0 ** min(qubits, 1023) if qubits < 1023 else float("inf")
    bytes_needed = 16 * amplitudes if amplitudes != float("inf") else float("inf")
    # Published hardware estimate: < 1e6 noisy qubits for RSA-2048 (Gidney 2025).
    return {
        "bits": n_bits,
        "statevector_qubits": qubits,
        "statevector_bytes": bytes_needed,
        "hardware_qubits_estimate": 1_000_000 if n_bits >= 2048 else 0,
    }


@dataclass
class RhoMeasurement:
    factor_bits: int
    seconds: float
    theoretical_steps: int


def benchmark_rho(
    sizes: tuple[int, ...] = (24, 28, 32, 36),
    repeats: int = 2,
    seed: int = 12345,
) -> list[RhoMeasurement]:
    """Time Pollard's rho against semiprimes with factors of ``sizes``.

    The point is the *slope*: rho costs about ``sqrt(p)``, so each extra bit of
    factor should add about half a bit of work -- a slope of ~0.5 when time is
    fitted in ``log2`` against factor bits.  A real algorithmic break would show
    a different slope, not a smaller constant.
    """
    rng = random.Random(seed)
    results: list[RhoMeasurement] = []
    for factor_bits in sizes:
        total = 0.0
        for _ in range(repeats):
            p = random_prime(factor_bits, rng)
            q = random_prime(factor_bits, rng)
            while q == p:
                q = random_prime(factor_bits, rng)
            budget = 1 << (factor_bits // 2 + 6)
            started = time.perf_counter()
            pollard_rho_brent(p * q, seed=rng.randrange(1 << 30), max_iter=budget)
            total += time.perf_counter() - started
        results.append(RhoMeasurement(factor_bits, total / repeats, 1 << (factor_bits // 2)))
    return results


def rho_exponent_fit(measurements: list[RhoMeasurement]) -> float:
    """Slope of ``log2(time)`` against factor bits.

    Textbook rho gives ~0.5 (``sqrt(p)``).  A slope near that value is evidence
    that the implementation scales like the algorithm, not like a constant win.
    """
    usable = [m for m in measurements if m.seconds > 0 and m.factor_bits > 0]
    if len(usable) < 2:
        return float("nan")
    xs = [float(m.factor_bits) for m in usable]
    ys = [math.log2(m.seconds) for m in usable]
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    numerator = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    denominator = sum((x - mean_x) ** 2 for x in xs)
    return numerator / denominator if denominator else float("nan")
