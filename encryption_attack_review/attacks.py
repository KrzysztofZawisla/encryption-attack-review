"""Classical attacks, each matching one planted key-generation flaw.

None of these break RSA as a primitive.  They break specific *keys* that were
built badly -- which, historically, is how nearly every real RSA compromise
has happened.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable, Sequence

from .numtheory import (
    convergents,
    continued_fraction,
    fermat_factor,
    iroot,
    isqrt,
    pollard_pm1,
    pollard_rho_brent,
    primes_upto,
)

__all__ = [
    "Attempt",
    "fermat_attack",
    "gcd_attack",
    "pollard_pm1_attack",
    "pollard_rho_attack",
    "run_attack_suite",
    "small_exponent_attack",
    "trial_division",
    "wiener_attack",
]


@dataclass
class Attempt:
    """One attack line in the report."""

    method: str
    ok: bool
    factors: tuple[int, int] | None
    seconds: float
    note: str = ""
    secret: bytes | None = None


@lru_cache(maxsize=1)
def _small_primes(limit: int = 1_000_000) -> tuple[int, ...]:
    return tuple(primes_upto(limit))


def _as_pair(n: int, p: int) -> tuple[int, int]:
    return (min(p, n // p), max(p, n // p))


# --------------------------------------------------------------------------- #
# Individual attacks
# --------------------------------------------------------------------------- #

def trial_division(n: int, limit: int = 1_000_000) -> int | None:
    """Sieve out tiny factors.  Cheap, and it kills the worst RNG failures."""
    for p in _small_primes(limit):
        if p >= n:
            break
        if n % p == 0:
            return p
    return None


def gcd_attack(n: int, others: Iterable[int]) -> int | None:
    """Shared-prime attack: two moduli with a common factor give it away by GCD."""
    for other in others:
        if other == n:
            continue
        g = math.gcd(n, other)
        if 1 < g < n:
            return g
    return None


def wiener_attack(n: int, e: int) -> tuple[int, int] | None:
    """Recover a small private exponent ``d`` from the convergents of ``e/n``."""
    for k, d in convergents(continued_fraction(e, n)):
        if k == 0 or d == 0:
            continue
        if (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        discriminant = s * s - 4 * n
        if discriminant < 0:
            continue
        root = isqrt(discriminant)
        if root * root != discriminant:
            continue
        p = (s + root) // 2
        q = (s - root) // 2
        if p * q == n and p > 1 and q > 1:
            return (min(p, q), max(p, q))
    return None


def fermat_attack(n: int, max_iter: int = 200_000) -> tuple[int, int] | None:
    """Fermat's difference of squares; instant when ``p`` and ``q`` are close."""
    return fermat_factor(n, max_iter=max_iter)


def pollard_pm1_attack(n: int, bounds: Sequence[int] = (10_000, 100_000)) -> tuple[int, int] | None:
    """Pollard ``p-1``; instant when a factor's predecessor is smooth."""
    for bound in bounds:
        factor = pollard_pm1(n, bound=bound)
        if factor:
            return _as_pair(n, factor)
    return None


def pollard_rho_attack(n: int, max_iter: int = 2_000_000, seed: int = 1) -> tuple[int, int] | None:
    """Pollard's rho; cost grows as ``sqrt(p)`` of the *smallest* factor."""
    factor = pollard_rho_brent(n, seed=seed, max_iter=max_iter)
    return _as_pair(n, factor) if factor else None


def small_exponent_attack(ciphertext: int, exponent: int, expected_len: int = 32) -> bytes | None:
    """Textbook RSA with a tiny ``e``: the plaintext is just an integer e-th root."""
    root = iroot(ciphertext, exponent)
    if root ** exponent != ciphertext:
        return None
    try:
        return root.to_bytes(expected_len, "big")
    except OverflowError:
        return None


# --------------------------------------------------------------------------- #
# The suite
# --------------------------------------------------------------------------- #

def run_attack_suite(
    n: int,
    e: int,
    *,
    co_tenants: Sequence[int] = (),
    raw_ciphertext: int | None = None,
    hint: str | None = None,
    rho_max_iter: int = 2_000_000,
) -> list[Attempt]:
    """Try every cheap attack in increasing order of cost.

    Stops at the first success but returns the full list, so the report can
    show what was tried *before* the winning method.
    """
    attempts: list[Attempt] = []

    def record(method: str, fn, note: str = "") -> bool:
        started = time.perf_counter()
        try:
            result = fn()
        except Exception as exc:  # noqa: BLE001 - report, never crash the sweep
            attempts.append(Attempt(method, False, None, time.perf_counter() - started, f"error: {exc}"))
            return False
        elapsed = time.perf_counter() - started
        if result:
            factors = result if isinstance(result, tuple) else _as_pair(n, result)
            attempts.append(Attempt(method, True, factors, elapsed, note))
            return True
        attempts.append(Attempt(method, False, None, elapsed, note))
        return False

    if record("trial division (p < 10^6)", lambda: trial_division(n), "sieve"):
        return attempts
    if co_tenants and record("shared prime (gcd)", lambda: gcd_attack(n, co_tenants), f"{len(co_tenants)} moduli"):
        return attempts
    if record("Wiener (small d)", lambda: wiener_attack(n, e), "continued fractions of e/n"):
        return attempts
    if record("Fermat (p ~ q)", lambda: fermat_attack(n), "difference of squares"):
        return attempts
    if record("Pollard p-1 (smooth p-1)", lambda: pollard_pm1_attack(n), "B1 up to 10^5"):
        return attempts

    # Rho costs sqrt(p); pointless on a well-formed 2048-bit modulus.
    if hint == "small_factor" or n.bit_length() <= 256:
        if record("Pollard rho (small factor)", lambda: pollard_rho_attack(n, rho_max_iter), f"budget {rho_max_iter:,}"):
            return attempts

    if raw_ciphertext is not None:
        started = time.perf_counter()
        recovered = small_exponent_attack(raw_ciphertext, e)
        attempts.append(
            Attempt(
                f"integer {e}-th root (textbook RSA)",
                recovered is not None,
                None,
                time.perf_counter() - started,
                "unpadded RSA leaks the plaintext" if recovered else "not a perfect power",
                secret=recovered,
            )
        )

    return attempts
