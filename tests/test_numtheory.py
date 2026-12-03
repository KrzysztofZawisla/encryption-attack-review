"""Number theory primitives."""

from __future__ import annotations

import math
import random

from encryption_attack_review.numtheory import (
    best_rational,
    continued_fraction,
    convergents,
    crt,
    fermat_factor,
    iroot,
    is_probable_prime,
    modinv,
    pollard_pm1,
    pollard_rho_brent,
    primes_upto,
    random_prime,
)


def test_iroot_is_exact_floor():
    for n, k in [(27, 3), (26, 3), (28, 3), (10**30, 3), (2**200, 10), (1, 1)]:
        root = iroot(n, k)
        assert root**k <= n < (root + 1) ** k


def test_sieve_matches_reference():
    assert list(primes_upto(30)) == [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    assert primes_upto(1) == []


def test_primality():
    assert is_probable_prime(2)
    assert is_probable_prime(97)
    assert is_probable_prime(2**61 - 1)
    assert not is_probable_prime(91)
    assert not is_probable_prime(1)


def test_modinv():
    assert modinv(3, 11) == 4
    try:
        modinv(2, 4)
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")


def test_continued_fraction_and_convergents():
    assert list(convergents(continued_fraction(3, 8)))[-1] == (3, 8)
    numerator, denominator = best_rational((3, 8), 20)
    assert (numerator, denominator) == (3, 8)


def test_crt():
    value, modulus = crt([2, 3, 2], [3, 5, 7])
    assert modulus == 105
    assert (value % 3, value % 5, value % 7) == (2, 3, 2)


def test_fermat_factor_on_close_primes():
    p, q = 1_000_003, 1_000_033
    assert fermat_factor(p * q) == (p, q)


def test_fermat_returns_none_when_far():
    p, q = 1_000_003, 1_009_001
    assert fermat_factor(p * q, max_iter=10) is None


def test_pollard_rho():
    prime = random_prime(26)
    other = random_prime(24)
    factor = pollard_rho_brent(prime * other, seed=3)
    assert factor in (prime, other)


def test_pollard_pm1():
    from encryption_attack_review.rsa import _smooth_prime

    rng = random.Random(11)
    smooth = _smooth_prime(32, 500, rng)
    assert pollard_pm1(smooth * 1_000_003, bound=500) == smooth
