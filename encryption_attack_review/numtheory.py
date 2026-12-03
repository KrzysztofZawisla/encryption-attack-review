"""Pure-Python number theory for the RSA ladder and Shor's algorithm.

No native dependencies beyond the standard library, so every routine here can
be read and audited.  Speed is adequate for toy-scale cryptanalysis: the
heaviest single operation is a Miller-Rabin modexp on a 2048-bit modulus,
which costs about a millisecond.
"""

from __future__ import annotations

import math
import random
from typing import Iterable, Iterator, Sequence

__all__ = [
    "SMALL_PRIMES",
    "best_rational",
    "continued_fraction",
    "convergents",
    "crt",
    "egcd",
    "fermat_factor",
    "iroot",
    "is_probable_prime",
    "isqrt",
    "modinv",
    "pollard_pm1",
    "pollard_rho_brent",
    "primes_upto",
    "random_prime",
    "totient",
]

#: Primes used for cheap trial division before any expensive test.
SMALL_PRIMES: tuple[int, ...] = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149,
    151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229,
    233, 239, 241, 251,
)

#: Deterministic Miller-Rabin witnesses for every n < 3.3 * 10**24.
_DETERMINISTIC_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43)


# --------------------------------------------------------------------------- #
# Basic arithmetic
# --------------------------------------------------------------------------- #

def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Return ``(g, x, y)`` with ``a*x + b*y == g == gcd(a, b)``."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    """Modular inverse of ``a`` modulo ``m``."""
    if m <= 0:
        raise ValueError("modulus must be positive")
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m}")
    return x % m


def isqrt(n: int) -> int:
    """Integer square root (``math.isqrt`` with a guard)."""
    if n < 0:
        raise ValueError("isqrt() argument must be non-negative")
    return math.isqrt(n)


def iroot(n: int, k: int) -> int:
    """Return ``floor(n ** (1/k))`` for non-negative ``n`` and ``k >= 1``."""
    if n < 0:
        raise ValueError("iroot() argument must be non-negative")
    if k < 1:
        raise ValueError("k must be >= 1")
    if n < 2 or k == 1:
        return n
    if k == 2:
        return math.isqrt(n)
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            break
        x = y
    while x ** k > n:
        x -= 1
    while (x + 1) ** k <= n:
        x += 1
    return x


def totient(p: int, q: int) -> int:
    """Euler totient of a semiprime ``p*q``."""
    return (p - 1) * (q - 1)


# --------------------------------------------------------------------------- #
# Primality and prime generation
# --------------------------------------------------------------------------- #

def is_probable_prime(n: int, rounds: int = 24, rng: random.Random | None = None) -> bool:
    """Miller-Rabin test.

    Deterministic for ``n < 3.3e24``; beyond that the fixed witness list plus
    ``rounds`` random bases give an error probability below ``4**-rounds``.
    """
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    rng = rng or random.SystemRandom()
    bases: list[int] = list(_DETERMINISTIC_BASES)
    if n >= 3_317_044_064_679_887_385_961_981:
        bases += [rng.randrange(2, n - 1) for _ in range(rounds)]

    for a in bases:
        a %= n
        if a < 2:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits: int, rng: random.Random | None = None) -> int:
    """A random prime with exactly ``bits`` bits (top and bottom bit set)."""
    if bits < 2:
        raise ValueError("bits must be >= 2")
    rng = rng or random.SystemRandom()
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if candidate % 3 == 0 or candidate % 5 == 0:
            continue
        if is_probable_prime(candidate, rounds=24, rng=rng):
            return candidate


def next_prime(n: int) -> int:
    """Smallest prime strictly greater than ``n``."""
    if n < 2:
        return 2
    candidate = n + 1
    if candidate <= 2:
        return 2
    if candidate % 2 == 0:
        candidate += 1
    while not is_probable_prime(candidate, rounds=24):
        candidate += 2
    return candidate


def primes_upto(limit: int) -> list[int]:
    """Every prime ``<= limit`` via a sieve of Eratosthenes."""
    if limit < 2:
        return []
    sieve = bytearray([1]) * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, math.isqrt(limit) + 1):
        if sieve[i]:
            start = i * i
            sieve[start::i] = b"\x00" * ((limit - start) // i + 1)
    return [i for i, flag in enumerate(sieve) if flag]


# --------------------------------------------------------------------------- #
# Continued fractions (the classical half of Shor's post-processing)
# --------------------------------------------------------------------------- #

def continued_fraction(a: int, b: int) -> Iterator[int]:
    """Yield the partial quotients of ``a / b``."""
    if b == 0:
        raise ValueError("denominator must be non-zero")
    while b:
        q, a, b = a // b, b, a % b
        yield q


def convergents(partial_quotients: Iterable[int]) -> Iterator[tuple[int, int]]:
    """Yield ``(numerator, denominator)`` convergents of a continued fraction."""
    n0, n1 = 0, 1
    d0, d1 = 1, 0
    for q in partial_quotients:
        n0, n1 = n1, q * n1 + n0
        d0, d1 = d1, q * d1 + d0
        yield n1, d1


def best_rational(x: float | tuple[int, int], max_denominator: int) -> tuple[int, int]:
    """Best rational approximation of ``x`` with denominator ``<= max_denominator``.

    Accepts a float or an exact ``(numerator, denominator)`` pair.  For Shor we
    always pass the exact pair ``(y, 2**t)``: converting the measured outcome to
    a float first would destroy the precision that makes the algorithm work.
    """
    if isinstance(x, tuple):
        num, den = x
    else:
        from fractions import Fraction

        frac = Fraction(x).limit_denominator(10**12)
        num, den = frac.numerator, frac.denominator
    best = (0, 1)
    for n, d in convergents(continued_fraction(num, den)):
        if d > max_denominator:
            break
        best = (n, d)
    return best


# --------------------------------------------------------------------------- #
# CRT
# --------------------------------------------------------------------------- #

def crt(residues: Sequence[int], moduli: Sequence[int]) -> tuple[int, int]:
    """Chinese remainder theorem for pairwise-coprime moduli."""
    if len(residues) != len(moduli) or not residues:
        raise ValueError("residues and moduli must be non-empty and the same length")
    total = 1
    for m in moduli:
        total *= m
    result = 0
    for r, m in zip(residues, moduli):
        partial = total // m
        result += r * partial * modinv(partial, m)
    return result % total, total


# --------------------------------------------------------------------------- #
# Factoring helpers
# --------------------------------------------------------------------------- #

def fermat_factor(n: int, max_iter: int = 1_000_000) -> tuple[int, int] | None:
    """Factor ``n`` when its two prime factors are close together.

    Returns ``None`` if no factor is found within ``max_iter`` steps.
    """
    if n % 2 == 0:
        return 2, n // 2
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1 and p * q == n:
                return (p, q) if p <= q else (q, p)
        a += 1
    return None


def pollard_rho_brent(n: int, seed: int | None = None, max_iter: int = 5_000_000) -> int | None:
    """Brent's variant of Pollard's rho.  Finds factors of size ~``sqrt(p)``.

    ``max_iter`` is a *total* budget across restarts; the search gives up
    (returning ``None``) instead of spinning forever on a hard modulus.
    """
    if n % 2 == 0:
        return 2
    if n % 3 == 0:
        return 3
    rng = random.Random(seed)
    spent = 0
    while spent < max_iter:
        y = rng.randrange(1, n)
        c = rng.randrange(1, n)
        m = 128
        g = r = q = 1
        ys = y
        while g == 1 and spent < max_iter:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            spent += r
            k = 0
            while k < r and g == 1:
                ys = y
                steps = min(m, r - k)
                for _ in range(steps):
                    y = (y * y + c) % n
                    q = q * abs(x - y) % n
                spent += steps
                g = math.gcd(q, n)
                k += m
            r *= 2
        if g == n:
            # Backtrack one step at a time.
            while spent < max_iter:
                ys = (ys * ys + c) % n
                spent += 1
                g = math.gcd(abs(x - ys), n)
                if g > 1:
                    break
        if 1 < g < n:
            return g
    return None


def pollard_pm1(n: int, bound: int = 100_000, a: int = 2) -> int | None:
    """Pollard's ``p-1``.  Succeeds when some ``p | n`` has a smooth ``p-1``."""
    a %= n
    for p in primes_upto(bound):
        power = p
        while power * p <= bound:
            power *= p
        a = pow(a, power, n)
        if a == 0:
            return None
    g = math.gcd(a - 1, n)
    return g if 1 < g < n else None
