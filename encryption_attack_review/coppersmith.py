"""Coppersmith's method: small roots of a polynomial modulo a large integer.

This is the one classical RSA attack family that does not need a new factoring
algorithm -- it needs a *structured plaintext* or a *leaky key*.  Textbook RSA
with a short unknown suffix, or a response that reveals part of the message,
falls to a small LLL lattice.

Implementation is univariate and textbook-faithful:

* build the Howgrave-Graham lattice from ``N^(m-i) * x^j * f(x)^i``,
* run LLL (``sympy`` -- no native dependency),
* read a short vector as a polynomial, find its integer roots, verify them.

It is deliberately *not* optimised.  For 1024-bit moduli with a 64-bit unknown
it runs in well under a second, which is the point: the margin ``X < N^(1/e)``
is enormous in the stereotyped-message scenario.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from fractions import Fraction

import numpy as np

from .numtheory import modinv

__all__ = [
    "SmallRoots",
    "coppersmith_univariate",
    "partial_key_exposure",
    "partial_plaintext_attack",
    "stereotyped_message",
    "stereotyped_message_attack",
]


# --------------------------------------------------------------------------- #
# Exact LLL (sympy's implementation converts to float and overflows here)
# --------------------------------------------------------------------------- #

def _round_fraction(value: Fraction) -> int:
    """Round half away from zero, exactly, without touching floats."""
    numerator, denominator = value.numerator, value.denominator
    if numerator >= 0:
        return (2 * numerator + denominator) // (2 * denominator)
    return -((-2 * numerator + denominator) // (2 * denominator))


def _gram_schmidt(
    basis: list[list[int]],
) -> tuple[list[list[Fraction]], list[list[Fraction]], list[Fraction]]:
    count = len(basis)
    width = len(basis[0])
    star: list[list[Fraction]] = []
    mu: list[list[Fraction]] = [[Fraction(0)] * count for _ in range(count)]
    norms: list[Fraction] = [Fraction(0)] * count
    for i in range(count):
        vector = [Fraction(value) for value in basis[i]]
        for j in range(i):
            if norms[j] == 0:
                continue
            projection = sum(
                Fraction(basis[i][k]) * star[j][k] for k in range(width)
            ) / norms[j]
            mu[i][j] = projection
            if projection:
                vector = [vector[k] - projection * star[j][k] for k in range(width)]
        star.append(vector)
        norms[i] = sum(value * value for value in vector)
    return star, mu, norms


def lll_reduce(basis: list[list[int]], delta: Fraction = Fraction(3, 4)) -> list[list[int]]:
    """Exact integer LLL; safe for the few-thousand-bit entries Coppersmith needs.

    The Gram-Schmidt data is recomputed after every modification.  An
    incremental variant is ~2.5x faster but produces a different (still valid)
    reduced basis, and the GCD-based root extraction then misses the root in
    partial-key-exposure and HNP; correctness beats speed here.
    """
    reduced = [list(row) for row in basis]
    count = len(reduced)
    if count < 2:
        return reduced

    _, mu, norms = _gram_schmidt(reduced)
    k = 1
    guard = 0
    while k < count:
        guard += 1
        if guard > 10_000:  # pragma: no cover - defensive stop
            raise RuntimeError("LLL did not converge")
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                quotient = _round_fraction(mu[k][j])
                if quotient:
                    reduced[k] = [
                        a - quotient * b for a, b in zip(reduced[k], reduced[j])
                    ]
                    _, mu, norms = _gram_schmidt(reduced)
        if norms[k] >= (delta - mu[k][k - 1] ** 2) * norms[k - 1] or norms[k - 1] == 0:
            k += 1
        else:
            reduced[k], reduced[k - 1] = reduced[k - 1], reduced[k]
            _, mu, norms = _gram_schmidt(reduced)
            k = max(k - 1, 1)
    return reduced


# --------------------------------------------------------------------------- #
# Polynomial helpers (coefficient lists, low degree first)
# --------------------------------------------------------------------------- #

def _mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                out[i + j] += ai * bj
    return out


def _pow(a: list[int], k: int) -> list[int]:
    out = [1]
    for _ in range(k):
        out = _mul(out, a)
    return out


def _integer_roots(coefficients: list[int], bound: int) -> set[int]:
    """Real integer roots of a polynomial with integer coefficients."""
    if len(coefficients) < 2:
        return set()
    peak = max(abs(c) for c in coefficients)
    if peak == 0:
        return set()
    # Scale by a power of two first: converting a 3000-bit int straight to float
    # overflows, while the *ratio* is well conditioned.
    shift = max(0, peak.bit_length() - 1000)
    normalised = [float(Fraction(c, 1 << shift)) for c in coefficients]
    try:
        candidates = np.roots(normalised[::-1])
    except (np.linalg.LinAlgError, ValueError):
        return set()
    roots: set[int] = set()
    for candidate in candidates:
        if abs(candidate.imag) > 1e-6 * max(1.0, abs(candidate.real)):
            continue
        value = int(round(candidate.real))
        if abs(value) <= bound:
            roots.add(value)
    return roots


# --------------------------------------------------------------------------- #
# Coppersmith
# --------------------------------------------------------------------------- #

@dataclass
class SmallRoots:
    roots: list[int]
    m: int
    t: int
    lattice_dimension: int
    seconds: float
    checked: int = field(default=0)


def coppersmith_univariate(
    coefficients: list[int],
    modulus: int,
    bound: int,
    *,
    m: int = 3,
    t: int | None = None,
    beta: float = 1.0,
    check_modulus: bool = True,
) -> SmallRoots:
    """All ``|x0| <= bound`` with ``f(x0) == 0 (mod b)``, where ``b | modulus``.

    ``beta`` is the lower bound on the unknown divisor, ``b >= modulus**beta``.
    With ``beta = 1`` this is the ordinary small-root problem; with
    ``beta = 1/2`` it is the partial-key-exposure setting (``b = p ~ sqrt(n)``).

    ``coefficients`` are listed from the constant term upwards and must be
    monic (leading coefficient 1) -- ``(M + x)^e - c`` always is.
    """
    started = time.perf_counter()
    if coefficients[-1] != 1:
        raise ValueError("polynomial must be monic")

    degree = len(coefficients) - 1
    if t is None:
        t = max(0, int(degree * m * (1.0 / beta - 1.0)))
    # Keep the polynomial over Z_n: the root property is unchanged.
    base = [c % modulus for c in coefficients]
    base[-1] = 1

    polynomials: list[list[int]] = []
    for i in range(m):
        powered = _pow(base, i)
        scale = modulus ** (m - i)
        for j in range(degree):
            polynomials.append([0] * j + [c * scale for c in powered])
    for j in range(t):
        polynomials.append([0] * j + _pow(base, m))

    width = max(len(p) for p in polynomials)
    rows: list[list[int]] = []
    for polynomial in polynomials:
        row = [0] * width
        for k, coefficient in enumerate(polynomial):
            row[k] = coefficient * pow(bound, k)
        rows.append(row)

    reduced = lll_reduce(rows)

    # Rebuild each short vector as an integer polynomial.
    polynomials_int: list[list[int]] = []
    for row in reduced:
        restored: list[int] = []
        for k, entry in enumerate(row):
            divisor = pow(bound, k)
            if entry % divisor:
                restored = []
                break
            restored.append(entry // divisor)
        if not restored:
            continue
        while len(restored) > 1 and restored[-1] == 0:
            restored.pop()
        if len(restored) >= 2:
            polynomials_int.append(restored)

    from sympy import Poly, Symbol, gcd as poly_gcd

    symbol = Symbol("x")

    def evaluate(candidate: int) -> bool:
        value = sum(c * pow(candidate, k) for k, c in enumerate(coefficients))
        if not check_modulus:
            return True
        return value % modulus == 0

    roots: set[int] = set()
    # Vectors that vanish at the true root share a factor (x - x0); the GCD of
    # two of them isolates it exactly, which beats floating-point root finding
    # on coefficients that span hundreds of orders of magnitude.
    limited = polynomials_int[:8]
    for i in range(len(limited)):
        for j in range(i + 1, len(limited)):
            try:
                common = poly_gcd(
                    Poly(limited[i][::-1], symbol),
                    Poly(limited[j][::-1], symbol),
                )
            except Exception:  # noqa: BLE001 - a failed pair must not abort
                continue
            if common.degree() < 1 or common.degree() > 6:
                continue
            try:
                guessed = common.ground_roots()
            except Exception:  # noqa: BLE001
                continue
            for root, _multiplicity in guessed.items():
                if not getattr(root, "is_integer", False):
                    continue
                candidate = int(root)
                if abs(candidate) <= bound and evaluate(candidate):
                    roots.add(candidate)
            if roots:
                break
        if roots:
            break

    if not roots:
        for polynomial in polynomials_int:
            for candidate in _integer_roots(polynomial, bound):
                if evaluate(candidate):
                    roots.add(candidate)

    return SmallRoots(
        roots=sorted(roots),
        m=m,
        t=t,
        lattice_dimension=len(rows),
        seconds=time.perf_counter() - started,
        checked=len(polynomials_int),
    )


# --------------------------------------------------------------------------- #
# The stereotyped-message attack
# --------------------------------------------------------------------------- #

def stereotyped_message(prefix: bytes, unknown: int, unknown_bytes: int) -> int:
    """Encode ``prefix || unknown`` as one integer (the fixed-width padding)."""
    return int.from_bytes(prefix, "big") * (1 << (8 * unknown_bytes)) + unknown


def partial_key_exposure(
    n: int,
    known_prefix: int,
    unknown_bits: int,
    *,
    beta: float = 0.5,
) -> tuple[int | None, SmallRoots]:
    """Recover a factor of ``n`` from the known high bits of one prime.

    ``p = (known_prefix << unknown_bits) + x`` with ``0 <= x < 2**unknown_bits``
    and ``p ~ n**beta``.  This is the Coppersmith partial-key-exposure result: a
    leak of more than half of ``p``'s bits is enough, because the unknown part
    is then below ``n**(beta**2)``.
    """
    shift = unknown_bits
    known = known_prefix << shift
    coefficients = [known, 1]  # monic, degree 1
    bound = 1 << shift
    result = coppersmith_univariate(
        coefficients,
        n,
        bound,
        m=2,
        t=None,
        beta=beta,
        check_modulus=False,
    )
    for root in result.roots:
        candidate = known + root
        if 1 < candidate < n and n % candidate == 0:
            return candidate, result
    return None, result


def partial_plaintext_attack(
    n: int,
    e: int,
    ciphertext: int,
    known_low: int,
    known_bits: int,
) -> tuple[int | None, SmallRoots | None]:
    """Recover ``m`` when its low ``known_bits`` are known: ``m = x*2^k + known_low``.

    The polynomial is ``(x*2^k + r)^e - c`` (made monic modulo ``n``) and the
    root is bounded by ``X = 2^(n_bits - k)``.  Coppersmith needs
    ``X < n^(1/e)``, i.e. ``k > n_bits*(1 - 1/e)`` -- for ``e = 3`` that is
    two thirds of the bits.  The lattice grows quickly as ``k`` approaches the
    bound, so this tries ``m`` from small to large.
    """
    shift = known_bits
    coefficients = [
        math.comb(e, j) * pow(2, shift * j, n) * pow(known_low, e - j, n) % n
        for j in range(e + 1)
    ]
    coefficients[0] = (coefficients[0] - ciphertext) % n
    inverse = modinv(coefficients[-1], n)
    coefficients = [coefficient * inverse % n for coefficient in coefficients]

    bound = 1 << (n.bit_length() - shift)
    last: SmallRoots | None = None
    for m, t in ((1, 1), (2, 0), (3, 0), (4, 0)):
        try:
            result = coppersmith_univariate(coefficients, n, bound, m=m, t=t)
        except RuntimeError:
            continue
        last = result
        for root in result.roots:
            if pow(root * (1 << shift) + known_low, e, n) == ciphertext % n:
                return root * (1 << shift) + known_low, result
    return None, last


def stereotyped_message_attack(
    n: int,
    e: int,
    ciphertext: int,
    prefix: bytes,
    unknown_bytes: int,
    *,
    m: int = 1,
    t: int = 1,
) -> tuple[int | None, SmallRoots]:
    """Recover a short unknown suffix of an unpadded RSA message.

    ``c = (prefix || x)^e mod n`` with ``x < 2^(8*unknown_bytes)``; solve
    ``(M + x)^e - c == 0 (mod n)`` for ``x`` with Coppersmith.

    The default ``m=1, t=1`` keeps the lattice at dimension 4.  Raising ``m``
    buys margin at cubic cost in the LLL: on a 1024-bit modulus with a long
    known prefix, ``m=2`` needs ~29 s where ``m=1`` needs ~1.3 s.
    """
    shift = 8 * unknown_bytes
    known = int.from_bytes(prefix, "big") << shift

    # (known + x)^e - ciphertext, expanded over the integers, then reduced mod n.
    coefficients = [math.comb(e, k) * known ** (e - k) for k in range(e)] + [1]
    coefficients[0] -= ciphertext
    coefficients = [c % n for c in coefficients]

    bound = 1 << shift

    # Try the cheapest lattice first and widen only if it fails.  ``(1, 1)`` is
    # enough whenever the known prefix is long; short messages need ``(2, 0)``
    # because only then do several lattice vectors vanish exactly at the root.
    configurations: list[tuple[int, int]] = [(m, t)]
    for candidate in ((2, 0), (2, 1), (3, 0)):
        if candidate not in configurations:
            configurations.append(candidate)

    last: SmallRoots | None = None
    for config_m, config_t in configurations:
        try:
            result = coppersmith_univariate(
                coefficients, n, bound, m=config_m, t=config_t
            )
        except RuntimeError:
            continue
        last = result
        for root in result.roots:
            message = known + root
            if pow(message, e, n) == ciphertext % n:
                return root, result

    if last is None:
        raise RuntimeError("every Coppersmith lattice configuration failed")
    return None, last
