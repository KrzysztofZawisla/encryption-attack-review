"""Protocol-level RSA attacks: the mistakes made around the maths.

Three classic families that need no factoring at all:

* **Håstad broadcast** -- the same message sent to ``e`` recipients under
  ``e`` different moduli with a small exponent falls to CRT plus an ``e``-th root.
* **Common modulus** -- one modulus, two coprime public exponents, same message:
  Bézout gives the plaintext directly.
* **Franklin-Reiter** -- two messages that are affine functions of each other,
  encrypted with the same small exponent: a polynomial GCD over ``Z_n``.
"""

from __future__ import annotations

import math

from .numtheory import crt, egcd, iroot, modinv

__all__ = ["common_modulus", "franklin_reiter", "hastad_broadcast"]


def hastad_broadcast(ciphertexts: list[int], moduli: list[int], exponent: int) -> int | None:
    """Recover ``m`` from ``m^e mod n_i`` for at least ``e`` coprime moduli.

    Works when the true ``m^e`` is smaller than the product of the moduli --
    which is what happens with a small exponent and a short message.
    """
    if len(ciphertexts) != len(moduli):
        raise ValueError("ciphertexts and moduli must have the same length")
    if len(moduli) < exponent:
        raise ValueError(f"need at least {exponent} moduli for e={exponent}")
    combined, product = crt(ciphertexts, moduli)
    root = iroot(combined, exponent)
    if pow(root, exponent) == combined:
        return root % product
    return None


def common_modulus(
    ciphertext_a: int,
    exponent_a: int,
    ciphertext_b: int,
    exponent_b: int,
    modulus: int,
) -> int | None:
    """Recover ``m`` when the same message used two exponents on one modulus."""
    g, coefficient_a, coefficient_b = egcd(exponent_a, exponent_b)
    if g != 1:
        return None
    def _power(base: int, exponent: int) -> int:
        if exponent < 0:
            return pow(modinv(base, modulus), -exponent, modulus)
        return pow(base, exponent, modulus)

    message = _power(ciphertext_a, coefficient_a) * _power(ciphertext_b, coefficient_b) % modulus
    return message % modulus


def _poly_trim(poly: list[int]) -> list[int]:
    while len(poly) > 1 and poly[-1] == 0:
        poly.pop()
    return poly


def _poly_mod(poly: list[int], divisor: list[int], modulus: int) -> list[int]:
    remainder = list(poly)
    inverse = modinv(divisor[-1], modulus)
    while len(remainder) >= len(divisor):
        factor = remainder[-1] * inverse % modulus
        shift = len(remainder) - len(divisor)
        for index, coefficient in enumerate(divisor):
            remainder[shift + index] = (remainder[shift + index] - factor * coefficient) % modulus
        remainder.pop()
        _poly_trim(remainder)
    return remainder


def _poly_gcd(a: list[int], b: list[int], modulus: int) -> list[int]:
    a, b = _poly_trim(list(a)), _poly_trim(list(b))
    while len(b) > 1 or b[0] != 0:
        a, b = b, _poly_mod(a, b, modulus)
        if len(b) == 1 and b[0] == 0:
            break
    return a


def franklin_reiter(
    modulus: int,
    exponent: int,
    ciphertext_a: int,
    ciphertext_b: int,
    alpha: int,
    beta: int,
) -> int | None:
    """Recover ``m`` from ``m^e`` and ``(alpha*m + beta)^e`` under one modulus."""
    # f1(x) = x^e - c1
    f1 = [(-ciphertext_a) % modulus] + [0] * (exponent - 1) + [1]
    # f2(x) = (alpha*x + beta)^e - c2
    f2 = [pow(beta, exponent, modulus) - ciphertext_b]
    for degree in range(1, exponent + 1):
        f2.append(math.comb(exponent, degree) * pow(alpha, degree) * pow(beta, exponent - degree))
    f2 = [coefficient % modulus for coefficient in f2]

    g = _poly_gcd(f1, f2, modulus)
    if len(g) != 2:  # linear factor a*x + b  ->  x = -b/a
        return None
    return (-g[0] * modinv(g[1], modulus)) % modulus
