"""Chosen-ciphertext oracle attacks on RSA.

The classic result: if a decryption oracle leaks a *single bit* of the
plaintext -- here the least significant bit -- the whole message falls in
``log2(n)`` queries.  This is the mechanism behind Bleichenbacher's and
Manger's padding-oracle attacks, stripped to its mathematical core.

No factoring is involved: the oracle is the vulnerability.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from fractions import Fraction
from typing import Callable

__all__ = ["OracleResult", "lsb_oracle_attack"]


@dataclass
class OracleResult:
    value: int
    queries: int
    exact: bool

    def succeeds_for(self, expected: int) -> bool:
        return self.value == expected


def lsb_oracle_attack(
    n: int,
    e: int,
    ciphertext: int,
    oracle: Callable[[int], int],
    queries: int | None = None,
) -> OracleResult:
    """Recover ``m`` from ``c = m^e mod n`` given an oracle returning ``m & 1``.

    ``oracle`` receives a ciphertext and returns the least significant bit of
    its decryption.  Intervals are kept as exact rationals: integer halving
    loses the low bits and the attack drifts.
    """
    lower = Fraction(0)
    upper = Fraction(n)
    current = ciphertext % n
    two_to_e = pow(2, e, n)
    planned = queries or (n.bit_length() + 2)

    used = 0
    for _ in range(planned):
        current = current * two_to_e % n
        used += 1
        middle = (lower + upper) / 2
        if oracle(current):
            lower = middle
        else:
            upper = middle

    value = math.ceil(lower)
    return OracleResult(value=value % n, queries=used, exact=value < n)
