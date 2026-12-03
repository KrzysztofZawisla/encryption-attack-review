"""Exact statevector simulation of Shor's algorithm.

The simulator is deliberately literal: it builds the permutation
``|y> -> |a*y mod n>`` on the work register, applies it under the control of
each counting qubit, runs a real inverse QFT on the counting register, and
measures.  No classical shortcut hides inside the quantum part -- the period
comes out of the measured phase through a continued fraction, exactly as the
algorithm specifies.

Memory is the hard limit: ``t + L`` qubits need ``2**(t+L)`` complex128
amplitudes.  With the textbook ``t = 2L`` that caps ``n`` at a few hundred.
This is *why* RSA-2048 is out of reach, and the repository does not pretend
otherwise.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from .numtheory import best_rational, is_probable_prime

__all__ = ["ShorError", "ShorRun", "ShorSimulator", "classical_order", "factor_with_shor"]

_COMPLEX = np.complex128


class ShorError(RuntimeError):
    """Raised when the simulation is infeasible or fails to find a factor."""


def _permutation_inverse(a_power: int, n: int, width: int) -> np.ndarray:
    """Inverse of the permutation ``y -> a_power * y (mod n)`` on ``width`` qubits.

    Values ``>= n`` are never reached (the work register starts at 1 and every
    operation is a multiplication modulo n), so they map to themselves.
    """
    size = 1 << width
    perm = np.arange(size, dtype=np.int64)
    perm[:n] = (np.arange(n, dtype=np.int64) * a_power) % n
    inverse = np.empty(size, dtype=np.int64)
    inverse[perm] = np.arange(size, dtype=np.int64)
    return inverse


class ShorSimulator:
    """Textbook Shor on a dense statevector.

    Qubit layout: ``0 .. t-1`` is the counting register, ``t .. t+L-1`` is the
    work register.  The state is kept as a ``(2**L, 2**t)`` matrix whose rows
    are work values and whose columns are counting values.
    """

    def __init__(self, n: int, max_qubits: int = 22) -> None:
        if n < 4:
            raise ShorError("n must be at least 4")
        if n % 2 == 0:
            raise ShorError("n is even; this simulator targets odd semiprimes")
        self.n = n
        self.L = n.bit_length()
        self.t = 2 * self.L
        self.qubits = self.L + self.t
        if self.qubits > max_qubits:
            raise ShorError(
                f"n={n} needs {self.qubits} qubits ({self.L}+{self.t}); "
                f"the configured cap is {max_qubits}. Raise --max-qubits or use a smaller n."
            )
        self._arr = np.zeros((1 << self.L, 1 << self.t), dtype=_COMPLEX)
        self.reset()

    # -- state preparation ---------------------------------------------------

    def reset(self) -> None:
        """|0...0> on the counting register, |1> on the work register, then H^t."""
        self._arr.fill(0)
        # Uniform superposition over the counting register; work register = 1.
        self._arr[1, :] = 1.0 / math.sqrt(1 << self.t)

    # -- gates ---------------------------------------------------------------

    def _controlled_multiply(self, control_qubit: int, inverse_perm: np.ndarray) -> None:
        """Apply ``|y> -> |a*y mod n>`` on the work register, controlled by a counting qubit."""
        block = self._arr.reshape(
            1 << self.L,
            1 << (self.t - control_qubit - 1),
            2,
            1 << control_qubit,
        )
        selected = block[:, :, 1, :]
        selected[...] = selected[inverse_perm]

    def _inverse_qft(self) -> None:
        """Inverse QFT on the counting register (an exact FFT along the columns)."""
        size = 1 << self.t
        self._arr = np.fft.ifft(self._arr, axis=1) * math.sqrt(size)

    # -- execution -----------------------------------------------------------

    def run(self, a: int, rng: random.Random | None = None) -> int:
        """Run one shot for base ``a`` and return the measured counting value ``y``."""
        rng = rng or random.Random()
        self.reset()
        for j in range(self.t):
            inverse_perm = _permutation_inverse(pow(a, 1 << j, self.n), self.n, self.L)
            self._controlled_multiply(j, inverse_perm)
        self._inverse_qft()
        return self.sample(rng)

    def probabilities(self) -> np.ndarray:
        """Marginal distribution over the counting register."""
        probs = np.abs(self._arr) ** 2
        marginal = probs.sum(axis=0)
        total = marginal.sum()
        return marginal / total if total else marginal

    def sample(self, rng: random.Random) -> int:
        marginal = self.probabilities()
        # ``rng.random()`` is fine: exact cumulative sampling on a few thousand bins.
        threshold = rng.random()
        cumulative = 0.0
        for index, value in enumerate(marginal):
            cumulative += value
            if cumulative >= threshold:
                return index
        return len(marginal) - 1


@dataclass
class ShorRun:
    """Everything that happened while factoring one number, for the report."""

    n: int
    factors: tuple[int, int]
    qubits: int
    counting_qubits: int
    work_qubits: int
    seconds: float
    attempts: list[dict[str, Any]] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return self.factors[0] * self.factors[1] == self.n


def classical_order(a: int, n: int, limit: int | None = None) -> int | None:
    """Multiplicative order of ``a`` modulo ``n`` by brute force (a cross-check)."""
    if math.gcd(a, n) != 1:
        return None
    limit = limit or n
    value = 1
    for r in range(1, limit + 1):
        value = value * a % n
        if value == 1:
            return r
    return None


def factor_with_shor(
    n: int,
    rng: random.Random | None = None,
    max_qubits: int = 22,
    attempts: int = 24,
) -> ShorRun:
    """Factor ``n`` by simulating Shor's algorithm end to end."""
    rng = rng or random.Random()
    started = time.perf_counter()

    if n % 2 == 0:
        return ShorRun(n, (2, n // 2), 0, 0, 0, time.perf_counter() - started)
    if is_probable_prime(n):
        raise ShorError(f"{n} is prime")

    simulator = ShorSimulator(n, max_qubits=max_qubits)
    trace: list[dict[str, Any]] = []

    for attempt in range(1, attempts + 1):
        a = rng.randrange(2, n - 1)
        common = math.gcd(a, n)
        if common > 1:
            trace.append({"attempt": attempt, "a": a, "note": "lucky gcd", "r": None, "y": None})
            factors = tuple(sorted((common, n // common)))
            return ShorRun(
                n, factors, simulator.qubits, simulator.t, simulator.L,
                time.perf_counter() - started, trace,
            )

        y = simulator.run(a, rng)
        numerator, denominator = best_rational((y, 1 << simulator.t), n)
        r = denominator
        entry: dict[str, Any] = {
            "attempt": attempt,
            "a": a,
            "y": y,
            "phase": y / (1 << simulator.t),
            "convergent": f"{numerator}/{denominator}",
            "r": r,
        }

        if r and r % 2 == 0 and pow(a, r, n) == 1:
            candidate = math.gcd(pow(a, r // 2, n) - 1, n)
            if 1 < candidate < n:
                entry["factor"] = candidate
                trace.append(entry)
                factors = tuple(sorted((candidate, n // candidate)))
                return ShorRun(
                    n, factors, simulator.qubits, simulator.t, simulator.L,
                    time.perf_counter() - started, trace,
                )
            entry["note"] = "a^(r/2) = +/-1, retry"
        else:
            entry["note"] = "bad r, retry"
        trace.append(entry)

    raise ShorError(f"no factor found for {n} in {attempts} attempts")
