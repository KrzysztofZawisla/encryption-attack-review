"""The Shor simulator: correctness, qubit accounting, and its own limits."""

from __future__ import annotations

import random

import pytest

from encryption_attack_review.shor import ShorError, ShorSimulator, classical_order, factor_with_shor


@pytest.mark.parametrize(
    "n,expected",
    [(15, (3, 5)), (21, (3, 7)), (35, (5, 7)), (91, (7, 13))],
)
def test_factors_semiprime(n: int, expected: tuple[int, int]) -> None:
    run = factor_with_shor(n, rng=random.Random(42))
    assert run.factors == expected
    assert run.success


def test_qubit_accounting() -> None:
    simulator = ShorSimulator(119)
    assert simulator.L == 7
    assert simulator.t == 14
    assert simulator.qubits == 21


def test_qubit_cap_is_enforced() -> None:
    with pytest.raises(ShorError):
        ShorSimulator(143, max_qubits=22)


def test_even_numbers_are_trivial() -> None:
    run = factor_with_shor(42)
    assert run.factors == (2, 21)


def test_primes_are_rejected() -> None:
    with pytest.raises(ShorError):
        factor_with_shor(97)


def test_classical_order_cross_check() -> None:
    assert classical_order(2, 15) == 4
    assert classical_order(7, 15) == 4
    assert classical_order(11, 15) == 2


def test_measurement_distribution_is_peaked_at_multiples() -> None:
    """For n=15 and a=2 the order is 4, so peaks sit at multiples of 2**t / 4."""
    simulator = ShorSimulator(15)
    simulator.run(2, random.Random(0))
    probabilities = simulator.probabilities()
    peaks = [index for index, value in enumerate(probabilities) if value > 0.2]
    assert peaks == [0, 64, 128, 192]
