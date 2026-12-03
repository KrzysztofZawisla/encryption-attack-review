"""The LSB oracle: one leaked bit is enough to decrypt."""

from __future__ import annotations

import random

from encryption_attack_review.oracles import lsb_oracle_attack
from encryption_attack_review.rsa import generate_keypair


def test_lsb_oracle_recovers_the_message() -> None:
    rng = random.Random(1)
    key = generate_keypair(256, rng)
    message = rng.randrange(2, key.n - 1)
    ciphertext = pow(message, key.e, key.n)
    d = key.d

    def oracle(value: int) -> int:
        return pow(value, d, key.n) & 1

    result = lsb_oracle_attack(key.n, key.e, ciphertext, oracle)
    assert result.value == message
    assert result.queries <= key.n.bit_length() + 2
