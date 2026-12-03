"""encryption_attack_review -- Encryption Attack Review: a reproducibility testbed for published
cryptanalytic methods on RSA and elliptic curves, plus an exact Shor simulator.

Two halves that share one number-theory core:

* ``encryption_attack_review.shor``      an exact statevector simulation of Shor's algorithm
* ``encryption_attack_review.attacks``   the classical attacks that break the same RSA keys
                          *today*, without a quantum computer

The point of the repository is the gap between those two halves.
"""

from .numtheory import (  # noqa: F401
    continued_fraction,
    convergents,
    crt,
    egcd,
    fermat_factor,
    iroot,
    is_probable_prime,
    isqrt,
    modinv,
    pollard_pm1,
    pollard_rho_brent,
    primes_upto,
    random_prime,
)
from .rsa import (  # noqa: F401
    PrivateKey,
    PublicKey,
    hybrid_decrypt,
    hybrid_encrypt,
    private_key_from_factors,
)

__version__ = "0.1.0"

__all__ = [
    "PrivateKey",
    "PublicKey",
    "continued_fraction",
    "convergents",
    "crt",
    "egcd",
    "fermat_factor",
    "hybrid_decrypt",
    "hybrid_encrypt",
    "iroot",
    "is_probable_prime",
    "isqrt",
    "modinv",
    "pollard_pm1",
    "pollard_rho_brent",
    "primes_upto",
    "private_key_from_factors",
    "random_prime",
]
