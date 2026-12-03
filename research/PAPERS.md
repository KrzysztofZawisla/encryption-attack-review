# Papers implemented in this repository

Every method in `encryption_attack_review/` is a re-implementation of a published result, and every
test instance is a locally generated key or curve built so that the published condition
holds. This file maps code to the literature.

Status: **implemented** (code + test), **catalogue** (documented in `METHODS.md`, not
implemented), **simulator** (algorithm implemented, no hardware).

---

## RSA -- factoring

| method | module | source | status |
|---|---|---|---|
| Trial division | `numtheory.py` | classic | implemented |
| Fermat factorisation | `numtheory.py` | Fermat (17th c.) | implemented |
| Pollard rho (Brent variant) | `numtheory.py` | Pollard 1975; Brent 1980 | implemented |
| Pollard p-1 | `numtheory.py` | Pollard 1974 | implemented |
| ECM | -- | Lenstra 1987 | catalogue |
| Quadratic sieve | -- | Pomerance 1996 | catalogue |
| GNFS | `gnfs.py` (via CADO-NFS) | Lenstra & Lenstra 1993 | external tool, measured |

## RSA -- keys and lattices

| method | module | source | status |
|---|---|---|---|
| Small private exponent (Wiener) | `attacks.py` | Wiener 1990, *Cryptanalysis of short RSA secret exponents* | implemented |
| Coppersmith small roots | `coppersmith.py` | Coppersmith 1996; Howgrave-Graham 1997 | implemented |
| Partial key exposure | `coppersmith.py` | Coppersmith 1996; Boneh, Durfee & Frankel 1998 | implemented |
| Partial plaintext exposure | `coppersmith.py` | Coppersmith 1996 (variant) | implemented |
| Boneh-Durfee (`d < n^0.292`) | -- | Boneh & Durfee 1999 | catalogue |

## RSA -- protocol misuse

| method | module | source | status |
|---|---|---|---|
| Hastad broadcast | `rsa_protocol.py` | Hastad 1988 | implemented |
| Franklin-Reiter related messages | `rsa_protocol.py` | Franklin & Reiter 1993 | implemented |
| Common modulus | `rsa_protocol.py` | Simmons; DeLaurentis 1984 | implemented |
| Textbook RSA, small `e` | `attacks.py` | classic | implemented |
| LSB oracle | `oracles.py` | Ben-Or, Chor & Shamir 1983; Boneh & Shoup, *Handbook of Applied Cryptography* | implemented |
| Bleichenbacher padding oracle | -- | Bleichenbacher 1998 | catalogue |

## RSA -- quantum

| method | module | source | status |
|---|---|---|---|
| Shor factoring | `shor.py` | Shor 1994 | simulator |
| Regev factoring (streaming) | `claims.py` | Regev 2023; Van Kirk & Gidney 2026 | simulator/estimate |
| Resource estimates | `estimate.py`, `claims.py` | Gidney & Ekera 2021; Gidney 2025; Cain et al. 2026; Pappalardo et al. 2026 | cited |

## ECC -- algorithmic

| method | module | source | status |
|---|---|---|---|
| Baby-step giant-step | `ecc.py` | Shanks 1971 | implemented |
| Pollard rho for DLP | `numtheory.py` (reused) | Pollard 1978 | implemented |
| Pohlig-Hellman | `ecc.py` | Pohlig & Hellman 1978 | implemented |
| MOV / Frey-Ruck | -- | Menezes, Okamoto & Vanstone 1993 | catalogue |
| Smart (anomalous curves) | -- | Smart 1999 | catalogue |
| Index calculus (Gaudry/Diem) | -- | Gaudry 2000; Diem 2011 | catalogue |
| Weil descent (GHS) | -- | Gaudry, Hess & Smart 2002 | catalogue |

## ECC -- implementation misuse

| method | module | source | status |
|---|---|---|---|
| Nonce reuse in ECDSA | `ecc.py` | classic (PlayStation 3, 2010; Bitcoin wallets) | implemented |
| Biased nonce / HNP | `ecc.py` | Boneh & Venkatesan 1996; Moghimi et al. 2020 (TPM-FAIL) | implemented |
| Small subgroup | `ecc.py` | Lim & Lee 1997 | implemented |
| Invalid curve | `ecc.py` | Biehl, Meyer & Muller 2000 | implemented |
| Twist attack | -- | Fouque et al. 2008 | partial (same mechanics) |
| Fault attacks | -- | Boneh, DeMillo & Lipton 1997 | catalogue |

## ECC -- quantum and survey

| method | module | source | status |
|---|---|---|---|
| Shor for ECDLP | `shor.py`, `claims.py` | Shor 1994; Roetteler et al. 2017; Haner et al. 2026 | simulator/estimate |
| "Zero minor" guess-and-determine | `claims.py` | Mahalanobis 2026, [arXiv:2607.09814](https://arxiv.org/abs/2607.09814) | verified as not a threat |

## Falsification targets

| claim | module | source | outcome |
|---|---|---|---|
| Linear regression "learns" phi(n) | `ai_claims.py` | [arXiv:2507.06706](https://arxiv.org/abs/2507.06706) | refuted (metric artefact) |
| RSA-2048 AI break rumour | `claims.py` | public rumour, November 2026 | inconclusive (no artefact) |
| Lattice quantum papers | `claims.py` | CIRG statement, 30 November 2026 | inconclusive (needs hardware) |
| NSA advisory | `claims.py` | NSA, 2 December 2026 | inconclusive (policy, not proof) |

---

## A note on scope

The implementations exist to check whether the published methods reproduce under
controlled conditions. Instances are generated locally, with a documented flaw, from a
fixed seed; nothing in this repository accepts an external key, certificate or ciphertext
as input. That is a design constraint, not a disclaimer bolted on afterwards: the point
is reproducibility, and reproducibility needs known ground truth.
