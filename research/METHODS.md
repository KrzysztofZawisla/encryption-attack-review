# Catalogue of RSA and ECC attack methods

*Status: 3 December 2026. A companion to `PAPERS.md` (which maps each implemented method
to its source) and `RESEARCH.md` (the literature review). This file lists the methods with
complexities and whether they are implemented here.*

Legend: **in repo** = implemented under `encryption_attack_review/` (`yes` / `partial` / `--`).

---

## 1. RSA -- algorithmic attacks (on the factoring problem itself)

| method | complexity | when it works | in repo |
|---|---|---|---|
| **GNFS** (General Number Field Sieve) | L_n[1/3, 1.923] | the only route for large, "clean" keys | **yes** (via CADO-NFS) |
| **SNFS** (Special NFS) | L_n[1/3, 1.526] | when `n` has a special form (e.g. `2^k +/- c`) | -- |
| **QS** (Quadratic Sieve) | L_n[1/2, 1] | up to ~100 digits; today mostly on GPUs | -- |
| **ECM** (Elliptic Curve Method) | L_p[1/2, sqrt(2)] | when `n` has a **small factor** (up to ~80 bits) | -- |
| **Pollard rho** | O(sqrt(p)) | a factor up to ~40-50 bits | **yes** |
| **Pollard p-1** | O(B log n) | when `p-1` is smooth | **yes** |
| **Fermat** | O((p-q)^2 / sqrt(n)) | when `p` is close to `q` | **yes** |
| **trial division** | O(pi(B)) | factors below 10^6 | **yes** |

## 2. RSA -- attacks on keys and implementations

| method | condition | effect | in repo |
|---|---|---|---|
| **Shared factor (GCD)** | two moduli share `p` | full break of both keys | **yes** |
| **Wiener** | `d < n^0.25/3` | recovery of `d` | **yes** |
| **Boneh-Durfee** | `d < n^0.292` | recovery of `d` (lattices) | -- |
| **Coppersmith -- stereotyped message** | known prefix, unknown `X < n^(1/e)` | message recovery | **yes** |
| **Coppersmith -- partial key exposure** | known part of `p` | factorisation without GNFS | **yes** |
| **Coppersmith -- partial plaintext exposure** | known low >2/3 of the message (`e=3`) | message recovery | **yes** |
| **Hastad (broadcast)** | small `e`, same message to `e` recipients | recovery via CRT | **yes** |
| **Franklin-Reiter** | two affinely related messages, small `e` | recovery of both | **yes** |
| **Common modulus** | same `n`, two different `e` | message recovery | **yes** |
| **ROCA** | Infineon keys (a pattern in `p`) | practical factorisation | -- |
| **Bleichenbacher / PKCS#1 v1.5** | padding oracle | decryption | -- |
| **LSB oracle (one bit)** | oracle leaks the lsb | full decryption in log2(n) queries | **yes** |
| **Side-channel / fault** | physical access | key recovery | -- |
| **Bad RNG** (e.g. Debian OpenSSL) | low entropy | factorisation | **yes** (shared prime, small factor) |

## 3. RSA -- quantum

| method | complexity | status |
|---|---|---|
| **Shor (1994)** | O(n^2 log n) gates, O(n) logical qubits | correct algorithm, no hardware |
| **Regev (2023)** | O~(n^1.5) gates, more memory | **yes** (simulator for small n) |
| **Ekera-Hastad** | fewer gates via residue arithmetic | paper |
| **2026 resource estimates** | 10,000 atomic qubits; 22,593 cat qubits in 3.14 days | paper |

## 4. ECC -- algorithmic attacks (on ECDLP)

| method | complexity | when it works | in repo |
|---|---|---|---|
| **Pollard rho / BSGS** | O(sqrt(n)) | generic, the only one for a random curve | **yes** (BSGS) |
| **Pohlig-Hellman** | O(sum e_i(sqrt(p_i) + log n)) | when the group order is **smooth** | **yes** |
| **MOV / Frey-Ruck** | reduction to DLP in F_{p^k} | when the **embedding degree** `k` is small | -- |
| **Smart (anomalous curves)** | O(1) after the p-adic logarithm | when `#E = p` | -- |
| **Gaudry/Diem index calculus** | subexponential | high genus, small characteristic | -- |
| **Weil descent / GHS** | subexponential | curves over F_{2^n} | -- |
| **Summation polynomials (Semaev)** | exponential in practice | small characteristic, small genus | -- |
| **Isogeny attacks** | varies | supersingular curves (SIDH) | -- |

**Public ECDLP record:** ~112-117 bits (2009-2019). For comparison, secp256k1 needs 2^128
operations generically -- out of reach.

## 5. ECC -- attacks on implementations

| method | condition | effect | in repo |
|---|---|---|---|
| **Nonce reuse** | two signatures with the same `k` | private key recovery | **yes** |
| **Biased nonce (HNP)** | a few known/predictable `k` bits | lattices -> key | **yes** (demo, P-256) |
| **Invalid curve** | no point validation | key recovery | **yes** (demo) |
| **Small subgroup** | no point-order check | key recovery | **yes** (demo) |
| **Twist attack** | a twist curve with smooth order | key recovery | **partial** (same mechanics as invalid curve) |
| **Fault attack** | an error during scalar multiplication | key recovery | -- |

## 6. ECC -- quantum

| method | resources | status |
|---|---|---|
| **Shor for ECDLP** | ~1450 logical qubits, 40 million Toffoli | **yes** only for toys (statevector) |
| **Häner et al. (2026)** | 20,000 physical qubits, 26 days, secp256k1 | paper |
| **ECDSA.Fail** | open leaderboard for point-addition optimisation | paper + leaderboard |

---

## What follows

1. **Classically** both problems hold as long as the key is correct: RSA needs GNFS, ECC
   needs sqrt(n). No 2026 paper changed that.
2. **Real breaks are mistakes**: a bad RNG, close factors, smooth `p-1`, a repeated
   nonce, a missing point check. All of them are implemented here.
3. **Quantum** has a known algorithm since 1994, and the hardware cost fell in 2026 from
   millions to ~10^4 qubits. Still not "now", but now engineering.

## External tools and what they add

| tool | what it adds | status |
|---|---|---|
| **CADO-NFS** | measuring GNFS instead of the `L[1/3]` model -- 24-40 digits in 18-43 s | optional, `scripts/build_cado.sh` |
| **SageMath** | point counting, anomalous curves; MOV/Smart wrappers still to write | optional, Docker image |
| **gmpy2** | faster big-integer arithmetic | not required; `numtheory` uses plain Python ints |
| **fpylll / flatter** | Boneh-Durfee, partial key exposure beyond ~200 unknown bits | conda-forge is the practical route |
