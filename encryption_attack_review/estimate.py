"""What breaking a real RSA key would actually cost.

The point of this module is to keep the repository honest.  Toy factoring is
easy and the simulator proves the algorithm; RSA-2048 is another universe.
"""

from __future__ import annotations

__all__ = ["RESOURCE_ESTIMATES", "render_estimates", "simulator_requirements"]

#: Published cost estimates for factoring a 2048-bit RSA modulus.
RESOURCE_ESTIMATES: list[tuple[str, str, str]] = [
    (
        "Gidney & Ekera (2019/2021)",
        "20 million noisy qubits, 8 hours",
        "https://quantum-journal.org/papers/q-2021-04-15-433/",
    ),
    (
        "Gidney (2025)",
        "< 1 million noisy qubits, < 1 week",
        "https://arxiv.org/abs/2505.15917",
    ),
    (
        "Regev (2023), bramki",
        "O~(n^1.5) gates, O(sqrt(n)) repetitions",
        "https://arxiv.org/abs/2308.06572",
    ),
    (
        "Regev + opt. pamieci (2024)",
        "O(n log n) qubits, O(n^1.5 log n) gates",
        "https://arxiv.org/pdf/2310.00899",
    ),
]

def simulator_requirements(n: int) -> tuple[int, int]:
    """Qubits and bytes needed by this repository's exact statevector simulator.

    The textbook choice ``t = 2L`` counting qubits for an ``L``-bit modulus
    gives ``3L`` qubits total and ``2**(3L)`` complex128 amplitudes.
    """
    width = n.bit_length()
    qubits = 3 * width
    return qubits, 16 * (1 << qubits)


def _human_bytes(count: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"):
        if count < 1024:
            return f"{count:.1f} {unit}"
        count /= 1024
    return f"{count:.1f} ZiB"


def render_estimates() -> str:
    lines: list[str] = []
    lines.append("Shor simulation in this repository (statevector, t = 2L):")
    lines.append("")
    header = f"{'n (bits)':>9}  {'qubits':>7}  {'RAM needed':>12}  {'note':<28}"
    lines.append(header)
    lines.append("-" * len(header))
    notes = {15: "classic (3 x 5)", 119: "demo upper bound", 3233: "textbook example"}
    for bits in (4, 7, 12, 16, 20, 24, 32, 64, 128, 256, 512, 1024, 2048):
        qubits = 3 * bits
        memory = 16 * (1 << qubits) if qubits < 80 else float("inf")
        label = _human_bytes(memory)
        lines.append(f"{bits:>9}  {qubits:>7}  {label:>12}  {notes.get(bits, ''):<28}")
    lines.append("")
    lines.append("By contrast, a quantum computer does not need 2^n memory --")
    lines.append("it needs 2n+O(1) logical qubits (plus error correction),")
    lines.append("but those qubits must be physical and noise-resistant.")
    lines.append("")
    lines.append("Published estimates for RSA-2048:")
    lines.append("")
    width = max(len(name) for name, _, _ in RESOURCE_ESTIMATES)
    for name, value, url in RESOURCE_ESTIMATES:
        lines.append(f"  {name:<{width}}  {value}")
        lines.append(f"  {'':<{width}}  {url}")
    lines.append("")
    lines.append("Classically: the record is RSA-250 (829 bits, 250 decimal digits),")
    lines.append("factored in February 2020 with GNFS. RSA-2048 is many orders of")
    lines.append("magnitude harder and stays out of reach classically as well.")
    lines.append("")
    lines.append("Bottom line: this simulator exists to understand the algorithm, not to attack.")
    return "\n".join(lines)
