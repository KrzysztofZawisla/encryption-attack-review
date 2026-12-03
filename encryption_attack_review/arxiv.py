"""arXiv search client -- standard library only, no API key.

arxiv.org asks clients to keep at least three seconds between requests, so the
batch runner sleeps by default.  Results are cached to JSON so a survey can be
re-rendered without hitting the network again.
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

__all__ = [
    "Paper",
    "DEFAULT_QUERIES",
    "load_cache",
    "save_cache",
    "search",
    "search_many",
]

API = "http://export.arxiv.org/api/query"
_NS = {"a": "http://www.w3.org/2005/Atom", "arxiv": "http://arxiv.org/schemas/atom"}


@dataclass
class Paper:
    id: str
    title: str
    authors: list[str]
    published: str
    updated: str
    abstract: str
    categories: list[str]
    url: str
    themes: list[str] = field(default_factory=list)

    @property
    def year(self) -> str:
        return self.published[:4]

    @property
    def arxiv_id(self) -> str:
        return self.id.rsplit("/", 1)[-1]


#: Themes worth tracking for "how do you break RSA / elliptic curves".
DEFAULT_QUERIES: dict[str, list[str]] = {
    "RSA-classical": [
        "all:\"factoring RSA\"",
        "all:\"number field sieve\" AND all:factoring",
        "all:\"special number field sieve\"",
        "all:\"Coppersmith\" AND all:\"small roots\"",
        "all:\"RSA\" AND all:cryptanalysis",
        "all:\"partial key exposure\"",
        "all:\"small private exponent\"",
    ],
    "RSA-quantum": [
        "all:\"Shor\" AND all:factoring",
        "all:\"quantum factoring\" AND all:resource",
        "all:\"factoring\" AND all:\"fault-tolerant\"",
        "au:Ekera",
        "all:\"Regev\" AND all:factoring",
    ],
    "ECC-classical": [
        "all:\"elliptic curve discrete logarithm\"",
        "all:\"elliptic curve\" AND all:\"index calculus\"",
        "all:\"anomalous curves\"",
        "all:\"pairing\" AND all:\"MOV\"",
        "all:\"ECDSA\" AND all:nonce",
        "all:\"hidden number problem\"",
        "all:\"summation polynomials\"",
        "all:\"Weil descent\"",
        "all:\"lattice attack\" AND all:ECDSA",
    ],
    "ECC-quantum": [
        "all:\"elliptic curve\" AND all:\"Shor\"",
        "all:\"discrete logarithm\" AND all:quantum AND all:elliptic",
    ],
    "cross-cutting": [
        "all:\"lattice\" AND all:cryptanalysis",
        "all:\"side-channel\" AND all:\"RSA\"",
        "all:\"post-quantum\" AND all:migration",
    ],
    "AI-cryptanalysis": [
        "all:\"machine learning\" AND all:cryptanalysis",
        "all:\"neural distinguisher\"",
        "all:\"large language model\" AND all:cryptanalysis",
        "all:\"deep learning\" AND all:\"side-channel\"",
        "all:\"AI\" AND all:\"cryptanalysis\"",
    ],
    "algorithms": [
        "all:\"integer factorization\" AND all:\"polynomial time\"",
        "all:\"factoring\" AND all:\"subexponential\"",
        "all:\"discrete logarithm\" AND all:\"complexity\"",
        "all:\"elliptic curve discrete logarithm\" AND all:\"improved\"",
        "all:\"cryptanalysis\" AND all:\"complexity\" AND all:\"improved\"",
    ],
    "PQC-attacks": [
        "all:\"post-quantum\" AND all:cryptanalysis",
        "all:\"lattice\" AND all:\"attack\" AND all:cryptography",
        "all:\"isogeny\" AND all:\"attack\"",
        "all:\"Kyber\" OR all:\"ML-KEM\"",
        "all:\"code-based\" AND all:cryptanalysis",
    ],
}


def _text(node: ET.Element | None) -> str:
    if node is None or node.text is None:
        return ""
    return " ".join(node.text.split())


def _parse_entry(entry: ET.Element, theme: str) -> Paper:
    authors = [
        _text(author.find("a:name", _NS))
        for author in entry.findall("a:author", _NS)
    ]
    categories = [
        category.get("term", "")
        for category in entry.findall("a:category", _NS)
    ]
    url = ""
    for link in entry.findall("a:link", _NS):
        if link.get("rel") == "alternate":
            url = link.get("href", "")
            break
    identifier = _text(entry.find("a:id", _NS))
    return Paper(
        id=identifier,
        title=_text(entry.find("a:title", _NS)),
        authors=[a for a in authors if a],
        published=_text(entry.find("a:published", _NS)),
        updated=_text(entry.find("a:updated", _NS)),
        abstract=_text(entry.find("a:summary", _NS)),
        categories=[c for c in categories if c],
        url=url or identifier,
        themes=[theme],
    )


def search(
    query: str,
    *,
    max_results: int = 25,
    sort: str = "relevance",
    start: int = 0,
    timeout: float = 45.0,
) -> list[Paper]:
    """Run one arXiv API query and return parsed entries."""
    params = urllib.parse.urlencode(
        {
            "search_query": query,
            "start": start,
            "max_results": max_results,
            "sortBy": sort,
            "sortOrder": "descending",
        }
    )
    request = urllib.request.Request(
        f"{API}?{params}",
        headers={"User-Agent": "encryption-attack-review/0.1 (literature survey)"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read()
    root = ET.fromstring(payload)
    theme = "custom"
    return [_parse_entry(entry, theme) for entry in root.findall("a:entry", _NS)]


def search_many(
    queries: dict[str, list[str]] | None = None,
    *,
    max_results: int = 25,
    delay: float = 3.0,
    progress: bool = True,
) -> list[Paper]:
    """Run every query, merge duplicates by arXiv id, and tag each paper's themes."""
    queries = queries or DEFAULT_QUERIES
    merged: dict[str, Paper] = {}
    for theme, theme_queries in queries.items():
        for query in theme_queries:
            if progress:
                print(f"  [{theme}] {query}", flush=True)
            try:
                papers = search(query, max_results=max_results)
            except Exception as exc:  # noqa: BLE001 - a single failed query must not kill the run
                print(f"    ! {exc}", flush=True)
                time.sleep(delay)
                continue
            for paper in papers:
                key = paper.arxiv_id.split("v")[0]
                if key in merged:
                    if theme not in merged[key].themes:
                        merged[key].themes.append(theme)
                else:
                    paper.themes = [theme]
                    merged[key] = paper
            time.sleep(delay)
    return list(merged.values())


def save_cache(papers: list[Paper], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps([asdict(p) for p in papers], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def load_cache(path: Path) -> list[Paper]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [Paper(**item) for item in data]
