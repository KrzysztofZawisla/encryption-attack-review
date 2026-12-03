"""One-shot runner: fetch the arXiv survey and write the digest."""

from __future__ import annotations

import sys
from pathlib import Path

from encryption_attack_review.survey import DIGEST_PATH, load_or_fetch, render_survey

if __name__ == "__main__":
    refresh = "--refresh" in sys.argv
    print("arXiv survey: fetching..." if refresh else "arXiv survey: loading cache...")
    papers = load_or_fetch(refresh=refresh)
    print(f"  {len(papers)} unique papers")
    DIGEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    DIGEST_PATH.write_text(render_survey(papers), encoding="utf-8")
    print(f"  wrote {DIGEST_PATH}")
