"""CLI entrypoint for sophon-pdf-audit (Python stdlib)."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import List

from .core import SEVERITY_RANK, audit_pdf_file


def _collect_pdfs(targets: List[str]) -> List[pathlib.Path]:
    found: List[pathlib.Path] = []
    for t in targets:
        p = pathlib.Path(t)
        if p.is_file() and p.suffix.lower() == ".pdf":
            found.append(p)
        elif p.is_dir():
            found.extend(sorted(x for x in p.rglob("*.pdf") if x.is_file()))
    return found


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sophon-pdf-audit",
        description="Zero-dependency offline audit for PDF fake black-box redactions, residual metadata & incremental %%EOF saves.",
    )
    ap.add_argument("paths", nargs="+", help="PDF files or directories to audit")
    ap.add_argument("--fail-on", choices=("none", "low", "medium", "high"), default="high")
    ap.add_argument("--canary", default="", help="Optional redacted string to verify was purged")
    ap.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON report")
    args = ap.parse_args(argv)

    pdfs = _collect_pdfs(args.paths)
    results = []
    failed = 0
    highest = "clean"
    threshold = 99 if args.fail_on == "none" else SEVERITY_RANK[args.fail_on]

    for pdf in pdfs:
        rep = audit_pdf_file(pdf, canary=args.canary or None)
        risk = rep.get("risk_level", "error")
        if SEVERITY_RANK.get(risk, 4) > SEVERITY_RANK.get(highest, 0):
            highest = risk
        exceeded = SEVERITY_RANK.get(risk, 4) >= threshold
        if exceeded:
            failed += 1
        results.append({"file": str(pdf), "exceeded": exceeded, **rep})

    payload = {
        "checked_count": len(pdfs),
        "failed_count": failed,
        "highest_risk": highest,
        "fail_on": args.fail_on,
        "results": results,
    }
    if args.as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"sophon-pdf-audit (Python): checked={len(pdfs)} failed={failed} highest_risk={highest}")
        for r in results:
            print(f"  [{r['risk_level'].upper():6s}] {r['file']}")
            for f in r.get("findings") or []:
                print(f"    - {f}")
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
