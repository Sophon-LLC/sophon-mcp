"""CLI entrypoint for sophon-pdf-audit (Python stdlib, fail-closed exit codes 0/1/2)."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import List

from .core import SEVERITY_RANK, audit_pdf_file, walk_pdf_dir

_VALID_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3}
_RANK_TO_RISK = {v: k for k, v in _VALID_RANK.items()}


def _collect_pdfs(targets: List[str]) -> tuple[List[pathlib.Path], List[str]]:
    found: List[pathlib.Path] = []
    errors: List[str] = []
    for t in targets:
        p = pathlib.Path(t)
        try:
            st = p.stat()
        except OSError as exc:
            errors.append(f"Cannot access target '{t}': {exc.strerror or exc}")
            continue
        if p.is_file():
            if p.suffix.lower() == ".pdf":
                found.append(p)
            else:
                errors.append(f"Explicit target is not a .pdf file: {t}")
        elif p.is_dir():
            try:
                found.extend(walk_pdf_dir(p))
            except OSError as exc:
                errors.append(f"Cannot read directory '{t}': {exc.strerror or exc}")
        else:
            errors.append(f"Unsupported target type: {t}")
    return sorted(set(found)), errors


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="sophon-pdf-audit",
        add_help=False,
        description="Zero-dependency offline O(N) audit for PDF fake black-box redactions, residual metadata & incremental %%EOF saves.",
    )
    ap.add_argument("paths", nargs="+", help="PDF files or directories to audit")
    ap.add_argument("--fail-on", choices=("none", "low", "medium", "high"), default="high")
    ap.add_argument("--canary", default="", help="Optional redacted string to verify was purged")
    ap.add_argument("--allow-empty", action="store_true", help="Exit 0 when target directories contain 0 PDF files")
    ap.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON report")
    return ap


def main(argv: List[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    ap = _build_parser()

    # Strict fail-closed help handling matching Node CLI: only exit 0 when -h/--help is the sole argument.
    if raw_argv in (["-h"], ["--help"]):
        print(ap.format_help(), end="")
        return 0
    for tok in raw_argv:
        if tok == "--":
            break
        if tok in ("-h", "--help"):
            print("sophon-pdf-audit: -h/--help cannot be combined with targets or other options.", file=sys.stderr)
            return 2

    try:
        args = ap.parse_args(raw_argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    pdfs, path_errors = _collect_pdfs(args.paths)
    for err in path_errors:
        print(f"[ERROR] {err}", file=sys.stderr)
    if path_errors:
        return 2
    if not pdfs and not args.allow_empty:
        print("sophon-pdf-audit (Python): 0 PDF files found. Pass --allow-empty to permit empty directories.", file=sys.stderr)
        return 2

    results = []
    failed = 0
    input_errors = 0
    highest_valid_rank = 0
    threshold = 99 if args.fail_on == "none" else SEVERITY_RANK[args.fail_on]

    for pdf in pdfs:
        rep = audit_pdf_file(pdf, canary=args.canary or None)
        risk = rep.get("risk_level", "invalid")
        if risk in ("invalid", "error"):
            input_errors += 1
            print(f"[ERROR] INVALID {pdf}: {'; '.join(rep.get('findings') or ['invalid PDF'])}", file=sys.stderr)
            results.append({"file": str(pdf), "failed": True, "exceeded": True, **rep, "risk_level": "invalid"})
            continue
        rank = _VALID_RANK.get(risk, 0)
        if rank > highest_valid_rank:
            highest_valid_rank = rank
        is_failed = rank >= threshold
        if is_failed:
            failed += 1
        results.append({"file": str(pdf), "failed": is_failed, "exceeded": is_failed, **rep})

    highest = "invalid" if (input_errors > 0 and highest_valid_rank == 0) else _RANK_TO_RISK.get(highest_valid_rank, "clean")

    payload = {
        "checked_count": len(pdfs),
        "failed_count": failed,
        "error_count": input_errors,
        "highest_risk": highest,
        "fail_on": args.fail_on,
        "results": results,
    }
    if args.as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"sophon-pdf-audit (Python): checked={len(pdfs)} failed={failed} errors={input_errors} highest_risk={highest}")
        for r in results:
            print(f"  [{r['risk_level'].upper():7s}] {r['file']}")
            for f in r.get("findings") or []:
                print(f"    - {f}")
    if input_errors > 0:
        return 2
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
