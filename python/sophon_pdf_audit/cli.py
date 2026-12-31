"""CLI entrypoint for sophon-pdf-audit (Python stdlib, OASIS SARIF 2.1.0, fail-closed exit codes 0/1/2)."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import urllib.parse
from typing import Any, List

from . import __version__
from .core import SEVERITY_RANK, audit_pdf_file, walk_pdf_dir

_VALID_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3}
_RANK_TO_RISK = {v: k for k, v in _VALID_RANK.items()}

SARIF_RULES = [
    {
        "id": "SOPHON-PDF-001",
        "name": "PossibleOverlayRedactionLeak",
        "shortDescription": {"text": "Possible visual black-box overlay over live PDF text"},
        "fullDescription": {
            "text": "Positioned PDF text spans (literal or hex-encoded) geometrically overlap a dark filled rectangle (grayscale/RGB/CMYK, ignoring <4pt table rules) or dark redaction annotation, indicating an insecure visual overlay leaving underlying text recoverable.",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-PDF-002",
        "name": "CanaryStringFoundInPdfBytes",
        "shortDescription": {"text": "Sensitive canary string still present in PDF byte streams"},
        "fullDescription": {
            "text": "The configured canary text was found in raw or FlateDecode-decompressed PDF streams despite intended redaction.",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-PDF-003",
        "name": "ResidualPdfMetadata",
        "shortDescription": {"text": "Residual DocInfo or XMP metadata present in PDF"},
        "fullDescription": {
            "text": "The PDF retains /Info dictionary keys (literal or hex UTF-16BE, including inside compressed /ObjStm streams) or embedded XMP metadata packets that may leak internal identities or tooling.",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-PDF-004",
        "name": "IncrementalSaveHistory",
        "shortDescription": {"text": "Multiple %%EOF markers indicate incremental save history"},
        "fullDescription": {
            "text": "Incremental updates can retain prior pre-redaction revisions of objects inside the same PDF file.",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-PDF-005",
        "name": "InteractiveAnnotationsOrForms",
        "shortDescription": {"text": "Unflattened annotations, AcroForm fields, or optional content layers"},
        "fullDescription": {
            "text": "Annotations, form fields, or optional content groups may preserve hidden review notes or unflattened values.",
        },
        "defaultConfiguration": {"level": "note"},
    },
    {
        "id": "SOPHON-PDF-006",
        "name": "StaticAuditCoverageCaveat",
        "shortDescription": {"text": "Encrypted, non-FlateDecode, invalid, or cap-exceeded PDF content could not be fully audited"},
        "fullDescription": {
            "text": "Static byte-level auditing cannot inspect encrypted payloads, non-FlateDecode filters, files exceeding static safety caps, invalid PDFs, or rasterized image text without OCR.",
        },
        "defaultConfiguration": {"level": "note"},
    },
]

_INVISIBLE_DISPLAY_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f]"
)


def _strip_invisible_for_display(raw: Any) -> str:
    return _INVISIBLE_DISPLAY_RE.sub("", str(raw if raw is not None else ""))


def _display_rel_path(file_path: str) -> str:
    try:
        rel = os.path.relpath(os.path.abspath(file_path), os.getcwd())
    except ValueError:
        return os.path.basename(file_path)
    if not rel or rel.startswith("..") or os.path.isabs(rel):
        return os.path.basename(file_path)
    return rel.replace(os.sep, "/")


def _safe_sarif_uri(file_path: str) -> str:
    return "/".join(urllib.parse.quote(seg, safe="") for seg in _display_rel_path(file_path).split("/"))


def _escape_markdown_cell(raw: Any) -> str:
    s = re.sub(r"\s+", " ", _strip_invisible_for_display(raw)).strip()
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("`", "\\`")
        .replace("|", "\\|")
    )


def _escape_markdown_code(raw: Any) -> str:
    return re.sub(r"[`|<>\[\]&]", "_", _strip_invisible_for_display(raw))


def build_sarif_log(results: List[dict[str, Any]]) -> dict[str, Any]:
    sarif_results: List[dict[str, Any]] = []
    for r in results:
        uri = _safe_sarif_uri(str(r.get("file", "")))
        sig = r.get("signals") or {}

        def _emit(rule_id: str, level: str, text: str) -> None:
            sarif_results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": _strip_invisible_for_display(text)},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                }
            )

        if sig.get("canary_found_in_bytes"):
            _emit("SOPHON-PDF-002", "error", f"Canary string detected in PDF bytes for {uri}.")
        if sig.get("possible_overlay_redaction_risk"):
            _emit(
                "SOPHON-PDF-001",
                "error",
                f"Potential fake black-box redaction overlay detected (positioned text overlaps dark rectangle/annotation) in {uri}.",
            )
        info_meta = sig.get("info_metadata") or {}
        if len(info_meta) > 0 or sig.get("has_xmp_metadata"):
            keys = list(info_meta.keys())
            detail = f" ({', '.join(keys)})" if keys else ""
            _emit("SOPHON-PDF-003", "warning", f"Residual DocInfo/XMP metadata{detail} present in {uri}.")
        if sig.get("incremental_updates") or (sig.get("eof_markers") or 0) > 1:
            _emit(
                "SOPHON-PDF-004",
                "warning",
                f"Multiple %%EOF markers ({sig.get('eof_markers')}) indicate incremental-save revision history in {uri}.",
            )
        if (
            sig.get("has_annotations")
            or sig.get("has_acroform")
            or sig.get("has_optional_content_layers")
            or (sig.get("annotation_contents_count") or 0) > 0
        ):
            cnt = int(sig.get("annotation_contents_count") or 0)
            lvl = "warning" if cnt > 0 else "note"
            extra = f" ({cnt} non-empty annotation /Contents string(s))" if cnt > 0 else ""
            _emit(
                "SOPHON-PDF-005",
                lvl,
                f"Unflattened annotations, AcroForm fields, or optional content layers present{extra} in {uri}.",
            )
        if (
            sig.get("is_encrypted")
            or sig.get("is_invalid_or_unreadable")
            or (sig.get("uninspected_streams") or 0) > 0
            or sig.get("image_only_unverified_without_ocr")
        ):
            invalid_reason = sig.get("invalid_reason")
            if invalid_reason:
                reason = f"Could not statically inspect {uri}: {invalid_reason}"
            elif sig.get("is_encrypted"):
                reason = f"Encrypted PDF limited static byte-level inspection of {uri}."
            elif sig.get("image_only_unverified_without_ocr"):
                img_cnt = int(sig.get("image_xobjects_count") or 1)
                reason = f"Image-only PDF ({img_cnt} image stream(s), 0 extractable text spans) cannot be verified without OCR for {uri}."
            else:
                reason = f"Non-FlateDecode streams or static audit safety caps limited inspection of {uri}."
            level = "error" if sig.get("is_invalid_or_unreadable") else ("warning" if sig.get("is_encrypted") else "note")
            _emit("SOPHON-PDF-006", level, reason)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sophon-pdf-audit",
                        "informationUri": "https://github.com/Sophon-LLC/sophon-mcp",
                        "rules": SARIF_RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def _collect_pdfs(targets: List[str]) -> tuple[List[pathlib.Path], List[str]]:
    found: List[pathlib.Path] = []
    errors: List[str] = []
    for t in targets:
        p = pathlib.Path(t)
        try:
            p.stat()
        except (OSError, ValueError) as exc:
            errors.append(f"Cannot access target '{t}': {getattr(exc, 'strerror', None) or exc}")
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
        allow_abbrev=False,
        description="Zero-dependency offline O(N) audit for PDF fake black-box redactions, residual metadata & incremental %%EOF saves.",
    )
    ap.add_argument("paths", nargs="+", help="PDF files or directories to audit")
    ap.add_argument("--fail-on", type=str.lower, choices=("none", "low", "medium", "high"), default="high")
    ap.add_argument("--canary", default="", help="Optional redacted string to verify was purged")
    ap.add_argument("--sarif", dest="sarif_file", default=None, help="Write OASIS SARIF 2.1.0 report to PATH")
    ap.add_argument("--summary-file", dest="summary_file", default=None, help="Append Markdown summary to PATH")
    ap.add_argument("--allow-empty", action="store_true", help="Exit 0 when target directories contain 0 PDF files")
    ap.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON report")
    return ap


def main(argv: List[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    ap = _build_parser()

    # Strict fail-closed version & help handling matching Node CLI: only exit 0 when passed alone.
    if raw_argv in (["-V"], ["--version"]):
        print(f"sophon-pdf-audit {__version__}")
        return 0
    if raw_argv in (["-h"], ["--help"]):
        print(ap.format_help(), end="")
        return 0
    for tok in raw_argv:
        if tok == "--":
            break
        if tok in ("-V", "--version"):
            print("sophon-pdf-audit: -V/--version cannot be combined with targets or other options.", file=sys.stderr)
            return 2
        if tok in ("-h", "--help"):
            print("sophon-pdf-audit: -h/--help cannot be combined with targets or other options.", file=sys.stderr)
            return 2

    try:
        args = ap.parse_args(raw_argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.sarif_file is not None and (
        not args.sarif_file or "\r" in args.sarif_file or "\n" in args.sarif_file or "\x00" in args.sarif_file
    ):
        print("Invalid --sarif path: must be non-empty and must not contain CR/LF or NUL characters.", file=sys.stderr)
        return 2
    if args.summary_file is not None and (
        not args.summary_file or "\r" in args.summary_file or "\n" in args.summary_file or "\x00" in args.summary_file
    ):
        print("Invalid --summary-file path: must be non-empty and must not contain CR/LF or NUL characters.", file=sys.stderr)
        return 2

    pdfs, path_errors = _collect_pdfs(args.paths)
    for err in path_errors:
        print(f"[ERROR] {err}", file=sys.stderr)
    if path_errors:
        return 2
    if not pdfs and not args.allow_empty:
        print("sophon-pdf-audit (Python): 0 PDF files found. Pass --allow-empty to permit empty directories.", file=sys.stderr)
        return 2

    results: List[dict[str, Any]] = []
    failed = 0
    input_errors = 0
    highest_valid_rank = 0
    threshold = 99 if args.fail_on == "none" else SEVERITY_RANK[args.fail_on]

    for pdf in pdfs:
        rep = audit_pdf_file(pdf, canary=args.canary or None)
        risk = rep.get("risk_level", "invalid")
        if risk in ("invalid", "error"):
            input_errors += 1
            reason = "; ".join(rep.get("findings") or ["invalid PDF"])
            print(f"[ERROR] INVALID {pdf}: {reason}", file=sys.stderr)
            sig = dict(rep.get("signals") or {})
            sig["is_invalid_or_unreadable"] = True
            sig.setdefault("invalid_reason", reason)
            results.append({"file": str(pdf), "failed": True, "exceeded": True, **rep, "risk_level": "invalid", "signals": sig})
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

    if args.summary_file:
        lines = [
            "### Sophon PDF Redaction & Metadata Audit",
            "",
            f"- **PDFs audited:** {len(results)}",
            f"- **Highest risk level:** `{highest}` (gate: `{args.fail_on}`)",
            f"- **Files exceeding gate:** {failed}",
            "",
        ]
        if results:
            lines.append("| File | Risk | Findings |")
            lines.append("| :--- | :---: | :--- |")
            for r in results:
                safe_file = _escape_markdown_code(_display_rel_path(str(r["file"])))
                findings_list = r.get("findings") or []
                summary = _escape_markdown_cell(findings_list[0]) if findings_list else "No static issues detected"
                lines.append(f"| `{safe_file}` | `{_escape_markdown_code(r['risk_level'])}` | {summary} |")
            lines.append("")
        lines.append("_Read-only offline static audit (`Sophon-LLC/sophon-mcp` · `sophon-pdf-audit`). Does not perform OCR or modify files._")
        try:
            with open(args.summary_file, "a", encoding="utf-8") as sf:
                sf.write("\n".join(lines) + "\n")
        except (OSError, ValueError) as exc:
            print(f"Failed to write --summary-file '{args.summary_file}': {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
            return 2

    if args.sarif_file:
        sarif = build_sarif_log(results)
        try:
            with open(args.sarif_file, "w", encoding="utf-8") as fp:
                fp.write(json.dumps(sarif, indent=2) + "\n")
        except (OSError, ValueError) as exc:
            print(f"Failed to write --sarif '{args.sarif_file}': {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
            return 2

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        out_lines = [
            f"checked-count={len(results)}",
            f"failed-count={failed}",
            f"highest-risk={highest}",
        ]
        if args.sarif_file:
            out_lines.append(f"sarif-file={args.sarif_file}")
        try:
            with open(gh_out, "a", encoding="utf-8") as go:
                go.write("\n".join(out_lines) + "\n")
        except (OSError, ValueError) as exc:
            print(f"Failed to write GITHUB_OUTPUT '{gh_out}': {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
            return 2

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
