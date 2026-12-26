"""Zero-dependency Python stdlib Layer-Aware OOXML & PDF PII, Secret & Credential Scanner (v1.7.0).

Exact 1:1 mirror of src/doc-pii.mjs & bin/doc-pii-scan.mjs.
MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
"""

from __future__ import annotations

import base64
import json
import math
import os
import pathlib
import re
import stat
import sys
import urllib.parse
from typing import Any

from .core import (
    INFO_KEYS,
    MAX_PDF_BYTES,
    _ensure_valid_cache,
    _extract_content_spans_and_dark_rects,
    _extract_dark_annot_rects,
    _extract_key_string_values,
    _get_pdf_streams_and_fonts,
    _inspect_pdf_streams,
    _overlaps,
    audit_pdf_bytes_stdlib,
)
from .pdf_cmap import is_safe_to_skip_binary_stream
from .ooxml import MAX_OOXML_BYTES, OOXML_ENGINE_VERSION, audit_ooxml_bytes
from .ooxml_context import (
    UNTRUSTED_NOTICE,
    _JS_WS_RE,
    _build_security_summary,
    _clamp_max_tokens,
    _get_clean_xml,
    _is_attr_truthy,
    _parse_docx,
    _parse_pptx,
    _read_bounded_xml_parts,
    _sanitize_text,
    _truncate_by_tokens,
    decode_xml_entities,
    estimate_tokens,
    scan_xml_linear,
)
from .ooxml_verify import (
    _parse_xlsx_for_verify,
    _sha256_hex,
    _slice_cp,
)

PII_ENGINE_VERSION = OOXML_ENGINE_VERSION

SARIF_PII_RULES = [
    {
        "id": "SOPHON-PII-001",
        "name": "PrivateKeyOrCloudCredential",
        "shortDescription": {
            "text": "Private key block, cloud/AI API token, or credentialed URI detected in document layer",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-PII-002",
        "name": "PaymentCardNumber",
        "shortDescription": {
            "text": "Luhn-verified payment card number (PAN) detected in document layer",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-PII-003",
        "name": "GovernmentNationalId",
        "shortDescription": {
            "text": "Validated U.S. SSN or GB 11643-1999 China Resident ID detected in document layer",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-PII-004",
        "name": "BankAccountIban",
        "shortDescription": {
            "text": "ISO 13616 Mod-97 verified bank IBAN detected in document layer",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-PII-005",
        "name": "JwtBearerToken",
        "shortDescription": {
            "text": "Signed JWT / Bearer token detected in document layer",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-PII-006",
        "name": "EmailAddress",
        "shortDescription": {
            "text": "Personal or corporate email address detected in document layer",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-PII-007",
        "name": "PhoneNumber",
        "shortDescription": {
            "text": "Formatted phone number detected in document layer",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-PII-008",
        "name": "InternalIpOrLocalUserPath",
        "shortDescription": {
            "text": "Internal RFC 1918 private IPv4 address or local user filesystem path detected in document layer",
        },
        "defaultConfiguration": {"level": "note"},
    },
]

MAX_SCAN_UNITS = 10000
_RE_PII_EXTRA_SPLITTERS = re.compile(r"[\u0000-\u0008\u000e-\u001f\u007f-\u009f\u034f\u180e\ufe00-\ufe0f\U000e0100-\U000e01ef]")
MAX_UNIT_CHUNK_CP = 131072
MAX_CHUNKS_PER_UNIT = 4
MAX_RAW_FINDINGS = 500
HIDDEN_CONTEXT_REDACTED = "[hidden layer context redacted; pass include_hidden=true to inspect]"

SEVERITY_PRIORITY = {"high": 0, "medium": 1, "low": 2}
RISK_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3, "invalid": 4}
DOC_EXT_RE = re.compile(r"\.(docx|xlsx|pptx|docm|xlsm|pptm|pdf)$", re.IGNORECASE)
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", ".next"})
MAX_DOC_BYTES = max(MAX_OOXML_BYTES, MAX_PDF_BYTES)

_JS_WS_CHARS = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_JS_WS_SET = frozenset(_JS_WS_CHARS)


def _js_trim(s: str) -> str:
    return s.strip(_JS_WS_CHARS)


def _js_collapse_ws(s: str) -> str:
    return _JS_WS_RE.sub(" ", s).strip(_JS_WS_CHARS)


def _safe_utf8(s: str) -> str:
    return s.encode("utf-8", "replace").decode("utf-8")


IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29,
    "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "ES": 24, "FI": 18,
    "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
    "IE": 22, "IL": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21, "LT": 20,
    "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18,
    "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24,
    "SI": 19, "SK": 24, "SM": 27, "TN": 24, "TR": 26, "UA": 29, "VG": 24, "XK": 20,
}

PLACEHOLDER_PASSWORDS = frozenset({
    "password", "passwd", "pass", "secret", "changeme", "example", "your_password",
    "your-password", "redacted", "placeholder", "admin", "root", "test", "demo",
    "1234", "12345", "123456", "12345678", "xxxx", "****",
})

EXAMPLE_EMAIL_DOMAINS = frozenset({
    "example.com", "example.org", "example.net", "example.edu", "localhost",
})

NON_EMAIL_TLDS = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico", "xml", "rels", "bin",
    "pdf", "docx", "xlsx", "pptx", "zip", "json", "txt", "csv", "css", "js", "mjs",
})

PLACEHOLDER_PATH_USERS = frozenset({
    "public", "default", "all users", "user", "username", "example", "alice", "bob",
    "yourname", "your-user", "macuser", "runner",
})

XMP_SKIP_ATTRS = frozenset({"xmlns", "about", "parsetype", "xmptk", "id", "resource"})

RE_PEM_BEGIN = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")
RE_PEM_END = re.compile(r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")
RE_PEM_ARMOR_HDR = re.compile(r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID):[ \t]*[^\r\n]{0,120}", re.IGNORECASE)
RE_B64_CHUNK = re.compile(r"^[A-Za-z0-9+/=]{8,}")

RE_AWS = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")
RE_GH = re.compile(r"(?<![A-Za-z0-9_])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})(?![A-Za-z0-9_])")
RE_ANTHROPIC = re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,160}(?![A-Za-z0-9_-])")
RE_OPENAI = re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,256}(?![A-Za-z0-9_-])")
RE_STRIPE = re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{16,140}(?![A-Za-z0-9_])")
RE_SLACK = re.compile(r"(?<![A-Za-z0-9_-])(?:xox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{10,64}|xoxe(?:\.xox[bp])?-[0-9]+-[A-Za-z0-9_-]{16,256})(?![A-Za-z0-9_-])")
RE_GOOGLE_KEY = re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")
RE_URI_SCHEME = re.compile(
    r"(?<![A-Za-z0-9+.-])(https?|wss?|ftp|file):[\\/]+|(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,24}):[\\/]{2,}",
    re.IGNORECASE,
)
RE_PROTO_REL_OR_UNC = re.compile(r"(?<![A-Za-z0-9:/\\])(//|\\\\)")
RE_HOST_PORT_PREFIX = re.compile(
    r"^(\[[0-9A-Fa-f:.]{2,64}\]|[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*)(:[0-9]{1,5})?(?=$|[^A-Za-z0-9_-])"
)
RE_PRIVATE_IP_HOST = re.compile(
    r"^(10(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    r"|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2}"
    r"|192\.168(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2})(:[0-9]{1,5})?$"
)

RE_PAN = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{1,7}|[0-9]{4}[ -][0-9]{6}[ -][0-9]{4,5}|[0-9]{13,19})(?![0-9A-Za-z])"
)
RE_SSN_DASH = re.compile(r"(?<![0-9A-Za-z-])([0-9]{3})-([0-9]{2})-([0-9]{4})(?![0-9A-Za-z-])")
RE_SSN_SPACE = re.compile(r"(?<![0-9A-Za-z])([0-9]{3}) ([0-9]{2}) ([0-9]{4})(?![0-9A-Za-z])")
RE_SSN_CTX = re.compile(r"(?:ssn|social[ \t]+security|tax[ \t]*id|\btin\b|社会安全号)", re.IGNORECASE)
RE_CN_ID = re.compile(r"(?<![0-9A-Za-z])([1-8][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx])(?![0-9A-Za-z])")
RE_IBAN = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)(?![A-Za-z0-9])")
RE_JWT = re.compile(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,512})\.(eyJ[A-Za-z0-9_-]{8,8192})\.([A-Za-z0-9_-]{16,1024})(?![A-Za-z0-9_-])")
RE_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6})(?![A-Za-z0-9._%+-])")
RE_PHONE_INTL = re.compile(r"(?<![0-9A-Za-z+])\+[1-9][0-9]{0,2}[ .-]\(?[0-9]{2,4}\)?[ .-][0-9]{3,4}[ .-][0-9]{3,4}(?![0-9A-Za-z])")
RE_PHONE_US_PAREN = re.compile(r"(?<![0-9A-Za-z])\([2-9][0-9]{2}\)[ .-]?[2-9][0-9]{2}[ .-][0-9]{4}(?![0-9A-Za-z])")
RE_PHONE_CTX_BARE = re.compile(r"(?<![0-9A-Za-z-])(?:1[3-9][0-9]{9}|[2-9][0-9]{2}-[2-9][0-9]{2}-[0-9]{4})(?![0-9A-Za-z-])")
RE_PHONE_CTX = re.compile(r"(?:tel|phone|mobile|cell|call|fax|contact|电话|手机|联系)", re.IGNORECASE)
RE_PRIVATE_IP = re.compile(
    r"(?<![0-9A-Za-z.])(10(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    r"|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2}"
    r"|192\.168(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2})(?![0-9A-Za-z.])"
)
RE_LOCAL_PATH = re.compile(
    r"(?<![A-Za-z0-9_])(?:(\/(?:Users|home)\/)([A-Za-z0-9._-]{1,48})(\/)?|([A-Za-z]:\\Users\\)([A-Za-z0-9._-]{1,48})(\\)?)"
)


def _split_unit_text_into_chunks(raw_text: str) -> list[tuple[str, int]]:
    text = str(raw_text or "")
    total = len(text)
    if total == 0:
        return []
    if total <= MAX_UNIT_CHUNK_CP:
        return [(text, 0)]
    chunks: list[tuple[str, int]] = []
    start = 0
    while start < total and len(chunks) < MAX_CHUNKS_PER_UNIT:
        end = min(total, start + MAX_UNIT_CHUNK_CP)
        if end < total:
            search_start = max(start + 1, end - 512)
            tail = text[search_start:end]
            last_ws = -1
            for i, ch in enumerate(tail):
                if ch in _JS_WS_SET:
                    last_ws = i
            if last_ws >= 0:
                end = search_start + last_ws + 1
        piece = text[start:end]
        if piece:
            chunks.append((piece, start))
        if end <= start:
            break
        start = end
    return chunks


def luhn_check(digits: str) -> bool:
    if not re.fullmatch(r"[0-9]{13,19}", digits):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    alt = False
    for i in range(len(digits) - 1, -1, -1):
        n = ord(digits[i]) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _card_brand(digits: str) -> str | None:
    length = len(digits)
    if digits.startswith("4") and length in (13, 16, 19):
        return "visa"
    p2 = int(digits[:2])
    p3 = int(digits[:3])
    p4 = int(digits[:4])
    if ((51 <= p2 <= 55) or (2221 <= p4 <= 2720)) and length == 16:
        return "mastercard"
    if p2 in (34, 37) and length == 15:
        return "amex"
    if ((300 <= p3 <= 305) or p2 in (36, 38, 39)) and length == 14:
        return "diners"
    if (p4 == 6011 or p2 == 65 or (644 <= p3 <= 649)) and length in (16, 19):
        return "discover"
    if 3528 <= p4 <= 3589 and length == 16:
        return "jcb"
    if p2 == 62 and 16 <= length <= 19:
        return "unionpay"
    return None


def verify_iban_mod97(raw: str) -> str | None:
    compact = str(raw or "").replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}", compact):
        return None
    cc = compact[:2]
    expected_len = IBAN_LENGTHS.get(cc)
    if not expected_len or len(compact) != expected_len:
        return None
    rearranged = compact[4:] + compact[:4]
    rem = 0
    for ch in rearranged:
        code = ord(ch)
        if 48 <= code <= 57:
            rem = (rem * 10 + (code - 48)) % 97
        elif 65 <= code <= 90:
            val = code - 55
            rem = (rem * 10 + (val // 10)) % 97
            rem = (rem * 10 + (val % 10)) % 97
        else:
            return None
    return compact if rem == 1 else None


def verify_cn_resident_id(raw: str) -> bool:
    cid = str(raw or "").upper()
    if not re.fullmatch(r"[1-8][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9X]", cid):
        return False
    year = int(cid[6:10])
    month = int(cid[10:12])
    day = int(cid[12:14])
    is_leap = (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)
    days_in_month = (31, 29 if is_leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    if day > days_in_month[month - 1]:
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_map = "10X98765432"
    total = sum((ord(cid[i]) - 48) * weights[i] for i in range(17))
    return check_map[total % 11] == cid[17]


def _is_valid_jwt_header(b64_part: str) -> bool:
    if not b64_part or len(b64_part) % 4 == 1:
        return False
    try:
        s = b64_part.replace("-", "+").replace("_", "/")
        pad = (4 - (len(s) % 4)) % 4
        if pad:
            s += "=" * pad
        obj = json.loads(base64.b64decode(s).decode("utf-8"))
        return isinstance(obj, dict) and (isinstance(obj.get("alg"), str) or isinstance(obj.get("typ"), str))
    except Exception:
        return False


def _is_us_ssn_valid(area_s: str, group_s: str, serial_s: str) -> bool:
    area, group, serial = int(area_s), int(group_s), int(serial_s)
    if area in (0, 666) or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    if area == 78 and group == 5 and serial == 1120:
        return False
    return True


def _looks_like_b64_key_chunk(tok: str) -> bool:
    if len(tok) >= 24:
        return True
    if len(tok) < 8:
        return False
    if re.search(r"[0-9+/=]", tok):
        return True
    return bool(re.search(r"[A-Z]", tok[1:]) and re.search(r"[a-z]", tok))


def _find_pem_block_end(src: str, hdr_end: int) -> int:
    next_begin = src.find("-----BEGIN ", hdr_end)
    limit = min(len(src), hdr_end + 16384, next_begin if next_begin != -1 else len(src))
    tail = src[hdr_end:limit]
    end_m = RE_PEM_END.search(tail)
    if end_m:
        return hdr_end + end_m.end()
    pos = hdr_end
    while pos < limit:
        ws_end = pos
        while ws_end < limit and src[ws_end] in _JS_WS_SET:
            ws_end += 1
        if ws_end == pos and pos != hdr_end:
            break
        rem = src[ws_end:limit]
        arm = RE_PEM_ARMOR_HDR.match(rem)
        if arm:
            pos = ws_end + arm.end()
            continue
        b64 = RE_B64_CHUNK.match(rem)
        if b64 and _looks_like_b64_key_chunk(b64.group(0)):
            pos = ws_end + b64.end()
            continue
        if len(rem) >= 5 and rem[0] == "=" and re.match(r"^[A-Za-z0-9+/]{4}(?![A-Za-z0-9+/=])", rem[1:6]):
            pos = ws_end + 5
            continue
        break
    return pos


def _mask_host_port(host_port: str) -> str:
    ipm = RE_PRIVATE_IP_HOST.match(host_port)
    if not ipm:
        return host_port
    parts = ipm.group(1).split(".")
    return f"{parts[0]}.*.*.{parts[3]}{ipm.group(2) or ''}"


def _collect_matches_in_text(src: str) -> list[dict[str, Any]]:
    if not src:
        return []
    spans: list[dict[str, Any]] = []

    def push_match(start: int, end: int, rule_id: str, kind: str, severity: str, masked: str) -> None:
        spans.append(
            {
                "start": start,
                "end": end,
                "ruleId": rule_id,
                "kind": kind,
                "severity": severity,
                "masked": masked,
            }
        )

    # SOPHON-PII-001
    next_pem = 0
    for m in RE_PEM_BEGIN.finditer(src):
        if m.start() < next_pem:
            continue
        end = _find_pem_block_end(src, m.end())
        push_match(m.start(), end, "SOPHON-PII-001", "pem_private_key", "high", "-----BEGIN [REDACTED PRIVATE KEY]-----")
        next_pem = end
    for m in RE_AWS.finditer(src):
        v = m.group(0)
        push_match(m.start(), m.end(), "SOPHON-PII-001", "aws_access_key", "high", f"{v[:4]}************{v[-4:]}")
    for m in RE_GH.finditer(src):
        v = m.group(0)
        pref = "github_pat" if v.startswith("github_pat_") else v[:3]
        push_match(m.start(), m.end(), "SOPHON-PII-001", "github_token", "high", f"{pref}_****{v[-4:]}")
    for m in RE_ANTHROPIC.finditer(src):
        v = m.group(0)
        push_match(m.start(), m.end(), "SOPHON-PII-001", "anthropic_api_key", "high", f"sk-ant-****{v[-4:]}")
    for m in RE_OPENAI.finditer(src):
        v = m.group(0)
        if v.startswith("sk-ant-"):
            continue
        body = v[3:]
        if not re.search(r"[A-Za-z]", body) or not re.search(r"[0-9]", body):
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-001", "openai_api_key", "high", f"sk-****{v[-4:]}")
    for m in RE_STRIPE.finditer(src):
        v = m.group(0)
        push_match(m.start(), m.end(), "SOPHON-PII-001", "stripe_live_key", "high", f"{v[:7]}_****{v[-4:]}")
    for m in RE_SLACK.finditer(src):
        v = m.group(0)
        pref = v[:9] if v.startswith("xoxe.") else v[:4]
        push_match(m.start(), m.end(), "SOPHON-PII-001", "slack_token", "high", f"{pref}-****{v[-4:]}")
    for m in RE_GOOGLE_KEY.finditer(src):
        v = m.group(0)
        push_match(m.start(), m.end(), "SOPHON-PII-001", "google_api_key", "high", f"AIza****{v[-4:]}")

    # Generic RFC 3986 credentialed URI parser
    next_uri = 0
    def _is_likely_single_token_userinfo(u: str) -> bool:
        if not (8 <= len(u) <= 128):
            return False
        low = u.lower()
        if low in PLACEHOLDER_PASSWORDS or "example" in low or re.fullmatch(r"[*xX]+", u):
            return False
        return (
            any("0" <= c <= "9" for c in u)
            or (any("A" <= c <= "Z" for c in u) and any("a" <= c <= "z" for c in u))
            or any(c in "_~+=-" for c in u)
            or len(u) >= 16
        )

    for m in RE_URI_SCHEME.finditer(src):
        if m.start() < next_uri:
            continue
        scheme = (m.group(1) or m.group(2)).lower()
        auth_start = m.end()
        scan_limit = min(len(src), auth_start + 512)
        auth_end = auth_start
        while auth_end < scan_limit:
            ch = src[auth_end]
            if ch in _JS_WS_SET or ch in "/?#\"'<>\\":
                break
            auth_end += 1
        if auth_end <= auth_start:
            continue
        authority = src[auth_start:auth_end]
        at_idx = authority.rfind("@")
        if at_idx <= 0:
            continue
        host_tail = authority[at_idx + 1 :]
        hm = RE_HOST_PORT_PREFIX.match(host_tail)
        if not hm:
            continue
        host_only = hm.group(1)
        if not (2 <= len(host_only) <= 128):
            continue
        host_port = hm.group(0)
        span_end = auth_start + at_idx + 1 + len(host_port)
        userinfo = authority[:at_idx]
        colon_idx = userinfo.find(":")
        if colon_idx < 0:
            if not _is_likely_single_token_userinfo(userinfo):
                continue
            safe_host = _mask_host_port(host_port)
            push_match(m.start(), span_end, "SOPHON-PII-001", "credentialed_uri", "high", f"{scheme}://****@{safe_host}")
            next_uri = span_end
            continue
        user = userinfo[:colon_idx]
        pwd = userinfo[colon_idx + 1 :]
        if not (len(user) <= 128 and 2 <= len(pwd) <= 128):
            continue
        low_pwd = pwd.lower()
        if low_pwd in PLACEHOLDER_PASSWORDS or "example" in low_pwd or re.fullmatch(r"[*xX]+", pwd):
            continue
        safe_host = _mask_host_port(host_port)
        push_match(m.start(), span_end, "SOPHON-PII-001", "credentialed_uri", "high", f"{scheme}://***:****@{safe_host}")
        next_uri = span_end

    next_rel = 0
    for m in RE_PROTO_REL_OR_UNC.finditer(src):
        if m.start() < next_rel:
            continue
        prefix = m.group(1)
        auth_start = m.end()
        scan_limit = min(len(src), auth_start + 512)
        auth_end = auth_start
        while auth_end < scan_limit:
            ch = src[auth_end]
            if ch in _JS_WS_SET or ch in "/?#\"'<>\\":
                break
            auth_end += 1
        if auth_end <= auth_start:
            continue
        authority = src[auth_start:auth_end]
        at_idx = authority.rfind("@")
        if at_idx <= 0:
            continue
        host_tail = authority[at_idx + 1 :]
        hm = RE_HOST_PORT_PREFIX.match(host_tail)
        if not hm:
            continue
        host_only = hm.group(1)
        if not (2 <= len(host_only) <= 128):
            continue
        host_port = hm.group(0)
        span_end = auth_start + at_idx + 1 + len(host_port)
        userinfo = authority[:at_idx]
        colon_idx = userinfo.find(":")
        masked_prefix = "UNC://" if prefix == "\\\\" else "//"
        if colon_idx < 0:
            if not _is_likely_single_token_userinfo(userinfo):
                continue
            safe_host = _mask_host_port(host_port)
            push_match(m.start(), span_end, "SOPHON-PII-001", "credentialed_uri", "high", f"{masked_prefix}****@{safe_host}")
            next_rel = span_end
            continue
        user = userinfo[:colon_idx]
        pwd = userinfo[colon_idx + 1 :]
        if not (len(user) <= 128 and 2 <= len(pwd) <= 128):
            continue
        low_pwd = pwd.lower()
        if low_pwd in PLACEHOLDER_PASSWORDS or "example" in low_pwd or re.fullmatch(r"[*xX]+", pwd):
            continue
        safe_host = _mask_host_port(host_port)
        push_match(m.start(), span_end, "SOPHON-PII-001", "credentialed_uri", "high", f"{masked_prefix}***:****@{safe_host}")
        next_rel = span_end

    # SOPHON-PII-002
    for m in RE_PAN.finditer(src):
        raw = m.group(0)
        if " " in raw and "-" in raw:
            continue
        digits = raw.replace(" ", "").replace("-", "")
        brand = _card_brand(digits)
        if not brand or not luhn_check(digits):
            continue
        masked = f"{digits[:4]}-******-{digits[-4:]}" if len(digits) <= 15 else f"{digits[:4]}-****-****-{digits[-4:]}"
        push_match(m.start(), m.end(), "SOPHON-PII-002", f"payment_card_{brand}", "high", masked)

    # SOPHON-PII-003
    for m in RE_SSN_DASH.finditer(src):
        if not _is_us_ssn_valid(m.group(1), m.group(2), m.group(3)):
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-003", "us_ssn", "high", f"***-**-{m.group(3)}")
    for m in RE_SSN_SPACE.finditer(src):
        prefix = src[max(0, m.start() - 32) : m.start()]
        if not RE_SSN_CTX.search(prefix):
            continue
        if not _is_us_ssn_valid(m.group(1), m.group(2), m.group(3)):
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-003", "us_ssn", "high", f"***-**-{m.group(3)}")
    for m in RE_CN_ID.finditer(src):
        cid = m.group(1).upper()
        if not verify_cn_resident_id(cid):
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-003", "cn_resident_id", "high", f"{cid[:3]}***********{cid[-4:]}")

    # SOPHON-PII-004
    for m in RE_IBAN.finditer(src):
        compact = verify_iban_mod97(m.group(1))
        if not compact:
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-004", "bank_iban", "high", f"{compact[:2]}** **** **** {compact[-4:]}")

    # SOPHON-PII-005
    for m in RE_JWT.finditer(src):
        if not _is_valid_jwt_header(m.group(1)):
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-005", "jwt_token", "medium", f"eyJ...<redacted-jwt>...{m.group(3)[-4:]}")

    # SOPHON-PII-006
    for m in RE_EMAIL.finditer(src):
        local = m.group(1)
        domain = m.group(2).lower()
        tld = domain.rsplit(".", 1)[-1]
        if not re.fullmatch(r"[a-z]{2,16}", tld) or tld in NON_EMAIL_TLDS:
            continue
        if (
            domain in EXAMPLE_EMAIL_DOMAINS
            or domain.endswith(".example")
            or domain.endswith(".invalid")
            or domain.endswith(".test")
            or domain.endswith(".localhost")
        ):
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-006", "email_address", "medium", f"{local[0]}***@{domain}")

    # SOPHON-PII-007
    for m in RE_PHONE_INTL.finditer(src):
        digits = re.sub(r"[^0-9]", "", m.group(0))
        if not (10 <= len(digits) <= 15):
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-007", "phone_number", "medium", f"***-***-{digits[-4:]}")
    for m in RE_PHONE_US_PAREN.finditer(src):
        digits = re.sub(r"[^0-9]", "", m.group(0))
        if len(digits) != 10:
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-007", "phone_number", "medium", f"***-***-{digits[-4:]}")
    for m in RE_PHONE_CTX_BARE.finditer(src):
        prefix = src[max(0, m.start() - 24) : m.start()]
        if not RE_PHONE_CTX.search(prefix):
            continue
        digits = re.sub(r"[^0-9]", "", m.group(0))
        if not (10 <= len(digits) <= 11):
            continue
        push_match(m.start(), m.end(), "SOPHON-PII-007", "phone_number", "medium", f"***-***-{digits[-4:]}")

    # SOPHON-PII-008
    for m in RE_PRIVATE_IP.finditer(src):
        parts = m.group(1).split(".")
        push_match(m.start(), m.end(), "SOPHON-PII-008", "private_ipv4", "low", f"{parts[0]}.*.*.{parts[3]}")
    for m in RE_LOCAL_PATH.finditer(src):
        is_unix = bool(m.group(1))
        prefix = m.group(1) if is_unix else m.group(4)
        user = m.group(2) if is_unix else m.group(5)
        trail = (m.group(3) or "") if is_unix else (m.group(6) or "")
        if not user or user.lower() in PLACEHOLDER_PATH_USERS:
            continue
        masked = f"{prefix}***{trail}"
        push_match(m.start(), m.end(), "SOPHON-PII-008", "local_user_path", "low", masked)

    # O(N) deterministic overlap resolution via occupied bitmap
    spans.sort(key=lambda sp: (SEVERITY_PRIORITY[sp["severity"]], -(sp["end"] - sp["start"]), sp["start"], sp["ruleId"]))
    occupied = bytearray(len(src))
    accepted: list[dict[str, Any]] = []
    for sp in spans:
        s_i, e_i = sp["start"], sp["end"]
        if any(occupied[s_i:e_i]):
            continue
        occupied[s_i:e_i] = b"\x01" * (e_i - s_i)
        accepted.append(sp)
    accepted.sort(key=lambda sp: sp["start"])
    return accepted


def _redact_inline_secrets(raw_text: str) -> str:
    src = str(raw_text or "")
    if not src:
        return ""
    accepted = _collect_matches_in_text(src)
    if not accepted:
        return src
    out: list[str] = []
    cursor = 0
    for sp in accepted:
        if sp["start"] > cursor:
            out.append(src[cursor : sp["start"]])
        out.append(sp["masked"])
        cursor = sp["end"]
    if cursor < len(src):
        out.append(src[cursor:])
    return "".join(out)


def collect_pii_spans_for_prepare(raw_text: str) -> list[dict[str, Any]]:
    src = str(raw_text or "")
    if not src:
        return []
    return [
        {
            "start": sp["start"],
            "end": sp["end"],
            "rule_id": sp["ruleId"],
            "kind": sp["kind"],
            "severity": sp["severity"],
            "masked_preview": sp["masked"],
        }
        for sp in _collect_matches_in_text(src)
    ]


def mask_visible_text_pii_for_prepare(
    raw_text: str,
    counter_state: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    if counter_state is None:
        counter_state = {"count": 0}
    src = str(raw_text or "")
    if not src:
        return "", []
    accepted = _collect_matches_in_text(src)
    if not accepted:
        return src, []
    out: list[str] = []
    masked_spans: list[dict[str, Any]] = []
    cursor = 0
    for sp in accepted:
        if sp["start"] > cursor:
            out.append(src[cursor : sp["start"]])
        counter_state["count"] += 1
        placeholder = f"[REDACTED:{sp['ruleId']}#{counter_state['count']}]"
        out.append(placeholder)
        masked_spans.append(
            {
                "rule_id": sp["ruleId"],
                "kind": sp["kind"],
                "severity": sp["severity"],
                "placeholder": placeholder,
                "masked_preview": sp["masked"],
            }
        )
        cursor = sp["end"]
    if cursor < len(src):
        out.append(src[cursor:])
    result = "".join(out)
    # Mandatory second-pass zero-echo check
    residual = _collect_matches_in_text(result)
    if residual:
        out2: list[str] = []
        cur2 = 0
        for sp in residual:
            if sp["start"] > cur2:
                out2.append(result[cur2 : sp["start"]])
            counter_state["count"] += 1
            placeholder = f"[REDACTED:{sp['ruleId']}#{counter_state['count']}]"
            out2.append(placeholder)
            masked_spans.append(
                {
                    "rule_id": sp["ruleId"],
                    "kind": sp["kind"],
                    "severity": sp["severity"],
                    "placeholder": placeholder,
                    "masked_preview": sp["masked"],
                }
            )
            cur2 = sp["end"]
        if cur2 < len(result):
            out2.append(result[cur2:])
        result = "".join(out2)
    return result, masked_spans


def _redact_summary_tag_preview(raw_tag: str) -> str:
    src = str(raw_tag or "")
    if not src:
        return ""
    accepted = _collect_matches_in_text(src)
    # Prevent shrink-replacements beyond char 200 from pulling bisected tails near the 4096 cap into the 200-char summary
    preview_end = min(200, len(src))
    for sp in accepted:
        if sp["start"] < 200 and sp["end"] > preview_end:
            preview_end = sp["end"]
    bounded = src[:preview_end]
    out: list[str] = []
    cursor = 0
    for sp in accepted:
        if sp["end"] > preview_end:
            continue
        if sp["start"] > cursor:
            out.append(bounded[cursor : sp["start"]])
        out.append(sp["masked"])
        cursor = sp["end"]
    if cursor < len(bounded):
        out.append(bounded[cursor:])
    return "".join(out)


def _build_globally_redacted_findings(
    unit: dict[str, Any], include_hidden: bool, max_to_emit: int, strip_invisible: bool = True
) -> list[dict[str, Any]]:
    unit_text = _RE_PII_EXTRA_SPLITTERS.sub("", str(unit["text"])) if (strip_invisible and unit.get("text")) else unit["text"]
    chunks = _split_unit_text_into_chunks(unit_text)
    out: list[dict[str, Any]] = []
    for src, cp_offset in chunks:
        if len(out) >= max_to_emit:
            break
        accepted = _collect_matches_in_text(src)
        if not accepted:
            continue

        parts: list[str] = []
        mapped_ranges: list[tuple[int, int]] = []
        cursor = 0
        red_len = 0
        for sp in accepted:
            if sp["start"] > cursor:
                seg = src[cursor : sp["start"]]
                parts.append(seg)
                red_len += len(seg)
            r_start = red_len
            parts.append(sp["masked"])
            red_len += len(sp["masked"])
            mapped_ranges.append((r_start, red_len))
            cursor = sp["end"]
        if cursor < len(src):
            parts.append(src[cursor:])
        redacted_text = "".join(parts)

        for idx, sp in enumerate(accepted):
            if len(out) >= max_to_emit:
                break
            if unit["hiddenLayer"] and not include_hidden:
                context_snippet = HIDDEN_CONTEXT_REDACTED
            else:
                r_start, r_end = mapped_ranges[idx]
                w_start = max(0, r_start - 36)
                w_end = min(len(redacted_text), r_end + 36)
                raw_win = _js_collapse_ws(redacted_text[w_start:w_end])
                prefix = "..." if w_start > 0 else ""
                suffix = "..." if w_end < len(redacted_text) else ""
                context_snippet = _slice_cp(f"{prefix}{raw_win}{suffix}", 140)
            out.append(
                {
                    "rule_id": sp["ruleId"],
                    "kind": sp["kind"],
                    "severity": sp["severity"],
                    "layer": unit["layer"],
                    "hidden_layer": bool(unit["hiddenLayer"]),
                    "anchor": unit["anchor"],
                    "masked_preview": sp["masked"],
                    "context_snippet": context_snippet,
                    "_spanStart": cp_offset + sp["start"],
                }
            )
    return out


def _is_ignored_tag_splitter(cp: int) -> bool:
    return (
        cp in (0x00AD, 0x034F, 0x180E, 0xFEFF)
        or (0x200B <= cp <= 0x200F)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x206F)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0100 <= cp <= 0xE01EF)
    )


_TAG_TOKEN_SEPS = frozenset(" \t\n\r,;|\"'<>()[]{}?!&")
_RE_TAG_IDENT_CHAR = re.compile(r"[A-Za-z0-9._:@/-]")


def _is_tag_token_sep(ch: str) -> bool:
    return bool(ch) and ch in _TAG_TOKEN_SEPS


def _trim_truncated_tag_tail(out: str) -> str:
    floor = max(0, len(out) - 512)
    for i in range(len(out) - 1, floor - 1, -1):
        if out[i] in _TAG_TOKEN_SEPS:
            if i > 0:
                return out[:i]
            break
    for i in range(len(out) - 1, floor - 1, -1):
        if not _RE_TAG_IDENT_CHAR.match(out[i]):
            if i > 0:
                return out[:i]
            break
    return out[:4096]


def _decode_unicode_tag_payloads(raw_text: str) -> str:
    s = str(raw_text or "")
    if not s:
        return ""
    out: list[str] = []
    in_tag = False
    hit_hard_cap_mid_token = False
    for ch in s:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            dec_ch = chr(cp - 0xE0000)
            if len(out) >= 4096:
                if _is_tag_token_sep(dec_ch) or (out and _is_tag_token_sep(out[-1])):
                    break
                if len(out) >= 4352:
                    hit_hard_cap_mid_token = True
                    break
            if not in_tag and out and out[-1] != " ":
                out.append(" ")
            out.append(dec_ch)
            in_tag = True
        elif cp in (0xE0001, 0xE007F):
            if len(out) >= 4096:
                break
            if in_tag and out and out[-1] != " ":
                out.append(" ")
            in_tag = False
        elif _is_ignored_tag_splitter(cp):
            continue
        else:
            if len(out) >= 4096:
                break
            in_tag = False
    joined = "".join(out)
    if hit_hard_cap_mid_token:
        joined = _trim_truncated_tag_tail(joined)
    return joined.strip()


_XML_TAG_BLOCK_BREAKS = frozenset(
    {
        "p",
        "tr",
        "tc",
        "row",
        "si",
        "property",
        "comment",
        "threadedcomment",
        "slide",
        "txbody",
        "body",
        "worksheet",
        "relationship",
        "definedname",
        "li",
    }
)


def _extract_xml_unicode_tag_payload(raw_xml: str, clean_xml: str) -> str:
    if not raw_xml and not clean_xml:
        return ""
    chunks: list[str] = []
    src_clean = clean_xml or raw_xml
    if src_clean:

        def on_open(_local: str, attrs: dict[str, str], _sc: bool) -> None:
            for av in attrs.values():
                if av:
                    chunks.append("\n")
                    chunks.append(av)
                    chunks.append("\n")

        def on_text(raw: str) -> None:
            chunks.append(decode_xml_entities(raw) if "&" in raw else raw)

        def on_close(local: str) -> None:
            if local.lower() in _XML_TAG_BLOCK_BREAKS:
                chunks.append("\n")

        scan_xml_linear(src_clean, on_open=on_open, on_text=on_text, on_close=on_close)

    if raw_xml and "<!--" in raw_xml:
        idx = 0
        n_raw = len(raw_xml)
        while idx < n_raw:
            start = raw_xml.find("<!--", idx)
            if start == -1:
                break
            end = raw_xml.find("-->", start + 4)
            body = raw_xml[start + 4 :] if end == -1 else raw_xml[start + 4 : end]
            chunks.append("\n")
            chunks.append(decode_xml_entities(body) if "&" in body else body)
            chunks.append("\n")
            if end == -1:
                break
            idx = end + 3
    return _decode_unicode_tag_payloads("".join(chunks))


def _decode_pdf_utf8_tag_bytes(latin1_str: str) -> str:
    s = str(latin1_str or "")
    n = len(s)
    if n < 4:
        return ""
    out: list[str] = []
    in_tag = False
    hit_hard_cap_mid_token = False
    i = 0
    while i < n:
        b0 = ord(s[i])
        if b0 == 0xF3 and i + 3 < n and ord(s[i + 1]) == 0xA0:
            b2 = ord(s[i + 2])
            b3 = ord(s[i + 3])
            if b2 in (0x80, 0x81) and 0x80 <= b3 <= 0xBF:
                cp = 0xE0000 + ((b2 - 0x80) << 6) + (b3 - 0x80)
                if 0xE0020 <= cp <= 0xE007E:
                    dec_ch = chr(cp - 0xE0000)
                    if len(out) >= 4096:
                        if _is_tag_token_sep(dec_ch) or (out and _is_tag_token_sep(out[-1])):
                            break
                        if len(out) >= 4352:
                            hit_hard_cap_mid_token = True
                            break
                    if not in_tag and out and out[-1] != " ":
                        out.append(" ")
                    out.append(dec_ch)
                    in_tag = True
                elif cp in (0xE0001, 0xE007F):
                    if len(out) >= 4096:
                        break
                    if in_tag and out and out[-1] != " ":
                        out.append(" ")
                    in_tag = False
                i += 4
                continue
            if 0x84 <= b2 <= 0x87 and 0x80 <= b3 <= 0xBF:
                i += 4
                continue
        if i + 2 < n:
            b1 = ord(s[i + 1])
            b2 = ord(s[i + 2])
            if (
                (b0 == 0xE2 and b1 == 0x80 and ((0x8B <= b2 <= 0x8F) or (0xAA <= b2 <= 0xAE)))
                or (b0 == 0xE2 and b1 == 0x81 and (0xA0 <= b2 <= 0xAF))
                or (b0 == 0xEF and b1 == 0xBB and b2 == 0xBF)
                or (b0 == 0xEF and b1 == 0xB8 and (0x80 <= b2 <= 0x8F))
                or (b0 == 0xE1 and b1 == 0xA0 and b2 == 0x8E)
            ):
                i += 3
                continue
        if i + 1 < n:
            b1 = ord(s[i + 1])
            if (b0 == 0xC2 and b1 == 0xAD) or (b0 == 0xCD and b1 == 0x8F):
                i += 2
                continue
        if len(out) >= 4096:
            break
        in_tag = False
        i += 1
    joined = "".join(out)
    if hit_hard_cap_mid_token:
        joined = _trim_truncated_tag_tail(joined)
    return joined.strip()


def _decode_pdf_hex_bytes_to_tag_payload(raw_bytes: bytes) -> str:
    if not raw_bytes or len(raw_bytes) < 4:
        return ""
    is_le = len(raw_bytes) >= 2 and raw_bytes[0] == 0xFF and raw_bytes[1] == 0xFE
    start_off = 2 if (len(raw_bytes) >= 2 and ((raw_bytes[0] == 0xFE and raw_bytes[1] == 0xFF) or is_le)) else 0
    u16_out: list[str] = []
    in_tag = False
    hit_hard_cap_mid_token = False
    i = start_off
    nb = len(raw_bytes)
    while i + 1 < nb:
        unit = (raw_bytes[i] | (raw_bytes[i + 1] << 8)) if is_le else ((raw_bytes[i] << 8) | raw_bytes[i + 1])
        if unit == 0xDB40 and i + 3 < nb:
            low = (raw_bytes[i + 2] | (raw_bytes[i + 3] << 8)) if is_le else ((raw_bytes[i + 2] << 8) | raw_bytes[i + 3])
            if 0xDC00 <= low <= 0xDC7F:
                cp = 0xE0000 + (low - 0xDC00)
                if 0xE0020 <= cp <= 0xE007E:
                    dec_ch = chr(cp - 0xE0000)
                    if len(u16_out) >= 4096:
                        if _is_tag_token_sep(dec_ch) or (u16_out and _is_tag_token_sep(u16_out[-1])):
                            break
                        if len(u16_out) >= 4352:
                            hit_hard_cap_mid_token = True
                            break
                    if not in_tag and u16_out and u16_out[-1] != " ":
                        u16_out.append(" ")
                    u16_out.append(dec_ch)
                    in_tag = True
                elif cp in (0xE0001, 0xE007F):
                    if len(u16_out) >= 4096:
                        break
                    if in_tag and u16_out and u16_out[-1] != " ":
                        u16_out.append(" ")
                    in_tag = False
                i += 4
                continue
            if 0xDD00 <= low <= 0xDEEF:
                i += 4
                continue
        if _is_ignored_tag_splitter(unit):
            i += 2
            continue
        if len(u16_out) >= 4096:
            break
        in_tag = False
        i += 2
    joined_u16 = "".join(u16_out)
    if hit_hard_cap_mid_token:
        joined_u16 = _trim_truncated_tag_tail(joined_u16)
    trimmed_u16 = joined_u16.strip()
    if trimmed_u16:
        return trimmed_u16
    return _decode_pdf_utf8_tag_bytes(raw_bytes.decode("latin-1"))


def _extract_pdf_hex_tag_payloads(latin1_str: str) -> list[str]:
    s = str(latin1_str or "")
    n = len(s)
    results: list[str] = []
    i = 0
    while i < n and len(results) < 256:
        lt = s.find("<", i)
        if lt == -1:
            break
        if lt + 1 < n and s[lt + 1] == "<":
            i = lt + 2
            continue
        gt = s.find(">", lt + 1)
        if gt == -1:
            break
        span_len = gt - lt - 1
        i = gt + 1
        if span_len < 8 or span_len > 65536:
            continue
        hex_chars: list[str] = []
        valid_hex = True
        for ch in s[lt + 1 : gt]:
            c = ord(ch)
            if (48 <= c <= 57) or (65 <= c <= 70) or (97 <= c <= 102):
                hex_chars.append(ch)
            elif c in (32, 9, 10, 13, 12, 0):
                continue
            else:
                valid_hex = False
                break
        if not valid_hex or len(hex_chars) < 8:
            continue
        hex_str = "".join(hex_chars)
        if len(hex_str) % 2 == 1:
            hex_str += "0"
        decoded = _decode_pdf_hex_bytes_to_tag_payload(bytes.fromhex(hex_str))
        if decoded:
            results.append(decoded)
    return results


def _extract_common_ooxml_hidden_units(
    part_map: dict[str, str],
    strip_invisible: bool,
    include_hidden: bool,
    units: list[dict[str, Any]],
) -> None:
    # 0. Hidden Unicode Tag payloads (U+E0020..U+E007E) decoded across ALL XML parts BEFORE invisible stripping
    for xp in sorted(part_map.keys()):
        if len(units) >= MAX_SCAN_UNITS:
            break
        raw_xml = part_map.get(xp)
        if not raw_xml:
            continue
        clean_xml = _get_clean_xml(part_map, xp)
        tag_payload = _extract_xml_unicode_tag_payload(raw_xml, clean_xml)
        if tag_payload and len(units) < MAX_SCAN_UNITS:
            units.append(
                {
                    "layer": "unicode_tag_payload",
                    "hiddenLayer": True,
                    "anchor": f"unicode-tag:{xp}",
                    "text": tag_payload,
                }
            )

    # 1. docProps/core.xml, app.xml, custom.xml (per-frame stack + property/@name scanning)
    for mp in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"):
        xml = _get_clean_xml(part_map, mp)
        if not xml:
            continue
        is_custom = mp == "docProps/custom.xml"
        frames: list[dict[str, Any]] = []
        cur_prop_name = ""
        prop_idx = 0

        def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal cur_prop_name, prop_idx
            if is_custom and local == "property":
                prop_idx += 1
                cur_prop_name = _sanitize_text(attrs.get("name", ""), strip_invisible)
                if cur_prop_name and len(units) < MAX_SCAN_UNITS:
                    prop_anchor = (
                        f"meta:{mp}#{_slice_cp(_redact_inline_secrets(cur_prop_name), 40)}"
                        if include_hidden
                        else f"meta:{mp}#property[{prop_idx}]"
                    )
                    units.append(
                        {
                            "layer": "metadata",
                            "hiddenLayer": True,
                            "anchor": f"{prop_anchor}/@name",
                            "text": cur_prop_name,
                        }
                    )
            if not self_closing:
                frames.append({"local": local, "chunks": []})

        def on_text(raw: str) -> None:
            if frames:
                frames[-1]["chunks"].append(decode_xml_entities(raw))

        def on_close(local: str) -> None:
            nonlocal cur_prop_name
            if frames:
                frame = frames.pop()
                parent_local = frames[-1]["local"] if frames else ""
                if frames and parent_local not in ("coreProperties", "Properties", "property"):
                    if frame["chunks"]:
                        frames[-1]["chunks"].append(" ")
                        frames[-1]["chunks"].extend(frame["chunks"])
                        frames[-1]["chunks"].append(" ")
                else:
                    txt = _sanitize_text(_js_collapse_ws("".join(frame["chunks"])), strip_invisible)
                    tag = frame["local"] or local
                    if txt and tag not in ("coreProperties", "Properties", "property") and len(units) < MAX_SCAN_UNITS:
                        if is_custom:
                            field_anchor = (
                                _slice_cp(_redact_inline_secrets(cur_prop_name), 40)
                                if (include_hidden and cur_prop_name)
                                else f"property[{prop_idx}]"
                            )
                        else:
                            field_anchor = _slice_cp(tag, 40)
                        units.append(
                            {
                                "layer": "metadata",
                                "hiddenLayer": True,
                                "anchor": f"meta:{mp}#{field_anchor}",
                                "text": txt,
                            }
                        )
            if is_custom and local == "property":
                cur_prop_name = ""

        scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)

    # 2. customXml/*.xml payloads (both XML attributes and element text)
    custom_xml_parts = sorted(p for p in part_map if re.match(r"^customXml/.*\.xml$", p, re.IGNORECASE))
    for cp in custom_xml_parts:
        if len(units) >= MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, cp)
        if not xml:
            continue
        texts: list[str] = []

        def on_cx_open(_local: str, attrs: dict[str, str], _self_closing: bool) -> None:
            for k, v in attrs.items():
                if k == "xmlns" or k.startswith("xmlns:"):
                    continue
                av = _sanitize_text(_js_collapse_ws(v), strip_invisible)
                if av:
                    texts.append(av)

        def on_cx_text(raw: str) -> None:
            t = _sanitize_text(_js_collapse_ws(decode_xml_entities(raw)), strip_invisible)
            if t:
                texts.append(t)

        scan_xml_linear(xml, on_open=on_cx_open, on_text=on_cx_text)
        if texts and len(units) < MAX_SCAN_UNITS:
            units.append({"layer": "custom_xml", "hiddenLayer": True, "anchor": f"customXml:{cp}", "text": " ".join(texts)})

    # 3. All *.rels parts: external hyperlink & mailto/credentialed Target attributes
    rel_parts = sorted(p for p in part_map if p.endswith(".rels"))
    for rp in rel_parts:
        if len(units) >= MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, rp)
        if not xml:
            continue
        rel_seq = 0

        def on_rel_open(local: str, attrs: dict[str, str], _self_closing: bool) -> None:
            nonlocal rel_seq
            if local != "Relationship":
                return
            target = _js_trim(_sanitize_text(attrs.get("Target") or attrs.get("target") or "", strip_invisible))
            if not target:
                return
            mode = (attrs.get("TargetMode") or attrs.get("targetMode") or "").lower()
            if mode == "external" or re.match(r"^(?:mailto:|file:|[A-Za-z][A-Za-z0-9+.-]{1,24}://)", target, re.IGNORECASE):
                rel_seq += 1
                rid = _sanitize_text(attrs.get("Id") or attrs.get("id") or str(rel_seq), strip_invisible)
                safe_rid = rid if re.fullmatch(r"[A-Za-z0-9_-]{1,24}", rid) else f"#{rel_seq}"
                if len(units) < MAX_SCAN_UNITS:
                    units.append(
                        {
                            "layer": "external_link",
                            "hiddenLayer": True,
                            "anchor": f"rels:{rp}#{safe_rid}",
                            "text": target,
                        }
                    )

        scan_xml_linear(xml, on_open=on_rel_open)


def _extract_docx_units(part_map: dict[str, str], strip_invisible: bool, include_hidden: bool) -> list[dict[str, Any]]:
    units: list[dict[str, Any]] = []
    doc = _parse_docx(part_map, strip_invisible=strip_invisible, include_hidden=False)
    for p in doc.get("paragraphs") or []:
        if len(units) >= MAX_SCAN_UNITS:
            break
        if p.get("text"):
            units.append({"layer": "visible", "hiddenLayer": False, "anchor": f"para:{p['para_index']}", "text": p["text"]})
    for tbl in doc.get("tables") or []:
        for r_idx, row in enumerate(tbl.get("rows") or []):
            for c_idx, raw_cell in enumerate(row or []):
                if len(units) >= MAX_SCAN_UNITS:
                    break
                cell = _js_trim(str(raw_cell or ""))
                if cell:
                    units.append(
                        {
                            "layer": "visible",
                            "hiddenLayer": False,
                            "anchor": f"tbl:{tbl['table_index']}[r{r_idx + 1}c{c_idx + 1}]",
                            "text": cell,
                        }
                    )

    word_xml_parts = sorted(
        p
        for p in part_map
        if p in ("word/document.xml", "word/footnotes.xml", "word/endnotes.xml")
        or re.fullmatch(r"word/(?:header|footer)[0-9]*\.xml", p)
    )
    seen_rev_authors: set[str] = set()

    for wp in word_xml_parts:
        xml = _get_clean_xml(part_map, wp)
        if not xml:
            continue
        is_main = wp == "word/document.xml"
        base_name = wp[len("word/") :]
        para_idx = -1
        para_stack: list[dict[str, Any]] = []
        del_depth = 0
        run_stack: list[dict[str, bool]] = []
        in_rpr = False
        in_t = False
        in_del_t = False
        in_instr_t = False

        def flush_frame(frame: dict[str, Any]) -> None:
            idx = max(frame["idx"], 0)
            if is_main:
                anchor_prefix = f"para:{idx}#txbx" if frame["isNested"] else f"para:{idx}"
            else:
                anchor_prefix = f"{base_name}:para:{idx}"

            if not is_main:
                v_txt = _sanitize_text(_js_collapse_ws("".join(frame["vis"])), strip_invisible)
                if v_txt and len(units) < MAX_SCAN_UNITS:
                    units.append({"layer": "visible", "hiddenLayer": False, "anchor": anchor_prefix, "text": v_txt})
            elif frame["hadNested"]:
                pre_vis = _sanitize_text(_js_collapse_ws("".join(frame["vis"])), strip_invisible)
                if pre_vis and len(units) < MAX_SCAN_UNITS:
                    units.append(
                        {"layer": "visible", "hiddenLayer": False, "anchor": f"{anchor_prefix}#before-txbx", "text": pre_vis}
                    )
                tail_vis = _sanitize_text(_js_collapse_ws("".join(frame["visAfterNested"])), strip_invisible)
                if tail_vis and len(units) < MAX_SCAN_UNITS:
                    units.append(
                        {"layer": "visible", "hiddenLayer": False, "anchor": f"{anchor_prefix}#after-txbx", "text": tail_vis}
                    )

            d_txt = _sanitize_text(_js_collapse_ws("".join(frame["del"])), strip_invisible)
            if d_txt and len(units) < MAX_SCAN_UNITS:
                units.append(
                    {"layer": "deleted_revision", "hiddenLayer": True, "anchor": f"{anchor_prefix}#del", "text": d_txt}
                )
            n_txt = _sanitize_text(_js_collapse_ws("".join(frame["van"])), strip_invisible)
            if n_txt and len(units) < MAX_SCAN_UNITS:
                units.append(
                    {"layer": "vanished_text", "hiddenLayer": True, "anchor": f"{anchor_prefix}#vanish", "text": n_txt}
                )
            f_txt = _sanitize_text(_js_collapse_ws(" ".join(frame["instr"])), strip_invisible)
            if f_txt and len(units) < MAX_SCAN_UNITS:
                units.append(
                    {"layer": "field_instruction", "hiddenLayer": True, "anchor": f"{anchor_prefix}#field", "text": f_txt}
                )

        def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal para_idx, del_depth, in_rpr, in_t, in_del_t, in_instr_t
            if local == "p" and not self_closing:
                para_idx += 1
                is_nested = len(para_stack) > 0
                if is_nested:
                    parent = para_stack[-1]
                    if parent["hadNested"] and parent["visAfterNested"] and parent["visAfterNested"][-1] != " ":
                        parent["visAfterNested"].append(" ")
                    if parent["van"] and parent["van"][-1] != " ":
                        parent["van"].append(" ")
                    parent["hadNested"] = True
                para_stack.append(
                    {
                        "idx": para_idx,
                        "isNested": is_nested,
                        "hadNested": False,
                        "vis": [],
                        "visAfterNested": [],
                        "del": [],
                        "van": [],
                        "instr": [],
                    }
                )
            elif local in ("del", "moveFrom", "ins", "moveTo"):
                auth = _js_trim(_sanitize_text(attrs.get("w:author") or attrs.get("author") or "", strip_invisible))
                if auth and auth not in seen_rev_authors and len(units) < MAX_SCAN_UNITS:
                    seen_rev_authors.add(auth)
                    units.append(
                        {
                            "layer": "metadata",
                            "hiddenLayer": True,
                            "anchor": f"meta:{base_name}#revision_author[{len(seen_rev_authors)}]",
                            "text": auth,
                        }
                    )
                if local in ("del", "moveFrom") and not self_closing:
                    del_depth += 1
            elif local == "fldSimple":
                instr = _js_trim(_sanitize_text(attrs.get("w:instr") or attrs.get("instr") or "", strip_invisible))
                if instr and para_stack:
                    para_stack[-1]["instr"].append(instr)
            elif local == "r" and not self_closing:
                run_stack.append({"vanished": False})
            elif run_stack and local == "rPr" and not self_closing:
                in_rpr = True
            elif in_rpr and local in ("vanish", "webHidden"):
                val = attrs.get("w:val") if "w:val" in attrs else attrs.get("val")
                if run_stack and _is_attr_truthy(val):
                    run_stack[-1]["vanished"] = True
            elif local == "t" and not self_closing:
                in_t = True
            elif local == "delText" and not self_closing:
                in_del_t = True
            elif local == "instrText" and not self_closing:
                in_instr_t = True
            elif local in ("tab", "br", "cr") and run_stack and para_stack:
                p = para_stack[-1]
                r = run_stack[-1]
                if del_depth > 0:
                    p["del"].append(" ")
                elif r["vanished"]:
                    p["van"].append(" ")
                elif not is_main:
                    p["vis"].append(" ")
                elif p["hadNested"]:
                    p["visAfterNested"].append(" ")
                else:
                    p["vis"].append(" ")

        def on_text(raw: str) -> None:
            if not (in_t or in_del_t or in_instr_t) or not para_stack:
                return
            p = para_stack[-1]
            dec = decode_xml_entities(raw)
            r = run_stack[-1] if run_stack else None
            is_van = (not in_instr_t) and (not in_del_t) and del_depth == 0 and bool(r and r["vanished"])
            if (not is_van) and p["van"] and p["van"][-1] != " ":
                p["van"].append(" ")
            if in_instr_t:
                p["instr"].append(dec)
            elif in_del_t or del_depth > 0:
                p["del"].append(dec)
            elif is_van:
                p["van"].append(dec)
            elif not is_main:
                p["vis"].append(dec)
            elif p["hadNested"]:
                p["visAfterNested"].append(dec)
            else:
                p["vis"].append(dec)

        def on_close(local: str) -> None:
            nonlocal del_depth, in_rpr, in_t, in_del_t, in_instr_t
            if local == "t":
                in_t = False
            elif local == "delText":
                in_del_t = False
            elif local == "instrText":
                in_instr_t = False
            elif local == "rPr":
                in_rpr = False
            elif local == "r" and run_stack:
                run_stack.pop()
            elif local in ("del", "moveFrom") and del_depth > 0:
                del_depth -= 1
                if del_depth == 0 and para_stack:
                    p = para_stack[-1]
                    if p["del"] and p["del"][-1] != " ":
                        p["del"].append(" ")
            elif local == "p" and para_stack:
                flush_frame(para_stack.pop())

        scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)

    comments_xml = _get_clean_xml(part_map, "word/comments.xml")
    if comments_xml:
        cur_id = ""
        cur_author = ""
        seq = 0
        c_chunks: list[str] = []
        in_text_tag = False

        def on_c_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal cur_id, cur_author, seq, c_chunks, in_text_tag
            if local == "comment" and not self_closing:
                seq += 1
                cur_id = _sanitize_text(attrs.get("w:id") or attrs.get("id") or "", strip_invisible)
                cur_author = _sanitize_text(attrs.get("w:author") or attrs.get("author") or "", strip_invisible)
                c_chunks = []
            elif local in ("t", "delText") and not self_closing:
                in_text_tag = True
            elif local in ("tab", "br", "cr"):
                c_chunks.append(" ")

        def on_c_text(raw: str) -> None:
            if in_text_tag:
                c_chunks.append(decode_xml_entities(raw))

        def on_c_close(local: str) -> None:
            nonlocal c_chunks, in_text_tag
            if local in ("t", "delText"):
                in_text_tag = False
            elif local in ("p", "del", "moveFrom"):
                c_chunks.append(" ")
            elif local == "comment":
                parts_c = [x for x in (cur_author, "".join(c_chunks)) if x]
                body = _sanitize_text(_js_collapse_ws(" ".join(parts_c)), strip_invisible)
                if body and len(units) < MAX_SCAN_UNITS:
                    if re.fullmatch(r"[0-9]{1,10}", cur_id):
                        safe_id = cur_id
                    elif include_hidden and cur_id:
                        safe_id = _slice_cp(_redact_inline_secrets(cur_id), 24)
                    else:
                        safe_id = f"#{seq}"
                    units.append({"layer": "comments", "hiddenLayer": True, "anchor": f"comment:{safe_id}", "text": body})
                c_chunks = []

        scan_xml_linear(comments_xml, on_open=on_c_open, on_text=on_c_text, on_close=on_c_close)

    _extract_common_ooxml_hidden_units(part_map, strip_invisible, include_hidden, units)
    return units


def _extract_xlsx_units(part_map: dict[str, str], strip_invisible: bool, include_hidden: bool) -> list[dict[str, Any]]:
    units: list[dict[str, Any]] = []
    wb = _parse_xlsx_for_verify(part_map, strip_invisible, True)
    for si, sheet in enumerate(wb["sheets"]):
        state = sheet["state"]
        layer = "very_hidden_sheet" if state == "veryHidden" else ("hidden_sheet" if state == "hidden" else "visible")
        hidden_layer = layer != "visible"
        anchor_sheet = (
            f"[hidden#{si + 1}]"
            if (hidden_layer and not include_hidden)
            else _slice_cp(_redact_inline_secrets(sheet["name"] or f"Sheet{si + 1}"), 48)
        )

        if sheet["name"] and len(units) < MAX_SCAN_UNITS:
            units.append(
                {
                    "layer": layer,
                    "hiddenLayer": hidden_layer,
                    "anchor": f"sheet:{anchor_sheet}#name",
                    "text": sheet["name"],
                }
            )

        for c in sheet["cells"]:
            if len(units) >= MAX_SCAN_UNITS:
                break
            parts: list[str] = []
            if c.get("value"):
                parts.append(c["value"])
            if c.get("formula"):
                parts.append(c["formula"])
            joined = _js_trim(" ".join(parts))
            if joined:
                units.append(
                    {
                        "layer": layer,
                        "hiddenLayer": hidden_layer,
                        "anchor": f"sheet:{anchor_sheet}!{c['ref']}",
                        "text": joined,
                    }
                )

    # Workbook <definedName> values & names
    wb_xml = _get_clean_xml(part_map, "xl/workbook.xml")
    if wb_xml:
        in_dn = False
        dn_idx = 0
        dn_name = ""
        dn_chunks: list[str] = []

        def on_dn_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal in_dn, dn_idx, dn_name, dn_chunks
            if local == "definedName" and not self_closing:
                in_dn = True
                dn_idx += 1
                dn_name = _sanitize_text(attrs.get("name", ""), strip_invisible)
                dn_chunks = []

        def on_dn_text(raw: str) -> None:
            if in_dn:
                dn_chunks.append(decode_xml_entities(raw))

        def on_dn_close(local: str) -> None:
            nonlocal in_dn, dn_chunks
            if local == "definedName" and in_dn:
                in_dn = False
                val = _sanitize_text(_js_collapse_ws("".join(dn_chunks)), strip_invisible)
                combined = _js_trim(" ".join(x for x in (dn_name, val) if x))
                if combined and len(units) < MAX_SCAN_UNITS:
                    dn_label = _slice_cp(_redact_inline_secrets(dn_name), 40) if (include_hidden and dn_name) else f"#{dn_idx}"
                    units.append(
                        {"layer": "defined_name", "hiddenLayer": True, "anchor": f"definedName:{dn_label}", "text": combined}
                    )
                dn_chunks = []

        scan_xml_linear(wb_xml, on_open=on_dn_open, on_text=on_dn_text, on_close=on_dn_close)

    # External DB / ODC connections (xl/connections.xml)
    conn_xml = _get_clean_xml(part_map, "xl/connections.xml")
    if conn_xml:
        conn_idx = 0
        conn_chunks: list[str] = []

        def on_conn_open(_local: str, attrs: dict[str, str], _self_closing: bool) -> None:
            nonlocal conn_idx
            for k in ("connection", "command", "sourceFile", "odcFile", "name", "description"):
                if attrs.get(k):
                    v = _js_trim(_sanitize_text(attrs[k], strip_invisible))
                    if v and len(units) < MAX_SCAN_UNITS:
                        conn_idx += 1
                        units.append(
                            {
                                "layer": "external_connection",
                                "hiddenLayer": True,
                                "anchor": f"conn:xl/connections.xml#{conn_idx}",
                                "text": v,
                            }
                        )

        def on_conn_text(raw: str) -> None:
            t = _sanitize_text(_js_collapse_ws(decode_xml_entities(raw)), strip_invisible)
            if t:
                conn_chunks.append(t)

        scan_xml_linear(conn_xml, on_open=on_conn_open, on_text=on_conn_text)
        if conn_chunks and len(units) < MAX_SCAN_UNITS:
            units.append(
                {
                    "layer": "external_connection",
                    "hiddenLayer": True,
                    "anchor": "conn:xl/connections.xml#text",
                    "text": " ".join(conn_chunks),
                }
            )

    # Orphaned / unreferenced residual strings in xl/sharedStrings.xml
    sst_xml = _get_clean_xml(part_map, "xl/sharedStrings.xml")
    if sst_xml:
        referenced_sst: set[int] = set()
        ws_parts = sorted(p for p in part_map if re.fullmatch(r"xl/worksheets/[^/]+\.xml", p, re.IGNORECASE))
        for wsp in ws_parts:
            ws_xml = _get_clean_xml(part_map, wsp)
            if not ws_xml:
                continue
            is_shared = False
            in_v = False
            v_buf: list[str] = []

            def on_ws_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
                nonlocal is_shared, in_v, v_buf
                if local == "c":
                    is_shared = (not self_closing) and attrs.get("t") == "s"
                elif is_shared and local == "v" and not self_closing:
                    in_v = True
                    v_buf = []

            def on_ws_text(raw: str) -> None:
                if in_v:
                    v_buf.append(raw)

            def on_ws_close(local: str) -> None:
                nonlocal is_shared, in_v
                if local == "v" and in_v:
                    in_v = False
                    raw_n = _js_trim("".join(v_buf))
                    if re.fullmatch(r"[0-9]+", raw_n):
                        referenced_sst.add(int(raw_n))
                elif local == "c":
                    is_shared = False

            scan_xml_linear(ws_xml, on_open=on_ws_open, on_text=on_ws_text, on_close=on_ws_close)

        si_idx = -1
        in_si = False
        in_t = False
        si_chunks: list[str] = []

        def on_sst_open(local: str, _attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal si_idx, in_si, in_t, si_chunks
            if local == "si" and not self_closing:
                si_idx += 1
                in_si = True
                si_chunks = []
            elif in_si and local == "t" and not self_closing:
                in_t = True

        def on_sst_text(raw: str) -> None:
            if in_t:
                si_chunks.append(decode_xml_entities(raw))

        def on_sst_close(local: str) -> None:
            nonlocal in_si, in_t, si_chunks
            if local == "t":
                in_t = False
            elif local == "si" and in_si:
                in_si = False
                if si_idx not in referenced_sst and len(units) < MAX_SCAN_UNITS:
                    txt = _sanitize_text(_js_collapse_ws("".join(si_chunks)), strip_invisible)
                    if txt:
                        units.append(
                            {
                                "layer": "residual_shared_string",
                                "hiddenLayer": True,
                                "anchor": f"sharedString:{si_idx}",
                                "text": txt,
                            }
                        )
                si_chunks = []

        scan_xml_linear(sst_xml, on_open=on_sst_open, on_text=on_sst_text, on_close=on_sst_close)

    # Excel legacy comments (<comment> + <author>), threaded comments, and xl/persons/*.xml
    comment_parts = sorted(
        p
        for p in part_map
        if re.fullmatch(r"xl/comments[0-9]*\.xml", p, re.IGNORECASE)
        or re.fullmatch(r"xl/threadedcomments/.*\.xml", p, re.IGNORECASE)
    )
    for cp in comment_parts:
        xml = _get_clean_xml(part_map, cp)
        if not xml:
            continue
        idx = 0
        auth_idx = 0
        in_t = False
        in_author = False
        c_chunks: list[str] = []
        a_chunks: list[str] = []

        def on_open(local: str, _attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal in_t, in_author, c_chunks, a_chunks
            if local in ("comment", "threadedComment") and not self_closing:
                c_chunks = []
            elif local in ("t", "text") and not self_closing:
                in_t = True
            elif local == "author" and not self_closing:
                in_author = True
                a_chunks = []

        def on_text(raw: str) -> None:
            if in_t:
                c_chunks.append(decode_xml_entities(raw))
            elif in_author:
                a_chunks.append(decode_xml_entities(raw))

        def on_close(local: str) -> None:
            nonlocal idx, auth_idx, in_t, in_author, c_chunks, a_chunks
            if local in ("t", "text"):
                in_t = False
            elif local == "author" and in_author:
                in_author = False
                a_txt = _sanitize_text(_js_collapse_ws("".join(a_chunks)), strip_invisible)
                if a_txt and len(units) < MAX_SCAN_UNITS:
                    units.append(
                        {"layer": "comments", "hiddenLayer": True, "anchor": f"comment:{cp}#author{auth_idx}", "text": a_txt}
                    )
                auth_idx += 1
                a_chunks = []
            elif local in ("comment", "threadedComment"):
                txt = _sanitize_text(_js_collapse_ws(" ".join(c_chunks)), strip_invisible)
                if txt and len(units) < MAX_SCAN_UNITS:
                    units.append({"layer": "comments", "hiddenLayer": True, "anchor": f"comment:{cp}#{idx}", "text": txt})
                idx += 1
                c_chunks = []

        scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)

    person_parts = sorted(p for p in part_map if re.fullmatch(r"xl/persons/.*\.xml", p, re.IGNORECASE))
    for pp in person_parts:
        xml = _get_clean_xml(part_map, pp)
        if not xml:
            continue
        p_idx = 0

        def on_p_open(local: str, attrs: dict[str, str], _self_closing: bool) -> None:
            nonlocal p_idx
            if local != "person":
                return
            vals = [
                v
                for v in (
                    _js_trim(_sanitize_text(attrs.get("displayName", ""), strip_invisible)),
                    _js_trim(_sanitize_text(attrs.get("userId", ""), strip_invisible)),
                )
                if v
            ]
            if vals and len(units) < MAX_SCAN_UNITS:
                units.append(
                    {"layer": "comments", "hiddenLayer": True, "anchor": f"comment:{pp}#person{p_idx}", "text": " ".join(vals)}
                )
                p_idx += 1

        scan_xml_linear(xml, on_open=on_p_open)

    _extract_common_ooxml_hidden_units(part_map, strip_invisible, include_hidden, units)
    return units


def _extract_pptx_units(part_map: dict[str, str], strip_invisible: bool, include_hidden: bool) -> list[dict[str, Any]]:
    units: list[dict[str, Any]] = []
    deck = _parse_pptx(part_map, strip_invisible=strip_invisible)
    for s in deck.get("slides") or []:
        layer = "hidden_slide" if s.get("hidden") else "visible"
        hidden_layer = bool(s.get("hidden"))
        for para in s.get("paragraphs") or []:
            if len(units) >= MAX_SCAN_UNITS:
                break
            if para:
                units.append({"layer": layer, "hiddenLayer": hidden_layer, "anchor": s["anchor"], "text": para})
        for ti, tbl in enumerate(s.get("tables") or []):
            for r_idx, row in enumerate(tbl or []):
                for c_idx, raw_cell in enumerate(row or []):
                    if len(units) >= MAX_SCAN_UNITS:
                        break
                    cell = _js_trim(str(raw_cell or ""))
                    if cell:
                        units.append(
                            {
                                "layer": layer,
                                "hiddenLayer": hidden_layer,
                                "anchor": f"{s['anchor']}#tbl:{ti}[r{r_idx + 1}c{c_idx + 1}]",
                                "text": cell,
                            }
                        )
        if s.get("has_notes") and s.get("notes") and len(units) < MAX_SCAN_UNITS:
            units.append({"layer": "speaker_notes", "hiddenLayer": True, "anchor": s["notes_anchor"], "text": s["notes"]})

    # PPTX legacy & modern O365 comments (<p:text> and <a:t>)
    comment_parts = sorted(p for p in part_map if re.fullmatch(r"ppt/comments/.*\.xml", p, re.IGNORECASE))
    for cp in comment_parts:
        xml = _get_clean_xml(part_map, cp)
        if not xml:
            continue
        idx = 0
        in_text = False
        c_chunks: list[str] = []

        def on_open(local: str, _attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal in_text, c_chunks
            if local == "cm" and not self_closing:
                c_chunks = []
            elif local in ("text", "t") and not self_closing:
                in_text = True

        def on_text(raw: str) -> None:
            if in_text:
                c_chunks.append(decode_xml_entities(raw))

        def on_close(local: str) -> None:
            nonlocal idx, in_text, c_chunks
            if local in ("text", "t"):
                in_text = False
            elif local == "cm":
                txt = _sanitize_text(_js_collapse_ws(" ".join(c_chunks)), strip_invisible)
                if txt and len(units) < MAX_SCAN_UNITS:
                    units.append({"layer": "comments", "hiddenLayer": True, "anchor": f"comment:{cp}#{idx}", "text": txt})
                idx += 1
                c_chunks = []

        scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)

    # PPTX comment authors (ppt/commentAuthors.xml & ppt/authors.xml)
    author_parts = sorted(p for p in part_map if p in ("ppt/commentauthors.xml", "ppt/authors.xml"))
    for ap in author_parts:
        xml = _get_clean_xml(part_map, ap)
        if not xml:
            continue
        a_idx = 0

        def on_a_open(local: str, attrs: dict[str, str], _self_closing: bool) -> None:
            nonlocal a_idx
            if local not in ("cmAuthor", "author"):
                return
            vals = [
                v
                for v in (
                    _js_trim(_sanitize_text(attrs.get("name", ""), strip_invisible)),
                    _js_trim(_sanitize_text(attrs.get("initials", ""), strip_invisible)),
                    _js_trim(_sanitize_text(attrs.get("userId", ""), strip_invisible)),
                )
                if v
            ]
            if vals and len(units) < MAX_SCAN_UNITS:
                units.append(
                    {"layer": "comments", "hiddenLayer": True, "anchor": f"comment:{ap}#author{a_idx}", "text": " ".join(vals)}
                )
                a_idx += 1

        scan_xml_linear(xml, on_open=on_a_open)

    _extract_common_ooxml_hidden_units(part_map, strip_invisible, include_hidden, units)
    return units


def _build_rect_spatial_grid(rects: list[tuple[float, float, float, float]]) -> dict[Any, list[tuple[float, float, float, float]]]:
    cell_size = 64.0
    grid: dict[Any, list[tuple[float, float, float, float]]] = {}
    for r in rects:
        gx0 = math.floor((r[0] - 8.0) / cell_size)
        gx1 = math.floor((r[2] + 4.0) / cell_size)
        gy0 = math.floor((r[1] - 8.0) / cell_size)
        gy1 = math.floor((r[3] + 8.0) / cell_size)
        if (gx1 - gx0 + 1) * (gy1 - gy0 + 1) > 400:
            grid.setdefault("BIG", []).append(r)
            continue
        for gx in range(gx0, gx1 + 1):
            for gy in range(gy0, gy1 + 1):
                grid.setdefault((gx, gy), []).append(r)
    return grid


def _span_overlaps_grid(sp: tuple[str, float, float], grid: dict[Any, list[tuple[float, float, float, float]]]) -> bool:
    if not grid:
        return False
    big = grid.get("BIG")
    if big:
        for r in big:
            if _overlaps(sp, r):
                return True
    cell_size = 64.0
    gx = math.floor(sp[1] / cell_size)
    gy = math.floor(sp[2] / cell_size)
    bucket = grid.get((gx, gy))
    if bucket:
        for r in bucket:
            if _overlaps(sp, r):
                return True
    return False


def _extract_pdf_units(
    data: bytes, strip_invisible: bool, _cache: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    valid_cache = _ensure_valid_cache(_cache, data)
    parsed_pdf = _get_pdf_streams_and_fonts(data, valid_cache)
    latin1 = parsed_pdf["latin1"]
    decoded_parts = parsed_pdf["decoded_parts"]
    stream_entries = parsed_pdf["stream_entries"]
    non_stream_latin1 = parsed_pdf["non_stream_latin1"]
    font_ctx = parsed_pdf["font_ctx"]
    global_fonts = font_ctx["global_fonts"]
    stream_fonts_map = font_ctx["stream_fonts_by_obj_key"]
    corpora = [latin1, *decoded_parts]
    annot_corpora = [non_stream_latin1, *decoded_parts]
    scan_state = {"hit_cap": False, "total_spans": 0, "total_rects": 0}

    per_stream: list[tuple[int, list[tuple[str, float, float]], list[tuple[float, float, float, float]]]] = []
    all_dark_rects: list[tuple[float, float, float, float]] = []
    all_annot_dark_rects: list[tuple[float, float, float, float]] = []

    for ac in annot_corpora:
        annot_rects = _extract_dark_annot_rects(ac, scan_state)
        all_dark_rects.extend(annot_rects)
        all_annot_dark_rects.extend(annot_rects)

    stream_out_idx = 0

    def _scan_stream_pii(content: str, ft: dict[str, dict[str, Any]]) -> None:
        nonlocal stream_out_idx
        spans, rects = _extract_content_spans_and_dark_rects(content, scan_state, ft)
        all_dark_rects.extend(rects)
        if spans or rects:
            per_stream.append((stream_out_idx, spans, rects))
            stream_out_idx += 1

    if "BT" in non_stream_latin1 or "re" in non_stream_latin1:
        _scan_stream_pii(non_stream_latin1, global_fonts)
    for entry in stream_entries:
        if not entry or not entry.get("content") or is_safe_to_skip_binary_stream(entry, font_ctx):
            continue
        obj_k = entry.get("obj_key")
        ft = (stream_fonts_map.get(obj_k) if obj_k else None) or global_fonts
        _scan_stream_pii(entry["content"], ft)

    all_dark_grid = _build_rect_spatial_grid(all_dark_rects)

    units: list[dict[str, Any]] = []
    seen_pdf_tags: set[str] = set()

    def _push_pdf_tag(anchor: str, raw_val: str, check_latin1_utf8: bool = False) -> None:
        if not raw_val or len(units) >= MAX_SCAN_UNITS:
            return
        payload = _decode_unicode_tag_payloads(raw_val)
        if not payload and check_latin1_utf8:
            payload = _decode_pdf_utf8_tag_bytes(raw_val)
        if payload and payload not in seen_pdf_tags and len(units) < MAX_SCAN_UNITS:
            seen_pdf_tags.add(payload)
            units.append({"layer": "unicode_tag_payload", "hiddenLayer": True, "anchor": anchor, "text": payload})

    for ci, spans, stream_rects in per_stream:
        vis_parts: list[str] = []
        under_parts: list[str] = []
        stream_raw_spans: list[str] = []
        grid = _build_rect_spatial_grid(stream_rects + all_annot_dark_rects) if stream_rects else all_dark_grid
        for sp in spans:
            if sp[0] and sp[0] != "<hex>":
                stream_raw_spans.append(sp[0])
            txt = _sanitize_text(sp[0], strip_invisible)
            if not txt or txt == "<hex>":
                continue
            if _span_overlaps_grid(sp, grid):
                under_parts.append(txt)
            else:
                vis_parts.append(txt)
        if stream_raw_spans:
            _push_pdf_tag(f"pdf:stream#{ci}#unicode-tag", " ".join(stream_raw_spans), True)
        if under_parts and len(units) < MAX_SCAN_UNITS:
            units.append(
                {
                    "layer": "pdf_under_redaction_overlay",
                    "hiddenLayer": True,
                    "anchor": f"pdf:stream#{ci}#overlay",
                    "text": " ".join(under_parts),
                }
            )
        if vis_parts and len(units) < MAX_SCAN_UNITS:
            units.append(
                {
                    "layer": "pdf_visible_text",
                    "hiddenLayer": False,
                    "anchor": f"pdf:stream#{ci}",
                    "text": " ".join(vis_parts),
                }
            )

    for key in INFO_KEYS:
        vals = _extract_key_string_values(corpora, key, 2)
        for v in vals:
            _push_pdf_tag(f"pdf:info#{key}#unicode-tag", v, True)
            clean = _sanitize_text(v, strip_invisible)
            if clean and len(units) < MAX_SCAN_UNITS:
                units.append({"layer": "pdf_metadata", "hiddenLayer": True, "anchor": f"pdf:info#{key}", "text": clean})

    for ci, corpus in enumerate(corpora):
        cursor = 0
        pkt_idx = 0
        while pkt_idx < 16:
            xmp_start = corpus.find("<x:xmpmeta", cursor)
            if xmp_start == -1:
                break
            xmp_end = corpus.find("</x:xmpmeta>", xmp_start)
            next_cursor = xmp_end + 12 if xmp_end != -1 else min(len(corpus), xmp_start + 16384)
            xmp_xml = corpus[xmp_start:next_cursor]
            xmp_utf8 = xmp_xml.encode("latin-1").decode("utf-8", errors="replace")
            xmp_tag = _extract_xml_unicode_tag_payload(xmp_utf8, xmp_utf8)
            xmp_anchor = f"pdf:xmp#{ci}" if pkt_idx == 0 else f"pdf:xmp#{ci}#{pkt_idx}"
            if xmp_tag and xmp_tag not in seen_pdf_tags and len(units) < MAX_SCAN_UNITS:
                seen_pdf_tags.add(xmp_tag)
                units.append(
                    {"layer": "unicode_tag_payload", "hiddenLayer": True, "anchor": f"{xmp_anchor}#unicode-tag", "text": xmp_tag}
                )
            xmp_texts: list[str] = []

            def on_xmp_open(_local: str, attrs: dict[str, str], _self_closing: bool) -> None:
                for k, v in attrs.items():
                    if k == "xmlns" or k.startswith("xmlns:"):
                        continue
                    local_attr = (k.split(":", 1)[1] if ":" in k else k).lower()
                    if local_attr in XMP_SKIP_ATTRS:
                        continue
                    av = _sanitize_text(_js_collapse_ws(v), strip_invisible)
                    if av:
                        xmp_texts.append(av)

            def on_xmp_text(raw: str) -> None:
                t = _sanitize_text(_js_collapse_ws(decode_xml_entities(raw)), strip_invisible)
                if t:
                    xmp_texts.append(t)

            scan_xml_linear(xmp_xml, on_open=on_xmp_open, on_text=on_xmp_text)
            if xmp_texts and len(units) < MAX_SCAN_UNITS:
                units.append({"layer": "pdf_metadata", "hiddenLayer": True, "anchor": xmp_anchor, "text": " ".join(xmp_texts)})
            pkt_idx += 1
            if next_cursor <= cursor:
                break
            cursor = next_cursor

    for ui, v in enumerate(_extract_key_string_values(corpora, "URI", 200)):
        _push_pdf_tag(f"pdf:uri#{ui}#unicode-tag", v, True)
        clean = _sanitize_text(v, strip_invisible)
        if clean and len(units) < MAX_SCAN_UNITS:
            units.append({"layer": "pdf_link_uri", "hiddenLayer": True, "anchor": f"pdf:uri#{ui}", "text": clean})

    for ai, v in enumerate(_extract_key_string_values(corpora, "Contents", 200)):
        _push_pdf_tag(f"pdf:annot#{ai}#unicode-tag", v, True)
        clean = _sanitize_text(v, strip_invisible)
        if clean and len(units) < MAX_SCAN_UNITS:
            units.append({"layer": "pdf_annotation", "hiddenLayer": True, "anchor": f"pdf:annot#{ai}", "text": clean})

    for a_key in ("T", "Subj", "RC", "OverlayText"):
        for ai, v in enumerate(_extract_key_string_values(corpora, a_key, 200)):
            _push_pdf_tag(f"pdf:annot#{a_key}#{ai}#unicode-tag", v, True)
            clean = _sanitize_text(v, strip_invisible)
            if clean and len(units) < MAX_SCAN_UNITS:
                units.append({"layer": "pdf_annotation", "hiddenLayer": True, "anchor": f"pdf:annot#{a_key}#{ai}", "text": clean})

    for fi, v in enumerate(_extract_key_string_values(corpora, "V", 200)):
        _push_pdf_tag(f"pdf:form#{fi}#unicode-tag", v, True)
        clean = _sanitize_text(v, strip_invisible)
        if clean and len(units) < MAX_SCAN_UNITS:
            units.append({"layer": "pdf_form_field", "hiddenLayer": True, "anchor": f"pdf:form#{fi}", "text": clean})

    for ci, corpus in enumerate(corpora):
        if len(units) >= MAX_SCAN_UNITS:
            break
        raw_utf8_tags = _decode_pdf_utf8_tag_bytes(corpus)
        if raw_utf8_tags and raw_utf8_tags not in seen_pdf_tags and len(units) < MAX_SCAN_UNITS:
            seen_pdf_tags.add(raw_utf8_tags)
            units.append({"layer": "unicode_tag_payload", "hiddenLayer": True, "anchor": f"pdf:unicode-tag#{ci}", "text": raw_utf8_tags})
        for hi, ht in enumerate(_extract_pdf_hex_tag_payloads(corpus)):
            if ht and ht not in seen_pdf_tags and len(units) < MAX_SCAN_UNITS:
                seen_pdf_tags.add(ht)
                units.append({"layer": "unicode_tag_payload", "hiddenLayer": True, "anchor": f"pdf:unicode-tag-hex#{ci}#{hi}", "text": ht})

    return units


def _apply_pii_budget(findings: list[dict[str, Any]], max_tokens: int) -> tuple[list[dict[str, Any]], int, bool]:
    out: list[dict[str, Any]] = []
    used_tokens = 0
    truncated = False
    for f in findings:
        tentative = [*out, f]
        cost = estimate_tokens(tentative)
        if cost > max_tokens and out:
            truncated = True
            break
        if cost > max_tokens:
            compact = {
                "finding_id": f["finding_id"],
                "rule_id": f["rule_id"],
                "severity": f["severity"],
                "layer": f["layer"],
                "hidden_layer": f["hidden_layer"],
                "anchor": _truncate_by_tokens(str(f.get("anchor") or ""), 12)[0],
                "masked_preview": _truncate_by_tokens(str(f.get("masked_preview") or ""), 12)[0],
            }
            if estimate_tokens([compact]) <= max_tokens:
                out.append(compact)
                used_tokens = estimate_tokens(out)
            truncated = True
            break
        out.append(f)
        used_tokens = cost
    return out, used_tokens, truncated


def scan_document_pii_bytes(
    data: bytes,
    *,
    max_tokens: int | None = None,
    strip_invisible_unicode: bool = True,
    include_hidden: bool = False,
    _cache: dict[str, Any] | None = None,
) -> dict[str, Any]:
    max_tok = _clamp_max_tokens("L2", max_tokens)
    strip_inv = bool(strip_invisible_unicode)
    inc_hid = bool(include_hidden)

    is_bytes = isinstance(data, (bytes, bytearray))
    raw_bytes = bytes(data) if is_bytes else b""
    valid_cache = _ensure_valid_cache(_cache, raw_bytes) if is_bytes else None
    _cache = valid_cache
    byte_len = len(raw_bytes)
    etag = (valid_cache["etag"] if (valid_cache is not None and "etag" in valid_cache) else _sha256_hex(raw_bytes)) if is_bytes else ""

    invalid_base: dict[str, Any] = {
        "engine_version": PII_ENGINE_VERSION,
        "valid_document": False,
        "format": "unknown",
        "bytes": byte_len,
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "zero_echo_masked": True,
        "sanitized_invisible_unicode": strip_inv,
        "include_hidden": inc_hid,
        "passed": False,
        "status": "invalid",
        "risk_level": "invalid",
        "score": 0,
    }

    if not is_bytes or byte_len == 0:
        return {**invalid_base, "error": "Empty or invalid input buffer."}

    head_str = raw_bytes[: min(byte_len, 1024)].decode("latin-1")
    is_pdf = bool(re.search(r"%PDF-\d+\.\d+", head_str))

    fmt = "unknown"
    units: list[dict[str, Any]] = []
    doc_sec_summary: dict[str, Any] | None = None

    if is_pdf:
        if byte_len > MAX_PDF_BYTES:
            return {**invalid_base, "format": "pdf", "error": f"PDF exceeds {MAX_PDF_BYTES} byte local audit limit."}
        pdf_audit = audit_pdf_bytes_stdlib(raw_bytes, _cache=_cache)
        if not pdf_audit.get("valid_pdf_header"):
            findings_list = pdf_audit.get("findings") or []
            return {**invalid_base, "format": "pdf", "error": findings_list[0] if findings_list else "Invalid PDF header."}
        fmt = "pdf"
        sigs = pdf_audit.get("signals") or {}
        doc_sec_summary = {
            "risk_level": pdf_audit.get("risk_level"),
            "is_encrypted": bool(sigs.get("is_encrypted")),
            "possible_overlay_redaction_risk": bool(sigs.get("possible_overlay_redaction_risk")),
            "uninspected_streams": int(sigs.get("uninspected_streams") or 0),
        }
        units = _extract_pdf_units(raw_bytes, strip_inv, _cache)
    else:
        if byte_len > MAX_OOXML_BYTES:
            return {**invalid_base, "error": f"Document exceeds {MAX_OOXML_BYTES} byte local audit limit."}
        ooxml_audit = _cache["ooxml_audit"] if (_cache is not None and "ooxml_audit" in _cache) else audit_ooxml_bytes(raw_bytes)
        if _cache is not None and "ooxml_audit" not in _cache:
            _cache["ooxml_audit"] = ooxml_audit
        if not ooxml_audit.get("valid_ooxml_package") or ooxml_audit.get("format") not in ("docx", "xlsx", "pptx"):
            findings_list = ooxml_audit.get("findings") or []
            reason = findings_list[0] if findings_list else "not a valid PDF or OOXML (.docx/.xlsx/.pptx) file."
            return {
                **invalid_base,
                "format": ooxml_audit.get("format") or "unknown",
                "document_security_summary": _build_security_summary(ooxml_audit, include_hidden=False),
                "error": f"Unsupported or invalid document package: {reason}",
            }
        sigs = ooxml_audit.get("signals") or {}
        if sigs.get("has_zip_slip") or int(sigs.get("duplicate_zip_entries_count") or 0) > 0:
            return {
                **invalid_base,
                "format": ooxml_audit["format"],
                "document_security_summary": _build_security_summary(ooxml_audit, include_hidden=False),
                "error": "Archive rejected (fail-closed): Zip-Slip path traversal or duplicate ZIP entry shadowing detected.",
            }
        fmt = ooxml_audit["format"]
        part_map = _cache["part_map"] if (_cache is not None and "part_map" in _cache) else _read_bounded_xml_parts(raw_bytes)
        if _cache is not None and "part_map" not in _cache:
            _cache["part_map"] = part_map
        if fmt == "docx":
            units = _extract_docx_units(part_map, strip_inv, inc_hid)
        elif fmt == "xlsx":
            units = _extract_xlsx_units(part_map, strip_inv, inc_hid)
        else:
            units = _extract_pptx_units(part_map, strip_inv, inc_hid)
        full_tag_parts: list[str] = []
        full_tag_len = 0
        for u in units:
            if u.get("layer") != "unicode_tag_payload" or not u.get("text"):
                continue
            sep = " " if full_tag_parts else ""
            rem = 4096 - full_tag_len - len(sep)
            if rem <= 0:
                break
            piece = _slice_cp(str(u["text"]), rem)
            full_tag_parts.append(piece)
            full_tag_len += len(sep) + len(piece)
        full_tag_text = " ".join(full_tag_parts)
        doc_sec_summary = _build_security_summary(
            ooxml_audit,
            include_hidden=inc_hid,
            raw_tag_override=full_tag_text,
            sanitize_tag=_redact_summary_tag_preview,
        )

    raw_findings: list[dict[str, Any]] = []
    for unit in units:
        if len(raw_findings) >= MAX_RAW_FINDINGS:
            break
        remaining = MAX_RAW_FINDINGS - len(raw_findings)
        raw_findings.extend(_build_globally_redacted_findings(unit, inc_hid, remaining, strip_inv))

    raw_findings.sort(
        key=lambda f: (
            SEVERITY_PRIORITY[f["severity"]],
            0 if f["hidden_layer"] else 1,
            f["rule_id"],
            f["anchor"],
            f["_spanStart"],
        )
    )

    high_count = 0
    medium_count = 0
    low_count = 0
    hidden_layer_findings = 0
    visible_layer_findings = 0
    under_overlay_findings = 0
    by_layer: dict[str, int] = {}
    by_rule: dict[str, int] = {}

    numbered: list[dict[str, Any]] = []
    for idx, f in enumerate(raw_findings):
        if f["severity"] == "high":
            high_count += 1
        elif f["severity"] == "medium":
            medium_count += 1
        else:
            low_count += 1
        if f["hidden_layer"]:
            hidden_layer_findings += 1
        else:
            visible_layer_findings += 1
        if f["layer"] == "pdf_under_redaction_overlay":
            under_overlay_findings += 1
        by_layer[f["layer"]] = by_layer.get(f["layer"], 0) + 1
        by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + 1
        item = {k: v for k, v in f.items() if k != "_spanStart"}
        numbered.append({"finding_id": f"PII-{idx + 1:03d}", **item})

    sorted_by_layer = {k: by_layer[k] for k in sorted(by_layer)}
    sorted_by_rule = {k: by_rule[k] for k in sorted(by_rule)}

    findings_out, used_tokens, truncated = _apply_pii_budget(numbered, max_tok)

    risk_level = "clean"
    status = "pass"
    if high_count > 0 or under_overlay_findings > 0:
        risk_level = "high"
        status = "fail"
    elif medium_count > 0 or hidden_layer_findings > 0:
        risk_level = "medium"
        status = "warning"
    elif low_count > 0:
        risk_level = "low"
        status = "warning"

    score = max(0, 100 - high_count * 25 - hidden_layer_findings * 10 - medium_count * 10 - low_count * 3)

    return {
        "engine_version": PII_ENGINE_VERSION,
        "valid_document": True,
        "format": fmt,
        "bytes": byte_len,
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "zero_echo_masked": True,
        "sanitized_invisible_unicode": strip_inv,
        "include_hidden": inc_hid,
        "passed": status != "fail",
        "status": status,
        "risk_level": risk_level,
        "score": score,
        "summary": {
            "units_scanned": len(units),
            "total_findings": len(numbered),
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
            "visible_layer_findings": visible_layer_findings,
            "hidden_layer_findings": hidden_layer_findings,
            "under_redaction_overlay_findings": under_overlay_findings,
            "by_layer": sorted_by_layer,
            "by_rule": sorted_by_rule,
        },
        "budget": {
            "max_tokens": max_tok,
            "returned_est_tokens": used_tokens,
            "truncated": truncated or len(raw_findings) >= MAX_RAW_FINDINGS,
        },
        "document_security_summary": doc_sec_summary,
        "findings": findings_out,
    }


def _display_rel_path(file_path: str) -> str:
    try:
        rel = os.path.relpath(os.path.abspath(file_path), os.getcwd())
        if not rel or rel.startswith("..") or os.path.isabs(rel):
            return os.path.basename(file_path)
        return rel.replace(os.sep, "/")
    except ValueError:
        return os.path.basename(file_path)


def _safe_sarif_uri(file_path: str) -> str:
    return "/".join(urllib.parse.quote(_safe_utf8(seg), safe="-_.~") for seg in _display_rel_path(file_path).split("/"))


_INVISIBLE_DISP_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f]"
)


def _strip_invisible_display(s: Any) -> str:
    return _INVISIBLE_DISP_RE.sub("", _safe_utf8(str(s if s is not None else "")))


def _escape_markdown_code(s: str) -> str:
    return re.sub(r"[`|<>\[\]&]", "_", _strip_invisible_display(s))


def _build_sarif_log(entries: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    sarif_results = []
    for target_file, sarif_res in entries:
        uri = _safe_sarif_uri(target_file)
        for item in sarif_res.get("findings") or []:
            if not isinstance(item, dict) or not item.get("rule_id"):
                continue
            level = "error" if item["severity"] == "high" else ("warning" if item["severity"] == "medium" else "note")
            layer_tag = f"HIDDEN LAYER ({item['layer']})" if item.get("hidden_layer") else item["layer"]
            msg = _strip_invisible_display(
                f"[{item['finding_id']} · {layer_tag} · {item['anchor']}] {item['kind']}: {item['masked_preview']}"
            )
            sarif_results.append(
                {
                    "ruleId": item["rule_id"],
                    "level": level,
                    "message": {"text": msg},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sophon-doc-pii-scan",
                        "version": PII_ENGINE_VERSION,
                        "informationUri": "https://github.com/Sophon-LLC/sophon-mcp",
                        "rules": SARIF_PII_RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def _collect_files(targets: list[str]) -> tuple[list[tuple[str, str, int]], bool] | None:
    files: list[tuple[str, str, int]] = []
    seen: set[str] = set()
    had_dir = False

    def walk(raw_path: str, explicit: bool) -> bool:
        nonlocal had_dir
        resolved = os.path.abspath(raw_path)
        try:
            st = os.stat(resolved)
        except OSError as exc:
            sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Cannot access target '{raw_path}': {exc}\n"))
            return False
        if stat.S_ISREG(st.st_mode):
            if explicit or DOC_EXT_RE.search(resolved):
                if resolved not in seen:
                    seen.add(resolved)
                    files.append((raw_path, resolved, st.st_size))
            return True
        if stat.S_ISDIR(st.st_mode):
            had_dir = True
            try:
                with os.scandir(resolved) as it:
                    entries = sorted(list(it), key=lambda e: e.name)
            except OSError as exc:
                sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Cannot read directory '{raw_path}': {exc}\n"))
                return False
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in SKIP_DIRS:
                        continue
                    if not walk(os.path.join(raw_path, entry.name), False):
                        return False
                elif entry.is_file(follow_symlinks=False) and DOC_EXT_RE.search(entry.name):
                    if not walk(os.path.join(raw_path, entry.name), False):
                        return False
            return True
        sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Path is not a regular file or directory: {resolved}\n"))
        return False

    for t in targets:
        if not walk(t, True):
            return None
    return files, had_dir


def _write_github_output(checked: int, failed: int, highest_risk: str, sarif_file: str) -> bool:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if not gh_out:
        return True
    lines = [
        f"checked-count={checked}",
        f"failed-count={failed}",
        f"highest-risk={highest_risk}",
    ]
    if sarif_file:
        lines.append(f"sarif-file={sarif_file}")
    try:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return True
    except OSError as exc:
        sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Cannot append GITHUB_OUTPUT '{gh_out}': {exc}\n"))
        return False


def _is_breached(res: dict[str, Any], fail_on: str) -> bool:
    s = res.get("summary") or {}
    return (
        (fail_on == "high" and (s.get("high_count", 0) > 0 or s.get("under_redaction_overlay_findings", 0) > 0))
        or (fail_on == "medium" and (s.get("high_count", 0) > 0 or s.get("medium_count", 0) > 0 or s.get("hidden_layer_findings", 0) > 0))
        or (fail_on == "low" and s.get("total_findings", 0) > 0)
        or (fail_on == "hidden" and s.get("hidden_layer_findings", 0) > 0)
    )


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 1 and args[0] in ("-h", "--help"):
        sys.stdout.write(
            f"sophon-doc-pii-scan v{PII_ENGINE_VERSION} — Offline Layer-Aware OOXML & PDF PII/Secret Scanner CLI (Python)\n"
            "Usage: sophon-doc-pii-scan [options] <file-or-dir...>\n"
            "Options: --fail-on high|medium|low|hidden|none --max-tokens N --include-hidden "
            "--keep-invisible-unicode --sarif PATH --summary-file PATH --allow-empty --json\n"
        )
        return 0

    targets: list[str] = []
    fail_on = "high"
    max_tokens: int | None = None
    include_hidden = False
    strip_invisible = True
    sarif_file = ""
    summary_file = ""
    allow_empty = False
    end_of_opts = False
    i = 0
    while i < len(args):
        a = args[i]
        if not end_of_opts and a == "--":
            end_of_opts = True
            i += 1
            continue
        if not end_of_opts and a.startswith("-"):
            if a in ("-h", "--help"):
                sys.stderr.write("sophon-doc-pii-scan: -h/--help cannot be combined with targets or other options.\n")
                return 2
            if a == "--fail-on" or a.startswith("--fail-on="):
                v = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                if "=" not in a:
                    i += 1
                v = v.lower()
                if v not in ("high", "medium", "low", "hidden", "none"):
                    sys.stderr.write("sophon-doc-pii-scan: --fail-on must be one of: high, medium, low, hidden, none.\n")
                    return 2
                fail_on = v
            elif a == "--max-tokens" or a.startswith("--max-tokens="):
                v = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                if "=" not in a:
                    i += 1
                if not re.fullmatch(r"[0-9]+", v.strip()):
                    sys.stderr.write("sophon-doc-pii-scan: --max-tokens must be an integer between 100 and 16000.\n")
                    return 2
                n = int(v.strip())
                if not (100 <= n <= 16000):
                    sys.stderr.write("sophon-doc-pii-scan: --max-tokens must be an integer between 100 and 16000.\n")
                    return 2
                max_tokens = n
            elif a == "--sarif" or a.startswith("--sarif="):
                v = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                if "=" not in a:
                    i += 1
                if not v or "\r" in v or "\n" in v or ("=" not in a and v.startswith("-")):
                    sys.stderr.write("sophon-doc-pii-scan: Invalid --sarif path.\n")
                    return 2
                sarif_file = v
            elif a == "--summary-file" or a.startswith("--summary-file="):
                v = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                if "=" not in a:
                    i += 1
                if not v or "\r" in v or "\n" in v or ("=" not in a and v.startswith("-")):
                    sys.stderr.write("sophon-doc-pii-scan: Invalid --summary-file path.\n")
                    return 2
                summary_file = v
            elif a == "--include-hidden":
                include_hidden = True
            elif a == "--keep-invisible-unicode":
                strip_invisible = False
            elif a == "--allow-empty":
                allow_empty = True
            elif a == "--json":
                pass
            else:
                sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Unknown option: {a}\n"))
                return 2
        else:
            targets.append(a)
        i += 1

    if not targets:
        sys.stderr.write("sophon-doc-pii-scan: Missing <file-or-dir> target (.docx/.xlsx/.pptx/.pdf).\n")
        return 2

    collected = _collect_files(targets)
    if collected is None:
        return 2
    files, had_dir = collected

    if not files:
        if sarif_file:
            try:
                pathlib.Path(sarif_file).write_text(json.dumps(_build_sarif_log([]), indent=2) + "\n", encoding="utf-8")
            except OSError as exc:
                sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Cannot write SARIF '{sarif_file}': {exc}\n"))
                return 2
        if allow_empty:
            empty_payload = {
                "engine_version": PII_ENGINE_VERSION,
                "checked_count": 0,
                "failed_count": 0,
                "error_count": 0,
                "highest_risk": "clean",
                "results": [],
            }
            sys.stdout.write(json.dumps(empty_payload, indent=2) + "\n")
            if not _write_github_output(0, 0, "clean", sarif_file):
                return 2
            return 0
        sys.stderr.write("sophon-doc-pii-scan: 0 matching documents found. Pass --allow-empty to permit empty directories.\n")
        return 2

    single_file_mode = (not had_dir) and len(targets) == 1 and len(files) == 1
    scan_records: list[dict[str, Any]] = []
    failed_count = 0
    error_count = 0
    highest_risk = "clean"

    for display_path, resolved, size in files:
        if size == 0 or size > MAX_DOC_BYTES:
            sys.stderr.write(
                _safe_utf8(
                    f"sophon-doc-pii-scan: File size ({size} bytes) for '{display_path}' must be between 1 and {MAX_DOC_BYTES} bytes.\n"
                )
            )
            error_count += 1
            highest_risk = "invalid"
            if single_file_mode:
                return 2
            continue
        try:
            data = pathlib.Path(resolved).read_bytes()
        except OSError as exc:
            sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Cannot read file '{resolved}': {exc}\n"))
            error_count += 1
            highest_risk = "invalid"
            if single_file_mode:
                return 2
            continue
        res = scan_document_pii_bytes(
            data,
            max_tokens=max_tokens,
            include_hidden=include_hidden,
            strip_invisible_unicode=strip_invisible,
        )
        sarif_res = res
        if sarif_file and res.get("valid_document") and (res.get("budget") or {}).get("truncated"):
            sarif_res = scan_document_pii_bytes(
                data,
                max_tokens=16000,
                include_hidden=include_hidden,
                strip_invisible_unicode=strip_invisible,
            )
        safe_file = _safe_utf8(display_path)
        record = {"file": safe_file, **res}
        scan_records.append({"filePath": display_path, "record": record, "res": res, "sarifRes": sarif_res})

        risk = str(res.get("risk_level") or "invalid")
        if RISK_RANK.get(risk, 4) > RISK_RANK.get(highest_risk, 0):
            highest_risk = risk
        if not res.get("valid_document") or res.get("error"):
            error_count += 1
        elif _is_breached(res, fail_on):
            failed_count += 1

    if single_file_mode:
        out_str = json.dumps(scan_records[0]["record"], indent=2, ensure_ascii=False) + "\n"
    else:
        out_payload = {
            "engine_version": PII_ENGINE_VERSION,
            "checked_count": len(scan_records),
            "failed_count": failed_count,
            "error_count": error_count,
            "highest_risk": highest_risk,
            "results": [r["record"] for r in scan_records],
        }
        out_str = json.dumps(out_payload, indent=2, ensure_ascii=False) + "\n"
    sys.stdout.write(_safe_utf8(out_str))

    if sarif_file:
        try:
            valid_for_sarif = [(r["filePath"], r["sarifRes"]) for r in scan_records if r["res"].get("valid_document")]
            pathlib.Path(sarif_file).write_text(
                _safe_utf8(json.dumps(_build_sarif_log(valid_for_sarif), indent=2, ensure_ascii=False) + "\n"),
                encoding="utf-8",
            )
        except OSError as exc:
            sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Cannot write SARIF '{sarif_file}': {exc}\n"))
            return 2

    if summary_file:
        try:
            lines: list[str] = []
            if single_file_mode:
                r = scan_records[0]
                s = r["res"].get("summary") or {}
                lines.extend(
                    [
                        f"### Cue Office Layer-Aware PII & Secret Scan — `{_escape_markdown_code(_display_rel_path(r['filePath']))}`",
                        "",
                        "| Metric | Value |",
                        "| --- | --- |",
                        f"| Format | `{_escape_markdown_code(r['res'].get('format', ''))}` |",
                        f"| Risk Level / Score | `{_escape_markdown_code(str(r['res'].get('risk_level', '')).upper())}` (`{r['res'].get('score', 0)}/100`) |",
                        f"| High / Medium / Low | `{s.get('high_count', 0)}` / `{s.get('medium_count', 0)}` / `{s.get('low_count', 0)}` |",
                        f"| Hidden-Layer Leaks | `{s.get('hidden_layer_findings', 0)}` (under PDF redaction overlay: `{s.get('under_redaction_overlay_findings', 0)}`) |",
                        "",
                    ]
                )
            else:
                lines.extend(
                    [
                        f"### Cue Office Layer-Aware PII & Secret Scan ({len(scan_records)} files · highest risk: `{_escape_markdown_code(highest_risk.upper())}`)",
                        "",
                        "| File | Format | Risk / Score | High / Med / Low | Hidden Leaks (Overlay) |",
                        "| --- | --- | --- | --- | --- |",
                    ]
                )
                for r in scan_records:
                    s = r["res"].get("summary") or {}
                    lines.append(
                        f"| `{_escape_markdown_code(_display_rel_path(r['filePath']))}` | `{_escape_markdown_code(r['res'].get('format', ''))}` | `{_escape_markdown_code(str(r['res'].get('risk_level', '')).upper())}` ({r['res'].get('score', 0)}/100) | {s.get('high_count', 0)} / {s.get('medium_count', 0)} / {s.get('low_count', 0)} | {s.get('hidden_layer_findings', 0)} ({s.get('under_redaction_overlay_findings', 0)}) |"
                    )
                lines.append("")
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write(_safe_utf8("\n".join(lines) + "\n"))
        except OSError as exc:
            sys.stderr.write(_safe_utf8(f"sophon-doc-pii-scan: Cannot append summary '{summary_file}': {exc}\n"))
            return 2

    if not _write_github_output(len(scan_records), failed_count, highest_risk, sarif_file):
        return 2

    if error_count > 0:
        return 2
    return 1 if failed_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
