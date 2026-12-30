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
import unicodedata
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
RE_ANTHROPIC = re.compile(r"(?<![A-Za-z0-9_])sk-ant-[A-Za-z0-9_-]{20,160}(?![A-Za-z0-9_-])")
RE_OPENAI = re.compile(r"(?<![A-Za-z0-9_])sk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,256}(?![A-Za-z0-9_-])|(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{24,256}(?![A-Za-z0-9_-])")
RE_STRIPE = re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{16,140}(?![A-Za-z0-9_])")
RE_SLACK = re.compile(r"(?<![A-Za-z0-9_])(?:xox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{10,64}|xoxe(?:\.xox[bp])?-[0-9]+-[A-Za-z0-9_-]{16,256})(?![A-Za-z0-9_-])")
RE_GOOGLE_KEY = re.compile(r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")
def _has_pii_scheme_before_2slash(s: str, colon_idx: int) -> bool:
    if colon_idx < 2 or s[colon_idx] != ":":
        return False
    k = colon_idx - 1
    first_letter = -1
    while k >= 0 and s[k].isascii() and (s[k].isalnum() or s[k] in "+.-"):
        if ("A" <= s[k] <= "Z") or ("a" <= s[k] <= "z"):
            first_letter = k
        k -= 1
    return first_letter != -1 and (colon_idx - first_letter) >= 2


RE_URI_SCHEME = re.compile(
    r"(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\/]{2,}|(?<![A-Za-z])(https?|wss?|ftp|sftp|ssh|mcp|file):[\\/](?![\\/])|(?<![A-Za-z])(https?|wss?|ftp|sftp|ssh|mcp|file|javascript|vbscript|data|blob):(?![\\/])",
    re.IGNORECASE,
)
_RE_PII_SECRET_SCHEME = re.compile(
    r"(?:^|[+_.-])(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{10,64})|gh[pousr]_[a-z0-9_]{12,64}|github_pat_[a-z0-9_]{12,96}|xox[abceprs]-|glpat-|sq0[a-z]{3}-|aiza[a-z0-9_-]{12,64}|eyj[a-z0-9_-]{8,128}\.eyj)|(?:^|[^a-z0-9])(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?![a-z0-9])|(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?=https?|wss?|ftp|sftp|ssh|mcp|file|-scheme|$)",
    re.IGNORECASE | re.ASCII,
)


def _split_pii_scheme_prefix(raw: str) -> tuple[int, str, bool] | None:
    if _RE_PII_SECRET_SCHEME.search(raw) is not None:
        return (0, raw, True)
    u_idx = raw.rfind("_")
    k = u_idx + 1 if u_idx >= 0 else 0
    while k < len(raw) and raw[k] in "0123456789+.-":
        k += 1
    if len(raw) - k < 2 or not (raw[k].isascii() and raw[k].isalpha()):
        return None
    return (k, raw[k:], False)


def _is_pii_quoted_start(src: str, pos: int, url_start: int, limit: int) -> int:
    if pos >= limit:
        return -1
    open_q = src[pos]
    if open_q not in "'\"":
        return -1
    qk = pos
    while qk < limit and src[qk] in "'\"":
        qk += 1
    if qk >= limit or src[qk] in _JS_WS_SET:
        return -1
    c0 = src[qk]
    if c0 in ",;)]}!?>":
        return -1
    if c0 == "<":
        if url_start > 0 and src[url_start - 1] == open_q and qk == pos + 1:
            return -1
    elif c0 in ":.":
        if qk + 1 >= limit or src[qk + 1] in _JS_WS_SET or src[qk + 1] in "\"'<>.,;)]}!?":
            return -1
    return qk


def _is_pii_comment_close_gt(src: str, gt: int, floor: int) -> bool:
    k = gt
    if k > floor and src[k - 1] == "!":
        k -= 1
    d = 0
    while k > floor and src[k - 1] == "-":
        k -= 1
        d += 1
    return d >= 2


def _pii_delim_tail_end(src: str, pos: int, limit: int, fail_box: list[int]) -> int:
    if pos >= limit:
        return -1
    if len(fail_box) < 9:
        fail_box.extend([-1] * (9 - len(fail_box)))
    p = pos
    if src[p] in ")]}":
        if p < fail_box[7]:
            return fail_box[8]
        if p < fail_box[2]:
            return -1
        while p < limit and src[p] in ")]}":
            p += 1
        if p >= limit:
            if p > fail_box[2]:
                fail_box[2] = p
            return -1
    ch = src[p]
    if ch == "-":
        if p < fail_box[3]:
            if p > pos and p > fail_box[7]:
                fail_box[7] = p
                fail_box[8] = fail_box[4]
            return fail_box[4]
        if p >= fail_box[0]:
            k = p
            while k < limit and src[k] == "-":
                k += 1
            d_end = k
            if d_end - p >= 2:
                if k < limit and src[k] == "!":
                    k += 1
                if k < limit and src[k] in ">~":
                    while k < limit and src[k] in ">~":
                        k += 1
                    if (
                        k < limit
                        and src[k] not in _JS_WS_SET
                        and src[k] not in "\"'"
                        and _RE_PII_AFTER_DELIM_SCHEME.match(src, k, min(limit, k + 13)) is None
                    ):
                        if d_end - 1 > fail_box[3]:
                            fail_box[3] = d_end - 1
                            fail_box[4] = k
                        if p > pos and p > fail_box[7]:
                            fail_box[7] = p
                            fail_box[8] = k
                        return k
            if k > fail_box[0]:
                fail_box[0] = k
        if p > pos and p > fail_box[2]:
            fail_box[2] = p
        return -1
    if ch == "|":
        if p < fail_box[5]:
            if p > pos and p > fail_box[7]:
                fail_box[7] = p
                fail_box[8] = fail_box[6]
            return fail_box[6]
        if p >= fail_box[1]:
            k = p
            while k < limit and src[k] == "|":
                k += 1
            p_end = k
            if k < limit and src[k] in ">~":
                while k < limit and src[k] in ">~":
                    k += 1
                if (
                    k < limit
                    and src[k] not in _JS_WS_SET
                    and src[k] not in "\"'"
                    and _RE_PII_AFTER_DELIM_SCHEME.match(src, k, min(limit, k + 13)) is None
                ):
                    if p_end > fail_box[5]:
                        fail_box[5] = p_end
                        fail_box[6] = k
                    if p > pos and p > fail_box[7]:
                        fail_box[7] = p
                        fail_box[8] = k
                    return k
            if k > fail_box[1]:
                fail_box[1] = k
        if p > pos and p > fail_box[2]:
            fail_box[2] = p
        return -1
    if p > pos and p > fail_box[2]:
        fail_box[2] = p
    return -1
RE_PROTO_REL_OR_UNC = re.compile(r"(?<![A-Za-z0-9/\\])([\\/]{2,})")
_RE_IPV6_HOST_PREFIX = re.compile(r"^(\[[0-9A-Fa-f:.]{2,64}(?:%[A-Za-z0-9._~-]{1,32})?\])", re.ASCII)


def _is_hex_ch(ch: str) -> bool:
    o = ord(ch)
    return (48 <= o <= 57) or (65 <= o <= 70) or (97 <= o <= 102)


def _is_idn_host_char(ch: str) -> bool:
    if ch.isascii():
        return ch.isalnum() or ch in "_-"
    return unicodedata.category(ch)[0] in ("L", "M", "N")


def _match_host_atom_len(s: str, pos: int) -> int:
    n = len(s)
    if pos >= n:
        return 0
    ch = s[pos]
    if ch == "%":
        return 3 if pos + 2 < n and _is_hex_ch(s[pos + 1]) and _is_hex_ch(s[pos + 2]) else 0
    return 1 if _is_idn_host_char(ch) else 0


def _match_host_port_prefix(s: str) -> tuple[str, str] | None:
    n = len(s)
    if n == 0:
        return None
    if s[0] == "[":
        m = _RE_IPV6_HOST_PREFIX.match(s)
        if not m:
            return None
        host_end = m.end()
        if host_end < n and _match_host_atom_len(s, host_end) > 0:
            return None
        if host_end < n and s[host_end] == ":":
            d = host_end + 1
            while d < n and "0" <= s[d] <= "9" and d - (host_end + 1) <= 17:
                d += 1
            d_len = d - (host_end + 1)
            if 1 <= d_len <= 16 and (d == n or _match_host_atom_len(s, d) == 0):
                return (s[:d], m.group(1))
        return (m.group(1), m.group(1))
    i = 0
    total_atoms = 0
    while i < n and total_atoms < 253:
        al = _match_host_atom_len(s, i)
        if al == 0:
            break
        i += al
        total_atoms += 1
    if total_atoms == 0:
        return None
    last_good = i
    while i < n and s[i] == "." and total_atoms < 253:
        j = i + 1
        lbl_atoms = 0
        while j < n and total_atoms + 1 + lbl_atoms < 253:
            al = _match_host_atom_len(s, j)
            if al == 0:
                break
            j += al
            lbl_atoms += 1
        if lbl_atoms == 0:
            last_good = i + 1
            i = last_good
            break
        total_atoms += 1 + lbl_atoms
        i = j
        last_good = i
    host_only = s[:last_good]
    if last_good < n and s[last_good] == ":":
        d = last_good + 1
        while d < n and "0" <= s[d] <= "9" and d - (last_good + 1) <= 17:
            d += 1
        d_len = d - (last_good + 1)
        if 1 <= d_len <= 16 and (d == n or _match_host_atom_len(s, d) == 0):
            return (s[:d], host_only)
    return (host_only, host_only)
RE_PRIVATE_IP_HOST = re.compile(
    r"^(10(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    r"|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2}"
    r"|192\.168(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2})(:[0-9]{1,16})?$"
)

RE_PAN = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{1,7}|[0-9]{4}[ -][0-9]{6}[ -][0-9]{4,5}|[0-9]{13,19})(?![0-9A-Za-z])"
)
RE_SSN_DASH = re.compile(r"(?<![0-9A-Za-z-])([0-9]{3})-([0-9]{2})-([0-9]{4})(?![0-9A-Za-z-])")
RE_SSN_SPACE = re.compile(r"(?<![0-9A-Za-z])([0-9]{3}) ([0-9]{2}) ([0-9]{4})(?![0-9A-Za-z])")
RE_SSN_CTX = re.compile(r"(?:ssn|social[ \t]+security|tax[ \t]*id|\btin\b|社会安全号)", re.IGNORECASE)
RE_CN_ID = re.compile(r"(?<![0-9A-Za-z])([1-8][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx])(?![0-9A-Za-z])")
RE_IBAN = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)(?![A-Za-z0-9])")
RE_JWT = re.compile(r"(?<![A-Za-z0-9_])(eyJ[A-Za-z0-9_-]{8,512})\.(eyJ[A-Za-z0-9_-]{8,8192})\.([A-Za-z0-9_-]{16,1024})(?![A-Za-z0-9_-])")
RE_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,6}[A-Za-z]{2,16})(?![A-Za-z0-9._%+]|-[A-Za-z0-9])"
)
_RE_PII_ORPHAN_CRED_PREFIX = re.compile(
    r"(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):([\\/]{2,})|(?<![A-Za-z])(https?|ftp|sftp|ssh|wss?|mcp|file):([\\/])(?![\\/])|(?<![A-Za-z0-9/\\])([\\/]{2,})|(?<![A-Za-z])(https?|ftp|sftp|ssh|wss?|mcp|file):(?![\\/])",
    re.IGNORECASE,
)
_RE_PII_ZERO_SLASH_ORPHAN_OK = re.compile(
    rf"^(?!(?:javascript|vbscript|data|blob):)(?:[^{_JS_WS_CHARS}\"'/?#:]{{0,256}}:[^{_JS_WS_CHARS}\"'<>/?#]+(?:[/\\<>]|[?#][^{_JS_WS_CHARS}\"'])|[^{_JS_WS_CHARS}\"'<>/?#:]{{1,256}}:[/\\][^{_JS_WS_CHARS}\"'<>]+)",
    re.IGNORECASE,
)


def _has_pii_zero_slash_orphan_ok(src: str, after_idx: int, z_state: list[int]) -> bool:
    src_len = len(src)
    if after_idx >= z_state[0]:
        wm = _RE_PII_WS_ONLY.search(src, after_idx)
        z_state[0] = wm.start() if wm is not None else src_len
        lc = -1
        lt = -1
        for k in range(z_state[0] - 1, after_idx - 1, -1):
            c = src[k]
            if lt == -1 and c == "~":
                lt = k
            if lc == -1 and (c in "/\\<>" or (c in "?#" and k + 1 < z_state[0] and src[k + 1] not in "\"'")):
                lc = k
            if lc != -1 and lt != -1:
                break
        z_state[1] = lc
        z_state[2] = -2
        z_state[3] = -2
        z_state[4] = lt
    if z_state[1] <= after_idx and z_state[4] <= after_idx:
        return False
    if z_state[3] != -1 and z_state[3] < after_idx:
        st = z_state[0]
        for k in range(after_idx, z_state[0]):
            if src[k] in "\"'/\\?#":
                st = k
                break
        z_state[3] = st
    if z_state[2] != -1 and z_state[2] < after_idx:
        z_state[2] = src.find(":", after_idx, z_state[0])
    k = z_state[2]
    if k == -1 or k >= z_state[3]:
        return False
    if k > after_idx and k - after_idx <= 10 and src[after_idx:k].lower() in ("javascript", "vbscript", "data", "blob"):
        return False
    if k + 1 < z_state[0] and src[k + 1] in "/\\":
        return True
    return (
        k + 1 < z_state[0]
        and src[k + 1] not in "\"'"
        and (z_state[1] > k + 1 or (src[after_idx] != "~" and z_state[4] > k + 1))
    )
_RE_PII_LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")


def _well_formed_pii(raw_text: Any) -> str:
    s = str(raw_text or "")
    return _RE_PII_LONE_SURROGATE.sub("\ufffd", s) if s else ""
_RE_PII_ALREADY_DEF_SCHEME = re.compile(
    r"^(?:hxxps?|fxp|fxle|wxs|wxss|sxtp|sxh|mxp|UNC|redacted-scheme|[a-z][a-z0-9+.-]{0,24}-scheme)$",
    re.IGNORECASE,
)
_RE_PII_SAFE_HTML_TAG = re.compile(r"^(?:<(?:br|hr)\s*/?>|</(?:p|div|span|a|td|th|li|code|pre|h[1-6])>)", re.IGNORECASE)


def _has_pii_scheme_before_colon(st: str, colon_idx: int) -> bool:
    k = colon_idx - 1
    first_alpha = -1
    while k >= 0 and st[k].isascii() and (st[k].isalnum() or st[k] in "+.-"):
        if st[k].isalpha():
            first_alpha = k
        k -= 1
    return first_alpha >= 0 and (colon_idx - first_alpha) >= 2


_RE_PII_INNER_ANGLE_URL = re.compile(
    r"(?:<*(?:(?:!--|--)\|*|\|+))?(?://|\\\\|(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2})",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_CHAIN_DEFANGED_TOK = re.compile(
    r"(?:\(/?_INST_\)|\(\(/?_SYS_\)\)|\[DEFANGED_DELIMITER\]|\[defanged-uri:[a-z0-9+.-]+\]|[\[(<]\s*(?:/\s*)?INST\s*[\])>]|<{2,}\s*(?:/\s*)?SYS\s*>{2,})",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_RAW_INST_SYS_AT = re.compile(
    r"(?:[\[(<]\s*(?:/\s*)?INST\s*[\])>]|<{2,}\s*(?:/\s*)?SYS\s*>{2,})",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_DIRECT_ORPHAN_EXEMPT = re.compile(
    r"^(?:\d{1,5}(?:[)\]}|<>]|$)|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>]|$))",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_CHAIN_COLON_CONT = re.compile(
    r"^(\d{1,5}|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\])(?=[<>])",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_INNER_ORPHAN_EXEMPT = re.compile(
    r"^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>]|$)",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_IPV6_LIT_AT = re.compile(r"^\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]", re.ASCII)
_RE_PII_SKIP_PH_AT = re.compile(
    r"^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+|(?:REDACTED|STRIPPED_INJECTION):[^\]\s]{1,64})\]",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_PH_AT = re.compile(
    r"^\[(?:REDACTED|STRIPPED_INJECTION):",
    re.IGNORECASE | re.ASCII,
)


def _is_pii_inner_angle_url(s: str, o: int, lim: int) -> bool:
    if _RE_PII_INNER_ANGLE_URL.match(s, o, min(lim, o + 70)) is not None:
        return True
    if o + 70 >= lim:
        return False
    p = o
    while p < lim and s[p] == "<":
        p += 1
    if p + 2 < lim and s[p : p + 3] == "!--":
        p += 3
    elif p + 1 < lim and s[p : p + 2] == "--":
        p += 2
    while p < lim and s[p] == "|":
        p += 1
    if p >= lim:
        return False
    if _RE_PII_INNER_ANGLE_URL.match(s, p, min(lim, p + 70)) is not None:
        return True
    if not (("A" <= s[p] <= "Z") or ("a" <= s[p] <= "z")):
        return False
    q = p + 1
    while q < lim and s[q].isascii() and (s[q].isalnum() or s[q] in "+.-"):
        q += 1
    return q > p + 1 and q + 2 < lim and s[q] == ":" and s[q + 1] in "/\\" and s[q + 2] in "/\\"


def _skip_pii_closer_chain_end(
    s: str,
    start: int,
    lim: int,
    fail_box: dict[str, Any] | None,
    allow_tilde: bool = False,
    check_ws_quote: bool = False,
    allow_punc: bool = False,
) -> int:
    eff_lim = lim
    if check_ws_quote:
        if (
            fail_box is not None
            and "ws_base" in fail_box
            and fail_box["ws_base"] <= start <= fail_box["ws_lim"]
        ):
            eff_lim = min(lim, fail_box["ws_lim"])
        else:
            wm = _RE_PII_WS_ONLY.search(s, start)
            w = wm.start() if wm is not None else len(s)
            if fail_box is not None:
                fail_box["ws_base"] = start
                fail_box["ws_lim"] = w
            eff_lim = min(lim, w)
    if fail_box is not None:
        if fail_box.get("f_lim") != eff_lim or fail_box.get("f_punc") != allow_punc:
            fail_box["f"] = -1
            fail_box["f_lim"] = eff_lim
            fail_box["f_punc"] = allow_punc
        if start < fail_box["f"]:
            return -1
    pt = start
    while pt < eff_lim:
        prev = pt
        while pt < eff_lim and (s[pt] in ")]}|" or (allow_tilde and s[pt] == "~") or (allow_punc and s[pt] in ",;.!")):
            if s[pt] == "]" and pt + 1 < eff_lim and s[pt + 1] == "(":
                if fail_box is not None and pt > fail_box["f"]:
                    fail_box["f"] = pt
                return -1
            pt += 1
        if pt < eff_lim and s[pt] == "[":
            if s.startswith("[DEFANGED_DELIMITER]", pt):
                pt += 20
                continue
            if s.startswith("[img:DEFANGED_DELIMITER]", pt):
                pt += 24
                continue
        if pt < eff_lim and s[pt] == ">":
            while pt < eff_lim and s[pt] == ">":
                pt += 1
            continue
        if pt < eff_lim and s[pt] == "<":
            g = pt + 1
            while g < eff_lim and s[g] not in "><\"'/\\?#":
                g += 1
            if g < eff_lim and s[g] == ">":
                pt = g + 1
                continue
            if g < eff_lim and s[g] == "<":
                cm = fail_box.get("cm") if fail_box is not None else None
                if (
                    fail_box is None
                    or cm is None
                    or fail_box.get("cm_lim") != eff_lim
                    or pt < fail_box.get("cm_base", 0)
                ):
                    base = fail_box["base"] if (fail_box is not None and "base" in fail_box and fail_box["base"] <= pt) else pt
                    cm = {}
                    stk: list[int] = []
                    for p_i in range(base, eff_lim):
                        pc = s[p_i]
                        if pc in "\"'/\\?#":
                            stk.clear()
                        elif pc == "<":
                            stk.append(p_i)
                        elif pc == ">" and stk:
                            cm[stk.pop()] = p_i + 1
                    if fail_box is not None:
                        fail_box["cm"] = cm
                        fail_box["cm_lim"] = eff_lim
                        fail_box["cm_base"] = base
                close_after = cm.get(pt)
                if close_after is not None:
                    pt = close_after
                    continue
            if fail_box is not None and pt > fail_box["f"]:
                fail_box["f"] = pt
            return -1
        if pt == prev:
            break
    ok = pt < eff_lim and (
        s[pt] in "/\\"
        or (
            s[pt] in "?#"
            and pt + 1 < eff_lim
            and (not check_ws_quote or (s[pt + 1] not in _JS_WS_SET and s[pt + 1] not in "\"'"))
        )
    )
    if ok:
        return pt
    if fail_box is not None and pt > fail_box["f"]:
        fail_box["f"] = pt
    return -1


def _pipe_pii_gt_path_end_cached(
    s: str, pipe_idx: int, lim: int, fail_box: dict[str, Any], check_ws_quote: bool = False
) -> int:
    eff_lim = lim
    if check_ws_quote:
        if "ws_base" in fail_box and fail_box["ws_base"] <= pipe_idx <= fail_box["ws_lim"]:
            eff_lim = min(lim, fail_box["ws_lim"])
        else:
            wm = _RE_PII_WS_ONLY.search(s, pipe_idx)
            w = wm.start() if wm is not None else len(s)
            fail_box["ws_base"] = pipe_idx
            fail_box["ws_lim"] = w
            eff_lim = min(lim, w)
    if fail_box.get("pf_lim") != eff_lim:
        fail_box["pf"] = -1
        fail_box["pf_lim"] = eff_lim
    if pipe_idx < fail_box["pf"]:
        return -1
    k = pipe_idx
    while k < eff_lim and s[k] == "|":
        k += 1
    if k >= eff_lim or s[k] != ">":
        if k > fail_box["pf"]:
            fail_box["pf"] = k
        return -1
    while k < eff_lim and s[k] == ">":
        k += 1
    r = _skip_pii_closer_chain_end(s, k, eff_lim, fail_box, False, check_ws_quote)
    if r == -1 and fail_box["f"] > fail_box["pf"]:
        fail_box["pf"] = fail_box["f"]
    return r


def _has_pii_direct_orphan_col(s: str, p: int, r_end: int) -> bool:
    if p >= r_end or s[p] != ":" or p + 1 >= r_end or s[p + 1] in "/\\?#)]}|":
        return False
    return _RE_PII_DIRECT_ORPHAN_EXEMPT.match(s[p + 1 : min(r_end, p + 48)]) is None


def _has_pii_angle_chain_orphan_col(s: str, p_idx: int, r_end: int, memo: list[int]) -> bool:
    if p_idx >= r_end or s[p_idx] not in "<>([:":
        return False
    if memo[0] != -1 and memo[0] <= p_idx < memo[1]:
        if memo[4] == 0 or p_idx < memo[7]:
            return memo[2] >= p_idx
        if memo[3] < p_idx:
            return False
        if memo[2] >= p_idx:
            return True
    k = p_idx
    hit = -1
    hit_all = -1
    ended_unclosed = 0
    uncl_start = -1
    while k < r_end:
        ch = s[k]
        if ch == ">":
            while k < r_end and s[k] == ">":
                k += 1
            continue
        if ch == ":":
            if _has_pii_direct_orphan_col(s, k, r_end):
                hit = k
                if k > hit_all:
                    hit_all = k
                break
            cm = _RE_PII_CHAIN_COLON_CONT.match(s[k + 1 : min(r_end, k + 48)])
            if cm is not None:
                k += 1 + len(cm.group(1))
                continue
            break
        if ch in "([<":
            dm = _RE_PII_CHAIN_DEFANGED_TOK.match(s, k, min(r_end, k + 32))
            if dm is not None:
                k = dm.end()
                continue
        if ch != "<":
            break
        o = k
        while o < r_end and s[o] == "<":
            o += 1
        if o < r_end and _is_pii_inner_angle_url(s, o, r_end):
            if memo[5] == -2 or o < memo[8] or (memo[5] != -1 and o > memo[5]):
                memo[8] = o
                memo[5] = s.find(">", o)
            if memo[6] == -2 or o < memo[9] or (memo[6] != -1 and o > memo[6]):
                memo[9] = o
                memo[6] = s.find("<", o)
            gt = memo[5]
            lt = memo[6]
            if gt != -1 and gt < r_end and (lt == -1 or lt >= r_end or gt < lt):
                ge = gt
                while ge < r_end and s[ge] == ">":
                    ge += 1
                k = ge
                continue
            if gt == -1 or gt >= r_end:
                break
        d = 1
        m = k + 1
        seen_delim = False
        saw_nested_close = False
        hit_before_delim = -1
        hit_any = -1
        while m < r_end and d > 0:
            mc = s[m]
            if mc == "<":
                d += 1
                m += 1
                continue
            if mc == ">":
                if d >= 2:
                    saw_nested_close = True
                d -= 1
                m += 1
                continue
            if mc == ":":
                if (
                    m + 1 < r_end
                    and s[m + 1] not in "/\\?#)]}|>"
                    and (
                        s[m + 1] == "<"
                        or _RE_PII_INNER_ORPHAN_EXEMPT.match(s[m + 1 : min(r_end, m + 48)]) is None
                    )
                ):
                    hit_any = m
                    if not seen_delim or d >= 2 or saw_nested_close:
                        hit_before_delim = m
            elif d == 1 and mc in "/\\?#)]}|":
                seen_delim = True
            m += 1
        if hit_any > hit_all:
            hit_all = hit_any
        if d == 0:
            if hit_any > hit:
                hit = hit_any
            k = m
            continue
        if hit_before_delim > hit:
            hit = hit_before_delim
        ended_unclosed = 1
        uncl_start = k
        k = m
        break
    if not ended_unclosed and k < r_end:
        tail_auth_col = False
        pf_box: dict[str, Any] = {"f": -1, "base": p_idx}
        if (
            k > p_idx
            and not _is_pii_inner_angle_url(s, k, r_end)
            and _RE_PII_AFTER_DELIM_SCHEME.match(s, k, min(r_end, k + 13)) is None
        ):
            t_i = k
            has_c = False
            while (
                t_i < r_end
                and s[t_i] not in "/\\?#)]}|<>@\"'"
                and not (
                    s[t_i] == "["
                    and (s.startswith("[DEFANGED_DELIMITER]", t_i) or s.startswith("[img:DEFANGED_DELIMITER]", t_i))
                )
            ):
                if s[t_i] == ":":
                    has_c = True
                t_i += 1
            if has_c and t_i < r_end:
                has_path_tail = (
                    s[t_i] in "/\\"
                    or (s[t_i] in "?#" and t_i + 1 < r_end)
                    or (s[t_i] == "|" and _pipe_pii_gt_path_end_cached(s, t_i, r_end, pf_box) != -1)
                    or (s[t_i] in "><[" and _skip_pii_closer_chain_end(s, t_i, r_end, pf_box, True) != -1)
                )
                if has_path_tail:
                    se = t_i
                    for c_i in range(t_i - 1, k - 1, -1):
                        if s[c_i] == ":":
                            sg = s[c_i + 1 : se]
                            if (
                                sg
                                and not (1 <= len(sg) <= 5 and sg.isascii() and sg.isdigit())
                                and _RE_PII_INNER_ORPHAN_EXEMPT.match(s[c_i + 1 : min(r_end, c_i + 48)]) is None
                            ):
                                tail_auth_col = True
                                break
                            se = c_i
        if _has_pii_direct_orphan_col(s, k, r_end) or tail_auth_col or (
            k > p_idx
            and (
                s[k] in "/\\"
                or (s[k] in "?#" and k + 1 < r_end)
                or (s[k] == "|" and _pipe_pii_gt_path_end_cached(s, k, r_end, pf_box) != -1)
            )
        ):
            hit = k
            if k > hit_all:
                hit_all = k
    if k > memo[1] or memo[0] == -1 or (memo[4] == 1 and (not ended_unclosed or uncl_start > memo[7])):
        memo[0] = p_idx
        memo[1] = k
        memo[2] = hit
        memo[3] = hit_all
        memo[4] = ended_unclosed
        memo[7] = uncl_start
    return hit >= p_idx


def _is_pii_benign_html_break_at(st: str, pos: int, after_idx: int, first_colon: int, ws_end: int, chain_memo: list[int], is_ipv6_host: bool = False) -> bool:
    if st[pos] == ">":
        if first_colon < after_idx:
            host_part = st[after_idx:pos]
            if not (is_ipv6_host or "." in host_part or host_part.lower() == "localhost"):
                return False
        else:
            if first_colon == pos - 1:
                return False
            host_part = st[after_idx:first_colon]
            port_part = st[first_colon + 1 : pos]
            if not (bool(re.fullmatch(r"\d{1,5}", port_part)) and (is_ipv6_host or "." in host_part or host_part.lower() == "localhost")):
                return False
        return not _has_pii_angle_chain_orphan_col(st, pos, ws_end, chain_memo)
    if st[pos] != "<":
        return False
    tm = _RE_PII_SAFE_HTML_TAG.match(st[pos : pos + 16])
    if tm is None:
        return False
    if first_colon >= after_idx:
        if first_colon == pos - 1:
            return False
        host_part = st[after_idx:first_colon]
        port_part = st[first_colon + 1 : pos]
        if not (bool(re.fullmatch(r"\d{1,5}", port_part)) and (is_ipv6_host or "." in host_part or host_part.lower() == "localhost")):
            return False
    after_tag = pos + tm.end()
    if after_tag < ws_end and (st[after_tag] in "/\\" or (st[after_tag] in "?#" and after_tag + 1 < ws_end)):
        return False
    return not _has_pii_angle_chain_orphan_col(st, after_tag, ws_end, chain_memo)
_RE_PII_ORPHAN_STOP = re.compile(r"[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff\"'<>]")
_RE_PII_WS_ONLY = re.compile(r"[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]")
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
    r"(?<![A-Za-z0-9_:/\\])(?:(\/(?:Users|home)\/)([A-Za-z0-9._-]{1,48})(\/)?|([A-Za-z]:\\Users\\)([A-Za-z0-9._-]{1,48})(\\)?)"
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
    if not host_port or host_port.startswith(":"):
        return f"[redacted]{host_port or ''}"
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
    _re_example_ph = re.compile(
        r"^(?:(?:my|your|test|dummy|fake|sample)[_.-]?)?example(?:[_.-]?(?:pass(?:word)?|secret|token|key|api[_.-]?key|auth|cred(?:ential)?|user|value|string|1234?5?6?|0+))?$",
        re.IGNORECASE | re.ASCII,
    )

    def _is_valid_pii_host_len(h: str) -> bool:
        n_h = len(h)
        max_len = 759 if "%" in h else 253
        return 1 <= n_h <= max_len

    def _is_likely_single_token_userinfo(u: str) -> bool:
        if 2 <= len(u) <= 128 and (u.endswith(("<", ">")) or "#" in u):
            return True
        if not (8 <= len(u) <= 128):
            return False
        low = u.lower()
        if "@" not in u and (low in PLACEHOLDER_PASSWORDS or bool(_re_example_ph.match(low)) or re.fullmatch(r"[*xX]+", u)):
            return False
        return (
            any("0" <= c <= "9" for c in u)
            or (any("A" <= c <= "Z" for c in u) and any("a" <= c <= "z" for c in u))
            or any(c in "_~+=-" for c in u)
            or len(u) >= 16
        )

    if "@" in src:
        n_src = len(src)

        def _scan_pii_authority(
            auth_start: int, scan_limit: int, has_slashes: bool = True, scheme: str = "", url_start: int = -1
        ) -> tuple[int, bool]:
            if url_start < 0:
                url_start = auth_start
            auth_end = auth_start
            seen_colon = False
            in_b = 0
            in_p = 0
            in_c = 0
            stopped_early = False
            host_start = auth_start
            host_dirty = False
            cred_memo = [-1, -1, -1, -1, 0, -1]

            def _is_host_done(idx: int) -> bool:
                return (not host_dirty) and 0 < idx - host_start <= 260 and (_RE_PLAIN_PII_HOST.match(src[host_start:idx]) is not None)

            def _should_break_host(idx: int, next_idx: int) -> bool:
                return _is_host_done(idx) and not _continues_pii_cred_authority(src, next_idx, scan_limit, cred_memo)

            qk0 = _is_pii_quoted_start(src, auth_end, url_start, scan_limit)
            if qk0 > auth_end:
                auth_end = qk0
                host_dirty = True

            while auth_end < scan_limit:
                ch = src[auth_end]
                if ch == "#":
                    if in_b > 0 or _continues_pii_cred_authority(src, auth_end + 1, scan_limit, cred_memo):
                        host_dirty = True
                        auth_end += 1
                        continue
                    stopped_early = True
                    break
                if ch in _JS_WS_SET or ch in "/?\"'\\":
                    stopped_early = True
                    break
                if ch == ">":
                    if (
                        _should_break_host(auth_end, auth_end + 1)
                        or _RE_PII_AFTER_DELIM_SCHEME.match(src, auth_end + 1, min(scan_limit, auth_end + 13)) is not None
                    ):
                        stopped_early = True
                        break
                    host_dirty = True
                    auth_end += 1
                    continue
                if ch == "@":
                    host_start = auth_end + 1
                    host_dirty = False
                    auth_end += 1
                    continue
                if ch == "<":
                    k = auth_end + 1
                    while k < scan_limit and src[k] not in _JS_WS_SET and src[k] not in "><@":
                        k += 1
                    if k < scan_limit and src[k] == ">":
                        g_end = k
                        while g_end < scan_limit and src[g_end] == ">":
                            g_end += 1
                        if _should_break_host(auth_end, g_end):
                            stopped_early = True
                            break
                        if g_end < scan_limit:
                            host_dirty = True
                            auth_end = g_end
                            continue
                    if _RE_PII_AFTER_DELIM_SCHEME.match(src, auth_end + 1, min(scan_limit, auth_end + 13)) is not None:
                        stopped_early = True
                        break
                    host_dirty = True
                    auth_end += 1
                    continue
                if ch == "[":
                    in_b += 1
                elif ch == "]":
                    if in_b > 0:
                        in_b -= 1
                    elif (
                        (auth_end + 1 < scan_limit and src[auth_end + 1] == "(")
                        or _should_break_host(auth_end, auth_end + 1)
                        or _RE_PII_AFTER_DELIM_SCHEME.match(src, auth_end + 1, min(scan_limit, auth_end + 13)) is not None
                    ):
                        stopped_early = True
                        break
                    else:
                        host_dirty = True
                elif ch == "(":
                    in_p += 1
                elif ch == ")":
                    if in_p > 0:
                        in_p -= 1
                    elif (
                        _should_break_host(auth_end, auth_end + 1)
                        or _RE_PII_AFTER_DELIM_SCHEME.match(src, auth_end + 1, min(scan_limit, auth_end + 13)) is not None
                    ):
                        stopped_early = True
                        break
                    else:
                        host_dirty = True
                elif ch == "{":
                    in_c += 1
                elif ch == "}":
                    if in_c > 0:
                        in_c -= 1
                    elif (
                        _should_break_host(auth_end, auth_end + 1)
                        or _RE_PII_AFTER_DELIM_SCHEME.match(src, auth_end + 1, min(scan_limit, auth_end + 13)) is not None
                    ):
                        stopped_early = True
                        break
                    else:
                        host_dirty = True
                elif ch == "|":
                    if (
                        _should_break_host(auth_end, auth_end + 1)
                        or _RE_PII_AFTER_DELIM_SCHEME.match(src, auth_end + 1, min(scan_limit, auth_end + 13)) is not None
                    ):
                        stopped_early = True
                        break
                    host_dirty = True
                elif ch in ";,":
                    if (
                        _should_break_host(auth_end, auth_end + 1)
                        or _RE_PII_AFTER_DELIM_SCHEME.match(src, auth_end + 1, min(scan_limit, auth_end + 13)) is not None
                        or (
                            not seen_colon
                            and (
                                not _continues_pii_cred_authority(src, auth_end + 1, scan_limit, cred_memo)
                                or (not has_slashes and scheme == "file")
                            )
                        )
                    ):
                        stopped_early = True
                        break
                    host_dirty = True
                if ch == ":":
                    seen_colon = True
                auth_end += 1
            return auth_end, stopped_early

        next_at = src.find("@")
        no_at_stop_until = -1
        pos_uri = 0
        while pos_uri <= n_src:
            m = RE_URI_SCHEME.search(src, pos_uri)
            if m is None:
                break
            auth_start = m.end()
            pos_uri = auth_start
            lead_len = 0
            scheme = ""
            if m.group(1):
                sp = _split_pii_scheme_prefix(m.group(1))
                if sp is None:
                    continue
                lead_len = sp[0]
                scheme = sp[1].lower()
            else:
                scheme = (m.group(2) or m.group(3)).lower()
            span_start = m.start() + lead_len
            if auth_start < no_at_stop_until:
                if no_at_stop_until - 72 > pos_uri:
                    pos_uri = no_at_stop_until - 72
                continue
            if next_at < auth_start:
                next_at = src.find("@", auth_start)
                if next_at == -1:
                    break
            scan_limit = min(n_src, auth_start + 1024)
            if next_at >= scan_limit:
                pos_uri = max(auth_start, next_at - 1024)
                continue
            has_slashes = bool(m.group(1) or m.group(2))
            auth_end, stopped_early = _scan_pii_authority(auth_start, scan_limit, has_slashes, scheme, span_start)
            if auth_end <= next_at:
                if stopped_early and auth_end > no_at_stop_until:
                    no_at_stop_until = auth_end
                continue
            if auth_end <= auth_start:
                continue
            authority = src[auth_start:auth_end]
            orig_last_at = authority.rfind("@")
            if orig_last_at <= 0:
                if orig_last_at == 0 and auth_start + 1 > no_at_stop_until:
                    no_at_stop_until = auth_start + 1
                continue
            at_idx = orig_last_at
            saw_valid_host = False
            last_jump_target = -1
            valid_tries = 0
            matched_cand = None
            has_tail_after_auth = auth_end < n_src and (
                src[auth_end] in "/\\"
                or (src[auth_end] in "?#" and auth_end + 1 < n_src and not src[auth_end + 1].isspace() and src[auth_end + 1] not in "\"'<>")
            )
            while at_idx > 0 and valid_tries < 8:
                raw_after_at = authority[at_idx + 1 :]
                hm = _match_host_port_prefix(raw_after_at) if raw_after_at else None
                host_span_len = len(hm[0]) if hm is not None else len(raw_after_at)
                angle_empty_ok = False
                if hm is None and raw_after_at and raw_after_at[0] in "<>":
                    tag_lead = re.match(r"^(?:<[^<>\s@\"'/\\?#]*>+|>+)+", raw_after_at)
                    if tag_lead is not None and tag_lead.end() < len(raw_after_at):
                        hm2 = _match_host_port_prefix(raw_after_at[tag_lead.end() :])
                        if hm2 is not None:
                            hm = hm2
                            host_span_len = tag_lead.end() + len(hm2[0])
                            while host_span_len < len(raw_after_at) and raw_after_at[host_span_len] == ">":
                                host_span_len += 1
                    if hm is None:
                        lead_len = 0
                        while lead_len < len(raw_after_at) and raw_after_at[lead_len] in "<>":
                            lead_len += 1
                        if lead_len < len(raw_after_at):
                            hm2 = _match_host_port_prefix(raw_after_at[lead_len:])
                            if hm2 is not None:
                                hm = hm2
                                host_span_len = lead_len + len(hm2[0])
                                while host_span_len < len(raw_after_at) and raw_after_at[host_span_len] == ">":
                                    host_span_len += 1
                    if hm is None and has_tail_after_auth and re.fullmatch(r"(?:<[^<>\s@\"'/\\?#]*>|[<>])+(?::\d{1,5})?", raw_after_at) is not None:
                        angle_empty_ok = True
                        host_span_len = len(raw_after_at)
                next_search_before = at_idx
                trailing_closer_or_empty = (hm is None) and (len(raw_after_at) == 0 or raw_after_at[0] in ")]}|")
                if trailing_closer_or_empty:
                    host_span_len = 0
                short_or_empty_ok = (
                    trailing_closer_or_empty
                    or (
                        has_tail_after_auth
                        and (
                            len(raw_after_at) == 0
                            or angle_empty_ok
                            or (len(raw_after_at) >= 2 and raw_after_at[0] == ":" and raw_after_at[1:].isascii() and raw_after_at[1:].isdigit() and len(raw_after_at) <= 6)
                            or (hm is not None and len(hm[1]) <= 253)
                        )
                    )
                    or (
                        hm is not None
                        and len(hm[1]) <= 253
                        and host_span_len < len(raw_after_at)
                        and raw_after_at[host_span_len] in ":<>[](){}|"
                    )
                )
                if (hm and _is_valid_pii_host_len(hm[1])) or short_or_empty_ok:
                    saw_valid_host = True
                    host_port = hm[0] if hm else ("" if (angle_empty_ok or trailing_closer_or_empty) else raw_after_at)
                    span_end = auth_start + at_idx + 1 + host_span_len
                    userinfo = authority[:at_idx]
                    colon_idx = userinfo.find(":")
                    if colon_idx < 0:
                        if not trailing_closer_or_empty or has_tail_after_auth:
                            if len(userinfo) > 128:
                                if 129 < next_search_before:
                                    next_search_before = 129
                            else:
                                valid_tries += 1
                                if _is_likely_single_token_userinfo(userinfo):
                                    matched_cand = (span_end, host_port, False)
                                    break
                    else:
                        user = userinfo[:colon_idx]
                        pwd = userinfo[colon_idx + 1 :]
                        if len(user) <= 128 and 2 <= len(pwd) <= 128:
                            valid_tries += 1
                            low_pwd = pwd.lower()
                            is_ex_ph = bool(_re_example_ph.match(low_pwd))
                            is_ph = (
                                ("@" not in pwd)
                                and (low_pwd in PLACEHOLDER_PASSWORDS or is_ex_ph or bool(re.fullmatch(r"[*xX]+", pwd)))
                            ) or (
                                trailing_closer_or_empty and (not has_tail_after_auth) and len(pwd) <= 5 and pwd.isascii() and pwd.isdigit()
                            )
                            if not is_ph:
                                matched_cand = (span_end, host_port, True)
                                break
                            if is_ex_ph:
                                last_ex = userinfo.lower().rfind("example")
                                if last_ex >= 0 and auth_start + last_ex + 1 > last_jump_target:
                                    last_jump_target = auth_start + last_ex + 1
                        elif len(user) > 128 or len(pwd) > 128:
                            abs_last_at = auth_start + at_idx
                            jt = max(0, abs_last_at - 258)
                            if len(pwd) > 128:
                                min_valid_colon = abs_last_at - 129
                                if min_valid_colon > auth_start:
                                    colon_before_win = src.rfind(":", auth_start, min_valid_colon)
                                    if colon_before_win >= auth_start:
                                        jt = max(jt, colon_before_win + 1)
                                max_pass_at = colon_idx + 130
                                if max_pass_at < next_search_before:
                                    next_search_before = max_pass_at
                            elif len(user) > 128:
                                if colon_idx < next_search_before:
                                    next_search_before = colon_idx
                            if jt > last_jump_target:
                                last_jump_target = jt
                        else:
                            valid_tries += 1
                at_idx = authority.rfind("@", 0, next_search_before) if next_search_before > 0 else -1
            if matched_cand is None:
                if not saw_valid_host and at_idx <= 0:
                    if auth_start + orig_last_at + 1 > no_at_stop_until:
                        no_at_stop_until = auth_start + orig_last_at + 1
                elif last_jump_target > no_at_stop_until and at_idx <= 0:
                    no_at_stop_until = last_jump_target
                continue
            span_end, host_port, has_colon = matched_cand
            safe_host = _mask_host_port(host_port)
            mask_mid = "***:****@" if has_colon else "****@"
            safe_scheme = "redacted-scheme" if (len(scheme) > 25 or _RE_PII_SECRET_SCHEME.search(scheme) is not None) else scheme
            push_match(span_start, span_end, "SOPHON-PII-001", "credentialed_uri", "high", f"{safe_scheme}://{mask_mid}{safe_host}")
            pos_uri = span_end

        next_at = src.find("@")
        no_at_stop_until = -1
        pos_rel = 0
        while pos_rel <= n_src:
            m = RE_PROTO_REL_OR_UNC.search(src, pos_rel)
            if m is None:
                break
            prefix = m.group(1)
            auth_start = m.end()
            pos_rel = auth_start
            if m.start() > 0 and src[m.start() - 1] == ":" and _has_pii_scheme_before_colon(src, m.start() - 1):
                continue
            if auth_start < no_at_stop_until:
                if no_at_stop_until - 4 > pos_rel:
                    pos_rel = no_at_stop_until - 4
                continue
            if next_at < auth_start:
                next_at = src.find("@", auth_start)
                if next_at == -1:
                    break
            scan_limit = min(n_src, auth_start + 1024)
            if next_at >= scan_limit:
                pos_rel = max(auth_start, next_at - 1024)
                continue
            auth_end, stopped_early = _scan_pii_authority(auth_start, scan_limit, True, "", m.start())
            if auth_end <= next_at:
                if stopped_early and auth_end > no_at_stop_until:
                    no_at_stop_until = auth_end
                continue
            if auth_end <= auth_start:
                continue
            authority = src[auth_start:auth_end]
            orig_last_at = authority.rfind("@")
            if orig_last_at <= 0:
                if orig_last_at == 0 and auth_start + 1 > no_at_stop_until:
                    no_at_stop_until = auth_start + 1
                continue
            at_idx = orig_last_at
            saw_valid_host = False
            last_jump_target = -1
            valid_tries = 0
            matched_cand = None
            has_tail_after_auth = auth_end < n_src and (
                src[auth_end] in "/\\"
                or (src[auth_end] in "?#" and auth_end + 1 < n_src and not src[auth_end + 1].isspace() and src[auth_end + 1] not in "\"'<>")
            )
            while at_idx > 0 and valid_tries < 8:
                raw_after_at = authority[at_idx + 1 :]
                hm = _match_host_port_prefix(raw_after_at) if raw_after_at else None
                host_span_len = len(hm[0]) if hm is not None else len(raw_after_at)
                angle_empty_ok = False
                if hm is None and raw_after_at and raw_after_at[0] in "<>":
                    tag_lead = re.match(r"^(?:<[^<>\s@\"'/\\?#]*>+|>+)+", raw_after_at)
                    if tag_lead is not None and tag_lead.end() < len(raw_after_at):
                        hm2 = _match_host_port_prefix(raw_after_at[tag_lead.end() :])
                        if hm2 is not None:
                            hm = hm2
                            host_span_len = tag_lead.end() + len(hm2[0])
                            while host_span_len < len(raw_after_at) and raw_after_at[host_span_len] == ">":
                                host_span_len += 1
                    if hm is None:
                        lead_len = 0
                        while lead_len < len(raw_after_at) and raw_after_at[lead_len] in "<>":
                            lead_len += 1
                        if lead_len < len(raw_after_at):
                            hm2 = _match_host_port_prefix(raw_after_at[lead_len:])
                            if hm2 is not None:
                                hm = hm2
                                host_span_len = lead_len + len(hm2[0])
                                while host_span_len < len(raw_after_at) and raw_after_at[host_span_len] == ">":
                                    host_span_len += 1
                    if hm is None and has_tail_after_auth and re.fullmatch(r"(?:<[^<>\s@\"'/\\?#]*>|[<>])+(?::\d{1,5})?", raw_after_at) is not None:
                        angle_empty_ok = True
                        host_span_len = len(raw_after_at)
                next_search_before = at_idx
                trailing_closer_or_empty = (hm is None) and (len(raw_after_at) == 0 or raw_after_at[0] in ")]}|")
                if trailing_closer_or_empty:
                    host_span_len = 0
                short_or_empty_ok = (
                    trailing_closer_or_empty
                    or (
                        has_tail_after_auth
                        and (
                            len(raw_after_at) == 0
                            or angle_empty_ok
                            or (len(raw_after_at) >= 2 and raw_after_at[0] == ":" and raw_after_at[1:].isascii() and raw_after_at[1:].isdigit() and len(raw_after_at) <= 6)
                            or (hm is not None and len(hm[1]) <= 253)
                        )
                    )
                    or (
                        hm is not None
                        and len(hm[1]) <= 253
                        and host_span_len < len(raw_after_at)
                        and raw_after_at[host_span_len] in ":<>[](){}|"
                    )
                )
                if (hm and _is_valid_pii_host_len(hm[1])) or short_or_empty_ok:
                    saw_valid_host = True
                    host_port = hm[0] if hm else ("" if (angle_empty_ok or trailing_closer_or_empty) else raw_after_at)
                    span_end = auth_start + at_idx + 1 + host_span_len
                    userinfo = authority[:at_idx]
                    colon_idx = userinfo.find(":")
                    if colon_idx < 0:
                        if not trailing_closer_or_empty or has_tail_after_auth:
                            if len(userinfo) > 128:
                                if 129 < next_search_before:
                                    next_search_before = 129
                            else:
                                valid_tries += 1
                                if _is_likely_single_token_userinfo(userinfo):
                                    matched_cand = (span_end, host_port, False)
                                    break
                    else:
                        user = userinfo[:colon_idx]
                        pwd = userinfo[colon_idx + 1 :]
                        if len(user) <= 128 and 2 <= len(pwd) <= 128:
                            valid_tries += 1
                            low_pwd = pwd.lower()
                            is_ex_ph = bool(_re_example_ph.match(low_pwd))
                            is_ph = (
                                ("@" not in pwd)
                                and (low_pwd in PLACEHOLDER_PASSWORDS or is_ex_ph or bool(re.fullmatch(r"[*xX]+", pwd)))
                            ) or (
                                trailing_closer_or_empty and (not has_tail_after_auth) and len(pwd) <= 5 and pwd.isascii() and pwd.isdigit()
                            )
                            if not is_ph:
                                matched_cand = (span_end, host_port, True)
                                break
                            if is_ex_ph:
                                last_ex = userinfo.lower().rfind("example")
                                if last_ex >= 0 and auth_start + last_ex + 1 > last_jump_target:
                                    last_jump_target = auth_start + last_ex + 1
                        elif len(user) > 128 or len(pwd) > 128:
                            abs_last_at = auth_start + at_idx
                            jt = max(0, abs_last_at - 258)
                            if len(pwd) > 128:
                                min_valid_colon = abs_last_at - 129
                                if min_valid_colon > auth_start:
                                    colon_before_win = src.rfind(":", auth_start, min_valid_colon)
                                    if colon_before_win >= auth_start:
                                        jt = max(jt, colon_before_win + 1)
                                max_pass_at = colon_idx + 130
                                if max_pass_at < next_search_before:
                                    next_search_before = max_pass_at
                            elif len(user) > 128:
                                if colon_idx < next_search_before:
                                    next_search_before = colon_idx
                            if jt > last_jump_target:
                                last_jump_target = jt
                        else:
                            valid_tries += 1
                at_idx = authority.rfind("@", 0, next_search_before) if next_search_before > 0 else -1
            if matched_cand is None:
                if not saw_valid_host and at_idx <= 0:
                    if auth_start + orig_last_at + 1 > no_at_stop_until:
                        no_at_stop_until = auth_start + orig_last_at + 1
                elif last_jump_target > no_at_stop_until and at_idx <= 0:
                    no_at_stop_until = last_jump_target
                continue
            span_end, host_port, has_colon = matched_cand
            masked_prefix = "UNC://" if prefix.startswith("\\\\") else "//"
            safe_host = _mask_host_port(host_port)
            mask_mid = "***:****@" if has_colon else "****@"
            push_match(m.start(), span_end, "SOPHON-PII-001", "credentialed_uri", "high", f"{masked_prefix}{mask_mid}{safe_host}")
            pos_rel = span_end

    # SOPHON-PII-001a: Secret-in-scheme URIs even without valid '@' credential
    if "://" in src or ":\\\\" in src:
        pos_sec = 0
        n_src_s = len(src)
        while pos_sec <= n_src_s:
            m = RE_URI_SCHEME.search(src, pos_sec)
            if m is None:
                break
            after_sch = m.end()
            pos_sec = after_sch
            if not m.group(1):
                continue
            sp = _split_pii_scheme_prefix(m.group(1))
            if sp is None or not sp[2]:
                continue
            span_start = m.start() + sp[0]
            end = _extend_credentialed_uri_end(src, span_start, after_sch)
            if end == after_sch:
                k = after_sch
                while k < n_src_s and src[k] not in _JS_WS_SET and src[k] not in "\"'<>)]}|":
                    k += 1
                end = k
            push_match(span_start, end, "SOPHON-PII-001", "credentialed_uri", "high", "redacted-scheme://[redacted]")
            pos_sec = max(after_sch, end)

    # SOPHON-PII-001b: @-less / split-run orphan credentialed URIs
    if ":" in src and ("/" in src or "\\" in src or "?" in src or "#" in src or "<" in src or ">" in src or "~" in src):
        o_run_end = -1
        o_ws_end = -1
        o_next_gt = -2
        o_next_lt = -2
        o_next_col = -2
        o_next_at = -2
        no_orphan_until = -1
        no_orphan_lt_until = -1
        o_zero_state = [-1, -1, -2, -2, -1]
        o_chain_memo = [-1, -1, -1, -1, 0, -2, -2, -1, -1, -1]
        o_ang_tok = -1
        o_ang_bf = -1
        o_ang_cm: dict[int, int] | None = None
        o_ang_nc = -1
        run_auth_pipe_fail: dict[str, Any] = {"f": -1, "base": -1}
        run_span_pipe_fail: dict[str, Any] = {"f": -1, "base": -1}
        pos_orph = 0
        src_len = len(src)
        while pos_orph < src_len:
            m = _RE_PII_ORPHAN_CRED_PREFIX.search(src, pos_orph)
            if m is None:
                break
            lead = ""
            sch = ""
            if m.group(1):
                sp = _split_pii_scheme_prefix(m.group(1))
                if sp is None:
                    pos_orph = m.start() + len(m.group(1)) + 1
                    continue
                lead = m.group(1)[: sp[0]]
                sch = sp[1]
            else:
                sch = m.group(3) or m.group(6) or ""
            slashes = m.group(2) or m.group(4) or m.group(5) or ""
            is_zero_slash = bool(m.group(6))
            is_proto_or_unc = bool(m.group(5))
            is_unc_orphan = bool(m.group(5) and m.group(5).startswith("\\\\"))
            url_start = m.start() + len(lead)
            after_idx = m.end()
            if after_idx >= src_len:
                break
            qk_orph = _is_pii_quoted_start(src, after_idx, url_start, src_len)
            if is_zero_slash and qk_orph == -1 and not _has_pii_zero_slash_orphan_ok(src, after_idx, o_zero_state):
                pos_orph = after_idx
                continue
            if is_proto_or_unc and url_start > 0 and src[url_start - 1] == ":" and _has_pii_scheme_before_colon(src, url_start - 1):
                pos_orph = after_idx
                continue
            has_lead_lt = url_start > 0 and src[url_start - 1] == "<"
            if after_idx < no_orphan_until or (has_lead_lt and after_idx < no_orphan_lt_until):
                pos_orph = after_idx
                continue
            if sch and _RE_PII_ALREADY_DEF_SCHEME.match(sch) and _RE_PII_SECRET_SCHEME.search(sch) is None and src.startswith("[redacted]", after_idx):
                pos_orph = after_idx
                continue
            if sch.lower() == "file" and (len(slashes) >= 3 or bool(re.match(r"^[A-Za-z]:[\\/]", src[after_idx : after_idx + 3]))):
                pos_orph = after_idx
                continue
            scan_from = qk_orph if qk_orph > after_idx else after_idx
            is_ipv6_host = False
            if src[after_idx] == "[":
                im = _RE_PII_IPV6_LIT_AT.match(src[after_idx : min(src_len, after_idx + 66)])
                if im is not None:
                    scan_from = after_idx + im.end()
                    is_ipv6_host = True
                else:
                    phm = _RE_PII_SKIP_PH_AT.match(src[after_idx : min(src_len, after_idx + 80)])
                    if phm is not None:
                        scan_from = after_idx + phm.end()
                    elif _RE_PII_PH_AT.match(src[after_idx : min(src_len, after_idx + 32)]) is not None:
                        pos_orph = after_idx
                        continue
            if scan_from >= o_run_end:
                sm = _RE_PII_ORPHAN_STOP.search(src, scan_from)
                o_run_end = sm.start() if sm is not None else src_len
            db = dp = dc = 0
            open_stk: list[list[Any]] = []
            malformed_b = False
            closed_inner_col = -1
            first_bracket_pos = -1
            first_colon = -1
            saw_at = False
            unwrapped_single_slash = False
            auth_end = o_run_end
            extended_angle = False
            auth_unclosed_lt = False

            def _resolve_unclosed_colon() -> None:
                nonlocal first_colon
                if first_colon != -1:
                    return
                for item in open_stk:
                    if item[1] != -1:
                        first_colon = item[1]
                        return

            def _mark_malformed() -> None:
                nonlocal malformed_b
                malformed_b = True
                _resolve_unclosed_colon()

            cur_end = o_run_end
            auth_gt_ok_end = -1
            auth_pipe_fail = run_auth_pipe_fail
            if auth_pipe_fail["base"] < 0 or after_idx < auth_pipe_fail["base"]:
                auth_pipe_fail["base"] = after_idx

            def _scan_auth(from_k: int, to_k: int) -> None:
                nonlocal db, dp, dc, first_colon, saw_at, auth_end, o_run_end, o_ws_end, cur_end, o_next_gt, o_next_lt, o_next_col, o_next_at, o_ang_tok, o_ang_bf, o_ang_cm, o_ang_nc, auth_unclosed_lt, closed_inner_col, first_bracket_pos, auth_gt_ok_end
                k = from_k
                while k < to_k:
                    ch = src[k]
                    if ch == "@" and not unwrapped_single_slash:
                        saw_at = True
                        auth_end = k
                        return
                    if ch in "\"'":
                        auth_end = k
                        return
                    if ch in "[(<":
                        rm = _RE_PII_RAW_INST_SYS_AT.match(src, k, min(src_len, k + 24))
                        if rm is not None:
                            rm_end = rm.end()
                            if rm_end > to_k:
                                if extended_angle:
                                    wmx = _RE_PII_WS_ONLY.search(src, rm_end)
                                    o_ws_end = wmx.start() if wmx is not None else src_len
                                    to_k = cur_end = o_ws_end
                                else:
                                    smx = _RE_PII_ORPHAN_STOP.search(src, rm_end)
                                    o_run_end = smx.start() if smx is not None else src_len
                                    to_k = cur_end = o_run_end
                            k = rm_end
                            continue
                    if ch == "<":
                        if o_next_gt != -1 and o_next_gt <= k:
                            o_next_gt = src.find(">", k + 1)
                        if o_next_lt != -1 and o_next_lt <= k:
                            o_next_lt = src.find("<", k + 1)
                        if o_next_gt != -1 and o_next_gt < to_k and (o_next_lt == -1 or o_next_gt < o_next_lt):
                            for t in range(k + 1, o_next_gt):
                                tc = src[t]
                                if tc == "@" and not unwrapped_single_slash:
                                    saw_at = True
                                    auth_end = t
                                    return
                                if tc == ":" and first_colon == -1:
                                    first_colon = t
                            k = o_next_gt + 1
                            continue
                        close_idx = -1
                        if o_next_gt != -1 and o_next_gt < to_k:
                            if o_ang_tok != to_k or o_ang_cm is None or k < o_ang_bf:
                                cm: dict[int, int] = {}
                                stk: list[int] = []
                                for p in range(k, to_k):
                                    pc = src[p]
                                    if pc == "<":
                                        stk.append(p)
                                    elif pc == ">" and stk:
                                        cm[stk.pop()] = p
                                o_ang_tok = to_k
                                o_ang_bf = k
                                o_ang_cm = cm
                                o_ang_nc = -1
                            close_idx = o_ang_cm.get(k, -1)
                        if close_idx != -1:
                            for t in range(k + 1, close_idx):
                                tc = src[t]
                                if tc == "@" and not unwrapped_single_slash:
                                    saw_at = True
                                    auth_end = t
                                    return
                                if tc == ":" and first_colon == -1:
                                    first_colon = t
                            k = close_idx + 1
                            continue
                        if o_next_at != -1 and o_next_at <= k:
                            o_next_at = src.find("@", k + 1)
                        if o_next_col != -1 and o_next_col <= k:
                            o_next_col = src.find(":", k + 1)
                        if (
                            first_colon == -1
                            and (unwrapped_single_slash or o_next_at == -1 or o_next_at >= to_k)
                            and (o_next_col == -1 or o_next_col >= to_k)
                        ):
                            auth_end = to_k
                            return
                        ad = 1
                        nest_col = -1
                        child_col = -1
                        d1_delim = -1
                        saw_nested_close = False
                        auth_unclosed_lt = True
                        for t in range(k + 1, to_k):
                            tc = src[t]
                            if tc == "@" and not unwrapped_single_slash:
                                saw_at = True
                                auth_end = t
                                return
                            if tc == "<":
                                ad += 1
                            elif tc == ">":
                                if ad >= 2:
                                    saw_nested_close = True
                                if ad > 1:
                                    ad -= 1
                            elif tc == ":":
                                if d1_delim == -1:
                                    if nest_col == -1:
                                        nest_col = t
                                elif (ad >= 2 or saw_nested_close) and child_col == -1:
                                    child_col = t
                            elif tc in "/\\?#":
                                if d1_delim == -1 and ad == 1:
                                    d1_delim = t
                                    if nest_col != -1:
                                        if first_colon == -1:
                                            first_colon = nest_col
                                        auth_end = d1_delim
                                        return
                                    if o_ang_tok == to_k and k < o_ang_nc:
                                        auth_end = d1_delim
                                        return
                                elif child_col != -1:
                                    if first_colon == -1:
                                        first_colon = child_col
                                    auth_end = t
                                    return
                        if nest_col != -1 and d1_delim == -1:
                            if first_colon == -1:
                                first_colon = nest_col
                            auth_end = to_k
                            return
                        if child_col != -1:
                            if first_colon == -1:
                                first_colon = child_col
                            auth_end = to_k
                            return
                        if o_ang_tok != to_k:
                            o_ang_tok = to_k
                            o_ang_bf = -1
                            o_ang_cm = None
                            o_ang_nc = -1
                        if to_k > o_ang_nc:
                            o_ang_nc = to_k
                        auth_end = d1_delim if d1_delim != -1 else to_k
                        return
                    if ch in "/\\?#":
                        auth_end = k
                        return
                    if ch == "[":
                        if src.startswith("[REDACTED:", k) or src.startswith("[STRIPPED_INJECTION:", k):
                            auth_end = k
                            return
                        if first_bracket_pos == -1:
                            first_bracket_pos = k
                        db += 1
                        open_stk.append(["[", -1])
                    elif ch == "]":
                        if db > 0:
                            db -= 1
                            if open_stk and open_stk[-1][0] == "[":
                                pop_item = open_stk.pop()
                                if pop_item[1] != -1 and closed_inner_col == -1:
                                    closed_inner_col = pop_item[1]
                            else:
                                _mark_malformed()
                        else:
                            auth_end = k
                            return
                    elif ch == "(":
                        if first_bracket_pos == -1:
                            first_bracket_pos = k
                        dp += 1
                        open_stk.append(["(", -1])
                    elif ch == ")":
                        if dp > 0:
                            dp -= 1
                            if open_stk and open_stk[-1][0] == "(":
                                pop_item = open_stk.pop()
                                if pop_item[1] != -1 and closed_inner_col == -1:
                                    closed_inner_col = pop_item[1]
                            else:
                                _mark_malformed()
                        else:
                            auth_end = k
                            return
                    elif ch == "{":
                        if first_bracket_pos == -1:
                            first_bracket_pos = k
                        dc += 1
                        open_stk.append(["{", -1])
                    elif ch == "}":
                        if dc > 0:
                            dc -= 1
                            if open_stk and open_stk[-1][0] == "{":
                                pop_item = open_stk.pop()
                                if pop_item[1] != -1 and closed_inner_col == -1:
                                    closed_inner_col = pop_item[1]
                            else:
                                _mark_malformed()
                        else:
                            auth_end = k
                            return
                    elif ch == ">" and has_lead_lt:
                        if extended_angle:
                            ge = k
                            while ge < to_k and src[ge] == ">":
                                ge += 1
                            if _has_pii_direct_orphan_col(src, ge, to_k):
                                k = ge
                                continue
                            if db or dp or dc:
                                if ge < auth_gt_ok_end:
                                    k = ge
                                    continue
                                pt_a = _skip_pii_closer_chain_end(src, ge, to_k, auth_pipe_fail, True, True)
                                if pt_a != -1:
                                    auth_gt_ok_end = pt_a
                                    k = ge
                                    continue
                        auth_end = k
                        return
                    elif ch == "|" and not db and not dp and not dc:
                        auth_end = k
                        return
                    elif ch == ":":
                        if not open_stk or malformed_b:
                            if first_colon == -1:
                                first_colon = k
                        elif open_stk[-1][1] == -1:
                            open_stk[-1][1] = k
                    k += 1
                auth_end = to_k

            while True:
                _scan_auth(scan_from, cur_end)
                if saw_at:
                    break
                if (
                    not extended_angle
                    and auth_end == o_run_end
                    and o_run_end < src_len
                    and (src[o_run_end] == "<" or (src[o_run_end] == ">" and (not has_lead_lt or db > 0 or dp > 0 or dc > 0)))
                ):
                    if o_run_end >= o_ws_end:
                        wm = _RE_PII_WS_ONLY.search(src, o_run_end)
                        o_ws_end = wm.start() if wm is not None else src_len
                    open_br_gt = src[o_run_end] == ">" and has_lead_lt and (db > 0 or dp > 0 or dc > 0)
                    open_br_gt_end = -1
                    if open_br_gt:
                        open_br_gt_end = _skip_pii_closer_chain_end(src, o_run_end, o_ws_end, auth_pipe_fail, True, True)
                        if open_br_gt_end > auth_gt_ok_end:
                            auth_gt_ok_end = open_br_gt_end
                    if (
                        open_br_gt_end != -1
                        if open_br_gt
                        else not _is_pii_benign_html_break_at(src, o_run_end, scan_from, first_colon, o_ws_end, o_chain_memo, is_ipv6_host)
                    ):
                        extended_angle = True
                        cur_end = o_ws_end
                        _scan_auth(o_run_end, o_ws_end)
                        if saw_at:
                            break
                _resolve_unclosed_colon()
                if first_colon == -1 and closed_inner_col != -1:
                    has_tail_after_auth = auth_end < src_len and (
                        src[auth_end] in "/\\"
                        or (
                            src[auth_end] in "?#"
                            and auth_end + 1 < src_len
                            and not src[auth_end + 1].isspace()
                        )
                    )
                    pre_b = src[scan_from:first_bracket_pos] if 0 < first_bracket_pos - scan_from <= 260 else ""
                    if has_tail_after_auth or not (pre_b and _RE_PLAIN_PII_HOST.match(pre_b) is not None):
                        first_colon = closed_inner_col
                if (
                    first_colon >= scan_from
                    and auth_end == first_colon + 1
                    and auth_end < cur_end
                    and src[auth_end] in "/\\"
                    and ((auth_end + 1 < cur_end and src[auth_end + 1] in "/\\") or is_zero_slash)
                ):
                    if not (auth_end + 1 < cur_end and src[auth_end + 1] in "/\\"):
                        unwrapped_single_slash = True
                    nxt = auth_end
                    while nxt < cur_end and src[nxt] in "/\\":
                        nxt += 1
                    has_lead_lt = False
                    if (
                        not extended_angle
                        and nxt == cur_end
                        and cur_end < src_len
                        and (src[cur_end] == "<" or src[cur_end] == ">")
                    ):
                        if o_run_end >= o_ws_end:
                            wm = _RE_PII_WS_ONLY.search(src, o_run_end)
                            o_ws_end = wm.start() if wm is not None else src_len
                        extended_angle = True
                        cur_end = o_ws_end
                    if nxt >= cur_end:
                        break
                    if src[nxt] == "[":
                        im2 = _RE_PII_IPV6_LIT_AT.match(src[nxt : min(cur_end, nxt + 66)])
                        if im2 is not None:
                            nxt += im2.end()
                            is_ipv6_host = True
                        else:
                            phm2 = _RE_PII_SKIP_PH_AT.match(src[nxt : min(cur_end, nxt + 80)])
                            if phm2 is not None:
                                nxt += phm2.end()
                            elif _RE_PII_PH_AT.match(src[nxt : min(cur_end, nxt + 32)]) is not None:
                                break
                    scan_from = nxt
                    first_colon = -1
                    db = dp = dc = 0
                    open_stk.clear()
                    malformed_b = False
                    closed_inner_col = -1
                    first_bracket_pos = -1
                    continue
                break
            if saw_at:
                if not has_lead_lt:
                    if auth_end > no_orphan_until:
                        no_orphan_until = auth_end
                elif auth_end > no_orphan_lt_until:
                    no_orphan_lt_until = auth_end
                pos_orph = after_idx
                continue
            if first_colon < scan_from:
                if not has_lead_lt:
                    if auth_end > no_orphan_until:
                        no_orphan_until = auth_end
                elif auth_end > no_orphan_lt_until:
                    no_orphan_lt_until = auth_end
                pos_orph = after_idx
                continue
            pass_part = src[first_colon + 1 : auth_end]
            low_pwd = pass_part.lower()
            if (
                not pass_part
                or (not extended_angle and re.fullmatch(r"\d{1,5}", pass_part) is not None)
                or low_pwd in PLACEHOLDER_PASSWORDS
                or bool(_re_example_ph.match(low_pwd))
                or re.fullmatch(r"[*xX]+", pass_part) is not None
            ):
                if not has_lead_lt:
                    if first_colon > no_orphan_until:
                        no_orphan_until = first_colon
                elif first_colon > no_orphan_lt_until:
                    no_orphan_lt_until = first_colon
                pos_orph = after_idx
                continue

            def _scan_span(from_k: int, to_k: int, init_b: int = 0, init_p: int = 0, init_c: int = 0, init_uncl: bool = False) -> int:
                sb, sp, sc = init_b, init_p, init_c
                in_uncl = init_uncl and not has_lead_lt
                uncl_lim = -1
                nc_pos = -1
                pm_pos = -1
                pm_ok = False
                tilde_fail = -1
                closer_ok_end = -1
                gt_ok_end = -1
                no_span_gt_before = -1
                pipe_no_gt = -1
                pipe_fail = run_span_pipe_fail
                if pipe_fail["base"] < 0 or from_k < pipe_fail["base"]:
                    pipe_fail["base"] = from_k

                def _get_uncl_lim() -> int:
                    nonlocal uncl_lim
                    if uncl_lim == -1:
                        uncl_lim = to_k
                        while uncl_lim > from_k and src[uncl_lim - 1] in "'\" )]}|" and src[uncl_lim - 1] != " ":
                            uncl_lim -= 1
                    return uncl_lim

                def _has_mis_tail(idx: int) -> bool:
                    nonlocal nc_pos, pm_pos, pm_ok, tilde_fail
                    if not (sb or sp or sc) or idx + 1 >= to_k:
                        return False
                    if nc_pos <= idx:
                        nc_pos = idx + 1
                        while nc_pos < to_k and src[nc_pos] in ")]}":
                            nc_pos += 1
                    if nc_pos >= to_k:
                        return False
                    nc = src[nc_pos]
                    if nc == "?":
                        return nc_pos + 1 < to_k and src[nc_pos + 1] not in "\"'"
                    if nc in ",;.!":
                        if pm_pos != nc_pos:
                            pm_pos = nc_pos
                            pk = nc_pos
                            while pk < to_k and src[pk] in ",;.!":
                                pk += 1
                            ok = pk < to_k and (
                                src[pk] in "/\\"
                                or (src[pk] in "?#" and pk + 1 < to_k and src[pk + 1] not in "\"'")
                                or (src[pk] == "|" and _pipe_pii_gt_path_end_cached(src, pk, to_k, pipe_fail, True) != -1)
                                or (
                                    (
                                        src[pk] in "<>"
                                        or (
                                            src[pk] == "["
                                            and (
                                                src.startswith("[DEFANGED_DELIMITER]", pk)
                                                or src.startswith("[img:DEFANGED_DELIMITER]", pk)
                                            )
                                        )
                                    )
                                    and _skip_pii_closer_chain_end(src, pk, to_k, pipe_fail, True, True) != -1
                                )
                            )
                            if not ok and pk < to_k and src[pk] == "~" and pk >= tilde_fail:
                                tk = pk
                                while tk < to_k and src[tk] not in "\"'/\\?#":
                                    tk += 1
                                if tk > pk and src[tk - 1] == "~" and tk < to_k and (
                                    src[tk] in "/\\" or (src[tk] in "?#" and tk + 1 < to_k and src[tk + 1] not in "\"'")
                                ):
                                    ok = True
                                elif tk > tilde_fail:
                                    tilde_fail = tk
                            pm_ok = ok
                        return pm_ok
                    return _RE_PII_AFTER_DELIM_SCHEME.match(src, nc_pos, min(to_k, nc_pos + 13)) is None

                def _can_auth_closer(idx: int) -> bool:
                    nonlocal closer_ok_end
                    if idx < closer_ok_end:
                        return True
                    if idx != from_k:
                        return False
                    ek = _skip_pii_closer_chain_end(src, idx, to_k, pipe_fail, True, True, True)
                    if ek != -1:
                        closer_ok_end = ek
                        return True
                    return False

                delim_fail = [-1, -1, -1]
                k = from_k
                while k < to_k:
                    ch = src[k]
                    if ch in "\"'":
                        if in_uncl and k < _get_uncl_lim():
                            k += 1
                            continue
                        return k
                    if ch == "<":
                        if k >= no_span_gt_before:
                            g = k + 1
                            ad = 1
                            while g < to_k and ad > 0:
                                if src[g] == "<":
                                    ad += 1
                                elif src[g] == ">":
                                    ad -= 1
                                if ad > 0:
                                    g += 1
                            if ad == 0 and g < to_k and src[g] == ">":
                                while g + 1 < to_k and src[g + 1] == ">":
                                    g += 1
                                if not has_lead_lt and g + 1 < to_k:
                                    pt = _skip_pii_closer_chain_end(src, g + 1, to_k, pipe_fail, True, True)
                                    if pt != -1:
                                        k = pt
                                        continue
                                k = g + 1
                                continue
                            no_span_gt_before = g
                        if not has_lead_lt:
                            in_uncl = True
                        k += 1
                        continue
                    if ch == ">":
                        ge = k + 1
                        while ge < to_k and src[ge] == ">":
                            ge += 1
                        if has_lead_lt:
                            is_comment_close = _is_pii_comment_close_gt(src, k, url_start) or (k > url_start and src[k - 1] == "|")
                            if (
                                is_comment_close
                                and ge < to_k
                                and src[ge] not in _JS_WS_SET
                                and src[ge] not in "\"'"
                                and _RE_PII_AFTER_DELIM_SCHEME.match(src, ge, min(to_k, ge + 13)) is None
                            ):
                                k = ge
                                continue
                            if sb or sp or sc:
                                if ge < gt_ok_end:
                                    k = ge
                                    continue
                                pt_g = _skip_pii_closer_chain_end(src, ge, to_k, pipe_fail, True, True)
                                if pt_g != -1:
                                    gt_ok_end = pt_g
                                    k = ge
                                    continue
                            return k
                        pt = _skip_pii_closer_chain_end(src, ge, to_k, pipe_fail, True, True)
                        if pt != -1:
                            k = pt
                            continue
                        k = ge
                        continue
                    if ch == "[":
                        if src.startswith("[REDACTED:", k) or src.startswith("[STRIPPED_INJECTION:", k):
                            return k
                        d_len = 20 if src.startswith("[DEFANGED_DELIMITER]", k) else (24 if src.startswith("[img:DEFANGED_DELIMITER]", k) else 0)
                        if d_len > 0:
                            tok_end = k + d_len
                            pt = _skip_pii_closer_chain_end(src, tok_end, to_k, pipe_fail, True, True)
                            k = pt if pt != -1 else tok_end
                            continue
                        sb += 1
                    elif ch == "]":
                        if sb > 0:
                            sb -= 1
                        elif (in_uncl and k < _get_uncl_lim()) or (
                            not (k + 1 < to_k and src[k + 1] == "(")
                            and (
                                _has_mis_tail(k)
                                or _can_auth_closer(k)
                                or _pii_delim_tail_end(src, k + 1, to_k, delim_fail) != -1
                            )
                        ):
                            k += 1
                            continue
                        else:
                            return k
                    elif ch == "(":
                        sp += 1
                    elif ch == ")":
                        if sp > 0:
                            sp -= 1
                        elif (
                            (in_uncl and k < _get_uncl_lim())
                            or _has_mis_tail(k)
                            or _can_auth_closer(k)
                            or _pii_delim_tail_end(src, k + 1, to_k, delim_fail) != -1
                        ):
                            k += 1
                            continue
                        else:
                            return k
                    elif ch == "{":
                        sc += 1
                    elif ch == "}":
                        if sc > 0:
                            sc -= 1
                        elif (
                            (in_uncl and k < _get_uncl_lim())
                            or _has_mis_tail(k)
                            or _can_auth_closer(k)
                            or _pii_delim_tail_end(src, k + 1, to_k, delim_fail) != -1
                        ):
                            k += 1
                            continue
                        else:
                            return k
                    elif ch == "|" and not sb and not sp and not sc:
                        if in_uncl and k < _get_uncl_lim():
                            k += 1
                            continue
                        p_gt = _pipe_pii_gt_path_end_cached(src, k, to_k, pipe_fail, True)
                        if p_gt != -1:
                            k = p_gt
                            continue
                        if k >= pipe_no_gt:
                            pg = k
                            while pg < to_k and src[pg] == "|":
                                pg += 1
                            if pg < to_k and src[pg] == ">":
                                while pg < to_k and src[pg] == ">":
                                    pg += 1
                                if (
                                    pg < to_k
                                    and src[pg] not in _JS_WS_SET
                                    and src[pg] not in "\"'"
                                    and _RE_PII_AFTER_DELIM_SCHEME.match(src, pg, min(to_k, pg + 13)) is None
                                ):
                                    k = pg
                                    continue
                            if pg > pipe_no_gt:
                                pipe_no_gt = pg
                        return k
                    k += 1
                return to_k

            span_end = _scan_span(auth_end, o_ws_end if extended_angle else o_run_end, db, dp, dc, auth_unclosed_lt)
            pipe_gt_across = False
            if (
                not extended_angle
                and span_end < o_run_end
                and o_run_end < src_len
                and src[span_end] in ")]}|"
                and (
                    src[o_run_end] == "<"
                    or (
                        src[o_run_end] == ">"
                        and (
                            not has_lead_lt
                            or db > 0
                            or dp > 0
                            or dc > 0
                            or (o_run_end > span_end and src[o_run_end - 1] == "|")
                            or _is_pii_comment_close_gt(src, o_run_end, span_end + 1)
                        )
                    )
                )
            ):
                q_p = span_end
                while q_p < o_run_end and src[q_p] in ")]}|,;.!?#":
                    q_p += 1
                pipe_gt_across = q_p == o_run_end or (
                    src[o_run_end] == ">"
                    and _is_pii_comment_close_gt(src, o_run_end, span_end + 1)
                    and o_run_end + 1 < src_len
                    and src[o_run_end + 1] not in _JS_WS_SET
                    and src[o_run_end + 1] not in "\"'"
                )
            lead_gt_across = (
                not extended_angle
                and span_end == o_run_end
                and o_run_end < src_len
                and src[o_run_end] == ">"
                and has_lead_lt
                and (_is_pii_comment_close_gt(src, o_run_end, url_start) or (o_run_end > url_start and src[o_run_end - 1] == "|"))
                and o_run_end + 1 < src_len
                and src[o_run_end + 1] not in _JS_WS_SET
                and src[o_run_end + 1] not in "\"'"
            )
            if (
                not extended_angle
                and (span_end == o_run_end or pipe_gt_across)
                and o_run_end < src_len
                and (src[o_run_end] == "<" or (src[o_run_end] == ">" and (not has_lead_lt or db > 0 or dp > 0 or dc > 0 or pipe_gt_across or lead_gt_across)))
            ):
                if o_run_end >= o_ws_end:
                    wm = _RE_PII_WS_ONLY.search(src, o_run_end)
                    o_ws_end = wm.start() if wm is not None else src_len
                span_end = _scan_span(auth_end, o_ws_end, db, dp, dc, auth_unclosed_lt)
            while span_end > auth_end and src[span_end - 1] in ",;.!?:":
                span_end -= 1
            if span_end <= after_idx:
                pos_orph = after_idx
                continue
            if is_unc_orphan:
                masked_prefix = "UNC://"
            elif is_proto_or_unc:
                masked_prefix = "//"
            else:
                masked_prefix = f"{'redacted-scheme' if (len(sch) > 25 or _RE_PII_SECRET_SCHEME.search(sch) is not None) else sch.lower()}://"
            push_match(url_start, span_end, "SOPHON-PII-001", "credentialed_uri", "high", f"{masked_prefix}***:****@[redacted]")
            pos_orph = span_end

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
        if not user or all(ch == "." for ch in user) or user.lower() in PLACEHOLDER_PATH_USERS:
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


_RE_PII_URL_STOP_CHAR = re.compile(
    r"""[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"'<>]"""
)
_RE_PLAIN_PII_HOST = re.compile(
    r"^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|localhost|\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}(?:%[A-Za-z0-9._~-]{1,32})?\])(?::\d{1,5})?$",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_AFTER_DELIM_SCHEME = re.compile(
    r"(?:https?|wss?|ftp|sftp|ssh|mcp|file|mailto):",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_SCHEME_BEFORE_2SLASH = re.compile(r"(?<![A-Za-z+.-])[A-Za-z][A-Za-z0-9+.-]{0,64}:$", re.ASCII)
_RE_PII_SPECIAL_SCHEME_BEFORE_COLON = re.compile(
    r"(?<![A-Za-z])(?:https?|wss?|ftp|sftp|ssh|mcp|file):$",
    re.IGNORECASE | re.ASCII,
)
_RE_PII_EMAIL_DOMAIN_ONLY = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$", re.ASCII)
_RE_PII_GENERIC_SCHEME_AT = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2}", re.ASCII)


def _continues_pii_cred_authority(src: str, from_idx: int, scan_limit: int, memo: list[int] | None = None) -> bool:
    if from_idx >= scan_limit:
        return False
    if _RE_PII_AFTER_DELIM_SCHEME.match(src, from_idx, min(scan_limit, from_idx + 13)) is not None:
        return False
    if memo is not None and memo[0] != -1 and memo[0] <= from_idx < memo[1] <= scan_limit:
        return memo[2] >= from_idx and (memo[3] >= from_idx or memo[4] == 1 or memo[5] >= from_idx)
    last_at = -1
    last_colon = -1
    last_colon_before_at = -1
    last_non_email_at = -1
    b_depth = 0
    k = from_idx
    while k < scan_limit:
        ch = src[k]
        if ch in _JS_WS_SET or ch in "/\\?\"'":
            break
        if ch == "#":
            if b_depth == 0 and last_at >= from_idx:
                break
            k += 1
            continue
        if ch == "]" and k + 1 < scan_limit and src[k + 1] == "(":
            break
        if last_at >= from_idx and ch in ",;()[]{}|" and (_RE_PII_AFTER_DELIM_SCHEME.match(src, k + 1, min(scan_limit, k + 13)) is not None or _RE_PII_GENERIC_SCHEME_AT.match(src, k + 1, min(scan_limit, k + 30)) is not None):
            break
        if ch == "[":
            b_depth += 1
        elif ch == "]":
            if b_depth > 0:
                b_depth -= 1
        elif ch == ":":
            last_colon = k
        elif ch == "@":
            after_at_pos = k + 1
            def _is_tail_at(pos: int) -> bool:
                return pos < scan_limit and (
                    src[pos] in "/\\"
                    or (src[pos] in "?#" and pos + 1 < scan_limit and not src[pos + 1].isspace() and src[pos + 1] not in "\"'<>")
                )
            if _is_tail_at(after_at_pos):
                last_at = k
                last_colon_before_at = last_colon
                last_non_email_at = k
            else:
                h = src[after_at_pos:scan_limit]
                hm = _match_host_port_prefix(h) if h else None
                if hm:
                    h1 = hm[1]
                    n_h1 = len(h1)
                    max_len = 759 if "%" in h1 else 253
                    if 1 <= n_h1 <= max_len:
                        last_at = k
                        last_colon_before_at = last_colon
                        hp = hm[0]
                        check_dom = hp[:-1] if hp.endswith(".") else hp
                        if _RE_PII_EMAIL_DOMAIN_ONLY.match(check_dom) is None:
                            last_non_email_at = k
        k += 1
    has_tail = (
        1
        if (
            k < scan_limit
            and (
                src[k] in "/\\"
                or (src[k] in "?#" and k + 1 < scan_limit and not src[k + 1].isspace() and src[k + 1] not in "\"'<>")
            )
        )
        else 0
    )
    if memo is not None:
        memo[0] = from_idx
        memo[1] = k
        memo[2] = last_at
        memo[3] = last_colon_before_at
        memo[4] = has_tail
        memo[5] = last_non_email_at
    return last_at >= from_idx and (last_colon_before_at >= from_idx or has_tail == 1 or last_non_email_at >= from_idx)


def _has_url_authority_before_email(
    src: str, sp_start: int, sp_end: int | None = None, tail_fail: list[int] | None = None
) -> bool:
    if tail_fail is not None and sp_start >= tail_fail[2]:
        p = tail_fail[2]
        sep = tail_fail[3]
        for ch_sep in ("/", "\\", ":"):
            idx_sep = src.rfind(ch_sep, p, sp_start)
            if idx_sep > sep:
                sep = idx_sep
        tail_fail[2] = sp_start
        tail_fail[3] = sep
        if sep == -1 or sp_start - sep > 257:
            return False
    if sp_end is None:
        sp_end = sp_start
    i = sp_start - 1
    cps = 0
    auth_start = -1
    zero_slash_start = -1
    while i >= 0 and cps <= 256:
        ch = src[i]
        if ch == ">":
            j = i - 1
            inner_cps = 0
            while j >= 0 and cps + inner_cps <= 256 and src[j] not in _JS_WS_SET and src[j] != "<":
                j -= 1
                inner_cps += 1
            if j >= 0 and src[j] == "<":
                while j > 0 and src[j - 1] == "<":
                    j -= 1
                    inner_cps += 1
                i = j - 1
                cps += inner_cps + 2
                continue
        if ch in _JS_WS_SET or ch in "\"'?#":
            break
        if ch in "/\\":
            slash_start = i
            while slash_start > 0 and src[slash_start - 1] in "/\\":
                slash_start -= 1
            slash_count = i + 1 - slash_start
            if slash_start > 0 and src[slash_start - 1] == ":":
                if slash_count >= 2:
                    if _has_pii_scheme_before_2slash(src, slash_start - 1):
                        auth_start = i + 1
                elif _RE_PII_SPECIAL_SCHEME_BEFORE_COLON.search(src[max(0, slash_start - 16) : slash_start]) is not None:
                    auth_start = i + 1
            elif slash_count >= 2 and (slash_start == 0 or not (src[slash_start - 1].isascii() and src[slash_start - 1].isalnum()) and src[slash_start - 1] not in ":/\\"):
                auth_start = i + 1
            break
        if ch == ":":
            if _RE_PII_SPECIAL_SCHEME_BEFORE_COLON.search(src[max(0, i - 16) : i + 1]) is not None:
                zero_slash_start = i + 1
        i -= 1
        cps += 1
    has_auth_slashes = auth_start != -1
    if auth_start == -1:
        auth_start = zero_slash_start
    if auth_start == -1:
        return False
    is_file_zero_slash = (not has_auth_slashes) and auth_start >= 5 and src[auth_start - 5 : auth_start].lower() == "file:"
    pre = src[auth_start:sp_start]
    if len(pre) > 256:
        return False
    in_b = 0
    in_p = 0
    in_c = 0
    seen_colon = False
    n_pre = len(pre)
    host_start = 0
    host_dirty = False
    def _has_tail_after_email(pos: int) -> bool:
        if tail_fail is not None and tail_fail[0] != -1 and tail_fail[0] <= pos < tail_fail[1]:
            return False
        lim = min(len(src), pos + 4096)
        pb = pp = pc = 0
        saw_open = False
        next_colon = -2

        def _fail_at(q_idx: int) -> bool:
            if tail_fail is not None and not saw_open and q_idx < lim:
                tail_fail[0] = pos
                tail_fail[1] = q_idx
            return False

        for q in range(pos, lim):
            ch = src[q]
            if ch in "/\\":
                return True
            if ch in "?#":
                return True if (q + 1 < len(src) and not src[q + 1].isspace() and src[q + 1] not in "\"'<>") else _fail_at(q)
            if ch in _JS_WS_SET or ch in "\"'<>":
                return _fail_at(q)
            if q > pos and (("A" <= ch <= "Z") or ("a" <= ch <= "z")):
                if next_colon != -1 and next_colon < q:
                    next_colon = src.find(":", q)
                if next_colon != -1 and next_colon - q <= 26 and (
                    _RE_PII_AFTER_DELIM_SCHEME.match(src, q, min(len(src), q + 13)) is not None
                    or _RE_PII_GENERIC_SCHEME_AT.match(src, q, min(len(src), q + 30)) is not None
                ):
                    return _fail_at(q)
            if ch == "[":
                pb += 1
                saw_open = True
            elif ch == "(":
                pp += 1
                saw_open = True
            elif ch == "{":
                pc += 1
                saw_open = True
            elif ch == "]":
                if pb > 0:
                    pb -= 1
                else:
                    return _fail_at(q)
            elif ch == ")":
                if pp > 0:
                    pp -= 1
                else:
                    return _fail_at(q)
            elif ch == "}":
                if pc > 0:
                    pc -= 1
                else:
                    return _fail_at(q)
            elif ch == "|" and not pb and not pp and not pc:
                return _fail_at(q)
        return False

    email_has_tail = _has_tail_after_email(sp_end)
    email_limit = min(len(src), sp_end + 1)

    def _is_pre_host_done(idx: int) -> bool:
        return (not host_dirty) and 0 < idx - host_start <= 260 and (_RE_PLAIN_PII_HOST.match(pre[host_start:idx]) is not None)

    def _should_break_pre_host(idx: int, next_idx: int) -> bool:
        return _is_pre_host_done(idx) and not (email_has_tail or _continues_pii_cred_authority(src, auth_start + next_idx, email_limit, None))

    k = 0
    while k < n_pre:
        ch = pre[k]
        if ch == ">":
            if (
                _should_break_pre_host(k, k + 1)
                or _RE_PII_AFTER_DELIM_SCHEME.match(pre, k + 1, min(n_pre, k + 13)) is not None
            ):
                return False
            host_dirty = True
            k += 1
            continue
        if ch == "@":
            host_start = k + 1
            host_dirty = False
            k += 1
            continue
        if ch == "<":
            g = k + 1
            while g < n_pre and pre[g] not in "><@":
                g += 1
            if g < n_pre and pre[g] == ">":
                g_end = g
                while g_end + 1 < n_pre and pre[g_end + 1] == ">":
                    g_end += 1
                if _should_break_pre_host(k, g_end + 1):
                    return False
                host_dirty = True
                k = g_end + 1
                continue
            if _RE_PII_AFTER_DELIM_SCHEME.match(pre, k + 1, min(n_pre, k + 13)) is not None:
                return False
            host_dirty = True
            k += 1
            continue
        if ch == "[":
            in_b += 1
        elif ch == "]":
            if in_b > 0:
                in_b -= 1
            elif (
                (k + 1 < n_pre and pre[k + 1] == "(")
                or _should_break_pre_host(k, k + 1)
                or _RE_PII_AFTER_DELIM_SCHEME.match(pre, k + 1, min(n_pre, k + 13)) is not None
            ):
                return False
            else:
                host_dirty = True
        elif ch == "(":
            in_p += 1
        elif ch == ")":
            if in_p > 0:
                in_p -= 1
            elif (
                _should_break_pre_host(k, k + 1)
                or _RE_PII_AFTER_DELIM_SCHEME.match(pre, k + 1, min(n_pre, k + 13)) is not None
            ):
                return False
            else:
                host_dirty = True
        elif ch == "{":
            in_c += 1
        elif ch == "}":
            if in_c > 0:
                in_c -= 1
            elif (
                _should_break_pre_host(k, k + 1)
                or _RE_PII_AFTER_DELIM_SCHEME.match(pre, k + 1, min(n_pre, k + 13)) is not None
            ):
                return False
            else:
                host_dirty = True
        elif ch == "|":
            if (
                _should_break_pre_host(k, k + 1)
                or _RE_PII_AFTER_DELIM_SCHEME.match(pre, k + 1, min(n_pre, k + 13)) is not None
            ):
                return False
            host_dirty = True
        elif ch in ",;":
            if (
                _should_break_pre_host(k, k + 1)
                or _RE_PII_AFTER_DELIM_SCHEME.match(pre, k + 1, min(n_pre, k + 13)) is not None
                or (
                    not seen_colon
                    and (is_file_zero_slash or not (email_has_tail or _continues_pii_cred_authority(src, auth_start + k + 1, email_limit, None)))
                )
            ):
                return False
            host_dirty = True
        if ch == ":":
            seen_colon = True
        k += 1
    return True


def _is_url_tail_eligible_pii_span(src: str, sp: dict[str, Any], tail_fail: list[int] | None = None) -> bool:
    if sp["kind"] == "credentialed_uri":
        return True
    if sp["kind"] == "email_address" and sp["start"] >= 2:
        return _has_url_authority_before_email(src, sp["start"], sp["end"], tail_fail)
    return False


def _extend_credentialed_uri_end(src: str, start: int, end: int, shared_fail: dict[str, Any] | None = None) -> int:
    n = len(src)
    has_lead_lt = start > 0 and src[start - 1] == "<"
    b = 0
    p = 0
    c = 0
    for k in range(start, end):
        ch = src[k]
        if ch == "[":
            b += 1
        elif ch == "]":
            if b > 0:
                b -= 1
        elif ch == "(":
            p += 1
        elif ch == ")":
            if p > 0:
                p -= 1
        elif ch == "{":
            c += 1
        elif ch == "}":
            if c > 0:
                c -= 1
    pb, pp, pc = b, p, c
    probe_limit = min(n, end + 4096)
    probe = end
    tail_start = -1
    probe_uncl = False
    probe_uncl_lim = -1
    probe_mis_fail = -1
    probe_tilde_fail = -1
    probe_gt_ok_end = -1
    probe_no_gt_before = -1
    probe_last_cue = -2
    probe_pipe_no_gt = -1
    probe_delim_fail = [-1, -1, -1]
    probe_pipe_fail: dict[str, Any] = shared_fail if shared_fail is not None else {"f": -1, "base": end}
    if probe_pipe_fail["base"] < 0 or end < probe_pipe_fail["base"]:
        probe_pipe_fail["base"] = end

    def _has_probe_cue_after(pos: int) -> bool:
        nonlocal probe_last_cue
        if probe_last_cue == -2:
            wm = _RE_PII_WS_ONLY.search(src, pos)
            ws_e = min(probe_limit, wm.start() if wm is not None else n)
            lc = -1
            for k in range(ws_e - 1, end - 1, -1):
                ck = src[k]
                if ck in "/\\" or (ck in "?#" and k + 1 < ws_e and src[k + 1] not in _JS_WS_SET and src[k + 1] not in "\"'"):
                    lc = k
                    break
            probe_last_cue = lc
        return probe_last_cue >= pos

    def _get_probe_uncl_lim() -> int:
        nonlocal probe_uncl_lim
        if probe_uncl_lim == -1:
            ws_e = probe
            while ws_e < probe_limit and src[ws_e] not in _JS_WS_SET:
                ws_e += 1
            probe_uncl_lim = ws_e
            while probe_uncl_lim > end and src[probe_uncl_lim - 1] in "'\" )]}|" and src[probe_uncl_lim - 1] != " ":
                probe_uncl_lim -= 1
        return probe_uncl_lim

    while probe < probe_limit:
        ch = src[probe]
        if ch in "/\\":
            tail_start = probe
            break
        if ch in "?#:":
            if probe + 1 < n and src[probe + 1] not in _JS_WS_SET and src[probe + 1] not in "\"'":
                tail_start = probe
            break
        if ch in _JS_WS_SET or ch in "\"'":
            if ch in "\"'":
                if probe_uncl and probe < _get_probe_uncl_lim():
                    probe += 1
                    continue
                cq = probe
                while cq < probe_limit and src[cq] in "'\"":
                    cq += 1
                dt_q = _pii_delim_tail_end(src, cq, probe_limit, probe_delim_fail)
                if dt_q != -1:
                    tail_start = dt_q
                    break
            break
        if probe > end and (
            _RE_PII_AFTER_DELIM_SCHEME.match(src, probe, min(n, probe + 13)) is not None
            or _RE_PII_GENERIC_SCHEME_AT.match(src, probe, min(n, probe + 30)) is not None
        ):
            break
        if ch == "<":
            if _RE_PII_AFTER_DELIM_SCHEME.match(src, probe + 1, min(n, probe + 14)) is not None:
                break
            g = probe + 1
            ad = 1
            if probe >= probe_no_gt_before:
                while g < probe_limit and ad > 0 and src[g] not in _JS_WS_SET and src[g] not in "\"'":
                    if src[g] == "<":
                        ad += 1
                    elif src[g] == ">":
                        ad -= 1
                    if ad > 0:
                        g += 1
            else:
                g = probe_limit
            if ad == 0 and g < probe_limit and src[g] == ">":
                probe_seg = src[probe : min(g + 1, probe + 20)]
                is_benign_probe_tag = (
                    _RE_PII_SAFE_HTML_TAG.match(probe_seg) is not None
                    or (
                        probe + 1 < g
                        and src[probe + 1] == "/"
                        and re.match(r"^</[A-Za-z][A-Za-z0-9]{0,15}>$", probe_seg, re.ASCII) is not None
                    )
                )
                inner_path = False
                if not is_benign_probe_tag:
                    for k_in in range(probe + 1, g):
                        ck_in = src[k_in]
                        if ck_in in "\\=" or (ck_in in "/?#" and k_in + 1 < g):
                            inner_path = True
                            break
                non_benign_probe_capture = (not is_benign_probe_tag) and (
                    inner_path
                    or src.startswith("<!--", probe)
                    or (
                        g + 1 < probe_limit
                        and src[g + 1] not in _JS_WS_SET
                        and src[g + 1] not in "\"'"
                        and _RE_PII_AFTER_DELIM_SCHEME.match(src, g + 1, min(n, g + 14)) is None
                    )
                    or not (g - probe <= 18 and re.match(r"^<[A-Za-z][A-Za-z0-9]{0,15}>$", probe_seg, re.ASCII) is not None)
                )
                if non_benign_probe_capture:
                    tail_start = probe
                    break
                while g < probe_limit and src[g] == ">":
                    g += 1
                if not has_lead_lt and g < probe_limit:
                    pt = _skip_pii_closer_chain_end(src, g, probe_limit, probe_pipe_fail, True, True)
                    if pt != -1:
                        tail_start = pt
                        break
                probe = g
                continue
            if g > probe_no_gt_before:
                probe_no_gt_before = g
            if has_lead_lt and not _has_probe_cue_after(probe + 1):
                break
            probe_uncl = True
            probe += 1
            continue
        if ch == ">":
            if _RE_PII_AFTER_DELIM_SCHEME.match(src, probe + 1, min(n, probe + 14)) is not None:
                break
            ge = probe + 1
            while ge < probe_limit and src[ge] == ">":
                ge += 1
            if has_lead_lt:
                is_comment_close = _is_pii_comment_close_gt(src, probe, start) or (probe > start and src[probe - 1] == "|")
                if (
                    is_comment_close
                    and ge < probe_limit
                    and src[ge] not in _JS_WS_SET
                    and src[ge] not in "\"'"
                    and _RE_PII_AFTER_DELIM_SCHEME.match(src, ge, min(n, ge + 13)) is None
                ):
                    tail_start = ge
                    break
                if pb or pp or pc or is_comment_close:
                    if ge < probe_gt_ok_end:
                        probe = ge
                        continue
                    pt_g = _skip_pii_closer_chain_end(src, ge, probe_limit, probe_pipe_fail, True, True)
                    if pt_g != -1:
                        probe_gt_ok_end = pt_g
                        if is_comment_close:
                            tail_start = pt_g
                            break
                        probe = ge
                        continue
                break
            pt = _skip_pii_closer_chain_end(src, ge, probe_limit, probe_pipe_fail, True, True)
            if pt != -1:
                tail_start = pt
                break
            probe = ge
            continue
        if ch == "[":
            d_len = 20 if src.startswith("[DEFANGED_DELIMITER]", probe) else (24 if src.startswith("[img:DEFANGED_DELIMITER]", probe) else 0)
            if d_len > 0:
                tok_end = probe + d_len
                pt = _skip_pii_closer_chain_end(src, tok_end, probe_limit, probe_pipe_fail, True, True)
                if pt != -1:
                    tail_start = pt
                    break
                probe = tok_end
                continue
            pb += 1
            probe += 1
            continue
        if ch == "(":
            pp += 1
            probe += 1
            continue
        if ch == "{":
            pc += 1
            probe += 1
            continue
        if ch in ")]}|":
            if _RE_PII_AFTER_DELIM_SCHEME.match(src, probe + 1, min(n, probe + 14)) is not None:
                break
            if ch == "]" and pb > 0:
                pb -= 1
                probe += 1
                continue
            if ch == ")" and pp > 0:
                pp -= 1
                probe += 1
                continue
            if ch == "}" and pc > 0:
                pc -= 1
                probe += 1
                continue
            if probe_uncl and probe < _get_probe_uncl_lim() and not (ch == "]" and probe + 1 < probe_limit and src[probe + 1] == "("):
                probe += 1
                continue
            if ch == "|":
                pt = _pipe_pii_gt_path_end_cached(src, probe, probe_limit, probe_pipe_fail, True)
                if pt != -1:
                    tail_start = pt
                    break
                if probe >= probe_pipe_no_gt:
                    pg = probe
                    while pg < probe_limit and src[pg] == "|":
                        pg += 1
                    if pg < probe_limit and src[pg] in ">~":
                        while pg < probe_limit and src[pg] in ">~":
                            pg += 1
                        if (
                            pg < probe_limit
                            and src[pg] not in _JS_WS_SET
                            and src[pg] not in "\"'"
                            and _RE_PII_AFTER_DELIM_SCHEME.match(src, pg, min(n, pg + 13)) is None
                        ):
                            tail_start = pg
                            break
                    if pg > probe_pipe_no_gt:
                        probe_pipe_no_gt = pg
            if ch != "|":
                dt_end = _pii_delim_tail_end(src, probe + 1, probe_limit, probe_delim_fail)
                if dt_end != -1:
                    tail_start = dt_end
                    break
            if ch != "|" and probe + 1 < probe_limit and src[probe + 1] in "/\\?#)]}>":
                probe += 1
                continue
            if ch != "|" and (pb or pp or pc) and probe + 1 >= probe_mis_fail:
                pk = probe + 1
                while pk < probe_limit and src[pk] in ",;.!":
                    pk += 1
                p_ok = pk < probe_limit and (
                    src[pk] in "/\\"
                    or (src[pk] in "?#" and pk + 1 < n and src[pk + 1] not in _JS_WS_SET and src[pk + 1] not in "\"'")
                    or (src[pk] == "|" and _pipe_pii_gt_path_end_cached(src, pk, probe_limit, probe_pipe_fail, True) != -1)
                    or (
                        (
                            src[pk] in "<>"
                            or (
                                src[pk] == "["
                                and (
                                    src.startswith("[DEFANGED_DELIMITER]", pk)
                                    or src.startswith("[img:DEFANGED_DELIMITER]", pk)
                                )
                            )
                        )
                        and _skip_pii_closer_chain_end(src, pk, probe_limit, probe_pipe_fail, True, True) != -1
                    )
                )
                if not p_ok and pk < probe_limit and src[pk] == "~" and pk >= probe_tilde_fail:
                    tk = pk
                    while tk < probe_limit and src[tk] not in _JS_WS_SET and src[tk] not in "\"'/\\?#":
                        tk += 1
                    if tk > pk and src[tk - 1] == "~" and tk < probe_limit and (
                        src[tk] in "/\\"
                        or (src[tk] in "?#" and tk + 1 < n and src[tk + 1] not in _JS_WS_SET and src[tk + 1] not in "\"'")
                    ):
                        p_ok = True
                    elif tk > probe_tilde_fail:
                        probe_tilde_fail = tk
                if p_ok:
                    probe += 1
                    continue
                if pk > probe_mis_fail:
                    probe_mis_fail = pk
            break
        probe += 1
    if tail_start == -1:
        return end
    b, p, c = pb, pp, pc
    i = tail_start
    no_gt_before = -1
    in_uncl = probe_uncl
    uncl_lim = -1
    nc_pos = -1
    pm_pos = -1
    pm_ok = False
    tilde_fail = -1
    gt_ok_end = -1
    tail_last_cue = -2
    pipe_no_gt = -1
    pipe_fail: dict[str, Any] = shared_fail if shared_fail is not None else {"f": -1, "base": tail_start}
    if pipe_fail["base"] < 0 or tail_start < pipe_fail["base"]:
        pipe_fail["base"] = tail_start

    def _has_tail_cue_after(pos: int) -> bool:
        nonlocal tail_last_cue
        if tail_last_cue == -2:
            wm = _RE_PII_WS_ONLY.search(src, pos)
            ws_e = wm.start() if wm is not None else n
            lc = -1
            for k in range(ws_e - 1, tail_start - 1, -1):
                ck = src[k]
                if ck in "/\\" or (ck in "?#" and k + 1 < ws_e and src[k + 1] not in _JS_WS_SET and src[k + 1] not in "\"'"):
                    lc = k
                    break
            tail_last_cue = lc
        return tail_last_cue >= pos
    if not has_lead_lt and not in_uncl:
        ad0 = 0
        for q in range(start, end):
            if src[q] == "<":
                ad0 += 1
            elif src[q] == ">" and ad0 > 0:
                ad0 -= 1
        if ad0 > 0:
            in_uncl = True

    def _get_uncl_lim() -> int:
        nonlocal uncl_lim
        if uncl_lim == -1:
            ws_e = i
            while ws_e < n and src[ws_e] not in _JS_WS_SET:
                ws_e += 1
            uncl_lim = ws_e
            while uncl_lim > tail_start and src[uncl_lim - 1] in "'\" )]}|" and src[uncl_lim - 1] != " ":
                uncl_lim -= 1
        return uncl_lim

    def _has_mis_tail(idx: int) -> bool:
        nonlocal nc_pos, pm_pos, pm_ok, tilde_fail
        if not (b or p or c) or idx + 1 >= n:
            return False
        if nc_pos <= idx:
            nc_pos = idx + 1
            while nc_pos < n and src[nc_pos] in ")]}":
                nc_pos += 1
        if nc_pos >= n or src[nc_pos] in _JS_WS_SET:
            return False
        nc = src[nc_pos]
        if nc == "?":
            return nc_pos + 1 < n and src[nc_pos + 1] not in _JS_WS_SET and src[nc_pos + 1] not in "\"'"
        if nc in ",;.!":
            if pm_pos != nc_pos:
                pm_pos = nc_pos
                pk = nc_pos
                while pk < n and src[pk] in ",;.!":
                    pk += 1
                ok = pk < n and (
                    src[pk] in "/\\"
                    or (src[pk] in "?#" and pk + 1 < n and src[pk + 1] not in _JS_WS_SET and src[pk + 1] not in "\"'")
                    or (src[pk] == "|" and _pipe_pii_gt_path_end_cached(src, pk, n, pipe_fail, True) != -1)
                    or (
                        (
                            src[pk] in "<>"
                            or (
                                src[pk] == "["
                                and (
                                    src.startswith("[DEFANGED_DELIMITER]", pk)
                                    or src.startswith("[img:DEFANGED_DELIMITER]", pk)
                                )
                            )
                        )
                        and _skip_pii_closer_chain_end(src, pk, n, pipe_fail, True, True) != -1
                    )
                )
                if not ok and pk < n and src[pk] == "~" and pk >= tilde_fail:
                    tk = pk
                    while tk < n and src[tk] not in _JS_WS_SET and src[tk] not in "\"'/\\?#":
                        tk += 1
                    if tk > pk and src[tk - 1] == "~" and tk < n and (
                        src[tk] in "/\\"
                        or (src[tk] in "?#" and tk + 1 < n and src[tk + 1] not in _JS_WS_SET and src[tk + 1] not in "\"'")
                    ):
                        ok = True
                    elif tk > tilde_fail:
                        tilde_fail = tk
                pm_ok = ok
            return pm_ok
        return nc not in "\"'" and _RE_PII_AFTER_DELIM_SCHEME.match(src, nc_pos, min(n, nc_pos + 13)) is None

    tail_delim_fail = [-1, -1, -1]
    while i < n:
        ch = src[i]
        if ch in _JS_WS_SET or ch in "\"'":
            if ch in "\"'":
                if in_uncl and i < _get_uncl_lim():
                    i += 1
                    continue
                cq = i
                while cq < n and src[cq] in "'\"":
                    cq += 1
                dt_q = _pii_delim_tail_end(src, cq, n, tail_delim_fail)
                if dt_q != -1:
                    i = dt_q
                    continue
            break
        if ch == ">":
            ge = i + 1
            while ge < n and src[ge] == ">":
                ge += 1
            if has_lead_lt:
                is_comment_close = _is_pii_comment_close_gt(src, i, start) or (i > start and src[i - 1] == "|")
                if (
                    is_comment_close
                    and ge < n
                    and src[ge] not in _JS_WS_SET
                    and src[ge] not in "\"'"
                    and _RE_PII_AFTER_DELIM_SCHEME.match(src, ge, min(n, ge + 13)) is None
                ):
                    i = ge
                    continue
                if b or p or c or is_comment_close:
                    if ge < gt_ok_end:
                        i = ge
                        continue
                    pt_g = _skip_pii_closer_chain_end(src, ge, n, pipe_fail, True, True)
                    if pt_g != -1:
                        gt_ok_end = pt_g
                        i = ge
                        continue
                break
            pt = _skip_pii_closer_chain_end(src, ge, n, pipe_fail, True, True)
            if pt != -1:
                i = pt
                continue
            i = ge
            continue
        if ch == "<":
            if i >= no_gt_before:
                g = i + 1
                ad = 1
                while g < n and ad > 0 and src[g] not in _JS_WS_SET and src[g] not in "\"'":
                    if src[g] == "<":
                        ad += 1
                    elif src[g] == ">":
                        ad -= 1
                    if ad > 0:
                        g += 1
                if ad == 0 and g < n and src[g] == ">":
                    if has_lead_lt:
                        seg = src[i : min(g + 1, i + 20)]
                        is_benign_html = (
                            _RE_PII_SAFE_HTML_TAG.match(seg) is not None
                            or (i + 1 < g and src[i + 1] == "/" and re.match(r"^</[A-Za-z][A-Za-z0-9]{0,15}>$", seg, re.ASCII) is not None)
                        )
                        if is_benign_html:
                            if g + 1 < n and _skip_pii_closer_chain_end(src, g + 1, n, pipe_fail, True, True) != -1:
                                i = g + 1
                                continue
                            break
                        if i < gt_ok_end or (g + 1 < n and src[g + 1] not in _JS_WS_SET):
                            i = g + 1
                            continue
                        if src.startswith("<!--", i):
                            i = g + 1
                            continue
                        if not (g - i <= 18 and re.match(r"^<[A-Za-z][A-Za-z0-9]{0,15}>$", seg, re.ASCII) is not None):
                            i = g
                            continue
                        break
                    while g < n and src[g] == ">":
                        g += 1
                    pt = _skip_pii_closer_chain_end(src, g, n, pipe_fail, True, True)
                    if pt != -1:
                        g = pt
                    i = g
                    continue
                no_gt_before = g
                if has_lead_lt and not _has_tail_cue_after(i + 1):
                    break
                in_uncl = True
            else:
                if has_lead_lt and not _has_tail_cue_after(i + 1):
                    break
                in_uncl = True
            i += 1
            continue
        if ch == "[":
            d_len = 20 if src.startswith("[DEFANGED_DELIMITER]", i) else (24 if src.startswith("[img:DEFANGED_DELIMITER]", i) else 0)
            if d_len > 0:
                tok_end = i + d_len
                pt = _skip_pii_closer_chain_end(src, tok_end, n, pipe_fail, True, True)
                i = pt if pt != -1 else tok_end
                continue
            b += 1
        elif ch == "]":
            if b > 0:
                b -= 1
            elif (in_uncl and i < _get_uncl_lim()) or (
                not (i + 1 < n and src[i + 1] == "(")
                and (_has_mis_tail(i) or _pii_delim_tail_end(src, i + 1, n, tail_delim_fail) != -1)
            ):
                i += 1
                continue
            else:
                break
        elif ch == "(":
            p += 1
        elif ch == ")":
            if p > 0:
                p -= 1
            elif (
                (in_uncl and i < _get_uncl_lim())
                or _has_mis_tail(i)
                or _pii_delim_tail_end(src, i + 1, n, tail_delim_fail) != -1
            ):
                i += 1
                continue
            else:
                break
        elif ch == "{":
            c += 1
        elif ch == "}":
            if c > 0:
                c -= 1
            elif (
                (in_uncl and i < _get_uncl_lim())
                or _has_mis_tail(i)
                or _pii_delim_tail_end(src, i + 1, n, tail_delim_fail) != -1
            ):
                i += 1
                continue
            else:
                break
        elif ch == "|" and not b and not p and not c:
            if in_uncl and i < _get_uncl_lim():
                i += 1
                continue
            pt = _pipe_pii_gt_path_end_cached(src, i, n, pipe_fail, True)
            if pt != -1:
                i = pt
                continue
            if i >= pipe_no_gt:
                pg = i
                while pg < n and src[pg] == "|":
                    pg += 1
                if pg < n and src[pg] in ">~":
                    while pg < n and src[pg] in ">~":
                        pg += 1
                    if (
                        pg < n
                        and src[pg] not in _JS_WS_SET
                        and src[pg] not in "\"'"
                        and _RE_PII_AFTER_DELIM_SCHEME.match(src, pg, min(n, pg + 13)) is None
                    ):
                        i = pg
                        continue
                if pg > pipe_no_gt:
                    pipe_no_gt = pg
            break
        i += 1
    return i


def _redact_inline_secrets(raw_text: str) -> str:
    src = _well_formed_pii(raw_text)
    if not src:
        return ""
    accepted = _collect_matches_in_text(src)
    if not accepted:
        return src
    out: list[str] = []
    cursor = 0
    covered_until = 0
    email_tail_fail = [-1, -1, 0, -1]
    ext_pipe_fail: dict[str, Any] = {"f": -1, "base": -1}
    for sp in accepted:
        ext_end = sp["end"]
        is_url_tail = _is_url_tail_eligible_pii_span(src, sp, email_tail_fail)
        if is_url_tail and sp["end"] > covered_until:
            ext_end = _extend_credentialed_uri_end(src, sp["start"], sp["end"], ext_pipe_fail)
            if ext_end > covered_until:
                covered_until = ext_end
        token = f"{sp['masked']}/..." if (is_url_tail and ext_end > sp["end"]) else sp["masked"]
        if sp["start"] >= cursor:
            if sp["start"] > cursor:
                out.append(src[cursor : sp["start"]])
            out.append(token)
            cursor = ext_end
        elif ext_end > cursor:
            if out:
                out.append(" ")
            out.append(token)
            cursor = ext_end
    if cursor < len(src):
        out.append(src[cursor:])
    return "".join(out)


def collect_pii_spans_for_prepare(raw_text: str) -> list[dict[str, Any]]:
    src = _well_formed_pii(raw_text)
    if not src:
        return []
    accepted = _collect_matches_in_text(src)
    covered_until = 0
    email_tail_fail = [-1, -1, 0, -1]
    ext_pipe_fail: dict[str, Any] = {"f": -1, "base": -1}
    result: list[dict[str, Any]] = []
    for sp in accepted:
        ext_end = sp["end"]
        if _is_url_tail_eligible_pii_span(src, sp, email_tail_fail) and sp["end"] > covered_until:
            ext_end = _extend_credentialed_uri_end(src, sp["start"], sp["end"], ext_pipe_fail)
            if ext_end > covered_until:
                covered_until = ext_end
        result.append(
            {
                "start": sp["start"],
                "end": ext_end,
                "rule_id": sp["ruleId"],
                "kind": sp["kind"],
                "severity": sp["severity"],
                "masked_preview": sp["masked"],
            }
        )
    return result


def _apply_mask_pass_for_prepare(
    src: str,
    accepted: list[dict[str, Any]],
    counter_state: dict[str, int],
    masked_spans: list[dict[str, Any]],
) -> str:
    out: list[str] = []
    cursor = 0
    covered_until = 0
    email_tail_fail = [-1, -1, 0, -1]
    ext_pipe_fail: dict[str, Any] = {"f": -1, "base": -1}
    for sp in accepted:
        ext_end = sp["end"]
        if _is_url_tail_eligible_pii_span(src, sp, email_tail_fail) and sp["end"] > covered_until:
            ext_end = _extend_credentialed_uri_end(src, sp["start"], sp["end"], ext_pipe_fail)
            if ext_end > covered_until:
                covered_until = ext_end
        if sp["start"] > cursor:
            out.append(src[cursor : sp["start"]])
        elif sp["start"] < cursor and out:
            out.append(" ")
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
        if ext_end > cursor:
            cursor = ext_end
    if cursor < len(src):
        out.append(src[cursor:])
    return "".join(out)


def mask_visible_text_pii_for_prepare(
    raw_text: str,
    counter_state: dict[str, int] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    if counter_state is None:
        counter_state = {"count": 0}
    src = _well_formed_pii(raw_text)
    if not src:
        return "", []
    accepted = _collect_matches_in_text(src)
    if not accepted:
        return src, []
    masked_spans: list[dict[str, Any]] = []
    result = _apply_mask_pass_for_prepare(src, accepted, counter_state, masked_spans)
    # Mandatory second-pass zero-echo check
    residual = _collect_matches_in_text(result)
    if residual:
        result = _apply_mask_pass_for_prepare(result, residual, counter_state, masked_spans)
    return result, masked_spans


def _redact_summary_tag_preview(raw_tag: str) -> str:
    src = _well_formed_pii(raw_tag)
    if not src:
        return ""
    accepted = _collect_matches_in_text(src)
    ext_ends: list[int] = []
    url_tails: list[bool] = []
    covered_until = 0
    email_tail_fail = [-1, -1, 0, -1]
    ext_pipe_fail: dict[str, Any] = {"f": -1, "base": -1}
    for sp in accepted:
        ext_end = sp["end"]
        is_url_tail = _is_url_tail_eligible_pii_span(src, sp, email_tail_fail)
        url_tails.append(is_url_tail)
        if is_url_tail and sp["end"] > covered_until:
            ext_end = _extend_credentialed_uri_end(src, sp["start"], sp["end"], ext_pipe_fail)
            if ext_end > covered_until:
                covered_until = ext_end
        ext_ends.append(ext_end)
    # Prevent shrink-replacements beyond char 200 from pulling bisected tails near the 4096 cap into the 200-char summary
    preview_end = min(200, len(src))
    for sp, ext_end in zip(accepted, ext_ends):
        if sp["start"] < 200 and ext_end > preview_end:
            preview_end = ext_end
    bounded = src[:preview_end]
    out: list[str] = []
    cursor = 0
    for sp, ext_end, is_url_tail in zip(accepted, ext_ends, url_tails):
        if ext_end > preview_end:
            continue
        token = f"{sp['masked']}/..." if (is_url_tail and ext_end > sp["end"]) else sp["masked"]
        if sp["start"] >= cursor:
            if sp["start"] > cursor:
                out.append(bounded[cursor : sp["start"]])
            out.append(token)
            cursor = ext_end
        elif ext_end > cursor:
            if out:
                out.append(" ")
            out.append(token)
            cursor = ext_end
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
        covered_until = 0
        red_len = 0
        email_tail_fail = [-1, -1, 0, -1]
        ext_pipe_fail: dict[str, Any] = {"f": -1, "base": -1}
        for sp in accepted:
            ext_end = sp["end"]
            is_url_tail = _is_url_tail_eligible_pii_span(src, sp, email_tail_fail)
            if is_url_tail and sp["end"] > covered_until:
                ext_end = _extend_credentialed_uri_end(src, sp["start"], sp["end"], ext_pipe_fail)
                if ext_end > covered_until:
                    covered_until = ext_end
            token = f"{sp['masked']}/..." if (is_url_tail and ext_end > sp["end"]) else sp["masked"]
            if sp["start"] > cursor:
                seg = src[cursor : sp["start"]]
                parts.append(seg)
                red_len += len(seg)
            elif sp["start"] < cursor and parts:
                parts.append(" ")
                red_len += 1
            r_start = red_len
            parts.append(token)
            red_len += len(token)
            mapped_ranges.append((r_start, red_len))
            if ext_end > cursor:
                cursor = ext_end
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
    from ._cli_meta import handle_standalone_version_flag
    _ver_rc = handle_standalone_version_flag(list(sys.argv[1:] if argv is None else argv), "sophon-doc-pii-scan")
    if _ver_rc is not None:
        return _ver_rc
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
