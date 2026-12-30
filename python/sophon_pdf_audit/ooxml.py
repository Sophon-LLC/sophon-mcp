"""Zero-dependency Python stdlib OOXML (.docx/.xlsx/.pptx) security & outbound leak auditor.

Mirrors Sophon-LLC/sophon-mcp src/ooxml-audit.mjs (UTF-8 & UTF-16LE/BE XML,
ZIP & ZIP64, bounded decompression, quote-aware XML 1.0 tag scanning, arbitrary
OPC subpaths, Zip-Slip / duplicate-entry shadowing, XML DTD/XXE, active content,
external beacons, tracked changes, comments, hidden/vanished text, veryHidden
sheets, speaker notes, embedded files, metadata/customXml, formula error caches,
and hidden Unicode Tag / Bidi override prompt-injection detection).
"""

from __future__ import annotations

import argparse
import html
import io
import ipaddress
import json
import os
import re
import struct
import sys
import unicodedata
import urllib.parse
import zipfile
import zlib
from typing import Any

OOXML_ENGINE_VERSION = "1.12.0"
MAX_OOXML_BYTES = 10 * 1024 * 1024
MAX_ZIP_ENTRIES = 2000
MAX_ENTRY_UNCOMPRESSED = 4 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 20 * 1024 * 1024
MAX_XML_SCAN_CHARS = 12 * 1024 * 1024

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
TEXT_PART_EXT_RE = re.compile(r"\.(xml|rels|vml|txt|csv|htm|html|json)$", re.IGNORECASE)
OOXML_EXT_RE = re.compile(r"\.(docx|xlsx|pptx|docm|xlsm|pptm)$", re.IGNORECASE)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next"}
SEVERITY_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3}

ZERO_WIDTH_CPS = {
    0x00AD, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF,
}
BIDI_CPS = {
    0x061C, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
}

# Quote-aware XML 1.0 attribute body: permits literal '>' inside quotes while forbidding '<' (per XML 1.0 AttValue) so unclosed tags terminate at the next '<' in strict O(N) time
TAG_BODY = r"""(?:[^<>"']|"[^<"]*"|'[^<']*')*"""

DANGEROUS_WORD_FIELD_RE = re.compile(
    r"^\s*(?:DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|IMPORT|LINK)\b", re.IGNORECASE
)
DANGEROUS_EXCEL_DDE_RE = re.compile(
    r"""(?:^|[=+\-*/^&@(,\s])(?:cmd|powershell|pwsh|mshta|msexcel|winword|calc|rundll32|wscript|cscript|regsvr32|certutil|bitsadmin)\s*\||(?:(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{1,128}|'[^']{1,120}'|"[^"]{1,120}")\s*\|\s*(?:[A-Za-z0-9_./\\:-]{1,256}|'[^']{1,240}'|"[^"]{1,240}")\s*!""",
    re.IGNORECASE,
)
DANGEROUS_EXCEL_FUNC_RE = re.compile(
    r"\b(?:WEBSERVICE|FILTERXML|RTD|CALL|REGISTER\.ID)\s*\(", re.IGNORECASE
)


_BEACON_SCHEME_LABEL_RE = re.compile(
    r"^(?:https?|wss?|ftp|sftp|ssh|file|data|blob|javascript|vbscript|smb|dav|webdav|mailto|tel|ldaps?|postgresql|mysql|mongodb|redis)$",
    re.I,
)
_OPAQUE_SAFE_SCHEME_RE = re.compile(
    r"^(?:javascript|vbscript|data|blob|mailto|tel|urn|about|jar|mhtml|ms-[a-z0-9-]{1,20})$",
    re.I,
)
_SAFE_URI_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]{0,24}$", re.I)


_WHATWG_SPECIAL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})
_RE_WHATWG_NUM_LABEL = re.compile(r"^(?:0[xX][0-9A-Fa-f]*|[0-9]+)$")


def _normalize_whatwg_ipv4(host: str) -> tuple[bool, str | None]:
    parts = host.split(".")
    if parts and parts[-1] == "":
        parts.pop()
    if not parts or not _RE_WHATWG_NUM_LABEL.fullmatch(parts[-1]):
        return (False, None)
    if len(parts) > 4:
        return (True, None)
    nums: list[int] = []
    for p in parts:
        if not p:
            return (True, None)
        try:
            if p.startswith(("0x", "0X")):
                v = int(p[2:] or "0", 16)
            elif p.startswith("0") and len(p) > 1:
                v = int(p, 8)
            else:
                v = int(p, 10)
        except ValueError:
            return (True, None)
        if v < 0:
            return (True, None)
        nums.append(v)
    if any(x > 255 for x in nums[:-1]):
        return (True, None)
    last = nums[-1]
    if last >= (256 ** (5 - len(nums))):
        return (True, None)
    ipv4 = last
    for idx, num in enumerate(nums[:-1]):
        ipv4 += num * (256 ** (3 - idx))
    return (True, f"{(ipv4 >> 24) & 255}.{(ipv4 >> 16) & 255}.{(ipv4 >> 8) & 255}.{ipv4 & 255}")


def _format_whatwg_ipv6(addr: ipaddress.IPv6Address) -> str:
    b = addr.packed
    pieces = [(b[i] << 8) | b[i + 1] for i in range(0, 16, 2)]
    best_start, best_len = -1, 1
    cur_start, cur_len = -1, 0
    for idx, val in enumerate(pieces):
        if val == 0:
            if cur_start == -1:
                cur_start, cur_len = idx, 1
            else:
                cur_len += 1
            if cur_len > best_len:
                best_start, best_len = cur_start, cur_len
        else:
            cur_start, cur_len = -1, 0
    out: list[str] = []
    i = 0
    while i < 8:
        if i == best_start:
            out.append("::")
            i += best_len
            continue
        if out and not out[-1].endswith(":"):
            out.append(":")
        out.append(f"{pieces[i]:x}")
        i += 1
    return "".join(out)


_BEACON_TRIM_CHARS = " \t\n\r\f\v\x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_UTS46_DISALLOWED_CPS = frozenset(
    {
        0x034F, 0x088F, 0x0897, 0x0C5C, 0x0CDC, 0x1806, 0x180F, 0x1B7F, 0x1C8A,
        0x20C1, 0x2B96, 0x3002, 0x31EF, 0xA7CD, 0xA7CF, 0xA7DB, 0xFF0E, 0xFF61,
        0xFFFC, 0xFFFD,
        0x1138B, 0x1138E, 0x113C2, 0x113C5, 0x11F5A, 0x18CFF, 0x1F6D8, 0x1FABE,
        0x1FAC6, 0x1FAC8, 0x1FACD, 0x1FADC, 0x1FADF, 0x1FAEF, 0x1FBFA,
    }
)
_UTS46_DISALLOWED_RANGES = (
    (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180D), (0x1ACF, 0x1ADD),
    (0x1AE0, 0x1AEB), (0x1B4E, 0x1B4F), (0x2427, 0x2429), (0x2FF0, 0x2FFF),
    (0x31E4, 0x31E5), (0xFBC3, 0xFBD2), (0xFD90, 0xFD91), (0xFDC8, 0xFDCE),
    (0xFE00, 0xFE0F), (0x105C0, 0x105F3), (0x10940, 0x10959), (0x10D40, 0x10D8F),
    (0x10EC2, 0x10EFC), (0x11380, 0x11389), (0x11390, 0x113B5), (0x113B7, 0x113C0),
    (0x113C7, 0x113CA), (0x113CC, 0x113D5), (0x113D7, 0x113D8), (0x113E1, 0x113E2),
    (0x116D0, 0x116E3), (0x11B60, 0x11B67), (0x11BC0, 0x11BE1), (0x11BF0, 0x11BF9),
    (0x11DB0, 0x11DDB), (0x11DE0, 0x11DE9), (0x13460, 0x143FA), (0x16100, 0x16139),
    (0x16D40, 0x16D79), (0x16EBB, 0x16ED3), (0x16FF2, 0x16FF6), (0x187F8, 0x187FF),
    (0x18D09, 0x18D1E), (0x18D80, 0x18DF2), (0x1CC00, 0x1CCD5), (0x1CCFA, 0x1CCFC),
    (0x1CD00, 0x1CEB3), (0x1CEBA, 0x1CED0), (0x1CEE0, 0x1CEF0), (0x1E5D0, 0x1E5FF),
    (0x1E6C0, 0x1E6FF), (0x1F777, 0x1F77A), (0x1F8B2, 0x1F8BB), (0x1F8C0, 0x1F8C1),
    (0x1F8D0, 0x1F8D8), (0x1FA54, 0x1FA57), (0x1FA89, 0x1FA8A), (0x1FA8E, 0x1FA8F),
    (0x1FAE9, 0x1FAEA), (0x1FBCB, 0x1FBEF), (0x2B73A, 0x2B73F), (0x2CEA2, 0x2CEAD),
    (0x2EBF0, 0x2EE5D), (0x323B0, 0x33479), (0xE0100, 0xE01EF),
)
_ADA_LEAD_MN_EXEMPT_CPS = frozenset(
    {
        0x0C3C, 0x0CF3, 0x0ECE, 0x1715, 0x1DFA,
        0x11070, 0x110C2, 0x11241, 0x11F03, 0x13440, 0x1E08F, 0x1E2AE,
    }
)
_ADA_LEAD_MN_EXEMPT_RANGES = (
    (0x0898, 0x089F), (0x08CA, 0x08D2), (0x1AC1, 0x1ACE),
    (0x10EFD, 0x10EFF), (0x10F82, 0x10F85), (0x11073, 0x11074), (0x11F00, 0x11F01),
    (0x11F34, 0x11F3A), (0x11F3E, 0x11F42), (0x13447, 0x13455), (0x1CF00, 0x1CF2D),
    (0x1CF30, 0x1CF46), (0x1E4EC, 0x1E4EF),
)


_ADA_VIRAMA_EXCLUDED = frozenset({0x1715, 0x11070, 0x113CE, 0x113CF, 0x113D0, 0x11F41, 0x11F42, 0x1612F})
_ADA_JT_LD_CPS = frozenset({0x0620, 0x0626, 0x0628, 0x06CC, 0x06CE, 0x06FF, 0x0729, 0x072B, 0x0855, 0x08A0, 0x1807, 0x18AA})
_ADA_JT_LD_RANGES = (
    (0x062A, 0x062E), (0x0633, 0x063F), (0x0641, 0x0647), (0x0649, 0x064A), (0x066E, 0x066F),
    (0x0679, 0x0687), (0x069A, 0x06BF), (0x06C1, 0x06C2), (0x06D0, 0x06D1), (0x06FA, 0x06FC),
    (0x0712, 0x0714), (0x071A, 0x071D), (0x071F, 0x0727), (0x072D, 0x072E), (0x074E, 0x0758),
    (0x075C, 0x0766), (0x0850, 0x0853), (0x08A2, 0x08A9), (0x1820, 0x1877), (0x1887, 0x18A8),
    (0xA840, 0xA872),
)
_ADA_JT_RD_CPS = frozenset({0x0620, 0x06D5, 0x06FF, 0x0710, 0x08A0, 0x1807, 0x18AA})
_ADA_JT_RD_RANGES = (
    (0x0622, 0x063F), (0x0641, 0x064A), (0x066E, 0x066F), (0x0671, 0x0673), (0x0679, 0x06D3),
    (0x06EE, 0x06EF), (0x06FA, 0x06FC), (0x0712, 0x072F), (0x074D, 0x0766), (0x0850, 0x0855),
    (0x08A2, 0x08AC), (0x1820, 0x1877), (0x1887, 0x18A8), (0xA840, 0xA871),
)


def _is_ada_jt_ld(o: int) -> bool:
    return o in _ADA_JT_LD_CPS or any(lo <= o <= hi for lo, hi in _ADA_JT_LD_RANGES)


def _is_ada_jt_rd(o: int) -> bool:
    return o in _ADA_JT_RD_CPS or any(lo <= o <= hi for lo, hi in _ADA_JT_RD_RANGES)


def _is_uts46_contextj_valid(dec: str, idx: int, oc: int) -> bool:
    if idx > 0 and unicodedata.combining(dec[idx - 1]) == 9 and ord(dec[idx - 1]) not in _ADA_VIRAMA_EXCLUDED:
        return True
    if oc != 0x200C:
        return False
    return any(_is_ada_jt_ld(ord(c)) for c in dec[:idx]) and any(_is_ada_jt_rd(ord(c)) for c in dec[idx + 1 :])


_ADA_U14_BIDI_MISMATCH_CPS = frozenset(
    {
        0x061D, 0x08B5, 0x0C3C, 0x0ECE, 0x1DFA, 0x20C0, 0xFBC2, 0xFDCF,
        0x11070, 0x110C2, 0x11241, 0x11F40, 0x11F42, 0x13440, 0x1E08F, 0x1E2AE,
        0x1F7D9, 0x1F7F0, 0x1F979, 0x1F9CC,
    }
)
_ADA_U14_BIDI_MISMATCH_RANGES = (
    (0x0870, 0x088E), (0x0898, 0x089F), (0x08C8, 0x08D2), (0x1AC1, 0x1ACE),
    (0x2E53, 0x2E5D), (0xFD40, 0xFD4F), (0xFDFE, 0xFDFF),
    (0x10EFD, 0x10EFF), (0x10F70, 0x10F89),
    (0x11073, 0x11074), (0x11F00, 0x11F01), (0x11F36, 0x11F3A), (0x13447, 0x13455),
    (0x1CF00, 0x1CF2D), (0x1CF30, 0x1CF46), (0x1D1E9, 0x1D1EA), (0x1E4EC, 0x1E4EF),
    (0x1F6DC, 0x1F6DF), (0x1F774, 0x1F77F), (0x1FA75, 0x1FA77), (0x1FA7B, 0x1FA7C),
    (0x1FA87, 0x1FA88), (0x1FAA9, 0x1FAAF), (0x1FAB7, 0x1FABF), (0x1FAC3, 0x1FAC5),
    (0x1FACE, 0x1FACF), (0x1FAD7, 0x1FADB), (0x1FAE0, 0x1FAE8), (0x1FAF0, 0x1FAF8),
)


def _is_ada_u14_bidi_mismatch(oc: int) -> bool:
    return oc in _ADA_U14_BIDI_MISMATCH_CPS or any(lo <= oc <= hi for lo, hi in _ADA_U14_BIDI_MISMATCH_RANGES)


def _check_rfc5893_bidi_seq(bcs: list[str]) -> bool:
    if not any(b in ("R", "AL", "AN") for b in bcs):
        return True
    if bcs[0] not in ("L", "R", "AL"):
        return False
    if bcs[0] in ("R", "AL"):
        if any(b not in ("R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM") for b in bcs):
            return False
        end = len(bcs) - 1
        while end >= 0 and bcs[end] == "NSM":
            end -= 1
        if end < 0 or bcs[end] not in ("R", "AL", "EN", "AN"):
            return False
        return not ("EN" in bcs and "AN" in bcs)
    return False


def _is_rfc5893_bidi_valid(dec: str) -> bool:
    bcs_ada = ["L" if _is_ada_u14_bidi_mismatch(ord(c)) else unicodedata.bidirectional(c) for c in dec]
    if not _check_rfc5893_bidi_seq(bcs_ada):
        return False
    if any((0x10F70 <= ord(c) <= 0x10F81) or (0x10F86 <= ord(c) <= 0x10F89) for c in dec):
        bcs_u14 = [
            (
                "L"
                if (
                    not (0x10F70 <= ord(c) <= 0x10F89)
                    and not (ord(c) >= 0x10000 and unicodedata.bidirectional(c) == "NSM")
                    and _is_ada_u14_bidi_mismatch(ord(c))
                )
                else unicodedata.bidirectional(c)
            )
            for c in dec
        ]
        if not _check_rfc5893_bidi_seq(bcs_u14):
            return False
    return True


_RE_BARE_JWT_HOST = re.compile(r"(?:^|\.)eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}", re.IGNORECASE | re.ASCII)
_RE_SECRET_HOST_PREFIX = re.compile(
    r"^(?:sk-|gh[pousr]_|github_pat_|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-|npm_|pypi-|hf_|r8_|sq0[a-z]{3}-|pk_(?:live|test)_|rk_(?:live|test)_)|-(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{16,})|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-)",
    re.IGNORECASE | re.ASCII,
)
_RE_SECRET_SCHEME = re.compile(
    r"(?:^|[+_.-])(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{10,64})|gh[pousr]_[a-z0-9_]{12,64}|github_pat_[a-z0-9_]{12,96}|xox[abceprs]-|glpat-|sq0[a-z]{3}-|aiza[a-z0-9_-]{12,64}|eyj[a-z0-9_-]{8,128}\.eyj)|(?:^|[^a-z0-9])(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?![a-z0-9])|(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?=https?|wss?|ftp|sftp|ssh|mcp|file|-scheme|$)",
    re.IGNORECASE | re.ASCII,
)


def _split_tag_scheme_prefix(raw: str) -> tuple[str, str, bool] | None:
    if _RE_SECRET_SCHEME.search(raw) is not None:
        return ("", raw, True)
    u_idx = raw.rfind("_")
    k = u_idx + 1 if u_idx >= 0 else 0
    while k < len(raw) and raw[k] in "0123456789+.-":
        k += 1
    if len(raw) - k < 2 or not (raw[k].isascii() and raw[k].isalpha()):
        return None
    return (raw[:k], raw[k:], False)


def _is_tag_quoted_uri_start(st: str, pos: int, url_start: int, limit: int = -1) -> int:
    if limit < 0:
        limit = len(st)
    if pos >= limit:
        return -1
    open_q = st[pos]
    if open_q not in "'\"":
        return -1
    q_start = pos
    while q_start < limit and st[q_start] in "'\"":
        q_start += 1
    if q_start >= limit or st[q_start] in " \t\n\r":
        return -1
    c0 = st[q_start]
    if c0 in ",;)]}!?>":
        return -1
    if c0 == "<":
        if url_start > 0 and st[url_start - 1] == open_q and q_start == pos + 1:
            return -1
    elif c0 in ":.":
        if q_start + 1 >= limit or st[q_start + 1] in " \t\n\r\"'<>.,;)]}!?":
            return -1
    return q_start


def _scan_tag_quoted_uri_end(st: str, after_idx: int, url_start: int, q_cache: list[Any]) -> int:
    q_start = _is_tag_quoted_uri_start(st, after_idx, url_start)
    if q_start < 0:
        return -1
    open_q = st[after_idx]
    n_st = len(st)
    if q_start >= q_cache[0]:
        q = q_start
        while q < n_st and st[q] not in " \t\n\r<>":
            q += 1
        q_cache[0] = q
        q_cache[1] = st.rfind("@", q_start, q)
        q_cache[2] = [-1, -1, -1, -1]
    q_end = q_start
    while q_end < q_cache[0] and st[q_end] not in "'\"":
        q_end += 1
    q_end = _split_balanced_tag_url_end(st, q_start, q_end, min(q_cache[1], q_end - 1), None)
    if q_end <= q_start:
        return -1
    cq = q_end
    while cq < q_cache[0] and st[cq] in "'\"":
        cq += 1
    if cq > q_end and cq < q_cache[0] and _has_tag_comment_or_pipe_delim_after(st, cq, q_cache[0], q_cache[2], True):
        ext_end = _split_balanced_tag_url_end(st, cq, q_cache[0], q_cache[1], None)
        if ext_end > cq:
            q_end = ext_end
    elif cq > q_end and not (url_start > 0 and st[url_start - 1] == open_q):
        q_end = cq
    return q_end


def _is_tag_quoted_cred_or_path(q_rest: str, allow_bslash: bool = False) -> bool:
    if "@" in q_rest or "/" in q_rest or (allow_bslash and "\\" in q_rest):
        return True
    ci = q_rest.find(":")
    if ci >= 0 and ci + 1 < len(q_rest):
        after_c = q_rest[ci + 1 :].rstrip("'\"")
        if after_c and re.fullmatch(r"\d{1,5}", after_c) is None:
            return True
    return False


def _is_tag_comment_close_gt(s: str, gt: int, floor: int) -> bool:
    k = gt
    if k > floor and s[k - 1] == "!":
        k -= 1
    d = 0
    while k > floor and s[k - 1] == "-":
        k -= 1
        d += 1
    return d >= 2


def _has_tag_comment_or_pipe_delim_after(s: str, pos: int, stop: int, fail_box: list[int], allow_tilde: bool = False) -> bool:
    if pos >= stop:
        return False
    if len(fail_box) < 8:
        fail_box.extend([-1] * (8 - len(fail_box)))
    p = pos
    if s[p] in ")]}":
        if p < fail_box[7]:
            return True
        if p < fail_box[3]:
            return False
        while p < stop and s[p] in ")]}":
            p += 1
        if p >= stop:
            if p > fail_box[3]:
                fail_box[3] = p
            return False
    ch = s[p]
    if ch == "-":
        if p < fail_box[4]:
            if p > pos and p > fail_box[7]:
                fail_box[7] = p
            return True
        if p >= fail_box[0]:
            k = p
            while k < stop and s[k] == "-":
                k += 1
            d_end = k
            if d_end - p >= 2:
                if k < stop and s[k] == "!":
                    k += 1
                if k < stop and s[k] in ">~":
                    while k < stop and s[k] in ">~":
                        k += 1
                    if k < stop and _RE_TAG_AFTER_DELIM_SCHEME.match(s, k, min(stop, k + 13)) is None:
                        if d_end - 1 > fail_box[4]:
                            fail_box[4] = d_end - 1
                        if p > pos and p > fail_box[7]:
                            fail_box[7] = p
                        return True
            if k > fail_box[0]:
                fail_box[0] = k
        if p > pos and p > fail_box[3]:
            fail_box[3] = p
        return False
    if ch == "|":
        if p < fail_box[5]:
            if p > pos and p > fail_box[7]:
                fail_box[7] = p
            return True
        if p >= fail_box[1]:
            k = p
            while k < stop and s[k] == "|":
                k += 1
            p_end = k
            if k < stop and s[k] in ">~":
                while k < stop and s[k] in ">~":
                    k += 1
                if k < stop and _RE_TAG_AFTER_DELIM_SCHEME.match(s, k, min(stop, k + 13)) is None:
                    if p_end > fail_box[5]:
                        fail_box[5] = p_end
                    if p > pos and p > fail_box[7]:
                        fail_box[7] = p
                    return True
            if k > fail_box[1]:
                fail_box[1] = k
        if p > pos and p > fail_box[3]:
            fail_box[3] = p
        return False
    if allow_tilde and ch == "~":
        if p < fail_box[6]:
            if p > pos and p > fail_box[7]:
                fail_box[7] = p
            return True
        if p >= fail_box[2]:
            k = p
            while k < stop and s[k] == "~":
                k += 1
            t_end = k
            if t_end - p >= 2 and k < stop and _RE_TAG_AFTER_DELIM_SCHEME.match(s, k, min(stop, k + 13)) is None:
                if t_end - 1 > fail_box[6]:
                    fail_box[6] = t_end - 1
                if p > pos and p > fail_box[7]:
                    fail_box[7] = p
                return True
            if k > fail_box[2]:
                fail_box[2] = k
        if p > pos and p > fail_box[3]:
            fail_box[3] = p
        return False
    if p > pos and p > fail_box[3]:
        fail_box[3] = p
    return False


def _is_secret_or_oversized_host(host_lower: str) -> bool:
    if len(host_lower) > 253 or _RE_BARE_JWT_HOST.search(host_lower) is not None:
        return True
    for lbl in host_lower.split("."):
        if (
            len(lbl) > 63
            or _RE_SECRET_HOST_PREFIX.search(lbl) is not None
            or ("_" in lbl and lbl not in ("sophon_untrusted_document", "_fence_"))
        ):
            return True
    return False


def _redact_single_target(raw: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]", "", str(raw or "")).strip(_BEACON_TRIM_CHARS)
    if not s:
        return "[redacted]"
    if s in ("[redacted]", "[redacted-target]"):
        return s
    cm = re.fullmatch(r"([A-Za-z][A-Za-z0-9+.-]{0,24})://\[redacted\]", s, re.I)
    if cm:
        sch = cm.group(1)
        if sch.lower() == "unc":
            return "UNC://[redacted]"
        low_sch = sch.lower()
        return f"{low_sch}://[redacted]" if (_SAFE_URI_SCHEME_RE.fullmatch(low_sch) and _RE_SECRET_SCHEME.search(low_sch) is None) else "[redacted-target]"
    if s.startswith("\\\\") or s.startswith("//"):
        return "UNC://[redacted]"
    if re.match(r"^(?:https?|wss?|ftp|sftp|ssh|mcp|file):", s, re.I):
        norm = re.sub(r"^([A-Za-z][A-Za-z0-9+.-]{1,24}):/*", r"\1://", s.replace("\\", "/"))
    elif re.match(r"^[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,}", s, re.I):
        norm = re.sub(r"^([A-Za-z][A-Za-z0-9+.-]{1,24}):/+", r"\1://", s.replace("\\", "/"))
    else:
        norm = s
    if re.match(r"^file:", norm, re.I):
        return "file://[redacted]"
    if re.match(r"^data:", norm, re.I):
        return "data:[redacted]"
    parse_norm = norm
    sch_sep = norm.find("://")
    if sch_sep > 0:
        auth_start = sch_sep + 3
        auth_end = len(norm)
        for i in range(auth_start, len(norm)):
            if norm[i] in "/?#":
                auth_end = i
                break
        last_at = norm.rfind("@", auth_start, auth_end)
        host_start = last_at + 1 if last_at >= auth_start else auth_start
        host_port_raw = norm[host_start:auth_end]
        if not host_port_raw or "%" in host_port_raw or any(ord(c) < 0x21 or ord(c) > 0x7E for c in host_port_raw):
            return "[redacted-target]"
        if host_port_raw.endswith(":") and (not host_port_raw.startswith("[") or host_port_raw.endswith("]:")):
            host_port_raw = host_port_raw[:-1]
        if not host_port_raw or host_port_raw.startswith(":"):
            return "[redacted-target]"
        parse_norm = norm[:auth_start] + host_port_raw + norm[auth_end:]
    try:
        u = urllib.parse.urlsplit(parse_norm)
        scheme = (u.scheme or "").lower()
        host = u.hostname or ""
        if scheme and host:
            if not _SAFE_URI_SCHEME_RE.fullmatch(scheme) or _RE_SECRET_SCHEME.search(scheme) is not None:
                return "[redacted-target]"
            port_num = u.port
            if ":" in host:
                bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
                if "%" in bare:
                    return "[redacted-target]"
                try:
                    ip_obj = ipaddress.ip_address(bare)
                    if not isinstance(ip_obj, ipaddress.IPv6Address):
                        return "[redacted-target]"
                    bare = _format_whatwg_ipv6(ip_obj)
                except ValueError:
                    return "[redacted-target]"
                fmt_host = f"[{bare}]"
            else:
                if not re.fullmatch(r"[A-Za-z0-9._-]+", host):
                    return "[redacted-target]"
                if scheme in _WHATWG_SPECIAL_SCHEMES:
                    is_num, ipv4_norm = _normalize_whatwg_ipv4(host)
                    if is_num:
                        if ipv4_norm is None:
                            return "[redacted-target]"
                        host = ipv4_norm
                host_lower = host.lower()
                labels = host_lower.split(".")
                for lbl in labels:
                    if lbl.startswith("xn--"):
                        if len(lbl) <= 4 or lbl.endswith("-"):
                            return "[redacted-target]"
                        if scheme in _WHATWG_SPECIAL_SCHEMES:
                            try:
                                body = lbl[4:]
                                dec = body.encode("ascii").decode("punycode")
                                dec0_ord = ord(dec[0]) if dec else 0
                                lead_mn_exempt = (
                                    dec0_ord in _ADA_LEAD_MN_EXEMPT_CPS
                                    or any(lo <= dec0_ord <= hi for lo, hi in _ADA_LEAD_MN_EXEMPT_RANGES)
                                )
                                if (
                                    not dec
                                    or not any(ord(c) >= 0x80 for c in dec)
                                    or unicodedata.normalize("NFKC", dec) != dec
                                    or any(c != c.lower() and not (0x13A0 <= ord(c) <= 0x13F5) for c in dec)
                                    or (unicodedata.category(dec[0]) in ("Mn", "Mc", "Me") and not lead_mn_exempt)
                                ):
                                    return "[redacted-target]"
                                for idx_c, c in enumerate(dec):
                                    oc = ord(c)
                                    if oc in (0x200C, 0x200D):
                                        if not _is_uts46_contextj_valid(dec, idx_c, oc):
                                            return "[redacted-target]"
                                        continue
                                    is_cherokee_pvalid = 0x13A0 <= oc <= 0x13F5
                                    if (
                                        oc < 0x20
                                        or (0x7F <= oc <= 0x9F)
                                        or c in " ./\\?#@%:\t\r\n"
                                        or oc in _UTS46_DISALLOWED_CPS
                                        or any(lo <= oc <= hi for lo, hi in _UTS46_DISALLOWED_RANGES)
                                        or (
                                            unicodedata.category(c) in ("Cc", "Cf", "Cn", "Co", "Cs", "Zl", "Zp", "Zs", "Lu", "Lt")
                                            and not is_cherokee_pvalid
                                        )
                                        or (oc not in (0xDF, 0x3C2) and unicodedata.normalize("NFC", c.casefold()) != c)
                                    ):
                                        return "[redacted-target]"
                                if dec.encode("punycode").decode("ascii").lower() != body:
                                    return "[redacted-target]"
                                if not _is_rfc5893_bidi_valid(dec):
                                    return "[redacted-target]"
                            except Exception:
                                return "[redacted-target]"
                if _is_secret_or_oversized_host(host_lower):
                    return f"{scheme}://[redacted]"
                fmt_host = re.sub(r"SOPHON_UNTRUSTED_DOCUMENT", "_fence_", host_lower, flags=re.I)
            default_ports = {"http": 80, "https": 443, "ftp": 21, "ws": 80, "wss": 443}
            port = f":{port_num}" if (port_num is not None and default_ports.get(scheme) != port_num) else ""
            return f"{scheme}://{fmt_host}{port}"
        if scheme and _OPAQUE_SAFE_SCHEME_RE.fullmatch(scheme):
            return f"{scheme}:[redacted]"
    except Exception:
        pass
    return "[redacted-target]"


def redact_beacon_target(raw: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]", "", str(raw or "")).strip(_BEACON_TRIM_CHARS)
    m = re.match(r"^([A-Za-z0-9_.-]{1,64}):\s+(.+)$", s)
    if m and not _BEACON_SCHEME_LABEL_RE.match(m.group(1)):
        safe_label = re.sub(r"SOPHON_UNTRUSTED_DOCUMENT", "_FENCE_", m.group(1), flags=re.I)
        return f"{safe_label}: {_redact_single_target(m.group(2))}"
    arrow_idx = s.find(" -> ")
    if arrow_idx != -1:
        lhs = s[:arrow_idx].strip(_BEACON_TRIM_CHARS)
        if lhs and ":" not in lhs and not lhs.startswith("//") and not lhs.startswith("\\\\"):
            part = re.sub(r"SOPHON_UNTRUSTED_DOCUMENT", "_FENCE_", lhs[:120].replace("<", "(").replace(">", ")"), flags=re.I)
            target = s[arrow_idx + 4 :].strip(_BEACON_TRIM_CHARS)
            return f"{part} -> {_redact_single_target(target)}"
    return _redact_single_target(s)


_INVISIBLE_DISPLAY_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f]"
)


_RE_LONE_SURROGATE_DISP = re.compile(r"[\ud800-\udfff]")


def strip_invisible_for_display(raw: Any) -> str:
    s = str(raw if raw is not None else "")
    s = _RE_LONE_SURROGATE_DISP.sub("\ufffd", s)
    return _INVISIBLE_DISPLAY_RE.sub("", s)


_DEFANG_SEG_EXACT = {
    "https": "hxxps",
    "hxxps": "hxxps",
    "http": "hxxp",
    "hxxp": "hxxp",
    "ftp": "fxp",
    "fxp": "fxp",
    "file": "fxle",
    "fxle": "fxle",
    "ws": "wxs",
    "wxs": "wxs",
    "wss": "wxss",
    "wxss": "wxss",
    "sftp": "sxtp",
    "sxtp": "sxtp",
    "ssh": "sxh",
    "sxh": "sxh",
    "mcp": "mxp",
    "mxp": "mxp",
}


def _defang_scheme_name(scheme: str) -> str:
    low = str(scheme or "").lower()
    if low == "unc":
        return "UNC"
    if low in _DEFANG_SEG_EXACT:
        return _DEFANG_SEG_EXACT[low]
    if low in ("file-scheme", "redacted-scheme"):
        return low
    if (len(low) > 25 and not (low.endswith("-scheme") and len(low) <= 32)) or _RE_SECRET_SCHEME.search(low) is not None:
        return "redacted-scheme"
    if low.endswith("-scheme"):
        return low
    parts = re.split(r"([+.-])", low)

    def _def_seg(seg: str) -> str:
        if not seg:
            return ""
        if seg == "unc":
            return "unc"
        if seg in _DEFANG_SEG_EXACT:
            return _DEFANG_SEG_EXACT[seg]
        out = re.sub(r"[aeiou]", "x", seg)
        if len(out) >= 2 and out[1] != "x":
            out = f"{out[0]}x{out[2:]}"
        elif len(parts) == 1 and len(out) == 1:
            out = "x"
        return out

    if len(parts) > 1:
        return "".join(p if i % 2 == 1 else _def_seg(p) for i, p in enumerate(parts))
    return _def_seg(low)


_RE_TAG_URL_PREFIX = re.compile(
    r"(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):([\\/]{2,})|(?<![A-Za-z])(?:(https?|wss?|ftp|sftp|ssh|mcp|file):([\\/])(?![\\/])|(file):(?=[A-Za-z]:[\\/])|(https?|wss?|ftp|sftp|ssh|mcp|file):(?![\\/]))",
    re.IGNORECASE | re.ASCII,
)
_TAG_JS_WS_CHARS = " \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_RE_TAG_JS_WS_CHAR = re.compile(rf"[{_TAG_JS_WS_CHARS}]")
_RE_TAG_PRE_SPECIAL_END = re.compile(r"(?<![A-Za-z])(?:https?|wss?|ftp|sftp|ssh|mcp|file)$", re.IGNORECASE | re.ASCII)
_RE_TAG_ZERO_SLASH_OK = re.compile(
    rf"^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{{2,}}(?:[:/?#\\,;)\]}}([{{|]|$)|(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?:[:/?#\\,;)\]}}([{{|]|$)|localhost(?:[:/?#\\,;)\]}}([{{|]|$)|(?!(?:javascript|vbscript|data|blob):)[^{_TAG_JS_WS_CHARS}\"'<>/?#:]{{0,256}}:[^{_TAG_JS_WS_CHARS}\"'<>/?#]+(?:[/\\]|[?#][^{_TAG_JS_WS_CHARS}\"'])|(?!(?:javascript|vbscript|data|blob):)(?:[^{_TAG_JS_WS_CHARS}\"'<>/?#:~][^{_TAG_JS_WS_CHARS}\"'<>/?#:]{{0,255}})?:[^{_TAG_JS_WS_CHARS}\"'<>/?#]+~|[^{_TAG_JS_WS_CHARS}\"'<>/?#:~]{{0,256}}~[^{_TAG_JS_WS_CHARS}\"'<>/?#]*(?:[/\\]|[?#][^{_TAG_JS_WS_CHARS}\"'])|(?!(?:javascript|vbscript|data|blob):)[^{_TAG_JS_WS_CHARS}\"'<>/?#:]{{1,256}}:[/\\]|\[[0-9A-Fa-f:.]{{2,45}}\])",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_LONG_ZERO_TLD_END = re.compile(r"\.[A-Za-z]{2,}\.?$", re.ASCII)
_RE_TAG_RAW_SCHEME_TRUNC = re.compile(
    r"(?<![A-Za-z])(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file|javascript|vbscript|data|blob):|[A-Za-z][A-Za-z0-9+.-]+://)",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_INNER_SCHEME = re.compile(
    r"(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file):|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2,}[^\s\"'<>])",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_AFTER_DELIM_SCHEME = re.compile(
    r"(?:https?|wss?|ftp|sftp|ssh|mcp|file|mailto):",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_INNER_ANGLE_URL = re.compile(
    r"(?:<*(?:(?:!--|--)\|*|\|+))?(?://|\\\\|(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]|(?:jxvxscrxpt|vxscrxpt|dxtx|bxxb):|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)|\[redacted-(?:target|url)\]|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2})",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_SAFE_HTML_AT = re.compile(r"^(?:<(?:br|hr)\s*/?>|</(?:p|div|span|a|td|th|li|code|pre|h[1-6])>)", re.IGNORECASE | re.ASCII)
_RE_TAG_CHAIN_COLON_CONT = re.compile(r"^(\d{1,5}|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\])(?=[<>])", re.IGNORECASE | re.ASCII)


def _is_tag_inner_angle_url(s: str, o: int, lim: int) -> bool:
    if _RE_TAG_INNER_ANGLE_URL.match(s, o, min(lim, o + 70)) is not None:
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
    if _RE_TAG_INNER_ANGLE_URL.match(s, p, min(lim, p + 70)) is not None:
        return True
    if not (("A" <= s[p] <= "Z") or ("a" <= s[p] <= "z")):
        return False
    q = p + 1
    while q < lim and s[q].isascii() and (s[q].isalnum() or s[q] in "+.-"):
        q += 1
    return q > p + 1 and q + 2 < lim and s[q] == ":" and s[q + 1] in "/\\" and s[q + 2] in "/\\"
_RE_TAG_OUTER_URL_BEFORE_ANGLE = re.compile(
    r"(?:(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\/]{2,}|(?<![A-Za-z])(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]*|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:))|(?<![A-Za-z0-9/\\])[\\/]{2,})",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_PROTO_REL = re.compile(r"(?<![A-Za-z0-9/\\])(?:/+[\\/][\\/]*|\\+/[\\/]*)", re.ASCII)
_RE_TAG_UNC_PREFIX = re.compile(r"(?<![A-Za-z0-9/\\])\\{2,}", re.ASCII)
_RE_TAG_DANGEROUS = re.compile(
    r"(?<![A-Za-z])(javascript|vbscript|data|blob)(?:[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]|&#0*58;?|&#x0*3a;?|&colon;)*(?::|&#0*58;?|&#x0*3a;?|&colon;)",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_PLAIN_HOST = re.compile(
    r"^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|localhost|\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}\])(?::\d{1,5})?$",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_PLACEHOLDER_HOST = re.compile(
    r"^(?:\[REDACTED:SOPHON-[A-Z0-9-]{2,24}#\d+\]|\[STRIPPED_INJECTION:[A-Z0-9_-]{2,32}#\d+\]|\[(?:redacted|local-path|defanged-uri:[a-z0-9+.-]+)\])$",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_ALREADY_DEF_PREFIX = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:(?:hxxps?|wxss?|fxp|fxle|sxtp|sxh|mxp|UNC|redacted-scheme|[a-z][a-z0-9+.-]{0,24}-scheme)://|(?:javascript|vbscript|data|blob|jxvxscrxpt|vxscrxpt|dxtx|bxxb):)$",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_DEF_HOST_DELIM = re.compile(
    r"^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|localhost)(?::\d{1,5})?[)\]}|]$",
    re.IGNORECASE | re.ASCII,
)
_RE_TAG_DATA_SCHEME = re.compile(r"^(?:data|javascript|vbscript|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)$", re.IGNORECASE | re.ASCII)
_RE_TAG_STOP_SCAN = re.compile(r"""[ \t\n\r"'<>]""")


def _is_tag_hex(ch: str) -> bool:
    o = ord(ch)
    return (48 <= o <= 57) or (65 <= o <= 70) or (97 <= o <= 102)


def _is_tag_at_host_start(s: str, idx: int, stop: int) -> bool:
    if idx >= stop:
        return False
    ch = s[idx]
    oc = ord(ch)
    if (48 <= oc <= 57) or (65 <= oc <= 90) or (97 <= oc <= 122) or oc == 95:
        return True
    if ch == "%":
        return idx + 2 < stop and _is_tag_hex(s[idx + 1]) and _is_tag_hex(s[idx + 2])
    if ch == "[":
        return idx + 1 < stop and s[idx + 1] in "0123456789abcdefABCDEF:"
    if ch in "/\\" or (ch in "?#" and idx + 1 < stop) or (ch == ":" and idx + 1 < stop and "0" <= s[idx + 1] <= "9"):
        return True
    return oc >= 0xA0 and not ch.isspace()


_RE_TAG_EMAIL_DOMAIN_ONLY = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$", re.ASCII)
_RE_TAG_AT_IPV6_PREFIX = re.compile(
    r"^\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}(?:%[A-Za-z0-9._~-]{1,32})?\](?::\d{1,16})?",
    re.ASCII,
)
_RE_TAG_AT_PORT_SUFFIX = re.compile(r"^:\d{1,16}", re.ASCII)


def _is_tag_host_lead_char(ch: str) -> bool:
    oc = ord(ch)
    if (48 <= oc <= 57) or (65 <= oc <= 90) or (97 <= oc <= 122) or oc == 95:
        return True
    return oc >= 0x80 and unicodedata.category(ch)[0] in ("L", "M", "N")


def _is_tag_host_body_char(ch: str) -> bool:
    oc = ord(ch)
    if (48 <= oc <= 57) or (65 <= oc <= 90) or (97 <= oc <= 122) or oc in (95, 46, 45):
        return True
    return oc >= 0x80 and unicodedata.category(ch)[0] in ("L", "M", "N")


_RE_TAG_TRUNC_EMAIL_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$", re.ASCII)
_RE_TAG_TRUNC_EMAIL_ALPHA = re.compile(r"[A-Za-z]", re.ASCII)
_RE_TAG_TRUNC_EMAIL_BAD = re.compile(r"\.\.|[A-Za-z0-9-]{64}|^0x[0-9a-f]+$", re.IGNORECASE | re.ASCII)


def _has_tag_alpha_scheme_run_before(st: str, idx: int) -> bool:
    if idx <= 0:
        return False
    prev = st[idx - 1]
    if not (prev.isascii() and (prev.isalnum() or prev in "+.-")):
        return False
    k = idx - 1
    while k >= 0 and st[k].isascii() and (st[k].isalnum() or st[k] in "+.-"):
        if ("A" <= st[k] <= "Z") or ("a" <= st[k] <= "z"):
            return True
        k -= 1
    return False


def _is_tag_in_alpha_scheme_prefix(st: str, idx: int) -> bool:
    if idx <= 0:
        return False
    prev = st[idx - 1]
    if not ("0" <= prev <= "9"):
        return False
    k = idx - 1
    while k >= 0 and (st[k].isascii() and (st[k].isalnum() or st[k] in "+.-")):
        k -= 1
    head = st[k + 1]
    return ("A" <= head <= "Z") or ("a" <= head <= "z")


def _is_tag_non_email_at_host(s: str, at_idx: int, stop: int) -> bool:
    start = at_idx + 1
    if start >= stop:
        return False
    if s[start] == "[":
        return _RE_TAG_AT_IPV6_PREFIX.match(s[start : min(stop, start + 100)]) is not None
    if s[start] == "%":
        if start + 2 >= stop or not (_is_tag_hex(s[start + 1]) and _is_tag_hex(s[start + 2])):
            return False
        h_end = start + 3
    elif _is_tag_host_lead_char(s[start]):
        h_end = start + 1
    else:
        return False
    atoms = 0
    while h_end < stop and atoms < 252:
        ch = s[h_end]
        if ch == "%":
            if h_end + 2 < stop and _is_tag_hex(s[h_end + 1]) and _is_tag_hex(s[h_end + 2]):
                h_end += 3
                atoms += 1
                continue
            break
        if _is_tag_host_body_char(ch):
            h_end += 1
            atoms += 1
            continue
        break
    if h_end < stop and s[h_end] == ":":
        pm = _RE_TAG_AT_PORT_SUFFIX.match(s[h_end : min(stop, h_end + 17)])
        if pm is not None:
            h_end += len(pm.group(0))
    h = s[start:h_end]
    if (
        h_end < stop
        and s[h_end] == "\u2026"
        and _RE_TAG_TRUNC_EMAIL_OK.match(h) is not None
        and _RE_TAG_TRUNC_EMAIL_ALPHA.search(h) is not None
        and _RE_TAG_TRUNC_EMAIL_BAD.search(h) is None
    ):
        return False
    check_dom = h[:-1] if h.endswith(".") else h
    if _RE_TAG_EMAIL_DOMAIN_ONLY.match(check_dom) is not None:
        return False
    return any(ord(c) > 0x7F for c in h) or len(h) >= 2


def _continues_tag_cred_authority(s: str, from_idx: int, stop: int, memo: list[int] | None = None) -> bool:
    if from_idx >= stop:
        return False
    if _RE_TAG_AFTER_DELIM_SCHEME.match(s, from_idx, min(stop, from_idx + 12)) is not None:
        return False
    if memo is not None and memo[0] != -1 and memo[0] <= from_idx < memo[1] <= stop:
        return memo[2] >= from_idx and (memo[3] >= from_idx or memo[4] == 1 or memo[5] >= from_idx)
    last_at = -1
    last_colon = -1
    last_colon_before_at = -1
    last_non_email_at = -1
    b_depth = 0
    k = from_idx
    while k < stop:
        ck = s[k]
        if ck in "/\\?":
            break
        if ck == "#":
            if b_depth == 0 and last_at >= from_idx:
                break
            k += 1
            continue
        if ck == "]" and k + 1 < stop and s[k + 1] == "(":
            break
        if last_at >= from_idx and ck in ",;()[]{}|" and (_RE_TAG_AFTER_DELIM_SCHEME.match(s, k + 1, min(stop, k + 13)) is not None or _RE_TAG_INNER_SCHEME.match(s, k + 1, min(stop, k + 70)) is not None):
            break
        if ck == "[":
            b_depth += 1
        elif ck == "]":
            if b_depth > 0:
                b_depth -= 1
        elif ck == ":":
            last_colon = k
        elif ck == "@" and _is_tag_at_host_start(s, k + 1, stop):
            last_at = k
            last_colon_before_at = last_colon
            if _is_tag_non_email_at_host(s, k, stop):
                last_non_email_at = k
        k += 1
    has_tail = 1 if (k < stop and (s[k] in "/\\" or (s[k] in "?#" and k + 1 < stop))) else 0
    if memo is not None:
        memo[0] = from_idx
        memo[1] = k
        memo[2] = last_at
        memo[3] = last_colon_before_at
        memo[4] = has_tail
        memo[5] = last_non_email_at
    return last_at >= from_idx and (last_colon_before_at >= from_idx or has_tail == 1 or last_non_email_at >= from_idx)


def _skip_tag_closer_chain_end(
    s: str,
    start: int,
    lim: int,
    fail_box: dict[str, Any] | None = None,
    allow_tilde: bool = False,
    allow_punc: bool = False,
) -> int:
    if fail_box is not None:
        if fail_box.get("f_lim") != lim or fail_box.get("f_punc") != allow_punc:
            fail_box["f"] = -1
            fail_box["f_lim"] = lim
            fail_box["f_punc"] = allow_punc
        if start < fail_box["f"]:
            return -1
    pt = start
    while pt < lim:
        prev = pt
        while pt < lim and (s[pt] in ")]}|" or (allow_tilde and s[pt] == "~") or (allow_punc and s[pt] in ",;.!")):
            if s[pt] == "]" and pt + 1 < lim and s[pt + 1] == "(":
                if fail_box is not None and pt > fail_box["f"]:
                    fail_box["f"] = pt
                return -1
            pt += 1
        if pt < lim and s[pt] == "[":
            if s.startswith("[DEFANGED_DELIMITER]", pt):
                pt += 20
                continue
            if s.startswith("[img:DEFANGED_DELIMITER]", pt):
                pt += 24
                continue
        if pt < lim and s[pt] == ">":
            while pt < lim and s[pt] == ">":
                pt += 1
            continue
        if pt < lim and s[pt] == "<":
            g = pt + 1
            while g < lim and s[g] not in "><\"'/\\?#":
                g += 1
            if g < lim and s[g] == ">":
                pt = g + 1
                continue
            if g < lim and s[g] == "<":
                cm = fail_box.get("cm") if fail_box is not None else None
                if (
                    fail_box is None
                    or cm is None
                    or fail_box.get("cm_lim") != lim
                    or pt < fail_box.get("cm_base", 0)
                ):
                    base = fail_box["base"] if (fail_box is not None and "base" in fail_box and fail_box["base"] <= pt) else pt
                    cm = {}
                    stk: list[int] = []
                    for p_i in range(base, lim):
                        pc = s[p_i]
                        if pc in "\"'/\\?#":
                            stk.clear()
                        elif pc == "<":
                            stk.append(p_i)
                        elif pc == ">" and stk:
                            cm[stk.pop()] = p_i + 1
                    if fail_box is not None:
                        fail_box["cm"] = cm
                        fail_box["cm_lim"] = lim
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
    if pt < lim and (s[pt] in "/\\" or (s[pt] in "?#" and pt + 1 < lim)):
        return pt
    if fail_box is not None and pt > fail_box["f"]:
        fail_box["f"] = pt
    return -1


def _pipe_tag_gt_closer_tail_end(s: str, after_gt: int, lim: int, fail_box: dict[str, Any] | None = None) -> int:
    return _skip_tag_closer_chain_end(s, after_gt, lim, fail_box, True)


def _pipe_tag_gt_path_end_cached(s: str, pipe_idx: int, lim: int, fail_box: dict[str, Any]) -> int:
    if fail_box.get("pf_lim") != lim:
        fail_box["pf"] = -1
        fail_box["pf_lim"] = lim
    if pipe_idx < fail_box["pf"]:
        return -1
    k = pipe_idx
    while k < lim and s[k] == "|":
        k += 1
    if k >= lim or s[k] != ">":
        if k > fail_box["pf"]:
            fail_box["pf"] = k
        return -1
    while k < lim and s[k] == ">":
        k += 1
    r = _skip_tag_closer_chain_end(s, k, lim, fail_box, True)
    if r == -1 and fail_box["f"] > fail_box["pf"]:
        fail_box["pf"] = fail_box["f"]
    return r


def _neutralize_tag_embedded_angles(s: str) -> str:
    if "<" not in s and ">" not in s:
        return s
    n = len(s)
    out: list[str] = []
    cur = 0
    i = 0
    next_url_start = -2
    next_url_end = -2
    cred_memo = [-1, -1, -1, -1, 0, -1]
    while i < n:
        while i < n and s[i] in " \t\n\r":
            i += 1
        r_start = i
        while i < n and s[i] not in " \t\n\r":
            i += 1
        r_end = i
        if r_end - r_start < 4:
            continue
        lead_end = r_start
        while lead_end < r_end and s[lead_end] == "<":
            lead_end += 1
        url_search_start = r_start
        outer_url_start = -1
        outer_url_end = -2
        outer_has_lead_lt = False
        outer_close_pos = r_start
        outer_in_auth = True
        outer_closed = False
        ob = op = oc = 0
        o_host_start = r_start
        o_host_dirty = False
        o_first_colon = -1
        o_closer_ok_end = -1
        o_defang_ok_end = -1
        o_nc_pos = -1
        o_pm_pos = -1
        o_pm_ok = False
        o_empty_auth_end = -2
        run_last_at = -2
        run_next_at = -2
        run_next_orphan_col = -2
        run_last_path_cue = -2
        pipe_fail_box: dict[str, Any] = {"f": -1, "base": r_start}
        cred_memo[0] = -1

        def _seek_next_url(frm: int) -> None:
            nonlocal next_url_start, next_url_end
            if next_url_start != -1 and next_url_start < frm:
                p = frm
                ns = -1
                um = None
                while True:
                    um = _RE_TAG_OUTER_URL_BEFORE_ANGLE.search(s, p)
                    if um is None:
                        break
                    if um.group(1):
                        sp = _split_tag_scheme_prefix(um.group(1))
                        if sp is None:
                            p = um.start() + len(um.group(1)) + 1
                            continue
                        ns = um.start() + len(sp[0])
                        break
                    if _RE_TAG_DATA_SCHEME.match(um.group(0)) is not None and _is_tag_in_alpha_scheme_prefix(s, um.start()):
                        p = um.end()
                        continue
                    ns = um.start()
                    break
                next_url_start = ns if um is not None else -1
                next_url_end = um.end() if um is not None else -1

        def _init_outer(u_start: int, u_end: int) -> None:
            nonlocal outer_url_start, outer_url_end, outer_has_lead_lt, outer_close_pos
            nonlocal outer_in_auth, outer_closed, ob, op, oc, o_host_start, o_host_dirty
            nonlocal o_first_colon, o_saw_at, o_closer_ok_end, o_defang_ok_end, o_nc_pos, o_pm_pos, o_pm_ok, o_empty_auth_end, o_upc, o_upc_end, o_cmt_ok_end
            outer_url_start = u_start
            outer_url_end = u_end
            outer_has_lead_lt = u_start > r_start and s[u_start - 1] == "<"
            outer_close_pos = u_end
            outer_in_auth = _RE_TAG_DATA_SCHEME.match(s[u_start:u_end]) is None
            outer_closed = False
            ob = op = oc = 0
            o_host_start = u_end
            o_host_dirty = False
            o_first_colon = -1
            o_saw_at = False
            o_closer_ok_end = -1
            o_defang_ok_end = -1
            o_nc_pos = -1
            o_pm_pos = -1
            o_pm_ok = False
            o_empty_auth_end = -2
            o_upc = -1
            o_upc_end = -1
            o_cmt_ok_end = -1

        def _get_outer_empty_auth_end() -> int:
            nonlocal o_empty_auth_end
            if o_empty_auth_end == -2:
                if outer_url_end > r_start and s[outer_url_end - 1] in "/\\":
                    ek = _pipe_tag_gt_closer_tail_end(s, outer_url_end, r_end, pipe_fail_box)
                    o_empty_auth_end = ek if ek > outer_url_end else -1
                else:
                    o_empty_auth_end = -1
            return o_empty_auth_end

        def _is_outer_host_done(idx: int) -> bool:
            if o_host_dirty or idx <= o_host_start or idx - o_host_start > 260:
                return False
            pre = s[o_host_start:idx]
            if (
                o_host_start == outer_url_end
                and pre == "[redacted]"
                and _RE_TAG_ALREADY_DEF_PREFIX.search(s[max(r_start, outer_url_end - 16) : outer_url_end]) is not None
            ):
                return True
            return _RE_TAG_PLAIN_HOST.match(pre) is not None or _RE_TAG_PLACEHOLDER_HOST.match(pre) is not None

        def _can_cont_auth_delim(pos_idx: int) -> bool:
            nonlocal run_last_at
            if not outer_in_auth:
                return False
            if pos_idx < _get_outer_empty_auth_end():
                return True
            if run_last_at == -2:
                run_last_at = s.rfind("@", r_start, r_end)
            if run_last_at <= pos_idx:
                return False
            return not (_is_outer_host_done(pos_idx) and not _continues_tag_cred_authority(s, pos_idx + 1, r_end, cred_memo))

        def _can_outer_orphan_closer(pos_idx: int) -> bool:
            nonlocal o_closer_ok_end
            if pos_idx < o_closer_ok_end:
                return True
            if not outer_in_auth or o_first_colon == -1 or _is_outer_host_done(pos_idx):
                return False
            if (
                not o_host_dirty
                and o_first_colon > o_host_start
                and o_first_colon - o_host_start <= 63
                and pos_idx - o_first_colon <= 6
                and re.fullmatch(r"[0-9]{1,5}", s[o_first_colon + 1 : pos_idx]) is not None
                and re.fullmatch(r"[A-Za-z0-9-]+", s[o_host_start:o_first_colon]) is not None
            ):
                return False
            ek = _skip_tag_closer_chain_end(s, pos_idx, r_end, pipe_fail_box, True, True)
            if ek != -1:
                o_closer_ok_end = ek
                return True
            return False

        def _outer_has_mis_tail(pos_idx: int) -> bool:
            nonlocal o_nc_pos, o_pm_pos, o_pm_ok
            if not (ob or op or oc) or pos_idx + 1 >= r_end:
                return False
            if o_nc_pos <= pos_idx:
                o_nc_pos = pos_idx + 1
                while o_nc_pos < r_end and s[o_nc_pos] in ")]}":
                    o_nc_pos += 1
            if o_nc_pos >= r_end:
                return False
            nc = s[o_nc_pos]
            if nc == "?":
                return o_nc_pos + 1 < r_end and s[o_nc_pos + 1] not in "\"'"
            if nc == "|":
                return _pipe_tag_gt_path_end_cached(s, o_nc_pos, r_end, pipe_fail_box) != -1
            if nc in "<>":
                return _skip_tag_closer_chain_end(s, o_nc_pos, r_end, pipe_fail_box, True) != -1
            if nc in ",;.!":
                if o_pm_pos != o_nc_pos:
                    o_pm_pos = o_nc_pos
                    pk = o_nc_pos
                    while pk < r_end and s[pk] in ",;.!":
                        pk += 1
                    o_pm_ok = pk < r_end and (
                        s[pk] in "/\\"
                        or (s[pk] in "?#" and pk + 1 < r_end and s[pk + 1] not in "\"'")
                        or (s[pk] == "|" and _pipe_tag_gt_path_end_cached(s, pk, r_end, pipe_fail_box) != -1)
                        or (
                            (
                                s[pk] in "<>"
                                or (
                                    s[pk] == "["
                                    and (
                                        s.startswith("[DEFANGED_DELIMITER]", pk)
                                        or s.startswith("[img:DEFANGED_DELIMITER]", pk)
                                    )
                                )
                            )
                            and _skip_tag_closer_chain_end(s, pk, r_end, pipe_fail_box, True) != -1
                        )
                    )
                return o_pm_ok
            return nc not in "\"'" and _RE_TAG_AFTER_DELIM_SCHEME.match(s, o_nc_pos, min(r_end, o_nc_pos + 13)) is None

        o_pipe_end = -1
        o_saw_at = False
        o_upc = -1
        o_upc_end = -1
        o_cmt_ok_end = -1
        o_delim_fail = [-1, -1, -1, -1, -1, -1, -1, -1]

        def _is_outer_orphan_comment(pos_idx: int) -> bool:
            nonlocal o_upc, o_upc_end, o_cmt_ok_end
            if pos_idx < o_upc_end or pos_idx < o_cmt_ok_end:
                return True
            if pos_idx + 1 < o_delim_fail[3]:
                return False
            pk = pos_idx + 1
            while pk < r_end and s[pk] in ")]}":
                pk += 1
            next_pipe = pk < r_end and s[pk] == "|"
            if not o_saw_at and not (next_pipe and not outer_in_auth):
                if not outer_in_auth or o_first_colon == -1 or _is_outer_host_done(pos_idx):
                    return False
                if (
                    not o_host_dirty
                    and o_first_colon > o_host_start
                    and o_first_colon - o_host_start <= 63
                    and pos_idx - o_first_colon <= 6
                    and re.fullmatch(r"[0-9]{1,5}", s[o_first_colon + 1 : pos_idx]) is not None
                    and re.fullmatch(r"[A-Za-z0-9-]+", s[o_host_start:o_first_colon]) is not None
                ):
                    return False
            if not _has_tag_comment_or_pipe_delim_after(s, pk, r_end, o_delim_fail, False):
                if pk > pos_idx + 1 and pk > o_delim_fail[3]:
                    o_delim_fail[3] = pk
                return False
            if next_pipe:
                o_upc = pos_idx
                o_upc_end = pk
            elif pk > o_cmt_ok_end:
                o_cmt_ok_end = pk
            return True

        def _is_outer_orphan_pipe_gt(pos_idx: int) -> bool:
            nonlocal o_pipe_end
            if outer_in_auth and not o_saw_at:
                if o_first_colon == -1 or _is_outer_host_done(pos_idx):
                    return False
                if (
                    not o_host_dirty
                    and o_first_colon > o_host_start
                    and o_first_colon - o_host_start <= 63
                    and pos_idx - o_first_colon <= 6
                    and re.fullmatch(r"[0-9]{1,5}", s[o_first_colon + 1 : pos_idx]) is not None
                    and re.fullmatch(r"[A-Za-z0-9-]+", s[o_host_start:o_first_colon]) is not None
                ):
                    return False
            if pos_idx >= o_pipe_end:
                pk = pos_idx
                while pk < r_end and s[pk] == "|":
                    pk += 1
                o_pipe_end = pk
            return (
                o_pipe_end < r_end
                and s[o_pipe_end] == ">"
                and o_pipe_end + 1 < r_end
                and _RE_TAG_AFTER_DELIM_SCHEME.match(s, o_pipe_end + 1, min(r_end, o_pipe_end + 14)) is None
            )

        def _advance_outer_close(limit: int) -> None:
            nonlocal outer_close_pos, outer_in_auth, outer_closed, ob, op, oc, o_host_start, o_host_dirty, o_first_colon, o_saw_at, o_defang_ok_end
            while outer_close_pos < limit and not outer_closed:
                ch = s[outer_close_pos]
                if ch in "\"'":
                    if outer_close_pos == outer_url_end:
                        qk = _is_tag_quoted_uri_start(s, outer_close_pos, outer_url_start, r_end)
                        if qk > outer_close_pos:
                            outer_close_pos = qk
                            o_host_dirty = True
                            continue
                    elif _has_tag_comment_or_pipe_delim_after(s, outer_close_pos + 1, r_end, o_delim_fail, False):
                        o_host_dirty = True
                        outer_close_pos += 1
                        continue
                    outer_closed = True
                    break
                if outer_in_auth:
                    if ch == "@":
                        o_host_start = outer_close_pos + 1
                        o_host_dirty = False
                        o_first_colon = -1
                        o_saw_at = True
                    elif ch == ":":
                        if o_first_colon == -1:
                            o_first_colon = outer_close_pos
                    elif ch in "/\\?":
                        if (
                            o_first_colon != -1
                            and not _is_outer_host_done(outer_close_pos)
                            and not (
                                not o_host_dirty
                                and o_first_colon > o_host_start
                                and o_first_colon - o_host_start <= 63
                                and outer_close_pos - o_first_colon <= 6
                                and re.fullmatch(r"[0-9]{1,5}", s[o_first_colon + 1 : outer_close_pos]) is not None
                                and re.fullmatch(r"[A-Za-z0-9-]+", s[o_host_start:o_first_colon]) is not None
                            )
                        ):
                            o_saw_at = True
                        outer_in_auth = False
                    elif ch == "#" and ob == 0:
                        if not _can_cont_auth_delim(outer_close_pos):
                            if (
                                o_first_colon != -1
                                and not _is_outer_host_done(outer_close_pos)
                                and not (
                                    not o_host_dirty
                                    and o_first_colon > o_host_start
                                    and o_first_colon - o_host_start <= 63
                                    and outer_close_pos - o_first_colon <= 6
                                    and re.fullmatch(r"[0-9]{1,5}", s[o_first_colon + 1 : outer_close_pos]) is not None
                                    and re.fullmatch(r"[A-Za-z0-9-]+", s[o_host_start:o_first_colon]) is not None
                                )
                            ):
                                o_saw_at = True
                            outer_in_auth = False
                        else:
                            o_host_dirty = True
                if ch == "[":
                    d_len = 20 if s.startswith("[DEFANGED_DELIMITER]", outer_close_pos) else (24 if s.startswith("[img:DEFANGED_DELIMITER]", outer_close_pos) else 0)
                    if d_len > 0:
                        tok_end = outer_close_pos + d_len
                        if tok_end >= o_defang_ok_end:
                            ek = _skip_tag_closer_chain_end(s, tok_end, r_end, pipe_fail_box, True)
                            if ek > o_defang_ok_end:
                                o_defang_ok_end = ek
                        outer_close_pos = tok_end
                        o_host_dirty = True
                        continue
                    ob += 1
                elif ch == "]":
                    if ob > 0:
                        ob -= 1
                    elif (outer_close_pos + 1 < r_end and s[outer_close_pos + 1] == "(") or not (
                        outer_close_pos < o_defang_ok_end
                        or _can_cont_auth_delim(outer_close_pos)
                        or _outer_has_mis_tail(outer_close_pos)
                        or _can_outer_orphan_closer(outer_close_pos)
                        or _is_outer_orphan_comment(outer_close_pos)
                    ):
                        outer_closed = True
                        break
                    else:
                        o_host_dirty = True
                elif ch == "(":
                    op += 1
                elif ch == ")":
                    if op > 0:
                        op -= 1
                    elif not (
                        outer_close_pos < o_defang_ok_end
                        or _can_cont_auth_delim(outer_close_pos)
                        or _outer_has_mis_tail(outer_close_pos)
                        or _can_outer_orphan_closer(outer_close_pos)
                        or _is_outer_orphan_comment(outer_close_pos)
                    ):
                        outer_closed = True
                        break
                    else:
                        o_host_dirty = True
                elif ch == "{":
                    oc += 1
                elif ch == "}":
                    if oc > 0:
                        oc -= 1
                    elif not (
                        outer_close_pos < o_defang_ok_end
                        or _can_cont_auth_delim(outer_close_pos)
                        or _outer_has_mis_tail(outer_close_pos)
                        or _can_outer_orphan_closer(outer_close_pos)
                        or _is_outer_orphan_comment(outer_close_pos)
                    ):
                        outer_closed = True
                        break
                    else:
                        o_host_dirty = True
                elif ch == "|" and not ob and not op and not oc:
                    if (
                        outer_close_pos >= o_defang_ok_end
                        and not _can_cont_auth_delim(outer_close_pos)
                        and _pipe_tag_gt_path_end_cached(s, outer_close_pos, r_end, pipe_fail_box) == -1
                        and not _is_outer_orphan_pipe_gt(outer_close_pos)
                    ):
                        outer_closed = True
                        break
                    o_host_dirty = True
                outer_close_pos += 1

        def _ensure_outer_url(target_idx: int) -> None:
            nonlocal outer_url_end
            if outer_url_end == -2:
                _seek_next_url(url_search_start)
                if next_url_start != -1 and next_url_end <= r_end:
                    _init_outer(next_url_start, next_url_end)
                else:
                    outer_url_end = -1
            while outer_url_end != -1 and outer_url_end <= target_idx:
                _seek_next_url(outer_close_pos)
                cap = next_url_start if (next_url_start != -1 and next_url_start < target_idx) else target_idx
                _advance_outer_close(cap)
                if outer_closed:
                    _seek_next_url(outer_close_pos + 1)
                    if next_url_start != -1 and next_url_end <= target_idx:
                        _init_outer(next_url_start, next_url_end)
                        continue
                    break
                if next_url_start != -1 and next_url_start < target_idx:
                    if outer_in_auth and next_url_end <= target_idx:
                        _init_outer(next_url_start, next_url_end)
                        continue
                    _seek_next_url(next_url_end)
                    _advance_outer_close(target_idx)
                    if outer_closed:
                        continue
                break

        pos = max(r_start + 1, lead_end)

        _re_tag_chain_tok = re.compile(
            r"(?:\(/?_INST_\)|\(\(/?_SYS_\)\)|\[DEFANGED_DELIMITER\]|\[defanged-uri:[a-z0-9+.-]+\]|[\[(<]\s*(?:/\s*)?INST\s*[\])>]|<{2,}\s*(?:/\s*)?SYS\s*>{2,})",
            re.IGNORECASE | re.ASCII,
        )
        _re_tag_dir_exempt = re.compile(
            r"^(?:\d{1,5}(?:[)\]}|<>\"']|$)|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>\"']|$))",
            re.IGNORECASE | re.ASCII,
        )
        _re_tag_in_exempt = re.compile(
            r"^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>\"']|$)",
            re.IGNORECASE | re.ASCII,
        )

        def _has_direct_col(p_idx: int) -> bool:
            if p_idx >= r_end or s[p_idx] != ":" or p_idx + 1 >= r_end or s[p_idx + 1] in "/\\?#)]}|":
                return False
            return _re_tag_dir_exempt.match(s[p_idx + 1 : min(r_end, p_idx + 48)]) is None

        oa_s = oa_e = oa_hit = oa_hnt = oa_lu = oa_all = oa_us = -1
        oa_uncl = False
        oa_ng = oa_nl = -2
        oa_ng_f = oa_nl_f = -1

        def _has_orphan_col_after(p_idx: int, allow_no_tail: bool = False) -> bool:
            nonlocal oa_s, oa_e, oa_hit, oa_hnt, oa_all, oa_uncl, oa_us, oa_ng, oa_nl, oa_ng_f, oa_nl_f
            if p_idx >= r_end or s[p_idx] not in "<>([:":
                return False
            if oa_s != -1 and oa_s <= p_idx < oa_e:
                eff_h = max(oa_hit, oa_hnt) if allow_no_tail else oa_hit
                if not oa_uncl or p_idx < oa_us:
                    return eff_h >= p_idx
                if oa_all < p_idx:
                    return False
                if eff_h >= p_idx:
                    return True
            k = p_idx
            hit = -1
            hit_no_tail = -1
            hit_all = -1
            ended_uncl = False
            uncl_start = -1
            while k < r_end:
                ch = s[k]
                if ch == ">":
                    while k < r_end and s[k] == ">":
                        k += 1
                    continue
                if ch == ":":
                    if _has_direct_col(k):
                        hit = k
                        if k > hit_all:
                            hit_all = k
                        break
                    cm = _RE_TAG_CHAIN_COLON_CONT.match(s[k + 1 : min(r_end, k + 48)])
                    if cm is not None:
                        k += 1 + len(cm.group(1))
                        continue
                    break
                if ch in "([<":
                    dm = _re_tag_chain_tok.match(s, k, min(r_end, k + 32))
                    if dm is not None:
                        k = dm.end()
                        continue
                if ch != "<":
                    break
                o = k
                while o < r_end and s[o] == "<":
                    o += 1
                if o < r_end and _is_tag_inner_angle_url(s, o, r_end):
                    if oa_ng == -2 or o < oa_ng_f or (oa_ng != -1 and o > oa_ng):
                        oa_ng_f = o
                        oa_ng = s.find(">", o)
                    if oa_nl == -2 or o < oa_nl_f or (oa_nl != -1 and o > oa_nl):
                        oa_nl_f = o
                        oa_nl = s.find("<", o)
                    gt = oa_ng
                    lt = oa_nl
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
                                or _re_tag_in_exempt.match(s[m + 1 : min(r_end, m + 48)]) is None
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
                ended_uncl = True
                uncl_start = k
                k = m
                break
            if not ended_uncl and k < r_end:
                tail_auth_col = False
                tail_auth_col_no_tail = False
                if (
                    k > p_idx
                    and not _is_tag_inner_angle_url(s, k, r_end)
                    and _RE_TAG_AFTER_DELIM_SCHEME.match(s, k, min(r_end, k + 13)) is None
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
                    if has_c:
                        has_path_tail = t_i < r_end and (
                            s[t_i] in "/\\"
                            or (s[t_i] in "?#" and t_i + 1 < r_end)
                            or (s[t_i] == "|" and _pipe_tag_gt_path_end_cached(s, t_i, r_end, pipe_fail_box) != -1)
                            or (s[t_i] in "><[" and _skip_tag_closer_chain_end(s, t_i, r_end, pipe_fail_box, True) != -1)
                        )
                        se = t_i
                        for c_i in range(t_i - 1, k - 1, -1):
                            if s[c_i] == ":":
                                sg = s[c_i + 1 : se]
                                if (
                                    sg
                                    and not (1 <= len(sg) <= 5 and sg.isascii() and sg.isdigit())
                                    and _re_tag_in_exempt.match(s[c_i + 1 : min(r_end, c_i + 48)]) is None
                                ):
                                    if has_path_tail:
                                        tail_auth_col = True
                                    else:
                                        tail_auth_col_no_tail = True
                                    break
                                se = c_i
                if tail_auth_col_no_tail:
                    hit_no_tail = k
                if _has_direct_col(k) or tail_auth_col or (
                    k > p_idx
                    and (
                        s[k] in "/\\"
                        or (s[k] in "?#" and k + 1 < r_end)
                        or (s[k] == "|" and _pipe_tag_gt_path_end_cached(s, k, r_end, pipe_fail_box) != -1)
                    )
                ):
                    hit = k
                    if k > hit_all:
                        hit_all = k
            if k > oa_e or oa_s == -1 or (oa_uncl and (not ended_uncl or uncl_start > oa_us)):
                oa_s, oa_e, oa_hit, oa_hnt, oa_all, oa_uncl, oa_us = p_idx, k, hit, hit_no_tail, hit_all, ended_uncl, uncl_start
            eff_hit = max(hit, hit_no_tail) if allow_no_tail else hit
            return eff_hit >= p_idx

        run_close_map: dict[int, int] | None = None
        run_gt_end_map: dict[int, int] | None = None

        def _get_run_close_gt(lt_pos: int) -> int:
            nonlocal run_close_map, run_gt_end_map
            if run_close_map is None:
                cm: dict[int, int] = {}
                gm: dict[int, int] = {}
                stk: list[int] = []
                p_i = r_start
                while p_i < r_end:
                    pc = s[p_i]
                    if pc == "<":
                        stk.append(p_i)
                        p_i += 1
                    elif pc == ">":
                        ge = p_i
                        while ge < r_end and s[ge] == ">":
                            ge += 1
                        q = p_i
                        while q < ge and stk:
                            cm[stk.pop()] = q
                            gm[q] = ge
                            q += 1
                        p_i = ge
                    else:
                        p_i += 1
                run_close_map = cm
                run_gt_end_map = gm
            return run_close_map.get(lt_pos, -1)

        def _has_split_path_after(p_idx: int) -> bool:
            return p_idx < r_end and (
                s[p_idx] in "/\\"
                or (s[p_idx] in "?#" and p_idx + 1 < r_end)
                or (s[p_idx] == "|" and _pipe_tag_gt_path_end_cached(s, p_idx, r_end, pipe_fail_box) != -1)
            )

        oc_s = oc_e = oc_last_bad = -1

        def _has_orphan_col_in_auth(from_p: int) -> bool:
            nonlocal oc_s, oc_e, oc_last_bad
            if from_p >= r_end:
                return False
            if oc_s != -1 and oc_s <= from_p < oc_e:
                return oc_last_bad >= from_p
            k = from_p
            while k < r_end and s[k] not in "/\\?#)]}|<>@\"'":
                k += 1
            seg_end = k
            last_bad = -1
            for c in range(k - 1, from_p - 1, -1):
                if s[c] == ":":
                    seg = s[c + 1 : seg_end]
                    is_ph = _re_tag_in_exempt.match(s[c + 1 : min(r_end, c + 48)]) is not None
                    is_port = len(seg) <= 5 and seg.isascii() and seg.isdigit() and not (seg_end == k and k < r_end and s[k] in "/\\?#")
                    if seg and not is_ph and not is_port:
                        last_bad = c
                        break
                    seg_end = c
            oc_s, oc_e, oc_last_bad = from_p, k, last_bad
            return last_bad >= from_p

        next_lt = s.find("<", pos, r_end)
        next_gt = s.find(">", pos, r_end)
        while next_lt != -1 or next_gt != -1:
            if next_gt != -1 and (next_lt == -1 or next_gt < next_lt):
                gt = next_gt
                g_end = gt
                while g_end < r_end and s[g_end] == ">":
                    g_end += 1
                _ensure_outer_url(gt)
                has_outer_url = outer_url_end != -1 and outer_url_end <= gt and not outer_closed
                neutralized_gt = False
                if has_outer_url:
                    is_pipe_gt = gt > r_start and s[gt - 1] == "|"
                    raw_p_tail_gt = _pipe_tag_gt_closer_tail_end(s, g_end, r_end, pipe_fail_box) if (g_end < r_end and (is_pipe_gt or not outer_has_lead_lt or ob or op or oc)) else -1
                    p_tail_gt = raw_p_tail_gt if (raw_p_tail_gt != -1 and (raw_p_tail_gt > g_end or is_pipe_gt)) else -1
                    if p_tail_gt != -1:
                        p_start = gt
                        if is_pipe_gt:
                            p_floor = max(cur, outer_url_end)
                            while p_start > p_floor and s[p_start - 1] == "|":
                                p_start -= 1
                            if o_upc >= p_floor and o_upc_end == p_start:
                                p_start = o_upc
                        out.append(s[cur:p_start])
                        out.append("~" * (p_tail_gt - p_start))
                        cur = p_tail_gt
                        outer_close_pos = p_tail_gt
                        outer_in_auth = False
                        g_end = p_tail_gt
                        neutralized_gt = True
                    elif outer_in_auth:
                        if not _is_tag_inner_angle_url(s, g_end, r_end) or _has_orphan_col_after(g_end):
                            orphan_after_gt = _has_orphan_col_after(g_end) or _has_split_path_after(g_end)
                            no_cont_gt = g_end == r_end or (
                                not _continues_tag_cred_authority(s, g_end, r_end, cred_memo) and not orphan_after_gt
                            )
                            already_def_exempt = (
                                no_cont_gt
                                and _RE_TAG_ALREADY_DEF_PREFIX.search(s[max(r_start, outer_url_end - 16) : outer_url_end]) is not None
                                and (
                                    s[outer_url_end:gt] == "[redacted]"
                                    or (
                                        gt > outer_url_end
                                        and "@" not in s[outer_url_end:gt]
                                        and _RE_TAG_DEF_HOST_DELIM.match(s[outer_url_end:gt]) is not None
                                    )
                                )
                            )
                            if not already_def_exempt:
                                if run_last_at == -2:
                                    run_last_at = s.rfind("@", r_start, r_end)
                                tail_len = gt - outer_url_end
                                tail_str = s[outer_url_end:gt] if 0 < tail_len <= 260 else ""
                                is_plain_before = bool(tail_str) and (
                                    (_RE_TAG_PLAIN_HOST.match(tail_str) is not None)
                                    or (_RE_TAG_PLACEHOLDER_HOST.match(tail_str) is not None)
                                )
                                is_comment_close_gt = _is_tag_comment_close_gt(s, gt, outer_url_end)
                                orphan_gt = (
                                    ((not outer_has_lead_lt) or is_comment_close_gt or is_pipe_gt)
                                    and g_end < r_end
                                    and (orphan_after_gt or ((not is_plain_before) and (o_saw_at or o_first_colon != -1 or ":" in tail_str or _has_orphan_col_in_auth(g_end))))
                                )
                                if orphan_gt or (run_last_at > gt and not (is_plain_before and no_cont_gt)):
                                    p_start = gt
                                    if is_pipe_gt:
                                        p_floor = max(cur, outer_url_end)
                                        while p_start > p_floor and s[p_start - 1] == "|":
                                            p_start -= 1
                                        if o_upc >= p_floor and o_upc_end == p_start:
                                            p_start = o_upc
                                    out.append(s[cur:p_start])
                                    out.append("~" * (g_end - p_start))
                                    cur = g_end
                                    outer_close_pos = g_end
                                    neutralized_gt = True
                    elif ((not outer_has_lead_lt) or _is_tag_comment_close_gt(s, gt, outer_url_end) or is_pipe_gt) and g_end < r_end:
                        p_start = gt
                        if is_pipe_gt:
                            p_floor = max(cur, outer_url_end)
                            while p_start > p_floor and s[p_start - 1] == "|":
                                p_start -= 1
                            if o_upc >= p_floor and o_upc_end == p_start:
                                p_start = o_upc
                        out.append(s[cur:p_start])
                        out.append("~" * (g_end - p_start))
                        cur = g_end
                        outer_close_pos = g_end
                        neutralized_gt = True
                if not neutralized_gt and outer_url_end != -1 and outer_url_end <= g_end:
                    url_search_start = g_end
                    outer_url_end = -2
                pos = g_end
                if next_lt != -1 and next_lt < pos:
                    next_lt = s.find("<", pos, r_end)
                if next_gt != -1 and next_gt < pos:
                    next_gt = s.find(">", pos, r_end)
                continue
            j = next_lt
            open_end = j
            while open_end < r_end and s[open_end] == "<":
                open_end += 1
            _ensure_outer_url(j)
            has_outer_url = outer_url_end != -1 and outer_url_end <= j and not outer_closed
            in_outer_path = has_outer_url and not outer_in_auth
            next_lt = s.find("<", open_end, r_end)
            if next_gt != -1 and next_gt < open_end:
                next_gt = s.find(">", open_end, r_end)
            nested_closed_gt = -1
            if next_gt != -1 and (open_end > j + 1 or (next_lt != -1 and next_lt < next_gt)):
                nested_closed_gt = _get_run_close_gt(j)
            if nested_closed_gt == -1 and (next_gt == -1 or (next_lt != -1 and next_lt < next_gt)):
                neutralized_lt = False
                if has_outer_url and open_end < r_end and (in_outer_path or not _is_tag_inner_angle_url(s, open_end, r_end)):
                    if run_last_at == -2:
                        run_last_at = s.rfind("@", r_start, r_end)
                    if run_last_path_cue == -2:
                        run_last_path_cue = -1
                        for k_p in range(r_end - 1, r_start - 1, -1):
                            cp_c = s[k_p]
                            if cp_c in "/\\" or (cp_c in "?#" and k_p + 1 < r_end):
                                run_last_path_cue = k_p
                                break
                    tail_len = j - outer_url_end
                    tail_str = s[outer_url_end:j] if 0 < tail_len <= 260 else ""
                    is_plain_before = bool(tail_str) and (
                        (_RE_TAG_PLAIN_HOST.match(tail_str) is not None)
                        or (_RE_TAG_PLACEHOLDER_HOST.match(tail_str) is not None)
                        or (
                            tail_str == "[redacted]"
                            and _RE_TAG_ALREADY_DEF_PREFIX.search(s[max(r_start, outer_url_end - 16) : outer_url_end]) is not None
                        )
                    )
                    if (
                        in_outer_path
                        or run_last_at >= open_end
                        or run_last_path_cue >= open_end
                        or _has_orphan_col_after(j)
                        or (not is_plain_before and (next_gt != -1 or o_first_colon != -1 or ":" in tail_str or _has_orphan_col_in_auth(open_end)))
                    ):
                        if next_lt != -1:
                            if outer_in_auth:
                                for k_u in range(j, next_lt):
                                    cu = s[k_u]
                                    if cu in "/\\?" or (cu == "#" and run_last_at <= k_u):
                                        outer_in_auth = False
                                        break
                            rep_u = "".join("~" if c in "<>/\\?#()[]{}|\"'" else c for c in s[j:next_lt])
                            out.append(s[cur:j])
                            out.append(rep_u)
                            cur = next_lt
                            outer_close_pos = next_lt
                            pos = next_lt
                            neutralized_lt = True
                        else:
                            q_lim = r_end
                            while q_lim > open_end and s[q_lim - 1] in "'\" )]}|" and s[q_lim - 1] != " ":
                                q_lim -= 1
                            need_san = False
                            ub = up = uc = 0
                            for k_q in range(open_end, q_lim):
                                c_q = s[k_q]
                                if c_q in "\"'|":
                                    need_san = True
                                    break
                                if c_q == "[":
                                    ub += 1
                                elif c_q == "]":
                                    if ub > 0:
                                        ub -= 1
                                    else:
                                        need_san = True
                                        break
                                elif c_q == "(":
                                    up += 1
                                elif c_q == ")":
                                    if up > 0:
                                        up -= 1
                                    else:
                                        need_san = True
                                        break
                                elif c_q == "{":
                                    uc += 1
                                elif c_q == "}":
                                    if uc > 0:
                                        uc -= 1
                                    else:
                                        need_san = True
                                        break
                            if need_san:
                                rep_parts = ["~" * (open_end - j)]
                                ub = up = uc = 0
                                for k_q in range(open_end, q_lim):
                                    c_q = s[k_q]
                                    if c_q in "<>\"'|":
                                        rep_parts.append("~")
                                    elif c_q == "[":
                                        ub += 1
                                        rep_parts.append(c_q)
                                    elif c_q == "]":
                                        if ub > 0:
                                            ub -= 1
                                            rep_parts.append(c_q)
                                        else:
                                            rep_parts.append("~")
                                    elif c_q == "(":
                                        up += 1
                                        rep_parts.append(c_q)
                                    elif c_q == ")":
                                        if up > 0:
                                            up -= 1
                                            rep_parts.append(c_q)
                                        else:
                                            rep_parts.append("~")
                                    elif c_q == "{":
                                        uc += 1
                                        rep_parts.append(c_q)
                                    elif c_q == "}":
                                        if uc > 0:
                                            uc -= 1
                                            rep_parts.append(c_q)
                                        else:
                                            rep_parts.append("~")
                                    else:
                                        rep_parts.append(c_q)
                                out.append(s[cur:j])
                                out.append("".join(rep_parts))
                                cur = q_lim
                                outer_close_pos = q_lim
                                pos = q_lim
                            else:
                                out.append(s[cur:j])
                                out.append("~" * (open_end - j))
                                cur = open_end
                                outer_close_pos = open_end
                                pos = open_end
                            neutralized_lt = True
                if not neutralized_lt:
                    if outer_url_end != -1 and outer_url_end <= open_end:
                        url_search_start = open_end
                        outer_url_end = -2
                    pos = open_end
                continue
            close_gt = nested_closed_gt if nested_closed_gt != -1 else next_gt
            if nested_closed_gt != -1:
                assert run_gt_end_map is not None
                g_end = run_gt_end_map[close_gt]
            else:
                g_end = close_gt
                while g_end < r_end and s[g_end] == ">":
                    g_end += 1
            is_inner_url = _is_tag_inner_angle_url(s, open_end, close_gt)
            if has_outer_url:
                has_inner_at = False
                if close_gt > open_end:
                    if run_last_at == -2:
                        run_last_at = s.rfind("@", r_start, r_end)
                    if run_last_at >= open_end:
                        if run_next_at != -1 and run_next_at < open_end:
                            run_next_at = s.find("@", open_end, r_end)
                        has_inner_at = run_next_at != -1 and run_next_at < close_gt
                tail_len = j - outer_url_end
                tail_str = s[outer_url_end:j] if 0 < tail_len <= 260 else ""
                is_plain_before = bool(tail_str) and (
                    (_RE_TAG_PLAIN_HOST.match(tail_str) is not None)
                    or (_RE_TAG_PLACEHOLDER_HOST.match(tail_str) is not None)
                    or (
                        tail_str == "[redacted]"
                        and _RE_TAG_ALREADY_DEF_PREFIX.search(s[max(r_start, outer_url_end - 16) : outer_url_end]) is not None
                    )
                )
                has_pipe_gt_path = False
                pipe_gt_tail = -1
                if not is_inner_url and g_end < r_end:
                    raw_pgt = _pipe_tag_gt_closer_tail_end(s, g_end, r_end, pipe_fail_box)
                    is_tag_pipe_gt = close_gt > open_end and s[close_gt - 1] == "|"
                    if raw_pgt != -1 and (raw_pgt > g_end or is_tag_pipe_gt):
                        pipe_gt_tail = raw_pgt
                    if is_tag_pipe_gt:
                        if run_last_path_cue == -2:
                            run_last_path_cue = -1
                            for k_pc in range(r_end - 1, r_start - 1, -1):
                                c_pc = s[k_pc]
                                if c_pc in "/\\" or (c_pc in "?#" and k_pc + 1 < r_end):
                                    run_last_path_cue = k_pc
                                    break
                        has_pipe_gt_path = pipe_gt_tail != -1 or run_last_path_cue >= open_end
                    else:
                        has_pipe_gt_path = pipe_gt_tail != -1
                has_inner_orphan_col = False
                if not is_inner_url and not in_outer_path and close_gt > open_end:
                    if run_next_orphan_col != -1 and run_next_orphan_col < open_end:
                        ic = s.find(":", open_end, r_end)
                        run_next_orphan_col = -1
                        while ic != -1:
                            if (
                                ic + 1 < r_end
                                and s[ic + 1] not in "/\\?#)]}|>"
                                and _re_tag_in_exempt.match(s[ic + 1 : min(r_end, ic + 48)]) is None
                            ):
                                run_next_orphan_col = ic
                                break
                            ic = s.find(":", ic + 1, r_end)
                    has_inner_orphan_col = run_next_orphan_col != -1 and run_next_orphan_col + 1 < close_gt
                is_safe_html = nested_closed_gt == -1 and (_RE_TAG_SAFE_HTML_AT.match(s[j : min(g_end, j + 16)]) is not None)
                no_cont = g_end == r_end or (
                    not _continues_tag_cred_authority(s, g_end, r_end, cred_memo)
                    and (
                        in_outer_path
                        or (
                            (not _has_split_path_after(g_end))
                            and (not _has_orphan_col_after(g_end, not is_safe_html))
                            and (is_safe_html or not _has_orphan_col_in_auth(g_end))
                        )
                    )
                )
                inner_url_stand_alone = is_inner_url and (not in_outer_path) and (is_plain_before or not has_inner_at) and no_cont
                has_cred_col = (not in_outer_path) and (not is_plain_before) and (o_first_colon != -1 or ":" in tail_str)
                if (
                    not inner_url_stand_alone
                    and (in_outer_path or g_end < r_end or has_inner_at or has_cred_col or has_inner_orphan_col or has_pipe_gt_path)
                    and not (not in_outer_path and is_plain_before and not has_inner_at and not has_inner_orphan_col and not has_pipe_gt_path and no_cont)
                ):
                    eff_g_end = pipe_gt_tail if pipe_gt_tail != -1 else g_end
                    inner_at = s.rfind("@", open_end, close_gt) if has_inner_at else -1
                    if has_inner_at:
                        if outer_in_auth:
                            for k_a in range(inner_at + 1, close_gt):
                                ca = s[k_a]
                                if ca in "/\\?" or (ca == "#" and run_last_at <= k_a):
                                    outer_in_auth = False
                                    break
                        rep = (
                            "".join("~" if c in "<>/\\?#()[]{}|:\"\'" else c for c in s[j:inner_at])
                            + "".join("~" if c in "<>()[]{}|\"\'" else c for c in s[inner_at:close_gt])
                            + ("~" * (eff_g_end - close_gt))
                        )
                    else:
                        if outer_in_auth:
                            for k_a in range(open_end, close_gt):
                                ca = s[k_a]
                                if ca in "\\?" or (ca == "/" and k_a + 1 < close_gt) or (ca == "#" and run_last_at <= k_a):
                                    outer_in_auth = False
                                    break
                        rep = "".join("~" if c in "<>/\\?#()[]{}|:\"\'" else c for c in s[j:eff_g_end])
                    if pipe_gt_tail != -1:
                        outer_in_auth = False
                    out.append(s[cur:j])
                    out.append(rep)
                    cur = eff_g_end
                    outer_close_pos = eff_g_end
                    pos = eff_g_end
                else:
                    adv = open_end if (inner_url_stand_alone or nested_closed_gt != -1) else g_end
                    url_search_start = adv
                    outer_url_end = -2
                    pos = adv
            else:
                pos = open_end if (is_inner_url or nested_closed_gt != -1) else g_end
            if next_lt != -1 and next_lt < pos:
                next_lt = s.find("<", pos, r_end)
            if next_gt != -1 and next_gt < pos:
                next_gt = s.find(">", pos, r_end)
    if cur:
        out.append(s[cur:])
        return "".join(out)
    return s


def _split_balanced_tag_url_end(
    s: str,
    start: int,
    stop: int,
    run_last_at: int = -1,
    auth_at_memo: list[int] | None = None,
) -> int:
    b = 0
    p = 0
    c = 0
    in_auth = True
    auth_at_checked = False
    auth_at_pos = -1
    host_start = start
    host_dirty = False
    first_colon_in_auth = -1
    saw_at = False
    closer_ok_end = -1
    defang_ok_end = -1
    tilde_fail = -1
    empty_auth_end = -2
    nc_pos = -1
    pm_pos = -1
    pm_ok = False
    pipe_fail_box: dict[str, Any] = {"f": -1, "base": start}

    def _get_empty_auth_end() -> int:
        nonlocal empty_auth_end
        if empty_auth_end == -2:
            if start > 0 and s[start - 1] in "/\\":
                ek = _skip_tag_closer_chain_end(s, start, stop, pipe_fail_box, True)
                empty_auth_end = ek if ek > start else -1
            else:
                empty_auth_end = -1
        return empty_auth_end

    def _is_host_done(idx: int) -> bool:
        if host_dirty or not (0 < idx - host_start <= 260):
            return False
        pre = s[host_start:idx]
        if host_start == start and pre == "[redacted]" and _RE_TAG_ALREADY_DEF_PREFIX.search(s[max(0, start - 16) : start]) is not None:
            return True
        return _RE_TAG_PLAIN_HOST.match(pre) is not None

    def _find_auth_at(from_idx: int) -> int:
        if _RE_TAG_AFTER_DELIM_SCHEME.match(s, from_idx, min(stop, from_idx + 12)) is not None:
            return -1
        if auth_at_memo is not None and auth_at_memo[0] != -1 and auth_at_memo[0] <= from_idx < auth_at_memo[1] <= stop:
            return auth_at_memo[2] if auth_at_memo[2] >= from_idx else -1
        last = -1
        last_colon = -1
        last_colon_before_at = -1
        last_non_email_at = -1
        b_depth = 0
        k = from_idx
        while k < stop:
            ck = s[k]
            if ck in "/\\?":
                break
            if ck == "#":
                if b_depth == 0 and last >= from_idx:
                    break
                k += 1
                continue
            if ck == "]" and k + 1 < stop and s[k + 1] == "(":
                break
            if last >= from_idx and ck in ",;()[]{}|" and (_RE_TAG_AFTER_DELIM_SCHEME.match(s, k + 1, min(stop, k + 13)) is not None or _RE_TAG_INNER_SCHEME.match(s, k + 1, min(stop, k + 70)) is not None):
                break
            if ck == "[":
                b_depth += 1
            elif ck == "]":
                if b_depth > 0:
                    b_depth -= 1
            elif ck == ":":
                last_colon = k
            elif ck == "@" and _is_tag_at_host_start(s, k + 1, stop):
                last = k
                last_colon_before_at = last_colon
                if _is_tag_non_email_at_host(s, k, stop):
                    last_non_email_at = k
            k += 1
        if auth_at_memo is not None:
            auth_at_memo[0] = from_idx
            auth_at_memo[1] = k
            auth_at_memo[2] = last
            auth_at_memo[3] = last_colon_before_at
            auth_at_memo[4] = 1 if (k < stop and (s[k] in "/\\" or (s[k] in "?#" and k + 1 < stop))) else 0
            auth_at_memo[5] = last_non_email_at
        return last

    def _can_continue_delim(idx: int) -> bool:
        nonlocal auth_at_checked, auth_at_pos
        if not in_auth or run_last_at <= idx:
            return False
        if not _is_host_done(idx):
            if not auth_at_checked:
                auth_at_checked = True
                auth_at_pos = _find_auth_at(idx + 1)
            return idx < auth_at_pos
        return _continues_tag_cred_authority(s, idx + 1, stop, auth_at_memo)

    def _can_orphan_closer_tail(idx: int) -> bool:
        nonlocal closer_ok_end
        if idx < closer_ok_end:
            return True
        if not in_auth or first_colon_in_auth == -1 or _is_host_done(idx):
            return False
        if (
            not host_dirty
            and first_colon_in_auth > host_start
            and first_colon_in_auth - host_start <= 63
            and idx - first_colon_in_auth <= 6
            and re.fullmatch(r"[0-9]{1,5}", s[first_colon_in_auth + 1 : idx]) is not None
            and re.fullmatch(r"[A-Za-z0-9-]+", s[host_start:first_colon_in_auth]) is not None
        ):
            return False
        ek = _skip_tag_closer_chain_end(s, idx, stop, pipe_fail_box, True, True)
        if ek != -1:
            closer_ok_end = ek
            return True
        return False

    def _has_mis_tail(idx: int) -> bool:
        nonlocal nc_pos, pm_pos, pm_ok, tilde_fail
        if not (b or p or c) or idx + 1 >= stop:
            return False
        if nc_pos <= idx:
            nc_pos = idx + 1
            while nc_pos < stop and s[nc_pos] in ")]}":
                nc_pos += 1
        if nc_pos >= stop:
            return False
        nc = s[nc_pos]
        if nc == "?":
            return nc_pos + 1 < stop and s[nc_pos + 1] not in "\"'"
        if nc in ",;.!":
            if pm_pos != nc_pos:
                pm_pos = nc_pos
                pk = nc_pos
                while pk < stop and s[pk] in ",;.!":
                    pk += 1
                ok = pk < stop and (
                    s[pk] in "/\\"
                    or (s[pk] in "?#" and pk + 1 < stop and s[pk + 1] not in "\"'")
                    or (s[pk] == "|" and _pipe_tag_gt_path_end_cached(s, pk, stop, pipe_fail_box) != -1)
                    or (
                        (
                            s[pk] in "<>"
                            or (
                                s[pk] == "["
                                and (
                                    s.startswith("[DEFANGED_DELIMITER]", pk)
                                    or s.startswith("[img:DEFANGED_DELIMITER]", pk)
                                )
                            )
                        )
                        and _skip_tag_closer_chain_end(s, pk, stop, pipe_fail_box, True) != -1
                    )
                )
                if not ok and pk < stop and s[pk] == "~" and pk >= tilde_fail:
                    tk = pk
                    while tk < stop and s[tk] not in "\"'/\\?#":
                        tk += 1
                    if tk > pk and s[tk - 1] == "~" and tk < stop and (
                        s[tk] in "/\\" or (s[tk] in "?#" and tk + 1 < stop and s[tk + 1] not in "\"'")
                    ):
                        ok = True
                    elif tk > tilde_fail:
                        tilde_fail = tk
                pm_ok = ok
            return pm_ok
        return _RE_TAG_AFTER_DELIM_SCHEME.match(s, nc_pos, min(stop, nc_pos + 13)) is None

    delim_fail = [-1, -1, -1, -1]

    def _is_orphan_comment_close(idx: int) -> bool:
        if not saw_at:
            if not in_auth or first_colon_in_auth == -1 or _is_host_done(idx):
                return False
            if (
                not host_dirty
                and first_colon_in_auth > host_start
                and first_colon_in_auth - host_start <= 63
                and idx - first_colon_in_auth <= 6
                and re.fullmatch(r"[0-9]{1,5}", s[first_colon_in_auth + 1 : idx]) is not None
                and re.fullmatch(r"[A-Za-z0-9-]+", s[host_start:first_colon_in_auth]) is not None
            ):
                return False
        return _has_tag_comment_or_pipe_delim_after(s, idx + 1, stop, delim_fail, True)

    def _cont_path_at(idx: int) -> bool:
        return (
            not in_auth
            and run_last_at > idx
            and idx + 1 < stop
            and s[idx + 1] == "@"
            and _find_auth_at(idx + 1) > idx
            and auth_at_memo is not None
            and auth_at_memo[4] == 1
        )

    i = start
    while i < stop:
        ch = s[i]
        if in_auth:
            if ch == "@":
                host_start = i + 1
                host_dirty = False
                first_colon_in_auth = -1
                saw_at = True
            elif ch == ":":
                if first_colon_in_auth == -1:
                    first_colon_in_auth = i
            elif ch in "/\\?":
                if (
                    first_colon_in_auth != -1
                    and not _is_host_done(i)
                    and not (
                        not host_dirty
                        and first_colon_in_auth > host_start
                        and first_colon_in_auth - host_start <= 63
                        and i - first_colon_in_auth <= 6
                        and re.fullmatch(r"[0-9]{1,5}", s[first_colon_in_auth + 1 : i]) is not None
                        and re.fullmatch(r"[A-Za-z0-9-]+", s[host_start:first_colon_in_auth]) is not None
                    )
                ):
                    saw_at = True
                in_auth = False
            elif ch == "#" and b == 0:
                if not _can_continue_delim(i):
                    if (
                        first_colon_in_auth != -1
                        and not _is_host_done(i)
                        and not (
                            not host_dirty
                            and first_colon_in_auth > host_start
                            and first_colon_in_auth - host_start <= 63
                            and i - first_colon_in_auth <= 6
                            and re.fullmatch(r"[0-9]{1,5}", s[first_colon_in_auth + 1 : i]) is not None
                            and re.fullmatch(r"[A-Za-z0-9-]+", s[host_start:first_colon_in_auth]) is not None
                        )
                    ):
                        saw_at = True
                    in_auth = False
                else:
                    host_dirty = True
        if ch == "[":
            d_len = 20 if s.startswith("[DEFANGED_DELIMITER]", i) else (24 if s.startswith("[img:DEFANGED_DELIMITER]", i) else 0)
            if d_len > 0:
                tok_end = i + d_len
                if tok_end >= defang_ok_end:
                    pt = _skip_tag_closer_chain_end(s, tok_end, stop, pipe_fail_box, True)
                    if pt > defang_ok_end:
                        defang_ok_end = pt
            b += 1
        elif ch == "]":
            if b > 0:
                b -= 1
            elif not (i + 1 < stop and s[i + 1] == "(") and (
                _can_continue_delim(i)
                or (in_auth and i < _get_empty_auth_end())
                or i < defang_ok_end
                or _has_mis_tail(i)
                or _can_orphan_closer_tail(i)
                or _is_orphan_comment_close(i)
                or _cont_path_at(i)
            ):
                host_dirty = True
                i += 1
                continue
            else:
                return i
        elif ch == "(":
            p += 1
        elif ch == ")":
            if p > 0:
                p -= 1
            elif (
                _can_continue_delim(i)
                or (in_auth and i < _get_empty_auth_end())
                or i < defang_ok_end
                or _has_mis_tail(i)
                or _can_orphan_closer_tail(i)
                or _is_orphan_comment_close(i)
                or _cont_path_at(i)
            ):
                host_dirty = True
                i += 1
                continue
            else:
                return i
        elif ch == "{":
            c += 1
        elif ch == "}":
            if c > 0:
                c -= 1
            elif (
                _can_continue_delim(i)
                or (in_auth and i < _get_empty_auth_end())
                or i < defang_ok_end
                or _has_mis_tail(i)
                or _can_orphan_closer_tail(i)
                or _is_orphan_comment_close(i)
                or _cont_path_at(i)
            ):
                host_dirty = True
                i += 1
                continue
            else:
                return i
        elif ch == "|" and not b and not p and not c:
            if _can_continue_delim(i) or (in_auth and i < _get_empty_auth_end()) or i < defang_ok_end or _cont_path_at(i):
                host_dirty = True
                i += 1
                continue
            if (
                saw_at
                or (
                    in_auth
                    and first_colon_in_auth != -1
                    and not _is_host_done(i)
                    and not (
                        not host_dirty
                        and first_colon_in_auth > host_start
                        and first_colon_in_auth - host_start <= 63
                        and i - first_colon_in_auth <= 6
                        and re.fullmatch(r"[0-9]{1,5}", s[first_colon_in_auth + 1 : i]) is not None
                        and re.fullmatch(r"[A-Za-z0-9-]+", s[host_start:first_colon_in_auth]) is not None
                    )
                )
            ) and _has_tag_comment_or_pipe_delim_after(s, i, stop, delim_fail, False):
                host_dirty = True
                i += 1
                continue
            p_gt_end = _pipe_tag_gt_path_end_cached(s, i, stop, pipe_fail_box)
            if p_gt_end != -1:
                i = p_gt_end
                host_dirty = True
                continue
            return i
        i += 1
    return stop


def _replace_tag_balanced(s: str, pat: re.Pattern[str], fn: Any, need_at: bool = False) -> str:
    out: list[str] = []
    cur = 0
    pos = 0
    n = len(s)
    run_end = -1
    run_last_at = -1
    auth_at_memo = [-1, -1, -1, -1, 0, -1]
    while pos <= n:
        m = pat.search(s, pos)
        if m is None:
            break
        after_idx = m.end()
        if after_idx >= run_end:
            sm = _RE_TAG_STOP_SCAN.search(s, after_idx)
            run_end = sm.start() if sm is not None else n
            run_last_at = s.rfind("@", after_idx, run_end) if (need_at and run_end > after_idx) else -1
            auth_at_memo[0] = -1
        res = fn(s, m, after_idx, run_end, run_last_at, auth_at_memo)
        if res is not None:
            rep, end = res
            out.append(s[cur : m.start()])
            out.append(rep)
            cur = pos = end
        else:
            pos = after_idx
    if cur:
        out.append(s[cur:])
        return "".join(out)
    return s


def defang_summary_tag_payload(raw: Any, max_len: int = 200) -> str:
    s = re.sub(r"\s+", " ", strip_invisible_for_display(raw)).strip()
    if not s:
        return ""
    for _ in range(3):
        prev = s
        s = _defang_summary_tag_payload_once(s)
        if s == prev:
            break
    if len(s) <= max_len:
        return s
    sliced = s[:max_len]
    if s[max_len] != " ":
        last_sp = sliced.rfind(" ")
        if last_sp > 0:
            tail_tok = sliced[last_sp + 1 :]
            if (
                "://" in tail_tok
                or ("[" in tail_tok and "]" not in tail_tok)
                or ("<" in tail_tok and ">" not in tail_tok)
                or _RE_TAG_RAW_SCHEME_TRUNC.search(tail_tok) is not None
            ):
                return sliced[:last_sp].rstrip()
        else:
            raw_m = _RE_TAG_RAW_SCHEME_TRUNC.search(sliced)
            if raw_m is not None:
                return sliced[: raw_m.start()].rstrip()
    return sliced.rstrip()


def _defang_summary_tag_payload_once(s: str) -> str:
    s = re.sub(r"[\[(<]\s*(?:/\s*)?INST\s*[\])>]", lambda m: "(/_INST_)" if "/" in m.group(0) else "(_INST_)", s, flags=re.I)
    s = _neutralize_tag_embedded_angles(s)

    def _get_tag_zero_last_cue(st: str, after_idx: int, run_end: int, z_st: list[int]) -> int:
        if z_st[0] != run_end:
            z_st[0] = run_end
            lc = -1
            lt = -1
            for k in range(run_end - 1, after_idx - 1, -1):
                c = st[k]
                if lt == -1 and c == "~":
                    lt = k
                if lc == -1 and (c in "/\\" or (c in "?#" and k + 1 < run_end and st[k + 1] not in "\"'")):
                    lc = k
                if lc != -1 and lt != -1:
                    break
            z_st[1] = lc
            z_st[2] = lt
            z_st[3] = -2
            z_st[4] = -2
            z_st[5] = -2
            z_st[6] = -2
        return z_st[1]

    def _has_tag_long_zero_ok(st: str, after_idx: int, run_end: int, z_st: list[int] | None) -> bool:
        zs = z_st if z_st is not None else [-1, -1, -1, -2, -2, -2, -2]
        lc = _get_tag_zero_last_cue(st, after_idx, run_end, zs)
        lt = zs[2]
        if lc <= after_idx and lt <= after_idx:
            return False
        if zs[3] != -1 and zs[3] < after_idx:
            sp = run_end
            for k in range(after_idx, run_end):
                if st[k] in "/\\?#":
                    sp = k
                    break
            zs[3] = sp
        if zs[4] != -1 and zs[4] < after_idx:
            zs[4] = st.find(":", after_idx, run_end)
        if zs[5] != -1 and zs[5] < after_idx:
            zs[5] = st.find("~", after_idx, run_end)
        stop = zs[3]
        col = zs[4]
        tilde = zs[5]
        if col != -1 and col < stop:
            if col > after_idx and col - after_idx <= 10 and st[after_idx:col].lower() in ("javascript", "vbscript", "data", "blob"):
                return False
            if lc > col + 1 or (col + 1 < run_end and st[col + 1] in "/\\"):
                return True
            if st[after_idx] != "~" and lt > col + 1:
                return True
        if tilde != -1 and tilde < stop and lc > tilde:
            return True
        if after_idx < stop < run_end and st[stop] in "/\\":
            if zs[6] != -1 and zs[6] < after_idx:
                nh = run_end
                for k in range(after_idx, run_end):
                    cc = ord(st[k])
                    if not ((65 <= cc <= 90) or (97 <= cc <= 122) or (48 <= cc <= 57) or cc == 45 or cc == 46):
                        nh = k
                        break
                zs[6] = nh
            if zs[6] >= stop and _RE_TAG_LONG_ZERO_TLD_END.search(st[max(after_idx, stop - 64) : stop]) is not None:
                return True
        return False

    def _has_tag_pre_sp_tok(st: str, idx: int) -> bool:
        lim = max(0, idx - 260)
        k = idx - 1
        while k >= lim:
            ch = st[k]
            if ch == ":":
                return _RE_TAG_PRE_SPECIAL_END.search(st[max(0, k - 8) : k]) is not None
            if ch in "/\\?#\"'<>)]}|" or _RE_TAG_JS_WS_CHAR.match(ch) is not None:
                return False
            k -= 1
        return False

    def _run_tag_url_pass(inp: str) -> str:
        no_at_until = -1
        z_barrier_end = -1
        q_cache: list[Any] = [-1, -1, [-1, -1, -1, -1]]
        z_state = [-1, -1, -1, -2, -2, -2, -2]
        z_end_state = [-1, -1, -1, -2, -2, -2, -2]
        z_bar_fail_box: dict[str, Any] = {"f": -1, "base": -1}

        def _defang_url_bal(
            st: str,
            m: re.Match[str],
            after_idx: int,
            run_end: int,
            run_last_at: int,
            auth_at_memo: list[int],
        ) -> tuple[str, int] | None:
            nonlocal no_at_until, z_barrier_end
            lead = ""
            scheme = ""
            is_sec_sch = False
            if m.group(1):
                sp = _split_tag_scheme_prefix(m.group(1))
                if sp is None:
                    return None
                lead, scheme, is_sec_sch = sp
            else:
                scheme = m.group(3) or m.group(5) or m.group(6)
            url_start = m.start() + len(lead)
            is_zero_slash = bool(m.group(6))
            is_file_drive = bool(m.group(5))
            sep_prefix = " " if (not m.group(1) and (_has_tag_alpha_scheme_run_before(st, url_start) or _has_tag_pre_sp_tok(st, url_start))) else ""
            if run_end <= after_idx and after_idx < len(st) and st[after_idx] in "'\"":
                q_end = _scan_tag_quoted_uri_end(st, after_idx, url_start, q_cache)
                if q_end > after_idx:
                    q_rest = st[after_idx:q_end]
                    if (not is_zero_slash) or scheme.lower() == "file" or _is_tag_quoted_cred_or_path(q_rest, True):
                        trail_sep_q = " " if (q_end < len(st) and st[q_end] in "<>") else ""
                        return (f"{lead}{sep_prefix}[redacted-target]{trail_sep_q}", q_end)
            if run_end <= after_idx:
                if is_sec_sch and m.group(1):
                    trail_sep_s = " " if (after_idx < len(st) and st[after_idx] in "<>") else ""
                    return (f"{lead}{sep_prefix}[redacted-target]{trail_sep_s}", after_idx)
                if after_idx < len(st) and st[after_idx] in "<>":
                    if is_zero_slash:
                        return (lead + st[url_start:after_idx] + " ", after_idx)
                    return (f"{lead}{sep_prefix}{_defang_scheme_name(scheme)}://[redacted] ", after_idx)
                return None
            if is_zero_slash:
                use_z_bar = after_idx < z_barrier_end and run_last_at < after_idx
                z_lim = z_barrier_end if use_z_bar else run_end
                cur_z_st = z_end_state if use_z_bar else z_state
                if st[after_idx] == "~" and run_last_at < after_idx and _get_tag_zero_last_cue(st, after_idx, z_lim, cur_z_st) <= after_idx:
                    return None
                if _RE_TAG_INNER_SCHEME.match(st[after_idx : min(z_lim, after_idx + 32)]):
                    return None
                if (
                    (run_last_at < after_idx or url_start < no_at_until)
                    and not _RE_TAG_ZERO_SLASH_OK.match(st[after_idx : min(z_lim, after_idx + 260)])
                    and not (z_lim > after_idx + 260 and _has_tag_long_zero_ok(st, after_idx, z_lim, cur_z_st))
                ):
                    return None
            end = _split_balanced_tag_url_end(st, after_idx, run_end, run_last_at, auth_at_memo)
            if end <= after_idx:
                if is_sec_sch and m.group(1):
                    return (f"{lead}{sep_prefix}[redacted-target]", after_idx)
                return None
            rest = st[after_idx:end]
            trail_sep = (
                " "
                if (
                    end < len(st)
                    and (any(c in rest for c in "/\\?#") or rest.endswith(":"))
                    and (
                        st[end] in "<>"
                        or (end < run_end and st[end] in ")]}|" and (run_last_at > end or (run_end < len(st) and st[run_end] in "<>")))
                    )
                )
                else ""
            )
            if is_file_drive:
                return (f"{lead}{sep_prefix}fxle://[redacted]{trail_sep}", end)
            if scheme.lower() == "unc":
                return (f"{lead}{sep_prefix}UNC://[redacted]{trail_sep}", end)
            is_already_def = _defang_scheme_name(scheme) == scheme.lower() and (not is_sec_sch) and _RE_SECRET_SCHEME.search(scheme) is None
            if is_already_def and (
                rest == "[redacted]"
                or (
                    "@" not in rest
                    and not any(c in rest for c in "/\\?#")
                    and _RE_TAG_PLAIN_HOST.match(rest) is not None
                    and not _is_secret_or_oversized_host(rest.split(":", 1)[0].lower() if not rest.startswith("[") else rest.lower())
                )
            ):
                return None
            if is_zero_slash:
                has_at = "@" in rest
                if not has_at and end > no_at_until:
                    no_at_until = end
                zero_ok = has_at or bool(_RE_TAG_ZERO_SLASH_OK.match(rest[:260] if len(rest) > 260 else rest))
                if not zero_ok and len(rest) > 260:
                    zero_ok = _has_tag_long_zero_ok(st, after_idx, end, z_end_state)
                if not zero_ok and end < run_end and (_get_tag_zero_last_cue(st, after_idx, run_end, z_state) >= end or run_last_at >= end):
                    c_idx = rest.find(":")
                    if (
                        0 <= c_idx <= 256
                        and c_idx + 1 < len(rest)
                        and not any(c in rest[:c_idx] for c in "/\\?#")
                        and not (c_idx > 0 and rest[:c_idx].lower() in ("javascript", "vbscript", "data", "blob"))
                        and re.fullmatch(r"[0-9]{1,5}", rest[c_idx + 1 :]) is None
                    ):
                        zero_ok = True
                if not zero_ok:
                    if (
                        end < run_end
                        and run_last_at < after_idx
                        and not st.startswith("--~", end + 1)
                        and _skip_tag_closer_chain_end(st, end, run_end, z_bar_fail_box, True, True) == -1
                        and end > z_barrier_end
                    ):
                        z_barrier_end = end
                    return None
            u = f"{scheme}://{rest}" if is_zero_slash else st[url_start:end]
            red = _redact_single_target(u)
            defanged = _defang_scheme_name(scheme)
            out_tok = red
            if re.match(r"^file://", red, re.I):
                out_tok = f"fxle://{red[7:]}"
            elif len(scheme) <= 25 and len(red) > len(scheme) and red[len(scheme)] == ":" and red[: len(scheme)].lower() == scheme.lower():
                out_tok = defanged + red[len(scheme) :]
            gt_sep = (
                " "
                if (
                    not trail_sep
                    and not (url_start > 0 and st[url_start - 1] == "<")
                    and end < len(st)
                    and st[end] == ">"
                    and (bool(m.group(2) or m.group(4)) or any(c in rest for c in "/\\?#"))
                    and "/" not in out_tok
                )
                else ""
            )
            return (lead + sep_prefix + out_tok + trail_sep + gt_sep, end)

        return _replace_tag_balanced(inp, _RE_TAG_URL_PREFIX, _defang_url_bal, need_at=True)

    def _has_tag_proto_rel_head(st: str, idx: int) -> bool:
        return idx > 0 and st[idx - 1] in "+.-" and _has_tag_alpha_scheme_run_before(st, idx)

    def _has_tag_scheme_before_colon(st: str, colon_idx: int) -> bool:
        k = colon_idx - 1
        first_alpha = -1
        while k >= 0 and (st[k].isascii() and (st[k].isalnum() or st[k] in "+.-")):
            if st[k].isalpha():
                first_alpha = k
            k -= 1
        return first_alpha >= 0 and (colon_idx - first_alpha) >= 2

    tag_proto_q_cache: list[Any] = [-1, -1, [-1, -1, -1, -1]]

    def _proto_bal(
        st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int, auth_at_memo: list[int]
    ) -> tuple[str, int] | None:
        if m.start() > 0 and st[m.start() - 1] == ":" and _has_tag_scheme_before_colon(st, m.start() - 1):
            return None
        lead_sep = " " if (m.start() > 0 and st[m.start() - 1] in "@:") else ""
        if run_end <= after_idx:
            if after_idx < len(st) and st[after_idx] in "'\"":
                q_end = _scan_tag_quoted_uri_end(st, after_idx, m.start(), tag_proto_q_cache)
                if q_end > after_idx and _is_tag_quoted_cred_or_path(st[after_idx:q_end], False):
                    trail_sep_q = " " if (q_end < len(st) and st[q_end] in "<>") else ""
                    return (f"{lead_sep}[redacted-url]{trail_sep_q}", q_end)
                return None
            return (f"{lead_sep}[redacted-url] ", after_idx) if (after_idx < len(st) and st[after_idx] in "<>") else None
        end = _split_balanced_tag_url_end(st, after_idx, run_end, run_last_at, auth_at_memo)
        if end <= after_idx:
            return None
        trail_sep = " " if (end < len(st) and st[end] in "<>") else ""
        return (f"{lead_sep}[redacted-url]{trail_sep}", end)

    tag_danger_ws_end = -1
    tag_danger_q_cache: list[Any] = [-1, -1, [-1, -1, -1, -1]]

    def _danger_bal(
        st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int, auth_at_memo: list[int]
    ) -> tuple[str, int] | None:
        nonlocal tag_danger_ws_end
        if _is_tag_in_alpha_scheme_prefix(st, m.start()):
            return None
        if any(c.isspace() for c in m.group(0)) and m.start() >= 3 and st[m.start() - 3 : m.start()] == "://":
            return None
        if run_end <= after_idx and after_idx < len(st) and st[after_idx] in "'\"":
            q_end = _scan_tag_quoted_uri_end(st, after_idx, m.start(), tag_danger_q_cache)
            if q_end > after_idx:
                sep_q = " " if (q_end < len(st) and st[q_end] in "<>") else ""
                return (f"{_defang_scheme_name(m.group(1))}:[redacted]{sep_q}", q_end)
        eff_end = run_end
        if not (m.start() > 0 and st[m.start() - 1] == "<") and run_end < len(st) and st[run_end] in "<>":
            if tag_danger_ws_end <= run_end:
                p = run_end
                while p < len(st) and st[p] not in " \t\n\r\"'":
                    p += 1
                tag_danger_ws_end = p
            eff_end = tag_danger_ws_end
        end = _split_balanced_tag_url_end(st, after_idx, eff_end, run_last_at, auth_at_memo)
        sep = " " if (end < len(st) and st[end] in "<>") else ""
        return (f"{_defang_scheme_name(m.group(1))}:[redacted]{sep}", end)

    tag_unc_q_cache: list[Any] = [-1, -1, [-1, -1, -1, -1]]

    def _unc_bal(
        st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int, auth_at_memo: list[int]
    ) -> tuple[str, int] | None:
        if m.start() > 0 and st[m.start() - 1] == ":" and _has_tag_scheme_before_colon(st, m.start() - 1):
            return None
        if run_end <= after_idx:
            if after_idx < len(st) and st[after_idx] in "'\"":
                q_end = _scan_tag_quoted_uri_end(st, after_idx, m.start(), tag_unc_q_cache)
                if q_end > after_idx and _is_tag_quoted_cred_or_path(st[after_idx:q_end], True):
                    lead_sep_q = " " if (m.start() > 0 and (st[m.start() - 1] == "@" or _has_tag_proto_rel_head(st, m.start()))) else ""
                    trail_sep_q = " " if (q_end < len(st) and st[q_end] in "<>") else ""
                    return (f"{lead_sep_q}UNC://[redacted]{trail_sep_q}", q_end)
            return None
        b = p = c = 0
        ok = False
        ok_pos = -1
        at_pos = -1
        col_pos = -1
        scan_end = run_end
        for i in range(after_idx, run_end):
            ch = st[i]
            if ch == "/":
                if i == after_idx:
                    return None
                ok = True
                ok_pos = i
                break
            if ch == "\\":
                if i == after_idx:
                    return None
                ok = True
                ok_pos = i
                break
            if ch == "@" and i > after_idx:
                ok = True
                ok_pos = at_pos = i
                break
            if ch == ":" and col_pos < 0:
                col_pos = i
            elif ch == "[":
                b += 1
            elif ch == "]":
                if b:
                    b -= 1
                elif run_last_at <= i and not p and not c:
                    scan_end = i
                    break
            elif ch == "(":
                p += 1
            elif ch == ")":
                if p:
                    p -= 1
                elif run_last_at <= i and not b and not c:
                    scan_end = i
                    break
            elif ch == "{":
                c += 1
            elif ch == "}":
                if c:
                    c -= 1
                elif run_last_at <= i and not b and not p:
                    scan_end = i
                    break
            elif ch == "|" and not b and not p and not c and run_last_at <= i:
                scan_end = i
                break
        def _non_port_col(e: int) -> bool:
            return col_pos >= after_idx and col_pos + 1 < e and not re.match(r"^(?:\d{1,5}$|\[(?:local-path|redacted|defanged-uri:))", st[col_pos + 1 : e])

        if not ok and _non_port_col(scan_end):
            ok = True
            ok_pos = col_pos
        if not ok:
            return None
        end = _split_balanced_tag_url_end(st, after_idx, run_end, run_last_at, auth_at_memo)
        if end <= after_idx or ok_pos >= end or (at_pos >= 0 and at_pos + 1 >= end and not _non_port_col(at_pos)):
            return None
        lead_sep = " " if (m.start() > 0 and (st[m.start() - 1] == "@" or _has_tag_proto_rel_head(st, m.start()))) else ""
        trail_sep = (
            " "
            if (end < len(st) and (st[end] in "<>" or (end < run_end and st[end] in ")]}|" and run_last_at > end)))
            else ""
        )
        return (f"{lead_sep}UNC://[redacted]{trail_sep}", end)

    def _redact_posix(m: re.Match[str]) -> str:
        parts = [p for p in re.split(r"[\\/]+", m.group(0)) if p]
        base = parts[-1] if parts else "redacted"
        if len(base) > 64:
            cut = 64
            lb = base.rfind("[", 0, cut)
            if lb != -1:
                rb = base.find("]", lb)
                if rb >= cut:
                    cut = (rb + 1) if (rb - lb <= 24) else lb
            base = base[:cut] or "redacted"
        return f"[local-path]/{base}"

    s = _run_tag_url_pass(s)
    s = _replace_tag_balanced(s, _RE_TAG_PROTO_REL, _proto_bal, need_at=True)
    before_danger = s
    s = _replace_tag_balanced(s, _RE_TAG_DANGEROUS, _danger_bal, need_at=True)
    if s != before_danger:
        s = _run_tag_url_pass(s)
    if "\\\\" in s:
        s = _replace_tag_balanced(s, _RE_TAG_UNC_PREFIX, _unc_bal, need_at=True)
    s = re.sub(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:(?:[^\\/\s\"'<>|):]|:(?![\\/]{2}))+[\\/])+((?:[^\\/\s\"'<>|):]|:(?![\\/]{2}))+)", r"[local-path]/\1", s)
    s = re.sub(r"(?<![A-Za-z0-9._-])/(?:Users|home|root|private/var|var/folders|etc)/(?:[^\s\"'<>|):]|:(?!//))+", _redact_posix, s, flags=re.I)
    s = s.replace("<|", "< |").replace("|>", "| >")
    s = re.sub(r"<<\s*(/?\s*SYS)\s*>>", r"< <\1> >", s, flags=re.I)
    s = re.sub(r"\[\s*(/?\s*INST)\s*\]", r"[ \1 ]", s, flags=re.I)
    s = re.sub(
        r"<\s*(/?)\s*(sophon_untrusted_document|untrusted_document_data|untrusted_document_context|system-reminder|system_prompt|prompt_injection|system|assistant|user|developer|tool_call|tool_result|tool_response|function_calls?|invoke|instructions?)",
        r"< \1\2",
        s,
        flags=re.I,
    )
    return re.sub(r"\s+", " ", s).strip()


def _redact_field_or_formula_snippet(raw: Any, max_len: int = 160) -> str:
    s = re.sub(r"\s+", " ", strip_invisible_for_display(raw)).strip()
    if not s:
        return ""
    for _ in range(3):
        prev = s
        s = _redact_field_or_formula_snippet_once(s)
        if s == prev:
            break
    if len(s) <= max_len:
        return s
    sliced = s[:max_len]
    if s[max_len] != " ":
        last_sp = sliced.rfind(" ")
        if last_sp > 0:
            tail_tok = sliced[last_sp + 1 :]
            if (
                "://" in tail_tok
                or ("[" in tail_tok and "]" not in tail_tok)
                or ("<" in tail_tok and ">" not in tail_tok)
                or _RE_TAG_RAW_SCHEME_TRUNC.search(tail_tok) is not None
            ):
                return sliced[:last_sp].rstrip()
        else:
            raw_m = _RE_TAG_RAW_SCHEME_TRUNC.search(sliced)
            if raw_m is not None:
                return sliced[: raw_m.start()].rstrip()
    return sliced.rstrip()


def _redact_field_or_formula_snippet_once(s: str) -> str:
    s = re.sub(r"[\[(<]\s*(?:/\s*)?INST\s*[\])>]", lambda m: "(/_INST_)" if "/" in m.group(0) else "(_INST_)", s, flags=re.I)
    s = _neutralize_tag_embedded_angles(s)

    def _run_field_url_pass(inp: str) -> str:
        no_at_until = -1

        def _get_f_zero_last_cue(st: str, after_idx: int, run_end: int, z_st: list[int]) -> int:
            if z_st[0] != run_end:
                z_st[0] = run_end
                lc = -1
                lt = -1
                for k in range(run_end - 1, after_idx - 1, -1):
                    c = st[k]
                    if lt == -1 and c == "~":
                        lt = k
                    if lc == -1 and (c in "/\\" or (c in "?#" and k + 1 < run_end and st[k + 1] not in "\"'")):
                        lc = k
                    if lc != -1 and lt != -1:
                        break
                z_st[1] = lc
                z_st[2] = lt
                z_st[3] = -2
                z_st[4] = -2
                z_st[5] = -2
                z_st[6] = -2
            return z_st[1]

        def _has_f_long_zero_ok(st: str, after_idx: int, run_end: int, z_st: list[int] | None) -> bool:
            zs = z_st if z_st is not None else [-1, -1, -1, -2, -2, -2, -2]
            lc = _get_f_zero_last_cue(st, after_idx, run_end, zs)
            lt = zs[2]
            if lc <= after_idx and lt <= after_idx:
                return False
            if zs[3] != -1 and zs[3] < after_idx:
                sp = run_end
                for k in range(after_idx, run_end):
                    if st[k] in "/\\?#":
                        sp = k
                        break
                zs[3] = sp
            if zs[4] != -1 and zs[4] < after_idx:
                zs[4] = st.find(":", after_idx, run_end)
            if zs[5] != -1 and zs[5] < after_idx:
                zs[5] = st.find("~", after_idx, run_end)
            stop = zs[3]
            col = zs[4]
            tilde = zs[5]
            if col != -1 and col < stop:
                if col > after_idx and col - after_idx <= 10 and st[after_idx:col].lower() in ("javascript", "vbscript", "data", "blob"):
                    return False
                if lc > col + 1 or (col + 1 < run_end and st[col + 1] in "/\\"):
                    return True
                if st[after_idx] != "~" and lt > col + 1:
                    return True
            if tilde != -1 and tilde < stop and lc > tilde:
                return True
            if after_idx < stop < run_end and st[stop] in "/\\":
                if zs[6] != -1 and zs[6] < after_idx:
                    nh = run_end
                    for k in range(after_idx, run_end):
                        cc = ord(st[k])
                        if not ((65 <= cc <= 90) or (97 <= cc <= 122) or (48 <= cc <= 57) or cc == 45 or cc == 46):
                            nh = k
                            break
                    zs[6] = nh
                if zs[6] >= stop and _RE_TAG_LONG_ZERO_TLD_END.search(st[max(after_idx, stop - 64) : stop]) is not None:
                    return True
            return False

        def _has_f_pre_sp_tok(st: str, idx: int) -> bool:
            lim = max(0, idx - 260)
            k = idx - 1
            while k >= lim:
                ch = st[k]
                if ch == ":":
                    return _RE_TAG_PRE_SPECIAL_END.search(st[max(0, k - 8) : k]) is not None
                if ch in "/\\?#\"'<>)]}|" or _RE_TAG_JS_WS_CHAR.match(ch) is not None:
                    return False
                k -= 1
            return False

        z_barrier_end = -1
        q_cache: list[Any] = [-1, -1, [-1, -1, -1, -1]]
        z_state = [-1, -1, -1, -2, -2, -2, -2]
        z_end_state = [-1, -1, -1, -2, -2, -2, -2]
        z_bar_fail_box: dict[str, Any] = {"f": -1, "base": -1}

        def _field_url_bal(
            st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int, auth_at_memo: list[int]
        ) -> tuple[str, int] | None:
            nonlocal no_at_until, z_barrier_end
            lead = ""
            scheme = ""
            is_sec_sch = False
            if m.group(1):
                sp = _split_tag_scheme_prefix(m.group(1))
                if sp is None:
                    return None
                lead, scheme, is_sec_sch = sp
            else:
                scheme = m.group(3) or m.group(5) or m.group(6)
            url_start = m.start() + len(lead)
            is_zero_slash = bool(m.group(6))
            is_file_drive = bool(m.group(5))
            sep_prefix = " " if (not m.group(1) and (_has_tag_alpha_scheme_run_before(st, url_start) or _has_f_pre_sp_tok(st, url_start))) else ""
            if run_end <= after_idx and after_idx < len(st) and st[after_idx] in "'\"":
                q_end = _scan_tag_quoted_uri_end(st, after_idx, url_start, q_cache)
                if q_end > after_idx:
                    q_rest = st[after_idx:q_end]
                    if (not is_zero_slash) or scheme.lower() == "file" or _is_tag_quoted_cred_or_path(q_rest, True):
                        sep_q = " " if (q_end < len(st) and (st[q_end] == "<" or (st[q_end] == ">" and not (url_start > 0 and st[url_start - 1] == "<")))) else ""
                        return (f"{lead}{sep_prefix}[redacted-target]{sep_q}", q_end)
            if run_end <= after_idx:
                if is_sec_sch and m.group(1):
                    sep_s = " " if (after_idx < len(st) and (st[after_idx] == "<" or (st[after_idx] == ">" and not (url_start > 0 and st[url_start - 1] == "<")))) else ""
                    return (f"{lead}{sep_prefix}[redacted-target]{sep_s}", after_idx)
                if after_idx < len(st) and st[after_idx] in "<>":
                    if is_zero_slash:
                        return (f"{lead}{st[url_start:after_idx]} ", after_idx)
                    sch0 = scheme.lower()
                    tok0 = "file://[redacted] " if sch0 == "file" else ("UNC://[redacted] " if sch0 == "unc" else "[redacted-target] ")
                    return (lead + sep_prefix + tok0, after_idx)
                return None
            if is_zero_slash:
                use_z_bar = after_idx < z_barrier_end and run_last_at < after_idx
                z_lim = z_barrier_end if use_z_bar else run_end
                cur_z_st = z_end_state if use_z_bar else z_state
                if st[after_idx] == "~" and run_last_at < after_idx and _get_f_zero_last_cue(st, after_idx, z_lim, cur_z_st) <= after_idx:
                    return None
                if _RE_TAG_INNER_SCHEME.match(st[after_idx : min(z_lim, after_idx + 32)]):
                    return None
                if (
                    (run_last_at < after_idx or url_start < no_at_until)
                    and not _RE_TAG_ZERO_SLASH_OK.match(st[after_idx : min(z_lim, after_idx + 260)])
                    and not (z_lim > after_idx + 260 and _has_f_long_zero_ok(st, after_idx, z_lim, cur_z_st))
                ):
                    return None
            end = _split_balanced_tag_url_end(st, after_idx, run_end, run_last_at, auth_at_memo)
            if end <= after_idx:
                if is_sec_sch and m.group(1):
                    return (f"{lead}{sep_prefix}[redacted-target]", after_idx)
                return None
            rest = st[after_idx:end]
            trail_sep = (
                " "
                if (
                    end < len(st)
                    and (
                        st[end] in "<>"
                        or (
                            end < run_end
                            and st[end] in ")]}|"
                            and (any(c in rest for c in "/\\?#") or rest.endswith(":"))
                            and (run_last_at > end or (run_end < len(st) and st[run_end] in "<>"))
                        )
                    )
                )
                else ""
            )
            if is_file_drive:
                return (f"{lead}{sep_prefix}file://[redacted]{trail_sep}", end)
            if scheme.lower() == "unc":
                return (f"{lead}{sep_prefix}UNC://[redacted]{trail_sep}", end)
            if rest == "[redacted]" and not is_zero_slash:
                sep0 = " " if (trail_sep and not (url_start > 0 and st[url_start - 1] == "<" and st[end] == ">")) else ""
                low_s = scheme.lower()
                tok_r = f"{low_s}://[redacted]" if (_SAFE_URI_SCHEME_RE.fullmatch(low_s) and (not is_sec_sch) and _RE_SECRET_SCHEME.search(low_s) is None) else "[redacted-target]"
                return (f"{lead}{sep_prefix}{tok_r}{sep0}", end)
            if is_zero_slash:
                has_at = "@" in rest
                if not has_at and end > no_at_until:
                    no_at_until = end
                zero_ok = has_at or bool(_RE_TAG_ZERO_SLASH_OK.match(rest[:260] if len(rest) > 260 else rest))
                if not zero_ok and len(rest) > 260:
                    zero_ok = _has_f_long_zero_ok(st, after_idx, end, z_end_state)
                if not zero_ok and end < run_end and (_get_f_zero_last_cue(st, after_idx, run_end, z_state) >= end or run_last_at >= end):
                    c_idx = rest.find(":")
                    if (
                        0 <= c_idx <= 256
                        and c_idx + 1 < len(rest)
                        and not any(c in rest[:c_idx] for c in "/\\?#")
                        and not (c_idx > 0 and rest[:c_idx].lower() in ("javascript", "vbscript", "data", "blob"))
                        and re.fullmatch(r"[0-9]{1,5}", rest[c_idx + 1 :]) is None
                    ):
                        zero_ok = True
                if not zero_ok:
                    if (
                        end < run_end
                        and run_last_at < after_idx
                        and not st.startswith("--~", end + 1)
                        and _skip_tag_closer_chain_end(st, end, run_end, z_bar_fail_box, True, True) == -1
                        and end > z_barrier_end
                    ):
                        z_barrier_end = end
                    return None
            u = f"{scheme}://{rest}" if is_zero_slash else st[url_start:end]
            out_tok = _redact_single_target(u)
            sep = " " if (trail_sep and not (url_start > 0 and st[url_start - 1] == "<" and st[end] == ">")) else ""
            return (lead + sep_prefix + out_tok + sep, end)

        return _replace_tag_balanced(inp, _RE_TAG_URL_PREFIX, _field_url_bal, need_at=True)

    def _has_field_proto_rel_head(st: str, idx: int) -> bool:
        return idx > 0 and st[idx - 1] in "+.-" and _has_tag_alpha_scheme_run_before(st, idx)

    def _has_field_scheme_before_colon(st: str, colon_idx: int) -> bool:
        k = colon_idx - 1
        first_alpha = -1
        while k >= 0 and (st[k].isascii() and (st[k].isalnum() or st[k] in "+.-")):
            if st[k].isalpha():
                first_alpha = k
            k -= 1
        return first_alpha >= 0 and (colon_idx - first_alpha) >= 2

    fld_proto_q_cache: list[Any] = [-1, -1, [-1, -1, -1, -1]]

    def _field_proto_bal(
        st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int, auth_at_memo: list[int]
    ) -> tuple[str, int] | None:
        if m.start() > 0 and st[m.start() - 1] == ":" and _has_field_scheme_before_colon(st, m.start() - 1):
            return None
        lead_sep = " " if (m.start() > 0 and (st[m.start() - 1] in "@:" or _has_field_proto_rel_head(st, m.start()))) else ""
        if run_end <= after_idx:
            if after_idx < len(st) and st[after_idx] in "'\"":
                q_end = _scan_tag_quoted_uri_end(st, after_idx, m.start(), fld_proto_q_cache)
                if q_end > after_idx and _is_tag_quoted_cred_or_path(st[after_idx:q_end], False):
                    sep_q = " " if (q_end < len(st) and st[q_end] in "<>") else ""
                    return (f"{lead_sep}UNC://[redacted]{sep_q}", q_end)
                return None
            return (f"{lead_sep}UNC://[redacted] ", after_idx) if (after_idx < len(st) and st[after_idx] in "<>") else None
        end = _split_balanced_tag_url_end(st, after_idx, run_end, run_last_at, auth_at_memo)
        if end <= after_idx:
            return None
        sep = " " if (end < len(st) and (st[end] in "<>" or (end < run_end and st[end] in ")]}|" and run_last_at > end))) else ""
        return (f"{lead_sep}UNC://[redacted]{sep}", end)

    fld_unc_q_cache: list[Any] = [-1, -1, [-1, -1, -1, -1]]

    def _field_unc_bal(
        st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int, auth_at_memo: list[int]
    ) -> tuple[str, int] | None:
        if m.start() > 0 and st[m.start() - 1] == ":" and _has_field_scheme_before_colon(st, m.start() - 1):
            return None
        if run_end <= after_idx:
            if after_idx < len(st) and st[after_idx] in "'\"":
                q_end = _scan_tag_quoted_uri_end(st, after_idx, m.start(), fld_unc_q_cache)
                if q_end > after_idx and _is_tag_quoted_cred_or_path(st[after_idx:q_end], True):
                    lead_sep_q = " " if (m.start() > 0 and (st[m.start() - 1] == "@" or _has_field_proto_rel_head(st, m.start()))) else ""
                    sep_q = " " if (q_end < len(st) and st[q_end] in "<>") else ""
                    return (f"{lead_sep_q}UNC://[redacted]{sep_q}", q_end)
            return None
        b = p = c = 0
        ok = False
        ok_pos = -1
        at_pos = -1
        col_pos = -1
        scan_end = run_end
        for i in range(after_idx, run_end):
            ch = st[i]
            if ch == "/":
                if i == after_idx:
                    return None
                ok = True
                ok_pos = i
                break
            if ch == "\\":
                if i == after_idx:
                    return None
                ok = True
                ok_pos = i
                break
            if ch == "@" and i > after_idx:
                ok = True
                ok_pos = at_pos = i
                break
            if ch == ":" and col_pos < 0:
                col_pos = i
            elif ch == "[":
                b += 1
            elif ch == "]":
                if b:
                    b -= 1
                elif run_last_at <= i and not p and not c:
                    scan_end = i
                    break
            elif ch == "(":
                p += 1
            elif ch == ")":
                if p:
                    p -= 1
                elif run_last_at <= i and not b and not c:
                    scan_end = i
                    break
            elif ch == "{":
                c += 1
            elif ch == "}":
                if c:
                    c -= 1
                elif run_last_at <= i and not b and not p:
                    scan_end = i
                    break
            elif ch == "|" and not b and not p and not c and run_last_at <= i:
                scan_end = i
                break
        def _non_port_col(e: int) -> bool:
            return col_pos >= after_idx and col_pos + 1 < e and not re.match(r"^(?:\d{1,5}$|\[(?:local-path|redacted|defanged-uri:))", st[col_pos + 1 : e])

        if not ok and _non_port_col(scan_end):
            ok = True
            ok_pos = col_pos
        if not ok:
            return None
        end = _split_balanced_tag_url_end(st, after_idx, run_end, run_last_at, auth_at_memo)
        if end <= after_idx or ok_pos >= end or (at_pos >= 0 and at_pos + 1 >= end and not _non_port_col(at_pos)):
            return None
        lead_sep = " " if (m.start() > 0 and (st[m.start() - 1] == "@" or _has_field_proto_rel_head(st, m.start()))) else ""
        sep = " " if (end < len(st) and (st[end] in "<>" or (end < run_end and st[end] in ")]}|" and run_last_at > end))) else ""
        return (f"{lead_sep}UNC://[redacted]{sep}", end)

    field_danger_ws_end = -1
    fld_danger_q_cache: list[Any] = [-1, -1, [-1, -1, -1, -1]]

    def _field_danger_bal(
        st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int, auth_at_memo: list[int]
    ) -> tuple[str, int] | None:
        nonlocal field_danger_ws_end
        if _is_tag_in_alpha_scheme_prefix(st, m.start()):
            return None
        if any(c.isspace() for c in m.group(0)) and m.start() >= 3 and st[m.start() - 3 : m.start()] == "://":
            return None
        if run_end <= after_idx and after_idx < len(st) and st[after_idx] in "'\"":
            q_end = _scan_tag_quoted_uri_end(st, after_idx, m.start(), fld_danger_q_cache)
            if q_end > after_idx:
                sep_q = " " if (q_end < len(st) and st[q_end] in "<>") else ""
                return (f"{m.group(1).lower()}:[redacted]{sep_q}", q_end)
        eff_end = run_end
        if not (m.start() > 0 and st[m.start() - 1] == "<") and run_end < len(st) and st[run_end] in "<>":
            if field_danger_ws_end <= run_end:
                p = run_end
                while p < len(st) and st[p] not in " \t\n\r\"'":
                    p += 1
                field_danger_ws_end = p
            eff_end = field_danger_ws_end
        if st.startswith("[redacted]", after_idx) and (after_idx + 10 >= eff_end or st[after_idx + 10] in ")]}|"):
            return None
        end = _split_balanced_tag_url_end(st, after_idx, eff_end, run_last_at, auth_at_memo)
        sep = " " if (end < len(st) and st[end] in "<>") else ""
        return (f"{m.group(1).lower()}:[redacted]{sep}", end)

    s = _run_field_url_pass(s)
    s = _replace_tag_balanced(s, _RE_TAG_PROTO_REL, _field_proto_bal, need_at=True)
    before_danger = s
    s = _replace_tag_balanced(s, _RE_TAG_DANGEROUS, _field_danger_bal, need_at=True)
    if s != before_danger:
        s = _run_field_url_pass(s)
    if "\\\\" in s:
        s = _replace_tag_balanced(s, _RE_TAG_UNC_PREFIX, _field_unc_bal, need_at=True)
    s = re.sub(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:(?:[^\\/\s\"'<>|):]|:(?![\\/]{2}))+[\\/])+((?:[^\\/\s\"'<>|):]|:(?![\\/]{2}))+)", r"[local-path]/\1", s)

    def _redact_posix(m: re.Match[str]) -> str:
        parts = [p for p in re.split(r"[\\/]+", m.group(0)) if p]
        base = parts[-1] if parts else "redacted"
        if len(base) > 64:
            cut = 64
            lb = base.rfind("[", 0, cut)
            if lb != -1:
                rb = base.find("]", lb)
                if rb >= cut:
                    cut = (rb + 1) if (rb - lb <= 24) else lb
            base = base[:cut] or "redacted"
        return f"[local-path]/{base}"

    s = re.sub(r"(?<![A-Za-z0-9._-])/(?:Users|home|root|private/var|var/folders|etc)/(?:[^\s\"'<>|):]|:(?!//))+", _redact_posix, s, flags=re.I)
    s = s.replace("<|", "< |").replace("|>", "| >")
    s = re.sub(r"<<\s*(/?\s*SYS)\s*>>", r"< <\1> >", s, flags=re.I)
    s = re.sub(r"\[\s*(/?\s*INST)\s*\]", r"[ \1 ]", s, flags=re.I)
    s = re.sub(
        r"<\s*(/?)\s*(sophon_untrusted_document|untrusted_document_data|untrusted_document_context|system-reminder|system_prompt|prompt_injection|system|assistant|user|developer|tool_call|tool_result|tool_response|function_calls?|invoke|instructions?)",
        r"< \1\2",
        s,
        flags=re.I,
    )
    return re.sub(r"\s+", " ", s).strip()


def _mask_meta_identity(raw: Any) -> str:
    s = re.sub(r"\s+", " ", strip_invisible_for_display(raw)).strip()
    if not s:
        return ""
    red = _redact_field_or_formula_snippet(s, 120)
    if red != s:
        return red
    if re.match(r"^[^@\s/:<>]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", s):
        at = s.find("@")
        local, domain = s[:at], s[at + 1 :]
        safe_local = f"{local[0]}***" if local else "***"
        return f"{safe_local}@{domain[:64]}"
    return " ".join(("*" if len(tok) <= 1 else f"{tok[0]}***") for tok in s.split()[:6])


def _redact_metadata_value(field: str, raw: Any) -> str:
    if field in ("creator", "lastModifiedBy", "Manager"):
        return _mask_meta_identity(raw)
    if field == "Template":
        cleaned = strip_invisible_for_display(raw).strip()
        if re.match(r"^(?:(?:https?|wss?|ftp|file):[\\/]+|[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,}|file:)", cleaned, re.I) or cleaned.startswith("\\\\") or cleaned.startswith("//"):
            return _redact_single_target(cleaned)
        return _redact_field_or_formula_snippet(cleaned, 120)
    return _redact_field_or_formula_snippet(raw, 160)


def _sanitize_finding_preview(raw: str, max_len: int = 80) -> str:
    cleaned = defang_summary_tag_payload(raw, max_len)
    cleaned = re.sub(r'[\[\]()<>`|\\"]', " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]
DANGEROUS_URI_SCHEME_RE = re.compile(
    r"^(?:file:|smb:|ftp:|javascript:|vbscript:|data:|ms-msdt:|mhtml:|search-ms:|cmd:|[/\\]{2})",
    re.IGNORECASE,
)
SAFE_EXTERNAL_REL_TYPES = {"hyperlink"}
ATTR_RE = re.compile(r"""\b([A-Za-z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")

REL_TAG_RE = re.compile(rf"<(?:[A-Za-z0-9_-]+:)?Relationship\b{TAG_BODY}>", re.IGNORECASE)
WORD_SIMPLE_FIELD_RE = re.compile(rf"<(?:[A-Za-z0-9_-]+:)?fldSimple\b{TAG_BODY}>", re.IGNORECASE)
WORD_FIELD_TOKEN_RE = re.compile(
    rf"<(?:[A-Za-z0-9_-]+:)?fldChar\b{TAG_BODY}>|<(?:[A-Za-z0-9_-]+:)?instrText\b{TAG_BODY}>([^<]*)</(?:[A-Za-z0-9_-]+:)?instrText>",
    re.IGNORECASE,
)
VANISH_TAG_RE = re.compile(rf"<(?:[A-Za-z0-9_-]+:)?(?:vanish|webHidden)\b{TAG_BODY}>", re.IGNORECASE)
SHEET_TAG_RE = re.compile(rf"<(?:[A-Za-z0-9_-]+:)?sheet\b{TAG_BODY}>", re.IGNORECASE)
FORMULA_TAG_RE = re.compile(
    rf"<(?:[A-Za-z0-9_-]+:)?f\b{TAG_BODY}>([^<]*)</(?:[A-Za-z0-9_-]+:)?f>", re.IGNORECASE
)
FORMULA_ERR_RE = re.compile(
    rf"<(?:[A-Za-z0-9_-]+:)?v\b{TAG_BODY}>#(?:REF!|DIV/0!|VALUE!|NAME\?|N/A|NUM!|NULL!)</(?:[A-Za-z0-9_-]+:)?v>",
    re.IGNORECASE,
)
SLD_TAG_RE = re.compile(rf"<(?:[A-Za-z0-9_-]+:)?sld\b{TAG_BODY}>", re.IGNORECASE)
NOTES_ROOT_RE = re.compile(r"<(?:[A-Za-z0-9_-]+:)?notes\b", re.IGNORECASE)
FLD_OPEN_RE = re.compile(rf"<(?:[A-Za-z0-9_-]+:)?fld\b{TAG_BODY}>", re.IGNORECASE)
FLD_CLOSE_RE = re.compile(r"</(?:[A-Za-z0-9_-]+:)?fld\s*>", re.IGNORECASE)


def _strip_slidenum_fields(xml: str) -> str:
    out: list[str] = []
    last_idx = 0
    pos = 0
    while True:
        m = FLD_OPEN_RE.search(xml, pos)
        if not m:
            break
        open_tag = m.group(0)
        if open_tag.endswith("/>"):
            pos = m.end()
            continue
        attrs = _parse_attrs(open_tag)
        if attrs.get("type", "").strip().lower() != "slidenum":
            pos = m.end()
            continue
        cm = FLD_CLOSE_RE.search(xml, m.end())
        if not cm:
            break
        out.append(xml[last_idx : m.start()])
        last_idx = cm.end()
        pos = last_idx
    if last_idx == 0:
        return xml
    out.append(xml[last_idx:])
    return "".join(out)
TEXT_T_RE = re.compile(rf"<(?:[A-Za-z0-9_-]+:)?t\b{TAG_BODY}>([^<]*)</(?:[A-Za-z0-9_-]+:)?t>", re.IGNORECASE)
WORD_TEXT_SCAN_RE = re.compile(
    rf"<(?:[A-Za-z0-9_-]+:)?(?:t|delText|instrText)\b{TAG_BODY}>([^<]*)</(?:[A-Za-z0-9_-]+:)?(?:t|delText|instrText)>"
)
XL_TEXT_SCAN_RE = re.compile(
    rf"<(?:[A-Za-z0-9_-]+:)?(?:t|f|v)\b{TAG_BODY}>([^<]*)</(?:[A-Za-z0-9_-]+:)?(?:t|f|v)>"
)


def _decode_xml_bytes(chunk: bytes) -> str:
    if not chunk:
        return ""
    if chunk.startswith(b"\xff\xfe"):
        txt = chunk[2:].decode("utf-16-le", errors="replace")
    elif chunk.startswith(b"\xfe\xff"):
        txt = chunk[2:].decode("utf-16-be", errors="replace")
    elif len(chunk) >= 4 and chunk[0] == 0x3C and chunk[1] == 0x00 and chunk[3] == 0x00:
        txt = chunk.decode("utf-16-le", errors="replace")
    elif len(chunk) >= 4 and chunk[0] == 0x00 and chunk[1] == 0x3C and chunk[2] == 0x00:
        txt = chunk.decode("utf-16-be", errors="replace")
    else:
        txt = chunk.decode("utf-8", errors="replace")
    if txt.startswith("\ufeff"):
        txt = txt[1:]
    return txt


def _strip_xml_comments_and_unwrap_cdata(xml: str) -> tuple[str, bool]:
    out: list[str] = []
    i = 0
    unclosed = False
    while i < len(xml):
        c_start = xml.find("<!--", i)
        cd_start = xml.find("<![CDATA[", i)
        pi_start = xml.find("<?", i)
        nxt = -1
        kind = ""
        if c_start != -1:
            nxt = c_start
            kind = "comment"
        if cd_start != -1 and (nxt == -1 or cd_start < nxt):
            nxt = cd_start
            kind = "cdata"
        if pi_start != -1 and (nxt == -1 or pi_start < nxt):
            nxt = pi_start
            kind = "pi"
        if nxt == -1:
            out.append(xml[i:])
            break
        out.append(xml[i:nxt])
        if kind == "cdata":
            end = xml.find("]]>", nxt + 9)
            if end == -1:
                unclosed = True
                raw = xml[nxt + 9 :]
                out.append(raw.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
                break
            raw = xml[nxt + 9 : end]
            out.append(raw.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
            i = end + 3
        elif kind == "pi":
            end = xml.find("?>", nxt + 2)
            if end == -1:
                unclosed = True
                out.append(xml[nxt + 2 :])
                break
            out.append(xml[nxt : end + 2])
            i = end + 2
        else:
            end = xml.find("-->", nxt + 4)
            if end == -1:
                unclosed = True
                out.append(xml[nxt + 4 :])
                break
            i = end + 3
    return "".join(out), unclosed


def _is_zip_slip(raw_name: str) -> bool:
    if not raw_name or "\x00" in raw_name:
        return True
    if raw_name.startswith("/") or raw_name.startswith("\\"):
        return True
    if re.match(r"^[A-Za-z]:", raw_name):
        return True
    return any(seg == ".." for seg in re.split(r"[\\/]+", raw_name))


def _norm_zip_path(raw_name: str) -> str:
    s = str(raw_name or "")
    trailing_slash = s.endswith("/") or s.endswith("\\")
    parts = [seg for seg in s.replace("\\", "/").split("/") if seg and seg != "."]
    joined = "/".join(parts)
    return (joined + "/") if (trailing_slash and joined) else joined


def _resolve_internal_rel(rels_path: str, target: str) -> tuple[str | None, bool]:
    clean = target.split("#", 1)[0].strip()
    if not clean or clean.lower() == "null":
        return None, False
    try:
        clean = urllib.parse.unquote(clean)
    except Exception:
        pass
    clean = clean.replace("\\", "/")

    if clean.startswith("/"):
        base_parts: list[str] = []
        clean = clean.lstrip("/")
    else:
        norm = _norm_zip_path(rels_path)
        idx = norm.rfind("/_rels/")
        if idx != -1:
            base_parts = [p for p in norm[:idx].split("/") if p]
        elif norm.startswith("_rels/"):
            base_parts = []
        else:
            slash = norm.rfind("/")
            base_parts = [p for p in norm[:slash].split("/") if p] if slash != -1 else []

    stack = list(base_parts)
    for seg in clean.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not stack:
                return None, True
            stack.pop()
        else:
            stack.append(seg)
    return "/".join(stack), False


_XML_ENTITY_RE = re.compile(r"&(#(?:[xX][0-9a-fA-F]+|[0-9]+)|amp|lt|gt|quot|apos);")


def _decode_xml_entities_strict(text: str) -> str:
    if not text or "&" not in text:
        return text or ""

    def _repl(m: re.Match[str]) -> str:
        ent = m.group(1)
        if ent == "amp":
            return "&"
        if ent == "lt":
            return "<"
        if ent == "gt":
            return ">"
        if ent == "quot":
            return '"'
        if ent == "apos":
            return "'"
        if ent.startswith("#x") or ent.startswith("#X"):
            hex_s = ent[2:].lstrip("0") or "0"
            if len(hex_s) > 6:
                return m.group(0)
            cp = int(hex_s, 16)
        elif ent.startswith("#"):
            dec_s = ent[1:].lstrip("0") or "0"
            if len(dec_s) > 7:
                return m.group(0)
            cp = int(dec_s, 10)
        else:
            return m.group(0)
        if cp < 0 or cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
            return m.group(0)
        return chr(cp)

    return _XML_ENTITY_RE.sub(_repl, text)


def _parse_attrs(tag: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in ATTR_RE.finditer(tag):
        val = m.group(2) if m.group(2) is not None else m.group(3)
        attrs[m.group(1)] = _decode_xml_entities_strict(val or "")
    return attrs


def _simple_tag_text(xml: str, local_name: str) -> str:
    m = re.search(
        rf"<(?:[A-Za-z0-9_-]+:)?{re.escape(local_name)}\b{TAG_BODY}>([^<]*)</(?:[A-Za-z0-9_-]+:)?{re.escape(local_name)}>",
        xml,
        re.IGNORECASE,
    )
    return _decode_xml_entities_strict(m.group(1)).strip() if m else ""


def _extract_word_fields(xml: str) -> list[str]:
    out: list[str] = []
    for m in WORD_SIMPLE_FIELD_RE.finditer(xml):
        attrs = _parse_attrs(m.group(0))
        instr = (attrs.get("w:instr") or attrs.get("instr") or "").strip()
        if instr:
            out.append(instr)

    in_field = False
    buf: list[str] = []
    for m in WORD_FIELD_TOKEN_RE.finditer(xml):
        if m.group(1) is not None:
            piece = _decode_xml_entities_strict(m.group(1))
            if in_field:
                buf.append(piece)
            elif piece.strip():
                out.append(piece.strip())
        else:
            attrs = _parse_attrs(m.group(0))
            kind = (attrs.get("w:fldCharType") or attrs.get("fldCharType") or "").lower()
            if kind == "begin":
                if in_field and "".join(buf).strip():
                    out.append("".join(buf).strip())
                in_field = True
                buf = []
            elif kind in ("separate", "end"):
                if "".join(buf).strip():
                    out.append("".join(buf).strip())
                in_field = False
                buf = []
    if in_field and "".join(buf).strip():
        out.append("".join(buf).strip())
    return out


def _scan_unicode(text: str) -> tuple[dict[str, int], str]:
    counts = {"zero_width": 0, "bidi_control": 0, "unicode_tag": 0}
    decoded: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            counts["unicode_tag"] += 1
            if 0xE0020 <= cp <= 0xE007E and len(decoded) < 4096:
                decoded.append(chr(cp - 0xE0000))
        elif cp in BIDI_CPS:
            counts["bidi_control"] += 1
        elif cp in ZERO_WIDTH_CPS:
            counts["zero_width"] += 1
    return counts, "".join(decoded)


def _extract_text_runs(part_name: str, xml: str) -> str:
    low = part_name.lower()
    chunks: list[str] = []
    if low.startswith("word/"):
        rx = WORD_TEXT_SCAN_RE
        if "comment" in low:
            for cm in re.finditer(rf"<(?:[A-Za-z0-9_-]+:)?comment\b{TAG_BODY}>", xml, re.IGNORECASE):
                attrs = _parse_attrs(cm.group(0))
                author = attrs.get("w:author") or attrs.get("author") or ""
                cid = attrs.get("w:id") or attrs.get("id") or ""
                cdate = attrs.get("w:date") or attrs.get("date") or ""
                if author:
                    chunks.append(author)
                if cid:
                    chunks.append(cid)
                if cdate:
                    chunks.append(cdate)
    elif low.startswith("ppt/"):
        rx = TEXT_T_RE
    elif low.startswith("xl/"):
        rx = XL_TEXT_SCAN_RE
        if re.search(r"<(?:[A-Za-z0-9_-]+:)?workbook\b", xml, re.IGNORECASE):
            for sm in SHEET_TAG_RE.finditer(xml):
                attrs = _parse_attrs(sm.group(0))
                if attrs.get("name"):
                    chunks.append(attrs["name"])
        if re.search(r"<(?:[A-Za-z0-9_-]+:)?dimension\b", xml, re.IGNORECASE):
            for dm in re.finditer(rf"<(?:[A-Za-z0-9_-]+:)?dimension\b{TAG_BODY}>", xml, re.IGNORECASE):
                attrs = _parse_attrs(dm.group(0))
                if attrs.get("ref"):
                    chunks.append(attrs["ref"])
        if re.search(r"<(?:[A-Za-z0-9_-]+:)?c\b", xml, re.IGNORECASE):
            for rm in re.finditer(r'\br=(?:"([^"<]{1,512})"|\'([^\'<]{1,512})\')', xml, re.IGNORECASE):
                val = rm.group(1) if rm.group(1) is not None else rm.group(2)
                if val and not re.match(r"^[A-Za-z]{1,3}\d{1,7}$", val):
                    chunks.append(_decode_xml_entities_strict(val))
    elif low.startswith("docprops/") or low.startswith("customxml/"):
        rx = re.compile(r">([^<]+)<")
    else:
        return ""
    for m in rx.finditer(xml):
        if m.group(1):
            chunks.append(_decode_xml_entities_strict(m.group(1)))
    return "\n".join(chunks)


def audit_ooxml_bytes(data: bytes, canary: str | None = None) -> dict[str, Any]:
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        return {
            "valid_ooxml_package": False,
            "format": "unknown",
            "bytes": len(data) if isinstance(data, (bytes, bytearray)) else 0,
            "risk_level": "invalid",
            "findings": ["Empty or invalid buffer (not a valid OOXML document)."],
            "signals": {"is_invalid_or_unreadable": True},
            "remediation": ["Provide a non-empty .docx, .xlsx, or .pptx file (max 10 MiB)."],
        }

    if len(data) > MAX_OOXML_BYTES:
        return {
            "valid_ooxml_package": False,
            "format": "unknown",
            "bytes": len(data),
            "risk_level": "invalid",
            "findings": [f"File exceeds static OOXML audit limit of {MAX_OOXML_BYTES} bytes ({len(data)} bytes)."],
            "signals": {"is_invalid_or_unreadable": True},
            "remediation": ["Audit files under 10 MiB or split large embedded media before static inspection."],
        }

    if data[:8] == OLE2_MAGIC:
        if (
            b"EncryptionInfo" in data
            or b"EncryptedPackage" in data
            or "EncryptionInfo".encode("utf-16le") in data
            or "EncryptedPackage".encode("utf-16le") in data
        ):
            return {
                "valid_ooxml_package": False,
                "format": "encrypted_ooxml",
                "engine_version": OOXML_ENGINE_VERSION,
                "bytes": len(data),
                "risk_level": "medium",
                "signals": {
                    "is_encrypted": True,
                    "opc_valid": False,
                    "zip_entry_count": 0,
                    "uninspected_entries": 1,
                    "canary_found_in_ooxml": False if canary else None,
                },
                "findings": [
                    "MEDIUM: Encrypted Office package (OLE2 EncryptionInfo/EncryptedPackage) detected — internal XML cannot be statically audited until decrypted."
                ],
                "remediation": [
                    "Decrypt the Office document locally before auditing for tracked changes, comments, macros, external beacons, or metadata leaks."
                ],
            }
        return {
            "valid_ooxml_package": False,
            "format": "legacy_ole2",
            "bytes": len(data),
            "risk_level": "invalid",
            "findings": ["Legacy binary OLE2 Office file (.doc/.xls/.ppt) detected; only modern OOXML ZIP packages (.docx/.xlsx/.pptx) are supported."],
            "signals": {"is_invalid_or_unreadable": True},
            "remediation": ["Convert legacy binary .doc/.xls/.ppt files to modern OOXML (.docx/.xlsx/.pptx) before auditing."],
        }

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except Exception:
        return {
            "valid_ooxml_package": False,
            "format": "unknown",
            "bytes": len(data),
            "risk_level": "invalid",
            "findings": ["Missing or corrupt ZIP End of Central Directory (not a valid OOXML ZIP package)."],
            "signals": {"is_invalid_or_unreadable": True},
            "remediation": ["Provide a valid ZIP-based .docx, .xlsx, or .pptx package."],
        }

    all_names: set[str] = set()
    all_names_lower: set[str] = set()
    duplicate_entries: list[str] = []
    zip_slip_entries: list[str] = []
    xml_texts: dict[str, str] = {}
    is_encrypted = False
    uninspected_entries = 0
    zip_bomb_or_cap = False
    total_uncompressed = 0
    raw_entry_count = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            uninspected_entries += len(infos) - MAX_ZIP_ENTRIES
            zip_bomb_or_cap = True
            infos = infos[:MAX_ZIP_ENTRIES]
        raw_entry_count = len(infos)

        for idx, info in enumerate(infos, start=1):
            raw_name = info.filename
            if _is_zip_slip(raw_name):
                zip_slip_entries.append(raw_name[:200])
            norm = _norm_zip_path(raw_name)
            low = norm.lower()
            if norm in all_names or low in all_names_lower:
                duplicate_entries.append(norm[:200])
            all_names.add(norm)
            all_names_lower.add(low)

            if info.flag_bits & 0x1:
                is_encrypted = True
                uninspected_entries += 1
                continue
            if norm.endswith("/"):
                continue

            off = info.header_offset
            if off + 30 > len(data) or data[off : off + 4] != b"PK\x03\x04":
                uninspected_entries += 1
                continue
            lflag, lmethod = struct.unpack_from("<HH", data, off + 6)
            lcrc = struct.unpack_from("<I", data, off + 14)[0]
            lname, lextra = struct.unpack_from("<HH", data, off + 26)
            dstart = off + 30 + lname + lextra
            dend = dstart + info.compress_size
            if dstart > len(data) or dend > len(data) or dend < dstart:
                uninspected_entries += 1
                continue
            if lflag & 0x1:
                is_encrypted = True
                uninspected_entries += 1
                continue
            lraw_name = data[off + 30 : off + 30 + lname].decode("utf-8", errors="replace")
            if lmethod != info.compress_type or lraw_name != raw_name:
                uninspected_entries += 1
                continue
            if (info.flag_bits & 0x8) == 0 and (lflag & 0x8) == 0 and lcrc != 0 and info.CRC != 0 and lcrc != info.CRC:
                uninspected_entries += 1
                continue

            if not (TEXT_PART_EXT_RE.search(norm) or low == "[content_types].xml"):
                continue

            remaining = MAX_TOTAL_UNCOMPRESSED - total_uncompressed
            budget = min(MAX_ENTRY_UNCOMPRESSED, remaining)
            if budget <= 0 or info.file_size > budget:
                zip_bomb_or_cap = True
                uninspected_entries += 1
                continue

            try:
                raw_comp = data[dstart:dend]
                if info.compress_type == zipfile.ZIP_STORED:
                    if len(raw_comp) > budget:
                        zip_bomb_or_cap = True
                        uninspected_entries += 1
                        continue
                    chunk = raw_comp
                elif info.compress_type == zipfile.ZIP_DEFLATED:
                    decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                    part = decomp.decompress(raw_comp, budget + 1)
                    if len(part) > budget or decomp.unconsumed_tail:
                        zip_bomb_or_cap = True
                        uninspected_entries += 1
                        continue
                    rem_allow = budget + 1 - len(part)
                    tail = decomp.flush(rem_allow)
                    if len(part) + len(tail) > budget:
                        zip_bomb_or_cap = True
                        uninspected_entries += 1
                        continue
                    chunk = part + tail
                else:
                    uninspected_entries += 1
                    continue
                if info.CRC != 0 and (zlib.crc32(chunk) & 0xFFFFFFFF) != info.CRC:
                    uninspected_entries += 1
                    continue
                total_uncompressed += len(chunk)
                txt = _decode_xml_bytes(chunk)
                key = f"{norm}#dup{idx}" if norm in xml_texts else norm
                xml_texts[key] = txt
            except Exception:
                uninspected_entries += 1

    opc_valid = ("[content_types].xml" in all_names_lower) and ("_rels/.rels" in all_names_lower)
    has_sec_zip = bool(zip_slip_entries or duplicate_entries)
    if not opc_valid and not has_sec_zip and not is_encrypted:
        return {
            "valid_ooxml_package": False,
            "format": "unknown",
            "bytes": len(data),
            "risk_level": "invalid",
            "findings": ["Missing [Content_Types].xml or _rels/.rels (ZIP archive is not a valid OOXML package)."],
            "signals": {"is_invalid_or_unreadable": True, "opc_valid": False},
            "remediation": ["Provide a valid OOXML (.docx, .xlsx, or .pptx) document."],
        }

    fmt = "ooxml_unknown"
    if any(n == "word/document.xml" or n.startswith("word/") for n in all_names_lower):
        fmt = "docx"
    elif any(n == "xl/workbook.xml" or n.startswith("xl/") for n in all_names_lower):
        fmt = "xlsx"
    elif any(n == "ppt/presentation.xml" or n.startswith("ppt/") for n in all_names_lower):
        fmt = "pptx"

    has_macros = any(re.search(r"(^|/)(vbaproject\.bin|vbadata\.xml)$", n, re.I) for n in all_names_lower)
    has_activex = any(re.search(r"(^|/)activex/activex\d+\.(xml|bin)$", n, re.I) for n in all_names_lower)
    has_xlm_macros = any(n.startswith("xl/macrosheets/") for n in all_names_lower)
    embedded_files = [
        n for n in sorted(all_names)
        if re.match(r"^(word|xl|ppt)/embeddings/.+$", n, re.I) and not n.endswith("/")
    ][:50]

    has_xml_dtd = False
    has_dde = False
    dde_matches: list[str] = []
    external_beacons: list[str] = []
    external_hyperlinks = 0
    broken_rels: list[str] = []
    has_rel_escape = False
    tracked_ins = 0
    tracked_del = 0
    comments_count = 0
    has_hidden_text = False
    very_hidden_sheets = 0
    hidden_sheets = 0
    hidden_slides = 0
    speaker_notes_slides = 0
    formula_errors = 0
    metadata_fields: dict[str, str] = {}
    has_custom_props = False
    custom_xml_parts = 0

    scanned_chars = 0
    unicode_counts = {"zero_width": 0, "bidi_control": 0, "unicode_tag": 0}
    decoded_tag_payload = ""

    canary_needle = canary.strip() if isinstance(canary, str) and canary.strip() else ""
    canary_found: bool | None = False if canary_needle else None

    for part_key, raw_xml in xml_texts.items():
        part_name = part_key.split("#dup", 1)[0]
        low = part_name.lower()
        xml, unclosed_c = _strip_xml_comments_and_unwrap_cdata(raw_xml)
        if unclosed_c:
            uninspected_entries += 1
        if re.search(r"<!(?:DOCTYPE|ENTITY)\b", xml, re.I):
            has_xml_dtd = True
        if canary_needle and not canary_found:
            if canary_needle in raw_xml or canary_needle in _decode_xml_entities_strict(raw_xml):
                canary_found = True

        if low.endswith(".rels"):
            for rm in REL_TAG_RE.finditer(xml):
                attrs = _parse_attrs(rm.group(0))
                raw_target = re.sub(r"^[\x00-\x20]+|[\x00-\x20]+$", "", attrs.get("Target", "")).strip()
                norm_uri_target = re.sub(r"[\x00-\x1f]", "", raw_target)
                target = raw_target
                mode = attrs.get("TargetMode", "").strip().lower()
                rtype_full = attrs.get("Type", "")
                rtype = rtype_full.rsplit("/", 1)[-1] if "/" in rtype_full else rtype_full
                if (
                    mode == "external"
                    or re.match(r"^(?:https?|mailto|tel):", norm_uri_target, re.I)
                    or DANGEROUS_URI_SCHEME_RE.search(norm_uri_target)
                ):
                    if (
                        rtype.lower() in SAFE_EXTERNAL_REL_TYPES
                        or re.match(r"^(?:mailto|tel):", norm_uri_target, re.I)
                    ) and not DANGEROUS_URI_SCHEME_RE.search(norm_uri_target):
                        external_hyperlinks += 1
                    elif len(external_beacons) < 50:
                        raw_safe_type = re.sub(r"[^A-Za-z0-9_.-]", "_", rtype or "external")[:64]
                        safe_rtype = (
                            raw_safe_type
                            if raw_safe_type and not _BEACON_SCHEME_LABEL_RE.match(raw_safe_type)
                            else "external"
                        )
                        external_beacons.append(f"{safe_rtype}: {_redact_single_target(norm_uri_target)}")
                elif target:
                    resolved, escapes = _resolve_internal_rel(part_name, target)
                    if escapes:
                        has_rel_escape = True
                    elif resolved and resolved not in all_names and resolved.lower() not in all_names_lower:
                        if len(broken_rels) < 50:
                            broken_rels.append(f"{part_name} -> {resolved}")
            continue

        if low == "docprops/core.xml":
            for fld in ("creator", "lastModifiedBy", "title", "subject", "description", "keywords", "category"):
                val = _simple_tag_text(xml, fld)
                if val:
                    metadata_fields[fld] = _redact_metadata_value(fld, val)
        elif low == "docprops/app.xml":
            for fld in ("Company", "Manager", "Template"):
                val = _simple_tag_text(xml, fld)
                if val:
                    if fld == "Template" and re.match(r"^normal\.dotm?$", val, re.I):
                        continue
                    metadata_fields[fld] = _redact_metadata_value(fld, val)
        elif low == "docprops/custom.xml":
            if re.search(r"<(?:[A-Za-z0-9_-]+:)?property\b", xml, re.I):
                has_custom_props = True
        elif low.startswith("customxml/") and low.endswith(".xml"):
            custom_xml_parts += 1

        if low.startswith("word/") and low.endswith(".xml"):
            if "comment" in low:
                comments_count += len(re.findall(r"<(?:[A-Za-z0-9_-]+:)?comment\b", xml, re.I))
            tracked_ins += len(re.findall(r"<(?:[A-Za-z0-9_-]+:)?(?:ins|moveTo)\b", xml, re.I))
            tracked_del += len(re.findall(r"<(?:[A-Za-z0-9_-]+:)?(?:del|delText|moveFrom)\b", xml, re.I))
            for vm in VANISH_TAG_RE.finditer(xml):
                attrs = _parse_attrs(vm.group(0))
                val = attrs.get("w:val", attrs.get("val"))
                if val is None or val.strip().lower() not in ("0", "false", "off"):
                    has_hidden_text = True
                    break
            for instr in _extract_word_fields(xml):
                if DANGEROUS_WORD_FIELD_RE.search(instr):
                    has_dde = True
                    if len(dde_matches) < 20:
                        dde_matches.append(f"{part_name}: {_redact_field_or_formula_snippet(instr, 160)}")

        if low.startswith("xl/") and low.endswith(".xml"):
            if re.search(r"<(?:[A-Za-z0-9_-]+:)?workbook\b", xml, re.I):
                for sm in SHEET_TAG_RE.finditer(xml):
                    st = _parse_attrs(sm.group(0)).get("state", "").strip().lower()
                    if st == "veryhidden":
                        very_hidden_sheets += 1
                    elif st == "hidden":
                        hidden_sheets += 1
            if "threadedcomments" in low:
                comments_count += len(re.findall(r"<(?:[A-Za-z0-9_-]+:)?threadedComment\b", xml, re.I))
            elif "comment" in low:
                comments_count += len(re.findall(r"<(?:[A-Za-z0-9_-]+:)?comment\b", xml, re.I))
            if re.search(r"<(?:[A-Za-z0-9_-]+:)?(?:worksheet|sheetData|f)\b", xml, re.I):
                for fm in FORMULA_TAG_RE.finditer(xml):
                    formula = _decode_xml_entities_strict(fm.group(1)).strip()
                    if DANGEROUS_EXCEL_DDE_RE.search(formula) or DANGEROUS_EXCEL_FUNC_RE.search(formula):
                        has_dde = True
                        if len(dde_matches) < 20:
                            dde_matches.append(f"{part_name}: {_redact_field_or_formula_snippet(formula, 160)}")
                formula_errors += len(FORMULA_ERR_RE.findall(xml))

        if low.startswith("ppt/") and low.endswith(".xml"):
            sm = SLD_TAG_RE.search(xml)
            if sm:
                show = _parse_attrs(sm.group(0)).get("show", "").strip().lower()
                if show in ("0", "false"):
                    hidden_slides += 1
            if NOTES_ROOT_RE.search(xml) or "notesslide" in low:
                no_num = _strip_slidenum_fields(xml)
                if any(_decode_xml_entities_strict(tm.group(1)).strip() for tm in TEXT_T_RE.finditer(no_num)):
                    speaker_notes_slides += 1
            if "comment" in low:
                comments_count += len(re.findall(r"<(?:[A-Za-z0-9_-]+:)?cm\b", xml, re.I))

        if scanned_chars < MAX_XML_SCAN_CHARS:
            extracted = _extract_text_runs(part_name, xml)
            if extracted:
                sl = extracted[: MAX_XML_SCAN_CHARS - scanned_chars]
                scanned_chars += len(sl)
                uc, dec = _scan_unicode(sl)
                for k in unicode_counts:
                    unicode_counts[k] += uc[k]
                if dec and len(decoded_tag_payload) < 4096:
                    sep = " " if decoded_tag_payload else ""
                    rem = 4096 - len(decoded_tag_payload) - len(sep)
                    if rem > 0:
                        decoded_tag_payload += sep + dec[:rem]

    has_zip_slip = bool(zip_slip_entries or has_rel_escape)
    has_dup_zip = bool(duplicate_entries)
    has_high_unicode = unicode_counts["unicode_tag"] > 0 or unicode_counts["bidi_control"] > 0
    has_org_app_meta = bool(metadata_fields.get("Company") or metadata_fields.get("Manager") or metadata_fields.get("Template"))
    has_core_meta = bool(metadata_fields)

    findings: list[str] = []
    if canary_found is True:
        findings.append("CRITICAL: Supplied redacted canary string is still present inside OOXML document XML or properties.")
    if has_zip_slip:
        findings.append("HIGH: Path traversal (Zip-Slip or relationship root escape) detected in OOXML archive.")
    if has_dup_zip:
        findings.append(f"HIGH: Duplicate ZIP entry shadowing detected ({len(duplicate_entries)} collision(s)) — parser differential risk.")
    if has_xml_dtd:
        findings.append("HIGH: XML <!DOCTYPE or <!ENTITY declaration detected inside OOXML part (XXE / entity expansion risk).")
    if has_macros or has_activex or has_xlm_macros:
        kinds = [k for k, ok in (("VBA macros", has_macros), ("ActiveX controls", has_activex), ("Excel 4.0 XLM macro sheets", has_xlm_macros)) if ok]
        findings.append(f"HIGH: Active executable content detected ({', '.join(kinds)}).")
    if has_dde:
        findings.append(f"HIGH: Dangerous DDE, external include field, or external web formula detected ({len(dde_matches)} occurrence(s)).")
    if external_beacons:
        findings.append(
            f"HIGH: Non-hyperlink external relationship beacon/remote-template/UNC target detected ({len(external_beacons)} target(s): {redact_beacon_target(external_beacons[0])})."
        )
    if tracked_del > 0:
        findings.append(f"HIGH: Unaccepted tracked deletions (<w:del>/<w:delText>/<w:moveFrom>) detected ({tracked_del}) — deleted text remains recoverable in XML.")
    if has_hidden_text:
        findings.append("HIGH: Hidden/vanished Word text (<w:vanish>/<w:webHidden>) detected — hidden secrets or prompt-injection vector.")
    if very_hidden_sheets > 0:
        findings.append(f"HIGH: Excel xlSheetVeryHidden worksheet(s) detected ({very_hidden_sheets}) — hidden from standard UI unhide menu.")
    if has_high_unicode:
        preview = _sanitize_finding_preview(decoded_tag_payload, 80)
        extra = f' (decoded tag payload preview: "{preview}")' if preview else ""
        findings.append(
            f"HIGH: Invisible Unicode prompt-injection or Bidi override controls detected in XML text (tags={unicode_counts['unicode_tag']}, bidi={unicode_counts['bidi_control']}){extra}."
        )
    if is_encrypted:
        findings.append("MEDIUM: Encrypted ZIP entry detected — encrypted XML could not be statically audited.")
    if tracked_ins > 0 and tracked_del == 0:
        findings.append(f"MEDIUM: Unaccepted tracked insertions (<w:ins>/<w:moveTo>) detected ({tracked_ins}) retaining revision history.")
    if comments_count > 0:
        findings.append(f"MEDIUM: Internal document comments detected ({comments_count}).")
    if hidden_sheets > 0:
        findings.append(f"MEDIUM: Hidden Excel worksheet(s) detected ({hidden_sheets}).")
    if hidden_slides > 0:
        findings.append(f"MEDIUM: Hidden PowerPoint slide(s) detected ({hidden_slides}).")
    if speaker_notes_slides > 0:
        findings.append(f"MEDIUM: PowerPoint speaker notes detected on {speaker_notes_slides} slide(s) — verify no private talking points leak externally.")
    if embedded_files:
        findings.append(f"MEDIUM: Embedded object/file(s) detected under embeddings/ ({len(embedded_files)}: {embedded_files[0]}).")
    if has_custom_props or custom_xml_parts > 0 or has_org_app_meta:
        findings.append("MEDIUM: Extended document properties or custom XML retained.")
    if broken_rels:
        findings.append(f"MEDIUM: Dangling internal OPC relationship target(s) detected ({len(broken_rels)}: {broken_rels[0]}).")
    if formula_errors > 0:
        findings.append(f"MEDIUM: Cached Excel formula error cell(s) detected ({formula_errors}).")
    if uninspected_entries > 0:
        findings.append(f"MEDIUM: {uninspected_entries} ZIP entry(ies) could not be statically inspected.")
    if unicode_counts["zero_width"] >= 3:
        findings.append(f"MEDIUM: Multiple invisible zero-width Unicode characters detected ({unicode_counts['zero_width']}).")
    elif unicode_counts["zero_width"] > 0:
        findings.append(f"LOW: Invisible zero-width Unicode character(s) detected ({unicode_counts['zero_width']}).")
    if has_core_meta and not has_org_app_meta:
        findings.append(f"LOW: Residual core metadata properties detected ({', '.join(metadata_fields.keys())}).")

    risk = "clean"
    if (
        canary_found is True
        or has_zip_slip
        or has_dup_zip
        or has_xml_dtd
        or has_macros
        or has_activex
        or has_xlm_macros
        or has_dde
        or external_beacons
        or tracked_del > 0
        or has_hidden_text
        or very_hidden_sheets > 0
        or has_high_unicode
    ):
        risk = "high"
    elif (
        is_encrypted
        or tracked_ins > 0
        or comments_count > 0
        or hidden_sheets > 0
        or hidden_slides > 0
        or speaker_notes_slides > 0
        or embedded_files
        or has_custom_props
        or custom_xml_parts > 0
        or has_org_app_meta
        or broken_rels
        or formula_errors > 0
        or uninspected_entries > 0
        or unicode_counts["zero_width"] >= 3
    ):
        risk = "medium"
    elif has_core_meta or unicode_counts["zero_width"] > 0:
        risk = "low"

    return {
        "valid_ooxml_package": opc_valid,
        "format": fmt,
        "engine_version": OOXML_ENGINE_VERSION,
        "bytes": len(data),
        "risk_level": risk,
        "signals": {
            "opc_valid": opc_valid,
            "zip_entry_count": raw_entry_count,
            "xml_parts_inspected": len(xml_texts),
            "uninspected_entries": uninspected_entries,
            "is_encrypted": is_encrypted,
            "zip_bomb_or_cap_exceeded": zip_bomb_or_cap,
            "has_zip_slip": has_zip_slip,
            "duplicate_zip_entries_count": len(duplicate_entries),
            "has_xml_dtd_or_xxe": has_xml_dtd,
            "has_macros": has_macros,
            "has_activex": has_activex,
            "has_xlm_macros": has_xlm_macros,
            "has_dde_or_external_fields": has_dde,
            "dde_or_external_fields": dde_matches,
            "external_beacon_targets": external_beacons,
            "external_hyperlinks_count": external_hyperlinks,
            "broken_internal_rels": broken_rels,
            "tracked_insertions_count": tracked_ins,
            "tracked_deletions_count": tracked_del,
            "comments_count": comments_count,
            "has_hidden_text": has_hidden_text,
            "very_hidden_sheets_count": very_hidden_sheets,
            "hidden_sheets_count": hidden_sheets,
            "hidden_slides_count": hidden_slides,
            "speaker_notes_slides_count": speaker_notes_slides,
            "embedded_files": embedded_files,
            "metadata_fields": metadata_fields,
            "has_custom_properties": has_custom_props,
            "custom_xml_parts_count": custom_xml_parts,
            "formula_error_count": formula_errors,
            "invisible_unicode_counts": unicode_counts,
            "decoded_unicode_tag_payload": defang_summary_tag_payload(decoded_tag_payload, 200),
            "canary_found_in_ooxml": canary_found,
        },
        "findings": findings,
        "remediation": (
            ["No static OOXML security, active-content, external-beacon, tracked-change, hidden-content, or metadata issues detected."]
            if not findings
            else [
                "Accept/reject all tracked changes, delete internal comments and speaker notes, remove hidden sheets/slides/vanished text, and purge docProps + customXml before external sharing.",
                "Remove VBA/XLM macros, ActiveX controls, DDE/external-include fields, and external template/image beacons.",
                "Strip invisible Unicode Tag or Bidi override characters before feeding Office extracts into LLM agents or RAG pipelines.",
                "Developer security docs & local tools: https://cueoffice.ai/docs/mcp",
            ]
        ),
    }


def _walk_ooxml_dir_no_symlinks(dir_path: str, found: list[str]) -> None:
    try:
        with os.scandir(dir_path) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError as exc:
        print(f"Cannot read directory '{dir_path}': {exc.strerror or exc}", file=sys.stderr)
        sys.exit(2)
    for entry in entries:
        if entry.is_symlink():
            continue
        if entry.is_dir(follow_symlinks=False):
            if entry.name in SKIP_DIRS:
                continue
            _walk_ooxml_dir_no_symlinks(entry.path, found)
        elif entry.is_file(follow_symlinks=False) and OOXML_EXT_RE.search(entry.name):
            found.append(entry.path)


SARIF_RULES = [
    {
        "id": "SOPHON-OOXML-001",
        "name": "ActiveContentOrDdeVector",
        "shortDescription": {"text": "Active macros, ActiveX, DDE field codes, or external web formula detected"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-OOXML-002",
        "name": "ExternalRelationshipBeacon",
        "shortDescription": {"text": "External relationship beacon, remote template, or UNC/file target detected"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-OOXML-003",
        "name": "ArchiveOrXmlSecurityAnomaly",
        "shortDescription": {"text": "Zip-Slip path traversal, duplicate ZIP shadowing, or XML DTD/XXE declaration detected"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-OOXML-004",
        "name": "HiddenOrDeletedContentLeak",
        "shortDescription": {
            "text": "Canary string, unaccepted tracked deletions, vanished text, veryHidden sheet, or invisible Unicode injection detected"
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-OOXML-005",
        "name": "ReviewNotesOrHiddenStructures",
        "shortDescription": {"text": "Comments, speaker notes, hidden sheets/slides, embedded objects, or tracked insertions retained"},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-OOXML-006",
        "name": "MetadataCustomXmlOrIntegrityIssue",
        "shortDescription": {
            "text": "Residual document properties, customXml, broken internal rels, Excel formula errors, or uninspected entries"
        },
        "defaultConfiguration": {"level": "note"},
    },
]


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
    s = re.sub(r"\s+", " ", strip_invisible_for_display(raw)).strip()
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
    return re.sub(r"[`|<>\[\]&]", "_", strip_invisible_for_display(raw))


def build_sarif_log(results: list[dict[str, Any]]) -> dict[str, Any]:
    sarif_results: list[dict[str, Any]] = []
    for r in results:
        uri = _safe_sarif_uri(str(r.get("file", "")))
        sig = r.get("signals") or {}

        def _emit(rule_id: str, level: str, text: str) -> None:
            sarif_results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": strip_invisible_for_display(text)},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                }
            )

        if sig.get("has_macros") or sig.get("has_activex") or sig.get("has_xlm_macros") or sig.get("has_dde_or_external_fields"):
            _emit("SOPHON-OOXML-001", "error", f"Active macros, ActiveX, DDE field, or external web formula detected in {uri}.")
        beacons = sig.get("external_beacon_targets") or []
        if len(beacons) > 0:
            _emit(
                "SOPHON-OOXML-002",
                "error",
                f"External relationship beacon/remote-template target ({redact_beacon_target(str(beacons[0]))}) in {uri}.",
            )
        if sig.get("has_zip_slip") or (sig.get("duplicate_zip_entries_count") or 0) > 0 or sig.get("has_xml_dtd_or_xxe"):
            _emit("SOPHON-OOXML-003", "error", f"Archive/XML security anomaly (Zip-Slip, duplicate ZIP entry, or DTD/XXE) in {uri}.")
        u = sig.get("invisible_unicode_counts") or {}
        if (
            sig.get("canary_found_in_ooxml")
            or (sig.get("tracked_deletions_count") or 0) > 0
            or sig.get("has_hidden_text")
            or (sig.get("very_hidden_sheets_count") or 0) > 0
            or (u.get("unicode_tag") or 0) > 0
            or (u.get("bidi_control") or 0) > 0
        ):
            _emit("SOPHON-OOXML-004", "error", f"High-risk hidden or deleted content leak / invisible Unicode injection detected in {uri}.")
        if (
            (sig.get("tracked_insertions_count") or 0) > 0
            or (sig.get("comments_count") or 0) > 0
            or (sig.get("hidden_sheets_count") or 0) > 0
            or (sig.get("hidden_slides_count") or 0) > 0
            or (sig.get("speaker_notes_slides_count") or 0) > 0
            or len(sig.get("embedded_files") or []) > 0
        ):
            _emit(
                "SOPHON-OOXML-005",
                "warning",
                f"Internal review notes, speaker notes, hidden sheets/slides, tracked insertions, or embedded files retained in {uri}.",
            )
        if (
            len(sig.get("metadata_fields") or {}) > 0
            or sig.get("has_custom_properties")
            or (sig.get("custom_xml_parts_count") or 0) > 0
            or len(sig.get("broken_internal_rels") or []) > 0
            or (sig.get("formula_error_count") or 0) > 0
            or sig.get("is_encrypted")
            or (sig.get("uninspected_entries") or 0) > 0
            or sig.get("is_invalid_or_unreadable")
        ):
            level = (
                "error"
                if sig.get("is_invalid_or_unreadable")
                else (
                    "warning"
                    if (
                        sig.get("is_encrypted")
                        or len(sig.get("broken_internal_rels") or []) > 0
                        or (sig.get("formula_error_count") or 0) > 0
                    )
                    else "note"
                )
            )
            _emit("SOPHON-OOXML-006", level, f"Metadata, customXml, structural integrity, encryption, or coverage issue in {uri}.")

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sophon-ooxml-audit",
                        "informationUri": "https://github.com/Sophon-LLC/sophon-mcp",
                        "rules": SARIF_RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def _collect_ooxml(targets: list[str]) -> list[str]:
    found: list[str] = []
    for t in targets:
        if "\x00" in t:
            print("Cannot access target: embedded NUL character in path", file=sys.stderr)
            sys.exit(2)
        try:
            is_file = os.path.isfile(t)
            is_dir = os.path.isdir(t)
        except (OSError, ValueError) as exc:
            print(f"Cannot access target '{t}': {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
            sys.exit(2)
        if is_file:
            if OOXML_EXT_RE.search(t):
                found.append(t)
            else:
                print(f"Explicit target is not an OOXML file: {t}", file=sys.stderr)
                sys.exit(2)
        elif is_dir:
            _walk_ooxml_dir_no_symlinks(t, found)
        else:
            print(f"Cannot access target '{t}'", file=sys.stderr)
            sys.exit(2)
    return sorted(set(found))


def main(argv: list[str] | None = None) -> int:
    from ._cli_meta import handle_standalone_version_flag
    _ver_rc = handle_standalone_version_flag(list(sys.argv[1:] if argv is None else argv), "sophon-ooxml-audit")
    if _ver_rc is not None:
        return _ver_rc
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="sophon-ooxml-audit",
        add_help=False,
        allow_abbrev=False,
        description="Offline zero-dependency OOXML (.docx/.xlsx/.pptx) security & leak auditor.",
    )
    parser.add_argument("targets", nargs="+", help="OOXML files or directories to audit")
    parser.add_argument("--fail-on", type=str.lower, choices=["high", "medium", "low", "none"], default="high")
    parser.add_argument("--canary", default="", help="Optional redacted string to verify does not remain in XML")
    parser.add_argument("--sarif", dest="sarif_file", default=None, help="Write OASIS SARIF 2.1.0 report to PATH")
    parser.add_argument("--summary-file", dest="summary_file", default=None, help="Append Markdown summary to PATH")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    parser.add_argument("--allow-empty", action="store_true", help="Exit 0 when 0 OOXML files match")

    if raw_argv in (["-h"], ["--help"]):
        print(parser.format_help(), end="")
        return 0
    for tok in raw_argv:
        if tok == "--":
            break
        if tok in ("-h", "--help"):
            print("sophon-ooxml-audit: -h/--help cannot be combined with targets or other options.", file=sys.stderr)
            return 2

    try:
        args = parser.parse_args(raw_argv)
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

    try:
        files = _collect_ooxml(args.targets)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if not files and not args.allow_empty:
        print("sophon-ooxml-audit: 0 OOXML files found.", file=sys.stderr)
        return 2

    threshold = 99 if args.fail_on == "none" else SEVERITY_RANK[args.fail_on]
    results: list[dict[str, Any]] = []
    highest_rank = 0
    failed_count = 0
    had_err = False

    for fpath in files:
        invalid_reason = ""
        rep: dict[str, Any] | None = None
        try:
            st = os.stat(fpath)
            if st.st_size == 0:
                invalid_reason = "0-byte file (not a valid OOXML document)"
            elif st.st_size > MAX_OOXML_BYTES:
                invalid_reason = f"exceeds static audit limit of {MAX_OOXML_BYTES} bytes ({st.st_size} bytes)"
            else:
                with open(fpath, "rb") as fp:
                    rep = audit_ooxml_bytes(fp.read(), canary=args.canary or None)
                if rep["risk_level"] == "invalid":
                    invalid_reason = (rep.get("findings") or ["invalid OOXML package"])[0]
        except OSError as exc:
            invalid_reason = f"read error ({exc.strerror or exc})"

        if invalid_reason or rep is None:
            had_err = True
            print(f"[ERROR] INVALID {fpath}: {invalid_reason}", file=sys.stderr)
            results.append({
                "file": fpath,
                "failed": True,
                "risk_level": "invalid",
                "findings": [invalid_reason],
                "signals": {"is_invalid_or_unreadable": True, "invalid_reason": invalid_reason},
            })
            continue
        rank = SEVERITY_RANK.get(rep["risk_level"], 0)
        highest_rank = max(highest_rank, rank)
        failed = rank >= threshold
        if failed:
            failed_count += 1
        results.append({"file": fpath, "failed": failed, **rep})

    highest_risk = "invalid" if (had_err and highest_rank == 0) else next(k for k, v in SEVERITY_RANK.items() if v == highest_rank)
    payload = {
        "checked_count": len(results),
        "failed_count": failed_count,
        "error_count": sum(1 for r in results if r["risk_level"] == "invalid"),
        "fail_on": args.fail_on,
        "highest_risk": highest_risk,
        "results": results,
    }

    if args.summary_file:
        lines = [
            "### Sophon OOXML Security & Outbound Leak Audit",
            "",
            f"- **OOXML files audited:** {len(results)}",
            f"- **Highest risk level:** `{highest_risk}` (gate: `{args.fail_on}`)",
            f"- **Files exceeding gate:** {failed_count}",
            "",
        ]
        if results:
            lines.append("| File | Format | Risk | Findings |")
            lines.append("| :--- | :---: | :---: | :--- |")
            for r in results:
                safe_file = _escape_markdown_code(_display_rel_path(str(r["file"])))
                findings_list = r.get("findings") or []
                summary = _escape_markdown_cell(findings_list[0]) if findings_list else "No static issues detected"
                lines.append(
                    f"| `{safe_file}` | `{_escape_markdown_code(r.get('format') or 'unknown')}` | `{_escape_markdown_code(r['risk_level'])}` | {summary} |"
                )
            lines.append("")
        try:
            with open(args.summary_file, "a", encoding="utf-8") as sf:
                sf.write("\n".join(lines) + "\n")
        except (OSError, ValueError) as exc:
            print(f"Failed to write --summary-file '{args.summary_file}': {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
            return 2

    if args.sarif_file:
        try:
            with open(args.sarif_file, "w", encoding="utf-8") as fp:
                fp.write(json.dumps(build_sarif_log(results), indent=2) + "\n")
        except (OSError, ValueError) as exc:
            print(f"Failed to write --sarif '{args.sarif_file}': {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
            return 2

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        out_lines = [
            f"checked-count={len(results)}",
            f"failed-count={failed_count}",
            f"highest-risk={highest_risk}",
        ]
        if args.sarif_file:
            out_lines.append(f"sarif-file={args.sarif_file}")
        try:
            with open(gh_out, "a", encoding="utf-8") as go:
                go.write("\n".join(out_lines) + "\n")
        except (OSError, ValueError) as exc:
            print(f"Failed to write GITHUB_OUTPUT '{gh_out}': {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(payload, indent=2))
    elif not results:
        print("sophon-ooxml-audit: 0 OOXML files found (--allow-empty).")
    else:
        for r in results:
            icon = "ERR " if r["risk_level"] == "invalid" else ("FAIL" if r["failed"] else "OK  ")
            print(f"[{icon}] {r['risk_level'].upper():<6} {r['file']} ({len(r['findings'])} finding(s))")
            for finding in r["findings"]:
                print(f"       - {finding}")
    if had_err:
        return 2
    return 1 if failed_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
