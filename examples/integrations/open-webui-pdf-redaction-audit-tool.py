"""
title: Sophon Offline PDF Redaction & Metadata Auditor
author: Sophon LLC
author_url: https://github.com/Sophon-LLC/sophon-mcp
version: 1.14.5
license: MIT
description: Zero-dependency offline O(N) PDF static auditor (Python stdlib). Detects fake black-box overlay redactions (with ISO 32000-1 /ToUnicode CMap, PDF 1.5+ /ObjStm, /Encoding + /Differences, consecutive-Tj coalescing, and CTM-aware graphics fill colors), residual /Info and XMP metadata, unflattened annotations, /OCProperties, /CropBox+/MediaBox, and multiple %%EOF incremental updates before sharing or RAG ingestion.
"""

from __future__ import annotations

import base64
import json

# --- Embedded ISO 32000-1 /ToUnicode CMap & /Encoding Engine (1:1 with sophon_pdf_audit.pdf_cmap) ---
import re
from typing import Any, Optional

MAX_INDEXED_OBJS = 8192
MAX_OBJ_BODY_CHARS = 65536
MAX_OBJSTM_ENTRIES = 2048
MAX_CMAP_BYTES = 512 * 1024
MAX_CMAPS_PER_PDF = 128
MAX_CMAP_MAPPINGS = 16384
MAX_BFRANGE_SPAN = 4096
MAX_REF_DEPTH = 8
MAX_PARENT_HOPS = 16
MAX_DECODED_CHARS = 16384

BASE14_PASSTHROUGH_FONT: dict[str, Any] = {
    "to_unicode": None,
    "encoding": None,
    "subtype": "",
    "is_identity": False,
    "is_passthrough": True,
}

_PDF_WS = frozenset(" \t\r\n\f\x00")
_PDF_DELIM = frozenset(" \t\r\n\f\x00()<>[]{}/%")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

_RE_NAME_HEX = re.compile(r"#([0-9A-Fa-f]{2})")
_RE_INDIRECT_REF = re.compile(r"^\s*(\d+)\s+(\d+)\s+R\s*$")
_RE_BINARY_SKIP_TYPES = re.compile(r"/Type[ \t\r\n\f\x00]{0,16}/(?:ObjStm|Metadata|XRef)(?![A-Za-z0-9_])")
_RE_BINARY_SKIP_SUBTYPES = re.compile(r"/Subtype[ \t\r\n\f\x00]{0,16}/(?:Form|XML)(?![A-Za-z0-9_])")
_RE_BINARY_ASSET_SUBTYPES = re.compile(
    r"/Subtype[ \t\r\n\f\x00]{0,16}/(?:Image|Type1C|CIDFontType0C|OpenType)(?![A-Za-z0-9_])"
)
_RE_LENGTH1_KEY = re.compile(r"/Length1(?=[ \t\r\n\f\x00]|$)")
_RE_HEX_ONLY = re.compile(r"^[0-9A-Fa-f]+$")
_RE_U_GLYPH = re.compile(r"^u([0-9A-Fa-f]{4,6})$")
_RE_CTRL_STRIP = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def decode_pdf_name_token(raw: str) -> str:
    if not raw or "#" not in raw:
        return raw

    def _repl(m: re.Match[str]) -> str:
        hh = m.group(1)
        code = int(hh, 16)
        if 0x21 <= code <= 0x7E:
            ch = chr(code)
            if ch not in _PDF_DELIM and ch != "#":
                return ch
        return f"#{hh.upper()}"

    return _RE_NAME_HEX.sub(_repl, raw)


def _skip_ws_and_comments(s: str, pos: int, end: int) -> int:
    i = pos
    while i < end:
        ch = s[i]
        if ch in _PDF_WS:
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < end and s[i] not in ("\n", "\r"):
                i += 1
            continue
        break
    return i


def _skip_literal_str(s: str, start: int, end: int, resync_state: Optional[dict[str, int]] = None) -> int:
    i = start + 1
    depth = 1
    cap = min(end, start + 65536)
    while i < cap and depth > 0:
        ch = s[i]
        if ch == "\\" and i + 1 < cap:
            i += 2
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        i += 1
    if depth == 0:
        return i
    if resync_state is not None and resync_state["count"] < 8:
        resync_state["count"] += 1
        return start + 1
    return cap


def _skip_hex_str(s: str, start: int, end: int, resync_state: Optional[dict[str, int]] = None) -> int:
    j = start + 1
    cap = min(end, start + 65536)
    while j < cap:
        ch = s[j]
        if ch in _HEX_CHARS or ch in _PDF_WS:
            j += 1
        else:
            break
    if j < cap and s[j] == ">":
        return j + 1
    if j - start > 32:
        if resync_state is not None and resync_state["count"] < 8:
            resync_state["count"] += 1
            return start + 1
        return j
    return start + 1


def _skip_balanced(s: str, start: int, end: int, resync_state: Optional[dict[str, int]] = None) -> int:
    if start >= end:
        return start
    ch = s[start]
    if ch == "<" and start + 1 < end and s[start + 1] == "<":
        i = start + 2
        depth = 1
        while i < end and depth > 0:
            c = s[i]
            if c == "%":
                i += 1
                while i < end and s[i] not in ("\n", "\r"):
                    i += 1
            elif c == "(":
                i = _skip_literal_str(s, i, end, resync_state)
            elif c == "<" and i + 1 < end and s[i + 1] == "<":
                depth += 1
                i += 2
            elif c == ">" and i + 1 < end and s[i + 1] == ">":
                depth -= 1
                i += 2
            elif c == "<":
                i = _skip_hex_str(s, i, end, resync_state)
            else:
                i += 1
        return i
    if ch == "[":
        i = start + 1
        depth = 1
        while i < end and depth > 0:
            c = s[i]
            if c == "%":
                i += 1
                while i < end and s[i] not in ("\n", "\r"):
                    i += 1
            elif c == "(":
                i = _skip_literal_str(s, i, end, resync_state)
            elif c == "<" and i + 1 < end and s[i + 1] == "<":
                i = _skip_balanced(s, i, end, resync_state)
            elif c == "<":
                i = _skip_hex_str(s, i, end, resync_state)
            elif c == "[":
                depth += 1
                i += 1
            elif c == "]":
                depth -= 1
                i += 1
            else:
                i += 1
        return i
    if ch == "(":
        return _skip_literal_str(s, start, end, resync_state)
    if ch == "<":
        return _skip_hex_str(s, start, end, resync_state)
    if ch == "/":
        i = start + 1
        while i < end and s[i] not in _PDF_DELIM:
            i += 1
        return i
    i = start
    while i < end and s[i] not in _PDF_DELIM:
        i += 1
    return i if i > start else start + 1


def parse_pdf_dict_entries(dict_str: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    if not dict_str:
        return entries
    open_idx = dict_str.find("<<")
    if open_idx == -1:
        return entries
    end = _skip_balanced(dict_str, open_idx, len(dict_str))
    inner_end = end - 2 if (end >= open_idx + 4 and dict_str[end - 2 : end] == ">>") else end
    i = open_idx + 2
    while i < inner_end:
        i = _skip_ws_and_comments(dict_str, i, inner_end)
        if i >= inner_end:
            break
        if dict_str[i] != "/":
            i = _skip_balanced(dict_str, i, inner_end)
            continue
        key_start = i + 1
        i += 1
        while i < inner_end and dict_str[i] not in _PDF_DELIM:
            i += 1
        key = decode_pdf_name_token(dict_str[key_start:i])
        i = _skip_ws_and_comments(dict_str, i, inner_end)
        if i >= inner_end:
            break

        val_start = i
        ch = dict_str[i]
        if ch == "<" and i + 1 < inner_end and dict_str[i + 1] == "<":
            i = _skip_balanced(dict_str, i, inner_end)
            entries[key] = dict_str[val_start:i]
        elif ch in ("[", "(", "<"):
            i = _skip_balanced(dict_str, i, inner_end)
            entries[key] = dict_str[val_start:i]
        elif ch == "/":
            i = _skip_balanced(dict_str, i, inner_end)
            entries[key] = "/" + decode_pdf_name_token(dict_str[val_start + 1 : i])
        else:
            t1_end = _skip_balanced(dict_str, i, inner_end)
            t1 = dict_str[val_start:t1_end]
            next_pos = t1_end
            if t1 and t1.isascii() and t1.isdigit():
                p2 = _skip_ws_and_comments(dict_str, t1_end, inner_end)
                t2_end = _skip_balanced(dict_str, p2, inner_end)
                t2 = dict_str[p2:t2_end]
                if t2 and t2.isascii() and t2.isdigit():
                    p3 = _skip_ws_and_comments(dict_str, t2_end, inner_end)
                    t3_end = _skip_balanced(dict_str, p3, inner_end)
                    t3 = dict_str[p3:t3_end]
                    if t3 == "R":
                        entries[key] = f"{t1} {t2} R"
                        i = t3_end
                        continue
            entries[key] = t1
            i = next_pos
    return entries


def _parse_indirect_ref(val: Optional[str]) -> Optional[str]:
    if not val:
        return None
    m = _RE_INDIRECT_REF.match(val)
    return f"{m.group(1)} {m.group(2)}" if m else None


def _extract_indirect_refs_from_str(s: Optional[str]) -> list[str]:
    refs: list[str] = []
    if not s:
        return refs
    n = len(s)
    resync = {"count": 0}
    i = 0
    prev2 = ""
    prev1 = ""
    while i < n and len(refs) < 256:
        ch = s[i]
        if ch in _PDF_WS:
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < n and s[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "(":
            i = _skip_literal_str(s, i, n, resync)
            prev2 = ""
            prev1 = ""
            continue
        if ch == "<" and i + 1 < n and s[i + 1] == "<":
            i += 2
            prev2 = ""
            prev1 = ""
            continue
        if ch == ">" and i + 1 < n and s[i + 1] == ">":
            i += 2
            prev2 = ""
            prev1 = ""
            continue
        if ch == "<":
            i = _skip_hex_str(s, i, n, resync)
            prev2 = ""
            prev1 = ""
            continue
        if ch in _PDF_DELIM:
            i += 1
            prev2 = ""
            prev1 = ""
            continue
        start = i
        while i < n and s[i] not in _PDF_DELIM:
            i += 1
        tok = s[start:i]
        if tok == "R" and prev2.isascii() and prev2.isdigit() and prev1.isascii() and prev1.isdigit():
            refs.append(f"{prev2} {prev1}")
            prev2 = ""
            prev1 = ""
        else:
            prev2 = prev1
            prev1 = tok
    return refs


def _decode_cmap_dest_hex(hex_str: str) -> str:
    clean = "".join(c for c in hex_str if c in _HEX_CHARS)
    if not clean:
        return ""
    if len(clean) == 2:
        code = int(clean, 16)
        return "" if code == 0 else chr(code)
    padded = clean + "0" if len(clean) % 2 == 1 else clean
    try:
        raw = bytes.fromhex(padded)
    except ValueError:
        return ""
    even_end = len(raw) - (len(raw) % 2)
    if even_end == 0:
        return ""
    return raw[:even_end].decode("utf-16-be", errors="replace").replace("\x00", "")


def _increment_dest_hex(hex_str: str, delta: int) -> str:
    clean = "".join(c for c in hex_str if c in _HEX_CHARS)
    if not clean:
        return ""
    if len(clean) == 2:
        v = int(clean, 16) + delta
        if v <= 0 or v > 0xFFFF:
            return ""
        return chr(v)
    padded = clean + "0" if len(clean) % 2 == 1 else clean
    try:
        raw = bytearray(bytes.fromhex(padded))
    except ValueError:
        return ""
    even_end = len(raw) - (len(raw) % 2)
    if even_end < 2:
        return ""
    last_u16 = (raw[even_end - 2] << 8) | raw[even_end - 1]
    next_u16 = last_u16 + delta
    if next_u16 > 0xFFFF:
        return ""
    raw[even_end - 2] = (next_u16 >> 8) & 0xFF
    raw[even_end - 1] = next_u16 & 0xFF
    return bytes(raw[:even_end]).decode("utf-16-be", errors="replace").replace("\x00", "")


def parse_to_unicode_cmap(cmap_text: str) -> Optional[dict[str, Any]]:
    if not cmap_text:
        return None
    src = cmap_text[:MAX_CMAP_BYTES] if len(cmap_text) > MAX_CMAP_BYTES else cmap_text
    if "bfchar" not in src and "bfrange" not in src and "codespacerange" not in src:
        return None

    tokens: list[tuple[str, str]] = []
    n = len(src)
    i = 0
    while i < n and len(tokens) < 131072:
        ch = src[i]
        if ch in _PDF_WS:
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < n and src[i] not in ("\n", "\r"):
                i += 1
            continue
        if (ch == "<" and i + 1 < n and src[i + 1] == "<") or (ch == ">" and i + 1 < n and src[i + 1] == ">"):
            i += 2
            continue
        if ch == "<":
            j = i + 1
            hex_chars: list[str] = []
            while j < n and src[j] != ">" and len(hex_chars) < 128:
                if src[j] in _HEX_CHARS:
                    hex_chars.append(src[j])
                elif src[j] not in _PDF_WS:
                    break
                j += 1
            if j < n and src[j] == ">":
                tokens.append(("hex", "".join(hex_chars)))
                i = j + 1
            else:
                i += 1
            continue
        if ch in ("[", "]"):
            tokens.append((ch, ch))
            i += 1
            continue
        if ch == "(":
            i = _skip_literal_str(src, i, n)
            continue
        start = i
        while i < n and src[i] not in _PDF_DELIM:
            i += 1
        if i > start:
            tokens.append(("kw", src[start:i]))
        else:
            i += 1

    codespaces: list[tuple[int, int, int]] = []
    map_by_len: dict[int, dict[int, str]] = {}
    total_mappings = 0

    def set_map(byte_len: int, code: int, uni: str) -> None:
        nonlocal total_mappings
        if not uni or total_mappings >= MAX_CMAP_MAPPINGS:
            return
        bucket = map_by_len.get(byte_len)
        if bucket is None:
            bucket = {}
            map_by_len[byte_len] = bucket
        if code not in bucket:
            total_mappings += 1
        bucket[code] = uni

    idx = 0
    tlen = len(tokens)
    while idx < tlen:
        t_kind, t_val = tokens[idx]
        if t_kind == "kw" and t_val == "begincodespacerange":
            idx += 1
            while idx + 1 < tlen:
                if tokens[idx] == ("kw", "endcodespacerange"):
                    idx += 1
                    break
                if tokens[idx][0] == "hex" and tokens[idx + 1][0] == "hex":
                    lo_hex, hi_hex = tokens[idx][1], tokens[idx + 1][1]
                    byte_len = max(1, min(4, (max(len(lo_hex), len(hi_hex)) + 1) // 2))
                    if len(lo_hex) <= 8 and len(hi_hex) <= 8:
                        low = int(lo_hex or "0", 16)
                        high = int(hi_hex or "0", 16)
                        if low <= high and len(codespaces) < 64:
                            codespaces.append((byte_len, low, high))
                    idx += 2
                else:
                    idx += 1
            continue

        if t_kind == "kw" and t_val == "beginbfchar":
            idx += 1
            while idx + 1 < tlen:
                if tokens[idx] == ("kw", "endbfchar"):
                    idx += 1
                    break
                if tokens[idx][0] == "hex" and tokens[idx + 1][0] == "hex":
                    src_hex, dst_hex = tokens[idx][1], tokens[idx + 1][1]
                    if 0 < len(src_hex) <= 8:
                        byte_len = max(1, min(4, (len(src_hex) + 1) // 2))
                        code = int(src_hex, 16)
                        uni = _decode_cmap_dest_hex(dst_hex)
                        if uni:
                            set_map(byte_len, code, uni)
                    idx += 2
                else:
                    idx += 1
            continue

        if t_kind == "kw" and t_val == "beginbfrange":
            idx += 1
            while idx + 2 < tlen:
                if tokens[idx] == ("kw", "endbfrange"):
                    idx += 1
                    break
                if tokens[idx][0] == "hex" and tokens[idx + 1][0] == "hex":
                    s_hex, e_hex = tokens[idx][1], tokens[idx + 1][1]
                    byte_len = max(1, min(4, (max(len(s_hex), len(e_hex)) + 1) // 2))
                    s_code = int(s_hex, 16) if 0 < len(s_hex) <= 8 else -1
                    e_code = int(e_hex, 16) if 0 < len(e_hex) <= 8 else -1
                    idx += 2
                    if idx < tlen and tokens[idx][0] == "hex":
                        dst_hex = tokens[idx][1]
                        idx += 1
                        if s_code >= 0 and e_code >= s_code:
                            span = min(e_code - s_code + 1, MAX_BFRANGE_SPAN)
                            for k in range(span):
                                if total_mappings >= MAX_CMAP_MAPPINGS:
                                    break
                                uni = _increment_dest_hex(dst_hex, k)
                                if uni:
                                    set_map(byte_len, s_code + k, uni)
                    elif idx < tlen and tokens[idx][0] == "[":
                        idx += 1
                        k = 0
                        while idx < tlen and tokens[idx][0] != "]":
                            if tokens[idx][0] == "hex" and s_code >= 0 and e_code >= s_code and k < MAX_BFRANGE_SPAN:
                                if s_code + k <= e_code:
                                    uni = _decode_cmap_dest_hex(tokens[idx][1])
                                    if uni:
                                        set_map(byte_len, s_code + k, uni)
                                k += 1
                            idx += 1
                        if idx < tlen and tokens[idx][0] == "]":
                            idx += 1
                else:
                    idx += 1
            continue

        idx += 1

    if total_mappings == 0:
        return None

    lengths = sorted({cs[0] for cs in codespaces} | set(map_by_len.keys()))
    return {
        "codespaces": codespaces,
        "map_by_len": map_by_len,
        "lengths": lengths,
        "total_mappings": total_mappings,
    }


def decode_cmap_bytes(
    raw_bytes: bytes,
    cmap: dict[str, Any],
    fallback_encoding: Optional[list[str]] = None,
    allow_ascii_single_byte_fallback: bool = False,
) -> tuple[str, int, int, int]:
    if not raw_bytes or not cmap:
        return "", 0, 0, 0
    codespaces = cmap["codespaces"]
    map_by_len = cmap["map_by_len"]
    lengths = cmap["lengths"]
    has_cs = bool(codespaces)
    out: list[str] = []
    char_len = 0
    i = 0
    matched = 0
    fallback_count = 0
    total = 0
    n = len(raw_bytes)

    def _append_out(s: str) -> None:
        nonlocal char_len
        if not s or char_len >= MAX_DECODED_CHARS:
            return
        rem = MAX_DECODED_CHARS - char_len
        piece = s if len(s) <= rem else s[:rem]
        out.append(piece)
        char_len += len(piece)

    while i < n and char_len < MAX_DECODED_CHARS:
        consumed = 0
        for blen in lengths:
            if allow_ascii_single_byte_fallback and blen > 1:
                continue
            if i + blen > n:
                continue
            code = 0
            for b in range(blen):
                code = (code << 8) | raw_bytes[i + b]
            bucket = map_by_len.get(blen)
            if bucket is not None and code in bucket:
                _append_out(bucket[code])
                matched += 1
                total += 1
                consumed = blen
                break
            if has_cs:
                in_space = any(cs_len == blen and lo <= code <= hi for cs_len, lo, hi in codespaces)
                if in_space:
                    total += 1
                    consumed = blen
                    if blen == 1:
                        if fallback_encoding is not None and fallback_encoding[code]:
                            _append_out(fallback_encoding[code])
                            fallback_count += 1
                        elif allow_ascii_single_byte_fallback and ((0x20 <= code <= 0x7E) or code in (0x09, 0x0A)):
                            _append_out(chr(code))
                            fallback_count += 1
                    break
        if consumed > 0:
            i += consumed
        else:
            b0 = raw_bytes[i]
            if fallback_encoding is not None and fallback_encoding[b0]:
                _append_out(fallback_encoding[b0])
                fallback_count += 1
            elif allow_ascii_single_byte_fallback and ((0x20 <= b0 <= 0x7E) or b0 in (0x09, 0x0A)):
                _append_out(chr(b0))
                fallback_count += 1
            total += 1
            i += 1
    return "".join(out), matched, fallback_count, total


_WIN_ANSI_80_9F = (
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
)

_PDF_DOC_80_9F = (
    0x2022, 0x2020, 0x2021, 0x2026, 0x2014, 0x2013, 0x0192, 0x2044,
    0x2039, 0x203A, 0x2212, 0x2030, 0x201E, 0x201C, 0x201D, 0x2018,
    0x2019, 0x201A, 0x2122, 0xFB01, 0xFB02, 0x0141, 0x0152, 0x0160,
    0x0178, 0x017D, 0x0131, 0x0142, 0x0153, 0x0161, 0x017E, 0x0000,
)

_MAC_ROMAN_80_FF = (
    0x00C4, 0x00C5, 0x00C7, 0x00C9, 0x00D1, 0x00D6, 0x00DC, 0x00E1,
    0x00E0, 0x00E2, 0x00E4, 0x00E3, 0x00E5, 0x00E7, 0x00E9, 0x00E8,
    0x00EA, 0x00EB, 0x00ED, 0x00EC, 0x00EE, 0x00EF, 0x00F1, 0x00F3,
    0x00F2, 0x00F4, 0x00F6, 0x00F5, 0x00FA, 0x00F9, 0x00FB, 0x00FC,
    0x2020, 0x00B0, 0x00A2, 0x00A3, 0x00A7, 0x2022, 0x00B6, 0x00DF,
    0x00AE, 0x00A9, 0x2122, 0x00B4, 0x00A8, 0x2260, 0x00C6, 0x00D8,
    0x221E, 0x00B1, 0x2264, 0x2265, 0x00A5, 0x00B5, 0x2202, 0x2211,
    0x220F, 0x03C0, 0x222B, 0x00AA, 0x00BA, 0x03A9, 0x00E6, 0x00F8,
    0x00BF, 0x00A1, 0x00AC, 0x221A, 0x0192, 0x2248, 0x2206, 0x00AB,
    0x00BB, 0x2026, 0x00A0, 0x00C0, 0x00C3, 0x00D5, 0x0152, 0x0153,
    0x2013, 0x2014, 0x201C, 0x201D, 0x2018, 0x2019, 0x00F7, 0x25CA,
    0x00FF, 0x0178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02,
    0x2021, 0x00B7, 0x201A, 0x201E, 0x2030, 0x00C2, 0x00CA, 0x00C1,
    0x00CB, 0x00C8, 0x00CD, 0x00CE, 0x00CF, 0x00CC, 0x00D3, 0x00D4,
    0xF8FF, 0x00D2, 0x00DA, 0x00DB, 0x00D9, 0x0131, 0x02C6, 0x02DC,
    0x00AF, 0x02D8, 0x02D9, 0x02DA, 0x00B8, 0x02DD, 0x02DB, 0x02C7,
)

_AGL_GLYPHS = {
    "space": " ", "exclam": "!", "quotedbl": '"', "numbersign": "#", "dollar": "$",
    "percent": "%", "ampersand": "&", "quotesingle": "'", "parenleft": "(", "parenright": ")",
    "asterisk": "*", "plus": "+", "comma": ",", "hyphen": "-", "minus": "-", "period": ".",
    "slash": "/", "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
    "six": "6", "seven": "7", "eight": "8", "nine": "9", "colon": ":", "semicolon": ";",
    "less": "<", "equal": "=", "greater": ">", "question": "?", "at": "@",
    "bracketleft": "[", "backslash": "\\", "bracketright": "]", "asciicircum": "^",
    "underscore": "_", "grave": "`", "braceleft": "{", "bar": "|", "braceright": "}",
    "asciitilde": "~", "Euro": "\u20ac", "sterling": "\u00a3", "yen": "\u00a5", "cent": "\u00a2",
    "section": "\u00a7", "paragraph": "\u00b6", "copyright": "\u00a9", "registered": "\u00ae",
    "trademark": "\u2122", "degree": "\u00b0", "plusminus": "\u00b1", "multiply": "\u00d7",
    "divide": "\u00f7", "endash": "\u2013", "emdash": "\u2014", "bullet": "\u2022",
    "ellipsis": "\u2026", "quoteleft": "\u2018", "quoteright": "\u2019",
    "quotedblleft": "\u201c", "quotedblright": "\u201d", "quotesinglbase": "\u201a",
    "quotedblbase": "\u201e", "guilsinglleft": "\u2039", "guilsinglright": "\u203a",
    "guillemotleft": "\u00ab", "guillemotright": "\u00bb", "dagger": "\u2020",
    "daggerdbl": "\u2021", "perthousand": "\u2030", "fi": "fi", "fl": "fl", "ff": "ff",
    "ffi": "ffi", "ffl": "ffl", "nbspace": " ", "nonbreakingspace": " ",
}


def _build_base_encoding_table(base_name: str) -> list[str]:
    table = [chr(b) if (0x20 <= b <= 0x7E or b in (0x09, 0x0A)) else "" for b in range(256)]
    if base_name == "/WinAnsiEncoding":
        for b in range(0x80, 0xA0):
            cp = _WIN_ANSI_80_9F[b - 0x80]
            if cp >= 0x20 and not (0x80 <= cp <= 0x9F):
                table[b] = chr(cp)
        for b in range(0xA0, 0x100):
            table[b] = chr(b)
    elif base_name == "/PDFDocEncoding":
        for b in range(0x80, 0xA0):
            cp = _PDF_DOC_80_9F[b - 0x80]
            if cp >= 0x20:
                table[b] = chr(cp)
        for b in range(0xA1, 0x100):
            table[b] = chr(b)
        table[0xA0] = "\u20ac"
    elif base_name == "/MacRomanEncoding":
        for b in range(0x80, 0x100):
            table[b] = chr(_MAC_ROMAN_80_FF[b - 0x80])
    return table


def _glyph_name_to_unicode(glyph_name: str) -> str:
    if not glyph_name:
        return ""
    name = glyph_name[1:] if glyph_name.startswith("/") else glyph_name
    if not name or name == ".notdef":
        return ""
    if len(name) == 1:
        return name
    if name in _AGL_GLYPHS:
        return _AGL_GLYPHS[name]
    if name.startswith("uni") and len(name) >= 7 and (len(name) - 3) % 4 == 0 and _RE_HEX_ONLY.match(name[3:]):
        units = [int(name[k : k + 4], 16) for k in range(3, len(name), 4)]
        chars: list[str] = []
        idx = 0
        while idx < len(units):
            u = units[idx]
            if 0xD800 <= u <= 0xDBFF:
                if idx + 1 < len(units) and 0xDC00 <= units[idx + 1] <= 0xDFFF:
                    cp = 0x10000 + (((u - 0xD800) << 10) | (units[idx + 1] - 0xDC00))
                    chars.append(chr(cp))
                    idx += 2
                    continue
                idx += 1
            elif 0xDC00 <= u <= 0xDFFF:
                idx += 1
            else:
                if u >= 0x20:
                    chars.append(chr(u))
                idx += 1
        return "".join(chars)
    um = _RE_U_GLYPH.match(name)
    if um:
        cp = int(um.group(1), 16)
        if 0x20 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
            return chr(cp)
    return ""


def _parse_encoding_spec(enc_val: Optional[str], resolve_obj) -> Optional[list[str]]:
    if not enc_val:
        return None
    if enc_val in ("/WinAnsiEncoding", "/MacRomanEncoding", "/PDFDocEncoding", "/StandardEncoding"):
        return _build_base_encoding_table(enc_val)
    if enc_val in ("/Identity-H", "/Identity-V"):
        return None
    dict_str = enc_val if enc_val.startswith("<<") else resolve_obj(enc_val)
    if not dict_str or "<<" not in dict_str:
        return None
    d = parse_pdf_dict_entries(dict_str)
    base_name = d.get("BaseEncoding") or "/WinAnsiEncoding"
    diff_str = d.get("Differences")
    if not diff_str and "BaseEncoding" not in d:
        return None
    table = _build_base_encoding_table(base_name)
    if diff_str and diff_str.startswith("["):
        inner = diff_str[1:-1] if diff_str.endswith("]") else diff_str[1:]
        i = 0
        n = len(inner)
        code = 0
        count = 0
        while i < n and count < 512:
            i = _skip_ws_and_comments(inner, i, n)
            if i >= n:
                break
            if inner[i] == "/":
                s = i + 1
                i += 1
                while i < n and inner[i] not in _PDF_DELIM:
                    i += 1
                g_name = decode_pdf_name_token(inner[s:i])
                if 0 <= code <= 255:
                    uni = _glyph_name_to_unicode(g_name)
                    if uni:
                        table[code] = uni
                code += 1
                count += 1
            else:
                s = i
                while i < n and inner[i] not in _PDF_DELIM:
                    i += 1
                tok = inner[s:i]
                if tok and tok.isascii() and tok.isdigit():
                    code = int(tok)
                elif i == s:
                    i += 1
    return table


def index_pdf_objects(
    non_stream_latin1: str,
    stream_entries: list[dict[str, Any]],
    cap_state: Optional[dict[str, bool]] = None,
) -> dict[str, str]:
    if cap_state is None:
        cap_state = {"hit_cap": False}
    obj_map: dict[str, str] = {}
    resync_state = {"count": 0}
    n = len(non_stream_latin1)
    i = 0
    while i < n:
        ch = non_stream_latin1[i]
        if ch in _PDF_WS:
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < n and non_stream_latin1[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "(":
            i = _skip_literal_str(non_stream_latin1, i, n, resync_state)
            continue
        if ch == "<" and i + 1 < n and non_stream_latin1[i + 1] == "<":
            i = _skip_balanced(non_stream_latin1, i, n, resync_state)
            continue
        if ch == "<":
            i = _skip_hex_str(non_stream_latin1, i, n, resync_state)
            continue
        if "0" <= ch <= "9":
            n_start = i
            while i < n and "0" <= non_stream_latin1[i] <= "9":
                i += 1
            if i < n and (non_stream_latin1[i] in _PDF_WS or non_stream_latin1[i] == "%"):
                obj_num = non_stream_latin1[n_start:i]
                g_start = _skip_ws_and_comments(non_stream_latin1, i, n)
                g_end = g_start
                while g_end < n and "0" <= non_stream_latin1[g_end] <= "9":
                    g_end += 1
                if g_end > g_start and g_end < n and (non_stream_latin1[g_end] in _PDF_WS or non_stream_latin1[g_end] == "%"):
                    gen_num = non_stream_latin1[g_start:g_end]
                    kw_start = _skip_ws_and_comments(non_stream_latin1, g_end, n)
                    if non_stream_latin1.startswith("obj", kw_start) and (
                        kw_start + 3 >= n or non_stream_latin1[kw_start + 3] in _PDF_DELIM
                    ):
                        if len(obj_map) >= MAX_INDEXED_OBJS:
                            cap_state["hit_cap"] = True
                            break
                        body_start = _skip_ws_and_comments(non_stream_latin1, kw_start + 3, n)
                        scan_cap = min(n, body_start + MAX_OBJ_BODY_CHARS)
                        p = body_start
                        body_end = scan_cap
                        found_endobj = False
                        while p < scan_cap:
                            pc = non_stream_latin1[p]
                            if pc == "%":
                                p += 1
                                while p < scan_cap and non_stream_latin1[p] not in ("\n", "\r"):
                                    p += 1
                                continue
                            if pc == "(":
                                p = _skip_literal_str(non_stream_latin1, p, scan_cap, resync_state)
                                continue
                            if pc == "<" and p + 1 < scan_cap and non_stream_latin1[p + 1] == "<":
                                p = _skip_balanced(non_stream_latin1, p, scan_cap, resync_state)
                                continue
                            if pc == "<":
                                p = _skip_hex_str(non_stream_latin1, p, scan_cap, resync_state)
                                continue
                            if (
                                non_stream_latin1.startswith("endobj", p)
                                and (p == body_start or non_stream_latin1[p - 1] in _PDF_DELIM)
                                and (p + 6 >= n or non_stream_latin1[p + 6] in _PDF_DELIM)
                            ):
                                body_end = p
                                found_endobj = True
                                break
                            p += 1
                        if not found_endobj and scan_cap < n:
                            cap_state["hit_cap"] = True
                        obj_map[f"{obj_num} {gen_num}"] = non_stream_latin1[body_start:body_end].strip()
                        i = body_end + 6 if found_endobj else body_end
                        continue
            continue
        i += 1

    # Unpack PDF 1.5+ /Type /ObjStm compressed object streams (dict-parsed, comment-safe & sorted offsets)
    for se in stream_entries or ():
        sdict = se.get("dict")
        content = se.get("content")
        if not sdict or not content:
            continue
        if "ObjStm" not in sdict and "#" not in sdict:
            continue
        d = parse_pdf_dict_entries(sdict)
        if d.get("Type") != "/ObjStm":
            continue
        n_raw, f_raw = d.get("N", ""), d.get("First", "")
        if not (n_raw and n_raw.isascii() and n_raw.isdigit() and f_raw and f_raw.isascii() and f_raw.isdigit()):
            continue
        count = int(n_raw)
        first = int(f_raw)
        if count <= 0 or count > MAX_OBJSTM_ENTRIES or first <= 0 or first > len(content):
            if count > MAX_OBJSTM_ENTRIES:
                cap_state["hit_cap"] = True
            continue
        hdr_nums: list[str] = []
        hi = 0
        while hi < first and len(hdr_nums) < count * 2:
            hi = _skip_ws_and_comments(content, hi, first)
            if hi >= first:
                break
            hs = hi
            while hi < first and "0" <= content[hi] <= "9":
                hi += 1
            if hi > hs:
                hdr_nums.append(content[hs:hi])
            else:
                hi += 1
        pairs: list[tuple[str, int]] = []
        for p in range(0, len(hdr_nums) - 1, 2):
            if len(pairs) >= count:
                break
            pairs.append((hdr_nums[p], int(hdr_nums[p + 1])))
        sorted_offs = sorted({off for _, off in pairs})
        next_off_map: dict[int, int] = {
            off: (first + sorted_offs[oi + 1] if oi + 1 < len(sorted_offs) else len(content))
            for oi, off in enumerate(sorted_offs)
        }
        for o_num, rel_off in pairs:
            if len(obj_map) >= MAX_INDEXED_OBJS:
                cap_state["hit_cap"] = True
                break
            start_off = first + rel_off
            end_off = next_off_map.get(rel_off, len(content))
            if first <= start_off <= end_off <= len(content):
                body = content[start_off : min(end_off, start_off + MAX_OBJ_BODY_CHARS)].strip()
                if body:
                    obj_map[f"{o_num} 0"] = body

    return obj_map


def build_pdf_font_context(
    non_stream_latin1: str,
    stream_entries: list[dict[str, Any]],
    stream_by_obj: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    empty: dict[str, Any] = {
        "has_cmap_fonts": False,
        "cmap_fonts_count": 0,
        "encoded_fonts_count": 0,
        "hit_cap": False,
        "global_fonts": {},
        "stream_fonts_by_obj_key": {},
        "content_stream_obj_keys": set(),
        "obj_map": {},
    }
    if not non_stream_latin1:
        return empty

    cap_state = {"hit_cap": False}
    obj_map = index_pdf_objects(non_stream_latin1, stream_entries, cap_state)

    def resolve_obj(val: Optional[str], depth: int = 0, seen: Optional[set[str]] = None) -> Optional[str]:
        if not val or depth > MAX_REF_DEPTH:
            return None
        ref = _parse_indirect_ref(val)
        if not ref:
            return val
        visited = seen if seen is not None else set()
        if ref in visited:
            return None
        visited.add(ref)
        body = obj_map.get(ref)
        if not body:
            return None
        return resolve_obj(body, depth + 1, visited) if _parse_indirect_ref(body) else body

    font_cache: dict[str, dict[str, Any]] = {}
    parsed_cmaps = 0
    cmap_fonts_count = 0
    encoded_fonts_count = 0

    def parse_font_dict(font_val: str, cache_key: Optional[str] = None) -> dict[str, Any]:
        nonlocal parsed_cmaps, cmap_fonts_count, encoded_fonts_count
        ref = _parse_indirect_ref(font_val)
        key = cache_key or ref
        if key and key in font_cache:
            return font_cache[key]
        body = obj_map.get(ref) if ref else font_val
        if not body or "<<" not in body:
            if key:
                font_cache[key] = BASE14_PASSTHROUGH_FONT
            return BASE14_PASSTHROUGH_FONT
        d = parse_pdf_dict_entries(body)
        to_unicode = None
        tu_val = d.get("ToUnicode")
        if tu_val:
            tu_ref = _parse_indirect_ref(tu_val)
            if tu_ref and stream_by_obj and tu_ref in stream_by_obj:
                if parsed_cmaps >= MAX_CMAPS_PER_PDF:
                    cap_state["hit_cap"] = True
                else:
                    st = stream_by_obj[tu_ref]
                    if st and st.get("content"):
                        to_unicode = parse_to_unicode_cmap(st["content"])
                        if to_unicode is not None:
                            parsed_cmaps += 1
        enc_val = d.get("Encoding")
        encoding = _parse_encoding_spec(enc_val, resolve_obj)
        subtype = d.get("Subtype", "")
        is_identity = enc_val in ("/Identity-H", "/Identity-V") or subtype == "/Type0"
        if to_unicode is None and encoding is None:
            if key:
                font_cache[key] = BASE14_PASSTHROUGH_FONT
            return BASE14_PASSTHROUGH_FONT
        dec = {
            "to_unicode": to_unicode,
            "encoding": encoding,
            "subtype": subtype,
            "is_identity": is_identity,
            "is_passthrough": False,
        }
        if to_unicode is not None:
            cmap_fonts_count += 1
        elif encoding is not None:
            encoded_fonts_count += 1
        if key:
            font_cache[key] = dec
        return dec

    def extract_fonts_from_resources(res_val: str) -> dict[str, dict[str, Any]]:
        fonts: dict[str, dict[str, Any]] = {}
        if not res_val:
            return fonts
        res_body = resolve_obj(res_val)
        if not res_body or "<<" not in res_body:
            return fonts
        res_dict = parse_pdf_dict_entries(res_body)
        font_val = res_dict.get("Font")
        if not font_val:
            return fonts
        font_body = resolve_obj(font_val)
        if not font_body or "<<" not in font_body:
            return fonts
        font_dict = parse_pdf_dict_entries(font_body)
        for f_name, f_ref in font_dict.items():
            fonts["/" + f_name] = parse_font_dict(f_ref)
        return fonts

    def resolve_page_fonts(page_dict: dict[str, str]) -> dict[str, dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        chain: list[dict[str, str]] = []
        cur: Optional[dict[str, str]] = page_dict
        seen_parents: set[str] = set()
        for _ in range(MAX_PARENT_HOPS):
            if not cur:
                break
            chain.append(cur)
            p_ref = _parse_indirect_ref(cur.get("Parent"))
            if not p_ref or p_ref in seen_parents:
                break
            seen_parents.add(p_ref)
            p_body = obj_map.get(p_ref)
            if not p_body or "<<" not in p_body:
                break
            cur = parse_pdf_dict_entries(p_body)
        for node in reversed(chain):
            res_val = node.get("Resources")
            if res_val:
                merged.update(extract_fonts_from_resources(res_val))
        return merged

    global_fonts: dict[str, dict[str, Any]] = {}
    stream_fonts_by_obj_key: dict[str, dict[str, dict[str, Any]]] = {}
    content_stream_obj_keys: set[str] = set()

    for obj_key, body in obj_map.items():
        if not body or "<<" not in body:
            continue
        d = parse_pdf_dict_entries(body)
        t_val = d.get("Type", "")
        st_val = d.get("Subtype", "")
        if t_val == "/Page" or "Contents" in d:
            page_fonts = resolve_page_fonts(d)
            for fk, fv in page_fonts.items():
                if not fv.get("is_passthrough") and fk not in global_fonts:
                    global_fonts[fk] = fv
            contents_val = d.get("Contents")
            if contents_val:
                single_ref = _parse_indirect_ref(contents_val)
                if single_ref:
                    content_stream_obj_keys.add(single_ref)
                    if page_fonts:
                        stream_fonts_by_obj_key[single_ref] = page_fonts
                else:
                    resolved_contents = resolve_obj(contents_val) or contents_val
                    for r in _extract_indirect_refs_from_str(resolved_contents):
                        content_stream_obj_keys.add(r)
                        if page_fonts:
                            stream_fonts_by_obj_key[r] = page_fonts
        elif st_val == "/Form":
            content_stream_obj_keys.add(obj_key)
            res_val = d.get("Resources")
            if res_val:
                form_fonts = extract_fonts_from_resources(res_val)
                if form_fonts:
                    stream_fonts_by_obj_key[obj_key] = form_fonts
                    for fk, fv in form_fonts.items():
                        if not fv.get("is_passthrough") and fk not in global_fonts:
                            global_fonts[fk] = fv
        elif "AP" in d:
            ap_val = resolve_obj(d.get("AP")) or d.get("AP")
            for r in _extract_indirect_refs_from_str(ap_val):
                content_stream_obj_keys.add(r)
                sub = obj_map.get(r)
                if sub and "<<" in sub:
                    for r2 in _extract_indirect_refs_from_str(sub):
                        content_stream_obj_keys.add(r2)
        elif "Font" in d:
            for fk, fv in extract_fonts_from_resources(body).items():
                if not fv.get("is_passthrough") and fk not in global_fonts:
                    global_fonts[fk] = fv

    return {
        "has_cmap_fonts": cmap_fonts_count > 0,
        "cmap_fonts_count": cmap_fonts_count,
        "encoded_fonts_count": encoded_fonts_count,
        "hit_cap": cap_state["hit_cap"],
        "global_fonts": global_fonts,
        "stream_fonts_by_obj_key": stream_fonts_by_obj_key,
        "content_stream_obj_keys": content_stream_obj_keys,
        "obj_map": obj_map,
    }


def _has_bom_or_unicode_tag_bytes(raw: bytes) -> bool:
    n = len(raw)
    if n < 2:
        return False
    if (raw[0] == 0xFE and raw[1] == 0xFF) or (raw[0] == 0xFF and raw[1] == 0xFE):
        return True
    if n >= 3 and raw[:3] == b"\xef\xbb\xbf":
        return True
    for i in range(0, n - 3, 2):
        if raw[i] == 0xDB and raw[i + 1] == 0x40 and raw[i + 2] == 0xDC and raw[i + 3] <= 0x7F:
            return True
    for i in range(0, n - 3):
        if raw[i] == 0xF3 and raw[i + 1] == 0xA0 and raw[i + 2] in (0x80, 0x81) and 0x80 <= raw[i + 3] <= 0xBF:
            return True
    return False


def decode_pdf_bytes_with_font(
    raw: bytes, active_font: Optional[dict[str, Any]], trim_result: bool = True
) -> Optional[str]:
    if not active_font or active_font.get("is_passthrough") or not raw:
        return None
    if _has_bom_or_unicode_tag_bytes(raw):
        return None
    tu = active_font.get("to_unicode")
    if tu is not None:
        allow_ascii_fb = not bool(active_font.get("is_identity"))
        text, matched, fb_cnt, _ = decode_cmap_bytes(raw, tu, active_font.get("encoding"), allow_ascii_fb)
        if matched > 0 or fb_cnt > 0:
            cleaned = _RE_CTRL_STRIP.sub("", text)
            out = cleaned.strip() if trim_result else cleaned
            if out:
                return out
            if any(0x21 <= b <= 0x7E for b in raw):
                return None
            return out
        return None
    enc = active_font.get("encoding")
    if enc is not None:
        parts: list[str] = []
        clen = 0
        for b in raw:
            if clen >= MAX_DECODED_CHARS:
                break
            mapped = enc[b]
            if mapped:
                rem = MAX_DECODED_CHARS - clen
                piece = mapped if len(mapped) <= rem else mapped[:rem]
                parts.append(piece)
                clen += len(piece)
        out = "".join(parts)
        return out.strip() if trim_result else out
    return None


def is_pdf_binary_asset_stream_dict(norm_dict: Optional[str]) -> bool:
    if not norm_dict:
        return False
    if _RE_BINARY_SKIP_TYPES.search(norm_dict):
        return False
    if _RE_BINARY_SKIP_SUBTYPES.search(norm_dict):
        return False
    if _RE_BINARY_ASSET_SUBTYPES.search(norm_dict):
        return True
    if _RE_LENGTH1_KEY.search(norm_dict):
        return True
    return False


def has_pdf_content_operators_linear(content: str) -> bool:
    if not content:
        return False
    n = len(content)
    resync = {"count": 0}
    i = 0
    saw_bt = False
    saw_num_re = False
    prev_tok_was_num = False
    while i < n:
        ch = content[i]
        if ch in _PDF_WS:
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < n and content[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "(":
            i = _skip_literal_str(content, i, n, resync)
            prev_tok_was_num = False
            continue
        if ch == "<" and i + 1 < n and content[i + 1] == "<":
            i += 2
            prev_tok_was_num = False
            continue
        if ch == ">" and i + 1 < n and content[i + 1] == ">":
            i += 2
            prev_tok_was_num = False
            continue
        if ch == "<":
            i = _skip_hex_str(content, i, n, resync)
            prev_tok_was_num = False
            continue
        if ch in _PDF_DELIM:
            i += 1
            prev_tok_was_num = False
            continue
        start = i
        while i < n and content[i] not in _PDF_DELIM:
            i += 1
        tok = content[start:i]
        if tok == "BT":
            saw_bt = True
            prev_tok_was_num = False
        elif saw_bt and tok in ("Tj", "TJ", "'", '"'):
            return True
        elif tok == "re" and prev_tok_was_num:
            saw_num_re = True
            prev_tok_was_num = False
        elif saw_num_re and tok in ("f", "F", "f*", "B", "B*", "b", "b*"):
            return True
        else:
            c0 = ord(tok[0])
            prev_tok_was_num = (48 <= c0 <= 57) or c0 in (43, 45, 46)
    return False


def _has_binary_bytes_in_prefix(content: str) -> bool:
    for ch in content[:4096]:
        c = ord(ch)
        if c < 0x09 or (0x0E <= c <= 0x1F) or c == 0x7F or c >= 0x80:
            return True
    return False


def is_safe_to_skip_binary_stream(entry: Optional[dict[str, Any]], font_ctx: Optional[dict[str, Any]]) -> bool:
    if not entry or not entry.get("is_binary_asset"):
        return False
    obj_key = entry.get("obj_key")
    if not obj_key:
        return False
    if font_ctx is not None:
        cs_keys = font_ctx.get("content_stream_obj_keys")
        if cs_keys and obj_key in cs_keys:
            return False
    content = entry.get("content") or ""
    if not _has_binary_bytes_in_prefix(content):
        return False
    if has_pdf_content_operators_linear(content):
        return False
    return True

# --- Embedded Offline PDF Redaction & Metadata Audit Engine (1:1 with sophon_pdf_audit.core) ---
import hashlib
import ipaddress
import math
import os
import pathlib
import re
import urllib.parse
import zlib
from typing import Any, Optional


INFO_KEYS = ("Author", "Creator", "Producer", "Title", "Subject", "Keywords", "CreationDate", "ModDate")
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", ".next"})
MAX_PDF_BYTES = 5 * 1024 * 1024
MAX_FLATE_STREAMS = 512
MAX_INFLATED_PER_STREAM = 2 * 1024 * 1024
MAX_TOTAL_INFLATED = 16 * 1024 * 1024
MAX_SPANS_TOTAL = 25000
MAX_RECTS_TOTAL = 10000
MAX_GRID_INSERTIONS = 100000
MAX_LARGE_RECTS = 256
MAX_OVERLAP_CHECKS = 200000

SUBTYPE_RE = re.compile(r"/Subtype[ \t\r\n]{0,16}/(Square|Redact|Highlight|Ink)\b")
RECT_FIELD_RE = re.compile(
    r"/Rect[ \t\r\n]{0,16}\[[ \t\r\n]{0,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{0,16}\]"
)
IC_FIELD_RE = re.compile(r"/IC[ \t\r\n]{0,16}\[([ \t\r\n+\-\d.]{0,120})\]")
C_FIELD_RE = re.compile(r"/C[ \t\r\n]{0,16}\[([ \t\r\n+\-\d.]{0,120})\]")
LENGTH_RE = re.compile(r"/Length[ \t\r\n]{1,16}(\d{1,12})\b(?![ \t\r\n]{1,16}\d{1,12}[ \t\r\n]{1,16}R)")
FILTER_KEY_RE = re.compile(r"/Filter\b")
OTHER_FILTER_RE = re.compile(
    r"/(ASCII85Decode|ASCIIHexDecode|LZWDecode|RunLengthDecode|CCITTFaxDecode|JBIG2Decode|DCTDecode|JPXDecode|Crypt)\b"
)
XMP_RE = re.compile(r"<x:xmpmeta\b|/Subtype[ \t\r\n]{0,16}/XML\b", re.I)
NUM_TOKEN_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$")
REDACTED_RE = re.compile(r"^\[?\s*REDACTED\s*\]?$", re.I)
DARK_RESET_CS = frozenset({"/DeviceGray", "/DeviceRGB", "/DeviceCMYK", "/CalGray", "/CalRGB", "/G", "/RGB", "/CMYK"})
LIGHT_GRAY_CS = frozenset({"/DeviceGray", "/CalGray", "/G"})
LIGHT_RGB_CS = frozenset({"/DeviceRGB", "/CalRGB", "/RGB"})
LIGHT_CMYK_CS = frozenset({"/DeviceCMYK", "/CMYK"})
_RE_INDIRECT_REF_EXACT = re.compile(r"^(\d+)\s+(\d+)\s+R$")
_RE_INDIRECT_REF_ANY = re.compile(r"(\d+)\s+(\d+)\s+R\b")
_RE_EXTGS_CA = re.compile(r"/ca(?=[ \t\r\n\f\x00()<>[\]{}/%]|$)")
_RE_EXTGS_BM = re.compile(r"/BM(?=[ \t\r\n\f\x00()<>[\]{}/%]|$)")
_RE_EXTGS_SMASK = re.compile(r"/SMask(?=[ \t\r\n\f\x00()<>[\]{}/%]|$)")

_PDF_WS = frozenset(" \t\r\n\f\x00")
_PDF_DELIM = _PDF_WS | frozenset("()<>[]{}/%")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


_RE_PDF_NAME_HEX = re.compile(r"#([0-9A-Fa-f]{2})")
_RE_FILTER_KEY_TOK = re.compile(r"/Filter(?=[ \t\r\n\f\x00[/(<]|$)")


def _normalize_pdf_dict_names(text: str) -> str:
    """ISO 32000-1 §7.3.5: Decode #XX hex escapes inside PDF /Name tokens without introducing syntax delimiters."""
    if not text or "#" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    hit_unclosed_paren = False
    while i < n:
        ch = text[i]
        if ch == "%":
            start = i
            i += 1
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            out.append(text[start:i])
            continue
        if ch == "(" and not hit_unclosed_paren:
            start = i
            j = i + 1
            depth = 1
            while j < n and depth > 0:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth == 0:
                out.append(text[start:j])
                i = j
                continue
            hit_unclosed_paren = True
        if ch == "<" and not (i + 1 < n and text[i + 1] == "<"):
            start = i
            nxt = _skip_hex_string_if_valid(text, i, n)
            out.append(text[start:nxt])
            i = nxt
            continue
        if ch == "/":
            start = i
            i += 1
            while i < n and text[i] not in _PDF_DELIM:
                i += 1
            raw_name = text[start:i]
            if "#" in raw_name:
                def _dec_hex(m: re.Match[str]) -> str:
                    code = int(m.group(1), 16)
                    if 0x21 <= code <= 0x7E:
                        dec = chr(code)
                        if dec not in _PDF_DELIM and dec != "#":
                            return dec
                    return m.group(0)
                out.append(_RE_PDF_NAME_HEX.sub(_dec_hex, raw_name))
            else:
                out.append(raw_name)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_pdf_dict_literals_for_keys(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "%":
            i += 1
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            out.append(" ")
            continue
        if ch == "(":
            depth = 1
            i += 1
            while i < n and depth > 0:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == "(":
                    depth += 1
                elif text[i] == ")":
                    depth -= 1
                i += 1
            out.append(" ")
            continue
        if ch == "<":
            if i + 1 < n and text[i + 1] == "<":
                out.append("<<")
                i += 2
                continue
            nxt = _skip_hex_string_if_valid(text, i, n)
            if nxt > i + 1:
                out.append(" ")
                i = nxt
                continue
            out.append("<")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _classify_stream_filter(norm_dict: str) -> tuple[bool, bool]:
    key_only = _strip_pdf_dict_literals_for_keys(norm_dict)
    fm = _RE_FILTER_KEY_TOK.search(key_only)
    if not fm:
        return False, False
    p = fm.end()
    n = len(key_only)
    while p < n and key_only[p] in _PDF_WS:
        p += 1
    if p >= n:
        return True, False
    if key_only[p] == "/":
        e = p + 1
        while e < n and key_only[e] not in _PDF_DELIM:
            e += 1
        fname = key_only[p + 1 : e]
        return True, fname in ("FlateDecode", "Fl")
    if key_only[p] == "[":
        close = key_only.find("]", p + 1)
        if close == -1:
            return True, False
        body = key_only[p + 1 : close].strip()
        names: list[str] = []
        q = 0
        while q < len(body):
            while q < len(body) and body[q] in _PDF_WS:
                q += 1
            if q >= len(body):
                break
            if body[q] != "/":
                return True, False
            e = q + 1
            while e < len(body) and body[e] not in _PDF_DELIM:
                e += 1
            names.append(body[q + 1 : e])
            q = e
        return True, len(names) == 1 and names[0] in ("FlateDecode", "Fl")
    return True, False


def _safe_float(val: str) -> Optional[float]:
    try:
        f = float(val)
        return f if math.isfinite(f) else None
    except ValueError:
        return None


def _inspect_pdf_streams(
    raw_bytes: bytes,
    latin1: str,
    uncompressed_out: list[str] | None = None,
    ordered_out: list[str] | None = None,
    entries_out: list[dict[str, Any]] | None = None,
    decoded_entries_out: list[dict[str, Any]] | None = None,
    by_obj_out: dict[str, dict[str, Any]] | None = None,
    stream_meta_out: list[dict[str, Any]] | None = None,
    non_stream_uninspected_out: list[int] | None = None,
) -> tuple[list[str], str, str, int, int]:
    """Single-pass O(N) forward PDF stream scanner with ISO 32000-1 O(1) /Length probe & obj-id tracking."""
    decoded_parts: list[str] = []
    filtered_ranges: list[tuple[int, int]] = []
    all_stream_ranges: list[tuple[int, int]] = []
    flate_decompressed = 0
    uninspected_streams = 0
    non_stream_uninspected = 0
    total_inflated = 0
    malformed_paren_resyncs = 0

    n = len(latin1)
    i = 0
    dict_depth = 0
    current_dict_start = -1
    last_dict: Optional[str] = None
    current_obj_key: Optional[str] = None
    tok_prev2 = ""
    tok_prev1 = ""

    while i < n:
        ch = latin1[i]
        if ch in _PDF_WS:
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < n and latin1[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "(":
            open_pos = i
            scan_limit = min(n, open_pos + 65536)
            depth = 1
            i += 1
            while i < scan_limit and depth > 0:
                sc = latin1[i]
                if sc == "\\":
                    i += 2
                    continue
                if sc == "(":
                    depth += 1
                elif sc == ")":
                    depth -= 1
                i += 1
            if depth > 0:
                uninspected_streams += 1
                non_stream_uninspected += 1
                if malformed_paren_resyncs < 8:
                    malformed_paren_resyncs += 1
                    i = open_pos + 1
                else:
                    i = scan_limit
            if dict_depth == 0:
                last_dict = None
                tok_prev2 = ""
                tok_prev1 = ""
            continue
        if ch == "<" and i + 1 < n and latin1[i + 1] == "<":
            if dict_depth == 0:
                current_dict_start = i
                last_dict = None
                tok_prev2 = ""
                tok_prev1 = ""
            dict_depth += 1
            i += 2
            continue
        if ch == ">" and i + 1 < n and latin1[i + 1] == ">":
            if dict_depth > 0:
                dict_depth -= 1
                if dict_depth == 0 and current_dict_start != -1:
                    last_dict = latin1[current_dict_start : i + 2]
                    current_dict_start = -1
            i += 2
            continue
        if ch == "<":
            i = _skip_hex_string_if_valid(latin1, i, n)
            if dict_depth == 0:
                last_dict = None
                tok_prev2 = ""
                tok_prev1 = ""
            continue
        if (
            dict_depth == 0
            and latin1.startswith("stream", i)
            and (i == 0 or latin1[i - 1] in _PDF_DELIM)
        ):
            after_kw = i + 6
            trail_cap = min(n, after_kw + 64)
            while after_kw < trail_cap and latin1[after_kw] in (" ", "\t"):
                after_kw += 1
            data_start = -1
            if after_kw + 1 < n and latin1[after_kw] == "\r" and latin1[after_kw + 1] == "\n":
                data_start = after_kw + 2
            elif after_kw < n and latin1[after_kw] in ("\n", "\r"):
                data_start = after_kw + 1
            if data_start != -1:
                dict_str = last_dict
                last_dict = None
                tok_prev2 = ""
                tok_prev1 = ""
                end_idx = -1
                declared_len = -1
                norm_dict = _normalize_pdf_dict_names(dict_str) if dict_str else None
                if norm_dict:
                    lm = LENGTH_RE.search(norm_dict)
                    if lm:
                        parsed = int(lm.group(1))
                        if 0 <= parsed and data_start + parsed <= n:
                            ws = data_start + parsed
                            ws_cap = min(n, ws + 32)
                            while ws < ws_cap and latin1[ws] in _PDF_WS:
                                ws += 1
                            if latin1.startswith("endstream", ws):
                                declared_len = parsed
                                end_idx = ws
                if end_idx == -1:
                    end_idx = latin1.find("endstream", data_start)
                if end_idx == -1:
                    if norm_dict is None or _classify_stream_filter(norm_dict)[0]:
                        uninspected_streams += 1
                        if norm_dict is None:
                            non_stream_uninspected += 1
                        elif stream_meta_out is not None:
                            stream_meta_out.append({"obj_key": current_obj_key, "dict": norm_dict, "uninspected": True})
                    break
                i = end_idx + 9
                all_stream_ranges.append((data_start, end_idx))

                if norm_dict is None:
                    uninspected_streams += 1
                    non_stream_uninspected += 1
                    if end_idx > data_start:
                        raw_stream_str = latin1[data_start:end_idx]
                        if uncompressed_out is not None:
                            uncompressed_out.append(raw_stream_str)
                        if ordered_out is not None:
                            ordered_out.append(raw_stream_str)
                        entry = {
                            "obj_key": current_obj_key,
                            "dict": "",
                            "content": raw_stream_str,
                            "is_filtered": False,
                            "is_binary_asset": False,
                        }
                        if entries_out is not None:
                            entries_out.append(entry)
                        if by_obj_out is not None and current_obj_key:
                            by_obj_out[current_obj_key] = entry
                    continue
                is_binary_asset = is_pdf_binary_asset_stream_dict(norm_dict)
                meta_rec: dict[str, Any] = {"obj_key": current_obj_key, "dict": norm_dict, "uninspected": False}
                if stream_meta_out is not None:
                    stream_meta_out.append(meta_rec)
                has_filter, is_single_flate = _classify_stream_filter(norm_dict)
                if not has_filter:
                    if end_idx > data_start:
                        raw_stream_str = latin1[data_start:end_idx]
                        if uncompressed_out is not None:
                            uncompressed_out.append(raw_stream_str)
                        if ordered_out is not None:
                            ordered_out.append(raw_stream_str)
                        if entries_out is not None or by_obj_out is not None:
                            entry = {
                                "obj_key": current_obj_key,
                                "dict": norm_dict,
                                "content": raw_stream_str,
                                "is_filtered": False,
                                "is_binary_asset": is_binary_asset,
                            }
                            if entries_out is not None:
                                entries_out.append(entry)
                            if by_obj_out is not None and current_obj_key:
                                by_obj_out[current_obj_key] = entry
                    continue
                filtered_ranges.append((data_start, end_idx))
                if (
                    not is_single_flate
                    or flate_decompressed >= MAX_FLATE_STREAMS
                    or total_inflated >= MAX_TOTAL_INFLATED
                ):
                    uninspected_streams += 1
                    meta_rec["uninspected"] = True
                    continue

                data_end = (data_start + declared_len) if (declared_len >= 0 and data_start + declared_len <= end_idx) else end_idx
                if declared_len < 0:
                    if data_end > data_start and raw_bytes[data_end - 1] == 0x0A:
                        data_end -= 1
                    if data_end > data_start and raw_bytes[data_end - 1] == 0x0D:
                        data_end -= 1
                if data_end <= data_start:
                    continue

                chunk = raw_bytes[data_start:data_end]
                budget = min(MAX_INFLATED_PER_STREAM, MAX_TOTAL_INFLATED - total_inflated)
                inflated = None
                for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                    try:
                        dobj = zlib.decompressobj(wbits)
                        out = dobj.decompress(chunk, budget + 1)
                        if len(out) <= budget:
                            out += dobj.flush(max(1, budget - len(out) + 1))
                        if dobj.eof and not dobj.unconsumed_tail and len(out) <= budget:
                            inflated = out
                            break
                    except zlib.error:
                        continue
                if inflated is not None:
                    flate_decompressed += 1
                    total_inflated += len(inflated)
                    dec_str = inflated.decode("latin-1", errors="ignore")
                    decoded_parts.append(dec_str)
                    if ordered_out is not None:
                        ordered_out.append(dec_str)
                    if entries_out is not None or decoded_entries_out is not None or by_obj_out is not None:
                        entry = {
                            "obj_key": current_obj_key,
                            "dict": norm_dict,
                            "content": dec_str,
                            "is_filtered": True,
                            "is_binary_asset": is_binary_asset,
                        }
                        if entries_out is not None:
                            entries_out.append(entry)
                        if decoded_entries_out is not None:
                            decoded_entries_out.append(entry)
                        if by_obj_out is not None and current_obj_key:
                            by_obj_out[current_obj_key] = entry
                else:
                    uninspected_streams += 1
                    meta_rec["uninspected"] = True
                continue
        if dict_depth == 0:
            last_dict = None
            if ch not in _PDF_DELIM:
                t_start = i
                while i < n and latin1[i] not in _PDF_DELIM:
                    i += 1
                tok = latin1[t_start:i]
                if tok == "obj" and tok_prev2.isascii() and tok_prev2.isdigit() and tok_prev1.isascii() and tok_prev1.isdigit():
                    current_obj_key = f"{tok_prev2} {tok_prev1}"
                    tok_prev2 = ""
                    tok_prev1 = ""
                elif tok == "endobj":
                    current_obj_key = None
                    tok_prev2 = ""
                    tok_prev1 = ""
                else:
                    tok_prev2 = tok_prev1
                    tok_prev1 = tok
                continue
            tok_prev2 = ""
            tok_prev1 = ""
        i += 1

    def _strip_ranges(ranges: list[tuple[int, int]]) -> str:
        if not ranges:
            return latin1
        chunks: list[str] = []
        pos = 0
        for rs, re_idx in ranges:
            if rs > pos:
                chunks.append(latin1[pos:rs])
            chunks.append("\n")
            pos = re_idx
        if pos < len(latin1):
            chunks.append(latin1[pos:])
        return "".join(chunks)

    stripped_latin1 = _strip_ranges(filtered_ranges)
    non_stream_latin1 = _strip_ranges(all_stream_ranges)
    if non_stream_uninspected_out is not None:
        non_stream_uninspected_out.append(non_stream_uninspected)

    return decoded_parts, stripped_latin1, non_stream_latin1, flate_decompressed, uninspected_streams


def _ensure_valid_cache(cache: dict[str, Any] | None, raw_bytes: bytes | bytearray) -> dict[str, Any] | None:
    if not isinstance(cache, dict) or not isinstance(raw_bytes, (bytes, bytearray)):
        return None
    etag = hashlib.sha256(raw_bytes).hexdigest()
    if cache.get("_etag") and cache.get("_etag") != etag:
        cache.clear()
    cache["_etag"] = etag
    cache["etag"] = etag
    return cache


def _get_pdf_streams_and_fonts(raw_bytes: bytes, cache: dict[str, Any] | None = None) -> dict[str, Any]:
    valid_cache = _ensure_valid_cache(cache, raw_bytes)
    if valid_cache is not None and "pdf_parsed" in valid_cache:
        return valid_cache["pdf_parsed"]
    latin1 = raw_bytes.decode("latin-1", errors="ignore")
    uncompressed_parts: list[str] = []
    ordered_streams: list[str] = []
    stream_entries: list[dict[str, Any]] = []
    decoded_entries: list[dict[str, Any]] = []
    stream_by_obj: dict[str, dict[str, Any]] = {}
    stream_meta: list[dict[str, Any]] = []
    non_stream_uninspected_box: list[int] = []
    decoded_parts, stripped_latin1, non_stream_latin1, flate_decompressed, uninspected_streams = _inspect_pdf_streams(
        raw_bytes,
        latin1,
        uncompressed_out=uncompressed_parts,
        ordered_out=ordered_streams,
        entries_out=stream_entries,
        decoded_entries_out=decoded_entries,
        by_obj_out=stream_by_obj,
        stream_meta_out=stream_meta,
        non_stream_uninspected_out=non_stream_uninspected_box,
    )
    font_ctx = build_pdf_font_context(non_stream_latin1, stream_entries, stream_by_obj)
    parsed = {
        "latin1": latin1,
        "decoded_parts": decoded_parts,
        "decoded_entries": decoded_entries,
        "uncompressed_parts": uncompressed_parts,
        "ordered_streams": ordered_streams,
        "stream_entries": stream_entries,
        "stream_by_obj": stream_by_obj,
        "stream_meta": stream_meta,
        "stripped_latin1": stripped_latin1,
        "non_stream_latin1": non_stream_latin1,
        "flate_decompressed": flate_decompressed,
        "uninspected_streams": uninspected_streams,
        "non_stream_uninspected": non_stream_uninspected_box[0] if non_stream_uninspected_box else 0,
        "font_ctx": font_ctx,
    }
    if valid_cache is not None:
        valid_cache["pdf_parsed"] = parsed
    return parsed


def _decode_pdf_byte_buffer(raw_bytes: bytes, trim_result: bool = True, strip_tabs_newlines: bool = False) -> str:
    if not raw_bytes:
        return ""
    if len(raw_bytes) >= 2 and raw_bytes[0] == 0xFE and raw_bytes[1] == 0xFF:
        even_end = len(raw_bytes) - (len(raw_bytes) % 2)
        decoded = raw_bytes[2:even_end].decode("utf-16-be", errors="replace")
        decoded = "".join(
            c for c in decoded if (ord(c) >= 0x20 and ord(c) != 0x7F) or (not strip_tabs_newlines and c in "\n\t")
        )
    elif len(raw_bytes) >= 2 and raw_bytes[0] == 0xFF and raw_bytes[1] == 0xFE:
        even_end = len(raw_bytes) - (len(raw_bytes) % 2)
        decoded = raw_bytes[2:even_end].decode("utf-16-le", errors="replace")
        decoded = "".join(
            c for c in decoded if (ord(c) >= 0x20 and ord(c) != 0x7F) or (not strip_tabs_newlines and c in "\n\t")
        )
    else:
        has_high = any(b >= 0x80 for b in raw_bytes)
        if has_high:
            try:
                start = 3 if (len(raw_bytes) >= 3 and raw_bytes[:3] == b"\xef\xbb\xbf") else 0
                decoded = raw_bytes[start:].decode("utf-8", errors="strict")
                decoded = "".join(
                    c for c in decoded if (ord(c) >= 0x20 and ord(c) != 0x7F) or (not strip_tabs_newlines and c in "\n\t")
                )
            except UnicodeDecodeError:
                decoded = "".join(
                    chr(b) for b in raw_bytes if (0x20 <= b <= 0x7E) or (not strip_tabs_newlines and b in (0x0A, 0x09))
                )
        else:
            decoded = "".join(
                chr(b) for b in raw_bytes if (0x20 <= b <= 0x7E) or (not strip_tabs_newlines and b in (0x0A, 0x09))
            )
    return decoded.strip() if trim_result else decoded


def _decode_hex_token(raw_hex: str, trim_result: bool = True, active_font: Optional[dict[str, Any]] = None) -> str:
    clean = "".join(c for c in raw_hex if c in _HEX_CHARS)
    if not clean:
        return ""
    if len(clean) <= 32768:
        padded = clean + "0" if len(clean) % 2 == 1 else clean
        try:
            b = bytes.fromhex(padded)
        except ValueError:
            return "<hex>"
        if active_font is not None:
            font_dec = decode_pdf_bytes_with_font(b, active_font, trim_result)
            if font_dec is not None:
                return font_dec
        if len(b) >= 2 and ((b[0] == 0xFE and b[1] == 0xFF) or (b[0] == 0xFF and b[1] == 0xFE)):
            dec = _decode_pdf_byte_buffer(b, trim_result, False)
            if dec:
                return dec
        if len(b) >= 4 and len(b) % 2 == 0:
            has_tag_surrogate = False
            for i in range(0, len(b) - 3, 2):
                if b[i] == 0xDB and b[i + 1] == 0x40 and b[i + 2] == 0xDC and b[i + 3] <= 0x7F:
                    has_tag_surrogate = True
                    break
            if has_tag_surrogate:
                dec = b.decode("utf-16-be", errors="replace")
                dec = "".join(c for c in dec if (ord(c) >= 0x20 and ord(c) != 0x7F) or c in "\n\t")
                out = dec.strip() if trim_result else dec
                if out:
                    return out
        if b and all(0x20 <= x <= 0x7E for x in b):
            ascii_txt = b.decode("ascii")
            return ascii_txt.strip() if trim_result else ascii_txt
        has_utf8_tag = False
        for i in range(0, len(b) - 3):
            if b[i] == 0xF3 and b[i + 1] == 0xA0 and b[i + 2] in (0x80, 0x81) and 0x80 <= b[i + 3] <= 0xBF:
                has_utf8_tag = True
                break
        if has_utf8_tag or (len(b) >= 3 and b[:3] == b"\xef\xbb\xbf"):
            dec = _decode_pdf_byte_buffer(b, trim_result, False)
            if dec:
                return dec
    return "<hex>"


def _decode_hex_metadata(raw_hex: str) -> str:
    clean = "".join(c for c in raw_hex if c in _HEX_CHARS)
    if not clean:
        return ""
    if len(clean) % 2 == 1:
        clean += "0"
    try:
        b = bytes.fromhex(clean)
    except ValueError:
        return ""
    return _decode_pdf_byte_buffer(b, True, True)


def _extract_key_string_values(corpora: list[str], key_name: str, max_results: int = 20) -> list[str]:
    out: list[str] = []
    key_re = re.compile(rf"/{key_name}(?=[\s(<])")
    for txt in corpora:
        n = len(txt)
        pos = 0
        next_close_angle = -2
        while pos < n:
            m = key_re.search(txt, pos)
            if not m:
                break
            p = m.end()
            ws_cap = min(n, p + 32)
            while p < ws_cap and txt[p] in _PDF_WS:
                p += 1
            if p >= n:
                break
            pos = m.end()
            val = ""
            if txt[p] == "(":
                val, nxt = _scan_literal_string(txt, p, n, True)
                pos = max(pos, nxt)
            elif txt[p] == "<" and (p + 1 >= n or txt[p + 1] != "<"):
                if next_close_angle != -1 and next_close_angle <= p:
                    next_close_angle = txt.find(">", p + 1)
                if next_close_angle != -1 and next_close_angle - p <= 16384:
                    val = _decode_hex_metadata(txt[p + 1 : next_close_angle])
                    pos = max(pos, next_close_angle + 1)
            if val:
                out.append(val)
                if len(out) >= max_results:
                    return out
    return out


def _scan_literal_string(
    s: str,
    start: int,
    end: int,
    capture: bool,
    trim_result: bool = True,
    active_font: Optional[dict[str, Any]] = None,
) -> tuple[str, int]:
    i = start + 1
    depth = 1
    raw_bytes = bytearray() if capture else None
    while i < end and depth > 0:
        ch = s[i]
        if ch == "\\" and i + 1 < end:
            nxt = s[i + 1]
            if nxt == "\r":
                i += 3 if (i + 2 < end and s[i + 2] == "\n") else 2
                continue
            if nxt == "\n":
                i += 2
                continue
            if "0" <= nxt <= "7":
                oct_digits = nxt
                step = 2
                if i + 2 < end and "0" <= s[i + 2] <= "7":
                    oct_digits += s[i + 2]
                    step = 3
                    if i + 3 < end and "0" <= s[i + 3] <= "7":
                        oct_digits += s[i + 3]
                        step = 4
                if raw_bytes is not None and len(raw_bytes) < 8192:
                    raw_bytes.append(int(oct_digits, 8) & 0xFF)
                i += step
                continue
            if raw_bytes is not None and len(raw_bytes) < 8192:
                esc_map = {"n": 0x0A, "r": 0x0D, "t": 0x09, "b": 0x08, "f": 0x0C}
                raw_bytes.append(esc_map.get(nxt, ord(nxt) & 0xFF))
            i += 2
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                i += 1
                break
        if raw_bytes is not None and len(raw_bytes) < 8192:
            raw_bytes.append(ord(ch) & 0xFF)
        i += 1
    if raw_bytes is None or len(raw_bytes) == 0:
        return "", i
    raw_b = bytes(raw_bytes)
    if active_font is not None:
        font_dec = decode_pdf_bytes_with_font(raw_b, active_font, trim_result)
        if font_dec is not None:
            return font_dec, i
    return _decode_pdf_byte_buffer(raw_b, trim_result, False), i


def _apply_ctm(ctm: tuple[float, float, float, float, float, float], x: float, y: float) -> tuple[float, float]:
    return (ctm[0] * x + ctm[2] * y + ctm[4], ctm[1] * x + ctm[3] * y + ctm[5])


def _concat_ctm(
    m: tuple[float, float, float, float, float, float] | list[float],
    c: tuple[float, float, float, float, float, float],
) -> tuple[float, float, float, float, float, float]:
    nxt = (
        m[0] * c[0] + m[1] * c[2],
        m[0] * c[1] + m[1] * c[3],
        m[2] * c[0] + m[3] * c[2],
        m[2] * c[1] + m[3] * c[3],
        m[4] * c[0] + m[5] * c[2] + c[4],
        m[4] * c[1] + m[5] * c[3] + c[5],
    )
    return nxt if all(math.isfinite(v) for v in nxt) else c


def _trailing_nums(op_stack: list[tuple[str, object]], count: int) -> Optional[list[float]]:
    if len(op_stack) < count:
        return None
    out: list[float] = []
    for item in op_stack[-count:]:
        if item[0] != "num":
            return None
        out.append(float(item[1]))  # type: ignore[arg-type]
    return out


def _all_trailing_nums(op_stack: list[tuple[str, object]]) -> list[float]:
    out: list[float] = []
    for item in reversed(op_stack):
        if item[0] != "num":
            break
        out.append(float(item[1]))  # type: ignore[arg-type]
    out.reverse()
    return out


def _resolve_pdf_indirect_value(
    val: Optional[str], obj_map: dict[str, str], depth: int = 0, seen: Optional[set[str]] = None
) -> Optional[str]:
    if not val or depth > 8:
        return None
    trimmed = str(val).strip()
    m = _RE_INDIRECT_REF_EXACT.match(trimmed)
    if not m:
        return trimmed
    key = f"{m.group(1)} {m.group(2)}"
    visited = seen if seen is not None else set()
    if key in visited:
        return None
    visited.add(key)
    body = obj_map.get(key)
    if not body:
        return None
    return _resolve_pdf_indirect_value(body, obj_map, depth + 1, visited)


def _resolve_dict_name_value(raw_val: Optional[str], obj_map: dict[str, str]) -> str:
    resolved = _resolve_pdf_indirect_value(raw_val, obj_map)
    if not resolved or not resolved.startswith("/"):
        return ""
    e = 1
    while e < len(resolved) and resolved[e] not in _PDF_DELIM:
        e += 1
    return "/" + decode_pdf_name_token(resolved[1:e])


def _extract_indirect_refs_list(text: Optional[str]) -> list[str]:
    if not text:
        return []
    out: list[str] = []
    for m in _RE_INDIRECT_REF_ANY.finditer(text):
        out.append(f"{m.group(1)} {m.group(2)}")
        if len(out) >= 256:
            break
    return out


def _detect_unsafe_extgstate(corpora: list[str]) -> bool:
    for raw in corpora:
        if not raw or ("/ca" not in raw and "/BM" not in raw and "/SMask" not in raw and "#" not in raw):
            continue
        key_only = _strip_pdf_dict_literals_for_keys(_normalize_pdf_dict_names(raw))
        n = len(key_only)
        for m in _RE_EXTGS_CA.finditer(key_only):
            p = m.end()
            while p < n and key_only[p] in _PDF_WS:
                p += 1
            start = p
            while p < n and key_only[p] not in _PDF_DELIM:
                p += 1
            tok = key_only[start:p]
            q = p
            while q < n and key_only[q] in _PDF_WS:
                q += 1
            is_ref = False
            if q < n and "0" <= key_only[q] <= "9":
                q2 = q
                while q2 < n and "0" <= key_only[q2] <= "9":
                    q2 += 1
                while q2 < n and key_only[q2] in _PDF_WS:
                    q2 += 1
                if q2 < n and key_only[q2] == "R" and (q2 + 1 >= n or key_only[q2 + 1] in _PDF_DELIM):
                    is_ref = True
            if is_ref or not NUM_TOKEN_RE.match(tok):
                return True
            fv = _safe_float(tok)
            if fv is None or fv < 0.5:
                return True
        for m in _RE_EXTGS_BM.finditer(key_only):
            p = m.end()
            while p < n and key_only[p] in _PDF_WS:
                p += 1
            if p >= n or key_only[p] != "/":
                return True
            start = p
            p += 1
            while p < n and key_only[p] not in _PDF_DELIM:
                p += 1
            if key_only[start:p] not in ("/Normal", "/Compatible"):
                return True
        for m in _RE_EXTGS_SMASK.finditer(key_only):
            p = m.end()
            while p < n and key_only[p] in _PDF_WS:
                p += 1
            if p >= n or key_only[p] != "/":
                return True
            start = p
            p += 1
            while p < n and key_only[p] not in _PDF_DELIM:
                p += 1
            if key_only[start:p] != "/None":
                return True
    return False


def _parse_single_indirect_ref(val: Optional[str]) -> Optional[str]:
    if not val:
        return None
    m = _RE_INDIRECT_REF_EXACT.match(str(val).strip())
    return f"{m.group(1)} {m.group(2)}" if m else None


def _parse_extgstate_spec(raw_val: Optional[str], obj_map: dict[str, str]) -> tuple[Optional[bool], Optional[bool], Optional[bool]]:
    resolved = _resolve_pdf_indirect_value(raw_val, obj_map)
    if not resolved or "<<" not in resolved:
        return (False, False, False)
    d = parse_pdf_dict_entries(resolved)
    ca_safe: Optional[bool] = None
    bm_safe: Optional[bool] = None
    smask_safe: Optional[bool] = None
    if "ca" in d:
        ca_val = _resolve_pdf_indirect_value(d.get("ca"), obj_map)
        if not ca_val or not NUM_TOKEN_RE.match(ca_val):
            ca_safe = False
        else:
            fv = _safe_float(ca_val)
            ca_safe = (fv is not None) and (fv >= 0.5)
    if "BM" in d:
        bm_name = _resolve_dict_name_value(d.get("BM"), obj_map)
        bm_safe = bm_name in ("/Normal", "/Compatible")
    if "SMask" in d:
        sm_name = _resolve_dict_name_value(d.get("SMask"), obj_map)
        smask_safe = sm_name == "/None"
    return (ca_safe, bm_safe, smask_safe)


def _merge_extgstate_spec(
    a: tuple[Optional[bool], Optional[bool], Optional[bool]],
    b: tuple[Optional[bool], Optional[bool], Optional[bool]],
) -> tuple[Optional[bool], Optional[bool], Optional[bool]]:
    def _mp(x: Optional[bool], y: Optional[bool]) -> Optional[bool]:
        if x is False or y is False:
            return False
        if x is None and y is None:
            return None
        if x is None:
            return y
        if y is None:
            return x
        return x and y

    return (_mp(a[0], b[0]), _mp(a[1], b[1]), _mp(a[2], b[2]))


def _extract_extgstate_from_resources(
    res_val: Optional[str], obj_map: dict[str, str]
) -> dict[str, tuple[Optional[bool], Optional[bool], Optional[bool]]]:
    out: dict[str, tuple[Optional[bool], Optional[bool], Optional[bool]]] = {}
    res_body = _resolve_pdf_indirect_value(res_val, obj_map)
    if not res_body or "<<" not in res_body:
        return out
    res_dict = parse_pdf_dict_entries(res_body)
    ext_val = res_dict.get("ExtGState")
    if not ext_val:
        return out
    ext_body = _resolve_pdf_indirect_value(ext_val, obj_map)
    if not ext_body or "<<" not in ext_body:
        return out
    ext_dict = parse_pdf_dict_entries(ext_body)
    for k, v in ext_dict.items():
        norm_name = "/" + decode_pdf_name_token(k)
        out[norm_name] = _parse_extgstate_spec(v, obj_map)
    return out


def _resolve_page_extgstate_map(
    page_dict: dict[str, str], obj_map: dict[str, str]
) -> dict[str, tuple[Optional[bool], Optional[bool], Optional[bool]]]:
    merged: dict[str, tuple[Optional[bool], Optional[bool], Optional[bool]]] = {}
    chain: list[dict[str, str]] = []
    cur_dict: Optional[dict[str, str]] = page_dict
    seen_parents: set[str] = set()
    for _ in range(16):
        if not cur_dict:
            break
        chain.append(cur_dict)
        parent_val = cur_dict.get("Parent")
        if not parent_val:
            break
        p_ref = _parse_single_indirect_ref(parent_val)
        if not p_ref or p_ref in seen_parents:
            break
        seen_parents.add(p_ref)
        p_body = obj_map.get(p_ref)
        if not p_body or "<<" not in p_body:
            break
        cur_dict = parse_pdf_dict_entries(p_body)
    for d in reversed(chain):
        res_val = d.get("Resources")
        if res_val:
            merged.update(_extract_extgstate_from_resources(res_val, obj_map))
    return merged


def _extract_content_spans_and_dark_rects_with_meta(
    stream_content: str,
    state: dict,
    font_table: Optional[dict[str, dict[str, Any]]] = None,
    stream_id: int = 0,
    allow_banner_exemption: bool = True,
    pdf_has_unsafe_extgstate: bool = False,
    ext_gstate_map: Optional[dict[str, tuple[Optional[bool], Optional[bool], Optional[bool]]]] = None,
    page_id: Optional[str] = None,
) -> tuple[
    list[tuple[str, float, float, str, int, bool, Optional[str]]],
    list[tuple[float, float, float, float, str, int, bool, Optional[str]]],
    str,
]:
    """Unified single-pass O(N) CTM-aware & paint-order-aware PDF content-stream scanner matching Node."""
    spans: list[tuple[str, float, float, str, int, bool, Optional[str]]] = []
    rects: list[tuple[float, float, float, float, str, int, bool, Optional[str]]] = []
    raw_parts: list[str] = []
    n = len(stream_content)
    i = 0
    dict_depth = 0
    dark_fill = True  # ISO 32000-1 §8.4.1 Table 52 default DeviceGray 0.0 (black)
    light_fill = False
    fill_cs = "/DeviceGray"
    ca_safe = True
    bm_safe = True
    smask_safe = True
    text_render_mode = 0  # ISO 32000-1 §9.3.6 Table 106 default 0 (fill)
    text_horiz_scale = 100.0  # ISO 32000-1 §9.3.3 Tz default 100%
    font_size = 12.0
    paint_order = 0
    seg_id = 0
    ctm: tuple[float, float, float, float, float, float] = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    active_font: Optional[dict[str, Any]] = None
    gs_stack: list[
        tuple[bool, bool, str, bool, bool, bool, int, float, float, tuple[float, float, float, float, float, float], float, Optional[dict[str, Any]]]
    ] = []
    in_text = False
    can_coalesce = False
    tm: tuple[float, float, float, float, float, float] = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    tlm: tuple[float, float, float, float, float, float] = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    tl = 0.0
    op_stack: list[tuple[str, object]] = []
    pending_paths: list[list[float]] = []  # [count, x1, y1, x2, y2]
    current_bbox: Optional[list[float]] = None

    def push_op(item: tuple[str, object]) -> None:
        if len(op_stack) >= 16:
            op_stack.pop(0)
        op_stack.append(item)

    def _has_unicode_tag(s: str) -> bool:
        return any(0xE0000 <= ord(c) <= 0xE007F for c in s)

    def _eff_font_pt() -> float:
        hz = abs(text_horiz_scale) / 100.0
        if not math.isfinite(hz) or hz < 0.1:
            return 0.0
        a = hz * (tm[0] * ctm[0] + tm[1] * ctm[2])
        b = hz * (tm[0] * ctm[1] + tm[1] * ctm[3])
        c = tm[2] * ctm[0] + tm[3] * ctm[2]
        d = tm[2] * ctm[1] + tm[3] * ctm[3]
        det = abs(a * d - b * c)
        max_len = max(math.hypot(a, b), math.hypot(c, d))
        min_perp = (det / max_len) if max_len > 0.0 else 0.0
        eff = abs(font_size) * min_perp
        return eff if math.isfinite(eff) else 0.0

    def _push_raw_break() -> None:
        if raw_parts and len(raw_parts) < 32768 and not raw_parts[-1][-1:].isspace():
            raw_parts.append(" ")

    def emit_span(text: str) -> None:
        nonlocal can_coalesce, paint_order
        if not text:
            return
        if text != "<hex>" and len(raw_parts) < 32768:
            raw_parts.append(text)
        is_tag = _has_unicode_tag(text)
        is_vis_light = (
            allow_banner_exemption
            and light_fill
            and ca_safe
            and bm_safe
            and smask_safe
            and (text_render_mode == 0)
            and (_eff_font_pt() > 2.0)
        )
        cur_stream_key = f"{stream_id}:{seg_id}"
        if (
            can_coalesce
            and not is_tag
            and spans
            and text != "<hex>"
            and spans[-1][0] != "<hex>"
            and spans[-1][5] == is_vis_light
            and spans[-1][3] == cur_stream_key
            and not _has_unicode_tag(spans[-1][0])
        ):
            prev_t, prev_x, prev_y, prev_sk, prev_ord, prev_light, prev_pid = spans[-1]
            if len(prev_t) + len(text) <= 16384:
                spans[-1] = (prev_t + text, prev_x, prev_y, prev_sk, prev_ord, prev_light, prev_pid)
                return
        px, py = _apply_ctm(ctm, tm[4], tm[5])
        if not (math.isfinite(px) and math.isfinite(py)):
            return
        if state["total_spans"] >= MAX_SPANS_TOTAL:
            state["hit_cap"] = True
            return
        state["total_spans"] += 1
        order = paint_order
        paint_order += 1
        spans.append((text, px, py, cur_stream_key, order, is_vis_light, page_id))
        can_coalesce = (not is_tag) and (text != "<hex>")

    while i < n:
        ch = stream_content[i]
        if ch in _PDF_WS:
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < n and stream_content[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "(":
            txt, i = _scan_literal_string(stream_content, i, n, dict_depth == 0 and in_text, False, active_font)
            if dict_depth == 0:
                if in_text:
                    push_op(("str", txt))
                else:
                    op_stack.clear()
            continue
        if ch == "<" and i + 1 < n and stream_content[i + 1] == "<":
            dict_depth += 1
            op_stack.clear()
            i += 2
            continue
        if ch == ">" and i + 1 < n and stream_content[i + 1] == ">":
            if dict_depth > 0:
                dict_depth -= 1
            op_stack.clear()
            i += 2
            continue
        if ch == "<":
            close = stream_content.find(">", i + 1)
            if close == -1:
                i = n
                break
            if dict_depth == 0:
                if in_text:
                    push_op(("hex", _decode_hex_token(stream_content[i + 1 : close], False, active_font)))
                else:
                    op_stack.clear()
            i = close + 1
            continue
        if dict_depth > 0:
            i += 1
            continue
        if ch == "[":
            i += 1
            if in_text:
                parts: list[str] = []
                saw_opaque_hex = False
                total_len = 0
                arr_depth = 1
                while i < n and arr_depth > 0:
                    ac = stream_content[i]
                    if ac == "(":
                        txt, i = _scan_literal_string(stream_content, i, n, True, False, active_font)
                        if txt and total_len < 16384:
                            parts.append(txt)
                            total_len += len(txt)
                    elif (
                        (ac == "<" and i + 1 < n and stream_content[i + 1] == "<")
                        or (ac == ">" and i + 1 < n and stream_content[i + 1] == ">")
                    ):
                        i += 2
                    elif ac == "<":
                        close = stream_content.find(">", i + 1)
                        if close == -1:
                            i = n
                            break
                        dec = _decode_hex_token(stream_content[i + 1 : close], False, active_font)
                        if dec == "<hex>":
                            saw_opaque_hex = True
                        elif dec and total_len < 16384:
                            parts.append(dec)
                            total_len += len(dec)
                        i = close + 1
                    elif ac == "%":
                        i += 1
                        while i < n and stream_content[i] not in ("\n", "\r"):
                            i += 1
                    elif ac == "[":
                        arr_depth += 1
                        i += 1
                    elif ac == "]":
                        arr_depth -= 1
                        i += 1
                    elif ac in "-+." or ("0" <= ac <= "9"):
                        ns = i
                        i += 1
                        while i < n and stream_content[i] not in _PDF_DELIM:
                            i += 1
                        ntok = stream_content[ns:i]
                        if len(ntok) <= 32 and NUM_TOKEN_RE.match(ntok):
                            nv = _safe_float(ntok)
                            if nv is not None and nv <= -180.0 and parts and total_len < 16384 and not parts[-1][-1:].isspace():
                                parts.append(" ")
                                total_len += 1
                    else:
                        i += 1
                joined_arr = "".join(parts)
                push_op(("arr", joined_arr if joined_arr else ("<hex>" if saw_opaque_hex else "")))
            else:
                arr_depth = 1
                while i < n and arr_depth > 0:
                    ac = stream_content[i]
                    if ac == "(":
                        _, i = _scan_literal_string(stream_content, i, n, False)
                    elif (
                        (ac == "<" and i + 1 < n and stream_content[i + 1] == "<")
                        or (ac == ">" and i + 1 < n and stream_content[i + 1] == ">")
                    ):
                        i += 2
                    elif ac == "<":
                        close = stream_content.find(">", i + 1)
                        i = n if close == -1 else close + 1
                    elif ac == "%":
                        i += 1
                        while i < n and stream_content[i] not in ("\n", "\r"):
                            i += 1
                    elif ac == "[":
                        arr_depth += 1
                        i += 1
                    elif ac == "]":
                        arr_depth -= 1
                        i += 1
                    else:
                        i += 1
                op_stack.clear()
            continue
        if ch == "/":
            start = i
            i += 1
            while i < n and stream_content[i] not in _PDF_DELIM:
                i += 1
            push_op(("name", stream_content[start:i]))
            continue
        if ch in "]{})>":
            i += 1
            op_stack.clear()
            continue

        start = i
        while i < n and stream_content[i] not in _PDF_DELIM:
            i += 1
        tok = stream_content[start:i]

        if len(tok) <= 64 and NUM_TOKEN_RE.match(tok):
            fv = _safe_float(tok)
            if fv is not None:
                push_op(("num", fv))
            continue

        if tok in ("stream", "endstream", "endobj"):
            seg_id += 1
            dark_fill = True
            light_fill = False
            fill_cs = "/DeviceGray"
            ca_safe = True
            bm_safe = True
            smask_safe = True
            text_render_mode = 0
            text_horiz_scale = 100.0
            font_size = 12.0
            ctm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
            active_font = None
            gs_stack.clear()
            in_text = False
            can_coalesce = False
            tm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
            tlm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
            tl = 0.0
            op_stack.clear()
            pending_paths.clear()
            current_bbox = None
        elif tok == "BT":
            in_text = True
            can_coalesce = False
            _push_raw_break()
            tm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
            tlm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
            op_stack.clear()
        elif tok == "ET":
            in_text = False
            can_coalesce = False
            op_stack.clear()
        elif in_text and tok == "Tm":
            vals = _trailing_nums(op_stack, 6)
            if vals is not None:
                tm = (vals[0], vals[1], vals[2], vals[3], vals[4], vals[5])
                tlm = tm
                can_coalesce = False
                _push_raw_break()
            op_stack.clear()
        elif in_text and tok in ("Td", "TD"):
            vals = _trailing_nums(op_stack, 2)
            if vals is not None:
                if tok == "TD":
                    tl = -vals[1]
                tlm = _concat_ctm((1.0, 0.0, 0.0, 1.0, vals[0], vals[1]), tlm)
                tm = tlm
                can_coalesce = False
                _push_raw_break()
            op_stack.clear()
        elif tok == "TL":
            vals = _trailing_nums(op_stack, 1)
            if vals is not None:
                tl = vals[0]
            op_stack.clear()
        elif in_text and tok == "T*":
            tlm = _concat_ctm((1.0, 0.0, 0.0, 1.0, 0.0, -tl), tlm)
            tm = tlm
            can_coalesce = False
            _push_raw_break()
            op_stack.clear()
        elif in_text and tok == "Tj":
            if op_stack and op_stack[-1][0] in ("str", "hex") and op_stack[-1][1]:
                emit_span(str(op_stack[-1][1]))
            op_stack.clear()
        elif in_text and tok in ("'", '"'):
            tlm = _concat_ctm((1.0, 0.0, 0.0, 1.0, 0.0, -tl), tlm)
            tm = tlm
            can_coalesce = False
            _push_raw_break()
            if op_stack and op_stack[-1][0] in ("str", "hex") and op_stack[-1][1]:
                emit_span(str(op_stack[-1][1]))
            op_stack.clear()
        elif in_text and tok == "TJ":
            if op_stack and op_stack[-1][0] == "arr" and op_stack[-1][1]:
                emit_span(str(op_stack[-1][1]))
            op_stack.clear()
        elif tok == "Tf":
            if op_stack and op_stack[-1][0] == "num":
                fs_val = float(op_stack[-1][1])  # type: ignore[arg-type]
                if math.isfinite(fs_val):
                    font_size = fs_val
            if font_table is not None and len(op_stack) >= 2 and op_stack[-2][0] == "name":
                raw_name = str(op_stack[-2][1])
                norm_name = "/" + decode_pdf_name_token(raw_name[1:])
                active_font = font_table.get(norm_name)
            op_stack.clear()
        elif tok == "Tr":
            vals = _trailing_nums(op_stack, 1)
            if vals is not None and vals[0].is_integer() and 0 <= int(vals[0]) <= 7:
                text_render_mode = int(vals[0])
            op_stack.clear()
        elif tok == "Tz":
            vals = _trailing_nums(op_stack, 1)
            if vals is not None and math.isfinite(vals[0]):
                text_horiz_scale = vals[0]
            op_stack.clear()
        elif tok == "gs":
            if op_stack and op_stack[-1][0] == "name":
                raw_gs = str(op_stack[-1][1])
                gs_name = "/" + decode_pdf_name_token(raw_gs[1:])
                if ext_gstate_map is not None and gs_name in ext_gstate_map:
                    sp_ca, sp_bm, sp_sm = ext_gstate_map[gs_name]
                    if sp_ca is not None:
                        ca_safe = sp_ca
                    if sp_bm is not None:
                        bm_safe = sp_bm
                    if sp_sm is not None:
                        smask_safe = sp_sm
                elif pdf_has_unsafe_extgstate:
                    ca_safe = False
            elif pdf_has_unsafe_extgstate:
                ca_safe = False
            op_stack.clear()
        elif tok == "q":
            can_coalesce = False
            if len(gs_stack) < 64:
                gs_stack.append(
                    (dark_fill, light_fill, fill_cs, ca_safe, bm_safe, smask_safe, text_render_mode, text_horiz_scale, font_size, ctm, tl, active_font)
                )
            else:
                state["hit_cap"] = True
            op_stack.clear()
        elif tok == "Q":
            can_coalesce = False
            if gs_stack:
                dark_fill, light_fill, fill_cs, ca_safe, bm_safe, smask_safe, text_render_mode, text_horiz_scale, font_size, ctm, tl, active_font = gs_stack.pop()
            op_stack.clear()
        elif tok == "cm":
            can_coalesce = False
            vals = _trailing_nums(op_stack, 6)
            if vals is not None:
                ctm = _concat_ctm(vals, ctm)
            op_stack.clear()
        elif tok == "cs":
            if op_stack and op_stack[-1][0] == "name":
                raw_cs = str(op_stack[-1][1])
                cs_name = "/" + decode_pdf_name_token(raw_cs[1:])
                fill_cs = cs_name
                if cs_name in DARK_RESET_CS:
                    dark_fill = True
                    light_fill = False
                else:
                    if cs_name == "/Pattern":
                        dark_fill = False
                    light_fill = False
            op_stack.clear()
        elif tok == "g":
            vals = _trailing_nums(op_stack, 1)
            if vals is not None:
                fill_cs = "/DeviceGray"
                dark_fill = 0.0 <= vals[0] <= 0.15
                light_fill = 0.65 <= vals[0] <= 1.0
            op_stack.clear()
        elif tok == "rg":
            vals = _trailing_nums(op_stack, 3)
            if vals is not None:
                fill_cs = "/DeviceRGB"
                r_v, g_v, b_v = vals[0], vals[1], vals[2]
                dark_fill = (0.0 <= r_v <= 0.15) and (0.0 <= g_v <= 0.15) and (0.0 <= b_v <= 0.15)
                in_range = (0.0 <= r_v <= 1.0) and (0.0 <= g_v <= 1.0) and (0.0 <= b_v <= 1.0)
                light_fill = in_range and (0.2126 * r_v + 0.7152 * g_v + 0.0722 * b_v) >= 0.55
            op_stack.clear()
        elif tok == "k":
            vals = _trailing_nums(op_stack, 4)
            if vals is not None:
                fill_cs = "/DeviceCMYK"
                c_v, m_v, y_v, k_v = vals[0], vals[1], vals[2], vals[3]
                dark_fill = k_v >= 0.85 or (c_v >= 0.7 and m_v >= 0.7 and y_v >= 0.7)
                in_range = (0.0 <= c_v <= 1.0) and (0.0 <= m_v <= 1.0) and (0.0 <= y_v <= 1.0) and (0.0 <= k_v <= 1.0)
                light_fill = in_range and k_v <= 0.2 and c_v <= 0.3 and m_v <= 0.3 and y_v <= 0.3
            op_stack.clear()
        elif tok in ("sc", "scn"):
            if op_stack and op_stack[-1][0] == "name":
                dark_fill = False
                light_fill = False
            else:
                vals = _all_trailing_nums(op_stack)
                if len(vals) == 1:
                    dark_fill = 0.0 <= vals[0] <= 0.15
                    light_fill = (fill_cs in LIGHT_GRAY_CS) and (0.65 <= vals[0] <= 1.0)
                elif len(vals) == 3:
                    r_v, g_v, b_v = vals[0], vals[1], vals[2]
                    dark_fill = (0.0 <= r_v <= 0.15) and (0.0 <= g_v <= 0.15) and (0.0 <= b_v <= 0.15)
                    in_range = (0.0 <= r_v <= 1.0) and (0.0 <= g_v <= 1.0) and (0.0 <= b_v <= 1.0)
                    light_fill = (fill_cs in LIGHT_RGB_CS) and in_range and (0.2126 * r_v + 0.7152 * g_v + 0.0722 * b_v) >= 0.55
                elif len(vals) >= 4:
                    c_v, m_v, y_v, k_v = vals[-4], vals[-3], vals[-2], vals[-1]
                    dark_fill = k_v >= 0.85 or (c_v >= 0.7 and m_v >= 0.7 and y_v >= 0.7)
                    in_range = (0.0 <= c_v <= 1.0) and (0.0 <= m_v <= 1.0) and (0.0 <= y_v <= 1.0) and (0.0 <= k_v <= 1.0)
                    light_fill = (fill_cs in LIGHT_CMYK_CS) and in_range and k_v <= 0.2 and c_v <= 0.3 and m_v <= 0.3 and y_v <= 0.3
                else:
                    dark_fill = False
                    light_fill = False
            op_stack.clear()
        elif tok == "re":
            vals = _trailing_nums(op_stack, 4)
            if vals is not None:
                if len(pending_paths) < 256:
                    rx, ry, rw, rh = vals
                    p0 = _apply_ctm(ctm, rx, ry)
                    p1 = _apply_ctm(ctm, rx + rw, ry)
                    p2 = _apply_ctm(ctm, rx, ry + rh)
                    p3 = _apply_ctm(ctm, rx + rw, ry + rh)
                    pts = [p0, p1, p2, p3]
                    xs = [p[0] for p in pts]
                    ys = [p[1] for p in pts]
                    edge_w = math.hypot(p1[0] - p0[0], p1[1] - p0[1])
                    edge_h = math.hypot(p2[0] - p0[0], p2[1] - p0[1])
                    if all(math.isfinite(v) for v in xs) and all(math.isfinite(v) for v in ys) and edge_w >= 4.0 and edge_h >= 4.0:
                        pending_paths.append([4.0, min(xs), min(ys), max(xs), max(ys)])
                else:
                    state["hit_cap"] = True
            current_bbox = None
            op_stack.clear()
        elif tok == "m":
            vals = _trailing_nums(op_stack, 2)
            if vals is not None:
                if len(pending_paths) < 256:
                    px, py = _apply_ctm(ctm, vals[0], vals[1])
                    if math.isfinite(px) and math.isfinite(py):
                        current_bbox = [1.0, px, py, px, py, [(px, py)], False, False]
                        pending_paths.append(current_bbox)
                    else:
                        current_bbox = None
                else:
                    current_bbox = None
                    state["hit_cap"] = True
            op_stack.clear()
        elif tok in ("l", "c", "v", "y"):
            vals = _trailing_nums(op_stack, 2)
            if current_bbox is not None and vals is not None:
                px, py = _apply_ctm(ctm, vals[0], vals[1])
                if math.isfinite(px) and math.isfinite(py):
                    current_bbox[0] += 1.0
                    if px < current_bbox[1]:
                        current_bbox[1] = px
                    if py < current_bbox[2]:
                        current_bbox[2] = py
                    if px > current_bbox[3]:
                        current_bbox[3] = px
                    if py > current_bbox[4]:
                        current_bbox[4] = py
                    if tok == "l":
                        if len(current_bbox[5]) < 256:
                            current_bbox[5].append((px, py))
                        else:
                            current_bbox[7] = True
                    else:
                        current_bbox[6] = True
            op_stack.clear()
        elif tok == "h":
            current_bbox = None
            op_stack.clear()
        elif tok in ("f", "F", "f*", "B", "B*", "b", "b*"):
            can_coalesce = False
            if dark_fill and pending_paths:
                cur_stream_key = f"{stream_id}:{seg_id}"
                for box in pending_paths:
                    if box[0] < 3.0 or (box[3] - box[1]) < 4.0 or (box[4] - box[2]) < 4.0:
                        continue
                    if len(box) >= 8 and (not box[6]) and (not box[7]) and _polygon_min_thickness(box[5]) < 3.99:
                        continue
                    if state["total_rects"] >= MAX_RECTS_TOTAL:
                        state["hit_cap"] = True
                        break
                    state["total_rects"] += 1
                    order = paint_order
                    paint_order += 1
                    rects.append((box[1], box[2], box[3], box[4], cur_stream_key, order, False, page_id))
            pending_paths.clear()
            current_bbox = None
            op_stack.clear()
        elif tok in ("S", "s", "n"):
            pending_paths.clear()
            current_bbox = None
            op_stack.clear()
        else:
            op_stack.clear()
    final_spans = [(t.strip(), x, y, sk, ord_i, is_l, pid) for (t, x, y, sk, ord_i, is_l, pid) in spans if t.strip()]
    return final_spans, rects, "".join(raw_parts)


def _extract_content_spans_and_dark_rects(
    stream_content: str, state: dict, font_table: Optional[dict[str, dict[str, Any]]] = None
) -> tuple[list[tuple[str, float, float]], list[tuple[float, float, float, float]]]:
    """Backward-compatible wrapper returning 3-tuple spans and 4-tuple dark rects."""
    meta_spans, meta_rects, _ = _extract_content_spans_and_dark_rects_with_meta(stream_content, state, font_table, 0)
    return [(t, x, y) for (t, x, y, _, _, _, _) in meta_spans], [(x1, y1, x2, y2) for (x1, y1, x2, y2, _, _, _, _) in meta_rects]


def _polygon_min_thickness(pts: list[tuple[float, float]]) -> float:
    n = len(pts)
    if n < 3:
        return 0.0
    twice_area = 0.0
    perimeter = 0.0
    for i in range(n):
        x1, y1 = pts[i]
        x2, y2 = pts[(i + 1) % n]
        twice_area += x1 * y2 - x2 * y1
        perimeter += math.hypot(x2 - x1, y2 - y1)
    area = abs(twice_area) * 0.5
    if perimeter <= 0.0 or area <= 0.0:
        return 0.0
    h = perimeter * 0.5
    disc = h * h - 4.0 * area
    return (h - math.sqrt(disc)) * 0.5 if disc > 0.0 else h * 0.5


def _skip_hex_string_if_valid(text: str, idx: int, limit: int) -> int:
    j = idx + 1
    while j < limit:
        ch = text[j]
        if ch in _HEX_CHARS or ch in _PDF_WS:
            j += 1
            continue
        if ch == ">":
            return j + 1
        return idx + 1
    return idx + 1


def _strip_nested_dicts_and_literals(d: str) -> str:
    out: list[str] = []
    end = len(d) - 2
    i = 2
    depth = 0
    while i < end:
        ch = d[i]
        if ch == "%":
            i += 1
            while i < end and d[i] not in ("\n", "\r"):
                i += 1
            if depth == 0:
                out.append(" ")
            continue
        if ch == "(":
            _, i = _scan_literal_string(d, i, end, False)
            if depth == 0:
                out.append(" ")
            continue
        if ch == "<":
            if i + 1 < end and d[i + 1] == "<":
                depth += 1
                i += 2
                if depth == 1:
                    out.append(" ")
                continue
            next_hex = _skip_hex_string_if_valid(d, i, end)
            if depth == 0:
                out.append(d[i:next_hex])
            i = next_hex
            continue
        if ch == ">" and i + 1 < end and d[i + 1] == ">":
            if depth > 0:
                depth -= 1
            i += 2
            continue
        if depth == 0:
            out.append(ch)
        i += 1
    return "".join(out)


def _parse_annot_color(d: str, pattern: re.Pattern[str]) -> Optional[list[float]]:
    m = pattern.search(d)
    if not m:
        return None
    parts = [tok for tok in m.group(1).strip().split() if tok]
    if len(parts) == 0:
        return []
    if len(parts) not in (1, 3, 4):
        return None
    vals = [_safe_float(tok) for tok in parts]
    if any(v is None for v in vals):
        return None
    return [v for v in vals if v is not None]


def _is_dark_color_array(vals: Optional[list[float]]) -> bool:
    if not vals:
        return False
    if len(vals) == 1:
        return 0.0 <= vals[0] <= 0.15
    if len(vals) == 3:
        return (0.0 <= vals[0] <= 0.15) and (0.0 <= vals[1] <= 0.15) and (0.0 <= vals[2] <= 0.15)
    if len(vals) == 4:
        return vals[3] >= 0.85 or (vals[0] >= 0.7 and vals[1] >= 0.7 and vals[2] >= 0.7)
    return False


def _scan_literal_closed(s: str, start: int, end: int) -> tuple[int, bool]:
    i = start + 1
    depth = 1
    while i < end and depth > 0:
        ch = s[i]
        if ch == "\\" and i + 1 < end:
            i += 2
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1, True
        i += 1
    return i, False


def _extract_dark_annot_rects(text: str, state: dict) -> list[tuple[float, float, float, float]]:
    rects: list[tuple[float, float, float, float]] = []
    if SUBTYPE_RE.search(text) is None:
        return rects
    max_span = 16384
    fwd_budget = max(len(text) * 2, 65536)
    fwd_spent = 0
    cursor = 0
    malformed_paren_resyncs = 0
    open_stack: list[int] = []
    tried_dict_starts: set[int] = set()
    n = len(text)
    for m in SUBTYPE_RE.finditer(text):
        subtype = m.group(1)
        anchor = m.start()
        anchor_end = m.end()
        while cursor < anchor:
            ch = text[cursor]
            if ch == "%":
                cursor += 1
                while cursor < n and text[cursor] not in ("\n", "\r"):
                    cursor += 1
                continue
            if ch == "(":
                open_pos = cursor
                scan_limit = min(n, open_pos + 65536)
                nxt, closed = _scan_literal_closed(text, open_pos, scan_limit)
                if closed:
                    cursor = nxt
                else:
                    state["hit_cap"] = True
                    if malformed_paren_resyncs < 8:
                        malformed_paren_resyncs += 1
                        cursor = open_pos + 1
                    else:
                        cursor = scan_limit
                continue
            if ch == "<":
                if cursor + 1 < n and text[cursor + 1] == "<":
                    open_stack.append(cursor)
                    cursor += 2
                    continue
                cursor = _skip_hex_string_if_valid(text, cursor, n)
                continue
            if ch == ">" and cursor + 1 < n and text[cursor + 1] == ">":
                if open_stack:
                    open_stack.pop()
                cursor += 2
                continue
            cursor += 1
        if cursor > anchor or not open_stack:
            continue
        dict_start = open_stack[-1]
        if anchor - dict_start > max_span or dict_start in tried_dict_starts:
            continue
        tried_dict_starts.add(dict_start)

        limit = min(n, dict_start + max_span)
        fwd = anchor_end
        fwd_depth = 1
        dict_end = -1
        while fwd < limit:
            fwd_spent += 1
            if fwd_spent > fwd_budget:
                state["hit_cap"] = True
                return rects
            ch = text[fwd]
            if ch == "%":
                fwd += 1
                while fwd < limit and text[fwd] not in ("\n", "\r"):
                    fwd += 1
                continue
            if ch == "(":
                open_pos = fwd
                nxt, closed = _scan_literal_closed(text, open_pos, limit)
                if closed:
                    fwd = nxt
                else:
                    state["hit_cap"] = True
                    fwd = open_pos + 1
                continue
            if ch == "<":
                if fwd + 1 < limit and text[fwd + 1] == "<":
                    fwd_depth += 1
                    fwd += 2
                    continue
                fwd = _skip_hex_string_if_valid(text, fwd, limit)
                continue
            if ch == ">" and fwd + 1 < limit and text[fwd + 1] == ">":
                fwd_depth -= 1
                fwd += 2
                if fwd_depth == 0:
                    dict_end = fwd
                    break
                continue
            fwd += 1
        if dict_end == -1:
            continue
        top_d = _strip_nested_dicts_and_literals(text[dict_start:dict_end])
        rm = RECT_FIELD_RE.search(top_d)
        if not rm:
            continue
        coords = [_safe_float(rm.group(k)) for k in (1, 2, 3, 4)]
        if any(v is None for v in coords):
            continue
        ic_vals = _parse_annot_color(top_d, IC_FIELD_RE)
        c_vals = None if ic_vals is not None else _parse_annot_color(top_d, C_FIELD_RE)
        is_dark = subtype == "Redact" or (_is_dark_color_array(ic_vals) if ic_vals is not None else _is_dark_color_array(c_vals))
        if not is_dark:
            continue
        x1, x2 = sorted((coords[0], coords[2]))  # type: ignore[arg-type]
        y1, y2 = sorted((coords[1], coords[3]))  # type: ignore[arg-type]
        if x2 - x1 < 4.0 or y2 - y1 < 4.0:
            continue
        if state["total_rects"] >= MAX_RECTS_TOTAL:
            state["hit_cap"] = True
            break
        state["total_rects"] += 1
        rects.append((x1, y1, x2, y2))
    return rects


def _overlaps(sp: tuple[Any, ...], rc: tuple[Any, ...]) -> bool:
    x, y = sp[1], sp[2]
    x1, y1, x2, y2 = rc[0], rc[1], rc[2], rc[3]
    return (x1 - 8.0) <= x <= (x2 + 4.0) and (y1 - 8.0) <= y <= (y2 + 8.0)


def _is_benign_dark_banner_overlap(sp: tuple[Any, ...], rc: tuple[Any, ...]) -> bool:
    if len(sp) < 6 or len(rc) < 7:
        return False
    if rc[6]:  # is_annot
        return False
    if sp[3] != rc[4]:  # stream_key mismatch
        return False
    return bool(sp[5]) and (rc[5] < sp[4])


def _has_any_overlap(
    spans: list[tuple[Any, ...]],
    rects: list[tuple[Any, ...]],
    state: dict,
) -> bool:
    if not spans or not rects:
        return False
    cell = 64.0
    grid_by_page: dict[str, dict[tuple[int, int], list[tuple[Any, ...]]]] = {}
    large_by_page: dict[str, list[tuple[Any, ...]]] = {}
    grid_all: dict[tuple[int, int], list[tuple[Any, ...]]] = {}
    large_all: list[tuple[Any, ...]] = []
    has_pageless_spans = any(not (sp[6] if len(sp) >= 7 else None) for sp in spans)
    insertions = 0
    all_insertions = 0

    for rc in rects:
        p_key = (rc[7] if len(rc) >= 8 and rc[7] else "") or ""
        x1, y1, x2, y2 = rc[0], rc[1], rc[2], rc[3]
        gx1, gx2 = math.floor((x1 - 8.0) / cell), math.floor((x2 + 4.0) / cell)
        gy1, gy2 = math.floor((y1 - 8.0) / cell), math.floor((y2 + 8.0) / cell)
        cell_count = (gx2 - gx1 + 1) * (gy2 - gy1 + 1)
        if cell_count > 32:
            lp = large_by_page.setdefault(p_key, [])
            if len(lp) < MAX_LARGE_RECTS:
                lp.append(rc)
            else:
                state["hit_cap"] = True
            if has_pageless_spans:
                if len(large_all) < MAX_LARGE_RECTS:
                    large_all.append(rc)
                else:
                    state["hit_cap"] = True
            continue
        if insertions + cell_count > MAX_GRID_INSERTIONS:
            state["hit_cap"] = True
            break
        p_grid = grid_by_page.setdefault(p_key, {})
        for gx in range(gx1, gx2 + 1):
            for gy in range(gy1, gy2 + 1):
                p_grid.setdefault((gx, gy), []).append(rc)
                insertions += 1
                if has_pageless_spans and all_insertions < MAX_GRID_INSERTIONS:
                    grid_all.setdefault((gx, gy), []).append(rc)
                    all_insertions += 1

    checks = 0

    def _check_bucket(sp: tuple[Any, ...], arr: Optional[list[tuple[Any, ...]]]) -> int:
        nonlocal checks
        if not arr:
            return 0
        for rc in arr:
            checks += 1
            if _overlaps(sp, rc) and not _is_benign_dark_banner_overlap(sp, rc):
                return 1
            if checks >= MAX_OVERLAP_CHECKS:
                state["hit_cap"] = True
                return -1
        return 0

    global_grid = grid_by_page.get("")
    global_large = large_by_page.get("")

    for sp in spans:
        if REDACTED_RE.match(sp[0].strip()):
            continue
        ck = (math.floor(sp[1] / cell), math.floor(sp[2] / cell))
        sp_pid = sp[6] if len(sp) >= 7 else None
        if sp_pid:
            p_grid = grid_by_page.get(sp_pid)
            r1 = _check_bucket(sp, p_grid.get(ck) if p_grid else None)
            if r1 != 0:
                return r1 > 0
            r2 = _check_bucket(sp, large_by_page.get(sp_pid))
            if r2 != 0:
                return r2 > 0
            r3 = _check_bucket(sp, global_grid.get(ck) if global_grid else None)
            if r3 != 0:
                return r3 > 0
            r4 = _check_bucket(sp, global_large)
            if r4 != 0:
                return r4 > 0
        else:
            r1 = _check_bucket(sp, grid_all.get(ck))
            if r1 != 0:
                return r1 > 0
            r2 = _check_bucket(sp, large_all)
            if r2 != 0:
                return r2 > 0
    return False


def audit_pdf_bytes_stdlib(
    pdf_bytes: bytes,
    canary: Optional[str] = None,
    *,
    _cache: Optional[dict[str, Any]] = None,
) -> dict:
    """Pure Python stdlib O(N) read-only static PDF redaction & metadata audit."""
    if not isinstance(pdf_bytes, (bytes, bytearray)) or len(pdf_bytes) == 0:
        return {"valid_pdf_header": False, "risk_level": "invalid", "findings": ["Empty PDF input."]}
    if len(pdf_bytes) > MAX_PDF_BYTES:
        return {"valid_pdf_header": False, "risk_level": "invalid", "findings": [f"PDF exceeds {MAX_PDF_BYTES} byte cap."]}
    has_canary = bool(canary and canary.strip())
    raw = bytes(pdf_bytes)
    valid_cache = _ensure_valid_cache(_cache, raw)
    if not has_canary and valid_cache is not None and "pdf_audit" in valid_cache:
        return valid_cache["pdf_audit"]
    if not re.search(rb"%PDF-\d+\.\d+", raw[:1024]):
        inv = {"valid_pdf_header": False, "risk_level": "invalid", "findings": ["Missing %PDF-x.y header within first 1024 bytes."]}
        if not has_canary and valid_cache is not None:
            valid_cache["pdf_audit"] = inv
        return inv

    parsed_pdf = _get_pdf_streams_and_fonts(raw, valid_cache)
    latin1 = parsed_pdf["latin1"]
    decoded_parts = parsed_pdf["decoded_parts"]
    stream_entries = parsed_pdf["stream_entries"]
    stream_by_obj = parsed_pdf.get("stream_by_obj") or {}
    stream_meta = parsed_pdf.get("stream_meta") or []
    non_stream_latin1 = parsed_pdf["non_stream_latin1"]
    flate_decompressed = parsed_pdf["flate_decompressed"]
    uninspected_streams = parsed_pdf["uninspected_streams"]
    uninspected_non_image_streams = int(parsed_pdf.get("non_stream_uninspected") or 0)
    font_ctx = parsed_pdf["font_ctx"]
    corpora = [latin1, *decoded_parts]
    annot_corpora = [non_stream_latin1, *decoded_parts]
    scan_state = {"hit_cap": False, "total_spans": 0, "total_rects": 0}

    eof_count = latin1.count("%%EOF")
    has_incremental = eof_count > 1
    is_encrypted = bool(re.search(r"/Encrypt\b", latin1) or re.search(r"/Encrypt\b", _normalize_pdf_dict_names(non_stream_latin1)))
    has_xmp = any(bool(XMP_RE.search(c)) for c in corpora)
    has_acroform = any(bool(re.search(r"/AcroForm\b", c)) for c in corpora)
    has_optional_content = any(bool(re.search(r"/OCProperties\b", c)) for c in corpora)
    has_cropbox = any(bool(re.search(r"/CropBox\b", c)) for c in corpora)
    has_mediabox = any(bool(re.search(r"/MediaBox\b", c)) for c in corpora)

    def _sanitize_pdf_info_value(raw_val: str) -> str:
        s = re.sub(
            r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f]",
            "",
            str(raw_val or ""),
        )
        s = re.sub(r"\s+", " ", s).strip()
        if not s:
            return ""

        def _redact_url(m: re.Match[str]) -> str:
            raw_u = re.sub(r"^([A-Za-z][A-Za-z0-9+.-]{1,24}):/+", r"\1://", m.group(0).replace("\\", "/"))
            if re.match(r"^file:", raw_u, re.I):
                return "file://[redacted]"
            try:
                u = urllib.parse.urlsplit(raw_u)
                if u.scheme and u.hostname:
                    raw_host = u.hostname
                    if ":" in raw_host:
                        bare = raw_host[1:-1] if raw_host.startswith("[") and raw_host.endswith("]") else raw_host
                        try:
                            bare = ipaddress.ip_address(bare).compressed
                        except ValueError:
                            return "[redacted-url]"
                        host = f"[{bare}]"
                    else:
                        if u.scheme.lower() in ("http", "https", "ws", "wss", "ftp") and not re.fullmatch(r"[A-Za-z0-9._-]+", raw_host):
                            return "[redacted-url]"
                        host = raw_host
                    default_ports = {"http": 80, "https": 443, "ftp": 21, "ws": 80, "wss": 443}
                    port = f":{u.port}" if (u.port is not None and default_ports.get(u.scheme.lower()) != u.port) else ""
                    return f"{u.scheme.lower()}://{host}{port}"
            except Exception:
                pass
            return "[redacted-url]"

        def _redact_posix(m: re.Match[str]) -> str:
            parts = [p for p in m.group(0).split("/") if p]
            base = parts[-1][:64] if parts else "redacted"
            return f"[local-path]/{base}"

        s = re.sub(
            r"(?<![A-Za-z0-9])(?:(?:https?|wss?|ftp|file):[\\/]+|[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,})[^\s\"'<>|)]+",
            _redact_url,
            s,
            flags=re.I,
        )
        s = re.sub(
            r"(?<![A-Za-z0-9:/\\])//(?:[^\s/?#\"'<>|)\\]*@(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d+)?(?:[/?#\\][^\s\"'<>|)]*)?|[A-Za-z0-9._-]+/[^\s\"'<>|)]+)",
            "UNC://[redacted]",
            s,
        )
        s = re.sub(
            r"(?<![A-Za-z0-9:/\\])\\\\(?:[^\s\\/\"'<>|)]*@[^\s\"'<>|)]+|[^\s\\/\"'<>|)]+\\[^\s\"'<>|)]*)",
            "UNC://[redacted]",
            s,
        )
        s = re.sub(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:[^\\/\s\"'<>|)]+[\\/])+([^\\/\s\"'<>|)]+)", r"[local-path]/\1", s)
        s = re.sub(r"(?<![A-Za-z0-9._-])/(?:Users|home|root|private/var|var/folders|etc)/[^\s\"'<>|)]+", _redact_posix, s, flags=re.I)
        return s[:200]

    info_metadata: dict[str, str] = {}
    for key in INFO_KEYS:
        vals = _extract_key_string_values(corpora, key, 1)
        if vals:
            cleaned_val = _sanitize_pdf_info_value(vals[0])
            if cleaned_val:
                info_metadata[key] = cleaned_val

    all_spans: list[tuple[str, float, float, str, int, bool, Optional[str]]] = []
    all_rects: list[tuple[float, float, float, float, str, int, bool, Optional[str]]] = []
    decoded_stream_texts: list[str] = []
    overlay_risk = False
    global_fonts = font_ctx["global_fonts"]
    stream_fonts_map = font_ctx["stream_fonts_by_obj_key"]

    for ac in annot_corpora:
        for (x1, y1, x2, y2) in _extract_dark_annot_rects(ac, scan_state):
            all_rects.append((x1, y1, x2, y2, "annot", 0, True, None))

    obj_cap = {"hit_cap": False}
    obj_map = font_ctx.get("obj_map") if isinstance(font_ctx.get("obj_map"), dict) else index_pdf_objects(non_stream_latin1, stream_entries, obj_cap)
    pdf_has_unsafe_extgstate = _detect_unsafe_extgstate(annot_corpora)

    page_content_groups: list[tuple[str, list[str], dict[str, tuple[Optional[bool], Optional[bool], Optional[bool]]]]] = []
    grouped_stream_obj_keys: set[str] = set()
    form_obj_keys: set[str] = set()
    global_ext_gstate_map: dict[str, tuple[Optional[bool], Optional[bool], Optional[bool]]] = {}
    for obj_key, body in obj_map.items():
        if not body or "<<" not in body:
            continue
        d = parse_pdf_dict_entries(body)
        type_name = _resolve_dict_name_value(d.get("Type"), obj_map)
        subtype_name = _resolve_dict_name_value(d.get("Subtype"), obj_map)
        if subtype_name == "/Form":
            form_obj_keys.add(obj_key)
        if "Resources" in d:
            for gk, gv in _extract_extgstate_from_resources(d.get("Resources"), obj_map).items():
                if gk not in global_ext_gstate_map:
                    global_ext_gstate_map[gk] = gv
                else:
                    global_ext_gstate_map[gk] = _merge_extgstate_spec(global_ext_gstate_map[gk], gv)
        elif "ExtGState" in d:
            for gk, gv in _extract_extgstate_from_resources(body, obj_map).items():
                if gk not in global_ext_gstate_map:
                    global_ext_gstate_map[gk] = gv
                else:
                    global_ext_gstate_map[gk] = _merge_extgstate_spec(global_ext_gstate_map[gk], gv)
        if type_name == "/Page" or "Contents" in d:
            contents_val = d.get("Contents")
            if contents_val:
                resolved_contents = _resolve_pdf_indirect_value(contents_val, obj_map) or contents_val
                refs: list[str] = []
                if resolved_contents.strip().startswith("["):
                    refs = _extract_indirect_refs_list(resolved_contents)
                else:
                    sref = _parse_single_indirect_ref(contents_val)
                    if sref:
                        refs = [sref]
                if refs:
                    page_ext_gs = _resolve_page_extgstate_map(d, obj_map)
                    page_content_groups.append((obj_key, refs, page_ext_gs))
                    grouped_stream_obj_keys.update(refs)

    next_stream_id = 1

    def _scan_one_stream(
        content: str,
        ft: dict[str, dict[str, Any]],
        allow_banner_exemption: bool = True,
        ext_gstate_map: Optional[dict[str, tuple[Optional[bool], Optional[bool], Optional[bool]]]] = None,
        page_id: Optional[str] = None,
    ) -> None:
        nonlocal overlay_risk, next_stream_id
        sid = next_stream_id
        next_stream_id += 1
        spans, rects, raw_joined = _extract_content_spans_and_dark_rects_with_meta(
            content, scan_state, ft, sid, allow_banner_exemption, pdf_has_unsafe_extgstate, ext_gstate_map, page_id
        )
        all_spans.extend(spans)
        if has_canary and (spans or raw_joined):
            if raw_joined:
                decoded_stream_texts.append(raw_joined)
            if spans:
                decoded_stream_texts.append(" ".join(sp[0] for sp in spans))
                decoded_stream_texts.append("".join(sp[0] for sp in spans))
        all_rects.extend(rects)
        if not overlay_risk and spans and rects:
            overlay_risk = _has_any_overlap(spans, rects, scan_state)

    if "BT" in non_stream_latin1 or "re" in non_stream_latin1:
        _scan_one_stream(non_stream_latin1, global_fonts, True, global_ext_gstate_map, None)
    for page_id, refs, page_ext_gs in page_content_groups:
        parts: list[str] = []
        all_present = True
        group_fonts = global_fonts
        for ref in refs:
            entry = stream_by_obj.get(ref)
            if not entry or not entry.get("content") or is_safe_to_skip_binary_stream(entry, font_ctx):
                all_present = False
                continue
            if ref in stream_fonts_map:
                group_fonts = stream_fonts_map[ref]
            parts.append(entry["content"])
        if parts:
            _scan_one_stream("\n".join(parts), group_fonts, all_present, page_ext_gs, page_id)
    for entry in stream_entries:
        if not entry or not entry.get("content") or is_safe_to_skip_binary_stream(entry, font_ctx):
            continue
        obj_k = entry.get("obj_key")
        if obj_k and obj_k in grouped_stream_obj_keys:
            continue
        ft = (stream_fonts_map.get(obj_k) if obj_k else None) or global_fonts
        is_form = bool(obj_k and obj_k in form_obj_keys)
        _scan_one_stream(entry["content"], ft, not is_form, global_ext_gstate_map, None)

    if not overlay_risk and all_spans and all_rects:
        overlay_risk = _has_any_overlap(all_spans, all_rects, scan_state)
    if scan_state["hit_cap"] or font_ctx.get("hit_cap") or obj_cap.get("hit_cap"):
        uninspected_streams += 1
        uninspected_non_image_streams += 1

    content_obj_keys = font_ctx.get("content_stream_obj_keys") or set()
    image_xobjects_count = 0
    for sm in stream_meta:
        is_real_img = False
        sm_dict = sm.get("dict") if sm else ""
        if sm_dict:
            d = parse_pdf_dict_entries(sm_dict)
            sub_name = _resolve_dict_name_value(d.get("Subtype"), obj_map)
            if sub_name == "/Image" and not (sm.get("obj_key") and sm.get("obj_key") in content_obj_keys):
                is_real_img = True
        if is_real_img:
            image_xobjects_count += 1
        elif sm and sm.get("uninspected"):
            uninspected_non_image_streams += 1
    image_only_unverified_without_ocr = (
        (not is_encrypted)
        and (uninspected_non_image_streams == 0)
        and (image_xobjects_count > 0)
        and (len(all_spans) == 0)
    )

    annot_contents = _extract_key_string_values(corpora, "Contents", 200)
    annotation_contents_count = len(annot_contents)
    has_annotations = any(bool(re.search(r"/Annots\b", c)) for c in corpora) or annotation_contents_count > 0

    canary_found = None
    if has_canary and canary is not None:
        canary_found = (
            any(canary in c for c in corpora)
            or any(canary in sp[0] for sp in all_spans)
            or any(canary in txt for txt in decoded_stream_texts)
        )

    findings: list[str] = []
    if canary_found:
        findings.append("CRITICAL: Supplied redacted canary string is still present in raw or FlateDecode streams.")
    if overlay_risk:
        findings.append("HIGH: Live PDF text coordinates overlap a dark filled rectangle or dark redaction annotation (verify true content removal).")
    if is_encrypted:
        findings.append("MEDIUM: /Encrypt dictionary detected — decrypt locally before redaction verification.")
    if info_metadata:
        findings.append(f"MEDIUM: Residual /Info metadata detected ({', '.join(info_metadata.keys())}).")
    if has_xmp:
        findings.append("MEDIUM: Embedded XMP XML metadata packet detected.")
    if has_incremental:
        findings.append(f"MEDIUM: Multiple %%EOF markers ({eof_count}) indicate incremental saves.")
    if has_acroform:
        findings.append("MEDIUM: Unflattened /AcroForm interactive fields detected.")
    if annotation_contents_count > 0:
        findings.append(f"MEDIUM: Unflattened PDF annotation /Contents strings detected ({annotation_contents_count}).")
    if has_optional_content:
        findings.append("LOW: Optional Content Groups (/OCProperties) detected — hidden layers may contain unrendered text.")
    if uninspected_streams > 0:
        findings.append(f"INFO: {uninspected_streams} stream(s) could not be statically decoded or exceeded safety caps — verify with qpdf/pdftotext.")
    if image_only_unverified_without_ocr:
        findings.append(
            f"INFO: Image-only PDF detected ({image_xobjects_count} /Subtype /Image stream(s), 0 extractable text spans) — static non-OCR inspection cannot verify rasterized content; run OCR or visual inspection before sharing."
        )
    if has_cropbox and has_mediabox:
        findings.append("INFO: Both /MediaBox and /CropBox present — verify sensitive text outside /CropBox margins was purged.")

    if canary_found or overlay_risk:
        risk_level = "high"
    elif is_encrypted or info_metadata or has_xmp or has_incremental or has_acroform or annotation_contents_count > 0:
        risk_level = "medium"
    elif has_optional_content or uninspected_streams > 0 or (has_cropbox and has_mediabox) or image_only_unverified_without_ocr:
        risk_level = "low"
    else:
        risk_level = "clean"

    report = {
        "valid_pdf_header": True,
        "bytes": len(raw),
        "risk_level": risk_level,
        "signals": {
            "eof_markers": eof_count,
            "incremental_updates": has_incremental,
            "is_encrypted": is_encrypted,
            "flate_streams_decompressed": flate_decompressed,
            "uninspected_streams": uninspected_streams,
            "cmap_fonts_decoded": font_ctx["cmap_fonts_count"],
            "image_xobjects_count": image_xobjects_count,
            "extracted_text_spans_count": len(all_spans),
            "image_only_unverified_without_ocr": image_only_unverified_without_ocr,
            "info_metadata": info_metadata,
            "has_xmp_metadata": has_xmp,
            "has_acroform": has_acroform,
            "has_annotations": has_annotations,
            "annotation_contents_count": annotation_contents_count,
            "has_optional_content_layers": has_optional_content,
            "has_cropbox_and_mediabox": has_cropbox and has_mediabox,
            "possible_overlay_redaction_risk": overlay_risk,
            "canary_found_in_bytes": canary_found,
        },
        "findings": findings,
        "remediation": (
            [
                "No static byte-level, FlateDecode-stream, metadata, or incremental-save warnings detected. Always pair static checks with pdftotext and visual verification before sharing sensitive files.",
            ]
            if not findings
            else [
                "Use true content-stream redaction (not visual black rectangles) and verify extracted text via pdftotext.",
                "Rewrite or linearize PDFs to eliminate incremental %%EOF revisions and strip /Info + XMP metadata.",
                "Flatten interactive AcroForm fields and verify /CropBox margins before external sharing.",
                "Interactive zero-upload browser checker: https://cueoffice.ai/tools/pdf-redaction-checker",
            ]
        ),
        "scope_note": "Read-only offline O(N) static audit (Python stdlib, unified CTM-aware literal, hex & ISO 32000-1 /ToUnicode CMap text/box overlap across stateful grayscale/RGB/CMYK fills, compressed /ObjStm & hex UTF-16BE /Info/annotation metadata, /OCProperties, /CropBox+/MediaBox, ignoring <4pt rules). Does not perform OCR or modify PDFs. Full MCP server, CLI & GitHub Action: https://github.com/Sophon-LLC/sophon-mcp",
    }
    if not has_canary and valid_cache is not None:
        valid_cache["pdf_audit"] = report
    return report


SEVERITY_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3, "invalid": 4, "error": 4}


def walk_pdf_dir(root: pathlib.Path) -> list[pathlib.Path]:
    """Fail-closed case-insensitive recursive PDF collector (never swallows PermissionError, skips symlinks & SKIP_DIRS)."""
    collected: list[pathlib.Path] = []
    with os.scandir(root) as it:
        entries = list(it)
    for entry in entries:
        if entry.is_symlink():
            continue
        if entry.is_dir(follow_symlinks=False):
            if entry.name in SKIP_DIRS:
                continue
            collected.extend(walk_pdf_dir(pathlib.Path(entry.path)))
        elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(".pdf"):
            collected.append(pathlib.Path(entry.path))
    return sorted(collected)


class PdfRedactionLeakError(RuntimeError):
    """Raised when a PDF exceeds the configured pre-ingestion risk threshold."""

    def __init__(self, path: str, report: dict):
        self.path = path
        self.report = report
        summary = "; ".join(report.get("findings") or ["Unknown risk"])
        super().__init__(f"Blocked '{path}' (risk={report.get('risk_level')}): {summary}")


def audit_pdf_file(path, canary: Optional[str] = None) -> dict:
    p = pathlib.Path(path)
    try:
        st = p.stat()
        if st.st_size == 0:
            return {"valid_pdf_header": False, "risk_level": "invalid", "findings": ["Empty 0-byte PDF file."]}
        if st.st_size > MAX_PDF_BYTES:
            return {"valid_pdf_header": False, "risk_level": "invalid", "findings": [f"PDF exceeds {MAX_PDF_BYTES} byte cap ({st.st_size} bytes)."]}
        data = p.read_bytes()
    except OSError as exc:
        return {"valid_pdf_header": False, "risk_level": "invalid", "findings": [f"Unreadable file: {exc.strerror or exc}"]}
    return audit_pdf_bytes_stdlib(data, canary=canary)


def assert_pdf_safe_for_rag(path, fail_on: str = "high", canary: Optional[str] = None) -> dict:
    if fail_on not in ("low", "medium", "high"):
        raise ValueError(f"fail_on must be 'low', 'medium', or 'high' (got {fail_on!r})")
    report = audit_pdf_file(path, canary=canary)
    if SEVERITY_RANK.get(report.get("risk_level", "invalid"), 4) >= SEVERITY_RANK[fail_on]:
        raise PdfRedactionLeakError(str(path), report)
    return report


def filter_safe_pdfs(paths, fail_on: str = "high", canary: Optional[str] = None):
    if fail_on not in ("low", "medium", "high"):
        raise ValueError(f"fail_on must be 'low', 'medium', or 'high' (got {fail_on!r})")
    roots = [pathlib.Path(paths)] if isinstance(paths, (str, pathlib.Path)) else [pathlib.Path(x) for x in paths]
    pdfs: list[pathlib.Path] = []
    for root in roots:
        root.stat()  # Fail closed on nonexistent or unreadable root paths
        if root.is_file():
            if root.suffix.lower() != ".pdf":
                raise ValueError(f"Explicit target is not a .pdf file: {root}")
            pdfs.append(root)
        elif root.is_dir():
            pdfs.extend(walk_pdf_dir(root))
        else:
            raise ValueError(f"Unsupported target type: {root}")
    safe, quarantined = [], []
    threshold = SEVERITY_RANK[fail_on]
    for pdf in sorted(set(pdfs)):
        rep = audit_pdf_file(pdf, canary=canary)
        if SEVERITY_RANK.get(rep.get("risk_level", "invalid"), 4) >= threshold:
            quarantined.append((pdf, rep))
        else:
            safe.append(pdf)
    return safe, quarantined


class Tools:
    """Open WebUI Tool wrapper (Workspace -> Tools -> Add Tool)."""

    def audit_pdf_base64_locally(self, pdf_base64: str, canary: str = "") -> str:
        try:
            raw = base64.b64decode(pdf_base64, validate=True)
        except Exception as exc:
            return json.dumps({"valid_pdf_header": False, "risk_level": "invalid", "findings": [f"Invalid Base64: {exc}"]})
        return json.dumps(audit_pdf_bytes_stdlib(raw, canary=canary or None), indent=2)
