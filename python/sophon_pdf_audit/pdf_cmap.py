"""Zero-dependency ISO 32000-1 §9.10.3 PDF `/ToUnicode` CMap, `/ObjStm` object-stream,
Font `/Resources` inheritance, and standard `/Encoding` + `/Differences` decoder.

Strictly O(N) linear, bounded against CMap bombs & reference cycles, fail-closed on caps,
read-only, 1:1 parity with `src/pdf-cmap.mjs`. MIT License — Sophon LLC.
"""

from __future__ import annotations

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
