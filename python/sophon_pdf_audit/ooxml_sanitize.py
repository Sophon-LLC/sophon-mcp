"""Zero-dependency Python stdlib Copy-Only Deterministic OOXML (.docx/.xlsx/.pptx) Safe Sanitizer.

100% parity with Sophon-LLC/sophon-mcp src/ooxml-sanitize.mjs & bin/sophon-ooxml-sanitize.mjs:
- Copy-only, non-destructive, fail-closed on Zip-Slip, duplicate ZIP entry shadowing,
  encrypted OLE2/ZIP, ZIP bombs, CRC-32 mismatch, and uninspected entries
- Optional SHA-256 optimistic concurrency guard (`if_match_sha256`)
- Lossless byte-for-byte preservation of untouched binary/media parts
- Linear O(N) quote-aware XML tokenizer & stack-based transformer (Word redlines/vanish/comments/DDE,
  Excel hidden/veryHidden sheets + localSheetId/activeTab/calcChain/fullCalcOnLoad + DDE/web formulas,
  PowerPoint hidden slides + speaker notes + comments, macros/ActiveX/beacons/metadata/Unicode stealth)
- Universal OPC consistency pass pruning orphaned `.rels` and `[Content_Types].xml` overrides
- Deterministic PKWARE ZIP output (fixed DOS timestamp 1980-01-01, IEEE 802.3 CRC-32)
- Built-in closed-loop Before-vs-After verification re-audit (`verify_after=True`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import struct
import sys
import urllib.parse
import zlib
from typing import Any

from .ooxml import (
    MAX_OOXML_BYTES,
    OOXML_ENGINE_VERSION,
    _decode_xml_entities_strict as _decode_xml_entities,
    _norm_zip_path as _normalize_zip_path,
    _parse_attrs as _parse_tag_attrs,
    _resolve_internal_rel as _resolve_internal_rel_target,
    audit_ooxml_bytes,
)


def _is_active_boolean_tag(tag: str) -> bool:
    attrs = _parse_tag_attrs(tag)
    val = attrs.get("w:val")
    if val is None:
        val = attrs.get("val")
    if val is None:
        return True
    low = str(val).strip().lower()
    return low not in ("0", "false", "off")

SANITIZE_ENGINE_VERSION = OOXML_ENGINE_VERSION
VALID_SANITIZE_PRESETS = ("external_share", "rag_clean", "strict_clean")
VALID_REDLINE_MODES = ("accept_all", "reject_all", "keep")

MAX_ZIP_ENTRIES = 2000
MAX_XML_ENTRY_BYTES = 4 * 1024 * 1024
MAX_BINARY_ENTRY_BYTES = 8 * 1024 * 1024
MAX_TOTAL_ARCHIVE_UNCOMPRESSED = 32 * 1024 * 1024
TEXT_PART_EXT_RE = re.compile(r"\.(xml|rels|vml|txt|csv|htm|html|json)$", re.IGNORECASE)

DANGEROUS_WORD_FIELD_RE = re.compile(r"^\s*(?:DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|IMPORT|LINK)\b", re.IGNORECASE)
DANGEROUS_EXCEL_DDE_RE = re.compile(
    r"(?:^|[=+\-*/^&@(,\s])(?:cmd|powershell|pwsh|mshta|msexcel|winword|calc|rundll32|wscript|cscript|regsvr32|certutil|bitsadmin)\s*\||"
    r"(?:(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{1,128}|'[^']{1,120}'|\"[^\"]{1,120}\")\s*\|\s*(?:[A-Za-z0-9_./\\:-]{1,256}|'[^']{1,240}'|\"[^\"]{1,240}\")\s*!",
    re.IGNORECASE,
)
DANGEROUS_EXCEL_FUNC_RE = re.compile(r"\b(?:WEBSERVICE|FILTERXML|RTD|CALL|REGISTER\.ID)\s*\(", re.IGNORECASE)
DANGEROUS_URI_SCHEME_RE = re.compile(r"^(?:file:|smb:|ftp:|javascript:|vbscript:|data:|ms-msdt:|mhtml:|search-ms:|cmd:|[/\\]{2})", re.IGNORECASE)

CORE_META_PII_FIELDS = {
    "creator", "lastmodifiedby", "title", "subject", "description",
    "keywords", "category", "contentstatus", "lastprinted",
}
APP_META_PII_FIELDS = {"company", "manager", "template", "hyperlinkbase"}

WORD_CHANGE_META_DROP = {
    "rprchange", "pprchange", "sectprchange", "tblprchange", "tcprchange", "trprchange",
    "tblgridchange", "numberingchange", "tblprexchange",
    "customxmldelrangestart", "customxmldelrangeend",
    "customxmlinsrangestart", "customxmlinsrangeend",
    "customxmlmovefromrangestart", "customxmlmovefromrangeend",
    "customxmlmovetorangestart", "customxmlmovetorangeend",
    "movefromrangestart", "movefromrangeend",
    "movetorangestart", "movetorangeend",
}

MACRO_CONTENT_TYPE_DOWNGRADE = {
    "application/vnd.ms-word.document.macroenabled.main+xml":
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    "application/vnd.ms-word.template.macroenabledtemplate.main+xml":
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
    "application/vnd.ms-excel.sheet.macroenabled.main+xml":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    "application/vnd.ms-excel.template.macroenabled.main+xml":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
    "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
    "application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
    "application/vnd.ms-powerpoint.template.macroenabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
}

INVISIBLE_STEALTH_RE = re.compile(r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
NUMERIC_ENTITY_RE = re.compile(r"&#([xX][0-9a-fA-F]+|[0-9]+);")
CUSTOM_NAMED_ENTITY_RE = re.compile(r"&([^#\s&;<>'\"=][^\s&;<>'\"=]*);")
PREDEFINED_XML_ENTITIES = {"amp", "lt", "gt", "quot", "apos"}


def _is_stealth_cp(cp: int) -> bool:
    return (
        cp == 0x00AD
        or cp == 0x061C
        or 0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or 0x2060 <= cp <= 0x2064
        or 0x2066 <= cp <= 0x2069
        or cp == 0xFEFF
        or 0xE0000 <= cp <= 0xE007F
    )


def _strip_stealth_numeric_entities_linear(text: str) -> tuple[str, int]:
    if not text or "&#" not in text:
        return text, 0
    out_chars: list[str] = []
    # [pos, stage (0=&, 1=&#, 2=&#x, 3=digits), is_hex, value, sig_len, overflow]
    amp_stack: list[list[Any]] = []
    removed = 0

    for ch in text:
        if ch == "&":
            amp_stack.append([len(out_chars), 0, False, 0, 0, False])
            out_chars.append(ch)
            continue
        out_chars.append(ch)
        if not amp_stack:
            continue

        top = amp_stack[-1]
        st = top[1]
        if st == 0:
            if ch == "#":
                top[1] = 1
            else:
                amp_stack.clear()
        elif st == 1:
            if ch in ("x", "X"):
                top[2] = True
                top[1] = 2
            elif "0" <= ch <= "9":
                top[2] = False
                top[1] = 3
                d = ord(ch) - 48
                if d != 0:
                    top[3] = d
                    top[4] = 1
            else:
                amp_stack.clear()
        elif ch == ";":
            if st == 3 and (not top[5]) and _is_stealth_cp(top[3]):
                amp_stack.pop()
                del out_chars[top[0] :]
                removed += 1
            else:
                amp_stack.clear()
        else:
            d = -1
            code = ord(ch)
            if 48 <= code <= 57:
                d = code - 48
            elif top[2] and 65 <= code <= 70:
                d = code - 55
            elif top[2] and 97 <= code <= 102:
                d = code - 87

            if d != -1:
                top[1] = 3
                if top[4] > 0 or d != 0:
                    top[4] += 1
                    if top[4] > (6 if top[2] else 7):
                        top[5] = True
                    else:
                        top[3] = top[3] * (16 if top[2] else 10) + d
            else:
                amp_stack.clear()

    return ("".join(out_chars) if removed > 0 else text), removed


def _strip_invisible_stealth(text: str, stats: dict[str, Any] | None, decode_entities: bool = True) -> str:
    if not text:
        return text
    total_removed = 0

    def _sub_ch(_m: re.Match[str]) -> str:
        nonlocal total_removed
        total_removed += 1
        return ""

    out = INVISIBLE_STEALTH_RE.sub(_sub_ch, text)
    if decode_entities and "&#" in out:
        out, ent_rem = _strip_stealth_numeric_entities_linear(out)
        total_removed += ent_rem
    if stats is not None and total_removed > 0:
        stats["invisibleUnicodeStripped"] += total_removed
    return out


def _escape_coalesced_cdata_end_in_text(xml: str) -> str:
    if not xml or "]]>" not in xml:
        return xml
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    pending: list[str] = []

    def _flush() -> None:
        if not pending:
            return
        s = "".join(pending)
        pending.clear()
        out.append(s.replace("]]>", "]]&gt;") if "]]>" in s else s)

    for tk in tokens:
        if tk["type"] == "text":
            pending.append(tk["raw"])
        else:
            _flush()
            out.append(tk["raw"])
    _flush()
    return "".join(out)


def _escape_custom_named_entities(text: str) -> str:
    if not text or "&" not in text:
        return text
    return CUSTOM_NAMED_ENTITY_RE.sub(
        lambda m: m.group(0) if m.group(1) in PREDEFINED_XML_ENTITIES else f"&amp;{m.group(1)};",
        text,
    )


def _strip_stealth_inside_tag_attrs(raw_tag: str, stats: dict[str, Any] | None, escape_custom: bool = False) -> str:
    if not raw_tag:
        return raw_tag

    def _repl(m: re.Match[str]) -> str:
        quoted = m.group(0)
        q = quoted[0]
        inner = quoted[1:-1]
        if stats is not None:
            inner = _strip_invisible_stealth(inner, stats, decode_entities=True)
        if escape_custom:
            inner = _escape_custom_named_entities(inner)
        return q + inner + q

    return re.sub(r'"[^"]*"|\'[^\']*\'', _repl, raw_tag)


def _is_unsafe_zip_path(raw_name: str) -> bool:
    if not raw_name or "\x00" in raw_name:
        return True
    if raw_name.startswith("/") or raw_name.startswith("\\"):
        return True
    if re.match(r"^[A-Za-z]:", raw_name):
        return True
    return any(p == ".." for p in re.split(r"[\\/]+", raw_name))


def _find_eocd_offset(data: bytes) -> int:
    n = len(data)
    min_pos = max(0, n - 65557)
    for pos in range(n - 22, min_pos - 1, -1):
        if struct.unpack_from("<I", data, pos)[0] == 0x06054B50:
            comment_len = struct.unpack_from("<H", data, pos + 20)[0]
            if pos + 22 + comment_len == n:
                return pos
    return -1


def _parse_zip64_extra(extra: bytes, need_u: bool, need_c: bool, need_o: bool) -> dict[str, int]:
    res: dict[str, int] = {}
    pos = 0
    elen = len(extra)
    while pos + 4 <= elen:
        hid, dsz = struct.unpack_from("<HH", extra, pos)
        pos += 4
        if pos + dsz > elen:
            break
        if hid == 0x0001:
            p = pos
            end = pos + dsz
            if need_u and p + 8 <= end:
                res["uncomp"] = struct.unpack_from("<Q", extra, p)[0]
                p += 8
            if need_c and p + 8 <= end:
                res["comp"] = struct.unpack_from("<Q", extra, p)[0]
                p += 8
            if need_o and p + 8 <= end:
                res["offset"] = struct.unpack_from("<Q", extra, p)[0]
            break
        pos += dsz
    return res


def _decode_xml_bytes_to_utf8(raw: bytes) -> tuple[str, bool]:
    if not raw:
        return "", False
    was_utf16 = False
    if raw.startswith(b"\xff\xfe"):
        txt = raw[2:].decode("utf-16-le", errors="replace")
        was_utf16 = True
    elif raw.startswith(b"\xfe\xff"):
        txt = raw[2:].decode("utf-16-be", errors="replace")
        was_utf16 = True
    elif len(raw) >= 4 and raw[0] == 0x3C and raw[1] == 0x00 and raw[3] == 0x00:
        txt = raw.decode("utf-16-le", errors="replace")
        was_utf16 = True
    elif len(raw) >= 4 and raw[0] == 0x00 and raw[1] == 0x3C and raw[2] == 0x00:
        txt = raw.decode("utf-16-be", errors="replace")
        was_utf16 = True
    else:
        txt = raw.decode("utf-8", errors="replace")
    if txt.startswith("\ufeff"):
        txt = txt[1:]
    if was_utf16:
        txt = re.sub(r"(<\?xml\b[^?]*\bencoding\s*=\s*[\"'])utf-16(?:le|be)?([\"'])", r"\1UTF-8\2", txt, flags=re.IGNORECASE)
    return txt, was_utf16


def _inflate_raw_bounded(comp: bytes, max_bytes: int) -> bytes | None:
    try:
        dec = zlib.decompressobj(-zlib.MAX_WBITS)
        out = dec.decompress(comp, max_bytes + 1)
        if len(out) > max_bytes or dec.unconsumed_tail:
            return None
        tail = dec.flush()
        if len(out) + len(tail) > max_bytes:
            return None
        return out + tail
    except Exception:
        return None


def _read_all_zip_entries_strict(data: bytes) -> tuple[bool, dict[str, dict[str, Any]] | str]:
    eocd_pos = _find_eocd_offset(data)
    if eocd_pos == -1:
        return False, "Corrupt or missing ZIP End of Central Directory."
    total_entries = struct.unpack_from("<H", data, eocd_pos + 10)[0]
    cd_size = struct.unpack_from("<I", data, eocd_pos + 12)[0]
    cd_offset = struct.unpack_from("<I", data, eocd_pos + 16)[0]

    if total_entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        if eocd_pos >= 20 and struct.unpack_from("<I", data, eocd_pos - 20)[0] == 0x07064B50:
            z64_off = struct.unpack_from("<Q", data, eocd_pos - 12)[0]
            if z64_off + 56 <= eocd_pos and struct.unpack_from("<I", data, z64_off)[0] == 0x06064B50:
                total_entries = struct.unpack_from("<Q", data, z64_off + 32)[0]
                cd_size = struct.unpack_from("<Q", data, z64_off + 40)[0]
                cd_offset = struct.unpack_from("<Q", data, z64_off + 48)[0]
            else:
                return False, "Malformed ZIP64 End of Central Directory; fail-closed."
        else:
            return False, "Unsupported ZIP64 archive structure; fail-closed."

    if cd_offset > eocd_pos or cd_offset + cd_size > eocd_pos:
        return False, "Corrupt ZIP Central Directory bounds; fail-closed."
    if total_entries > MAX_ZIP_ENTRIES:
        return False, f"Archive exceeds {MAX_ZIP_ENTRIES} entry cap; fail-closed."

    entries: dict[str, dict[str, Any]] = {}
    seen_lower: set[str] = set()
    total_uncomp = 0
    ptr = cd_offset
    cd_end = cd_offset + cd_size
    count = 0

    while ptr + 46 <= cd_end and count < MAX_ZIP_ENTRIES:
        if struct.unpack_from("<I", data, ptr)[0] != 0x02014B50:
            return False, "Corrupt ZIP Central Directory header signature; fail-closed."
        gp_flag = struct.unpack_from("<H", data, ptr + 8)[0]
        method = struct.unpack_from("<H", data, ptr + 10)[0]
        expected_crc = struct.unpack_from("<I", data, ptr + 16)[0]
        comp_size = struct.unpack_from("<I", data, ptr + 20)[0]
        uncomp_size = struct.unpack_from("<I", data, ptr + 24)[0]
        name_len = struct.unpack_from("<H", data, ptr + 28)[0]
        extra_len = struct.unpack_from("<H", data, ptr + 30)[0]
        comment_len = struct.unpack_from("<H", data, ptr + 32)[0]
        local_offset = struct.unpack_from("<I", data, ptr + 42)[0]

        rec_end = ptr + 46 + name_len + extra_len + comment_len
        if rec_end > cd_end:
            return False, "Truncated ZIP Central Directory entry; fail-closed."

        raw_name = data[ptr + 46 : ptr + 46 + name_len].decode("utf-8", errors="replace")
        extra_buf = data[ptr + 46 + name_len : ptr + 46 + name_len + extra_len]
        ptr = rec_end
        count += 1

        if (gp_flag & 0x0001) != 0:
            return False, "Encrypted ZIP entry detected; cannot sanitize without decryption."

        need_u = uncomp_size == 0xFFFFFFFF
        need_c = comp_size == 0xFFFFFFFF
        need_o = local_offset == 0xFFFFFFFF
        if need_u or need_c or need_o:
            z64 = _parse_zip64_extra(extra_buf, need_u, need_c, need_o)
            if need_u and "uncomp" in z64:
                uncomp_size = z64["uncomp"]
            if need_c and "comp" in z64:
                comp_size = z64["comp"]
            if need_o and "offset" in z64:
                local_offset = z64["offset"]

        if _is_unsafe_zip_path(raw_name):
            return False, "Zip-Slip path traversal detected; archive rejected (fail-closed)."
        norm_name = _normalize_zip_path(raw_name)
        low_name = norm_name.lower()
        if low_name in seen_lower:
            return False, "Duplicate ZIP entry shadowing detected; archive rejected (fail-closed)."
        seen_lower.add(low_name)

        if norm_name.endswith("/"):
            continue

        if local_offset + 30 > cd_offset or struct.unpack_from("<I", data, local_offset)[0] != 0x04034B50:
            return False, f"Corrupt local file header for '{norm_name}'; fail-closed."
        local_flag = struct.unpack_from("<H", data, local_offset + 6)[0]
        local_method = struct.unpack_from("<H", data, local_offset + 8)[0]
        local_crc = struct.unpack_from("<I", data, local_offset + 14)[0]
        local_name_len = struct.unpack_from("<H", data, local_offset + 26)[0]
        local_extra_len = struct.unpack_from("<H", data, local_offset + 28)[0]
        if (local_flag & 0x0001) != 0:
            return False, f"Encrypted local file header on '{norm_name}'; fail-closed."
        if local_method != method:
            return False, f"Local/Central compression method mismatch on '{norm_name}'; fail-closed."
        data_start = local_offset + 30 + local_name_len + local_extra_len
        data_end = data_start + comp_size
        if data_start > cd_offset or data_end > cd_offset or data_end < data_start:
            return False, f"Out-of-bounds compressed data range for '{norm_name}'; fail-closed."
        local_raw_name = data[local_offset + 30 : local_offset + 30 + local_name_len].decode("utf-8", errors="replace")
        if local_raw_name != raw_name:
            return False, f"Local/Central header filename mismatch on '{norm_name}'; fail-closed."
        if (gp_flag & 0x08) == 0 and (local_flag & 0x08) == 0 and local_crc != 0 and expected_crc != 0 and local_crc != expected_crc:
            return False, f"Local/Central header CRC-32 mismatch on '{norm_name}'; fail-closed."

        is_text = bool(TEXT_PART_EXT_RE.search(norm_name)) or low_name == "[content_types].xml"
        per_cap = MAX_XML_ENTRY_BYTES if is_text else MAX_BINARY_ENTRY_BYTES
        remaining = MAX_TOTAL_ARCHIVE_UNCOMPRESSED - total_uncomp
        budget = min(per_cap, remaining)
        if budget <= 0 or uncomp_size > budget:
            return False, f"Archive decompression budget exceeded on '{norm_name}'; fail-closed."

        comp_slice = data[data_start:data_end]
        if method == 0:
            if len(comp_slice) > budget:
                return False, f"Entry '{norm_name}' exceeds budget; fail-closed."
            raw_bytes = bytes(comp_slice)
        elif method == 8:
            inf = _inflate_raw_bounded(comp_slice, budget)
            if inf is None:
                return False, f"Failed to inflate ZIP entry '{norm_name}'; fail-closed."
            raw_bytes = inf
        else:
            return False, f"Unsupported ZIP compression method {method} on '{norm_name}'; fail-closed."

        if expected_crc != 0 and (zlib.crc32(raw_bytes) & 0xFFFFFFFF) != expected_crc:
            return False, f"CRC-32 mismatch on ZIP entry '{norm_name}'; fail-closed."

        total_uncomp += len(raw_bytes)
        if is_text:
            txt, was_utf16 = _decode_xml_bytes_to_utf8(raw_bytes)
            entries[norm_name] = {"name": norm_name, "is_text": True, "text": txt, "raw_bytes": raw_bytes, "modified": was_utf16}
        else:
            entries[norm_name] = {"name": norm_name, "is_text": False, "text": None, "raw_bytes": raw_bytes, "modified": False}

    if ptr < cd_end:
        return False, "Archive Central Directory truncated or exceeded entry cap; fail-closed."
    return True, entries


def build_deterministic_zip_bytes(entry_list: list[tuple[str, bytes]]) -> bytes:
    def _sort_key(item: tuple[str, bytes]) -> tuple[int, str]:
        low = item[0].lower()
        if low == "[content_types].xml":
            return (0, item[0])
        if low == "_rels/.rels":
            return (1, item[0])
        return (2, item[0])

    sorted_items = sorted(entry_list, key=_sort_key)
    seen_lower: set[str] = set()
    local_parts: list[bytes] = []
    central_parts: list[bytes] = []
    offset = 0

    for raw_name, raw_bytes in sorted_items:
        name = _normalize_zip_path(raw_name)
        if _is_unsafe_zip_path(name):
            raise ValueError(f"Refusing unsafe ZIP output path: {name}")
        low = name.lower()
        if low in seen_lower:
            raise ValueError(f"Refusing duplicate ZIP output path: {name}")
        seen_lower.add(low)

        name_bytes = name.encode("utf-8")
        crc = zlib.crc32(raw_bytes) & 0xFFFFFFFF
        is_media_ext = bool(re.search(r"\.(png|jpe?g|gif|webp|mp4|mp3|zip)$", low, re.IGNORECASE))
        skip_deflate = len(raw_bytes) < 32 or (is_media_ext and len(raw_bytes) <= 65536)
        method = 0
        comp_bytes = raw_bytes
        if not skip_deflate:
            co = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
            deflated = co.compress(raw_bytes) + co.flush()
            worth = (len(deflated) * 10 < len(raw_bytes) * 9) if is_media_ext else (len(deflated) < len(raw_bytes))
            if worth:
                method = 8
                comp_bytes = deflated

        lh = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0x0800, method, 0x0000, 0x0021,
            crc, len(comp_bytes), len(raw_bytes), len(name_bytes), 0,
        )
        local_parts.extend([lh, name_bytes, comp_bytes])

        ch = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, 0x0800, method, 0x0000, 0x0021,
            crc, len(comp_bytes), len(raw_bytes), len(name_bytes), 0, 0, 0, 0, 0, offset,
        )
        central_parts.extend([ch, name_bytes])
        offset += len(lh) + len(name_bytes) + len(comp_bytes)

    cd_bytes = b"".join(central_parts)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(sorted_items), len(sorted_items), len(cd_bytes), offset, 0)
    return b"".join(local_parts) + cd_bytes + eocd


def _local_name(qname: str) -> str:
    idx = qname.find(":")
    return qname if idx == -1 else qname[idx + 1 :]


def _tokenize_xml_linear(xml: str) -> list[dict[str, Any]]:
    tokens: list[dict[str, Any]] = []
    n = len(xml)
    i = 0
    while i < n:
        lt = xml.find("<", i)
        if lt == -1:
            tokens.append({"type": "text", "raw": xml[i:]})
            break
        if lt > i:
            tokens.append({"type": "text", "raw": xml[i:lt]})

        if xml.startswith("<!--", lt):
            end = xml.find("-->", lt + 4)
            if end == -1:
                tokens.append({"type": "comment", "raw": xml[lt : lt + 4], "unclosed": True})
                i = lt + 4
            else:
                tokens.append({"type": "comment", "raw": xml[lt : end + 3]})
                i = end + 3
            continue

        if xml.startswith("<![CDATA[", lt):
            end = xml.find("]]>", lt + 9)
            if end == -1:
                tokens.append({"type": "text", "raw": "<![CDATA["})
                i = lt + 9
                continue
            tokens.append({"type": "cdata", "raw": xml[lt : end + 3], "inner": xml[lt + 9 : end]})
            i = end + 3
            continue

        if xml.startswith("<?", lt):
            end = xml.find("?>", lt + 2)
            if end == -1:
                tokens.append({"type": "pi", "raw": "<?", "unclosed": True})
                i = lt + 2
                continue
            tokens.append({"type": "pi", "raw": xml[lt : end + 2]})
            i = end + 2
            continue

        if xml.startswith("<!", lt):
            p = lt + 2
            bdepth = 0
            quote = ""
            while p < n:
                if not quote:
                    if xml.startswith("<!--", p):
                        c_end = xml.find("-->", p + 4)
                        p = n if c_end == -1 else c_end + 3
                        continue
                    if xml.startswith("<?", p):
                        pi_end = xml.find("?>", p + 2)
                        p = n if pi_end == -1 else pi_end + 2
                        continue
                c = xml[p]
                if quote:
                    if c == quote:
                        quote = ""
                elif c in ('"', "'"):
                    quote = c
                elif c == "[":
                    bdepth += 1
                elif c == "]" and bdepth > 0:
                    bdepth -= 1
                elif c == ">" and bdepth == 0:
                    p += 1
                    break
                p += 1
            tokens.append({"type": "doctype", "raw": xml[lt:p]})
            i = p
            continue

        p = lt + 1
        quote = ""
        while p < n:
            c = xml[p]
            if quote:
                if c == quote:
                    quote = ""
            elif c in ('"', "'"):
                quote = c
            elif c == ">":
                p += 1
                break
            elif c == "<":
                break
            p += 1
        raw = xml[lt:p]
        if not raw.endswith(">"):
            tokens.append({"type": "text", "raw": raw})
            i = p
            continue

        if raw.startswith("</"):
            nm = re.match(r"^</\s*([^\s/>]+)", raw)
            qname = nm.group(1) if nm else ""
            loc = _local_name(qname)
            tokens.append({"type": "close", "raw": raw, "qname": qname, "local": loc, "local_low": loc.lower()})
        else:
            is_self = raw.endswith("/>")
            nm = re.match(r"^<\s*([^\s/>]+)", raw)
            qname = nm.group(1) if nm else ""
            loc = _local_name(qname)
            tokens.append({"type": "self" if is_self else "open", "raw": raw, "qname": qname, "local": loc, "local_low": loc.lower()})
        i = p
    return tokens


def _strip_pi_terminator_linear(s: str) -> str:
    if not s or "?>" not in s:
        return s
    stack: list[str] = []
    for ch in s:
        if ch == ">" and stack and stack[-1] == "?":
            stack.pop()
            continue
        stack.append(ch)
    return "".join(stack)


def _parse_strict_non_neg_int(raw: Any) -> int | None:
    s = str("" if raw is None else raw).strip()
    if not s or not re.fullmatch(r"[0-9]+", s):
        return None
    norm = s.lstrip("0") or "0"
    if len(norm) > 16:
        return None
    val = int(norm)
    return val if 0 <= val <= 9007199254740991 else None


def _sanitize_common_xml(xml: str, opts: dict[str, Any], stats: dict[str, Any]) -> str:
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    pending_text: list[str] = []
    stripped_dtd_here = False

    def _flush_text() -> None:
        if not pending_text:
            return
        s = "".join(pending_text)
        pending_text.clear()
        if opts["strip_invisible_unicode"]:
            s = _strip_invisible_stealth(s, stats, decode_entities=True)
        if "]]>" in s:
            s = s.replace("]]>", "]]&gt;")
        if stripped_dtd_here:
            s = _escape_custom_named_entities(s)
        out.append(s)

    for tk in tokens:
        t = tk["type"]
        if t == "doctype":
            if opts["strip_active_content"]:
                stats["dtdStripped"] += 1
                stripped_dtd_here = True
                continue
            _flush_text()
            out.append(tk["raw"])
            continue
        if t == "comment":
            if opts["strip_xml_comments"] or opts["strip_invisible_unicode"]:
                stats["xmlCommentsStripped"] += 1
                continue
            _flush_text()
            out.append(tk["raw"])
            continue
        if t == "text":
            pending_text.append(tk["raw"])
            continue
        _flush_text()
        if t == "cdata":
            if opts["strip_invisible_unicode"]:
                cleaned = _strip_invisible_stealth(tk["inner"], stats, decode_entities=False)
                safe_inner = cleaned.replace("]]>", "]]]]><![CDATA[>")
                out.append(f"<![CDATA[{safe_inner}]]>")
            else:
                out.append(tk["raw"])
            continue
        if t == "pi":
            if tk.get("unclosed") or not tk["raw"].endswith("?>"):
                if opts["strip_active_content"] or opts["strip_xml_comments"] or opts["strip_invisible_unicode"]:
                    stats["xmlCommentsStripped"] += 1
                    continue
                out.append(tk["raw"])
                continue
            is_xml_decl = bool(re.match(r"^<\?xml(?=[\s?])", tk["raw"], re.IGNORECASE))
            if (not is_xml_decl) and (opts["strip_active_content"] or opts["strip_xml_comments"]):
                if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", tk["raw"], re.IGNORECASE):
                    stats["dtdStripped"] += 1
                else:
                    stats["xmlCommentsStripped"] += 1
                continue
            if opts["strip_invisible_unicode"] and tk["raw"].startswith("<?") and tk["raw"].endswith("?>"):
                inner = tk["raw"][2:-2]
                cleaned = _strip_invisible_stealth(inner, stats, decode_entities=True)
                cleaned = _strip_pi_terminator_linear(cleaned)
                if (not is_xml_decl) and (not cleaned.strip() or re.match(r"^xml(?=[\s?]|$)", cleaned.lstrip(), re.IGNORECASE)):
                    stats["xmlCommentsStripped"] += 1
                    continue
                out.append(f"<?{cleaned}?>")
            else:
                out.append(tk["raw"])
            continue
        if t in ("open", "self"):
            if opts["strip_invisible_unicode"] or stripped_dtd_here:
                out.append(_strip_stealth_inside_tag_attrs(tk["raw"], stats if opts["strip_invisible_unicode"] else None, stripped_dtd_here))
            else:
                out.append(tk["raw"])
            continue
        out.append(tk["raw"])
    _flush_text()
    return "".join(out)


def _sanitize_metadata_xml(xml: str, field_set: set[str], stats: dict[str, Any]) -> str:
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    drop_depth = 0
    drop_loc = ""
    for tk in tokens:
        t = tk["type"]
        if drop_depth > 0:
            if t == "open" and tk["local_low"] == drop_loc:
                drop_depth += 1
            elif t == "close" and tk["local_low"] == drop_loc:
                drop_depth -= 1
            continue
        if t in ("open", "self") and tk["local_low"] in field_set:
            stats["metadataFieldsScrubbed"] += 1
            if t == "open":
                drop_depth = 1
                drop_loc = tk["local_low"]
            continue
        out.append(tk["raw"])
    return "".join(out)


def _sanitize_word_xml(part_name: str, xml: str, opts: dict[str, Any], stats: dict[str, Any], removed_rel_ids: set[str] | None) -> str:
    low = part_name.lower()
    if low == "word/settings.xml":
        tokens = _tokenize_xml_linear(xml)
        out: list[str] = []
        drop_depth = 0
        drop_loc = ""
        settings_ext_drop = {"attachedtemplate", "savethroughxslt", "datasource", "headersource"}
        for tk in tokens:
            t = tk["type"]
            if drop_depth > 0:
                if t == "open" and tk["local_low"] == drop_loc:
                    drop_depth += 1
                elif t == "close" and tk["local_low"] == drop_loc:
                    drop_depth -= 1
                continue
            if t in ("open", "self") and tk["local_low"] == "trackrevisions" and opts["redline_mode"] != "keep":
                stats["trackRevisionsDisabled"] += 1
                if t == "open":
                    drop_depth = 1
                    drop_loc = "trackrevisions"
                continue
            if t in ("open", "self") and tk["local_low"] in settings_ext_drop:
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or attrs.get("id") or ""
                if opts["strip_active_content"] or (removed_rel_ids and rid and rid in removed_rel_ids):
                    stats["attachedTemplatesStripped"] += 1
                    if t == "open":
                        drop_depth = 1
                        drop_loc = tk["local_low"]
                    continue
            out.append(tk["raw"])
        return "".join(out)

    # Pass 1: redlines, hyperlinks, dangling r:id elements, comments, fldSimple
    tokens = _tokenize_xml_linear(xml)
    pass1: list[str] = []
    drop_depth = 0
    drop_loc = ""
    rmode = opts["redline_mode"]
    unwrap_set = {"ins", "moveto"} if rmode == "accept_all" else ({"del", "movefrom"} if rmode == "reject_all" else set())
    drop_set = (
        ({"del", "movefrom", "deltext", "delinstrtext"} | WORD_CHANGE_META_DROP)
        if rmode == "accept_all"
        else (({"ins", "moveto"} | WORD_CHANGE_META_DROP) if rmode == "reject_all" else set())
    )
    unwrap_stack: list[str] = []
    hyperlink_stack: list[str] = []
    word_dangling_drop = {"control", "oleobject", "altchunk", "subdoc", "imagedata", "hlinkclick", "hlinkhover"}

    for tk in tokens:
        t = tk["type"]
        if drop_depth > 0:
            if t == "open" and tk["local_low"] == drop_loc:
                drop_depth += 1
            elif t == "close" and tk["local_low"] == drop_loc:
                drop_depth -= 1
            continue

        if t in ("open", "self") and tk["local_low"] in drop_set:
            if tk["local_low"] in ("del", "movefrom", "deltext", "delinstrtext"):
                stats["trackedDeletionsResolved"] += 1
            elif tk["local_low"] in ("ins", "moveto"):
                stats["trackedInsertionsResolved"] += 1
            else:
                stats["revisionMetaStripped"] += 1
            if t == "open":
                drop_depth = 1
                drop_loc = tk["local_low"]
            continue

        if t == "open" and tk["local_low"] in unwrap_set:
            if tk["local_low"] in ("ins", "moveto"):
                stats["trackedInsertionsResolved"] += 1
            else:
                stats["trackedDeletionsResolved"] += 1
            unwrap_stack.append(tk["local_low"])
            continue
        if t == "self" and tk["local_low"] in unwrap_set:
            if tk["local_low"] in ("ins", "moveto"):
                stats["trackedInsertionsResolved"] += 1
            else:
                stats["trackedDeletionsResolved"] += 1
            continue
        if t == "close" and unwrap_stack and unwrap_stack[-1] == tk["local_low"]:
            unwrap_stack.pop()
            continue

        if rmode == "reject_all":
            if t in ("open", "self") and tk["local_low"] == "deltext":
                pref = tk["qname"][: tk["qname"].find(":") + 1] if ":" in tk["qname"] else ""
                pass1.append(re.sub(r"^<\s*[^\s/>]+", f"<{pref}t", tk["raw"]))
                continue
            if t == "close" and tk["local_low"] == "deltext":
                pref = tk["qname"][: tk["qname"].find(":") + 1] if ":" in tk["qname"] else ""
                pass1.append(f"</{pref}t>")
                continue
            if t in ("open", "self") and tk["local_low"] == "delinstrtext":
                pref = tk["qname"][: tk["qname"].find(":") + 1] if ":" in tk["qname"] else ""
                pass1.append(re.sub(r"^<\s*[^\s/>]+", f"<{pref}instrText", tk["raw"]))
                continue
            if t == "close" and tk["local_low"] == "delinstrtext":
                pref = tk["qname"][: tk["qname"].find(":") + 1] if ":" in tk["qname"] else ""
                pass1.append(f"</{pref}instrText>")
                continue

        if tk.get("local_low") == "hyperlink":
            if t == "open":
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or attrs.get("id") or ""
                if rid and removed_rel_ids and rid in removed_rel_ids:
                    hyperlink_stack.append("unwrap")
                    continue
                hyperlink_stack.append("keep")
                pass1.append(tk["raw"])
                continue
            if t == "self":
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or attrs.get("id") or ""
                if rid and removed_rel_ids and rid in removed_rel_ids:
                    continue
                pass1.append(tk["raw"])
                continue
            if t == "close" and hyperlink_stack:
                frame = hyperlink_stack.pop()
                if frame == "unwrap":
                    continue
                pass1.append(tk["raw"])
                continue

        if removed_rel_ids and t in ("open", "self"):
            if tk["local_low"] in word_dangling_drop:
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or attrs.get("o:id") or attrs.get("id") or ""
                if rid and rid in removed_rel_ids:
                    if t == "open":
                        drop_depth = 1
                        drop_loc = tk["local_low"]
                    continue
            elif tk["local_low"] == "blip":
                attrs = _parse_tag_attrs(tk["raw"])
                raw_tag = tk["raw"]
                rlink = attrs.get("r:link") or ""
                if rlink and rlink in removed_rel_ids:
                    raw_tag = re.sub(r'\s+r:link\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", raw_tag, flags=re.IGNORECASE)
                rembed = attrs.get("r:embed") or ""
                if rembed and rembed in removed_rel_ids:
                    raw_tag = re.sub(r'\s+r:embed\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", raw_tag, flags=re.IGNORECASE)
                if raw_tag != tk["raw"]:
                    pass1.append(raw_tag)
                    continue

        if opts["strip_comments"] and t in ("open", "self") and tk["local_low"] in ("commentrangestart", "commentrangeend", "commentreference"):
            stats["commentRefsStripped"] += 1
            if t == "open":
                drop_depth = 1
                drop_loc = tk["local_low"]
            continue

        if opts["strip_active_content"] and t in ("open", "self") and tk["local_low"] == "fldsimple":
            attrs = _parse_tag_attrs(tk["raw"])
            instr = attrs.get("w:instr") or attrs.get("instr") or ""
            if DANGEROUS_WORD_FIELD_RE.search(instr):
                stats["dangerousFieldsNeutralized"] += 1
                if t == "open":
                    drop_depth = 1
                    drop_loc = "fldsimple"
                continue

        pass1.append(tk["raw"])

    cur = "".join(pass1)

    # Pass 2: vanished/webHidden runs
    if opts["strip_hidden_layers"]:
        tokens = _tokenize_xml_linear(cur)
        out2: list[str] = []
        run_stack: list[dict[str, Any]] = []
        v_drop_depth = 0
        v_drop_loc = ""

        def _emit(s: str) -> None:
            if run_stack:
                run_stack[-1]["tokens"].append(s)
            else:
                out2.append(s)

        for tk in tokens:
            t = tk["type"]
            if v_drop_depth > 0:
                if t == "open" and tk["local_low"] == v_drop_loc:
                    v_drop_depth += 1
                elif t == "close" and tk["local_low"] == v_drop_loc:
                    v_drop_depth -= 1
                continue
            if t == "open" and tk["local_low"] == "r":
                run_stack.append({"tokens": [tk["raw"]], "in_rpr": False, "rpr_depth": 0, "has_vanish": False})
                continue
            if run_stack:
                frame = run_stack[-1]
                if t == "close" and tk["local_low"] == "r":
                    frame["tokens"].append(tk["raw"])
                    run_stack.pop()
                    if frame["has_vanish"]:
                        stats["vanishedRunsStripped"] += 1
                    else:
                        _emit("".join(frame["tokens"]))
                    continue
                if t == "open" and tk["local_low"] == "rpr":
                    frame["in_rpr"] = True
                    frame["rpr_depth"] += 1
                    frame["tokens"].append(tk["raw"])
                    continue
                if t == "close" and tk["local_low"] == "rpr" and frame["rpr_depth"] > 0:
                    frame["rpr_depth"] -= 1
                    if frame["rpr_depth"] == 0:
                        frame["in_rpr"] = False
                    frame["tokens"].append(tk["raw"])
                    continue
                if frame["in_rpr"] and t in ("open", "self") and tk["local_low"] in ("vanish", "webhidden") and _is_active_boolean_tag(tk["raw"]):
                    frame["has_vanish"] = True
                    frame["tokens"].append(tk["raw"])
                    continue
                frame["tokens"].append(tk["raw"])
                continue
            if t in ("open", "self") and tk["local_low"] in ("vanish", "webhidden") and _is_active_boolean_tag(tk["raw"]):
                stats["vanishedRunsStripped"] += 1
                if t == "open":
                    v_drop_depth = 1
                    v_drop_loc = tk["local_low"]
                continue
            _emit(tk["raw"])
        while run_stack:
            fr = run_stack.pop()
            if not fr["has_vanish"]:
                out2.append("".join(fr["tokens"]))
        cur = "".join(out2)

    # Pass 3: complex DDE/external fields (also drops associated <w:fldChar> markers)
    if opts["strip_active_content"] and re.search(r"instrText", cur, re.IGNORECASE):
        tokens = _tokenize_xml_linear(cur)
        field_ranges: list[tuple[int, int]] = []
        fldchar_drops: list[tuple[int, int]] = []
        field_stack: list[dict[str, Any]] = []
        in_instr = False
        instr_buf = ""
        instr_open = -1

        def _span_of_fldchar(start_idx: int) -> tuple[int, int]:
            if tokens[start_idx]["type"] == "self":
                return (start_idx, start_idx)
            end_idx = start_idx + 1
            d = 1
            while end_idx < len(tokens) and d > 0:
                if tokens[end_idx]["type"] == "open" and tokens[end_idx]["local_low"] == "fldchar":
                    d += 1
                elif tokens[end_idx]["type"] == "close" and tokens[end_idx]["local_low"] == "fldchar":
                    d -= 1
                if d == 0:
                    break
                end_idx += 1
            return (start_idx, min(end_idx, len(tokens) - 1))

        for idx, tk in enumerate(tokens):
            t = tk["type"]
            if t in ("open", "self") and tk["local_low"] == "fldchar":
                attrs = _parse_tag_attrs(tk["raw"])
                kind = str(attrs.get("w:fldCharType") or attrs.get("fldCharType") or "").lower()
                if kind == "begin":
                    field_stack.append({"ranges": [], "fldchars": [_span_of_fldchar(idx)], "text": "", "dangerous": False})
                elif kind in ("separate", "end") and field_stack:
                    top = field_stack.pop() if kind == "end" else field_stack[-1]
                    top["fldchars"].append(_span_of_fldchar(idx))
                    if DANGEROUS_WORD_FIELD_RE.search(top["text"]):
                        top["dangerous"] = True
                        field_ranges.extend(top["ranges"])
                    if kind == "separate":
                        top["text"] = ""
                        top["ranges"] = []
                    elif top["dangerous"]:
                        fldchar_drops.extend(top["fldchars"])
            elif t == "open" and tk["local_low"] == "instrtext":
                in_instr = True
                instr_buf = ""
                instr_open = idx
            elif t == "close" and tk["local_low"] == "instrtext" and in_instr:
                dec = _decode_xml_entities(instr_buf)
                if field_stack:
                    field_stack[-1]["text"] += dec
                    field_stack[-1]["ranges"].append((instr_open, idx))
                elif DANGEROUS_WORD_FIELD_RE.search(dec):
                    field_ranges.append((instr_open, idx))
                in_instr = False
                instr_buf = ""
                instr_open = -1
            elif in_instr and t in ("text", "cdata"):
                instr_buf += tk["inner"] if t == "cdata" else tk["raw"]
        while field_stack:
            top = field_stack.pop()
            if DANGEROUS_WORD_FIELD_RE.search(top["text"]) or top["dangerous"]:
                field_ranges.extend(top["ranges"])
                fldchar_drops.extend(top["fldchars"])
        if field_ranges:
            drop_mask = bytearray(len(tokens))
            for s, e in field_ranges:
                for k in range(s, e + 1):
                    drop_mask[k] = 1
            for s, e in fldchar_drops:
                for k in range(s, e + 1):
                    drop_mask[k] = 1
            stats["dangerousFieldsNeutralized"] += len(field_ranges)
            cur = "".join(tk["raw"] for idx, tk in enumerate(tokens) if not drop_mask[idx])

    # Pass 4: WordprocessingML <w:tc> table-cell paragraph integrity (excludes a:tc/a:p, expands <w:tc/>, guards trailing <w:tbl>)
    if re.search(r"<(?:[A-Za-z0-9_-]+:)?tc\b", cur, re.IGNORECASE):
        tokens = _tokenize_xml_linear(cur)
        out4: list[str] = []
        tc_stack: list[dict[str, Any]] = []

        def _is_drawingml(qname: str) -> bool:
            return qname.lower().startswith("a:")

        for tk in tokens:
            t = tk["type"]
            if tk.get("local_low") == "tc" and not _is_drawingml(tk.get("qname", "")):
                pref = tk["qname"][: tk["qname"].find(":") + 1] if ":" in tk["qname"] else ""
                if t == "self":
                    if tc_stack and tc_stack[-1]["depth"] == 0:
                        tc_stack[-1]["last_direct"] = "tc"
                    open_raw = re.sub(r"\s*/>$", ">", tk["raw"])
                    out4.append(f"{open_raw}<{pref}p/></{tk['qname']}>")
                    continue
                if t == "open":
                    if tc_stack:
                        if tc_stack[-1]["depth"] == 0:
                            tc_stack[-1]["last_direct"] = "tc"
                        tc_stack[-1]["depth"] += 1
                    tc_stack.append({"pref": pref, "depth": 0, "has_direct_p": False, "last_direct": ""})
                    out4.append(tk["raw"])
                    continue
                if t == "close" and tc_stack:
                    fr = tc_stack.pop()
                    if (not fr["has_direct_p"]) or fr["last_direct"] not in ("p", "altchunk", "sdt"):
                        out4.append(f"<{fr['pref']}p/>")
                    out4.append(tk["raw"])
                    if tc_stack and tc_stack[-1]["depth"] > 0:
                        tc_stack[-1]["depth"] -= 1
                    continue

            if tc_stack:
                top = tc_stack[-1]
                if t == "open":
                    if top["depth"] == 0 and not _is_drawingml(tk["qname"]):
                        if tk["local_low"] == "p":
                            top["has_direct_p"] = True
                        if tk["local_low"] != "tcpr":
                            top["last_direct"] = tk["local_low"]
                    top["depth"] += 1
                elif t == "self":
                    if top["depth"] == 0 and not _is_drawingml(tk["qname"]):
                        if tk["local_low"] == "p":
                            top["has_direct_p"] = True
                        if tk["local_low"] != "tcpr":
                            top["last_direct"] = tk["local_low"]
                elif t == "close":
                    if top["depth"] > 0:
                        top["depth"] -= 1
            out4.append(tk["raw"])
        cur = "".join(out4)

    return cur


def _has_dangerous_xlsx_formula(xml: str, strip_invisible: bool = True) -> bool:
    if not xml or not re.search(r"<(?:[A-Za-z0-9_-]+:)?f(?:\s|>|/)", xml, re.IGNORECASE):
        return False
    tokens = _tokenize_xml_linear(xml)
    i = 0
    n = len(tokens)
    while i < n:
        if tokens[i]["type"] == "open" and tokens[i]["local_low"] == "f":
            fb: list[str] = []
            j = i + 1
            while j < n and not (tokens[j]["type"] == "close" and tokens[j]["local_low"] == "f"):
                if tokens[j]["type"] == "text":
                    fb.append(tokens[j]["raw"])
                elif tokens[j]["type"] == "cdata":
                    fb.append(tokens[j]["inner"])
                j += 1
            raw_f = "".join(fb)
            if strip_invisible:
                raw_f = _strip_invisible_stealth(raw_f, None, decode_entities=True)
            dec = _decode_xml_entities(raw_f).strip()
            if DANGEROUS_EXCEL_DDE_RE.search(dec) or DANGEROUS_EXCEL_FUNC_RE.search(dec):
                return True
            i = j
        i += 1
    return False


def _sanitize_drawingml_dangling_rels(xml: str, removed_rel_ids: set[str] | None) -> str:
    if not removed_rel_ids:
        return xml
    drop_set = {"hlinkclick", "hlinkhover", "oleobj", "control"}
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    drop_depth = 0
    drop_loc = ""
    for tk in tokens:
        t = tk["type"]
        if drop_depth > 0:
            if t == "open" and tk["local_low"] == drop_loc:
                drop_depth += 1
            elif t == "close" and tk["local_low"] == drop_loc:
                drop_depth -= 1
            continue
        if t in ("open", "self"):
            if tk["local_low"] in drop_set:
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or attrs.get("id") or ""
                if rid and rid in removed_rel_ids:
                    if t == "open":
                        drop_depth = 1
                        drop_loc = tk["local_low"]
                    continue
            elif tk["local_low"] == "blip":
                attrs = _parse_tag_attrs(tk["raw"])
                raw_tag = tk["raw"]
                rlink = attrs.get("r:link") or ""
                if rlink and rlink in removed_rel_ids:
                    raw_tag = re.sub(r'\s+r:link\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", raw_tag, flags=re.IGNORECASE)
                rembed = attrs.get("r:embed") or ""
                if rembed and rembed in removed_rel_ids:
                    raw_tag = re.sub(r'\s+r:embed\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", raw_tag, flags=re.IGNORECASE)
                if raw_tag != tk["raw"]:
                    out.append(raw_tag)
                    continue
        out.append(tk["raw"])
    return "".join(out)


def _strip_note_shapes_from_mixed_vml(xml: str) -> str:
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tk = tokens[i]
        if tk["type"] == "open" and tk["local_low"] == "shape":
            j = i + 1
            d = 1
            chunk = [tk["raw"]]
            while j < n and d > 0:
                chunk.append(tokens[j]["raw"])
                if tokens[j]["type"] == "open" and tokens[j]["local_low"] == "shape":
                    d += 1
                elif tokens[j]["type"] == "close" and tokens[j]["local_low"] == "shape":
                    d -= 1
                j += 1
            joined = "".join(chunk)
            if re.search(r'ObjectType\s*=\s*(?:"Note"|\'Note\')', joined, re.IGNORECASE):
                i = j
                continue
            out.append(joined)
            i = j
            continue
        out.append(tk["raw"])
        i += 1
    return "".join(out)


def _sanitize_xlsx_worksheet(xml: str, opts: dict[str, Any], stats: dict[str, Any], removed_rel_ids: set[str] | None) -> tuple[str, bool]:
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    has_uncached = False
    neutralized_si: set[str] = set()

    if opts["strip_active_content"]:
        for idx, tk in enumerate(tokens):
            if tk["type"] == "open" and tk["local_low"] == "f":
                fa = _parse_tag_attrs(tk["raw"])
                if str(fa.get("t", "")).lower() == "shared" and "si" in fa:
                    fb: list[str] = []
                    u = idx + 1
                    while u < len(tokens) and not (tokens[u]["type"] == "close" and tokens[u]["local_low"] == "f"):
                        if tokens[u]["type"] == "text":
                            fb.append(tokens[u]["raw"])
                        elif tokens[u]["type"] == "cdata":
                            fb.append(tokens[u]["inner"])
                        u += 1
                    dec = _decode_xml_entities("".join(fb)).strip()
                    if DANGEROUS_EXCEL_DDE_RE.search(dec) or DANGEROUS_EXCEL_FUNC_RE.search(dec):
                        neutralized_si.add(str(fa["si"]))

    xlsx_dangling_drop = {"legacydrawing", "legacydrawinghf", "oleobject", "control"}
    wrapper_names = {"hyperlinks", "oleobjects", "controls"}
    i = 0
    n = len(tokens)
    while i < n:
        tk = tokens[i]
        t = tk["type"]
        if removed_rel_ids and t in ("open", "self") and tk["local_low"] in xlsx_dangling_drop:
            attrs = _parse_tag_attrs(tk["raw"])
            rid = attrs.get("r:id") or attrs.get("id") or ""
            if rid and rid in removed_rel_ids:
                if t == "open":
                    d = 1
                    i += 1
                    while i < n and d > 0:
                        if tokens[i]["type"] == "open" and tokens[i]["local_low"] == tk["local_low"]:
                            d += 1
                        elif tokens[i]["type"] == "close" and tokens[i]["local_low"] == tk["local_low"]:
                            d -= 1
                        i += 1
                    continue
                i += 1
                continue

        if removed_rel_ids and t in ("open", "self") and tk["local_low"] == "hyperlink":
            attrs = _parse_tag_attrs(tk["raw"])
            rid = attrs.get("r:id") or ""
            if rid and rid in removed_rel_ids:
                if attrs.get("location"):
                    out.append(re.sub(r'\s+r:id\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", tk["raw"], flags=re.IGNORECASE))
                    i += 1
                    continue
                if t == "open":
                    d = 1
                    i += 1
                    while i < n and d > 0:
                        if tokens[i]["type"] == "open" and tokens[i]["local_low"] == "hyperlink":
                            d += 1
                        elif tokens[i]["type"] == "close" and tokens[i]["local_low"] == "hyperlink":
                            d -= 1
                        i += 1
                    continue
                i += 1
                continue

        if t == "open" and tk["local_low"] == "c":
            cell_tks = [tk]
            j = i + 1
            depth = 1
            while j < n and depth > 0:
                ct = tokens[j]
                cell_tks.append(ct)
                if ct["type"] == "open" and ct["local_low"] == "c":
                    depth += 1
                elif ct["type"] == "close" and ct["local_low"] == "c":
                    depth -= 1
                j += 1

            has_formula = False
            has_val = False
            neutralized = False
            cell_parts: list[tuple[str, str]] = []
            k = 0
            cn = len(cell_tks)
            while k < cn:
                ct = cell_tks[k]
                if ct["type"] in ("open", "self") and ct["local_low"] == "f":
                    fa = _parse_tag_attrs(ct["raw"])
                    is_slave = str(fa.get("t", "")).lower() == "shared" and "si" in fa and str(fa["si"]) in neutralized_si
                    if ct["type"] == "self":
                        if is_slave:
                            stats["dangerousFormulasNeutralized"] += 1
                            neutralized = True
                            k += 1
                            continue
                        has_formula = True
                        cell_parts.append(("other", ct["raw"]))
                        k += 1
                        continue
                    f_end = k + 1
                    fb_parts: list[str] = []
                    while f_end < cn and not (cell_tks[f_end]["type"] == "close" and cell_tks[f_end]["local_low"] == "f"):
                        if cell_tks[f_end]["type"] == "text":
                            fb_parts.append(cell_tks[f_end]["raw"])
                        elif cell_tks[f_end]["type"] == "cdata":
                            fb_parts.append(cell_tks[f_end]["inner"])
                        f_end += 1
                    dec_f = _decode_xml_entities("".join(fb_parts)).strip()
                    if is_slave or (opts["strip_active_content"] and (DANGEROUS_EXCEL_DDE_RE.search(dec_f) or DANGEROUS_EXCEL_FUNC_RE.search(dec_f))):
                        stats["dangerousFormulasNeutralized"] += 1
                        neutralized = True
                        k = f_end + 1
                        continue
                    has_formula = True
                    cell_parts.append(("other", "".join(cell_tks[m]["raw"] for m in range(k, min(f_end + 1, cn)))))
                    k = f_end + 1
                    continue
                if ct["type"] in ("open", "self") and ct["local_low"] == "v":
                    has_val = True
                    if ct["type"] == "self":
                        cell_parts.append(("v", ct["raw"]))
                        k += 1
                        continue
                    v_end = k + 1
                    while v_end < cn and not (cell_tks[v_end]["type"] == "close" and cell_tks[v_end]["local_low"] == "v"):
                        v_end += 1
                    cell_parts.append(("v", "".join(cell_tks[m]["raw"] for m in range(k, min(v_end + 1, cn)))))
                    k = v_end + 1
                    continue
                cell_parts.append(("c_open" if k == 0 else "other", ct["raw"]))
                k += 1
            if (has_formula and not has_val) or neutralized:
                has_uncached = True
            if neutralized:
                cleaned = []
                for pkind, praw in cell_parts:
                    if pkind == "v":
                        continue
                    if pkind == "c_open":
                        praw = re.sub(r'\s+t\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", praw, flags=re.IGNORECASE)
                    cleaned.append(praw)
                out.append("".join(cleaned))
            else:
                out.append("".join(praw for _, praw in cell_parts))
            i = j
            continue

        out.append(tk["raw"])
        i += 1

    res_xml = "".join(out)
    if removed_rel_ids and re.search(r"<(?:[A-Za-z0-9_-]+:)?(?:hyperlinks|oleObjects|controls)\b", res_xml, re.IGNORECASE):
        wtks = _tokenize_xml_linear(res_xml)
        wout: list[str] = []
        wi = 0
        wn = len(wtks)
        while wi < wn:
            wt = wtks[wi]
            if wt["type"] == "self" and wt["local_low"] in wrapper_names:
                wi += 1
                continue
            if wt["type"] == "open" and wt["local_low"] in wrapper_names:
                wj = wi + 1
                has_child = False
                d = 1
                while wj < wn and d > 0:
                    cur_t = wtks[wj]
                    if cur_t["type"] == "open" and cur_t["local_low"] == wt["local_low"]:
                        d += 1
                    elif cur_t["type"] == "close" and cur_t["local_low"] == wt["local_low"]:
                        d -= 1
                    elif d == 1 and cur_t["type"] in ("open", "self"):
                        has_child = True
                    if d == 0:
                        break
                    wj += 1
                if not has_child and wj < wn:
                    wi = wj + 1
                    continue
            wout.append(wt["raw"])
            wi += 1
        res_xml = "".join(wout)

    return res_xml, has_uncached


def _sanitize_rels_xml(rels_path: str, xml: str, kept_lower: set[str], opts: dict[str, Any], stats: dict[str, Any]) -> tuple[str, set[str]]:
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    removed_ids: set[str] = set()
    drop_depth = 0
    for tk in tokens:
        t = tk["type"]
        if drop_depth > 0:
            if t == "open" and tk["local_low"] == "relationship":
                drop_depth += 1
            elif t == "close" and tk["local_low"] == "relationship":
                drop_depth -= 1
            continue
        if t in ("open", "self") and tk["local_low"] == "relationship":
            attrs = _parse_tag_attrs(tk["raw"])
            rid = attrs.get("Id", "")
            raw_target = re.sub(r"^[\x00-\x20]+|[\x00-\x20]+$", "", str(attrs.get("Target", ""))).strip()
            norm_uri = re.sub(r"[\x00-\x1f]", "", raw_target)
            tmode = str(attrs.get("TargetMode", "")).strip().lower()
            tfull = attrs.get("Type", "")
            tshort = (tfull[tfull.rfind("/") + 1 :] if "/" in tfull else tfull).lower()
            is_ext = (
                tmode == "external"
                or bool(re.match(r"^(?:https?|mailto|tel):", norm_uri, re.IGNORECASE))
                or bool(DANGEROUS_URI_SCHEME_RE.search(norm_uri))
            )
            drop = False
            if is_ext:
                is_danger = bool(DANGEROUS_URI_SCHEME_RE.search(norm_uri))
                is_safe_link = (tshort == "hyperlink" or bool(re.match(r"^(?:mailto|tel):", norm_uri, re.IGNORECASE))) and not is_danger
                if opts["strip_external_hyperlinks"] or (opts["strip_active_content"] and not is_safe_link):
                    drop = True
                    stats["externalBeaconsStripped"] += 1
            elif raw_target:
                resolved, escapes = _resolve_internal_rel_target(rels_path, raw_target)
                if escapes or (resolved and resolved.lower() not in kept_lower):
                    drop = True
                    stats["orphanedRelsPruned"] += 1
            if drop:
                if rid:
                    removed_ids.add(rid)
                if t == "open":
                    drop_depth = 1
                continue
        out.append(tk["raw"])
    return "".join(out), removed_ids


def _sanitize_content_types_xml(xml: str, kept_lower: set[str], strip_macros: bool, stats: dict[str, Any]) -> str:
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    drop_depth = 0
    for tk in tokens:
        t = tk["type"]
        if drop_depth > 0:
            if t == "open" and tk["local_low"] == "override":
                drop_depth += 1
            elif t == "close" and tk["local_low"] == "override":
                drop_depth -= 1
            continue
        if t in ("open", "self") and tk["local_low"] == "override":
            attrs = _parse_tag_attrs(tk["raw"])
            pname = str(attrs.get("PartName", "")).lstrip("/")
            try:
                pname = urllib.parse.unquote(pname)
            except Exception:
                pass
            pname = _normalize_zip_path(pname)
            if pname and pname.lower() not in kept_lower:
                stats["contentTypeOverridesPruned"] += 1
                if t == "open":
                    drop_depth = 1
                continue
            if strip_macros and "ContentType" in attrs:
                down = MACRO_CONTENT_TYPE_DOWNGRADE.get(attrs["ContentType"].lower())
                if down:
                    stats["macroContentTypesDowngraded"] += 1
                    out.append(re.sub(r'ContentType\s*=\s*(?:"[^"]*"|\'[^\']*\')', f'ContentType="{down}"', tk["raw"], flags=re.IGNORECASE))
                    continue
        out.append(tk["raw"])
    return "".join(out)


def _parse_rel_map(rels_path: str, xml: str) -> dict[str, dict[str, Any]]:
    res: dict[str, dict[str, Any]] = {}
    for tk in _tokenize_xml_linear(xml):
        if tk["type"] in ("open", "self") and tk["local_low"] == "relationship":
            attrs = _parse_tag_attrs(tk["raw"])
            if attrs.get("Id") and attrs.get("Target"):
                resolved, _ = _resolve_internal_rel_target(rels_path, attrs["Target"])
                res[attrs["Id"]] = {
                    "target": attrs["Target"],
                    "resolved": resolved.lower() if resolved else None,
                    "type": str(attrs.get("Type", "")).lower(),
                }
    return res


def _sanitize_workbook_xml(
    xml: str,
    removed_indices: list[int],
    need_calc: bool,
    strip_all_ext_refs: bool,
    wb_removed_rels: set[str] | None,
    stats: dict[str, Any],
) -> str:
    tokens = _tokenize_xml_linear(xml)
    rem_set = set(removed_indices)
    total_sheets = sum(1 for tk in tokens if tk["type"] in ("open", "self") and tk["local_low"] == "sheet")
    old_to_new: dict[int, int] = {}
    nxt = 0
    for idx in range(total_sheets):
        if idx not in rem_set:
            old_to_new[idx] = nxt
            nxt += 1
    rem_count = nxt

    out: list[str] = []
    sheet_idx = 0
    drop_depth = 0
    drop_loc = ""
    saw_calc_pr = False

    for tk in tokens:
        t = tk["type"]
        if drop_depth > 0:
            if t == "open" and tk["local_low"] == drop_loc:
                drop_depth += 1
            elif t == "close" and tk["local_low"] == drop_loc:
                drop_depth -= 1
            continue
        if t in ("open", "self") and tk["local_low"] == "sheet":
            cur_idx = sheet_idx
            sheet_idx += 1
            if cur_idx in rem_set:
                if t == "open":
                    drop_depth = 1
                    drop_loc = "sheet"
                continue
            out.append(tk["raw"])
            continue
        if t in ("open", "self") and tk["local_low"] == "definedname" and rem_set:
            attrs = _parse_tag_attrs(tk["raw"])
            if "localSheetId" in attrs:
                oid = _parse_strict_non_neg_int(attrs["localSheetId"])
                if oid is not None:
                    if oid in rem_set:
                        stats["orphanedDefinedNamesPruned"] += 1
                        if t == "open":
                            drop_depth = 1
                            drop_loc = "definedname"
                        continue
                    if oid in old_to_new and old_to_new[oid] != oid:
                        out.append(re.sub(r'\blocalSheetId\s*=\s*(?:"[^"]*"|\'[^\']*\')', f'localSheetId="{old_to_new[oid]}"', tk["raw"]))
                        continue
            out.append(tk["raw"])
            continue
        if t in ("open", "self") and tk["local_low"] == "workbookview" and rem_set:
            attrs = _parse_tag_attrs(tk["raw"])
            if "activeTab" in attrs:
                otab = _parse_strict_non_neg_int(attrs["activeTab"])
                mapped = old_to_new.get(otab, 0) if otab is not None else 0
                clamped = max(0, min(mapped, max(0, rem_count - 1)))
                out.append(re.sub(r'\bactiveTab\s*=\s*(?:"[^"]*"|\'[^\']*\')', f'activeTab="{clamped}"', tk["raw"]))
                continue
            out.append(tk["raw"])
            continue
        if strip_all_ext_refs and t in ("open", "self") and tk["local_low"] == "externalreferences":
            if t == "open":
                drop_depth = 1
                drop_loc = "externalreferences"
            continue
        if (not strip_all_ext_refs) and wb_removed_rels and t in ("open", "self") and tk["local_low"] == "externalreference":
            eattrs = _parse_tag_attrs(tk["raw"])
            rid = eattrs.get("r:id") or ""
            if rid and rid in wb_removed_rels:
                if t == "open":
                    drop_depth = 1
                    drop_loc = "externalreference"
                continue
        if t in ("open", "self") and tk["local_low"] == "calcpr":
            saw_calc_pr = True
            if need_calc:
                stats["fullCalcOnLoadApplied"] = True
                cattrs = _parse_tag_attrs(tk["raw"])
                if "fullCalcOnLoad" in cattrs:
                    out.append(re.sub(r'\bfullCalcOnLoad\s*=\s*(?:"[^"]*"|\'[^\']*\')', 'fullCalcOnLoad="1"', tk["raw"]))
                else:
                    out.append(re.sub(r"(/?>)$", r' fullCalcOnLoad="1"\1', tk["raw"]))
                continue
            out.append(tk["raw"])
            continue
        if t == "close" and tk["local_low"] == "workbook" and need_calc and not saw_calc_pr:
            stats["fullCalcOnLoadApplied"] = True
            pref = tk["qname"][: tk["qname"].find(":") + 1] if ":" in tk["qname"] else ""
            out.append(f'<{pref}calcPr fullCalcOnLoad="1"/>')
            out.append(tk["raw"])
            continue
        out.append(tk["raw"])
    res_wb = "".join(out)
    if (not strip_all_ext_refs) and wb_removed_rels and re.search(r"<(?:[A-Za-z0-9_-]+:)?externalReferences\b", res_wb, re.IGNORECASE):
        wtks = _tokenize_xml_linear(res_wb)
        wout: list[str] = []
        wi = 0
        wn = len(wtks)
        while wi < wn:
            wt = wtks[wi]
            if wt["type"] == "self" and wt["local_low"] == "externalreferences":
                wi += 1
                continue
            if wt["type"] == "open" and wt["local_low"] == "externalreferences":
                wj = wi + 1
                has_child = False
                d = 1
                while wj < wn and d > 0:
                    cur_t = wtks[wj]
                    if cur_t["type"] == "open" and cur_t["local_low"] == "externalreferences":
                        d += 1
                    elif cur_t["type"] == "close" and cur_t["local_low"] == "externalreferences":
                        d -= 1
                    elif d == 1 and cur_t["type"] in ("open", "self"):
                        has_child = True
                    if d == 0:
                        break
                    wj += 1
                if not has_child and wj < wn:
                    wi = wj + 1
                    continue
            wout.append(wt["raw"])
            wi += 1
        res_wb = "".join(wout)
    return res_wb


def _sanitize_pptx_xml(
    part_low: str,
    xml: str,
    removed_rel_ids: set[str] | None,
    removed_slide_rids: set[str],
    removed_slide_num_ids: set[str],
) -> str:
    is_pres = part_low == "ppt/presentation.xml"
    has_dangling = bool(removed_rel_ids)
    if not has_dangling and not (is_pres and (removed_slide_rids or removed_slide_num_ids)):
        return xml
    ppt_dangling_drop = {"hlinkclick", "hlinkhover", "oleobj", "control", "commentrel", "authorlstrel"}
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    drop_depth = 0
    drop_loc = ""
    for tk in tokens:
        t = tk["type"]
        if drop_depth > 0:
            if t == "open" and tk["local_low"] == drop_loc:
                drop_depth += 1
            elif t == "close" and tk["local_low"] == drop_loc:
                drop_depth -= 1
            continue
        if t in ("open", "self"):
            if is_pres and tk["local_low"] == "sldid":
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or ""
                num_id = str(attrs.get("id") or "")
                if (rid and rid in removed_slide_rids) or ((not rid) and num_id and num_id in removed_slide_num_ids):
                    if t == "open":
                        drop_depth = 1
                        drop_loc = "sldid"
                    continue
            if tk["local_low"] == "sld":
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or ""
                if rid and ((is_pres and rid in removed_slide_rids) or (has_dangling and removed_rel_ids and rid in removed_rel_ids)):
                    if t == "open":
                        drop_depth = 1
                        drop_loc = "sld"
                    continue
            if has_dangling and removed_rel_ids and tk["local_low"] in ppt_dangling_drop:
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or attrs.get("id") or ""
                if rid and rid in removed_rel_ids:
                    if t == "open":
                        drop_depth = 1
                        drop_loc = tk["local_low"]
                    continue
            if has_dangling and removed_rel_ids and tk["local_low"] == "blip":
                attrs = _parse_tag_attrs(tk["raw"])
                raw_tag = tk["raw"]
                rlink = attrs.get("r:link") or ""
                if rlink and rlink in removed_rel_ids:
                    raw_tag = re.sub(r'\s+r:link\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", raw_tag, flags=re.IGNORECASE)
                rembed = attrs.get("r:embed") or ""
                if rembed and rembed in removed_rel_ids:
                    raw_tag = re.sub(r'\s+r:embed\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", raw_tag, flags=re.IGNORECASE)
                if raw_tag != tk["raw"]:
                    out.append(raw_tag)
                    continue
        out.append(tk["raw"])
    return "".join(out)


def _resolve_rels_owner_lower(rels_low: str) -> str | None:
    if not rels_low.endswith(".rels") or rels_low == "_rels/.rels":
        return None
    idx = rels_low.rfind("/_rels/")
    if idx != -1:
        return f"{rels_low[:idx]}/{rels_low[idx + 7 : -5]}"
    if rels_low.startswith("_rels/"):
        return rels_low[6:-5]
    return None


def _part_rels_path_lower(part_low: str) -> str:
    slash = part_low.rfind("/")
    pdir = part_low[:slash] if slash != -1 else ""
    pbase = part_low[slash + 1 :] if slash != -1 else part_low
    return f"{pdir + '/' if pdir else ''}_rels/{pbase}.rels"


def _collect_used_sst_indices(xml: str, used_set: set[int]) -> None:
    if not xml or not re.search(r"<(?:[A-Za-z0-9_-]+:)?c\b", xml, re.IGNORECASE):
        return
    tokens = _tokenize_xml_linear(xml)
    i = 0
    n = len(tokens)
    while i < n:
        tk = tokens[i]
        if tk["type"] == "open" and tk["local_low"] == "c":
            attrs = _parse_tag_attrs(tk["raw"])
            if str(attrs.get("t", "")) != "s":
                i += 1
                continue
            j = i + 1
            depth = 1
            while j < n and depth > 0:
                ct = tokens[j]
                if ct["type"] == "open" and ct["local_low"] == "c":
                    depth += 1
                elif ct["type"] == "close" and ct["local_low"] == "c":
                    depth -= 1
                elif depth == 1 and ct["type"] == "open" and ct["local_low"] == "v":
                    vb: list[str] = []
                    k = j + 1
                    while k < n and not (tokens[k]["type"] == "close" and tokens[k]["local_low"] == "v"):
                        if tokens[k]["type"] == "text":
                            vb.append(tokens[k]["raw"])
                        elif tokens[k]["type"] == "cdata":
                            vb.append(tokens[k]["inner"])
                        k += 1
                    dec = _decode_xml_entities("".join(vb)).strip()
                    if re.fullmatch(r"[0-9]+", dec):
                        norm_dec = dec.lstrip("0") or "0"
                        if len(norm_dec) <= 16:
                            idx_val = int(norm_dec, 10)
                            if idx_val <= 9007199254740991:
                                used_set.add(idx_val)
                    j = k
                j += 1
            i = j
            continue
        i += 1


def _remap_sst_refs_in_worksheet(xml: str, old_to_new: dict[int, int]) -> str:
    if not xml or not re.search(r"<(?:[A-Za-z0-9_-]+:)?c\b", xml, re.IGNORECASE):
        return xml
    tokens = _tokenize_xml_linear(xml)
    out: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tk = tokens[i]
        if tk["type"] == "open" and tk["local_low"] == "c":
            attrs = _parse_tag_attrs(tk["raw"])
            if str(attrs.get("t", "")) == "s":
                out.append(tk["raw"])
                j = i + 1
                depth = 1
                while j < n and depth > 0:
                    ct = tokens[j]
                    if ct["type"] == "open" and ct["local_low"] == "c":
                        depth += 1
                    elif ct["type"] == "close" and ct["local_low"] == "c":
                        depth -= 1
                    if depth == 1 and ct["type"] == "open" and ct["local_low"] == "v":
                        out.append(ct["raw"])
                        vb: list[str] = []
                        raw_inner: list[str] = []
                        k = j + 1
                        while k < n and not (tokens[k]["type"] == "close" and tokens[k]["local_low"] == "v"):
                            raw_inner.append(tokens[k]["raw"])
                            if tokens[k]["type"] == "text":
                                vb.append(tokens[k]["raw"])
                            elif tokens[k]["type"] == "cdata":
                                vb.append(tokens[k]["inner"])
                            k += 1
                        dec = _decode_xml_entities("".join(vb)).strip()
                        if re.fullmatch(r"[0-9]+", dec):
                            norm_dec = dec.lstrip("0") or "0"
                            old_i = int(norm_dec, 10) if len(norm_dec) <= 16 else -1
                            out.append(str(old_to_new[old_i]) if (0 <= old_i <= 9007199254740991 and old_i in old_to_new) else "".join(raw_inner))
                        else:
                            out.append("".join(raw_inner))
                        if k < n:
                            out.append(tokens[k]["raw"])
                        j = k + 1
                        continue
                    out.append(ct["raw"])
                    j += 1
                i = j
                continue
        out.append(tk["raw"])
        i += 1
    return "".join(out)


def _compact_shared_strings_xml(xml: str, used_set: set[int], stats: dict[str, Any]) -> tuple[str, dict[int, int] | None]:
    tokens = _tokenize_xml_linear(xml)
    si_blocks: list[str] = []
    sst_open_idx = -1
    sst_close_idx = -1
    pref_tks: list[str] = []
    suff_tks: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tk = tokens[i]
        if sst_open_idx == -1:
            if tk["type"] == "open" and tk["local_low"] == "sst":
                sst_open_idx = i
            else:
                pref_tks.append(tk["raw"])
            i += 1
            continue
        if sst_close_idx == -1:
            if tk["type"] == "close" and tk["local_low"] == "sst":
                sst_close_idx = i
                suff_tks.append(tk["raw"])
                i += 1
                continue
            if tk["type"] in ("open", "self") and tk["local_low"] == "si":
                if tk["type"] == "self":
                    si_blocks.append(tk["raw"])
                    i += 1
                    continue
                parts = [tk["raw"]]
                j = i + 1
                d = 1
                while j < n and d > 0:
                    parts.append(tokens[j]["raw"])
                    if tokens[j]["type"] == "open" and tokens[j]["local_low"] == "si":
                        d += 1
                    elif tokens[j]["type"] == "close" and tokens[j]["local_low"] == "si":
                        d -= 1
                    j += 1
                si_blocks.append("".join(parts))
                i = j
                continue
            i += 1
            continue
        suff_tks.append(tk["raw"])
        i += 1

    if sst_open_idx == -1 or sst_close_idx == -1 or not si_blocks:
        return xml, None

    old_to_new: dict[int, int] = {}
    kept_si: list[str] = []
    for idx, blk in enumerate(si_blocks):
        if idx in used_set:
            old_to_new[idx] = len(kept_si)
            kept_si.append(blk)
    pruned = len(si_blocks) - len(kept_si)
    if pruned <= 0:
        return xml, None

    stats["sharedStringsPruned"] += pruned
    sst_tag = tokens[sst_open_idx]["raw"]
    sst_attrs = _parse_tag_attrs(sst_tag)
    if "count" in sst_attrs:
        sst_tag = re.sub(r'\bcount\s*=\s*(?:"[^"]*"|\'[^\']*\')', f'count="{len(kept_si)}"', sst_tag)
    if "uniqueCount" in sst_attrs:
        sst_tag = re.sub(r'\buniqueCount\s*=\s*(?:"[^"]*"|\'[^\']*\')', f'uniqueCount="{len(kept_si)}"', sst_tag)
    return "".join(pref_tks) + sst_tag + "".join(kept_si) + "".join(suff_tks), old_to_new


def _summarize_audit(audit: dict[str, Any] | None) -> dict[str, Any] | None:
    if not audit:
        return None
    sig = audit.get("signals") or {}
    findings = audit.get("findings") or []
    uc = sig.get("invisible_unicode_counts") or {}
    return {
        "risk_level": audit.get("risk_level", "unknown"),
        "findings_count": len(findings),
        "high_findings_count": sum(1 for f in findings if re.match(r"^(?:CRITICAL|HIGH):", f, re.IGNORECASE)),
        "medium_findings_count": sum(1 for f in findings if re.match(r"^MEDIUM:", f, re.IGNORECASE)),
        "low_findings_count": sum(1 for f in findings if re.match(r"^LOW:", f, re.IGNORECASE)),
        "tracked_deletions_count": sig.get("tracked_deletions_count", 0),
        "tracked_insertions_count": sig.get("tracked_insertions_count", 0),
        "comments_count": sig.get("comments_count", 0),
        "has_hidden_text": bool(sig.get("has_hidden_text")),
        "very_hidden_sheets_count": sig.get("very_hidden_sheets_count", 0),
        "hidden_sheets_count": sig.get("hidden_sheets_count", 0),
        "hidden_slides_count": sig.get("hidden_slides_count", 0),
        "speaker_notes_slides_count": sig.get("speaker_notes_slides_count", 0),
        "has_macros": bool(sig.get("has_macros") or sig.get("has_activex") or sig.get("has_xlm_macros")),
        "has_dde_or_external_fields": bool(sig.get("has_dde_or_external_fields")),
        "external_beacons_count": len(sig.get("external_beacon_targets") or []),
        "embedded_files_count": len(sig.get("embedded_files") or []),
        "broken_internal_rels_count": len(sig.get("broken_internal_rels") or []),
        "metadata_fields_count": len(sig.get("metadata_fields") or {}),
        "custom_xml_parts_count": sig.get("custom_xml_parts_count", 0),
        "invisible_unicode_total": uc.get("zero_width", 0) + uc.get("bidi_control", 0) + uc.get("unicode_tag", 0),
    }


def _fail_closed(fmt: str, byte_len: int, before_sha: str, msg: str, code: str = "FAIL_CLOSED") -> dict[str, Any]:
    return {
        "engine_version": SANITIZE_ENGINE_VERSION,
        "ok": False,
        "valid_document": False,
        "format": fmt or "unknown",
        "bytes_before": byte_len,
        "bytes_after": 0,
        "before_sha256": before_sha,
        "after_sha256": None,
        "dry_run": False,
        "error_code": code,
        "error": msg,
        "warnings": [],
        "parts_removed": [],
        "parts_modified": [],
        "operations_applied": {},
        "before_vs_after": None,
        "sanitized_bytes": None,
    }


def sanitize_ooxml_bytes(data: bytes, **raw_opts: Any) -> dict[str, Any]:
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        return _fail_closed("unknown", 0, "", "Empty or invalid input buffer; fail-closed.", "INVALID_INPUT")
    raw = bytes(data)
    if len(raw) > MAX_OOXML_BYTES:
        return _fail_closed("unknown", len(raw), "", f"Input exceeds {MAX_OOXML_BYTES} byte OOXML sanitization cap; fail-closed.", "SIZE_LIMIT_EXCEEDED")

    before_sha = hashlib.sha256(raw).hexdigest()
    preset = str(raw_opts.get("preset", "external_share")).strip().lower()
    if preset not in VALID_SANITIZE_PRESETS:
        return _fail_closed("unknown", len(raw), before_sha, f'Invalid preset "{preset}".', "INVALID_OPTIONS")
    redline_mode = str(raw_opts.get("redline_mode", "accept_all")).strip().lower()
    if redline_mode not in VALID_REDLINE_MODES:
        return _fail_closed("unknown", len(raw), before_sha, f'Invalid redline_mode "{redline_mode}".', "INVALID_OPTIONS")

    if_match = raw_opts.get("if_match_sha256")
    if if_match is not None and str(if_match).strip() != "":
        norm_im = str(if_match).strip().lower()
        if not re.match(r"^[0-9a-f]{64}$", norm_im):
            return _fail_closed("unknown", len(raw), before_sha, "Invalid if_match_sha256.", "INVALID_OPTIONS")
        if norm_im != before_sha:
            return _fail_closed("unknown", len(raw), before_sha, f"ETag mismatch: expected {norm_im}, actual {before_sha}.", "ETAG_MISMATCH")

    is_strict = preset == "strict_clean"
    is_rag = preset == "rag_clean"

    def _b(key: str, default: bool) -> bool:
        return default if raw_opts.get(key) is None else bool(raw_opts[key])

    opts = {
        "preset": preset,
        "redline_mode": redline_mode,
        "dry_run": bool(raw_opts.get("dry_run", False)),
        "verify_after": _b("verify_after", True),
        "strip_comments": _b("strip_comments", True),
        "strip_hidden_layers": _b("strip_hidden_layers", True),
        "strip_speaker_notes": _b("strip_speaker_notes", True),
        "strip_metadata": _b("strip_metadata", True),
        "strip_active_content": _b("strip_active_content", True),
        "strip_embeddings": _b("strip_embeddings", not is_rag),
        "strip_invisible_unicode": _b("strip_invisible_unicode", True),
        "strip_external_hyperlinks": _b("strip_external_hyperlinks", is_strict),
        "strip_xml_comments": _b("strip_xml_comments", is_strict),
        "repair_stale_formula_cache": _b("repair_stale_formula_cache", True),
    }

    before_audit = audit_ooxml_bytes(raw)
    fmt = before_audit.get("format", "unknown")
    bsig = before_audit.get("signals") or {}
    if not before_audit.get("valid_ooxml_package") or fmt not in ("docx", "xlsx", "pptx"):
        msg = (before_audit.get("findings") or ["Unsupported or invalid OOXML package; fail-closed."])[0]
        return _fail_closed(fmt, len(raw), before_sha, msg, "ENCRYPTED_PACKAGE" if (bsig.get("is_encrypted") or fmt == "encrypted_ooxml") else "INVALID_OOXML")
    if (
        bsig.get("has_zip_slip")
        or bsig.get("duplicate_zip_entries_count", 0) > 0
        or bsig.get("zip_bomb_or_cap_exceeded")
        or bsig.get("is_encrypted")
        or bsig.get("uninspected_entries", 0) > 0
    ):
        return _fail_closed(fmt, len(raw), before_sha, "Archive rejected (fail-closed): Zip-Slip, duplicate shadowing, encryption, or uninspected entry.", "UNSAFE_ARCHIVE")

    ok, entries_or_err = _read_all_zip_entries_strict(raw)
    if not ok or not isinstance(entries_or_err, dict):
        return _fail_closed(fmt, len(raw), before_sha, str(entries_or_err), "UNSAFE_ARCHIVE")
    entries = entries_or_err

    def _get_lower(low_name: str) -> dict[str, Any] | None:
        for k, v in entries.items():
            if k.lower() == low_name:
                return v
        return None

    parts_to_delete: set[str] = set()
    warnings: list[str] = []
    stats: dict[str, Any] = {
        "trackedDeletionsResolved": 0,
        "trackedInsertionsResolved": 0,
        "revisionMetaStripped": 0,
        "trackRevisionsDisabled": 0,
        "vanishedRunsStripped": 0,
        "commentPartsRemoved": 0,
        "commentRefsStripped": 0,
        "hiddenSheetsRemoved": 0,
        "hiddenSlidesRemoved": 0,
        "speakerNotesRemoved": 0,
        "macrosAndActiveXRemoved": 0,
        "macroContentTypesDowngraded": 0,
        "dangerousFieldsNeutralized": 0,
        "dangerousFormulasNeutralized": 0,
        "externalBeaconsStripped": 0,
        "attachedTemplatesStripped": 0,
        "embeddingsRemoved": 0,
        "metadataFieldsScrubbed": 0,
        "customPropsAndXmlRemoved": 0,
        "dtdStripped": 0,
        "xmlCommentsStripped": 0,
        "invisibleUnicodeStripped": 0,
        "orphanedRelsPruned": 0,
        "orphanedDefinedNamesPruned": 0,
        "sharedStringsPruned": 0,
        "contentTypeOverridesPruned": 0,
        "fullCalcOnLoadApplied": False,
    }

    # Step 2b: Pre-sanitize all text XML/rels parts BEFORE structural inspection
    for ent in entries.values():
        if not ent["is_text"] or not isinstance(ent.get("text"), str):
            continue
        ent["orig_text"] = ent["text"]
        local_common = {"dtdStripped": 0, "xmlCommentsStripped": 0, "invisibleUnicodeStripped": 0}
        ent["text"] = _sanitize_common_xml(ent["text"], opts, local_common)
        ent["local_common_stats"] = local_common

    for pname, ent in list(entries.items()):
        low = pname.lower()
        if opts["strip_active_content"]:
            if (
                re.search(r"(^|/)(vbaproject\.bin|vbadata\.xml)$", low)
                or re.search(r"(^|/)activex/.+$", low)
                or low.startswith("xl/macrosheets/")
                or low.startswith("xl/dialogsheets/")
                or low.startswith("xl/externallinks/")
            ):
                parts_to_delete.add(low)
                if low.startswith("xl/externallinks/"):
                    stats["externalBeaconsStripped"] += 1
                else:
                    stats["macrosAndActiveXRemoved"] += 1
                continue
        if opts["strip_embeddings"] and re.match(r"^(word|xl|ppt)/embeddings/.+$", low):
            parts_to_delete.add(low)
            stats["embeddingsRemoved"] += 1
            continue
        if opts["strip_metadata"] and (low == "docprops/custom.xml" or low.startswith("docprops/thumbnail.") or low.startswith("customxml/")):
            parts_to_delete.add(low)
            stats["customPropsAndXmlRemoved"] += 1
            continue
        if opts["strip_comments"]:
            if (
                re.match(r"^word/.*comment.*\.xml$", low)
                or low == "word/people.xml"
                or re.match(r"^xl/.*comment.*\.xml$", low)
                or re.match(r"^xl/threadedcomments/.+\.xml$", low)
                or re.match(r"^xl/persons/.+\.xml$", low)
                or re.match(r"^xl/revisions/.+\.xml$", low)
                or re.match(r"^ppt/.*comment.*\.xml$", low)
                or low in ("ppt/commentauthors.xml", "ppt/authors.xml")
            ):
                parts_to_delete.add(low)
                stats["commentPartsRemoved"] += 1
                continue
        if fmt == "pptx" and opts["strip_speaker_notes"]:
            is_notes_master = low.startswith("ppt/notesmasters/")
            is_notes_part = False
            if (not is_notes_master) and re.match(r"^ppt/notesslides/.+\.xml(?:\.rels)?$", low):
                is_notes_part = True
            elif (not is_notes_master) and low.startswith("ppt/") and low.endswith(".xml") and not low.endswith(".rels") and ent["is_text"] and ent["text"]:
                for tkn in _tokenize_xml_linear(ent["text"]):
                    if tkn["type"] in ("open", "self"):
                        if tkn["local_low"] == "notes":
                            is_notes_part = True
                        break
            if is_notes_part:
                parts_to_delete.add(low)
                if not low.endswith(".rels"):
                    stats["speakerNotesRemoved"] += 1
                continue

    removed_sheet_indices: list[int] = []
    if fmt == "xlsx":
        wb_e = _get_lower("xl/workbook.xml")
        wb_re = _get_lower("xl/_rels/workbook.xml.rels")
        if wb_e and wb_e["text"]:
            wb_rm = _parse_rel_map("xl/_rels/workbook.xml.rels", wb_re["text"]) if wb_re and wb_re["text"] else {}
            stks = [tk for tk in _tokenize_xml_linear(wb_e["text"]) if tk["type"] in ("open", "self") and tk["local_low"] == "sheet"]
            forced_removed: list[tuple[int, str | None]] = []
            h_cands: list[tuple[int, str | None]] = []
            vis_cnt = 0
            for sidx, stk in enumerate(stks):
                attrs = _parse_tag_attrs(stk["raw"])
                st = str(attrs.get("state", "")).strip().lower()
                rid = attrs.get("r:id") or attrs.get("id") or ""
                rel = wb_rm.get(rid)
                target_low = rel["resolved"] if rel and rel["resolved"] else None
                if target_low and target_low in parts_to_delete:
                    forced_removed.append((sidx, target_low))
                    continue
                if opts["strip_hidden_layers"] and st in ("veryhidden", "hidden"):
                    h_cands.append((sidx, target_low))
                else:
                    vis_cnt += 1
            if stks and len(forced_removed) == len(stks):
                return _fail_closed(
                    fmt,
                    len(raw),
                    before_sha,
                    "Workbook contains only macro/dialog sheets and zero surviving worksheets after active-content removal; fail-closed.",
                    "UNSAFE_ARCHIVE",
                )
            for sidx, target_low in forced_removed:
                removed_sheet_indices.append(sidx)
                if target_low:
                    srels = _part_rels_path_lower(target_low)
                    if _get_lower(srels):
                        parts_to_delete.add(srels)
            if h_cands and vis_cnt == 0:
                warnings.append("Skipped removing hidden Excel sheet(s) because at least one visible worksheet is required.")
            else:
                for sidx, target_low in h_cands:
                    removed_sheet_indices.append(sidx)
                    stats["hiddenSheetsRemoved"] += 1
                    if target_low:
                        parts_to_delete.add(target_low)
                        srels = _part_rels_path_lower(target_low)
                        if _get_lower(srels):
                            parts_to_delete.add(srels)
            removed_sheet_indices.sort()

    removed_pptx_rids: set[str] = set()
    removed_pptx_num_ids: set[str] = set()
    if fmt == "pptx" and opts["strip_hidden_layers"]:
        pr_e = _get_lower("ppt/presentation.xml")
        pr_re = _get_lower("ppt/_rels/presentation.xml.rels")
        if pr_e and pr_e["text"] and pr_re and pr_re["text"]:
            pr_rm = _parse_rel_map("ppt/_rels/presentation.xml.rels", pr_re["text"])
            sid_tks = [
                tk
                for tk in _tokenize_xml_linear(pr_e["text"])
                if tk["type"] in ("open", "self") and tk["local_low"] == "sldid" and re.search(r"\br:id\s*=", tk["raw"], re.IGNORECASE)
            ]
            h_slides: list[tuple[str, str, str]] = []
            vis_slides = 0
            for tk in sid_tks:
                attrs = _parse_tag_attrs(tk["raw"])
                rid = attrs.get("r:id") or ""
                num_id = str(attrs.get("id") or "")
                rel = pr_rm.get(rid)
                se = _get_lower(rel["resolved"]) if rel and rel["resolved"] else None
                is_hid = False
                if se and se["text"]:
                    for st in _tokenize_xml_linear(se["text"]):
                        if st["type"] in ("open", "self") and st["local_low"] == "sld":
                            sa = _parse_tag_attrs(st["raw"])
                            if str(sa.get("show", "")).strip().lower() in ("0", "false"):
                                is_hid = True
                            break
                if is_hid and rel and rel["resolved"]:
                    h_slides.append((rid, num_id, rel["resolved"]))
                else:
                    vis_slides += 1
            if h_slides and vis_slides == 0:
                warnings.append("Skipped removing hidden PowerPoint slide(s) because at least one visible slide is required.")
            else:
                for rid, num_id, resolved in h_slides:
                    removed_pptx_rids.add(rid)
                    if num_id:
                        removed_pptx_num_ids.add(num_id)
                    stats["hiddenSlidesRemoved"] += 1
                    parts_to_delete.add(resolved)
                    srels = _part_rels_path_lower(resolved)
                    if _get_lower(srels):
                        parts_to_delete.add(srels)

    # Handle comment VML drawings BEFORE Transitive Orphan-Part GC so exclusive comment media is GCd
    # while Form Control VML shapes (Button, CheckBox, etc.) are preserved
    if fmt == "xlsx" and opts["strip_comments"] and stats["commentPartsRemoved"] > 0:
        for pname, vent in list(entries.items()):
            low = pname.lower()
            if not re.match(r"^xl/drawings/vmldrawing\d+\.vml$", low) or low in parts_to_delete or not vent["text"]:
                continue
            obj_types = [
                str(m.group(1) or m.group(2) or "").strip().lower()
                for m in re.finditer(r'ObjectType\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', vent["text"], re.IGNORECASE)
            ]
            has_note = "note" in obj_types
            has_non_note = any(ot and ot != "note" for ot in obj_types)
            if has_note and not has_non_note:
                parts_to_delete.add(low)
                vrels = _part_rels_path_lower(low)
                if _get_lower(vrels):
                    parts_to_delete.add(vrels)
            elif has_note and has_non_note:
                stripped_vml = _strip_note_shapes_from_mixed_vml(vent["text"])
                if stripped_vml != vent["text"]:
                    vent["text"] = stripped_vml
                    vent["modified"] = True

    # Transitive orphan-part GC
    if parts_to_delete:
        rels_edges: dict[str, set[str]] = {}
        for pname, ent in entries.items():
            low = pname.lower()
            if not low.endswith(".rels") or not ent["is_text"] or not ent["text"]:
                continue
            owner_key = "" if low == "_rels/.rels" else _resolve_rels_owner_lower(low)
            if owner_key is None:
                continue
            rm = _parse_rel_map(pname, ent["text"])
            edge_set = rels_edges.setdefault(owner_key, set())
            for r in rm.values():
                if r["resolved"] and _get_lower(r["resolved"]):
                    edge_set.add(r["resolved"])

        reachable_root: set[str] = set()
        rq = [""]
        while rq:
            cur = rq.pop(0)
            for tgt in rels_edges.get(cur, ()):
                if tgt in parts_to_delete or tgt in reachable_root:
                    continue
                reachable_root.add(tgt)
                rq.append(tgt)

        reachable_del: set[str] = set()
        dq = list(parts_to_delete)
        while dq:
            cur = dq.pop(0)
            for tgt in rels_edges.get(cur, ()):
                if tgt in reachable_del:
                    continue
                reachable_del.add(tgt)
                dq.append(tgt)

        for orphan_low in reachable_del:
            if orphan_low not in reachable_root and orphan_low not in parts_to_delete and orphan_low not in ("[content_types].xml", "_rels/.rels"):
                parts_to_delete.add(orphan_low)
                orels = _part_rels_path_lower(orphan_low)
                if _get_lower(orels):
                    parts_to_delete.add(orels)

    xlsx_will_neutralize = False
    if fmt == "xlsx" and opts["strip_active_content"]:
        for pname, ent in entries.items():
            low = pname.lower()
            if low in parts_to_delete or not low.startswith("xl/") or not low.endswith(".xml") or not ent["text"]:
                continue
            if _has_dangerous_xlsx_formula(ent["text"], opts["strip_invisible_unicode"]):
                xlsx_will_neutralize = True
                break
    if fmt == "xlsx" and (removed_sheet_indices or xlsx_will_neutralize):
        if _get_lower("xl/calcchain.xml"):
            parts_to_delete.add("xl/calcchain.xml")

    for pname in list(entries.keys()):
        low = pname.lower()
        owner_low = _resolve_rels_owner_lower(low)
        if owner_low and owner_low in parts_to_delete:
            parts_to_delete.add(low)

    kept_lower = {k.lower() for k in entries.keys() if k.lower() not in parts_to_delete}

    removed_rel_ids_by_owner: dict[str, set[str]] = {}
    for pname, ent in entries.items():
        low = pname.lower()
        if low in parts_to_delete or not low.endswith(".rels") or not ent["is_text"]:
            continue
        cur = ent["text"]
        nxt, rem_ids = _sanitize_rels_xml(pname, cur, kept_lower, opts, stats)
        if rem_ids:
            owner_low = _resolve_rels_owner_lower(low)
            if owner_low:
                removed_rel_ids_by_owner[owner_low] = rem_ids
        if nxt != cur:
            ent["text"] = nxt

    xlsx_needs_calc = False
    for pname, ent in entries.items():
        low = pname.lower()
        if low in parts_to_delete or not ent["is_text"] or low.endswith(".rels"):
            continue
        cur = ent["text"]
        nxt = cur
        if low == "[content_types].xml":
            nxt = _sanitize_content_types_xml(nxt, kept_lower, opts["strip_active_content"], stats)
        elif opts["strip_metadata"] and low == "docprops/core.xml":
            nxt = _sanitize_metadata_xml(nxt, CORE_META_PII_FIELDS, stats)
        elif opts["strip_metadata"] and low == "docprops/app.xml":
            nxt = _sanitize_metadata_xml(nxt, APP_META_PII_FIELDS, stats)
        elif fmt == "docx" and low.startswith("word/") and low.endswith(".xml"):
            nxt = _sanitize_word_xml(pname, nxt, opts, stats, removed_rel_ids_by_owner.get(low))
        elif fmt == "xlsx" and low.startswith("xl/") and low.endswith(".xml") and low != "xl/workbook.xml":
            if re.search(r"<(?:[A-Za-z0-9_-]+:)?(?:worksheet|sheetData|f|legacyDrawing|hyperlinks|oleObjects|controls)\b", nxt, re.IGNORECASE):
                nxt, uncached = _sanitize_xlsx_worksheet(nxt, opts, stats, removed_rel_ids_by_owner.get(low))
                if uncached:
                    xlsx_needs_calc = True
            if low in removed_rel_ids_by_owner:
                nxt = _sanitize_drawingml_dangling_rels(nxt, removed_rel_ids_by_owner.get(low))
        elif fmt == "pptx" and low.startswith("ppt/") and low.endswith(".xml"):
            nxt = _sanitize_pptx_xml(low, nxt, removed_rel_ids_by_owner.get(low), removed_pptx_rids, removed_pptx_num_ids)
        if nxt != cur:
            ent["text"] = nxt

    if fmt == "xlsx":
        wb_e = _get_lower("xl/workbook.xml")
        if wb_e and wb_e["is_text"] and "xl/workbook.xml" not in parts_to_delete:
            need_calc = bool(opts["repair_stale_formula_cache"] and (xlsx_needs_calc or removed_sheet_indices or stats["dangerousFormulasNeutralized"] > 0))
            wb_rem_rels = removed_rel_ids_by_owner.get("xl/workbook.xml")
            strip_all_ext = bool(opts["strip_active_content"])
            if removed_sheet_indices or need_calc or strip_all_ext or bool(wb_rem_rels):
                orig_wb = wb_e["text"]
                nxt_wb = _sanitize_workbook_xml(orig_wb, removed_sheet_indices, need_calc, strip_all_ext, wb_rem_rels, stats)
                if nxt_wb != orig_wb:
                    wb_e["text"] = nxt_wb
                    wb_e["modified"] = True

        if removed_sheet_indices or parts_to_delete:
            sst_low = "xl/sharedstrings.xml"
            wb_re = _get_lower("xl/_rels/workbook.xml.rels")
            if wb_re and wb_re["text"]:
                for r in _parse_rel_map("xl/_rels/workbook.xml.rels", wb_re["text"]).values():
                    if r["resolved"] and r["type"].endswith("/sharedstrings"):
                        sst_low = r["resolved"]
                        break
            sst_e = _get_lower(sst_low)
            if sst_e and sst_e["is_text"] and sst_low not in parts_to_delete:
                used_sst: set[int] = set()
                for pname, ent in entries.items():
                    low = pname.lower()
                    if low in parts_to_delete or not ent["is_text"] or not low.startswith("xl/") or not low.endswith(".xml") or low == sst_low:
                        continue
                    _collect_used_sst_indices(ent["text"], used_sst)
                new_sst_xml, old_to_new_sst = _compact_shared_strings_xml(sst_e["text"], used_sst, stats)
                if old_to_new_sst is not None:
                    sst_e["text"] = new_sst_xml
                    sst_e["modified"] = True
                    for pname, ent in entries.items():
                        low = pname.lower()
                        if low in parts_to_delete or not ent["is_text"] or not low.startswith("xl/") or not low.endswith(".xml") or low == sst_low:
                            continue
                        remapped = _remap_sst_refs_in_worksheet(ent["text"], old_to_new_sst)
                        if remapped != ent["text"]:
                            ent["text"] = remapped
                            ent["modified"] = True

    parts_removed: list[str] = []
    parts_modified: list[str] = []
    out_entries: list[tuple[str, bytes]] = []
    for pname, ent in entries.items():
        if pname.lower() in parts_to_delete:
            parts_removed.append(pname)
            continue
        if ent["is_text"]:
            lc = ent.get("local_common_stats")
            if lc:
                stats["dtdStripped"] += lc["dtdStripped"]
                stats["xmlCommentsStripped"] += lc["xmlCommentsStripped"]
                stats["invisibleUnicodeStripped"] += lc["invisibleUnicodeStripped"]
            if ent["text"] != ent.get("orig_text"):
                if "]]>" in ent["text"]:
                    ent["text"] = _escape_coalesced_cdata_end_in_text(ent["text"])
                ent["modified"] = True
        if ent["modified"]:
            parts_modified.append(pname)
        out_entries.append((pname, ent["text"].encode("utf-8") if ent["is_text"] else ent["raw_bytes"]))
    parts_removed.sort()
    parts_modified.sort()

    sanitized_bytes = build_deterministic_zip_bytes(out_entries)
    if len(sanitized_bytes) > MAX_OOXML_BYTES:
        return _fail_closed(
            fmt,
            len(raw),
            before_sha,
            f"Sanitized OOXML archive ({len(sanitized_bytes)} bytes) exceeds {MAX_OOXML_BYTES} byte safety ceiling; fail-closed.",
            "UNSAFE_ARCHIVE",
        )
    after_sha = hashlib.sha256(sanitized_bytes).hexdigest()
    if (
        opts["redline_mode"] == "accept_all"
        and raw_opts.get("redline_mode") is None
        and (stats["trackedDeletionsResolved"] > 0 or stats["trackedInsertionsResolved"] > 0)
    ):
        warnings.append(
            'Tracked revisions were resolved using default redline_mode="accept_all". Review legal/financial changes via dry_run or pass redline_mode="reject_all" or "keep" explicitly before external delivery.'
        )
    after_audit = audit_ooxml_bytes(sanitized_bytes) if opts["verify_after"] else None

    ops_applied = {k: v for k, v in stats.items() if (isinstance(v, bool) and v) or (isinstance(v, int) and not isinstance(v, bool) and v > 0)}
    changed = before_sha != after_sha and bool(parts_removed or parts_modified or ops_applied)

    return {
        "engine_version": SANITIZE_ENGINE_VERSION,
        "ok": True,
        "valid_document": True,
        "format": fmt,
        "preset": opts["preset"],
        "redline_mode": opts["redline_mode"],
        "dry_run": opts["dry_run"],
        "changed": changed,
        "bytes_before": len(raw),
        "bytes_after": len(sanitized_bytes),
        "bytes_delta": len(sanitized_bytes) - len(raw),
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "parts_removed_count": len(parts_removed),
        "parts_modified_count": len(parts_modified),
        "parts_removed": parts_removed,
        "parts_modified": parts_modified,
        "operations_applied": ops_applied,
        "warnings": warnings,
        "before_vs_after": {
            "before": _summarize_audit(before_audit),
            "after": _summarize_audit(after_audit),
            "remaining_findings": after_audit.get("findings") if after_audit else None,
            "verified_clean": bool(after_audit and after_audit.get("valid_ooxml_package") and after_audit.get("risk_level") == "clean"),
        },
        "sanitized_bytes": None if opts["dry_run"] else sanitized_bytes,
    }


def _read_bounded_no_follow(path_str: str) -> tuple[dict[str, Any], bytes]:
    abs_p = os.path.abspath(path_str)
    st_l = os.lstat(abs_p)
    if stat.S_ISLNK(st_l.st_mode):
        raise ValueError(f"Refusing symlink input path: {path_str}")
    if not stat.S_ISREG(st_l.st_mode):
        raise ValueError(f"Input is not a regular file: {path_str}")
    if st_l.st_size > MAX_OOXML_BYTES:
        raise ValueError(f"Input exceeds {MAX_OOXML_BYTES} byte limit.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(abs_p, flags)
    try:
        st_f = os.fstat(fd)
        if not stat.S_ISREG(st_f.st_mode) or st_f.st_size > MAX_OOXML_BYTES:
            raise ValueError(f"Input failed bounded regular-file check ({st_f.st_size} bytes).")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_OOXML_BYTES:
                raise ValueError(f"Input exceeds {MAX_OOXML_BYTES} byte limit.")
            chunks.append(chunk)
        return {"abs": abs_p, "dev": st_f.st_dev, "ino": st_f.st_ino}, b"".join(chunks)
    finally:
        os.close(fd)


def _write_atomic_safe(input_meta: dict[str, Any], out_path: str, payload: bytes, force: bool) -> str:
    if not out_path or not str(out_path).strip():
        raise ValueError("Refusing empty or whitespace --out path.")
    out_abs = os.path.abspath(out_path)
    in_real = os.path.realpath(input_meta["abs"])
    parent = os.path.dirname(out_abs)
    if not os.path.isdir(parent):
        raise ValueError(f"Output directory does not exist: {parent}")
    parent_real = os.path.realpath(parent)
    resolved_out = os.path.join(parent_real, os.path.basename(out_abs))
    if resolved_out == in_real:
        raise ValueError("Refusing in-place overwrite: --out must be a distinct path from the source document.")
    if os.path.lexists(resolved_out):
        st_out = os.lstat(resolved_out)
        if stat.S_ISLNK(st_out.st_mode):
            raise ValueError(f"Refusing symlink output target: {out_path}")
        if not stat.S_ISREG(st_out.st_mode):
            raise ValueError(f"Output path exists and is not a regular file: {out_path}")
        if st_out.st_dev == input_meta["dev"] and st_out.st_ino == input_meta["ino"]:
            raise ValueError("Refusing in-place overwrite (same inode / case-insensitive alias / hardlink as source document).")
        if os.path.realpath(resolved_out) == in_real:
            raise ValueError("Refusing in-place overwrite: --out resolves to the source document.")
        if not force:
            raise ValueError(f"Output file already exists (pass --force to replace distinct copy): {out_path}")
    tmp_path = os.path.join(parent_real, f".sophon-sanitize-{os.getpid()}-{secrets.token_hex(6)}.tmp")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        os.write(fd, payload)
        os.fsync(fd)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_path, resolved_out)
    return resolved_out


def main(argv: list[str] | None = None) -> int:
    from ._cli_meta import handle_standalone_version_flag
    _raw = list(sys.argv[1:] if argv is None else argv)
    _ver_rc = handle_standalone_version_flag(_raw, "sophon-ooxml-sanitize")
    if _ver_rc is not None:
        return _ver_rc
    parser = argparse.ArgumentParser(prog="sophon-ooxml-sanitize", add_help=False, allow_abbrev=False, description="Copy-only deterministic OOXML (.docx/.xlsx/.pptx) safe sanitizer.")
    parser.add_argument("input", help="Input .docx, .xlsx, or .pptx file")
    parser.add_argument("--out", help="Destination path for sanitized copy (required unless --dry-run)")
    parser.add_argument("--dry-run", action="store_true", help="Compute sanitization delta without writing output file")
    parser.add_argument("--preset", default="external_share", type=str.lower, choices=list(VALID_SANITIZE_PRESETS))
    parser.add_argument("--redline-mode", default=None, type=str.lower, choices=list(VALID_REDLINE_MODES))
    parser.add_argument("--if-match", dest="if_match_sha256", default=None)
    parser.add_argument("--keep-comments", action="store_true")
    parser.add_argument("--keep-hidden-layers", action="store_true")
    parser.add_argument("--keep-speaker-notes", action="store_true")
    parser.add_argument("--keep-metadata", action="store_true")
    parser.add_argument("--keep-embeddings", action="store_true")
    parser.add_argument("--strip-external-hyperlinks", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--fail-on-remaining", action="store_true")
    parser.add_argument("--json", action="store_true", help="Emit JSON output (default)")
    if _raw in (["-h"], ["--help"]):
        sys.stdout.write(parser.format_help())
        return 0
    for _tok in _raw:
        if _tok == "--":
            break
        if _tok in ("-h", "--help"):
            sys.stderr.write("sophon-ooxml-sanitize: -h/--help cannot be combined with targets or other options.\n")
            return 2
    try:
        args = parser.parse_args(_raw)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if not args.dry_run and (not args.out or not str(args.out).strip()):
        sys.stderr.write("Error: Missing --out <PATH> (or pass --dry-run).\n")
        return 2

    try:
        in_meta, raw = _read_bounded_no_follow(args.input)
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error_code": "IO_ERROR", "error": str(exc)}, indent=2) + "\n")
        return 2

    kwargs: dict[str, Any] = {
        "preset": args.preset,
        "dry_run": args.dry_run,
        "if_match_sha256": args.if_match_sha256,
    }
    if args.redline_mode is not None:
        kwargs["redline_mode"] = args.redline_mode
    if args.keep_comments:
        kwargs["strip_comments"] = False
    if args.keep_hidden_layers:
        kwargs["strip_hidden_layers"] = False
    if args.keep_speaker_notes:
        kwargs["strip_speaker_notes"] = False
    if args.keep_metadata:
        kwargs["strip_metadata"] = False
    if args.keep_embeddings:
        kwargs["strip_embeddings"] = False
    if args.strip_external_hyperlinks:
        kwargs["strip_external_hyperlinks"] = True

    res = sanitize_ooxml_bytes(raw, **kwargs)
    sanitized_bytes = res.pop("sanitized_bytes", None)
    if not res.get("ok"):
        sys.stdout.write(json.dumps(res, indent=2) + "\n")
        return 2

    if not args.dry_run and sanitized_bytes is not None:
        try:
            written = _write_atomic_safe(in_meta, args.out, sanitized_bytes, args.force)
            res["output_file"] = os.path.basename(written)
        except Exception as exc:
            sys.stdout.write(json.dumps({"ok": False, "error_code": "WRITE_ERROR", "error": str(exc)}, indent=2) + "\n")
            return 2

    res["input_file"] = os.path.basename(args.input)
    sys.stdout.write(json.dumps(res, indent=2) + "\n")
    if args.fail_on_remaining and res.get("before_vs_after") and not res["before_vs_after"].get("verified_clean"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
