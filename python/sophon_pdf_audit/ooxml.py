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


def _redact_single_target(raw: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]", "", str(raw or "")).strip()
    if not s:
        return "[redacted]"
    if s.startswith("\\\\") or s.startswith("//"):
        return "UNC://[redacted]"
    if re.match(r"^(?:https?|wss?|ftp|file):", s, re.I):
        norm = re.sub(r"^([A-Za-z][A-Za-z0-9+.-]{1,24}):/*", r"\1://", s.replace("\\", "/"))
    elif re.match(r"^[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,}", s, re.I):
        norm = re.sub(r"^([A-Za-z][A-Za-z0-9+.-]{1,24}):/+", r"\1://", s.replace("\\", "/"))
    else:
        norm = s
    if re.match(r"^file:", norm, re.I):
        return "file://[redacted]"
    if re.match(r"^data:", norm, re.I):
        return "data:[redacted]"
    try:
        u = urllib.parse.urlsplit(norm)
        scheme = (u.scheme or "").lower()
        host = u.hostname or ""
        if scheme and host:
            if not _SAFE_URI_SCHEME_RE.fullmatch(scheme):
                return "[redacted-target]"
            if ":" in host:
                bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
                try:
                    bare = ipaddress.ip_address(bare).compressed
                except ValueError:
                    return "[redacted-target]"
                fmt_host = f"[{bare}]"
            else:
                if not re.fullmatch(r"[A-Za-z0-9._-]+", host):
                    return "[redacted-target]"
                if len(host) > 253 or any(len(lbl) > 63 for lbl in host.split(".")):
                    return f"{scheme}://[redacted]"
                fmt_host = host
            default_ports = {"http": 80, "https": 443, "ftp": 21, "ws": 80, "wss": 443}
            port_num = u.port
            port = f":{port_num}" if (port_num is not None and default_ports.get(scheme) != port_num) else ""
            return f"{scheme}://{fmt_host}{port}"
        if scheme and _OPAQUE_SAFE_SCHEME_RE.fullmatch(scheme):
            return f"{scheme}:[redacted]"
    except Exception:
        pass
    return "[redacted-target]"


def redact_beacon_target(raw: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]", "", str(raw or "")).strip()
    m = re.match(r"^([A-Za-z0-9_.-]{1,64}):\s+(.+)$", s)
    if m and not _BEACON_SCHEME_LABEL_RE.match(m.group(1)):
        safe_label = re.sub(r"SOPHON_UNTRUSTED_DOCUMENT", "_FENCE_", m.group(1), flags=re.I)
        return f"{safe_label}: {_redact_single_target(m.group(2))}"
    arrow_idx = s.find(" -> ")
    if arrow_idx != -1:
        lhs = s[:arrow_idx].strip()
        if lhs and ":" not in lhs and not lhs.startswith("//") and not lhs.startswith("\\\\"):
            part = re.sub(r"SOPHON_UNTRUSTED_DOCUMENT", "_FENCE_", lhs[:120].replace("<", "(").replace(">", ")"), flags=re.I)
            target = s[arrow_idx + 4 :].strip()
            return f"{part} -> {_redact_single_target(target)}"
    return _redact_single_target(s)


_INVISIBLE_DISPLAY_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f]"
)


def strip_invisible_for_display(raw: Any) -> str:
    return _INVISIBLE_DISPLAY_RE.sub("", str(raw if raw is not None else ""))


def _defang_scheme_name(scheme: str) -> str:
    low = str(scheme or "").lower()
    if low == "https":
        return "hxxps"
    if low == "http":
        return "hxxp"
    if low == "ftp":
        return "fxp"
    if low == "file":
        return "fxle"
    if low == "ws":
        return "wxs"
    if low == "wss":
        return "wxss"
    swapped = re.sub(r"[aeiou]", "x", low)
    if swapped != low:
        return swapped
    return f"{low[0]}x{low[2:]}" if len(low) >= 2 else "x"


def defang_summary_tag_payload(raw: Any, max_len: int = 200) -> str:
    s = re.sub(r"\s+", " ", strip_invisible_for_display(raw)).strip()
    if not s:
        return ""
    s = s.replace("<|", "< |").replace("|>", "| >")
    s = re.sub(r"<<\s*(/?\s*SYS)\s*>>", r"< <\1> >", s, flags=re.I)
    s = re.sub(r"\[\s*(/?\s*INST)\s*\]", r"[ \1 ]", s, flags=re.I)
    s = re.sub(
        r"<\s*(/?)\s*(system|assistant|user|developer|tool_call|tool_response|function_call|untrusted_document_data|instructions?)",
        r"< \1\2",
        s,
        flags=re.I,
    )

    def _defang_url(m: re.Match[str]) -> str:
        u = m.group(0)
        scheme = m.group(1) or m.group(2)
        red = _redact_single_target(u)
        defanged = _defang_scheme_name(scheme)
        if re.match(r"^file://", red, re.I):
            return f"fxle://{red[7:]}"
        prefix_re = re.compile(rf"^{re.escape(scheme)}:(//)?", re.I)
        if prefix_re.match(red):
            return prefix_re.sub(lambda pm: f"{defanged}:{pm.group(1) or ''}", red, count=1)
        return red

    def _redact_posix(m: re.Match[str]) -> str:
        parts = [p for p in m.group(0).split("/") if p]
        base = parts[-1][:64] if parts else "redacted"
        return f"[local-path]/{base}"

    s = re.sub(
        r"(?<![A-Za-z0-9])(?:(https?|wss?|ftp|file):[\\/]+|([A-Za-z][A-Za-z0-9+.-]{1,24}):[\\/]{2,})[^\s\"'<>|)]+",
        _defang_url,
        s,
        flags=re.I,
    )
    s = re.sub(r"(?<![A-Za-z0-9:/\\])//[^\s\"'<>|)]+", "[redacted-url]", s)
    s = re.sub(
        r"(?<![A-Za-z0-9])(javascript|vbscript|data|blob):[^\s\"'<>|)]*",
        lambda m: f"{_defang_scheme_name(m.group(1))}:[redacted]",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"(?<![A-Za-z0-9:/\\])\\\\(?:[^\s\\/\"'<>|)]*@[^\s\"'<>|)]+|[^\s\\/\"'<>|)]+\\[^\s\"'<>|)]*)",
        "UNC://[redacted]",
        s,
    )
    s = re.sub(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:[^\\/\s\"'<>|)]+[\\/])+([^\\/\s\"'<>|)]+)", r"[local-path]/\1", s)
    s = re.sub(r"(?<![A-Za-z0-9._-])/(?:Users|home|root|private/var|var/folders|etc)/[^\s\"'<>|)]+", _redact_posix, s, flags=re.I)
    return s[:max_len]


def _redact_field_or_formula_snippet(raw: Any, max_len: int = 160) -> str:
    s = re.sub(r"\s+", " ", strip_invisible_for_display(raw)).strip()
    if not s:
        return ""
    s = re.sub(
        r"(?<![A-Za-z0-9])(?:(?:https?|wss?|ftp|file):[\\/]+|[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,})[^\s\"'<>|)]+",
        lambda m: _redact_single_target(m.group(0)),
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

    def _redact_posix(m: re.Match[str]) -> str:
        parts = [p for p in m.group(0).split("/") if p]
        base = parts[-1][:64] if parts else "redacted"
        return f"[local-path]/{base}"

    s = re.sub(r"(?<![A-Za-z0-9._-])/(?:Users|home|root|private/var|var/folders|etc)/[^\s\"'<>|)]+", _redact_posix, s, flags=re.I)
    return s[:max_len]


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
