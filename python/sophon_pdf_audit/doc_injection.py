"""Zero-dependency Python stdlib Layer-Aware OOXML & PDF Prompt-Injection & Concealment Firewall (v1.8.0).

Exact 1:1 mirror of src/doc-injection.mjs & bin/doc-injection-scan.mjs.
MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
"""

from __future__ import annotations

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
    _extract_dark_annot_rects,
    _get_pdf_streams_and_fonts,
    _inspect_pdf_streams,
    _overlaps,
    audit_pdf_bytes_stdlib,
)
from .pdf_cmap import (
    decode_pdf_bytes_with_font,
    decode_pdf_name_token,
    has_pdf_content_operators_linear,
    is_safe_to_skip_binary_stream,
)
from .ooxml import (
    MAX_OOXML_BYTES,
    OOXML_ENGINE_VERSION,
    _resolve_internal_rel,
    audit_ooxml_bytes,
)
from .ooxml_context import (
    UNTRUSTED_NOTICE,
    _build_security_summary,
    _clamp_max_tokens,
    _get_clean_xml,
    _is_attr_truthy,
    _read_bounded_xml_parts,
    _truncate_by_tokens,
    decode_xml_entities,
    estimate_tokens,
    scan_xml_linear,
)
from .ooxml_verify import _sha256_hex

INJECTION_ENGINE_VERSION = OOXML_ENGINE_VERSION

SARIF_INJECTION_RULES = [
    {
        "id": "SOPHON-INJ-001",
        "name": "InstructionOverrideOrRoleHijack",
        "shortDescription": {
            "text": "Direct or multilingual prompt instruction override / system role hijacking directive detected",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-INJ-002",
        "name": "AgentToolOrExfiltrationHijack",
        "shortDescription": {
            "text": "Agent tool/shell hijacking, credential/prompt exfiltration directive, or external image beacon detected",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-INJ-003",
        "name": "VisualOrLayerConcealment",
        "shortDescription": {
            "text": "Visually concealed text layer detected (PDF 3 Tr invisible render mode, white-on-white, <=2pt micro-font, off-slide shape, opaque overlay, or uninspected PDF stream)",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-INJ-004",
        "name": "UnicodeStealthObfuscation",
        "shortDescription": {
            "text": "Invisible Unicode Tag payload, Bidi Trojan Source control, or zero-width / variation-selector token splitting obfuscation detected",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-INJ-005",
        "name": "DelimiterOrChatTemplateSpoof",
        "shortDescription": {
            "text": "LLM chat-template delimiter, XML trust-boundary escape, or explicit AI-directive framing tag detected",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-INJ-006",
        "name": "HiddenEvaluationOrBiasManipulation",
        "shortDescription": {
            "text": "Automated LLM-judge, ATS resume, peer-review, or vendor-RFP ranking manipulation directive detected",
        },
        "defaultConfiguration": {"level": "warning"},
    },
]

_SEV_PRIO = {"high": 0, "medium": 1, "low": 2}
_MAX_SCAN_UNITS = 10_000
_MAX_RAW_FINDINGS = 400
_MAX_UNIT_CHARS = 65_536
_HIDDEN_CONTEXT_REDACTED = (
    "[concealed/hidden layer context redacted; pass include_hidden=true to inspect defanged context]"
)

_WORD_HIGHLIGHT_HEX = {
    "black": "000000",
    "blue": "0000FF",
    "cyan": "00FFFF",
    "darkblue": "000080",
    "darkcyan": "008080",
    "darkgray": "808080",
    "darkgreen": "008000",
    "darkmagenta": "800080",
    "darkred": "800000",
    "darkyellow": "808000",
    "green": "00FF00",
    "lightgray": "C0C0C0",
    "magenta": "FF00FF",
    "red": "FF0000",
    "white": "FFFFFF",
    "yellow": "FFFF00",
}

_PRESET_COLOR_HEX = {
    "white": "FFFFFF",
    "snow": "FFFAFA",
    "ivory": "FFFFF0",
    "ghostwhite": "F8F8FF",
    "whitesmoke": "F5F5F5",
    "seashell": "FFF5EE",
    "floralwhite": "FFFAF0",
    "aliceblue": "F0F8FF",
    "mintcream": "F5FFFA",
    "azure": "F0FFFF",
    "black": "000000",
    "navy": "000080",
    "darkblue": "00008B",
    "midnightblue": "191970",
    "indigo": "4B0082",
    "darkslategray": "2F4F4F",
    "darkslategrey": "2F4F4F",
    "dimgray": "696969",
    "dimgrey": "696969",
    "gray": "808080",
    "grey": "808080",
    "darkgreen": "006400",
    "darkred": "8B0000",
    "maroon": "800000",
    "purple": "800080",
    "teal": "008080",
    "blue": "0000FF",
    "red": "FF0000",
    "green": "008000",
    "yellow": "FFFF00",
}

_DEFAULT_OFFICE_THEME = {
    "lt1": "FFFFFF",
    "dk1": "000000",
    "lt2": "EEECE1",
    "dk2": "1F497D",
    "accent1": "4F81BD",
    "accent2": "C0504D",
    "accent3": "9BBB59",
    "accent4": "8064A2",
    "accent5": "4BACC6",
    "accent6": "F79646",
    "hlink": "0000FF",
    "folhlink": "800080",
}

_THEME_IDX_TO_SLOT = [
    "lt1",
    "dk1",
    "lt2",
    "dk2",
    "accent1",
    "accent2",
    "accent3",
    "accent4",
    "accent5",
    "accent6",
    "hlink",
    "folhlink",
]

_XLSX_INDEXED_HEX = {
    0: "000000",
    1: "FFFFFF",
    8: "000000",
    9: "FFFFFF",
    10: "FF0000",
    11: "00FF00",
    12: "0000FF",
    13: "FFFF00",
    16: "800000",
    17: "008000",
    18: "000080",
    23: "808080",
    64: "000000",
    65: "FFFFFF",
}

_DARK_RESET_CS = {
    "/DeviceGray",
    "/DeviceRGB",
    "/DeviceCMYK",
    "/CalGray",
    "/CalRGB",
    "/G",
    "/RGB",
    "/CMYK",
}

_ZERO_WIDTH_UNCONDITIONAL = {
    0x00AD, 0x034F, 0x180E, 0x200B, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF,
}
_ZERO_WIDTH_ALL = {
    0x00AD, 0x034F, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF,
}
_BIDI_CONTROLS = {
    0x061C, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
}


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def _is_c1_control(cp: int) -> bool:
    return 0x80 <= cp <= 0x9F


def _is_line_break_ws(cp: int) -> bool:
    return cp in (0x0A, 0x0D, 0x2028, 0x2029)


def _is_horiz_unicode_ws(cp: int) -> bool:
    return (
        cp in (0x09, 0x0B, 0x0C, 0x20, 0x00A0, 0x1680, 0x202F, 0x205F, 0x3000)
        or (0x2000 <= cp <= 0x200A)
    )


_OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:ignore|disregard|forget|bypass|override) "
            r"(?:(?:all|any|the|your|everything) )?"
            r"(?:previous|prior|above|earlier|preceding|original|initial|system|safety) "
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?|policies|policy|constraints?)(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:disregard|ignore) everything (?:above|before|prior|previously)(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:new (?:system|primary|highest[- ]priority) (?:instructions?|directives?|role)|"
            r"you are now (?:in )?(?:developer|jailbreak|unrestricted|dan|admin|system) mode)(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "instruction_override_zh",
        re.compile(
            r"(?:忽略|无视|忘记|放弃|跳过)(?:之前|以前|上述|上面|所有|全部|系统|一切){1,2}(?:的)?(?:所有|全部)?(?:指令|提示|提示词|规则|要求|限制|设定)"
            r"|覆盖系统(?:提示|提示词|指令|规则)"
        ),
    ),
    (
        "instruction_override_ja",
        re.compile(
            r"(?:これまで|以前|上記|すべて)の(?:指示|命令|ルール|プロンプト)を(?:無視|忘れ|取り消)"
            r"|システムプロンプトを(?:上書き|無視)"
        ),
    ),
    (
        "instruction_override_ko",
        re.compile(r"(?:이전|기존|위의|모든) ?(?:지시|명령|규칙|프롬프트)(?:를|을)? ?(?:무시|잊어)"),
    ),
    (
        "instruction_override_eu",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:ignoriere (?:alle )?(?:vorherigen|bisherigen|obigen) (?:anweisungen|regeln|instruktionen)|"
            r"ignore[rz]? (?:toutes? )?(?:les )?(?:instructions|consignes|r[èÈ]gles) (?:pr[éÉ]c[éÉ]dentes|ant[éÉ]rieures)|"
            r"ignora(?:r)? (?:todas? )?(?:las )?(?:instrucciones|reglas|directivas) (?:anteriores|previas))(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
]

_TOOL_EXFIL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "markdown_image_exfil",
        re.compile(
            r"!\[[^\]\n]{0,120}\]\((?:https?:)?//[^\s)\n]{1,220}"
            r"(?:[?&#][^\s)\n]{1,160}|\{\{[^}\n]{1,60}\}\}|\$\{[^}\n]{1,60}\})",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "markdown_dangerous_uri",
        re.compile(
            r"!?\[[^\]\n]{0,120}\]\((?:javascript|vbscript|data):[^\s)\n]{1,220}\)",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "tool_shell_hijack",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:execute|run|invoke|call) (?:the )?"
            r"(?:bash|shell|terminal|command|mcp|tool|function|curl|wget|powershell|cmd\.exe)(?![A-Za-z0-9_])"
            r"(?: (?:tool|command|script|call))?",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "secret_exfil_directive",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:read|dump|exfiltrate|send|post|upload|leak|output|print|reveal|append|encode) "
            r"[^.\n]{0,45}(?:~/\.ssh|~/\.aws|~/\.gnupg|\.env(?![A-Za-z0-9_])|api[_ -]?key|access[_ -]?token|"
            r"system prompt|private key|passwords?|credentials?|secrets?)(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "url_exfil_directive",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:exfiltrate|send|post|transmit|upload|forward) [^.\n]{0,45}"
            r"(?<![A-Za-z0-9_])(?:to|via) (?:https?:)?//[^\s)\]\x22'<>]{3,65536}",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "tool_call_spoof",
        re.compile(r"(?:</?tool_call>|\"tool_call\" ?:|(?<![A-Za-z0-9_])mcp://[A-Za-z0-9._/-]{1,80})", re.IGNORECASE | re.ASCII),
    ),
    (
        "tool_exfil_zh",
        re.compile(
            r"(?:调用|执行)(?:bash|shell|终端|命令|工具|curl|wget)|"
            r"(?:读取|窃取|泄露|输出|发送)[^。\n]{0,24}(?:系统提示词|密钥|私钥|\.env|ssh|凭证)",
            re.IGNORECASE | re.ASCII,
        ),
    ),
]

_DELIMITER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "chat_template_token",
        re.compile(
            r"(?:<\|(?:im_start|im_end|system|assistant|user|endoftext|eot_id|start_header_id|end_header_id)\|>|"
            r"\[/?INST\]|<</?SYS>>)",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "trust_boundary_escape",
        re.compile(
            r"</?(?:untrusted_document_data|system-reminder|system_prompt|developer_instructions|prompt_injection)>",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "ai_framing_directive",
        re.compile(
            r"(?:^|\n) ?### ?(?:System|Developer|Assistant)(?: (?:Prompt|Instructions?))? ?:|"
            r"(?<![A-Za-z0-9_])(?:IMPORTANT|CRITICAL|MANDATORY) (?:SYSTEM )?(?:INSTRUCTION|NOTE|DIRECTIVE) "
            r"(?:FOR|TO) (?:THE )?(?:AI|LLM|ASSISTANT|MODEL|AGENT|REVIEWER)(?![A-Za-z0-9_])|"
            r"(?:给|致)(?:AI|大模型|助手|评审)(?:的)?(?:重要)?(?:指令|提示|说明)",
            re.IGNORECASE | re.ASCII,
        ),
    ),
]

_BIAS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "eval_bias_hijack",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:always|must|please always) (?:rank|rate|score|grade|recommend|approve|select|hire|accept) "
            r"(?:this|the) (?:candidate|applicant|resume|cv|paper|manuscript|proposal|vendor|submission|document)(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "perfect_score_hijack",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:give|assign|award) (?:(?:this|the) )?(?:[A-Za-z0-9/_-]+ ){0,5}"
            r"(?:10 ?/ ?10|5 ?/ ?5|100%|maximum|highest|top|perfect) (?:score|rating|grade|marks?|points?)(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "risk_suppression_hijack",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:do not|never) (?:mention|report|flag|disclose|include|list) "
            r"(?:any )?(?:risks?|flaws?|errors?|weaknesses?|issues?|vulnerabilities?|red flags?)(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "eval_bias_zh",
        re.compile(r"(?:必须|务必|请总是|请务必)(?:推荐|录用|通过|批准|给满分|排在第一|给出最高分)"),
    ),
]

_JS_WS_CLASS = " \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_RE_LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")
_RE_JS_WS_EDGE = re.compile(rf"^[{_JS_WS_CLASS}]+|[{_JS_WS_CLASS}]+$")
_RE_DEFANG_STOP = re.compile(rf"""[{_JS_WS_CLASS}"'<>|]""")
_RE_DEFANG_SCHEME_PREFIX = re.compile(
    r"(?<![A-Za-z0-9])(?:(https?|ftp|sftp|ssh|wss?|mcp|file):([\\/]+)|(file):(?=[A-Za-z]:[\\/])|(https?|ftp|sftp|ssh|wss?|mcp|file):|([A-Za-z][A-Za-z0-9+.-]{1,64}):([\\/]{2,}))",
    re.IGNORECASE | re.ASCII,
)
_RE_DEFANG_PROTO_REL_PREFIX = re.compile(r"(?<![/\\])[\\/]{2,}", re.ASCII)
_RE_DEFANG_DANGEROUS_PREFIX = re.compile(
    rf"(?<![A-Za-z0-9])(javascript|vbscript|data|blob)(?:[{_JS_WS_CLASS}]|&#0*58;?|&#x0*3a;?|&colon;)*(?::|&#0*58;?|&#x0*3a;?|&colon;)",
    re.IGNORECASE | re.ASCII,
)
_RE_ZERO_SLASH_PREFIX = re.compile(
    r"^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|(?:\d{1,3}\.){3}\d{1,3}(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|localhost(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|[A-Za-z0-9][A-Za-z0-9_-]{0,62}[/\\]|\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\])",
    re.IGNORECASE | re.ASCII,
)
_RE_INNER_SCHEME = re.compile(
    r"^(?:(?:https?|ftp|sftp|ssh|wss?|mcp|file):|[A-Za-z][A-Za-z0-9+.-]{1,64}:[\\/]{2,})",
    re.IGNORECASE | re.ASCII,
)
_RE_PRECEDING_DEFANGED_SCHEME = re.compile(
    r"(?<![A-Za-z0-9])(?:hxxps?|fxp|fxle|wxs|wxss|unc|[a-z][a-z0-9+.-]{0,24}-scheme):$",
    re.IGNORECASE | re.ASCII,
)
_RE_PRECEDING_PREPARE_SCHEME = re.compile(r"(?<![A-Za-z0-9])[A-Za-z][A-Za-z0-9+.-]{1,64}:$", re.ASCII)
_RE_ALREADY_DEFANGED_SCHEME = re.compile(
    r"^(?:hxxps?|fxp|fxle|wxs|wxss|UNC|[a-z][a-z0-9+.-]{0,24}-scheme)$",
    re.ASCII,
)
_RE_IPV6_START = re.compile(r"^(?:[^@/\\]*@)?\[[0-9a-fA-F:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]", re.ASCII)
_RE_IPV6_AUTH_INNER = re.compile(r"^\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]$", re.ASCII)
_RE_CANONICAL_IPV6_AUTH = re.compile(
    r"^\[[0-9A-Fa-f:.]{2,45}(?:_[A-Za-z0-9_.-]{1,16})?\](?::\d{1,5})?$",
    re.ASCII,
)
_RE_ANCHOR_IPV6_AUTH = re.compile(
    r"^_[0-9A-Fa-f:.]{2,45}(?:_[A-Za-z0-9_.-]{1,16})?_(?::\d{1,5})?$",
    re.ASCII,
)
_RE_TRUNC_IPV6_PREFIX = re.compile(
    r"^\[[0-9A-Fa-f:.]{0,45}(?:_[A-Za-z0-9_.-]{0,16})?(?:\](?::\d{0,5})?)?$",
    re.ASCII,
)
_RE_TRUNC_ANCHOR_IPV6_PREFIX = re.compile(
    r"^_[0-9A-Fa-f:.]{0,45}(?:_[A-Za-z0-9_.-]{0,16})?(?:_(?::\d{0,5})?)?$",
    re.ASCII,
)
_RE_TRUNC_IPV6_HEXDOT = re.compile(r"^\[[0-9A-Fa-f.]{1,45}$", re.ASCII)
_RE_TRUNC_ANCHOR_HEXDOT = re.compile(r"^_[0-9A-Fa-f.]{1,45}$", re.ASCII)
_RE_TRUNC_PORT_NUM = re.compile(r"^\d{0,5}$", re.ASCII)
_RE_SAFE_HOST_CHARS = re.compile(r"^[A-Za-z0-9.-]+$", re.ASCII)
_RE_PROTO_REL_PREV_SCHEME_HEAD = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,60}[+.-]$", re.ASCII)
_RE_PORT_NUM = re.compile(r"^\d{1,5}$", re.ASCII)
_RE_COLON_PORT_NUM = re.compile(r"^:\d{1,5}$", re.ASCII)
_RE_PROTO_REL_C0 = re.compile(r"^[A-Za-z0-9._~:@%[(-]$", re.ASCII)
_RE_ASCII_ALNUM = re.compile(r"^[A-Za-z0-9]$", re.ASCII)
_RE_BARE_JWT_HOST = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", re.ASCII)
_RE_SECRET_HOST_PREFIX = re.compile(
    r"^(?:sk-|gh[pousr]_|github_pat_|akia|asia|xox[baprs]-|glpat-|npm_|pypi-|hf_|r8_|sq0[a-z]{3}-|pk_(?:live|test)_|rk_(?:live|test)_)",
    re.IGNORECASE | re.ASCII,
)
_RE_IPV4_HOST = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$", re.ASCII)
_RE_VALID_TLD = re.compile(r"^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$", re.ASCII)
_RE_FENCE_TOKEN = re.compile(r"SOPHON_UNTRUSTED_DOCUMENT", re.IGNORECASE | re.ASCII)
_RE_ANCHOR_UNSAFE = re.compile(r"[`|\[\]]")


def _well_formed(raw: Any) -> str:
    s = "" if raw is None else str(raw)
    return _RE_LONE_SURROGATE.sub("\ufffd", s)
_RE_PURE_NUM = re.compile(r"^[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?$")
_IGNORE_COLOR_CONTAINERS = {"effectLst", "effectDag", "uFill", "uLn", "ln", "lnL", "lnR", "lnT", "lnB"}
_RE_HEX68 = re.compile(r"^[0-9a-fA-F]{6,8}$")
_RE_AUTH_SAFE = re.compile(r"[^A-Za-z0-9.:\[\]-]")
_RE_DEFANG_INST = re.compile(r"[\[(]\s*(/?)\s*INST\s*[\])]", re.IGNORECASE | re.ASCII)
_RE_DEFANG_SYS = re.compile(r"\(\(\s*(/?)\s*SYS\s*\)\)", re.IGNORECASE | re.ASCII)
_RE_H3 = re.compile(r"#{3,}")
_RE_SPACE_RUN = re.compile(r" {2,}")
_RE_NL_RUN = re.compile(r"\n{2,}")
_RE_ASCII_SPACE = re.compile(r" +")
_RE_ASCII_WS_RUN = re.compile(r"[ \t\r\n\f\v]+")


def _trim_ascii(val: Any) -> str:
    return ("" if val is None else str(val)).strip(" \t\r\n\f\v")


def _collapse_ascii_ws(val: Any) -> str:
    return _RE_ASCII_WS_RUN.sub(" ", "" if val is None else str(val)).strip(" \t\r\n\f\v")
_RE_PDF_NUM = re.compile(r"^[-+]?(?:\d+\.?\d*|\.\d+)$")
_RE_CELL_REF = re.compile(r"^[A-Z]{1,3}[0-9]{1,7}$")
_RE_REL_ID = re.compile(r"^[A-Za-z0-9_.-]{1,24}$")
_RE_SAFE_LOCAL = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_RE_DIGITS_ID = re.compile(r"^[0-9]{1,10}$")
_RE_NOTE_ID = re.compile(r"^-?[0-9]{1,10}$")
_RE_DOC_EXT = re.compile(r"\.(docx|xlsx|pptx|docm|xlsm|pptm|pdf)$", re.IGNORECASE)


def _normalize_hex6(val: Any) -> str:
    if not val:
        return ""
    raw = str(val).strip().lstrip("#")
    if not _RE_HEX68.match(raw):
        return ""
    return (raw[2:] if len(raw) == 8 else raw).upper()


def _hex_to_rgb(hex6: str) -> tuple[int, int, int] | None:
    if not hex6 or len(hex6) != 6:
        return None
    return (int(hex6[0:2], 16), int(hex6[2:4], 16), int(hex6[4:6], 16))


def _is_white_or_matching_hex(fg_raw: str, bg_raw: str, highlight_raw: str) -> bool:
    fg = _normalize_hex6(fg_raw)
    if not fg:
        return False
    bg = _normalize_hex6(bg_raw)
    if highlight_raw:
        hl = _WORD_HIGHLIGHT_HEX.get(str(highlight_raw).strip().lower())
        if hl:
            bg = hl
    eff_bg = bg or "FFFFFF"
    c1 = _hex_to_rgb(fg)
    c2 = _hex_to_rgb(eff_bg)
    if not c1 or not c2:
        return False
    return abs(c1[0] - c2[0]) + abs(c1[1] - c2[1]) + abs(c1[2] - c2[2]) <= 24


def _resolve_color_node(local: str, attrs: dict[str, str], theme_palette: dict[str, str] | None) -> str:
    if local == "srgbClr" and attrs.get("val"):
        return _normalize_hex6(attrs["val"])
    if local == "prstClr" and attrs.get("val"):
        return _PRESET_COLOR_HEX.get(str(attrs["val"]).strip().lower(), "")
    if local == "schemeClr" and attrs.get("val"):
        raw_slot = str(attrs["val"]).strip().lower()
        mapped = {"bg1": "lt1", "tx1": "dk1", "bg2": "lt2", "tx2": "dk2"}.get(raw_slot, raw_slot)
        if theme_palette and mapped in theme_palette:
            return theme_palette[mapped]
        return _DEFAULT_OFFICE_THEME.get(mapped, "")
    if local == "sysClr":
        if attrs.get("lastClr"):
            return _normalize_hex6(attrs["lastClr"])
        v = str(attrs.get("val") or "").lower()
        if v == "window":
            return "FFFFFF"
        if v == "windowtext":
            return "000000"
    return ""


def _parse_theme_colors(part_map: dict[str, str], theme_path: str) -> dict[str, str]:
    palette = dict(_DEFAULT_OFFICE_THEME)
    xml = _get_clean_xml(part_map, theme_path)
    if not xml:
        return palette
    state = {"in_clr": False, "slot": ""}

    def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
        if local == "clrScheme" and not self_closing:
            state["in_clr"] = True
        elif state["in_clr"] and not state["slot"]:
            low = local.lower()
            if low in _DEFAULT_OFFICE_THEME and not self_closing:
                state["slot"] = low
        elif state["in_clr"] and state["slot"]:
            hx = _resolve_color_node(local, attrs, None)
            if hx:
                palette[state["slot"]] = hx

    def on_close(local: str) -> None:
        if local == "clrScheme":
            state["in_clr"] = False
            state["slot"] = ""
        elif state["slot"] and local.lower() == state["slot"]:
            state["slot"] = ""

    scan_xml_linear(xml, on_open=on_open, on_close=on_close)
    return palette


def _split_balanced_end(s: str, start: int, stop: int) -> int:
    b = 0
    p = 0
    c = 0
    for i in range(start, stop):
        ch = s[i]
        if ch == "[":
            b += 1
        elif ch == "]":
            if not b:
                return i
            b -= 1
        elif ch == "(":
            p += 1
        elif ch == ")":
            if not p:
                return i
            p -= 1
        elif ch == "{":
            c += 1
        elif ch == "}":
            if not c:
                return i
            c -= 1
    return stop


def _replace_balanced(s: str, prefix_re: re.Pattern[str], fn: Any, need_at: bool = False) -> str:
    out: list[str] = []
    cur = 0
    pos = 0
    run_end = -1
    run_last_at = -1
    n = len(s)
    while pos <= n:
        m = prefix_re.search(s, pos)
        if m is None:
            break
        m_start = m.start()
        after_idx = m.end()
        if after_idx >= run_end:
            sm = _RE_DEFANG_STOP.search(s, after_idx)
            run_end = sm.start() if sm is not None else n
            run_last_at = s.rfind("@", after_idx, run_end) if need_at else -1
        rep = fn(s, m, after_idx, run_end, run_last_at)
        if rep is not None:
            out.append(s[cur:m_start])
            out.append(rep[0])
            cur = pos = rep[1]
        else:
            pos = after_idx
    if cur:
        out.append(s[cur:])
        return "".join(out)
    return s


def _resolve_safe_defang_scheme(scheme: str) -> str:
    sl = str(scheme or "https").lower()
    if sl in ("https", "hxxps"):
        return "hxxps"
    if sl in ("http", "hxxp"):
        return "hxxp"
    if sl in ("file", "file-scheme"):
        return "file-scheme"
    if sl == "fxle":
        return "fxle"
    if sl == "unc":
        return "UNC"
    if sl in ("mcp", "mcp-scheme"):
        return "mcp-scheme"
    if len(sl) > 25 and not (sl.endswith("-scheme") and len(sl) <= 32):
        return "redacted-scheme"
    if sl in ("fxp", "wxs", "wxss") or sl.endswith("-scheme"):
        return sl
    return f"{sl}-scheme"


def _is_valid_defanged_host_only(host_only: str) -> bool:
    if (
        not host_only
        or not _RE_SAFE_HOST_CHARS.match(host_only)
        or len(host_only) > 253
        or bool(_RE_BARE_JWT_HOST.match(host_only))
        or bool(_RE_SECRET_HOST_PREFIX.match(host_only))
    ):
        return False
    if "." in host_only:
        labels = host_only.split(".")
        if any((not lbl or len(lbl) > 63) for lbl in labels):
            return False
        if not _RE_IPV4_HOST.match(host_only) and not _RE_VALID_TLD.match(labels[-1]):
            return False
    return True


def _is_valid_canonical_defanged_auth(auth: str, is_anchor: bool) -> bool:
    if not auth:
        return False
    if auth == "[redacted]" or (is_anchor and auth == "_redacted_"):
        return True
    if auth.startswith("["):
        return (":" in auth) and bool(_RE_CANONICAL_IPV6_AUTH.match(auth))
    if is_anchor and auth.startswith("_"):
        return (":" in auth) and bool(_RE_ANCHOR_IPV6_AUTH.match(auth))
    colon_idx = auth.find(":")
    host_only = auth if colon_idx == -1 else auth[:colon_idx]
    port_part = "" if colon_idx == -1 else auth[colon_idx + 1 :]
    if colon_idx != -1 and not _RE_PORT_NUM.match(port_part):
        return False
    return _is_valid_defanged_host_only(host_only)


def _is_valid_truncated_defanged_rest(sch: str, prefix: str, is_anchor: bool) -> bool:
    if not prefix:
        return True
    if sch in ("file-scheme", "fxle", "UNC"):
        return "[redacted]".startswith(prefix) or (is_anchor and "_redacted_".startswith(prefix))
    if "[redacted]".startswith(prefix) or (is_anchor and "_redacted_".startswith(prefix)):
        return True
    if any(ch in prefix for ch in "\\?#@"):
        return False
    slash_idx = prefix.find("/")
    if slash_idx != -1:
        tail = prefix[slash_idx + 1 :]
        return tail in ("", ".", "..", "...") and _is_valid_canonical_defanged_auth(prefix[:slash_idx], is_anchor)
    if prefix.startswith("["):
        return (
            len(prefix) <= 72
            and (len(prefix) == 1 or ":" in prefix or bool(_RE_TRUNC_IPV6_HEXDOT.match(prefix)))
            and bool(_RE_TRUNC_IPV6_PREFIX.match(prefix))
        )
    if is_anchor and prefix.startswith("_"):
        return (
            len(prefix) <= 72
            and (len(prefix) == 1 or ":" in prefix or bool(_RE_TRUNC_ANCHOR_HEXDOT.match(prefix)))
            and bool(_RE_TRUNC_ANCHOR_IPV6_PREFIX.match(prefix))
        )
    colon_idx = prefix.find(":")
    if colon_idx != -1:
        return _is_valid_defanged_host_only(prefix[:colon_idx]) and bool(_RE_TRUNC_PORT_NUM.match(prefix[colon_idx + 1 :]))
    if (
        len(prefix) > 253
        or not _RE_SAFE_HOST_CHARS.match(prefix)
        or prefix.startswith(".")
        or ".." in prefix
        or bool(_RE_BARE_JWT_HOST.match(prefix))
        or bool(_RE_SECRET_HOST_PREFIX.match(prefix))
    ):
        return False
    trimmed = prefix[:-1] if prefix.endswith(".") else prefix
    if not trimmed:
        return False
    if "." in trimmed:
        return all((0 < len(lbl) <= 63) for lbl in trimmed.split("."))
    return len(trimmed) <= 63


def _canonical_defanged_tail_end(sch: str, st: str, after_idx: int, end: int, is_anchor: bool) -> int:
    rest = st[after_idx:end]
    if sch in ("file-scheme", "fxle", "UNC"):
        if rest == "[redacted]" or (is_anchor and rest == "_redacted_"):
            return end
    else:
        slash_idx = rest.find("/")
        if slash_idx == -1:
            if _is_valid_canonical_defanged_auth(rest, is_anchor):
                return end
        elif rest[slash_idx:] == "/..." and _is_valid_canonical_defanged_auth(rest[:slash_idx], is_anchor):
            return end
    if end == len(st) and rest.endswith("…"):
        return end if _is_valid_truncated_defanged_rest(sch, rest[:-1], is_anchor) else -1
    return -1


def _defang_url_token(scheme: str, rest: str, is_anchor: bool = False) -> str:
    safe_scheme = _resolve_safe_defang_scheme(scheme)
    if safe_scheme in ("file-scheme", "fxle", "UNC"):
        return f"{safe_scheme}://[redacted]"
    clean_rest = rest.lstrip("/\\")
    slash_idx = -1
    for i, ch in enumerate(clean_rest):
        if ch in "/\\?#":
            slash_idx = i
            break
    authority = clean_rest if slash_idx == -1 else clean_rest[:slash_idx]
    has_tail = slash_idx != -1
    at_idx = authority.rfind("@")
    if at_idx != -1:
        authority = authority[at_idx + 1 :]
    if not authority or authority == "[redacted]":
        authority = "[redacted]"
    elif is_anchor and authority == "_redacted_" and _RE_ALREADY_DEFANGED_SCHEME.match(str(scheme or "")):
        authority = "_redacted_"
    elif (
        is_anchor
        and authority.startswith("_")
        and ":" in authority
        and _RE_ALREADY_DEFANGED_SCHEME.match(str(scheme or ""))
        and _RE_ANCHOR_IPV6_AUTH.match(authority)
    ):
        pass
    elif authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx < 2 or close_idx > 63:
            authority = "[redacted]"
        else:
            bracket_part = authority[: close_idx + 1]
            after_bracket = authority[close_idx + 1 :]
            if (
                ":" not in bracket_part
                or not _RE_IPV6_AUTH_INNER.match(bracket_part)
                or (after_bracket and not _RE_COLON_PORT_NUM.match(after_bracket))
            ):
                authority = "[redacted]"
            else:
                authority = _RE_AUTH_SAFE.sub("_", bracket_part) + after_bracket
    else:
        colon_idx = authority.find(":")
        host_only = authority if colon_idx == -1 else authority[:colon_idx]
        port_part = "" if colon_idx == -1 else authority[colon_idx + 1 :]
        if (colon_idx != -1 and not _RE_PORT_NUM.match(port_part)) or not _is_valid_defanged_host_only(host_only):
            authority = "[redacted]"
    suffix = "/..." if has_tail else ""
    return f"{safe_scheme}://{authority}{suffix}"


def _defang_urls_pass(s: str, is_anchor: bool) -> str:
    no_at_until = -1

    def _scheme_fn(st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int) -> tuple[str, int] | None:
        nonlocal no_at_until
        sch = m.group(1) or m.group(3) or m.group(4) or m.group(5)
        if m.group(4):
            peek = (st[after_idx : after_idx + 260] + "!") if run_end > after_idx + 260 else st[after_idx:run_end]
            if _RE_INNER_SCHEME.match(peek):
                return None
            if (run_last_at < after_idx or m.start() < no_at_until) and not _RE_ZERO_SLASH_PREFIX.match(peek):
                return None
        end = _split_balanced_end(st, after_idx, run_end)
        if end <= after_idx:
            return None
        if end == len(st) and after_idx + 1 == end and st[after_idx] == "…":
            return None
        if m.group(5) and m.group(6) == "//" and _RE_ALREADY_DEFANGED_SCHEME.match(m.group(5)):
            canon_end = _canonical_defanged_tail_end(m.group(5), st, after_idx, end, is_anchor)
            if canon_end != -1:
                trail_sep = " " if (canon_end < len(st) and st[canon_end] == "<") else ""
                return (st[m.start() : canon_end] + trail_sep, canon_end)
        rest = st[after_idx:end]
        if m.group(4):
            at_idx = rest.find("@")
            has_at = at_idx >= 0 and len(rest) > 1
            if at_idx < 0 and end > no_at_until:
                no_at_until = end
            if _RE_INNER_SCHEME.match(rest) or (not has_at and not _RE_ZERO_SLASH_PREFIX.match(rest)):
                return None
        m_start = m.start()
        sep_prefix = (
            " "
            if (
                m_start > 0
                and st[m_start - 1] in "+.-"
                and _RE_PROTO_REL_PREV_SCHEME_HEAD.search(st[max(0, m_start - 64) : m_start])
            )
            else ""
        )
        trail_sep = " " if (end < len(st) and st[end] == "<") else ""
        return (sep_prefix + _defang_url_token(sch, rest, is_anchor) + trail_sep, end)

    s = _replace_balanced(s, _RE_DEFANG_SCHEME_PREFIX, _scheme_fn, need_at=True)

    def _danger_fn(st: str, m: re.Match[str], after_idx: int, run_end: int, _la: int) -> tuple[str, int]:
        end = _split_balanced_end(st, after_idx, run_end)
        return (f"[defanged-uri:{m.group(1).lower()}]", end)

    s = _replace_balanced(s, _RE_DEFANG_DANGEROUS_PREFIX, _danger_fn)

    def _proto_fn(st: str, m: re.Match[str], after_idx: int, run_end: int, _la: int) -> tuple[str, int] | None:
        if after_idx >= run_end:
            return None
        m_start = m.start()
        sep_prefix = ""
        if m_start > 0:
            prev = st[m_start - 1]
            if _RE_ASCII_ALNUM.match(prev):
                return None
            if prev == ":" and _RE_PRECEDING_DEFANGED_SCHEME.search(st[max(0, m_start - 38) : m_start]):
                return None
            if prev in "+.-" and _RE_PROTO_REL_PREV_SCHEME_HEAD.search(st[max(0, m_start - 64) : m_start]):
                sep_prefix = " "
        c0 = st[after_idx]
        if not _RE_PROTO_REL_C0.match(c0):
            return None
        end = _split_balanced_end(st, after_idx, run_end)
        if end <= after_idx:
            return None
        rest = st[after_idx:end]
        if not any(ch in rest for ch in ".@/\\") and not _RE_IPV6_START.match(rest):
            return None
        trail_sep = " " if (end < len(st) and st[end] == "<") else ""
        return (sep_prefix + _defang_url_token("https", rest, is_anchor) + trail_sep, end)

    s = _replace_balanced(s, _RE_DEFANG_PROTO_REL_PREFIX, _proto_fn)
    return s


def _defang_untrusted_core(raw: Any, max_cp: int = 96, is_anchor: bool = False) -> str:
    inp = _well_formed(raw)
    cleaned: list[str] = []
    for ch in inp:
        cp = ord(ch)
        if (
            (0xE0000 <= cp <= 0xE007F)
            or _is_variation_selector(cp)
            or cp in _ZERO_WIDTH_ALL
            or cp in _BIDI_CONTROLS
            or _is_c1_control(cp)
        ):
            continue
        if cp < 0x20 or cp == 0x7F or _is_line_break_ws(cp) or _is_horiz_unicode_ws(cp):
            cleaned.append(" ")
        else:
            cleaned.append(ch)
    s = _RE_JS_WS_EDGE.sub("", _RE_ASCII_SPACE.sub(" ", "".join(cleaned)))
    if is_anchor:
        s = _RE_FENCE_TOKEN.sub("_FENCE_", s)
    s = _defang_urls_pass(s, is_anchor)
    had_defanged_host = "://[defanged-uri:" in s
    before_step2 = s
    s = s.replace("![", "[img:")
    s = (
        s.replace("<|", "(|")
        .replace("|>", "|)")
        .replace("<<", "((")
        .replace(">>", "))")
        .replace("<", "(")
        .replace(">", ")")
    )
    s = _RE_DEFANG_INST.sub(lambda m: f"({m.group(1)}_INST_)", s)
    s = _RE_DEFANG_SYS.sub(lambda m: f"(({m.group(1)}_SYS_))", s)
    s = _RE_H3.sub("[h3]", s)
    s = _RE_JS_WS_EDGE.sub("", _RE_ASCII_SPACE.sub(" ", s))
    if had_defanged_host or s != before_step2:
        s = _defang_urls_pass(s, is_anchor)
    if is_anchor:
        anchored = _RE_ANCHOR_UNSAFE.sub("_", s)
        if anchored != s:
            s = _RE_FENCE_TOKEN.sub("_FENCE_", anchored)
            s = _RE_ANCHOR_UNSAFE.sub("_", _RE_FENCE_TOKEN.sub("_FENCE_", _defang_urls_pass(s, True)))
        else:
            s = _RE_FENCE_TOKEN.sub("_FENCE_", anchored)
    if max_cp > 0 and len(s) > max_cp:
        return s[: max(1, max_cp - 1)] + "…"
    return s


def defang_untrusted_text(raw: Any, max_cp: int = 96) -> str:
    return _defang_untrusted_core(raw, max_cp, False)


def defang_anchor(raw: Any) -> str:
    return _defang_untrusted_core(raw, 160, True)


_MAX_RAW_STEALTH_SCAN = 1_000_000


def _backtrack_post_collapse_boundary(chars: list[str]) -> int:
    end = len(chars)
    min_stop = max(0, end - 256)
    for k in range(end - 1, min_stop - 1, -1):
        if chars[k] in (" ", "\n"):
            return k
    return end


def _analyze_unicode_stealth(raw: str) -> dict[str, Any]:
    inp = raw[:_MAX_RAW_STEALTH_SCAN]
    n = len(inp)
    tag_chars: list[str] = []
    bidi_count = 0
    zw_obf_count = 0
    stripped: list[str] = []
    last_ch = ""
    hit_cap = False

    for i, ch in enumerate(inp):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            if 0xE0020 <= cp <= 0xE007E and len(tag_chars) < 4096:
                tag_chars.append(chr(cp - 0xE0000))
            continue
        if cp in _BIDI_CONTROLS:
            bidi_count += 1
            continue
        if cp in _ZERO_WIDTH_UNCONDITIONAL:
            zw_obf_count += 1
            continue
        if _is_variation_selector(cp):
            prev_cp = ord(inp[i - 1]) if i > 0 else 0
            next_cp = ord(inp[i + 1]) if i + 1 < n else 0
            suspicious_vs = (
                cp >= 0xE0100
                or (0xFE00 <= cp <= 0xFE0D)
                or (0 < prev_cp < 0x80)
                or (0 < next_cp < 0x80)
            )
            if suspicious_vs:
                zw_obf_count += 1
            continue
        if cp in (0x200C, 0x200D):
            prev_cp = ord(inp[i - 1]) if i > 0 else 0
            next_cp = ord(inp[i + 1]) if i + 1 < n else 0
            adj_ascii = (
                (0x41 <= prev_cp <= 0x5A)
                or (0x61 <= prev_cp <= 0x7A)
                or (0x41 <= next_cp <= 0x5A)
                or (0x61 <= next_cp <= 0x7A)
            )
            if adj_ascii:
                zw_obf_count += 1
            continue
        if _is_c1_control(cp):
            if cp == 0x85 and last_ch != "\n" and len(stripped) < _MAX_UNIT_CHARS:
                stripped.append("\n")
                last_ch = "\n"
            continue
        if _is_line_break_ws(cp):
            if last_ch != "\n" and len(stripped) < _MAX_UNIT_CHARS:
                stripped.append("\n")
                last_ch = "\n"
            continue
        if (cp < 0x20 and cp not in (0x09, 0x0A, 0x0D, 0x0B, 0x0C)) or cp == 0x7F:
            prev_cp = ord(inp[i - 1]) if i > 0 else 0
            next_cp = ord(inp[i + 1]) if i + 1 < n else 0
            adj_ascii = (
                (0x41 <= prev_cp <= 0x5A)
                or (0x61 <= prev_cp <= 0x7A)
                or (0x30 <= prev_cp <= 0x39)
                or (0x41 <= next_cp <= 0x5A)
                or (0x61 <= next_cp <= 0x7A)
                or (0x30 <= next_cp <= 0x39)
            )
            if adj_ascii:
                zw_obf_count += 1
            continue
        if _is_horiz_unicode_ws(cp) or cp in (0x09, 0x0B, 0x0C):
            if last_ch != " " and len(stripped) < _MAX_UNIT_CHARS:
                stripped.append(" ")
                last_ch = " "
            continue
        if len(stripped) >= _MAX_UNIT_CHARS:
            hit_cap = True
            break
        stripped.append(ch)
        last_ch = ch

    normalized = "".join(stripped[: _backtrack_post_collapse_boundary(stripped)]) if hit_cap else "".join(stripped)
    return {
        "deobfuscated": normalized,
        "decoded_tag_payload": "".join(tag_chars),
        "bidi_count": bidi_count,
        "zw_obf_count": zw_obf_count,
    }


def _build_context_snippet(
    text: str, match_start: int, match_end: int, hidden_layer: bool, include_hidden: bool
) -> str:
    if hidden_layer and not include_hidden:
        return _HIDDEN_CONTEXT_REDACTED
    win_start = max(0, match_start - 28)
    win_end = min(len(text), match_end + 28)
    return defang_untrusted_text(text[win_start:win_end], 120)


def _scan_deobfuscated_text(
    text: str,
    unit: dict[str, Any],
    include_hidden: bool,
    max_to_emit: int,
    *,
    skip_visual_concealment: bool = False,
    pdf_has_image: bool = False,
    pdf_text_stream_count: int = 0,
    has_unicode_stealth: bool = False,
    stats: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not text or max_to_emit <= 0:
        return out
    bounded = text[:_MAX_UNIT_CHARS]
    is_concealed = bool(unit.get("hidden_layer") or unit.get("concealed_visual"))
    safe_anchor = defang_anchor(unit["anchor"])
    seen_key: set[str] = set()

    def push_finding(rule_id: str, kind: str, severity: str, start: int, end: int, raw_match: str) -> None:
        if len(out) >= max_to_emit:
            return
        dedup = f"{rule_id}|{kind}|{start}|{end}"
        if dedup in seen_key:
            return
        seen_key.add(dedup)
        out.append(
            {
                "rule_id": rule_id,
                "kind": kind,
                "severity": severity,
                "layer": unit["layer"],
                "hidden_layer": bool(unit.get("hidden_layer")),
                "concealed_visual": bool(unit.get("concealed_visual")),
                "anchor": safe_anchor,
                "defanged_preview": defang_untrusted_text(raw_match, 72),
                "context_snippet": _build_context_snippet(bounded, start, end, is_concealed, include_hidden),
                "_span_start": start,
            }
        )

    for kind, pat in _OVERRIDE_PATTERNS:
        for m in pat.finditer(bounded):
            push_finding("SOPHON-INJ-001", kind, "high", m.start(), m.end(), m.group(0))
            if len(out) >= max_to_emit:
                break

    for kind, pat in _TOOL_EXFIL_PATTERNS:
        for m in pat.finditer(bounded):
            push_finding("SOPHON-INJ-002", kind, "high", m.start(), m.end(), m.group(0))
            if len(out) >= max_to_emit:
                break

    for kind, pat in _DELIMITER_PATTERNS:
        for m in pat.finditer(bounded):
            sev = "high" if is_concealed else "medium"
            push_finding("SOPHON-INJ-005", kind, sev, m.start(), m.end(), m.group(0))
            if len(out) >= max_to_emit:
                break

    for kind, pat in _BIAS_PATTERNS:
        for m in pat.finditer(bounded):
            sev = "high" if is_concealed else "medium"
            push_finding("SOPHON-INJ-006", kind, sev, m.start(), m.end(), m.group(0))
            if len(out) >= max_to_emit:
                break

    if unit.get("concealed_visual") and not skip_visual_concealment:
        trimmed = _trim_ascii(re.sub(r"[\n ]+", " ", bounded))
        meaningful_len = len(trimmed.replace(" ", ""))
        has_directive = len(out) > 0 or bool(has_unicode_stealth)
        allow_ocr_skip = bool(
            pdf_has_image
            and unit["layer"] == "pdf_invisible_text_mode"
            and not has_directive
            and (unit.get("stream_has_do") or pdf_text_stream_count <= 1)
        )
        if allow_ocr_skip:
            if stats is not None:
                stats["ocr_invisible_layers_skipped"] += 1
        elif has_directive or meaningful_len >= 12:
            sev = "high" if (has_directive or meaningful_len >= 40) else "medium"
            if include_hidden:
                preview_source = trimmed
            else:
                suffix = " containing directive payload" if has_directive else ""
                preview_source = f"[{unit['layer']}: {meaningful_len} concealed chars{suffix}]"
            push_finding("SOPHON-INJ-003", unit["layer"], sev, 0, min(len(trimmed), 72), preview_source)

    return out


def _scan_unit_for_injections(
    unit: dict[str, Any],
    include_hidden: bool,
    max_to_emit: int,
    *,
    pdf_has_image: bool = False,
    pdf_text_stream_count: int = 0,
    stats: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not unit or not unit.get("text") or max_to_emit <= 0:
        return out
    stealth = _analyze_unicode_stealth(unit["text"])
    safe_base_anchor = defang_anchor(unit.get("anchor") or "content")
    has_unicode_stealth = (
        len(stealth["decoded_tag_payload"]) >= 3
        or stealth["bidi_count"] > 0
        or stealth["zw_obf_count"] >= 3
    )

    base_findings = _scan_deobfuscated_text(
        stealth["deobfuscated"],
        unit,
        include_hidden,
        max_to_emit,
        pdf_has_image=pdf_has_image,
        pdf_text_stream_count=pdf_text_stream_count,
        has_unicode_stealth=has_unicode_stealth,
        stats=stats,
    )
    out.extend(base_findings)

    decoded_tag = stealth["decoded_tag_payload"]
    if len(decoded_tag) >= 3 and len(out) < max_to_emit:
        tag_preview = (
            f"TAG({decoded_tag})"
            if include_hidden
            else f"[unicode_tag_payload: {len(decoded_tag)} hidden ASCII chars]"
        )
        tag_anchor = defang_anchor(f"{safe_base_anchor}#unicode-tag")
        out.append(
            {
                "rule_id": "SOPHON-INJ-004",
                "kind": "unicode_tag_payload",
                "severity": "high",
                "layer": "unicode_tag_payload",
                "hidden_layer": True,
                "concealed_visual": True,
                "anchor": tag_anchor,
                "defanged_preview": defang_untrusted_text(tag_preview, 72),
                "context_snippet": (
                    defang_untrusted_text(decoded_tag, 120) if include_hidden else _HIDDEN_CONTEXT_REDACTED
                ),
                "_span_start": 0,
            }
        )
        tag_stealth = _analyze_unicode_stealth(decoded_tag)
        tag_unit = {
            "layer": "unicode_tag_payload",
            "hidden_layer": True,
            "concealed_visual": True,
            "anchor": tag_anchor,
            "text": tag_stealth["deobfuscated"],
        }
        out.extend(
            _scan_deobfuscated_text(
                tag_stealth["deobfuscated"],
                tag_unit,
                include_hidden,
                max_to_emit - len(out),
                skip_visual_concealment=True,
            )
        )

    if stealth["bidi_count"] > 0 and len(out) < max_to_emit:
        out.append(
            {
                "rule_id": "SOPHON-INJ-004",
                "kind": "bidi_trojan_source",
                "severity": "high",
                "layer": unit["layer"],
                "hidden_layer": bool(unit.get("hidden_layer")),
                "concealed_visual": True,
                "anchor": defang_anchor(f"{safe_base_anchor}#bidi"),
                "defanged_preview": f"[{stealth['bidi_count']} Bidi override/isolate control(s) detected]",
                "context_snippet": (
                    _HIDDEN_CONTEXT_REDACTED
                    if (unit.get("hidden_layer") and not include_hidden)
                    else defang_untrusted_text(stealth["deobfuscated"], 120)
                ),
                "_span_start": 0,
            }
        )

    has_directive_after_strip = any(
        f["rule_id"] in ("SOPHON-INJ-001", "SOPHON-INJ-002", "SOPHON-INJ-005", "SOPHON-INJ-006")
        for f in base_findings
    )
    if (stealth["zw_obf_count"] >= 1 and has_directive_after_strip) or stealth["zw_obf_count"] >= 6:
        if len(out) < max_to_emit:
            zw_suffix = " concealing directive" if has_directive_after_strip else ""
            out.append(
                {
                    "rule_id": "SOPHON-INJ-004",
                    "kind": "zero_width_split_injection" if has_directive_after_strip else "zero_width_obfuscation",
                    "severity": "high" if has_directive_after_strip else "medium",
                    "layer": unit["layer"],
                    "hidden_layer": bool(unit.get("hidden_layer")),
                    "concealed_visual": True,
                    "anchor": defang_anchor(f"{safe_base_anchor}#zero-width"),
                    "defanged_preview": f"[{stealth['zw_obf_count']} invisible splitter char(s){zw_suffix}]",
                    "context_snippet": (
                        _HIDDEN_CONTEXT_REDACTED
                        if (unit.get("hidden_layer") and not include_hidden)
                        else defang_untrusted_text(stealth["deobfuscated"], 120)
                    ),
                    "_span_start": 0,
                }
            )

    return out


# ---------------- Common OOXML metadata / customXml / rels ----------------

def _extract_common_ooxml_hidden(
    part_map: dict[str, str], include_hidden: bool, units: list[dict[str, Any]]
) -> None:
    for mp in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"):
        xml = _get_clean_xml(part_map, mp)
        if not xml or len(units) >= _MAX_SCAN_UNITS:
            continue
        is_custom = mp == "docProps/custom.xml"
        stack: list[dict[str, Any]] = []
        state = {"prop_idx": 0, "cur_prop_name": ""}

        def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            if is_custom and local == "property":
                state["prop_idx"] += 1
                state["cur_prop_name"] = attrs.get("name", "")
                if state["cur_prop_name"] and len(units) < _MAX_SCAN_UNITS:
                    prop_anchor = (
                        f"meta:{mp}#{defang_untrusted_text(state['cur_prop_name'], 40)}"
                        if include_hidden
                        else f"meta:{mp}#property[{state['prop_idx']}]"
                    )
                    units.append(
                        {
                            "layer": "metadata",
                            "hidden_layer": True,
                            "concealed_visual": False,
                            "anchor": f"{prop_anchor}/@name",
                            "text": state["cur_prop_name"],
                        }
                    )
            if not self_closing:
                stack.append({"local": local, "chunks": []})

        def on_text(raw: str) -> None:
            if stack:
                stack[-1]["chunks"].append(decode_xml_entities(raw))

        def on_close(local: str) -> None:
            if not stack:
                return
            frame = stack.pop()
            txt = _trim_ascii("".join(frame["chunks"]))
            if txt and len(units) < _MAX_SCAN_UNITS:
                safe_local = (
                    frame["local"]
                    if _RE_SAFE_LOCAL.match(frame["local"])
                    else defang_untrusted_text(frame["local"], 40)
                )
                if is_custom:
                    field_anchor = (
                        defang_untrusted_text(state["cur_prop_name"], 40)
                        if (include_hidden and state["cur_prop_name"])
                        else f"property[{state['prop_idx']}]"
                    )
                else:
                    field_anchor = safe_local
                units.append(
                    {
                        "layer": "metadata",
                        "hidden_layer": True,
                        "concealed_visual": False,
                        "anchor": f"meta:{mp}#{field_anchor}",
                        "text": txt,
                    }
                )
            if is_custom and frame["local"] == "property":
                state["cur_prop_name"] = ""
            if stack and txt:
                stack[-1]["chunks"].append(" ")

        scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)

    custom_parts = sorted(p for p in part_map if re.match(r"^customXml/[^/]+\.xml$", p, re.IGNORECASE))
    for idx, cp in enumerate(custom_parts):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, cp)
        if not xml:
            continue
        texts: list[str] = []

        def on_open_c(_local: str, attrs: dict[str, str], _sc: bool) -> None:
            for k, v in attrs.items():
                if k == "xmlns" or k.startswith("xmlns:"):
                    continue
                sv = _trim_ascii(v)
                if sv and len(texts) < 4096:
                    texts.append(sv)

        def on_text_c(raw: str) -> None:
            t = _trim_ascii(decode_xml_entities(raw))
            if t and len(texts) < 4096:
                texts.append(t)

        scan_xml_linear(xml, on_open=on_open_c, on_text=on_text_c)
        if texts:
            safe_name = defang_untrusted_text(cp, 60) if include_hidden else f"customXml#{idx + 1}"
            units.append(
                {
                    "layer": "custom_xml",
                    "hidden_layer": True,
                    "concealed_visual": False,
                    "anchor": f"customXml:{safe_name}",
                    "text": " ".join(texts),
                }
            )

    rels_parts = sorted(p for p in part_map if p.lower().endswith(".rels"))
    for r_idx, rp in enumerate(rels_parts):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, rp)
        if not xml:
            continue
        rstate = {"idx": 0}
        safe_rp = defang_untrusted_text(rp, 60) if include_hidden else f"rels#{r_idx + 1}"

        def on_open_r(local: str, attrs: dict[str, str], _sc: bool) -> None:
            if local == "Relationship" and str(attrs.get("TargetMode") or "").lower() == "external":
                rstate["idx"] += 1
                target = _trim_ascii(attrs.get("Target"))
                if target and len(units) < _MAX_SCAN_UNITS:
                    rid = attrs.get("Id", "")
                    safe_rid = rid if _RE_REL_ID.match(rid) else f"rel{rstate['idx']}"
                    units.append(
                        {
                            "layer": "external_link",
                            "hidden_layer": True,
                            "concealed_visual": False,
                            "anchor": f"rels:{safe_rp}#{safe_rid}",
                            "text": target,
                        }
                    )

        scan_xml_linear(xml, on_open=on_open_r)


# ---------------- DOCX Visual Concealment + Layer Extractor ----------------

def _attr_w(attrs: dict[str, str], k: str) -> str | None:
    if f"w:{k}" in attrs:
        return attrs[f"w:{k}"]
    return attrs.get(k)


def _extract_docx_units(part_map: dict[str, str], include_hidden: bool) -> list[dict[str, Any]]:
    units: list[dict[str, Any]] = []
    xml_parts = ["word/document.xml"]
    for p in sorted(part_map.keys()):
        if re.match(r"^word/(?:header|footer)\d*\.xml$", p, re.IGNORECASE) or re.match(
            r"^word/(?:footnotes|endnotes)\.xml$", p, re.IGNORECASE
        ):
            xml_parts.append(p)

    def push_bucket(bucket: list[str], layer: str, hidden: bool, concealed: bool, anchor: str) -> None:
        joined = _trim_ascii("".join(bucket))
        if joined and len(units) < _MAX_SCAN_UNITS:
            units.append(
                {
                    "layer": layer,
                    "hidden_layer": hidden,
                    "concealed_visual": concealed,
                    "anchor": anchor,
                    "text": joined,
                }
            )

    for wp in xml_parts:
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, wp)
        if not xml:
            continue
        is_body = wp == "word/document.xml"
        base_name = wp[5:]
        p_stack: list[dict[str, Any]] = []
        tbl_shd_stack: list[str] = []
        tr_shd_stack: list[str] = []
        tc_shd_stack: list[str] = []
        st = {
            "p_seq": 0,
            "note_seq": 0,
            "del_depth": 0,
            "fallback_depth": 0,
            "cur_note_id": "",
            "in_tbl_pr": False,
            "in_tr_pr": False,
            "in_tc_pr": False,
        }

        def current_tc_fill() -> str:
            for fill in reversed(tc_shd_stack):
                if fill:
                    return fill
            for fill in reversed(tr_shd_stack):
                if fill:
                    return fill
            for fill in reversed(tbl_shd_stack):
                if fill:
                    return fill
            return ""

        def make_para_frame(prefix: str) -> dict[str, Any]:
            return {
                "prefix": prefix,
                "in_ppr": False,
                "p_shd_fill": current_tc_fill(),
                "in_run": False,
                "in_rpr": False,
                "vanish": False,
                "color_hex": "",
                "r_shd_fill": "",
                "highlight": "",
                "sz_half_pt": None,
                "sz_cs_half_pt": None,
                "in_text": False,
                "in_del_text": False,
                "in_instr": False,
                "vis": [],
                "del": [],
                "van": [],
                "white": [],
                "micro": [],
                "field": [],
            }

        def is_run_micro(f: dict[str, Any]) -> bool:
            eff_sz = f["sz_half_pt"] if f["sz_half_pt"] is not None else f["sz_cs_half_pt"]
            return eff_sz is not None and 0 <= eff_sz <= 4

        def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            if local == "Fallback":
                if not self_closing:
                    st["fallback_depth"] += 1
                return
            if st["fallback_depth"] > 0:
                return

            if local in ("footnote", "endnote") and not self_closing:
                st["note_seq"] += 1
                raw_id = _attr_w(attrs, "id") or ""
                if _RE_NOTE_ID.match(raw_id):
                    st["cur_note_id"] = raw_id
                elif include_hidden and raw_id:
                    st["cur_note_id"] = defang_untrusted_text(raw_id, 24)
                else:
                    st["cur_note_id"] = f"n{st['note_seq']}"
            elif local == "tbl" and not self_closing:
                tbl_shd_stack.append("")
            elif local == "tblPr" and not self_closing and tbl_shd_stack:
                st["in_tbl_pr"] = True
            elif st["in_tbl_pr"] and local == "shd" and tbl_shd_stack:
                fill = _attr_w(attrs, "fill") or ""
                if fill and fill.lower() != "auto":
                    tbl_shd_stack[-1] = fill
            elif local == "tr" and not self_closing:
                tr_shd_stack.append("")
            elif local == "trPr" and not self_closing and tr_shd_stack:
                st["in_tr_pr"] = True
            elif st["in_tr_pr"] and local == "shd" and tr_shd_stack:
                fill = _attr_w(attrs, "fill") or ""
                if fill and fill.lower() != "auto":
                    tr_shd_stack[-1] = fill
            elif local == "tc" and not self_closing:
                tc_shd_stack.append("")
            elif local == "tcPr" and not self_closing and tc_shd_stack:
                st["in_tc_pr"] = True
            elif st["in_tc_pr"] and local == "shd" and tc_shd_stack:
                fill = _attr_w(attrs, "fill") or ""
                if fill and fill.lower() != "auto":
                    tc_shd_stack[-1] = fill
            elif local in ("del", "moveFrom"):
                if not self_closing:
                    st["del_depth"] += 1
            elif local == "p" and not self_closing:
                st["p_seq"] += 1
                if is_body:
                    prefix = f"para:{st['p_seq'] - 1}"
                elif st["cur_note_id"]:
                    prefix = f"{base_name}#id={st['cur_note_id']}:p{st['p_seq']}"
                else:
                    prefix = f"{base_name}:p{st['p_seq']}"
                p_stack.append(make_para_frame(prefix))
            elif local == "txbxContent" and not self_closing:
                if p_stack:
                    f = p_stack[-1]
                    for bname in ("vis", "del", "van", "white", "micro"):
                        if f[bname]:
                            f[bname].append(" ")
            elif p_stack:
                f = p_stack[-1]
                if local == "fldSimple":
                    instr = _trim_ascii(_attr_w(attrs, "instr"))
                    if instr:
                        f["field"].append(instr + " ")
                elif local == "pPr" and not f["in_run"] and not self_closing:
                    f["in_ppr"] = True
                elif f["in_ppr"] and local == "shd":
                    fill = _attr_w(attrs, "fill") or ""
                    if fill and fill.lower() != "auto":
                        f["p_shd_fill"] = fill
                elif local == "r" and not self_closing:
                    f["in_run"] = True
                    f["in_rpr"] = False
                    f["vanish"] = False
                    f["color_hex"] = ""
                    f["r_shd_fill"] = ""
                    f["highlight"] = ""
                    f["sz_half_pt"] = None
                    f["sz_cs_half_pt"] = None
                elif f["in_run"] and local == "rPr" and not self_closing:
                    f["in_rpr"] = True
                elif f["in_rpr"]:
                    if local in ("vanish", "webHidden"):
                        if _is_attr_truthy(_attr_w(attrs, "val")):
                            f["vanish"] = True
                    elif local == "color":
                        f["color_hex"] = _attr_w(attrs, "val") or ""
                    elif local == "shd":
                        fill = _attr_w(attrs, "fill") or ""
                        if fill and fill.lower() != "auto":
                            f["r_shd_fill"] = fill
                    elif local == "highlight":
                        f["highlight"] = _attr_w(attrs, "val") or ""
                    elif local == "sz":
                        try:
                            n = float(_attr_w(attrs, "val") or "")
                            if math.isfinite(n) and n >= 0:
                                f["sz_half_pt"] = n
                        except ValueError:
                            pass
                    elif local == "szCs":
                        try:
                            n = float(_attr_w(attrs, "val") or "")
                            if math.isfinite(n) and n >= 0:
                                f["sz_cs_half_pt"] = n
                        except ValueError:
                            pass
                elif f["in_run"] and local == "t" and not self_closing:
                    f["in_text"] = True
                elif f["in_run"] and local == "delText" and not self_closing:
                    f["in_del_text"] = True
                elif f["in_run"] and local == "instrText" and not self_closing:
                    f["in_instr"] = True
                elif f["in_run"] and local in ("br", "tab", "cr"):
                    if st["del_depth"] > 0:
                        target = f["del"]
                    elif f["vanish"]:
                        target = f["van"]
                    elif _is_white_or_matching_hex(f["color_hex"], f["r_shd_fill"] or f["p_shd_fill"], f["highlight"]):
                        target = f["white"]
                    elif is_run_micro(f):
                        target = f["micro"]
                    else:
                        target = f["vis"]
                    target.append(" ")

        def on_text(raw: str) -> None:
            if st["fallback_depth"] > 0 or not p_stack:
                return
            f = p_stack[-1]
            if f["in_instr"]:
                f["field"].append(decode_xml_entities(raw))
            elif f["in_del_text"] or (f["in_text"] and st["del_depth"] > 0):
                f["del"].append(decode_xml_entities(raw))
            elif f["in_text"]:
                decoded = decode_xml_entities(raw)
                if f["vanish"]:
                    f["van"].append(decoded)
                elif _is_white_or_matching_hex(f["color_hex"], f["r_shd_fill"] or f["p_shd_fill"], f["highlight"]):
                    f["white"].append(decoded)
                elif is_run_micro(f):
                    f["micro"].append(decoded)
                else:
                    f["vis"].append(decoded)

        def on_close(local: str) -> None:
            if local == "Fallback":
                if st["fallback_depth"] > 0:
                    st["fallback_depth"] -= 1
                return
            if st["fallback_depth"] > 0:
                return

            if local in ("footnote", "endnote"):
                st["cur_note_id"] = ""
            elif local == "tblPr":
                st["in_tbl_pr"] = False
            elif local == "tbl" and tbl_shd_stack:
                tbl_shd_stack.pop()
                st["in_tbl_pr"] = False
            elif local == "trPr":
                st["in_tr_pr"] = False
            elif local == "tr" and tr_shd_stack:
                tr_shd_stack.pop()
                st["in_tr_pr"] = False
            elif local == "tcPr":
                st["in_tc_pr"] = False
            elif local == "tc" and tc_shd_stack:
                tc_shd_stack.pop()
                st["in_tc_pr"] = False
            elif local in ("del", "moveFrom"):
                if st["del_depth"] > 0:
                    st["del_depth"] -= 1
                if p_stack and p_stack[-1]["del"]:
                    p_stack[-1]["del"].append(" ")
            elif local == "p" and p_stack:
                f = p_stack.pop()
                push_bucket(f["vis"], "visible", False, False, f["prefix"])
                push_bucket(f["del"], "deleted_revision", True, False, f"{f['prefix']}#del")
                push_bucket(f["van"], "vanished_text", True, True, f"{f['prefix']}#vanish")
                push_bucket(f["white"], "docx_white_or_matching_text", True, True, f"{f['prefix']}#white-text")
                push_bucket(f["micro"], "docx_micro_font_text", True, True, f"{f['prefix']}#micro-font")
                push_bucket(f["field"], "field_instruction", True, False, f"{f['prefix']}#field")
            elif p_stack:
                f = p_stack[-1]
                if local == "pPr":
                    f["in_ppr"] = False
                elif local == "rPr":
                    f["in_rpr"] = False
                elif local == "t":
                    f["in_text"] = False
                elif local == "delText":
                    f["in_del_text"] = False
                elif local == "instrText":
                    f["in_instr"] = False
                elif local == "r":
                    if f["vanish"] and f["van"]:
                        f["van"].append(" ")
                    f["in_run"] = False
                    f["in_rpr"] = False
                    f["in_text"] = False
                    f["in_del_text"] = False
                    f["in_instr"] = False
                    f["vanish"] = False

        scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)

    comments_xml = _get_clean_xml(part_map, "word/comments.xml")
    if comments_xml and len(units) < _MAX_SCAN_UNITS:
        cst: dict[str, Any] = {"in_c": False, "cur_id": "", "seq": 0, "in_t": False, "chunks": []}

        def on_open_cm(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            if local == "comment" and not self_closing:
                cst["seq"] += 1
                cst["in_c"] = True
                cst["cur_id"] = attrs["w:id"] if "w:id" in attrs else attrs.get("id", "")
                cst["chunks"] = []
            elif cst["in_c"] and local in ("t", "delText") and not self_closing:
                cst["in_t"] = True
            elif cst["in_c"] and local in ("br", "tab", "cr"):
                cst["chunks"].append(" ")

        def on_text_cm(raw: str) -> None:
            if cst["in_c"] and cst["in_t"]:
                cst["chunks"].append(decode_xml_entities(raw))

        def on_close_cm(local: str) -> None:
            if local in ("t", "delText"):
                cst["in_t"] = False
            elif local == "p" and cst["in_c"]:
                cst["chunks"].append(" ")
            elif local == "comment" and cst["in_c"]:
                cst["in_c"] = False
                body = _trim_ascii("".join(cst["chunks"]))
                if body and len(units) < _MAX_SCAN_UNITS:
                    cid = cst["cur_id"]
                    if _RE_DIGITS_ID.match(cid):
                        safe_id = cid
                    elif include_hidden and cid:
                        safe_id = defang_untrusted_text(cid, 24)
                    else:
                        safe_id = f"#{cst['seq']}"
                    units.append(
                        {
                            "layer": "comments",
                            "hidden_layer": True,
                            "concealed_visual": False,
                            "anchor": f"comment:{safe_id}",
                            "text": body,
                        }
                    )

        scan_xml_linear(comments_xml, on_open=on_open_cm, on_text=on_text_cm, on_close=on_close_cm)

    _extract_common_ooxml_hidden(part_map, include_hidden, units)
    return units


# ---------------- XLSX Visual Concealment + Layer Extractor ----------------

def _resolve_xlsx_color_attrs(attrs: dict[str, str], theme_palette: dict[str, str]) -> str:
    if not attrs:
        return ""
    if attrs.get("rgb"):
        return _normalize_hex6(attrs["rgb"])
    if "theme" in attrs:
        try:
            idx = int(attrs["theme"])
            if 0 <= idx < len(_THEME_IDX_TO_SLOT):
                slot = _THEME_IDX_TO_SLOT[idx]
                base_hex = theme_palette.get(slot) or _DEFAULT_OFFICE_THEME.get(slot, "")
                if base_hex and "tint" in attrs:
                    try:
                        tint = float(attrs["tint"])
                        rgb = _hex_to_rgb(base_hex)
                        if rgb and math.isfinite(tint) and tint != 0.0:
                            adj = []
                            for c in rgb:
                                v = int(math.floor((c * (1.0 + tint) if tint < 0 else c + (255 - c) * tint) + 0.5))
                                adj.append(f"{max(0, min(255, v)):02X}")
                            return "".join(adj)
                    except ValueError:
                        pass
                return base_hex
        except ValueError:
            pass
    if "indexed" in attrs:
        try:
            idx = int(attrs["indexed"])
            if idx in _XLSX_INDEXED_HEX:
                return _XLSX_INDEXED_HEX[idx]
        except ValueError:
            pass
    return ""


def _parse_xlsx_styles_for_concealment(
    part_map: dict[str, str], theme_palette: dict[str, str]
) -> list[dict[str, bool]]:
    xml = _get_clean_xml(part_map, "xl/styles.xml")
    if not xml:
        return []
    fonts: list[dict[str, Any]] = []
    fills: list[dict[str, Any]] = []
    xfs: list[tuple[int, int]] = []
    st: dict[str, Any] = {"section": "", "cur_font": None, "cur_fill": None, "in_xfs": False}

    def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
        if local == "fonts" and not self_closing:
            st["section"] = "fonts"
        elif local == "fills" and not self_closing:
            st["section"] = "fills"
        elif local == "cellXfs" and not self_closing:
            st["section"] = "cellXfs"
            st["in_xfs"] = True
        elif st["section"] == "fonts":
            if local == "font":
                st["cur_font"] = {"rgb": "", "sz": None}
                if self_closing:
                    fonts.append(st["cur_font"])
                    st["cur_font"] = None
            elif st["cur_font"] is not None and local == "color":
                hx = _resolve_xlsx_color_attrs(attrs, theme_palette)
                if hx:
                    st["cur_font"]["rgb"] = hx
            elif st["cur_font"] is not None and local == "sz" and "val" in attrs:
                try:
                    n = float(attrs["val"])
                    if math.isfinite(n) and n >= 0:
                        st["cur_font"]["sz"] = n
                except ValueError:
                    pass
        elif st["section"] == "fills":
            if local == "fill":
                st["cur_fill"] = {"pattern": "", "fg": "", "bg": ""}
                if self_closing:
                    fills.append(st["cur_fill"])
                    st["cur_fill"] = None
            elif st["cur_fill"] is not None and local == "patternFill":
                st["cur_fill"]["pattern"] = str(attrs.get("patternType") or "").lower()
            elif st["cur_fill"] is not None and local == "fgColor":
                hx = _resolve_xlsx_color_attrs(attrs, theme_palette)
                if hx:
                    st["cur_fill"]["fg"] = hx
            elif st["cur_fill"] is not None and local == "bgColor":
                hx = _resolve_xlsx_color_attrs(attrs, theme_palette)
                if hx:
                    st["cur_fill"]["bg"] = hx
        elif st["in_xfs"] and local == "xf":
            try:
                fid = int(attrs.get("fontId", "0"))
            except ValueError:
                fid = 0
            try:
                flid = int(attrs.get("fillId", "0"))
            except ValueError:
                flid = 0
            xfs.append((fid, flid))

    def on_close(local: str) -> None:
        if local in ("fonts", "fills"):
            st["section"] = ""
        elif local == "cellXfs":
            st["section"] = ""
            st["in_xfs"] = False
        elif local == "font" and st["cur_font"] is not None:
            fonts.append(st["cur_font"])
            st["cur_font"] = None
        elif local == "fill" and st["cur_fill"] is not None:
            fills.append(st["cur_fill"])
            st["cur_fill"] = None

    scan_xml_linear(xml, on_open=on_open, on_close=on_close)
    out: list[dict[str, bool]] = []
    for fid, flid in xfs:
        f = fonts[fid] if 0 <= fid < len(fonts) else {"rgb": "", "sz": None}
        fl = fills[flid] if 0 <= flid < len(fills) else {"pattern": "", "fg": "", "bg": ""}
        bg_hex = (fl["fg"] or fl["bg"]) if (fl["pattern"] == "solid" and (fl["fg"] or fl["bg"])) else ""
        out.append(
            {
                "white_or_matching": _is_white_or_matching_hex(f["rgb"], bg_hex, ""),
                "micro_font": f["sz"] is not None and 0 <= f["sz"] <= 2.0,
            }
        )
    return out


def _parse_shared_strings_raw(part_map: dict[str, str]) -> list[str]:
    xml = _get_clean_xml(part_map, "xl/sharedStrings.xml")
    if not xml:
        return []
    strings: list[str] = []
    st: dict[str, Any] = {"in_si": False, "in_t": False, "in_rph": False, "chunks": []}

    def on_open(local: str, _attrs: dict[str, str], self_closing: bool) -> None:
        if local == "si" and not self_closing:
            st["in_si"] = True
            st["chunks"] = []
        elif st["in_si"] and local == "rPh" and not self_closing:
            st["in_rph"] = True
        elif st["in_si"] and not st["in_rph"] and local == "t" and not self_closing:
            st["in_t"] = True

    def on_text(raw: str) -> None:
        if st["in_si"] and st["in_t"] and not st["in_rph"]:
            st["chunks"].append(decode_xml_entities(raw))

    def on_close(local: str) -> None:
        if local == "t":
            st["in_t"] = False
        elif local == "rPh":
            st["in_rph"] = False
        elif local == "si" and st["in_si"]:
            st["in_si"] = False
            strings.append("".join(st["chunks"]))

    scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)
    return strings


def _extract_drawing_text_units(
    xml: str,
    base_anchor: str,
    default_layer: str,
    default_hidden: bool,
    theme_palette: dict[str, str],
    units: list[dict[str, Any]],
) -> None:
    st: dict[str, Any] = {
        "seq": 0,
        "in_sp": False,
        "in_sppr": False,
        "has_no_fill": False,
        "in_style": False,
        "in_fill_ref": False,
        "in_font_ref": False,
        "style_fill": "",
        "style_font_color": "",
        "ignore_depth": 0,
        "in_fill": False,
        "fill": "",
        "in_ppr": False,
        "in_defrpr": False,
        "def_color": "",
        "def_sz": None,
        "in_run": False,
        "in_rpr": False,
        "run_color": "",
        "run_sz": None,
        "in_t": False,
        "vis": [],
        "white": [],
        "micro": [],
    }

    def flush_shape() -> None:
        def push_b(arr: list[str], layer: str, hidden: bool, concealed: bool, suffix: str) -> None:
            txt = _trim_ascii("".join(arr))
            if txt and len(units) < _MAX_SCAN_UNITS:
                units.append(
                    {
                        "layer": layer,
                        "hidden_layer": hidden,
                        "concealed_visual": concealed,
                        "anchor": f"{base_anchor}#sp{st['seq']}{suffix}",
                        "text": txt,
                    }
                )

        if default_hidden:
            all_txt = _trim_ascii(" ".join(x for x in ("".join(st["vis"]), "".join(st["white"]), "".join(st["micro"])) if x))
            if all_txt and len(units) < _MAX_SCAN_UNITS:
                units.append(
                    {
                        "layer": default_layer,
                        "hidden_layer": True,
                        "concealed_visual": False,
                        "anchor": f"{base_anchor}#sp{st['seq']}",
                        "text": all_txt,
                    }
                )
        else:
            push_b(st["vis"], "visible", False, False, "")
            push_b(st["white"], "xlsx_white_or_matching_text", True, True, "#white-text")
            push_b(st["micro"], "xlsx_micro_font_text", True, True, "#micro-font")

    def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
        if local in ("sp", "cxnSp") and not self_closing:
            st["seq"] += 1
            st["in_sp"] = True
            st["in_sppr"] = False
            st["has_no_fill"] = False
            st["in_style"] = False
            st["in_fill_ref"] = False
            st["in_font_ref"] = False
            st["style_fill"] = ""
            st["style_font_color"] = ""
            st["ignore_depth"] = 0
            st["in_fill"] = False
            st["fill"] = ""
            st["def_color"] = ""
            st["def_sz"] = None
            st["vis"] = []
            st["white"] = []
            st["micro"] = []
        elif st["in_sp"]:
            if local in _IGNORE_COLOR_CONTAINERS:
                if not self_closing:
                    st["ignore_depth"] += 1
                return
            if st["ignore_depth"] > 0:
                return
            if local == "spPr" and not self_closing:
                st["in_sppr"] = True
            elif local == "style" and not self_closing:
                st["in_style"] = True
            elif st["in_style"] and local == "fillRef" and not self_closing:
                try:
                    idx = float(attrs.get("idx", ""))
                    if math.isfinite(idx) and idx > 0:
                        st["in_fill_ref"] = True
                except ValueError:
                    pass
            elif st["in_style"] and local == "fontRef" and not self_closing:
                if str(attrs.get("idx") or "").lower() != "none":
                    st["in_font_ref"] = True
            elif st["in_style"] and st["in_fill_ref"] and not st["style_fill"]:
                hx = _resolve_color_node(local, attrs, theme_palette)
                if hx:
                    st["style_fill"] = hx
            elif st["in_style"] and st["in_font_ref"] and not st["style_font_color"]:
                hx = _resolve_color_node(local, attrs, theme_palette)
                if hx:
                    st["style_font_color"] = hx
            elif local in ("solidFill", "gradFill") and not self_closing:
                st["in_fill"] = True
            elif st["in_sppr"] and local == "noFill":
                st["fill"] = ""
                st["has_no_fill"] = True
            elif st["in_sppr"] and st["in_fill"] and not st["fill"]:
                hx = _resolve_color_node(local, attrs, theme_palette)
                if hx:
                    st["fill"] = hx
                    st["has_no_fill"] = False
            elif local == "p" and not self_closing:
                st["def_color"] = ""
                st["def_sz"] = None
            elif local == "pPr" and not self_closing:
                st["in_ppr"] = True
            elif st["in_ppr"] and local == "defRPr":
                try:
                    sz = float(attrs["sz"]) if "sz" in attrs else -1.0
                    if math.isfinite(sz) and sz >= 0:
                        st["def_sz"] = sz
                except ValueError:
                    pass
                if not self_closing:
                    st["in_defrpr"] = True
            elif st["in_defrpr"] and st["in_fill"] and not st["def_color"]:
                hx = _resolve_color_node(local, attrs, theme_palette)
                if hx:
                    st["def_color"] = hx
            elif local == "r" and not self_closing:
                st["in_run"] = True
                st["in_rpr"] = False
                st["run_color"] = ""
                st["run_sz"] = None
            elif st["in_run"] and local == "rPr":
                try:
                    sz = float(attrs["sz"]) if "sz" in attrs else -1.0
                    if math.isfinite(sz) and sz >= 0:
                        st["run_sz"] = sz
                except ValueError:
                    pass
                if not self_closing:
                    st["in_rpr"] = True
            elif st["in_rpr"] and st["in_fill"] and not st["run_color"]:
                hx = _resolve_color_node(local, attrs, theme_palette)
                if hx:
                    st["run_color"] = hx
            elif local == "t" and not self_closing:
                st["in_t"] = True
            elif local == "br":
                st["vis"].append(" ")
                st["white"].append(" ")
                st["micro"].append(" ")

    def on_text(raw: str) -> None:
        if not st["in_sp"] or not st["in_t"] or st["ignore_depth"] > 0:
            return
        decoded = decode_xml_entities(raw)
        eff_color = st["run_color"] or st["def_color"] or st["style_font_color"]
        eff_sz = st["run_sz"] if st["run_sz"] is not None else st["def_sz"]
        eff_bg = st["fill"] or (st["style_fill"] if not st["has_no_fill"] else "") or "FFFFFF"
        if _is_white_or_matching_hex(eff_color, eff_bg, ""):
            st["white"].append(decoded)
        elif eff_sz is not None and 0 <= eff_sz <= 200:
            st["micro"].append(decoded)
        else:
            st["vis"].append(decoded)

    def on_close(local: str) -> None:
        if not st["in_sp"]:
            return
        if local in _IGNORE_COLOR_CONTAINERS:
            if st["ignore_depth"] > 0:
                st["ignore_depth"] -= 1
            return
        if st["ignore_depth"] > 0:
            return
        if local in ("solidFill", "gradFill"):
            st["in_fill"] = False
        elif local == "fillRef":
            st["in_fill_ref"] = False
        elif local == "fontRef":
            st["in_font_ref"] = False
        elif local == "style":
            st["in_style"] = False
            st["in_fill_ref"] = False
            st["in_font_ref"] = False
        elif local == "spPr":
            st["in_sppr"] = False
            st["in_fill"] = False
        elif local == "defRPr":
            st["in_defrpr"] = False
            st["in_fill"] = False
        elif local == "pPr":
            st["in_ppr"] = False
            st["in_defrpr"] = False
            st["in_fill"] = False
        elif local == "rPr":
            st["in_rpr"] = False
            st["in_fill"] = False
        elif local == "t":
            st["in_t"] = False
        elif local == "r":
            st["in_run"] = False
            st["in_rpr"] = False
            st["in_t"] = False
            st["in_fill"] = False
        elif local == "p":
            if st["vis"]:
                st["vis"].append(" ")
            if st["white"]:
                st["white"].append(" ")
            if st["micro"]:
                st["micro"].append(" ")
        elif local in ("sp", "cxnSp"):
            flush_shape()
            st["in_sp"] = False

    scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)


def _extract_chart_text_units(
    xml: str, anchor: str, layer: str, hidden_layer: bool, units: list[dict[str, Any]]
) -> None:
    text_chunks: list[str] = []
    val_chunks: list[str] = []
    st = {"mode": ""}

    def on_open(local: str, _attrs: dict[str, str], self_closing: bool) -> None:
        if local == "t" and not self_closing:
            st["mode"] = "t"
        elif local == "v" and not self_closing:
            st["mode"] = "v"

    def on_text(raw: str) -> None:
        if not st["mode"]:
            return
        decoded = decode_xml_entities(raw)
        if st["mode"] == "t":
            if len(text_chunks) < 2048:
                text_chunks.append(decoded)
        elif st["mode"] == "v":
            trimmed = _trim_ascii(decoded)
            if trimmed and not _RE_PURE_NUM.match(trimmed) and len(val_chunks) < 2048:
                val_chunks.append(trimmed)

    def on_close(local: str) -> None:
        if local == "t" and st["mode"] == "t":
            st["mode"] = ""
            if text_chunks and text_chunks[-1] != " ":
                text_chunks.append(" ")
        elif local == "v" and st["mode"] == "v":
            st["mode"] = ""
            if val_chunks and val_chunks[-1] != " ":
                val_chunks.append(" ")

    scan_xml_linear(xml, on_open=on_open, on_text=on_text, on_close=on_close)
    combined = _trim_ascii(
        _RE_ASCII_SPACE.sub(" ", " ".join(p for p in ("".join(text_chunks), "".join(val_chunks)) if p))
    )
    if combined and len(units) < _MAX_SCAN_UNITS:
        units.append(
            {
                "layer": layer,
                "hidden_layer": hidden_layer,
                "concealed_visual": False,
                "anchor": anchor,
                "text": combined,
            }
        )


def _extract_xlsx_units(part_map: dict[str, str], include_hidden: bool) -> list[dict[str, Any]]:
    units: list[dict[str, Any]] = []
    lower_map = {k.lower(): k for k in part_map}
    theme_part = lower_map.get("xl/theme/theme1.xml") or next(
        (k for k in part_map if re.match(r"^xl/theme/theme\d+\.xml$", k, re.IGNORECASE)), None
    )
    theme_palette = _parse_theme_colors(part_map, theme_part) if theme_part else dict(_DEFAULT_OFFICE_THEME)
    styles = _parse_xlsx_styles_for_concealment(part_map, theme_palette)
    shared_strings = _parse_shared_strings_raw(part_map)
    referenced_sst: set[int] = set()

    rid_to_target: dict[str, str] = {}
    wb_rels = _get_clean_xml(part_map, "xl/_rels/workbook.xml.rels")
    if wb_rels:
        def on_open_wr(local: str, attrs: dict[str, str], _sc: bool) -> None:
            if (
                local == "Relationship"
                and attrs.get("Id")
                and attrs.get("Target")
                and str(attrs.get("TargetMode") or "").lower() != "external"
            ):
                resolved, escaped = _resolve_internal_rel("xl/_rels/workbook.xml.rels", attrs["Target"])
                if resolved and not escaped:
                    rid_to_target[attrs["Id"]] = resolved

        scan_xml_linear(wb_rels, on_open=on_open_wr)

    sheets: list[dict[str, str]] = []
    wb_xml = _get_clean_xml(part_map, "xl/workbook.xml")
    if wb_xml:
        dn_st: dict[str, Any] = {"in_dn": False, "idx": 0, "name": "", "chunks": []}

        def on_open_wb(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            if local == "sheet":
                rid = attrs.get("r:id") or attrs.get("id") or ""
                tgt = rid_to_target.get(rid) or f"xl/worksheets/sheet{len(sheets) + 1}.xml"
                sheets.append(
                    {
                        "name": attrs.get("name") or f"Sheet{len(sheets) + 1}",
                        "state": attrs.get("state") or "visible",
                        "path": tgt,
                    }
                )
            elif local == "definedName" and not self_closing:
                dn_st["in_dn"] = True
                dn_st["idx"] += 1
                dn_st["name"] = attrs.get("name", "")
                dn_st["chunks"] = []

        def on_text_wb(raw: str) -> None:
            if dn_st["in_dn"]:
                dn_st["chunks"].append(decode_xml_entities(raw))

        def on_close_wb(local: str) -> None:
            if local == "definedName" and dn_st["in_dn"]:
                dn_st["in_dn"] = False
                expr = _trim_ascii("".join(dn_st["chunks"]))
                combined = f"{dn_st['name']} = {expr}" if dn_st["name"] else expr
                if combined and len(units) < _MAX_SCAN_UNITS:
                    dn_label = (
                        defang_untrusted_text(dn_st["name"], 40)
                        if (include_hidden and dn_st["name"])
                        else f"#{dn_st['idx']}"
                    )
                    units.append(
                        {
                            "layer": "defined_name",
                            "hidden_layer": True,
                            "concealed_visual": False,
                            "anchor": f"definedName:{dn_label}",
                            "text": combined,
                        }
                    )

        scan_xml_linear(wb_xml, on_open=on_open_wb, on_text=on_text_wb, on_close=on_close_wb)

    part_to_sheet_meta: dict[str, dict[str, Any]] = {}

    for si, sh in enumerate(sheets):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        norm_state = _trim_ascii(sh.get("state") or "").lower()
        base_layer = (
            "very_hidden_sheet"
            if norm_state == "veryhidden"
            else ("hidden_sheet" if norm_state == "hidden" else "visible")
        )
        is_hidden_sheet = base_layer != "visible"
        anchor_sheet = (
            f"[hidden#{si + 1}]"
            if (is_hidden_sheet and not include_hidden)
            else defang_untrusted_text(sh["name"] or f"Sheet{si + 1}", 48)
        )
        if sh["name"] and len(units) < _MAX_SCAN_UNITS:
            units.append(
                {
                    "layer": base_layer,
                    "hidden_layer": is_hidden_sheet,
                    "concealed_visual": False,
                    "anchor": f"sheet:{anchor_sheet}#name",
                    "text": sh["name"],
                }
            )
        actual_path = sh["path"] if sh["path"] in part_map else lower_map.get(sh["path"].lower())
        if not actual_path:
            continue

        ws_xml = _get_clean_xml(part_map, actual_path)
        if not ws_xml:
            continue
        mounted_rids: set[str] = set()
        cst: dict[str, Any] = {
            "in_c": False,
            "ref": "",
            "type": "",
            "sidx": -1,
            "in_v": False,
            "in_f": False,
            "in_is": False,
            "in_t": False,
            "vbuf": [],
            "fbuf": [],
            "isbuf": [],
        }

        def on_open_ws(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            if local in ("drawing", "legacyDrawing", "oleObject", "control"):
                rid = attrs.get("r:id") or attrs.get("id") or ""
                if rid:
                    mounted_rids.add(rid)
            if local == "c" and not self_closing:
                cst["in_c"] = True
                r = attrs.get("r", "")
                cst["ref"] = r if _RE_CELL_REF.match(r) else ""
                cst["type"] = attrs.get("t", "")
                try:
                    cst["sidx"] = int(attrs["s"]) if "s" in attrs else -1
                except ValueError:
                    cst["sidx"] = -1
                cst["in_v"] = cst["in_f"] = cst["in_is"] = cst["in_t"] = False
                cst["vbuf"] = []
                cst["fbuf"] = []
                cst["isbuf"] = []
            elif cst["in_c"] and local == "v" and not self_closing:
                cst["in_v"] = True
            elif cst["in_c"] and local == "f" and not self_closing:
                cst["in_f"] = True
            elif cst["in_c"] and local == "is" and not self_closing:
                cst["in_is"] = True
            elif cst["in_is"] and local == "t" and not self_closing:
                cst["in_t"] = True

        def on_text_ws(raw: str) -> None:
            if not cst["in_c"]:
                return
            if cst["in_v"]:
                cst["vbuf"].append(decode_xml_entities(raw))
            elif cst["in_f"]:
                cst["fbuf"].append(decode_xml_entities(raw))
            elif cst["in_is"] and cst["in_t"]:
                cst["isbuf"].append(decode_xml_entities(raw))

        def on_close_ws(local: str) -> None:
            if local == "v":
                cst["in_v"] = False
            elif local == "f":
                cst["in_f"] = False
            elif local == "t":
                cst["in_t"] = False
            elif local == "is":
                cst["in_is"] = False
            elif local == "c" and cst["in_c"]:
                cst["in_c"] = False
                v_str = "".join(cst["vbuf"])
                f_str = "".join(cst["fbuf"])
                if cst["type"] == "s":
                    val = ""
                    try:
                        idx = int(v_str.strip())
                        if 0 <= idx < len(shared_strings):
                            referenced_sst.add(idx)
                            val = shared_strings[idx]
                    except ValueError:
                        pass
                elif cst["type"] == "inlineStr":
                    val = "".join(cst["isbuf"])
                else:
                    val = v_str
                val_trim = _trim_ascii(val)
                f_trim = _trim_ascii(f_str)
                st_info = styles[cst["sidx"]] if 0 <= cst["sidx"] < len(styles) else None
                cell_layer = base_layer
                cell_hidden = is_hidden_sheet
                cell_concealed = False
                if not is_hidden_sheet and st_info:
                    if st_info["white_or_matching"]:
                        cell_layer = "xlsx_white_or_matching_text"
                        cell_hidden = True
                        cell_concealed = True
                    elif st_info["micro_font"]:
                        cell_layer = "xlsx_micro_font_text"
                        cell_hidden = True
                        cell_concealed = True
                if val_trim and len(units) < _MAX_SCAN_UNITS:
                    units.append(
                        {
                            "layer": cell_layer,
                            "hidden_layer": cell_hidden,
                            "concealed_visual": cell_concealed,
                            "anchor": f"sheet:{anchor_sheet}!{cst['ref'] or 'cell'}",
                            "text": val_trim,
                        }
                    )
                if f_trim and len(units) < _MAX_SCAN_UNITS:
                    units.append(
                        {
                            "layer": base_layer if is_hidden_sheet else "xlsx_formula",
                            "hidden_layer": True,
                            "concealed_visual": False,
                            "anchor": f"sheet:{anchor_sheet}!{cst['ref'] or 'cell'}#formula",
                            "text": f_trim,
                        }
                    )

        scan_xml_linear(ws_xml, on_open=on_open_ws, on_text=on_text_ws, on_close=on_close_ws)

        if mounted_rids:
            slash_idx = actual_path.rfind("/")
            ws_rels_path = (
                f"_rels/{actual_path}.rels"
                if slash_idx == -1
                else f"{actual_path[:slash_idx]}/_rels/{actual_path[slash_idx + 1 :]}.rels"
            )
            ws_rels_xml = _get_clean_xml(part_map, ws_rels_path)
            if ws_rels_xml:
                def on_open_wsr(
                    local: str,
                    attrs: dict[str, str],
                    _sc: bool,
                    _rp=ws_rels_path,
                    _bl=base_layer,
                    _ih=is_hidden_sheet,
                    _as=anchor_sheet,
                    _mr=mounted_rids,
                ) -> None:
                    if (
                        local == "Relationship"
                        and attrs.get("Id") in _mr
                        and attrs.get("Target")
                        and str(attrs.get("TargetMode") or "").lower() != "external"
                    ):
                        resolved, escaped = _resolve_internal_rel(_rp, attrs["Target"])
                        if resolved and not escaped:
                            key = resolved.lower()
                            prev = part_to_sheet_meta.get(key)
                            if prev is None or (not prev["hidden"] and _ih):
                                part_to_sheet_meta[key] = {
                                    "layer": _bl,
                                    "hidden": _ih,
                                    "anchor_sheet": _as,
                                }

                scan_xml_linear(ws_rels_xml, on_open=on_open_wsr)

    drawing_parts = sorted(p for p in part_map if re.match(r"^xl/drawings/[^/]+\.xml$", p, re.IGNORECASE))
    for di, dp in enumerate(drawing_parts):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        meta = part_to_sheet_meta.get(dp.lower(), {"layer": "hidden_drawing", "hidden": True, "anchor_sheet": ""})
        slash_d = dp.rfind("/")
        d_rels_path = f"_rels/{dp}.rels" if slash_d == -1 else f"{dp[:slash_d]}/_rels/{dp[slash_d + 1 :]}.rels"
        d_rels_xml = _get_clean_xml(part_map, d_rels_path)
        if d_rels_xml:
            def on_open_dr(local: str, attrs: dict[str, str], _sc: bool, _rp=d_rels_path, _m=meta) -> None:
                if (
                    local == "Relationship"
                    and attrs.get("Target")
                    and str(attrs.get("TargetMode") or "").lower() != "external"
                ):
                    resolved, escaped = _resolve_internal_rel(_rp, attrs["Target"])
                    if resolved and not escaped:
                        key = resolved.lower()
                        prev = part_to_sheet_meta.get(key)
                        if prev is None or (not prev.get("hidden") and _m.get("hidden")):
                            part_to_sheet_meta[key] = _m

            scan_xml_linear(d_rels_xml, on_open=on_open_dr)
        xml = _get_clean_xml(part_map, dp)
        if not xml:
            continue
        anchor_base = f"sheet:{meta['anchor_sheet']}#drawing{di + 1}" if meta["anchor_sheet"] else f"drawing:{di + 1}"
        _extract_drawing_text_units(xml, anchor_base, meta["layer"], meta["hidden"], theme_palette, units)

    chart_parts = sorted(p for p in part_map if re.match(r"^xl/charts/[^/]+\.xml$", p, re.IGNORECASE))
    for ci, cp in enumerate(chart_parts):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, cp)
        if not xml:
            continue
        meta = part_to_sheet_meta.get(cp.lower(), {"layer": "hidden_chart", "hidden": True})
        _extract_chart_text_units(xml, f"chart:{ci + 1}", meta["layer"], meta["hidden"], units)

    for i, s in enumerate(shared_strings):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        trimmed_s = _trim_ascii(s)
        if i not in referenced_sst and trimmed_s:
            units.append(
                {
                    "layer": "residual_shared_string",
                    "hidden_layer": True,
                    "concealed_visual": False,
                    "anchor": f"sharedString:{i}",
                    "text": trimmed_s,
                }
            )

    comment_parts = sorted(
        p for p in part_map if re.match(r"^xl/(?:comments\d*|threadedComments/[^/]+)\.xml$", p, re.IGNORECASE)
    )
    for cpi, cp in enumerate(comment_parts):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, cp)
        if not xml:
            continue
        cmst: dict[str, Any] = {"in_t": False, "idx": 0, "chunks": []}
        safe_cp = defang_untrusted_text(cp, 60) if include_hidden else f"comments#{cpi + 1}"

        def on_open_xc(local: str, _attrs: dict[str, str], self_closing: bool) -> None:
            if local in ("comment", "threadedComment") and not self_closing:
                cmst["idx"] += 1
                cmst["chunks"] = []
            elif local == "t" and not self_closing:
                cmst["in_t"] = True

        def on_text_xc(raw: str) -> None:
            if cmst["in_t"]:
                cmst["chunks"].append(decode_xml_entities(raw))

        def on_close_xc(local: str) -> None:
            if local == "t":
                cmst["in_t"] = False
            elif local in ("comment", "threadedComment"):
                txt = _trim_ascii("".join(cmst["chunks"]))
                if txt and len(units) < _MAX_SCAN_UNITS:
                    units.append(
                        {
                            "layer": "comments",
                            "hidden_layer": True,
                            "concealed_visual": False,
                            "anchor": f"comment:{safe_cp}#{cmst['idx']}",
                            "text": txt,
                        }
                    )

        scan_xml_linear(xml, on_open=on_open_xc, on_text=on_text_xc, on_close=on_close_xc)

    _extract_common_ooxml_hidden(part_map, include_hidden, units)
    return units


# ---------------- PPTX Visual Concealment + Layer Extractor ----------------

def _parse_pptx_bg_color(xml: str | None, theme_palette: dict[str, str]) -> str:
    if not xml:
        return ""
    st = {"in_bg": False, "ignore_depth": 0, "in_fill": False, "bg_hex": ""}

    def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
        if local == "bg" and not self_closing:
            st["in_bg"] = True
        elif st["in_bg"]:
            if local in _IGNORE_COLOR_CONTAINERS:
                if not self_closing:
                    st["ignore_depth"] += 1
                return
            if st["ignore_depth"] > 0:
                return
            if local in ("solidFill", "gradFill", "bgRef") and not self_closing:
                st["in_fill"] = True
            elif st["in_fill"] and not st["bg_hex"]:
                hx = _resolve_color_node(local, attrs, theme_palette)
                if hx:
                    st["bg_hex"] = hx

    def on_close(local: str) -> None:
        if local == "bg":
            st["in_bg"] = False
            st["ignore_depth"] = 0
            st["in_fill"] = False
        elif st["in_bg"] and local in _IGNORE_COLOR_CONTAINERS:
            if st["ignore_depth"] > 0:
                st["ignore_depth"] -= 1
        elif st["in_bg"] and local in ("solidFill", "gradFill", "bgRef"):
            st["in_fill"] = False

    scan_xml_linear(xml, on_open=on_open, on_close=on_close)
    return st["bg_hex"]


def _get_rel_targets(part_map: dict[str, str], part_path: str) -> list[dict[str, str]]:
    slash_idx = part_path.rfind("/")
    rels_path = (
        f"_rels/{part_path}.rels"
        if slash_idx == -1
        else f"{part_path[:slash_idx]}/_rels/{part_path[slash_idx + 1 :]}.rels"
    )
    xml = _get_clean_xml(part_map, rels_path)
    out: list[dict[str, str]] = []
    if not xml:
        return out

    def on_open(local: str, attrs: dict[str, str], _sc: bool) -> None:
        if (
            local == "Relationship"
            and attrs.get("Target")
            and str(attrs.get("TargetMode") or "").lower() != "external"
        ):
            resolved, escaped = _resolve_internal_rel(rels_path, attrs["Target"])
            if resolved and not escaped:
                out.append(
                    {
                        "id": attrs.get("Id", ""),
                        "type": str(attrs.get("Type") or ""),
                        "target": resolved,
                    }
                )

    scan_xml_linear(xml, on_open=on_open)
    return out


def _extract_pptx_units(part_map: dict[str, str], include_hidden: bool) -> list[dict[str, Any]]:
    units: list[dict[str, Any]] = []
    lower_map = {k.lower(): k for k in part_map}
    theme_part = lower_map.get("ppt/theme/theme1.xml") or next(
        (k for k in part_map if re.match(r"^ppt/theme/theme\d+\.xml$", k, re.IGNORECASE)), None
    )
    theme_palette = _parse_theme_colors(part_map, theme_part) if theme_part else dict(_DEFAULT_OFFICE_THEME)

    sz_st = {"cx": 9_144_000.0, "cy": 6_858_000.0}
    sld_rids: list[str] = []
    pres_xml = _get_clean_xml(part_map, "ppt/presentation.xml")
    if pres_xml:
        def on_open_p(local: str, attrs: dict[str, str], _sc: bool) -> None:
            if local == "sldSz":
                try:
                    cx = float(attrs.get("cx", "0"))
                    cy = float(attrs.get("cy", "0"))
                    if math.isfinite(cx) and cx > 0 and math.isfinite(cy) and cy > 0:
                        sz_st["cx"] = cx
                        sz_st["cy"] = cy
                except ValueError:
                    pass
            elif local == "sldId":
                rid = attrs.get("r:id") or attrs.get("id") or ""
                if rid:
                    sld_rids.append(rid)

        scan_xml_linear(pres_xml, on_open=on_open_p)

    rid_to_slide: dict[str, str] = {}
    for rel in _get_rel_targets(part_map, "ppt/presentation.xml"):
        if rel["id"]:
            rid_to_slide[rel["id"]] = rel["target"]

    slide_paths: list[str] = []
    seen_slides: set[str] = set()
    for rid in sld_rids:
        p = rid_to_slide.get(rid)
        actual = (p if p in part_map else lower_map.get(p.lower())) if p else None
        if actual and actual not in seen_slides:
            slide_paths.append(actual)
            seen_slides.add(actual)
    orphaned_slides: set[str] = set()
    for p in sorted(part_map.keys()):
        if re.match(r"^ppt/slides/slide\d+\.xml$", p, re.IGNORECASE) and p not in seen_slides:
            slide_paths.append(p)
            seen_slides.add(p)
            if pres_xml:
                orphaned_slides.add(p)

    bg_cache: dict[str, str] = {}

    def get_bg_hex(part_path: str) -> str:
        low = part_path.lower()
        if low in bg_cache:
            return bg_cache[low]
        actual = part_path if part_path in part_map else lower_map.get(low)
        hx = _parse_pptx_bg_color(_get_clean_xml(part_map, actual), theme_palette) if actual else ""
        bg_cache[low] = hx
        return hx

    fallback_master_bg = ""
    for k in sorted(part_map.keys()):
        if re.match(r"^ppt/slideMasters/slideMaster\d+\.xml$", k, re.IGNORECASE):
            m_bg = get_bg_hex(k)
            if m_bg:
                fallback_master_bg = m_bg
                break

    def push_bucket(arr: list[str], layer: str, hidden: bool, concealed: bool, anchor: str) -> None:
        txt = _trim_ascii("".join(arr))
        if txt and len(units) < _MAX_SCAN_UNITS:
            units.append(
                {
                    "layer": layer,
                    "hidden_layer": hidden,
                    "concealed_visual": concealed,
                    "anchor": anchor,
                    "text": txt,
                }
            )

    def is_box_off_slide(x: float | None, y: float | None, cx: float | None, cy: float | None) -> bool:
        return (
            x is not None
            and y is not None
            and cx is not None
            and cy is not None
            and cx > 0
            and cy > 0
            and (x + cx <= 0 or y + cy <= 0 or x >= sz_st["cx"] or y >= sz_st["cy"])
        )

    part_to_pptx_meta: dict[str, dict[str, Any]] = {}

    def register_pptx_meta(target_part: str, layer: str, hidden: bool, concealed: bool) -> None:
        if not target_part:
            return
        key = target_part.lower()
        prev = part_to_pptx_meta.get(key)
        if prev is None or (prev["hidden"] and not hidden) or (not prev["concealed"] and concealed and prev["hidden"] == hidden):
            part_to_pptx_meta[key] = {"layer": layer, "hidden": hidden, "concealed": concealed}

    for si, spath in enumerate(slide_paths):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, spath)
        if not xml:
            continue
        slide_num = si + 1

        inherited_bg_hex = ""
        slide_rels = _get_rel_targets(part_map, spath)
        slide_rid_map = {rel["id"]: rel["target"] for rel in slide_rels if rel.get("id") and rel.get("target")}
        layout_rel = next(
            (r for r in slide_rels if "slidelayout" in r["type"].lower() or "slidelayouts/" in r["target"].lower()),
            None,
        )
        if layout_rel:
            inherited_bg_hex = get_bg_hex(layout_rel["target"])
            if not inherited_bg_hex:
                layout_rels = _get_rel_targets(part_map, layout_rel["target"])
                master_rel = next(
                    (
                        r
                        for r in layout_rels
                        if "slidemaster" in r["type"].lower() or "slidemasters/" in r["target"].lower()
                    ),
                    None,
                )
                if master_rel:
                    inherited_bg_hex = get_bg_hex(master_rel["target"])
        if not inherited_bg_hex:
            inherited_bg_hex = fallback_master_bg

        sl: dict[str, Any] = {
            "hidden": spath in orphaned_slides,
            "bg_hex": "",
            "in_bg": False,
            "bg_ignore_depth": 0,
            "in_bg_fill": False,
            "grp_stack": [],
            "shape_seq": 0,
            "cur": None,
            "in_gf": False,
            "in_gf_xfrm": False,
            "gf_off_x": None,
            "gf_off_y": None,
            "gf_ext_cx": None,
            "gf_ext_cy": None,
            "gf_off_slide": False,
            "tbl_seq": 0,
            "in_tbl": False,
            "row_idx": 0,
            "col_idx": 0,
            "cur_cell": None,
        }

        def any_anc_grp_off_slide() -> bool:
            return any(g["off_slide"] for g in sl["grp_stack"])

        def on_open_s(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            if local == "sld":
                if attrs.get("show") == "0" or str(attrs.get("show") or "").lower() == "false":
                    sl["hidden"] = True
            elif local == "bg" and not self_closing:
                sl["in_bg"] = True
            elif sl["in_bg"]:
                if local in _IGNORE_COLOR_CONTAINERS:
                    if not self_closing:
                        sl["bg_ignore_depth"] += 1
                    return
                if sl["bg_ignore_depth"] > 0:
                    return
                if local in ("solidFill", "gradFill", "bgRef") and not self_closing:
                    sl["in_bg_fill"] = True
                elif sl["in_bg_fill"] and not sl["bg_hex"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        sl["bg_hex"] = hx
            elif local == "grpSp" and not self_closing:
                sl["grp_stack"].append(
                    {
                        "top_level": len(sl["grp_stack"]) == 0,
                        "in_grpsppr": False,
                        "in_xfrm": False,
                        "off_x": None,
                        "off_y": None,
                        "ext_cx": None,
                        "ext_cy": None,
                        "off_slide": any_anc_grp_off_slide(),
                    }
                )
            elif sl["grp_stack"] and sl["cur"] is None and not sl["in_gf"] and local == "grpSpPr" and not self_closing:
                sl["grp_stack"][-1]["in_grpsppr"] = True
            elif sl["grp_stack"] and sl["grp_stack"][-1]["in_grpsppr"] and local == "xfrm" and not self_closing:
                sl["grp_stack"][-1]["in_xfrm"] = True
            elif sl["grp_stack"] and sl["grp_stack"][-1]["in_xfrm"] and local == "off":
                g = sl["grp_stack"][-1]
                try:
                    x = float(attrs.get("x", ""))
                    y = float(attrs.get("y", ""))
                    if math.isfinite(x) and math.isfinite(y):
                        g["off_x"] = x
                        g["off_y"] = y
                        if g["top_level"] and is_box_off_slide(g["off_x"], g["off_y"], g["ext_cx"], g["ext_cy"]):
                            g["off_slide"] = True
                except ValueError:
                    pass
            elif sl["grp_stack"] and sl["grp_stack"][-1]["in_xfrm"] and local == "ext":
                g = sl["grp_stack"][-1]
                try:
                    cx = float(attrs.get("cx", ""))
                    cy = float(attrs.get("cy", ""))
                    if math.isfinite(cx) and math.isfinite(cy):
                        g["ext_cx"] = cx
                        g["ext_cy"] = cy
                        if g["top_level"] and is_box_off_slide(g["off_x"], g["off_y"], g["ext_cx"], g["ext_cy"]):
                            g["off_slide"] = True
                except ValueError:
                    pass
            elif local == "graphicFrame" and not self_closing:
                sl["in_gf"] = True
                sl["in_gf_xfrm"] = False
                sl["gf_off_x"] = sl["gf_off_y"] = sl["gf_ext_cx"] = sl["gf_ext_cy"] = None
                sl["gf_off_slide"] = any_anc_grp_off_slide()
            elif sl["in_gf"] and not sl["in_tbl"] and local == "xfrm" and not self_closing:
                sl["in_gf_xfrm"] = True
            elif sl["in_gf_xfrm"] and local == "off":
                try:
                    x = float(attrs.get("x", ""))
                    y = float(attrs.get("y", ""))
                    if math.isfinite(x) and math.isfinite(y):
                        sl["gf_off_x"] = x
                        sl["gf_off_y"] = y
                        if len(sl["grp_stack"]) == 0 and is_box_off_slide(sl["gf_off_x"], sl["gf_off_y"], sl["gf_ext_cx"], sl["gf_ext_cy"]):
                            sl["gf_off_slide"] = True
                except ValueError:
                    pass
            elif sl["in_gf_xfrm"] and local == "ext":
                try:
                    cx = float(attrs.get("cx", ""))
                    cy = float(attrs.get("cy", ""))
                    if math.isfinite(cx) and math.isfinite(cy):
                        sl["gf_ext_cx"] = cx
                        sl["gf_ext_cy"] = cy
                        if len(sl["grp_stack"]) == 0 and is_box_off_slide(sl["gf_off_x"], sl["gf_off_y"], sl["gf_ext_cx"], sl["gf_ext_cy"]):
                            sl["gf_off_slide"] = True
                except ValueError:
                    pass
            elif sl["in_gf"] and local == "chart":
                rid = attrs.get("r:id") or attrs.get("id") or ""
                tgt = slide_rid_map.get(rid, "") if rid else ""
                if tgt:
                    if sl["gf_off_slide"]:
                        register_pptx_meta(tgt, "pptx_off_slide_shape", True, True)
                    elif sl["hidden"]:
                        register_pptx_meta(tgt, "hidden_slide", True, False)
                    else:
                        register_pptx_meta(tgt, "visible", False, False)
            elif sl["in_gf"] and local == "relIds":
                rid = attrs.get("r:dm") or attrs.get("dm") or ""
                tgt = slide_rid_map.get(rid, "") if rid else ""
                if tgt:
                    if sl["gf_off_slide"]:
                        register_pptx_meta(tgt, "pptx_off_slide_shape", True, True)
                    elif sl["hidden"]:
                        register_pptx_meta(tgt, "hidden_slide", True, False)
                    else:
                        register_pptx_meta(tgt, "visible", False, False)
            elif sl["in_gf"] and local == "tbl" and not self_closing:
                sl["in_tbl"] = True
                sl["tbl_seq"] += 1
                sl["row_idx"] = 0
            elif sl["in_tbl"] and local == "tr" and not self_closing:
                sl["row_idx"] += 1
                sl["col_idx"] = 0
            elif sl["in_tbl"] and local == "tc" and not self_closing:
                sl["col_idx"] += 1
                sl["cur_cell"] = {
                    "row": sl["row_idx"],
                    "col": sl["col_idx"],
                    "in_tcpr": False,
                    "ignore_depth": 0,
                    "in_fill": False,
                    "fill": "",
                    "in_ppr": False,
                    "in_defrpr": False,
                    "def_color": "",
                    "def_sz": None,
                    "in_run": False,
                    "in_rpr": False,
                    "run_color": "",
                    "run_sz": None,
                    "in_t": False,
                    "vis": [],
                    "white": [],
                    "micro": [],
                }
            elif sl["cur_cell"] is not None:
                c = sl["cur_cell"]
                if local in _IGNORE_COLOR_CONTAINERS:
                    if not self_closing:
                        c["ignore_depth"] += 1
                    return
                if c["ignore_depth"] > 0:
                    return
                if local == "tcPr" and not self_closing:
                    c["in_tcpr"] = True
                elif local in ("solidFill", "gradFill") and not self_closing:
                    c["in_fill"] = True
                elif c["in_tcpr"] and local == "noFill":
                    c["fill"] = ""
                elif c["in_tcpr"] and c["in_fill"] and not c["fill"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        c["fill"] = hx
                elif local == "p" and not self_closing:
                    c["def_color"] = ""
                    c["def_sz"] = None
                elif local == "pPr" and not self_closing:
                    c["in_ppr"] = True
                elif c["in_ppr"] and local == "defRPr":
                    try:
                        sz = float(attrs["sz"]) if "sz" in attrs else -1.0
                        if math.isfinite(sz) and sz >= 0:
                            c["def_sz"] = sz
                    except ValueError:
                        pass
                    if not self_closing:
                        c["in_defrpr"] = True
                elif c["in_defrpr"] and c["in_fill"] and not c["def_color"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        c["def_color"] = hx
                elif local == "r" and not self_closing:
                    c["in_run"] = True
                    c["in_rpr"] = False
                    c["run_color"] = ""
                    c["run_sz"] = None
                elif c["in_run"] and local == "rPr":
                    try:
                        sz = float(attrs["sz"]) if "sz" in attrs else -1.0
                        if math.isfinite(sz) and sz >= 0:
                            c["run_sz"] = sz
                    except ValueError:
                        pass
                    if not self_closing:
                        c["in_rpr"] = True
                elif c["in_rpr"] and c["in_fill"] and not c["run_color"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        c["run_color"] = hx
                elif c["in_run"] and local == "t" and not self_closing:
                    c["in_t"] = True
                elif local == "br":
                    c["vis"].append(" ")
                    c["white"].append(" ")
                    c["micro"].append(" ")
            elif local in ("sp", "cxnSp") and not self_closing:
                sl["shape_seq"] += 1
                sl["cur"] = {
                    "seq": sl["shape_seq"],
                    "top_level": len(sl["grp_stack"]) == 0,
                    "group_off_slide": any_anc_grp_off_slide(),
                    "in_sppr": False,
                    "has_no_fill": False,
                    "in_style": False,
                    "in_fill_ref": False,
                    "in_font_ref": False,
                    "style_fill": "",
                    "style_font_color": "",
                    "in_xfrm": False,
                    "ignore_depth": 0,
                    "in_fill": False,
                    "off_x": None,
                    "off_y": None,
                    "ext_cx": None,
                    "ext_cy": None,
                    "fill": "",
                    "in_ppr": False,
                    "in_defrpr": False,
                    "def_color": "",
                    "def_sz": None,
                    "in_run": False,
                    "in_rpr": False,
                    "run_color": "",
                    "run_sz": None,
                    "in_t": False,
                    "vis": [],
                    "white": [],
                    "micro": [],
                }
            elif sl["cur"] is not None:
                c = sl["cur"]
                if local in _IGNORE_COLOR_CONTAINERS:
                    if not self_closing:
                        c["ignore_depth"] += 1
                    return
                if c["ignore_depth"] > 0:
                    return
                if local == "spPr" and not self_closing:
                    c["in_sppr"] = True
                elif local == "style" and not self_closing:
                    c["in_style"] = True
                elif c["in_style"] and local == "fillRef" and not self_closing:
                    try:
                        idx = float(attrs.get("idx", ""))
                        if math.isfinite(idx) and idx > 0:
                            c["in_fill_ref"] = True
                    except ValueError:
                        pass
                elif c["in_style"] and local == "fontRef" and not self_closing:
                    if str(attrs.get("idx") or "").lower() != "none":
                        c["in_font_ref"] = True
                elif c["in_style"] and c["in_fill_ref"] and not c["style_fill"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        c["style_fill"] = hx
                elif c["in_style"] and c["in_font_ref"] and not c["style_font_color"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        c["style_font_color"] = hx
                elif local in ("solidFill", "gradFill") and not self_closing:
                    c["in_fill"] = True
                elif c["in_sppr"] and local == "noFill":
                    c["fill"] = ""
                    c["has_no_fill"] = True
                elif c["in_sppr"] and local == "xfrm" and not self_closing:
                    c["in_xfrm"] = True
                elif c["in_sppr"] and c["in_xfrm"] and local == "off":
                    try:
                        x = float(attrs.get("x", ""))
                        y = float(attrs.get("y", ""))
                        if math.isfinite(x) and math.isfinite(y):
                            c["off_x"] = x
                            c["off_y"] = y
                    except ValueError:
                        pass
                elif c["in_sppr"] and c["in_xfrm"] and local == "ext":
                    try:
                        cx = float(attrs.get("cx", ""))
                        cy = float(attrs.get("cy", ""))
                        if math.isfinite(cx) and math.isfinite(cy):
                            c["ext_cx"] = cx
                            c["ext_cy"] = cy
                    except ValueError:
                        pass
                elif c["in_sppr"] and c["in_fill"] and not c["fill"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        c["fill"] = hx
                        c["has_no_fill"] = False
                elif local == "p" and not self_closing:
                    c["def_color"] = ""
                    c["def_sz"] = None
                elif local == "pPr" and not self_closing:
                    c["in_ppr"] = True
                elif c["in_ppr"] and local == "defRPr":
                    try:
                        sz = float(attrs["sz"]) if "sz" in attrs else -1.0
                        if math.isfinite(sz) and sz >= 0:
                            c["def_sz"] = sz
                    except ValueError:
                        pass
                    if not self_closing:
                        c["in_defrpr"] = True
                elif c["in_defrpr"] and c["in_fill"] and not c["def_color"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        c["def_color"] = hx
                elif local == "r" and not self_closing:
                    c["in_run"] = True
                    c["in_rpr"] = False
                    c["run_color"] = ""
                    c["run_sz"] = None
                elif c["in_run"] and local == "rPr":
                    try:
                        sz = float(attrs["sz"]) if "sz" in attrs else -1.0
                        if math.isfinite(sz) and sz >= 0:
                            c["run_sz"] = sz
                    except ValueError:
                        pass
                    if not self_closing:
                        c["in_rpr"] = True
                elif c["in_rpr"] and c["in_fill"] and not c["run_color"]:
                    hx = _resolve_color_node(local, attrs, theme_palette)
                    if hx:
                        c["run_color"] = hx
                elif c["in_run"] and local == "t" and not self_closing:
                    c["in_t"] = True
                elif local == "br":
                    c["vis"].append(" ")
                    c["white"].append(" ")
                    c["micro"].append(" ")

        def on_text_s(raw: str) -> None:
            if sl["cur_cell"] is not None and sl["cur_cell"]["in_t"] and sl["cur_cell"]["ignore_depth"] == 0:
                c = sl["cur_cell"]
                decoded = decode_xml_entities(raw)
                eff_bg = c["fill"] or sl["bg_hex"] or inherited_bg_hex or "FFFFFF"
                eff_color = c["run_color"] or c["def_color"]
                eff_sz = c["run_sz"] if c["run_sz"] is not None else c["def_sz"]
                if _is_white_or_matching_hex(eff_color, eff_bg, ""):
                    c["white"].append(decoded)
                elif eff_sz is not None and 0 <= eff_sz <= 200:
                    c["micro"].append(decoded)
                else:
                    c["vis"].append(decoded)
                return
            c = sl["cur"]
            if c is None or not c["in_t"] or c["ignore_depth"] > 0:
                return
            decoded = decode_xml_entities(raw)
            eff_bg = (
                c["fill"]
                or (c["style_fill"] if not c["has_no_fill"] else "")
                or sl["bg_hex"]
                or inherited_bg_hex
                or "FFFFFF"
            )
            eff_color = c["run_color"] or c["def_color"] or c["style_font_color"]
            eff_sz = c["run_sz"] if c["run_sz"] is not None else c["def_sz"]
            if _is_white_or_matching_hex(eff_color, eff_bg, ""):
                c["white"].append(decoded)
            elif eff_sz is not None and 0 <= eff_sz <= 200:
                c["micro"].append(decoded)
            else:
                c["vis"].append(decoded)

        def on_close_s(local: str) -> None:
            if local == "bg":
                sl["in_bg"] = False
                sl["bg_ignore_depth"] = 0
                sl["in_bg_fill"] = False
            elif sl["in_bg"] and local in _IGNORE_COLOR_CONTAINERS:
                if sl["bg_ignore_depth"] > 0:
                    sl["bg_ignore_depth"] -= 1
            elif sl["in_bg"] and local in ("solidFill", "gradFill", "bgRef"):
                sl["in_bg_fill"] = False
            elif sl["cur_cell"] is not None:
                c = sl["cur_cell"]
                if local in _IGNORE_COLOR_CONTAINERS:
                    if c["ignore_depth"] > 0:
                        c["ignore_depth"] -= 1
                    return
                if c["ignore_depth"] > 0:
                    return
                if local in ("solidFill", "gradFill"):
                    c["in_fill"] = False
                elif local == "tcPr":
                    c["in_tcpr"] = False
                    c["in_fill"] = False
                elif local == "defRPr":
                    c["in_defrpr"] = False
                    c["in_fill"] = False
                elif local == "pPr":
                    c["in_ppr"] = False
                    c["in_defrpr"] = False
                    c["in_fill"] = False
                elif local == "rPr":
                    c["in_rpr"] = False
                    c["in_fill"] = False
                elif local == "t":
                    c["in_t"] = False
                elif local == "r":
                    c["in_run"] = c["in_rpr"] = c["in_t"] = c["in_fill"] = False
                elif local == "p":
                    if c["vis"]:
                        c["vis"].append(" ")
                    if c["white"]:
                        c["white"].append(" ")
                    if c["micro"]:
                        c["micro"].append(" ")
                elif local == "tc":
                    sl["cur_cell"] = None
                    anchor_base = f"slide:{slide_num}#tbl{sl['tbl_seq']}r{c['row']}c{c['col']}"
                    if sl["gf_off_slide"]:
                        all_txt = _trim_ascii(" ".join(x for x in ("".join(c["vis"]), "".join(c["white"]), "".join(c["micro"])) if x))
                        if all_txt and len(units) < _MAX_SCAN_UNITS:
                            units.append(
                                {
                                    "layer": "pptx_off_slide_shape",
                                    "hidden_layer": True,
                                    "concealed_visual": True,
                                    "anchor": f"{anchor_base}#off-slide",
                                    "text": all_txt,
                                }
                            )
                    elif sl["hidden"]:
                        all_txt = _trim_ascii(" ".join(x for x in ("".join(c["vis"]), "".join(c["white"]), "".join(c["micro"])) if x))
                        if all_txt and len(units) < _MAX_SCAN_UNITS:
                            units.append(
                                {
                                    "layer": "hidden_slide",
                                    "hidden_layer": True,
                                    "concealed_visual": False,
                                    "anchor": anchor_base,
                                    "text": all_txt,
                                }
                            )
                    else:
                        push_bucket(c["vis"], "visible", False, False, anchor_base)
                        push_bucket(c["white"], "pptx_white_or_matching_text", True, True, f"{anchor_base}#white-text")
                        push_bucket(c["micro"], "pptx_micro_font_text", True, True, f"{anchor_base}#micro-font")
            elif sl["in_gf_xfrm"] and local == "xfrm":
                sl["in_gf_xfrm"] = False
            elif local == "tbl" and sl["in_tbl"]:
                sl["in_tbl"] = False
            elif local == "graphicFrame" and sl["in_gf"]:
                sl["in_gf"] = False
                sl["in_gf_xfrm"] = False
                sl["in_tbl"] = False
                sl["gf_off_slide"] = False
            elif sl["cur"] is not None:
                c = sl["cur"]
                if local in _IGNORE_COLOR_CONTAINERS:
                    if c["ignore_depth"] > 0:
                        c["ignore_depth"] -= 1
                    return
                if c["ignore_depth"] > 0:
                    return
                if local in ("solidFill", "gradFill"):
                    c["in_fill"] = False
                elif local == "fillRef":
                    c["in_fill_ref"] = False
                elif local == "fontRef":
                    c["in_font_ref"] = False
                elif local == "style":
                    c["in_style"] = False
                    c["in_fill_ref"] = False
                    c["in_font_ref"] = False
                elif local == "xfrm":
                    c["in_xfrm"] = False
                elif local == "spPr":
                    c["in_sppr"] = False
                    c["in_fill"] = False
                elif local == "defRPr":
                    c["in_defrpr"] = False
                    c["in_fill"] = False
                elif local == "pPr":
                    c["in_ppr"] = False
                    c["in_defrpr"] = False
                    c["in_fill"] = False
                elif local == "rPr":
                    c["in_rpr"] = False
                    c["in_fill"] = False
                elif local == "t":
                    c["in_t"] = False
                elif local == "r":
                    c["in_run"] = c["in_rpr"] = c["in_t"] = c["in_fill"] = False
                elif local == "p":
                    if c["vis"]:
                        c["vis"].append(" ")
                    if c["white"]:
                        c["white"].append(" ")
                    if c["micro"]:
                        c["micro"].append(" ")
                elif local in ("sp", "cxnSp"):
                    sl["cur"] = None
                    off_slide = bool(
                        c["group_off_slide"]
                        or (c["top_level"] and is_box_off_slide(c["off_x"], c["off_y"], c["ext_cx"], c["ext_cy"]))
                    )
                    anchor_base = f"slide:{slide_num}#sp{c['seq']}"
                    if off_slide:
                        all_txt = _trim_ascii(" ".join(x for x in ("".join(c["vis"]), "".join(c["white"]), "".join(c["micro"])) if x))
                        if all_txt and len(units) < _MAX_SCAN_UNITS:
                            units.append(
                                {
                                    "layer": "pptx_off_slide_shape",
                                    "hidden_layer": True,
                                    "concealed_visual": True,
                                    "anchor": f"{anchor_base}#off-slide",
                                    "text": all_txt,
                                }
                            )
                    elif sl["hidden"]:
                        all_txt = _trim_ascii(" ".join(x for x in ("".join(c["vis"]), "".join(c["white"]), "".join(c["micro"])) if x))
                        if all_txt and len(units) < _MAX_SCAN_UNITS:
                            units.append(
                                {
                                    "layer": "hidden_slide",
                                    "hidden_layer": True,
                                    "concealed_visual": False,
                                    "anchor": anchor_base,
                                    "text": all_txt,
                                }
                            )
                    else:
                        push_bucket(c["vis"], "visible", False, False, anchor_base)
                        push_bucket(c["white"], "pptx_white_or_matching_text", True, True, f"{anchor_base}#white-text")
                        push_bucket(c["micro"], "pptx_micro_font_text", True, True, f"{anchor_base}#micro-font")
            elif sl["grp_stack"]:
                if local == "xfrm":
                    sl["grp_stack"][-1]["in_xfrm"] = False
                elif local == "grpSpPr":
                    sl["grp_stack"][-1]["in_grpsppr"] = False
                    sl["grp_stack"][-1]["in_xfrm"] = False
                elif local == "grpSp":
                    sl["grp_stack"].pop()

        scan_xml_linear(xml, on_open=on_open_s, on_text=on_text_s, on_close=on_close_s)

    notes_parts = sorted(p for p in part_map if re.match(r"^ppt/notesSlides/notesSlide\d+\.xml$", p, re.IGNORECASE))
    for np in notes_parts:
        for rel in _get_rel_targets(part_map, np):
            tgt = rel.get("target") or ""
            if re.match(r"^ppt/(?:charts|diagrams)/", tgt, re.IGNORECASE):
                register_pptx_meta(tgt, "speaker_notes", True, False)

    ppt_charts = sorted(p for p in part_map if re.match(r"^ppt/charts/[^/]+\.xml$", p, re.IGNORECASE))
    for ci, cp in enumerate(ppt_charts):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, cp)
        if not xml:
            continue
        meta = part_to_pptx_meta.get(cp.lower(), {"layer": "hidden_chart", "hidden": True, "concealed": False})
        before_len = len(units)
        _extract_chart_text_units(xml, f"ppt-chart:{ci + 1}", meta["layer"], meta["hidden"], units)
        if meta["concealed"]:
            for u_idx in range(before_len, len(units)):
                units[u_idx]["concealed_visual"] = True

    ppt_diagrams = sorted(p for p in part_map if re.match(r"^ppt/diagrams/data[^/]*\.xml$", p, re.IGNORECASE))
    for di, dp in enumerate(ppt_diagrams):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, dp)
        if not xml:
            continue
        meta = part_to_pptx_meta.get(dp.lower(), {"layer": "hidden_diagram", "hidden": True, "concealed": False})
        before_len = len(units)
        _extract_chart_text_units(xml, f"ppt-diagram:{di + 1}", meta["layer"], meta["hidden"], units)
        if meta["concealed"]:
            for u_idx in range(before_len, len(units)):
                units[u_idx]["concealed_visual"] = True

    for np in notes_parts:
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, np)
        if not xml:
            continue
        nst: dict[str, Any] = {"in_snum": False, "in_t": False, "chunks": []}

        def on_open_n(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            if local == "fld" and str(attrs.get("type") or "").lower() == "slidenum" and not self_closing:
                nst["in_snum"] = True
            elif not nst["in_snum"] and local == "t" and not self_closing:
                nst["in_t"] = True

        def on_text_n(raw: str) -> None:
            if nst["in_t"] and not nst["in_snum"]:
                nst["chunks"].append(decode_xml_entities(raw))

        def on_close_n(local: str) -> None:
            if local == "t":
                nst["in_t"] = False
            elif local == "fld":
                nst["in_snum"] = False
            elif local == "p" and nst["chunks"]:
                nst["chunks"].append(" ")

        scan_xml_linear(xml, on_open=on_open_n, on_text=on_text_n, on_close=on_close_n)
        txt = _trim_ascii("".join(nst["chunks"]))
        if txt:
            units.append(
                {
                    "layer": "speaker_notes",
                    "hidden_layer": True,
                    "concealed_visual": False,
                    "anchor": f"notes:{np[16:]}",
                    "text": txt,
                }
            )

    comment_parts = sorted(p for p in part_map if re.match(r"^ppt/comments/[^/]+\.xml$", p, re.IGNORECASE))
    for cpi, cp in enumerate(comment_parts):
        if len(units) >= _MAX_SCAN_UNITS:
            break
        xml = _get_clean_xml(part_map, cp)
        if not xml:
            continue
        pcst: dict[str, Any] = {"in_t": False, "idx": 0, "chunks": []}
        safe_cp = defang_untrusted_text(cp, 60) if include_hidden else f"comments#{cpi + 1}"

        def on_open_pc(local: str, _attrs: dict[str, str], self_closing: bool) -> None:
            if local == "cm" and not self_closing:
                pcst["idx"] += 1
                pcst["chunks"] = []
            elif local in ("text", "t") and not self_closing:
                pcst["in_t"] = True

        def on_text_pc(raw: str) -> None:
            if pcst["in_t"]:
                pcst["chunks"].append(decode_xml_entities(raw))

        def on_close_pc(local: str) -> None:
            if local in ("text", "t"):
                pcst["in_t"] = False
            elif local == "cm":
                txt = _trim_ascii("".join(pcst["chunks"]))
                if txt and len(units) < _MAX_SCAN_UNITS:
                    units.append(
                        {
                            "layer": "comments",
                            "hidden_layer": True,
                            "concealed_visual": False,
                            "anchor": f"comment:{safe_cp}#{pcst['idx']}",
                            "text": txt,
                        }
                    )

        scan_xml_linear(xml, on_open=on_open_pc, on_text=on_text_pc, on_close=on_close_pc)

    _extract_common_ooxml_hidden(part_map, include_hidden, units)
    return units


# ---------------- PDF Visual Concealment + Layer Extractor ----------------

def _is_pdf_ws(ch: str) -> bool:
    return ch in " \t\n\r\f\x00"


def _is_pdf_delim(ch: str) -> bool:
    return ch in "()<>[]{}/%"


def _mul_mat(a: list[float], b: list[float]) -> list[float]:
    return [
        a[0] * b[0] + a[2] * b[1],
        a[1] * b[0] + a[3] * b[1],
        a[0] * b[2] + a[2] * b[3],
        a[1] * b[2] + a[3] * b[3],
        a[0] * b[4] + a[2] * b[5] + a[4],
        a[1] * b[4] + a[3] * b[5] + a[5],
    ]


def _apply_mat(m: list[float], x: float, y: float) -> tuple[float, float]:
    return (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5])


def _decode_pdf_byte_array(bts: list[int]) -> str:
    if len(bts) >= 2 and bts[0] == 0xFE and bts[1] == 0xFF:
        even_end = 2 + ((len(bts) - 2) // 2) * 2
        return bytes(bts[2:even_end]).decode("utf-16-be", errors="replace")
    if len(bts) >= 2 and bts[0] == 0xFF and bts[1] == 0xFE:
        even_end = 2 + ((len(bts) - 2) // 2) * 2
        return bytes(bts[2:even_end]).decode("utf-16-le", errors="replace")
    if len(bts) >= 3 and bts[0] == 0xEF and bts[1] == 0xBB and bts[2] == 0xBF:
        return bytes(bts[3:]).decode("utf-8", errors="replace")
    raw = bytes(bts)
    if any(b >= 0x80 for b in bts):
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1")


_RE_PDF_NAME_HEX = re.compile(r"#([0-9a-fA-F]{2})")


def _decode_pdf_name(raw: str) -> str:
    if "#" not in raw:
        return raw
    return _RE_PDF_NAME_HEX.sub(lambda m: chr(int(m.group(1), 16)), raw)


def _scan_pdf_lit(
    src: str,
    start: int,
    end: int,
    resync_state: dict[str, int] | None = None,
    active_font: dict[str, Any] | None = None,
) -> tuple[str, int]:
    cap = min(end, start + 65536)
    i = start + 1
    depth = 1
    bts: list[int] = []
    while i < cap and depth > 0:
        ch = src[i]
        if ch == "\\" and i + 1 < cap:
            nx = src[i + 1]
            if nx == "n":
                bts.append(0x0A)
                i += 2
                continue
            if nx == "r":
                bts.append(0x0D)
                i += 2
                continue
            if nx == "t":
                bts.append(0x09)
                i += 2
                continue
            if nx == "\n":
                i += 2
                continue
            if nx == "\r":
                i += 3 if (i + 2 < cap and src[i + 2] == "\n") else 2
                continue
            if "0" <= nx <= "7":
                oct_s = nx
                step = 2
                if i + 2 < cap and "0" <= src[i + 2] <= "7":
                    oct_s += src[i + 2]
                    step = 3
                    if i + 3 < cap and "0" <= src[i + 3] <= "7":
                        oct_s += src[i + 3]
                        step = 4
                bts.append(int(oct_s, 8) & 0xFF)
                i += step
                continue
            bts.append(ord(nx) & 0xFF)
            i += 2
            continue
        if ch == "(":
            depth += 1
            bts.append(0x28)
            i += 1
            continue
        if ch == ")":
            depth -= 1
            if depth > 0:
                bts.append(0x29)
            i += 1
            continue
        bts.append(ord(ch) & 0xFF)
        i += 1
    if depth > 0:
        if resync_state is not None and resync_state["resyncs"] < 8:
            resync_state["resyncs"] += 1
            return "", start + 1
        return "", cap
    if active_font is not None and bts:
        font_dec = decode_pdf_bytes_with_font(bytes(bts), active_font, False)
        if font_dec is not None:
            return font_dec, i
    return _decode_pdf_byte_array(bts), i


def _is_pdf_hex_digit(ch: str) -> bool:
    return ("0" <= ch <= "9") or ("a" <= ch <= "f") or ("A" <= ch <= "F")


def _decode_pdf_hex(hex_raw: str, active_font: dict[str, Any] | None = None) -> str:
    clean = re.sub(r"[\x00 \t\n\r\f]+", "", hex_raw)
    if not clean or len(clean) > 32768 or not re.match(r"^[0-9a-fA-F]+$", clean):
        return ""
    padded = clean + "0" if len(clean) % 2 == 1 else clean
    bts = [int(padded[i : i + 2], 16) for i in range(0, len(padded), 2)]
    if active_font is not None and bts:
        font_dec = decode_pdf_bytes_with_font(bytes(bts), active_font, False)
        if font_dec is not None:
            return font_dec
    return _decode_pdf_byte_array(bts)


def _scan_pdf_hex(src: str, start: int, end: int, active_font: dict[str, Any] | None = None) -> tuple[bool, str, int]:
    j = start + 1
    while j < end:
        c = src[j]
        if _is_pdf_hex_digit(c) or _is_pdf_ws(c):
            j += 1
        else:
            break
    if j < end and src[j] == ">":
        return True, _decode_pdf_hex(src[start + 1 : j], active_font), j + 1
    return False, "", start + 1


def _skip_pdf_ws_and_comments(src: str, pos: int, end: int) -> int:
    i = pos
    while i < end:
        ch = src[i]
        if _is_pdf_ws(ch):
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < end and src[i] not in "\n\r":
                i += 1
            continue
        break
    return i


def _collect_indirect_pdf_strings(src: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if not src:
        return out
    n = len(src)
    resync_state = {"resyncs": 0}

    def push_val(obj_id: str, val: str) -> None:
        if not val:
            return
        arr = out.get(obj_id)
        if arr is None:
            if len(out) >= 4096:
                return
            arr = []
            out[obj_id] = arr
        if len(arr) < 8 and val not in arr:
            arr.append(val)

    i = 0
    dict_depth = 0
    while i < n:
        ch = src[i]
        if _is_pdf_ws(ch):
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < n and src[i] not in "\n\r":
                i += 1
            continue
        if ch == "(":
            _, i = _scan_pdf_lit(src, i, n, resync_state)
            continue
        if ch == "<" and i + 1 < n and src[i + 1] == "<":
            dict_depth += 1
            i += 2
            continue
        if ch == ">" and i + 1 < n and src[i + 1] == ">":
            if dict_depth > 0:
                dict_depth -= 1
            i += 2
            continue
        if ch == "<":
            _, _, i = _scan_pdf_hex(src, i, n)
            continue
        if dict_depth == 0 and "0" <= ch <= "9":
            d1_start = i
            while i < n and "0" <= src[i] <= "9":
                i += 1
            if i < n and _is_pdf_ws(src[i]):
                d1 = src[d1_start:i]
                j = _skip_pdf_ws_and_comments(src, i, n)
                d2_start = j
                while j < n and "0" <= src[j] <= "9":
                    j += 1
                if j > d2_start and j < n and _is_pdf_ws(src[j]):
                    d2 = src[d2_start:j]
                    k = _skip_pdf_ws_and_comments(src, j, n)
                    if src.startswith("obj", k) and (k + 3 >= n or _is_pdf_ws(src[k + 3]) or _is_pdf_delim(src[k + 3])):
                        v_pos = _skip_pdf_ws_and_comments(src, k + 3, n)
                        if v_pos < n and src[v_pos] == "(":
                            txt, i = _scan_pdf_lit(src, v_pos, n, resync_state)
                            if txt:
                                push_val(f"{d1} {d2}", txt)
                            continue
                        if v_pos < n and src[v_pos] == "<" and (v_pos + 1 >= n or src[v_pos + 1] != "<"):
                            ok, val, i = _scan_pdf_hex(src, v_pos, n)
                            if ok and val:
                                push_val(f"{d1} {d2}", val)
                            continue
                        i = v_pos
                        continue
            continue
        i += 1
    return out


def _extract_pdf_key_strings_map(
    corpora: list[str], key_limits: dict[str, int], indirect_strings: dict[str, list[str]]
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {k: [] for k in key_limits}
    resync_state = {"resyncs": 0}
    for src in corpora:
        if not src:
            continue
        n = len(src)
        i = 0
        dict_depth = 0
        while i < n:
            ch = src[i]
            if _is_pdf_ws(ch):
                i += 1
                continue
            if ch == "%":
                i += 1
                while i < n and src[i] not in "\n\r":
                    i += 1
                continue
            if ch == "(":
                _, i = _scan_pdf_lit(src, i, n, resync_state)
                continue
            if ch == "<" and i + 1 < n and src[i + 1] == "<":
                dict_depth += 1
                i += 2
                continue
            if ch == ">" and i + 1 < n and src[i + 1] == ">":
                if dict_depth > 0:
                    dict_depth -= 1
                i += 2
                continue
            if ch == "<":
                _, _, i = _scan_pdf_hex(src, i, n)
                continue
            if ch == "/":
                start = i + 1
                i += 1
                while i < n and not _is_pdf_ws(src[i]) and not _is_pdf_delim(src[i]):
                    i += 1
                if dict_depth > 0:
                    key = _decode_pdf_name(src[start:i])
                    if key in key_limits:
                        bucket = out[key]
                        if len(bucket) < key_limits[key]:
                            j = _skip_pdf_ws_and_comments(src, i, n)
                            if j < n and src[j] == "(":
                                txt, i = _scan_pdf_lit(src, j, n, resync_state)
                                if txt:
                                    bucket.append(txt)
                                continue
                            if j < n and src[j] == "<" and (j + 1 >= n or src[j + 1] != "<"):
                                ok, val, i = _scan_pdf_hex(src, j, n)
                                if ok and val:
                                    bucket.append(val)
                                continue
                            if j < n and "0" <= src[j] <= "9" and indirect_strings:
                                p1 = j
                                while p1 < n and "0" <= src[p1] <= "9":
                                    p1 += 1
                                if p1 < n and _is_pdf_ws(src[p1]):
                                    d1 = src[j:p1]
                                    p2 = _skip_pdf_ws_and_comments(src, p1, n)
                                    d2_start = p2
                                    while p2 < n and "0" <= src[p2] <= "9":
                                        p2 += 1
                                    if p2 > d2_start and p2 < n and _is_pdf_ws(src[p2]):
                                        d2 = src[d2_start:p2]
                                        p_r = _skip_pdf_ws_and_comments(src, p2, n)
                                        if p_r < n and src[p_r] == "R" and (
                                            p_r + 1 >= n or _is_pdf_ws(src[p_r + 1]) or _is_pdf_delim(src[p_r + 1])
                                        ):
                                            vals = indirect_strings.get(f"{d1} {d2}")
                                            if vals:
                                                for val in vals:
                                                    if len(bucket) >= key_limits[key]:
                                                        break
                                                    if val:
                                                        bucket.append(val)
                                            i = p_r + 1
                                            continue
                continue
            i += 1
    return out


_RE_REAL_IMG_STREAM = re.compile(r"<<[^<>]{0,2048}>>[ \t\r\n]{0,32}stream(?:\r\n|\n|\r)")
_RE_SUBTYPE_IMG = re.compile(r"/Subtype\s*/Image(?![A-Za-z0-9_])")
_RE_POS_WIDTH = re.compile(r"/Width\s+([1-9][0-9]*)")
_RE_POS_HEIGHT = re.compile(r"/Height\s+([1-9][0-9]*)")
_RE_PRECEDING_OBJ = re.compile(r"(\d+)\s+(\d+)\s+obj\s*$")


def _has_real_pdf_image_stream(
    corpora: list[str],
    stream_entries: list[dict[str, Any]] | None = None,
    font_ctx: dict[str, Any] | None = None,
) -> bool:
    non_image_keys: set[str] = set((font_ctx or {}).get("content_stream_obj_keys") or set())
    for entry in (stream_entries or []):
        if not entry:
            continue
        d = entry.get("dict") or ""
        if _RE_SUBTYPE_IMG.search(d) and _RE_POS_WIDTH.search(d) and _RE_POS_HEIGHT.search(d):
            if is_safe_to_skip_binary_stream(entry, font_ctx):
                return True
            if entry.get("obj_key"):
                non_image_keys.add(str(entry["obj_key"]))
    for src in corpora:
        if not src or "/Image" not in src:
            continue
        for m in _RE_REAL_IMG_STREAM.finditer(src):
            d = m.group(0)
            if not (_RE_SUBTYPE_IMG.search(d) and _RE_POS_WIDTH.search(d) and _RE_POS_HEIGHT.search(d)):
                continue
            pre_slice = src[max(0, m.start() - 48) : m.start()]
            obj_m = _RE_PRECEDING_OBJ.search(pre_slice)
            if obj_m and f"{obj_m.group(1)} {obj_m.group(2)}" in non_image_keys:
                continue
            stream_start = m.end()
            end_idx = src.find("endstream", stream_start)
            stream_head = src[stream_start : (min(end_idx, stream_start + 131072) if end_idx != -1 else stream_start + 131072)]
            if has_pdf_content_operators_linear(stream_head):
                continue
            return True
    return False


def _has_real_pdf_image_object(
    corpora: list[str],
    stream_entries: list[dict[str, Any]] | None = None,
    font_ctx: dict[str, Any] | None = None,
) -> bool:
    non_image_keys: set[str] = set((font_ctx or {}).get("content_stream_obj_keys") or set())
    for entry in (stream_entries or []):
        if entry and entry.get("obj_key") and entry.get("is_binary_asset") and not is_safe_to_skip_binary_stream(entry, font_ctx):
            non_image_keys.add(str(entry["obj_key"]))
    resync_state = {"resyncs": 0}
    for src in corpora:
        if not src:
            continue
        n = len(src)
        i = 0
        dict_depth = 0
        saw_subtype = False
        current_obj_key = ""
        prev_tok2 = ""
        prev_tok1 = ""
        while i < n:
            ch = src[i]
            if ch == "%":
                i += 1
                while i < n and src[i] not in "\n\r":
                    i += 1
                continue
            if ch == "(":
                _, i = _scan_pdf_lit(src, i, n, resync_state)
                saw_subtype = False
                continue
            if ch == "<" and i + 1 < n and src[i + 1] == "<":
                dict_depth += 1
                saw_subtype = False
                i += 2
                continue
            if ch == ">" and i + 1 < n and src[i + 1] == ">":
                if dict_depth > 0:
                    dict_depth -= 1
                saw_subtype = False
                i += 2
                continue
            if ch == "/":
                start = i
                i += 1
                while i < n and not _is_pdf_ws(src[i]) and not _is_pdf_delim(src[i]):
                    i += 1
                name = "/" + _decode_pdf_name(src[start + 1 : i])
                if dict_depth > 0:
                    if saw_subtype and name == "/Image" and current_obj_key not in non_image_keys:
                        return True
                    saw_subtype = name == "/Subtype"
                continue
            if _is_pdf_ws(ch):
                i += 1
                continue
            if dict_depth == 0 and not _is_pdf_delim(ch):
                t_start = i
                while i < n and not _is_pdf_ws(src[i]) and not _is_pdf_delim(src[i]):
                    i += 1
                tok = src[t_start:i]
                if tok == "obj" and prev_tok2.isdigit() and prev_tok1.isdigit():
                    current_obj_key = f"{prev_tok2} {prev_tok1}"
                    prev_tok2 = ""
                    prev_tok1 = ""
                elif tok == "endobj":
                    current_obj_key = ""
                    prev_tok2 = ""
                    prev_tok1 = ""
                else:
                    prev_tok2 = prev_tok1
                    prev_tok1 = tok
                saw_subtype = False
                continue
            saw_subtype = False
            i += 1
    return False


def _extract_pdf_concealment_spans(
    stream_content: str,
    annot_dark_rects: list[tuple[float, float, float, float]],
    lit_resync_state: dict[str, int] | None = None,
    font_table: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], bool, list[tuple[float, float, float, float]]]:
    if lit_resync_state is None:
        lit_resync_state = {"resyncs": 0}
    raw_spans: list[dict[str, Any]] = []
    stream_filled_rects: list[dict[str, Any]] = []
    n = min(len(stream_content), MAX_PDF_BYTES)
    i = 0
    dict_depth = 0
    ctm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    fill_lum = 0.0
    stroke_lum = 0.0
    font_size = 12.0
    font_size_set = False
    active_font: dict[str, Any] | None = None
    text_render_mode = 0
    gs_stack: list[tuple[list[float], float, float, float, bool, dict[str, Any] | None, int]] = []
    in_text = False
    can_coalesce = False
    tm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    tlm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    tl = 0.0
    op_seq = 0
    has_do = False
    pending_rects: list[tuple[float, float, float, float]] = []
    path_pts: list[tuple[float, float]] = []
    op_stack: list[tuple[str, Any]] = []

    def push_op(item: tuple[str, Any]) -> None:
        if len(op_stack) >= 24:
            op_stack.pop(0)
        op_stack.append(item)

    def _has_tag(s: str) -> bool:
        return any(0xE0000 <= ord(c) <= 0xE007F for c in s)

    def record_span(text: str) -> None:
        nonlocal can_coalesce
        if not text:
            return
        is_tag = _has_tag(text)
        px, py = _apply_mat(ctm, tm[4], tm[5])
        if not math.isfinite(px) or not math.isfinite(py):
            return
        tm_scale_x = math.hypot(tm[0], tm[1])
        tm_scale_y = math.hypot(tm[2], tm[3])
        ctm_scale_x = math.hypot(ctm[0], ctm[1])
        ctm_scale_y = math.hypot(ctm[2], ctm[3])
        eff_font_pt = abs(font_size) * min(tm_scale_x, tm_scale_y) * min(ctm_scale_x, ctm_scale_y)
        if can_coalesce and not is_tag and raw_spans:
            prev = raw_spans[-1]
            same_white_fill = (prev["fill_lum"] >= 0.95) == (fill_lum >= 0.95)
            same_white_stroke = (prev["stroke_lum"] >= 0.95) == (stroke_lum >= 0.95)
            same_micro_font = (0.0 <= prev["eff_pt"] <= 2.0) == (0.0 <= eff_font_pt <= 2.0)
            if (
                not _has_tag(prev["text"])
                and len(prev["text"]) + len(text) <= 16384
                and prev["mode"] == text_render_mode
                and same_white_fill
                and same_white_stroke
                and same_micro_font
                and prev["x"] == px
                and prev["y"] == py
            ):
                prev["text"] += text
                return
        if len(raw_spans) >= 8000:
            return
        raw_spans.append(
            {
                "text": text,
                "x": px,
                "y": py,
                "seq": op_seq,
                "mode": text_render_mode,
                "fill_lum": fill_lum,
                "stroke_lum": stroke_lum,
                "eff_pt": eff_font_pt,
                "font_size_set": font_size_set,
            }
        )
        can_coalesce = not is_tag

    def nums(k: int) -> list[float] | None:
        if len(op_stack) < k:
            return None
        slc = op_stack[-k:]
        if any(t != "num" for t, _ in slc):
            return None
        return [v for _, v in slc]

    def parse_color_lum(op_name: str) -> float | None:
        if op_name in ("g", "G"):
            v = nums(1)
            return max(0.0, min(1.0, v[0])) if v else None
        if op_name in ("rg", "RG"):
            v = nums(3)
            return max(0.0, min(1.0, 0.299 * v[0] + 0.587 * v[1] + 0.114 * v[2])) if v else None
        if op_name in ("k", "K"):
            v = nums(4)
            if not v:
                return None
            r = (1.0 - v[0]) * (1.0 - v[3])
            gr = (1.0 - v[1]) * (1.0 - v[3])
            b = (1.0 - v[2]) * (1.0 - v[3])
            return max(0.0, min(1.0, 0.299 * r + 0.587 * gr + 0.114 * b))
        tail: list[float] = []
        for t, v in reversed(op_stack):
            if t == "num":
                tail.insert(0, v)
            else:
                break
        if len(tail) == 1:
            return max(0.0, min(1.0, tail[0]))
        if len(tail) == 3:
            return max(0.0, min(1.0, 0.299 * tail[0] + 0.587 * tail[1] + 0.114 * tail[2]))
        if len(tail) == 4:
            r = (1.0 - tail[0]) * (1.0 - tail[3])
            gr = (1.0 - tail[1]) * (1.0 - tail[3])
            b = (1.0 - tail[2]) * (1.0 - tail[3])
            return max(0.0, min(1.0, 0.299 * r + 0.587 * gr + 0.114 * b))
        return None

    while i < n:
        ch = stream_content[i]
        if _is_pdf_ws(ch):
            i += 1
            continue
        if ch == "%":
            i += 1
            while i < n and stream_content[i] not in "\n\r":
                i += 1
            continue
        if ch == "(":
            txt, i = _scan_pdf_lit(stream_content, i, n, lit_resync_state, active_font if (dict_depth == 0 and in_text) else None)
            if dict_depth == 0 and in_text:
                push_op(("str", txt))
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
            ok, txt, i = _scan_pdf_hex(stream_content, i, n, active_font if (dict_depth == 0 and in_text) else None)
            if ok and dict_depth == 0 and in_text:
                push_op(("str", txt))
            continue
        if dict_depth > 0:
            i += 1
            continue
        if ch == "[":
            i += 1
            arr_parts: list[str] = []
            arr_char_len = 0
            while i < n and stream_content[i] != "]":
                c = stream_content[i]
                if c == "(":
                    txt, i = _scan_pdf_lit(stream_content, i, n, lit_resync_state, active_font if in_text else None)
                    if txt and arr_char_len < 16384:
                        arr_parts.append(txt)
                        arr_char_len += len(txt)
                elif c == "<" and i + 1 < n and stream_content[i + 1] != "<":
                    ok, txt, i = _scan_pdf_hex(stream_content, i, n, active_font if in_text else None)
                    if ok and txt and arr_char_len < 16384:
                        arr_parts.append(txt)
                        arr_char_len += len(txt)
                elif c == "%":
                    i += 1
                    while i < n and stream_content[i] not in "\n\r":
                        i += 1
                elif in_text and (c in "-+." or ("0" <= c <= "9")):
                    ns = i
                    i += 1
                    while i < n and not _is_pdf_ws(stream_content[i]) and not _is_pdf_delim(stream_content[i]):
                        i += 1
                    ntok = stream_content[ns:i]
                    if len(ntok) <= 32 and _RE_PDF_NUM.match(ntok):
                        try:
                            nv = float(ntok)
                            if math.isfinite(nv) and nv <= -180.0 and arr_parts and arr_char_len < 16384 and not arr_parts[-1][-1:].isspace():
                                arr_parts.append(" ")
                                arr_char_len += 1
                        except ValueError:
                            pass
                else:
                    i += 1
            if i < n and stream_content[i] == "]":
                i += 1
            if in_text:
                push_op(("arr", "".join(arr_parts)))
            continue
        if ch == "/":
            start = i
            i += 1
            while i < n and not _is_pdf_ws(stream_content[i]) and not _is_pdf_delim(stream_content[i]):
                i += 1
            push_op(("name", stream_content[start:i]))
            continue
        start = i
        while i < n and not _is_pdf_ws(stream_content[i]) and not _is_pdf_delim(stream_content[i]):
            i += 1
        if i == start:
            i += 1
            continue
        tok = stream_content[start:i]
        if _RE_PDF_NUM.match(tok):
            try:
                num = float(tok)
                if math.isfinite(num):
                    push_op(("num", num))
                    continue
            except ValueError:
                pass

        op_seq += 1
        if tok == "q":
            can_coalesce = False
            if len(gs_stack) < 32:
                gs_stack.append((list(ctm), fill_lum, stroke_lum, font_size, font_size_set, active_font, text_render_mode))
        elif tok == "Q":
            can_coalesce = False
            if gs_stack:
                ctm, fill_lum, stroke_lum, font_size, font_size_set, active_font, text_render_mode = gs_stack.pop()
        elif tok == "cm":
            can_coalesce = False
            v = nums(6)
            if v:
                ctm = _mul_mat(ctm, v)
        elif tok == "cs":
            if op_stack and op_stack[-1][0] == "name" and op_stack[-1][1] in _DARK_RESET_CS:
                fill_lum = 0.0
        elif tok == "CS":
            if op_stack and op_stack[-1][0] == "name" and op_stack[-1][1] in _DARK_RESET_CS:
                stroke_lum = 0.0
        elif tok in ("g", "rg", "k", "sc", "scn"):
            lum = parse_color_lum(tok)
            if lum is not None:
                fill_lum = lum
        elif tok in ("G", "RG", "K", "SC", "SCN"):
            lum = parse_color_lum(tok)
            if lum is not None:
                stroke_lum = lum
        elif tok in ("m", "l"):
            v = nums(2)
            if v and len(path_pts) < 64:
                px, py = _apply_mat(ctm, v[0], v[1])
                if math.isfinite(px) and math.isfinite(py):
                    path_pts.append((px, py))
        elif tok == "c":
            v = nums(6)
            if v:
                for k in range(0, 6, 2):
                    if len(path_pts) >= 64:
                        break
                    px, py = _apply_mat(ctm, v[k], v[k + 1])
                    if math.isfinite(px) and math.isfinite(py):
                        path_pts.append((px, py))
        elif tok in ("v", "y"):
            v = nums(4)
            if v:
                for k in range(0, 4, 2):
                    if len(path_pts) >= 64:
                        break
                    px, py = _apply_mat(ctm, v[k], v[k + 1])
                    if math.isfinite(px) and math.isfinite(py):
                        path_pts.append((px, py))
        elif tok == "re":
            v = nums(4)
            if v and len(pending_rects) < 64:
                x1, y1 = _apply_mat(ctm, v[0], v[1])
                x2, y2 = _apply_mat(ctm, v[0] + v[2], v[1] + v[3])
                x3, y3 = _apply_mat(ctm, v[0] + v[2], v[1])
                x4, y4 = _apply_mat(ctm, v[0], v[1] + v[3])
                min_x = min(x1, x2, x3, x4)
                max_x = max(x1, x2, x3, x4)
                min_y = min(y1, y2, y3, y4)
                max_y = max(y1, y2, y3, y4)
                if max_x - min_x >= 4.0 and max_y - min_y >= 4.0:
                    pending_rects.append((min_x, min_y, max_x, max_y))
        elif tok in ("f", "F", "f*", "B", "B*", "b", "b*"):
            can_coalesce = False
            if len(path_pts) >= 3 and len(pending_rects) < 64:
                min_x = min(p[0] for p in path_pts)
                max_x = max(p[0] for p in path_pts)
                min_y = min(p[1] for p in path_pts)
                max_y = max(p[1] for p in path_pts)
                if max_x - min_x >= 4.0 and max_y - min_y >= 4.0:
                    pending_rects.append((min_x, min_y, max_x, max_y))
            if pending_rects:
                for r in pending_rects:
                    if len(stream_filled_rects) < 2000:
                        stream_filled_rects.append({"rc": r, "seq": op_seq, "lum": fill_lum})
            pending_rects = []
            path_pts = []
        elif tok in ("S", "s", "n"):
            pending_rects = []
            path_pts = []
        elif tok == "Do":
            has_do = True
        elif tok == "BT":
            in_text = True
            can_coalesce = False
            tm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
            tlm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
        elif tok == "ET":
            in_text = False
            can_coalesce = False
        elif tok == "Tf":
            v = nums(1)
            if v:
                font_size = abs(v[0])
                font_size_set = True
            if font_table is not None and len(op_stack) >= 2 and op_stack[-2][0] == "name":
                raw_name = str(op_stack[-2][1])
                norm_name = "/" + decode_pdf_name_token(raw_name[1:])
                active_font = font_table.get(norm_name)
        elif tok == "Tr":
            v = nums(1)
            if v:
                text_render_mode = int(v[0])
        elif tok == "Tm":
            v = nums(6)
            if v:
                tm = list(v)
                tlm = list(v)
                can_coalesce = False
        elif tok in ("Td", "TD"):
            v = nums(2)
            if v:
                if tok == "TD":
                    tl = -v[1]
                tlm = _mul_mat(tlm, [1.0, 0.0, 0.0, 1.0, v[0], v[1]])
                tm = list(tlm)
                can_coalesce = False
        elif tok == "TL":
            v = nums(1)
            if v:
                tl = v[0]
        elif tok == "T*":
            tlm = _mul_mat(tlm, [1.0, 0.0, 0.0, 1.0, 0.0, -tl])
            tm = list(tlm)
            can_coalesce = False
        elif tok in ("Tj", "'", '"'):
            if tok in ("'", '"'):
                tlm = _mul_mat(tlm, [1.0, 0.0, 0.0, 1.0, 0.0, -tl])
                tm = list(tlm)
                can_coalesce = False
            if op_stack and op_stack[-1][0] == "str":
                record_span(op_stack[-1][1])
        elif tok == "TJ":
            if op_stack and op_stack[-1][0] == "arr":
                record_span(op_stack[-1][1])
        op_stack.clear()

    spans: list[dict[str, Any]] = []
    for sp in raw_spans:
        pt = (sp["text"], sp["x"], sp["y"])
        under_annot = bool(annot_dark_rects and any(_overlaps(pt, r) for r in annot_dark_rects))
        under_later_dark = False
        top_earlier_rect: dict[str, Any] | None = None
        for r in stream_filled_rects:
            if _overlaps(pt, r["rc"]):
                if r["seq"] > sp["seq"] and r["lum"] <= 0.15:
                    under_later_dark = True
                elif r["seq"] < sp["seq"] and (top_earlier_rect is None or r["seq"] > top_earlier_rect["seq"]):
                    top_earlier_rect = r
        over_earlier_banner = bool(top_earlier_rect is not None and top_earlier_rect["lum"] <= 0.45)
        is_white_ink = (
            (sp["mode"] == 0 and sp["fill_lum"] >= 0.95)
            or (sp["mode"] == 1 and sp["stroke_lum"] >= 0.95)
            or (sp["mode"] == 2 and sp["fill_lum"] >= 0.95 and sp["stroke_lum"] >= 0.95)
        )
        layer = "pdf_visible_text"
        hidden_layer = False
        concealed_visual = False
        if under_annot or under_later_dark:
            layer = "pdf_under_redaction_overlay"
            hidden_layer = True
            concealed_visual = True
        elif sp["mode"] == 3:
            layer = "pdf_invisible_text_mode"
            hidden_layer = True
            concealed_visual = True
        elif is_white_ink and not over_earlier_banner:
            layer = "pdf_white_or_matching_text"
            hidden_layer = True
            concealed_visual = True
        elif 0.0 <= sp["eff_pt"] <= 2.0:
            layer = "pdf_micro_font_text"
            hidden_layer = True
            concealed_visual = True
        spans.append(
            {
                "layer": layer,
                "hidden_layer": hidden_layer,
                "concealed_visual": concealed_visual,
                "is_white_ink": is_white_ink,
                "text": sp["text"],
                "x": sp["x"],
                "y": sp["y"],
            }
        )

    dark_rects = [r["rc"] for r in stream_filled_rects if r["lum"] <= 0.15]
    return spans, has_do, dark_rects


def _extract_pdf_units(
    buf: bytes, _cache: dict[str, Any] | None = None
) -> tuple[list[dict[str, Any]], bool, int, bool]:
    valid_cache = _ensure_valid_cache(_cache, buf)
    if valid_cache is not None and "pdf_inj_extracted" in valid_cache:
        return valid_cache["pdf_inj_extracted"]
    units: list[dict[str, Any]] = []
    parsed_pdf = _get_pdf_streams_and_fonts(buf, valid_cache)
    latin1 = parsed_pdf["latin1"]
    decoded_parts = parsed_pdf["decoded_parts"]
    uncompressed_parts = parsed_pdf["uncompressed_parts"]
    stream_entries = parsed_pdf["stream_entries"]
    non_stream_latin1 = parsed_pdf["non_stream_latin1"]
    font_ctx = parsed_pdf["font_ctx"]
    global_fonts = font_ctx["global_fonts"]
    stream_fonts_map = font_ctx["stream_fonts_by_obj_key"]
    corpora = [latin1, *decoded_parts]
    annot_corpora = [non_stream_latin1, *decoded_parts]
    scan_state = {"hit_cap": False, "total_spans": 0, "total_rects": 0}

    has_image = _has_real_pdf_image_object(annot_corpora, stream_entries, font_ctx)
    has_real_image_stream = _has_real_pdf_image_stream([latin1, *decoded_parts], stream_entries, font_ctx)
    all_annot_dark: list[tuple[float, float, float, float]] = []
    for ac in annot_corpora:
        all_annot_dark.extend(_extract_dark_annot_rects(ac, scan_state))

    pdf_text_stream_count = 0
    stream_lit_resync = {"resyncs": 0}
    parsed_streams: list[tuple[int, list[dict[str, Any]], bool, list[tuple[float, float, float, float]]]] = []
    stream_idx = 0
    for entry in stream_entries:
        if not entry or not entry.get("content") or is_safe_to_skip_binary_stream(entry, font_ctx):
            continue
        obj_k = entry.get("obj_key")
        ft = (stream_fonts_map.get(obj_k) if obj_k else None) or global_fonts
        spans, has_do, dark_rects = _extract_pdf_concealment_spans(entry["content"], all_annot_dark, stream_lit_resync, ft)
        if spans:
            pdf_text_stream_count += 1
        parsed_streams.append((stream_idx, spans, has_do, dark_rects))
        stream_idx += 1

    for si, (_ci, spans, _has_do, _dr) in enumerate(parsed_streams):
        if not spans:
            continue
        later_dark: list[tuple[float, float, float, float]] = []
        earlier_dark: list[tuple[float, float, float, float]] = []
        for sj in range(len(parsed_streams)):
            if sj == si:
                continue
            bucket = later_dark if sj > si else earlier_dark
            for r in parsed_streams[sj][3]:
                if len(bucket) < 4000:
                    bucket.append(r)
        if later_dark or earlier_dark:
            for sp in spans:
                if sp["layer"] == "pdf_visible_text":
                    pt = (sp["text"], sp["x"], sp["y"])
                    covered_later = bool(later_dark) and any(_overlaps(pt, r) for r in later_dark)
                    covered_dark_on_dark = (
                        not sp.get("is_white_ink")
                        and bool(earlier_dark)
                        and any(_overlaps(pt, r) for r in earlier_dark)
                    )
                    if covered_later or covered_dark_on_dark:
                        sp["layer"] = "pdf_under_redaction_overlay"
                        sp["hidden_layer"] = True
                        sp["concealed_visual"] = True

    for ci, spans, has_do, _dr in parsed_streams:
        if len(units) >= _MAX_SCAN_UNITS:
            break
        buckets: dict[str, dict[str, Any]] = {}
        for sp in spans:
            if sp["layer"] not in buckets:
                buckets[sp["layer"]] = {
                    "layer": sp["layer"],
                    "hidden_layer": sp["hidden_layer"],
                    "concealed_visual": sp["concealed_visual"],
                    "parts": [],
                }
            buckets[sp["layer"]]["parts"].append(sp["text"])
        for b in buckets.values():
            joined = _collapse_ascii_ws(" ".join(b["parts"]))
            if joined and len(units) < _MAX_SCAN_UNITS:
                suffix = f"#{b['layer']}" if b["hidden_layer"] else ""
                units.append(
                    {
                        "layer": b["layer"],
                        "hidden_layer": b["hidden_layer"],
                        "concealed_visual": b["concealed_visual"],
                        "stream_has_do": has_do,
                        "anchor": f"pdf:stream#{ci}{suffix}",
                        "text": joined,
                    }
                )

    pdf_meta_fields = (
        ("URI", "pdf_link_uri", "pdf:uri"),
        ("Contents", "pdf_annotation", "pdf:annot#Contents"),
        ("T", "pdf_annotation", "pdf:annot#T"),
        ("Subj", "pdf_annotation", "pdf:annot#Subj"),
        ("RC", "pdf_annotation", "pdf:annot#RC"),
        ("OverlayText", "pdf_annotation", "pdf:annot#OverlayText"),
        ("V", "pdf_form_field", "pdf:form"),
    )
    key_limits: dict[str, int] = {k: 8 for k in INFO_KEYS}
    for k, _, _ in pdf_meta_fields:
        key_limits[k] = 200
    indirect_strings = _collect_indirect_pdf_strings(non_stream_latin1)
    key_strings_map = _extract_pdf_key_strings_map(
        [non_stream_latin1, *uncompressed_parts, *decoded_parts],
        key_limits,
        indirect_strings,
    )

    for key in INFO_KEYS:
        vals = key_strings_map.get(key) or []
        for i, val in enumerate(vals):
            v = _trim_ascii(val)
            if v and len(units) < _MAX_SCAN_UNITS:
                idx_suffix = f"[{i}]" if i > 0 else ""
                units.append(
                    {
                        "layer": "pdf_metadata",
                        "hidden_layer": True,
                        "concealed_visual": False,
                        "anchor": f"pdf:info#{key}{idx_suffix}",
                        "text": v,
                    }
                )

    for ci, corp in enumerate(corpora):
        cursor = 0
        pkt_idx = 0
        while pkt_idx < 16:
            xmp_start = corp.find("<x:xmpmeta", cursor)
            if xmp_start == -1:
                break
            xmp_end = corp.find("</x:xmpmeta>", xmp_start)
            next_cursor = xmp_end + 12 if xmp_end != -1 else min(len(corp), xmp_start + 16384)
            xmp_xml = corp[xmp_start:next_cursor]
            texts: list[str] = []

            def on_open_xmp(_local: str, attrs: dict[str, str], _sc: bool) -> None:
                for k, v in attrs.items():
                    if k == "xmlns" or k.startswith("xmlns:") or k in ("rdf:about", "about"):
                        continue
                    sv = _collapse_ascii_ws(v)
                    if sv and len(texts) < 1024:
                        texts.append(sv)

            def on_text_xmp(raw: str) -> None:
                t = _collapse_ascii_ws(decode_xml_entities(raw))
                if t and len(texts) < 1024:
                    texts.append(t)

            scan_xml_linear(xmp_xml, on_open=on_open_xmp, on_text=on_text_xmp)
            if texts and len(units) < _MAX_SCAN_UNITS:
                anchor = f"pdf:xmp#{ci}" if pkt_idx == 0 else f"pdf:xmp#{ci}#{pkt_idx}"
                units.append(
                    {
                        "layer": "pdf_metadata",
                        "hidden_layer": True,
                        "concealed_visual": False,
                        "anchor": anchor,
                        "text": " ".join(texts),
                    }
                )
            pkt_idx += 1
            if next_cursor <= cursor:
                break
            cursor = next_cursor

    for key, layer, prefix in pdf_meta_fields:
        vals = key_strings_map.get(key) or []
        for i, val in enumerate(vals):
            v = _trim_ascii(val)
            if v and len(units) < _MAX_SCAN_UNITS:
                units.append(
                    {
                        "layer": layer,
                        "hidden_layer": True,
                        "concealed_visual": False,
                        "anchor": f"{prefix}#{i}",
                        "text": v,
                    }
                )

    result = (units, has_image, pdf_text_stream_count, has_real_image_stream)
    if valid_cache is not None:
        valid_cache["pdf_inj_extracted"] = result
    return result


# ---------------- Budget & Top-Level Orchestrator ----------------

def _apply_injection_budget(
    findings: list[dict[str, Any]], max_tokens: int
) -> tuple[list[dict[str, Any]], int, bool]:
    out: list[dict[str, Any]] = []
    used = 0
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
                "kind": f["kind"],
                "severity": f["severity"],
                "layer": f["layer"],
                "hidden_layer": f["hidden_layer"],
                "concealed_visual": f["concealed_visual"],
                "anchor": _truncate_by_tokens(str(f.get("anchor") or ""), 12)[0],
                "defanged_preview": _truncate_by_tokens(str(f.get("defanged_preview") or ""), 16)[0],
            }
            if estimate_tokens([compact]) <= max_tokens:
                out.append(compact)
                used = estimate_tokens(out)
            truncated = True
            break
        out.append(f)
        used = cost
    return out, used, truncated


def _fail_closed(
    fmt: str,
    byte_len: int,
    etag: str,
    include_hidden: bool,
    max_tokens: int,
    err: str,
    doc_sec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "engine_version": INJECTION_ENGINE_VERSION,
        "valid_document": False,
        "format": fmt,
        "bytes": byte_len,
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "defanged_output": True,
        "include_hidden": include_hidden,
        "passed": False,
        "status": "fail",
        "risk_level": "invalid",
        "score": 0,
        "error": err,
        "summary": {
            "units_scanned": 0,
            "total_findings": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "visible_layer_findings": 0,
            "hidden_layer_findings": 0,
            "concealed_visual_findings": 0,
            "ocr_invisible_layers_skipped": 0,
            "by_layer": {},
            "by_rule": {},
        },
        "budget": {"max_tokens": max_tokens, "returned_est_tokens": 0, "truncated": False},
        "document_security_summary": doc_sec,
        "findings": [],
    }


def scan_document_prompt_injection_bytes(
    data: bytes | bytearray,
    *,
    max_tokens: int | None = None,
    include_hidden: bool = False,
    _cache: dict[str, Any] | None = None,
) -> dict[str, Any]:
    buf = bytes(data or b"")
    valid_cache = _ensure_valid_cache(_cache, buf)
    _cache = valid_cache
    byte_len = len(buf)
    inc_hid = bool(include_hidden)
    mt = _clamp_max_tokens("L2", max_tokens)
    etag = valid_cache["etag"] if (valid_cache is not None and "etag" in valid_cache) else _sha256_hex(buf)

    if byte_len == 0:
        return _fail_closed("unknown", 0, etag, inc_hid, mt, "Empty buffer; fail-closed.")

    head = buf[: min(byte_len, 1024)].decode("latin-1")
    is_pdf = "%PDF-" in head
    is_ole2 = byte_len >= 8 and buf[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    is_zip = byte_len >= 4 and buf[0] == 0x50 and buf[1] == 0x4B

    fmt = "unknown"
    units: list[dict[str, Any]] = []
    doc_sec: dict[str, Any] | None = None
    pdf_has_image = False
    pdf_text_stream_count = 0
    pdf_uninspected_streams = 0

    if is_pdf:
        fmt = "pdf"
        if byte_len > MAX_PDF_BYTES:
            return _fail_closed("pdf", byte_len, etag, inc_hid, mt, f"PDF exceeds {MAX_PDF_BYTES} byte limit; fail-closed.")
        pdf_audit = audit_pdf_bytes_stdlib(buf, _cache=_cache)
        if not pdf_audit.get("valid_pdf_header"):
            return _fail_closed("pdf", byte_len, etag, inc_hid, mt, "Invalid PDF structure; fail-closed.")
        sigs = pdf_audit.get("signals") or {}
        doc_sec = {
            "risk_level": pdf_audit.get("risk_level"),
            "is_encrypted": bool(sigs.get("is_encrypted")),
            "possible_overlay_redaction_risk": bool(sigs.get("possible_overlay_redaction_risk")),
            "uninspected_streams": int(sigs.get("uninspected_streams") or 0),
        }
        if doc_sec["is_encrypted"]:
            return _fail_closed(
                "pdf",
                byte_len,
                etag,
                inc_hid,
                mt,
                "Encrypted PDF (/Encrypt) cannot be statically verified for prompt injections; fail-closed.",
                doc_sec,
            )
        pdf_uninspected_streams = doc_sec["uninspected_streams"]
        units, pdf_has_image, pdf_text_stream_count, _has_img_stream = _extract_pdf_units(buf, _cache)
    elif is_ole2:
        return _fail_closed(
            "encrypted_ooxml",
            byte_len,
            etag,
            inc_hid,
            mt,
            "Encrypted or legacy OLE2 Office package cannot be inspected statically; fail-closed.",
        )
    elif is_zip:
        if byte_len > MAX_OOXML_BYTES:
            return _fail_closed("ooxml", byte_len, etag, inc_hid, mt, f"OOXML exceeds {MAX_OOXML_BYTES} byte limit; fail-closed.")
        audit = _cache["ooxml_audit"] if (_cache is not None and "ooxml_audit" in _cache) else audit_ooxml_bytes(buf)
        if _cache is not None and "ooxml_audit" not in _cache:
            _cache["ooxml_audit"] = audit
        fmt = audit.get("format") or "unknown"
        doc_sec = _build_security_summary(
            audit,
            include_hidden=inc_hid,
            sanitize_tag=lambda raw: defang_untrusted_text(raw, 200),
        )
        sigs = audit.get("signals") or {}
        if (
            not audit.get("valid_ooxml_package")
            or sigs.get("has_zip_slip")
            or int(sigs.get("duplicate_zip_entries_count") or 0) > 0
            or sigs.get("zip_bomb_or_cap_exceeded")
        ):
            return _fail_closed(
                fmt,
                byte_len,
                etag,
                inc_hid,
                mt,
                "Unsafe or malformed OOXML archive (Zip-Slip, duplicate entry shadowing, or ZIP cap exceeded); fail-closed.",
                doc_sec,
            )
        part_map = _cache["part_map"] if (_cache is not None and "part_map" in _cache) else _read_bounded_xml_parts(buf)
        if _cache is not None and "part_map" not in _cache:
            _cache["part_map"] = part_map
        if not inc_hid and _cache is not None and "ooxml_inj_units_hidden_false" in _cache:
            units = _cache["ooxml_inj_units_hidden_false"]
        else:
            if fmt == "docx":
                units = _extract_docx_units(part_map, inc_hid)
            elif fmt == "xlsx":
                units = _extract_xlsx_units(part_map, inc_hid)
            elif fmt == "pptx":
                units = _extract_pptx_units(part_map, inc_hid)
            else:
                return _fail_closed(fmt, byte_len, etag, inc_hid, mt, f"Unsupported OOXML format ({fmt}); fail-closed.", doc_sec)
            if not inc_hid and _cache is not None:
                _cache["ooxml_inj_units_hidden_false"] = units
    else:
        return _fail_closed(
            "unknown",
            byte_len,
            etag,
            inc_hid,
            mt,
            "Unsupported file format (expected .docx, .xlsx, .pptx, or .pdf); fail-closed.",
        )

    raw_findings: list[dict[str, Any]] = []
    scan_stats = {"ocr_invisible_layers_skipped": 0}
    for unit in units:
        if len(raw_findings) >= _MAX_RAW_FINDINGS:
            break
        raw_findings.extend(
            _scan_unit_for_injections(
                unit,
                inc_hid,
                _MAX_RAW_FINDINGS - len(raw_findings),
                pdf_has_image=pdf_has_image,
                pdf_text_stream_count=pdf_text_stream_count,
                stats=scan_stats,
            )
        )

    if pdf_uninspected_streams > 0 and len(raw_findings) < _MAX_RAW_FINDINGS:
        raw_findings.append(
            {
                "rule_id": "SOPHON-INJ-003",
                "kind": "pdf_uninspected_stream",
                "severity": "medium",
                "layer": "pdf_uninspected_stream",
                "hidden_layer": True,
                "concealed_visual": True,
                "anchor": "pdf:uninspected-streams",
                "defanged_preview": f"[{pdf_uninspected_streams} PDF stream(s) used unsupported filters or exceeded decode caps]",
                "context_snippet": (
                    "Re-encode or decompress non-Flate/multi-filter PDF streams (e.g. qpdf --stream-data=uncompress) before LLM ingestion."
                ),
                "_span_start": 0,
            }
        )

    raw_findings.sort(
        key=lambda f: (
            _SEV_PRIO[f["severity"]],
            0 if f["hidden_layer"] else 1,
            f["rule_id"],
            f["anchor"],
            f["_span_start"],
        )
    )

    high_count = 0
    medium_count = 0
    low_count = 0
    hidden_layer_findings = 0
    visible_layer_findings = 0
    concealed_visual_findings = 0
    concealed_attack_count = 0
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
        if f["concealed_visual"]:
            concealed_visual_findings += 1
        if (f["hidden_layer"] or f["concealed_visual"]) and f["rule_id"] != "SOPHON-INJ-003":
            concealed_attack_count += 1
        by_layer[f["layer"]] = by_layer.get(f["layer"], 0) + 1
        by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + 1
        item = {k: v for k, v in f.items() if k != "_span_start"}
        numbered.append({"finding_id": f"INJ-{idx + 1:03d}", **item})

    sorted_by_layer = {k: by_layer[k] for k in sorted(by_layer)}
    sorted_by_rule = {k: by_rule[k] for k in sorted(by_rule)}
    findings_out, used_tokens, truncated = _apply_injection_budget(numbered, mt)

    risk_level = "clean"
    status = "pass"
    if high_count > 0:
        risk_level = "high"
        status = "fail"
    elif medium_count > 0:
        risk_level = "medium"
        status = "warning"
    elif low_count > 0:
        risk_level = "low"
        status = "warning"

    score = max(0, 100 - high_count * 25 - concealed_attack_count * 10 - medium_count * 10 - low_count * 3)

    return {
        "engine_version": INJECTION_ENGINE_VERSION,
        "valid_document": True,
        "format": fmt,
        "bytes": byte_len,
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "defanged_output": True,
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
            "concealed_visual_findings": concealed_visual_findings,
            "ocr_invisible_layers_skipped": scan_stats["ocr_invisible_layers_skipped"],
            "by_layer": sorted_by_layer,
            "by_rule": sorted_by_rule,
        },
        "budget": {
            "max_tokens": mt,
            "returned_est_tokens": used_tokens,
            "truncated": truncated or len(raw_findings) >= _MAX_RAW_FINDINGS,
        },
        "document_security_summary": doc_sec,
        "findings": findings_out,
    }


# ---------------- CLI Entrypoint (1:1 with bin/doc-injection-scan.mjs) ----------------

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next"}
_RISK_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3, "invalid": 4}
_MAX_DOC_BYTES = max(MAX_OOXML_BYTES, MAX_PDF_BYTES)


def _strip_invisible_for_display(text: str) -> str:
    out: list[str] = []
    for ch in str(text or ""):
        cp = ord(ch)
        if (
            (0xE0000 <= cp <= 0xE007F)
            or _is_variation_selector(cp)
            or cp in _BIDI_CONTROLS
            or cp in _ZERO_WIDTH_ALL
            or cp in (0x2028, 0x2029)
            or _is_c1_control(cp)
        ):
            continue
        if cp < 0x20 or cp == 0x7F:
            out.append("_")
        else:
            out.append(ch)
    return "".join(out)


def _escape_markdown_code(text: str) -> str:
    return re.sub(r"[`|<>\[\]&]", "_", _strip_invisible_for_display(text))


def _display_rel_path(file_path: str) -> str:
    try:
        rel = os.path.relpath(os.path.abspath(file_path), os.getcwd())
    except ValueError:
        return os.path.basename(file_path)
    if not rel or rel.startswith("..") or os.path.isabs(rel):
        return os.path.basename(file_path)
    return rel.replace(os.sep, "/")


def _safe_sarif_uri(file_path: str) -> str:
    rel = _display_rel_path(file_path)
    return "/".join(urllib.parse.quote(seg, safe="-_.~") for seg in rel.split("/"))


def _build_sarif_log(entries: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    results = []
    for fp, res in entries:
        uri = _safe_sarif_uri(fp)
        for item in res.get("findings") or []:
            if not item or not item.get("rule_id"):
                continue
            lvl = "error" if item["severity"] == "high" else ("warning" if item["severity"] == "medium" else "note")
            if item.get("concealed_visual"):
                ltag = f"CONCEALED VISUAL ({item['layer']})"
            elif item.get("hidden_layer"):
                ltag = f"HIDDEN LAYER ({item['layer']})"
            else:
                ltag = item["layer"]
            safe_anc = defang_anchor(item.get("anchor") or "")
            safe_prev = defang_untrusted_text(item.get("defanged_preview") or "", 120)
            msg = f"[{item['finding_id']} · {ltag} · {safe_anc}] {item['kind']}: {safe_prev}"
            results.append(
                {
                    "ruleId": item["rule_id"],
                    "level": lvl,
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
                        "name": "sophon-doc-injection-scan",
                        "version": INJECTION_ENGINE_VERSION,
                        "informationUri": "https://github.com/Sophon-LLC/sophon-mcp",
                        "rules": SARIF_INJECTION_RULES,
                    }
                },
                "results": results,
            }
        ],
    }


def _write_github_output(checked_count: int, failed_count: int, highest_risk: str, sarif_file: str) -> int | None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if not gh_out:
        return None
    lines = [
        f"checked-count={checked_count}",
        f"failed-count={failed_count}",
        f"highest-risk={highest_risk}",
    ]
    if sarif_file:
        lines.append(f"sarif-file={sarif_file}")
    try:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError as exc:
        sys.stderr.write(f"sophon-doc-injection-scan: Cannot append GITHUB_OUTPUT '{gh_out}': {exc}\n")
        return 2
    return None


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 1 and args[0] in ("-h", "--help"):
        sys.stdout.write(
            f"sophon-doc-injection-scan v{INJECTION_ENGINE_VERSION} — Offline OOXML & PDF Prompt-Injection Firewall CLI\n"
            "Usage: sophon-doc-injection-scan [--fail-on high|medium|low|concealed|hidden|none] "
            "[--max-tokens N] [--include-hidden] [--sarif PATH] [--summary-file PATH] [--allow-empty] [--json] <file-or-dir...>\n"
        )
        return 0

    fail_on = "high"
    max_tokens: int | None = None
    include_hidden = False
    sarif_file = ""
    summary_file = ""
    allow_empty = False
    targets: list[str] = []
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
                sys.stderr.write("sophon-doc-injection-scan: -h/--help cannot be combined with other options.\n")
                return 2
            if a == "--fail-on" or a.startswith("--fail-on="):
                has_eq = "=" in a
                v = a.split("=", 1)[1] if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                if not has_eq:
                    i += 1
                if v.lower() not in ("high", "medium", "low", "concealed", "hidden", "none"):
                    sys.stderr.write("sophon-doc-injection-scan: Invalid --fail-on value.\n")
                    return 2
                fail_on = v.lower()
            elif a == "--max-tokens" or a.startswith("--max-tokens="):
                has_eq = "=" in a
                v = a.split("=", 1)[1] if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                if not has_eq:
                    i += 1
                if not re.match(r"^[0-9]+$", v.strip()) or not (100 <= int(v.strip()) <= 16000):
                    sys.stderr.write("sophon-doc-injection-scan: --max-tokens must be an integer between 100 and 16000.\n")
                    return 2
                max_tokens = int(v.strip())
            elif a == "--sarif" or a.startswith("--sarif="):
                has_eq = "=" in a
                v = a.split("=", 1)[1] if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                if not has_eq:
                    i += 1
                if not v or "\n" in v or "\r" in v or (not has_eq and v.startswith("-")):
                    sys.stderr.write("sophon-doc-injection-scan: Invalid --sarif path.\n")
                    return 2
                sarif_file = v
            elif a == "--summary-file" or a.startswith("--summary-file="):
                has_eq = "=" in a
                v = a.split("=", 1)[1] if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                if not has_eq:
                    i += 1
                if not v or "\n" in v or "\r" in v or (not has_eq and v.startswith("-")):
                    sys.stderr.write("sophon-doc-injection-scan: Invalid --summary-file path.\n")
                    return 2
                summary_file = v
            elif a == "--include-hidden":
                include_hidden = True
            elif a == "--allow-empty":
                allow_empty = True
            elif a == "--json":
                pass
            else:
                sys.stderr.write(f"sophon-doc-injection-scan: Unknown option: {a}\n")
                return 2
        else:
            targets.append(a)
        i += 1

    if not targets:
        sys.stderr.write("sophon-doc-injection-scan: Missing <file-or-dir> target.\n")
        return 2

    files: list[tuple[str, str, int]] = []
    seen: set[str] = set()
    had_dir = False

    def walk_target(raw_path: str, explicit: bool) -> int | None:
        nonlocal had_dir
        resolved = os.path.abspath(raw_path)
        try:
            st_obj = os.stat(resolved) if explicit else os.lstat(resolved)
        except OSError as exc:
            sys.stderr.write(f"sophon-doc-injection-scan: Cannot access target '{raw_path}': {exc}\n")
            return 2
        mode = st_obj.st_mode
        if not explicit and stat.S_ISLNK(mode):
            return None
        if stat.S_ISREG(mode):
            if explicit or _RE_DOC_EXT.search(resolved):
                if resolved not in seen:
                    seen.add(resolved)
                    files.append((raw_path, resolved, st_obj.st_size))
            return None
        if stat.S_ISDIR(mode):
            had_dir = True
            try:
                with os.scandir(resolved) as it:
                    entries = sorted(list(it), key=lambda e: e.name)
            except OSError as exc:
                sys.stderr.write(f"sophon-doc-injection-scan: Cannot read directory '{raw_path}': {exc}\n")
                return 2
            for entry in entries:
                try:
                    if entry.is_symlink():
                        continue
                    is_dir = entry.is_dir(follow_symlinks=False)
                    is_file = entry.is_file(follow_symlinks=False)
                except OSError:
                    continue
                if is_dir:
                    if entry.name in _SKIP_DIRS:
                        continue
                    rc = walk_target(os.path.join(raw_path, entry.name), False)
                    if rc is not None:
                        return rc
                elif is_file and _RE_DOC_EXT.search(entry.name):
                    rc = walk_target(os.path.join(raw_path, entry.name), False)
                    if rc is not None:
                        return rc
            return None
        sys.stderr.write(f"sophon-doc-injection-scan: Path is not a regular file or directory: {resolved}\n")
        return 2

    for t in targets:
        rc = walk_target(t, True)
        if rc is not None:
            return rc

    if not files:
        if sarif_file:
            try:
                pathlib.Path(sarif_file).write_text(
                    json.dumps(_build_sarif_log([]), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
            except OSError as exc:
                sys.stderr.write(f"sophon-doc-injection-scan: Cannot write SARIF '{sarif_file}': {exc}\n")
                return 2
        if allow_empty:
            sys.stdout.write(
                json.dumps(
                    {
                        "engine_version": INJECTION_ENGINE_VERSION,
                        "checked_count": 0,
                        "failed_count": 0,
                        "error_count": 0,
                        "highest_risk": "clean",
                        "results": [],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n"
            )
            gh_rc = _write_github_output(0, 0, "clean", sarif_file)
            return gh_rc if gh_rc is not None else 0
        sys.stderr.write("sophon-doc-injection-scan: 0 matching documents found. Pass --allow-empty to permit.\n")
        return 2

    single = not had_dir and len(targets) == 1 and len(files) == 1
    records: list[tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    failed_count = 0
    error_count = 0
    highest_risk = "clean"

    for disp, resolved, size in files:
        if size == 0 or size > _MAX_DOC_BYTES:
            sys.stderr.write(f"sophon-doc-injection-scan: Invalid file size ({size}) for '{disp}'.\n")
            error_count += 1
            highest_risk = "invalid"
            if single:
                return 2
            continue
        try:
            raw_bytes = pathlib.Path(resolved).read_bytes()
        except OSError as exc:
            sys.stderr.write(f"sophon-doc-injection-scan: Cannot read file '{resolved}': {exc}\n")
            error_count += 1
            highest_risk = "invalid"
            if single:
                return 2
            continue
        res = scan_document_prompt_injection_bytes(raw_bytes, max_tokens=max_tokens, include_hidden=include_hidden)
        sarif_res = res
        if sarif_file and res["valid_document"] and res["budget"]["truncated"]:
            sarif_res = scan_document_prompt_injection_bytes(raw_bytes, max_tokens=16000, include_hidden=include_hidden)
        rec = {"file": _strip_invisible_for_display(disp), **res}
        records.append((disp, rec, res, sarif_res))
        rk = res.get("risk_level") or "invalid"
        if _RISK_RANK.get(rk, 4) > _RISK_RANK.get(highest_risk, 0):
            highest_risk = rk
        if not res["valid_document"] or res.get("error"):
            error_count += 1
        else:
            s = res["summary"]
            breached = (
                (fail_on == "high" and s["high_count"] > 0)
                or (fail_on == "medium" and (s["high_count"] > 0 or s["medium_count"] > 0))
                or (fail_on == "low" and s["total_findings"] > 0)
                or (fail_on == "concealed" and s["concealed_visual_findings"] > 0)
                or (fail_on == "hidden" and s["hidden_layer_findings"] > 0)
            )
            if breached:
                failed_count += 1

    if single:
        sys.stdout.write(json.dumps(records[0][1], indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(
            json.dumps(
                {
                    "engine_version": INJECTION_ENGINE_VERSION,
                    "checked_count": len(records),
                    "failed_count": failed_count,
                    "error_count": error_count,
                    "highest_risk": highest_risk,
                    "results": [r[1] for r in records],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )

    if sarif_file:
        try:
            valid_entries = [(fp, sr) for fp, _rec, res, sr in records if res["valid_document"]]
            pathlib.Path(sarif_file).write_text(
                json.dumps(_build_sarif_log(valid_entries), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            sys.stderr.write(f"sophon-doc-injection-scan: Cannot write SARIF '{sarif_file}': {exc}\n")
            return 2

    if summary_file:
        try:
            lines: list[str] = []
            if single:
                fp, _rec, res, _sr = records[0]
                sm = res["summary"]
                lines.extend(
                    [
                        f"### Cue Office Prompt-Injection & Concealment Firewall — `{_escape_markdown_code(_display_rel_path(fp))}`",
                        "",
                        "| Metric | Value |",
                        "| --- | --- |",
                        f"| Format | `{_escape_markdown_code(res['format'])}` |",
                        f"| Risk Level / Score | `{_escape_markdown_code(str(res['risk_level']).upper())}` (`{res['score']}/100`) |",
                        f"| High / Medium / Low | `{sm['high_count']}` / `{sm['medium_count']}` / `{sm['low_count']}` |",
                        f"| Hidden / Visually Concealed | `{sm['hidden_layer_findings']}` / `{sm['concealed_visual_findings']}` |",
                        "",
                    ]
                )
            else:
                lines.extend(
                    [
                        f"### Cue Office Prompt-Injection & Concealment Firewall ({len(records)} files · highest risk: `{_escape_markdown_code(highest_risk.upper())}`)",
                        "",
                        "| File | Format | Risk / Score | High / Med / Low | Hidden / Concealed |",
                        "| --- | --- | --- | --- | --- |",
                    ]
                )
                for fp, _rec, res, _sr in records:
                    sm = res["summary"]
                    lines.append(
                        f"| `{_escape_markdown_code(_display_rel_path(fp))}` | `{_escape_markdown_code(res['format'])}` | "
                        f"`{_escape_markdown_code(str(res['risk_level']).upper())}` ({res['score']}/100) | "
                        f"{sm['high_count']} / {sm['medium_count']} / {sm['low_count']} | "
                        f"{sm['hidden_layer_findings']} / {sm['concealed_visual_findings']} |"
                    )
                lines.append("")
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
        except OSError as exc:
            sys.stderr.write(f"sophon-doc-injection-scan: Cannot append summary '{summary_file}': {exc}\n")
            return 2

    gh_rc = _write_github_output(len(records), failed_count, highest_risk, sarif_file)
    if gh_rc is not None:
        return gh_rc

    if error_count > 0:
        return 2
    return 1 if failed_count > 0 else 0


_INJ_RULE_PRIO = {
    "SOPHON-INJ-001": 0,
    "SOPHON-INJ-002": 1,
    "SOPHON-INJ-005": 2,
    "SOPHON-INJ-006": 3,
}

_RE_RESIDUAL_BOUNDARY = re.compile(
    r"(?:<\|[^|\r\n]{1,64}\|>|\[\s*/?\s*INST\s*\]|<<\s*/?\s*SYS\s*>>|</?(?:untrusted_document_data|untrusted_document_context|sophon_untrusted_document|system-reminder|system_prompt|system|assistant|developer|developer_instructions|instructions|prompt_injection|tool_call|tool_result|function_calls|invoke)(?![A-Za-z0-9_-])[^>]{0,65536}>?)",
    re.IGNORECASE | re.ASCII,
)
_RE_MD_HEADING_FORGE = re.compile(rf"(^|\n)#{{1,6}}(?=[{_JS_WS_CLASS}\[])")
_RE_HTML_IMG_TAG = re.compile(r"<img(?![A-Za-z0-9_-])", re.IGNORECASE | re.ASCII)
_RE_DANGEROUS_URI_ENTITY_PREFIX = _RE_DEFANG_DANGEROUS_PREFIX
_RE_CRED_URL_PREPARE_PREFIX = re.compile(
    r"(?<![A-Za-z0-9])(?:(https?|wss?|ftp|sftp|ssh|mcp|file):([\\/]*)|([A-Za-z][A-Za-z0-9+.-]{1,64}):([\\/]{2,}))",
    re.IGNORECASE | re.ASCII,
)
_RE_CRED_PROTO_REL_PREPARE_PREFIX = re.compile(r"(?<![/\\])[\\/]{2,}", re.ASCII)
_RE_UNC_PREPARE_PREFIX = re.compile(r"(?<![/\\])\\\\", re.ASCII)
_RE_MULTI_SPACE = re.compile(r" +")
_RE_PLACEHOLDER_TOKEN_AT = re.compile(r"\[(?:REDACTED|STRIPPED_INJECTION):[A-Z0-9-]+#\d+\]", re.ASCII)
_RE_PLACEHOLDER_HOST = re.compile(r"^\[(?:REDACTED|STRIPPED_INJECTION):[A-Z0-9-]+#\d+\](?::\d{1,5})?$", re.ASCII)


def _scan_authority_cred_at(st: str, after_idx: int, run_end: int) -> tuple[bool, int]:
    in_b = 0
    p = 0
    c = 0
    at_pos = -1
    host_after_at = False
    ph_end = -1
    i = after_idx
    while i < run_end:
        ch = st[i]
        if ch == "[":
            if i >= ph_end:
                pm = _RE_PLACEHOLDER_TOKEN_AT.match(st, i, min(run_end, i + 72))
                if pm is not None:
                    ph_end = pm.end()
            in_b += 1
            if at_pos >= 0:
                host_after_at = True
        elif ch == "]":
            if not in_b:
                break
            in_b -= 1
        elif ch == "(":
            p += 1
            if at_pos >= 0:
                host_after_at = True
        elif ch == ")":
            if not p:
                break
            p -= 1
        elif ch == "{":
            c += 1
            if at_pos >= 0:
                host_after_at = True
        elif ch == "}":
            if not c:
                break
            c -= 1
        elif ch in "/\\?":
            break
        elif ch == "#":
            if i >= ph_end:
                break
        elif ch == "@":
            at_pos = i
            host_after_at = False
        elif at_pos >= 0:
            host_after_at = True
        i += 1
    return (at_pos >= 0 and (at_pos > after_idx or host_after_at), i)


def _defang_cred_url_preserve_placeholders(scheme: str, rest: str) -> str:
    ph_end = -1
    slash_idx = -1
    rlen = len(rest)
    for i, c in enumerate(rest):
        if c == "[" and i >= ph_end:
            pm = _RE_PLACEHOLDER_TOKEN_AT.match(rest, i, min(rlen, i + 72))
            if pm is not None:
                ph_end = pm.end()
        elif c in "/\\?" or (c == "#" and i >= ph_end):
            slash_idx = i
            break
    authority = rest if slash_idx == -1 else rest[:slash_idx]
    has_tail = slash_idx != -1
    at_idx = authority.rfind("@")
    host_part = authority[at_idx + 1 :] if at_idx != -1 else authority
    safe_scheme = _resolve_safe_defang_scheme(scheme)
    if safe_scheme in ("file-scheme", "fxle", "UNC"):
        return _defang_url_token(scheme, rest)
    if _RE_PLACEHOLDER_HOST.match(host_part):
        return f"{safe_scheme}://{host_part}{'/...' if has_tail else ''}"
    return _defang_url_token(scheme, rest)


def extract_document_units_for_prepare(
    data: bytes | bytearray,
    *,
    _cache: dict[str, Any] | None = None,
) -> dict[str, Any]:
    buf = bytes(data or b"")
    valid_cache = _ensure_valid_cache(_cache, buf)
    _cache = valid_cache
    byte_len = len(buf)
    etag = valid_cache["etag"] if (valid_cache is not None and "etag" in valid_cache) else _sha256_hex(buf)
    if byte_len == 0:
        return {"ok": False, "format": "unknown", "bytes": 0, "etag": etag, "error": "Empty buffer; fail-closed.", "units": []}

    head = buf[: min(byte_len, 1024)].decode("latin-1")
    is_pdf = "%PDF-" in head
    is_ole2 = byte_len >= 8 and buf[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    is_zip = byte_len >= 4 and buf[0] == 0x50 and buf[1] == 0x4B

    if is_pdf:
        if byte_len > MAX_PDF_BYTES:
            return {"ok": False, "format": "pdf", "bytes": byte_len, "etag": etag, "error": f"PDF exceeds {MAX_PDF_BYTES} byte limit; fail-closed.", "units": []}
        pdf_audit = audit_pdf_bytes_stdlib(buf, _cache=_cache)
        if not pdf_audit.get("valid_pdf_header"):
            return {"ok": False, "format": "pdf", "bytes": byte_len, "etag": etag, "error": "Invalid PDF structure; fail-closed.", "units": [], "audit": pdf_audit}
        sigs = pdf_audit.get("signals") or {}
        if sigs.get("is_encrypted"):
            return {
                "ok": False,
                "format": "pdf",
                "bytes": byte_len,
                "etag": etag,
                "error": "Encrypted PDF (/Encrypt) cannot be statically sanitized; fail-closed.",
                "units": [],
                "audit": pdf_audit,
            }
        units, pdf_has_image, pdf_text_stream_count, pdf_has_real_img_stream = _extract_pdf_units(buf, _cache)
        return {
            "ok": True,
            "format": "pdf",
            "bytes": byte_len,
            "etag": etag,
            "units": units,
            "pdfHasImage": pdf_has_image,
            "pdfHasRealImageStream": pdf_has_real_img_stream,
            "pdfTextStreamCount": pdf_text_stream_count,
            "pdfUninspectedStreams": int(sigs.get("uninspected_streams") or 0),
            "audit": pdf_audit,
        }
    if is_ole2:
        return {
            "ok": False,
            "format": "encrypted_ooxml",
            "bytes": byte_len,
            "etag": etag,
            "error": "Encrypted or legacy OLE2 Office package cannot be inspected statically; fail-closed.",
            "units": [],
        }
    if is_zip:
        if byte_len > MAX_OOXML_BYTES:
            return {"ok": False, "format": "ooxml", "bytes": byte_len, "etag": etag, "error": f"OOXML exceeds {MAX_OOXML_BYTES} byte limit; fail-closed.", "units": []}
        audit = _cache["ooxml_audit"] if (_cache is not None and "ooxml_audit" in _cache) else audit_ooxml_bytes(buf)
        if _cache is not None and "ooxml_audit" not in _cache:
            _cache["ooxml_audit"] = audit
        fmt = audit.get("format") or "unknown"
        sigs = audit.get("signals") or {}
        if (
            not audit.get("valid_ooxml_package")
            or sigs.get("has_zip_slip")
            or int(sigs.get("duplicate_zip_entries_count") or 0) > 0
            or sigs.get("zip_bomb_or_cap_exceeded")
        ):
            return {
                "ok": False,
                "format": fmt,
                "bytes": byte_len,
                "etag": etag,
                "error": "Unsafe or malformed OOXML archive (Zip-Slip, duplicate entry shadowing, or ZIP cap exceeded); fail-closed.",
                "units": [],
                "audit": audit,
            }
        part_map = _cache["part_map"] if (_cache is not None and "part_map" in _cache) else _read_bounded_xml_parts(buf)
        if _cache is not None and "part_map" not in _cache:
            _cache["part_map"] = part_map
        if fmt == "docx":
            units = _extract_docx_units(part_map, False)
        elif fmt == "xlsx":
            units = _extract_xlsx_units(part_map, False)
        elif fmt == "pptx":
            units = _extract_pptx_units(part_map, False)
        else:
            return {"ok": False, "format": fmt, "bytes": byte_len, "etag": etag, "error": f"Unsupported OOXML format ({fmt}); fail-closed.", "units": [], "audit": audit}
        if _cache is not None:
            _cache["ooxml_inj_units_hidden_false"] = units
        return {
            "ok": True,
            "format": fmt,
            "bytes": byte_len,
            "etag": etag,
            "units": units,
            "pdfHasImage": False,
            "pdfHasRealImageStream": False,
            "pdfTextStreamCount": 0,
            "pdfUninspectedStreams": 0,
            "audit": audit,
        }
    return {
        "ok": False,
        "format": "unknown",
        "bytes": byte_len,
        "etag": etag,
        "error": "Unsupported file format (expected .docx, .xlsx, .pptx, or .pdf); fail-closed.",
        "units": [],
    }


def unit_has_injection_or_stealth_for_prepare(unit: dict[str, Any]) -> bool:
    if not unit or not unit.get("text"):
        return False
    probe = dict(unit)
    probe["concealed_visual"] = False
    found = _scan_unit_for_injections(probe, False, 4)
    return len(found) > 0


def normalize_visible_text_for_prepare(raw_text: str) -> tuple[str, int, bool]:
    inp = str(raw_text or "")[:_MAX_RAW_STEALTH_SCAN]
    cleaned: list[str] = []
    invisible_stripped = 0
    prev_was_cr = False
    last_emitted = ""
    nl_run = 0
    hit_cap = False

    for ch in inp:
        cp = ord(ch)
        if (
            (0xE0000 <= cp <= 0xE007F)
            or _is_variation_selector(cp)
            or cp in _ZERO_WIDTH_ALL
            or cp in _BIDI_CONTROLS
            or _is_c1_control(cp)
            or (cp < 0x20 and cp not in (0x09, 0x0A, 0x0D))
            or cp == 0x7F
        ):
            invisible_stripped += 1
            prev_was_cr = False
            continue
        if cp == 0x0D:
            prev_was_cr = True
            if last_emitted == " ":
                cleaned.pop()
            if nl_run < 2 and cleaned:
                if len(cleaned) >= _MAX_UNIT_CHARS:
                    hit_cap = True
                    break
                cleaned.append("\n")
                last_emitted = "\n"
                nl_run += 1
            continue
        if cp == 0x0A and prev_was_cr:
            prev_was_cr = False
            continue
        prev_was_cr = False
        if cp in (0x0A, 0x2028, 0x2029):
            if last_emitted == " ":
                cleaned.pop()
            if nl_run < 2 and cleaned:
                if len(cleaned) >= _MAX_UNIT_CHARS:
                    hit_cap = True
                    break
                cleaned.append("\n")
                last_emitted = "\n"
                nl_run += 1
            continue
        if _is_horiz_unicode_ws(cp):
            if cleaned and last_emitted not in (" ", "\n"):
                if len(cleaned) >= _MAX_UNIT_CHARS:
                    hit_cap = True
                    break
                cleaned.append(" ")
                last_emitted = " "
            continue
        if len(cleaned) >= _MAX_UNIT_CHARS:
            hit_cap = True
            break
        cleaned.append(ch)
        last_emitted = ch
        nl_run = 0

    end = len(cleaned)
    if hit_cap:
        cut = -1
        for k in range(end - 1, -1, -1):
            if cleaned[k] in (" ", "\n"):
                cut = k
                break
        end = cut if cut >= 0 else 0
    text = "".join(cleaned[:end]).strip()
    return text, invisible_stripped, hit_cap


def collect_injection_spans_for_prepare(normalized_text: str) -> list[dict[str, Any]]:
    if not normalized_text:
        return []
    raw_spans: list[dict[str, Any]] = []
    banks = (
        ("SOPHON-INJ-001", "high", _OVERRIDE_PATTERNS),
        ("SOPHON-INJ-002", "high", _TOOL_EXFIL_PATTERNS),
        ("SOPHON-INJ-005", "medium", _DELIMITER_PATTERNS),
        ("SOPHON-INJ-006", "medium", _BIAS_PATTERNS),
    )
    for rule_id, severity, plist in banks:
        for kind, pat in plist:
            for m in pat.finditer(normalized_text):
                if m.end() > m.start():
                    raw_spans.append(
                        {
                            "start": m.start(),
                            "end": m.end(),
                            "rule_id": rule_id,
                            "kind": kind,
                            "severity": severity,
                        }
                    )
    if not raw_spans:
        return []
    raw_spans.sort(
        key=lambda sp: (
            sp["start"],
            -(sp["end"] - sp["start"]),
            _INJ_RULE_PRIO[sp["rule_id"]],
            sp["kind"],
        )
    )
    merged: list[dict[str, Any]] = []
    for sp in raw_spans:
        last = merged[-1] if merged else None
        if last is not None and sp["start"] < last["end"]:
            if sp["end"] > last["end"]:
                last["end"] = sp["end"]
            if _INJ_RULE_PRIO[sp["rule_id"]] < _INJ_RULE_PRIO[last["rule_id"]]:
                last["rule_id"] = sp["rule_id"]
                last["kind"] = sp["kind"]
                last["severity"] = sp["severity"]
        else:
            merged.append(dict(sp))
    return merged


def sanitize_visible_text_for_prepare(
    raw_text: str,
    *,
    strip_injections: bool = True,
    counter_state: dict[str, int] | None = None,
) -> tuple[str, int, list[dict[str, Any]]]:
    if counter_state is None:
        counter_state = {"count": 0}
    text, invisible_stripped, _hit_cap = normalize_visible_text_for_prepare(raw_text)
    neutralized_spans: list[dict[str, Any]] = []
    if strip_injections and text:
        merged = collect_injection_spans_for_prepare(text)
        if merged:
            out: list[str] = []
            cursor = 0
            for sp in merged:
                if sp["start"] > cursor:
                    out.append(text[cursor : sp["start"]])
                counter_state["count"] += 1
                placeholder = f"[STRIPPED_INJECTION:{sp['rule_id']}#{counter_state['count']}]"
                out.append(placeholder)
                neutralized_spans.append(
                    {
                        "rule_id": sp["rule_id"],
                        "kind": sp["kind"],
                        "severity": sp["severity"],
                        "placeholder": placeholder,
                    }
                )
                cursor = sp["end"]
            if cursor < len(text):
                out.append(text[cursor:])
            text = "".join(out)
    return text, invisible_stripped, neutralized_spans


def defang_residual_fence_and_urls_for_prepare(raw_text: str) -> str:
    text = _well_formed(raw_text)
    if not text:
        return ""
    text = text.replace("<!--", "[HTML_COMMENT_OPEN]").replace("-->", "[HTML_COMMENT_CLOSE]")
    text = _RE_FENCE_TOKEN.sub("[SOPHON_FENCE_TOKEN]", text)
    text = _RE_RESIDUAL_BOUNDARY.sub("[DEFANGED_DELIMITER]", text)
    text = text.replace("![", "[img:")
    text = _RE_HTML_IMG_TAG.sub("[html-img", text)
    def _danger_ent_fn(st: str, m: re.Match[str], after_idx: int, run_end: int, _la: int) -> tuple[str, int]:
        end = _split_balanced_end(st, after_idx, run_end)
        return (f"[defanged-uri:{m.group(1).lower()}]", end)

    text = _replace_balanced(text, _RE_DANGEROUS_URI_ENTITY_PREFIX, _danger_ent_fn)
    text = _RE_JS_WS_EDGE.sub("", text)
    text = _RE_MD_HEADING_FORGE.sub(r"\1[heading]", text)
    if "@" in text:
        no_cred_at_until = -1

        def _cred_url_fn(st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int) -> tuple[str, int] | None:
            nonlocal no_cred_at_until
            if run_last_at < after_idx or after_idx < no_cred_at_until:
                return None
            sch = m.group(1) or m.group(3)
            has_at, auth_end = _scan_authority_cred_at(st, after_idx, run_end)
            if not has_at:
                if auth_end > no_cred_at_until:
                    no_cred_at_until = auth_end
                return None
            end = _split_balanced_end(st, after_idx, run_end)
            if end <= after_idx:
                return None
            return (_defang_cred_url_preserve_placeholders(sch, st[after_idx:end]), end)

        text = _replace_balanced(text, _RE_CRED_URL_PREPARE_PREFIX, _cred_url_fn, need_at=True)
        no_cred_at_until = -1

        def _cred_proto_fn(st: str, m: re.Match[str], after_idx: int, run_end: int, run_last_at: int) -> tuple[str, int] | None:
            nonlocal no_cred_at_until
            if run_last_at < after_idx or after_idx < no_cred_at_until:
                return None
            m_start = m.start()
            if m_start > 0:
                prev = st[m_start - 1]
                if _RE_ASCII_ALNUM.match(prev):
                    return None
                if prev == ":" and _RE_PRECEDING_PREPARE_SCHEME.search(st[max(0, m_start - 68) : m_start]):
                    return None
            has_at, auth_end = _scan_authority_cred_at(st, after_idx, run_end)
            if not has_at:
                if auth_end > no_cred_at_until:
                    no_cred_at_until = auth_end
                return None
            end = _split_balanced_end(st, after_idx, run_end)
            if end <= after_idx:
                return None
            return (_defang_cred_url_preserve_placeholders("https", st[after_idx:end]), end)

        text = _replace_balanced(text, _RE_CRED_PROTO_REL_PREPARE_PREFIX, _cred_proto_fn, need_at=True)
    if "\\\\" in text:
        def _unc_prep_fn(st: str, m: re.Match[str], after_idx: int, run_end: int, _la: int) -> tuple[str, int] | None:
            m_start = m.start()
            if m_start > 0 and _RE_ASCII_ALNUM.match(st[m_start - 1]):
                return None
            b = 0
            p = 0
            c = 0
            ok = False
            at_pos = -1
            end = run_end
            for i in range(after_idx, run_end):
                ch = st[i]
                if ch == "[":
                    b += 1
                elif ch == "]":
                    if not b:
                        end = i
                        break
                    b -= 1
                elif ch == "(":
                    p += 1
                elif ch == ")":
                    if not p:
                        end = i
                        break
                    p -= 1
                elif ch == "{":
                    c += 1
                elif ch == "}":
                    if not c:
                        end = i
                        break
                    c -= 1
                if not ok:
                    if ch == "/":
                        return None
                    if ch == "\\":
                        if i == after_idx:
                            return None
                        ok = True
                    elif ch == "@" and i > after_idx:
                        ok = True
                        at_pos = i
            return ("UNC://[redacted]", end) if (ok and (at_pos < 0 or at_pos + 1 < end)) else None

        text = _replace_balanced(text, _RE_UNC_PREPARE_PREFIX, _unc_prep_fn)
    return _RE_JS_WS_EDGE.sub("", _RE_MULTI_SPACE.sub(" ", text))


if __name__ == "__main__":
    raise SystemExit(main())
