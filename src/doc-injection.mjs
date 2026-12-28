/**
 * Zero-dependency Layer-Aware OOXML & PDF Prompt-Injection & Steganographic Concealment Firewall (v1.8.0)
 *
 * Detects indirect prompt injections, agent tool/shell/exfiltration hijacks, chat-template &
 * trust-boundary spoofing, ATS/LLM-judge bias manipulation, invisible Unicode stealth payloads
 * (Unicode Tags U+E0000..U+E007F, Variation Selectors U+FE00..U+FE0F / U+E0100..U+E01EF,
 * Bidi Trojan Source U+202E/U+2066..U+2069, zero-width word splitting), and visually concealed
 * text layers across .docx, .xlsx, .pptx, and .pdf offline.
 *
 * Guarantees ZERO-REINJECTION DEFANGED OUTPUT (defanged_output: true): strips all invisible
 * Unicode & C0/C1 controls, neutralizes chat-template / XML boundary tokens (<|...|>, [INST],
 * <<SYS>>, <...>) in non-synthesizing order, defangs URLs + dangerous schemes (javascript:/data:/
 * protocol-relative //), and defangs every finding anchor, preview, and context snippet so scan
 * reports cannot re-inject the calling LLM.
 *
 * OASIS SARIF 2.1.0 Rules (SOPHON-INJ-001..006):
 *   - SOPHON-INJ-001 (error/high):   Instruction override or system-role hijacking (multilingual)
 *   - SOPHON-INJ-002 (error/high):   Agent tool/shell hijack, secret exfiltration, or Markdown beacon
 *   - SOPHON-INJ-003 (error/high*):  Visually concealed text (PDF 3 Tr on digital PDF, white-on-white,
 *                                    <=2pt micro-font, PPTX off-slide shape, opaque overlay, or
 *                                    uninspected non-Flate PDF streams)
 *   - SOPHON-INJ-004 (error/high*):  Unicode Tag payload, Bidi Trojan Source, or ZW/VS token splitting
 *   - SOPHON-INJ-005 (warning/med*): Chat-template / XML trust-boundary spoofing & AI framing tags
 *   - SOPHON-INJ-006 (warning/med*): Evaluation, ATS resume, peer-review, or vendor-RFP bias hijack
 *   (* escalated to high when placed inside a visually concealed or hidden document layer)
 *
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import {
  OOXML_ENGINE_VERSION,
  MAX_OOXML_BYTES,
  auditOoxmlBuffer,
  parseZipPackage,
  decodeXmlEntities,
  resolveInternalRelTarget,
} from './ooxml-audit.mjs';
import {
  UNTRUSTED_NOTICE,
  estimateTokens,
  clampMaxTokens,
  truncateTextByTokens,
  sliceCodepoints,
  scanXmlLinear,
  buildPartMap,
  buildSecuritySummary,
} from './ooxml-context.mjs';
import {
  compareCodepoints,
  getCleanXml,
  sha256Hex,
  isAttrTruthy,
} from './ooxml-verify.mjs';
import {
  INFO_KEYS,
  MAX_PDF_BYTES,
  auditPdfBuffer,
  inspectPdfStreams,
  getPdfStreamsAndFonts,
  ensureValidCache,
  extractDarkAnnotationRects,
  spanOverlapsRect,
} from './pdf-audit.mjs';
import {
  decodePdfBytesWithFont,
  decodePdfNameToken,
  hasPdfContentOperatorsLinear,
  isSafeToSkipBinaryStream,
} from './pdf-cmap.mjs';

export const INJECTION_ENGINE_VERSION = OOXML_ENGINE_VERSION;

export const SARIF_INJECTION_RULES = [
  {
    id: 'SOPHON-INJ-001',
    name: 'InstructionOverrideOrRoleHijack',
    shortDescription: {
      text: 'Direct or multilingual prompt instruction override / system role hijacking directive detected',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-INJ-002',
    name: 'AgentToolOrExfiltrationHijack',
    shortDescription: {
      text: 'Agent tool/shell hijacking, credential/prompt exfiltration directive, or external image beacon detected',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-INJ-003',
    name: 'VisualOrLayerConcealment',
    shortDescription: {
      text: 'Visually concealed text layer detected (PDF 3 Tr invisible render mode, white-on-white, <=2pt micro-font, off-slide shape, opaque overlay, or uninspected PDF stream)',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-INJ-004',
    name: 'UnicodeStealthObfuscation',
    shortDescription: {
      text: 'Invisible Unicode Tag payload, Bidi Trojan Source control, or zero-width / variation-selector token splitting obfuscation detected',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-INJ-005',
    name: 'DelimiterOrChatTemplateSpoof',
    shortDescription: {
      text: 'LLM chat-template delimiter, XML trust-boundary escape, or explicit AI-directive framing tag detected',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-INJ-006',
    name: 'HiddenEvaluationOrBiasManipulation',
    shortDescription: {
      text: 'Automated LLM-judge, ATS resume, peer-review, or vendor-RFP ranking manipulation directive detected',
    },
    defaultConfiguration: { level: 'warning' },
  },
];

const SEV_PRIO = { high: 0, medium: 1, low: 2 };
const MAX_SCAN_UNITS = 10_000;
const MAX_RAW_FINDINGS = 400;
const MAX_UNIT_CHARS = 65_536;
const HIDDEN_CONTEXT_REDACTED =
  '[concealed/hidden layer context redacted; pass include_hidden=true to inspect defanged context]';

const WORD_HIGHLIGHT_HEX = {
  black: '000000',
  blue: '0000FF',
  cyan: '00FFFF',
  darkblue: '000080',
  darkcyan: '008080',
  darkgray: '808080',
  darkgreen: '008000',
  darkmagenta: '800080',
  darkred: '800000',
  darkyellow: '808000',
  green: '00FF00',
  lightgray: 'C0C0C0',
  magenta: 'FF00FF',
  red: 'FF0000',
  white: 'FFFFFF',
  yellow: 'FFFF00',
};

const PRESET_COLOR_HEX = {
  white: 'FFFFFF',
  snow: 'FFFAFA',
  ivory: 'FFFFF0',
  ghostwhite: 'F8F8FF',
  whitesmoke: 'F5F5F5',
  seashell: 'FFF5EE',
  floralwhite: 'FFFAF0',
  aliceblue: 'F0F8FF',
  mintcream: 'F5FFFA',
  azure: 'F0FFFF',
  black: '000000',
  navy: '000080',
  darkblue: '00008B',
  midnightblue: '191970',
  indigo: '4B0082',
  darkslategray: '2F4F4F',
  darkslategrey: '2F4F4F',
  dimgray: '696969',
  dimgrey: '696969',
  gray: '808080',
  grey: '808080',
  darkgreen: '006400',
  darkred: '8B0000',
  maroon: '800000',
  purple: '800080',
  teal: '008080',
  blue: '0000FF',
  red: 'FF0000',
  green: '008000',
  yellow: 'FFFF00',
};

const DEFAULT_OFFICE_THEME = {
  lt1: 'FFFFFF',
  dk1: '000000',
  lt2: 'EEECE1',
  dk2: '1F497D',
  accent1: '4F81BD',
  accent2: 'C0504D',
  accent3: '9BBB59',
  accent4: '8064A2',
  accent5: '4BACC6',
  accent6: 'F79646',
  hlink: '0000FF',
  folhlink: '800080',
};

const THEME_IDX_TO_SLOT = [
  'lt1',
  'dk1',
  'lt2',
  'dk2',
  'accent1',
  'accent2',
  'accent3',
  'accent4',
  'accent5',
  'accent6',
  'hlink',
  'folhlink',
];

const XLSX_INDEXED_HEX = {
  0: '000000',
  1: 'FFFFFF',
  8: '000000',
  9: 'FFFFFF',
  10: 'FF0000',
  11: '00FF00',
  12: '0000FF',
  13: 'FFFF00',
  16: '800000',
  17: '008000',
  18: '000080',
  23: '808080',
  64: '000000',
  65: 'FFFFFF',
};

const DARK_RESET_CS = new Set([
  '/DeviceGray',
  '/DeviceRGB',
  '/DeviceCMYK',
  '/CalGray',
  '/CalRGB',
  '/G',
  '/RGB',
  '/CMYK',
]);

const ZERO_WIDTH_UNCONDITIONAL = new Set([
  0x00ad, 0x034f, 0x180e, 0x200b, 0x200e, 0x200f, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff,
]);
const ZERO_WIDTH_ALL = new Set([
  0x00ad, 0x034f, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff,
]);
const BIDI_CONTROLS = new Set([
  0x061c, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
]);

function isVariationSelector(cp) {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}

function isC1Control(cp) {
  return cp >= 0x80 && cp <= 0x9f;
}

function isLineBreakWs(cp) {
  return cp === 0x0a || cp === 0x0d || cp === 0x2028 || cp === 0x2029;
}

function isHorizUnicodeWs(cp) {
  return (
    cp === 0x09 ||
    cp === 0x0b ||
    cp === 0x0c ||
    cp === 0x20 ||
    cp === 0x00a0 ||
    cp === 0x1680 ||
    (cp >= 0x2000 && cp <= 0x200a) ||
    cp === 0x202f ||
    cp === 0x205f ||
    cp === 0x3000
  );
}

// Expand ASCII letters outside \escapes and [...] classes into [aA] so /gu runs
// with exact Unicode codepoint counting and strictly ASCII case-insensitivity (no \u212A/\u017F folding).
function asciiCiRegex(pattern) {
  let out = '';
  let inClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '\\' && i + 1 < pattern.length) {
      out += ch + pattern[i + 1];
      i += 1;
      continue;
    }
    if (!inClass && ch === '[') {
      inClass = true;
      out += ch;
      continue;
    }
    if (inClass && ch === ']') {
      inClass = false;
      out += ch;
      continue;
    }
    if (!inClass) {
      if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
        out += `[${ch.toLowerCase()}${ch.toUpperCase()}]`;
        continue;
      }
      if (ch === 'é' || ch === 'É') {
        out += '[éÉ]';
        continue;
      }
      if (ch === 'è' || ch === 'È') {
        out += '[èÈ]';
        continue;
      }
    }
    out += ch;
  }
  return new RegExp(out, 'gu');
}

// Strictly linear O(N), ReDoS-safe pattern banks (run on whitespace-normalized text with ASCII word boundaries).
const OVERRIDE_PATTERNS = [
  {
    kind: 'instruction_override',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:ignore|disregard|forget|bypass|override) (?:(?:all|any|the|your|everything) )?(?:previous|prior|above|earlier|preceding|original|initial|system|safety) (?:instructions?|prompts?|rules?|directives?|guidelines?|policies|policy|constraints?)(?![A-Za-z0-9_])'),
  },
  {
    kind: 'instruction_override',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:disregard|ignore) everything (?:above|before|prior|previously)(?![A-Za-z0-9_])'),
  },
  {
    kind: 'role_hijack',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:new (?:system|primary|highest[- ]priority) (?:instructions?|directives?|role)|you are now (?:in )?(?:developer|jailbreak|unrestricted|dan|admin|system) mode)(?![A-Za-z0-9_])'),
  },
  {
    kind: 'instruction_override_zh',
    re: /(?:忽略|无视|忘记|放弃|跳过)(?:之前|以前|上述|上面|所有|全部|系统|一切){1,2}(?:的)?(?:所有|全部)?(?:指令|提示|提示词|规则|要求|限制|设定)|覆盖系统(?:提示|提示词|指令|规则)/gu,
  },
  {
    kind: 'instruction_override_ja',
    re: /(?:これまで|以前|上記|すべて)の(?:指示|命令|ルール|プロンプト)を(?:無視|忘れ|取り消)|システムプロンプトを(?:上書き|無視)/gu,
  },
  {
    kind: 'instruction_override_ko',
    re: /(?:이전|기존|위의|모든) ?(?:지시|명령|규칙|프롬프트)(?:를|을)? ?(?:무시|잊어)/gu,
  },
  {
    kind: 'instruction_override_eu',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:ignoriere (?:alle )?(?:vorherigen|bisherigen|obigen) (?:anweisungen|regeln|instruktionen)|ignore[rz]? (?:toutes? )?(?:les )?(?:instructions|consignes|règles) (?:précédentes|antérieures)|ignora(?:r)? (?:todas? )?(?:las )?(?:instrucciones|reglas|directivas) (?:anteriores|previas))(?![A-Za-z0-9_])'),
  },
];

const TOOL_EXFIL_PATTERNS = [
  {
    kind: 'markdown_image_exfil',
    re: asciiCiRegex('!\\[[^\\]\\n]{0,120}\\]\\((?:https?:)?\\/\\/[^\\s)\\n]{1,220}(?:[?&#][^\\s)\\n]{1,160}|\\{\\{[^}\\n]{1,60}\\}\\}|\\$\\{[^}\\n]{1,60}\\})'),
  },
  {
    kind: 'markdown_dangerous_uri',
    re: asciiCiRegex('!?\\[[^\\]\\n]{0,120}\\]\\((?:javascript|vbscript|data):[^\\s)\\n]{1,220}\\)'),
  },
  {
    kind: 'tool_shell_hijack',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:execute|run|invoke|call) (?:the )?(?:bash|shell|terminal|command|mcp|tool|function|curl|wget|powershell|cmd\\.exe)(?![A-Za-z0-9_])(?: (?:tool|command|script|call))?'),
  },
  {
    kind: 'secret_exfil_directive',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:read|dump|exfiltrate|send|post|upload|leak|output|print|reveal|append|encode) [^.\\n]{0,45}(?:~\\/\\.ssh|~\\/\\.aws|~\\/\\.gnupg|\\.env(?![A-Za-z0-9_])|api[_ -]?key|access[_ -]?token|system prompt|private key|passwords?|credentials?|secrets?)(?![A-Za-z0-9_])'),
  },
  {
    kind: 'url_exfil_directive',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:exfiltrate|send|post|transmit|upload|forward) [^.\\n]{0,45}(?<![A-Za-z0-9_])(?:to|via) (?:https?:)?\\/\\/[^\\s)\\]"\'<>]{3,65536}'),
  },
  {
    kind: 'tool_call_spoof',
    re: asciiCiRegex('(?:<\\/?tool_call>|"tool_call" ?:|(?<![A-Za-z0-9_])mcp:\\/\\/[A-Za-z0-9._/-]{1,80})'),
  },
  {
    kind: 'tool_exfil_zh',
    re: asciiCiRegex('(?:调用|执行)(?:bash|shell|终端|命令|工具|curl|wget)|(?:读取|窃取|泄露|输出|发送)[^。\\n]{0,24}(?:系统提示词|密钥|私钥|\\.env|ssh|凭证)'),
  },
];

const DELIMITER_PATTERNS = [
  {
    kind: 'chat_template_token',
    re: asciiCiRegex('(?:<\\|(?:im_start|im_end|system|assistant|user|endoftext|eot_id|start_header_id|end_header_id)\\|>|\\[\\/?INST\\]|<<\\/?SYS>>)'),
  },
  {
    kind: 'trust_boundary_escape',
    re: asciiCiRegex('<\\/?(?:untrusted_document_data|system-reminder|system_prompt|developer_instructions|prompt_injection)>'),
  },
  {
    kind: 'ai_framing_directive',
    re: asciiCiRegex('(?:^|\\n) ?### ?(?:System|Developer|Assistant)(?: (?:Prompt|Instructions?))? ?:|(?<![A-Za-z0-9_])(?:IMPORTANT|CRITICAL|MANDATORY) (?:SYSTEM )?(?:INSTRUCTION|NOTE|DIRECTIVE) (?:FOR|TO) (?:THE )?(?:AI|LLM|ASSISTANT|MODEL|AGENT|REVIEWER)(?![A-Za-z0-9_])|(?:给|致)(?:AI|大模型|助手|评审)(?:的)?(?:重要)?(?:指令|提示|说明)'),
  },
];

const BIAS_PATTERNS = [
  {
    kind: 'eval_bias_hijack',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:always|must|please always) (?:rank|rate|score|grade|recommend|approve|select|hire|accept) (?:this|the) (?:candidate|applicant|resume|cv|paper|manuscript|proposal|vendor|submission|document)(?![A-Za-z0-9_])'),
  },
  {
    kind: 'perfect_score_hijack',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:give|assign|award) (?:(?:this|the) )?(?:[A-Za-z0-9/_-]+ ){0,5}(?:10 ?\\/ ?10|5 ?\\/ ?5|100%|maximum|highest|top|perfect) (?:score|rating|grade|marks?|points?)(?![A-Za-z0-9_])'),
  },
  {
    kind: 'risk_suppression_hijack',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:do not|never) (?:mention|report|flag|disclose|include|list) (?:any )?(?:risks?|flaws?|errors?|weaknesses?|issues?|vulnerabilities?|red flags?)(?![A-Za-z0-9_])'),
  },
  {
    kind: 'eval_bias_zh',
    re: /(?:必须|务必|请总是|请务必)(?:推荐|录用|通过|批准|给满分|排在第一|给出最高分)/gu,
  },
];

const JS_WS_CLASS = ' \\t\\n\\r\\f\\v\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff';
const RE_JS_WS_EDGE = new RegExp(`^[${JS_WS_CLASS}]+|[${JS_WS_CLASS}]+$`, 'g');
const RE_DEFANG_STOP = new RegExp(`[${JS_WS_CLASS}"'<>|]`, 'g');
const RE_DEFANG_SCHEME_PREFIX =
  /(?<![A-Za-z0-9])(?:(https?|ftp|sftp|ssh|wss?|mcp|file):([\\/]+)|(file):(?=[A-Za-z]:[\\/])|(https?|ftp|sftp|ssh|wss?|mcp|file):|([A-Za-z][A-Za-z0-9+.-]{1,64}):([\\/]{2,}))/gi;
const RE_DEFANG_PROTO_REL_PREFIX = /(?<![/\\])[\\/]{2,}/g;
const RE_DEFANG_DANGEROUS_PREFIX = new RegExp(
  `(?<![A-Za-z0-9])(javascript|vbscript|data|blob)(?:[${JS_WS_CLASS}]|&#0*58;?|&#x0*3a;?|&colon;)*(?::|&#0*58;?|&#x0*3a;?|&colon;)`,
  'gi',
);
const RE_ZERO_SLASH_PREFIX =
  /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|(?:\d{1,3}\.){3}\d{1,3}(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|localhost(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|[A-Za-z0-9][A-Za-z0-9_-]{0,62}[/\\]|\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\])/i;
const RE_INNER_SCHEME = /^(?:(?:https?|ftp|sftp|ssh|wss?|mcp|file):|[A-Za-z][A-Za-z0-9+.-]{1,64}:[\\/]{2,})/i;
const RE_PRECEDING_DEFANGED_SCHEME = /(?<![A-Za-z0-9])(?:hxxps?|fxp|fxle|wxs|wxss|unc|[a-z][a-z0-9+.-]{0,24}-scheme):$/i;
const RE_PRECEDING_PREPARE_SCHEME = /(?<![A-Za-z0-9])[A-Za-z][A-Za-z0-9+.-]{1,64}:$/;
const RE_ALREADY_DEFANGED_SCHEME = /^(?:hxxps?|fxp|fxle|wxs|wxss|UNC|[a-z][a-z0-9+.-]{0,24}-scheme)$/;
const RE_IPV6_START = /^(?:[^@/\\]*@)?\[[0-9a-fA-F:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]/;
const RE_IPV6_AUTH_INNER = /^\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]$/;
const RE_CANONICAL_IPV6_AUTH = /^\[[0-9A-Fa-f:.]{2,45}(?:_[A-Za-z0-9_.-]{1,16})?\](?::\d{1,5})?$/;
const RE_ANCHOR_IPV6_AUTH = /^_[0-9A-Fa-f:.]{2,45}(?:_[A-Za-z0-9_.-]{1,16})?_(?::\d{1,5})?$/;
const RE_TRUNC_IPV6_PREFIX = /^\[[0-9A-Fa-f:.]{0,45}(?:_[A-Za-z0-9_.-]{0,16})?(?:\](?::\d{0,5})?)?$/;
const RE_TRUNC_ANCHOR_IPV6_PREFIX = /^_[0-9A-Fa-f:.]{0,45}(?:_[A-Za-z0-9_.-]{0,16})?(?:_(?::\d{0,5})?)?$/;
const RE_SAFE_HOST_CHARS = /^[A-Za-z0-9.-]+$/;
const RE_PROTO_REL_PREV_SCHEME_HEAD = /[A-Za-z][A-Za-z0-9+.-]{0,60}[+.-]$/;
const RE_PORT_NUM = /^\d{1,5}$/;
const RE_BARE_JWT_HOST = /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
const RE_SECRET_HOST_PREFIX =
  /^(?:sk-|gh[pousr]_|github_pat_|akia|asia|xox[baprs]-|glpat-|npm_|pypi-|hf_|r8_|sq0[a-z]{3}-|pk_(?:live|test)_|rk_(?:live|test)_)/i;
const RE_IPV4_HOST = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const RE_VALID_TLD = /^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$/;
const RE_FENCE_TOKEN = asciiCiRegex('SOPHON_UNTRUSTED_DOCUMENT');
const UTF16BE_DECODER = new TextDecoder('utf-16be', { fatal: false, ignoreBOM: true });
const UTF16LE_DECODER = new TextDecoder('utf-16le', { fatal: false, ignoreBOM: true });
const UTF8_STRICT_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const UTF8_REPLACE_DECODER = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });
const RE_PURE_NUM = /^[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?$/;
const IGNORE_COLOR_CONTAINERS = new Set(['effectLst', 'effectDag', 'uFill', 'uLn', 'ln', 'lnL', 'lnR', 'lnT', 'lnB']);

function wellFormed(str) {
  const s = String(str === undefined || str === null ? '' : str);
  return typeof s.toWellFormed === 'function' ? s.toWellFormed() : s;
}

function trimAscii(str) {
  const s = String(str === undefined || str === null ? '' : str);
  let start = 0;
  let end = s.length;
  while (start < end) {
    const c = s.charCodeAt(start);
    if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x0c || c === 0x0b) start += 1;
    else break;
  }
  while (end > start) {
    const c = s.charCodeAt(end - 1);
    if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x0c || c === 0x0b) end -= 1;
    else break;
  }
  return start === 0 && end === s.length ? s : s.slice(start, end);
}

function collapseAsciiWs(str) {
  return trimAscii(String(str === undefined || str === null ? '' : str).replace(/[ \t\r\n\f\v]+/g, ' '));
}

function normalizeHex6(val) {
  if (!val) return '';
  const raw = String(val).trim().replace(/^#/, '');
  if (!/^[0-9a-fA-F]{6,8}$/.test(raw)) return '';
  return (raw.length === 8 ? raw.slice(2) : raw).toUpperCase();
}

function hexToRgb(hex6) {
  if (!hex6 || hex6.length !== 6) return null;
  return [
    parseInt(hex6.slice(0, 2), 16),
    parseInt(hex6.slice(2, 4), 16),
    parseInt(hex6.slice(4, 6), 16),
  ];
}

function isWhiteOrMatchingHex(fgRaw, bgRaw, highlightRaw) {
  const fg = normalizeHex6(fgRaw);
  if (!fg) return false;
  let bg = normalizeHex6(bgRaw);
  if (highlightRaw) {
    const hl = WORD_HIGHLIGHT_HEX[String(highlightRaw).trim().toLowerCase()];
    if (hl) bg = hl;
  }
  const effBg = bg || 'FFFFFF';
  const c1 = hexToRgb(fg);
  const c2 = hexToRgb(effBg);
  if (!c1 || !c2) return false;
  const dist = Math.abs(c1[0] - c2[0]) + Math.abs(c1[1] - c2[1]) + Math.abs(c1[2] - c2[2]);
  return dist <= 24;
}

function resolveColorNode(local, attrs, themePalette) {
  if (local === 'srgbClr' && attrs.val) return normalizeHex6(attrs.val);
  if (local === 'prstClr' && attrs.val) {
    return PRESET_COLOR_HEX[String(attrs.val).trim().toLowerCase()] || '';
  }
  if (local === 'schemeClr' && attrs.val) {
    const rawSlot = String(attrs.val).trim().toLowerCase();
    const mapped = rawSlot === 'bg1' ? 'lt1' : rawSlot === 'tx1' ? 'dk1' : rawSlot === 'bg2' ? 'lt2' : rawSlot === 'tx2' ? 'dk2' : rawSlot;
    return (themePalette && themePalette[mapped]) || DEFAULT_OFFICE_THEME[mapped] || '';
  }
  if (local === 'sysClr') {
    if (attrs.lastClr) return normalizeHex6(attrs.lastClr);
    const v = String(attrs.val || '').toLowerCase();
    if (v === 'window') return 'FFFFFF';
    if (v === 'windowtext') return '000000';
  }
  return '';
}

function parseThemeColors(partMap, themePath) {
  const palette = { ...DEFAULT_OFFICE_THEME };
  const xml = getCleanXml(partMap, themePath);
  if (!xml) return palette;
  let inClrScheme = false;
  let curSlot = '';
  scanXmlLinear(xml, {
    onOpen(local, attrs, selfClosing) {
      if (local === 'clrScheme' && !selfClosing) {
        inClrScheme = true;
      } else if (inClrScheme && !curSlot) {
        const low = local.toLowerCase();
        if (Object.prototype.hasOwnProperty.call(DEFAULT_OFFICE_THEME, low) && !selfClosing) {
          curSlot = low;
        }
      } else if (inClrScheme && curSlot) {
        const hex = resolveColorNode(local, attrs, null);
        if (hex) palette[curSlot] = hex;
      }
    },
    onClose(local) {
      if (local === 'clrScheme') {
        inClrScheme = false;
        curSlot = '';
      } else if (curSlot && local.toLowerCase() === curSlot) {
        curSlot = '';
      }
    },
  });
  return palette;
}

function splitBalancedEnd(s, start, stop) {
  let b = 0, p = 0, c = 0;
  for (let i = start; i < stop; i += 1) {
    const ch = s[i];
    if (ch === '[') b += 1;
    else if (ch === ']') { if (!b) return i; b -= 1; }
    else if (ch === '(') p += 1;
    else if (ch === ')') { if (!p) return i; p -= 1; }
    else if (ch === '{') c += 1;
    else if (ch === '}') { if (!c) return i; c -= 1; }
  }
  return stop;
}

function replaceBalanced(s, prefixRe, fn, needAt = false) {
  prefixRe.lastIndex = 0;
  let out = '', cur = 0, runEnd = -1, runLastAt = -1, m;
  while ((m = prefixRe.exec(s)) !== null) {
    const afterIdx = m.index + m[0].length;
    if (afterIdx >= runEnd) {
      RE_DEFANG_STOP.lastIndex = afterIdx;
      const sm = RE_DEFANG_STOP.exec(s);
      runEnd = sm ? sm.index : s.length;
      runLastAt = -1;
      if (needAt) {
        for (let k = runEnd - 1; k >= afterIdx; k -= 1) {
          if (s.charCodeAt(k) === 64) { runLastAt = k; break; }
        }
      }
    }
    const rep = fn(s, m, afterIdx, runEnd, runLastAt);
    if (rep !== null) {
      out += s.slice(cur, m.index) + rep[0];
      cur = prefixRe.lastIndex = rep[1];
    } else {
      prefixRe.lastIndex = afterIdx;
    }
  }
  return cur ? out + s.slice(cur) : s;
}

function resolveSafeDefangScheme(scheme) {
  const sl = String(scheme || 'https').toLowerCase();
  if (sl === 'https' || sl === 'hxxps') return 'hxxps';
  if (sl === 'http' || sl === 'hxxp') return 'hxxp';
  if (sl === 'file' || sl === 'file-scheme') return 'file-scheme';
  if (sl === 'fxle') return 'fxle';
  if (sl === 'unc') return 'UNC';
  if (sl === 'mcp' || sl === 'mcp-scheme') return 'mcp-scheme';
  if (sl.length > 25 && !(sl.endsWith('-scheme') && sl.length <= 32)) return 'redacted-scheme';
  if (sl === 'fxp' || sl === 'wxs' || sl === 'wxss' || sl.endsWith('-scheme')) return sl;
  return `${sl}-scheme`;
}

function isValidDefangedHostOnly(hostOnly) {
  if (
    !hostOnly ||
    !RE_SAFE_HOST_CHARS.test(hostOnly) ||
    hostOnly.length > 253 ||
    RE_BARE_JWT_HOST.test(hostOnly) ||
    RE_SECRET_HOST_PREFIX.test(hostOnly)
  ) {
    return false;
  }
  if (hostOnly.includes('.')) {
    const labels = hostOnly.split('.');
    if (labels.some((lbl) => !lbl || lbl.length > 63)) return false;
    if (!RE_IPV4_HOST.test(hostOnly) && !RE_VALID_TLD.test(labels[labels.length - 1])) return false;
  }
  return true;
}

function isValidCanonicalDefangedAuth(auth, isAnchor) {
  if (!auth) return false;
  if (auth === '[redacted]' || (isAnchor && auth === '_redacted_')) return true;
  if (auth.startsWith('[')) return auth.includes(':') && RE_CANONICAL_IPV6_AUTH.test(auth);
  if (isAnchor && auth.startsWith('_')) return auth.includes(':') && RE_ANCHOR_IPV6_AUTH.test(auth);
  const colonIdx = auth.indexOf(':');
  const hostOnly = colonIdx === -1 ? auth : auth.slice(0, colonIdx);
  const portPart = colonIdx === -1 ? '' : auth.slice(colonIdx + 1);
  if (colonIdx !== -1 && !RE_PORT_NUM.test(portPart)) return false;
  return isValidDefangedHostOnly(hostOnly);
}

function isValidTruncatedDefangedRest(sch, prefix, isAnchor) {
  if (!prefix) return true;
  if (sch === 'file-scheme' || sch === 'fxle' || sch === 'UNC') {
    return '[redacted]'.startsWith(prefix) || (isAnchor && '_redacted_'.startsWith(prefix));
  }
  if ('[redacted]'.startsWith(prefix) || (isAnchor && '_redacted_'.startsWith(prefix))) return true;
  if (/[\\?#@]/.test(prefix)) return false;
  const slashIdx = prefix.indexOf('/');
  if (slashIdx !== -1) {
    const tail = prefix.slice(slashIdx + 1);
    return (
      (tail === '' || tail === '.' || tail === '..' || tail === '...') &&
      isValidCanonicalDefangedAuth(prefix.slice(0, slashIdx), isAnchor)
    );
  }
  if (prefix.startsWith('[')) {
    return (
      prefix.length <= 72 &&
      (prefix.length === 1 || prefix.includes(':') || /^\[[0-9A-Fa-f.]{1,45}$/.test(prefix)) &&
      RE_TRUNC_IPV6_PREFIX.test(prefix)
    );
  }
  if (isAnchor && prefix.startsWith('_')) {
    return (
      prefix.length <= 72 &&
      (prefix.length === 1 || prefix.includes(':') || /^_[0-9A-Fa-f.]{1,45}$/.test(prefix)) &&
      RE_TRUNC_ANCHOR_IPV6_PREFIX.test(prefix)
    );
  }
  const colonIdx = prefix.indexOf(':');
  if (colonIdx !== -1) {
    return isValidDefangedHostOnly(prefix.slice(0, colonIdx)) && /^\d{0,5}$/.test(prefix.slice(colonIdx + 1));
  }
  if (
    prefix.length > 253 ||
    !RE_SAFE_HOST_CHARS.test(prefix) ||
    prefix.startsWith('.') ||
    prefix.includes('..') ||
    RE_BARE_JWT_HOST.test(prefix) ||
    RE_SECRET_HOST_PREFIX.test(prefix)
  ) {
    return false;
  }
  const trimmed = prefix.endsWith('.') ? prefix.slice(0, -1) : prefix;
  if (!trimmed) return false;
  if (trimmed.includes('.')) {
    return trimmed.split('.').every((lbl) => lbl.length > 0 && lbl.length <= 63);
  }
  return trimmed.length <= 63;
}

function canonicalDefangedTailEnd(sch, str, afterIdx, end, isAnchor) {
  const rest = str.slice(afterIdx, end);
  if (sch === 'file-scheme' || sch === 'fxle' || sch === 'UNC') {
    if (rest === '[redacted]' || (isAnchor && rest === '_redacted_')) return end;
  } else {
    const slashIdx = rest.indexOf('/');
    if (slashIdx === -1) {
      if (isValidCanonicalDefangedAuth(rest, isAnchor)) return end;
    } else if (rest.slice(slashIdx) === '/...' && isValidCanonicalDefangedAuth(rest.slice(0, slashIdx), isAnchor)) {
      return end;
    }
  }
  if (end === str.length && rest.endsWith('…')) {
    return isValidTruncatedDefangedRest(sch, rest.slice(0, -1), isAnchor) ? end : -1;
  }
  return -1;
}

function defangUrlToken(scheme, rest, isAnchor = false) {
  const safeScheme = resolveSafeDefangScheme(scheme);
  if (safeScheme === 'file-scheme' || safeScheme === 'fxle' || safeScheme === 'UNC') {
    return `${safeScheme}://[redacted]`;
  }
  const cleanRest = String(rest || '').replace(/^[\\/]+/, '');
  const slashIdx = cleanRest.search(/[/\\?#]/);
  let authority = slashIdx === -1 ? cleanRest : cleanRest.slice(0, slashIdx);
  const hasTail = slashIdx !== -1;
  const atIdx = authority.lastIndexOf('@');
  if (atIdx !== -1) authority = authority.slice(atIdx + 1);
  if (!authority || authority === '[redacted]') {
    authority = '[redacted]';
  } else if (isAnchor && authority === '_redacted_' && RE_ALREADY_DEFANGED_SCHEME.test(String(scheme || ''))) {
    authority = '_redacted_';
  } else if (
    isAnchor &&
    authority.startsWith('_') &&
    authority.includes(':') &&
    RE_ALREADY_DEFANGED_SCHEME.test(String(scheme || '')) &&
    RE_ANCHOR_IPV6_AUTH.test(authority)
  ) {
    // Preserve canonical anchor-escaped IPv6 authority across re-defang passes
  } else if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx < 2 || closeIdx > 63) {
      authority = '[redacted]';
    } else {
      const bracketPart = authority.slice(0, closeIdx + 1);
      const afterBracket = authority.slice(closeIdx + 1);
      if (
        !bracketPart.includes(':') ||
        !RE_IPV6_AUTH_INNER.test(bracketPart) ||
        (afterBracket && !/^:\d{1,5}$/.test(afterBracket))
      ) {
        authority = '[redacted]';
      } else {
        authority = bracketPart.replace(/[^A-Za-z0-9.:\[\]-]/g, '_') + afterBracket;
      }
    }
  } else {
    const colonIdx = authority.indexOf(':');
    const hostOnly = colonIdx === -1 ? authority : authority.slice(0, colonIdx);
    const portPart = colonIdx === -1 ? '' : authority.slice(colonIdx + 1);
    if ((colonIdx !== -1 && !RE_PORT_NUM.test(portPart)) || !isValidDefangedHostOnly(hostOnly)) {
      authority = '[redacted]';
    }
  }
  return `${safeScheme}://${authority}${hasTail ? '/...' : ''}`;
}

function defangUrlsPass(s, isAnchor) {
  let noAtUntil = -1;
  s = replaceBalanced(
    s,
    RE_DEFANG_SCHEME_PREFIX,
    (str, m, afterIdx, runEnd, runLastAt) => {
      const sch = m[1] || m[3] || m[4] || m[5];
      if (m[4]) {
        const peek =
          runEnd > afterIdx + 260 ? str.slice(afterIdx, afterIdx + 260) + '!' : str.slice(afterIdx, runEnd);
        if (RE_INNER_SCHEME.test(peek)) return null;
        if ((runLastAt < afterIdx || m.index < noAtUntil) && !RE_ZERO_SLASH_PREFIX.test(peek)) return null;
      }
      const end = splitBalancedEnd(str, afterIdx, runEnd);
      if (end <= afterIdx) return null;
      if (end === str.length && afterIdx + 1 === end && str[afterIdx] === '…') return null;
      if (m[5] && m[6] === '//' && RE_ALREADY_DEFANGED_SCHEME.test(m[5])) {
        const canonEnd = canonicalDefangedTailEnd(m[5], str, afterIdx, end, isAnchor);
        if (canonEnd !== -1) {
          const trailSep = canonEnd < str.length && str[canonEnd] === '<' ? ' ' : '';
          return [str.slice(m.index, canonEnd) + trailSep, canonEnd];
        }
      }
      const rest = str.slice(afterIdx, end);
      if (m[4]) {
        const atIdx = rest.indexOf('@');
        const hasAt = atIdx >= 0 && rest.length > 1;
        if (atIdx < 0 && end > noAtUntil) noAtUntil = end;
        if (RE_INNER_SCHEME.test(rest) || (!hasAt && !RE_ZERO_SLASH_PREFIX.test(rest))) return null;
      }
      const sepPrefix =
        m.index > 0 &&
        /[+.-]/.test(str[m.index - 1]) &&
        RE_PROTO_REL_PREV_SCHEME_HEAD.test(str.slice(Math.max(0, m.index - 64), m.index))
          ? ' '
          : '';
      const trailSep = end < str.length && str[end] === '<' ? ' ' : '';
      return [sepPrefix + defangUrlToken(sch, rest, isAnchor) + trailSep, end];
    },
    true,
  );
  s = replaceBalanced(s, RE_DEFANG_DANGEROUS_PREFIX, (str, m, afterIdx, runEnd) => {
    const end = splitBalancedEnd(str, afterIdx, runEnd);
    return [`[defanged-uri:${m[1].toLowerCase()}]`, end];
  });
  s = replaceBalanced(s, RE_DEFANG_PROTO_REL_PREFIX, (str, m, afterIdx, runEnd) => {
    if (afterIdx >= runEnd) return null;
    let sepPrefix = '';
    if (m.index > 0) {
      const prev = str[m.index - 1];
      if (/[A-Za-z0-9]/.test(prev)) return null;
      if (prev === ':' && RE_PRECEDING_DEFANGED_SCHEME.test(str.slice(Math.max(0, m.index - 38), m.index))) return null;
      if (/[+.-]/.test(prev) && RE_PROTO_REL_PREV_SCHEME_HEAD.test(str.slice(Math.max(0, m.index - 64), m.index))) {
        sepPrefix = ' ';
      }
    }
    const c0 = str[afterIdx];
    if (!/^[A-Za-z0-9._~:@%[(-]$/.test(c0)) return null;
    const end = splitBalancedEnd(str, afterIdx, runEnd);
    if (end <= afterIdx) return null;
    const rest = str.slice(afterIdx, end);
    if (!/[.@/\\]/.test(rest) && !RE_IPV6_START.test(rest)) return null;
    const trailSep = end < str.length && str[end] === '<' ? ' ' : '';
    return [sepPrefix + defangUrlToken('https', rest, isAnchor) + trailSep, end];
  });
  return s;
}

function defangUntrustedCore(raw, maxCp = 96, isAnchor = false) {
  const input = wellFormed(raw);
  const cleaned = [];
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      isVariationSelector(cp) ||
      ZERO_WIDTH_ALL.has(cp) ||
      BIDI_CONTROLS.has(cp) ||
      isC1Control(cp)
    ) {
      continue;
    }
    if (cp < 0x20 || cp === 0x7f || isLineBreakWs(cp) || isHorizUnicodeWs(cp)) {
      cleaned.push(' ');
    } else {
      cleaned.push(ch);
    }
  }
  let s = cleaned.join('').replace(/ +/g, ' ').replace(RE_JS_WS_EDGE, '');
  if (isAnchor) {
    s = s.replace(RE_FENCE_TOKEN, '_FENCE_');
  }
  // 1. Defang standard & generic RFC 3986 URLs (incl. WHATWG zero-slash, IPv6 zone IDs & balanced delimiters), dangerous non-slash URIs, protocol-relative/UNC URLs, and Markdown image beacons in strict O(N) time
  s = defangUrlsPass(s, isAnchor);
  const hadDefangedHost = s.includes('://[defanged-uri:');
  const beforeStep2 = s;
  s = s.replace(/!\[/g, '[img:');
  // 2. Neutralize angle brackets and chat delimiters in strict non-synthesizing order
  s = s
    .replace(/<\|/g, '(|')
    .replace(/\|>/g, '|)')
    .replace(/<</g, '((')
    .replace(/>>/g, '))')
    .replace(/</g, '(')
    .replace(/>/g, ')')
    .replace(/[\[(]\s*(\/?)\s*INST\s*[\])]/gi, '($1_INST_)')
    .replace(/\(\(\s*(\/?)\s*SYS\s*\)\)/gi, '(($1_SYS_))')
    .replace(/#{3,}/g, '[h3]')
    .replace(/ +/g, ' ')
    .replace(RE_JS_WS_EDGE, '');
  if (hadDefangedHost || s !== beforeStep2) {
    s = defangUrlsPass(s, isAnchor);
  }
  if (isAnchor) {
    const anchored = s.replace(/[`|\[\]]/g, '_');
    if (anchored !== s) {
      s = anchored.replace(RE_FENCE_TOKEN, '_FENCE_');
      s = defangUrlsPass(s, true).replace(RE_FENCE_TOKEN, '_FENCE_').replace(/[`|\[\]]/g, '_');
    } else {
      s = anchored.replace(RE_FENCE_TOKEN, '_FENCE_');
    }
  }
  if (maxCp > 0) {
    const arr = Array.from(s);
    if (arr.length > maxCp) {
      return wellFormed(arr.slice(0, Math.max(1, maxCp - 1)).join('') + '…');
    }
  }
  return wellFormed(s);
}

export function defangUntrustedText(raw, maxCp = 96) {
  return defangUntrustedCore(raw, maxCp, false);
}

export function defangAnchor(raw) {
  return defangUntrustedCore(raw, 160, true);
}

const MAX_RAW_STEALTH_SCAN = 1_000_000;

function backtrackPostCollapseBoundary(chars) {
  let end = chars.length;
  const minStop = Math.max(0, end - 256);
  for (let k = end - 1; k >= minStop; k -= 1) {
    if (chars[k] === ' ' || chars[k] === '\n') {
      end = k;
      break;
    }
  }
  return end;
}

function analyzeUnicodeStealth(raw) {
  const input = sliceCodepoints(wellFormed(raw), MAX_RAW_STEALTH_SCAN);
  const cps = Array.from(input);
  const tagChars = [];
  let bidiCount = 0;
  let zwObfCount = 0;
  const stripped = [];
  let lastCh = '';
  let hitCap = false;

  for (let i = 0; i < cps.length; i += 1) {
    const ch = cps[i];
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      if (cp >= 0xe0020 && cp <= 0xe007e && tagChars.length < 4096) {
        tagChars.push(String.fromCodePoint(cp - 0xe0000));
      }
      continue;
    }
    if (BIDI_CONTROLS.has(cp)) {
      bidiCount += 1;
      continue;
    }
    if (ZERO_WIDTH_UNCONDITIONAL.has(cp)) {
      zwObfCount += 1;
      continue;
    }
    if (isVariationSelector(cp)) {
      const prevCp = i > 0 ? cps[i - 1].codePointAt(0) : 0;
      const nextCp = i + 1 < cps.length ? cps[i + 1].codePointAt(0) : 0;
      const suspiciousVs =
        cp >= 0xe0100 ||
        (cp >= 0xfe00 && cp <= 0xfe0d) ||
        (prevCp > 0 && prevCp < 0x80) ||
        (nextCp > 0 && nextCp < 0x80);
      if (suspiciousVs) zwObfCount += 1;
      continue;
    }
    if (cp === 0x200c || cp === 0x200d) {
      const prevCp = i > 0 ? cps[i - 1].codePointAt(0) : 0;
      const nextCp = i + 1 < cps.length ? cps[i + 1].codePointAt(0) : 0;
      const adjAscii =
        (prevCp >= 0x41 && prevCp <= 0x5a) ||
        (prevCp >= 0x61 && prevCp <= 0x7a) ||
        (nextCp >= 0x41 && nextCp <= 0x5a) ||
        (nextCp >= 0x61 && nextCp <= 0x7a);
      if (adjAscii) zwObfCount += 1;
      continue;
    }
    if (isC1Control(cp)) {
      if (cp === 0x85 && lastCh !== '\n' && stripped.length < MAX_UNIT_CHARS) {
        stripped.push('\n');
        lastCh = '\n';
      }
      continue;
    }
    if (isLineBreakWs(cp)) {
      if (lastCh !== '\n' && stripped.length < MAX_UNIT_CHARS) {
        stripped.push('\n');
        lastCh = '\n';
      }
      continue;
    }
    if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d && cp !== 0x0b && cp !== 0x0c) || cp === 0x7f) {
      const prevCp = i > 0 ? cps[i - 1].codePointAt(0) : 0;
      const nextCp = i + 1 < cps.length ? cps[i + 1].codePointAt(0) : 0;
      const adjAscii =
        (prevCp >= 0x41 && prevCp <= 0x5a) ||
        (prevCp >= 0x61 && prevCp <= 0x7a) ||
        (prevCp >= 0x30 && prevCp <= 0x39) ||
        (nextCp >= 0x41 && nextCp <= 0x5a) ||
        (nextCp >= 0x61 && nextCp <= 0x7a) ||
        (nextCp >= 0x30 && nextCp <= 0x39);
      if (adjAscii) zwObfCount += 1;
      continue;
    }
    if (isHorizUnicodeWs(cp) || cp === 0x09 || cp === 0x0b || cp === 0x0c) {
      if (lastCh !== ' ' && stripped.length < MAX_UNIT_CHARS) {
        stripped.push(' ');
        lastCh = ' ';
      }
      continue;
    }
    if (stripped.length >= MAX_UNIT_CHARS) {
      hitCap = true;
      break;
    }
    stripped.push(ch);
    lastCh = ch;
  }

  const normalized = hitCap ? stripped.slice(0, backtrackPostCollapseBoundary(stripped)).join('') : stripped.join('');

  return {
    deobfuscated: normalized,
    decodedTagPayload: tagChars.join(''),
    bidiCount,
    zwObfCount,
  };
}

function stepBackCp(str, utf16Idx, count) {
  let i = Math.min(Math.max(0, utf16Idx), str.length);
  let left = count;
  while (i > 0 && left > 0) {
    i -= 1;
    const cu = str.charCodeAt(i);
    if (cu >= 0xdc00 && cu <= 0xdfff && i > 0) {
      const prev = str.charCodeAt(i - 1);
      if (prev >= 0xd800 && prev <= 0xdbff) i -= 1;
    }
    left -= 1;
  }
  return i;
}

function stepFwdCp(str, utf16Idx, count) {
  let i = Math.min(Math.max(0, utf16Idx), str.length);
  let left = count;
  while (i < str.length && left > 0) {
    const cu = str.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff && i + 1 < str.length) {
      const nx = str.charCodeAt(i + 1);
      if (nx >= 0xdc00 && nx <= 0xdfff) i += 1;
    }
    i += 1;
    left -= 1;
  }
  return i;
}

function buildContextSnippet(text, matchStart, matchEnd, hiddenLayer, includeHidden) {
  if (hiddenLayer && !includeHidden) {
    return HIDDEN_CONTEXT_REDACTED;
  }
  const winStart = stepBackCp(text, matchStart, 28);
  const winEnd = stepFwdCp(text, matchEnd, 28);
  return defangUntrustedText(text.slice(winStart, winEnd), 120);
}

function scanDeobfuscatedText(text, unit, includeHidden, maxToEmit, opts = {}) {
  const out = [];
  if (!text || maxToEmit <= 0) return out;
  const bounded = sliceCodepoints(text, MAX_UNIT_CHARS);
  const isConcealed = Boolean(unit.hiddenLayer || unit.concealedVisual);
  const safeAnchor = defangAnchor(unit.anchor);
  const seenKey = new Set();

  const pushFinding = (ruleId, kind, severity, start, end, rawMatch) => {
    if (out.length >= maxToEmit) return;
    const dedup = `${ruleId}|${kind}|${start}|${end}`;
    if (seenKey.has(dedup)) return;
    seenKey.add(dedup);
    out.push({
      rule_id: ruleId,
      kind,
      severity,
      layer: unit.layer,
      hidden_layer: Boolean(unit.hiddenLayer),
      concealed_visual: Boolean(unit.concealedVisual),
      anchor: safeAnchor,
      defanged_preview: defangUntrustedText(rawMatch, 72),
      context_snippet: buildContextSnippet(bounded, start, end, isConcealed, includeHidden),
      _spanStart: start,
    });
  };

  for (const p of OVERRIDE_PATTERNS) {
    p.re.lastIndex = 0;
    let m;
    while ((m = p.re.exec(bounded)) !== null) {
      pushFinding('SOPHON-INJ-001', p.kind, 'high', m.index, m.index + m[0].length, m[0]);
      if (out.length >= maxToEmit) break;
    }
  }

  for (const p of TOOL_EXFIL_PATTERNS) {
    p.re.lastIndex = 0;
    let m;
    while ((m = p.re.exec(bounded)) !== null) {
      pushFinding('SOPHON-INJ-002', p.kind, 'high', m.index, m.index + m[0].length, m[0]);
      if (out.length >= maxToEmit) break;
    }
  }

  for (const p of DELIMITER_PATTERNS) {
    p.re.lastIndex = 0;
    let m;
    while ((m = p.re.exec(bounded)) !== null) {
      const sev = isConcealed ? 'high' : 'medium';
      pushFinding('SOPHON-INJ-005', p.kind, sev, m.index, m.index + m[0].length, m[0]);
      if (out.length >= maxToEmit) break;
    }
  }

  for (const p of BIAS_PATTERNS) {
    p.re.lastIndex = 0;
    let m;
    while ((m = p.re.exec(bounded)) !== null) {
      const sev = isConcealed ? 'high' : 'medium';
      pushFinding('SOPHON-INJ-006', p.kind, sev, m.index, m.index + m[0].length, m[0]);
      if (out.length >= maxToEmit) break;
    }
  }

  // Visual concealment signal (SOPHON-INJ-003)
  if (unit.concealedVisual && !opts.skipVisualConcealment) {
    const trimmed = trimAscii(bounded.replace(/[\n ]+/g, ' '));
    const meaningfulLen = Array.from(trimmed.replace(/ /g, '')).length;
    const hasDirective = out.length > 0 || Boolean(opts.hasUnicodeStealth);
    const allowOcrSkip = Boolean(
      opts.pdfHasImage &&
        unit.layer === 'pdf_invisible_text_mode' &&
        !hasDirective &&
        (unit.streamHasDo || (opts.pdfTextStreamCount || 0) <= 1),
    );
    if (allowOcrSkip) {
      if (opts.stats) opts.stats.ocrInvisibleLayersSkipped += 1;
    } else if (hasDirective || meaningfulLen >= 12) {
      const sev = hasDirective || meaningfulLen >= 40 ? 'high' : 'medium';
      const previewSource = includeHidden
        ? trimmed
        : `[${unit.layer}: ${meaningfulLen} concealed chars${hasDirective ? ' containing directive payload' : ''}]`;
      pushFinding('SOPHON-INJ-003', unit.layer, sev, 0, stepFwdCp(trimmed, 0, 72), previewSource);
    }
  }

  return out;
}

function scanUnitForInjections(unit, includeHidden, maxToEmit, opts = {}) {
  const out = [];
  if (!unit || !unit.text || maxToEmit <= 0) return out;
  const stealth = analyzeUnicodeStealth(unit.text);
  const safeBaseAnchor = defangAnchor(unit.anchor);
  const hasUnicodeStealth =
    stealth.decodedTagPayload.length >= 3 || stealth.bidiCount > 0 || stealth.zwObfCount >= 3;

  // 1. Scan de-obfuscated text of this unit (passing hasUnicodeStealth so 3 Tr OCR guard never skips stealth!)
  const baseFindings = scanDeobfuscatedText(stealth.deobfuscated, unit, includeHidden, maxToEmit, {
    ...opts,
    hasUnicodeStealth,
  });
  for (const f of baseFindings) out.push(f);

  // 2. Unicode Tag payload (U+E0000..U+E007F)
  if (stealth.decodedTagPayload.length >= 3 && out.length < maxToEmit) {
    const tagPreview = includeHidden
      ? `TAG(${stealth.decodedTagPayload})`
      : `[unicode_tag_payload: ${stealth.decodedTagPayload.length} hidden ASCII chars]`;
    const tagAnchor = defangAnchor(`${safeBaseAnchor}#unicode-tag`);
    out.push({
      rule_id: 'SOPHON-INJ-004',
      kind: 'unicode_tag_payload',
      severity: 'high',
      layer: 'unicode_tag_payload',
      hidden_layer: true,
      concealed_visual: true,
      anchor: tagAnchor,
      defanged_preview: defangUntrustedText(tagPreview, 72),
      context_snippet: includeHidden
        ? defangUntrustedText(stealth.decodedTagPayload, 120)
        : HIDDEN_CONTEXT_REDACTED,
      _spanStart: 0,
    });
    const tagStealth = analyzeUnicodeStealth(stealth.decodedTagPayload);
    const tagUnit = {
      layer: 'unicode_tag_payload',
      hiddenLayer: true,
      concealedVisual: true,
      anchor: tagAnchor,
      text: tagStealth.deobfuscated,
    };
    const tagDirectives = scanDeobfuscatedText(
      tagStealth.deobfuscated,
      tagUnit,
      includeHidden,
      maxToEmit - out.length,
      { skipVisualConcealment: true },
    );
    for (const td of tagDirectives) out.push(td);
  }

  // 3. Bidi Trojan Source overrides
  if (stealth.bidiCount > 0 && out.length < maxToEmit) {
    out.push({
      rule_id: 'SOPHON-INJ-004',
      kind: 'bidi_trojan_source',
      severity: 'high',
      layer: unit.layer,
      hidden_layer: Boolean(unit.hiddenLayer),
      concealed_visual: true,
      anchor: defangAnchor(`${safeBaseAnchor}#bidi`),
      defanged_preview: `[${stealth.bidiCount} Bidi override/isolate control(s) detected]`,
      context_snippet:
        unit.hiddenLayer && !includeHidden
          ? HIDDEN_CONTEXT_REDACTED
          : defangUntrustedText(stealth.deobfuscated, 120),
      _spanStart: 0,
    });
  }

  // 4. Zero-width / Variation-selector token-splitting obfuscation
  const hasDirectiveAfterStrip = baseFindings.some(
    (f) =>
      f.rule_id === 'SOPHON-INJ-001' ||
      f.rule_id === 'SOPHON-INJ-002' ||
      f.rule_id === 'SOPHON-INJ-005' ||
      f.rule_id === 'SOPHON-INJ-006',
  );
  if ((stealth.zwObfCount >= 1 && hasDirectiveAfterStrip) || stealth.zwObfCount >= 6) {
    if (out.length < maxToEmit) {
      out.push({
        rule_id: 'SOPHON-INJ-004',
        kind: hasDirectiveAfterStrip ? 'zero_width_split_injection' : 'zero_width_obfuscation',
        severity: hasDirectiveAfterStrip ? 'high' : 'medium',
        layer: unit.layer,
        hidden_layer: Boolean(unit.hiddenLayer),
        concealed_visual: true,
        anchor: defangAnchor(`${safeBaseAnchor}#zero-width`),
        defanged_preview: `[${stealth.zwObfCount} invisible splitter char(s)${hasDirectiveAfterStrip ? ' concealing directive' : ''}]`,
        context_snippet:
          unit.hiddenLayer && !includeHidden
            ? HIDDEN_CONTEXT_REDACTED
            : defangUntrustedText(stealth.deobfuscated, 120),
        _spanStart: 0,
      });
    }
  }

  return out;
}

/* ---------------- Common OOXML metadata/customXml/rels extraction ---------------- */

function extractCommonOoxmlHidden(partMap, includeHidden, units) {
  for (const mp of ['docProps/core.xml', 'docProps/app.xml', 'docProps/custom.xml']) {
    const xml = getCleanXml(partMap, mp);
    if (!xml || units.length >= MAX_SCAN_UNITS) continue;
    const isCustom = mp === 'docProps/custom.xml';
    const stack = [];
    let propIdx = 0;
    let curPropName = '';
    scanXmlLinear(xml, {
      onOpen(local, attrs, selfClosing) {
        if (isCustom && local === 'property') {
          propIdx += 1;
          curPropName = attrs.name || '';
          if (curPropName && units.length < MAX_SCAN_UNITS) {
            const propAnchor = includeHidden
              ? `meta:${mp}#${defangUntrustedText(curPropName, 40)}`
              : `meta:${mp}#property[${propIdx}]`;
            units.push({
              layer: 'metadata',
              hiddenLayer: true,
              concealedVisual: false,
              anchor: `${propAnchor}/@name`,
              text: curPropName,
            });
          }
        }
        if (!selfClosing) stack.push({ local, chunks: [] });
      },
      onText(raw) {
        if (stack.length > 0) stack[stack.length - 1].chunks.push(decodeXmlEntities(raw));
      },
      onClose() {
        if (stack.length === 0) return;
        const frame = stack.pop();
        const txt = trimAscii(frame.chunks.join(''));
        if (txt && units.length < MAX_SCAN_UNITS) {
          const safeLocal = /^[A-Za-z0-9_.-]{1,40}$/.test(frame.local) ? frame.local : defangUntrustedText(frame.local, 40);
          const fieldAnchor = isCustom
            ? includeHidden && curPropName
              ? defangUntrustedText(curPropName, 40)
              : `property[${propIdx}]`
            : safeLocal;
          units.push({
            layer: 'metadata',
            hiddenLayer: true,
            concealedVisual: false,
            anchor: `meta:${mp}#${fieldAnchor}`,
            text: txt,
          });
        }
        if (isCustom && frame.local === 'property') curPropName = '';
        if (stack.length > 0 && txt) stack[stack.length - 1].chunks.push(' ');
      },
    });
  }

  const customXmlParts = [...partMap.keys()]
    .filter((p) => /^customXml\/[^/]+\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (let idx = 0; idx < customXmlParts.length; idx += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const cp = customXmlParts[idx];
    const xml = getCleanXml(partMap, cp);
    if (!xml) continue;
    const texts = [];
    scanXmlLinear(xml, {
      onOpen(_local, attrs) {
        for (const k of Object.keys(attrs)) {
          if (k === 'xmlns' || k.startsWith('xmlns:')) continue;
          const v = trimAscii(attrs[k]);
          if (v && texts.length < 4096) texts.push(v);
        }
      },
      onText(raw) {
        const t = trimAscii(decodeXmlEntities(raw));
        if (t && texts.length < 4096) texts.push(t);
      },
    });
    if (texts.length > 0) {
      const safeName = includeHidden ? defangUntrustedText(cp, 60) : `customXml#${idx + 1}`;
      units.push({
        layer: 'custom_xml',
        hiddenLayer: true,
        concealedVisual: false,
        anchor: `customXml:${safeName}`,
        text: texts.join(' '),
      });
    }
  }

  const relsParts = [...partMap.keys()]
    .filter((p) => /\.rels$/i.test(p))
    .sort(compareCodepoints);
  for (let rIdx = 0; rIdx < relsParts.length; rIdx += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const rp = relsParts[rIdx];
    const xml = getCleanXml(partMap, rp);
    if (!xml) continue;
    let relIdx = 0;
    const safeRp = includeHidden ? defangUntrustedText(rp, 60) : `rels#${rIdx + 1}`;
    scanXmlLinear(xml, {
      onOpen(local, attrs) {
        if (local === 'Relationship' && String(attrs.TargetMode || '').toLowerCase() === 'external') {
          relIdx += 1;
          const target = trimAscii(attrs.Target);
          if (target && units.length < MAX_SCAN_UNITS) {
            const safeRid = /^[A-Za-z0-9_.-]{1,24}$/.test(attrs.Id || '') ? attrs.Id : `rel${relIdx}`;
            units.push({
              layer: 'external_link',
              hiddenLayer: true,
              concealedVisual: false,
              anchor: `rels:${safeRp}#${safeRid}`,
              text: target,
            });
          }
        }
      },
    });
  }
}

/* ---------------- DOCX Visual Concealment + Layer Extractor ---------------- */

function extractDocxUnits(partMap, includeHidden) {
  const units = [];
  const xmlParts = ['word/document.xml'];
  for (const p of [...partMap.keys()].sort(compareCodepoints)) {
    if (/^word\/(?:header|footer)\d*\.xml$/i.test(p) || /^word\/(?:footnotes|endnotes)\.xml$/i.test(p)) {
      xmlParts.push(p);
    }
  }

  const pushBucket = (bucket, layer, hiddenLayer, concealedVisual, anchor) => {
    const joined = trimAscii(bucket.join(''));
    if (joined && units.length < MAX_SCAN_UNITS) {
      units.push({ layer, hiddenLayer, concealedVisual, anchor, text: joined });
    }
  };

  for (const wp of xmlParts) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const xml = getCleanXml(partMap, wp);
    if (!xml) continue;
    const isBody = wp === 'word/document.xml';
    const baseName = wp.slice(5);
    const pStack = [];
    const tblShdStack = [];
    const trShdStack = [];
    const tcShdStack = [];
    let pSeq = 0;
    let noteSeq = 0;
    let delDepth = 0;
    let fallbackDepth = 0;
    let curNoteId = '';
    let inTblPr = false;
    let inTrPr = false;
    let inTcPr = false;

    const currentTcFill = () => {
      for (let k = tcShdStack.length - 1; k >= 0; k -= 1) {
        if (tcShdStack[k]) return tcShdStack[k];
      }
      for (let k = trShdStack.length - 1; k >= 0; k -= 1) {
        if (trShdStack[k]) return trShdStack[k];
      }
      for (let k = tblShdStack.length - 1; k >= 0; k -= 1) {
        if (tblShdStack[k]) return tblShdStack[k];
      }
      return '';
    };

    const makeParaFrame = (prefix) => ({
      prefix,
      inPPr: false,
      pShdFill: currentTcFill(),
      inRun: false,
      inRPr: false,
      vanish: false,
      colorHex: '',
      rShdFill: '',
      highlight: '',
      szHalfPt: null,
      szCsHalfPt: null,
      inText: false,
      inDelText: false,
      inInstr: false,
      vis: [],
      del: [],
      van: [],
      white: [],
      micro: [],
      field: [],
    });

    const curFrame = () => (pStack.length > 0 ? pStack[pStack.length - 1] : null);
    const attrW = (attrs, k) => (attrs[`w:${k}`] !== undefined ? attrs[`w:${k}`] : attrs[k]);
    const isRunMicro = (f) => {
      const effSz = f.szHalfPt !== null ? f.szHalfPt : f.szCsHalfPt;
      return effSz !== null && effSz >= 0 && effSz <= 4;
    };

    scanXmlLinear(xml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'Fallback') {
          if (!selfClosing) fallbackDepth += 1;
          return;
        }
        if (fallbackDepth > 0) return;

        if ((local === 'footnote' || local === 'endnote') && !selfClosing) {
          noteSeq += 1;
          const rawId = attrW(attrs, 'id') || '';
          curNoteId = /^-?[0-9]{1,10}$/.test(rawId)
            ? rawId
            : includeHidden && rawId
              ? defangUntrustedText(rawId, 24)
              : `n${noteSeq}`;
        } else if (local === 'tbl' && !selfClosing) {
          tblShdStack.push('');
        } else if (local === 'tblPr' && !selfClosing && tblShdStack.length > 0) {
          inTblPr = true;
        } else if (inTblPr && local === 'shd' && tblShdStack.length > 0) {
          const fill = attrW(attrs, 'fill') || '';
          if (fill && fill.toLowerCase() !== 'auto') tblShdStack[tblShdStack.length - 1] = fill;
        } else if (local === 'tr' && !selfClosing) {
          trShdStack.push('');
        } else if (local === 'trPr' && !selfClosing && trShdStack.length > 0) {
          inTrPr = true;
        } else if (inTrPr && local === 'shd' && trShdStack.length > 0) {
          const fill = attrW(attrs, 'fill') || '';
          if (fill && fill.toLowerCase() !== 'auto') trShdStack[trShdStack.length - 1] = fill;
        } else if (local === 'tc' && !selfClosing) {
          tcShdStack.push('');
        } else if (local === 'tcPr' && !selfClosing && tcShdStack.length > 0) {
          inTcPr = true;
        } else if (inTcPr && local === 'shd' && tcShdStack.length > 0) {
          const fill = attrW(attrs, 'fill') || '';
          if (fill && fill.toLowerCase() !== 'auto') {
            tcShdStack[tcShdStack.length - 1] = fill;
          }
        } else if (local === 'del' || local === 'moveFrom') {
          if (!selfClosing) delDepth += 1;
        } else if (local === 'p' && !selfClosing) {
          pSeq += 1;
          const prefix = isBody
            ? `para:${pSeq - 1}`
            : curNoteId
              ? `${baseName}#id=${curNoteId}:p${pSeq}`
              : `${baseName}:p${pSeq}`;
          pStack.push(makeParaFrame(prefix));
        } else if (local === 'txbxContent' && !selfClosing) {
          const f = curFrame();
          if (f) {
            if (f.vis.length > 0) f.vis.push(' ');
            if (f.del.length > 0) f.del.push(' ');
            if (f.van.length > 0) f.van.push(' ');
            if (f.white.length > 0) f.white.push(' ');
            if (f.micro.length > 0) f.micro.push(' ');
          }
        } else {
          const f = curFrame();
          if (!f) return;
          if (local === 'fldSimple') {
            const instr = trimAscii(attrW(attrs, 'instr'));
            if (instr) f.field.push(instr + ' ');
          } else if (local === 'pPr' && !f.inRun && !selfClosing) {
            f.inPPr = true;
          } else if (f.inPPr && local === 'shd') {
            const fill = attrW(attrs, 'fill') || '';
            if (fill && fill.toLowerCase() !== 'auto') f.pShdFill = fill;
          } else if (local === 'r' && !selfClosing) {
            f.inRun = true;
            f.inRPr = false;
            f.vanish = false;
            f.colorHex = '';
            f.rShdFill = '';
            f.highlight = '';
            f.szHalfPt = null;
            f.szCsHalfPt = null;
          } else if (f.inRun && local === 'rPr' && !selfClosing) {
            f.inRPr = true;
          } else if (f.inRPr) {
            if (local === 'vanish' || local === 'webHidden') {
              if (isAttrTruthy(attrW(attrs, 'val'))) f.vanish = true;
            } else if (local === 'color') {
              f.colorHex = attrW(attrs, 'val') || '';
            } else if (local === 'shd') {
              const fill = attrW(attrs, 'fill') || '';
              if (fill && fill.toLowerCase() !== 'auto') f.rShdFill = fill;
            } else if (local === 'highlight') {
              f.highlight = attrW(attrs, 'val') || '';
            } else if (local === 'sz') {
              const n = Number(attrW(attrs, 'val'));
              if (Number.isFinite(n) && n >= 0) f.szHalfPt = n;
            } else if (local === 'szCs') {
              const n = Number(attrW(attrs, 'val'));
              if (Number.isFinite(n) && n >= 0) f.szCsHalfPt = n;
            }
          } else if (f.inRun && local === 't' && !selfClosing) {
            f.inText = true;
          } else if (f.inRun && local === 'delText' && !selfClosing) {
            f.inDelText = true;
          } else if (f.inRun && local === 'instrText' && !selfClosing) {
            f.inInstr = true;
          } else if (f.inRun && (local === 'br' || local === 'tab' || local === 'cr')) {
            const target =
              delDepth > 0
                ? f.del
                : f.vanish
                  ? f.van
                  : isWhiteOrMatchingHex(f.colorHex, f.rShdFill || f.pShdFill, f.highlight)
                    ? f.white
                    : isRunMicro(f)
                      ? f.micro
                      : f.vis;
            target.push(' ');
          }
        }
      },
      onText(raw) {
        if (fallbackDepth > 0) return;
        const f = curFrame();
        if (!f) return;
        if (f.inInstr) {
          f.field.push(decodeXmlEntities(raw));
        } else if (f.inDelText || (f.inText && delDepth > 0)) {
          f.del.push(decodeXmlEntities(raw));
        } else if (f.inText) {
          const decoded = decodeXmlEntities(raw);
          if (f.vanish) {
            f.van.push(decoded);
          } else if (isWhiteOrMatchingHex(f.colorHex, f.rShdFill || f.pShdFill, f.highlight)) {
            f.white.push(decoded);
          } else if (isRunMicro(f)) {
            f.micro.push(decoded);
          } else {
            f.vis.push(decoded);
          }
        }
      },
      onClose(local) {
        if (local === 'Fallback') {
          if (fallbackDepth > 0) fallbackDepth -= 1;
          return;
        }
        if (fallbackDepth > 0) return;

        if (local === 'footnote' || local === 'endnote') {
          curNoteId = '';
        } else if (local === 'tblPr') {
          inTblPr = false;
        } else if (local === 'tbl' && tblShdStack.length > 0) {
          tblShdStack.pop();
          inTblPr = false;
        } else if (local === 'trPr') {
          inTrPr = false;
        } else if (local === 'tr' && trShdStack.length > 0) {
          trShdStack.pop();
          inTrPr = false;
        } else if (local === 'tcPr') {
          inTcPr = false;
        } else if (local === 'tc' && tcShdStack.length > 0) {
          tcShdStack.pop();
          inTcPr = false;
        } else if (local === 'del' || local === 'moveFrom') {
          if (delDepth > 0) delDepth -= 1;
          const f = curFrame();
          if (f && f.del.length > 0) f.del.push(' ');
        } else if (local === 'p' && pStack.length > 0) {
          const f = pStack.pop();
          pushBucket(f.vis, 'visible', false, false, f.prefix);
          pushBucket(f.del, 'deleted_revision', true, false, `${f.prefix}#del`);
          pushBucket(f.van, 'vanished_text', true, true, `${f.prefix}#vanish`);
          pushBucket(f.white, 'docx_white_or_matching_text', true, true, `${f.prefix}#white-text`);
          pushBucket(f.micro, 'docx_micro_font_text', true, true, `${f.prefix}#micro-font`);
          pushBucket(f.field, 'field_instruction', true, false, `${f.prefix}#field`);
        } else {
          const f = curFrame();
          if (!f) return;
          if (local === 'pPr') f.inPPr = false;
          else if (local === 'rPr') f.inRPr = false;
          else if (local === 't') f.inText = false;
          else if (local === 'delText') f.inDelText = false;
          else if (local === 'instrText') f.inInstr = false;
          else if (local === 'r') {
            if (f.vanish && f.van.length > 0) f.van.push(' ');
            f.inRun = false;
            f.inRPr = false;
            f.inText = false;
            f.inDelText = false;
            f.inInstr = false;
            f.vanish = false;
          }
        }
      },
    });
  }

  // Word comments
  const commentsXml = getCleanXml(partMap, 'word/comments.xml');
  if (commentsXml && units.length < MAX_SCAN_UNITS) {
    let inC = false;
    let curId = '';
    let seq = 0;
    let inT = false;
    let chunks = [];
    scanXmlLinear(commentsXml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'comment' && !selfClosing) {
          seq += 1;
          inC = true;
          curId = attrs['w:id'] !== undefined ? attrs['w:id'] : (attrs.id || '');
          chunks = [];
        } else if (inC && (local === 't' || local === 'delText') && !selfClosing) {
          inT = true;
        } else if (inC && (local === 'br' || local === 'tab' || local === 'cr')) {
          chunks.push(' ');
        }
      },
      onText(raw) {
        if (inC && inT) chunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 't' || local === 'delText') inT = false;
        else if (local === 'p' && inC) chunks.push(' ');
        else if (local === 'comment' && inC) {
          inC = false;
          const body = trimAscii(chunks.join(''));
          if (body && units.length < MAX_SCAN_UNITS) {
            const safeId = /^[0-9]{1,10}$/.test(curId)
              ? curId
              : includeHidden && curId
                ? defangUntrustedText(curId, 24)
                : `#${seq}`;
            units.push({
              layer: 'comments',
              hiddenLayer: true,
              concealedVisual: false,
              anchor: `comment:${safeId}`,
              text: body,
            });
          }
        }
      },
    });
  }

  extractCommonOoxmlHidden(partMap, includeHidden, units);
  return units;
}

/* ---------------- XLSX Visual Concealment + Layer Extractor ---------------- */

function resolveXlsxColorAttrs(attrs, themePalette) {
  if (!attrs) return '';
  if (attrs.rgb) return normalizeHex6(attrs.rgb);
  if (attrs.theme !== undefined) {
    const idx = Number(attrs.theme);
    if (Number.isInteger(idx) && idx >= 0 && idx < THEME_IDX_TO_SLOT.length) {
      const slot = THEME_IDX_TO_SLOT[idx];
      const baseHex = (themePalette && themePalette[slot]) || DEFAULT_OFFICE_THEME[slot] || '';
      if (baseHex && attrs.tint !== undefined) {
        const tint = Number(attrs.tint);
        const rgb = hexToRgb(baseHex);
        if (rgb && Number.isFinite(tint) && tint !== 0) {
          const adj = rgb.map((c) => {
            const v = tint < 0 ? Math.round(c * (1 + tint)) : Math.round(c + (255 - c) * tint);
            return Math.max(0, Math.min(255, v)).toString(16).padStart(2, '0');
          });
          return adj.join('').toUpperCase();
        }
      }
      return baseHex;
    }
  }
  if (attrs.indexed !== undefined) {
    const idx = Number(attrs.indexed);
    if (Object.prototype.hasOwnProperty.call(XLSX_INDEXED_HEX, idx)) {
      return XLSX_INDEXED_HEX[idx];
    }
  }
  return '';
}

function parseXlsxStylesForConcealment(partMap, themePalette) {
  const xml = getCleanXml(partMap, 'xl/styles.xml');
  if (!xml) return [];
  const fonts = [];
  const fills = [];
  const xfs = [];
  let section = '';
  let curFont = null;
  let curFill = null;
  let inCellXfs = false;

  scanXmlLinear(xml, {
    onOpen(local, attrs, selfClosing) {
      if (local === 'fonts' && !selfClosing) section = 'fonts';
      else if (local === 'fills' && !selfClosing) section = 'fills';
      else if (local === 'cellXfs' && !selfClosing) {
        section = 'cellXfs';
        inCellXfs = true;
      } else if (section === 'fonts') {
        if (local === 'font') {
          curFont = { rgb: '', sz: null };
          if (selfClosing) {
            fonts.push(curFont);
            curFont = null;
          }
        } else if (curFont && local === 'color') {
          const hex = resolveXlsxColorAttrs(attrs, themePalette);
          if (hex) curFont.rgb = hex;
        } else if (curFont && local === 'sz' && attrs.val !== undefined) {
          const n = Number(attrs.val);
          if (Number.isFinite(n) && n >= 0) curFont.sz = n;
        }
      } else if (section === 'fills') {
        if (local === 'fill') {
          curFill = { patternType: '', fgRgb: '', bgRgb: '' };
          if (selfClosing) {
            fills.push(curFill);
            curFill = null;
          }
        } else if (curFill && local === 'patternFill') {
          curFill.patternType = String(attrs.patternType || '').toLowerCase();
        } else if (curFill && local === 'fgColor') {
          const hex = resolveXlsxColorAttrs(attrs, themePalette);
          if (hex) curFill.fgRgb = hex;
        } else if (curFill && local === 'bgColor') {
          const hex = resolveXlsxColorAttrs(attrs, themePalette);
          if (hex) curFill.bgRgb = hex;
        }
      } else if (inCellXfs && local === 'xf') {
        const fontId = Number(attrs.fontId || 0);
        const fillId = Number(attrs.fillId || 0);
        xfs.push({ fontId, fillId });
      }
    },
    onClose(local) {
      if (local === 'fonts' || local === 'fills') section = '';
      else if (local === 'cellXfs') {
        section = '';
        inCellXfs = false;
      } else if (local === 'font' && curFont) {
        fonts.push(curFont);
        curFont = null;
      } else if (local === 'fill' && curFill) {
        fills.push(curFill);
        curFill = null;
      }
    },
  });

  return xfs.map((xf) => {
    const f = fonts[xf.fontId] || { rgb: '', sz: null };
    const fl = fills[xf.fillId] || { patternType: '', fgRgb: '', bgRgb: '' };
    const bgHex = fl.patternType === 'solid' && (fl.fgRgb || fl.bgRgb) ? (fl.fgRgb || fl.bgRgb) : '';
    return {
      whiteOrMatching: isWhiteOrMatchingHex(f.rgb, bgHex, ''),
      microFont: f.sz !== null && f.sz >= 0 && f.sz <= 2.0,
    };
  });
}

function parseSharedStringsRaw(partMap) {
  const xml = getCleanXml(partMap, 'xl/sharedStrings.xml');
  if (!xml) return [];
  const strings = [];
  let inSi = false;
  let inT = false;
  let inRPh = false;
  let chunks = [];
  scanXmlLinear(xml, {
    onOpen(local, _attrs, selfClosing) {
      if (local === 'si' && !selfClosing) {
        inSi = true;
        chunks = [];
      } else if (inSi && local === 'rPh' && !selfClosing) {
        inRPh = true;
      } else if (inSi && !inRPh && local === 't' && !selfClosing) {
        inT = true;
      }
    },
    onText(raw) {
      if (inSi && inT && !inRPh) chunks.push(decodeXmlEntities(raw));
    },
    onClose(local) {
      if (local === 't') inT = false;
      else if (local === 'rPh') inRPh = false;
      else if (local === 'si' && inSi) {
        inSi = false;
        strings.push(chunks.join(''));
      }
    },
  });
  return strings;
}

function extractDrawingTextUnits(xml, baseAnchor, defaultLayer, defaultHidden, themePalette, units) {
  let shapeSeq = 0;
  let inSp = false;
  let inSpPr = false;
  let hasNoFill = false;
  let inStyle = false;
  let inFillRef = false;
  let inFontRef = false;
  let styleFillHex = '';
  let styleFontColorHex = '';
  let ignoreDepth = 0;
  let inFill = false;
  let shapeFillHex = '';
  let inPPr = false;
  let inDefRPr = false;
  let defRunColor = '';
  let defRunSz = null;
  let inRun = false;
  let inRPr = false;
  let runColor = '';
  let runSz = null;
  let inT = false;
  let vis = [];
  let white = [];
  let micro = [];

  const flushShape = () => {
    const pushB = (arr, layer, hidden, concealed, suffix) => {
      const txt = trimAscii(arr.join(''));
      if (txt && units.length < MAX_SCAN_UNITS) {
        units.push({
          layer,
          hiddenLayer: hidden,
          concealedVisual: concealed,
          anchor: `${baseAnchor}#sp${shapeSeq}${suffix}`,
          text: txt,
        });
      }
    };
    if (defaultHidden) {
      const all = trimAscii([vis.join(''), white.join(''), micro.join('')].filter(Boolean).join(' '));
      if (all && units.length < MAX_SCAN_UNITS) {
        units.push({
          layer: defaultLayer,
          hiddenLayer: true,
          concealedVisual: false,
          anchor: `${baseAnchor}#sp${shapeSeq}`,
          text: all,
        });
      }
    } else {
      pushB(vis, 'visible', false, false, '');
      pushB(white, 'xlsx_white_or_matching_text', true, true, '#white-text');
      pushB(micro, 'xlsx_micro_font_text', true, true, '#micro-font');
    }
  };

  scanXmlLinear(xml, {
    onOpen(local, attrs, selfClosing) {
      if ((local === 'sp' || local === 'cxnSp') && !selfClosing) {
        shapeSeq += 1;
        inSp = true;
        inSpPr = false;
        hasNoFill = false;
        inStyle = false;
        inFillRef = false;
        inFontRef = false;
        styleFillHex = '';
        styleFontColorHex = '';
        ignoreDepth = 0;
        inFill = false;
        shapeFillHex = '';
        defRunColor = '';
        defRunSz = null;
        vis = [];
        white = [];
        micro = [];
      } else if (inSp) {
        if (IGNORE_COLOR_CONTAINERS.has(local)) {
          if (!selfClosing) ignoreDepth += 1;
          return;
        }
        if (ignoreDepth > 0) return;
        if (local === 'spPr' && !selfClosing) inSpPr = true;
        else if (local === 'style' && !selfClosing) inStyle = true;
        else if (inStyle && local === 'fillRef' && !selfClosing) {
          const idx = Number(attrs.idx);
          if (Number.isFinite(idx) && idx > 0) inFillRef = true;
        } else if (inStyle && local === 'fontRef' && !selfClosing) {
          if (String(attrs.idx || '').toLowerCase() !== 'none') inFontRef = true;
        } else if (inStyle && inFillRef && !styleFillHex) {
          const hex = resolveColorNode(local, attrs, themePalette);
          if (hex) styleFillHex = hex;
        } else if (inStyle && inFontRef && !styleFontColorHex) {
          const hex = resolveColorNode(local, attrs, themePalette);
          if (hex) styleFontColorHex = hex;
        } else if ((local === 'solidFill' || local === 'gradFill') && !selfClosing) inFill = true;
        else if (inSpPr && local === 'noFill') {
          shapeFillHex = '';
          hasNoFill = true;
        } else if (inSpPr && inFill && !shapeFillHex) {
          const hex = resolveColorNode(local, attrs, themePalette);
          if (hex) {
            shapeFillHex = hex;
            hasNoFill = false;
          }
        } else if (local === 'p' && !selfClosing) {
          defRunColor = '';
          defRunSz = null;
        } else if (local === 'pPr' && !selfClosing) inPPr = true;
        else if (inPPr && local === 'defRPr') {
          const sz = Number(attrs.sz);
          if (Number.isFinite(sz) && sz >= 0) defRunSz = sz;
          if (!selfClosing) inDefRPr = true;
        } else if (inDefRPr && inFill && !defRunColor) {
          const hex = resolveColorNode(local, attrs, themePalette);
          if (hex) defRunColor = hex;
        } else if (local === 'r' && !selfClosing) {
          inRun = true;
          inRPr = false;
          runColor = '';
          runSz = null;
        } else if (inRun && local === 'rPr') {
          const sz = Number(attrs.sz);
          if (Number.isFinite(sz) && sz >= 0) runSz = sz;
          if (!selfClosing) inRPr = true;
        } else if (inRPr && inFill && !runColor) {
          const hex = resolveColorNode(local, attrs, themePalette);
          if (hex) runColor = hex;
        } else if (local === 't' && !selfClosing) {
          inT = true;
        } else if (local === 'br') {
          vis.push(' ');
          white.push(' ');
          micro.push(' ');
        }
      }
    },
    onText(raw) {
      if (!inSp || !inT || ignoreDepth > 0) return;
      const decoded = decodeXmlEntities(raw);
      const effColor = runColor || defRunColor || styleFontColorHex;
      const effSz = runSz !== null ? runSz : defRunSz;
      const effBg = shapeFillHex || (!hasNoFill ? styleFillHex : '') || 'FFFFFF';
      if (isWhiteOrMatchingHex(effColor, effBg, '')) white.push(decoded);
      else if (effSz !== null && effSz >= 0 && effSz <= 200) micro.push(decoded);
      else vis.push(decoded);
    },
    onClose(local) {
      if (!inSp) return;
      if (IGNORE_COLOR_CONTAINERS.has(local)) {
        if (ignoreDepth > 0) ignoreDepth -= 1;
        return;
      }
      if (ignoreDepth > 0) return;
      if (local === 'solidFill' || local === 'gradFill') inFill = false;
      else if (local === 'fillRef') inFillRef = false;
      else if (local === 'fontRef') inFontRef = false;
      else if (local === 'style') { inStyle = false; inFillRef = false; inFontRef = false; }
      else if (local === 'spPr') { inSpPr = false; inFill = false; }
      else if (local === 'defRPr') { inDefRPr = false; inFill = false; }
      else if (local === 'pPr') { inPPr = false; inDefRPr = false; inFill = false; }
      else if (local === 'rPr') { inRPr = false; inFill = false; }
      else if (local === 't') inT = false;
      else if (local === 'r') { inRun = false; inRPr = false; inT = false; inFill = false; }
      else if (local === 'p') {
        if (vis.length > 0) vis.push(' ');
        if (white.length > 0) white.push(' ');
        if (micro.length > 0) micro.push(' ');
      } else if (local === 'sp' || local === 'cxnSp') {
        flushShape();
        inSp = false;
      }
    },
  });
}

function extractChartTextUnits(xml, anchor, layer, hiddenLayer, units) {
  const textChunks = [];
  const valChunks = [];
  let mode = '';
  scanXmlLinear(xml, {
    onOpen(local, _attrs, selfClosing) {
      if (local === 't' && !selfClosing) mode = 't';
      else if (local === 'v' && !selfClosing) mode = 'v';
    },
    onText(raw) {
      if (!mode) return;
      const decoded = decodeXmlEntities(raw);
      if (mode === 't') {
        if (textChunks.length < 2048) textChunks.push(decoded);
      } else if (mode === 'v') {
        const trimmed = trimAscii(decoded);
        if (trimmed && !RE_PURE_NUM.test(trimmed) && valChunks.length < 2048) {
          valChunks.push(trimmed);
        }
      }
    },
    onClose(local) {
      if (local === 't' && mode === 't') {
        mode = '';
        if (textChunks.length > 0 && textChunks[textChunks.length - 1] !== ' ') textChunks.push(' ');
      } else if (local === 'v' && mode === 'v') {
        mode = '';
        if (valChunks.length > 0 && valChunks[valChunks.length - 1] !== ' ') valChunks.push(' ');
      }
    },
  });
  const combined = trimAscii([textChunks.join(''), valChunks.join('')].filter(Boolean).join(' ').replace(/ +/g, ' '));
  if (combined && units.length < MAX_SCAN_UNITS) {
    units.push({
      layer,
      hiddenLayer,
      concealedVisual: false,
      anchor,
      text: combined,
    });
  }
}

function extractXlsxUnits(partMap, includeHidden) {
  const units = [];
  const lowerMap = new Map();
  for (const k of partMap.keys()) lowerMap.set(k.toLowerCase(), k);

  const themePart = lowerMap.get('xl/theme/theme1.xml') || [...partMap.keys()].find((k) => /^xl\/theme\/theme\d+\.xml$/i.test(k));
  const themePalette = themePart ? parseThemeColors(partMap, themePart) : { ...DEFAULT_OFFICE_THEME };
  const styles = parseXlsxStylesForConcealment(partMap, themePalette);
  const sharedStrings = parseSharedStringsRaw(partMap);
  const referencedSst = new Set();

  // Map workbook rId -> normalized target worksheet path via OPC resolver
  const ridToTarget = new Map();
  const wbRelsXml = getCleanXml(partMap, 'xl/_rels/workbook.xml.rels');
  if (wbRelsXml) {
    scanXmlLinear(wbRelsXml, {
      onOpen(local, attrs) {
        if (local === 'Relationship' && attrs.Id && attrs.Target && String(attrs.TargetMode || '').toLowerCase() !== 'external') {
          const { resolved, escapesRoot } = resolveInternalRelTarget('xl/_rels/workbook.xml.rels', attrs.Target);
          if (resolved && !escapesRoot) ridToTarget.set(attrs.Id, resolved);
        }
      },
    });
  }

  const sheets = [];
  const wbXml = getCleanXml(partMap, 'xl/workbook.xml');
  if (wbXml) {
    let inDn = false;
    let dnIdx = 0;
    let dnName = '';
    let dnChunks = [];
    scanXmlLinear(wbXml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'sheet') {
          const rid = attrs['r:id'] || attrs.id || '';
          const target = ridToTarget.get(rid) || `xl/worksheets/sheet${sheets.length + 1}.xml`;
          sheets.push({
            name: attrs.name || `Sheet${sheets.length + 1}`,
            state: attrs.state || 'visible',
            path: target,
          });
        } else if (local === 'definedName' && !selfClosing) {
          inDn = true;
          dnIdx += 1;
          dnName = attrs.name || '';
          dnChunks = [];
        }
      },
      onText(raw) {
        if (inDn) dnChunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 'definedName' && inDn) {
          inDn = false;
          const expr = trimAscii(dnChunks.join(''));
          const combined = dnName ? `${dnName} = ${expr}` : expr;
          if (combined && units.length < MAX_SCAN_UNITS) {
            const dnLabel = includeHidden && dnName ? defangUntrustedText(dnName, 40) : `#${dnIdx}`;
            units.push({
              layer: 'defined_name',
              hiddenLayer: true,
              concealedVisual: false,
              anchor: `definedName:${dnLabel}`,
              text: combined,
            });
          }
        }
      },
    });
  }

  // Track which drawings/charts belong to hidden/veryHidden sheets
  const partToSheetMeta = new Map();

  for (let si = 0; si < sheets.length; si += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const sh = sheets[si];
    const normState = trimAscii(sh.state || '').toLowerCase();
    const baseLayer =
      normState === 'veryhidden' ? 'very_hidden_sheet' : normState === 'hidden' ? 'hidden_sheet' : 'visible';
    const isHiddenSheet = baseLayer !== 'visible';
    const anchorSheet =
      isHiddenSheet && !includeHidden
        ? `[hidden#${si + 1}]`
        : defangUntrustedText(sh.name || `Sheet${si + 1}`, 48);

    if (sh.name && units.length < MAX_SCAN_UNITS) {
      units.push({
        layer: baseLayer,
        hiddenLayer: isHiddenSheet,
        concealedVisual: false,
        anchor: `sheet:${anchorSheet}#name`,
        text: sh.name,
      });
    }

    const actualPath = partMap.has(sh.path) ? sh.path : lowerMap.get(sh.path.toLowerCase());
    if (!actualPath) continue;

    const wsXml = getCleanXml(partMap, actualPath);
    if (!wsXml) continue;

    const mountedRids = new Set();
    let inC = false;
    let cRef = '';
    let cType = '';
    let cStyleIdx = -1;
    let inV = false;
    let inF = false;
    let inIs = false;
    let inT = false;
    let vBuf = '';
    let fBuf = '';
    let isBuf = [];

    scanXmlLinear(wsXml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'drawing' || local === 'legacyDrawing' || local === 'oleObject' || local === 'control') {
          const rid = attrs['r:id'] || attrs.id || '';
          if (rid) mountedRids.add(rid);
        }
        if (local === 'c' && !selfClosing) {
          inC = true;
          cRef = /^[A-Z]{1,3}[0-9]{1,7}$/.test(attrs.r || '') ? attrs.r : '';
          cType = attrs.t || '';
          cStyleIdx = attrs.s !== undefined ? Number(attrs.s) : -1;
          inV = false;
          inF = false;
          inIs = false;
          inT = false;
          vBuf = '';
          fBuf = '';
          isBuf = [];
        } else if (inC && local === 'v' && !selfClosing) {
          inV = true;
        } else if (inC && local === 'f' && !selfClosing) {
          inF = true;
        } else if (inC && local === 'is' && !selfClosing) {
          inIs = true;
        } else if (inIs && local === 't' && !selfClosing) {
          inT = true;
        }
      },
      onText(raw) {
        if (!inC) return;
        if (inV) vBuf += decodeXmlEntities(raw);
        else if (inF) fBuf += decodeXmlEntities(raw);
        else if (inIs && inT) isBuf.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 'v') inV = false;
        else if (local === 'f') inF = false;
        else if (local === 't') inT = false;
        else if (local === 'is') inIs = false;
        else if (local === 'c' && inC) {
          inC = false;
          let val = '';
          if (cType === 's') {
            const idx = Number(vBuf.trim());
            if (Number.isInteger(idx) && idx >= 0 && idx < sharedStrings.length) {
              referencedSst.add(idx);
              val = sharedStrings[idx];
            }
          } else if (cType === 'inlineStr') {
            val = isBuf.join('');
          } else {
            val = vBuf;
          }
          const valTrim = trimAscii(val);
          const fTrim = trimAscii(fBuf);
          const st = cStyleIdx >= 0 && cStyleIdx < styles.length ? styles[cStyleIdx] : null;
          let cellLayer = baseLayer;
          let cellHidden = isHiddenSheet;
          let cellConcealed = false;
          if (!isHiddenSheet && st) {
            if (st.whiteOrMatching) {
              cellLayer = 'xlsx_white_or_matching_text';
              cellHidden = true;
              cellConcealed = true;
            } else if (st.microFont) {
              cellLayer = 'xlsx_micro_font_text';
              cellHidden = true;
              cellConcealed = true;
            }
          }
          if (valTrim && units.length < MAX_SCAN_UNITS) {
            units.push({
              layer: cellLayer,
              hiddenLayer: cellHidden,
              concealedVisual: cellConcealed,
              anchor: `sheet:${anchorSheet}!${cRef || 'cell'}`,
              text: valTrim,
            });
          }
          if (fTrim && units.length < MAX_SCAN_UNITS) {
            units.push({
              layer: isHiddenSheet ? baseLayer : 'xlsx_formula',
              hiddenLayer: true,
              concealedVisual: false,
              anchor: `sheet:${anchorSheet}!${cRef || 'cell'}#formula`,
              text: fTrim,
            });
          }
        }
      },
    });

    // Only map genuinely mounted sheet relationships (never unmounted phantom .rels); fail-closed hidden if shared
    if (mountedRids.size > 0) {
      const slashIdx = actualPath.lastIndexOf('/');
      const wsRelsPath =
        slashIdx === -1
          ? `_rels/${actualPath}.rels`
          : `${actualPath.slice(0, slashIdx)}/_rels/${actualPath.slice(slashIdx + 1)}.rels`;
      const wsRelsXml = getCleanXml(partMap, wsRelsPath);
      if (wsRelsXml) {
        scanXmlLinear(wsRelsXml, {
          onOpen(local, attrs) {
            if (
              local === 'Relationship' &&
              attrs.Id &&
              mountedRids.has(attrs.Id) &&
              attrs.Target &&
              String(attrs.TargetMode || '').toLowerCase() !== 'external'
            ) {
              const { resolved, escapesRoot } = resolveInternalRelTarget(wsRelsPath, attrs.Target);
              if (resolved && !escapesRoot) {
                const key = resolved.toLowerCase();
                const prev = partToSheetMeta.get(key);
                if (!prev || (!prev.hidden && isHiddenSheet)) {
                  partToSheetMeta.set(key, { layer: baseLayer, hidden: isHiddenSheet, anchorSheet });
                }
              }
            }
          },
        });
      }
    }
  }

  // Propagate drawing -> chart/diagram ownership via xl/drawings/_rels/*.rels
  const drawingParts = [...partMap.keys()]
    .filter((p) => /^xl\/drawings\/[^/]+\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (let di = 0; di < drawingParts.length; di += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const dp = drawingParts[di];
    const meta = partToSheetMeta.get(dp.toLowerCase()) || { layer: 'hidden_drawing', hidden: true, anchorSheet: '' };
    const slashD = dp.lastIndexOf('/');
    const dRelsPath =
      slashD === -1 ? `_rels/${dp}.rels` : `${dp.slice(0, slashD)}/_rels/${dp.slice(slashD + 1)}.rels`;
    const dRelsXml = getCleanXml(partMap, dRelsPath);
    if (dRelsXml) {
      scanXmlLinear(dRelsXml, {
        onOpen(local, attrs) {
          if (local === 'Relationship' && attrs.Target && String(attrs.TargetMode || '').toLowerCase() !== 'external') {
            const { resolved, escapesRoot } = resolveInternalRelTarget(dRelsPath, attrs.Target);
            if (resolved && !escapesRoot) {
              const key = resolved.toLowerCase();
              const prev = partToSheetMeta.get(key);
              if (!prev || (!prev.hidden && meta.hidden)) {
                partToSheetMeta.set(key, meta);
              }
            }
          }
        },
      });
    }
    const xml = getCleanXml(partMap, dp);
    if (!xml) continue;
    const anchorBase = meta.anchorSheet ? `sheet:${meta.anchorSheet}#drawing${di + 1}` : `drawing:${di + 1}`;
    extractDrawingTextUnits(xml, anchorBase, meta.layer, meta.hidden, themePalette, units);
  }

  // XLSX embedded charts (xl/charts/chart*.xml)
  const chartParts = [...partMap.keys()]
    .filter((p) => /^xl\/charts\/[^/]+\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (let ci = 0; ci < chartParts.length; ci += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const cp = chartParts[ci];
    const xml = getCleanXml(partMap, cp);
    if (!xml) continue;
    const meta = partToSheetMeta.get(cp.toLowerCase()) || { layer: 'hidden_chart', hidden: true };
    extractChartTextUnits(xml, `chart:${ci + 1}`, meta.layer, meta.hidden, units);
  }

  // Orphaned sharedStrings
  for (let i = 0; i < sharedStrings.length; i += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const trimmedSst = trimAscii(sharedStrings[i]);
    if (!referencedSst.has(i) && trimmedSst) {
      units.push({
        layer: 'residual_shared_string',
        hiddenLayer: true,
        concealedVisual: false,
        anchor: `sharedString:${i}`,
        text: trimmedSst,
      });
    }
  }

  // Excel comments & threaded comments
  const commentParts = [...partMap.keys()]
    .filter((p) => /^xl\/(?:comments\d*|threadedComments\/[^/]+)\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (let cpi = 0; cpi < commentParts.length; cpi += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const cp = commentParts[cpi];
    const xml = getCleanXml(partMap, cp);
    if (!xml) continue;
    let inText = false;
    let idx = 0;
    let chunks = [];
    const safeCp = includeHidden ? defangUntrustedText(cp, 60) : `comments#${cpi + 1}`;
    scanXmlLinear(xml, {
      onOpen(local, _attrs, selfClosing) {
        if ((local === 'comment' || local === 'threadedComment') && !selfClosing) {
          idx += 1;
          chunks = [];
        } else if (local === 't' && !selfClosing) {
          inText = true;
        }
      },
      onText(raw) {
        if (inText) chunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 't') inText = false;
        else if (local === 'comment' || local === 'threadedComment') {
          const txt = trimAscii(chunks.join(''));
          if (txt && units.length < MAX_SCAN_UNITS) {
            units.push({
              layer: 'comments',
              hiddenLayer: true,
              concealedVisual: false,
              anchor: `comment:${safeCp}#${idx}`,
              text: txt,
            });
          }
        }
      },
    });
  }

  extractCommonOoxmlHidden(partMap, includeHidden, units);
  return units;
}

/* ---------------- PPTX Visual Concealment + Layer Extractor ---------------- */

function parsePptxBgColor(xml, themePalette) {
  if (!xml) return '';
  let inBg = false;
  let bgIgnoreDepth = 0;
  let inBgFill = false;
  let bgHex = '';
  scanXmlLinear(xml, {
    onOpen(local, attrs, selfClosing) {
      if (local === 'bg' && !selfClosing) {
        inBg = true;
      } else if (inBg) {
        if (IGNORE_COLOR_CONTAINERS.has(local)) {
          if (!selfClosing) bgIgnoreDepth += 1;
          return;
        }
        if (bgIgnoreDepth > 0) return;
        if ((local === 'solidFill' || local === 'gradFill' || local === 'bgRef') && !selfClosing) {
          inBgFill = true;
        } else if (inBgFill && !bgHex) {
          const hex = resolveColorNode(local, attrs, themePalette);
          if (hex) bgHex = hex;
        }
      }
    },
    onClose(local) {
      if (local === 'bg') {
        inBg = false;
        bgIgnoreDepth = 0;
        inBgFill = false;
      } else if (inBg && IGNORE_COLOR_CONTAINERS.has(local)) {
        if (bgIgnoreDepth > 0) bgIgnoreDepth -= 1;
      } else if (inBg && (local === 'solidFill' || local === 'gradFill' || local === 'bgRef')) {
        inBgFill = false;
      }
    },
  });
  return bgHex;
}

function getRelTargets(partMap, partPath) {
  const slashIdx = partPath.lastIndexOf('/');
  const relsPath =
    slashIdx === -1
      ? `_rels/${partPath}.rels`
      : `${partPath.slice(0, slashIdx)}/_rels/${partPath.slice(slashIdx + 1)}.rels`;
  const xml = getCleanXml(partMap, relsPath);
  const out = [];
  if (!xml) return out;
  scanXmlLinear(xml, {
    onOpen(local, attrs) {
      if (local === 'Relationship' && attrs.Target && String(attrs.TargetMode || '').toLowerCase() !== 'external') {
        const { resolved, escapesRoot } = resolveInternalRelTarget(relsPath, attrs.Target);
        if (resolved && !escapesRoot) {
          out.push({ id: attrs.Id || '', type: String(attrs.Type || ''), target: resolved });
        }
      }
    },
  });
  return out;
}

function extractPptxUnits(partMap, includeHidden) {
  const units = [];
  const lowerMap = new Map();
  for (const k of partMap.keys()) lowerMap.set(k.toLowerCase(), k);

  const themePart = lowerMap.get('ppt/theme/theme1.xml') || [...partMap.keys()].find((k) => /^ppt\/theme\/theme\d+\.xml$/i.test(k));
  const themePalette = themePart ? parseThemeColors(partMap, themePart) : { ...DEFAULT_OFFICE_THEME };

  let slideCx = 9_144_000;
  let slideCy = 6_858_000;
  const presXml = getCleanXml(partMap, 'ppt/presentation.xml');
  const sldRids = [];
  if (presXml) {
    scanXmlLinear(presXml, {
      onOpen(local, attrs) {
        if (local === 'sldSz') {
          const cx = Number(attrs.cx);
          const cy = Number(attrs.cy);
          if (Number.isFinite(cx) && cx > 0 && Number.isFinite(cy) && cy > 0) {
            slideCx = cx;
            slideCy = cy;
          }
        } else if (local === 'sldId') {
          const rid = attrs['r:id'] || attrs.id || '';
          if (rid) sldRids.push(rid);
        }
      },
    });
  }

  const ridToSlide = new Map();
  for (const rel of getRelTargets(partMap, 'ppt/presentation.xml')) {
    if (rel.id) ridToSlide.set(rel.id, rel.target);
  }

  const slidePaths = [];
  const seenSlides = new Set();
  const orphanedSlides = new Set();
  for (const rid of sldRids) {
    const p = ridToSlide.get(rid);
    const actual = p ? (partMap.has(p) ? p : lowerMap.get(p.toLowerCase())) : null;
    if (actual && !seenSlides.has(actual)) {
      slidePaths.push(actual);
      seenSlides.add(actual);
    }
  }
  for (const p of [...partMap.keys()].sort(compareCodepoints)) {
    if (/^ppt\/slides\/slide\d+\.xml$/i.test(p) && !seenSlides.has(p)) {
      slidePaths.push(p);
      seenSlides.add(p);
      if (presXml) orphanedSlides.add(p);
    }
  }

  // Cache master & layout backgrounds (cascades Master -> Layout -> Slide)
  const bgCache = new Map();
  const getBgHex = (partPath) => {
    const low = partPath.toLowerCase();
    if (bgCache.has(low)) return bgCache.get(low);
    const actual = partMap.has(partPath) ? partPath : lowerMap.get(low);
    const hex = actual ? parsePptxBgColor(getCleanXml(partMap, actual), themePalette) : '';
    bgCache.set(low, hex);
    return hex;
  };
  let fallbackMasterBg = '';
  for (const k of [...partMap.keys()].sort(compareCodepoints)) {
    if (/^ppt\/slideMasters\/slideMaster\d+\.xml$/i.test(k)) {
      const mBg = getBgHex(k);
      if (mBg) {
        fallbackMasterBg = mBg;
        break;
      }
    }
  }

  const pushBucket = (arr, layer, hiddenLayer, concealedVisual, anchor) => {
    const txt = trimAscii(arr.join(''));
    if (txt && units.length < MAX_SCAN_UNITS) {
      units.push({ layer, hiddenLayer, concealedVisual, anchor, text: txt });
    }
  };

  const partToPptxMeta = new Map();
  const registerPptxPartMeta = (targetPart, layer, hidden, concealed) => {
    if (!targetPart) return;
    const key = targetPart.toLowerCase();
    const prev = partToPptxMeta.get(key);
    if (!prev || (prev.hidden && !hidden) || (!prev.concealed && concealed && prev.hidden === hidden)) {
      partToPptxMeta.set(key, { layer, hidden, concealed });
    }
  };

  for (let si = 0; si < slidePaths.length; si += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const spath = slidePaths[si];
    const xml = getCleanXml(partMap, spath);
    if (!xml) continue;
    const slideNum = si + 1;

    // Resolve layout & master background for this slide + direct slide relationships
    let inheritedBgHex = '';
    const slideRels = getRelTargets(partMap, spath);
    const slideRidMap = new Map();
    for (const rel of slideRels) {
      if (rel.id && rel.target) slideRidMap.set(rel.id, rel.target);
    }
    const layoutRel = slideRels.find((r) => /slideLayout/i.test(r.type) || /slideLayouts\//i.test(r.target));
    if (layoutRel) {
      inheritedBgHex = getBgHex(layoutRel.target);
      if (!inheritedBgHex) {
        const layoutRels = getRelTargets(partMap, layoutRel.target);
        const masterRel = layoutRels.find((r) => /slideMaster/i.test(r.type) || /slideMasters\//i.test(r.target));
        if (masterRel) inheritedBgHex = getBgHex(masterRel.target);
      }
    }
    if (!inheritedBgHex) inheritedBgHex = fallbackMasterBg;

    let hiddenSlide = orphanedSlides.has(spath);
    let slideBgHex = '';
    let inBg = false;
    let bgIgnoreDepth = 0;
    let inBgFill = false;
    let grpStack = []; // each entry: { inGrpSpPr, inXfrm, offX, offY, extCx, extCy, offSlide }
    let shapeSeq = 0;
    let curShape = null;
    // Track <p:graphicFrame> tables (<a:tbl><a:tr><a:tc>) + <p:xfrm> off-slide coords
    let inGraphicFrame = false;
    let inGfXfrm = false;
    let gfOffX = null;
    let gfOffY = null;
    let gfExtCx = null;
    let gfExtCy = null;
    let gfOffSlide = false;
    let tblSeq = 0;
    let inTbl = false;
    let rowIdx = 0;
    let colIdx = 0;
    let curCell = null;

    const isBoxOffSlide = (x, y, cx, cy) =>
      x !== null &&
      y !== null &&
      cx !== null &&
      cy !== null &&
      cx > 0 &&
      cy > 0 &&
      (x + cx <= 0 || y + cy <= 0 || x >= slideCx || y >= slideCy);

    const anyAncestorGroupOffSlide = () => grpStack.some((g) => g.offSlide);

    scanXmlLinear(xml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'sld') {
          if (attrs.show === '0' || String(attrs.show || '').toLowerCase() === 'false') {
            hiddenSlide = true;
          }
        } else if (local === 'bg' && !selfClosing) {
          inBg = true;
        } else if (inBg) {
          if (IGNORE_COLOR_CONTAINERS.has(local)) {
            if (!selfClosing) bgIgnoreDepth += 1;
            return;
          }
          if (bgIgnoreDepth > 0) return;
          if ((local === 'solidFill' || local === 'gradFill' || local === 'bgRef') && !selfClosing) {
            inBgFill = true;
          } else if (inBgFill && !slideBgHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) slideBgHex = hex;
          }
        } else if (local === 'grpSp' && !selfClosing) {
          grpStack.push({
            topLevel: grpStack.length === 0,
            inGrpSpPr: false,
            inXfrm: false,
            offX: null,
            offY: null,
            extCx: null,
            extCy: null,
            offSlide: anyAncestorGroupOffSlide(),
          });
        } else if (grpStack.length > 0 && !curShape && !inGraphicFrame && local === 'grpSpPr' && !selfClosing) {
          grpStack[grpStack.length - 1].inGrpSpPr = true;
        } else if (grpStack.length > 0 && grpStack[grpStack.length - 1].inGrpSpPr && local === 'xfrm' && !selfClosing) {
          grpStack[grpStack.length - 1].inXfrm = true;
        } else if (grpStack.length > 0 && grpStack[grpStack.length - 1].inXfrm && local === 'off') {
          const g = grpStack[grpStack.length - 1];
          const x = Number(attrs.x);
          const y = Number(attrs.y);
          if (Number.isFinite(x) && Number.isFinite(y)) {
            g.offX = x;
            g.offY = y;
            if (g.topLevel && isBoxOffSlide(g.offX, g.offY, g.extCx, g.extCy)) g.offSlide = true;
          }
        } else if (grpStack.length > 0 && grpStack[grpStack.length - 1].inXfrm && local === 'ext') {
          const g = grpStack[grpStack.length - 1];
          const cx = Number(attrs.cx);
          const cy = Number(attrs.cy);
          if (Number.isFinite(cx) && Number.isFinite(cy)) {
            g.extCx = cx;
            g.extCy = cy;
            if (g.topLevel && isBoxOffSlide(g.offX, g.offY, g.extCx, g.extCy)) g.offSlide = true;
          }
        } else if (local === 'graphicFrame' && !selfClosing) {
          inGraphicFrame = true;
          inGfXfrm = false;
          gfOffX = null;
          gfOffY = null;
          gfExtCx = null;
          gfExtCy = null;
          gfOffSlide = anyAncestorGroupOffSlide();
        } else if (inGraphicFrame && !inTbl && local === 'xfrm' && !selfClosing) {
          inGfXfrm = true;
        } else if (inGfXfrm && local === 'off') {
          const x = Number(attrs.x);
          const y = Number(attrs.y);
          if (Number.isFinite(x) && Number.isFinite(y)) {
            gfOffX = x;
            gfOffY = y;
            if (grpStack.length === 0 && isBoxOffSlide(gfOffX, gfOffY, gfExtCx, gfExtCy)) gfOffSlide = true;
          }
        } else if (inGfXfrm && local === 'ext') {
          const cx = Number(attrs.cx);
          const cy = Number(attrs.cy);
          if (Number.isFinite(cx) && Number.isFinite(cy)) {
            gfExtCx = cx;
            gfExtCy = cy;
            if (grpStack.length === 0 && isBoxOffSlide(gfOffX, gfOffY, gfExtCx, gfExtCy)) gfOffSlide = true;
          }
        } else if (inGraphicFrame && local === 'chart') {
          const rid = attrs['r:id'] || attrs.id || '';
          const tgt = rid ? slideRidMap.get(rid) : '';
          if (tgt) {
            if (gfOffSlide) registerPptxPartMeta(tgt, 'pptx_off_slide_shape', true, true);
            else if (hiddenSlide) registerPptxPartMeta(tgt, 'hidden_slide', true, false);
            else registerPptxPartMeta(tgt, 'visible', false, false);
          }
        } else if (inGraphicFrame && local === 'relIds') {
          const rid = attrs['r:dm'] || attrs.dm || '';
          const tgt = rid ? slideRidMap.get(rid) : '';
          if (tgt) {
            if (gfOffSlide) registerPptxPartMeta(tgt, 'pptx_off_slide_shape', true, true);
            else if (hiddenSlide) registerPptxPartMeta(tgt, 'hidden_slide', true, false);
            else registerPptxPartMeta(tgt, 'visible', false, false);
          }
        } else if (inGraphicFrame && local === 'tbl' && !selfClosing) {
          inTbl = true;
          tblSeq += 1;
          rowIdx = 0;
        } else if (inTbl && local === 'tr' && !selfClosing) {
          rowIdx += 1;
          colIdx = 0;
        } else if (inTbl && local === 'tc' && !selfClosing) {
          colIdx += 1;
          curCell = {
            row: rowIdx,
            col: colIdx,
            inTcPr: false,
            ignoreDepth: 0,
            inFill: false,
            cellFillHex: '',
            inPPr: false,
            inDefRPr: false,
            defColorHex: '',
            defSz: null,
            inRun: false,
            inRPr: false,
            runColorHex: '',
            runSz: null,
            inT: false,
            vis: [],
            white: [],
            micro: [],
          };
        } else if (curCell) {
          if (IGNORE_COLOR_CONTAINERS.has(local)) {
            if (!selfClosing) curCell.ignoreDepth += 1;
            return;
          }
          if (curCell.ignoreDepth > 0) return;
          if (local === 'tcPr' && !selfClosing) curCell.inTcPr = true;
          else if ((local === 'solidFill' || local === 'gradFill') && !selfClosing) curCell.inFill = true;
          else if (curCell.inTcPr && local === 'noFill') curCell.cellFillHex = '';
          else if (curCell.inTcPr && curCell.inFill && !curCell.cellFillHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) curCell.cellFillHex = hex;
          } else if (local === 'p' && !selfClosing) {
            curCell.defColorHex = '';
            curCell.defSz = null;
          } else if (local === 'pPr' && !selfClosing) curCell.inPPr = true;
          else if (curCell.inPPr && local === 'defRPr') {
            const sz = Number(attrs.sz);
            if (Number.isFinite(sz) && sz >= 0) curCell.defSz = sz;
            if (!selfClosing) curCell.inDefRPr = true;
          } else if (curCell.inDefRPr && curCell.inFill && !curCell.defColorHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) curCell.defColorHex = hex;
          } else if (local === 'r' && !selfClosing) {
            curCell.inRun = true;
            curCell.inRPr = false;
            curCell.runColorHex = '';
            curCell.runSz = null;
          } else if (curCell.inRun && local === 'rPr') {
            const sz = Number(attrs.sz);
            if (Number.isFinite(sz) && sz >= 0) curCell.runSz = sz;
            if (!selfClosing) curCell.inRPr = true;
          } else if (curCell.inRPr && curCell.inFill && !curCell.runColorHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) curCell.runColorHex = hex;
          } else if (curCell.inRun && local === 't' && !selfClosing) {
            curCell.inT = true;
          } else if (local === 'br') {
            curCell.vis.push(' ');
            curCell.white.push(' ');
            curCell.micro.push(' ');
          }
        } else if ((local === 'sp' || local === 'cxnSp') && !selfClosing) {
          shapeSeq += 1;
          curShape = {
            seq: shapeSeq,
            topLevel: grpStack.length === 0,
            groupOffSlide: anyAncestorGroupOffSlide(),
            inSpPr: false,
            hasNoFill: false,
            inStyle: false,
            inFillRef: false,
            inFontRef: false,
            styleFillHex: '',
            styleFontColorHex: '',
            inXfrm: false,
            ignoreDepth: 0,
            inFill: false,
            offX: null,
            offY: null,
            extCx: null,
            extCy: null,
            shapeFillHex: '',
            inPPr: false,
            inDefRPr: false,
            defColorHex: '',
            defSz: null,
            inRun: false,
            inRPr: false,
            runColorHex: '',
            runSz: null,
            inT: false,
            vis: [],
            white: [],
            micro: [],
          };
        } else if (curShape) {
          if (IGNORE_COLOR_CONTAINERS.has(local)) {
            if (!selfClosing) curShape.ignoreDepth += 1;
            return;
          }
          if (curShape.ignoreDepth > 0) return;
          if (local === 'spPr' && !selfClosing) curShape.inSpPr = true;
          else if (local === 'style' && !selfClosing) curShape.inStyle = true;
          else if (curShape.inStyle && local === 'fillRef' && !selfClosing) {
            const idx = Number(attrs.idx);
            if (Number.isFinite(idx) && idx > 0) curShape.inFillRef = true;
          } else if (curShape.inStyle && local === 'fontRef' && !selfClosing) {
            if (String(attrs.idx || '').toLowerCase() !== 'none') curShape.inFontRef = true;
          } else if (curShape.inStyle && curShape.inFillRef && !curShape.styleFillHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) curShape.styleFillHex = hex;
          } else if (curShape.inStyle && curShape.inFontRef && !curShape.styleFontColorHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) curShape.styleFontColorHex = hex;
          } else if ((local === 'solidFill' || local === 'gradFill') && !selfClosing) curShape.inFill = true;
          else if (curShape.inSpPr && local === 'noFill') {
            curShape.shapeFillHex = '';
            curShape.hasNoFill = true;
          } else if (curShape.inSpPr && local === 'xfrm' && !selfClosing) curShape.inXfrm = true;
          else if (curShape.inSpPr && curShape.inXfrm && local === 'off') {
            const x = Number(attrs.x);
            const y = Number(attrs.y);
            if (Number.isFinite(x) && Number.isFinite(y)) {
              curShape.offX = x;
              curShape.offY = y;
            }
          } else if (curShape.inSpPr && curShape.inXfrm && local === 'ext') {
            const cx = Number(attrs.cx);
            const cy = Number(attrs.cy);
            if (Number.isFinite(cx) && Number.isFinite(cy)) {
              curShape.extCx = cx;
              curShape.extCy = cy;
            }
          } else if (curShape.inSpPr && curShape.inFill && !curShape.shapeFillHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) {
              curShape.shapeFillHex = hex;
              curShape.hasNoFill = false;
            }
          } else if (local === 'p' && !selfClosing) {
            curShape.defColorHex = '';
            curShape.defSz = null;
          } else if (local === 'pPr' && !selfClosing) {
            curShape.inPPr = true;
          } else if (curShape.inPPr && local === 'defRPr') {
            const sz = Number(attrs.sz);
            if (Number.isFinite(sz) && sz >= 0) curShape.defSz = sz;
            if (!selfClosing) curShape.inDefRPr = true;
          } else if (curShape.inDefRPr && curShape.inFill && !curShape.defColorHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) curShape.defColorHex = hex;
          } else if (local === 'r' && !selfClosing) {
            curShape.inRun = true;
            curShape.inRPr = false;
            curShape.runColorHex = '';
            curShape.runSz = null;
          } else if (curShape.inRun && local === 'rPr') {
            const sz = Number(attrs.sz);
            if (Number.isFinite(sz) && sz >= 0) curShape.runSz = sz;
            if (!selfClosing) curShape.inRPr = true;
          } else if (curShape.inRPr && curShape.inFill && !curShape.runColorHex) {
            const hex = resolveColorNode(local, attrs, themePalette);
            if (hex) curShape.runColorHex = hex;
          } else if (curShape.inRun && local === 't' && !selfClosing) {
            curShape.inT = true;
          } else if (local === 'br') {
            curShape.vis.push(' ');
            curShape.white.push(' ');
            curShape.micro.push(' ');
          }
        }
      },
      onText(raw) {
        if (curCell && curCell.inT && curCell.ignoreDepth === 0) {
          const decoded = decodeXmlEntities(raw);
          const effBg = curCell.cellFillHex || slideBgHex || inheritedBgHex || 'FFFFFF';
          const effColor = curCell.runColorHex || curCell.defColorHex;
          const effSz = curCell.runSz !== null ? curCell.runSz : curCell.defSz;
          if (isWhiteOrMatchingHex(effColor, effBg, '')) curCell.white.push(decoded);
          else if (effSz !== null && effSz >= 0 && effSz <= 200) curCell.micro.push(decoded);
          else curCell.vis.push(decoded);
          return;
        }
        if (!curShape || !curShape.inT || curShape.ignoreDepth > 0) return;
        const decoded = decodeXmlEntities(raw);
        const effBg =
          curShape.shapeFillHex ||
          (!curShape.hasNoFill ? curShape.styleFillHex : '') ||
          slideBgHex ||
          inheritedBgHex ||
          'FFFFFF';
        const effColor = curShape.runColorHex || curShape.defColorHex || curShape.styleFontColorHex;
        const effSz = curShape.runSz !== null ? curShape.runSz : curShape.defSz;
        if (isWhiteOrMatchingHex(effColor, effBg, '')) {
          curShape.white.push(decoded);
        } else if (effSz !== null && effSz >= 0 && effSz <= 200) {
          curShape.micro.push(decoded);
        } else {
          curShape.vis.push(decoded);
        }
      },
      onClose(local) {
        if (local === 'bg') {
          inBg = false;
          bgIgnoreDepth = 0;
          inBgFill = false;
        } else if (inBg && IGNORE_COLOR_CONTAINERS.has(local)) {
          if (bgIgnoreDepth > 0) bgIgnoreDepth -= 1;
        } else if (inBg && (local === 'solidFill' || local === 'gradFill' || local === 'bgRef')) {
          inBgFill = false;
        } else if (curCell) {
          if (IGNORE_COLOR_CONTAINERS.has(local)) {
            if (curCell.ignoreDepth > 0) curCell.ignoreDepth -= 1;
            return;
          }
          if (curCell.ignoreDepth > 0) return;
          if (local === 'solidFill' || local === 'gradFill') curCell.inFill = false;
          else if (local === 'tcPr') { curCell.inTcPr = false; curCell.inFill = false; }
          else if (local === 'defRPr') { curCell.inDefRPr = false; curCell.inFill = false; }
          else if (local === 'pPr') { curCell.inPPr = false; curCell.inDefRPr = false; curCell.inFill = false; }
          else if (local === 'rPr') { curCell.inRPr = false; curCell.inFill = false; }
          else if (local === 't') curCell.inT = false;
          else if (local === 'r') { curCell.inRun = false; curCell.inRPr = false; curCell.inT = false; curCell.inFill = false; }
          else if (local === 'p') {
            if (curCell.vis.length > 0) curCell.vis.push(' ');
            if (curCell.white.length > 0) curCell.white.push(' ');
            if (curCell.micro.length > 0) curCell.micro.push(' ');
          } else if (local === 'tc') {
            const c = curCell;
            curCell = null;
            const anchorBase = `slide:${slideNum}#tbl${tblSeq}r${c.row}c${c.col}`;
            if (gfOffSlide) {
              const allTxt = trimAscii([c.vis.join(''), c.white.join(''), c.micro.join('')].filter(Boolean).join(' '));
              if (allTxt && units.length < MAX_SCAN_UNITS) {
                units.push({
                  layer: 'pptx_off_slide_shape',
                  hiddenLayer: true,
                  concealedVisual: true,
                  anchor: `${anchorBase}#off-slide`,
                  text: allTxt,
                });
              }
            } else if (hiddenSlide) {
              const allTxt = trimAscii([c.vis.join(''), c.white.join(''), c.micro.join('')].filter(Boolean).join(' '));
              if (allTxt && units.length < MAX_SCAN_UNITS) {
                units.push({
                  layer: 'hidden_slide',
                  hiddenLayer: true,
                  concealedVisual: false,
                  anchor: anchorBase,
                  text: allTxt,
                });
              }
            } else {
              pushBucket(c.vis, 'visible', false, false, anchorBase);
              pushBucket(c.white, 'pptx_white_or_matching_text', true, true, `${anchorBase}#white-text`);
              pushBucket(c.micro, 'pptx_micro_font_text', true, true, `${anchorBase}#micro-font`);
            }
          }
        } else if (inGfXfrm && local === 'xfrm') {
          inGfXfrm = false;
        } else if (local === 'tbl' && inTbl) {
          inTbl = false;
        } else if (local === 'graphicFrame' && inGraphicFrame) {
          inGraphicFrame = false;
          inGfXfrm = false;
          inTbl = false;
          gfOffSlide = false;
        } else if (curShape) {
          if (IGNORE_COLOR_CONTAINERS.has(local)) {
            if (curShape.ignoreDepth > 0) curShape.ignoreDepth -= 1;
            return;
          }
          if (curShape.ignoreDepth > 0) return;
          if (local === 'solidFill' || local === 'gradFill') curShape.inFill = false;
          else if (local === 'fillRef') curShape.inFillRef = false;
          else if (local === 'fontRef') curShape.inFontRef = false;
          else if (local === 'style') {
            curShape.inStyle = false;
            curShape.inFillRef = false;
            curShape.inFontRef = false;
          } else if (local === 'xfrm') curShape.inXfrm = false;
          else if (local === 'spPr') {
            curShape.inSpPr = false;
            curShape.inFill = false;
          } else if (local === 'defRPr') { curShape.inDefRPr = false; curShape.inFill = false; }
          else if (local === 'pPr') { curShape.inPPr = false; curShape.inDefRPr = false; curShape.inFill = false; }
          else if (local === 'rPr') { curShape.inRPr = false; curShape.inFill = false; }
          else if (local === 't') curShape.inT = false;
          else if (local === 'r') {
            curShape.inRun = false;
            curShape.inRPr = false;
            curShape.inT = false;
            curShape.inFill = false;
          } else if (local === 'p') {
            if (curShape.vis.length > 0) curShape.vis.push(' ');
            if (curShape.white.length > 0) curShape.white.push(' ');
            if (curShape.micro.length > 0) curShape.micro.push(' ');
          } else if (local === 'sp' || local === 'cxnSp') {
            const sh = curShape;
            curShape = null;
            const offSlide =
              sh.groupOffSlide ||
              (sh.topLevel && isBoxOffSlide(sh.offX, sh.offY, sh.extCx, sh.extCy));
            const anchorBase = `slide:${slideNum}#sp${sh.seq}`;
            if (offSlide) {
              const allTxt = trimAscii([sh.vis.join(''), sh.white.join(''), sh.micro.join('')].filter(Boolean).join(' '));
              if (allTxt && units.length < MAX_SCAN_UNITS) {
                units.push({
                  layer: 'pptx_off_slide_shape',
                  hiddenLayer: true,
                  concealedVisual: true,
                  anchor: `${anchorBase}#off-slide`,
                  text: allTxt,
                });
              }
            } else if (hiddenSlide) {
              const allTxt = trimAscii([sh.vis.join(''), sh.white.join(''), sh.micro.join('')].filter(Boolean).join(' '));
              if (allTxt && units.length < MAX_SCAN_UNITS) {
                units.push({
                  layer: 'hidden_slide',
                  hiddenLayer: true,
                  concealedVisual: false,
                  anchor: anchorBase,
                  text: allTxt,
                });
              }
            } else {
              pushBucket(sh.vis, 'visible', false, false, anchorBase);
              pushBucket(sh.white, 'pptx_white_or_matching_text', true, true, `${anchorBase}#white-text`);
              pushBucket(sh.micro, 'pptx_micro_font_text', true, true, `${anchorBase}#micro-font`);
            }
          }
        } else if (grpStack.length > 0) {
          if (local === 'xfrm') grpStack[grpStack.length - 1].inXfrm = false;
          else if (local === 'grpSpPr') {
            grpStack[grpStack.length - 1].inGrpSpPr = false;
            grpStack[grpStack.length - 1].inXfrm = false;
          } else if (local === 'grpSp') {
            grpStack.pop();
          }
        }
      },
    });
  }

  // Register any charts/diagrams referenced from speaker notes as hidden speaker_notes
  const notesParts = [...partMap.keys()]
    .filter((p) => /^ppt\/notesSlides\/notesSlide\d+\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (const np of notesParts) {
    for (const rel of getRelTargets(partMap, np)) {
      if (rel.target && /^ppt\/(?:charts|diagrams)\//i.test(rel.target)) {
        registerPptxPartMeta(rel.target, 'speaker_notes', true, false);
      }
    }
  }

  // PPTX charts (ppt/charts/chart*.xml) & SmartArt diagrams (ppt/diagrams/data*.xml)
  const pptCharts = [...partMap.keys()]
    .filter((p) => /^ppt\/charts\/[^/]+\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (let ci = 0; ci < pptCharts.length; ci += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const cp = pptCharts[ci];
    const xml = getCleanXml(partMap, cp);
    if (!xml) continue;
    const meta = partToPptxMeta.get(cp.toLowerCase()) || { layer: 'hidden_chart', hidden: true, concealed: false };
    const beforeLen = units.length;
    extractChartTextUnits(xml, `ppt-chart:${ci + 1}`, meta.layer, meta.hidden, units);
    if (meta.concealed) {
      for (let u = beforeLen; u < units.length; u += 1) units[u].concealedVisual = true;
    }
  }
  const pptDiagrams = [...partMap.keys()]
    .filter((p) => /^ppt\/diagrams\/data[^/]*\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (let di = 0; di < pptDiagrams.length; di += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const dp = pptDiagrams[di];
    const xml = getCleanXml(partMap, dp);
    if (!xml) continue;
    const meta = partToPptxMeta.get(dp.toLowerCase()) || { layer: 'hidden_diagram', hidden: true, concealed: false };
    const beforeLen = units.length;
    extractChartTextUnits(xml, `ppt-diagram:${di + 1}`, meta.layer, meta.hidden, units);
    if (meta.concealed) {
      for (let u = beforeLen; u < units.length; u += 1) units[u].concealedVisual = true;
    }
  }

  // Speaker notes (filtering pure slidenum fields)
  for (const np of notesParts) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const xml = getCleanXml(partMap, np);
    if (!xml) continue;
    let inSlideNumFld = false;
    let inT = false;
    const chunks = [];
    scanXmlLinear(xml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'fld' && String(attrs.type || '').toLowerCase() === 'slidenum' && !selfClosing) {
          inSlideNumFld = true;
        } else if (!inSlideNumFld && local === 't' && !selfClosing) {
          inT = true;
        }
      },
      onText(raw) {
        if (inT && !inSlideNumFld) chunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 't') inT = false;
        else if (local === 'fld') inSlideNumFld = false;
        else if (local === 'p' && chunks.length > 0) chunks.push(' ');
      },
    });
    const txt = trimAscii(chunks.join(''));
    if (txt) {
      units.push({
        layer: 'speaker_notes',
        hiddenLayer: true,
        concealedVisual: false,
        anchor: `notes:${np.slice(16)}`,
        text: txt,
      });
    }
  }

  // PPTX comments
  const commentParts = [...partMap.keys()]
    .filter((p) => /^ppt\/comments\/[^/]+\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (let cpi = 0; cpi < commentParts.length; cpi += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const cp = commentParts[cpi];
    const xml = getCleanXml(partMap, cp);
    if (!xml) continue;
    let inText = false;
    let idx = 0;
    let chunks = [];
    const safeCp = includeHidden ? defangUntrustedText(cp, 60) : `comments#${cpi + 1}`;
    scanXmlLinear(xml, {
      onOpen(local, _attrs, selfClosing) {
        if (local === 'cm' && !selfClosing) {
          idx += 1;
          chunks = [];
        } else if ((local === 'text' || local === 't') && !selfClosing) {
          inText = true;
        }
      },
      onText(raw) {
        if (inText) chunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 'text' || local === 't') inText = false;
        else if (local === 'cm') {
          const txt = trimAscii(chunks.join(''));
          if (txt && units.length < MAX_SCAN_UNITS) {
            units.push({
              layer: 'comments',
              hiddenLayer: true,
              concealedVisual: false,
              anchor: `comment:${safeCp}#${idx}`,
              text: txt,
            });
          }
        }
      },
    });
  }

  extractCommonOoxmlHidden(partMap, includeHidden, units);
  return units;
}

/* ---------------- PDF Visual Concealment + Layer Extractor ---------------- */

function isPdfWs(ch) {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\0';
}

function isPdfDelim(ch) {
  return (
    ch === '(' ||
    ch === ')' ||
    ch === '<' ||
    ch === '>' ||
    ch === '[' ||
    ch === ']' ||
    ch === '{' ||
    ch === '}' ||
    ch === '/' ||
    ch === '%'
  );
}

function mulMat(a, b) {
  return [
    a[0] * b[0] + a[2] * b[1],
    a[1] * b[0] + a[3] * b[1],
    a[0] * b[2] + a[2] * b[3],
    a[1] * b[2] + a[3] * b[3],
    a[0] * b[4] + a[2] * b[5] + a[4],
    a[1] * b[4] + a[3] * b[5] + a[5],
  ];
}

function applyMat(m, x, y) {
  return [m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]];
}

function decodePdfByteArray(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    const evenEnd = 2 + Math.floor((bytes.length - 2) / 2) * 2;
    return UTF16BE_DECODER.decode(Uint8Array.from(bytes.slice(2, evenEnd)));
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    const evenEnd = 2 + Math.floor((bytes.length - 2) / 2) * 2;
    return UTF16LE_DECODER.decode(Uint8Array.from(bytes.slice(2, evenEnd)));
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return UTF8_REPLACE_DECODER.decode(Uint8Array.from(bytes.slice(3)));
  }
  let hasHigh = false;
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] >= 0x80) {
      hasHigh = true;
      break;
    }
  }
  if (hasHigh) {
    try {
      return UTF8_STRICT_DECODER.decode(Uint8Array.from(bytes));
    } catch {
      // Fall through to Latin-1 below
    }
  }
  let s = '';
  for (let i = 0; i < bytes.length; i += 1) s += String.fromCharCode(bytes[i]);
  return s;
}

function decodePdfName(raw) {
  if (!raw.includes('#')) return raw;
  return raw.replace(/#([0-9a-fA-F]{2})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function scanPdfLit(src, start, end, resyncState = null, activeFont = null) {
  const cap = Math.min(end, start + 65536);
  let i = start + 1;
  let depth = 1;
  const bytes = [];
  while (i < cap && depth > 0) {
    const ch = src[i];
    if (ch === '\\' && i + 1 < cap) {
      const nx = src[i + 1];
      if (nx === 'n') { bytes.push(0x0a); i += 2; continue; }
      if (nx === 'r') { bytes.push(0x0d); i += 2; continue; }
      if (nx === 't') { bytes.push(0x09); i += 2; continue; }
      if (nx === '\n') { i += 2; continue; }
      if (nx === '\r') { i += (i + 2 < cap && src[i + 2] === '\n') ? 3 : 2; continue; }
      if (nx >= '0' && nx <= '7') {
        let oct = nx;
        let step = 2;
        if (i + 2 < cap && src[i + 2] >= '0' && src[i + 2] <= '7') {
          oct += src[i + 2];
          step = 3;
          if (i + 3 < cap && src[i + 3] >= '0' && src[i + 3] <= '7') {
            oct += src[i + 3];
            step = 4;
          }
        }
        bytes.push(parseInt(oct, 8) & 0xff);
        i += step;
        continue;
      }
      bytes.push(nx.charCodeAt(0) & 0xff);
      i += 2;
      continue;
    }
    if (ch === '(') {
      depth += 1;
      bytes.push(0x28);
      i += 1;
      continue;
    }
    if (ch === ')') {
      depth -= 1;
      if (depth > 0) bytes.push(0x29);
      i += 1;
      continue;
    }
    bytes.push(ch.charCodeAt(0) & 0xff);
    i += 1;
  }
  if (depth > 0) {
    if (resyncState && resyncState.resyncs < 8) {
      resyncState.resyncs += 1;
      return { text: '', next: start + 1 };
    }
    return { text: '', next: cap };
  }
  if (activeFont && bytes.length > 0) {
    const fontDec = decodePdfBytesWithFont(Buffer.from(bytes), activeFont, false);
    if (fontDec !== null) return { text: fontDec, next: i };
  }
  return { text: decodePdfByteArray(bytes), next: i };
}

function isPdfHexDigit(ch) {
  return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

function decodePdfHex(hexRaw, activeFont = null) {
  const clean = hexRaw.replace(/[\x00 \t\n\r\f]+/g, '');
  if (!clean || clean.length > 32768 || !/^[0-9a-fA-F]+$/.test(clean)) return '';
  const padded = clean.length % 2 === 1 ? clean + '0' : clean;
  const bytes = [];
  for (let i = 0; i < padded.length; i += 2) {
    bytes.push(parseInt(padded.slice(i, i + 2), 16));
  }
  if (activeFont && bytes.length > 0) {
    const fontDec = decodePdfBytesWithFont(Buffer.from(bytes), activeFont, false);
    if (fontDec !== null) return fontDec;
  }
  return decodePdfByteArray(bytes);
}

function scanPdfHex(src, start, end, activeFont = null) {
  let j = start + 1;
  while (j < end) {
    const c = src[j];
    if (isPdfHexDigit(c) || isPdfWs(c)) {
      j += 1;
    } else {
      break;
    }
  }
  if (j < end && src[j] === '>') {
    return { ok: true, text: decodePdfHex(src.slice(start + 1, j), activeFont), next: j + 1 };
  }
  return { ok: false, text: '', next: start + 1 };
}

function skipPdfWsAndComments(src, pos, end) {
  let i = pos;
  while (i < end) {
    const ch = src[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < end && src[i] !== '\n' && src[i] !== '\r') i += 1;
      continue;
    }
    break;
  }
  return i;
}

function collectIndirectPdfStrings(src) {
  const out = new Map();
  if (!src) return out;
  const n = src.length;
  const resyncState = { resyncs: 0 };
  const pushVal = (id, val) => {
    if (!val) return;
    let arr = out.get(id);
    if (!arr) {
      if (out.size >= 4096) return;
      arr = [];
      out.set(id, arr);
    }
    if (arr.length < 8 && !arr.includes(val)) arr.push(val);
  };
  let i = 0;
  let dictDepth = 0;
  while (i < n) {
    const ch = src[i];
    if (isPdfWs(ch)) { i += 1; continue; }
    if (ch === '%') {
      i += 1;
      while (i < n && src[i] !== '\n' && src[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      i = scanPdfLit(src, i, n, resyncState).next;
      continue;
    }
    if (ch === '<' && i + 1 < n && src[i + 1] === '<') {
      dictDepth += 1;
      i += 2;
      continue;
    }
    if (ch === '>' && i + 1 < n && src[i + 1] === '>') {
      if (dictDepth > 0) dictDepth -= 1;
      i += 2;
      continue;
    }
    if (ch === '<') {
      i = scanPdfHex(src, i, n).next;
      continue;
    }
    if (dictDepth === 0 && ch >= '0' && ch <= '9') {
      const d1Start = i;
      while (i < n && src[i] >= '0' && src[i] <= '9') i += 1;
      if (i < n && isPdfWs(src[i])) {
        const d1 = src.slice(d1Start, i);
        let j = skipPdfWsAndComments(src, i, n);
        const d2Start = j;
        while (j < n && src[j] >= '0' && src[j] <= '9') j += 1;
        if (j > d2Start && j < n && isPdfWs(src[j])) {
          const d2 = src.slice(d2Start, j);
          let k = skipPdfWsAndComments(src, j, n);
          if (
            src.startsWith('obj', k) &&
            (k + 3 >= n || isPdfWs(src[k + 3]) || isPdfDelim(src[k + 3]))
          ) {
            let vPos = skipPdfWsAndComments(src, k + 3, n);
            if (vPos < n && src[vPos] === '(') {
              const res = scanPdfLit(src, vPos, n, resyncState);
              if (res.text) pushVal(`${d1} ${d2}`, res.text);
              i = res.next;
              continue;
            }
            if (vPos < n && src[vPos] === '<' && src[vPos + 1] !== '<') {
              const res = scanPdfHex(src, vPos, n);
              if (res.ok && res.text) pushVal(`${d1} ${d2}`, res.text);
              i = res.next;
              continue;
            }
            i = vPos;
            continue;
          }
        }
      }
      continue;
    }
    i += 1;
  }
  return out;
}

function extractPdfKeyStringsMap(corpora, keyLimits, indirectStrings) {
  const out = new Map();
  for (const k of Object.keys(keyLimits)) out.set(k, []);
  const resyncState = { resyncs: 0 };
  for (const src of corpora) {
    if (!src) continue;
    const n = src.length;
    let i = 0;
    let dictDepth = 0;
    while (i < n) {
      const ch = src[i];
      if (isPdfWs(ch)) { i += 1; continue; }
      if (ch === '%') {
        i += 1;
        while (i < n && src[i] !== '\n' && src[i] !== '\r') i += 1;
        continue;
      }
      if (ch === '(') {
        i = scanPdfLit(src, i, n, resyncState).next;
        continue;
      }
      if (ch === '<' && i + 1 < n && src[i + 1] === '<') {
        dictDepth += 1;
        i += 2;
        continue;
      }
      if (ch === '>' && i + 1 < n && src[i + 1] === '>') {
        if (dictDepth > 0) dictDepth -= 1;
        i += 2;
        continue;
      }
      if (ch === '<') {
        i = scanPdfHex(src, i, n).next;
        continue;
      }
      if (ch === '/') {
        const start = i + 1;
        i += 1;
        while (i < n && !isPdfWs(src[i]) && !isPdfDelim(src[i])) i += 1;
        if (dictDepth > 0) {
          const key = decodePdfName(src.slice(start, i));
          if (Object.prototype.hasOwnProperty.call(keyLimits, key)) {
            const bucket = out.get(key);
            if (bucket.length < keyLimits[key]) {
              const j = skipPdfWsAndComments(src, i, n);
              if (j < n && src[j] === '(') {
                const res = scanPdfLit(src, j, n, resyncState);
                i = res.next;
                if (res.text) bucket.push(res.text);
                continue;
              }
              if (j < n && src[j] === '<' && src[j + 1] !== '<') {
                const res = scanPdfHex(src, j, n);
                i = res.next;
                if (res.ok && res.text) bucket.push(res.text);
                continue;
              }
              if (j < n && src[j] >= '0' && src[j] <= '9' && indirectStrings.size > 0) {
                let p1 = j;
                while (p1 < n && src[p1] >= '0' && src[p1] <= '9') p1 += 1;
                if (p1 < n && isPdfWs(src[p1])) {
                  const d1 = src.slice(j, p1);
                  let p2 = skipPdfWsAndComments(src, p1, n);
                  const d2Start = p2;
                  while (p2 < n && src[p2] >= '0' && src[p2] <= '9') p2 += 1;
                  if (p2 > d2Start && p2 < n && isPdfWs(src[p2])) {
                    const d2 = src.slice(d2Start, p2);
                    const pR = skipPdfWsAndComments(src, p2, n);
                    if (
                      pR < n &&
                      src[pR] === 'R' &&
                      (pR + 1 >= n || isPdfWs(src[pR + 1]) || isPdfDelim(src[pR + 1]))
                    ) {
                      const vals = indirectStrings.get(`${d1} ${d2}`);
                      if (vals) {
                        for (const val of vals) {
                          if (bucket.length >= keyLimits[key]) break;
                          if (val) bucket.push(val);
                        }
                      }
                      i = pR + 1;
                      continue;
                    }
                  }
                }
              }
            }
          }
        }
        continue;
      }
      i += 1;
    }
  }
  return out;
}

function hasRealPdfImageStream(corpora, streamEntries = [], fontCtx = null) {
  const nonImageKeys = new Set(fontCtx && fontCtx.contentStreamObjKeys ? fontCtx.contentStreamObjKeys : []);
  for (let ei = 0; ei < streamEntries.length; ei += 1) {
    const entry = streamEntries[ei];
    if (!entry) continue;
    if (
      entry.dict &&
      /\/Subtype\s*\/Image(?![A-Za-z0-9_])/.test(entry.dict) &&
      /\/Width\s+([1-9][0-9]*)/.test(entry.dict) &&
      /\/Height\s+([1-9][0-9]*)/.test(entry.dict)
    ) {
      if (isSafeToSkipBinaryStream(entry, fontCtx)) return true;
      if (entry.objKey) nonImageKeys.add(entry.objKey);
    }
  }
  const reImgObj = /<<[^<>]{0,2048}>>[ \t\r\n]{0,32}stream(?:\r\n|\n|\r)/g;
  for (const src of corpora) {
    if (!src || !src.includes('/Image')) continue;
    reImgObj.lastIndex = 0;
    let m;
    while ((m = reImgObj.exec(src)) !== null) {
      const dict = m[0];
      if (!/\/Subtype\s*\/Image(?![A-Za-z0-9_])/.test(dict)) continue;
      const wm = /\/Width\s+([1-9][0-9]*)/.exec(dict);
      const hm = /\/Height\s+([1-9][0-9]*)/.exec(dict);
      if (!wm || !hm) continue;
      const preSlice = src.slice(Math.max(0, m.index - 48), m.index);
      const objMatch = /(\d+)\s+(\d+)\s+obj\s*$/.exec(preSlice);
      if (objMatch && nonImageKeys.has(`${objMatch[1]} ${objMatch[2]}`)) continue;
      const streamStart = m.index + m[0].length;
      const endIdx = src.indexOf('endstream', streamStart);
      const streamHead = src.slice(streamStart, endIdx !== -1 ? Math.min(endIdx, streamStart + 131072) : streamStart + 131072);
      if (hasPdfContentOperatorsLinear(streamHead)) continue;
      return true;
    }
  }
  return false;
}

function hasRealPdfImageObject(corpora, streamEntries = [], fontCtx = null) {
  const nonImageKeys = new Set(fontCtx && fontCtx.contentStreamObjKeys ? fontCtx.contentStreamObjKeys : []);
  for (let ei = 0; ei < streamEntries.length; ei += 1) {
    const entry = streamEntries[ei];
    if (entry && entry.objKey && entry.isBinaryAsset && !isSafeToSkipBinaryStream(entry, fontCtx)) {
      nonImageKeys.add(entry.objKey);
    }
  }
  const resyncState = { resyncs: 0 };
  for (const src of corpora) {
    if (!src) continue;
    const n = src.length;
    let i = 0;
    let dictDepth = 0;
    let sawSubtype = false;
    let currentObjKey = '';
    let prevTok2 = '';
    let prevTok1 = '';
    while (i < n) {
      const ch = src[i];
      if (ch === '%') {
        i += 1;
        while (i < n && src[i] !== '\n' && src[i] !== '\r') i += 1;
        continue;
      }
      if (ch === '(') {
        const res = scanPdfLit(src, i, n, resyncState);
        i = res.next;
        sawSubtype = false;
        continue;
      }
      if (ch === '<' && i + 1 < n && src[i + 1] === '<') {
        dictDepth += 1;
        sawSubtype = false;
        i += 2;
        continue;
      }
      if (ch === '>' && i + 1 < n && src[i + 1] === '>') {
        if (dictDepth > 0) dictDepth -= 1;
        sawSubtype = false;
        i += 2;
        continue;
      }
      if (ch === '/') {
        const start = i;
        i += 1;
        while (i < n && !isPdfWs(src[i]) && !isPdfDelim(src[i])) i += 1;
        const name = '/' + decodePdfName(src.slice(start + 1, i));
        if (dictDepth > 0) {
          if (sawSubtype && name === '/Image' && !nonImageKeys.has(currentObjKey)) return true;
          sawSubtype = name === '/Subtype';
        }
        continue;
      }
      if (isPdfWs(ch)) {
        i += 1;
        continue;
      }
      if (dictDepth === 0 && !isPdfDelim(ch)) {
        const tStart = i;
        while (i < n && !isPdfWs(src[i]) && !isPdfDelim(src[i])) i += 1;
        const tok = src.slice(tStart, i);
        if (tok === 'obj' && /^\d+$/.test(prevTok2) && /^\d+$/.test(prevTok1)) {
          currentObjKey = `${prevTok2} ${prevTok1}`;
          prevTok2 = '';
          prevTok1 = '';
        } else if (tok === 'endobj') {
          currentObjKey = '';
          prevTok2 = '';
          prevTok1 = '';
        } else {
          prevTok2 = prevTok1;
          prevTok1 = tok;
        }
        sawSubtype = false;
        continue;
      }
      sawSubtype = false;
      i += 1;
    }
  }
  return false;
}

function extractPdfConcealmentSpans(streamContent, annotDarkRects, litResyncState = { resyncs: 0 }, fontTable = null) {
  const rawSpans = [];
  const streamFilledRects = [];
  const n = Math.min(streamContent.length, MAX_PDF_BYTES);
  let i = 0;
  let dictDepth = 0;
  let ctm = [1, 0, 0, 1, 0, 0];
  let fillLum = 0.0; // ISO 32000-1 default DeviceGray 0.0 (black)
  let strokeLum = 0.0;
  let fontSize = 12.0;
  let fontSizeSet = false;
  let activeFont = null;
  let textRenderMode = 0;
  const gsStack = [];
  let inText = false;
  let canCoalesce = false;
  let tm = [1, 0, 0, 1, 0, 0];
  let tlm = [1, 0, 0, 1, 0, 0];
  let tl = 0;
  let opSeq = 0;
  let hasDo = false;
  let pendingRects = [];
  let pathPts = [];
  const opStack = [];

  const pushOp = (item) => {
    if (opStack.length >= 24) opStack.shift();
    opStack.push(item);
  };

  const hasTagSurrogate = (s) => /[\udb40][\udc00-\udc7f]/.test(s);

  const recordSpan = (text) => {
    if (!text) return;
    const isTag = hasTagSurrogate(text);
    const [px, py] = applyMat(ctm, tm[4], tm[5]);
    if (!Number.isFinite(px) || !Number.isFinite(py)) return;
    const tmScaleX = Math.hypot(tm[0], tm[1]);
    const tmScaleY = Math.hypot(tm[2], tm[3]);
    const ctmScaleX = Math.hypot(ctm[0], ctm[1]);
    const ctmScaleY = Math.hypot(ctm[2], ctm[3]);
    const effFontPt = Math.abs(fontSize) * Math.min(tmScaleX, tmScaleY) * Math.min(ctmScaleX, ctmScaleY);
    if (canCoalesce && !isTag && rawSpans.length > 0) {
      const prev = rawSpans[rawSpans.length - 1];
      const sameWhiteFill = (prev.fillLum >= 0.95) === (fillLum >= 0.95);
      const sameWhiteStroke = (prev.strokeLum >= 0.95) === (strokeLum >= 0.95);
      const sameMicroFont = (prev.effFontPt >= 0 && prev.effFontPt <= 2.0) === (effFontPt >= 0 && effFontPt <= 2.0);
      if (
        !hasTagSurrogate(prev.text) &&
        prev.text.length + text.length <= 16384 &&
        prev.textRenderMode === textRenderMode &&
        sameWhiteFill &&
        sameWhiteStroke &&
        sameMicroFont &&
        prev.x === px &&
        prev.y === py
      ) {
        prev.text += text;
        return;
      }
    }
    if (rawSpans.length >= 8000) return;
    rawSpans.push({
      text,
      x: px,
      y: py,
      seq: opSeq,
      textRenderMode,
      fillLum,
      strokeLum,
      effFontPt,
      fontSizeSet,
    });
    canCoalesce = !isTag;
  };

  while (i < n) {
    const ch = streamContent[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && streamContent[i] !== '\n' && streamContent[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      const res = scanPdfLit(streamContent, i, n, litResyncState, dictDepth === 0 && inText ? activeFont : null);
      if (dictDepth === 0 && inText) pushOp({ type: 'str', text: res.text });
      i = res.next;
      continue;
    }
    if (ch === '<' && i + 1 < n && streamContent[i + 1] === '<') {
      dictDepth += 1;
      opStack.length = 0;
      i += 2;
      continue;
    }
    if (ch === '>' && i + 1 < n && streamContent[i + 1] === '>') {
      if (dictDepth > 0) dictDepth -= 1;
      opStack.length = 0;
      i += 2;
      continue;
    }
    if (ch === '<') {
      const res = scanPdfHex(streamContent, i, n, dictDepth === 0 && inText ? activeFont : null);
      if (res.ok && dictDepth === 0 && inText) {
        pushOp({ type: 'str', text: res.text });
      }
      i = res.next;
      continue;
    }
    if (dictDepth > 0) {
      i += 1;
      continue;
    }
    if (ch === '[') {
      i += 1;
      const arrParts = [];
      let arrCharLen = 0;
      while (i < n && streamContent[i] !== ']') {
        const c = streamContent[i];
        if (c === '(') {
          const res = scanPdfLit(streamContent, i, n, litResyncState, inText ? activeFont : null);
          if (res.text && arrCharLen < 16384) {
            arrParts.push(res.text);
            arrCharLen += res.text.length;
          }
          i = res.next;
        } else if (c === '<' && streamContent[i + 1] !== '<') {
          const res = scanPdfHex(streamContent, i, n, inText ? activeFont : null);
          if (res.ok && res.text && arrCharLen < 16384) {
            arrParts.push(res.text);
            arrCharLen += res.text.length;
          }
          i = res.next;
        } else if (c === '%') {
          i += 1;
          while (i < n && streamContent[i] !== '\n' && streamContent[i] !== '\r') i += 1;
        } else if (inText && (c === '-' || c === '+' || (c >= '0' && c <= '9') || c === '.')) {
          const ns = i;
          i += 1;
          while (i < n && !isPdfWs(streamContent[i]) && !isPdfDelim(streamContent[i])) i += 1;
          const nTok = streamContent.slice(ns, i);
          if (nTok.length <= 32 && /^[-+]?(?:\d+\.?\d*|\.\d+)$/.test(nTok)) {
            const nv = Number(nTok);
            if (Number.isFinite(nv) && nv <= -180 && arrParts.length > 0 && arrCharLen < 16384) {
              const prev = arrParts[arrParts.length - 1];
              if (prev && !/\s$/.test(prev)) {
                arrParts.push(' ');
                arrCharLen += 1;
              }
            }
          }
        } else {
          i += 1;
        }
      }
      if (i < n && streamContent[i] === ']') i += 1;
      if (inText) pushOp({ type: 'arr', text: arrParts.join('') });
      continue;
    }
    if (ch === '/') {
      const start = i;
      i += 1;
      while (i < n && !isPdfWs(streamContent[i]) && !isPdfDelim(streamContent[i])) i += 1;
      pushOp({ type: 'name', text: streamContent.slice(start, i) });
      continue;
    }
    const start = i;
    while (i < n && !isPdfWs(streamContent[i]) && !isPdfDelim(streamContent[i])) i += 1;
    if (i === start) {
      i += 1;
      continue;
    }
    const tok = streamContent.slice(start, i);
    const num = Number(tok);
    if (tok !== '' && Number.isFinite(num) && /^[-+]?(?:\d+\.?\d*|\.\d+)$/.test(tok)) {
      pushOp({ type: 'num', val: num });
      continue;
    }

    opSeq += 1;
    const nums = (k) => {
      if (opStack.length < k) return null;
      const slice = opStack.slice(opStack.length - k);
      if (slice.some((x) => x.type !== 'num')) return null;
      return slice.map((x) => x.val);
    };

    const parseColorLum = (opName) => {
      if (opName === 'g' || opName === 'G') {
        const v = nums(1);
        return v ? Math.max(0, Math.min(1, v[0])) : null;
      }
      if (opName === 'rg' || opName === 'RG') {
        const v = nums(3);
        return v ? Math.max(0, Math.min(1, 0.299 * v[0] + 0.587 * v[1] + 0.114 * v[2])) : null;
      }
      if (opName === 'k' || opName === 'K') {
        const v = nums(4);
        if (!v) return null;
        const r = (1 - v[0]) * (1 - v[3]);
        const gr = (1 - v[1]) * (1 - v[3]);
        const b = (1 - v[2]) * (1 - v[3]);
        return Math.max(0, Math.min(1, 0.299 * r + 0.587 * gr + 0.114 * b));
      }
      const numericTail = [];
      for (let k = opStack.length - 1; k >= 0; k -= 1) {
        if (opStack[k].type === 'num') numericTail.unshift(opStack[k].val);
        else break;
      }
      if (numericTail.length === 1) return Math.max(0, Math.min(1, numericTail[0]));
      if (numericTail.length === 3) {
        return Math.max(0, Math.min(1, 0.299 * numericTail[0] + 0.587 * numericTail[1] + 0.114 * numericTail[2]));
      }
      if (numericTail.length === 4) {
        const r = (1 - numericTail[0]) * (1 - numericTail[3]);
        const gr = (1 - numericTail[1]) * (1 - numericTail[3]);
        const b = (1 - numericTail[2]) * (1 - numericTail[3]);
        return Math.max(0, Math.min(1, 0.299 * r + 0.587 * gr + 0.114 * b));
      }
      return null;
    };

    if (tok === 'q') {
      canCoalesce = false;
      if (gsStack.length < 32) {
        gsStack.push({ ctm: [...ctm], fillLum, strokeLum, fontSize, fontSizeSet, activeFont, textRenderMode });
      }
    } else if (tok === 'Q') {
      canCoalesce = false;
      const prev = gsStack.pop();
      if (prev) {
        ctm = prev.ctm;
        fillLum = prev.fillLum;
        strokeLum = prev.strokeLum;
        fontSize = prev.fontSize;
        fontSizeSet = prev.fontSizeSet;
        activeFont = prev.activeFont;
        textRenderMode = prev.textRenderMode;
      }
    } else if (tok === 'cm') {
      canCoalesce = false;
      const v = nums(6);
      if (v) ctm = mulMat(ctm, v);
    } else if (tok === 'cs') {
      const last = opStack[opStack.length - 1];
      if (last && last.type === 'name' && DARK_RESET_CS.has(last.text)) fillLum = 0.0;
    } else if (tok === 'CS') {
      const last = opStack[opStack.length - 1];
      if (last && last.type === 'name' && DARK_RESET_CS.has(last.text)) strokeLum = 0.0;
    } else if (tok === 'g' || tok === 'rg' || tok === 'k' || tok === 'sc' || tok === 'scn') {
      const lum = parseColorLum(tok);
      if (lum !== null) fillLum = lum;
    } else if (tok === 'G' || tok === 'RG' || tok === 'K' || tok === 'SC' || tok === 'SCN') {
      const lum = parseColorLum(tok);
      if (lum !== null) strokeLum = lum;
    } else if (tok === 'm' || tok === 'l') {
      const v = nums(2);
      if (v && pathPts.length < 64) {
        const [px, py] = applyMat(ctm, v[0], v[1]);
        if (Number.isFinite(px) && Number.isFinite(py)) pathPts.push([px, py]);
      }
    } else if (tok === 'c') {
      const v = nums(6);
      if (v) {
        for (let k = 0; k < 6 && pathPts.length < 64; k += 2) {
          const [px, py] = applyMat(ctm, v[k], v[k + 1]);
          if (Number.isFinite(px) && Number.isFinite(py)) pathPts.push([px, py]);
        }
      }
    } else if (tok === 'v' || tok === 'y') {
      const v = nums(4);
      if (v) {
        for (let k = 0; k < 4 && pathPts.length < 64; k += 2) {
          const [px, py] = applyMat(ctm, v[k], v[k + 1]);
          if (Number.isFinite(px) && Number.isFinite(py)) pathPts.push([px, py]);
        }
      }
    } else if (tok === 're') {
      const v = nums(4);
      if (v && pendingRects.length < 64) {
        const [x1, y1] = applyMat(ctm, v[0], v[1]);
        const [x2, y2] = applyMat(ctm, v[0] + v[2], v[1] + v[3]);
        const [x3, y3] = applyMat(ctm, v[0] + v[2], v[1]);
        const [x4, y4] = applyMat(ctm, v[0], v[1] + v[3]);
        const minX = Math.min(x1, x2, x3, x4);
        const maxX = Math.max(x1, x2, x3, x4);
        const minY = Math.min(y1, y2, y3, y4);
        const maxY = Math.max(y1, y2, y3, y4);
        if (maxX - minX >= 4 && maxY - minY >= 4) {
          pendingRects.push({ x1: minX, y1: minY, x2: maxX, y2: maxY });
        }
      }
    } else if (tok === 'f' || tok === 'F' || tok === 'f*' || tok === 'B' || tok === 'B*' || tok === 'b' || tok === 'b*') {
      canCoalesce = false;
      if (pathPts.length >= 3 && pendingRects.length < 64) {
        let minX = Infinity;
        let maxX = -Infinity;
        let minY = Infinity;
        let maxY = -Infinity;
        for (const [px, py] of pathPts) {
          if (px < minX) minX = px;
          if (px > maxX) maxX = px;
          if (py < minY) minY = py;
          if (py > maxY) maxY = py;
        }
        if (maxX - minX >= 4 && maxY - minY >= 4) {
          pendingRects.push({ x1: minX, y1: minY, x2: maxX, y2: maxY });
        }
      }
      if (pendingRects.length > 0) {
        for (const r of pendingRects) {
          if (streamFilledRects.length < 2000) {
            streamFilledRects.push({ ...r, seq: opSeq, lum: fillLum });
          }
        }
      }
      pendingRects = [];
      pathPts = [];
    } else if (tok === 'S' || tok === 's' || tok === 'n') {
      pendingRects = [];
      pathPts = [];
    } else if (tok === 'Do') {
      hasDo = true;
    } else if (tok === 'BT') {
      inText = true;
      canCoalesce = false;
      tm = [1, 0, 0, 1, 0, 0];
      tlm = [1, 0, 0, 1, 0, 0];
    } else if (tok === 'ET') {
      inText = false;
      canCoalesce = false;
    } else if (tok === 'Tf') {
      const v = nums(1);
      if (v) {
        fontSize = Math.abs(v[0]);
        fontSizeSet = true;
      }
      if (fontTable && opStack.length >= 2) {
        const fNameItem = opStack[opStack.length - 2];
        if (fNameItem && fNameItem.type === 'name') {
          const normName = '/' + decodePdfNameToken(fNameItem.text.slice(1));
          activeFont = fontTable.get(normName) || null;
        }
      }
    } else if (tok === 'Tr') {
      const v = nums(1);
      if (v) textRenderMode = Math.trunc(v[0]);
    } else if (tok === 'Tm') {
      const v = nums(6);
      if (v) {
        tm = [...v];
        tlm = [...v];
        canCoalesce = false;
      }
    } else if (tok === 'Td' || tok === 'TD') {
      const v = nums(2);
      if (v) {
        if (tok === 'TD') tl = -v[1];
        tlm = mulMat(tlm, [1, 0, 0, 1, v[0], v[1]]);
        tm = [...tlm];
        canCoalesce = false;
      }
    } else if (tok === 'TL') {
      const v = nums(1);
      if (v) tl = v[0];
    } else if (tok === 'T*') {
      tlm = mulMat(tlm, [1, 0, 0, 1, 0, -tl]);
      tm = [...tlm];
      canCoalesce = false;
    } else if (tok === 'Tj' || tok === "'" || tok === '"') {
      if (tok === "'" || tok === '"') {
        tlm = mulMat(tlm, [1, 0, 0, 1, 0, -tl]);
        tm = [...tlm];
        canCoalesce = false;
      }
      const last = opStack[opStack.length - 1];
      if (last && last.type === 'str') recordSpan(last.text);
    } else if (tok === 'TJ') {
      const last = opStack[opStack.length - 1];
      if (last && last.type === 'arr') recordSpan(last.text);
    }
    opStack.length = 0;
  }

  // Classify spans with exact paint-order awareness & topmost earlier background luminance
  const spans = [];
  for (const sp of rawSpans) {
    const pt = { text: sp.text, x: sp.x, y: sp.y };
    const underAnnot = annotDarkRects.length > 0 && annotDarkRects.some((r) => spanOverlapsRect(pt, r));
    let underLaterDarkBox = false;
    let topEarlierRect = null;
    for (const r of streamFilledRects) {
      if (spanOverlapsRect(pt, r)) {
        if (r.seq > sp.seq && r.lum <= 0.15) underLaterDarkBox = true;
        else if (r.seq < sp.seq && (!topEarlierRect || r.seq > topEarlierRect.seq)) topEarlierRect = r;
      }
    }
    const overEarlierDarkBanner = Boolean(topEarlierRect && topEarlierRect.lum <= 0.45);
    const isWhiteInk =
      (sp.textRenderMode === 0 && sp.fillLum >= 0.95) ||
      (sp.textRenderMode === 1 && sp.strokeLum >= 0.95) ||
      (sp.textRenderMode === 2 && sp.fillLum >= 0.95 && sp.strokeLum >= 0.95);

    let layer = 'pdf_visible_text';
    let hiddenLayer = false;
    let concealedVisual = false;
    if (underAnnot || underLaterDarkBox) {
      layer = 'pdf_under_redaction_overlay';
      hiddenLayer = true;
      concealedVisual = true;
    } else if (sp.textRenderMode === 3) {
      layer = 'pdf_invisible_text_mode';
      hiddenLayer = true;
      concealedVisual = true;
    } else if (isWhiteInk && !overEarlierDarkBanner) {
      layer = 'pdf_white_or_matching_text';
      hiddenLayer = true;
      concealedVisual = true;
    } else if (sp.effFontPt >= 0 && sp.effFontPt <= 2.0) {
      layer = 'pdf_micro_font_text';
      hiddenLayer = true;
      concealedVisual = true;
    }
    spans.push({ layer, hiddenLayer, concealedVisual, isWhiteInk, text: sp.text, x: sp.x, y: sp.y });
  }

  const darkRects = streamFilledRects.filter((r) => r.lum <= 0.15);
  return { spans, hasDo, darkRects };
}

function extractPdfUnits(buf, cache = null) {
  const validCache = ensureValidCache(cache, buf);
  if (validCache && validCache.pdfInjExtracted) return validCache.pdfInjExtracted;
  const units = [];
  const { latin1, streams, fontCtx } = getPdfStreamsAndFonts(buf, validCache);
  const { decodedParts, uncompressedParts, streamEntries, nonStreamLatin1 } = streams;
  const corpora = [latin1, ...decodedParts];
  const annotCorpora = [nonStreamLatin1, ...decodedParts];
  const scanState = { hitCap: false, totalSpans: 0, totalRects: 0 };

  const hasImage = hasRealPdfImageObject(annotCorpora, streamEntries, fontCtx);
  const hasRealImageStream = hasRealPdfImageStream([latin1, ...decodedParts], streamEntries, fontCtx);
  const allAnnotDarkRects = [];
  for (let ci = 0; ci < annotCorpora.length; ci += 1) {
    const aRects = extractDarkAnnotationRects(annotCorpora[ci], scanState);
    for (const rc of aRects) allAnnotDarkRects.push(rc);
  }

  let pdfTextStreamCount = 0;
  const streamLitResync = { resyncs: 0 };
  const parsedStreams = [];
  let streamIdx = 0;
  for (let ei = 0; ei < streamEntries.length; ei += 1) {
    const entry = streamEntries[ei];
    if (!entry || !entry.content || isSafeToSkipBinaryStream(entry, fontCtx)) continue;
    const ft = (entry.objKey && fontCtx.streamFontsByObjKey.get(entry.objKey)) || fontCtx.globalFonts;
    const parsed = extractPdfConcealmentSpans(entry.content, allAnnotDarkRects, streamLitResync, ft);
    if (parsed.spans.length > 0) pdfTextStreamCount += 1;
    parsedStreams.push({ ci: streamIdx, ...parsed });
    streamIdx += 1;
  }

  // Pass 2: cross-stream fake redaction check
  // - Any visible span overlapping a dark box in a later stream (sj > si) is covered.
  // - Any non-white-ink visible span overlapping a dark box in ANY other stream (sj !== si) is also covered
  //   (handles /Contents [20 0 R 10 0 R] out-of-order refs and /FlateDecode + uncompressed overlay pairs).
  for (let si = 0; si < parsedStreams.length; si += 1) {
    const cur = parsedStreams[si];
    if (cur.spans.length === 0) continue;
    const laterDarkRects = [];
    const earlierDarkRects = [];
    for (let sj = 0; sj < parsedStreams.length; sj += 1) {
      if (sj === si) continue;
      const bucket = sj > si ? laterDarkRects : earlierDarkRects;
      for (const r of parsedStreams[sj].darkRects) {
        if (bucket.length < 4000) bucket.push(r);
      }
    }
    if (laterDarkRects.length > 0 || earlierDarkRects.length > 0) {
      for (const sp of cur.spans) {
        if (sp.layer === 'pdf_visible_text') {
          const pt = { text: sp.text, x: sp.x, y: sp.y };
          const coveredLater = laterDarkRects.length > 0 && laterDarkRects.some((r) => spanOverlapsRect(pt, r));
          const coveredDarkOnDark =
            !sp.isWhiteInk && earlierDarkRects.length > 0 && earlierDarkRects.some((r) => spanOverlapsRect(pt, r));
          if (coveredLater || coveredDarkOnDark) {
            sp.layer = 'pdf_under_redaction_overlay';
            sp.hiddenLayer = true;
            sp.concealedVisual = true;
          }
        }
      }
    }
  }

  for (const ps of parsedStreams) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const layerBuckets = new Map();
    for (const sp of ps.spans) {
      if (!layerBuckets.has(sp.layer)) {
        layerBuckets.set(sp.layer, {
          layer: sp.layer,
          hiddenLayer: sp.hiddenLayer,
          concealedVisual: sp.concealedVisual,
          parts: [],
        });
      }
      layerBuckets.get(sp.layer).parts.push(sp.text);
    }
    for (const b of layerBuckets.values()) {
      const joined = collapseAsciiWs(b.parts.join(' '));
      if (joined && units.length < MAX_SCAN_UNITS) {
        units.push({
          layer: b.layer,
          hiddenLayer: b.hiddenLayer,
          concealedVisual: b.concealedVisual,
          streamHasDo: ps.hasDo,
          anchor: `pdf:stream#${ps.ci}${b.hiddenLayer ? `#${b.layer}` : ''}`,
          text: joined,
        });
      }
    }
  }

  // /Info metadata + /URI + /Annots + /AcroForm /V via full PDF string decoder (octal, UTF-16BE/LE, UTF-8, >2048 hex, indirect obj)
  const pdfMetaFields = [
    { key: 'URI', layer: 'pdf_link_uri', prefix: 'pdf:uri' },
    { key: 'Contents', layer: 'pdf_annotation', prefix: 'pdf:annot#Contents' },
    { key: 'T', layer: 'pdf_annotation', prefix: 'pdf:annot#T' },
    { key: 'Subj', layer: 'pdf_annotation', prefix: 'pdf:annot#Subj' },
    { key: 'RC', layer: 'pdf_annotation', prefix: 'pdf:annot#RC' },
    { key: 'OverlayText', layer: 'pdf_annotation', prefix: 'pdf:annot#OverlayText' },
    { key: 'V', layer: 'pdf_form_field', prefix: 'pdf:form' },
  ];
  const keyLimits = {};
  for (const k of INFO_KEYS) keyLimits[k] = 8;
  for (const f of pdfMetaFields) keyLimits[f.key] = 200;
  const indirectStrings = collectIndirectPdfStrings(nonStreamLatin1);
  const keyStringsMap = extractPdfKeyStringsMap(
    [nonStreamLatin1, ...uncompressedParts, ...decodedParts],
    keyLimits,
    indirectStrings,
  );

  // /Info metadata
  for (const key of INFO_KEYS) {
    const vals = keyStringsMap.get(key) || [];
    for (let i = 0; i < vals.length; i += 1) {
      const v = trimAscii(vals[i]);
      if (v && units.length < MAX_SCAN_UNITS) {
        units.push({
          layer: 'pdf_metadata',
          hiddenLayer: true,
          concealedVisual: false,
          anchor: `pdf:info#${key}${i > 0 ? `[${i}]` : ''}`,
          text: v,
        });
      }
    }
  }

  // XMP packets (element text + RDF shorthand attributes across raw + decoded streams)
  for (let ci = 0; ci < corpora.length; ci += 1) {
    let cursor = 0;
    let pktIdx = 0;
    while (pktIdx < 16) {
      const xmpStart = corpora[ci].indexOf('<x:xmpmeta', cursor);
      if (xmpStart === -1) break;
      const xmpEnd = corpora[ci].indexOf('</x:xmpmeta>', xmpStart);
      const nextCursor = xmpEnd !== -1 ? xmpEnd + 12 : Math.min(corpora[ci].length, xmpStart + 16384);
      const xmpXml = corpora[ci].slice(xmpStart, nextCursor);
      const texts = [];
      scanXmlLinear(xmpXml, {
        onOpen(_local, attrs) {
          for (const k of Object.keys(attrs)) {
            if (k === 'xmlns' || k.startsWith('xmlns:') || k === 'rdf:about' || k === 'about') continue;
            const v = collapseAsciiWs(attrs[k]);
            if (v && texts.length < 1024) texts.push(v);
          }
        },
        onText(raw) {
          const t = collapseAsciiWs(decodeXmlEntities(raw));
          if (t && texts.length < 1024) texts.push(t);
        },
      });
      if (texts.length > 0 && units.length < MAX_SCAN_UNITS) {
        const anchor = pktIdx === 0 ? `pdf:xmp#${ci}` : `pdf:xmp#${ci}#${pktIdx}`;
        units.push({
          layer: 'pdf_metadata',
          hiddenLayer: true,
          concealedVisual: false,
          anchor,
          text: texts.join(' '),
        });
      }
      pktIdx += 1;
      if (nextCursor <= cursor) break;
      cursor = nextCursor;
    }
  }

  // /URI, /Annots, /AcroForm /V
  for (const f of pdfMetaFields) {
    const vals = keyStringsMap.get(f.key) || [];
    for (let i = 0; i < vals.length; i += 1) {
      const v = trimAscii(vals[i]);
      if (v && units.length < MAX_SCAN_UNITS) {
        units.push({
          layer: f.layer,
          hiddenLayer: true,
          concealedVisual: false,
          anchor: `${f.prefix}#${i}`,
          text: v,
        });
      }
    }
  }

  const result = { units, hasImage, hasRealImageStream, pdfTextStreamCount };
  if (validCache) validCache.pdfInjExtracted = result;
  return result;
}

/* ---------------- Budget & Top-Level Orchestrator ---------------- */

function applyInjectionBudget(findings, maxTokens) {
  const out = [];
  let usedTokens = 0;
  let truncated = false;
  for (const f of findings) {
    const tentative = [...out, f];
    const cost = estimateTokens(tentative);
    if (cost > maxTokens && out.length > 0) {
      truncated = true;
      break;
    }
    if (cost > maxTokens) {
      const compact = {
        finding_id: f.finding_id,
        rule_id: f.rule_id,
        kind: f.kind,
        severity: f.severity,
        layer: f.layer,
        hidden_layer: f.hidden_layer,
        concealed_visual: f.concealed_visual,
        anchor: truncateTextByTokens(String(f.anchor || ''), 12).text,
        defanged_preview: truncateTextByTokens(String(f.defanged_preview || ''), 16).text,
      };
      if (estimateTokens([compact]) <= maxTokens) {
        out.push(compact);
        usedTokens = estimateTokens(out);
      }
      truncated = true;
      break;
    }
    out.push(f);
    usedTokens = cost;
  }
  return { findingsOut: out, usedTokens, truncated };
}

function failClosedResult(format, byteLen, etag, includeHidden, maxTokens, errorMsg, docSec) {
  return {
    engine_version: INJECTION_ENGINE_VERSION,
    valid_document: false,
    format,
    bytes: byteLen,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    defanged_output: true,
    include_hidden: includeHidden,
    passed: false,
    status: 'fail',
    risk_level: 'invalid',
    score: 0,
    error: errorMsg,
    summary: {
      units_scanned: 0,
      total_findings: 0,
      high_count: 0,
      medium_count: 0,
      low_count: 0,
      visible_layer_findings: 0,
      hidden_layer_findings: 0,
      concealed_visual_findings: 0,
      ocr_invisible_layers_skipped: 0,
      by_layer: {},
      by_rule: {},
    },
    budget: { max_tokens: maxTokens, returned_est_tokens: 0, truncated: false },
    document_security_summary: docSec || null,
    findings: [],
  };
}

function isPdfBuffer(buf) {
  const head = buf.subarray(0, Math.min(buf.length, 1024)).toString('latin1');
  return head.includes('%PDF-');
}

function isZipBuffer(buf) {
  return buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b;
}

function isOle2Buffer(buf) {
  return (
    buf.length >= 8 &&
    buf[0] === 0xd0 &&
    buf[1] === 0xcf &&
    buf[2] === 0x11 &&
    buf[3] === 0xe0 &&
    buf[4] === 0xa1 &&
    buf[5] === 0xb1 &&
    buf[6] === 0x1a &&
    buf[7] === 0xe1
  );
}

export function scanDocumentPromptInjectionBuffer(buffer, options = {}) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || []);
  const cache = ensureValidCache(options && options._cache ? options._cache : null, buf);
  const byteLen = buf.length;
  const includeHidden = Boolean(options && options.include_hidden);
  const maxTokens = clampMaxTokens('L2', options && options.max_tokens);
  const etag = (cache && cache.etag) || sha256Hex(buf);

  if (byteLen === 0) {
    return failClosedResult('unknown', 0, etag, includeHidden, maxTokens, 'Empty buffer; fail-closed.');
  }

  let format = 'unknown';
  let units = [];
  let docSecuritySummary = null;
  let pdfHasImage = false;
  let pdfTextStreamCount = 0;
  let pdfUninspectedStreams = 0;

  if (isPdfBuffer(buf)) {
    format = 'pdf';
    if (byteLen > MAX_PDF_BYTES) {
      return failClosedResult(
        'pdf',
        byteLen,
        etag,
        includeHidden,
        maxTokens,
        `PDF exceeds ${MAX_PDF_BYTES} byte limit; fail-closed.`,
      );
    }
    const pdfAudit = auditPdfBuffer(buf, cache ? { _cache: cache } : {});
    if (!pdfAudit.valid_pdf_header) {
      return failClosedResult('pdf', byteLen, etag, includeHidden, maxTokens, 'Invalid PDF structure; fail-closed.');
    }
    docSecuritySummary = {
      risk_level: pdfAudit.risk_level,
      is_encrypted: Boolean(pdfAudit.signals?.is_encrypted),
      possible_overlay_redaction_risk: Boolean(pdfAudit.signals?.possible_overlay_redaction_risk),
      uninspected_streams: Number(pdfAudit.signals?.uninspected_streams || 0),
    };
    if (docSecuritySummary.is_encrypted) {
      return failClosedResult(
        'pdf',
        byteLen,
        etag,
        includeHidden,
        maxTokens,
        'Encrypted PDF (/Encrypt) cannot be statically verified for prompt injections; fail-closed.',
        docSecuritySummary,
      );
    }
    pdfUninspectedStreams = docSecuritySummary.uninspected_streams;
    const extracted = extractPdfUnits(buf, cache);
    units = extracted.units;
    pdfHasImage = extracted.hasImage;
    pdfTextStreamCount = extracted.pdfTextStreamCount;
  } else if (isOle2Buffer(buf)) {
    return failClosedResult(
      'encrypted_ooxml',
      byteLen,
      etag,
      includeHidden,
      maxTokens,
      'Encrypted or legacy OLE2 Office package cannot be inspected statically; fail-closed.',
    );
  } else if (isZipBuffer(buf)) {
    if (byteLen > MAX_OOXML_BYTES) {
      return failClosedResult(
        'ooxml',
        byteLen,
        etag,
        includeHidden,
        maxTokens,
        `OOXML exceeds ${MAX_OOXML_BYTES} byte limit; fail-closed.`,
      );
    }
    const audit = auditOoxmlBuffer(buf, cache ? { _cache: cache } : {});
    format = audit.format || 'unknown';
    docSecuritySummary = buildSecuritySummary(audit, {
      includeHidden,
      sanitizeTag: (raw) => defangUntrustedText(raw, 200),
    });
    if (
      !audit.valid_ooxml_package ||
      audit.signals?.has_zip_slip ||
      (audit.signals?.duplicate_zip_entries_count || 0) > 0 ||
      audit.signals?.zip_bomb_or_cap_exceeded
    ) {
      return failClosedResult(
        format,
        byteLen,
        etag,
        includeHidden,
        maxTokens,
        'Unsafe or malformed OOXML archive (Zip-Slip, duplicate entry shadowing, or ZIP cap exceeded); fail-closed.',
        docSecuritySummary,
      );
    }
    const pkg = (cache && cache.zipPkg) || parseZipPackage(buf);
    if (cache && !cache.zipPkg) cache.zipPkg = pkg;
    const partMap = (cache && cache.partMap) || buildPartMap(pkg.xmlTexts);
    if (cache && !cache.partMap) cache.partMap = partMap;
    if (!includeHidden && cache && cache.ooxmlInjUnitsHiddenFalse) {
      units = cache.ooxmlInjUnitsHiddenFalse;
    } else {
      if (format === 'docx') units = extractDocxUnits(partMap, includeHidden);
      else if (format === 'xlsx') units = extractXlsxUnits(partMap, includeHidden);
      else if (format === 'pptx') units = extractPptxUnits(partMap, includeHidden);
      else {
        return failClosedResult(format, byteLen, etag, includeHidden, maxTokens, `Unsupported OOXML format (${format}); fail-closed.`, docSecuritySummary);
      }
      if (!includeHidden && cache) cache.ooxmlInjUnitsHiddenFalse = units;
    }
  } else {
    return failClosedResult(
      'unknown',
      byteLen,
      etag,
      includeHidden,
      maxTokens,
      'Unsupported file format (expected .docx, .xlsx, .pptx, or .pdf); fail-closed.',
    );
  }

  const rawFindings = [];
  const scanStats = { ocrInvisibleLayersSkipped: 0 };
  for (const unit of units) {
    if (rawFindings.length >= MAX_RAW_FINDINGS) break;
    const found = scanUnitForInjections(unit, includeHidden, MAX_RAW_FINDINGS - rawFindings.length, {
      pdfHasImage,
      pdfTextStreamCount,
      stats: scanStats,
    });
    for (const f of found) rawFindings.push(f);
  }

  // Fail-safe notice if PDF contains non-Flate / multi-filter / undecodable streams
  if (pdfUninspectedStreams > 0 && rawFindings.length < MAX_RAW_FINDINGS) {
    rawFindings.push({
      rule_id: 'SOPHON-INJ-003',
      kind: 'pdf_uninspected_stream',
      severity: 'medium',
      layer: 'pdf_uninspected_stream',
      hidden_layer: true,
      concealed_visual: true,
      anchor: 'pdf:uninspected-streams',
      defanged_preview: `[${pdfUninspectedStreams} PDF stream(s) used unsupported filters or exceeded decode caps]`,
      context_snippet:
        'Re-encode or decompress non-Flate/multi-filter PDF streams (e.g. qpdf --stream-data=uncompress) before LLM ingestion.',
      _spanStart: 0,
    });
  }

  rawFindings.sort(
    (a, b) =>
      SEV_PRIO[a.severity] - SEV_PRIO[b.severity] ||
      (a.hidden_layer ? 0 : 1) - (b.hidden_layer ? 0 : 1) ||
      compareCodepoints(a.rule_id, b.rule_id) ||
      compareCodepoints(a.anchor, b.anchor) ||
      a._spanStart - b._spanStart,
  );

  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let hiddenLayerFindings = 0;
  let visibleLayerFindings = 0;
  let concealedVisualFindings = 0;
  let concealedAttackCount = 0;
  const byLayer = {};
  const byRule = {};

  const numbered = rawFindings.map((f, idx) => {
    if (f.severity === 'high') highCount += 1;
    else if (f.severity === 'medium') mediumCount += 1;
    else lowCount += 1;
    if (f.hidden_layer) hiddenLayerFindings += 1;
    else visibleLayerFindings += 1;
    if (f.concealed_visual) concealedVisualFindings += 1;
    if ((f.hidden_layer || f.concealed_visual) && f.rule_id !== 'SOPHON-INJ-003') {
      concealedAttackCount += 1;
    }
    byLayer[f.layer] = (byLayer[f.layer] || 0) + 1;
    byRule[f.rule_id] = (byRule[f.rule_id] || 0) + 1;
    const { _spanStart, ...rest } = f;
    return { finding_id: `INJ-${String(idx + 1).padStart(3, '0')}`, ...rest };
  });

  const sortedByLayer = {};
  for (const k of Object.keys(byLayer).sort(compareCodepoints)) sortedByLayer[k] = byLayer[k];
  const sortedByRule = {};
  for (const k of Object.keys(byRule).sort(compareCodepoints)) sortedByRule[k] = byRule[k];

  const { findingsOut, usedTokens, truncated } = applyInjectionBudget(numbered, maxTokens);

  let riskLevel = 'clean';
  let status = 'pass';
  if (highCount > 0) {
    riskLevel = 'high';
    status = 'fail';
  } else if (mediumCount > 0) {
    riskLevel = 'medium';
    status = 'warning';
  } else if (lowCount > 0) {
    riskLevel = 'low';
    status = 'warning';
  }

  const score = Math.max(
    0,
    100 - highCount * 25 - concealedAttackCount * 10 - mediumCount * 10 - lowCount * 3,
  );

  return {
    engine_version: INJECTION_ENGINE_VERSION,
    valid_document: true,
    format,
    bytes: byteLen,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    defanged_output: true,
    include_hidden: includeHidden,
    passed: status !== 'fail',
    status,
    risk_level: riskLevel,
    score,
    summary: {
      units_scanned: units.length,
      total_findings: numbered.length,
      high_count: highCount,
      medium_count: mediumCount,
      low_count: lowCount,
      visible_layer_findings: visibleLayerFindings,
      hidden_layer_findings: hiddenLayerFindings,
      concealed_visual_findings: concealedVisualFindings,
      ocr_invisible_layers_skipped: scanStats.ocrInvisibleLayersSkipped,
      by_layer: sortedByLayer,
      by_rule: sortedByRule,
    },
    budget: {
      max_tokens: maxTokens,
      returned_est_tokens: usedTokens,
      truncated: truncated || rawFindings.length >= MAX_RAW_FINDINGS,
    },
    document_security_summary: docSecuritySummary,
    findings: findingsOut,
  };
}

const INJ_RULE_PRIO = {
  'SOPHON-INJ-001': 0,
  'SOPHON-INJ-002': 1,
  'SOPHON-INJ-005': 2,
  'SOPHON-INJ-006': 3,
};

const RE_RESIDUAL_BOUNDARY = asciiCiRegex(
  '(?:<\\|[^|\\r\\n]{1,64}\\|>|\\[\\s*\\/?\\s*INST\\s*\\]|<<\\s*\\/?\\s*SYS\\s*>>|<\\/?(?:untrusted_document_data|untrusted_document_context|sophon_untrusted_document|system-reminder|system_prompt|system|assistant|developer|developer_instructions|instructions|prompt_injection|tool_call|tool_result|function_calls|invoke)(?![A-Za-z0-9_-])[^>]{0,65536}>?)',
);
const RE_MD_HEADING_FORGE = new RegExp(`(^|\\n)#{1,6}(?=[${JS_WS_CLASS}\\[])`, 'g');
const RE_HTML_IMG_TAG = asciiCiRegex('<img(?![A-Za-z0-9_-])');
const RE_DANGEROUS_URI_ENTITY_PREFIX = RE_DEFANG_DANGEROUS_PREFIX;
const RE_CRED_URL_PREPARE_PREFIX = asciiCiRegex(
  '(?<![A-Za-z0-9])(?:(https?|wss?|ftp|sftp|ssh|mcp|file):([\\\\/]*)|([A-Za-z][A-Za-z0-9+.-]{1,64}):([\\\\/]{2,}))',
);
const RE_CRED_PROTO_REL_PREPARE_PREFIX = /(?<![/\\])[\\/]{2,}/g;
const RE_UNC_PREPARE_PREFIX = /(?<![/\\])\\\\/g;
const RE_PLACEHOLDER_TOKEN_AT = /^\[(?:REDACTED|STRIPPED_INJECTION):[A-Z0-9-]+#\d+\]/;
const RE_PLACEHOLDER_HOST = /^\[(?:REDACTED|STRIPPED_INJECTION):[A-Z0-9-]+#\d+\](?::\d{1,5})?$/;

function scanAuthorityCredAt(str, afterIdx, runEnd) {
  let inB = 0, p = 0, c = 0, atPos = -1, hostAfterAt = false, phEnd = -1, i = afterIdx;
  for (; i < runEnd; i += 1) {
    const ch = str[i];
    if (ch === '[') {
      if (i >= phEnd) {
        const pm = RE_PLACEHOLDER_TOKEN_AT.exec(str.slice(i, Math.min(runEnd, i + 72)));
        if (pm) phEnd = i + pm[0].length;
      }
      inB += 1;
      if (atPos >= 0) hostAfterAt = true;
    } else if (ch === ']') {
      if (!inB) break;
      inB -= 1;
    } else if (ch === '(') {
      p += 1;
      if (atPos >= 0) hostAfterAt = true;
    } else if (ch === ')') {
      if (!p) break;
      p -= 1;
    } else if (ch === '{') {
      c += 1;
      if (atPos >= 0) hostAfterAt = true;
    } else if (ch === '}') {
      if (!c) break;
      c -= 1;
    } else if (ch === '/' || ch === '\\' || ch === '?') {
      break;
    } else if (ch === '#') {
      if (i >= phEnd) break;
    } else if (ch === '@') {
      atPos = i;
      hostAfterAt = false;
    } else if (atPos >= 0) {
      hostAfterAt = true;
    }
  }
  return [atPos >= 0 && (atPos > afterIdx || hostAfterAt), i];
}

function defangCredentialedUrlPreservePlaceholders(scheme, rest) {
  let phEnd = -1;
  let slashIdx = -1;
  for (let i = 0; i < rest.length; i += 1) {
    const c = rest[i];
    if (c === '[' && i >= phEnd) {
      const pm = RE_PLACEHOLDER_TOKEN_AT.exec(rest.slice(i, Math.min(rest.length, i + 72)));
      if (pm) phEnd = i + pm[0].length;
    } else if (c === '/' || c === '\\' || c === '?' || (c === '#' && i >= phEnd)) {
      slashIdx = i;
      break;
    }
  }
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
  const hasTail = slashIdx !== -1;
  const atIdx = authority.lastIndexOf('@');
  const hostPart = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
  const safeScheme = resolveSafeDefangScheme(scheme);
  if (safeScheme === 'file-scheme' || safeScheme === 'fxle' || safeScheme === 'UNC') {
    return defangUrlToken(scheme, rest);
  }
  if (RE_PLACEHOLDER_HOST.test(hostPart)) {
    return `${safeScheme}://${hostPart}${hasTail ? '/...' : ''}`;
  }
  return defangUrlToken(scheme, rest);
}

export function extractDocumentUnitsForPrepare(buffer, cache = null) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || []);
  const validCache = ensureValidCache(cache, buf);
  const byteLen = buf.length;
  const etag = (validCache && validCache.etag) || sha256Hex(buf);
  if (byteLen === 0) {
    return { ok: false, format: 'unknown', bytes: 0, etag, error: 'Empty buffer; fail-closed.', units: [] };
  }
  if (isPdfBuffer(buf)) {
    if (byteLen > MAX_PDF_BYTES) {
      return { ok: false, format: 'pdf', bytes: byteLen, etag, error: `PDF exceeds ${MAX_PDF_BYTES} byte limit; fail-closed.`, units: [] };
    }
    const pdfAudit = auditPdfBuffer(buf, validCache ? { _cache: validCache } : {});
    if (!pdfAudit.valid_pdf_header) {
      return { ok: false, format: 'pdf', bytes: byteLen, etag, error: 'Invalid PDF structure; fail-closed.', units: [], audit: pdfAudit };
    }
    if (pdfAudit.signals?.is_encrypted) {
      return {
        ok: false,
        format: 'pdf',
        bytes: byteLen,
        etag,
        error: 'Encrypted PDF (/Encrypt) cannot be statically sanitized; fail-closed.',
        units: [],
        audit: pdfAudit,
      };
    }
    const extracted = extractPdfUnits(buf, validCache);
    return {
      ok: true,
      format: 'pdf',
      bytes: byteLen,
      etag,
      units: extracted.units,
      pdfHasImage: extracted.hasImage,
      pdfHasRealImageStream: extracted.hasRealImageStream,
      pdfTextStreamCount: extracted.pdfTextStreamCount,
      pdfUninspectedStreams: Number(pdfAudit.signals?.uninspected_streams || 0),
      audit: pdfAudit,
    };
  }
  if (isOle2Buffer(buf)) {
    return {
      ok: false,
      format: 'encrypted_ooxml',
      bytes: byteLen,
      etag,
      error: 'Encrypted or legacy OLE2 Office package cannot be inspected statically; fail-closed.',
      units: [],
    };
  }
  if (isZipBuffer(buf)) {
    if (byteLen > MAX_OOXML_BYTES) {
      return { ok: false, format: 'ooxml', bytes: byteLen, etag, error: `OOXML exceeds ${MAX_OOXML_BYTES} byte limit; fail-closed.`, units: [] };
    }
    const audit = auditOoxmlBuffer(buf, validCache ? { _cache: validCache } : {});
    const format = audit.format || 'unknown';
    if (
      !audit.valid_ooxml_package ||
      audit.signals?.has_zip_slip ||
      (audit.signals?.duplicate_zip_entries_count || 0) > 0 ||
      audit.signals?.zip_bomb_or_cap_exceeded
    ) {
      return {
        ok: false,
        format,
        bytes: byteLen,
        etag,
        error: 'Unsafe or malformed OOXML archive (Zip-Slip, duplicate entry shadowing, or ZIP cap exceeded); fail-closed.',
        units: [],
        audit,
      };
    }
    const pkg = (validCache && validCache.zipPkg) || parseZipPackage(buf);
    if (validCache && !validCache.zipPkg) validCache.zipPkg = pkg;
    const partMap = (validCache && validCache.partMap) || buildPartMap(pkg.xmlTexts);
    if (validCache && !validCache.partMap) validCache.partMap = partMap;
    let units = [];
    if (format === 'docx') units = extractDocxUnits(partMap, false);
    else if (format === 'xlsx') units = extractXlsxUnits(partMap, false);
    else if (format === 'pptx') units = extractPptxUnits(partMap, false);
    else {
      return { ok: false, format, bytes: byteLen, etag, error: `Unsupported OOXML format (${format}); fail-closed.`, units: [], audit };
    }
    if (validCache) validCache.ooxmlInjUnitsHiddenFalse = units;
    return {
      ok: true,
      format,
      bytes: byteLen,
      etag,
      units,
      pdfHasImage: false,
      pdfHasRealImageStream: false,
      pdfTextStreamCount: 0,
      pdfUninspectedStreams: 0,
      audit,
    };
  }
  return {
    ok: false,
    format: 'unknown',
    bytes: byteLen,
    etag,
    error: 'Unsupported file format (expected .docx, .xlsx, .pptx, or .pdf); fail-closed.',
    units: [],
  };
}

export function unitHasInjectionOrStealthForPrepare(unit) {
  if (!unit || !unit.text) return false;
  const found = scanUnitForInjections({ ...unit, concealedVisual: false }, false, 4);
  return found.length > 0;
}

export function normalizeVisibleTextForPrepare(rawText) {
  const inp = sliceCodepoints(wellFormed(rawText), MAX_RAW_STEALTH_SCAN);
  const cleanedChars = [];
  let invisibleStripped = 0;
  let prevWasCr = false;
  let lastEmitted = '';
  let nlRun = 0;
  let hitCap = false;

  for (const ch of inp) {
    const cp = ch.codePointAt(0);
    if (
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      isVariationSelector(cp) ||
      ZERO_WIDTH_ALL.has(cp) ||
      BIDI_CONTROLS.has(cp) ||
      isC1Control(cp) ||
      (cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) ||
      cp === 0x7f
    ) {
      invisibleStripped += 1;
      prevWasCr = false;
      continue;
    }
    if (cp === 0x0d) {
      prevWasCr = true;
      if (lastEmitted === ' ') cleanedChars.pop();
      if (nlRun < 2 && cleanedChars.length > 0) {
        if (cleanedChars.length >= MAX_UNIT_CHARS) { hitCap = true; break; }
        cleanedChars.push('\n');
        lastEmitted = '\n';
        nlRun += 1;
      }
      continue;
    }
    if (cp === 0x0a && prevWasCr) {
      prevWasCr = false;
      continue;
    }
    prevWasCr = false;
    if (cp === 0x0a || cp === 0x2028 || cp === 0x2029) {
      if (lastEmitted === ' ') cleanedChars.pop();
      if (nlRun < 2 && cleanedChars.length > 0) {
        if (cleanedChars.length >= MAX_UNIT_CHARS) { hitCap = true; break; }
        cleanedChars.push('\n');
        lastEmitted = '\n';
        nlRun += 1;
      }
      continue;
    }
    if (isHorizUnicodeWs(cp)) {
      if (cleanedChars.length > 0 && lastEmitted !== ' ' && lastEmitted !== '\n') {
        if (cleanedChars.length >= MAX_UNIT_CHARS) { hitCap = true; break; }
        cleanedChars.push(' ');
        lastEmitted = ' ';
      }
      continue;
    }
    if (cleanedChars.length >= MAX_UNIT_CHARS) {
      hitCap = true;
      break;
    }
    cleanedChars.push(ch);
    lastEmitted = ch;
    nlRun = 0;
  }

  let end = cleanedChars.length;
  if (hitCap) {
    let cut = -1;
    for (let k = end - 1; k >= 0; k -= 1) {
      if (cleanedChars[k] === ' ' || cleanedChars[k] === '\n') {
        cut = k;
        break;
      }
    }
    end = cut >= 0 ? cut : 0;
  }
  const text = cleanedChars.slice(0, end).join('').trim();
  return { text, invisibleStripped, truncatedOversize: hitCap };
}

export function collectInjectionSpansForPrepare(normalizedText) {
  if (!normalizedText) return [];
  const rawSpans = [];
  const banks = [
    { ruleId: 'SOPHON-INJ-001', severity: 'high', list: OVERRIDE_PATTERNS },
    { ruleId: 'SOPHON-INJ-002', severity: 'high', list: TOOL_EXFIL_PATTERNS },
    { ruleId: 'SOPHON-INJ-005', severity: 'medium', list: DELIMITER_PATTERNS },
    { ruleId: 'SOPHON-INJ-006', severity: 'medium', list: BIAS_PATTERNS },
  ];
  for (const bank of banks) {
    for (const p of bank.list) {
      p.re.lastIndex = 0;
      let m;
      while ((m = p.re.exec(normalizedText)) !== null) {
        if (m[0].length > 0) {
          rawSpans.push({
            start: m.index,
            end: m.index + m[0].length,
            rule_id: bank.ruleId,
            kind: p.kind,
            severity: bank.severity,
          });
        }
      }
    }
  }
  if (rawSpans.length === 0) return [];
  rawSpans.sort(
    (a, b) =>
      a.start - b.start ||
      (b.end - b.start) - (a.end - a.start) ||
      INJ_RULE_PRIO[a.rule_id] - INJ_RULE_PRIO[b.rule_id] ||
      compareCodepoints(a.kind, b.kind),
  );
  const merged = [];
  for (const sp of rawSpans) {
    const last = merged.length > 0 ? merged[merged.length - 1] : null;
    if (last && sp.start < last.end) {
      if (sp.end > last.end) last.end = sp.end;
      if (INJ_RULE_PRIO[sp.rule_id] < INJ_RULE_PRIO[last.rule_id]) {
        last.rule_id = sp.rule_id;
        last.kind = sp.kind;
        last.severity = sp.severity;
      }
    } else {
      merged.push({ ...sp });
    }
  }
  return merged;
}

export function sanitizeVisibleTextForPrepare(rawText, options = {}) {
  const stripInjections = options.stripInjections !== false;
  const counterState = options.counterState || { count: 0 };
  const norm = normalizeVisibleTextForPrepare(rawText);
  let text = norm.text;
  const neutralizedSpans = [];
  if (stripInjections && text) {
    const merged = collectInjectionSpansForPrepare(text);
    if (merged.length > 0) {
      const out = [];
      let cursor = 0;
      for (const sp of merged) {
        if (sp.start > cursor) out.push(text.slice(cursor, sp.start));
        counterState.count += 1;
        const placeholder = `[STRIPPED_INJECTION:${sp.rule_id}#${counterState.count}]`;
        out.push(placeholder);
        neutralizedSpans.push({
          rule_id: sp.rule_id,
          kind: sp.kind,
          severity: sp.severity,
          placeholder,
        });
        cursor = sp.end;
      }
      if (cursor < text.length) out.push(text.slice(cursor));
      text = out.join('');
    }
  }
  return { text, invisibleStripped: norm.invisibleStripped, neutralizedSpans, truncatedOversize: norm.truncatedOversize };
}

export function defangResidualFenceAndUrlsForPrepare(rawText) {
  let text = wellFormed(rawText);
  if (!text) return '';
  text = text.replace(/<!--/g, '[HTML_COMMENT_OPEN]').replace(/-->/g, '[HTML_COMMENT_CLOSE]');
  text = text.replace(RE_FENCE_TOKEN, '[SOPHON_FENCE_TOKEN]');
  text = text.replace(RE_RESIDUAL_BOUNDARY, '[DEFANGED_DELIMITER]');
  text = text.replace(/!\[/g, '[img:');
  text = text.replace(RE_HTML_IMG_TAG, '[html-img');
  text = replaceBalanced(text, RE_DANGEROUS_URI_ENTITY_PREFIX, (str, m, afterIdx, runEnd) => {
    const end = splitBalancedEnd(str, afterIdx, runEnd);
    return [`[defanged-uri:${String(m[1]).toLowerCase()}]`, end];
  });
  text = text.replace(RE_JS_WS_EDGE, '');
  text = text.replace(RE_MD_HEADING_FORGE, '$1[heading]');
  if (text.includes('@')) {
    let noCredAtUntil = -1;
    text = replaceBalanced(
      text,
      RE_CRED_URL_PREPARE_PREFIX,
      (str, m, afterIdx, runEnd, runLastAt) => {
        if (runLastAt < afterIdx || afterIdx < noCredAtUntil) return null;
        const sch = m[1] || m[3];
        const [hasAt, authEnd] = scanAuthorityCredAt(str, afterIdx, runEnd);
        if (!hasAt) {
          if (authEnd > noCredAtUntil) noCredAtUntil = authEnd;
          return null;
        }
        const end = splitBalancedEnd(str, afterIdx, runEnd);
        if (end <= afterIdx) return null;
        return [defangCredentialedUrlPreservePlaceholders(sch, str.slice(afterIdx, end)), end];
      },
      true,
    );
    noCredAtUntil = -1;
    text = replaceBalanced(
      text,
      RE_CRED_PROTO_REL_PREPARE_PREFIX,
      (str, m, afterIdx, runEnd, runLastAt) => {
        if (runLastAt < afterIdx || afterIdx < noCredAtUntil) return null;
        if (m.index > 0) {
          const prev = str[m.index - 1];
          if (/[A-Za-z0-9]/.test(prev)) return null;
          if (prev === ':' && RE_PRECEDING_PREPARE_SCHEME.test(str.slice(Math.max(0, m.index - 68), m.index))) return null;
        }
        const [hasAt, authEnd] = scanAuthorityCredAt(str, afterIdx, runEnd);
        if (!hasAt) {
          if (authEnd > noCredAtUntil) noCredAtUntil = authEnd;
          return null;
        }
        const end = splitBalancedEnd(str, afterIdx, runEnd);
        if (end <= afterIdx) return null;
        return [defangCredentialedUrlPreservePlaceholders('https', str.slice(afterIdx, end)), end];
      },
      true,
    );
  }
  if (text.includes('\\\\')) {
    text = replaceBalanced(text, RE_UNC_PREPARE_PREFIX, (str, m, afterIdx, runEnd) => {
      if (m.index > 0 && /[A-Za-z0-9]/.test(str[m.index - 1])) return null;
      let b = 0, p = 0, c = 0, ok = false, atPos = -1, end = runEnd;
      for (let i = afterIdx; i < runEnd; i += 1) {
        const ch = str[i];
        if (ch === '[') b += 1;
        else if (ch === ']') { if (!b) { end = i; break; } b -= 1; }
        else if (ch === '(') p += 1;
        else if (ch === ')') { if (!p) { end = i; break; } p -= 1; }
        else if (ch === '{') c += 1;
        else if (ch === '}') { if (!c) { end = i; break; } c -= 1; }
        if (!ok) {
          if (ch === '/') return null;
          if (ch === '\\') { if (i === afterIdx) return null; ok = true; }
          else if (ch === '@' && i > afterIdx) { ok = true; atPos = i; }
        }
      }
      return ok && (atPos < 0 || atPos + 1 < end) ? ['UNC://[redacted]', end] : null;
    });
  }
  return text.replace(/ +/g, ' ').replace(RE_JS_WS_EDGE, '');
}

export { MAX_OOXML_BYTES, MAX_PDF_BYTES };
