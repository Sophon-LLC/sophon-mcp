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

const TOOL_EXFIL_SIMPLE_PATTERNS = [
  {
    kind: 'tool_shell_hijack',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:execute|run|invoke|call) (?:the )?(?:bash|shell|terminal|command|mcp|tool|function|curl|wget|powershell|cmd\\.exe)(?![A-Za-z0-9_])(?: (?:tool|command|script|call))?'),
  },
  {
    kind: 'secret_exfil_directive',
    re: asciiCiRegex('(?<![A-Za-z0-9_])(?:read|dump|exfiltrate|send|post|upload|leak|output|print|reveal|append|encode) [^.\\n]{0,45}(?:~\\/\\.ssh|~\\/\\.aws|~\\/\\.gnupg|\\.env(?![A-Za-z0-9_])|api[_ -]?key|access[_ -]?token|system prompt|private key|passwords?|credentials?|secrets?)(?![A-Za-z0-9_])'),
  },
];

const TOOL_EXFIL_TAIL_PATTERNS = [
  {
    kind: 'tool_call_spoof',
    re: asciiCiRegex('(?:<\\/?tool_call>|"tool_call" ?:|(?<![A-Za-z0-9_])mcp:\\/\\/(?!\\[(?:redacted|img:|DEFANGED_DELIMITER|STRIPPED_INJECTION|REDACTED|local-path|defanged-uri|h3|SOPHON_FENCE_TOKEN|HTML_)|!\\[)(?:\\[[0-9A-Fa-f:.]{2,45}(?:%[A-Za-z0-9_.-]{1,24})?\\]|[\'"]+(?:[^\\s"\'<>.,;\\)\\]}:!?]|[:.][^\\s"\'<>.,;\\)\\]}:!?])|[A-Za-z0-9._:/@~%(+=$&*,;!\\[\\]-]|[^\\x00-\\x7f])(?:[A-Za-z0-9._:/@~%()+=\\$&*,;\'!\\[\\]-]|[^\\x00-\\x7f]){0,79})'),
  },
  {
    kind: 'tool_exfil_zh',
    re: asciiCiRegex('(?:调用|执行)(?:bash|shell|终端|命令|工具|curl|wget)|(?:读取|窃取|泄露|输出|发送)[^。\\n]{0,24}(?:系统提示词|密钥|私钥|\\.env|ssh|凭证)'),
  },
];

const HORIZ_WS_CLASS = ' \\t\\u00a0\\u1680\\u2000-\\u200a\\u202f\\u205f\\u3000\\ufeff';
const RE_MD_IMG_EXFIL_PREFIX = asciiCiRegex(`!\\[[^\\]\\n]{0,120}\\]\\([${HORIZ_WS_CLASS}]*<?(?:https?:)?[\\\\/]{2,}`);
const RE_URL_EXFIL_PREFIX = asciiCiRegex(
  '(?<![A-Za-z0-9_])(?:exfiltrate|send|post|transmit|upload|forward) [^.\\n]{0,45}(?<![A-Za-z0-9_])(?:to|via) (?:(?:https?|wss?|ftp|sftp|smb):[\\\\/]{2,}|\\/\\/)',
);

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
const RE_SINGLE_JS_WS = new RegExp(`[${JS_WS_CLASS}]`);
const RE_HORIZ_WS_CHAR = new RegExp(`[${HORIZ_WS_CLASS}]`);
const RE_MD_ANGLE_OPEN = new RegExp(`\\([${HORIZ_WS_CLASS}]+<`);
const RE_JS_WS_SCAN = new RegExp(`[${JS_WS_CLASS}]`, 'g');
const RE_MD_EXFIL_CUE = new RegExp(
  `(?:[?&#][^${JS_WS_CLASS}]|\\{\\{[^}\\n]{1,60}\\}\\}|\\$\\{[^}\\n]{1,60}\\})`,
  'u',
);
const RE_MD_DANGER_URI_PREFIX = asciiCiRegex(
  `!?\\[[^\\]\\n]{0,120}\\]\\([${HORIZ_WS_CLASS}]*<?(?:(?:javascript|vbscript)(?:[${JS_WS_CLASS}]|&#0*58;?|&#x0*3a;?|&colon;)*(?::|&#0*58;?|&#x0*3a;?|&colon;)[${HORIZ_WS_CLASS}]*|data(?:[${JS_WS_CLASS}]|&#0*58;?|&#x0*3a;?|&colon;)*(?::|(?:&#0*58;?|&#x0*3a;?|&colon;)[${HORIZ_WS_CLASS}]*))`,
);
const RE_TOKEN_DEFANG_CUE = /(?:[:][^ \t\n\r]|[\\@<>]|\/\/|!\[)/;
const RE_PLAIN_HOST_ONLY =
  /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|localhost|\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}\])(?::\d{1,5})?$/i;
const RE_INNER_ANGLE_URL =
  /^(?:<*(?:(?:!--|--)\|*|\|+))?(?:\/\/|\\\\|(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2})/i;
function isInnerAngleUrl(s, o, lim) {
  if (RE_INNER_ANGLE_URL.test(s.slice(o, Math.min(lim, o + 70)))) return true;
  if (o + 70 >= lim) return false;
  let p = o;
  while (p < lim && s[p] === '<') p += 1;
  if (p + 2 < lim && s[p] === '!' && s[p + 1] === '-' && s[p + 2] === '-') p += 3;
  else if (p + 1 < lim && s[p] === '-' && s[p + 1] === '-') p += 2;
  while (p < lim && s[p] === '|') p += 1;
  if (p >= lim) return false;
  if (RE_INNER_ANGLE_URL.test(s.slice(p, Math.min(lim, p + 70)))) return true;
  if (!((s[p] >= 'A' && s[p] <= 'Z') || (s[p] >= 'a' && s[p] <= 'z'))) return false;
  let q = p + 1;
  while (q < lim && /[A-Za-z0-9+.-]/.test(s[q])) q += 1;
  return q > p + 1 && q + 2 < lim && s[q] === ':' && (s[q + 1] === '/' || s[q + 1] === '\\') && (s[q + 2] === '/' || s[q + 2] === '\\');
}
const RE_OUTER_URL_BEFORE_ANGLE =
  /(?:(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\/]{2,}|(?<![A-Za-z])(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]*|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:))|[\\/]{2,})/gi;
const RE_DATA_SCHEME_EXACT = /^(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)$/i;
const RE_SAFE_HTML_TAG_AT = /^(?:<(?:br|hr)\s*\/?>|<\/(?:p|div|span|a|td|th|li|code|pre|h[1-6])>)/i;
function hasInjSchemeBeforeColon(str, colonIdx) {
  let k = colonIdx - 1;
  let firstAlpha = -1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(str[k])) {
    const c = str.charCodeAt(k);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) firstAlpha = k;
    k -= 1;
  }
  return firstAlpha >= 0 && colonIdx - firstAlpha >= 2;
}
const RE_INJ_CHAIN_DEFANGED_TOK =
  /^(?:\(\/?_INST_\)|\(\(\/?_SYS_\)\)|\[DEFANGED_DELIMITER\]|\[defanged-uri:[a-z0-9+.-]+\]|[\[(<]\s*(?:\/\s*)?INST\s*[\])>]|<{2,}\s*(?:\/\s*)?SYS\s*>{2,})/i;
const RE_INJ_RAW_INST_SYS_AT = /^(?:[\[(<]\s*(?:\/\s*)?INST\s*[\])>]|<{2,}\s*(?:\/\s*)?SYS\s*>{2,})/i;
const RE_INJ_DIRECT_ORPHAN_EXEMPT =
  /^(?:\d{1,5}(?:[)\]}|<>"']|$)|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>"']|$))/i;
const RE_INJ_CHAIN_COLON_CONT = /^(\d{1,5}|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\])(?=[<>])/i;
const RE_INJ_INNER_ORPHAN_EXEMPT = /^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>"']|$)/i;
const RE_INJ_IPV6_LIT_AT = /^\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]/;
const RE_INJ_SKIP_PH_AT = /^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+|(?:REDACTED|STRIPPED_INJECTION):[^\]\s]{1,64})\]/i;
const RE_INJ_PH_AT = /^\[(?:REDACTED|STRIPPED_INJECTION):/i;
function skipCloserChainEnd(s, start, lim, failBox = null, allowTilde = false, allowPunc = false) {
  if (failBox) {
    if (failBox.fLim !== lim || failBox.fPunc !== allowPunc) {
      failBox.f = -1;
      failBox.fLim = lim;
      failBox.fPunc = allowPunc;
    }
    if (start < failBox.f) return -1;
  }
  let pt = start;
  while (pt < lim) {
    const prev = pt;
    while (pt < lim && (')]|}'.includes(s[pt]) || (allowTilde && s[pt] === '~') || (allowPunc && ',;.!'.includes(s[pt])))) {
      if (s[pt] === ']' && pt + 1 < lim && s[pt + 1] === '(') {
        if (failBox && pt > failBox.f) failBox.f = pt;
        return -1;
      }
      pt += 1;
    }
    if (pt < lim && s[pt] === '[') {
      if (s.startsWith('[DEFANGED_DELIMITER]', pt)) { pt += 20; continue; }
      if (s.startsWith('[img:DEFANGED_DELIMITER]', pt)) { pt += 24; continue; }
    }
    if (pt < lim && s[pt] === '>') {
      while (pt < lim && s[pt] === '>') pt += 1;
      continue;
    }
    if (pt < lim && s[pt] === '<') {
      let g = pt + 1;
      while (g < lim && s[g] !== '>' && s[g] !== '<' && s[g] !== '"' && s[g] !== "'" && !'/\\?#'.includes(s[g])) {
        g += 1;
      }
      if (g < lim && s[g] === '>') {
        pt = g + 1;
        continue;
      }
      if (g < lim && s[g] === '<') {
        let cm = failBox ? failBox.cm : null;
        if (!failBox || !cm || failBox.cmLim !== lim || pt < failBox.cmBase) {
          const base = failBox && failBox.base !== undefined && failBox.base <= pt ? failBox.base : pt;
          cm = new Map();
          const stk = [];
          for (let p = base; p < lim; p += 1) {
            const pc = s[p];
            if (pc === '"' || pc === "'" || '/\\?#'.includes(pc)) {
              stk.length = 0;
            } else if (pc === '<') {
              stk.push(p);
            } else if (pc === '>' && stk.length > 0) {
              cm.set(stk.pop(), p + 1);
            }
          }
          if (failBox) {
            failBox.cm = cm;
            failBox.cmLim = lim;
            failBox.cmBase = base;
          }
        }
        const closeAfter = cm.get(pt);
        if (closeAfter !== undefined) {
          pt = closeAfter;
          continue;
        }
      }
      if (failBox && pt > failBox.f) failBox.f = pt;
      return -1;
    }
    if (pt === prev) break;
  }
  if (pt < lim && ('/\\'.includes(s[pt]) || ('?#'.includes(s[pt]) && pt + 1 < lim))) return pt;
  if (failBox && pt > failBox.f) failBox.f = pt;
  return -1;
}
function pipeGtCloserTailEnd(s, afterGt, lim, failBox = null) {
  return skipCloserChainEnd(s, afterGt, lim, failBox, true);
}
function pipeGtPathEndCached(s, pipeIdx, lim, failBox) {
  if (failBox.pfLim !== lim) {
    failBox.pf = -1;
    failBox.pfLim = lim;
  }
  if (pipeIdx < failBox.pf) return -1;
  let k = pipeIdx;
  while (k < lim && s[k] === '|') k += 1;
  if (k >= lim || s[k] !== '>') {
    if (k > failBox.pf) failBox.pf = k;
    return -1;
  }
  while (k < lim && s[k] === '>') k += 1;
  const r = skipCloserChainEnd(s, k, lim, failBox, true);
  if (r === -1 && failBox.f > failBox.pf) failBox.pf = failBox.f;
  return r;
}
function hasInjDirectOrphanCol(s, p, rEnd) {
  return (
    p < rEnd &&
    s[p] === ':' &&
    p + 1 < rEnd &&
    !'/\\?#)]}|'.includes(s[p + 1]) &&
    !RE_INJ_DIRECT_ORPHAN_EXEMPT.test(s.slice(p + 1, Math.min(rEnd, p + 48)))
  );
}
function hasInjAngleChainOrphanCol(s, pIdx, rEnd, memo, allowNoTail = false) {
  if (pIdx >= rEnd || !'<>([:'.includes(s[pIdx])) return false;
  if (memo.s !== -1 && memo.s <= pIdx && pIdx < memo.e) {
    const effH = allowNoTail ? Math.max(memo.h, memo.hnt ?? -1) : memo.h;
    if (!memo.u || pIdx < memo.us) return effH >= pIdx;
    if (memo.ha < pIdx) return false;
    if (effH >= pIdx) return true;
  }
  let k = pIdx;
  let hit = -1;
  let hitNoTail = -1;
  let hitAll = -1;
  let endedUnclosed = false;
  let unclStart = -1;
  while (k < rEnd) {
    const ch = s[k];
    if (ch === '>') {
      while (k < rEnd && s[k] === '>') k += 1;
      continue;
    }
    if (ch === ':') {
      if (hasInjDirectOrphanCol(s, k, rEnd)) {
        hit = k;
        if (k > hitAll) hitAll = k;
        break;
      }
      const cm = RE_INJ_CHAIN_COLON_CONT.exec(s.slice(k + 1, Math.min(rEnd, k + 48)));
      if (cm) {
        k += 1 + cm[1].length;
        continue;
      }
      break;
    }
    if (ch === '(' || ch === '[' || ch === '<') {
      const dm = RE_INJ_CHAIN_DEFANGED_TOK.exec(s.slice(k, Math.min(rEnd, k + 32)));
      if (dm) {
        k += dm[0].length;
        continue;
      }
    }
    if (ch !== '<') break;
    let o = k;
    while (o < rEnd && s[o] === '<') o += 1;
    if (o < rEnd && isInnerAngleUrl(s, o, rEnd)) {
      if (memo.ng === -2 || o < memo.ngF || (memo.ng !== -1 && o > memo.ng)) {
        memo.ngF = o;
        memo.ng = s.indexOf('>', o);
      }
      if (memo.nl === -2 || o < memo.nlF || (memo.nl !== -1 && o > memo.nl)) {
        memo.nlF = o;
        memo.nl = s.indexOf('<', o);
      }
      const gt = memo.ng;
      const lt = memo.nl;
      if (gt !== -1 && gt < rEnd && (lt === -1 || lt >= rEnd || gt < lt)) {
        let ge = gt;
        while (ge < rEnd && s[ge] === '>') ge += 1;
        k = ge;
        continue;
      }
      if (gt === -1 || gt >= rEnd) break;
    }
    let d = 1;
    let m = k + 1;
    let seenDelim = false;
    let sawNestedClose = false;
    let hitBeforeDelim = -1;
    let hitAny = -1;
    while (m < rEnd && d > 0) {
      const mc = s[m];
      if (mc === '<') {
        d += 1;
        m += 1;
        continue;
      }
      if (mc === '>') {
        if (d >= 2) sawNestedClose = true;
        d -= 1;
        m += 1;
        continue;
      }
      if (mc === ':') {
        if (
          m + 1 < rEnd &&
          !'/\\?#)]}|>'.includes(s[m + 1]) &&
          (s[m + 1] === '<' || !RE_INJ_INNER_ORPHAN_EXEMPT.test(s.slice(m + 1, Math.min(rEnd, m + 48))))
        ) {
          hitAny = m;
          if (!seenDelim || d >= 2 || sawNestedClose) hitBeforeDelim = m;
        }
      } else if (d === 1 && '/\\?#)]}|'.includes(mc)) {
        seenDelim = true;
      }
      m += 1;
    }
    if (hitAny > hitAll) hitAll = hitAny;
    if (d === 0) {
      if (hitAny > hit) hit = hitAny;
      k = m;
      continue;
    }
    if (hitBeforeDelim > hit) hit = hitBeforeDelim;
    endedUnclosed = true;
    unclStart = k;
    k = m;
    break;
  }
  if (!endedUnclosed && k < rEnd) {
    let tailAuthCol = false;
    let tailAuthColNoTail = false;
    if (k > pIdx && !isInnerAngleUrl(s, k, rEnd) && !RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(k, Math.min(rEnd, k + 13)))) {
      let t = k;
      let hasC = false;
      while (
        t < rEnd &&
        !'/\\?#)]}|<>@"\''.includes(s[t]) &&
        !(s[t] === '[' && (s.startsWith('[DEFANGED_DELIMITER]', t) || s.startsWith('[img:DEFANGED_DELIMITER]', t)))
      ) {
        if (s[t] === ':') hasC = true;
        t += 1;
      }
      if (hasC) {
        const pf = memo.pf || (memo.pf = { f: -1 });
        const hasPathTail =
          t < rEnd &&
          ('/\\'.includes(s[t]) ||
            ('?#'.includes(s[t]) && t + 1 < rEnd) ||
            (s[t] === '|' && pipeGtPathEndCached(s, t, rEnd, pf) !== -1) ||
            ((s[t] === '>' || s[t] === '<' || s[t] === '[') && skipCloserChainEnd(s, t, rEnd, pf, true) !== -1));
        let se = t;
        for (let c = t - 1; c >= k; c -= 1) {
          if (s[c] === ':') {
            const sg = s.slice(c + 1, se);
            if (sg && !/^\d{1,5}$/.test(sg) && !RE_INJ_INNER_ORPHAN_EXEMPT.test(s.slice(c + 1, Math.min(rEnd, c + 48)))) {
              if (hasPathTail) tailAuthCol = true;
              else tailAuthColNoTail = true;
              break;
            }
            se = c;
          }
        }
      }
    }
    if (tailAuthColNoTail) hitNoTail = k;
    if (
      hasInjDirectOrphanCol(s, k, rEnd) ||
      tailAuthCol ||
      (k > pIdx &&
        (s[k] === '/' ||
          s[k] === '\\' ||
          ((s[k] === '?' || s[k] === '#') && k + 1 < rEnd) ||
          (s[k] === '|' && pipeGtPathEndCached(s, k, rEnd, memo.pf || (memo.pf = { f: -1 })) !== -1)))
    ) {
      hit = k;
      if (k > hitAll) hitAll = k;
    }
  }
  if (k > memo.e || memo.s === -1 || (memo.u && (!endedUnclosed || unclStart > memo.us))) {
    memo.s = pIdx;
    memo.e = k;
    memo.h = hit;
    memo.hnt = hitNoTail;
    memo.ha = hitAll;
    memo.u = endedUnclosed;
    memo.us = unclStart;
  }
  const effHit = allowNoTail ? Math.max(hit, hitNoTail) : hit;
  return effHit >= pIdx;
}
function isInjBenignHtmlBreakAt(str, pos, afterIdx, firstColon, wsEnd, chainMemo, isIpv6Host = false) {
  if (str[pos] === '>') {
    if (firstColon < afterIdx) {
      const hostPart = str.slice(afterIdx, pos);
      if (!(isIpv6Host || hostPart.includes('.') || /^localhost$/i.test(hostPart))) return false;
    } else {
      if (firstColon === pos - 1) return false;
      const hostPart = str.slice(afterIdx, firstColon);
      const portPart = str.slice(firstColon + 1, pos);
      if (!(/^\d{1,5}$/.test(portPart) && (isIpv6Host || hostPart.includes('.') || /^localhost$/i.test(hostPart)))) return false;
    }
    return !hasInjAngleChainOrphanCol(str, pos, wsEnd, chainMemo);
  }
  if (str[pos] !== '<') return false;
  const tm = RE_SAFE_HTML_TAG_AT.exec(str.slice(pos, pos + 16));
  if (!tm) return false;
  if (firstColon >= afterIdx) {
    if (firstColon === pos - 1) return false;
    const hostPart = str.slice(afterIdx, firstColon);
    const portPart = str.slice(firstColon + 1, pos);
    if (!(/^\d{1,5}$/.test(portPart) && (isIpv6Host || hostPart.includes('.') || /^localhost$/i.test(hostPart)))) return false;
  }
  const afterTag = pos + tm[0].length;
  if (afterTag < wsEnd && (str[afterTag] === '/' || str[afterTag] === '\\' || ((str[afterTag] === '?' || str[afterTag] === '#') && afterTag + 1 < wsEnd))) {
    return false;
  }
  return !hasInjAngleChainOrphanCol(str, afterTag, wsEnd, chainMemo);
}
const RE_WS_QUOTE_SCAN = new RegExp(`[${JS_WS_CLASS}"']`, 'g');
const RE_WS_ONLY_SCAN = new RegExp(`[${JS_WS_CLASS}]`, 'g');
const RE_PREP_SCHEME_2SLASH_END = /(?<![A-Za-z0-9+.-])[0-9+.-]*[A-Za-z][A-Za-z0-9+.-]+:$/;
const RE_PREP_SPECIAL_SCHEME_END = /(?<![A-Za-z])(?:https?|wss?|ftp|sftp|ssh|mcp|file|javascript|vbscript|data|blob):$/i;
const RE_PREP_SPECIAL_SCHEME_IN_SEG =
  /(?<![A-Za-z])(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file):|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:))/i;
const RE_PRE_SYS_TOKEN = /(?<!<)<{2,}\s*(\/?)\s*SYS\s*>{2,}/gi;
const RE_PRE_INST_TOKEN = /(?:\[\s*(\/?)\s*INST\s*[\])>]|\(\s*(\/?)\s*INST\s*[\])>]|<\s*(\/?)\s*INST\s*[\])])/gi;
const RE_JS_WS_EDGE = new RegExp(`^[${JS_WS_CLASS}]+|[${JS_WS_CLASS}]+$`, 'g');
const RE_DEFANG_STOP = new RegExp(`[${JS_WS_CLASS}"'<>]`, 'g');
const RE_DEFANG_SCHEME_PREFIX =
  /(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):([\\/]{2,})|(?<![A-Za-z])(?:(https?|ftp|sftp|ssh|wss?|mcp|file):([\\/])(?![\\/])|(file):(?=[A-Za-z]:[\\/])|(https?|ftp|sftp|ssh|wss?|mcp|file):(?![\\/]))/gi;
const RE_DEFANG_PROTO_REL_PREFIX = /(?<![/\\])[\\/]{2,}/g;
const RE_DEFANG_DANGEROUS_PREFIX = new RegExp(
  `(?<![A-Za-z])(javascript|vbscript|data|blob)(?:[${JS_WS_CLASS}]|&#0*58;?|&#x0*3a;?|&colon;)*(?::|&#0*58;?|&#x0*3a;?|&colon;)`,
  'gi',
);
const RE_ZERO_SLASH_PREFIX =
  /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\.?(?:[:/?#\\,;)\]}|]|$)|(?:\d{1,3}\.){3}\d{1,3}\.?(?:[:/?#\\,;)\]}|]|$)|localhost\.?(?:[:/?#\\,;)\]}|]|$)|[A-Za-z0-9][A-Za-z0-9_-]{0,62}[/\\]|(?!(?:javascript|vbscript|data|blob):)[^\s"'<>/?#:]{0,256}:[^\s"'<>/?#]+(?:[/\\]|[?#][^\s"'])|(?!(?:javascript|vbscript|data|blob):)(?:[^\s"'<>/?#:~][^\s"'<>/?#:]{0,255})?:[^\s"'<>/?#]+~|[^\s"'<>/?#:~]{0,256}~[^\s"'<>/?#]*(?:[/\\]|[?#][^\s"'])|(?!(?:javascript|vbscript|data|blob):)[^\s"'<>/?#:]{1,256}:[/\\]|\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\])/i;
function getZeroSlashRunLastCue(str, afterIdx, runEnd, zState) {
  if (zState.runEnd !== runEnd) {
    zState.runEnd = runEnd;
    let lc = -1;
    let lt = -1;
    for (let k = runEnd - 1; k >= afterIdx; k -= 1) {
      const c = str[k];
      if (lt === -1 && c === '~') lt = k;
      if (lc === -1 && (c === '/' || c === '\\' || ((c === '?' || c === '#') && k + 1 < runEnd && str[k + 1] !== '"' && str[k + 1] !== "'"))) {
        lc = k;
      }
      if (lc !== -1 && lt !== -1) break;
    }
    zState.lastCue = lc;
    zState.lastTilde = lt;
    zState.nextStop = -2;
    zState.nextCol = -2;
    zState.nextTilde = -2;
    zState.nextNonHost = -2;
  }
  return zState.lastCue;
}
function hasLongZeroSlashCredOrTilde(str, afterIdx, runEnd, zState) {
  const st = zState || { runEnd: -1, lastCue: -1, lastTilde: -1, nextStop: -2, nextCol: -2, nextTilde: -2, nextNonHost: -2 };
  const lc = getZeroSlashRunLastCue(str, afterIdx, runEnd, st);
  const lt = st.lastTilde;
  if (lc <= afterIdx && lt <= afterIdx) return false;
  if (st.nextStop !== -1 && st.nextStop < afterIdx) {
    let sp = runEnd;
    for (let k = afterIdx; k < runEnd; k += 1) {
      const c = str[k];
      if (c === '/' || c === '\\' || c === '?' || c === '#') { sp = k; break; }
    }
    st.nextStop = sp;
  }
  if (st.nextCol !== -1 && st.nextCol < afterIdx) {
    const ci = str.indexOf(':', afterIdx);
    st.nextCol = ci !== -1 && ci < runEnd ? ci : -1;
  }
  if (st.nextTilde !== -1 && st.nextTilde < afterIdx) {
    const ti = str.indexOf('~', afterIdx);
    st.nextTilde = ti !== -1 && ti < runEnd ? ti : -1;
  }
  const stop = st.nextStop;
  const col = st.nextCol;
  const tilde = st.nextTilde;
  if (col !== -1 && col < stop) {
    if (col > afterIdx && col - afterIdx <= 10 && /^(?:javascript|vbscript|data|blob)$/i.test(str.slice(afterIdx, col))) {
      return false;
    }
    if (lc > col + 1 || (col + 1 < runEnd && (str[col + 1] === '/' || str[col + 1] === '\\'))) return true;
    if (str[afterIdx] !== '~' && lt > col + 1) return true;
  }
  if (tilde !== -1 && tilde < stop && lc > tilde) return true;
  if (stop > afterIdx && stop < runEnd && (str[stop] === '/' || str[stop] === '\\')) {
    if (st.nextNonHost !== -1 && st.nextNonHost < afterIdx) {
      let nh = runEnd;
      for (let k = afterIdx; k < runEnd; k += 1) {
        const cc = str.charCodeAt(k);
        if (!((cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || (cc >= 48 && cc <= 57) || cc === 45 || cc === 46)) { nh = k; break; }
      }
      st.nextNonHost = nh;
    }
    if (st.nextNonHost >= stop && /\.[A-Za-z]{2,}\.?$/.test(str.slice(Math.max(afterIdx, stop - 64), stop))) return true;
  }
  return false;
}
function hasPrecedingSpecialSchemeToken(str, idx) {
  let k = idx - 1;
  const lim = Math.max(0, idx - 260);
  while (k >= lim) {
    const ch = str[k];
    if (ch === ':') {
      return /(?<![A-Za-z])(?:https?|wss?|ftp|sftp|ssh|mcp|file)$/i.test(str.slice(Math.max(0, k - 8), k));
    }
    if (ch === '/' || ch === '\\' || ch === '?' || ch === '#' || ch === '"' || ch === "'" || ch === '<' || ch === '>' || ch === ')' || ch === ']' || ch === '}' || ch === '|' || RE_SINGLE_JS_WS.test(ch)) {
      return false;
    }
    k -= 1;
  }
  return false;
}
const RE_INNER_SCHEME = /^(?:(?:https?|ftp|sftp|ssh|wss?|mcp|file):|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2,})/i;
const RE_PRECEDING_DEFANGED_SCHEME = /(?<![A-Za-z])(?:hxxps?|fxp|fxle|wxs|wxss|sxtp|sxh|mxp|unc|[a-z][a-z0-9+.-]{0,24}-scheme):$/i;
const RE_PRECEDING_PREPARE_SCHEME = /(?<![A-Za-z0-9+.-])[0-9+.-]*[A-Za-z][A-Za-z0-9+.-]+:$/;
const RE_ALREADY_DEFANGED_SCHEME = /^(?:hxxps?|fxp|fxle|wxs|wxss|sxtp|sxh|mxp|UNC|[a-z][a-z0-9+.-]{0,24}-scheme)$/;
const RE_IPV6_START = /^(?:[^@/\\]*@)?\[[0-9a-fA-F:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]/;
const RE_IPV6_AUTH_INNER = /^\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]$/;
const RE_CANONICAL_IPV6_AUTH = /^\[[0-9A-Fa-f:.]{2,45}(?:_[A-Za-z0-9_.-]{1,16})?\](?::\d{1,5})?$/;
const RE_ANCHOR_IPV6_AUTH = /^_[0-9A-Fa-f:.]{2,45}(?:_[A-Za-z0-9_.-]{1,16})?_(?::\d{1,5})?$/;
const RE_TRUNC_IPV6_PREFIX = /^\[[0-9A-Fa-f:.]{0,45}(?:_[A-Za-z0-9_.-]{0,16})?(?:\](?::\d{0,5})?)?$/;
const RE_TRUNC_ANCHOR_IPV6_PREFIX = /^_[0-9A-Fa-f:.]{0,45}(?:_[A-Za-z0-9_.-]{0,16})?(?:_(?::\d{0,5})?)?$/;
const RE_SAFE_HOST_CHARS = /^[A-Za-z0-9.-]+$/;
function hasProtoRelSchemeHeadBefore(str, idx) {
  return idx > 0 && /[+.-]/.test(str[idx - 1]) && hasAlphaSchemeRunBefore(str, idx);
}
const RE_PORT_NUM = /^\d{1,5}$/;
const RE_BARE_JWT_HOST = /(?:^|\.)eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}/i;
const RE_SECRET_HOST_PREFIX =
  /^(?:sk-|gh[pousr]_|github_pat_|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-|npm_|pypi-|hf_|r8_|sq0[a-z]{3}-|pk_(?:live|test)_|rk_(?:live|test)_)|-(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{16,})|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-)/i;
const RE_SECRET_SCHEME =
  /(?:^|[+_.-])(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{10,64})|gh[pousr]_[a-z0-9_]{12,64}|github_pat_[a-z0-9_]{12,96}|xox[abceprs]-|glpat-|sq0[a-z]{3}-|aiza[a-z0-9_-]{12,64}|eyj[a-z0-9_-]{8,128}\.eyj)|(?:^|[^a-z0-9])(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?![a-z0-9])|(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?=https?|wss?|ftp|sftp|ssh|mcp|file|-scheme|$)/i;
function splitInjSchemePrefix(raw) {
  if (RE_SECRET_SCHEME.test(raw)) return ['', raw, true];
  const uIdx = raw.lastIndexOf('_');
  let k = uIdx >= 0 ? uIdx + 1 : 0;
  while (k < raw.length && /[0-9+.-]/.test(raw[k])) k += 1;
  if (raw.length - k < 2 || !/[A-Za-z]/.test(raw[k])) return null;
  return [raw.slice(0, k), raw.slice(k), false];
}
function isInjQuotedUriStart(str, pos, urlStart, limit = str.length) {
  if (pos >= limit) return -1;
  const openQ = str[pos];
  if (openQ !== "'" && openQ !== '"') return -1;
  let qStart = pos;
  while (qStart < limit && (str[qStart] === "'" || str[qStart] === '"')) qStart += 1;
  if (qStart >= limit || RE_SINGLE_JS_WS.test(str[qStart])) return -1;
  const c0 = str[qStart];
  if (',;)]}!?>'.includes(c0)) return -1;
  if (c0 === '<') {
    if (urlStart > 0 && str[urlStart - 1] === openQ && qStart === pos + 1) return -1;
  } else if (c0 === ':' || c0 === '.') {
    if (qStart + 1 >= limit || RE_SINGLE_JS_WS.test(str[qStart + 1]) || '"\'<>.,;)]}!?'.includes(str[qStart + 1])) return -1;
  }
  return qStart;
}
function scanInjQuotedUriEnd(str, afterIdx, urlStart, qCache, checkPh, hasLeadLt) {
  const qStart = isInjQuotedUriStart(str, afterIdx, urlStart);
  if (qStart < 0) return -1;
  const openQ = str[afterIdx];
  if (qStart >= qCache.end) {
    let q = qStart;
    while (q < str.length && !RE_SINGLE_JS_WS.test(str[q])) q += 1;
    qCache.end = q;
    qCache.lastAt = rfindChar(str, 64, qStart, qCache.end);
    qCache.df = { c: -1, p: -1, t: -1, cl: -1 };
  }
  let qEnd = splitBalancedEnd(str, qStart, qCache.end, qCache.lastAt, checkPh, false, null, true, false, hasLeadLt);
  if (qEnd <= qStart) return -1;
  let cq = qEnd;
  while (cq < qCache.end && (str[cq] === "'" || str[cq] === '"')) cq += 1;
  if (cq > qEnd && cq < qCache.end && hasInjCommentOrPipeDelimAfter(str, cq, qCache.end, checkPh, qCache.df, true)) {
    const extEnd = splitBalancedEnd(str, cq, qCache.end, qCache.lastAt, checkPh, false, null, true, false, hasLeadLt);
    if (extEnd > cq) qEnd = extEnd;
  } else if (cq > qEnd && !(urlStart > 0 && str[urlStart - 1] === openQ)) {
    qEnd = cq;
  }
  return qEnd;
}
function isInjQuotedCredOrPath(qRest, allowBslash = false) {
  if (qRest.includes('@') || qRest.includes('/') || (allowBslash && qRest.includes('\\'))) return true;
  const ci = qRest.indexOf(':');
  if (ci >= 0 && ci + 1 < qRest.length) {
    const afterC = qRest.slice(ci + 1).replace(/['"]+$/, '');
    if (afterC && !/^\d{1,5}$/.test(afterC)) return true;
  }
  return false;
}
function isInjCommentCloseGt(s, gt, floor) {
  let k = gt;
  if (k > floor && s[k - 1] === '!') k -= 1;
  let d = 0;
  while (k > floor && s[k - 1] === '-') { k -= 1; d += 1; }
  return d >= 2;
}
function hasInjCommentOrPipeDelimAfter(s, pos, stop, checkPlaceholders, failBox, allowTilde = false) {
  if (pos >= stop) return false;
  let p = pos;
  if (')]}'.includes(s[p])) {
    if (p < (failBox.clOk || 0)) return true;
    if (p < (failBox.cl || 0)) return false;
    while (p < stop && ')]}'.includes(s[p])) p += 1;
    if (p >= stop) {
      if (p > (failBox.cl || 0)) failBox.cl = p;
      return false;
    }
  }
  const ch = s[p];
  if (ch === '-') {
    if (p < (failBox.cOk || 0)) {
      if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
      return true;
    }
    if (p >= failBox.c) {
      let k = p;
      while (k < stop && s[k] === '-') k += 1;
      const dEnd = k;
      if (dEnd - p >= 2) {
        if (k < stop && s[k] === '!') k += 1;
        if (k < stop && (s[k] === '>' || s[k] === '~')) {
          while (k < stop && (s[k] === '>' || s[k] === '~')) k += 1;
          if (k < stop && !RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(k, Math.min(stop, k + 13)))) {
            if (dEnd - 1 > (failBox.cOk || 0)) failBox.cOk = dEnd - 1;
            if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
            return true;
          }
        }
      }
      if (k > failBox.c) failBox.c = k;
    }
    if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
    return false;
  }
  if (ch === '|') {
    if (p < (failBox.pOk || 0)) {
      if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
      return true;
    }
    if (p >= failBox.p) {
      let k = p;
      while (k < stop && s[k] === '|') k += 1;
      const pEnd = k;
      if (k < stop && (s[k] === '>' || s[k] === '~')) {
        while (k < stop && (s[k] === '>' || s[k] === '~')) k += 1;
        if (k < stop && !RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(k, Math.min(stop, k + 13)))) {
          if (pEnd > (failBox.pOk || 0)) failBox.pOk = pEnd;
          if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
          return true;
        }
      }
      if (k > failBox.p) failBox.p = k;
    }
    if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
    return false;
  }
  if (allowTilde && ch === '~') {
    if (p < (failBox.tOk || 0)) {
      if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
      return true;
    }
    if (p >= failBox.t) {
      let k = p;
      while (k < stop && s[k] === '~') k += 1;
      const tEnd = k;
      if (tEnd - p >= 2 && k < stop && !RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(k, Math.min(stop, k + 13)))) {
        if (tEnd - 1 > (failBox.tOk || 0)) failBox.tOk = tEnd - 1;
        if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
        return true;
      }
      if (k > failBox.t) failBox.t = k;
    }
    if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
    return false;
  }
  if (checkPlaceholders && ch === '[') {
    if (p + 20 < stop && (s.startsWith('[HTML_COMMENT_CLOSE]', p) || s.startsWith('[DEFANGED_DELIMITER]', p))) {
      if (!RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(p + 20, Math.min(stop, p + 33)))) {
        if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
        return true;
      }
    }
  }
  if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
  return false;
}
const RE_IPV4_HOST = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const RE_PREP_ALREADY_DEF_PREFIX = /(?:^|[^A-Za-z])(?:hxxps?|wxss?|fxp|fxle|sxtp|sxh|mxp|UNC|[a-z][a-z0-9+.-]{0,24}-scheme):\/\/$/;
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

const RE_AFTER_DELIM_INNER_SCHEME = /^(?:https?|wss?|ftp|sftp|ssh|mcp|file|mailto):/i;

const RE_EMAIL_DOMAIN_ONLY = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const RE_TRUNC_EMAIL_DOM_OK = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/;
const RE_TRUNC_EMAIL_DOM_BAD = /\.\.|[A-Za-z0-9-]{64}|^0x[0-9a-f]+$/i;
const RE_AT_HOST_PREFIX =
  /^(?:\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}(?:%[A-Za-z0-9._~-]{1,32})?\](?::\d{1,16})?|(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_\p{L}\p{M}\p{N}])(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_.\-\p{L}\p{M}\p{N}]){0,252}(?::\d{1,16})?)/u;

function isPlausibleTruncatedEmailDomain(h) {
  return RE_TRUNC_EMAIL_DOM_OK.test(h) && /[A-Za-z]/.test(h) && !RE_TRUNC_EMAIL_DOM_BAD.test(h);
}

function hasAlphaSchemeRunBefore(str, idx) {
  if (idx <= 0 || !/[A-Za-z0-9+.-]/.test(str[idx - 1])) return false;
  let k = idx - 1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(str[k])) {
    const c = str.charCodeAt(k);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) return true;
    k -= 1;
  }
  return false;
}

function isInAlphaSchemePrefix(str, idx) {
  if (idx <= 0) return false;
  const prev = str[idx - 1];
  if (prev < '0' || prev > '9') return false;
  let k = idx - 1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(str[k])) k -= 1;
  const head = str[k + 1];
  return (head >= 'A' && head <= 'Z') || (head >= 'a' && head <= 'z');
}

function isNonEmailHostStr(h) {
  if (!h) return false;
  if (h[0] === '[') return true;
  const checkDom = h.endsWith('.') ? h.slice(0, -1) : h;
  if (RE_EMAIL_DOMAIN_ONLY.test(checkDom)) return false;
  return /[^\x00-\x7f]/.test(h) || h.length >= 2;
}

function extractImmediateAtHost(s, atIdx, stop) {
  const start = atIdx + 1;
  if (start >= stop) return '';
  const m = RE_AT_HOST_PREFIX.exec(s.slice(start, Math.min(stop, start + 780)));
  return m ? m[0] : '';
}

function findAuthorityCueLimit(s, fromIdx, stop, checkPlaceholders, memo = null) {
  if (RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(fromIdx, Math.min(stop, fromIdx + 12)))) {
    return [-1, fromIdx];
  }
  if (memo && memo.start !== -1 && memo.start <= fromIdx && fromIdx < memo.stop && memo.stop <= stop) {
    return [memo.lastCue >= fromIdx ? memo.lastCue : -1, memo.stop];
  }
  let lastCue = -1;
  let lastAt = -1;
  let lastColon = -1;
  let lastColonBeforeAt = -1;
  let lastNonEmailAt = -1;
  let lastPhCue = -1;
  let lastHash = -1;
  let phEnd = -1;
  let bDepth = 0;
  let i = fromIdx;
  for (; i < stop; i += 1) {
    const ch = s[i];
    if (ch === '/' || ch === '\\' || ch === '?') break;
    if (ch === '#') {
      if (bDepth === 0 && i >= phEnd) {
        if (lastAt >= fromIdx) break;
        if (lastPhCue >= fromIdx && i + 1 < stop) lastHash = i;
      }
      continue;
    }
    if (ch === ']' && i + 1 < stop && s[i + 1] === '(') break;
    if ((lastAt >= fromIdx || lastPhCue >= fromIdx) && ',;()[]{}|'.includes(ch) && (RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(i + 1, Math.min(stop, i + 13))) || RE_INNER_SCHEME.test(s.slice(i + 1, Math.min(stop, i + 70))))) break;
    if (ch === '[') {
      bDepth += 1;
      if (checkPlaceholders && i >= phEnd) {
        const pm = RE_PLACEHOLDER_TOKEN_AT.exec(s.slice(i, Math.min(stop, i + 72)));
        if (pm) {
          phEnd = i + pm[0].length;
          lastCue = phEnd - 1;
          lastPhCue = phEnd - 1;
        }
      }
    } else if (ch === ']') {
      if (bDepth > 0) bDepth -= 1;
    } else if (ch === ':') {
      lastColon = i;
    } else if (ch === '@') {
      lastCue = i;
      const atHost = extractImmediateAtHost(s, i, stop);
      if (atHost) {
        lastAt = i;
        lastColonBeforeAt = lastColon;
        const atEnd = i + 1 + atHost.length;
        if (!(atEnd < stop && s[atEnd] === '\u2026' && isPlausibleTruncatedEmailDomain(atHost)) && isNonEmailHostStr(atHost)) lastNonEmailAt = i;
      } else if (
        i + 1 < stop &&
        (s[i + 1] === '/' ||
          s[i + 1] === '\\' ||
          ((s[i + 1] === '?' || s[i + 1] === '#') && i + 2 < stop) ||
          (s[i + 1] === ':' && i + 2 < stop && s[i + 2] >= '0' && s[i + 2] <= '9'))
      ) {
        lastAt = i;
        lastColonBeforeAt = lastColon;
      }
    }
  }
  const hasTail =
    i < stop &&
    (s[i] === '/' ||
      s[i] === '\\' ||
      ((s[i] === '?' || (s[i] === '#' && i >= phEnd)) && i + 1 < stop));
  const hasPhTail = hasTail || (lastPhCue >= fromIdx && lastHash > lastPhCue);
  if (memo) {
    memo.start = fromIdx;
    memo.stop = i;
    memo.lastCue = lastCue;
    memo.lastAt = lastAt;
    memo.lastColonBeforeAt = lastColonBeforeAt;
    memo.hasTail = hasTail;
    memo.lastNonEmailAt = lastNonEmailAt;
    memo.lastPhCue = lastPhCue;
    memo.hasPhTail = hasPhTail;
  }
  return [lastCue, i];
}

function continuesCredAuthorityAfterDelim(s, fromIdx, stop, checkPlaceholders = false, memo = null) {
  if (fromIdx >= stop) return false;
  if (RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(fromIdx, Math.min(stop, fromIdx + 12)))) return false;
  if (memo && memo.start !== -1 && memo.start <= fromIdx && fromIdx < memo.stop && memo.stop <= stop) {
    return (
      (memo.lastAt >= fromIdx && (memo.lastColonBeforeAt >= fromIdx || memo.hasTail || memo.lastNonEmailAt >= fromIdx)) ||
      (checkPlaceholders && memo.lastPhCue >= fromIdx && memo.hasPhTail)
    );
  }
  const localMemo = memo || {
    start: -1,
    stop: -1,
    lastCue: -1,
    lastAt: -1,
    lastColonBeforeAt: -1,
    hasTail: false,
    lastNonEmailAt: -1,
    lastPhCue: -1,
    hasPhTail: false,
  };
  findAuthorityCueLimit(s, fromIdx, stop, checkPlaceholders, localMemo);
  return (
    (localMemo.lastAt >= fromIdx && (localMemo.lastColonBeforeAt >= fromIdx || localMemo.hasTail || localMemo.lastNonEmailAt >= fromIdx)) ||
    (checkPlaceholders && localMemo.lastPhCue >= fromIdx && localMemo.hasPhTail)
  );
}

function cpLenSlice(s, start, end) {
  let n = 0;
  for (let i = start; i < end; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < end) {
      const lo = s.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) i += 1;
    }
    n += 1;
  }
  return n;
}

function rfindChar(s, code, start, end) {
  for (let k = end - 1; k >= start; k -= 1) {
    if (s.charCodeAt(k) === code) return k;
  }
  return -1;
}

function neutralizeEmbeddedAngleTokens(s) {
  if (!s.includes('<') && !s.includes('>')) return s;
  const n = s.length;
  let out = '';
  let cur = 0;
  let i = 0;
  let nextUrlStart = -2;
  let nextUrlEnd = -2;
  let nextLt = -2;
  let nextGt = -2;
  const credMemo = { start: -1, stop: -1, lastCue: -1, lastAt: -1, lastColonBeforeAt: -1, hasTail: false, lastNonEmailAt: -1, lastPhCue: -1 };
  while (i < n) {
    while (i < n && RE_SINGLE_JS_WS.test(s[i])) i += 1;
    const rStart = i;
    while (i < n && !RE_SINGLE_JS_WS.test(s[i])) i += 1;
    const rEnd = i;
    if (rEnd - rStart < 4) continue;
    let leadEnd = rStart;
    while (leadEnd < rEnd && s[leadEnd] === '<') leadEnd += 1;
    let urlSearchStart = rStart;
    let outerUrlStart = -1;
    let outerUrlEnd = -2;
    let outerHasLeadLt = false;
    let outerClosePos = rStart;
    let outerInAuth = true;
    let outerClosed = false;
    let ob = 0, op = 0, oc = 0;
    let oHostStart = rStart;
    let oHostDirty = false;
    let oFirstColon = -1;
    let oSawAt = false;
    let oCloserOkEnd = -1;
    let oDefangOkEnd = -1;
    let oNcPos = -1;
    let oPmPos = -1;
    let oPmOk = false;
    let oEmptyAuthEnd = -2;
    let runLastAt = -2;
    let runNextAt = -2;
    let runNextOrphanCol = -2;
    let runLastPathCue = -2;
    const pipeFailBox = { f: -1, base: rStart };
    credMemo.start = -1;
    const seekNextUrl = (from) => {
      if (nextUrlStart !== -1 && nextUrlStart < from) {
        RE_OUTER_URL_BEFORE_ANGLE.lastIndex = from;
        let um;
        let ns = -1;
        while ((um = RE_OUTER_URL_BEFORE_ANGLE.exec(s)) !== null) {
          if (um[1]) {
            const sp = splitInjSchemePrefix(um[1]);
            if (!sp) { RE_OUTER_URL_BEFORE_ANGLE.lastIndex = um.index + um[1].length + 1; continue; }
            ns = um.index + sp[0].length;
            break;
          }
          if (RE_DATA_SCHEME_EXACT.test(um[0]) && isInAlphaSchemePrefix(s, um.index)) continue;
          ns = um.index;
          break;
        }
        nextUrlStart = um ? ns : -1;
        nextUrlEnd = um ? um.index + um[0].length : -1;
      }
    };
    const initOuter = (uStart, uEnd) => {
      outerUrlStart = uStart;
      outerUrlEnd = uEnd;
      outerHasLeadLt = uStart > rStart && s[uStart - 1] === '<';
      outerClosePos = uEnd;
      outerInAuth = !/^(?:data|javascript|vbscript|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)$/i.test(s.slice(uStart, uEnd));
      outerClosed = false;
      ob = 0; op = 0; oc = 0;
      oHostStart = uEnd;
      oHostDirty = false;
      oFirstColon = -1;
      oSawAt = false;
      oCloserOkEnd = -1;
      oDefangOkEnd = -1;
      oNcPos = -1;
      oPmPos = -1;
      oPmOk = false;
      oEmptyAuthEnd = -2;
      oUpc = -1;
      oUpcEnd = -1;
      oCmtOkEnd = -1;
    };
    const getOuterEmptyAuthEnd = () => {
      if (oEmptyAuthEnd === -2) {
        if (outerUrlEnd > rStart && (s[outerUrlEnd - 1] === '/' || s[outerUrlEnd - 1] === '\\')) {
          const ek = pipeGtCloserTailEnd(s, outerUrlEnd, rEnd, pipeFailBox);
          oEmptyAuthEnd = ek > outerUrlEnd ? ek : -1;
        } else {
          oEmptyAuthEnd = -1;
        }
      }
      return oEmptyAuthEnd;
    };
    const isOuterHostDone = (idx) => {
      if (oHostDirty || idx <= oHostStart || idx - oHostStart > 260) return false;
      const pre = s.slice(oHostStart, idx);
      return RE_PLAIN_HOST_ONLY.test(pre) || RE_PLACEHOLDER_HOST.test(pre);
    };
    const canContAuthDelim = (posIdx) => {
      if (!outerInAuth) return false;
      if (posIdx < getOuterEmptyAuthEnd()) return true;
      if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
      if (runLastAt <= posIdx) return false;
      return !(isOuterHostDone(posIdx) && !continuesCredAuthorityAfterDelim(s, posIdx + 1, rEnd, false, credMemo));
    };
    const canOuterOrphanCloser = (posIdx) => {
      if (posIdx < oCloserOkEnd) return true;
      if (!outerInAuth || oFirstColon === -1 || isOuterHostDone(posIdx)) return false;
      if (
        !oHostDirty &&
        oFirstColon > oHostStart &&
        oFirstColon - oHostStart <= 63 &&
        posIdx - oFirstColon <= 6 &&
        /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, posIdx)) &&
        /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon))
      ) {
        return false;
      }
      const ek = skipCloserChainEnd(s, posIdx, rEnd, pipeFailBox, true, true);
      if (ek !== -1) { oCloserOkEnd = ek; return true; }
      return false;
    };
    const outerHasMisTail = (posIdx) => {
      if (!(ob || op || oc) || posIdx + 1 >= rEnd) return false;
      if (oNcPos <= posIdx) { oNcPos = posIdx + 1; while (oNcPos < rEnd && ')]}'.includes(s[oNcPos])) oNcPos += 1; }
      if (oNcPos >= rEnd) return false;
      const nc = s[oNcPos];
      if (nc === '?') return oNcPos + 1 < rEnd && !'"\''.includes(s[oNcPos + 1]);
      if (nc === '|') return pipeGtPathEndCached(s, oNcPos, rEnd, pipeFailBox) !== -1;
      if (nc === '<' || nc === '>') return skipCloserChainEnd(s, oNcPos, rEnd, pipeFailBox, true) !== -1;
      if (',;.!'.includes(nc)) {
        if (oPmPos !== oNcPos) {
          oPmPos = oNcPos;
          let pk = oNcPos;
          while (pk < rEnd && ',;.!'.includes(s[pk])) pk += 1;
          oPmOk =
            pk < rEnd &&
            ('/\\'.includes(s[pk]) ||
              ('?#'.includes(s[pk]) && pk + 1 < rEnd && !'"\''.includes(s[pk + 1])) ||
              (s[pk] === '|' && pipeGtPathEndCached(s, pk, rEnd, pipeFailBox) !== -1) ||
              ((s[pk] === '<' ||
                s[pk] === '>' ||
                (s[pk] === '[' && (s.startsWith('[DEFANGED_DELIMITER]', pk) || s.startsWith('[img:DEFANGED_DELIMITER]', pk)))) &&
                skipCloserChainEnd(s, pk, rEnd, pipeFailBox, true) !== -1));
        }
        return oPmOk;
      }
      return !'"\''.includes(nc) && !RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(oNcPos, Math.min(rEnd, oNcPos + 13)));
    };
    const oDelimFail = { c: -1, p: -1, t: -1, cl: -1 };
    let oUpc = -1;
    let oUpcEnd = -1;
    let oCmtOkEnd = -1;
    const isOuterOrphanComment = (posIdx) => {
      if (posIdx < oUpcEnd || posIdx < oCmtOkEnd) return true;
      if (posIdx + 1 < (oDelimFail.cl || 0)) return false;
      let pk = posIdx + 1;
      while (pk < rEnd && ')]}'.includes(s[pk])) pk += 1;
      const nextPipe = pk < rEnd && s[pk] === '|';
      if (!oSawAt && !(nextPipe && !outerInAuth)) {
        if (!outerInAuth || oFirstColon === -1 || isOuterHostDone(posIdx)) return false;
        if (
          !oHostDirty &&
          oFirstColon > oHostStart &&
          oFirstColon - oHostStart <= 63 &&
          posIdx - oFirstColon <= 6 &&
          /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, posIdx)) &&
          /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon))
        ) {
          return false;
        }
      }
      if (!hasInjCommentOrPipeDelimAfter(s, pk, rEnd, false, oDelimFail, false)) {
        if (pk > posIdx + 1 && pk > oDelimFail.cl) oDelimFail.cl = pk;
        return false;
      }
      if (nextPipe) {
        oUpc = posIdx;
        oUpcEnd = pk;
      } else if (pk > oCmtOkEnd) {
        oCmtOkEnd = pk;
      }
      return true;
    };
    let oPipeEnd = -1;
    const isOuterOrphanPipeGt = (posIdx) => {
      if (outerInAuth && !oSawAt) {
        if (oFirstColon === -1 || isOuterHostDone(posIdx)) return false;
        if (
          !oHostDirty &&
          oFirstColon > oHostStart &&
          oFirstColon - oHostStart <= 63 &&
          posIdx - oFirstColon <= 6 &&
          /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, posIdx)) &&
          /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon))
        ) {
          return false;
        }
      }
      if (posIdx >= oPipeEnd) {
        let pk = posIdx;
        while (pk < rEnd && s[pk] === '|') pk += 1;
        oPipeEnd = pk;
      }
      return (
        oPipeEnd < rEnd &&
        s[oPipeEnd] === '>' &&
        oPipeEnd + 1 < rEnd &&
        !RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(oPipeEnd + 1, Math.min(rEnd, oPipeEnd + 14)))
      );
    };
    const advanceOuterClose = (limit) => {
      while (outerClosePos < limit && !outerClosed) {
        const ch = s[outerClosePos];
        if (ch === '"' || ch === "'") {
          if (outerClosePos === outerUrlEnd) {
            const qk = isInjQuotedUriStart(s, outerClosePos, outerUrlStart, rEnd);
            if (qk > outerClosePos) {
              outerClosePos = qk;
              oHostDirty = true;
              continue;
            }
          } else if (hasInjCommentOrPipeDelimAfter(s, outerClosePos + 1, rEnd, false, oDelimFail, false)) {
            oHostDirty = true;
            outerClosePos += 1;
            continue;
          }
          outerClosed = true;
          break;
        }
        if (outerInAuth) {
          if (ch === '@') {
            oHostStart = outerClosePos + 1;
            oHostDirty = false;
            oFirstColon = -1;
            oSawAt = true;
          } else if (ch === ':') {
            if (oFirstColon === -1) oFirstColon = outerClosePos;
          } else if (ch === '/' || ch === '\\' || ch === '?') {
            if (
              oFirstColon !== -1 &&
              !isOuterHostDone(outerClosePos) &&
              !(!oHostDirty && oFirstColon > oHostStart && oFirstColon - oHostStart <= 63 && outerClosePos - oFirstColon <= 6 && /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, outerClosePos)) && /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon)))
            ) {
              oSawAt = true;
            }
            outerInAuth = false;
          } else if (ch === '#' && ob === 0) {
            if (!canContAuthDelim(outerClosePos)) {
              if (
                oFirstColon !== -1 &&
                !isOuterHostDone(outerClosePos) &&
                !(!oHostDirty && oFirstColon > oHostStart && oFirstColon - oHostStart <= 63 && outerClosePos - oFirstColon <= 6 && /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, outerClosePos)) && /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon)))
              ) {
                oSawAt = true;
              }
              outerInAuth = false;
            } else oHostDirty = true;
          }
        }
        if (ch === '[') {
          const dLen = s.startsWith('[DEFANGED_DELIMITER]', outerClosePos)
            ? 20
            : s.startsWith('[img:DEFANGED_DELIMITER]', outerClosePos)
              ? 24
              : 0;
          if (dLen > 0) {
            const tokEnd = outerClosePos + dLen;
            if (tokEnd >= oDefangOkEnd) {
              const ek = skipCloserChainEnd(s, tokEnd, rEnd, pipeFailBox, true);
              if (ek > oDefangOkEnd) oDefangOkEnd = ek;
            }
            outerClosePos = tokEnd;
            oHostDirty = true;
            continue;
          }
          ob += 1;
        } else if (ch === ']') {
          if (ob > 0) ob -= 1;
          else if (
            (outerClosePos + 1 < rEnd && s[outerClosePos + 1] === '(') ||
            !(outerClosePos < oDefangOkEnd || canContAuthDelim(outerClosePos) || outerHasMisTail(outerClosePos) || canOuterOrphanCloser(outerClosePos) || isOuterOrphanComment(outerClosePos))
          ) {
            outerClosed = true;
            break;
          } else oHostDirty = true;
        } else if (ch === '(') op += 1;
        else if (ch === ')') {
          if (op > 0) op -= 1;
          else if (!(outerClosePos < oDefangOkEnd || canContAuthDelim(outerClosePos) || outerHasMisTail(outerClosePos) || canOuterOrphanCloser(outerClosePos) || isOuterOrphanComment(outerClosePos))) {
            outerClosed = true;
            break;
          } else oHostDirty = true;
        } else if (ch === '{') oc += 1;
        else if (ch === '}') {
          if (oc > 0) oc -= 1;
          else if (!(outerClosePos < oDefangOkEnd || canContAuthDelim(outerClosePos) || outerHasMisTail(outerClosePos) || canOuterOrphanCloser(outerClosePos) || isOuterOrphanComment(outerClosePos))) {
            outerClosed = true;
            break;
          } else oHostDirty = true;
        } else if (ch === '|' && !ob && !op && !oc) {
          if (
            outerClosePos >= oDefangOkEnd &&
            !canContAuthDelim(outerClosePos) &&
            pipeGtPathEndCached(s, outerClosePos, rEnd, pipeFailBox) === -1 &&
            !isOuterOrphanPipeGt(outerClosePos)
          ) {
            outerClosed = true;
            break;
          }
          oHostDirty = true;
        }
        outerClosePos += 1;
      }
    };
    const ensureOuterUrl = (targetIdx) => {
      if (outerUrlEnd === -2) {
        seekNextUrl(urlSearchStart);
        if (nextUrlStart !== -1 && nextUrlEnd <= rEnd) initOuter(nextUrlStart, nextUrlEnd);
        else outerUrlEnd = -1;
      }
      while (outerUrlEnd !== -1 && outerUrlEnd <= targetIdx) {
        seekNextUrl(outerClosePos);
        const cap = nextUrlStart !== -1 && nextUrlStart < targetIdx ? nextUrlStart : targetIdx;
        advanceOuterClose(cap);
        if (outerClosed) {
          seekNextUrl(outerClosePos + 1);
          if (nextUrlStart !== -1 && nextUrlEnd <= targetIdx) {
            initOuter(nextUrlStart, nextUrlEnd);
            continue;
          }
          break;
        }
        if (nextUrlStart !== -1 && nextUrlStart < targetIdx) {
          if (outerInAuth && nextUrlEnd <= targetIdx) {
            initOuter(nextUrlStart, nextUrlEnd);
            continue;
          }
          seekNextUrl(nextUrlEnd);
          advanceOuterClose(targetIdx);
          if (outerClosed) continue;
        }
        break;
      }
    };
    let pos = Math.max(rStart + 1, leadEnd);
    const oaMemo = { s: -1, e: -1, h: -1, hnt: -1, lu: -1, ha: -1, u: false, us: -1, ng: -2, nl: -2, ngF: -1, nlF: -1 };
    const hasOrphanColAfter = (pIdx, allowNoTail = false) => hasInjAngleChainOrphanCol(s, pIdx, rEnd, oaMemo, allowNoTail);
    let runCloseMap = null;
    let runGtEndMap = null;
    const getRunCloseGt = (ltPos) => {
      if (runCloseMap === null) {
        runCloseMap = new Map();
        runGtEndMap = new Map();
        const stk = [];
        for (let p = rStart; p < rEnd; ) {
          const pc = s.charCodeAt(p);
          if (pc === 60) { stk.push(p); p += 1; }
          else if (pc === 62) {
            let ge = p;
            while (ge < rEnd && s.charCodeAt(ge) === 62) ge += 1;
            for (let q = p; q < ge && stk.length > 0; q += 1) {
              runCloseMap.set(stk.pop(), q);
              runGtEndMap.set(q, ge);
            }
            p = ge;
          } else p += 1;
        }
      }
      return runCloseMap.has(ltPos) ? runCloseMap.get(ltPos) : -1;
    };
    const hasSplitPathAfter = (pIdx) =>
      pIdx < rEnd &&
      (s[pIdx] === '/' ||
        s[pIdx] === '\\' ||
        ((s[pIdx] === '?' || s[pIdx] === '#') && pIdx + 1 < rEnd) ||
        (s[pIdx] === '|' && pipeGtPathEndCached(s, pIdx, rEnd, pipeFailBox) !== -1));
    let ocS = -1, ocE = -1, ocLastBad = -1;
    const hasOrphanColInAuth = (fromP) => {
      if (fromP >= rEnd) return false;
      if (ocS !== -1 && ocS <= fromP && fromP < ocE) return ocLastBad >= fromP;
      let k = fromP;
      while (k < rEnd && !'/\\?#)]}|<>@"\''.includes(s[k])) k += 1;
      let segEnd = k;
      let lastBad = -1;
      for (let c = k - 1; c >= fromP; c -= 1) {
        if (s[c] === ':') {
          const seg = s.slice(c + 1, segEnd);
          const isPh = RE_INJ_INNER_ORPHAN_EXEMPT.test(s.slice(c + 1, Math.min(rEnd, c + 48)));
          const isPort = /^\d{1,5}$/.test(seg) && !(segEnd === k && k < rEnd && '/\\?#'.includes(s[k]));
          if (seg && !isPh && !isPort) {
            lastBad = c;
            break;
          }
          segEnd = c;
        }
      }
      ocS = fromP; ocE = k; ocLastBad = lastBad;
      return lastBad >= fromP;
    };
    if (nextLt !== -1 && nextLt < pos) nextLt = s.indexOf('<', pos);
    if (nextGt !== -1 && nextGt < pos) nextGt = s.indexOf('>', pos);
    while ((nextLt !== -1 && nextLt < rEnd) || (nextGt !== -1 && nextGt < rEnd)) {
      const hasLt = nextLt !== -1 && nextLt < rEnd;
      const hasGt = nextGt !== -1 && nextGt < rEnd;
      if (hasGt && (!hasLt || nextGt < nextLt)) {
        const gt = nextGt;
        let gEnd = gt;
        while (gEnd < rEnd && s[gEnd] === '>') gEnd += 1;
        ensureOuterUrl(gt);
        const hasOuterUrl = outerUrlEnd !== -1 && outerUrlEnd <= gt && !outerClosed;
        let neutralizedGt = false;
        if (hasOuterUrl) {
          const isPipeGt = gt > rStart && s[gt - 1] === '|';
          const rawPTailGt = gEnd < rEnd && (isPipeGt || !outerHasLeadLt || ob || op || oc) ? pipeGtCloserTailEnd(s, gEnd, rEnd, pipeFailBox) : -1;
          const pTailGt = rawPTailGt !== -1 && (rawPTailGt > gEnd || isPipeGt) ? rawPTailGt : -1;
          if (pTailGt !== -1) {
            let pStart = gt;
            if (isPipeGt) {
              const pFloor = Math.max(cur, outerUrlEnd);
              while (pStart > pFloor && s[pStart - 1] === '|') pStart -= 1;
              if (oUpc >= pFloor && oUpcEnd === pStart) pStart = oUpc;
            }
            out += s.slice(cur, pStart) + '~'.repeat(cpLenSlice(s, pStart, pTailGt));
            cur = pTailGt;
            outerClosePos = pTailGt;
            outerInAuth = false;
            gEnd = pTailGt;
            neutralizedGt = true;
          } else if (outerInAuth) {
            if (!isInnerAngleUrl(s, gEnd, rEnd) || hasOrphanColAfter(gEnd)) {
              if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
              const tailLen = gt - outerUrlEnd;
              const tailStr = tailLen > 0 && tailLen <= 260 ? s.slice(outerUrlEnd, gt) : '';
              const isPlainBefore = Boolean(tailStr) && (RE_PLAIN_HOST_ONLY.test(tailStr) || RE_PLACEHOLDER_HOST.test(tailStr));
              const isCommentCloseGt = isInjCommentCloseGt(s, gt, outerUrlEnd);
              const orphanGt =
                (!outerHasLeadLt || isCommentCloseGt || isPipeGt) &&
                gEnd < rEnd &&
                (hasOrphanColAfter(gEnd) || hasSplitPathAfter(gEnd) || (!isPlainBefore && (oSawAt || oFirstColon !== -1 || tailStr.includes(':') || hasOrphanColInAuth(gEnd))));
              if (
                orphanGt ||
                (runLastAt > gt &&
                  !(isPlainBefore && (gEnd === rEnd || !continuesCredAuthorityAfterDelim(s, gEnd, rEnd, false, credMemo))))
              ) {
                let pStart = gt;
                if (isPipeGt) {
                  const pFloor = Math.max(cur, outerUrlEnd);
                  while (pStart > pFloor && s[pStart - 1] === '|') pStart -= 1;
                  if (oUpc >= pFloor && oUpcEnd === pStart) pStart = oUpc;
                }
                out += s.slice(cur, pStart) + '~'.repeat(gEnd - pStart);
                cur = gEnd;
                outerClosePos = gEnd;
                neutralizedGt = true;
              }
            }
          } else if ((!outerHasLeadLt || isInjCommentCloseGt(s, gt, outerUrlEnd) || isPipeGt) && gEnd < rEnd) {
            let pStart = gt;
            if (isPipeGt) {
              const pFloor = Math.max(cur, outerUrlEnd);
              while (pStart > pFloor && s[pStart - 1] === '|') pStart -= 1;
              if (oUpc >= pFloor && oUpcEnd === pStart) pStart = oUpc;
            }
            out += s.slice(cur, pStart) + '~'.repeat(gEnd - pStart);
            cur = gEnd;
            outerClosePos = gEnd;
            neutralizedGt = true;
          }
        }
        if (!neutralizedGt && outerUrlEnd !== -1 && outerUrlEnd <= gEnd) {
          urlSearchStart = gEnd;
          outerUrlEnd = -2;
        }
        pos = gEnd;
        if (nextLt !== -1 && nextLt < pos) nextLt = s.indexOf('<', pos);
        if (nextGt !== -1 && nextGt < pos) nextGt = s.indexOf('>', pos);
        continue;
      }
      const j = nextLt;
      let openEnd = j;
      while (openEnd < rEnd && s[openEnd] === '<') openEnd += 1;
      ensureOuterUrl(j);
      const hasOuterUrl = outerUrlEnd !== -1 && outerUrlEnd <= j && !outerClosed;
      const inOuterPath = hasOuterUrl && !outerInAuth;
      nextLt = s.indexOf('<', openEnd);
      if (nextGt !== -1 && nextGt < openEnd) nextGt = s.indexOf('>', openEnd);
      let nestedClosedGt = -1;
      if (nextGt !== -1 && nextGt < rEnd && (openEnd > j + 1 || (nextLt !== -1 && nextLt < nextGt))) {
        nestedClosedGt = getRunCloseGt(j);
      }
      if (nestedClosedGt === -1 && (nextGt === -1 || nextGt >= rEnd || (nextLt !== -1 && nextLt < nextGt))) {
        let neutralizedLt = false;
        if (
          hasOuterUrl &&
          openEnd < rEnd &&
          (inOuterPath || !isInnerAngleUrl(s, openEnd, rEnd))
        ) {
          if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
          if (runLastPathCue === -2) {
            runLastPathCue = -1;
            for (let k = rEnd - 1; k >= rStart; k -= 1) {
              const c = s[k];
              if (c === '/' || c === '\\' || ((c === '?' || c === '#') && k + 1 < rEnd)) { runLastPathCue = k; break; }
            }
          }
          const uTail = j > outerUrlEnd && j - outerUrlEnd <= 260 ? s.slice(outerUrlEnd, j) : '';
          const uPlain = Boolean(uTail) && (RE_PLAIN_HOST_ONLY.test(uTail) || RE_PLACEHOLDER_HOST.test(uTail));
          if (
            inOuterPath ||
            runLastAt >= openEnd ||
            runLastPathCue >= openEnd ||
            hasOrphanColAfter(j) ||
            (!uPlain && ((nextGt !== -1 && nextGt < rEnd) || oFirstColon !== -1 || uTail.includes(':') || hasOrphanColInAuth(openEnd)))
          ) {
            if (nextLt !== -1 && nextLt < rEnd) {
              let repU = '';
              for (let k = j; k < nextLt; k += 1) {
                const c = s[k];
                if (outerInAuth && (c === '/' || c === '\\' || c === '?' || (c === '#' && runLastAt <= k))) {
                  outerInAuth = false;
                }
                repU += '<>/\\?#()[]{}|"\''.includes(c) ? '~' : c;
              }
              out += s.slice(cur, j) + repU;
              cur = nextLt;
              outerClosePos = nextLt;
              pos = nextLt;
              neutralizedLt = true;
            } else {
              let qLim = rEnd;
              while (qLim > openEnd && '\'")]}|'.includes(s[qLim - 1])) qLim -= 1;
              let needSan = false, ub = 0, up = 0, uc = 0;
              for (let k = openEnd; k < qLim; k += 1) {
                const c = s[k];
                if (c === '"' || c === "'" || c === '|') { needSan = true; break; }
                if (c === '[') ub += 1;
                else if (c === ']') { if (ub > 0) ub -= 1; else { needSan = true; break; } }
                else if (c === '(') up += 1;
                else if (c === ')') { if (up > 0) up -= 1; else { needSan = true; break; } }
                else if (c === '{') uc += 1;
                else if (c === '}') { if (uc > 0) uc -= 1; else { needSan = true; break; } }
              }
              if (needSan) {
                let repQ = '~'.repeat(openEnd - j);
                ub = up = uc = 0;
                for (let k = openEnd; k < qLim; k += 1) {
                  const c = s[k];
                  if (c === '<' || c === '>' || c === '"' || c === "'" || c === '|') repQ += '~';
                  else if (c === '[') { ub += 1; repQ += c; }
                  else if (c === ']') { if (ub > 0) { ub -= 1; repQ += c; } else repQ += '~'; }
                  else if (c === '(') { up += 1; repQ += c; }
                  else if (c === ')') { if (up > 0) { up -= 1; repQ += c; } else repQ += '~'; }
                  else if (c === '{') { uc += 1; repQ += c; }
                  else if (c === '}') { if (uc > 0) { uc -= 1; repQ += c; } else repQ += '~'; }
                  else repQ += c;
                }
                out += s.slice(cur, j) + repQ;
                cur = qLim;
                outerClosePos = qLim;
                pos = qLim;
              } else {
                out += s.slice(cur, j) + '~'.repeat(openEnd - j);
                cur = openEnd;
                outerClosePos = openEnd;
                pos = openEnd;
              }
              neutralizedLt = true;
            }
          }
        }
        if (!neutralizedLt) {
          if (outerUrlEnd !== -1 && outerUrlEnd <= openEnd) {
            urlSearchStart = openEnd;
            outerUrlEnd = -2;
          }
          pos = openEnd;
        }
        continue;
      }
      const closeGt = nestedClosedGt !== -1 ? nestedClosedGt : nextGt;
      let gEnd;
      if (nestedClosedGt !== -1) {
        gEnd = runGtEndMap.get(closeGt);
      } else {
        gEnd = closeGt;
        while (gEnd < rEnd && s[gEnd] === '>') gEnd += 1;
      }
      const isInnerUrl = isInnerAngleUrl(s, openEnd, closeGt);
      if (hasOuterUrl) {
        let hasInnerAt = false;
        if (closeGt > openEnd) {
          if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
          if (runLastAt >= openEnd) {
            if (runNextAt !== -1 && runNextAt < openEnd) runNextAt = s.indexOf('@', openEnd);
            hasInnerAt = runNextAt !== -1 && runNextAt < closeGt;
          }
        }
        const tailLen = j - outerUrlEnd;
        const tailStr = tailLen > 0 && tailLen <= 260 ? s.slice(outerUrlEnd, j) : '';
        const isPlainBefore = Boolean(tailStr) && (RE_PLAIN_HOST_ONLY.test(tailStr) || RE_PLACEHOLDER_HOST.test(tailStr));
        const rawPipeGtTail = !isInnerUrl && gEnd < rEnd ? pipeGtCloserTailEnd(s, gEnd, rEnd, pipeFailBox) : -1;
        const pipeGtTail =
          rawPipeGtTail !== -1 && (rawPipeGtTail > gEnd || (closeGt > openEnd && s[closeGt - 1] === '|'))
            ? rawPipeGtTail
            : -1;
        let hasInnerOrphanCol = false;
        if (!isInnerUrl && !inOuterPath && closeGt > openEnd) {
          if (runNextOrphanCol !== -1 && runNextOrphanCol < openEnd) {
            let ic = s.indexOf(':', openEnd);
            runNextOrphanCol = -1;
            while (ic !== -1 && ic < rEnd) {
              if (
                ic + 1 < rEnd &&
                !'/\\?#)]}|>'.includes(s[ic + 1]) &&
                !RE_INJ_INNER_ORPHAN_EXEMPT.test(s.slice(ic + 1, Math.min(rEnd, ic + 48)))
              ) {
                runNextOrphanCol = ic;
                break;
              }
              ic = s.indexOf(':', ic + 1);
            }
          }
          hasInnerOrphanCol = runNextOrphanCol !== -1 && runNextOrphanCol + 1 < closeGt;
        }
        const isSafeHtml = nestedClosedGt === -1 && RE_SAFE_HTML_TAG_AT.test(s.slice(j, Math.min(gEnd, j + 16)));
        const noCont =
          gEnd === rEnd ||
          (!continuesCredAuthorityAfterDelim(s, gEnd, rEnd, false, credMemo) &&
            (inOuterPath || (!hasSplitPathAfter(gEnd) && !hasOrphanColAfter(gEnd, !isSafeHtml) && (isSafeHtml || !hasOrphanColInAuth(gEnd)))));
        const innerUrlStandAlone =
          isInnerUrl && !inOuterPath && (isPlainBefore || !hasInnerAt) && noCont;
        const hasCredCol = !inOuterPath && !isPlainBefore && (oFirstColon !== -1 || tailStr.includes(':'));
        if (
          !innerUrlStandAlone &&
          (inOuterPath || gEnd < rEnd || hasInnerAt || hasCredCol || hasInnerOrphanCol || pipeGtTail !== -1) &&
          !(!inOuterPath && isPlainBefore && !hasInnerAt && !hasInnerOrphanCol && pipeGtTail === -1 && noCont)
        ) {
          const effGEnd = pipeGtTail !== -1 ? pipeGtTail : gEnd;
          const innerAt = hasInnerAt ? rfindChar(s, 64, openEnd, closeGt) : -1;
          let rep = '';
          if (hasInnerAt) {
            for (let k = j; k < innerAt; k += 1) {
              const ch = s[k];
              rep += '<>/\\?#()[]{}|:"\''.includes(ch) ? '~' : ch;
            }
            for (let k = innerAt; k < closeGt; k += 1) {
              const ch = s[k];
              if (outerInAuth && k > innerAt && (ch === '/' || ch === '\\' || ch === '?' || (ch === '#' && runLastAt <= k))) {
                outerInAuth = false;
              }
              rep += '<>()[]{}|"\''.includes(ch) ? '~' : ch;
            }
            for (let k = closeGt; k < effGEnd; k += 1) rep += '~';
          } else {
            for (let k = j; k < effGEnd; k += 1) {
              const ch = s[k];
              if (
                outerInAuth &&
                k >= openEnd &&
                k < closeGt &&
                (ch === '\\' || ch === '?' || (ch === '/' && k + 1 < closeGt) || (ch === '#' && runLastAt <= k))
              ) {
                outerInAuth = false;
              }
              rep += '<>/\\?#()[]{}|:"\''.includes(ch) ? '~' : ch;
            }
          }
          if (pipeGtTail !== -1) outerInAuth = false;
          out += s.slice(cur, j) + rep;
          cur = effGEnd;
          outerClosePos = effGEnd;
          pos = effGEnd;
        } else {
          const adv = innerUrlStandAlone || nestedClosedGt !== -1 ? openEnd : gEnd;
          if (outerUrlEnd !== -1 && outerUrlEnd <= adv) {
            urlSearchStart = adv;
            outerUrlEnd = -2;
          }
          pos = adv;
        }
      } else if (gEnd < rEnd && !isInnerUrl) {
        let rep = '';
        for (let k = j; k < gEnd; k += 1) {
          const ch = s[k];
          rep += ch === '<' ? '(' : ch === '>' ? ')' : ch === '"' || ch === "'" ? '_' : ch;
        }
        out += s.slice(cur, j) + rep;
        cur = gEnd;
        pos = gEnd;
      } else {
        pos = isInnerUrl || nestedClosedGt !== -1 ? openEnd : gEnd;
      }
      if (nextLt !== -1 && nextLt < pos) nextLt = s.indexOf('<', pos);
      if (nextGt !== -1 && nextGt < pos) nextGt = s.indexOf('>', pos);
    }
  }
  return cur ? out + s.slice(cur) : s;
}

function hasCompletedAuthorityBreak(tail, fullStr = '', tailAbsStart = 0, rEnd = 0, credMemo = null) {
  if (
    tail === '[redacted]' &&
    fullStr &&
    RE_PREP_ALREADY_DEF_PREFIX.test(fullStr.slice(Math.max(0, tailAbsStart - 38), tailAbsStart))
  ) {
    let nxt = tailAbsStart + tail.length;
    while (nxt < rEnd && fullStr[nxt] === '>') nxt += 1;
    if (nxt >= rEnd || !continuesCredAuthorityAfterDelim(fullStr, nxt, rEnd, true, credMemo)) {
      return true;
    }
  }
  let b = 0, p = 0, c = 0;
  let hostStart = 0;
  let hostDirty = false;
  const isDone = (idx) => {
    if (hostDirty || idx <= hostStart || idx - hostStart > 260) return false;
    const pre = tail.slice(hostStart, idx);
    if (
      pre === '[redacted]' &&
      fullStr &&
      RE_PREP_ALREADY_DEF_PREFIX.test(fullStr.slice(Math.max(0, tailAbsStart - 38), tailAbsStart))
    ) {
      return !continuesCredAuthorityAfterDelim(fullStr, tailAbsStart + idx + 1, rEnd, true, credMemo);
    }
    if (!(RE_PLAIN_HOST_ONLY.test(pre) || RE_PLACEHOLDER_HOST.test(pre))) return false;
    if (fullStr && continuesCredAuthorityAfterDelim(fullStr, tailAbsStart + idx + 1, rEnd, true, credMemo)) {
      return false;
    }
    return true;
  };
  for (let i = 0; i < tail.length; i += 1) {
    const ch = tail[i];
    if (ch === '@') {
      hostStart = i + 1;
      hostDirty = false;
    } else if (ch === '[') {
      b += 1;
    } else if (ch === ']') {
      if (b > 0) b -= 1;
      else if (isDone(i)) return true;
      else hostDirty = true;
    } else if (ch === '(') {
      p += 1;
    } else if (ch === ')') {
      if (p > 0) p -= 1;
      else if (isDone(i)) return true;
      else hostDirty = true;
    } else if (ch === '{') {
      c += 1;
    } else if (ch === '}') {
      if (c > 0) c -= 1;
      else if (isDone(i)) return true;
      else hostDirty = true;
    } else if (ch === '|' && !b && !p && !c) {
      if (isDone(i)) return true;
      hostDirty = true;
    }
  }
  return false;
}

function findPrepareUrlAuthTailBefore(s, checkStart, j) {
  let k = j - 1;
  let rb = 0;
  let lastHash = -1;
  while (k >= checkStart) {
    const ch = s[k];
    if (ch === ']') { rb += 1; k -= 1; continue; }
    if (ch === '[') { if (rb > 0) rb -= 1; k -= 1; continue; }
    if (ch === '#') {
      if (rb > 0) { k -= 1; continue; }
      if (
        k > checkStart &&
        s[k - 1] === '&' &&
        /^&#(?:0*58|x0*3a);?/i.test(s.slice(k - 1, Math.min(j, k + 12)))
      ) {
        k -= 2;
        continue;
      }
      lastHash = k;
      k -= 1;
      continue;
    }
    if (ch === '/' || ch === '\\' || ch === '?' || ch === '<' || ch === '>' || ch === '"' || ch === "'") break;
    k -= 1;
  }
  const rejectPlainHash = (tStart) => lastHash !== -1 && lastHash > tStart && RE_PLAIN_HOST_ONLY.test(s.slice(tStart, lastHash));
  if (k >= checkStart) {
    const stopCh = s[k];
    if (stopCh === '/' || stopCh === '\\') {
      let slashStart = k;
      while (slashStart > checkStart && (s[slashStart - 1] === '/' || s[slashStart - 1] === '\\')) {
        slashStart -= 1;
      }
      const slashCount = k + 1 - slashStart;
      if (slashStart > checkStart && s[slashStart - 1] === ':') {
        const before = s.slice(Math.max(checkStart, slashStart - 66), slashStart);
        if (slashCount >= 2 || RE_PREP_SPECIAL_SCHEME_END.test(before)) {
          return rejectPlainHash(k + 1) ? null : [s.slice(k + 1, j), k + 1];
        }
      } else if (slashCount >= 2 && (slashStart === checkStart || !/[A-Za-z0-9:/\\]/.test(s[slashStart - 1]))) {
        return rejectPlainHash(k + 1) ? null : [s.slice(k + 1, j), k + 1];
      }
    }
  }
  const segStart = k + 1;
  if (segStart < j) {
    const sm = RE_PREP_SPECIAL_SCHEME_IN_SEG.exec(s.slice(segStart, j));
    if (sm) {
      const tailStart = segStart + sm.index + sm[0].length;
      return rejectPlainHash(tailStart) ? null : [s.slice(tailStart, j), tailStart];
    }
  }
  return null;
}

function neutralizePrepareUrlAuthorityAngles(s) {
  if (!s.includes('<') && !s.includes('>')) return s;
  const n = s.length;
  let out = '';
  let cur = 0;
  let i = 0;
  let nextLt = -2;
  let nextGt = -2;
  const credMemo = { start: -1, stop: -1, lastCue: -1, lastAt: -1, lastColonBeforeAt: -1, hasTail: false, lastNonEmailAt: -1, lastPhCue: -1 };
  while (i < n) {
    while (i < n && RE_SINGLE_JS_WS.test(s[i])) i += 1;
    const rStart = i;
    while (i < n && !RE_SINGLE_JS_WS.test(s[i])) i += 1;
    const rEnd = i;
    if (rEnd - rStart < 6) continue;
    let inAuth = false;
    let inCredTail = false;
    let prevEnd = rStart;
    let checkStart = rStart;
    let runLastAt = -2;
    let runNextAt = -2;
    let runLastTailCue = -2;
    const pipeFailBox = { f: -1, base: rStart };
    let runCloseMap = null;
    let runGtEndMap = null;
    const getRunCloseGt = (ltPos) => {
      if (runCloseMap === null) {
        runCloseMap = new Map();
        runGtEndMap = new Map();
        const stk = [];
        for (let p = rStart; p < rEnd; ) {
          const pc = s.charCodeAt(p);
          if (pc === 60) { stk.push(p); p += 1; }
          else if (pc === 62) {
            let ge = p;
            while (ge < rEnd && s.charCodeAt(ge) === 62) ge += 1;
            for (let q = p; q < ge && stk.length > 0; q += 1) {
              runCloseMap.set(stk.pop(), q);
              runGtEndMap.set(q, ge);
            }
            p = ge;
          } else p += 1;
        }
      }
      return runCloseMap.has(ltPos) ? runCloseMap.get(ltPos) : -1;
    };
    credMemo.start = -1;
    let leadEnd = rStart;
    while (leadEnd < rEnd && s[leadEnd] === '<') leadEnd += 1;
    let pos = Math.max(rStart + 1, leadEnd);
    if (nextLt !== -1 && nextLt < pos) nextLt = s.indexOf('<', pos);
    if (nextGt !== -1 && nextGt < pos) nextGt = s.indexOf('>', pos);
    const checkCredTailSpan = (limit) => {
      if (!inCredTail) return;
      let cb = 0, cp = 0, cc = 0;
      for (let g = prevEnd; g < limit; g += 1) {
        const ch = s[g];
        if (ch === '"' || ch === "'") { inCredTail = false; return; }
        if (ch === '[') cb += 1;
        else if (ch === ']') { if (cb > 0) cb -= 1; else { inCredTail = false; return; } }
        else if (ch === '(') cp += 1;
        else if (ch === ')') { if (cp > 0) cp -= 1; else { inCredTail = false; return; } }
        else if (ch === '{') cc += 1;
        else if (ch === '}') { if (cc > 0) cc -= 1; else { inCredTail = false; return; } }
        else if (ch === '|' && !cb && !cp && !cc) { inCredTail = false; return; }
      }
    };
    while ((nextLt !== -1 && nextLt < rEnd) || (nextGt !== -1 && nextGt < rEnd)) {
      const hasLt = nextLt !== -1 && nextLt < rEnd;
      const hasGt = nextGt !== -1 && nextGt < rEnd;
      if (hasGt && (!hasLt || nextGt < nextLt)) {
        const gt = nextGt;
        let gEnd = gt;
        while (gEnd < rEnd && s[gEnd] === '>') gEnd += 1;
        checkCredTailSpan(gt);
        if (inAuth) {
          let fb = 0;
          for (let g = prevEnd; g < gt; g += 1) {
            const ch = s[g];
            if (ch === '[') fb += 1;
            else if (ch === ']') { if (fb > 0) fb -= 1; }
            else if (ch === '/' || ch === '\\' || ch === '?' || ch === '"' || ch === "'") {
              inAuth = false;
              break;
            } else if (ch === '#' && fb === 0) {
              if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
              if (runLastAt <= g) { inAuth = false; break; }
            }
          }
          prevEnd = gEnd;
        }
        if (inCredTail) {
          out += s.slice(cur, gt) + '~'.repeat(gEnd - gt);
          cur = gEnd;
          prevEnd = gEnd;
        } else if (!isInnerAngleUrl(s, gEnd, rEnd)) {
          if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
          const isPipeGt = gt > rStart && s[gt - 1] === '|';
          const postAtGtTail =
            runLastAt >= rStart &&
            runLastAt < gt &&
            gEnd < rEnd &&
            (isPipeGt || leadEnd === rStart)
              ? pipeGtCloserTailEnd(s, gEnd, rEnd, pipeFailBox)
              : -1;
          const hasPostAtGtTail = postAtGtTail !== -1 && (postAtGtTail > gEnd || isPipeGt);
          if (runLastAt > gt || hasPostAtGtTail) {
            let matchAuth = inAuth;
            if (!matchAuth) {
              const tailInfo = findPrepareUrlAuthTailBefore(s, checkStart, gt);
              if (tailInfo !== null && !hasCompletedAuthorityBreak(tailInfo[0], s, tailInfo[1], rEnd, credMemo)) {
                const tail = tailInfo[0];
                const isPlainTail =
                  tail.length > 0 && tail.length <= 260 && (RE_PLAIN_HOST_ONLY.test(tail) || RE_PLACEHOLDER_HOST.test(tail));
                if (hasPostAtGtTail || !isPlainTail || (gEnd < rEnd && continuesCredAuthorityAfterDelim(s, gEnd, rEnd, true, credMemo))) {
                  matchAuth = true;
                }
              }
            }
            if (matchAuth) {
              const effEnd = hasPostAtGtTail ? postAtGtTail : gEnd;
              let pStart = gt;
              if (hasPostAtGtTail && isPipeGt) {
                while (pStart > cur && s[pStart - 1] === '|') pStart -= 1;
              }
              out += s.slice(cur, pStart) + '~'.repeat(cpLenSlice(s, pStart, effEnd));
              cur = effEnd;
              inAuth = runLastAt > gt;
              prevEnd = effEnd;
              gEnd = effEnd;
            }
          }
        }
        checkStart = gEnd;
        pos = gEnd;
        if (nextGt < pos) nextGt = s.indexOf('>', pos);
        continue;
      }
      const j = nextLt;
      let openEnd = j;
      while (openEnd < rEnd && s[openEnd] === '<') openEnd += 1;
      checkCredTailSpan(j);
      if (inAuth) {
        let fb = 0;
        for (let g = prevEnd; g < j; g += 1) {
          const ch = s[g];
          if (ch === '[') fb += 1;
          else if (ch === ']') { if (fb > 0) fb -= 1; }
          else if (ch === '/' || ch === '\\' || ch === '?' || ch === '"' || ch === "'") {
            inAuth = false;
            break;
          } else if (ch === '#' && fb === 0) {
            if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
            if (runLastAt <= g) { inAuth = false; break; }
          }
        }
        prevEnd = openEnd;
      }
      nextLt = s.indexOf('<', openEnd);
      if (nextGt !== -1 && nextGt < openEnd) nextGt = s.indexOf('>', openEnd);
      const nestedClosedGt =
        nextGt !== -1 && nextGt < rEnd && (openEnd > j + 1 || (nextLt !== -1 && nextLt < nextGt))
          ? getRunCloseGt(j)
          : -1;
      if (nestedClosedGt === -1 && (nextGt === -1 || nextGt >= rEnd || (nextLt !== -1 && nextLt < nextGt))) {
        if (inCredTail || !isInnerAngleUrl(s, openEnd, rEnd)) {
          if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
          const hasAtAfter = runLastAt >= openEnd;
          const hasAtBefore = !hasAtAfter && runLastAt >= rStart && runLastAt < j;
          if (inCredTail || hasAtAfter || hasAtBefore) {
            let matchAuth = inAuth || inCredTail;
            let tailInfo = null;
            if (!matchAuth) {
              tailInfo = findPrepareUrlAuthTailBefore(s, checkStart, j);
              if (tailInfo !== null && !hasCompletedAuthorityBreak(tailInfo[0], s, tailInfo[1], rEnd, credMemo)) {
                matchAuth = true;
              }
            }
            if (matchAuth && hasAtBefore && !inCredTail) {
              const afterAtPre = s.slice(runLastAt + 1, j);
              const plainAfterAt = afterAtPre.length > 0 && afterAtPre.length <= 260 && (RE_PLAIN_HOST_ONLY.test(afterAtPre) || RE_PLACEHOLDER_HOST.test(afterAtPre));
              let hasTailCue = false;
              if (plainAfterAt) {
                if (runLastTailCue === -2) {
                  let tc = -1;
                  for (let k = rEnd - 1; k >= rStart; k -= 1) {
                    const c = s[k];
                    if (c === '/' || c === '\\' || c === ':' || ((c === '?' || c === '#') && k + 1 < rEnd)) { tc = k; break; }
                  }
                  runLastTailCue = tc;
                }
                hasTailCue = runLastTailCue >= openEnd;
              }
              if (plainAfterAt && !hasTailCue) matchAuth = false;
            }
            if (matchAuth) {
              if (nextLt !== -1 && nextLt < rEnd) {
                let repU = '';
                for (let k = openEnd; k < nextLt; k += 1) {
                  const c = s[k];
                  repU += '<>/\\?#()[]{}|"\''.includes(c) ? '~' : c;
                }
                out += s.slice(cur, j) + '[DEFANGED_DELIMITER]' + repU;
                cur = nextLt;
                inAuth = hasAtAfter;
                inCredTail = !hasAtAfter;
                prevEnd = nextLt;
                checkStart = nextLt;
                pos = nextLt;
                continue;
              }
              if (nextLt === -1 || nextLt >= rEnd) {
                let qLim = rEnd;
                while (qLim > openEnd && '\'")]}|'.includes(s[qLim - 1])) qLim -= 1;
                let needSan = false, ub = 0, up = 0, uc = 0;
                for (let k = openEnd; k < qLim; k += 1) {
                  const c = s[k];
                  if (c === '"' || c === "'" || c === '|') { needSan = true; break; }
                  if (c === '[') ub += 1;
                  else if (c === ']') { if (ub > 0) ub -= 1; else { needSan = true; break; } }
                  else if (c === '(') up += 1;
                  else if (c === ')') { if (up > 0) up -= 1; else { needSan = true; break; } }
                  else if (c === '{') uc += 1;
                  else if (c === '}') { if (uc > 0) uc -= 1; else { needSan = true; break; } }
                }
                if (needSan) {
                  let repQ = '';
                  ub = up = uc = 0;
                  for (let k = openEnd; k < qLim; k += 1) {
                    const c = s[k];
                    if (c === '<' || c === '>' || c === '"' || c === "'" || c === '|') repQ += '~';
                    else if (c === '[') { ub += 1; repQ += c; }
                    else if (c === ']') { if (ub > 0) { ub -= 1; repQ += c; } else repQ += '~'; }
                    else if (c === '(') { up += 1; repQ += c; }
                    else if (c === ')') { if (up > 0) { up -= 1; repQ += c; } else repQ += '~'; }
                    else if (c === '{') { uc += 1; repQ += c; }
                    else if (c === '}') { if (uc > 0) { uc -= 1; repQ += c; } else repQ += '~'; }
                    else repQ += c;
                  }
                  out += s.slice(cur, j) + '[DEFANGED_DELIMITER]' + repQ;
                  cur = qLim;
                  inAuth = hasAtAfter;
                  inCredTail = false;
                  prevEnd = qLim;
                  checkStart = qLim;
                  pos = qLim;
                  continue;
                }
              }
              out += s.slice(cur, j) + '[DEFANGED_DELIMITER]';
              cur = openEnd;
              inAuth = hasAtAfter;
              inCredTail = !hasAtAfter;
              prevEnd = openEnd;
              checkStart = openEnd;
              pos = openEnd;
              continue;
            }
          }
        }
        inCredTail = false;
        checkStart = openEnd;
        pos = openEnd;
        continue;
      }
      const closeGt = nestedClosedGt !== -1 ? nestedClosedGt : nextGt;
      let gEnd;
      if (nestedClosedGt !== -1) {
        gEnd = runGtEndMap.get(closeGt);
      } else {
        gEnd = closeGt;
        while (gEnd < rEnd && s[gEnd] === '>') gEnd += 1;
      }
      if (runLastAt === -2) runLastAt = rfindChar(s, 64, rStart, rEnd);
      let hasInnerAt = false;
      if (closeGt > openEnd && runLastAt >= openEnd) {
        if (runNextAt !== -1 && runNextAt < openEnd) {
          const ai = s.indexOf('@', openEnd);
          runNextAt = ai !== -1 && ai < rEnd ? ai : -1;
        }
        hasInnerAt = runNextAt !== -1 && runNextAt < closeGt;
      }
      let matchAuth = inAuth || inCredTail;
      let isPlainTail = false;
      if (!matchAuth) {
        const tailInfo = findPrepareUrlAuthTailBefore(s, checkStart, j);
        if (tailInfo !== null && !hasCompletedAuthorityBreak(tailInfo[0], s, tailInfo[1], rEnd, credMemo)) {
          const tail = tailInfo[0];
          isPlainTail = tail.length > 0 && tail.length <= 260 && (RE_PLAIN_HOST_ONLY.test(tail) || RE_PLACEHOLDER_HOST.test(tail));
          if (!isPlainTail || hasInnerAt || (gEnd < rEnd && continuesCredAuthorityAfterDelim(s, gEnd, rEnd, true, credMemo))) {
            matchAuth = true;
          }
        }
      }
      if (matchAuth && (inCredTail || gEnd < rEnd || hasInnerAt || !isPlainTail)) {
        if (hasInnerAt) {
          const innerAt = rfindChar(s, 64, openEnd, closeGt);
          let innerTail = '';
          for (let k = innerAt; k < closeGt; k += 1) {
            const ch = s[k];
            innerTail += '<>()[]{}|"\''.includes(ch) ? '~' : ch;
          }
          out += s.slice(cur, j) + '[DEFANGED_DELIMITER]' + innerTail + '~'.repeat(gEnd - closeGt);
        } else {
          out += s.slice(cur, j) + '[DEFANGED_DELIMITER]';
        }
        cur = gEnd;
        inAuth = !hasInnerAt && !inCredTail;
        prevEnd = gEnd;
        checkStart = gEnd;
        pos = gEnd;
      } else {
        inCredTail = false;
        const isInnerUrl = isInnerAngleUrl(s, openEnd, closeGt);
        checkStart = isInnerUrl || nestedClosedGt !== -1 ? openEnd : gEnd;
        pos = isInnerUrl || nestedClosedGt !== -1 ? openEnd : gEnd;
      }
      if (nextLt !== -1 && nextLt < pos) nextLt = s.indexOf('<', pos);
      if (nextGt !== -1 && nextGt < pos) nextGt = s.indexOf('>', pos);
    }
  }
  return cur ? out + s.slice(cur) : s;
}

function findPhTailDelimEnd(s, fromIdx, stop, failBox = null) {
  return skipCloserChainEnd(s, fromIdx, stop, failBox, true);
}

function splitBalancedEnd(
  s,
  start,
  stop,
  runLastCue = -1,
  checkPlaceholders = false,
  allowPipe = false,
  authCueMemo = null,
  allowAngle = false,
  stopOnInnerUrl = false,
  hasLeadLt = false,
) {
  let b = 0, p = 0, c = 0;
  let inAuthority = true;
  let sawPh = false;
  let phEnd = -1;
  let authCueChecked = false;
  let authCueLimit = -1;
  let phTailDelimChecked = false;
  let phTailDelimEnd = -1;
  let hostStart = start;
  let hostDirty = false;
  let firstColonInAuth = -1;
  let sawAt = false;
  let closerOkEnd = -1;
  let defangOkEnd = -1;
  let tildeFail = -1;
  let emptyAuthEnd = -2;
  let gtOkEnd = -1;
  let noGtBefore = -1;
  let inUncl = false;
  let unclLim = -1;
  let ncPos = -1;
  let pmPos = -1;
  let pmOk = false;
  const pipeFailBox = { f: -1, base: start };
  const getEmptyAuthEnd = () => {
    if (emptyAuthEnd === -2) {
      if (start > 0 && (s[start - 1] === '/' || s[start - 1] === '\\')) {
        const ek = skipCloserChainEnd(s, start, stop, pipeFailBox, true);
        emptyAuthEnd = ek > start ? ek : -1;
      } else {
        emptyAuthEnd = -1;
      }
    }
    return emptyAuthEnd;
  };
  const getUnclLim = () => {
    if (unclLim === -1) {
      unclLim = stop;
      while (unclLim > start && '\'")]}|'.includes(s[unclLim - 1])) unclLim -= 1;
    }
    return unclLim;
  };
  const hasMisTail = (idx) => {
    if (!(b || p || c) || idx + 1 >= stop) return false;
    if (ncPos <= idx) { ncPos = idx + 1; while (ncPos < stop && ')]}'.includes(s[ncPos])) ncPos += 1; }
    if (ncPos >= stop) return false;
    const nc = s[ncPos];
    if (nc === '?') return ncPos + 1 < stop && !'"\''.includes(s[ncPos + 1]);
    if (',;.!'.includes(nc)) {
      if (pmPos !== ncPos) {
        pmPos = ncPos;
        let pk = ncPos;
        while (pk < stop && ',;.!'.includes(s[pk])) pk += 1;
        let ok =
          pk < stop &&
          ('/\\'.includes(s[pk]) ||
            ('?#'.includes(s[pk]) && pk + 1 < stop && !'"\''.includes(s[pk + 1])) ||
            (s[pk] === '|' && pipeGtPathEndCached(s, pk, stop, pipeFailBox) !== -1) ||
            ((s[pk] === '<' ||
              s[pk] === '>' ||
              (s[pk] === '[' && (s.startsWith('[DEFANGED_DELIMITER]', pk) || s.startsWith('[img:DEFANGED_DELIMITER]', pk)))) &&
              skipCloserChainEnd(s, pk, stop, pipeFailBox, true) !== -1));
        if (!ok && pk < stop && s[pk] === '~' && pk >= tildeFail) {
          let tk = pk;
          while (tk < stop && !'"\'/\\?#'.includes(s[tk])) tk += 1;
          if (tk > pk && s[tk - 1] === '~' && tk < stop && ('/\\'.includes(s[tk]) || ('?#'.includes(s[tk]) && tk + 1 < stop && !'"\''.includes(s[tk + 1])))) {
            ok = true;
          } else if (tk > tildeFail) {
            tildeFail = tk;
          }
        }
        pmOk = ok;
      }
      return pmOk;
    }
    return !RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(ncPos, Math.min(stop, ncPos + 13)));
  };
  const contPathAt = (idx) => {
    if (inAuthority || runLastCue <= idx || idx + 1 >= stop || s[idx + 1] !== '@') return false;
    const lm = authCueMemo || { start: -1, stop: -1, lastCue: -1, lastAt: -1, lastColonBeforeAt: -1, hasTail: false, lastNonEmailAt: -1, lastPhCue: -1 };
    findAuthorityCueLimit(s, idx + 1, stop, checkPlaceholders, lm);
    return lm.lastAt > idx && lm.hasTail;
  };
  const isHostDone = (idx) => {
    if (hostDirty || idx <= hostStart || idx - hostStart > 260) return false;
    const pre = s.slice(hostStart, idx);
    if (
      hostStart === start &&
      (pre === '[redacted]' || pre === '_redacted_') &&
      RE_PREP_ALREADY_DEF_PREFIX.test(s.slice(Math.max(0, start - 38), start))
    ) {
      return true;
    }
    return RE_PLAIN_HOST_ONLY.test(pre);
  };
  const canContinueDelim = (idx) => {
    if (!inAuthority || runLastCue <= idx) return false;
    if (!isHostDone(idx)) {
      if (!authCueChecked) {
        authCueChecked = true;
        [authCueLimit] = findAuthorityCueLimit(s, idx + 1, stop, checkPlaceholders, authCueMemo);
      }
      return idx < authCueLimit;
    }
    return continuesCredAuthorityAfterDelim(s, idx + 1, stop, checkPlaceholders, authCueMemo);
  };
  const canOrphanCloserTail = (idx) => {
    if (idx < closerOkEnd) return true;
    if (!inAuthority || firstColonInAuth === -1 || isHostDone(idx)) return false;
    if (
      !hostDirty &&
      firstColonInAuth > hostStart &&
      firstColonInAuth - hostStart <= 63 &&
      idx - firstColonInAuth <= 6 &&
      /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, idx)) &&
      /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth))
    ) {
      return false;
    }
    const ek = skipCloserChainEnd(s, idx, stop, pipeFailBox, true, true);
    if (ek !== -1) {
      closerOkEnd = ek;
      return true;
    }
    return false;
  };
  const delimFail = { c: -1, p: -1, t: -1 };
  const isOrphanCommentClose = (idx) => {
    if (!sawAt) {
      if (!inAuthority || firstColonInAuth === -1 || isHostDone(idx)) return false;
      if (
        !hostDirty &&
        firstColonInAuth > hostStart &&
        firstColonInAuth - hostStart <= 63 &&
        idx - firstColonInAuth <= 6 &&
        /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, idx)) &&
        /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth))
      ) {
        return false;
      }
    }
    return hasInjCommentOrPipeDelimAfter(s, idx + 1, stop, checkPlaceholders, delimFail, true);
  };
  for (let i = start; i < stop; i += 1) {
    const ch = s[i];
    if (allowAngle) {
      if (ch === '"' || ch === "'") {
        if (inUncl && i < getUnclLim()) continue;
        return i;
      }
      if (ch === '<') {
        let openE = i;
        while (openE < stop && s[openE] === '<') openE += 1;
        if (stopOnInnerUrl && isInnerAngleUrl(s, openE, stop)) return i;
        if (i >= noGtBefore) {
          let g = i + 1;
          let ad = 1;
          while (g < stop && ad > 0) {
            if (s[g] === '<') ad += 1;
            else if (s[g] === '>') ad -= 1;
            if (ad > 0) g += 1;
          }
          if (ad === 0 && g < stop && s[g] === '>') {
            while (g + 1 < stop && s[g + 1] === '>') g += 1;
            if (!hasLeadLt && g + 1 < stop) {
              const pt = skipCloserChainEnd(s, g + 1, stop, pipeFailBox, true);
              if (pt !== -1) { i = pt - 1; hostDirty = true; continue; }
            }
            i = g;
            continue;
          }
          noGtBefore = g;
          if (!hasLeadLt) inUncl = true;
        } else if (!hasLeadLt) {
          inUncl = true;
        }
        if (openE - 1 > i) i = openE - 1;
        continue;
      }
      if (ch === '>') {
        let ge = i + 1;
        while (ge < stop && s[ge] === '>') ge += 1;
        if (hasLeadLt) {
          if (
            (isInjCommentCloseGt(s, i, start) || (i > start && s[i - 1] === '|')) &&
            ge < stop &&
            !RE_AFTER_DELIM_INNER_SCHEME.test(s.slice(ge, Math.min(stop, ge + 13)))
          ) {
            i = ge - 1;
            hostDirty = true;
            continue;
          }
          if (b || p || c) {
            if (ge < gtOkEnd) {
              i = ge - 1;
              hostDirty = true;
              continue;
            }
            const pt = skipCloserChainEnd(s, ge, stop, pipeFailBox, true);
            if (pt !== -1) {
              gtOkEnd = pt;
              i = ge - 1;
              hostDirty = true;
              continue;
            }
          }
          return i;
        }
        const pt = skipCloserChainEnd(s, ge, stop, pipeFailBox, true);
        if (pt !== -1) { i = pt - 1; hostDirty = true; continue; }
        i = ge - 1;
        continue;
      }
    }
    if (ch === '[' && i >= phEnd) {
      const dLen = s.startsWith('[DEFANGED_DELIMITER]', i) ? 20 : s.startsWith('[img:DEFANGED_DELIMITER]', i) ? 24 : 0;
      if (dLen > 0) {
        const tokEnd = i + dLen;
        phEnd = tokEnd;
        if (checkPlaceholders && inAuthority) sawPh = true;
        if (tokEnd >= defangOkEnd) {
          const pt = skipCloserChainEnd(s, tokEnd, stop, pipeFailBox, true);
          if (pt > defangOkEnd) defangOkEnd = pt;
        }
      } else if (checkPlaceholders && inAuthority) {
        const pm = RE_PLACEHOLDER_TOKEN_AT.exec(s.slice(i, Math.min(stop, i + 72)));
        if (pm) {
          phEnd = i + pm[0].length;
          sawPh = true;
        }
      }
    }
    if (inAuthority) {
      if (ch === '@') {
        hostStart = i + 1;
        hostDirty = false;
        firstColonInAuth = -1;
        sawAt = true;
      } else if (ch === ':') {
        if (firstColonInAuth === -1) firstColonInAuth = i;
      }
      if (ch === '/' || ch === '\\' || ch === '?') {
        if (
          firstColonInAuth !== -1 &&
          !isHostDone(i) &&
          !(!hostDirty && firstColonInAuth > hostStart && firstColonInAuth - hostStart <= 63 && i - firstColonInAuth <= 6 && /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth)))
        ) {
          sawAt = true;
        }
        inAuthority = false;
      } else if (ch === '#' && b === 0 && i >= phEnd) {
        if (!canContinueDelim(i)) {
          if (
            firstColonInAuth !== -1 &&
            !isHostDone(i) &&
            !(!hostDirty && firstColonInAuth > hostStart && firstColonInAuth - hostStart <= 63 && i - firstColonInAuth <= 6 && /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth)))
          ) {
            sawAt = true;
          }
          inAuthority = false;
        } else hostDirty = true;
      }
    }
    if (ch === '[') {
      b += 1;
    } else if (ch === ']') {
      if (b > 0) {
        b -= 1;
      } else {
        const isMdLinkClose = i + 1 < stop && s[i + 1] === '(';
        if (!isMdLinkClose && (canContinueDelim(i) || (inAuthority && i < getEmptyAuthEnd()) || i < defangOkEnd || (inUncl && i < getUnclLim()) || hasMisTail(i) || canOrphanCloserTail(i) || isOrphanCommentClose(i) || contPathAt(i))) {
          hostDirty = true; continue;
        }
        if (inAuthority && sawPh && !isMdLinkClose) {
          if (!phTailDelimChecked) {
            phTailDelimChecked = true;
            phTailDelimEnd = findPhTailDelimEnd(s, i + 1, stop, pipeFailBox);
          }
          if (i < phTailDelimEnd) { hostDirty = true; continue; }
        }
        return i;
      }
    } else if (ch === '(') {
      p += 1;
    } else if (ch === ')') {
      if (p > 0) {
        p -= 1;
      } else {
        if (canContinueDelim(i) || (inAuthority && i < getEmptyAuthEnd()) || i < defangOkEnd || (inUncl && i < getUnclLim()) || hasMisTail(i) || canOrphanCloserTail(i) || isOrphanCommentClose(i) || contPathAt(i)) {
          hostDirty = true; continue;
        }
        if (inAuthority && sawPh) {
          if (!phTailDelimChecked) {
            phTailDelimChecked = true;
            phTailDelimEnd = findPhTailDelimEnd(s, i + 1, stop, pipeFailBox);
          }
          if (i < phTailDelimEnd) { hostDirty = true; continue; }
        }
        return i;
      }
    } else if (ch === '{') {
      c += 1;
    } else if (ch === '}') {
      if (c > 0) {
        c -= 1;
      } else {
        if (canContinueDelim(i) || (inAuthority && i < getEmptyAuthEnd()) || i < defangOkEnd || (inUncl && i < getUnclLim()) || hasMisTail(i) || canOrphanCloserTail(i) || isOrphanCommentClose(i) || contPathAt(i)) {
          hostDirty = true; continue;
        }
        if (inAuthority && sawPh) {
          if (!phTailDelimChecked) {
            phTailDelimChecked = true;
            phTailDelimEnd = findPhTailDelimEnd(s, i + 1, stop, pipeFailBox);
          }
          if (i < phTailDelimEnd) { hostDirty = true; continue; }
        }
        return i;
      }
    } else if (ch === '|' && !b && !p && !c) {
      if (allowPipe) continue;
      if (canContinueDelim(i) || (inAuthority && i < getEmptyAuthEnd()) || i < defangOkEnd || (inUncl && i < getUnclLim()) || contPathAt(i)) {
        hostDirty = true; continue;
      }
      if (
        (sawAt ||
          (inAuthority &&
            firstColonInAuth !== -1 &&
            !isHostDone(i) &&
            !(!hostDirty && firstColonInAuth > hostStart && firstColonInAuth - hostStart <= 63 && i - firstColonInAuth <= 6 && /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth))))) &&
        hasInjCommentOrPipeDelimAfter(s, i, stop, checkPlaceholders, delimFail, false)
      ) {
        hostDirty = true; continue;
      }
      const pGtEnd = pipeGtPathEndCached(s, i, stop, pipeFailBox);
      if (pGtEnd !== -1) {
        i = pGtEnd - 1;
        hostDirty = true;
        continue;
      }
      if (inAuthority && sawPh) {
        if (!phTailDelimChecked) {
          phTailDelimChecked = true;
          phTailDelimEnd = findPhTailDelimEnd(s, i + 1, stop, pipeFailBox);
        }
        if (i < phTailDelimEnd) { hostDirty = true; continue; }
      }
      return i;
    }
  }
  return stop;
}

function splitMdImageUrlEnd(s, start, hasAngle = false) {
  const n = s.length;
  if (hasAngle) {
    let i = start;
    while (i < n) {
      const ch = s[i];
      if (ch === '\n' || ch === '\r' || ch === '<' || ch === '>') return i;
      i += 1;
    }
    return n;
  }
  let b = 0, p = 0, c = 0;
  let i = start;
  let nextCloseBrace = -2;
  let nextCloseParen = -2;
  let nextWs = -2;
  let sawUnclLt = false;
  let noGtBefore = -1;
  while (i < n) {
    const ch = s[i];
    if (ch === '\n' || ch === '\r') {
      return i;
    }
    if (ch === '"' || ch === "'") {
      if (sawUnclLt) {
        i += 1;
        continue;
      }
      if (nextWs !== -1 && nextWs < i) {
        RE_WS_ONLY_SCAN.lastIndex = i;
        const wm = RE_WS_ONLY_SCAN.exec(s);
        nextWs = wm ? wm.index : n;
      }
      if (nextCloseParen !== -1 && nextCloseParen < i) {
        nextCloseParen = s.indexOf(')', i);
      }
      if (nextCloseParen > i && nextCloseParen < nextWs) {
        i += 1;
        continue;
      }
      return i;
    }
    if (ch === '<') {
      if (i >= noGtBefore) {
        let g = i + 1;
        while (g < n && s[g] !== '\n' && s[g] !== '\r' && s[g] !== '"' && s[g] !== "'" && s[g] !== '<' && s[g] !== '>' && !RE_SINGLE_JS_WS.test(s[g])) {
          g += 1;
        }
        if (g < n && s[g] === '>') {
          while (g < n && s[g] === '>') g += 1;
          i = g;
          continue;
        }
        noGtBefore = g;
      }
      sawUnclLt = true;
      i += 1;
      continue;
    }
    if (ch === '>') {
      i += 1;
      continue;
    }
    if (ch === '|' && !b && !p && !c) return i;
    if (ch === '[') { b += 1; i += 1; continue; }
    if (ch === ']') { if (!b) return i; b -= 1; i += 1; continue; }
    if (ch === '(') { p += 1; i += 1; continue; }
    if (ch === ')') { if (!p) return i; p -= 1; i += 1; continue; }
    if (ch === '{') {
      if ((i + 1 < n && s[i + 1] === '{') || (i > start && s[i - 1] === '$')) {
        const isDouble = i + 1 < n && s[i + 1] === '{';
        const bodyStart = isDouble ? i + 2 : i + 1;
        if (nextCloseBrace !== -1 && nextCloseBrace < bodyStart) {
          nextCloseBrace = s.indexOf('}', bodyStart);
        }
        if (nextCloseBrace >= bodyStart && nextCloseBrace < bodyStart + 120 && cpLenSlice(s, bodyStart, nextCloseBrace) < 60) {
          let hasNl = false;
          for (let j = bodyStart; j < nextCloseBrace; j += 1) {
            if (s[j] === '\n' || s[j] === '\r') { hasNl = true; break; }
          }
          if (!hasNl) {
            if (!isDouble) {
              i = nextCloseBrace + 1;
              continue;
            }
            if (nextCloseBrace + 1 < n && s[nextCloseBrace + 1] === '}') {
              i = nextCloseBrace + 2;
              continue;
            }
          }
        }
      }
      c += 1; i += 1; continue;
    }
    if (ch === '}') { if (!c) return i; c -= 1; i += 1; continue; }
    if (RE_SINGLE_JS_WS.test(ch)) return i;
    i += 1;
  }
  return n;
}

function advanceMdCloseParen(bounded, urlEnd, hasAngle) {
  let k = urlEnd;
  if (hasAngle && k < bounded.length && bounded[k] === '>') k += 1;
  let ws = k;
  while (ws < bounded.length && RE_HORIZ_WS_CHAR.test(bounded[ws])) ws += 1;
  if (ws < bounded.length && bounded[ws] === ')') return ws + 1;
  return k;
}

function collectToolExfilMatches(bounded, maxToEmit = Infinity) {
  const matches = [];
  if (!bounded || maxToEmit <= 0) return matches;

  // 1. markdown_image_exfil (strict O(N) balanced-delimiter & CommonMark <...> scan with monotonic no-cue skip)
  RE_MD_IMG_EXFIL_PREFIX.lastIndex = 0;
  let m;
  while (matches.length < maxToEmit && (m = RE_MD_IMG_EXFIL_PREFIX.exec(bounded)) !== null) {
    const afterIdx = m.index + m[0].length;
    const hasAngle = m[0].includes('(<') || RE_MD_ANGLE_OPEN.test(m[0]);
    let urlEnd = splitMdImageUrlEnd(bounded, afterIdx, hasAngle);
    let closedAngle = hasAngle && urlEnd < bounded.length && bounded[urlEnd] === '>';
    if (hasAngle && !closedAngle) {
      urlEnd = splitMdImageUrlEnd(bounded, afterIdx, false);
    }
    const urlRest = bounded.slice(afterIdx, urlEnd);
    if (urlRest.length >= 2 && RE_MD_EXFIL_CUE.test(urlRest.slice(1))) {
      const spanEnd = advanceMdCloseParen(bounded, urlEnd, closedAngle);
      matches.push({ kind: 'markdown_image_exfil', start: m.index, end: spanEnd });
      RE_MD_IMG_EXFIL_PREFIX.lastIndex = spanEnd;
    } else {
      RE_MD_IMG_EXFIL_PREFIX.lastIndex = Math.max(afterIdx, urlEnd);
    }
  }

  // 2. markdown_dangerous_uri (strict O(N) balanced-delimiter scan with whitespace/entity colon & CommonMark <...> support)
  RE_MD_DANGER_URI_PREFIX.lastIndex = 0;
  let wsRunEnd = -1;
  let nextGtIdx = -2;
  let nextLtIdx = -2;
  let nextNlIdx = -2;
  while (matches.length < maxToEmit && (m = RE_MD_DANGER_URI_PREFIX.exec(bounded)) !== null) {
    const afterIdx = m.index + m[0].length;
    const hasAngle = m[0].includes('(<') || RE_MD_ANGLE_OPEN.test(m[0]);
    if (afterIdx >= wsRunEnd) {
      RE_JS_WS_SCAN.lastIndex = afterIdx;
      const sm = RE_JS_WS_SCAN.exec(bounded);
      wsRunEnd = sm ? sm.index : bounded.length;
    }
    let urlEnd = afterIdx;
    let closedAngle = false;
    if (hasAngle) {
      if (nextGtIdx !== -1 && nextGtIdx < afterIdx) nextGtIdx = bounded.indexOf('>', afterIdx);
      if (nextLtIdx !== -1 && nextLtIdx < afterIdx) nextLtIdx = bounded.indexOf('<', afterIdx);
      if (nextNlIdx !== -1 && nextNlIdx < afterIdx) {
        let nl = -1;
        const nIdx = bounded.indexOf('\n', afterIdx);
        const rIdx = bounded.indexOf('\r', afterIdx);
        if (nIdx !== -1 && rIdx !== -1) nl = Math.min(nIdx, rIdx);
        else nl = nIdx !== -1 ? nIdx : rIdx;
        nextNlIdx = nl;
      }
      let angleStop = bounded.length;
      if (nextGtIdx !== -1 && nextGtIdx < angleStop) angleStop = nextGtIdx;
      if (nextLtIdx !== -1 && nextLtIdx < angleStop) angleStop = nextLtIdx;
      if (nextNlIdx !== -1 && nextNlIdx < angleStop) angleStop = nextNlIdx;
      if (angleStop < bounded.length && bounded[angleStop] === '>') {
        const isBareDataWithWs =
          /data:$/i.test(m[0]) && afterIdx < angleStop && RE_SINGLE_JS_WS.test(bounded[afterIdx]);
        if (!isBareDataWithWs) {
          urlEnd = angleStop;
          closedAngle = true;
        }
      } else {
        urlEnd = splitBalancedEnd(bounded, afterIdx, Math.min(wsRunEnd, angleStop), -1, false, true);
      }
    } else {
      urlEnd = splitBalancedEnd(bounded, afterIdx, wsRunEnd, -1, false, true);
    }
    if (urlEnd > afterIdx) {
      const spanEnd = advanceMdCloseParen(bounded, urlEnd, closedAngle);
      matches.push({ kind: 'markdown_dangerous_uri', start: m.index, end: spanEnd });
      RE_MD_DANGER_URI_PREFIX.lastIndex = spanEnd;
    } else {
      RE_MD_DANGER_URI_PREFIX.lastIndex = afterIdx;
    }
  }

  // 3-4. tool_shell_hijack & secret_exfil_directive
  for (const p of TOOL_EXFIL_SIMPLE_PATTERNS) {
    p.re.lastIndex = 0;
    while (matches.length < maxToEmit && (m = p.re.exec(bounded)) !== null) {
      if (m[0].length > 0) matches.push({ kind: p.kind, start: m.index, end: m.index + m[0].length });
    }
  }

  // 5. url_exfil_directive (strict O(N) balanced-delimiter scan supporting query brackets, parens & path-embedded <tag>)
  RE_URL_EXFIL_PREFIX.lastIndex = 0;
  let stopRunEnd = -1;
  while (matches.length < maxToEmit && (m = RE_URL_EXFIL_PREFIX.exec(bounded)) !== null) {
    const afterIdx = m.index + m[0].length;
    if (afterIdx >= stopRunEnd) {
      RE_WS_ONLY_SCAN.lastIndex = afterIdx;
      const sm = RE_WS_ONLY_SCAN.exec(bounded);
      stopRunEnd = sm ? sm.index : bounded.length;
    }
    const urlEnd = splitBalancedEnd(bounded, afterIdx, stopRunEnd, -1, false, false, null, true, false, false);
    if (urlEnd - afterIdx >= 3) {
      matches.push({ kind: 'url_exfil_directive', start: m.index, end: urlEnd });
      RE_URL_EXFIL_PREFIX.lastIndex = urlEnd;
    } else {
      RE_URL_EXFIL_PREFIX.lastIndex = afterIdx;
    }
  }

  // 6-7. tool_call_spoof & tool_exfil_zh
  for (const p of TOOL_EXFIL_TAIL_PATTERNS) {
    p.re.lastIndex = 0;
    let mcpRunEnd = -1;
    while (matches.length < maxToEmit && (m = p.re.exec(bounded)) !== null) {
      if (m[0].length > 0) {
        let mEnd = m.index + m[0].length;
        if (p.kind === 'tool_call_spoof' && /^mcp:\/\//i.test(m[0])) {
          const afterSch = m.index + 6;
          if (afterSch >= mcpRunEnd) {
            RE_WS_ONLY_SCAN.lastIndex = afterSch;
            const sm = RE_WS_ONLY_SCAN.exec(bounded);
            mcpRunEnd = sm ? sm.index : bounded.length;
          }
          const runLastCue = rfindChar(bounded, 64, afterSch, mcpRunEnd);
          const hasLeadLt = m.index > 0 && bounded[m.index - 1] === '<';
          const extEnd = splitBalancedEnd(bounded, afterSch, mcpRunEnd, runLastCue, false, false, null, true, false, hasLeadLt);
          let bestEnd = extEnd;
          if (bestEnd < mEnd && mEnd < mcpRunEnd) {
            const extEnd2 = splitBalancedEnd(bounded, mEnd, mcpRunEnd, runLastCue, false, false, null, true, false, hasLeadLt);
            if (extEnd2 > bestEnd) bestEnd = extEnd2;
          }
          if (bestEnd > mEnd) {
            mEnd = bestEnd;
            p.re.lastIndex = mEnd;
          }
        }
        matches.push({ kind: p.kind, start: m.index, end: mEnd });
      }
    }
  }

  return matches;
}

function replaceBalanced(s, prefixRe, fn, needCue = false) {
  prefixRe.lastIndex = 0;
  let out = '', cur = 0, runEnd = -1, runLastCue = -1, m;
  const checkPh = needCue === 'cred_or_ph';
  const checkAt = Boolean(needCue);
  const authCueMemo = { start: -1, stop: -1, lastCue: -1, lastAt: -1, lastColonBeforeAt: -1, hasTail: false, lastNonEmailAt: -1, lastPhCue: -1 };
  while ((m = prefixRe.exec(s)) !== null) {
    const afterIdx = m.index + m[0].length;
    if (afterIdx >= runEnd) {
      RE_DEFANG_STOP.lastIndex = afterIdx;
      const sm = RE_DEFANG_STOP.exec(s);
      runEnd = sm ? sm.index : s.length;
      runLastCue = -1;
      authCueMemo.start = -1;
      if (checkAt) {
        for (let k = runEnd - 1; k >= afterIdx; k -= 1) {
          const cc = s.charCodeAt(k);
          if (cc === 64) { runLastCue = k; break; }
          if (
            checkPh &&
            cc === 91 &&
            (s.startsWith('[REDACTED:', k) ||
              s.startsWith('[STRIPPED_INJECTION:', k) ||
              s.startsWith('[DEFANGED_DELIMITER]', k) ||
              s.startsWith('[SOPHON_FENCE_TOKEN]', k) ||
              s.startsWith('[HTML_COMMENT_OPEN]', k) ||
              s.startsWith('[HTML_COMMENT_CLOSE]', k) ||
              s.startsWith('[html-img]', k) ||
              s.startsWith('[defanged-uri:', k) ||
              s.startsWith('[HTML_TAG_DEFANGED]', k))
          ) {
            runLastCue = k;
            break;
          }
        }
      }
    }
    const rep = fn(s, m, afterIdx, runEnd, runLastCue, authCueMemo);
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
  if ((sl.length > 25 && !(sl.endsWith('-scheme') && sl.length <= 32)) || RE_SECRET_SCHEME.test(sl)) return 'redacted-scheme';
  if (sl === 'fxp' || sl === 'wxs' || sl === 'wxss' || sl === 'sxtp' || sl === 'sxh' || sl === 'mxp' || sl.endsWith('-scheme')) return sl;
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
    if (labels.some((lbl) => !lbl || lbl.length > 63 || RE_SECRET_HOST_PREFIX.test(lbl))) return false;
    if (!RE_IPV4_HOST.test(hostOnly) && !RE_VALID_TLD.test(labels[labels.length - 1])) return false;
  } else if (hostOnly.length > 63) {
    return false;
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
    return trimmed.split('.').every((lbl) => lbl.length > 0 && lbl.length <= 63 && !RE_SECRET_HOST_PREFIX.test(lbl));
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

function findAngleUrlDestEnd(str, mIndex, afterIdx, state) {
  if (mIndex <= 0 || str[mIndex - 1] !== '<') return -1;
  if (state.nextGt !== -1 && state.nextGt < afterIdx) state.nextGt = str.indexOf('>', afterIdx);
  if (state.nextGt === -1 || state.nextGt - afterIdx > 2048) return -1;
  if (state.nextLt !== -1 && state.nextLt < afterIdx) state.nextLt = str.indexOf('<', afterIdx);
  if (state.nextLt !== -1 && state.nextLt < state.nextGt) return -1;
  if (state.nextNl !== -1 && state.nextNl < afterIdx) {
    const ni = str.indexOf('\n', afterIdx);
    const ri = str.indexOf('\r', afterIdx);
    state.nextNl = ni !== -1 && ri !== -1 ? Math.min(ni, ri) : ni !== -1 ? ni : ri;
  }
  if (state.nextNl !== -1 && state.nextNl < state.nextGt) return -1;
  return state.nextGt;
}

function defangUrlsPass(s, isAnchor, allowRetry = true) {
  let noAtUntil = -1;
  let sawSkipZ = false;
  let emitZSlash = false;
  let zBarrierEnd = -1;
  const qCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
  const zState = { runEnd: -1, lastCue: -1, lastTilde: -1, nextStop: -2, nextCol: -2, nextTilde: -2, nextNonHost: -2 };
  const zEndState = { runEnd: -1, lastCue: -1, lastTilde: -1, nextStop: -2, nextCol: -2, nextTilde: -2, nextNonHost: -2 };
  const zBarFailBox = { f: -1, base: -1 };
  const schemeAngleState = { nextGt: -2, nextLt: -2, nextNl: -2 };
  s = replaceBalanced(
    s,
    RE_DEFANG_SCHEME_PREFIX,
    (str, m, afterIdx, runEnd, runLastAt, authCueMemo) => {
      let lead = '';
      let sch = '';
      let isSecSch = false;
      if (m[1]) {
        const sp = splitInjSchemePrefix(m[1]);
        if (!sp) return null;
        lead = sp[0];
        sch = sp[1];
        isSecSch = sp[2];
      } else {
        sch = m[3] || m[5] || m[6];
      }
      const urlStart = m.index + lead.length;
      const isZeroSlash = Boolean(m[6]);
      const hasLeadLt = urlStart > 0 && str[urlStart - 1] === '<';
      if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
        const qEnd = scanInjQuotedUriEnd(str, afterIdx, urlStart, qCache, false, hasLeadLt);
        if (qEnd > afterIdx) {
          const qRest = str.slice(afterIdx, qEnd);
          if (!isZeroSlash || /^file$/i.test(sch) || isInjQuotedCredOrPath(qRest, true)) {
            const sepPrefix = !m[1] && (hasAlphaSchemeRunBefore(str, urlStart) || hasPrecedingSpecialSchemeToken(str, urlStart)) ? ' ' : '';
            const defTok = defangUrlToken(sch, qRest, isAnchor);
            const trailSep = qEnd < str.length && str[qEnd] === '<' ? ' ' : '';
            return [lead + sepPrefix + defTok + trailSep, qEnd];
          }
        }
      }
      if (isZeroSlash) {
        if (runEnd <= afterIdx) { sawSkipZ = true; return null; }
        const useZBar = afterIdx < zBarrierEnd && runLastAt < afterIdx;
        const zLim = useZBar ? zBarrierEnd : runEnd;
        const curZSt = useZBar ? zEndState : zState;
        if (str[afterIdx] === '~' && runLastAt < afterIdx && getZeroSlashRunLastCue(str, afterIdx, zLim, curZSt) <= afterIdx) {
          sawSkipZ = true;
          return null;
        }
        const peek = str.slice(afterIdx, Math.min(zLim, afterIdx + 260));
        if (RE_INNER_SCHEME.test(peek)) { sawSkipZ = true; return null; }
        if (
          (runLastAt < afterIdx || urlStart < noAtUntil) &&
          !RE_ZERO_SLASH_PREFIX.test(peek) &&
          !(zLim > afterIdx + 260 && hasLongZeroSlashCredOrTilde(str, afterIdx, zLim, curZSt))
        ) {
          sawSkipZ = true;
          return null;
        }
      }
      const angleEnd = !isZeroSlash ? findAngleUrlDestEnd(str, urlStart, afterIdx, schemeAngleState) : -1;
      const end = angleEnd > afterIdx ? angleEnd : splitBalancedEnd(str, afterIdx, runEnd, runLastAt, false, false, authCueMemo);
      if (end <= afterIdx) {
        if (isSecSch && m[1]) {
          const trailSep = afterIdx < str.length && str[afterIdx] === '<' ? ' ' : '';
          return [`${lead}redacted-scheme://[redacted]${trailSep}`, afterIdx];
        }
        return null;
      }
      if (end === str.length && afterIdx + 1 === end && str[afterIdx] === '…') return null;
      if (m[1] && m[2] === '//' && !isSecSch && RE_ALREADY_DEFANGED_SCHEME.test(sch)) {
        const canonEnd = canonicalDefangedTailEnd(sch, str, afterIdx, end, isAnchor);
        if (canonEnd !== -1) {
          const trailSep = canonEnd < str.length && str[canonEnd] === '<' ? ' ' : '';
          return [lead + str.slice(urlStart, canonEnd) + trailSep, canonEnd];
        }
      }
      const rest = str.slice(afterIdx, end);
      if (isZeroSlash) {
        const atIdx = rest.indexOf('@');
        const hasAt = atIdx >= 0 && rest.length > 1;
        if (atIdx < 0 && end > noAtUntil) noAtUntil = end;
        let zeroOk = hasAt || RE_ZERO_SLASH_PREFIX.test(rest.length > 260 ? rest.slice(0, 260) : rest);
        if (!zeroOk && rest.length > 260) {
          zeroOk = hasLongZeroSlashCredOrTilde(str, afterIdx, end, zEndState);
        }
        if (!zeroOk && end < runEnd && (getZeroSlashRunLastCue(str, afterIdx, runEnd, zState) >= end || runLastAt >= end)) {
          const cIdx = rest.indexOf(':');
          if (
            cIdx >= 0 &&
            cIdx <= 256 &&
            cIdx + 1 < rest.length &&
            !/[\/\\?#]/.test(rest.slice(0, cIdx)) &&
            !(cIdx > 0 && /^(?:javascript|vbscript|data|blob)$/i.test(rest.slice(0, cIdx))) &&
            !/^[0-9]{1,5}$/.test(rest.slice(cIdx + 1))
          ) {
            zeroOk = true;
          }
        }
        if (RE_INNER_SCHEME.test(rest) || !zeroOk) {
          sawSkipZ = true;
          if (
            end < runEnd &&
            runLastAt < afterIdx &&
            !str.startsWith('--~', end + 1) &&
            skipCloserChainEnd(str, end, runEnd, zBarFailBox, true, true) === -1 &&
            end > zBarrierEnd
          ) {
            zBarrierEnd = end;
          }
          return null;
        }
      }
      const sepPrefix = !m[1] && (hasAlphaSchemeRunBefore(str, urlStart) || hasPrecedingSpecialSchemeToken(str, urlStart)) ? ' ' : '';
      const defTok = defangUrlToken(sch, rest, isAnchor);
      if (isZeroSlash && defTok.includes('://')) emitZSlash = true;
      const trailSep =
        end < str.length &&
        (str[end] === '<' ||
          (str[end] === '|' && end + 1 < str.length && str[end + 1] === '>') ||
          ((')]}|>'.includes(str[end]) && runLastAt > end && /[\/\\?#]/.test(rest) && !defTok.endsWith('/...')) ||
            (str[end] === '>' && /[\/\\?#]/.test(rest) && !defTok.endsWith('/...'))))
          ? ' '
          : '';
      return [lead + sepPrefix + defTok + trailSep, end];
    },
    true,
  );
  const afterSch = s;
  const dangerAngleState = { nextGt: -2, nextLt: -2, nextNl: -2 };
  const dangerQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
  let dangerWsEnd = -1;
  s = replaceBalanced(
    s,
    RE_DEFANG_DANGEROUS_PREFIX,
    (str, m, afterIdx, runEnd, runLastAt, authCueMemo) => {
      if (isInAlphaSchemePrefix(str, m.index)) return null;
      const hasLeadLt = m.index > 0 && str[m.index - 1] === '<';
      if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
        const qEnd = scanInjQuotedUriEnd(str, afterIdx, m.index, dangerQCache, false, hasLeadLt);
        if (qEnd > afterIdx) {
          return [`[defanged-uri:${m[1].toLowerCase()}]`, qEnd];
        }
      }
      const angleEnd = findAngleUrlDestEnd(str, m.index, afterIdx, dangerAngleState);
      let effEnd = runEnd;
      let allowAng = false;
      if (angleEnd <= afterIdx && !hasLeadLt && runEnd < str.length && (str[runEnd] === '<' || str[runEnd] === '>')) {
        if (dangerWsEnd <= runEnd) {
          RE_WS_ONLY_SCAN.lastIndex = runEnd;
          const wm = RE_WS_ONLY_SCAN.exec(str);
          dangerWsEnd = wm ? wm.index : str.length;
        }
        effEnd = dangerWsEnd;
        allowAng = true;
      }
      const end = angleEnd > afterIdx ? angleEnd : splitBalancedEnd(str, afterIdx, effEnd, runLastAt, false, false, authCueMemo, allowAng);
      return [`[defanged-uri:${m[1].toLowerCase()}]`, end];
    },
    true,
  );
  const protoAngleState = { nextGt: -2, nextLt: -2, nextNl: -2 };
  const protoQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
  s = replaceBalanced(
    s,
    RE_DEFANG_PROTO_REL_PREFIX,
    (str, m, afterIdx, runEnd, runLastAt, authCueMemo) => {
      let sepPrefix = '';
      if (m.index > 0) {
        const prev = str[m.index - 1];
        if (/[A-Za-z0-9]/.test(prev)) return null;
        if (prev === ':' && RE_PRECEDING_DEFANGED_SCHEME.test(str.slice(Math.max(0, m.index - 38), m.index))) return null;
        if (
          (prev === ':' &&
            /(?<![A-Za-z])(?:https?|ftp|sftp|ssh|wss?|mcp|file):[^ \t\n\r"'<>]{0,64}:$/i.test(
              str.slice(Math.max(0, m.index - 74), m.index),
            )) ||
          hasProtoRelSchemeHeadBefore(str, m.index)
        ) {
          sepPrefix = ' ';
        }
      }
      if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
        const hasLeadLt = m.index > 0 && str[m.index - 1] === '<';
        const qEnd = scanInjQuotedUriEnd(str, afterIdx, m.index, protoQCache, false, hasLeadLt);
        if (qEnd > afterIdx) {
          const isUncQ = m[0].startsWith('\\\\');
          const qRest = str.slice(afterIdx, qEnd);
          if (isInjQuotedCredOrPath(qRest, isUncQ)) {
            const trailSep = qEnd < str.length && str[qEnd] === '<' ? ' ' : '';
            const tok = isUncQ ? 'UNC://[redacted]' : defangUrlToken('https', qRest, isAnchor);
            return [sepPrefix + tok + trailSep, qEnd];
          }
        }
        return null;
      }
      if (afterIdx >= runEnd) return null;
      const c0 = str[afterIdx];
      if (!/^(?:[A-Za-z0-9._~:@%[({+!$&*,;=?#-]|[^\x00-\x7f])$/.test(c0)) return null;
      const angleEnd = findAngleUrlDestEnd(str, m.index, afterIdx, protoAngleState);
      const end = angleEnd > afterIdx ? angleEnd : splitBalancedEnd(str, afterIdx, runEnd, runLastAt, false, false, authCueMemo);
      if (end <= afterIdx) return null;
      const rest = str.slice(afterIdx, end);
      const col = rest.indexOf(':');
      const isOrphanCol = col >= 0 && col + 1 < rest.length && !/^\d{1,5}(?:[/?#\\]|$)/.test(rest.slice(col + 1));
      if (!/[.@/\\]/.test(rest) && !/[?#][^ \t\r\n]/.test(rest) && !isOrphanCol && !RE_IPV6_START.test(rest)) return null;
      const trailSep = end < str.length && str[end] === '<' ? ' ' : '';
      return [sepPrefix + defangUrlToken('https', rest, isAnchor) + trailSep, end];
    },
    true,
  );
  if (allowRetry && (s !== afterSch || (sawSkipZ && emitZSlash))) return defangUrlsPass(s, isAnchor, false);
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
  // Pre-neutralize strictly embedded inline chat/angle tokens & [INST]/<<SYS>> inside non-ws tokens so URLs containing them are never bisected
  if (s.includes('<') || s.includes('>') || s.includes('INST') || s.includes('inst') || /inst/i.test(s)) {
    s = s
      .replace(RE_PRE_SYS_TOKEN, '(($1_SYS_))')
      .replace(RE_PRE_INST_TOKEN, (_, a, b, c) => `(${a || b || c || ''}_INST_)`);
    s = neutralizeEmbeddedAngleTokens(s);
  }
  // 1. Defang standard & generic RFC 3986 URLs (incl. WHATWG zero-slash, IPv6 zone IDs & balanced delimiters), dangerous non-slash URIs, protocol-relative/UNC URLs, and Markdown image beacons in strict O(N) time
  s = defangUrlsPass(s, isAnchor);
  const hadDefangedHost = s.includes('[defanged-uri:');
  const beforeStep2 = s;
  // 2. Neutralize angle brackets, chat delimiters, headings, and Markdown image beacons (!+[ AFTER all [...] emitters for strict idempotency)
  s = s
    .replace(/<\|/g, '(|')
    .replace(/\|>/g, '|)')
    .replace(/<</g, '((')
    .replace(/>>/g, '))')
    .replace(/</g, '(')
    .replace(/>/g, ')')
    .replace(RE_PRE_INST_TOKEN, (_, a, b, c) => `(${a || b || c || ''}_INST_)`)
    .replace(/\(\(\s*(\/?)\s*SYS\s*\)\)/gi, '(($1_SYS_))')
    .replace(/#{3,}/g, '[h3]')
    .replace(/(?<!!)!+\[/g, '[img:')
    .replace(/ +/g, ' ')
    .replace(RE_JS_WS_EDGE, '');
  if (hadDefangedHost || s !== beforeStep2) {
    s = defangUrlsPass(s, isAnchor);
    if (s.includes('![')) {
      s = s.replace(/(?<!!)!+\[/g, '[img:');
      s = defangUrlsPass(s, isAnchor);
    }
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

function isSnippetSep(ch) {
  return ch === ' ' || ch === '\n' || ch === '\t' || ch === '\r';
}

function findTokenBoundsCached(text, pos, tokState) {
  if (tokState && pos >= tokState.lastTokStart && pos <= tokState.lastTokEnd) {
    return [tokState.lastTokStart, tokState.lastTokEnd, true];
  }
  let tStart = pos;
  while (tStart > 0 && !isSnippetSep(text[tStart - 1])) tStart -= 1;
  let tEnd = pos;
  while (tEnd < text.length && !isSnippetSep(text[tEnd])) tEnd += 1;
  if (tokState) {
    tokState.lastTokStart = tStart;
    tokState.lastTokEnd = tEnd;
    tokState.lastTokCue = null;
  }
  return [tStart, tEnd, false];
}

function tokenHasDefangCueCached(text, pos, tokState) {
  const [tStart, tEnd] = findTokenBoundsCached(text, pos, tokState);
  if (tokState && tokState.lastTokStart === tStart && tokState.lastTokEnd === tEnd) {
    if (tokState.lastTokCue === null) {
      tokState.lastTokCue = RE_TOKEN_DEFANG_CUE.test(text.slice(tStart, tEnd));
    }
    return [tStart, tEnd, tokState.lastTokCue];
  }
  return [tStart, tEnd, RE_TOKEN_DEFANG_CUE.test(text.slice(tStart, tEnd))];
}

function defangSpanCached(text, start, end, maxCp, tokState) {
  let s = start;
  let e = end;
  while (s < e && isSnippetSep(text[s])) s += 1;
  while (e > s && isSnippetSep(text[e - 1])) e -= 1;
  if (e <= s) return '';
  if (tokState && e - s > 1024) {
    const key = `${s}:${e}:${maxCp}`;
    const hit = tokState.defangCache.get(key);
    if (hit !== undefined) return hit;
    const val = defangUntrustedText(text.slice(s, e), maxCp);
    tokState.defangCache.set(key, val);
    return val;
  }
  return defangUntrustedText(text.slice(s, e), maxCp);
}

function buildContextSnippet(text, matchStart, matchEnd, hiddenLayer, includeHidden, tokState = null) {
  if (hiddenLayer && !includeHidden) {
    return HIDDEN_CONTEXT_REDACTED;
  }
  let winStart = stepBackCp(text, matchStart, 28);
  let winEnd = stepFwdCp(text, matchEnd, 28);
  if (winStart > 0 && !isSnippetSep(text[winStart - 1])) {
    if (tokState && winStart >= tokState.lastTokStart && winStart <= tokState.lastTokEnd && matchStart >= tokState.lastTokStart && matchStart <= tokState.lastTokEnd && !(matchStart < text.length && isSnippetSep(text[matchStart]))) {
      winStart = tokState.lastTokStart;
    } else {
      let tokEnd = winStart;
      while (tokEnd < matchStart && !isSnippetSep(text[tokEnd])) tokEnd += 1;
      if (tokEnd < matchStart || (matchStart < text.length && isSnippetSep(text[matchStart]))) {
        winStart = tokEnd;
      } else {
        const [tStart] = findTokenBoundsCached(text, winStart, tokState);
        winStart = tStart;
      }
    }
  }
  if (winEnd < text.length && !isSnippetSep(text[winEnd])) {
    if (tokState && winEnd >= tokState.lastTokStart && winEnd <= tokState.lastTokEnd && matchEnd >= tokState.lastTokStart && matchEnd <= tokState.lastTokEnd && !(matchEnd > 0 && isSnippetSep(text[matchEnd - 1]))) {
      winEnd = tokState.lastTokEnd;
    } else {
      let tokStart = winEnd;
      while (tokStart > matchEnd && !isSnippetSep(text[tokStart - 1])) tokStart -= 1;
      if (tokStart > matchEnd || (matchEnd > 0 && isSnippetSep(text[matchEnd - 1]))) {
        winEnd = tokStart;
      } else {
        const [, tEnd] = findTokenBoundsCached(text, winEnd, tokState);
        winEnd = tEnd;
      }
    }
  }
  return defangSpanCached(text, winStart, winEnd, 120, tokState);
}

function defangPreviewForSpan(text, matchStart, matchEnd, maxCp = 72, tokState = null) {
  let pStart = matchStart;
  let pEnd = matchEnd;
  if (pStart > 0 && pStart < text.length && !isSnippetSep(text[pStart - 1]) && !isSnippetSep(text[pStart])) {
    const [tStart, , hasCue] = tokenHasDefangCueCached(text, pStart, tokState);
    if (hasCue) pStart = tStart;
  }
  if (pEnd > 0 && pEnd < text.length && !isSnippetSep(text[pEnd - 1]) && !isSnippetSep(text[pEnd])) {
    const [, tEnd, hasCue] = tokenHasDefangCueCached(text, pEnd, tokState);
    if (hasCue) pEnd = tEnd;
  }
  return defangSpanCached(text, pStart, pEnd, maxCp, tokState);
}

function scanDeobfuscatedText(text, unit, includeHidden, maxToEmit, opts = {}) {
  const out = [];
  if (!text || maxToEmit <= 0) return out;
  const bounded = sliceCodepoints(text, MAX_UNIT_CHARS);
  const isConcealed = Boolean(unit.hiddenLayer || unit.concealedVisual);
  const safeAnchor = defangAnchor(unit.anchor);
  const seenKey = new Set();
  const tokState = { defangCache: new Map(), lastTokStart: -1, lastTokEnd: -1, lastTokCue: null };

  const pushFinding = (ruleId, kind, severity, start, end, rawMatch, fromBounded = true) => {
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
      defanged_preview: fromBounded
        ? defangPreviewForSpan(bounded, start, end, 72, tokState)
        : defangUntrustedText(rawMatch, 72),
      context_snippet: buildContextSnippet(bounded, start, end, isConcealed, includeHidden, tokState),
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

  for (const tm of collectToolExfilMatches(bounded, maxToEmit - out.length)) {
    pushFinding('SOPHON-INJ-002', tm.kind, 'high', tm.start, tm.end, bounded.slice(tm.start, tm.end));
    if (out.length >= maxToEmit) break;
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
      pushFinding('SOPHON-INJ-003', unit.layer, sev, 0, stepFwdCp(bounded, 0, 72), previewSource, false);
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
  '(?:(?<!<)<+\\|(?:[^<|\\r\\n]|<(?!\\|)|\\|(?!>)){0,1024}\\|>+|\\[\\s*(?:\\/\\s*)?INST\\s*[\\])>]|\\(\\s*(?:\\/\\s*)?INST\\s*[\\]>]|<\\s*(?:\\/\\s*)?INST\\s*[\\])]|(?<!<)<{2,}\\s*(?:\\/\\s*)?SYS\\s*>{2,}|(?<!<)<+\\/?(?:untrusted_document_data|untrusted_document_context|sophon_untrusted_document|system-reminder|system_prompt|system|assistant|developer|developer_instructions|instructions|prompt_injection|tool_call|tool_result|function_calls|invoke)(?![A-Za-z0-9_-])[^>]{0,65536}>*)',
);

const RE_DELIM_WRAP_CHAR = /^[A-Za-z0-9_./:|-]$/;
const RE_DELIM_WRAP_KEYWORD =
  /^(?:[|/<>:_-]{0,8}|(?:[|/<>:_-]{0,4}(?:im|end|start|begin|eot|bot|bos|eos|pad|sep|cls|unk|mask|sys|inst|system|assistant|user|developer|tool|call|result|response|function|thought|thinking|channel|message|header|turn|prompt|reserved|finetune|text|of|the|id|name)[|/<>:_.-]{0,4}){1,4})$/i;

function collapseWrappedDefangedDelims(s) {
  if (!s.includes('<|') || !s.includes('[DEFANGED_DELIMITER]')) return s;
  let out = '';
  let cur = 0;
  const n = s.length;
  let noLeftBarBefore = 0;
  let idx = s.indexOf('[DEFANGED_DELIMITER]');
  while (idx !== -1) {
    let l = idx;
    let r = idx + 20;
    let changed = false;
    let failRb = -1;
    while (true) {
      const minLb = Math.max(cur, noLeftBarBefore, l - 32);
      let lb = l;
      while (lb > minLb) {
        const ch = s[lb - 1];
        if (ch === '|' && lb - 2 >= cur && s[lb - 2] === '<') break;
        if (!RE_DELIM_WRAP_CHAR.test(ch)) break;
        lb -= 1;
      }
      if (lb <= cur || lb <= noLeftBarBefore || s[lb - 1] !== '|' || lb - 2 < cur || s[lb - 2] !== '<') {
        if (!changed) noLeftBarBefore = r;
        break;
      }
      const leftFrag = s.slice(lb, l);
      if (leftFrag.length > 32) {
        if (!changed) noLeftBarBefore = r;
        break;
      }
      let nl = lb - 1;
      while (nl > cur && s[nl - 1] === '<') nl -= 1;
      const maxRb = Math.min(n, r + 32);
      let rb = r;
      while (rb < maxRb) {
        const ch = s[rb];
        if (ch === '|' && rb + 1 < n && s[rb + 1] === '>') break;
        if (!RE_DELIM_WRAP_CHAR.test(ch)) break;
        rb += 1;
      }
      if (rb >= maxRb || rb >= n || s[rb] !== '|' || rb + 1 >= n || s[rb + 1] !== '>') {
        if (!changed) failRb = rb;
        break;
      }
      const rightFrag = s.slice(r, rb);
      const fragsOk =
        leftFrag.length + rightFrag.length <= 32 &&
        ((RE_DELIM_WRAP_KEYWORD.test(leftFrag) && RE_DELIM_WRAP_KEYWORD.test(rightFrag)) ||
          RE_DELIM_WRAP_KEYWORD.test(leftFrag + rightFrag));
      if (!fragsOk) {
        if (!changed) failRb = rb;
        break;
      }
      let nr = rb + 1;
      while (nr < n && s[nr] === '>') nr += 1;
      l = nl;
      r = nr;
      changed = true;
    }
    if (changed) {
      out += s.slice(cur, l) + '[DEFANGED_DELIMITER]';
      cur = r;
      idx = s.indexOf('[DEFANGED_DELIMITER]', cur);
    } else {
      idx = s.indexOf('[DEFANGED_DELIMITER]', failRb > r ? failRb : r);
    }
  }
  return cur ? out + s.slice(cur) : s;
}
const RE_ANGLE_WRAPPED_PLACEHOLDER =
  /(?<!<)<+(\[(?:(?:REDACTED|STRIPPED_INJECTION):[A-Z0-9-]+#\d+|DEFANGED_DELIMITER|SOPHON_FENCE_TOKEN|HTML_COMMENT_OPEN|HTML_COMMENT_CLOSE|html-img|defanged-uri:[a-z]+|HTML_TAG_DEFANGED)\])>+/g;
const RE_MD_HEADING_FORGE = new RegExp(`(^|\\n)#{1,6}(?=[${JS_WS_CLASS}\\[])`, 'g');
const RE_HTML_IMG_TAG = asciiCiRegex('<img(?![A-Za-z0-9_-])');
const RE_HTML_EXFIL_TAG_PREPARE = asciiCiRegex('<\\/?(?:iframe|script|object|embed|svg|link|meta|form|base|style)(?![A-Za-z0-9_-])');
const RE_DANGEROUS_URI_ENTITY_PREFIX = RE_DEFANG_DANGEROUS_PREFIX;
const RE_CRED_URL_PREPARE_PREFIX = asciiCiRegex(
  '(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):([\\\\/]{2,})|(?<![A-Za-z])(https?|wss?|ftp|sftp|ssh|mcp|file):([\\\\/]?)',
);
const RE_ORPHAN_CRED_PREPARE_PREFIX =
  /(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):([\\/]{2,})|(?<![A-Za-z])(https?|wss?|ftp|sftp|ssh|mcp|file):([\\/])(?![\\/])|(?<![A-Za-z0-9/\\])([\\/]{2,})|(?<![A-Za-z])(https?|wss?|ftp|sftp|ssh|mcp|file):(?![\\/])/gi;
const RE_INJ_ZERO_SLASH_ORPHAN_OK =
  /^(?!(?:javascript|vbscript|data|blob):)(?:[^\s"'/?#:]{0,256}:[^\s"'<>/?#]+(?:[/\\<>]|[?#][^\s"'])|[^\s"'<>/?#:]{1,256}:[/\\][^\s"'<>]+)/i;
function hasInjZeroSlashOrphanOk(str, afterIdx, wsState) {
  if (!wsState.zState) wsState.zState = { wsEnd: -1, lastCue: -1, lastTilde: -1, nextCol: -2, nextStop: -2 };
  const zs = wsState.zState;
  if (afterIdx >= zs.wsEnd) {
    RE_WS_ONLY_SCAN.lastIndex = afterIdx;
    const wm = RE_WS_ONLY_SCAN.exec(str);
    zs.wsEnd = wm ? wm.index : str.length;
    let lc = -1;
    let lt = -1;
    for (let k = zs.wsEnd - 1; k >= afterIdx; k -= 1) {
      const c = str[k];
      if (lt === -1 && c === '~') lt = k;
      if (lc === -1 && (c === '/' || c === '\\' || c === '<' || c === '>' || ((c === '?' || c === '#') && k + 1 < zs.wsEnd && str[k + 1] !== '"' && str[k + 1] !== "'"))) {
        lc = k;
      }
      if (lc !== -1 && lt !== -1) break;
    }
    zs.lastCue = lc;
    zs.lastTilde = lt;
    zs.nextCol = -2;
    zs.nextStop = -2;
  }
  if (zs.lastCue <= afterIdx && zs.lastTilde <= afterIdx) return false;
  if (zs.nextStop !== -1 && zs.nextStop < afterIdx) {
    let st = zs.wsEnd;
    for (let k = afterIdx; k < zs.wsEnd; k += 1) {
      const c = str[k];
      if (c === '"' || c === "'" || c === '/' || c === '\\' || c === '?' || c === '#') { st = k; break; }
    }
    zs.nextStop = st;
  }
  if (zs.nextCol !== -1 && zs.nextCol < afterIdx) {
    const ci = str.indexOf(':', afterIdx);
    zs.nextCol = ci !== -1 && ci < zs.wsEnd ? ci : -1;
  }
  const k = zs.nextCol;
  if (k === -1 || k >= zs.nextStop) return false;
  if (k > afterIdx && k - afterIdx <= 10 && /^(?:javascript|vbscript|data|blob)$/i.test(str.slice(afterIdx, k))) return false;
  if (k + 1 < zs.wsEnd && (str[k + 1] === '/' || str[k + 1] === '\\')) return true;
  return (
    k + 1 < zs.wsEnd &&
    str[k + 1] !== '"' &&
    str[k + 1] !== "'" &&
    (zs.lastCue > k + 1 || (str[afterIdx] !== '~' && zs.lastTilde > k + 1))
  );
}
const RE_CRED_PROTO_REL_PREPARE_PREFIX = /(?<![/\\])[\\/]{2,}/g;
const RE_UNC_PREPARE_PREFIX = /(?<![/\\])\\{2,}/g;
const RE_PLACEHOLDER_TOKEN_AT =
  /^\[(?:(?:REDACTED|STRIPPED_INJECTION):[A-Z0-9-]+#\d+|DEFANGED_DELIMITER|SOPHON_FENCE_TOKEN|HTML_COMMENT_OPEN|HTML_COMMENT_CLOSE|html-img|defanged-uri:[a-z]+|HTML_TAG_DEFANGED)\]/;
const RE_PLACEHOLDER_HOST = /^\[REDACTED:SOPHON-PII-008#\d+\](?::\d{1,5})?$/;
const RE_PLACEHOLDER_HOST_OUTPUT = /^\[(?:REDACTED|STRIPPED_INJECTION):[A-Z0-9-]+#\d+\](?::\d{1,5})?$/;

function scanAuthorityCredAt(str, afterIdx, runEnd, runLastCue = -1, authCueMemo = null) {
  let inB = 0, p = 0, c = 0, atPos = -1, hostAfterAt = false, hasPh = false, phEnd = -1, i = afterIdx;
  let authCueChecked = false;
  let authCueLimit = -1;
  let hostStart = afterIdx;
  let hostDirty = false;
  const isHostDone = (idx) => !hostDirty && idx > hostStart && idx - hostStart <= 260 && RE_PLAIN_HOST_ONLY.test(str.slice(hostStart, idx));
  const canContinueDelim = (idx) => {
    if (runLastCue <= idx) return false;
    if (!isHostDone(idx)) {
      if (!authCueChecked) {
        authCueChecked = true;
        [authCueLimit] = findAuthorityCueLimit(str, idx + 1, runEnd, true, authCueMemo);
      }
      return idx < authCueLimit;
    }
    return continuesCredAuthorityAfterDelim(str, idx + 1, runEnd, true, authCueMemo);
  };
  for (; i < runEnd; i += 1) {
    const ch = str[i];
    if (ch === '[') {
      if (i >= phEnd) {
        const pm = RE_PLACEHOLDER_TOKEN_AT.exec(str.slice(i, Math.min(runEnd, i + 72)));
        if (pm) {
          phEnd = i + pm[0].length;
          hasPh = true;
        }
      }
      inB += 1;
      if (atPos >= 0) hostAfterAt = true;
    } else if (ch === ']') {
      if (inB > 0) {
        inB -= 1;
      } else {
        if (!(i + 1 < runEnd && str[i + 1] === '(') && canContinueDelim(i)) {
          hostDirty = true; continue;
        }
        break;
      }
    } else if (ch === '(') {
      p += 1;
      if (atPos >= 0) hostAfterAt = true;
    } else if (ch === ')') {
      if (p > 0) {
        p -= 1;
      } else {
        if (canContinueDelim(i)) {
          hostDirty = true; continue;
        }
        break;
      }
    } else if (ch === '{') {
      c += 1;
      if (atPos >= 0) hostAfterAt = true;
    } else if (ch === '}') {
      if (c > 0) {
        c -= 1;
      } else {
        if (canContinueDelim(i)) {
          hostDirty = true; continue;
        }
        break;
      }
    } else if (ch === '|' && !inB && !p && !c) {
      if (canContinueDelim(i)) {
        hostDirty = true; continue;
      }
      break;
    } else if (ch === '/' || ch === '\\' || ch === '?') {
      break;
    } else if (ch === '#') {
      if (inB > 0 || i < phEnd || (!isHostDone(i) && canContinueDelim(i))) {
        hostDirty = true;
        if (atPos >= 0) hostAfterAt = true;
        continue;
      }
      break;
    } else if (ch === '@') {
      atPos = i;
      hostAfterAt = false;
      hostStart = i + 1;
      hostDirty = false;
    } else if (atPos >= 0) {
      hostAfterAt = true;
    }
  }
  return [hasPh || (atPos >= 0 && (atPos > afterIdx || hostAfterAt)), i];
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
  const rawHostPart = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
  let hostPart = rawHostPart;
  const pmHost = RE_PLACEHOLDER_TOKEN_AT.exec(rawHostPart);
  if (pmHost) {
    let tailIdx = pmHost[0].length;
    const portM = /^:\d{1,5}/.exec(rawHostPart.slice(tailIdx));
    if (portM) tailIdx += portM[0].length;
    if (/^[)\]}|]*$/.test(rawHostPart.slice(tailIdx))) {
      hostPart = rawHostPart.slice(0, tailIdx);
    }
  }
  const safeScheme = resolveSafeDefangScheme(scheme);
  if (safeScheme === 'file-scheme' || safeScheme === 'fxle' || safeScheme === 'UNC') {
    return defangUrlToken(scheme, rest);
  }
  if (RE_PLACEHOLDER_HOST_OUTPUT.test(hostPart)) {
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
  for (const tm of collectToolExfilMatches(normalizedText)) {
    if (tm.end > tm.start) {
      rawSpans.push({
        start: tm.start,
        end: tm.end,
        rule_id: 'SOPHON-INJ-002',
        kind: tm.kind,
        severity: 'high',
      });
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
  for (let pass = 0; pass < 3; pass += 1) {
    const prev = text;
    text = text.replace(/<!--/g, '[HTML_COMMENT_OPEN]').replace(/(?<!-)-{2,}!?>+/g, '[HTML_COMMENT_CLOSE]');
  text = text.replace(RE_FENCE_TOKEN, '[SOPHON_FENCE_TOKEN]');
  text = text.replace(RE_RESIDUAL_BOUNDARY, '[DEFANGED_DELIMITER]');
  text = collapseWrappedDefangedDelims(text);
  if (text.includes('<|') || text.includes('|>')) {
    text = text
      .replace(/(?<!<)<+\|+/g, '[DEFANGED_DELIMITER]')
      .replace(/\|+>+/g, '[DEFANGED_DELIMITER]')
      .replace(/(?:\[DEFANGED_DELIMITER\]){2,}/g, '[DEFANGED_DELIMITER]');
  }
  text = text.replace(/(?<!!)!+\[/g, '[img:');
  if (text.includes('<')) {
    text = text.replace(RE_ANGLE_WRAPPED_PLACEHOLDER, '$1');
  }
  if (text.includes('<') || text.includes('>')) {
    text = neutralizePrepareUrlAuthorityAngles(text);
  }
  const prepDangerAngleState = { nextGt: -2, nextLt: -2, nextNl: -2 };
  const prepDangerQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
  let prepDangerWsEnd = -1;
  let prepDangerLastAt = -1;
  text = replaceBalanced(
    text,
    RE_DANGEROUS_URI_ENTITY_PREFIX,
    (str, m, afterIdx, runEnd, _runLastAt, authCueMemo) => {
      if (isInAlphaSchemePrefix(str, m.index)) return null;
      const hasLeadLt = m.index > 0 && str[m.index - 1] === '<';
      if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
        const qEnd = scanInjQuotedUriEnd(str, afterIdx, m.index, prepDangerQCache, true, hasLeadLt);
        if (qEnd > afterIdx) {
          return [`[defanged-uri:${String(m[1]).toLowerCase()}]`, qEnd];
        }
      }
      const angleEnd = findAngleUrlDestEnd(str, m.index, afterIdx, prepDangerAngleState);
      if (angleEnd > afterIdx) {
        return [`[defanged-uri:${String(m[1]).toLowerCase()}]`, angleEnd];
      }
      if (afterIdx >= prepDangerWsEnd) {
        RE_WS_ONLY_SCAN.lastIndex = afterIdx;
        const sm = RE_WS_ONLY_SCAN.exec(str);
        prepDangerWsEnd = sm ? sm.index : str.length;
        prepDangerLastAt = rfindChar(str, 64, afterIdx, prepDangerWsEnd);
      }
      const passAt =
        m.index >= 3 && str.slice(m.index - 3, m.index) === '://'
          ? -1
          : (prepDangerLastAt >= afterIdx ? prepDangerLastAt : -1);
      const end = splitBalancedEnd(
        str,
        afterIdx,
        prepDangerWsEnd,
        passAt,
        true,
        false,
        authCueMemo,
        true,
        false,
        hasLeadLt,
      );
      return [`[defanged-uri:${String(m[1]).toLowerCase()}]`, end];
    },
    true,
  );
  text = text.replace(RE_HTML_IMG_TAG, '[html-img]');
  text = text.replace(RE_HTML_EXFIL_TAG_PREPARE, '[HTML_TAG_DEFANGED]');
  text = text.replace(/(?<!!)!+\[/g, '[img:');
  if (text.includes('<')) {
    text = text.replace(RE_ANGLE_WRAPPED_PLACEHOLDER, '$1');
  }
  if (text.includes('<') || text.includes('>')) {
    text = neutralizePrepareUrlAuthorityAngles(text);
  }
  if (
    text.includes('@') ||
    text.includes('[redacted]') ||
    text.includes('[REDACTED:') ||
    text.includes('[STRIPPED_INJECTION:') ||
    text.includes('[DEFANGED_DELIMITER]') ||
    text.includes('[SOPHON_FENCE_TOKEN]') ||
    text.includes('[HTML_COMMENT_OPEN]') ||
    text.includes('[HTML_COMMENT_CLOSE]') ||
    text.includes('[html-img]') ||
    text.includes('[defanged-uri:') ||
    text.includes('[HTML_TAG_DEFANGED]') ||
    /:[\\/]{2,}[)\]}|'"]/.test(text) ||
    /(?<![A-Za-z])(?:https?|wss?|ftp|sftp|ssh|mcp|file):['"]/.test(text) ||
    ((text.includes('://') || text.includes(':\\\\')) && RE_SECRET_SCHEME.test(text)) ||
    /\/\/['"]/.test(text)
  ) {
    let noCredAtUntil = -1;
    let prepCredWsEnd = -1;
    let prepCredLastAt = -1;
    let prepCredLastPh = -1;
    const prepQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
    const prepRedChainMemo = { s: -1, e: -1, h: -1, ha: -1, u: false, us: -1, ng: -2, nl: -2, ngF: -1, nlF: -1 };
    text = replaceBalanced(
      text,
      RE_CRED_URL_PREPARE_PREFIX,
      (str, m, afterIdx, runEnd, runLastCue, authCueMemo) => {
        let lead = '';
        let sch = '';
        let isSecSch = false;
        if (m[1]) {
          const sp = splitInjSchemePrefix(m[1]);
          if (!sp) return null;
          lead = sp[0];
          sch = sp[1];
          isSecSch = sp[2];
        } else {
          sch = m[3];
        }
        const urlStart = m.index + lead.length;
        const hasLeadLt0 = urlStart > 0 && str[urlStart - 1] === '<';
        if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
          const qEnd = scanInjQuotedUriEnd(str, afterIdx, urlStart, prepQCache, true, hasLeadLt0);
          if (qEnd > afterIdx) {
            const qRest = str.slice(afterIdx, qEnd);
            const isZeroSl = !m[1] && !m[4];
            if (
              isSecSch ||
              (!isZeroSl && /^(?:mcp|file)$/i.test(sch)) ||
              (isZeroSl && /^file$/i.test(sch)) ||
              qRest.includes('@') ||
              isInjQuotedCredOrPath(qRest, false) && (!isZeroSl || qRest.includes('@') || qRest.includes(':'))
            ) {
              const defTokQ = defangCredentialedUrlPreservePlaceholders(sch, qRest);
              const sepPrefixQ = !m[1] && hasAlphaSchemeRunBefore(str, urlStart) ? ' ' : '';
              const trailSepQ = qEnd < str.length && str[qEnd] === '<' ? ' ' : '';
              return [lead + sepPrefixQ + defTokQ + trailSepQ, qEnd];
            }
          }
        }
        if (isSecSch && m[1]) {
          let sEnd = afterIdx < runEnd ? splitBalancedEnd(str, afterIdx, runEnd, runLastCue, true, false, authCueMemo) : afterIdx;
          if (sEnd === runEnd && runEnd < str.length && (str[runEnd] === '<' || (str[runEnd] === '>' && !hasLeadLt0))) {
            if (runEnd >= prepCredWsEnd) {
              RE_WS_ONLY_SCAN.lastIndex = runEnd;
              const smS = RE_WS_ONLY_SCAN.exec(str);
              prepCredWsEnd = smS ? smS.index : str.length;
              prepCredLastAt = rfindChar(str, 64, runEnd, prepCredWsEnd);
              prepCredLastPh = rfindChar(str, 91, runEnd, prepCredWsEnd);
            }
            const extCueS = Math.max(runLastCue, prepCredLastAt >= afterIdx ? prepCredLastAt : -1, prepCredLastPh >= afterIdx ? prepCredLastPh : -1);
            const sEnd2 = splitBalancedEnd(str, afterIdx, prepCredWsEnd, extCueS, true, false, authCueMemo, true, false, hasLeadLt0);
            if (sEnd2 > sEnd) sEnd = sEnd2;
          }
          if (sEnd <= afterIdx) {
            const trailSepS = afterIdx < str.length && str[afterIdx] === '<' ? ' ' : '';
            return [`${lead}redacted-scheme://[redacted]${trailSepS}`, afterIdx];
          }
          const defTokS = defangCredentialedUrlPreservePlaceholders(sch, str.slice(afterIdx, sEnd));
          const trailSepS = sEnd < str.length && str[sEnd] === '<' ? ' ' : '';
          return [lead + defTokS + trailSepS, sEnd];
        }
        if (RE_ALREADY_DEFANGED_SCHEME.test(sch) && !isSecSch && str.startsWith('[redacted]', afterIdx)) {
          const afterRed = afterIdx + 10;
          const safeSch2 = /^unc$/i.test(sch) ? 'UNC' : sch;
          const isNoEllipsis2 = safeSch2 === 'UNC' || safeSch2 === 'fxle' || safeSch2 === 'file-scheme';
          const hasCanonEllipsis = !isNoEllipsis2 && str.startsWith('/...', afterRed);
          const canonEnd = hasCanonEllipsis ? afterRed + 4 : afterRed;
          const hasLeadLt2 = urlStart > 0 && str[urlStart - 1] === '<';
          if (
            canonEnd === runEnd &&
            canonEnd < str.length &&
            (str[canonEnd] === '<' || (str[canonEnd] === '>' && !hasLeadLt2))
          ) {
            if (canonEnd >= prepCredWsEnd) {
              RE_WS_ONLY_SCAN.lastIndex = canonEnd;
              const sm2 = RE_WS_ONLY_SCAN.exec(str);
              prepCredWsEnd = sm2 ? sm2.index : str.length;
              prepCredLastAt = rfindChar(str, 64, canonEnd, prepCredWsEnd);
            }
            if (hasInjAngleChainOrphanCol(str, canonEnd, prepCredWsEnd, prepRedChainMemo)) {
              const endA = splitBalancedEnd(
                str,
                afterIdx,
                prepCredWsEnd,
                Math.max(runLastCue, prepCredLastAt >= afterIdx ? prepCredLastAt : -1),
                true,
                false,
                authCueMemo,
                true,
                false,
                hasLeadLt2,
              );
              const hasTailA = !isNoEllipsis2 && /[\/\\?#]/.test(str.slice(canonEnd, endA));
              const trailSepA = endA < str.length && (str[endA] === '<' || str[endA] === '>') ? ' ' : '';
              return [`${lead}${safeSch2}://[redacted]${hasTailA ? '/...' : ''}${trailSepA}`, endA];
            }
          }
          if (
            canonEnd >= runEnd ||
            (')]}|'.includes(str[canonEnd]) &&
              !continuesCredAuthorityAfterDelim(str, canonEnd + 1, runEnd, true, authCueMemo))
          ) {
            return [`${lead}${safeSch2}://[redacted]${hasCanonEllipsis ? '/...' : ''}`, canonEnd];
          }
          if (afterRed < runEnd && '/\\?#'.includes(str[afterRed])) {
            let end2 = splitBalancedEnd(str, afterIdx, runEnd, runLastCue, true, false, authCueMemo);
            if (end2 === runEnd && end2 < str.length && (str[end2] === '<' || (str[end2] === '>' && !hasLeadLt2))) {
              if (end2 >= prepCredWsEnd) {
                RE_WS_ONLY_SCAN.lastIndex = end2;
                const sm2 = RE_WS_ONLY_SCAN.exec(str);
                prepCredWsEnd = sm2 ? sm2.index : str.length;
                prepCredLastAt = rfindChar(str, 64, end2, prepCredWsEnd);
              }
              end2 = splitBalancedEnd(str, afterIdx, prepCredWsEnd, Math.max(runLastCue, prepCredLastAt >= afterIdx ? prepCredLastAt : -1), true, false, authCueMemo, true, false, hasLeadLt2);
            }
            const trailSep2 = end2 < str.length && (str[end2] === '<' || str[end2] === '>') ? ' ' : '';
            return [`${lead}${safeSch2}://[redacted]${isNoEllipsis2 ? '' : '/...'}${trailSep2}`, end2];
          }
        }
        let emptyCloserAuth = false;
        if (m[2] && afterIdx < runEnd && (')]|}'.includes(str[afterIdx]) || str.startsWith('[DEFANGED_DELIMITER]', afterIdx) || str.startsWith('[img:DEFANGED_DELIMITER]', afterIdx))) {
          if (skipCloserChainEnd(str, afterIdx, runEnd, { f: -1, base: afterIdx }, true) > afterIdx) {
            emptyCloserAuth = true;
          }
        }
        if (!emptyCloserAuth) {
          if (runLastCue < afterIdx || afterIdx < noCredAtUntil) return null;
          const [hasCue, authEnd] = scanAuthorityCredAt(str, afterIdx, runEnd, runLastCue, authCueMemo);
          if (!hasCue) {
            if (authEnd > noCredAtUntil) noCredAtUntil = authEnd;
            return null;
          }
        }
        const hasLeadLt = urlStart > 0 && str[urlStart - 1] === '<';
        let end = splitBalancedEnd(str, afterIdx, runEnd, runLastCue, true, false, authCueMemo);
        let angleAcross = false;
        if (end < runEnd && runEnd < str.length && ')]}|'.includes(str[end]) && (str[runEnd] === '<' || (str[runEnd] === '>' && !hasLeadLt))) {
          let q = end;
          while (q < runEnd && ')]}|,;.!?#'.includes(str[q])) q += 1;
          angleAcross = q === runEnd;
        }
        const openBrGt = end === runEnd && runEnd < str.length && str[runEnd] === '>' && hasLeadLt && /[\[\(\{]/.test(str.slice(afterIdx, end));
        const commentCloseGt =
          end === runEnd &&
          runEnd < str.length &&
          str[runEnd] === '>' &&
          hasLeadLt &&
          (isInjCommentCloseGt(str, runEnd, afterIdx) || (runEnd > afterIdx && str[runEnd - 1] === '|')) &&
          runEnd + 1 < str.length &&
          !RE_SINGLE_JS_WS.test(str[runEnd + 1]) &&
          !'"\''.includes(str[runEnd + 1]);
        if (
          (end === runEnd || angleAcross) &&
          runEnd < str.length &&
          (str[runEnd] === '<' || (str[runEnd] === '>' && (!hasLeadLt || openBrGt || commentCloseGt)))
        ) {
          if (runEnd >= prepCredWsEnd) {
            RE_WS_ONLY_SCAN.lastIndex = runEnd;
            const sm = RE_WS_ONLY_SCAN.exec(str);
            prepCredWsEnd = sm ? sm.index : str.length;
            prepCredLastAt = rfindChar(str, 64, runEnd, prepCredWsEnd);
            prepCredLastPh = rfindChar(str, 91, runEnd, prepCredWsEnd);
          }
          const canExt = openBrGt
            ? skipCloserChainEnd(str, runEnd, prepCredWsEnd, { f: -1, base: runEnd }, true) !== -1
            : commentCloseGt ||
              angleAcross ||
              /[\/\\?#]/.test(str.slice(afterIdx, end)) ||
              (str[end] === '<' && str[end - 1] === '@') ||
              (str[end] === '>' && continuesCredAuthorityAfterDelim(str, end + 1, prepCredWsEnd, true, authCueMemo)) ||
              hasInjAngleChainOrphanCol(str, end, prepCredWsEnd, prepRedChainMemo) ||
              skipCloserChainEnd(str, runEnd, prepCredWsEnd, { f: -1, base: runEnd }, true) !== -1;
          if (canExt) {
            const extCue = Math.max(
              runLastCue,
              prepCredLastAt >= afterIdx ? prepCredLastAt : -1,
              prepCredLastPh >= afterIdx ? prepCredLastPh : -1,
              authCueMemo && authCueMemo.lastCue >= afterIdx ? authCueMemo.lastCue : -1,
            );
            end = splitBalancedEnd(str, afterIdx, prepCredWsEnd, extCue, true, false, authCueMemo, true, false, hasLeadLt);
          }
        }
        if (end <= afterIdx) return null;
        const rest = str.slice(afterIdx, end);
        const defTok = defangCredentialedUrlPreservePlaceholders(sch, rest);
        const sepPrefix = !m[1] && hasAlphaSchemeRunBefore(str, urlStart) ? ' ' : '';
        const trailSep =
          end < str.length &&
          (str[end] === '<' ||
            ((')]}|'.includes(str[end]) && runLastCue > end || str[end] === '>') && /[\/\\?#]/.test(rest) && !defTok.endsWith('/...')))
            ? ' '
            : '';
        return [lead + sepPrefix + defTok + trailSep, end];
      },
      'cred_or_ph',
    );
    noCredAtUntil = -1;
    prepCredWsEnd = -1;
    prepCredLastAt = -1;
    prepCredLastPh = -1;
    const prepProtoQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
    text = replaceBalanced(
      text,
      RE_CRED_PROTO_REL_PREPARE_PREFIX,
      (str, m, afterIdx, runEnd, runLastCue, authCueMemo) => {
        if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
          if (m.index > 0 && (/[A-Za-z0-9]/.test(str[m.index - 1]) || (str[m.index - 1] === ':' && RE_PRECEDING_PREPARE_SCHEME.test(str.slice(Math.max(0, m.index - 260), m.index))))) return null;
          const hasLeadLtP = m.index > 0 && str[m.index - 1] === '<';
          const qEnd = scanInjQuotedUriEnd(str, afterIdx, m.index, prepProtoQCache, true, hasLeadLtP);
          if (qEnd > afterIdx) {
            const qRest = str.slice(afterIdx, qEnd);
            if (qRest.includes('@') || (isInjQuotedCredOrPath(qRest, m[0].startsWith('\\\\')) && qRest.includes(':'))) {
              const defTokP = m[0].startsWith('\\\\') ? 'UNC://[redacted]' : defangCredentialedUrlPreservePlaceholders('https', qRest);
              const sepP = m.index > 0 && (str[m.index - 1] === '@' || str[m.index - 1] === ':' || hasProtoRelSchemeHeadBefore(str, m.index)) ? ' ' : '';
              const trailSepP = qEnd < str.length && str[qEnd] === '<' ? ' ' : '';
              return [sepP + defTokP + trailSepP, qEnd];
            }
          }
          return null;
        }
        const preChunk = str.slice(Math.max(0, m.index - 32), m.index).replace(/[ \t\r\n([{<|]+$/, '');
        const preOpen =
          preChunk.endsWith('[HTML_COMMENT_OPEN]') ||
          preChunk.endsWith('[DEFANGED_DELIMITER]') ||
          preChunk.endsWith('[HTML_TAG_DEFANGED]');
        const runSlice = runLastCue >= afterIdx ? str.slice(afterIdx, runEnd) : '';
        const hasCommentClose =
          Boolean(runSlice) &&
          (runSlice.includes('[HTML_COMMENT_CLOSE]') || runSlice.includes('[DEFANGED_DELIMITER]'));
        const commentSmuggled = preOpen || hasCommentClose;
        if (!commentSmuggled && (runLastCue < afterIdx || afterIdx < noCredAtUntil)) return null;
        if (m.index > 0) {
          const prev = str[m.index - 1];
          if (/[A-Za-z0-9]/.test(prev)) return null;
          if (prev === ':' && RE_PRECEDING_PREPARE_SCHEME.test(str.slice(Math.max(0, m.index - 260), m.index))) return null;
        }
        if (!commentSmuggled) {
          const [hasCue, authEnd] = scanAuthorityCredAt(str, afterIdx, runEnd, runLastCue, authCueMemo);
          if (!hasCue) {
            if (authEnd > noCredAtUntil) noCredAtUntil = authEnd;
            return null;
          }
        }
        const hasLeadLt = m.index > 0 && str[m.index - 1] === '<';
        let end = splitBalancedEnd(str, afterIdx, runEnd, runLastCue, true, false, authCueMemo);
        let angleAcross = false;
        if (end < runEnd && runEnd < str.length && ')]}|'.includes(str[end]) && (str[runEnd] === '<' || (str[runEnd] === '>' && !hasLeadLt))) {
          let q = end;
          while (q < runEnd && ')]}|,;.!?#'.includes(str[q])) q += 1;
          angleAcross = q === runEnd;
        }
        const openBrGt = end === runEnd && runEnd < str.length && str[runEnd] === '>' && hasLeadLt && /[\[\(\{]/.test(str.slice(afterIdx, end));
        const commentCloseGt =
          end === runEnd &&
          runEnd < str.length &&
          str[runEnd] === '>' &&
          hasLeadLt &&
          (isInjCommentCloseGt(str, runEnd, afterIdx) || (runEnd > afterIdx && str[runEnd - 1] === '|')) &&
          runEnd + 1 < str.length &&
          !RE_SINGLE_JS_WS.test(str[runEnd + 1]) &&
          !'"\''.includes(str[runEnd + 1]);
        if (
          (end === runEnd || angleAcross) &&
          runEnd < str.length &&
          (str[runEnd] === '<' || (str[runEnd] === '>' && (!hasLeadLt || openBrGt || commentCloseGt)))
        ) {
          if (runEnd >= prepCredWsEnd) {
            RE_WS_ONLY_SCAN.lastIndex = runEnd;
            const sm = RE_WS_ONLY_SCAN.exec(str);
            prepCredWsEnd = sm ? sm.index : str.length;
            prepCredLastAt = rfindChar(str, 64, runEnd, prepCredWsEnd);
            prepCredLastPh = rfindChar(str, 91, runEnd, prepCredWsEnd);
          }
          const canExt = openBrGt
            ? skipCloserChainEnd(str, runEnd, prepCredWsEnd, { f: -1, base: runEnd }, true) !== -1
            : commentCloseGt ||
              angleAcross ||
              /[\/\\?#]/.test(str.slice(afterIdx, end)) ||
              (str[end] === '<' && str[end - 1] === '@') ||
              (str[end] === '>' && continuesCredAuthorityAfterDelim(str, end + 1, prepCredWsEnd, true, authCueMemo)) ||
              hasInjAngleChainOrphanCol(str, end, prepCredWsEnd, prepRedChainMemo) ||
              skipCloserChainEnd(str, runEnd, prepCredWsEnd, { f: -1, base: runEnd }, true) !== -1;
          if (canExt) {
            const extCue = Math.max(
              runLastCue,
              prepCredLastAt >= afterIdx ? prepCredLastAt : -1,
              prepCredLastPh >= afterIdx ? prepCredLastPh : -1,
              authCueMemo && authCueMemo.lastCue >= afterIdx ? authCueMemo.lastCue : -1,
            );
            end = splitBalancedEnd(str, afterIdx, prepCredWsEnd, extCue, true, false, authCueMemo, true, false, hasLeadLt);
          }
        }
        if (end <= afterIdx) return null;
        const rest = str.slice(afterIdx, end);
        const defTok = defangCredentialedUrlPreservePlaceholders('https', rest);
        const sep =
          m.index > 0 &&
          (str[m.index - 1] === '@' || str[m.index - 1] === ':' || hasProtoRelSchemeHeadBefore(str, m.index))
            ? ' '
            : '';
        const trailSep =
          end < str.length &&
          (str[end] === '<' ||
            ((')]}|'.includes(str[end]) && runLastCue > end || str[end] === '>') && /[\/\\?#]/.test(rest) && !defTok.endsWith('/...')))
            ? ' '
            : '';
        return [sep + defTok + trailSep, end];
      },
      'cred_or_ph',
    );
  }
  if (text.includes('\\\\')) {
    let uncWsEnd = -1;
    let uncRunCheckEnd = -1;
    let uncRunHasUrl = false;
    const uncQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
    text = replaceBalanced(
      text,
      RE_UNC_PREPARE_PREFIX,
      (str, m, afterIdx, runEnd, runLastAt) => {
        let afterAlnumUrl = false;
        if (m.index > 0 && /[A-Za-z0-9]/.test(str[m.index - 1])) {
          if (m.index > uncRunCheckEnd) {
            let rs = m.index - 1;
            while (rs > 0 && !RE_SINGLE_JS_WS.test(str[rs - 1]) && str[rs - 1] !== '"' && str[rs - 1] !== "'") rs -= 1;
            uncRunCheckEnd = runEnd;
            uncRunHasUrl = /(?:[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2}|(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/])/i.test(str.slice(rs, m.index));
          }
          if (!uncRunHasUrl) return null;
          afterAlnumUrl = true;
        }
        const hasLeadLt = m.index > 0 && str[m.index - 1] === '<';
        if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
          const qEnd = scanInjQuotedUriEnd(str, afterIdx, m.index, uncQCache, true, hasLeadLt);
          if (qEnd > afterIdx && isInjQuotedCredOrPath(str.slice(afterIdx, qEnd), true)) {
            const sepQ =
              afterAlnumUrl ||
              (m.index > 0 &&
                (str[m.index - 1] === '@' ||
                  (str[m.index - 1] === ':' && !hasInjSchemeBeforeColon(str, m.index - 1)) ||
                  hasProtoRelSchemeHeadBefore(str, m.index)))
                ? ' '
                : '';
            const trailSepQ = qEnd < str.length && (str[qEnd] === '<' || str[qEnd] === '>') ? ' ' : '';
            return [sepQ + 'UNC://[redacted]' + trailSepQ, qEnd];
          }
          return null;
        }
        let b = 0, p = 0, c = 0, ok = false, atPos = -1, colPos = -1, end = runEnd;
        const nonPortCol = (e) =>
          colPos >= afterIdx &&
          colPos + 1 < e &&
          !/^(?:\d{1,5}$|\[(?:local-path|redacted|defanged-uri:))/.test(str.slice(colPos + 1, e));
        for (let i = afterIdx; i < runEnd; i += 1) {
          const ch = str[i];
          if (ch === '[') b += 1;
          else if (ch === ']') { if (!b) { end = i; break; } b -= 1; }
          else if (ch === '(') p += 1;
          else if (ch === ')') { if (!p) { end = i; break; } p -= 1; }
          else if (ch === '{') c += 1;
          else if (ch === '}') { if (!c) { end = i; break; } c -= 1; }
          else if (ch === '|' && !b && !p && !c) { end = i; break; }
          if (!ok) {
            if (ch === '/') { if (i === afterIdx) return null; ok = true; }
            else if (ch === '\\') { if (i === afterIdx) return null; ok = true; }
            else if (ch === '@' && i > afterIdx) { ok = true; atPos = i; }
            else if (ch === ':' && colPos < 0) colPos = i;
          }
        }
        if (!ok || (atPos >= 0 && atPos + 1 >= end && !nonPortCol(atPos))) return null;
        end = splitBalancedEnd(str, afterIdx, runEnd, runLastAt, true, false, null);
        if (end === runEnd && end < str.length && (str[end] === '<' || (str[end] === '>' && !hasLeadLt))) {
          if (end >= uncWsEnd) {
            RE_WS_ONLY_SCAN.lastIndex = end;
            const sm = RE_WS_ONLY_SCAN.exec(str);
            uncWsEnd = sm ? sm.index : str.length;
          }
          end = splitBalancedEnd(str, afterIdx, uncWsEnd, runLastAt, true, false, null, true, false, hasLeadLt);
        }
        const sep =
          afterAlnumUrl ||
          (m.index > 0 &&
            (str[m.index - 1] === '@' ||
              (str[m.index - 1] === ':' && !hasInjSchemeBeforeColon(str, m.index - 1)) ||
              hasProtoRelSchemeHeadBefore(str, m.index)))
            ? ' '
            : '';
        const trailSep = end < str.length && (str[end] === '<' || str[end] === '>' || (')]}|'.includes(str[end]) && runLastAt > end)) ? ' ' : '';
        return [sep + 'UNC://[redacted]' + trailSep, end];
      },
      true,
    );
  }
  if (
    text.includes(':') &&
    (text.includes('/') || text.includes('\\') || text.includes('?') || text.includes('#') || text.includes('<') || text.includes('>') || text.includes('~'))
  ) {
    const orphanWsState = { wsEnd: -1, nextGt: -2, nextLt: -2, noOrphanUntil: -1, noOrphanLtUntil: -1, chainMemo: { s: -1, e: -1, h: -1, hnt: -1, lu: -1, ha: -1, u: false, us: -1, ng: -2, nl: -2, ngF: -1, nlF: -1 } };
    text = replaceBalanced(
      text,
      RE_ORPHAN_CRED_PREPARE_PREFIX,
      (str, m, afterIdx, runEnd) => {
        const hit = scanOrphanCredAt(str, m, afterIdx, runEnd, orphanWsState);
        if (!hit) return null;
        const { end, sch, hasTail, lead, isUncOrphan } = hit;
        const urlStart = m.index + lead.length;
        const safeScheme = isUncOrphan ? 'UNC' : resolveSafeDefangScheme(sch || 'https');
        const sepPrefix = (!m[1] || !sch) && ((m[3] || m[6]) ? hasAlphaSchemeRunBefore(str, urlStart) : ((urlStart > 0 && str[urlStart - 1] === ':') || hasProtoRelSchemeHeadBefore(str, urlStart)))
          ? ' '
          : '';
        const trailSep = end < str.length && (str[end] === '<' || str[end] === '>') ? ' ' : '';
        const core =
          safeScheme === 'UNC' || safeScheme === 'file-scheme' || safeScheme === 'fxle'
            ? `${safeScheme}://[redacted]`
            : `${safeScheme}://[redacted]${hasTail ? '/...' : ''}`;
        return [lead + sepPrefix + core + trailSep, end];
      },
      false,
    );
  }
  text = text.replace(/(?<!!)!+\[/g, '[img:');
  text = text.replace(/ +/g, ' ').replace(RE_JS_WS_EDGE, '');
  text = text.replace(RE_MD_HEADING_FORGE, '$1[heading]');
  text = text.replace(/ +/g, ' ').replace(RE_JS_WS_EDGE, '');
  if (text === prev) break;
  }
  return text;
}

function scanOrphanCredAt(str, m, afterIdx, runEnd, wsState) {
  let lead = '';
  let sch = '';
  let isUncFallback = false;
  if (m[1]) {
    const sp = splitInjSchemePrefix(m[1]);
    if (!sp) {
      lead = m[1] + ':';
      sch = '';
      isUncFallback = Boolean(m[2] && m[2].startsWith('\\\\'));
    } else {
      lead = sp[0];
      sch = sp[1];
    }
  } else {
    sch = m[3] || m[6] || '';
  }
  const urlStart = m.index + lead.length;
  const isZeroSlash = Boolean(m[6]);
  const isUncOrphan = isUncFallback || (!sch && Boolean(m[5] && m[5].startsWith('\\\\')));
  if (/^unc$/i.test(sch)) return null;
  if (!sch && urlStart > 0 && str[urlStart - 1] === ':' && hasInjSchemeBeforeColon(str, urlStart - 1)) return null;
  if (afterIdx >= str.length) return null;
  if (isZeroSlash) {
    if (/^file$/i.test(sch) && /^[A-Za-z]:[\\/]/.test(str.slice(afterIdx, afterIdx + 3))) return null;
    if (!hasInjZeroSlashOrphanOk(str, afterIdx, wsState)) return null;
  }
  let scanFrom = afterIdx;
  let isIpv6Host = false;
  if (str[afterIdx] === '[') {
    const im = RE_INJ_IPV6_LIT_AT.exec(str.slice(afterIdx, Math.min(str.length, afterIdx + 66)));
    if (im) {
      scanFrom = afterIdx + im[0].length;
      isIpv6Host = true;
    } else {
      const phm = RE_INJ_SKIP_PH_AT.exec(str.slice(afterIdx, Math.min(str.length, afterIdx + 80)));
      if (phm) scanFrom = afterIdx + phm[0].length;
      else if (RE_INJ_PH_AT.test(str.slice(afterIdx, Math.min(str.length, afterIdx + 32)))) return null;
    }
  }
  let hasLeadLt = urlStart > 0 && str[urlStart - 1] === '<';
  if (afterIdx < wsState.noOrphanUntil || (hasLeadLt && afterIdx < wsState.noOrphanLtUntil)) return null;
  if (scanFrom > runEnd) {
    RE_DEFANG_STOP.lastIndex = scanFrom;
    const sm0 = RE_DEFANG_STOP.exec(str);
    runEnd = sm0 ? sm0.index : str.length;
  }
  let authEndAbs = runEnd;
  let firstColon = -1;
  let db = 0, dp = 0, dc = 0;
  const openStk = [];
  let malformedB = false;
  let closedInnerCol = -1;
  let firstBracketPos = -1;
  let extendedAngle = false;
  if (!wsState.ang) wsState.ang = { toK: -1, bf: -1, cm: null, nc: -1, col: -2 };
  const ang = wsState.ang;
  const resolveUnclosedColon = () => {
    if (firstColon !== -1) return;
    for (let si = 0; si < openStk.length; si += 1) {
      if (openStk[si][1] !== -1) {
        firstColon = openStk[si][1];
        return;
      }
    }
  };
  const markMalformed = () => {
    malformedB = true;
    resolveUnclosedColon();
  };
  let curEnd = runEnd;
  let authGtOkEnd = -1;
  const authPipeFail = { f: -1, base: afterIdx };
  const scanRange = (fromK, toK) => {
    for (let k = fromK; k < toK; k += 1) {
      const ch = str[k];
      if (ch === '"' || ch === "'") {
        authEndAbs = k;
        return;
      }
      if (ch === '[' || ch === '(' || ch === '<') {
        const rm = RE_INJ_RAW_INST_SYS_AT.exec(str.slice(k, Math.min(str.length, k + 24)));
        if (rm) {
          const rmEnd = k + rm[0].length;
          if (rmEnd > toK) {
            if (extendedAngle) {
              RE_WS_ONLY_SCAN.lastIndex = rmEnd;
              const wmx = RE_WS_ONLY_SCAN.exec(str);
              wsState.wsEnd = wmx ? wmx.index : str.length;
              toK = curEnd = wsState.wsEnd;
            } else {
              RE_DEFANG_STOP.lastIndex = rmEnd;
              const smx = RE_DEFANG_STOP.exec(str);
              runEnd = smx ? smx.index : str.length;
              toK = curEnd = runEnd;
            }
          }
          k = rmEnd - 1;
          continue;
        }
      }
      if (ch === '<') {
        if (wsState.nextGt !== -1 && wsState.nextGt <= k) wsState.nextGt = str.indexOf('>', k + 1);
        if (wsState.nextLt !== -1 && wsState.nextLt <= k) wsState.nextLt = str.indexOf('<', k + 1);
        if (wsState.nextGt !== -1 && wsState.nextGt < toK && (wsState.nextLt === -1 || wsState.nextGt < wsState.nextLt)) {
          for (let t = k + 1; t < wsState.nextGt; t += 1) {
            if (str[t] === ':' && firstColon === -1) firstColon = t;
          }
          k = wsState.nextGt;
          continue;
        }
        let closeIdx = -1;
        if (wsState.nextGt !== -1 && wsState.nextGt < toK) {
          if (ang.toK !== toK || ang.cm === null || k < ang.bf) {
            const cm = new Map();
            const stk = [];
            for (let p = k; p < toK; p += 1) {
              const pc = str.charCodeAt(p);
              if (pc === 60) stk.push(p);
              else if (pc === 62 && stk.length > 0) cm.set(stk.pop(), p);
            }
            ang.toK = toK;
            ang.bf = k;
            ang.cm = cm;
            ang.nc = -1;
          }
          if (ang.cm.has(k)) closeIdx = ang.cm.get(k);
        }
        if (closeIdx !== -1) {
          for (let t = k + 1; t < closeIdx; t += 1) {
            if (str[t] === ':' && firstColon === -1) firstColon = t;
          }
          k = closeIdx;
          continue;
        }
        if (ang.col !== -1 && ang.col <= k) ang.col = str.indexOf(':', k + 1);
        if (firstColon === -1 && (ang.col === -1 || ang.col >= toK)) {
          authEndAbs = toK;
          return;
        }
        let ad = 1;
        let nestCol = -1;
        let childCol = -1;
        let d1Delim = -1;
        let sawNestedClose = false;
        for (let t = k + 1; t < toK; t += 1) {
          const tc = str[t];
          if (tc === '<') ad += 1;
          else if (tc === '>') {
            if (ad >= 2) sawNestedClose = true;
            if (ad > 1) ad -= 1;
          } else if (tc === ':') {
            if (d1Delim === -1) {
              if (nestCol === -1) nestCol = t;
            } else if ((ad >= 2 || sawNestedClose) && childCol === -1) {
              childCol = t;
            }
          } else if ('/\\?#'.includes(tc)) {
            if (d1Delim === -1 && ad === 1) {
              d1Delim = t;
              if (nestCol !== -1) {
                if (firstColon === -1) firstColon = nestCol;
                authEndAbs = d1Delim;
                return;
              }
              if (ang.toK === toK && k < ang.nc) {
                authEndAbs = d1Delim;
                return;
              }
            } else if (childCol !== -1) {
              if (firstColon === -1) firstColon = childCol;
              authEndAbs = t;
              return;
            }
          }
        }
        if (nestCol !== -1 && d1Delim === -1) {
          if (firstColon === -1) firstColon = nestCol;
          authEndAbs = toK;
          return;
        }
        if (childCol !== -1) {
          if (firstColon === -1) firstColon = childCol;
          authEndAbs = toK;
          return;
        }
        if (ang.toK !== toK) { ang.toK = toK; ang.bf = -1; ang.cm = null; ang.nc = -1; }
        if (toK > ang.nc) ang.nc = toK;
        authEndAbs = d1Delim !== -1 ? d1Delim : toK;
        return;
      }
      if (ch === '/' || ch === '\\' || ch === '?' || ch === '#') {
        authEndAbs = k;
        return;
      }
      if (ch === '[') {
        if (str.startsWith('[REDACTED:', k) || str.startsWith('[STRIPPED_INJECTION:', k)) {
          authEndAbs = k;
          return;
        }
        if (firstBracketPos === -1) firstBracketPos = k;
        db += 1;
        openStk.push(['[', -1]);
      } else if (ch === ']') {
        if (db > 0) {
          db -= 1;
          if (openStk.length > 0 && openStk[openStk.length - 1][0] === '[') {
            const popItem = openStk.pop();
            if (popItem[1] !== -1 && closedInnerCol === -1) closedInnerCol = popItem[1];
          } else markMalformed();
        } else { authEndAbs = k; return; }
      } else if (ch === '(') {
        if (firstBracketPos === -1) firstBracketPos = k;
        dp += 1;
        openStk.push(['(', -1]);
      } else if (ch === ')') {
        if (dp > 0) {
          dp -= 1;
          if (openStk.length > 0 && openStk[openStk.length - 1][0] === '(') {
            const popItem = openStk.pop();
            if (popItem[1] !== -1 && closedInnerCol === -1) closedInnerCol = popItem[1];
          } else markMalformed();
        } else { authEndAbs = k; return; }
      } else if (ch === '{') {
        if (firstBracketPos === -1) firstBracketPos = k;
        dc += 1;
        openStk.push(['{', -1]);
      } else if (ch === '}') {
        if (dc > 0) {
          dc -= 1;
          if (openStk.length > 0 && openStk[openStk.length - 1][0] === '{') {
            const popItem = openStk.pop();
            if (popItem[1] !== -1 && closedInnerCol === -1) closedInnerCol = popItem[1];
          } else markMalformed();
        } else { authEndAbs = k; return; }
      } else if (ch === '>' && hasLeadLt) {
        if (extendedAngle) {
          let ge = k;
          while (ge < toK && str[ge] === '>') ge += 1;
          if (hasInjDirectOrphanCol(str, ge, toK)) {
            k = ge - 1;
            continue;
          }
          if (db || dp || dc) {
            if (ge < authGtOkEnd) {
              k = ge - 1;
              continue;
            }
            const pt = skipCloserChainEnd(str, ge, toK, authPipeFail, true);
            if (pt !== -1) {
              authGtOkEnd = pt;
              k = ge - 1;
              continue;
            }
          }
        }
        authEndAbs = k;
        return;
      } else if (ch === '|' && !db && !dp && !dc) {
        authEndAbs = k;
        return;
      } else if (ch === ':') {
        if (openStk.length === 0 || malformedB) {
          if (firstColon === -1) firstColon = k;
        } else if (openStk[openStk.length - 1][1] === -1) {
          openStk[openStk.length - 1][1] = k;
        }
      }
    }
    authEndAbs = toK;
  };
  while (true) {
    scanRange(scanFrom, curEnd);
    if (
      !extendedAngle &&
      authEndAbs === runEnd &&
      runEnd < str.length &&
      (str[runEnd] === '<' || (str[runEnd] === '>' && (!hasLeadLt || db > 0 || dp > 0 || dc > 0)))
    ) {
      if (runEnd >= wsState.wsEnd) {
        RE_WS_ONLY_SCAN.lastIndex = runEnd;
        const sm = RE_WS_ONLY_SCAN.exec(str);
        wsState.wsEnd = sm ? sm.index : str.length;
      }
      const openBrGt = str[runEnd] === '>' && hasLeadLt && (db > 0 || dp > 0 || dc > 0);
      let openBrGtEnd = -1;
      if (openBrGt) {
        openBrGtEnd = skipCloserChainEnd(str, runEnd, wsState.wsEnd, authPipeFail, true);
        if (openBrGtEnd > authGtOkEnd) authGtOkEnd = openBrGtEnd;
      }
      if (
        openBrGt
          ? openBrGtEnd !== -1
          : !isInjBenignHtmlBreakAt(str, runEnd, scanFrom, firstColon, wsState.wsEnd, wsState.chainMemo, isIpv6Host)
      ) {
        extendedAngle = true;
        curEnd = wsState.wsEnd;
        scanRange(runEnd, wsState.wsEnd);
      }
    }
    resolveUnclosedColon();
    if (firstColon === -1 && closedInnerCol !== -1) {
      const hasTailAfterAuth =
        authEndAbs < str.length &&
        (str[authEndAbs] === '/' ||
          str[authEndAbs] === '\\' ||
          ((str[authEndAbs] === '?' || str[authEndAbs] === '#') &&
            authEndAbs + 1 < str.length &&
            !RE_SINGLE_JS_WS.test(str[authEndAbs + 1])));
      const preB = firstBracketPos > scanFrom && firstBracketPos - scanFrom <= 260 ? str.slice(scanFrom, firstBracketPos) : '';
      if (hasTailAfterAuth || !(preB && RE_PLAIN_HOST_ONLY.test(preB))) firstColon = closedInnerCol;
    }
    if (
      firstColon >= scanFrom &&
      authEndAbs === firstColon + 1 &&
      authEndAbs < curEnd &&
      (str[authEndAbs] === '/' || str[authEndAbs] === '\\') &&
      ((authEndAbs + 1 < curEnd && (str[authEndAbs + 1] === '/' || str[authEndAbs + 1] === '\\')) || isZeroSlash)
    ) {
      let nxt = authEndAbs;
      while (nxt < curEnd && (str[nxt] === '/' || str[nxt] === '\\')) nxt += 1;
      hasLeadLt = false;
      if (
        !extendedAngle &&
        nxt === curEnd &&
        curEnd < str.length &&
        (str[curEnd] === '<' || str[curEnd] === '>')
      ) {
        if (runEnd >= wsState.wsEnd) {
          RE_WS_ONLY_SCAN.lastIndex = runEnd;
          const sm = RE_WS_ONLY_SCAN.exec(str);
          wsState.wsEnd = sm ? sm.index : str.length;
        }
        extendedAngle = true;
        curEnd = wsState.wsEnd;
      }
      if (nxt >= curEnd) break;
      if (str[nxt] === '[') {
        const im2 = RE_INJ_IPV6_LIT_AT.exec(str.slice(nxt, Math.min(curEnd, nxt + 66)));
        if (im2) {
          nxt += im2[0].length;
          isIpv6Host = true;
        } else {
          const phm2 = RE_INJ_SKIP_PH_AT.exec(str.slice(nxt, Math.min(curEnd, nxt + 80)));
          if (phm2) nxt += phm2[0].length;
          else if (RE_INJ_PH_AT.test(str.slice(nxt, Math.min(curEnd, nxt + 32)))) break;
        }
      }
      scanFrom = nxt;
      firstColon = -1;
      db = 0; dp = 0; dc = 0;
      openStk.length = 0;
      malformedB = false;
      closedInnerCol = -1;
      firstBracketPos = -1;
      continue;
    }
    break;
  }
  if (firstColon < scanFrom) {
    if (!hasLeadLt) {
      if (authEndAbs > wsState.noOrphanUntil) wsState.noOrphanUntil = authEndAbs;
    } else if (authEndAbs > wsState.noOrphanLtUntil) {
      wsState.noOrphanLtUntil = authEndAbs;
    }
    return null;
  }
  const passPart = str.slice(firstColon + 1, authEndAbs);
  if (!passPart || (!extendedAngle && /^\d{1,5}$/.test(passPart))) {
    if (!hasLeadLt) {
      if (firstColon > wsState.noOrphanUntil) wsState.noOrphanUntil = firstColon;
    } else if (firstColon > wsState.noOrphanLtUntil) {
      wsState.noOrphanLtUntil = firstColon;
    }
    return null;
  }
  let end = splitBalancedEnd(str, afterIdx, runEnd, -1, true, false, null);
  let pipeGtAcross = false;
  if (
    end < runEnd &&
    runEnd < str.length &&
    ')]}|'.includes(str[end]) &&
    (str[runEnd] === '<' ||
      (str[runEnd] === '>' &&
        (!hasLeadLt ||
          db > 0 ||
          dp > 0 ||
          dc > 0 ||
          (end + 3 === runEnd && str[end + 1] === '-' && str[end + 2] === '-'))))
  ) {
    let q = end;
    while (q < runEnd && ')]}|,;.!?#'.includes(str[q])) q += 1;
    pipeGtAcross =
      q === runEnd ||
      (str[runEnd] === '>' &&
        end + 3 === runEnd &&
        str[end + 1] === '-' &&
        str[end + 2] === '-' &&
        runEnd + 1 < str.length &&
        !RE_SINGLE_JS_WS.test(str[runEnd + 1]) &&
        !'"\''.includes(str[runEnd + 1]));
  }
  if (
    end < authEndAbs ||
    pipeGtAcross ||
    (end === runEnd && end < str.length && (str[end] === '<' || (str[end] === '>' && (!hasLeadLt || db > 0 || dp > 0 || dc > 0 || pipeGtAcross))))
  ) {
    if (runEnd >= wsState.wsEnd) {
      RE_WS_ONLY_SCAN.lastIndex = runEnd;
      const sm = RE_WS_ONLY_SCAN.exec(str);
      wsState.wsEnd = sm ? sm.index : str.length;
    }
    const extEnd = splitBalancedEnd(str, afterIdx, wsState.wsEnd, -1, true, false, null, true, false, hasLeadLt);
    end = extEnd >= authEndAbs ? extEnd : splitBalancedEnd(str, authEndAbs, wsState.wsEnd, -1, true, false, null, true, false, hasLeadLt);
  }
  if (end <= afterIdx) return null;
  const hasTail =
    authEndAbs < end &&
    (str[authEndAbs] === '|' || /[\/\\?#]/.test(str.slice(authEndAbs, end)));
  return { end, sch, hasTail, lead, isUncOrphan };
}

export function collectOrphanCredSpansForPrepare(rawText) {
  const s = wellFormed(rawText);
  if (
    !s ||
    !s.includes(':') ||
    (!s.includes('/') && !s.includes('\\') && !s.includes('?') && !s.includes('#') && !s.includes('<') && !s.includes('>') && !s.includes('~'))
  ) {
    return [];
  }
  const spans = [];
  const wsState = { wsEnd: -1, nextGt: -2, nextLt: -2, noOrphanUntil: -1, noOrphanLtUntil: -1, chainMemo: { s: -1, e: -1, h: -1, hnt: -1, lu: -1, ha: -1, u: false, us: -1, ng: -2, nl: -2, ngF: -1, nlF: -1 } };
  let runEnd = -1;
  RE_ORPHAN_CRED_PREPARE_PREFIX.lastIndex = 0;
  let m;
  while ((m = RE_ORPHAN_CRED_PREPARE_PREFIX.exec(s)) !== null) {
    const afterIdx = m.index + m[0].length;
    if (afterIdx >= runEnd) {
      RE_DEFANG_STOP.lastIndex = afterIdx;
      const sm = RE_DEFANG_STOP.exec(s);
      runEnd = sm ? sm.index : s.length;
    }
    const hit = scanOrphanCredAt(s, m, afterIdx, runEnd, wsState);
    if (hit) {
      spans.push({
        start: m.index + hit.lead.length,
        end: hit.end,
        rule_id: 'SOPHON-PII-001',
        kind: 'credentialed_uri',
        severity: 'high',
      });
      RE_ORPHAN_CRED_PREPARE_PREFIX.lastIndex = hit.end;
    } else {
      RE_ORPHAN_CRED_PREPARE_PREFIX.lastIndex = afterIdx;
    }
  }
  return spans;
}

export { MAX_OOXML_BYTES, MAX_PDF_BYTES };
