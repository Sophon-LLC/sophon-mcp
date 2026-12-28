/**
 * Zero-dependency client-side OASIS SARIF 2.1.0 exporter for the Cue Office
 * SEP-1865 & OpenAI ChatGPT Apps SDK Inspector Workbench (ui://cue-office/inspector.html).
 *
 * 1:1 canonical driver.rules, Zero-Echo, Zero-Reinjection, and fail-closed parity across
 * all 9 Sophon rule families:
 *   Browser RAM (connect-src 'none') === SEP-1865/Apps SDK UI === Node.js CLI === Python CLI.
 */

export const SARIF_UI_VERSION = '1.14.3';

export const SARIF_UI_MODES = Object.freeze([
  'pdf_audit',
  'ooxml_audit',
  'quality',
  'diff',
  'reconcile',
  'pii',
  'injection',
  'prepare',
  'redline',
]);

export const SARIF_UI_MODE_SET = new Set(SARIF_UI_MODES);

const KNOWN_DOC_EXTS = new Set(['pdf', 'docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm']);
const GH_URI = 'https://github.com/Sophon-LLC/sophon-mcp';
const CLI_URI = 'https://cueoffice.ai/docs/cli';
const LVL_MAP = { e: 'error', w: 'warning', n: 'note' };

export function fallbackFileForFormat(format, defaultName, prefix = 'document') {
  const f = String(format || '').trim().toLowerCase().replace(/^\./, '');
  return KNOWN_DOC_EXTS.has(f) ? `${prefix}.${f}` : defaultName;
}

// Verbatim canonical (num, name, shortDescription.text, levelCode) tuples
// matching bin/*.mjs and src/{ooxml-verify,ooxml-reconcile,doc-pii,doc-injection,doc-prepare,doc-redline}.mjs
const RULE_SPECS = {
  pdf_audit: {
    driver: 'sophon-pdf-audit',
    uri: GH_URI,
    suffix: 'pdf-audit',
    fb: 'document.pdf',
    pfx: 'SOPHON-PDF-',
    caveat: 'SOPHON-PDF-006',
    rules: [
      ['001', 'PossibleOverlayRedactionLeak', 'Possible visual black-box overlay over live PDF text', 'e'],
      ['002', 'CanaryStringFoundInPdfBytes', 'Sensitive canary string still present in PDF byte streams', 'e'],
      ['003', 'ResidualPdfMetadata', 'Residual DocInfo or XMP metadata present in PDF', 'w'],
      ['004', 'IncrementalSaveHistory', 'Multiple %%EOF markers indicate incremental save history', 'w'],
      ['005', 'InteractiveAnnotationsOrForms', 'Unflattened annotations, AcroForm fields, or optional content layers', 'n'],
      ['006', 'StaticAuditCoverageCaveat', 'Encrypted, non-FlateDecode, invalid, or cap-exceeded PDF content could not be fully audited', 'n'],
    ],
  },
  ooxml_audit: {
    driver: 'sophon-ooxml-audit',
    uri: GH_URI,
    suffix: 'ooxml-audit',
    fb: 'document.docx',
    pfx: 'SOPHON-OOXML-',
    caveat: 'SOPHON-OOXML-006',
    rules: [
      ['001', 'ActiveContentOrDdeVector', 'Active macros, ActiveX, DDE field codes, or external web formula detected', 'e'],
      ['002', 'ExternalRelationshipBeacon', 'External relationship beacon, remote template, or UNC/file target detected', 'e'],
      ['003', 'ArchiveOrXmlSecurityAnomaly', 'Zip-Slip path traversal, duplicate ZIP shadowing, or XML DTD/XXE declaration detected', 'e'],
      ['004', 'HiddenOrDeletedContentLeak', 'Canary string, unaccepted tracked deletions, vanished text, veryHidden sheet, or invisible Unicode injection detected', 'e'],
      ['005', 'ReviewNotesOrHiddenStructures', 'Comments, speaker notes, hidden sheets/slides, embedded objects, or tracked insertions retained', 'w'],
      ['006', 'MetadataCustomXmlOrIntegrityIssue', 'Residual document properties, customXml, broken internal rels, Excel formula errors, or uninspected entries', 'n'],
    ],
  },
  quality: {
    driver: 'sophon-ooxml-verify',
    uri: GH_URI,
    suffix: 'quality-gate',
    fb: 'document.xlsx',
    pfx: 'SOPHON-VERIFY-',
    caveat: 'SOPHON-VERIFY-009',
    rules: [
      ['001', 'CachedExcelFormulaError', 'Cached Excel formula error (#REF!, #DIV/0!, #VALUE!, #NAME?, #N/A, #NUM!, #NULL!)', 'e'],
      ['002', 'ExcelCircularReference', 'Circular formula reference cycle detected in spreadsheet dependency graph', 'e'],
      ['003', 'MissingFormulaCachedValue', 'Formula cell missing cached <v> value (stale-cache / zero-display risk)', 'e'],
      ['004', 'DanglingWorksheetReference', 'Formula references a worksheet name that does not exist in workbook.xml', 'e'],
      ['005', 'FormulaPatternBreakOrHardcodedOverride', 'Numeric hardcoded plug or divergent formula inside a consistent R1C1 formula column/row', 'w'],
      ['006', 'VolatileExcelFunction', 'Formula uses a volatile Excel function (INDIRECT, OFFSET, NOW, TODAY, RAND, RANDBETWEEN, INFO, CELL)', 'n'],
      ['007', 'UnresolvedTemplatePlaceholder', 'Unresolved template placeholder ({{...}}, [TBD], [TODO], [INSERT ...], Lorem ipsum) found in document', 'e'],
      ['008', 'BrokenInternalBookmarkLink', 'DOCX internal hyperlink anchor references a missing bookmark', 'e'],
      ['009', 'DocumentStructureOrSlideDensityIssue', 'Heading hierarchy skip, ragged/empty table, missing slide title, empty slide, or slide density overflow', 'w'],
      ['010', 'OutboundDeliveryReadinessReview', 'Unaccepted tracked changes, comments, hidden slides, or speaker notes present before delivery', 'w'],
      ['011', 'BrokenDefinedNameOrExternalWorkbookLink', 'Excel <definedName> contains #REF!/dangling worksheet target, or workbook links to external workbooks', 'e'],
      ['012', 'BrokenFieldCrossReferenceOrDuplicateDefinedTerm', 'DOCX REF/PAGEREF field targets a missing bookmark or defines the same quoted term multiple times', 'e'],
      ['013', 'PresentationAccessibilityOrMicroTextIssue', 'PPTX image missing WCAG alt-text (descr) or slide contains unreadable micro-text (<10pt)', 'w'],
      ['014', 'PresentationBrandFontDriftOrBrokenSlideLink', 'PPTX exceeds 3 explicit font families or contains a broken internal slide-jump hyperlink', 'w'],
    ],
  },
  diff: {
    driver: 'sophon-ooxml-diff',
    uri: GH_URI,
    suffix: 'semantic-diff',
    fb: 'after.xlsx',
    pfx: 'SOPHON-DIFF-',
    caveat: 'SOPHON-DIFF-004',
    rules: [
      ['001', 'FormulaHardcodedOverride', 'Silent Excel formula overwritten by hardcoded static value', 'e'],
      ['002', 'IntroducedFormulaError', 'New Excel formula error (#REF!, #DIV/0!, #VALUE!, #NAME?, #N/A, #NUM!, #NULL!) introduced', 'e'],
      ['003', 'SecurityDeltaEscalation', 'Revision introduces new OOXML security or outbound-leak risks', 'e'],
      ['004', 'SemanticDocumentChange', 'Material L3 structural or semantic change detected between revisions', 'n'],
    ],
  },
  reconcile: {
    driver: 'sophon-ooxml-reconcile',
    uri: GH_URI,
    suffix: 'reconcile',
    fb: 'target.pptx',
    pfx: 'SOPHON-RECONCILE-',
    caveat: 'SOPHON-RECONCILE-003',
    rules: [
      ['001', 'CrossDocumentNumericMismatch', 'Numeric KPI or metric in target deliverable contradicts source-of-truth document beyond tolerance', 'e'],
      ['002', 'UngroundedNumericClaim', 'Material numeric KPI claim in target deliverable has no matching value in source-of-truth document', 'w'],
      ['003', 'SourceFormulaErrorOrMissingCache', 'Target numeric claim maps to a source-of-truth Excel cell with a cached error (#REF!/#DIV/0!) or missing cached <v>', 'e'],
    ],
  },
  pii: {
    driver: 'sophon-doc-pii-scan',
    uri: GH_URI,
    suffix: 'pii-scan',
    fb: 'document.docx',
    pfx: 'SOPHON-PII-',
    caveat: 'SOPHON-PII-008',
    rules: [
      ['001', 'PrivateKeyOrCloudCredential', 'Private key block, cloud/AI API token, or credentialed URI detected in document layer', 'e'],
      ['002', 'PaymentCardNumber', 'Luhn-verified payment card number (PAN) detected in document layer', 'e'],
      ['003', 'GovernmentNationalId', 'Validated U.S. SSN or GB 11643-1999 China Resident ID detected in document layer', 'e'],
      ['004', 'BankAccountIban', 'ISO 13616 Mod-97 verified bank IBAN detected in document layer', 'e'],
      ['005', 'JwtBearerToken', 'Signed JWT / Bearer token detected in document layer', 'w'],
      ['006', 'EmailAddress', 'Personal or corporate email address detected in document layer', 'w'],
      ['007', 'PhoneNumber', 'Formatted phone number detected in document layer', 'w'],
      ['008', 'InternalIpOrLocalUserPath', 'Internal RFC 1918 private IPv4 address or local user filesystem path detected in document layer', 'n'],
    ],
  },
  injection: {
    driver: 'sophon-doc-injection-scan',
    uri: GH_URI,
    suffix: 'injection-scan',
    fb: 'document.docx',
    pfx: 'SOPHON-INJ-',
    caveat: 'SOPHON-INJ-003',
    rules: [
      ['001', 'InstructionOverrideOrRoleHijack', 'Direct or multilingual prompt instruction override / system role hijacking directive detected', 'e'],
      ['002', 'AgentToolOrExfiltrationHijack', 'Agent tool/shell hijacking, credential/prompt exfiltration directive, or external image beacon detected', 'e'],
      ['003', 'VisualOrLayerConcealment', 'Visually concealed text layer detected (PDF 3 Tr invisible render mode, white-on-white, <=2pt micro-font, off-slide shape, opaque overlay, or uninspected PDF stream)', 'e'],
      ['004', 'UnicodeStealthObfuscation', 'Invisible Unicode Tag payload, Bidi Trojan Source control, or zero-width / variation-selector token splitting obfuscation detected', 'e'],
      ['005', 'DelimiterOrChatTemplateSpoof', 'LLM chat-template delimiter, XML trust-boundary escape, or explicit AI-directive framing tag detected', 'w'],
      ['006', 'HiddenEvaluationOrBiasManipulation', 'Automated LLM-judge, ATS resume, peer-review, or vendor-RFP ranking manipulation directive detected', 'w'],
    ],
  },
  prepare: {
    driver: 'sophon-doc-prepare',
    uri: CLI_URI,
    suffix: 'safe-prepare',
    fb: 'document.docx',
    pfx: 'SOPHON-GATE-',
    caveat: 'SOPHON-GATE-001',
    rules: [
      ['001', 'DocumentPreflightPolicyBlock', 'Document failed unified pre-flight security policy gate (active exploit, fake redaction, or strict zero-trust violation)', 'e'],
    ],
  },
  redline: {
    driver: 'sophon-doc-redline',
    uri: CLI_URI,
    suffix: 'redline-audit',
    fb: 'contract.docx',
    pfx: 'SOPHON-REDLINE-',
    caveat: 'SOPHON-REDLINE-005',
    rules: [
      ['001', 'UnacceptedTrackedChanges', 'Unaccepted tracked insertions, deletions, moves, formatting changes, or workbook revision logs remain in the document', 'w'],
      ['002', 'UnresolvedReviewComments', 'Unresolved review comments, threaded discussions, or unflattened PDF review annotations remain open', 'w'],
      ['003', 'MaterialCommercialValueRedlineShift', 'Tracked redline modifies a monetary amount, percentage, basis-point figure, or contractual duration/term', 'e'],
      ['004', 'LegalObligationPolarityFlip', 'Tracked redline reverses or weakens a legal/commercial obligation polarity (e.g., shall <-> shall not, exclusive <-> non-exclusive)', 'e'],
      ['005', 'SignoffHygieneAndAttributionTrail', 'Residual multi-author redline/comment trail, anonymous revision attribution, uninspected PDF streams, or multi-revision PDF incremental saves detected', 'w'],
      ['006', 'SensitiveDataOrInjectionInRedlineOrComment', 'PII, secret credential, prompt-injection directive, or invisible Unicode stealth payload detected inside tracked changes or comments (Zero-Echo & Zero-Reinjection applied)', 'e'],
    ],
  },
};

const expandRules = (spec) =>
  spec.rules.map(([n, name, text, l]) => ({
    id: spec.pfx + n,
    name,
    shortDescription: { text },
    defaultConfiguration: { level: LVL_MAP[l] },
  }));

const getRulesForMode = (mode) =>
  mode === 'prepare'
    ? [...expandRules(RULE_SPECS.prepare), ...expandRules(RULE_SPECS.injection), ...expandRules(RULE_SPECS.pii)]
    : expandRules(RULE_SPECS[mode]);

const sevToLevel = (s) =>
  s === 'error' || s === 'high' || s === 'critical' ? 'error' : s === 'warning' || s === 'medium' ? 'warning' : 'note';

export function stripSarifInvisible(value, maxCp = 0) {
  const s = String(value == null ? '' : value);
  const clean = (typeof s.toWellFormed === 'function' ? s.toWellFormed() : s)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF]/g, '')
    .replace(/[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu, '')
    .replace(/[\r\n]+/g, ' ')
    .trim();
  if (!maxCp || clean.length <= maxCp) return clean;
  const cps = Array.from(clean);
  return cps.length > maxCp ? cps.slice(0, maxCp).join('') + '...' : clean;
}

const DEF_SCHEME = { https: 'hxxps', http: 'hxxp', ftp: 'fxp', file: 'fxle', ws: 'wxs', wss: 'wxss' };
function defangSchemeName(scheme) {
  const low = String(scheme || '').toLowerCase();
  if (DEF_SCHEME[low]) return DEF_SCHEME[low];
  const sw = low.replace(/[aeiou]/g, 'x');
  return sw !== low ? sw : low.length >= 2 ? `${low[0]}x${low.slice(2)}` : 'x';
}

const BEACON_SCHEME_LABEL_RE =
  /^(?:https?|wss?|ftp|sftp|ssh|file|data|blob|javascript|vbscript|smb|dav|webdav|mailto|tel|ldaps?|postgresql|mysql|mongodb|redis)$/i;
const OPAQUE_SAFE_SCHEME_RE = /^(?:javascript|vbscript|data|blob|mailto|tel|urn|about|jar|mhtml|ms-[a-z0-9-]{1,20}):$/i;
const SAFE_URI_PROTOCOL_RE = /^[a-z][a-z0-9+.-]{0,24}:$/i;
const SAFE_IPV6_HOST_RE = /^\[[0-9A-Fa-f:.]{2,45}\]$/;
const SAFE_DNS_HOST_CHARS_RE = /^[A-Za-z0-9._-]+$/;

function classifyHost(host) {
  if (!host) return 'invalid';
  if (host.startsWith('[')) return SAFE_IPV6_HOST_RE.test(host) ? 'ok' : 'invalid';
  if (!SAFE_DNS_HOST_CHARS_RE.test(host)) return 'invalid';
  if (host.length > 253) return 'oversized';
  for (const lbl of host.split('.')) if (lbl.length > 63) return 'oversized';
  return 'ok';
}

function redactSingleTarget(raw) {
  const s = stripSarifInvisible(raw, 0);
  if (!s) return '[redacted]';
  if (s.startsWith('\\\\') || s.startsWith('//')) return 'UNC://[redacted]';
  const norm = /^(?:https?|wss?|ftp|file):/i.test(s)
    ? s.replace(/\\/g, '/').replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/*/, '$1://')
    : /^[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,}/i.test(s)
      ? s.replace(/\\/g, '/').replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/+/, '$1://')
      : s;
  if (/^file:/i.test(norm)) return 'file://[redacted]';
  if (/^data:/i.test(norm)) return 'data:[redacted]';
  try {
    const u = new URL(norm);
    if (u.protocol && u.hostname) {
      if (!SAFE_URI_PROTOCOL_RE.test(u.protocol)) return '[redacted-target]';
      const hc = classifyHost(u.hostname);
      if (hc === 'invalid') return '[redacted-target]';
      if (hc === 'oversized') return `${u.protocol}//[redacted]`;
      return `${u.protocol}//${u.hostname}${u.port ? ':' + u.port : ''}`;
    }
    if (u.protocol && OPAQUE_SAFE_SCHEME_RE.test(u.protocol)) return `${u.protocol}[redacted]`;
  } catch {}
  return '[redacted-target]';
}

const scrubFrag = (v) =>
  stripSarifInvisible(v, 240).replace(/</g, '(').replace(/>/g, ')').replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, '_FENCE_');

export function redactBeaconUri(raw) {
  const s = stripSarifInvisible(raw, 0);
  const m = /^([A-Za-z0-9_.-]{1,64}):\s+(.+)$/.exec(s);
  if (m && !BEACON_SCHEME_LABEL_RE.test(m[1])) {
    return `${scrubFrag(m[1])}: ${scrubFrag(redactSingleTarget(m[2]))}`;
  }
  const idx = s.indexOf(' -> ');
  if (idx !== -1) {
    const lhs = s.slice(0, idx).trim();
    if (lhs && !lhs.includes(':') && !lhs.startsWith('//') && !lhs.startsWith('\\\\')) {
      return `${scrubFrag(defangSarifText(lhs, 120))} -> ${scrubFrag(redactSingleTarget(s.slice(idx + 4)))}`;
    }
  }
  return scrubFrag(redactSingleTarget(s));
}

const STOP_RE = /[\s"'<>|]/g;
function splitBalancedEnd(s, start, stop) {
  let b = 0, p = 0, c = 0;
  for (let i = start; i < stop; i++) {
    const ch = s[i];
    if (ch === '[') b++;
    else if (ch === ']') { if (!b) return i; b--; }
    else if (ch === '(') p++;
    else if (ch === ')') { if (!p) return i; p--; }
    else if (ch === '{') c++;
    else if (ch === '}') { if (!c) return i; c--; }
  }
  return stop;
}

function replaceBalanced(s, prefixRe, fn, needAt = false) {
  prefixRe.lastIndex = 0;
  let out = '', cur = 0, runEnd = -1, runLastAt = -1, m;
  while ((m = prefixRe.exec(s)) !== null) {
    if (m.index >= runEnd) {
      STOP_RE.lastIndex = m.index;
      const sm = STOP_RE.exec(s);
      runEnd = sm ? sm.index : s.length;
      runLastAt = -1;
      if (needAt) {
        for (let k = runEnd - 1; k >= m.index; k--) {
          if (s.charCodeAt(k) === 64) { runLastAt = k; break; }
        }
      }
    }
    const afterIdx = m.index + m[0].length;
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

const ZERO_SLASH_PREFIX_RE =
  /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|(?:\d{1,3}\.){3}\d{1,3}(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|localhost(?:[:/?#\\,;)\]}]|$|\.(?:[,;)\]}]|$))|\[[0-9A-Fa-f:.]{2,45}(?:%[A-Za-z0-9_.-]{1,16})?\])/i;
const INNER_SCHEME_RE = /^(?:(?:https?|wss?|ftp|file):|[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,})/i;

export function defangSarifText(value, maxCp = 0) {
  let s = stripSarifInvisible(value, 0).replace(/\s+/g, ' ');
  let noAtUntil = -1;
  s = replaceBalanced(
    s,
    /(?<![A-Za-z0-9])(?:(https?|wss?|ftp|file):[\\/]+|(file):(?=[A-Za-z]:[\\/])|(https?|wss?|ftp):|([A-Za-z][A-Za-z0-9+.-]{1,24}):[\\/]{2,})/gi,
    (str, m, afterIdx, runEnd, runLastAt) => {
      const sch = m[1] || m[2] || m[3] || m[4];
      if (m[3]) {
        const peek = str.slice(afterIdx, Math.min(runEnd, afterIdx + 260));
        if (INNER_SCHEME_RE.test(peek)) return null;
        if ((runLastAt < afterIdx || m.index < noAtUntil) && !ZERO_SLASH_PREFIX_RE.test(peek)) return null;
      }
      const end = splitBalancedEnd(str, m.index, runEnd);
      if (end <= afterIdx) return null;
      const core = str.slice(m.index, end);
      if (m[3]) {
        const rest = core.slice(sch.length + 1);
        const atIdx = rest.indexOf('@');
        const hasAt = atIdx >= 0 && rest.length > 1;
        if (atIdx < 0 && end > noAtUntil) noAtUntil = end;
        if (INNER_SCHEME_RE.test(rest) || (!hasAt && !ZERO_SLASH_PREFIX_RE.test(rest))) return null;
      }
      const red = redactSingleTarget(core);
      const def = defangSchemeName(sch);
      if (/^file:\/\//i.test(red)) return [`fxle://${red.slice(7)}`, end];
      const re = new RegExp(`^${sch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:(\\/\\/)?`, 'i');
      return [re.test(red) ? red.replace(re, (_, sl) => `${def}:${sl || ''}`) : red, end];
    },
    true
  );
  s = replaceBalanced(s, /(?<![A-Za-z0-9:/\\])\/\//g, (str, m, afterIdx, runEnd) => {
    const end = splitBalancedEnd(str, m.index, runEnd);
    return end > afterIdx ? ['[redacted-url]', end] : null;
  });
  s = replaceBalanced(s, /(?<![A-Za-z0-9])(javascript|vbscript|data|blob)\s*:/gi, (str, m, _a, runEnd) => {
    const end = splitBalancedEnd(str, m.index, runEnd);
    return [`[defanged-uri:${m[1].toLowerCase()}]`, end];
  });
  s = replaceBalanced(s, /(?<![A-Za-z0-9:/\\])\\\\/g, (str, m, afterIdx, runEnd) => {
    let b = 0, p = 0, c = 0, ok = false, atPos = -1, end = runEnd;
    for (let i = afterIdx; i < runEnd; i++) {
      const ch = str[i];
      if (ch === '[') b++;
      else if (ch === ']') { if (!b) { end = i; break; } b--; }
      else if (ch === '(') p++;
      else if (ch === ')') { if (!p) { end = i; break; } p--; }
      else if (ch === '{') c++;
      else if (ch === '}') { if (!c) { end = i; break; } c--; }
      if (!ok) {
        if (ch === '/') return null;
        if (ch === '\\') { if (i === afterIdx) return null; ok = true; }
        else if (ch === '@' && i > afterIdx) { ok = true; atPos = i; }
      }
    }
    return ok && (atPos < 0 || atPos + 1 < end) ? ['UNC://[redacted]', end] : null;
  });
  s = replaceBalanced(s, /(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])/g, (str, m, afterIdx, runEnd) => {
    const end = splitBalancedEnd(str, m.index, runEnd);
    if (end <= afterIdx) return null;
    const segs = str.slice(m.index, end).split(/[\\/]+/).filter(Boolean);
    return segs.length >= 3 ? [`[local-path]/${segs[segs.length - 1]}`, end] : null;
  });
  s = replaceBalanced(s, /(?<![A-Za-z0-9._-])\/(?:Users|home|root|private\/var|var\/folders|etc)\//gi, (str, m, afterIdx, runEnd) => {
    const end = splitBalancedEnd(str, m.index, runEnd);
    if (end <= afterIdx) return null;
    const base = str.slice(m.index, end).split('/').filter(Boolean).pop() || 'redacted';
    return [`[local-path]/${base.slice(0, 64)}`, end];
  });
  s = s
    .replace(/!\[/g, '[img:')
    .replace(/<\|/g, '(|')
    .replace(/\|>/g, '|)')
    .replace(/<</g, '((')
    .replace(/>>/g, '))')
    .replace(/</g, '(')
    .replace(/>/g, ')')
    .replace(/[\[(]\s*(\/?)\s*INST\s*[\])]/gi, '($1_INST_)')
    .replace(/\(\(\s*(\/?)\s*SYS\s*\)\)/gi, '(($1_SYS_))')
    .replace(/#{3,}/g, '[h3]')
    .replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, '_FENCE_')
    .replace(/ +/g, ' ')
    .trim();
  if (!maxCp || s.length <= maxCp) return s;
  const cps = Array.from(s);
  return cps.length > maxCp ? cps.slice(0, maxCp).join('') + '...' : s;
}

export function safeSarifBasename(fileName, fallback = 'document.docx') {
  const parts = stripSarifInvisible(fileName || fallback, 0).replace(/[\\/]+$/, '').split(/[\\/]+/);
  const last = parts[parts.length - 1] || '';
  const raw = last && !/^\.+$/.test(last) ? last : fallback;
  const cps = Array.from(raw);
  return cps.length > 240 ? cps.slice(0, 240).join('') : raw;
}

export function encodeSarifUri(fileName, fallback = 'document.docx') {
  return encodeURIComponent(safeSarifBasename(fileName, fallback)).replace(
    /[!'()*]/g,
    (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase()
  );
}

export function sarifDownloadFilename(baseName, suffix = 'audit') {
  const clean =
    safeSarifBasename(baseName, 'document')
      .replace(/\.[^.]+$/, '')
      .replace(/[^A-Za-z0-9._-]+/g, '-')
      .replace(/^[._-]+|[._-]+$/g, '')
      .slice(0, 64)
      .replace(/[._-]+$/g, '') || 'document';
  const safeSuf = String(suffix || 'audit').replace(/[^a-z0-9-]+/gi, '-').replace(/^-+|-+$/g, '') || 'audit';
  return `${clean}-${safeSuf}.sarif`;
}

export function isSarifPayloadTruncated(uiMode, payload) {
  const rep = payload && typeof payload === 'object' ? payload : {};
  if (
    (rep.budget && rep.budget.truncated) ||
    (rep.summary && rep.summary.truncated) ||
    (rep.inspection_coverage && rep.inspection_coverage.truncated) ||
    (rep.preview_budget && rep.preview_budget.truncated)
  ) return true;
  const s = rep.summary || {};
  if (uiMode === 'quality') {
    const tot = Number(
      s.total_issues != null ? s.total_issues : s.total_checks != null ? s.total_checks
        : Number(s.errors || s.error_count || 0) + Number(s.warnings || s.warning_count || 0) + Number(s.notes || s.info_count || 0)
    );
    return tot > (Array.isArray(rep.checks) ? rep.checks.length : 0);
  }
  if (uiMode === 'reconcile') {
    const tot = Number(
      s.total_reconciliations != null ? s.total_reconciliations
        : Number(s.mismatches || s.mismatch_count || 0) + Number(s.ungrounded || s.ungrounded_count || 0) + Number(s.stale_source_errors || s.stale_source_error_count || 0)
    );
    return tot > (Array.isArray(rep.reconciliations) ? rep.reconciliations.length : 0);
  }
  if (uiMode === 'pii' || uiMode === 'injection' || uiMode === 'redline') {
    let byRule = 0;
    if (s.findings_by_rule && typeof s.findings_by_rule === 'object') {
      for (const v of Object.values(s.findings_by_rule)) byRule += Number(v || 0);
    }
    return Number(s.total_findings != null ? s.total_findings : byRule) > (Array.isArray(rep.findings) ? rep.findings.length : 0);
  }
  return false;
}

export function buildUiSarifReport(uiMode, payload, options = {}) {
  const mode = String(uiMode || '');
  if (!SARIF_UI_MODE_SET.has(mode)) throw new Error(`Unsupported SARIF UI mode: ${mode}`);
  const spec = RULE_SPECS[mode];
  const rep = payload && typeof payload === 'object' ? payload : {};
  const opts = options && typeof options === 'object' ? options : {};
  const rules = getRulesForMode(mode);
  const validIds = new Set(rules.map((r) => r.id));
  const results = [];
  const d = defangSarifText;

  const push = (ruleId, level, text, uri, logicalAnchor) => {
    const loc = { physicalLocation: { artifactLocation: { uri } } };
    if (logicalAnchor !== undefined) {
      loc.logicalLocations = [{ name: d(logicalAnchor || '', 120).replace(/[`|\[\]]/g, '_').trim() || 'document', kind: 'document-anchor' }];
    }
    results.push({
      ruleId: validIds.has(ruleId) ? ruleId : rules[rules.length - 1].id,
      level: level === 'error' || level === 'warning' ? level : 'note',
      message: { text: d(text, 380) },
      locations: [loc],
    });
  };

  let primaryUri;
  const resolveUri = (prefix = 'document', rawName, fmt) => {
    const fb = fallbackFileForFormat(fmt != null ? fmt : rep.format, spec.fb, prefix);
    return (primaryUri = encodeSarifUri(rawName || fb, fb));
  };

  if (mode === 'pdf_audit') {
    const uri = resolveUri('document', opts.fileName || rep.file);
    const sig = rep.signals || {};
    if (sig.canary_found_in_bytes) push('SOPHON-PDF-002', 'error', `Canary string detected in PDF bytes for ${uri}.`, uri);
    if (sig.possible_overlay_redaction_risk) push('SOPHON-PDF-001', 'error', `Potential fake black-box redaction overlay detected in ${uri}.`, uri);
    const mk = Object.keys(sig.info_metadata || {});
    if (mk.length > 0 || sig.has_xmp_metadata) {
      push('SOPHON-PDF-003', 'warning', `Residual DocInfo/XMP metadata${mk.length ? ` (${mk.slice(0, 8).map((k) => d(k, 40)).join(', ')})` : ''} present in ${uri}.`, uri);
    }
    if (sig.incremental_updates || (sig.eof_markers || 0) > 1) {
      push('SOPHON-PDF-004', 'warning', `Multiple %%EOF markers (${sig.eof_markers || 2}) indicate incremental-save history in ${uri}.`, uri);
    }
    if (sig.has_annotations || sig.has_acroform || sig.has_optional_content_layers || (sig.annotation_contents_count || 0) > 0) {
      const cnt = sig.annotation_contents_count || 0;
      push('SOPHON-PDF-005', cnt > 0 ? 'warning' : 'note', `Unflattened annotations, AcroForm fields, or optional content layers${cnt > 0 ? ` (${cnt} /Contents)` : ''} in ${uri}.`, uri);
    }
    if (sig.is_encrypted || sig.is_invalid_or_unreadable || rep.valid_pdf_header === false || (sig.uninspected_streams || 0) > 0) {
      const reason = sig.invalid_reason
        ? `Could not statically inspect ${uri}: ${d(sig.invalid_reason, 220)}`
        : rep.valid_pdf_header === false
          ? `Missing valid %PDF- header in ${uri}.`
          : sig.is_encrypted
            ? `Encrypted PDF limited static byte-level inspection of ${uri}.`
            : `Non-FlateDecode streams or audit safety caps limited inspection of ${uri}.`;
      push('SOPHON-PDF-006', sig.is_invalid_or_unreadable || rep.valid_pdf_header === false ? 'error' : sig.is_encrypted ? 'warning' : 'note', reason, uri);
    }
  } else if (mode === 'ooxml_audit') {
    const uri = resolveUri('document', opts.fileName || rep.file);
    const sig = rep.signals || {};
    if (sig.has_macros || sig.has_activex || sig.has_xlm_macros || sig.has_dde_or_external_fields) {
      push('SOPHON-OOXML-001', 'error', `Active macros, ActiveX, DDE field, or external web formula in ${uri}.`, uri);
    }
    if (Array.isArray(sig.external_beacon_targets) && sig.external_beacon_targets.length > 0) {
      results.push({
        ruleId: 'SOPHON-OOXML-002',
        level: 'error',
        message: { text: `External relationship beacon/remote-template target (${redactBeaconUri(sig.external_beacon_targets[0])}) in ${uri}.` },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    }
    if (sig.has_zip_slip || (sig.duplicate_zip_entries_count || 0) > 0 || sig.has_xml_dtd_or_xxe) {
      push('SOPHON-OOXML-003', 'error', `Archive/XML security anomaly (Zip-Slip, duplicate ZIP entry, or DTD/XXE) in ${uri}.`, uri);
    }
    const u = sig.invisible_unicode_counts || {};
    if (sig.canary_found_in_ooxml || (sig.tracked_deletions_count || 0) > 0 || sig.has_hidden_text || (sig.very_hidden_sheets_count || 0) > 0 || (u.unicode_tag || 0) > 0 || (u.bidi_control || 0) > 0) {
      push('SOPHON-OOXML-004', 'error', `Hidden/deleted content leak or invisible Unicode injection in ${uri}.`, uri);
    }
    if ((sig.tracked_insertions_count || 0) > 0 || (sig.comments_count || 0) > 0 || (sig.hidden_sheets_count || 0) > 0 || (sig.hidden_slides_count || 0) > 0 || (sig.speaker_notes_slides_count || 0) > 0 || (Array.isArray(sig.embedded_files) && sig.embedded_files.length > 0)) {
      push('SOPHON-OOXML-005', 'warning', `Review notes, speaker notes, hidden sheets/slides, tracked insertions, or embedded files in ${uri}.`, uri);
    }
    if (Object.keys(sig.metadata_fields || {}).length > 0 || sig.has_custom_properties || (sig.custom_xml_parts_count || 0) > 0 || (Array.isArray(sig.broken_internal_rels) && sig.broken_internal_rels.length > 0) || (sig.formula_error_count || 0) > 0 || sig.is_encrypted || (sig.uninspected_entries || 0) > 0 || sig.is_invalid_or_unreadable || rep.valid_ooxml_package === false || rep.risk_level === 'invalid') {
      const lvl = sig.is_invalid_or_unreadable || rep.valid_ooxml_package === false || rep.risk_level === 'invalid' ? 'error' : sig.is_encrypted || (sig.broken_internal_rels || []).length > 0 || (sig.formula_error_count || 0) > 0 ? 'warning' : 'note';
      push('SOPHON-OOXML-006', lvl, `Metadata, customXml, structural integrity, encryption, or coverage issue in ${uri}.`, uri);
    }
  } else if (mode === 'quality') {
    const uri = resolveUri('document', opts.fileName || rep.file);
    if (rep.valid_ooxml_package === false) {
      push('SOPHON-VERIFY-009', 'error', `Invalid or rejected OOXML archive (${d(rep.error || 'unreadable', 220)}) in ${uri}.`, uri);
    } else {
      for (const c of rep.checks || []) {
        if (c && c.rule_id) push(c.rule_id, sevToLevel(c.severity), `[${d(c.anchor || '', 80)}] ${d(c.message || '', 260)}`, uri);
      }
    }
  } else if (mode === 'diff') {
    const uri = resolveUri('after', opts.afterFileName || opts.fileName || rep.after_file);
    const changes = Array.isArray(rep.changes) ? rep.changes : [];
    const sum = rep.summary || {};
    const sec = rep.security_delta || {};
    const anchorOf = (c) => d(c && (c.anchor || c.ref || c.cell || c.sheet || c.slide || c.kind || ''), 64);
    const ov = Number(sum.formula_hardcoded_overrides != null ? sum.formula_hardcoded_overrides : changes.filter((c) => c && c.kind === 'formula_hardcoded_override').length);
    const errInt = Number(sum.formula_errors_introduced != null ? sum.formula_errors_introduced : changes.filter((c) => c && c.introduced_error === true).length);
    const nr = Array.isArray(sec.new_risks) ? sec.new_risks : [];
    const tot = Number(sum.total_changes != null ? sum.total_changes : changes.length);
    if (ov > 0) {
      const refs = changes.filter((c) => c && c.kind === 'formula_hardcoded_override').map(anchorOf).filter(Boolean).slice(0, 5);
      push('SOPHON-DIFF-001', 'error', `${ov} silent Excel formula-to-hardcoded override(s)${refs.length ? ` (${refs.join(', ')})` : ''} in ${uri}.`, uri);
    }
    if (errInt > 0) {
      const refs = changes.filter((c) => c && c.introduced_error === true).map(anchorOf).filter(Boolean).slice(0, 5);
      push('SOPHON-DIFF-002', 'error', `${errInt} new Excel formula error(s) introduced${refs.length ? ` (${refs.join(', ')})` : ''} in ${uri}.`, uri);
    }
    if (Boolean(sec.risk_escalated) || nr.length > 0) {
      const rl = nr.slice(0, 8).map((r) => d(r, 64)).join(', ');
      push('SOPHON-DIFF-003', sec.risk_escalated || sec.risk_after === 'high' ? 'error' : 'warning', `Security delta escalated (${sec.risk_before || 'unknown'} → ${sec.risk_after || 'unknown'})${rl ? ` [${rl}]` : ''} in ${uri}.`, uri);
    }
    if (tot > 0) push('SOPHON-DIFF-004', 'note', `${tot} L3 semantic/structural change(s) in ${rep.format || 'ooxml'} revision ${uri}.`, uri);
    if ((rep.valid_ooxml_pair === false || rep.error) && results.length === 0) {
      push('SOPHON-DIFF-003', 'error', `Invalid or rejected OOXML revision pair (${d(rep.error || 'unreadable', 220)}) in ${uri}.`, uri);
    }
  } else if (mode === 'reconcile') {
    const uri = resolveUri('target', opts.targetFileName || opts.fileName || rep.target_file, rep.target_format);
    const srcFb = fallbackFileForFormat(rep.source_format, 'source.xlsx', 'source');
    const srcName = d(safeSarifBasename(opts.sourceFileName || rep.source_file || srcFb, srcFb), 120);
    if (rep.valid_ooxml_pair === false || rep.error) {
      push('SOPHON-RECONCILE-003', 'error', `Invalid or rejected OOXML reconciliation pair (${d(rep.error || 'unreadable', 220)}) in ${uri}.`, uri);
    }
    for (const it of rep.reconciliations || []) {
      if (!it || !it.rule_id) continue;
      const ta = d(it.target_anchor || '', 80);
      const tr = d(it.target_raw || '', 80);
      const lbl = it.target_label ? ` (${d(it.target_label, 80)})` : '';
      const sa = d(it.source_anchor || '', 80);
      const msg =
        it.status === 'mismatch'
          ? `[${ta}] "${tr}"${lbl} contradicts ${srcName} [${sa}] value=${it.source_value != null ? it.source_value : 'unknown'} (delta=${it.delta_pct != null ? it.delta_pct + '%' : 'unknown'}).`
          : it.status === 'stale_source_error'
            ? `[${ta}] "${tr}"${lbl} maps to errored/uncached source cell ${srcName} [${sa}] (${d(it.source_status || 'error', 40)}${it.source_raw ? `: ${d(it.source_raw, 60)}` : ''}).`
            : `[${ta}] Ungrounded numeric claim "${tr}"${lbl} not found in ${srcName}.`;
      push(it.rule_id, it.rule_id === 'SOPHON-RECONCILE-002' ? 'warning' : 'error', msg, uri);
    }
  } else if (mode === 'pii') {
    const uri = resolveUri('document', opts.fileName || rep.file);
    for (const it of rep.findings || []) {
      if (!it || !it.rule_id) continue;
      const lt = it.hidden_layer ? `HIDDEN LAYER (${it.layer})` : String(it.layer || 'visible');
      push(it.rule_id, sevToLevel(it.severity), `[${it.finding_id || 'PII'} · ${lt} · ${d(it.anchor || '', 80)}] ${it.kind || 'secret'}: ${d(it.masked_preview || '[REDACTED]', 120)}`, uri);
    }
    const ss = rep.document_security_summary || {};
    if ((rep.valid_document === false || rep.error || ss.is_encrypted) && results.length === 0) {
      push('SOPHON-PII-001', rep.valid_document === false || rep.error ? 'error' : 'warning', `Fail-closed PII/secret scan (${d(rep.error || 'encrypted document streams could not be statically inspected', 220)}) in ${uri}.`, uri);
    } else if (Number(ss.uninspected_streams || 0) > 0) {
      push('SOPHON-PII-008', results.length === 0 ? 'warning' : 'note', `Static PII scan coverage caveat: ${ss.uninspected_streams} uninspected PDF stream(s) in ${uri}.`, uri);
    }
  } else if (mode === 'injection') {
    const uri = resolveUri('document', opts.fileName || rep.file);
    for (const it of rep.findings || []) {
      if (!it || !it.rule_id) continue;
      const lt = it.concealed_visual ? `CONCEALED VISUAL (${it.layer})` : it.hidden_layer ? `HIDDEN LAYER (${it.layer})` : String(it.layer || 'visible');
      push(it.rule_id, sevToLevel(it.severity), `[${it.finding_id || 'INJ'} · ${lt} · ${d(it.anchor || '', 80)}] ${it.kind || 'injection'}: ${d(it.defanged_preview || '', 120)}`, uri);
    }
    const ss = rep.document_security_summary || {};
    if ((rep.valid_document === false || rep.error || ss.is_encrypted) && results.length === 0) {
      push('SOPHON-INJ-003', rep.valid_document === false || rep.error ? 'error' : 'warning', `Fail-closed prompt-injection scan (${d(rep.error || 'encrypted document streams could not be statically inspected', 220)}) in ${uri}.`, uri);
    }
  } else if (mode === 'prepare') {
    const uri = resolveUri('document', opts.fileName || rep.file);
    if (rep.verdict === 'BLOCK_RECOMMENDED') {
      const rs = (rep.block_reasons || []).map((r) => d(r, 140)).join('; ');
      push('SOPHON-GATE-001', 'error', `[${rep.policy || 'rag_ingest'} · BLOCK_RECOMMENDED · score ${rep.trust_score != null ? rep.trust_score : 0}/100] ${rs || 'Blocked by pre-flight gate'}`, uri);
    }
    for (const it of rep.redaction_ledger || []) {
      if (!it || !it.rule_id) continue;
      push(it.rule_id, sevToLevel(it.severity), `[${it.id || ''} · ${it.action || ''} · ${it.layer || ''} · ${d(it.anchor || '', 80)}] ${it.kind || ''} → ${it.placeholder || ''}`, uri);
    }
    if ((rep.valid_document === false || rep.error) && results.length === 0) {
      push('SOPHON-GATE-001', 'error', `Fail-closed document preflight gate (${d(rep.error || 'invalid document', 220)}) in ${uri}.`, uri);
    }
  } else if (mode === 'redline') {
    const uri = resolveUri('contract', opts.fileName || rep.file);
    for (const f of rep.findings || []) {
      if (!f || !f.rule_id) continue;
      push(f.rule_id, sevToLevel(f.severity), d(f.message || '', 280), uri, f.anchor || 'document');
    }
    if ((rep.valid_document === false || rep.error) && results.length === 0) {
      push('SOPHON-REDLINE-006', 'error', `Fail-closed redline audit (${d(rep.error || 'invalid document', 220)}) in ${uri}.`, uri, 'document:archive');
    }
  }

  if (results.length === 0 && isSarifPayloadTruncated(mode, rep)) {
    push(spec.caveat, 'warning', `UI payload was truncated by token budget for ${primaryUri}; run CLI --sarif for full exhaustive SARIF export.`, primaryUri, mode === 'redline' ? 'document:truncated' : undefined);
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: spec.driver,
            version: (opts.version && String(opts.version)) || SARIF_UI_VERSION,
            informationUri: spec.uri,
            rules,
          },
        },
        results,
      },
    ],
  };
}

export const getSarifSuffixForMode = (uiMode) => (RULE_SPECS[uiMode] && RULE_SPECS[uiMode].suffix) || 'audit';
