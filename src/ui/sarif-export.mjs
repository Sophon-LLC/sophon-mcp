/**
 * Zero-dependency client-side OASIS SARIF 2.1.0 exporter for the Cue Office
 * SEP-1865 & OpenAI ChatGPT Apps SDK Inspector Workbench (ui://cue-office/inspector.html).
 *
 * 1:1 canonical driver.rules, Zero-Echo, Zero-Reinjection, and fail-closed parity across
 * all 9 Sophon rule families:
 *   Browser RAM (connect-src 'none') === SEP-1865/Apps SDK UI === Node.js CLI === Python CLI.
 */

export const SARIF_UI_VERSION = '1.14.4';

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
const DDOC = 'document.docx', RD = '[redacted]', RT = '[redacted-target]', RU = '[redacted-url]', DM = '[DEFANGED_DELIMITER]', LP = '[local-path]', DU = '[defanged-uri:', FENCE_RE = /SOPHON_UNTRUSTED_DOCUMENT/gi;

export function fallbackFileForFormat(format, defaultName, prefix = 'document') {
  const f = String(format || '').trim().toLowerCase().replace(/^\./, '');
  return KNOWN_DOC_EXTS.has(f) ? `${prefix}.${f}` : defaultName;
}

// Verbatim canonical [driverSuffix, uriIdx, suffix, fb, pfxSuffix, caveatNum, rules] specs
const [DD, TK, FM, DC] = [' detected', 'tracked ', 'formula', 'document'];
const URIS = [GH_URI, CLI_URI], DL = DD + ' in document layer', FE = ' (#REF!, #DIV/0!, #VALUE!, #NAME?, #N/A, #NUM!, #NULL!)';
const RULE_SPECS = {
  pdf_audit: ['pdf-audit', 0, 'pdf-audit', 'document.pdf', 'PDF-', '006', [
    ['001', 'PossibleOverlayRedactionLeak', 'Possible visual black-box overlay over live PDF text', 'e'],
    ['002', 'CanaryStringFoundInPdfBytes', 'Sensitive canary string still present in PDF byte streams', 'e'],
    ['003', 'ResidualPdfMetadata', 'Residual DocInfo or XMP metadata present in PDF', 'w'],
    ['004', 'IncrementalSaveHistory', 'Multiple %%EOF markers indicate incremental save history', 'w'],
    ['005', 'InteractiveAnnotationsOrForms', 'Unflattened annotations, AcroForm fields, or optional content layers', 'n'],
    ['006', 'StaticAuditCoverageCaveat', 'Encrypted, non-FlateDecode, invalid, or cap-exceeded PDF content could not be fully audited', 'n'],
  ]],
  ooxml_audit: ['ooxml-audit', 0, 'ooxml-audit', DDOC, 'OOXML-', '006', [
    ['001', 'ActiveContentOrDdeVector', `Active macros, ActiveX, DDE field codes, or external web ${FM}${DD}`, 'e'],
    ['002', 'ExternalRelationshipBeacon', 'External relationship beacon, remote template, or UNC/file target' + DD, 'e'],
    ['003', 'ArchiveOrXmlSecurityAnomaly', 'Zip-Slip path traversal, duplicate ZIP shadowing, or XML DTD/XXE declaration' + DD, 'e'],
    ['004', 'HiddenOrDeletedContentLeak', `Canary string, unaccepted ${TK}deletions, vanished text, veryHidden sheet, or invisible Unicode injection${DD}`, 'e'],
    ['005', 'ReviewNotesOrHiddenStructures', `Comments, speaker notes, hidden sheets/slides, embedded objects, or ${TK}insertions retained`, 'w'],
    ['006', 'MetadataCustomXmlOrIntegrityIssue', `Residual ${DC} properties, customXml, broken internal rels, Excel ${FM} errors, or uninspected entries`, 'n'],
  ]],
  quality: ['ooxml-verify', 0, 'quality-gate', 'document.xlsx', 'VERIFY-', '009', [
    ['001', 'CachedExcelFormulaError', `Cached Excel ${FM} error${FE}`, 'e'],
    ['002', 'ExcelCircularReference', `Circular ${FM} reference cycle${DD} in spreadsheet dependency graph`, 'e'],
    ['003', 'MissingFormulaCachedValue', 'Formula cell missing cached <v> value (stale-cache / zero-display risk)', 'e'],
    ['004', 'DanglingWorksheetReference', 'Formula references a worksheet name that does not exist in workbook.xml', 'e'],
    ['005', 'FormulaPatternBreakOrHardcodedOverride', `Numeric hardcoded plug or divergent ${FM} inside a consistent R1C1 ${FM} column/row`, 'w'],
    ['006', 'VolatileExcelFunction', `Formula uses a volatile Excel function (INDIRECT, OFFSET, NOW, TODAY, RAND, RANDBETWEEN, INFO, CELL)`, 'n'],
    ['007', 'UnresolvedTemplatePlaceholder', `Unresolved template placeholder ({{...}}, [TBD], [TODO], [INSERT ...], Lorem ipsum) found in ${DC}`, 'e'],
    ['008', 'BrokenInternalBookmarkLink', 'DOCX internal hyperlink anchor references a missing bookmark', 'e'],
    ['009', 'DocumentStructureOrSlideDensityIssue', 'Heading hierarchy skip, ragged/empty table, missing slide title, empty slide, or slide density overflow', 'w'],
    ['010', 'OutboundDeliveryReadinessReview', `Unaccepted ${TK}changes, comments, hidden slides, or speaker notes present before delivery`, 'w'],
    ['011', 'BrokenDefinedNameOrExternalWorkbookLink', 'Excel <definedName> contains #REF!/dangling worksheet target, or workbook links to external workbooks', 'e'],
    ['012', 'BrokenFieldCrossReferenceOrDuplicateDefinedTerm', 'DOCX REF/PAGEREF field targets a missing bookmark or defines the same quoted term multiple times', 'e'],
    ['013', 'PresentationAccessibilityOrMicroTextIssue', 'PPTX image missing WCAG alt-text (descr) or slide contains unreadable micro-text (<10pt)', 'w'],
    ['014', 'PresentationBrandFontDriftOrBrokenSlideLink', 'PPTX exceeds 3 explicit font families or contains a broken internal slide-jump hyperlink', 'w'],
  ]],
  diff: ['ooxml-diff', 0, 'semantic-diff', 'after.xlsx', 'DIFF-', '004', [
    ['001', 'FormulaHardcodedOverride', `Silent Excel ${FM} overwritten by hardcoded static value`, 'e'],
    ['002', 'IntroducedFormulaError', `New Excel ${FM} error${FE} introduced`, 'e'],
    ['003', 'SecurityDeltaEscalation', 'Revision introduces new OOXML security or outbound-leak risks', 'e'],
    ['004', 'SemanticDocumentChange', 'Material L3 structural or semantic change' + DD + ' between revisions', 'n'],
  ]],
  reconcile: ['ooxml-reconcile', 0, 'reconcile', 'target.pptx', 'RECONCILE-', '003', [
    ['001', 'CrossDocumentNumericMismatch', `Numeric KPI or metric in target deliverable contradicts source-of-truth ${DC} beyond tolerance`, 'e'],
    ['002', 'UngroundedNumericClaim', `Material numeric KPI claim in target deliverable has no matching value in source-of-truth ${DC}`, 'w'],
    ['003', 'SourceFormulaErrorOrMissingCache', 'Target numeric claim maps to a source-of-truth Excel cell with a cached error (#REF!/#DIV/0!) or missing cached <v>', 'e'],
  ]],
  pii: ['doc-pii-scan', 0, 'pii-scan', DDOC, 'PII-', '008', [
    ['001', 'PrivateKeyOrCloudCredential', 'Private key block, cloud/AI API token, or credentialed URI' + DL, 'e'],
    ['002', 'PaymentCardNumber', 'Luhn-verified payment card number (PAN)' + DL, 'e'],
    ['003', 'GovernmentNationalId', 'Validated U.S. SSN or GB 11643-1999 China Resident ID' + DL, 'e'],
    ['004', 'BankAccountIban', 'ISO 13616 Mod-97 verified bank IBAN' + DL, 'e'],
    ['005', 'JwtBearerToken', 'Signed JWT / Bearer token' + DL, 'w'],
    ['006', 'EmailAddress', 'Personal or corporate email address' + DL, 'w'],
    ['007', 'PhoneNumber', 'Formatted phone number' + DL, 'w'],
    ['008', 'InternalIpOrLocalUserPath', 'Internal RFC 1918 private IPv4 address or local user filesystem path' + DL, 'n'],
  ]],
  injection: ['doc-injection-scan', 0, 'injection-scan', DDOC, 'INJ-', '003', [
    ['001', 'InstructionOverrideOrRoleHijack', 'Direct or multilingual prompt instruction override / system role hijacking directive' + DD, 'e'],
    ['002', 'AgentToolOrExfiltrationHijack', 'Agent tool/shell hijacking, credential/prompt exfiltration directive, or external image beacon' + DD, 'e'],
    ['003', 'VisualOrLayerConcealment', 'Visually concealed text layer' + DD + ' (PDF 3 Tr invisible render mode, white-on-white, <=2pt micro-font, off-slide shape, opaque overlay, or uninspected PDF stream)', 'e'],
    ['004', 'UnicodeStealthObfuscation', 'Invisible Unicode Tag payload, Bidi Trojan Source control, or zero-width / variation-selector token splitting obfuscation' + DD, 'e'],
    ['005', 'DelimiterOrChatTemplateSpoof', 'LLM chat-template delimiter, XML trust-boundary escape, or explicit AI-directive framing tag' + DD, 'w'],
    ['006', 'HiddenEvaluationOrBiasManipulation', 'Automated LLM-judge, ATS resume, peer-review, or vendor-RFP ranking manipulation directive' + DD, 'w'],
  ]],
  prepare: ['doc-prepare', 1, 'safe-prepare', DDOC, 'GATE-', '001', [
    ['001', 'DocumentPreflightPolicyBlock', 'Document failed unified pre-flight security policy gate (active exploit, fake redaction, or strict zero-trust violation)', 'e'],
  ]],
  redline: ['doc-redline', 1, 'redline-audit', 'contract.docx', 'REDLINE-', '005', [
    ['001', 'UnacceptedTrackedChanges', `Unaccepted ${TK}insertions, deletions, moves, formatting changes, or workbook revision logs remain in the ${DC}`, 'w'],
    ['002', 'UnresolvedReviewComments', 'Unresolved review comments, threaded discussions, or unflattened PDF review annotations remain open', 'w'],
    ['003', 'MaterialCommercialValueRedlineShift', 'Tracked redline modifies a monetary amount, percentage, basis-point figure, or contractual duration/term', 'e'],
    ['004', 'LegalObligationPolarityFlip', 'Tracked redline reverses or weakens a legal/commercial obligation polarity (e.g., shall <-> shall not, exclusive <-> non-exclusive)', 'e'],
    ['005', 'SignoffHygieneAndAttributionTrail', 'Residual multi-author redline/comment trail, anonymous revision attribution, uninspected PDF streams, or multi-revision PDF incremental saves' + DD, 'w'],
    ['006', 'SensitiveDataOrInjectionInRedlineOrComment', `PII, secret credential, prompt-injection directive, or invisible Unicode stealth payload${DD} inside ${TK}changes or comments (Zero-Echo & Zero-Reinjection applied)`, 'e'],
  ]],
};

const expandRules = (spec) =>
  spec[6].map(([n, name, text, l]) => ({
    id: 'SOPHON-' + spec[4] + n,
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

const DEF_SCHEME = { https: 'hxxps', http: 'hxxp', ftp: 'fxp', file: 'fxle', ws: 'wxs', wss: 'wxss', sftp: 'sxtp', ssh: 'sxh', mcp: 'mxp' };
const DEF_VALS = new Set(Object.values(DEF_SCHEME));
function defangSchemeName(scheme) {
  const low = String(scheme || '').toLowerCase();
  if (low === 'unc') return 'UNC';
  if (Object.hasOwn(DEF_SCHEME, low)) return DEF_SCHEME[low];
  if (DEF_VALS.has(low) || low === 'file-scheme' || low === 'redacted-scheme') return low;
  if ((low.length > 25 && !(low.endsWith('-scheme') && low.length <= 32)) || SEC_SCH_RE.test(low)) return 'redacted-scheme';
  if (low.endsWith('-scheme')) return low;
  const parts = low.split(/([+.-])/);
  const ds = (seg) => {
    if (!seg) return '';
    if (seg === 'unc' || DEF_VALS.has(seg)) return seg;
    if (Object.hasOwn(DEF_SCHEME, seg)) return DEF_SCHEME[seg];
    let o = seg.replace(/[aeiou]/g, 'x');
    if (o.length >= 2 && o[1] !== 'x') o = `${o[0]}x${o.slice(2)}`;
    else if (parts.length === 1 && o.length === 1) o = 'x';
    return o;
  };
  return parts.length > 1 ? parts.map((p, i) => (i % 2 === 1 ? p : ds(p))).join('') : ds(low);
}

const [SP, DG, CE, SC, S24, IP6, PH, ZS_E, ZS_T, ZS_U] = [
  'https?|wss?|ftp|sftp|ssh|mcp|file',
  'javascript|vbscript|data|blob',
  '(?:&#0*58;?|&#x0*3a;?|&colon;|:)',
  '[A-Za-z][A-Za-z0-9+.-]+',
  '[A-Za-z][A-Za-z0-9+.-]{1,24}',
  '[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}',
  '\\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\\]',
  '(?:[:/?#\\\\,;)\\]}|]|$)',
  '(?:[/\\\\]|[?#][^\\s"\'])',
  '[^\\s"\'<>/?#',
];
const re = (p, f = 'i') => new RegExp(p, f), inc = (a, b) => a.includes(b), mn = Math.min, sw = (a, b, i) => a.startsWith(b, i), PQ = '/\\?#', CL = ')]}|', QQ = '"\'';
const BEACON_SCHEME_LABEL_RE = re(`^(?:${SP}|${DG}|smb|dav|webdav|mailto|tel|ldaps?|postgresql|mysql|mongodb|redis)$`);
const OPAQUE_SAFE_SCHEME_RE = re(`^(?:${DG}|mailto|tel|urn|about|jar|mhtml|ms-[a-z0-9-]{1,20}):$`);
const SAFE_URI_PROTOCOL_RE = /^[a-z][a-z0-9+.-]{0,24}:$/i;
const SAFE_IPV6_HOST_RE = /^\[[0-9A-Fa-f:.]{2,45}\]$/;
const SAFE_DNS_HOST_CHARS_RE = /^[A-Za-z0-9._-]+$/;
const JWT_HOST_RE = /(?:^|\.)eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}/i;
const SEC_HOST_RE = /^(?:sk-|gh[pousr]_|github_pat_|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-|npm_|pypi-|hf_|r8_|sq0[a-z]{3}-|pk_(?:live|test)_|rk_(?:live|test)_)|-(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{16,})|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-)/i;
const SEC_SCH_RE = /(?:^|[+_.-])(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{10,64})|gh[pousr]_[a-z0-9_]{12,64}|github_pat_[a-z0-9_]{12,96}|xox[abceprs]-|glpat-|sq0[a-z]{3}-|aiza[a-z0-9_-]{12,64}|eyj[a-z0-9_-]{8,128}\.eyj)|(?:^|[^a-z0-9])(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?![a-z0-9])|(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?=https?|wss?|ftp|sftp|ssh|mcp|file|-scheme|$)/i;
const splitSch = (raw) => {
  if (SEC_SCH_RE.test(raw)) return ['', raw, 1];
  let k = raw.lastIndexOf('_') + 1;
  while (k < raw.length && /[0-9+.-]/.test(raw[k])) k++;
  return raw.length - k >= 2 && /[A-Za-z]/.test(raw[k]) ? [raw.slice(0, k), raw.slice(k), 0] : null;
};
const qStartAt = (s, p, uS, l = s.length) => {
  const oq = s[p];
  if (p >= l || !inc(QQ, oq)) return -1;
  let q = p;
  while (q < l && inc(QQ, s[q])) q++;
  const c0 = s[q];
  if (q >= l || c0 === ' ' || inc(',;)]}!?>', c0)) return -1;
  if (c0 === '<' && uS > 0 && s[uS - 1] === oq && q === p + 1) return -1;
  if (inc(':.', c0) && (q + 1 >= l || inc(' "\'<>.,;)]}!?', s[q + 1]))) return -1;
  return q;
};
const qEndAt = (s, a, uS, qc) => {
  const qs = qStartAt(s, a, uS);
  if (qs < 0) return -1;
  if (qs >= qc.e) { let q = qs; while (q < s.length && !inc(' <>', s[q])) q++; qc.e = q; qc.a = rfindAt(s, qs, q); qc.d = {}; }
  let qe = qs;
  while (qe < qc.e && !inc(QQ, s[qe])) qe++;
  qe = splitBalancedEnd(s, qs, qe, mn(qc.a, qe - 1), null);
  if (qe <= qs) return -1;
  let cq = qe;
  while (cq < qc.e && inc(QQ, s[cq])) cq++;
  if (cq > qe && cq < qc.e && hasCmPg(s, cq, qc.e, qc.d, 1)) {
    const x = splitBalancedEnd(s, cq, qc.e, qc.a, null);
    if (x > cq) qe = x;
  } else if (cq > qe && !(uS > 0 && s[uS - 1] === s[a])) qe = cq;
  return qe;
};
const qHasPath = (r, b) => inc(r, '@') || inc(r, '/') || (b && inc(r, '\\')) || (() => { const i = r.indexOf(':'); const t = i >= 0 ? r.slice(i + 1).replace(/['"]+$/, '') : ''; return Boolean(t && !/^\d{1,5}$/.test(t)); })();
const isCmGt = (s, g, f) => { let k = g - (g > f && s[g - 1] === '!' ? 1 : 0), d = 0; while (k > f && s[k - 1] === '-') { k--; d++; } return d >= 2; };
const hasCmPg = (s, p, lim, fb, at) => {
  let q = p;
  if (q < lim && inc(')]}', s[q])) {
    if (q < (fb.co || 0)) return true;
    if (q < (fb.cl || 0)) return false;
    while (q < lim && inc(')]}', s[q])) q++;
    if (q >= lim) { if (q > (fb.cl || 0)) fb.cl = q; return false; }
  }
  const c = s[q];
  if (q < lim && inc(at ? '-|~' : '-|', c)) {
    const okK = c + 'o';
    if (q < (fb[okK] || 0)) { if (q > p && q > (fb.co || 0)) fb.co = q; return true; }
    if (q >= (fb[c] || 0)) {
      let k = q;
      while (k < lim && s[k] === c) k++;
      const rE = k;
      const ok =
        c === '~'
          ? rE - q >= 2
          : (c === '|' || rE - q >= 2) &&
            ((c === '-' && s[k] === '!' && k++), k < lim && inc('>~', s[k]) && (() => { while (k < lim && inc('>~', s[k])) k++; return true; })());
      if (ok && k < lim && !AFTER_DELIM_SCHEME_RE.test(s.slice(k, mn(lim, k + 13)))) {
        const cap = c === '|' ? rE : rE - 1;
        if (cap > (fb[okK] || 0)) fb[okK] = cap;
        if (q > p && q > (fb.co || 0)) fb.co = q;
        return true;
      }
      if (k > (fb[c] || 0)) fb[c] = k;
    }
  }
  if (q > p && q > (fb.cl || 0)) fb.cl = q;
  return false;
};
const WHATWG_SPECIAL_PROTO_RE = /^(?:https?|wss?|ftp|file):$/i;
const BIDI_BLK_RE = /[\u0590-\u08ff\ufbb2-\ufbc1\ufe73\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u;
const BIDI_NON_RAL_RE =
  /[\p{Mn}\u0606\u0607\u0609\u060a\u060c\u060e\u060f\u0660-\u066c\u06de\u06e9\u06f0-\u06f9\u07f6-\u07f9\u{1091f}\u{10b39}-\u{10b3f}\u{10d30}-\u{10d49}\u{10d6e}\u{10e60}-\u{10e7e}\u{10ed0}-\u{10ed8}\u{1eef0}\u{1eef1}]/u;
const BIDI_AN_RE = /[\u0660-\u0669\u066b\u066c\u{10d30}-\u{10d49}\u{10e60}-\u{10e7e}]/u;
const BIDI_LM_ON_RE = /[\u02b9\u02ba\u02c6-\u02cf\u02ec\u0374\u2e2f\ua67f\ua717-\ua71f\ua788]/;
const BIDI_U14_L_RE = /[\u061d\u0870-\u088e\u0898-\u089f\u08b5\u08c8-\u08d2\u0c3c\u0cbf\u0cc6\u0ece\u1810-\u1819\u1ac1-\u1ace\u1dfa\ufbc2\u{11a07}\u{11a08}\u{11c3f}]/u;

function isValidPunycodeBidi(body) {
  const fl = Math.floor, d = body.lastIndexOf('-'), out = [];
  for (let j = 0; j < d; j++) out.push(body.charCodeAt(j));
  let n = 128, i = 0, bias = 72, idx = d > 0 ? d + 1 : 0;
  while (idx < body.length) {
    const oldi = i;
    for (let w = 1, k = 36; ; k += 36) {
      if (idx >= body.length) return false;
      const c = body.charCodeAt(idx++), dig = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : -1;
      if (dig < 0 || dig > fl((0x7fffffff - i) / w)) return false;
      i += dig * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (dig < t) break;
      w *= 36 - t;
    }
    let dt = oldi ? (i - oldi) >> 1 : fl(i / 700), k2 = 0;
    dt += fl(dt / (out.length + 1));
    while (dt > 455) { dt = fl(dt / 35); k2 += 36; }
    bias = k2 + fl((36 * dt) / (dt + 38));
    n += fl(i / (out.length + 1));
    if (n > 0x10ffff) return false;
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  if (!out.length) return false;
  const sfc = String.fromCodePoint;
  const isR = (ch) => BIDI_BLK_RE.test(ch) && !BIDI_NON_RAL_RE.test(ch);
  const isEn = (cp) => (cp >= 48 && cp <= 57) || (cp >= 0x6f0 && cp <= 0x6f9) || (cp >= 0x102e1 && cp <= 0x102fb);
  const isNsm = (ch) => /[\p{Mn}\p{Me}]/u.test(ch) && !BIDI_U14_L_RE.test(ch);
  let hasBidi = 0, hasEn = 0, hasAn = 0, hasL = 0, u14R = 0;
  for (const cp of out) {
    const ch = sfc(cp), inBlk = BIDI_BLK_RE.test(ch), isAn = inBlk && BIDI_AN_RE.test(ch), isU14 = BIDI_U14_L_RE.test(ch);
    if ((inBlk && !isU14 && !BIDI_NON_RAL_RE.test(ch)) || isAn) hasBidi = 1;
    if ((cp >= 0x10f70 && cp <= 0x10f81) || (cp >= 0x10f86 && cp <= 0x10f89)) u14R = 1;
    if (isAn) hasAn = 1;
    if (isEn(cp)) hasEn = 1;
    if (isU14 || (!inBlk && /[\p{L}\p{Mc}]/u.test(ch) && !BIDI_LM_ON_RE.test(ch))) hasL = 1;
  }
  if (!hasBidi) return true;
  if (hasL || (hasEn && hasAn) || !isR(sfc(out[0]))) return false;
  let e = out.length - 1;
  while (e >= 0 && isNsm(sfc(out[e]))) e--;
  if (e < 0) return false;
  const ec = out[e], ce = sfc(ec);
  if (!(isR(ce) || BIDI_AN_RE.test(ce) || isEn(ec))) return false;
  if (u14R) {
    const u = [];
    for (const cp of out) {
      if (cp === 0x200c || cp === 0x200d || cp === 0x2d || (cp >= 0x10f70 && cp <= 0x10f89)) continue;
      const ch = sfc(cp);
      if (!isNsm(ch) && !inc(u, ch)) u.push(ch);
    }
    const pfx = hasAn ? '\u0627\u0660' : '\u0627';
    for (let k = 0; k < u.length; k += 8) {
      try { new URL(`https://${pfx}${u.slice(k, k + 8).join('')}\u0627.com/`); } catch { return false; }
    }
  }
  return true;
}

function classifyHost(host, checkBidi = true) {
  if (!host) return 'invalid';
  if (sw(host, '[')) return SAFE_IPV6_HOST_RE.test(host) ? 'ok' : 'invalid';
  if (!SAFE_DNS_HOST_CHARS_RE.test(host)) return 'invalid';
  const lbls = host.split('.');
  for (const lbl of lbls) {
    if (sw(lbl, 'xn--')) {
      if (lbl.length <= 4 || lbl.endsWith('-')) return 'invalid';
      if (checkBidi && !isValidPunycodeBidi(lbl.slice(4))) return 'invalid';
    }
  }
  if (host.length > 253 || JWT_HOST_RE.test(host)) return 'oversized';
  for (const lbl of lbls) {
    if (lbl.length > 63 || SEC_HOST_RE.test(lbl) || (inc(lbl, '_') && lbl !== 'sophon_untrusted_document' && lbl !== '_fence_')) return 'oversized';
  }
  return 'ok';
}

function redactSingleTarget(raw) {
  const s = stripSarifInvisible(raw, 0);
  if (!s) return RD;
  if (s === RD || s === RT) return s;
  const cm = /^([A-Za-z][A-Za-z0-9+.-]{0,24}):\/\/\[redacted\]$/i.exec(s);
  if (cm) {
    if (/^unc$/i.test(cm[1])) return 'UNC://' + RD;
    const ls = cm[1].toLowerCase();
    return SAFE_URI_PROTOCOL_RE.test(`${ls}:`) && !SEC_SCH_RE.test(ls) ? `${ls}://${RD}` : RT;
  }
  if (sw(s, '\\\\') || sw(s, '//')) return 'UNC://' + RD;
  const norm = re(`^(?:${SP}):`).test(s)
    ? s.replace(/\\/g, '/').replace(re(`^(${S24}):\\/*`), '$1://')
    : re(`^${S24}:[\\\\/]{2,}`).test(s)
      ? s.replace(/\\/g, '/').replace(re(`^(${S24}):\\/+`), '$1://')
      : s;
  if (/^file:/i.test(norm)) return 'file://' + RD;
  if (/^data:/i.test(norm)) return 'data:' + RD;
  let parseNorm = norm;
  const schSep = norm.indexOf('://');
  if (schSep > 0) {
    const authStart = schSep + 3;
    let authEnd = norm.length;
    for (let i = authStart; i < norm.length; i += 1) {
      const ch = norm[i];
      if (ch === '/' || ch === '?' || ch === '#') {
        authEnd = i;
        break;
      }
    }
    const lastAt = norm.lastIndexOf('@', authEnd - 1);
    const hostStart = lastAt >= authStart ? lastAt + 1 : authStart;
    let hostPortRaw = norm.slice(hostStart, authEnd);
    if (!hostPortRaw || /[^\x21-\x7e]|%/.test(hostPortRaw)) return RT;
    if (hostPortRaw.endsWith(':') && (!sw(hostPortRaw, '[') || hostPortRaw.endsWith(']:'))) {
      hostPortRaw = hostPortRaw.slice(0, -1);
    }
    if (!hostPortRaw || sw(hostPortRaw, ':')) return RT;
    parseNorm = norm.slice(0, authStart) + hostPortRaw + norm.slice(authEnd);
  }
  try {
    const u = new URL(parseNorm);
    if (u.protocol && u.hostname) {
      if (!SAFE_URI_PROTOCOL_RE.test(u.protocol) || SEC_SCH_RE.test(u.protocol.slice(0, -1))) return RT;
      const hostLower = u.hostname.toLowerCase();
      const hc = classifyHost(hostLower, WHATWG_SPECIAL_PROTO_RE.test(u.protocol));
      if (hc === 'invalid') return RT;
      if (hc === 'oversized') return `${u.protocol}//${RD}`;
      const safeHost = hostLower.replace(FENCE_RE, '_fence_');
      return `${u.protocol}//${safeHost}${u.port ? ':' + u.port : ''}`;
    }
    if (u.protocol && OPAQUE_SAFE_SCHEME_RE.test(u.protocol)) return u.protocol + RD;
  } catch {}
  return RT;
}

const scrubFrag = (v) =>
  stripSarifInvisible(v, 240).replace(/</g, '(').replace(/>/g, ')').replace(FENCE_RE, '_FENCE_');

export function redactBeaconUri(raw) {
  const s = stripSarifInvisible(raw, 0);
  const m = /^([A-Za-z0-9_.-]{1,64}):\s+(.+)$/.exec(s);
  if (m && !BEACON_SCHEME_LABEL_RE.test(m[1])) {
    return `${scrubFrag(m[1])}: ${scrubFrag(redactSingleTarget(m[2]))}`;
  }
  const idx = s.indexOf(' -> ');
  if (idx !== -1) {
    const lhs = s.slice(0, idx).trim();
    if (lhs && !inc(lhs, ':') && !sw(lhs, '//') && !sw(lhs, '\\\\')) {
      return `${scrubFrag(defangSarifText(lhs, 120))} -> ${scrubFrag(redactSingleTarget(s.slice(idx + 4)))}`;
    }
  }
  return scrubFrag(redactSingleTarget(s));
}

const DG_EX = re(`^(?:${DG})$`), SP_END = re(`(?<![A-Za-z])(?:${SP})$`);
const isPortH = (s, h, f, k) => f > h && f - h <= 63 && k - f <= 6 && /^[0-9]{1,5}$/.test(s.slice(f + 1, k)) && /^[A-Za-z0-9-]+$/.test(s.slice(h, f));
const STOP_RE = /[\s"'<>]/g;
const AFTER_DELIM_SCHEME_RE = re(`^[,;]?(?:${SP}|mailto):`);
const PLAIN_HOST_RE = re(`^(?:(?:[A-Za-z0-9-]+\\.)+[A-Za-z]{2,63}|(?:\\d{1,3}\\.){3}\\d{1,3}|localhost|\\[${IP6}\\])(?::\\d{1,5})?$`);
const ALREADY_DEF_PREFIX_RE = /(?:^|[^A-Za-z0-9])(?:hxxps?|wxss?|fxp|fxle|sxtp|sxh|mxp|UNC|redacted-scheme|[a-z][a-z0-9+.-]{0,24}-scheme):\/\/$/i;
const OUTER_URL_RE = re(`(?:(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\\\/]{2,}|(?<![A-Za-z])(?:(?:${SP}):[\\\\/]*|(?:${DG})${CE})|(?<![A-Za-z0-9/\\\\])[\\\\/]{2,})`, 'gi');
const INNER_ANGLE_URL_RE = re(`^(?:<*(?:(?:!--|--)\\|*|\\|+))?(?:\\/\\/|\\\\\\\\|(?:${SP}):[\\\\/]|(?:${DG})${CE}|${SC}:[\\\\/]{2})`);
const SAFE_HTML_RE = /^(?:<(?:br|hr)\s*\/?>|<\/(?:p|div|span|a|td|th|li|code|pre|h[1-6])>)/i;
const CHAIN_CC_RE = re(`^(\\d{1,5}|${PH})(?=[<>])`);
const TRUNC_SCHEME_RE = re(`(?<![A-Za-z])(?:(?:${SP}|${DG}):|${SC}:\\/\\/)`);
const DATA_SCH_RE = re(`^(?:${DG})${CE}$`);
const INNER_SCHEME_RE = re(`^(?:(?:${SP}):|${SC}:[\\\\/]{2,})`);

function isAtHostStart(s, idx, stop) {
  if (idx >= stop) return false;
  const ch = s[idx], cp = ch.charCodeAt(0);
  if ((cp >= 48 && cp <= 57) || (cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122) || cp === 95) return true;
  if (ch === '%') return idx + 2 < stop && /[0-9A-Fa-f]{2}/.test(s.slice(idx + 1, idx + 3));
  if (ch === '[') return idx + 1 < stop && /[0-9A-Fa-f:]/.test(s[idx + 1]);
  if (inc('/\\', ch) || (inc('?#', ch) && idx + 1 < stop) || (ch === ':' && idx + 1 < stop && s[idx + 1] >= '0' && s[idx + 1] <= '9')) return true;
  return cp >= 0xa0 && !/\s/.test(ch);
}

const EMAIL_DOM_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const AT_HOST_PREFIX_RE =
  re(`^(?:\\[${IP6}(?:%[A-Za-z0-9._~-]{1,32})?\\](?::\\d{1,16})?|(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_\\p{L}\\p{M}\\p{N}])(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_.\\-\\p{L}\\p{M}\\p{N}]){0,252}(?::\\d{1,16})?)`, 'u');

function scanAuthAt(s, f, stop, memo) {
  if (AFTER_DELIM_SCHEME_RE.test(s.slice(f, mn(stop, f + 12)))) return -1;
  if (memo && memo.s !== -1 && memo.s <= f && f < memo.e && memo.e <= stop) return memo.p >= f ? memo.p : -1;
  let last = -1, lc = -1, ca = -1, ne = -1, bd = 0, k = f;
  for (; k < stop; k++) {
    const ck = s[k];
    if (inc('/\\?', ck) || (ck === ']' && k + 1 < stop && s[k + 1] === '(')) break;
    if (ck === '#') { if (!bd && last >= f) break; continue; }
    if (last >= f && inc(',;()[]{}|', ck) && k + 1 < stop && s[k + 1] !== ',' && s[k + 1] !== ';' && (AFTER_DELIM_SCHEME_RE.test(s.slice(k + 1, mn(stop, k + 13))) || INNER_SCHEME_RE.test(s.slice(k + 1, mn(stop, k + 70))))) break;
    if (ck === '[') bd++;
    else if (ck === ']') { if (bd > 0) bd--; }
    else if (ck === ':') lc = k;
    else if (ck === '@' && isAtHostStart(s, k + 1, stop)) {
      last = k; ca = lc;
      const hm = AT_HOST_PREFIX_RE.exec(s.slice(k + 1, mn(stop, k + 781)));
      if (hm) {
        const h = hm[0], cd = h.endsWith('.') ? h.slice(0, -1) : h, he = k + 1 + h.length;
        const truncOk = he < stop && s[he] === '\u2026' && /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(h) && /[A-Za-z]/.test(h) && !/\.\.|[A-Za-z0-9-]{64}|^0x[0-9a-f]+$/i.test(h);
        if (!truncOk && (h[0] === '[' || (!EMAIL_DOM_RE.test(cd) && (/[^\x00-\x7f]/.test(h) || h.length >= 2)))) ne = k;
      }
    }
  }
  if (memo) { memo.s = f; memo.e = k; memo.p = last; memo.c = ca; memo.t = k < stop && (inc('/\\', s[k]) || (inc('?#', s[k]) && k + 1 < stop)); memo.n = ne; }
  return last;
}

const hasAlphaRun = (s, idx) => {
  let k = idx - 1, a = -1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(s[k])) { if (/[A-Za-z]/.test(s[k])) a = k; k--; }
  return a >= 0 ? idx - a : 0;
};
const hasPreSpTok = (s, idx) => {
  for (let k = idx - 1, lim = Math.max(0, idx - 260); k >= lim; k--) {
    const c = s[k];
    if (c === ':') return SP_END.test(s.slice(Math.max(0, k - 8), k));
    if (inc('/\\?#"\'<>)]}|', c) || /\s/.test(c)) return false;
  }
  return false;
};
const cpLen = (s, a, b) => {
  let c = 0;
  for (let i = a; i < b; i++) { const u = s.charCodeAt(i); if (u >= 0xd800 && u <= 0xdbff && i + 1 < b && s.charCodeAt(i + 1) >= 0xdc00 && s.charCodeAt(i + 1) <= 0xdfff) i++; c++; }
  return c;
};

const isAlphaSchPfx = (s, idx) => {
  if (idx <= 0 || s[idx - 1] < '0' || s[idx - 1] > '9') return false;
  let k = idx - 1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(s[k])) k--;
  return /[A-Za-z]/.test(s[k + 1] || '');
};

function rfindAt(s, start, end) {
  for (let k = end - 1; k >= start; k--) if (s.charCodeAt(k) === 64) return k;
  return -1;
}

const defLen = (s, i) => (s[i] === '[' ? (sw(s, DM, i) ? 20 : s.startsWith('[img:' + DM.slice(1), i) ? 24 : 0) : 0);
const isPCh = (s, p, l) => p < l && (inc('/\\', s[p]) || (inc('?#', s[p]) && p + 1 < l));
function sCl(s, p, l, fb, aT = 0, aP = 0) {
  if (fb) { if (fb.fl !== l || fb.fp !== aP) { fb.f = -1; fb.fl = l; fb.fp = aP; } if (p < fb.f) return -1; }
  while (p < l) {
    const pr = p;
    while (p < l && (inc(')]|}', s[p]) || (aT && s[p] === '~') || (aP && inc(',;.!', s[p])))) {
      if (s[p] === ']' && p + 1 < l && s[p + 1] === '(') { if (fb && p > fb.f) fb.f = p; return -1; }
      p++;
    }
    const dl = defLen(s, p);
    if (dl) { p += dl; continue; }
    if (p < l && s[p] === '>') { while (p < l && s[p] === '>') p++; continue; }
    if (p < l && s[p] === '<') {
      let g = p + 1;
      while (g < l && !inc('><"\'/\\?#', s[g])) g++;
      if (g < l && s[g] === '>') { p = g + 1; continue; }
      if (g < l && s[g] === '<') {
        let cm = fb && fb.cm;
        if (!fb || !cm || fb.cl !== l || p < fb.cb) {
          const b = fb && fb.b !== undefined && fb.b <= p ? fb.b : p;
          cm = new Map(); const st = [];
          for (let q = b; q < l; q++) {
            const c = s[q];
            if (inc('"\'/\\?#', c)) st.length = 0;
            else if (c === '<') st.push(q);
            else if (c === '>' && st.length) cm.set(st.pop(), q + 1);
          }
          if (fb) { fb.cm = cm; fb.cl = l; fb.cb = b; }
        }
        const ca = cm.get(p);
        if (ca !== undefined) { p = ca; continue; }
      }
      if (fb && p > fb.f) fb.f = p;
      return -1;
    }
    if (p === pr) break;
  }
  if (isPCh(s, p, l)) return p;
  if (fb && p > fb.f) fb.f = p;
  return -1;
}
const pGtT = (s, a, l, fb) => sCl(s, a, l, fb, 1);
function pGtP(s, a, l, fb) {
  if (fb.pfl !== l) { fb.pf = -1; fb.pfl = l; }
  if (a < fb.pf) return -1;
  let k = a;
  while (k < l && s[k] === '|') k++;
  if (k >= l || s[k] !== '>') { if (k > fb.pf) fb.pf = k; return -1; }
  while (k < l && s[k] === '>') k++;
  const r = sCl(s, k, l, fb, 1);
  if (r === -1 && fb.f > fb.pf) fb.pf = fb.f;
  return r;
}
const eAuthEnd = (s, st, l, fb) => (st > 0 && inc('/\\', s[st - 1]) ? ((p) => (p > st ? p : -1))(sCl(s, st, l, fb, 1)) : -1);
function chkMisP(s, nc, l, fb, tf) {
  let pk = nc;
  while (pk < l && inc(',;.!', s[pk])) pk++;
  if (pk >= l) return false;
  const c = s[pk];
  if (inc('/\\', c) || (inc('?#', c) && pk + 1 < l && !inc('"\'', s[pk + 1]))) return true;
  if (c === '|' && pGtP(s, pk, l, fb) !== -1) return true;
  if ((c === '<' || c === '>' || defLen(s, pk)) && sCl(s, pk, l, fb, 1) !== -1) return true;
  if (tf && c === '~' && pk >= tf.f) {
    let tk = pk;
    while (tk < l && !inc('"\'/\\?#', s[tk])) tk++;
    if (tk > pk && s[tk - 1] === '~' && tk < l && (inc('/\\', s[tk]) || (inc('?#', s[tk]) && tk + 1 < l && !inc('"\'', s[tk + 1])))) return true;
    if (tk > tf.f) tf.f = tk;
  }
  return false;
}

function neutralizeSarifAngles(s) {
  if (!inc(s, '<') && !inc(s, '>')) return s;
  let out = '', cur = 0, i = 0, nuS = -2, nuE = -2, nLt = -2, nGt = -2;
  const n = s.length, memo = { s: -1, e: -1, p: -1, c: -1, t: false, n: -1 };
  while (i < n) {
    while (i < n && s[i] === ' ') i++;
    const rS = i;
    while (i < n && s[i] !== ' ') i++;
    const rE = i;
    if (rE - rS < 4) continue;
    let lE = rS;
    while (lE < rE && s[lE] === '<') lE++;
    let uS = rS, oS = -1, oE = -2, oLt = false, oCP = rS, oInA = true, oCl = false, ob = 0, op = 0, oc = 0, oHs = rS, oHd = false, oFc = -1, oAt = false, oCo = -1, oDo = -1, oNc = -1, oPm = -1, oPo = false, oEA = -2, rAt = -2, rNAt = -2, rNOc = -2, rPc = -2;
    const pFb = { f: -1, b: rS };
    memo.s = -1;
    const cont = (p) => scanAuthAt(s, p, rE, memo) >= p && (memo.c >= p || memo.t || memo.n >= p);
    const seekUrl = (from) => {
      if (nuS !== -1 && nuS < from) {
        OUTER_URL_RE.lastIndex = from;
        let um, ns = -1;
        while ((um = OUTER_URL_RE.exec(s)) !== null) {
          if (um[1]) { const sp = splitSch(um[1]); if (!sp) { OUTER_URL_RE.lastIndex = um.index + um[1].length + 1; continue; } ns = um.index + sp[0].length; break; }
          if (DATA_SCH_RE.test(um[0]) && isAlphaSchPfx(s, um.index)) continue;
          ns = um.index; break;
        }
        nuS = um ? ns : -1;
        nuE = um ? um.index + um[0].length : -1;
      }
    };
    const initO = (a, b) => {
      oS = a; oE = b; oLt = a > rS && s[a - 1] === '<';
      oCP = b; oInA = !DATA_SCH_RE.test(s.slice(a, b)); oCl = false; ob = op = oc = 0; oHs = b; oHd = false; oAt = false; oFc = oCo = oDo = oNc = oPm = oUpc = oUpcE = oCmtE = -1; oPo = false; oEA = -2;
    };
    const gEA = () => (oEA === -2 ? (oEA = eAuthEnd(s, oE, rE, pFb)) : oEA);
    const oDone = (k) => !oHd && k > oHs && k - oHs <= 260 && PLAIN_HOST_RE.test(s.slice(oHs, k));
    const oOrph = (k) => { if (k < oCo) return true; if (!oInA || oFc === -1 || oDone(k) || (!oHd && isPortH(s, oHs, oFc, k))) return false; const e = sCl(s, k, rE, pFb, 1, 1); if (e !== -1) { oCo = e; return true; } return false; };
    const oMis = (k) => {
      if (!(ob || op || oc) || k + 1 >= rE) return false;
      if (oNc <= k) { oNc = k + 1; while (oNc < rE && inc(')]}', s[oNc])) oNc++; }
      if (oNc >= rE) return false;
      const nc = s[oNc];
      if (nc === '?') return oNc + 1 < rE && !inc('"\'', s[oNc + 1]);
      if (nc === '|') return pGtP(s, oNc, rE, pFb) !== -1;
      if (nc === '<' || nc === '>') return sCl(s, oNc, rE, pFb, 1) !== -1;
      if (inc(',;.!', nc)) { if (oPm !== oNc) { oPm = oNc; oPo = chkMisP(s, oNc, rE, pFb, null); } return oPo; }
      return !inc('"\'', nc) && !AFTER_DELIM_SCHEME_RE.test(s.slice(oNc, mn(rE, oNc + 13)));
    };
    let oPe = -1, oUpc = -1, oUpcE = -1, oCmtE = -1;
    const oDf = {};
    const oOrphOk = (k) => oAt || (oInA && oFc >= 0 && !oDone(k) && !(!oHd && isPortH(s, oHs, oFc, k)));
    const oCmt = (k) => {
      if (k < oUpcE || k < oCmtE) return true;
      if (k + 1 < (oDf.cl || 0)) return false;
      let pk = k + 1;
      while (pk < rE && inc(')]}', s[pk])) pk++;
      const np = pk < rE && s[pk] === '|';
      if (!(oOrphOk(k) || (np && !oInA)) || !hasCmPg(s, pk, rE, oDf, 0)) {
        if (pk > k + 1 && pk > (oDf.cl || 0)) oDf.cl = pk;
        return false;
      }
      if (np) { oUpc = k; oUpcE = pk; }
      else if (pk > oCmtE) oCmtE = pk;
      return true;
    };
    const oPg = (k) => { if (oInA && !oOrphOk(k)) return false; if (k >= oPe) { let p = k; while (p < rE && s[p] === '|') p++; oPe = p; } return oPe < rE && s[oPe] === '>' && oPe + 1 < rE && !AFTER_DELIM_SCHEME_RE.test(s.slice(oPe + 1, mn(rE, oPe + 14))); };
    const advClose = (lim) => {
      while (oCP < lim && !oCl) {
        const ch = s[oCP];
        if (ch === '"' || ch === "'") {
          if (oCP === oE) { const qk = qStartAt(s, oCP, oS, rE); if (qk > oCP) { oCP = qk; oHd = true; continue; } }
          else if (hasCmPg(s, oCP + 1, rE, oDf, 0)) { oHd = true; oCP++; continue; }
          oCl = true; break;
        }
        if (oInA) {
          if (ch === '@') { oHs = oCP + 1; oHd = false; oFc = -1; oAt = true; }
          else if (ch === ':') { if (oFc === -1) oFc = oCP; }
          else if (inc('/\\?', ch)) { if (oOrphOk(oCP)) oAt = true; oInA = false; }
          else if (ch === '#' && !ob) {
            if (rAt === -2) rAt = rfindAt(s, rS, rE);
            if (oCP >= gEA() && (rAt <= oCP || (oDone(oCP) && !cont(oCP + 1)))) { if (oOrphOk(oCP)) oAt = true; oInA = false; }
            else oHd = true;
          }
        }
        const dl = defLen(s, oCP);
        if (dl) { const te = oCP + dl; if (te >= oDo) { const ek = sCl(s, te, rE, pFb, 1); if (ek > oDo) oDo = ek; } oCP = te; oHd = true; continue; }
        if (ch === '[') ob++;
        else if (ch === '(') op++;
        else if (ch === '{') oc++;
        else if (ch === ']' && ob > 0) ob--;
        else if (ch === ')' && op > 0) op--;
        else if (ch === '}' && oc > 0) oc--;
        else if (ch === ']' || ch === ')' || ch === '}' || (ch === '|' && !ob && !op && !oc)) {
          const isMd = ch === ']' && oCP + 1 < rE && s[oCP + 1] === '(';
          if (ch === '|' && (pGtP(s, oCP, rE, pFb) !== -1 || oPg(oCP))) { oHd = true; oCP++; continue; }
          if (!isMd && (oCP < oDo || (oInA && oCP < gEA()) || (ch !== '|' && (oMis(oCP) || oOrph(oCP) || oCmt(oCP))))) { oHd = true; oCP++; continue; }
          if (rAt === -2) rAt = rfindAt(s, rS, rE);
          if (!oInA || rAt <= oCP || isMd || (oDone(oCP) && !cont(oCP + 1))) { oCl = true; break; }
          oHd = true;
        }
        oCP++;
      }
    };
    const ensureUrl = (tIdx) => {
      if (oE === -2) {
        seekUrl(uS);
        if (nuS !== -1 && nuE <= rE) initO(nuS, nuE); else oE = -1;
      }
      while (oE !== -1 && oE <= tIdx) {
        seekUrl(oCP);
        advClose(nuS !== -1 && nuS < tIdx ? nuS : tIdx);
        if (oCl) {
          seekUrl(oCP + 1);
          if (nuS !== -1 && nuE <= tIdx) { initO(nuS, nuE); continue; }
          break;
        }
        if (nuS !== -1 && nuS < tIdx) {
          if (oInA && nuE <= tIdx) { initO(nuS, nuE); continue; }
          seekUrl(nuE);
          advClose(tIdx);
          if (oCl) continue;
        }
        break;
      }
    };
    let pos = Math.max(rS + 1, lE);
    if (nLt !== -1 && nLt < pos) nLt = s.indexOf('<', pos);
    const isPl = (endIdx, allowRed = false) => {
      const ts = endIdx > oE && endIdx - oE <= 260 ? s.slice(oE, endIdx) : '';
      return Boolean(ts) && (PLAIN_HOST_RE.test(ts) || (allowRed && ts === '[redacted]' && ALREADY_DEF_PREFIX_RE.test(s.slice(Math.max(rS, oE - 16), oE))));
    };
    const isInAng = (a, b) => {
      if (INNER_ANGLE_URL_RE.test(s.slice(a, mn(b, a + 70)))) return true;
      if (a + 70 >= b) return false;
      let p = a;
      while (p < b && s[p] === '<') p++;
      if (sw(s, '!--', p)) p += 3;
      else if (sw(s, '--', p)) p += 2;
      while (p < b && s[p] === '|') p++;
      if (p >= b) return false;
      if (INNER_ANGLE_URL_RE.test(s.slice(p, mn(b, p + 70)))) return true;
      if (!/[A-Za-z]/.test(s[p])) return false;
      let q = p + 1;
      while (q < b && /[A-Za-z0-9+.-]/.test(s[q])) q++;
      return q > p + 1 && q + 2 < b && s[q] === ':' && inc('/\\', s[q + 1]) && inc('/\\', s[q + 2]);
    };
    const RE_CT = re(`^(?:\\(\\/?_INST_\\)|\\(\\(\\/?_SYS_\\)\\)|\\[DEFANGED_DELIMITER\\]|\\[defanged-uri:[a-z0-9+.-]+\\]|[\\[(<]\\s*(?:\\/\\s*)?INST\\s*[\\])>]|<{2,}\\s*(?:\\/\\s*)?SYS\\s*>{2,})`);
    const RE_DE = re(`^(?:\\d{1,5}|${PH})(?:[)\\]}|<>"']|$)`);
    const RE_IE = re(`^${PH}(?:[)\\]}|<>"']|$)`);
    const hDC = (p) => p < rE && s[p] === ':' && p + 1 < rE && !(PQ + CL).includes(s[p + 1]) && !RE_DE.test(s.slice(p + 1, mn(rE, p + 48)));
    const hSP = (p) => p < rE && (inc('/\\', s[p]) || (inc('?#', s[p]) && p + 1 < rE) || (s[p] === '|' && pGtP(s, p, rE, pFb) !== -1));
    let oaS = -1, oaE = -1, oaH = -1, oaHn = -1, oaA = -1, oaU = 0, oaUs = -1, oaNg = -2, oaNl = -2, oaNgF = -1, oaNlF = -1;
    const hOC = (p, aNt = false) => {
      if (p >= rE || !inc('<>([:', s[p])) return false;
      if (oaS !== -1 && oaS <= p && p < oaE) { const eh = aNt ? Math.max(oaH, oaHn) : oaH; if (!oaU || p < oaUs) return eh >= p; if (oaA < p) return false; if (eh >= p) return true; }
      let k = p, hit = -1, hNt = -1, hAll = -1, eu = 0, us = -1;
      while (k < rE) {
        const ch = s[k];
        if (ch === '>') { while (k < rE && s[k] === '>') k++; continue; }
        if (ch === ':') {
          if (hDC(k)) { hit = k; if (k > hAll) hAll = k; break; }
          const cm = CHAIN_CC_RE.exec(s.slice(k + 1, mn(rE, k + 48)));
          if (cm) { k += 1 + cm[1].length; continue; }
          break;
        }
        if (ch === '(' || ch === '[' || ch === '<') { const dm = RE_CT.exec(s.slice(k, mn(rE, k + 32))); if (dm) { k += dm[0].length; continue; } }
        if (ch !== '<') break;
        let o = k;
        while (o < rE && s[o] === '<') o++;
        if (o < rE && isInAng(o, rE)) {
          if (oaNg === -2 || o < oaNgF || (oaNg !== -1 && o > oaNg)) { oaNgF = o; oaNg = s.indexOf('>', o); }
          if (oaNl === -2 || o < oaNlF || (oaNl !== -1 && o > oaNl)) { oaNlF = o; oaNl = s.indexOf('<', o); }
          const gt = oaNg, lt = oaNl;
          if (gt !== -1 && gt < rE && (lt === -1 || lt >= rE || gt < lt)) { let ge = gt; while (ge < rE && s[ge] === '>') ge++; k = ge; continue; }
          if (gt === -1 || gt >= rE) break;
        }
        let d = 1, m = k + 1, sd = 0, snc = 0, hb = -1, ha = -1;
        while (m < rE && d > 0) {
          const c = s[m];
          if (c === '<') { d++; m++; continue; }
          if (c === '>') { if (d >= 2) snc = 1; d--; m++; continue; }
          if (c === ':' && m + 1 < rE && !inc('/\\?#)]}|>', s[m + 1]) && (s[m + 1] === '<' || !RE_IE.test(s.slice(m + 1, mn(rE, m + 48))))) { ha = m; if (!sd || d >= 2 || snc) hb = m; }
          else if (d === 1 && inc('/\\?#)]}|', c)) sd = 1;
          m++;
        }
        if (ha > hAll) hAll = ha;
        if (d === 0) { if (ha > hit) hit = ha; k = m; continue; }
        if (hb > hit) hit = hb;
        eu = 1; us = k; k = m; break;
      }
      if (!eu && k < rE) {
        let tc = 0, tnt = 0;
        if (k > p && !isInAng(k, rE) && !(s[k] !== ',' && s[k] !== ';' && AFTER_DELIM_SCHEME_RE.test(s.slice(k, mn(rE, k + 13))))) {
          let t = k, hc = 0;
          while (t < rE && !inc('/\\?#)]}|<>@"\'', s[t]) && !defLen(s, t)) { if (s[t] === ':') hc = 1; t++; }
          if (hc) {
            const hp = isPCh(s, t, rE) || (t < rE && ((s[t] === '|' && pGtP(s, t, rE, pFb) !== -1) || ((s[t] === '>' || s[t] === '<' || defLen(s, t)) && sCl(s, t, rE, pFb, 1) !== -1)));
            let se = t;
            for (let c = t - 1; c >= k; c--) if (s[c] === ':') {
              const sg = s.slice(c + 1, se);
              if (sg && !/^\d{1,5}$/.test(sg) && !RE_IE.test(s.slice(c + 1, mn(rE, c + 48)))) { if (hp) tc = 1; else tnt = 1; break; }
              se = c;
            }
          }
        }
        if (tnt) hNt = k;
        if (hDC(k) || tc || (k > p && hSP(k))) { hit = k; if (k > hAll) hAll = k; }
      }
      if (k > oaE || oaS === -1 || (oaU && (!eu || us > oaUs))) { oaS = p; oaE = k; oaH = hit; oaHn = hNt; oaA = hAll; oaU = eu; oaUs = us; }
      return (aNt ? Math.max(hit, hNt) : hit) >= p;
    };
    let rCM = null, rGE = null;
    const gCG = (lp) => {
      if (!rCM) {
        rCM = new Map(); rGE = new Map();
        const st = [];
        for (let p = rS; p < rE; ) {
          const pc = s.charCodeAt(p);
          if (pc === 60) { st.push(p); p++; }
          else if (pc === 62) {
            let ge = p;
            while (ge < rE && s.charCodeAt(ge) === 62) ge++;
            for (let q = p; q < ge && st.length; q++) { rCM.set(st.pop(), q); rGE.set(q, ge); }
            p = ge;
          } else p++;
        }
      }
      return rCM.has(lp) ? rCM.get(lp) : -1;
    };
    let ocS = -1, ocE = -1, ocB = -1;
    const hOIA = (fp) => {
      if (fp >= rE) return false;
      if (ocS !== -1 && ocS <= fp && fp < ocE) return ocB >= fp;
      let k = fp;
      while (k < rE && !inc('/\\?#)]}|<>@"\'', s[k])) k++;
      let se = k, lb = -1;
      for (let c = k - 1; c >= fp; c--) if (s[c] === ':') { const sg = s.slice(c + 1, se); if (sg && !RE_IE.test(s.slice(c + 1, mn(rE, c + 48))) && !(/^\d{1,5}$/.test(sg) && !(se === k && k < rE && inc('/\\?#', s[k])))) { lb = c; break; } se = c; }
      ocS = fp; ocE = k; ocB = lb;
      return lb >= fp;
    };
    if (nGt !== -1 && nGt < pos) nGt = s.indexOf('>', pos);
    while ((nLt !== -1 && nLt < rE) || (nGt !== -1 && nGt < rE)) {
      const hL = nLt !== -1 && nLt < rE, hG = nGt !== -1 && nGt < rE;
      if (hG && (!hL || nGt < nLt)) {
        const gt = nGt;
        let gE = gt;
        while (gE < rE && s[gE] === '>') gE++;
        ensureUrl(gt);
        const hO = oE !== -1 && oE <= gt && !oCl;
        let did = false;
        if (hO) {
          const isPg = gt > rS && s[gt - 1] === '|';
          const rPT = gE < rE && (isPg || !oLt || ob || op || oc) ? pGtT(s, gE, rE, pFb) : -1;
          const pT = rPT !== -1 && (rPT > gE || isPg) ? rPT : -1;
          const pSOf = () => {
            let pS = gt;
            if (isPg) { const pF = Math.max(cur, oE); while (pS > pF && s[pS - 1] === '|') pS--; if (oUpc >= pF && oUpcE === pS) pS = oUpc; }
            return pS;
          };
          if (pT !== -1) {
            const pS = pSOf();
            out += s.slice(cur, pS) + '~'.repeat(cpLen(s, pS, pT));
            cur = oCP = gE = pT; oInA = false; did = true;
          } else if (oInA) {
            if (!isInAng(gE, rE) || hOC(gE)) {
              if (rAt === -2) rAt = rfindAt(s, rS, rE);
              const plG = isPl(gt, true), tsG = gt > oE && gt - oE <= 260 ? s.slice(oE, gt) : '', isCm = isCmGt(s, gt, oE);
              const oGt = (!oLt || isCm || isPg) && gE < rE && (hOC(gE) || hSP(gE) || (!plG && (oAt || oFc >= 0 || inc(tsG, ':') || hOIA(gE))));
              if (oGt || (rAt > gt && !(plG && (gE === rE || !cont(gE))))) {
                const pS = pSOf();
                out += s.slice(cur, pS) + '~'.repeat(gE - pS);
                cur = oCP = gE; did = true;
              }
            }
          } else if ((!oLt || isCmGt(s, gt, oE) || isPg) && gE < rE) {
            const pS = pSOf();
            out += s.slice(cur, pS) + '~'.repeat(gE - pS);
            cur = oCP = gE; did = true;
          }
        }
        if (!did && oE !== -1 && oE <= gE) { uS = gE; oE = -2; }
        pos = gE;
        if (nLt !== -1 && nLt < pos) nLt = s.indexOf('<', pos);
        if (nGt !== -1 && nGt < pos) nGt = s.indexOf('>', pos);
        continue;
      }
      const j = nLt;
      let oEnd = j;
      while (oEnd < rE && s[oEnd] === '<') oEnd++;
      ensureUrl(j);
      const hO = oE !== -1 && oE <= j && !oCl, inP = hO && !oInA;
      nLt = s.indexOf('<', oEnd);
      if (nGt !== -1 && nGt < oEnd) nGt = s.indexOf('>', oEnd);
      const ncg = nGt !== -1 && nGt < rE && (oEnd > j + 1 || (nLt !== -1 && nLt < nGt)) ? gCG(j) : -1;
      if (ncg === -1 && (nGt === -1 || nGt >= rE || (nLt !== -1 && nLt < nGt))) {
        let did = false;
        if (hO && oEnd < rE && (inP || !isInAng(oEnd, rE))) {
          if (rAt === -2) rAt = rfindAt(s, rS, rE);
          if (rPc === -2) {
            rPc = -1;
            for (let k = rE - 1; k >= rS; k--) {
              const c = s[k];
              if (c === '/' || c === '\\' || ((c === '?' || c === '#') && k + 1 < rE)) { rPc = k; break; }
            }
          }
          const plU = isPl(j, true), hColU = !inP && !plU && (oFc >= 0 || (j > oE && j - oE <= 260 && s.slice(oE, j).includes(':')));
          if (inP || rAt >= oEnd || rPc >= oEnd || hOC(j) || (!plU && ((nGt !== -1 && nGt < rE) || hOIA(oEnd))) || hColU) {
            if (nLt !== -1 && nLt < rE) {
              let r = '';
              for (let k = j; k < nLt; k++) {
                const c = s[k];
                if (oInA && (inc('/\\?', c) || (c === '#' && rAt <= k))) oInA = false;
                r += inc('<>/\\?#()[]{}|"\'', c) ? '~' : c;
              }
              out += s.slice(cur, j) + r; cur = oCP = pos = nLt; did = true;
            } else {
              let qL = rE;
              while (qL > oEnd && inc('\'")]}|', s[qL - 1])) qL--;
              let r = '~'.repeat(oEnd - j), chg = 0, ub = 0, up = 0, uc = 0;
              for (let k = oEnd; k < qL; k++) {
                const c = s[k];
                if (inc('<>"\'|', c)) { chg = 1; r += '~'; }
                else if (c === '[') { ub++; r += c; } else if (c === ']') { if (ub) { ub--; r += c; } else { chg = 1; r += '~'; } }
                else if (c === '(') { up++; r += c; } else if (c === ')') { if (up) { up--; r += c; } else { chg = 1; r += '~'; } }
                else if (c === '{') { uc++; r += c; } else if (c === '}') { if (uc) { uc--; r += c; } else { chg = 1; r += '~'; } }
                else r += c;
              }
              if (chg) { out += s.slice(cur, j) + r; cur = oCP = pos = qL; }
              else { out += s.slice(cur, j) + '~'.repeat(oEnd - j); cur = oCP = pos = oEnd; }
              did = true;
            }
          }
        }
        if (!did) { if (oE !== -1 && oE <= oEnd) { uS = oEnd; oE = -2; } pos = oEnd; }
        continue;
      }
      const cGt = ncg !== -1 ? ncg : nGt;
      let gE;
      if (ncg !== -1) gE = rGE.get(cGt);
      else { gE = cGt; while (gE < rE && s[gE] === '>') gE++; }
      const isIn = isInAng(oEnd, cGt);
      if (hO) {
        let hIa = false;
        if (cGt > oEnd) {
          if (rAt === -2) rAt = rfindAt(s, rS, rE);
          if (rAt >= oEnd) { if (rNAt !== -1 && rNAt < oEnd) rNAt = s.indexOf('@', oEnd); hIa = rNAt !== -1 && rNAt < cGt; }
        }
        const pl = isPl(j, true);
        const rPT = !isIn && gE < rE ? pGtT(s, gE, rE, pFb) : -1;
        const pT = rPT !== -1 && (rPT > gE || (cGt > oEnd && s[cGt - 1] === '|')) ? rPT : -1;
        let hIoc = false;
        if (!isIn && !inP && cGt > oEnd) {
          if (rNOc !== -1 && rNOc < oEnd) {
            let ic = s.indexOf(':', oEnd); rNOc = -1;
            while (ic !== -1 && ic < rE) {
              if (ic + 1 < rE && !inc('/\\?#)]}|>', s[ic + 1]) && !RE_IE.test(s.slice(ic + 1, mn(rE, ic + 48)))) { rNOc = ic; break; }
              ic = s.indexOf(':', ic + 1);
            }
          }
          hIoc = rNOc !== -1 && rNOc + 1 < cGt;
        }
        const iSH = ncg === -1 && SAFE_HTML_RE.test(s.slice(j, mn(gE, j + 16)));
        const noC = gE === rE || (!cont(gE) && (inP || (!hSP(gE) && !hOC(gE, !iSH) && (iSH || !hOIA(gE)))));
        const sa = isIn && !inP && (pl || !hIa) && noC;
        const hCol = !inP && !pl && (oFc >= 0 || (j > oE && j - oE <= 260 && s.slice(oE, j).includes(':')));
        if (!sa && (inP || gE < rE || hIa || hCol || hIoc || pT !== -1) && !(!inP && pl && !hIa && !hIoc && pT === -1 && noC)) {
          const eG = pT !== -1 ? pT : gE, iAt = hIa ? rfindAt(s, oEnd, cGt) : -1, lim = hIa ? iAt : eG;
          let rep = '';
          for (let k = j; k < lim; k++) {
            const c = s[k];
            if (!hIa && oInA && k >= oEnd && k < cGt && (inc('\\?', c) || (c === '/' && k + 1 < cGt) || (c === '#' && rAt <= k))) oInA = false;
            rep += inc('<>/\\?#()[]{}|:"\'', c) ? '~' : c;
          }
          if (hIa) {
            for (let k = iAt; k < cGt; k++) {
              const c = s[k];
              if (oInA && k > iAt && (inc('/\\?', c) || (c === '#' && rAt <= k))) oInA = false;
              rep += inc('<>()[]{}|"\'', c) ? '~' : c;
            }
            rep += '~'.repeat(eG - cGt);
          }
          if (pT !== -1) oInA = false;
          out += s.slice(cur, j) + rep;
          cur = oCP = pos = eG;
        } else {
          const adv = sa || ncg !== -1 ? oEnd : gE;
          if (oE !== -1 && oE <= adv) { uS = adv; oE = -2; }
          pos = adv;
        }
      } else {
        pos = isIn || ncg !== -1 ? oEnd : gE;
      }
      if (nLt !== -1 && nLt < pos) nLt = s.indexOf('<', pos);
      if (nGt !== -1 && nGt < pos) nGt = s.indexOf('>', pos);
    }
  }
  return cur ? out + s.slice(cur) : s;
}

function splitBalancedEnd(s, start, stop, runLastAt = -1, memo = null) {
  let b = 0, p = 0, c = 0, inAuth = true, hs = start, dirty = false, sAt = false, fc = -1, co = -1, dOk = -1, chk = false, atPos = -1, ncPos = -1, pmPos = -1, pmOk = false, ea = -2;
  const pFb = { f: -1, b: start }, tf = { f: -1 }, df = {};
  const gEA = () => (ea === -2 ? (ea = eAuthEnd(s, start, stop, pFb)) : ea);
  const isDone = (i) => {
    if (dirty || i <= hs || i - hs > 260) return false;
    const pre = s.slice(hs, i);
    if (hs === start && pre === '[redacted]' && ALREADY_DEF_PREFIX_RE.test(s.slice(Math.max(0, start - 16), start))) return true;
    return PLAIN_HOST_RE.test(pre);
  };
  const cont = (i) => {
    if (!inAuth || runLastAt <= i) return false;
    if (!isDone(i)) {
      if (!chk) { chk = true; atPos = scanAuthAt(s, i + 1, stop, memo); }
      return i < atPos;
    }
    return scanAuthAt(s, i + 1, stop, memo) > i && Boolean(memo && (memo.c > i || memo.t || memo.n > i));
  };
  const orphC = (i) => {
    if (i < co) return true;
    const cm = hasCmPg(s, i + 1, stop, df, 1);
    if (sAt && cm) return true;
    if (!inAuth || fc === -1 || isDone(i) || (!dirty && isPortH(s, hs, fc, i))) return false;
    const e = sCl(s, i, stop, pFb, 1, 1);
    if (e !== -1) { co = e; return true; }
    return cm;
  };
  const hasMisTail = (i) => {
    if (!(b || p || c) || i + 1 >= stop) return false;
    if (ncPos <= i) { ncPos = i + 1; while (ncPos < stop && inc(')]}', s[ncPos])) ncPos++; }
    if (ncPos >= stop) return false;
    const nc = s[ncPos];
    if (nc === '?') return ncPos + 1 < stop && !inc('"\'', s[ncPos + 1]);
    if (inc(',;.!', nc)) { if (pmPos !== ncPos) { pmPos = ncPos; pmOk = chkMisP(s, ncPos, stop, pFb, tf); } return pmOk; }
    return !AFTER_DELIM_SCHEME_RE.test(s.slice(ncPos, mn(stop, ncPos + 13)));
  };
  const contPathAt = (i) => !inAuth && runLastAt > i && i + 1 < stop && s[i + 1] === '@' && scanAuthAt(s, i + 1, stop, memo) > i && Boolean(memo && memo.t);
  const okC = (i) => cont(i) || (inAuth && i < gEA()) || i < dOk || hasMisTail(i) || orphC(i) || contPathAt(i);
  for (let i = start; i < stop; i++) {
    const ch = s[i];
    if (inAuth) {
      if (ch === '@') { hs = i + 1; dirty = false; fc = -1; sAt = true; }
      else if (ch === ':') { if (fc === -1) fc = i; }
      else if (inc('/\\?', ch)) { if (fc >= 0 && !isDone(i) && !(!dirty && isPortH(s, hs, fc, i))) sAt = true; inAuth = false; }
      else if (ch === '#' && !b) { if (!cont(i)) { if (fc >= 0 && !isDone(i) && !(!dirty && isPortH(s, hs, fc, i))) sAt = true; inAuth = false; } else dirty = true; }
    }
    if (ch === '[') { const dl = defLen(s, i); if (dl && i + dl >= dOk) { const pt = sCl(s, i + dl, stop, pFb, 1); if (pt > dOk) dOk = pt; } b++; }
    else if (ch === ']') { if (b > 0) b--; else if (!(i + 1 < stop && s[i + 1] === '(') && okC(i)) dirty = true; else return i; }
    else if (ch === '(') p++;
    else if (ch === ')') { if (p > 0) p--; else if (okC(i)) dirty = true; else return i; }
    else if (ch === '{') c++;
    else if (ch === '}') { if (c > 0) c--; else if (okC(i)) dirty = true; else return i; }
    else if (ch === '|' && !b && !p && !c) {
      if (cont(i) || (inAuth && i < gEA()) || i < dOk || contPathAt(i) || ((sAt || (inAuth && fc >= 0 && !isDone(i) && !(!dirty && isPortH(s, hs, fc, i)))) && hasCmPg(s, i, stop, df, 0))) dirty = true;
      else { const pe = pGtP(s, i, stop, pFb); if (pe !== -1) { i = pe - 1; dirty = true; } else return i; }
    }
  }
  return stop;
}

function replaceBalanced(s, prefixRe, fn, needAt = false) {
  prefixRe.lastIndex = 0;
  let out = '', cur = 0, runEnd = -1, runLastAt = -1, m;
  const memo = { s: -1, e: -1, p: -1, c: -1, t: false, n: -1 };
  while ((m = prefixRe.exec(s)) !== null) {
    const afterIdx = m.index + m[0].length;
    if (afterIdx >= runEnd) {
      STOP_RE.lastIndex = afterIdx;
      const sm = STOP_RE.exec(s);
      runEnd = sm ? sm.index : s.length;
      runLastAt = needAt ? rfindAt(s, afterIdx, runEnd) : -1;
      memo.s = -1;
    }
    const rep = fn(s, m, afterIdx, runEnd, runLastAt, memo);
    if (rep !== null) {
      out += s.slice(cur, m.index) + rep[0];
      cur = prefixRe.lastIndex = rep[1];
    } else {
      prefixRe.lastIndex = afterIdx;
    }
  }
  return cur ? out + s.slice(cur) : s;
}

const ZERO_SLASH_PREFIX_RE = re(`^(?:(?:[A-Za-z0-9-]+\\.)+[A-Za-z]{2,}\\.?${ZS_E}|(?:\\d{1,3}\\.){3}\\d{1,3}\\.?${ZS_E}|localhost\\.?${ZS_E}|(?!(?:${DG}):)${ZS_U}:]{0,256}:(?:[\\\\/]|${ZS_U}]+${ZS_T})|(?!(?:${DG}):)(?:${ZS_U}:~]${ZS_U}:]{0,255})?:${ZS_U}]+~|${ZS_U}:~]{0,256}~${ZS_U}]*${ZS_T}|\\[${IP6}(?:%[A-Za-z0-9_.-]{1,16})?\\])`);
const zRunCue = (s, a, rE, z) => {
  if (z.r !== rE) {
    z.r = rE; z.c = z.t = -1; z.s = z.k = z.i = z.h = -2;
    for (let k = rE - 1; k >= a && (z.c < 0 || z.t < 0); k--) {
      const c = s[k];
      if (z.t < 0 && c === '~') z.t = k;
      if (z.c < 0 && (inc('/\\', c) || (inc('?#', c) && k + 1 < rE && !inc('"\'', s[k + 1])))) z.c = k;
    }
  }
  return z.c;
};
const zLongOk = (s, a, rE, z) => {
  const st = z || { r: -1 }, lc = zRunCue(s, a, rE, st), lt = st.t;
  if (lc <= a && lt <= a) return false;
  const adv = (k, fn) => { if (st[k] !== -1 && st[k] < a) st[k] = fn(); return st[k]; };
  const sp = adv('s', () => { for (let k = a; k < rE; k++) if (inc('/\\?#', s[k])) return k; return rE; });
  const col = adv('k', () => { const c = s.indexOf(':', a); return c >= 0 && c < rE ? c : -1; });
  const til = adv('i', () => { const c = s.indexOf('~', a); return c >= 0 && c < rE ? c : -1; });
  if (col >= 0 && col < sp) {
    if (col > a && col - a <= 10 && DG_EX.test(s.slice(a, col))) return false;
    if (lc > col + 1 || (col + 1 < rE && inc('/\\', s[col + 1])) || (s[a] !== '~' && lt > col + 1)) return true;
  }
  if (til >= 0 && til < sp && lc > til) return true;
  if (sp > a && sp < rE && inc('/\\', s[sp])) {
    const nh = adv('h', () => { for (let k = a; k < rE; k++) if (!/[A-Za-z0-9.-]/.test(s[k])) return k; return rE; });
    if (nh >= sp && /\.[A-Za-z]{2,}\.?$/.test(s.slice(Math.max(a, sp - 64), sp))) return true;
  }
  return false;
};

const URL_PASS_RE = re(`(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\\\/]{2,}|(?<![A-Za-z])(?:(${SP}):[\\\\/](?![\\\\/])|(file):(?=[A-Za-z]:[\\\\/])|(${SP}):(?![\\\\/]))`, 'gi');
const DANGER_PASS_RE = re(`(?<![A-Za-z])(${DG})(?:\\s|&#0*58;?|&#x0*3a;?|&colon;)*${CE}`, 'gi');

export function defangSarifText(value, maxCp = 0) {
  const isA = (c) => c === '<' || c === '>', bangRe = /(?<!!)!+\[/g, instRe = /[\[(<]\s*(?:\/\s*)?INST\s*[\])>]/gi;
  let s = stripSarifInvisible(value, 0)
    .replace(/\s+/g, ' ')
    .replace(FENCE_RE, '_FENCE_')
    .replace(bangRe, '[img:')
    .replace(instRe, (m) => (inc(m, '/') ? '(/_INST_)' : '(_INST_)'));
  s = neutralizeSarifAngles(s);
  const runUrlPass = (inp, retry = 1) => {
    let noAtUntil = -1, sk = 0, em = 0, zB = -1;
    const qc = { e: -1, a: -1, d: {} };
    const zSt = { r: -1, c: -1, t: -1, s: -2, k: -2, i: -2, h: -2 }, zE = { r: -1, c: -1, t: -1, s: -2, k: -2, i: -2, h: -2 }, zF = { f: -1, b: -1 };
    const out = replaceBalanced(
      inp,
      URL_PASS_RE,
      (str, m, afterIdx, runEnd, runLastAt, memo) => {
        let lead = '', sch = '', isSec = 0;
        if (m[1]) { const sp = splitSch(m[1]); if (!sp) return null; [lead, sch, isSec] = sp; }
        else sch = m[2] || m[3] || m[4];
        const uS = m.index + lead.length, isZ = Boolean(m[4]), isUnc = /^unc$/i.test(sch);
        const sepP = !m[1] && (hasAlphaRun(str, uS) || hasPreSpTok(str, uS)) ? ' ' : '';
        const emptyAng = () => (isSec && m[1] ? [`${lead}${sepP}${RT}${isA(str[afterIdx]) ? ' ' : ''}`, afterIdx] : isA(str[afterIdx]) ? [isZ ? `${lead}${str.slice(uS, afterIdx)} ` : `${lead}${sepP}${defangSchemeName(sch)}://[redacted] `, afterIdx] : null);
        if (afterIdx >= runEnd && afterIdx < str.length && inc(QQ, str[afterIdx])) {
          const pe = qEndAt(str, afterIdx, uS, qc);
          if (pe > afterIdx && (!isZ || /^file$/i.test(sch) || qHasPath(str.slice(afterIdx, pe), 1))) return [`${lead}${sepP}${RT}${isA(str[pe]) ? ' ' : ''}`, pe];
        }
        if (afterIdx >= runEnd) return emptyAng();
        if (isZ) {
          const uB = afterIdx < zB && runLastAt < afterIdx, zL = uB ? zB : runEnd, cZ = uB ? zE : zSt;
          if (str[afterIdx] === '~' && runLastAt < afterIdx && zRunCue(str, afterIdx, zL, cZ) <= afterIdx) { sk = 1; return null; }
          const peek = str.slice(afterIdx, mn(zL, afterIdx + 260));
          if (INNER_SCHEME_RE.test(peek)) { sk = 1; return null; }
          if ((runLastAt < afterIdx || uS < noAtUntil) && !ZERO_SLASH_PREFIX_RE.test(peek) && !(zL > afterIdx + 260 && zLongOk(str, afterIdx, zL, cZ))) { sk = 1; return null; }
        }
        const end = splitBalancedEnd(str, afterIdx, runEnd, runLastAt, memo);
        if (end <= afterIdx) return emptyAng();
        const core = str.slice(uS, end), restAfter = str.slice(afterIdx, end);
        const isMdClose = str[end] === ']' && end + 1 < runEnd && str[end + 1] === '(';
        const trailSep =
          end < str.length &&
          (isA(str[end]) ||
            (str[end] === '|' && str[end + 1] === '>') ||
            (end < runEnd && !isMdClose && inc(')]}|', str[end]) && runLastAt > end && /[\/\\?#]/.test(restAfter)))
            ? ' '
            : '';
        const isAlreadyDef = isUnc || (defangSchemeName(sch) === sch.toLowerCase() && !isSec);
        if (isAlreadyDef && restAfter === RD) return [`${lead}${sepP}${isUnc ? 'UNC://' + RD : SEC_SCH_RE.test(sch) ? RT : sch + '://' + RD}${trailSep}`, end];
        if (isAlreadyDef && !isUnc && !inc(restAfter, '@') && !/[\/\\?#]/.test(restAfter) && classifyHost(restAfter.toLowerCase()) === 'ok') {
          return trailSep ? [lead + core + trailSep, end] : null;
        }
        if (isUnc) return [`${lead}${sepP}UNC://${RD}${trailSep}`, end];
        if (isZ) {
          const rest = core.slice(sch.length + 1), atIdx = rest.indexOf('@'), hasAt = atIdx >= 0 && rest.length > 1;
          if (atIdx < 0 && end > noAtUntil) noAtUntil = end;
          let zOk = hasAt || ZERO_SLASH_PREFIX_RE.test(rest.length > 260 ? rest.slice(0, 260) : rest) || (rest.length > 260 && zLongOk(str, afterIdx, end, zE));
          if (!zOk && end < runEnd && (zRunCue(str, afterIdx, runEnd, zSt) >= end || runLastAt >= end)) {
            const ci = rest.indexOf(':');
            if (ci >= 0 && ci <= 256 && ci + 1 < rest.length && !/[\/\\?#]/.test(rest.slice(0, ci)) && !(ci > 0 && DG_EX.test(rest.slice(0, ci))) && !/^[0-9]{1,5}$/.test(rest.slice(ci + 1))) zOk = true;
          }
          if (INNER_SCHEME_RE.test(rest) || !zOk) {
            sk = 1;
            if (end < runEnd && runLastAt < afterIdx && !sw(str, '--~', end + 1) && sCl(str, end, runEnd, zF, 1, 1) === -1 && end > zB) zB = end;
            return rest === '@' && isA(str[end]) ? [lead + core + ' ', end] : null;
          }
        }
        const red = redactSingleTarget(core), def = defangSchemeName(sch);
        if (/^file:\/\//i.test(red)) { if (isZ) em = 1; return [`${lead}${sepP}fxle://${red.slice(7)}${trailSep}`, end]; }
        const sl = sch.length;
        const outTok = sl <= 25 && red.length > sl && red[sl] === ':' && red.slice(0, sl).toLowerCase() === sch.toLowerCase() ? def + red.slice(sl) : red;
        if (isZ && inc(outTok, '://')) em = 1;
        return [lead + sepP + outTok + trailSep, end];
      },
      true
    );
    return retry && sk && em ? runUrlPass(out, 0) : out;
  };
  const runProtoRelPass = (inp) => {
    const qc = { e: -1, a: -1, d: {} };
    return replaceBalanced(
      inp,
      /(?<![A-Za-z0-9/\\])(?:\/+[\\/][\\/]*|\\+\/[\\/]*)/g,
      (str, m, afterIdx, runEnd, runLastAt, memo) => {
        if (m.index > 0 && str[m.index - 1] === ':' && hasAlphaRun(str, m.index - 1) >= 2) return null;
        const leadSep = m.index > 0 && (str[m.index - 1] === '@' || str[m.index - 1] === ':') ? ' ' : '';
        if (afterIdx >= runEnd && afterIdx < str.length && inc(QQ, str[afterIdx])) {
          const pe = qEndAt(str, afterIdx, m.index, qc);
          return pe > afterIdx && qHasPath(str.slice(afterIdx, pe), 0) ? [`${leadSep}${RU}${isA(str[pe]) ? ' ' : ''}`, pe] : null;
        }
        const end = splitBalancedEnd(str, afterIdx, runEnd, runLastAt, memo);
        if (end > afterIdx) return [`${leadSep}${RU}`, end];
        return isA(str[afterIdx]) ? [`${leadSep}${RU} `, afterIdx] : null;
      },
      true
    );
  };
  const afterUrl1 = runUrlPass(s);
  s = runProtoRelPass(afterUrl1);
  let dWs = -1;
  const dQc = { e: -1, a: -1, d: {} };
  s = replaceBalanced(s, DANGER_PASS_RE, (str, m, afterIdx, runEnd, runLastAt, memo) => {
    if (isAlphaSchPfx(str, m.index)) return null;
    const low = m[1].toLowerCase();
    if (/\s/.test(m[0]) && m.index >= 3 && str.slice(m.index - 3, m.index) === '://') return null;
    if (afterIdx >= runEnd && afterIdx < str.length && inc(QQ, str[afterIdx])) {
      const pe = qEndAt(str, afterIdx, m.index, dQc);
      if (pe > afterIdx) return [`${DU}${low}]${isA(str[pe]) ? ' ' : ''}`, pe];
    }
    let eR = runEnd;
    if (!(m.index > 0 && str[m.index - 1] === '<') && isA(str[runEnd])) {
      if (dWs <= runEnd) { let p = runEnd; while (p < str.length && str[p] !== ' ' && str[p] !== '"' && str[p] !== "'") p++; dWs = p; }
      eR = dWs;
    }
    const end = splitBalancedEnd(str, afterIdx, eR, runLastAt, memo);
    return [`${DU}${low}]${isA(str[end]) ? ' ' : ''}`, end];
  }, true);
  const runUncPass = (inp) => {
    if (!inc(inp, '\\\\')) return inp;
    const uQc = { e: -1, a: -1, d: {} };
    return replaceBalanced(inp, /(?<![A-Za-z0-9/\\])\\{2,}/g, (str, m, afterIdx, runEnd, runLastAt, memo) => {
      if (m.index > 0 && str[m.index - 1] === ':' && hasAlphaRun(str, m.index - 1) >= 2) return null;
      const ls = m.index > 0 && (str[m.index - 1] === '@' || (inc('+.-', str[m.index - 1]) && hasAlphaRun(str, m.index))) ? ' ' : '';
      if (afterIdx >= runEnd && afterIdx < str.length && inc(QQ, str[afterIdx])) {
        const pe = qEndAt(str, afterIdx, m.index, uQc);
        return pe > afterIdx && qHasPath(str.slice(afterIdx, pe), 1) ? [`${ls}UNC://[redacted]${isA(str[pe]) ? ' ' : ''}`, pe] : null;
      }
      let b = 0, p = 0, c = 0, ok = false, okPos = -1, atPos = -1, colPos = -1, scanEnd = runEnd;
      const nonPort = (e) => colPos >= afterIdx && colPos + 1 < e && !/^(?:\d{1,5}$|\[(?:local-path|redacted|defanged-uri:))/.test(str.slice(colPos + 1, e));
      for (let i = afterIdx; i < runEnd; i++) {
        const ch = str[i];
        if (ch === '/') { if (i === afterIdx) return null; ok = true; okPos = i; break; }
        if (ch === '\\') { if (i === afterIdx) return null; ok = true; okPos = i; break; }
        if (ch === '@' && i > afterIdx) { ok = true; okPos = atPos = i; break; }
        if (ch === ':' && colPos < 0) colPos = i;
        else if (ch === '[') b++; else if (ch === '(') p++; else if (ch === '{') c++;
        else if (ch === ']' && b) b--; else if (ch === ')' && p) p--; else if (ch === '}' && c) c--;
        else if ((inc(')]}', ch) || ch === '|') && runLastAt <= i && !b && !p && !c) { scanEnd = i; break; }
      }
      if (!ok && nonPort(scanEnd)) { ok = true; okPos = colPos; }
      if (!ok) return isA(str[scanEnd]) ? [str.slice(m.index, scanEnd) + ' ', scanEnd] : null;
      const end = splitBalancedEnd(str, afterIdx, runEnd, runLastAt, memo);
      if (end > afterIdx && okPos < end && (atPos < 0 || atPos + 1 < end || nonPort(atPos))) return [`${ls}UNC://[redacted]`, end];
      return isA(str[end]) ? [str.slice(m.index, end) + ' ', end] : null;
    }, true);
  };
  s = runUncPass(s);
  s = s
    .replace(/</g, '(')
    .replace(/>/g, ')')
    .replace(instRe, (m) => (inc(m, '/') ? '(/_INST_)' : '(_INST_)'))
    .replace(/\(\(\s*(?:\/\s*)?SYS\s*\)\)/gi, (m) => (inc(m, '/') ? '((/_SYS_))' : '((_SYS_))'))
    .replace(/#{3,}/g, '[h3]')
    .replace(bangRe, '[img:')
    .replace(/ +/g, ' ')
    .trim();
  let nSep = -2;
  const locEnd = (str, i, a, r) => { if (nSep !== -1 && nSep < a) nSep = str.indexOf('://', a); return splitBalancedEnd(str, i, nSep >= a && nSep < r ? nSep : r); };
  s = replaceBalanced(s, /(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])/g, (str, m, afterIdx, runEnd) => {
    const end = locEnd(str, m.index, afterIdx, runEnd);
    if (end <= afterIdx) return null;
    const segs = str.slice(m.index, end).split(/[\\/]+/).filter(Boolean);
    return segs.length >= 3 ? [`${LP}/${segs[segs.length - 1]}`, end] : null;
  });
  nSep = -2;
  s = replaceBalanced(s, /(?<![A-Za-z0-9._-])\/(?:Users|home|root|private\/var|var\/folders|etc)\//gi, (str, m, afterIdx, runEnd) => {
    const end = locEnd(str, m.index, afterIdx, runEnd);
    if (end <= afterIdx) return null;
    const base = str.slice(m.index, end).split(/[\\/]+/).filter(Boolean).pop() || 'redacted';
    return [`${LP}/${base.slice(0, 64)}`, end];
  });
  if (inc(s, '![')) s = s.replace(bangRe, '[img:');
  if (s !== afterUrl1 && (inc(s, ':') || /\/\/|\/\\|\\\/|\\\\/.test(s))) {
    s = runUncPass(runProtoRelPass(runUrlPass(s)));
    if (inc(s, '![')) s = s.replace(bangRe, '[img:');
    s = s.replace(/ +/g, ' ').trim();
  }
  if (!maxCp || s.length <= maxCp) return s;
  const cps = Array.from(s);
  if (cps.length <= maxCp) return s;
  if (maxCp <= 3) return '.'.repeat(maxCp);
  const bud = maxCp - 4;
  let sl = cps.slice(0, bud).join('');
  if (cps[bud] !== ' ') {
    const sp = sl.lastIndexOf(' ');
    if (sp > 0) {
      const tk = sl.slice(sp + 1);
      if (inc(tk, '://') || (inc(tk, '[') && !inc(tk, ']')) || TRUNC_SCHEME_RE.test(tk)) sl = sl.slice(0, sp);
    } else {
      const rm = TRUNC_SCHEME_RE.exec(sl);
      if (rm) sl = sl.slice(0, rm.index);
      else if (inc(sl, '[') && !inc(sl, ']')) sl = sl.slice(0, sl.lastIndexOf('['));
    }
  }
  sl = sl.trimEnd();
  if (!sl) return '...';
  const sp2 = sl.lastIndexOf(' ');
  const lt = sp2 >= 0 ? sl.slice(sp2 + 1) : sl;
  return sl + (inc(lt, '://') || /[:\]/]$/.test(lt) ? ' ...' : '...');
}

export function safeSarifBasename(fileName, fallback = DDOC) {
  const parts = stripSarifInvisible(fileName || fallback, 0).replace(/[\\/]+$/, '').split(/[\\/]+/);
  const last = parts[parts.length - 1] || '';
  const raw = last && !/^\.+$/.test(last) ? last : fallback;
  const cps = Array.from(raw);
  return cps.length > 240 ? cps.slice(0, 240).join('') : raw;
}

export function encodeSarifUri(fileName, fallback = DDOC) {
  return encodeURIComponent(safeSarifBasename(fileName, fallback)).replace(
    /[!'()*]/g,
    (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase()
  );
}

export function sarifDownloadFilename(baseName, suffix = 'audit') {
  const clean = safeSarifBasename(baseName, DC).replace(/\.[^.]+$/, '').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[._-]+|[._-]+$/g, '').slice(0, 64).replace(/[._-]+$/g, '') || DC;
  return `${clean}-${String(suffix || 'audit').replace(/[^a-z0-9-]+/gi, '-').replace(/^-+|-+$/g, '') || 'audit'}.sarif`;
}

export function isSarifPayloadTruncated(uiMode, payload) {
  const r = payload && typeof payload === 'object' ? payload : {}, s = r.summary || {}, len = (a) => (Array.isArray(a) ? a.length : 0), n = (a, b) => +(s[a] || s[b] || 0);
  if (r.budget?.truncated || s.truncated || r.inspection_coverage?.truncated || r.preview_budget?.truncated) return true;
  if (uiMode === 'quality') return +(s.total_issues ?? s.total_checks ?? (n('errors', 'error_count') + n('warnings', 'warning_count') + n('notes', 'info_count'))) > len(r.checks);
  if (uiMode === 'reconcile') return +(s.total_reconciliations ?? (n('mismatches', 'mismatch_count') + n('ungrounded', 'ungrounded_count') + n('stale_source_errors', 'stale_source_error_count'))) > len(r.reconciliations);
  if (uiMode === 'pii' || uiMode === 'injection' || uiMode === 'redline') {
    let br = 0;
    for (const v of Object.values(s.findings_by_rule || {})) br += +(v || 0);
    return +(s.total_findings ?? br) > len(r.findings);
  }
  return false;
}

export function buildUiSarifReport(uiMode, payload, options = {}) {
  const mode = String(uiMode || '');
  if (!SARIF_UI_MODE_SET.has(mode)) throw new Error(`Unsupported SARIF UI mode: ${mode}`);
  const spec = RULE_SPECS[mode], rep = payload && typeof payload === 'object' ? payload : {}, opts = options && typeof options === 'object' ? options : {};
  const rules = getRulesForMode(mode), validIds = new Set(rules.map((r) => r.id)), results = [], d = defangSarifText;
  const push = (ruleId, level, text, uri, logicalAnchor) => {
    const rid = ruleId.length === 3 ? 'SOPHON-' + spec[4] + ruleId : ruleId;
    const loc = { physicalLocation: { artifactLocation: { uri } } };
    if (logicalAnchor !== undefined) loc.logicalLocations = [{ name: d(logicalAnchor || '', 120).replace(/[`|\[\]]/g, '_').trim() || DC, kind: `${DC}-anchor` }];
    results.push({ ruleId: validIds.has(rid) ? rid : rules[rules.length - 1].id, level: level === 'error' || level === 'warning' ? level : 'note', message: { text: d(text, 380) }, locations: [loc] });
  };
  let primaryUri;
  const resolveUri = (prefix = DC, rawName, fmt) => {
    const fb = fallbackFileForFormat(fmt != null ? fmt : rep.format, spec[3], prefix);
    return (primaryUri = encodeSarifUri(rawName || fb, fb));
  };
  const errMsg = (fb) => d(rep.error || fb, 220), sig = rep.signals || {}, inU = (u) => ` in ${u}.`, IV = 'Invalid or rejected OOXML ', FC = 'Fail-closed ';

  if (mode === 'pdf_audit') {
    const uri = resolveUri('document', opts.fileName || rep.file), mk = Object.keys(sig.info_metadata || {}), iu = inU(uri);
    if (sig.canary_found_in_bytes) push('002', 'error', `Canary string detected in PDF bytes for ${uri}.`, uri);
    if (sig.possible_overlay_redaction_risk) push('001', 'error', `Potential fake black-box redaction overlay detected${iu}`, uri);
    if (mk.length || sig.has_xmp_metadata) push('003', 'warning', `Residual DocInfo/XMP metadata${mk.length ? ` (${mk.slice(0, 8).map((k) => d(k, 40)).join(', ')})` : ''} present${iu}`, uri);
    if (sig.incremental_updates || (sig.eof_markers || 0) > 1) push('004', 'warning', `Multiple %%EOF markers (${sig.eof_markers || 2}) indicate incremental-save history${iu}`, uri);
    if (sig.has_annotations || sig.has_acroform || sig.has_optional_content_layers || sig.annotation_contents_count > 0) {
      const cnt = sig.annotation_contents_count || 0;
      push('005', cnt ? 'warning' : 'note', `Unflattened annotations, AcroForm fields, or optional content layers${cnt ? ` (${cnt} /Contents)` : ''}${iu}`, uri);
    }
    if (sig.is_encrypted || sig.is_invalid_or_unreadable || rep.valid_pdf_header === false || sig.uninspected_streams > 0) {
      push('006', sig.is_invalid_or_unreadable || rep.valid_pdf_header === false ? 'error' : sig.is_encrypted ? 'warning' : 'note', sig.invalid_reason ? `Could not statically inspect ${uri}: ${d(sig.invalid_reason, 220)}` : rep.valid_pdf_header === false ? `Missing valid %PDF- header${iu}` : sig.is_encrypted ? `Encrypted PDF limited static byte-level inspection of ${uri}.` : `Non-FlateDecode streams or audit safety caps limited inspection of ${uri}.`, uri);
    }
  } else if (mode === 'ooxml_audit') {
    const uri = resolveUri('document', opts.fileName || rep.file), u = sig.invisible_unicode_counts || {}, iu = inU(uri);
    if (sig.has_macros || sig.has_activex || sig.has_xlm_macros || sig.has_dde_or_external_fields) push('001', 'error', `Active macros, ActiveX, DDE field, or external web formula${iu}`, uri);
    if (sig.external_beacon_targets?.length) {
      results.push({ ruleId: 'SOPHON-OOXML-002', level: 'error', message: { text: `External relationship beacon/remote-template target (${redactBeaconUri(sig.external_beacon_targets[0])})${iu}` }, locations: [{ physicalLocation: { artifactLocation: { uri } } }] });
    }
    if (sig.has_zip_slip || sig.duplicate_zip_entries_count > 0 || sig.has_xml_dtd_or_xxe) push('003', 'error', `Archive/XML security anomaly (Zip-Slip, duplicate ZIP entry, or DTD/XXE)${iu}`, uri);
    if (sig.canary_found_in_ooxml || sig.tracked_deletions_count > 0 || sig.has_hidden_text || sig.very_hidden_sheets_count > 0 || u.unicode_tag > 0 || u.bidi_control > 0) push('004', 'error', `Hidden/deleted content leak or invisible Unicode injection${iu}`, uri);
    if (sig.tracked_insertions_count > 0 || sig.comments_count > 0 || sig.hidden_sheets_count > 0 || sig.hidden_slides_count > 0 || sig.speaker_notes_slides_count > 0 || sig.embedded_files?.length) push('005', 'warning', `Review notes, speaker notes, hidden sheets/slides, tracked insertions, or embedded files${iu}`, uri);
    if (Object.keys(sig.metadata_fields || {}).length || sig.has_custom_properties || sig.custom_xml_parts_count > 0 || sig.broken_internal_rels?.length || sig.formula_error_count > 0 || sig.is_encrypted || sig.uninspected_entries > 0 || sig.is_invalid_or_unreadable || rep.valid_ooxml_package === false || rep.risk_level === 'invalid') {
      push('006', sig.is_invalid_or_unreadable || rep.valid_ooxml_package === false || rep.risk_level === 'invalid' ? 'error' : sig.is_encrypted || sig.broken_internal_rels?.length || sig.formula_error_count > 0 ? 'warning' : 'note', `Metadata, customXml, structural integrity, encryption, or coverage issue${iu}`, uri);
    }
  } else if (mode === 'quality') {
    const uri = resolveUri('document', opts.fileName || rep.file);
    if (rep.valid_ooxml_package === false) push('009', 'error', `${IV}archive (${errMsg('unreadable')})${inU(uri)}`, uri);
    else for (const c of rep.checks || []) if (c && c.rule_id) push(c.rule_id, sevToLevel(c.severity), `[${d(c.anchor || '', 80)}] ${d(c.message || '', 260)}`, uri);
  } else if (mode === 'diff') {
    const uri = resolveUri('after', opts.afterFileName || opts.fileName || rep.after_file), iu = inU(uri), changes = Array.isArray(rep.changes) ? rep.changes : [], sum = rep.summary || {}, sec = rep.security_delta || {};
    const refsOf = (fn) => { const r = changes.filter(fn).map((c) => d(c && (c.anchor || c.ref || c.cell || c.sheet || c.slide || c.kind || ''), 64)).filter(Boolean).slice(0, 5); return r.length ? ` (${r.join(', ')})` : ''; };
    const isOv = (c) => c && c.kind === 'formula_hardcoded_override', isEr = (c) => c && c.introduced_error === true;
    const ov = +(sum.formula_hardcoded_overrides ?? changes.filter(isOv).length), errInt = +(sum.formula_errors_introduced ?? changes.filter(isEr).length);
    const nr = Array.isArray(sec.new_risks) ? sec.new_risks : [], tot = +(sum.total_changes ?? changes.length);
    if (ov > 0) push('001', 'error', `${ov} silent Excel formula-to-hardcoded override(s)${refsOf(isOv)}${iu}`, uri);
    if (errInt > 0) push('002', 'error', `${errInt} new Excel formula error(s) introduced${refsOf(isEr)}${iu}`, uri);
    if (Boolean(sec.risk_escalated) || nr.length > 0) {
      const rl = nr.slice(0, 8).map((r) => d(r, 64)).join(', ');
      push('003', sec.risk_escalated || sec.risk_after === 'high' ? 'error' : 'warning', `Security delta escalated (${sec.risk_before || 'unknown'} → ${sec.risk_after || 'unknown'})${rl ? ` [${rl}]` : ''}${iu}`, uri);
    }
    if (tot > 0) push('004', 'note', `${tot} L3 semantic/structural change(s) in ${rep.format || 'ooxml'} revision ${uri}.`, uri);
    if ((rep.valid_ooxml_pair === false || rep.error) && !results.length) push('003', 'error', `${IV}revision pair (${errMsg('unreadable')})${iu}`, uri);
  } else if (mode === 'reconcile') {
    const uri = resolveUri('target', opts.targetFileName || opts.fileName || rep.target_file, rep.target_format);
    const srcFb = fallbackFileForFormat(rep.source_format, 'source.xlsx', 'source'), srcName = d(safeSarifBasename(opts.sourceFileName || rep.source_file || srcFb, srcFb), 120);
    if (rep.valid_ooxml_pair === false || rep.error) push('003', 'error', `${IV}reconciliation pair (${errMsg('unreadable')})${inU(uri)}`, uri);
    for (const it of rep.reconciliations || []) {
      if (!it || !it.rule_id) continue;
      const ta = d(it.target_anchor || '', 80), tr = d(it.target_raw || '', 80), lbl = it.target_label ? ` (${d(it.target_label, 80)})` : '', sa = d(it.source_anchor || '', 80), pfx = `[${ta}] "${tr}"${lbl}`;
      const msg = it.status === 'mismatch' ? `${pfx} contradicts ${srcName} [${sa}] value=${it.source_value ?? 'unknown'} (delta=${it.delta_pct != null ? it.delta_pct + '%' : 'unknown'}).`
        : it.status === 'stale_source_error' ? `${pfx} maps to errored/uncached source cell ${srcName} [${sa}] (${d(it.source_status || 'error', 40)}${it.source_raw ? `: ${d(it.source_raw, 60)}` : ''}).`
        : `[${ta}] Ungrounded numeric claim "${tr}"${lbl} not found in ${srcName}.`;
      push(it.rule_id, it.rule_id === 'SOPHON-RECONCILE-002' ? 'warning' : 'error', msg, uri);
    }
  } else if (mode === 'pii' || mode === 'injection') {
    const uri = resolveUri('document', opts.fileName || rep.file), isP = mode === 'pii', ss = rep.document_security_summary || {};
    for (const it of rep.findings || []) {
      if (!it || !it.rule_id) continue;
      const lt = (!isP && it.concealed_visual) ? `CONCEALED VISUAL (${it.layer})` : it.hidden_layer ? `HIDDEN LAYER (${it.layer})` : String(it.layer || 'visible');
      push(it.rule_id, sevToLevel(it.severity), `[${it.finding_id || (isP ? 'PII' : 'INJ')} · ${lt} · ${d(it.anchor || '', 80)}] ${it.kind || (isP ? 'secret' : 'injection')}: ${d(isP ? (it.masked_preview || '[REDACTED]') : (it.defanged_preview || ''), 120)}`, uri);
    }
    if ((rep.valid_document === false || rep.error || ss.is_encrypted) && !results.length) {
      push(isP ? '001' : '003', rep.valid_document === false || rep.error ? 'error' : 'warning', `${FC}${isP ? 'PII/secret' : 'prompt-injection'} scan (${errMsg('encrypted document streams could not be statically inspected')})${inU(uri)}`, uri);
    } else if (isP && +(ss.uninspected_streams || 0) > 0) {
      push('008', !results.length ? 'warning' : 'note', `Static PII scan coverage caveat: ${ss.uninspected_streams} uninspected PDF stream(s)${inU(uri)}`, uri);
    }
  } else if (mode === 'prepare') {
    const uri = resolveUri('document', opts.fileName || rep.file);
    if (rep.verdict === 'BLOCK_RECOMMENDED') push('001', 'error', `[${rep.policy || 'rag_ingest'} · BLOCK_RECOMMENDED · score ${rep.trust_score ?? 0}/100] ${(rep.block_reasons || []).map((r) => d(r, 140)).join('; ') || 'Blocked by pre-flight gate'}`, uri);
    for (const it of rep.redaction_ledger || []) if (it && it.rule_id) push(it.rule_id, sevToLevel(it.severity), `[${it.id || ''} · ${it.action || ''} · ${it.layer || ''} · ${d(it.anchor || '', 80)}] ${it.kind || ''} → ${it.placeholder || ''}`, uri);
    if ((rep.valid_document === false || rep.error) && !results.length) push('001', 'error', `${FC}document preflight gate (${errMsg('invalid document')})${inU(uri)}`, uri);
  } else if (mode === 'redline') {
    const uri = resolveUri('contract', opts.fileName || rep.file);
    for (const f of rep.findings || []) if (f && f.rule_id) push(f.rule_id, sevToLevel(f.severity), d(f.message || '', 280), uri, f.anchor || 'document');
    if ((rep.valid_document === false || rep.error) && !results.length) push('006', 'error', `${FC}redline audit (${errMsg('invalid document')})${inU(uri)}`, uri, 'document:archive');
  }

  if (!results.length && isSarifPayloadTruncated(mode, rep)) {
    push(spec[5], 'warning', `UI payload was truncated by token budget for ${primaryUri}; run CLI --sarif for full exhaustive SARIF export.`, primaryUri, mode === 'redline' ? 'document:truncated' : undefined);
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'sophon-' + spec[0], version: (opts.version && String(opts.version)) || SARIF_UI_VERSION, informationUri: URIS[spec[1]], rules } }, results }],
  };
}

export const getSarifSuffixForMode = (uiMode) => (RULE_SPECS[uiMode] && RULE_SPECS[uiMode][2]) || 'audit';
