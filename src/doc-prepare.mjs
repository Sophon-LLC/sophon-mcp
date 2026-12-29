/**
 * Zero-dependency Safe LLM Document Ingestion & Unified Pre-Flight Firewall (v1.9.0)
 *
 * Unifies Sophon's offline security audit, layer-aware prompt-injection & visual-concealment
 * firewall (SOPHON-INJ-001..006), and layer-aware PII/secret scanner (SOPHON-PII-001..008)
 * across .docx, .xlsx, .pptx, and .pdf into ONE deterministic read-only pre-flight gate.
 *
 * Strictly read-only (zero filesystem mutation, zero network egress, zero persistence).
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import { OOXML_ENGINE_VERSION, MAX_OOXML_BYTES } from './ooxml-audit.mjs';
import { MAX_PDF_BYTES } from './pdf-audit.mjs';
import { UNTRUSTED_NOTICE, estimateTokens, sliceCodepoints } from './ooxml-context.mjs';
import { compareCodepoints } from './ooxml-verify.mjs';
import {
  SARIF_PII_RULES,
  scanDocumentPiiBuffer,
  collectPiiSpansForPrepare,
  maskVisibleTextPiiForPrepare,
} from './doc-pii.mjs';
import {
  SARIF_INJECTION_RULES,
  scanDocumentPromptInjectionBuffer,
  extractDocumentUnitsForPrepare,
  unitHasInjectionOrStealthForPrepare,
  normalizeVisibleTextForPrepare,
  collectInjectionSpansForPrepare,
  defangResidualFenceAndUrlsForPrepare,
  defangAnchor,
} from './doc-injection.mjs';

export const PREPARE_ENGINE_VERSION = OOXML_ENGINE_VERSION;

export const VALID_POLICIES = ['rag_ingest', 'strict_zero_trust', 'external_share_gate'];

export const SARIF_PREPARE_RULES = [
  {
    id: 'SOPHON-GATE-001',
    name: 'DocumentPreflightPolicyBlock',
    shortDescription: {
      text: 'Document failed unified pre-flight security policy gate (active exploit, fake redaction, or strict zero-trust violation)',
    },
    defaultConfiguration: { level: 'error' },
  },
  ...SARIF_INJECTION_RULES,
  ...SARIF_PII_RULES,
];

const DEFAULT_MAX_TOKENS = 4000;
const MIN_MAX_TOKENS = 256;
const MAX_MAX_TOKENS = 16000;
const MAX_LEDGER_ENTRIES = 250;
const RE_COMPLETE_SOPHON_TOKEN =
  /[A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/\[redacted\](?:\/\.\.\.)?|\[(?:REDACTED:[^\]]+|STRIPPED_INJECTION:[^\]]+|HTML_COMMENT_OPEN|HTML_COMMENT_CLOSE|HTML_TAG_DEFANGED|SOPHON_FENCE_TOKEN|DEFANGED_DELIMITER|defanged-uri:[^\]]+|heading|html-img|redacted)\]|\[img:/g;

function normalizePolicy(raw) {
  if (typeof raw === 'string' && VALID_POLICIES.includes(raw)) return raw;
  return 'rag_ingest';
}

function clampPrepareTokens(raw) {
  if (raw === undefined || raw === null || raw === '') return DEFAULT_MAX_TOKENS;
  const f = Number(raw);
  if (!Number.isFinite(f)) return DEFAULT_MAX_TOKENS;
  const n = Math.floor(f);
  if (n <= 0) return DEFAULT_MAX_TOKENS;
  if (n < MIN_MAX_TOKENS) return MIN_MAX_TOKENS;
  if (n > MAX_MAX_TOKENS) return MAX_MAX_TOKENS;
  return n;
}

function truncateSafeChunkText(text, maxTokens) {
  if (!text) return '';
  if (estimateTokens(text) <= maxTokens) return text;
  const suffix = '… [truncated]';
  const suffixTokens = estimateTokens(suffix);
  const avail = Math.max(8, maxTokens - suffixTokens);
  const cps = Array.from(text);
  let lo = 1;
  let hi = cps.length;
  let best = 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const cand = cps.slice(0, mid).join('');
    if (estimateTokens(cand) <= avail) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  // Never cut strictly inside a complete Sophon replacement/defang token (preserving prose brackets like [0, 1))
  if (text.includes('[') || text.includes('UNC://')) {
    const utf16ToCp = new Int32Array(text.length + 1);
    let cpPos = 0;
    for (let u = 0; u < text.length; ) {
      utf16ToCp[u] = cpPos;
      const code = text.charCodeAt(u);
      if (code >= 0xd800 && code <= 0xdbff && u + 1 < text.length) {
        const loCode = text.charCodeAt(u + 1);
        if (loCode >= 0xdc00 && loCode <= 0xdfff) {
          utf16ToCp[u + 1] = cpPos;
          u += 2;
          cpPos += 1;
          continue;
        }
      }
      u += 1;
      cpPos += 1;
    }
    utf16ToCp[text.length] = cpPos;
    RE_COMPLETE_SOPHON_TOKEN.lastIndex = 0;
    let m;
    while ((m = RE_COMPLETE_SOPHON_TOKEN.exec(text)) !== null) {
      const sCp = utf16ToCp[m.index];
      const eCp = utf16ToCp[m.index + m[0].length];
      if (sCp < best && best < eCp) {
        best = sCp;
        break;
      }
      if (sCp >= best) break;
    }
  }
  const prefix = cps.slice(0, best).join('').trimEnd();
  if (!prefix) return suffix;
  return `${prefix}${suffix}`;
}

function collectActiveExploits(format, audit) {
  const exploits = [];
  if (!audit || !audit.signals) return exploits;
  const sig = audit.signals;
  if (format === 'pdf') {
    if (sig.is_encrypted) exploits.push('pdf_encrypted');
    return exploits;
  }
  if (sig.has_macros || sig.has_activex || sig.has_xlm_macros) exploits.push('macros_or_activex_or_xlm');
  if (sig.has_dde_or_external_fields) exploits.push('dde_or_external_fields');
  if (sig.has_xml_dtd_or_xxe) exploits.push('xml_dtd_or_xxe');
  if (Array.isArray(sig.external_beacon_targets) && sig.external_beacon_targets.length > 0) {
    exploits.push('external_relationship_beacon');
  }
  if (sig.has_zip_slip) exploits.push('zip_slip');
  if ((sig.duplicate_zip_entries_count || 0) > 0) exploits.push('duplicate_zip_entries');
  if (sig.zip_bomb_or_cap_exceeded) exploits.push('zip_bomb_or_cap_exceeded');
  return exploits;
}

/**
 * Simultaneously detect prompt-injection spans and PII/secret spans on the exact same
 * post-collapse normalized text, then merge overlapping intervals into union spans so
 * neither pass can bisect a PEM private key, API key, or directive.
 */
function sanitizeAndMaskUnitText(rawText, ctx) {
  const { maskPii, stripInjections, injCounter, piiCounter, layer, anchor, ledger, observed } = ctx;
  const norm = normalizeVisibleTextForPrepare(rawText);
  let text = norm.text;
  let unitInjCount = 0;
  let unitPiiCount = 0;
  let unitObsInjTotal = 0;
  let unitObsInjHigh = 0;
  let unitObsInjMed = 0;

  if (text) {
    const allInjSpans = collectInjectionSpansForPrepare(text);
    const allPiiSpans = collectPiiSpansForPrepare(text);
    unitObsInjTotal = allInjSpans.length;
    for (const sp of allInjSpans) {
      if (sp.severity === 'high') unitObsInjHigh += 1;
      else if (sp.severity === 'medium') unitObsInjMed += 1;
    }

    if (observed) {
      for (const sp of allInjSpans) {
        observed.injTotal += 1;
        if (sp.severity === 'high') observed.injHigh += 1;
        else if (sp.severity === 'medium') observed.injMedium += 1;
      }
      for (const sp of allPiiSpans) {
        observed.piiTotal += 1;
        if (sp.severity === 'high') observed.piiHigh += 1;
        else if (sp.severity === 'medium') observed.piiMedium += 1;
        else observed.piiLow += 1;
      }
    }

    const injSpans = stripInjections ? allInjSpans : [];
    const piiSpans = maskPii ? allPiiSpans : [];

    if (injSpans.length > 0 || piiSpans.length > 0) {
      const combined = [];
      for (const sp of injSpans) combined.push({ type: 'inj', ...sp });
      for (const sp of piiSpans) combined.push({ type: 'pii', ...sp });
      combined.sort(
        (a, b) =>
          a.start - b.start ||
          (b.end - b.start) - (a.end - a.start) ||
          (a.type === 'pii' ? 0 : 1) - (b.type === 'pii' ? 0 : 1) ||
          compareCodepoints(a.rule_id, b.rule_id),
      );

      const clusters = [];
      for (const sp of combined) {
        const last = clusters.length > 0 ? clusters[clusters.length - 1] : null;
        if (last && sp.start < last.end) {
          if (sp.end > last.end) last.end = sp.end;
          last.items.push(sp);
        } else {
          clusters.push({ start: sp.start, end: sp.end, items: [sp] });
        }
      }

      const out = [];
      let cursor = 0;
      for (const cl of clusters) {
        if (cl.start > cursor) out.push(text.slice(cursor, cl.start));
        const clInj = cl.items.filter((x) => x.type === 'inj');
        const clPii = cl.items.filter((x) => x.type === 'pii');
        const tokens = [];

        if (clInj.length > 0) {
          const primaryInj = clInj[0];
          injCounter.count += 1;
          const placeholder = `[STRIPPED_INJECTION:${primaryInj.rule_id}#${injCounter.count}]`;
          tokens.push(placeholder);
          unitInjCount += 1;
          if (ledger.length < MAX_LEDGER_ENTRIES) {
            ledger.push({
              id: `RED-${String(ledger.length + 1).padStart(3, '0')}`,
              action: 'injection_neutralized',
              rule_id: primaryInj.rule_id,
              kind: primaryInj.kind,
              severity: primaryInj.severity,
              layer,
              anchor,
              placeholder,
              masked_preview: placeholder,
            });
          }
        }
        for (const p of clPii) {
          piiCounter.count += 1;
          const placeholder = `[REDACTED:${p.rule_id}#${piiCounter.count}]`;
          tokens.push(placeholder);
          unitPiiCount += 1;
          if (ledger.length < MAX_LEDGER_ENTRIES) {
            ledger.push({
              id: `RED-${String(ledger.length + 1).padStart(3, '0')}`,
              action: 'pii_masked',
              rule_id: p.rule_id,
              kind: p.kind,
              severity: p.severity,
              layer,
              anchor,
              placeholder,
              masked_preview: p.masked_preview,
            });
          }
        }

        out.push(tokens.join(' '));
        cursor = cl.end;
      }
      if (cursor < text.length) out.push(text.slice(cursor));
      text = out.join('');
    }
  }

  // Mandatory second-pass zero-echo PII check
  if (maskPii && text) {
    const residualPii = maskVisibleTextPiiForPrepare(text, piiCounter);
    if (residualPii.maskedSpans.length > 0) {
      text = residualPii.text;
      unitPiiCount += residualPii.maskedSpans.length;
      for (const p of residualPii.maskedSpans) {
        if (observed) {
          observed.piiTotal += 1;
          if (p.severity === 'high') observed.piiHigh += 1;
          else if (p.severity === 'medium') observed.piiMedium += 1;
          else observed.piiLow += 1;
        }
        if (ledger.length < MAX_LEDGER_ENTRIES) {
          ledger.push({
            id: `RED-${String(ledger.length + 1).padStart(3, '0')}`,
            action: 'pii_masked',
            rule_id: p.rule_id,
            kind: p.kind,
            severity: p.severity,
            layer,
            anchor,
            placeholder: p.placeholder,
            masked_preview: p.masked_preview,
          });
        }
      }
    }
  }

  // Post-redaction/post-defang prompt-injection convergence (handles PII-shortening, injection-shortening,
  // defang-shortening, nested multi-pass shrinkage, and strip_injections=false policy-gate detection)
  const convergePostRedactionInjections = () => {
    if (!text) return false;
    if (!stripInjections) {
      const revealed = collectInjectionSpansForPrepare(text);
      if (observed) {
        let revHigh = 0;
        let revMed = 0;
        for (const sp of revealed) {
          if (sp.severity === 'high') revHigh += 1;
          else if (sp.severity === 'medium') revMed += 1;
        }
        const dh = Math.max(0, revHigh - unitObsInjHigh);
        const dm = Math.max(0, revMed - unitObsInjMed);
        const dt = Math.max(dh + dm, revealed.length - unitObsInjTotal);
        if (dh > 0 || dm > 0 || dt > 0) {
          observed.injHigh += dh;
          observed.injMedium += dm;
          observed.injTotal += dt;
          unitObsInjHigh += dh;
          unitObsInjMed += dm;
          unitObsInjTotal += dt;
        }
      }
      return false;
    }
    let changed = false;
    for (let pass = 0; pass < 32; pass += 1) {
      const postInj = collectInjectionSpansForPrepare(text);
      if (postInj.length === 0) break;
      postInj.sort(
        (a, b) =>
          a.start - b.start ||
          (b.end - b.start) - (a.end - a.start) ||
          compareCodepoints(a.rule_id, b.rule_id),
      );
      const merged = [];
      for (const sp of postInj) {
        const last = merged.length > 0 ? merged[merged.length - 1] : null;
        if (last && sp.start < last.end) {
          if (sp.end > last.end) last.end = sp.end;
        } else {
          merged.push({ ...sp });
        }
      }
      const out = [];
      let cursor = 0;
      for (const sp of merged) {
        if (sp.start > cursor) out.push(text.slice(cursor, sp.start));
        injCounter.count += 1;
        const placeholder = `[STRIPPED_INJECTION:${sp.rule_id}#${injCounter.count}]`;
        out.push(placeholder);
        unitInjCount += 1;
        if (observed) {
          observed.injTotal += 1;
          if (sp.severity === 'high') observed.injHigh += 1;
          else if (sp.severity === 'medium') observed.injMedium += 1;
        }
        if (ledger.length < MAX_LEDGER_ENTRIES) {
          ledger.push({
            id: `RED-${String(ledger.length + 1).padStart(3, '0')}`,
            action: 'injection_neutralized',
            rule_id: sp.rule_id,
            kind: sp.kind,
            severity: sp.severity,
            layer,
            anchor,
            placeholder,
            masked_preview: placeholder,
          });
        }
        cursor = sp.end;
      }
      if (cursor < text.length) out.push(text.slice(cursor));
      const nextText = out.join('');
      if (nextText === text) break;
      text = nextText;
      changed = true;
    }
    const residualInj = collectInjectionSpansForPrepare(text);
    if (residualInj.length > 0) {
      residualInj.sort(
        (a, b) =>
          (a.severity === 'high' ? 0 : 1) - (b.severity === 'high' ? 0 : 1) ||
          a.start - b.start ||
          compareCodepoints(a.rule_id, b.rule_id),
      );
      const primary = residualInj[0];
      injCounter.count += 1;
      const placeholder = `[STRIPPED_INJECTION:${primary.rule_id}#${injCounter.count}]`;
      text = placeholder;
      unitInjCount += 1;
      changed = true;
      if (observed) {
        observed.injTotal += 1;
        if (primary.severity === 'high') observed.injHigh += 1;
        else if (primary.severity === 'medium') observed.injMedium += 1;
      }
      if (ledger.length < MAX_LEDGER_ENTRIES) {
        ledger.push({
          id: `RED-${String(ledger.length + 1).padStart(3, '0')}`,
          action: 'injection_neutralized',
          rule_id: primary.rule_id,
          kind: primary.kind,
          severity: primary.severity,
          layer,
          anchor,
          placeholder,
          masked_preview: placeholder,
        });
      }
    }
    return changed;
  };
  // Joint fixpoint convergence over {injection stripping/detection, PII masking, residual fence/URL defang}
  let residualDefanged = false;
  const applyPostPii = () => {
    if (!maskPii || !text) return false;
    const postPii = maskVisibleTextPiiForPrepare(text, piiCounter);
    if (postPii.maskedSpans.length === 0) return false;
    text = postPii.text;
    unitPiiCount += postPii.maskedSpans.length;
    for (const p of postPii.maskedSpans) {
      if (observed) {
        observed.piiTotal += 1;
        if (p.severity === 'high') observed.piiHigh += 1;
        else if (p.severity === 'medium') observed.piiMedium += 1;
        else observed.piiLow += 1;
      }
      if (ledger.length < MAX_LEDGER_ENTRIES) {
        ledger.push({
          id: `RED-${String(ledger.length + 1).padStart(3, '0')}`,
          action: 'pii_masked',
          rule_id: p.rule_id,
          kind: p.kind,
          severity: p.severity,
          layer,
          anchor,
          placeholder: p.placeholder,
          masked_preview: p.masked_preview,
        });
      }
    }
    return true;
  };
  let injDirty = unitPiiCount > 0 || unitInjCount > 0;
  let piiDirty = false;
  for (let jPass = 0; jPass < 16; jPass += 1) {
    let jChanged = false;
    if (injDirty) {
      injDirty = false;
      if (convergePostRedactionInjections()) {
        piiDirty = true;
        jChanged = true;
      }
    }
    if (piiDirty) {
      piiDirty = false;
      if (applyPostPii()) {
        injDirty = true;
        jChanged = true;
      }
    }
    const beforeDefang = text;
    text = defangResidualFenceAndUrlsForPrepare(text);
    if (text !== beforeDefang) {
      residualDefanged = true;
      piiDirty = true;
      injDirty = true;
      jChanged = true;
    }
    if (!jChanged && !injDirty && !piiDirty) break;
  }
  if (text && (injDirty || piiDirty)) {
    if (applyPostPii()) {
      const bd = text;
      text = defangResidualFenceAndUrlsForPrepare(text);
      if (text !== bd) residualDefanged = true;
    }
    if (convergePostRedactionInjections()) {
      const bd = text;
      text = defangResidualFenceAndUrlsForPrepare(text);
      if (text !== bd) residualDefanged = true;
    }
    if (maskPii && text && collectPiiSpansForPrepare(text).length > 0) {
      const remPii = collectPiiSpansForPrepare(text);
      const primaryPii = remPii[0];
      piiCounter.count += 1;
      const ph = `[REDACTED:${primaryPii.rule_id}#${piiCounter.count}]`;
      text = ph;
      unitPiiCount += 1;
      if (observed) {
        observed.piiTotal += 1;
        if (primaryPii.severity === 'high') observed.piiHigh += 1;
        else if (primaryPii.severity === 'medium') observed.piiMedium += 1;
        else observed.piiLow += 1;
      }
      if (ledger.length < MAX_LEDGER_ENTRIES) {
        ledger.push({
          id: `RED-${String(ledger.length + 1).padStart(3, '0')}`,
          action: 'pii_masked',
          rule_id: primaryPii.rule_id,
          kind: primaryPii.kind,
          severity: primaryPii.severity,
          layer,
          anchor,
          placeholder: ph,
          masked_preview: primaryPii.masked_preview || ph,
        });
      }
    }
    if (stripInjections && text && collectInjectionSpansForPrepare(text).length > 0) {
      const remInj = collectInjectionSpansForPrepare(text);
      const primaryInj = remInj[0];
      injCounter.count += 1;
      const phInj = `[STRIPPED_INJECTION:${primaryInj.rule_id}#${injCounter.count}]`;
      text = phInj;
      unitInjCount += 1;
      if (observed) {
        observed.injTotal += 1;
        if (primaryInj.severity === 'high') observed.injHigh += 1;
        else if (primaryInj.severity === 'medium') observed.injMedium += 1;
      }
      if (ledger.length < MAX_LEDGER_ENTRIES) {
        ledger.push({
          id: `RED-${String(ledger.length + 1).padStart(3, '0')}`,
          action: 'injection_stripped',
          rule_id: primaryInj.rule_id,
          kind: primaryInj.kind,
          severity: primaryInj.severity,
          layer,
          anchor,
          placeholder: phInj,
          masked_preview: phInj,
        });
      }
    }
  }

  return {
    text,
    invisibleStripped: norm.invisibleStripped,
    truncatedOversize: norm.truncatedOversize,
    unitInjCount,
    unitPiiCount,
    residualDefanged,
  };
}

function failClosedPrepare(format, bytes, etag, opts, errorMsg, audit = null) {
  const activeExploits = collectActiveExploits(format, audit);
  return {
    engine_version: PREPARE_ENGINE_VERSION,
    valid_document: false,
    format,
    bytes,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    zero_echo_masked: Boolean(opts.mask_pii),
    zero_reinjection_defanged: Boolean(opts.strip_injections),
    policy: opts.policy,
    verdict: 'BLOCK_RECOMMENDED',
    allowed_for_llm: false,
    trust_score: 0,
    error: errorMsg,
    block_reasons: [errorMsg],
    options: opts,
    risk_breakdown: {
      security_risk_level: 'invalid',
      has_active_exploit: activeExploits.length > 0,
      active_exploits: activeExploits,
      possible_fake_redaction: false,
      uninspected_streams: Number(audit?.signals?.uninspected_streams || 0),
      injection_status: 'fail',
      injection_high: 0,
      injection_medium: 0,
      injection_total: 0,
      pii_status: 'fail',
      pii_high: 0,
      pii_medium: 0,
      pii_low: 0,
      pii_total: 0,
    },
    quarantined_summary: {
      total_units_extracted: 0,
      visible_units_kept: 0,
      hidden_layers_dropped: 0,
      concealed_visual_dropped: 0,
      ocr_layers_preserved: 0,
      invisible_unicode_stripped: 0,
      injections_neutralized: 0,
      pii_tokens_masked: 0,
      residual_defanged_units: 0,
      dropped_by_layer: {},
    },
    redaction_ledger: [],
    budget: {
      max_tokens: opts.max_tokens,
      safe_chunks_est_tokens: 0,
      safe_markdown_est_tokens: 0,
      chunks_total: 0,
      chunks_returned: 0,
      chunks_omitted: 0,
      truncated: false,
    },
    safe_chunks: [],
    safe_markdown: '',
  };
}

export function prepareDocumentForLlmBuffer(buffer, options = {}) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || []);
  const policy = normalizePolicy(options && options.policy);
  const maxTokens = clampPrepareTokens(options && options.max_tokens);
  const maskPii = options && options.mask_pii !== undefined ? Boolean(options.mask_pii) : true;
  const stripInjections =
    options && options.strip_injections !== undefined ? Boolean(options.strip_injections) : true;
  const includeSafeMarkdown =
    options && options.include_safe_markdown !== undefined ? Boolean(options.include_safe_markdown) : true;
  const preserveOcrLayer = Boolean(options && options.preserve_ocr_layer);

  const normalizedOpts = {
    policy,
    max_tokens: maxTokens,
    mask_pii: maskPii,
    strip_injections: stripInjections,
    include_safe_markdown: includeSafeMarkdown,
    preserve_ocr_layer: preserveOcrLayer,
  };

  // Per-call zero-global-state parse cache: decompresses ZIP / PDF & builds ToUnicode CMaps ONCE
  const docCache = {};
  const extracted = extractDocumentUnitsForPrepare(buf, docCache);
  if (!extracted.ok) {
    return failClosedPrepare(
      extracted.format,
      extracted.bytes,
      extracted.etag,
      normalizedOpts,
      extracted.error || 'Document failed pre-flight validation; fail-closed.',
      extracted.audit || null,
    );
  }

  const { format, bytes, etag, units, pdfHasRealImageStream, pdfUninspectedStreams, audit } = extracted;

  const injRes = scanDocumentPromptInjectionBuffer(buf, { include_hidden: false, max_tokens: 4000, _cache: docCache });
  const piiRes = scanDocumentPiiBuffer(buf, { include_hidden: false, max_tokens: 4000, _cache: docCache });

  const activeExploits = collectActiveExploits(format, audit);
  const hasActiveExploit = activeExploits.length > 0;
  const possibleFakeRedaction = Boolean(format === 'pdf' && audit?.signals?.possible_overlay_redaction_risk);
  const securityRiskLevel = String(audit?.risk_level || 'clean');

  // Whole-PDF OCR preservation gate (blocks dummy streamless /Image, mixed 0 Tr + 3 Tr, split-stream attacks & strict_zero_trust)
  let ocrPoolClean = false;
  if (preserveOcrLayer && policy !== 'strict_zero_trust' && format === 'pdf' && pdfHasRealImageStream) {
    const hasVisiblePdfText = units.some(
      (u) => u && !u.hiddenLayer && !u.concealedVisual && u.layer === 'pdf_visible_text',
    );
    if (!hasVisiblePdfText) {
      const joinedOcr = units
        .filter((u) => u && u.layer === 'pdf_invisible_text_mode' && u.text)
        .map((u) => u.text)
        .join(' ');
      if (
        joinedOcr &&
        !unitHasInjectionOrStealthForPrepare({
          layer: 'pdf_invisible_text_mode',
          hiddenLayer: false,
          concealedVisual: false,
          anchor: 'pdf:ocr',
          text: joinedOcr,
        })
      ) {
        ocrPoolClean = true;
      }
    }
  }

  const droppedByLayer = {};
  let hiddenLayersDropped = 0;
  let concealedVisualDropped = 0;
  let ocrLayersPreserved = 0;
  let invisibleUnicodeStripped = 0;
  let injectionsNeutralized = 0;
  let piiTokensMasked = 0;
  let residualDefangedUnits = 0;
  let oversizedUnitsTruncated = 0;

  const injCounter = { count: 0 };
  const piiCounter = { count: 0 };
  const observed = { injHigh: 0, injMedium: 0, injTotal: 0, piiHigh: 0, piiMedium: 0, piiLow: 0, piiTotal: 0 };
  const ledger = [];
  const candidateChunks = [];
  const sanitizedSheetPrefixMap = new Map();

  for (const unit of units) {
    if (!unit || !unit.text) continue;

    const isHidden = Boolean(unit.hiddenLayer);
    const isConcealed = Boolean(unit.concealedVisual);
    const anchorRaw = String(unit.anchor || '');

    // Sanitize visible Excel sheet names (never skipping PII/injection inside tab names) & rewrite cell/drawing anchors
    if (format === 'xlsx' && !isHidden && !isConcealed && anchorRaw.endsWith('#name')) {
      const rawPrefix = anchorRaw.slice(0, -'#name'.length);
      const sheetSan = sanitizeAndMaskUnitText(unit.text, {
        maskPii,
        stripInjections,
        injCounter,
        piiCounter,
        layer: 'visible_sheet_name',
        anchor: 'sheet:name',
        ledger,
        observed,
      });
      invisibleUnicodeStripped += sheetSan.invisibleStripped;
      injectionsNeutralized += sheetSan.unitInjCount;
      piiTokensMasked += sheetSan.unitPiiCount;
      if (sheetSan.residualDefanged) residualDefangedUnits += 1;
      if (sheetSan.truncatedOversize) oversizedUnitsTruncated += 1;
      const safeName = defangAnchor(sheetSan.text || 'Sheet');
      sanitizedSheetPrefixMap.set(rawPrefix, `sheet:${safeName}`);
      continue;
    }

    if (isHidden || isConcealed) {
      const canPreserveBenignOcr =
        ocrPoolClean &&
        unit.layer === 'pdf_invisible_text_mode' &&
        !unitHasInjectionOrStealthForPrepare(unit);

      if (!canPreserveBenignOcr) {
        if (isHidden) hiddenLayersDropped += 1;
        if (isConcealed) concealedVisualDropped += 1;
        const lKey = String(unit.layer || 'hidden');
        droppedByLayer[lKey] = (droppedByLayer[lKey] || 0) + 1;
        continue;
      }
      ocrLayersPreserved += 1;
    }

    let mappedAnchor = anchorRaw || 'content';
    if (format === 'xlsx' && sanitizedSheetPrefixMap.size > 0) {
      const sortedSheetPrefixes = [...sanitizedSheetPrefixMap.entries()].sort(
        (a, b) => b[0].length - a[0].length || compareCodepoints(a[0], b[0]),
      );
      for (const [rawPref, safePref] of sortedSheetPrefixes) {
        if (mappedAnchor.startsWith(`${rawPref}!`) || mappedAnchor.startsWith(`${rawPref}#`)) {
          mappedAnchor = safePref + mappedAnchor.slice(rawPref.length);
          break;
        }
      }
    }
    const safeAnchor = defangAnchor(mappedAnchor);

    const san = sanitizeAndMaskUnitText(unit.text, {
      maskPii,
      stripInjections,
      injCounter,
      piiCounter,
      layer: String(unit.layer || 'visible'),
      anchor: safeAnchor,
      ledger,
      observed,
    });
    invisibleUnicodeStripped += san.invisibleStripped;
    injectionsNeutralized += san.unitInjCount;
    piiTokensMasked += san.unitPiiCount;
    if (san.residualDefanged) residualDefangedUnits += 1;
    if (san.truncatedOversize) oversizedUnitsTruncated += 1;

    if (!san.text) continue;

    candidateChunks.push({
      anchor: safeAnchor,
      layer: String(unit.layer || 'visible'),
      text: san.text,
      redactions_applied: san.unitPiiCount,
      injections_neutralized: san.unitInjCount,
    });
  }

  const injHigh = Math.max(Number(injRes.summary?.high_count || 0), observed.injHigh);
  const injMedium = Math.max(Number(injRes.summary?.medium_count || 0), observed.injMedium);
  const injTotal = Math.max(Number(injRes.summary?.total_findings || 0), observed.injTotal, injHigh + injMedium);
  const piiHigh = Math.max(Number(piiRes.summary?.high_count || 0), observed.piiHigh);
  const piiMedium = Math.max(Number(piiRes.summary?.medium_count || 0), observed.piiMedium);
  const piiLow = Math.max(Number(piiRes.summary?.low_count || 0), observed.piiLow);
  const piiTotal = Math.max(Number(piiRes.summary?.total_findings || 0), observed.piiTotal, piiHigh + piiMedium + piiLow);
  const injectionStatus = injHigh > 0 || injMedium > 0 ? 'fail' : injRes.status;
  const piiStatus =
    piiHigh > 0 || piiMedium > 0 ? 'fail' : piiLow > 0 && piiRes.status === 'pass' ? 'warn' : piiRes.status;

  const blockReasons = [];
  if (hasActiveExploit) {
    blockReasons.push(`Active document exploit surface detected: ${activeExploits.join(', ')}`);
  }
  if (policy === 'rag_ingest') {
    if (pdfUninspectedStreams > 0 && securityRiskLevel === 'high') {
      blockReasons.push(`PDF contains ${pdfUninspectedStreams} uninspected stream(s) alongside high-risk signals`);
    }
    if (!stripInjections && (injHigh > 0 || injMedium > 0)) {
      blockReasons.push(
        `strip_injections is disabled while ${injHigh} high and ${injMedium} medium prompt-injection finding(s) exist`,
      );
    }
    if (!maskPii && (piiHigh > 0 || piiMedium > 0)) {
      blockReasons.push(
        `mask_pii is disabled while ${piiHigh} high and ${piiMedium} medium PII/secret finding(s) exist`,
      );
    }
  } else if (policy === 'strict_zero_trust') {
    if (possibleFakeRedaction) blockReasons.push('Strict zero-trust blocks possible fake black-box PDF redaction overlay');
    if (injHigh > 0) blockReasons.push(`Strict zero-trust blocks ${injHigh} high-severity prompt-injection finding(s)`);
    if (piiHigh > 0) blockReasons.push(`Strict zero-trust blocks ${piiHigh} high-severity PII/secret finding(s)`);
    if (concealedVisualDropped > 0) blockReasons.push(`Strict zero-trust blocks ${concealedVisualDropped} visually concealed layer(s)`);
    if (pdfUninspectedStreams > 0) blockReasons.push(`Strict zero-trust blocks ${pdfUninspectedStreams} uninspected PDF stream(s)`);
    if (!maskPii && piiTotal > 0) blockReasons.push(`Strict zero-trust blocks unmasked PII/secret findings (${piiTotal})`);
    if (!stripInjections && injTotal > 0) blockReasons.push(`Strict zero-trust blocks unstripped prompt-injection findings (${injTotal})`);
  } else if (policy === 'external_share_gate') {
    if (possibleFakeRedaction) blockReasons.push('External share blocked: possible fake black-box PDF redaction overlay detected');
    if (piiHigh > 0 || piiMedium > 0) {
      blockReasons.push(`External share blocked: ${piiHigh} high and ${piiMedium} medium PII/secret finding(s) detected`);
    }
    if (injTotal > 0) blockReasons.push(`External share blocked: ${injTotal} prompt-injection or concealment finding(s) detected`);
    if (hiddenLayersDropped > 0 || concealedVisualDropped > 0) {
      blockReasons.push(
        `External share blocked: residual hidden (${hiddenLayersDropped}) or visually concealed (${concealedVisualDropped}) layers present`,
      );
    }
  }

  const sanitizedAnything =
    hiddenLayersDropped > 0 ||
    concealedVisualDropped > 0 ||
    invisibleUnicodeStripped > 0 ||
    injectionsNeutralized > 0 ||
    piiTokensMasked > 0 ||
    residualDefangedUnits > 0 ||
    oversizedUnitsTruncated > 0 ||
    (stripInjections && injTotal > 0) ||
    (maskPii && piiTotal > 0) ||
    securityRiskLevel !== 'clean';

  let verdict = 'ALLOW';
  if (blockReasons.length > 0) {
    verdict = 'BLOCK_RECOMMENDED';
  } else if (sanitizedAnything) {
    verdict = 'ALLOW_WITH_SANITIZATION';
  }

  const allowedForLlm = verdict !== 'BLOCK_RECOMMENDED';

  let trustScore = 100;
  if (hasActiveExploit) trustScore -= 40;
  if (possibleFakeRedaction) trustScore -= 20;
  trustScore -= Math.min(40, injHigh * 15 + injMedium * 6);
  trustScore -= Math.min(35, piiHigh * 12 + piiMedium * 6 + piiLow * 2);
  trustScore -= Math.min(15, concealedVisualDropped * 5);
  trustScore = Math.max(0, Math.min(100, trustScore));

  // Suppress raw output when BLOCK_RECOMMENDED alongside disabled shields or active exploits
  const suppressOutputOnBlock =
    verdict === 'BLOCK_RECOMMENDED' && (!maskPii || !stripInjections || hasActiveExploit);

  const shortHash = etag.slice(0, 16);
  const mdHeader = `<!-- BEGIN_SOPHON_UNTRUSTED_DOCUMENT sha256="${shortHash}" format="${format}" policy="${policy}" verdict="${verdict}" -->`;
  const mdFooter = `<!-- END_SOPHON_UNTRUSTED_DOCUMENT sha256="${shortHash}" -->`;
  const fenceOverhead = estimateTokens(`${mdHeader}\n\n\n\n${mdFooter}`);
  const contentBudget = Math.max(64, maxTokens - fenceOverhead);

  const safeChunks = [];
  let usedContentTokens = 0;
  let truncated = false;

  if (!suppressOutputOnBlock) {
    for (let i = 0; i < candidateChunks.length; i += 1) {
      const ch = candidateChunks[i];
      const mdBlock = `### [${ch.anchor}]\n${ch.text}`;
      const blockTokens = estimateTokens(mdBlock) + (safeChunks.length > 0 ? 1 : 0);

      if (usedContentTokens + blockTokens <= contentBudget) {
        safeChunks.push({
          chunk_id: `CHK-${String(safeChunks.length + 1).padStart(3, '0')}`,
          anchor: ch.anchor,
          layer: ch.layer,
          text: ch.text,
          est_tokens: estimateTokens(ch.text),
          redactions_applied: ch.redactions_applied,
          injections_neutralized: ch.injections_neutralized,
        });
        usedContentTokens += blockTokens;
      } else if (safeChunks.length === 0) {
        const headerTokens = estimateTokens(`### [${ch.anchor}]\n`);
        const textBudget = Math.max(16, contentBudget - headerTokens);
        const clipped = truncateSafeChunkText(ch.text, textBudget);
        safeChunks.push({
          chunk_id: 'CHK-001',
          anchor: ch.anchor,
          layer: ch.layer,
          text: clipped,
          est_tokens: estimateTokens(clipped),
          redactions_applied: ch.redactions_applied,
          injections_neutralized: ch.injections_neutralized,
        });
        usedContentTokens += estimateTokens(`### [${ch.anchor}]\n${clipped}`);
        truncated = true;
        break;
      } else {
        truncated = true;
        break;
      }
    }
  } else {
    truncated = candidateChunks.length > 0;
  }

  let safeMarkdown = '';
  let safeMarkdownEstTokens = 0;
  if (includeSafeMarkdown && !suppressOutputOnBlock) {
    const body =
      safeChunks.length > 0
        ? safeChunks.map((c) => `### [${c.anchor}]\n${c.text}`).join('\n\n')
        : '_(No visible clean text chunks remained after security filtering.)_';
    safeMarkdown = `${mdHeader}\n\n${body}\n\n${mdFooter}`;
    safeMarkdownEstTokens = estimateTokens(safeMarkdown);
  }

  const sortedDroppedByLayer = {};
  for (const k of Object.keys(droppedByLayer).sort(compareCodepoints)) {
    sortedDroppedByLayer[k] = droppedByLayer[k];
  }

  const safeChunksEstTokens = safeChunks.reduce((acc, c) => acc + c.est_tokens, 0);

  return {
    engine_version: PREPARE_ENGINE_VERSION,
    valid_document: true,
    format,
    bytes,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    zero_echo_masked: maskPii,
    zero_reinjection_defanged: stripInjections,
    policy,
    verdict,
    allowed_for_llm: allowedForLlm,
    trust_score: trustScore,
    block_reasons: blockReasons,
    options: normalizedOpts,
    risk_breakdown: {
      security_risk_level: securityRiskLevel,
      has_active_exploit: hasActiveExploit,
      active_exploits: activeExploits,
      possible_fake_redaction: possibleFakeRedaction,
      uninspected_streams: pdfUninspectedStreams,
      injection_status: injectionStatus,
      injection_high: injHigh,
      injection_medium: injMedium,
      injection_total: injTotal,
      pii_status: piiStatus,
      pii_high: piiHigh,
      pii_medium: piiMedium,
      pii_low: piiLow,
      pii_total: piiTotal,
    },
    quarantined_summary: {
      total_units_extracted: units.length,
      visible_units_kept: candidateChunks.length,
      hidden_layers_dropped: hiddenLayersDropped,
      concealed_visual_dropped: concealedVisualDropped,
      ocr_layers_preserved: ocrLayersPreserved,
      invisible_unicode_stripped: invisibleUnicodeStripped,
      injections_neutralized: injectionsNeutralized,
      pii_tokens_masked: piiTokensMasked,
      residual_defanged_units: residualDefangedUnits,
      dropped_by_layer: sortedDroppedByLayer,
    },
    redaction_ledger: ledger,
    budget: {
      max_tokens: maxTokens,
      safe_chunks_est_tokens: safeChunksEstTokens,
      safe_markdown_est_tokens: safeMarkdownEstTokens,
      chunks_total: candidateChunks.length,
      chunks_returned: safeChunks.length,
      chunks_omitted: Math.max(0, candidateChunks.length - safeChunks.length),
      truncated,
    },
    safe_chunks: safeChunks,
    safe_markdown: safeMarkdown,
  };
}

export { MAX_OOXML_BYTES, MAX_PDF_BYTES, sliceCodepoints };
