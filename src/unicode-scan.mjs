/**
 * Pure ESM zero-dependency scanner & cleaner for invisible / deceptive Unicode characters:
 *   1. Zero-width & invisible formatters (U+200B..U+200F, U+2060..U+2064, U+FEFF, U+00AD)
 *   2. Bidirectional override / isolate controls (U+202A..U+202E, U+2066..U+2069, U+061C)
 *   3. Unicode Tag characters (U+E0000..U+E007F) — used in invisible LLM prompt injections & watermarks
 */

const ZERO_WIDTH_MAP = new Map([
  [0x00ad, 'SHY (Soft Hyphen)'],
  [0x200b, 'ZWSP (Zero-Width Space)'],
  [0x200c, 'ZWNJ (Zero-Width Non-Joiner)'],
  [0x200d, 'ZWJ (Zero-Width Joiner)'],
  [0x200e, 'LRM (Left-to-Right Mark)'],
  [0x200f, 'RLM (Right-to-Left Mark)'],
  [0x2060, 'WJ (Word Joiner)'],
  [0x2061, 'FA (Function Application)'],
  [0x2062, 'IT (Invisible Times)'],
  [0x2063, 'IS (Invisible Separator)'],
  [0x2064, 'IP (Invisible Plus)'],
  [0xfeff, 'BOM / ZWNBSP'],
]);

const BIDI_MAP = new Map([
  [0x061c, 'ALM (Arabic Letter Mark)'],
  [0x202a, 'LRE (Left-to-Right Embedding)'],
  [0x202b, 'RLE (Right-to-Left Embedding)'],
  [0x202c, 'PDF (Pop Directional Formatting)'],
  [0x202d, 'LRO (Left-to-Right Override)'],
  [0x202e, 'RLO (Right-to-Left Override)'],
  [0x2066, 'LRI (Left-to-Right Isolate)'],
  [0x2067, 'RLI (Right-to-Left Isolate)'],
  [0x2068, 'FSI (First Strong Isolate)'],
  [0x2069, 'PDI (Pop Directional Isolate)'],
]);

export function formatCodePoint(cp) {
  return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
}

export function classifyCodePoint(cp) {
  if (cp >= 0xe0000 && cp <= 0xe007f) {
    const decoded = cp >= 0xe0020 && cp <= 0xe007e ? String.fromCodePoint(cp - 0xe0000) : '';
    return {
      category: 'unicode_tag',
      severity: 'high',
      code: formatCodePoint(cp),
      name: decoded ? `TAG "${decoded}"` : 'Unicode Tag Control',
      decoded,
    };
  }
  if (BIDI_MAP.has(cp)) {
    return {
      category: 'bidi_control',
      severity: 'high',
      code: formatCodePoint(cp),
      name: BIDI_MAP.get(cp),
      decoded: '',
    };
  }
  if (ZERO_WIDTH_MAP.has(cp)) {
    return {
      category: 'zero_width',
      severity: 'medium',
      code: formatCodePoint(cp),
      name: ZERO_WIDTH_MAP.get(cp),
      decoded: '',
    };
  }
  return null;
}

export function encodeUnicodeTagPayload(asciiText) {
  let out = '';
  for (const ch of String(asciiText || '')) {
    const cp = ch.codePointAt(0);
    if (cp >= 0x20 && cp <= 0x7e) out += String.fromCodePoint(0xe0000 + cp);
  }
  return out;
}

const MAX_FINDINGS_LISTED = 200;

export function scanUnicodeText(raw, options = {}) {
  const input = String(raw || '');
  const includeCleaned = Boolean(options.include_cleaned);
  const findings = [];
  const counts = { zero_width: 0, bidi_control: 0, unicode_tag: 0 };
  const hiddenTagChars = [];
  const cleanedChars = includeCleaned ? [] : null;

  let line = 1;
  let col = 1;
  let index = 0;
  let totalHidden = 0;

  for (const ch of input) {
    const cp = ch.codePointAt(0);
    const hit = classifyCodePoint(cp);
    if (hit) {
      totalHidden += 1;
      counts[hit.category] += 1;
      if (hit.decoded && hiddenTagChars.length < 4096) {
        hiddenTagChars.push(hit.decoded);
      }
      if (findings.length < MAX_FINDINGS_LISTED) {
        findings.push({ index, line, col, ...hit });
      }
    } else if (cleanedChars !== null) {
      cleanedChars.push(ch);
    }
    if (ch === '\n') {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
    index += 1;
  }

  let riskLevel = 'clean';
  if (counts.unicode_tag > 0 || counts.bidi_control > 0) {
    riskLevel = 'high';
  } else if (counts.zero_width > 0) {
    riskLevel = 'medium';
  }

  const decodedTagPayload = hiddenTagChars.join('');
  const result = {
    clean: totalHidden === 0,
    risk_level: riskLevel,
    total_code_points: index,
    visible_code_points: index - totalHidden,
    total_hidden: totalHidden,
    counts,
    decoded_tag_payload: decodedTagPayload,
    findings_truncated: totalHidden > findings.length,
    findings,
    remediation:
      totalHidden === 0
        ? ['No invisible zero-width formatters, Bidi override controls, or Unicode Tag payloads detected.']
        : [
            'Strip invisible Unicode controls before passing untrusted text or document extracts into LLM prompts, code reviews, or filenames.',
            'Inspect any decoded_tag_payload or Bidi Trojan Source overrides (U+202E/U+2066..U+2069) as potential prompt-injection or filename-spoofing attempts.',
            'Interactive zero-upload browser X-Ray: https://tools.heycue.io/unicode/?lang=en',
          ],
  };

  if (includeCleaned) {
    result.cleaned_text = cleanedChars.join('');
  }
  return result;
}
