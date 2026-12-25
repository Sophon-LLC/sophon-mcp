import {
  App,
  applyDocumentTheme,
  applyHostFonts,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const app = new App({ name: 'Cue Office Inspector', version: '1.5.0' }, {});

let hostCaps = {};
let lastInputArgs = null;
let lastPayload = null;
let busy = false;

const root = document.getElementById('app');

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function createCueMarkSvg() {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 32 32');
  svg.setAttribute('width', '22');
  svg.setAttribute('height', '22');
  svg.setAttribute('aria-hidden', 'true');
  const rect = document.createElementNS(ns, 'rect');
  rect.setAttribute('x', '1');
  rect.setAttribute('y', '1');
  rect.setAttribute('width', '30');
  rect.setAttribute('height', '30');
  rect.setAttribute('rx', '8');
  rect.setAttribute('fill', '#FFF2EB');
  rect.setAttribute('stroke', '#F6CBB7');
  rect.setAttribute('stroke-width', '1.5');
  svg.appendChild(rect);
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', 'M22.8 10.6C16.2 10.9 10.2 14.3 9.4 18.6C8.8 21.8 13.4 23.1 21.6 21.4');
  path.setAttribute('fill', 'none');
  path.setAttribute('stroke', '#E33E2B');
  path.setAttribute('stroke-width', '2.8');
  path.setAttribute('stroke-linecap', 'round');
  svg.appendChild(path);
  const dot = document.createElementNS(ns, 'circle');
  dot.setAttribute('cx', '23.2');
  dot.setAttribute('cy', '10.6');
  dot.setAttribute('r', '2.1');
  dot.setAttribute('fill', '#E33E2B');
  svg.appendChild(dot);
  return svg;
}

function parsePayload(result) {
  if (!result || typeof result !== 'object') return null;
  if (result.structuredContent && typeof result.structuredContent === 'object') {
    return result.structuredContent;
  }
  const blocks = Array.isArray(result.content) ? result.content : [];
  for (const b of blocks) {
    if (b && b.type === 'text' && typeof b.text === 'string') {
      try {
        const parsed = JSON.parse(b.text);
        if (parsed && typeof parsed === 'object') return parsed;
      } catch (_e) {
        return { raw_text: b.text, isError: Boolean(result.isError) };
      }
    }
  }
  return null;
}

function detectMode(payload) {
  if (!payload || typeof payload !== 'object') return 'empty';
  if (payload.view === 'cue_office_inspector_home') return 'welcome';
  if (Array.isArray(payload.checks) && typeof payload.score === 'number') return 'quality';
  if (payload.level === 'L3' && payload.security_delta) return 'diff';
  if ((payload.level === 'L0' || payload.level === 'L1' || payload.level === 'L2') && payload.budget) return 'context';
  if (typeof payload.valid_ooxml_package === 'boolean' && payload.signals) return 'ooxml_audit';
  if (typeof payload.valid_pdf_header === 'boolean' && payload.signals) return 'pdf_audit';
  if (typeof payload.clean === 'boolean' && payload.counts && typeof payload.total_hidden === 'number') return 'unicode';
  return 'generic';
}

function pill(text, tone) {
  return el('span', 'pill' + (tone ? ' pill-' + tone : ''), text);
}

function kpi(label, value, tone) {
  const box = el('div', 'kpi');
  box.appendChild(el('div', 'kpi-label', label));
  box.appendChild(el('div', 'kpi-val' + (tone ? ' tone-' + tone : ''), value));
  return box;
}

function riskTone(level) {
  const low = String(level || '').toLowerCase();
  if (low === 'high' || low === 'fail' || low === 'invalid' || low === 'critical') return 'danger';
  if (low === 'medium' || low === 'warning') return 'warn';
  if (low === 'clean' || low === 'pass') return 'ok';
  return 'info';
}

function buildCompactSummary(payload, mode) {
  if (mode === 'quality') {
    const s = payload.summary || {};
    return (
      `Cue Office Quality Gate (${String(payload.format || '').toUpperCase()}): ` +
      `status=${payload.status}, score=${payload.score}/100, ` +
      `errors=${s.error_count || 0}, warnings=${s.warning_count || 0}` +
      (s.circular_cycles ? `, circular_cycles=${s.circular_cycles}` : '') +
      (s.hardcoded_plug_overrides ? `, hardcoded_plugs=${s.hardcoded_plug_overrides}` : '')
    );
  }
  if (mode === 'diff') {
    const sd = payload.security_delta || {};
    const s = payload.summary || {};
    return (
      `Cue Office L3 Diff (${String(payload.format || '').toUpperCase()}): ` +
      `total_changes=${s.total_changes || 0}, ` +
      `risk=${sd.risk_before || 'clean'}->${sd.risk_after || 'clean'}` +
      (sd.risk_escalated ? ` (ESCALATED: ${(sd.new_risks || []).join(', ')})` : '') +
      (s.formula_hardcoded_overrides ? `, formula_overrides=${s.formula_hardcoded_overrides}` : '')
    );
  }
  if (mode === 'ooxml_audit' || mode === 'pdf_audit') {
    const count = Array.isArray(payload.findings) ? payload.findings.length : 0;
    return `Cue Office Security Audit (${String(payload.format || 'pdf').toUpperCase()}): risk_level=${payload.risk_level}, findings=${count}`;
  }
  if (mode === 'context') {
    const b = payload.budget || {};
    return `Cue Office Context ${payload.level} (${String(payload.format || '').toUpperCase()}): ${b.returned_est_tokens || 0}/${b.full_doc_est_tokens || 0} est tokens, risk=${(payload.security_summary && payload.security_summary.risk_level) || 'unknown'}`;
  }
  if (mode === 'unicode') {
    const c = payload.counts || {};
    return (
      `Cue Office Unicode Scan: risk_level=${payload.risk_level || 'clean'}, ` +
      `total_hidden=${payload.total_hidden || 0} ` +
      `(tags=${c.unicode_tag || 0}, bidi=${c.bidi_control || 0}, zw=${c.zero_width || 0})`
    );
  }
  return 'Cue Office Inspector v1.5.0';
}

function buildHeader(title, subtitle, badgeText, badgeTone) {
  const hdr = el('header', 'hdr');
  const left = el('div', 'hdr-left');
  left.appendChild(createCueMarkSvg());
  const titles = el('div', 'hdr-titles');
  titles.appendChild(el('h1', 'title', title));
  if (subtitle) titles.appendChild(el('div', 'subtitle', subtitle));
  left.appendChild(titles);
  hdr.appendChild(left);

  const right = el('div', 'hdr-right');
  if (badgeText) right.appendChild(pill(badgeText, badgeTone));
  if (lastPayload && hostCaps.updateModelContext && detectMode(lastPayload) !== 'welcome') {
    const attachBtn = el('button', 'btn btn-subtle', 'Attach summary');
    attachBtn.type = 'button';
    attachBtn.addEventListener('click', async () => {
      const mode = detectMode(lastPayload);
      const summary = buildCompactSummary(lastPayload, mode);
      try {
        await app.updateModelContext({
          content: [
            {
              type: 'text',
              text: summary,
              _meta: {
                'com.google.antigravity/ui': {
                  label: 'Cue Office Report',
                  description: summary,
                },
              },
            },
          ],
        });
        attachBtn.textContent = 'Attached';
        setTimeout(() => { attachBtn.textContent = 'Attach summary'; }, 1600);
      } catch (_err) {
        attachBtn.textContent = 'Attach failed';
      }
    });
    right.appendChild(attachBtn);
  }
  hdr.appendChild(right);
  return hdr;
}

function buildFooter() {
  const ftr = el('footer', 'ftr');
  ftr.appendChild(el('span', 'ftr-note', 'Cue Office · Zero-persistence static engine v1.5.0 (MIT) · Untrusted document data rendered read-only'));
  if (hostCaps.openLinks) {
    const links = el('div', 'ftr-links');
    const webBtn = el('button', 'link-btn', 'Browser Checker');
    webBtn.type = 'button';
    webBtn.addEventListener('click', () => app.openLink({ url: 'https://cueoffice.ai/tools/ooxml-security-checker' }).catch(() => {}));
    const appBtn = el('button', 'link-btn', 'Get Cue Office');
    appBtn.type = 'button';
    appBtn.addEventListener('click', () => app.openLink({ url: 'https://cueoffice.ai/' }).catch(() => {}));
    links.appendChild(webBtn);
    links.appendChild(appBtn);
    ftr.appendChild(links);
  }
  return ftr;
}

function renderWelcome(payload) {
  const wrap = el('div', 'stack');
  wrap.appendChild(
    buildHeader(
      'Cue Office Inspector',
      'Zero-dependency Office (.docx / .xlsx / .pptx) & PDF security, formula-graph quality gate, and L0–L3 context inspector',
      'v' + String(payload.version || '1.5.0'),
      'info'
    )
  );

  const grid = el('div', 'card-grid');
  const features = [
    {
      name: 'Quality & Formula-Graph Gate',
      tool: 'verify_ooxml_quality',
      desc: 'Catch Excel circular cycles, missing cached <v> values, R1C1 hardcoded plugs, dangling sheets, unresolved placeholders, broken Word bookmarks, and dense slides.',
      prompt: 'Verify the quality and Excel formula graph of my Office document using verify_ooxml_quality.',
    },
    {
      name: 'Outbound Security & Leak Audit',
      tool: 'audit_ooxml_locally / audit_pdf_bytes_locally',
      desc: 'Detect VBA/XLM macros, DDE & WEBSERVICE formulas, external beacons, tracked deletions, veryHidden sheets, fake PDF black-box redactions, and Unicode prompt injections.',
      prompt: 'Run a local outbound security and leak audit on my Office or PDF file before sharing.',
    },
    {
      name: 'Progressive Context (L0 / L1 / L2)',
      tool: 'inspect_ooxml_context',
      desc: 'Inspect huge workbooks, contracts, and decks under strict token budgets (Manifest -> Outline/Schema -> Surgical Anchor Slice) with hidden-content fencing.',
      prompt: 'Inspect my Office document progressively starting with L0 manifest and L1 outline using inspect_ooxml_context.',
    },
    {
      name: 'L3 Semantic Revision Diff',
      tool: 'diff_ooxml_documents',
      desc: 'Compare two revisions without XML noise to flag silent Excel formula-to-hardcoded overrides, introduced #REF! errors, clause edits, and security risk escalations.',
      prompt: 'Compare two revisions of my Office document semantically using diff_ooxml_documents.',
    },
  ];

  for (const f of features) {
    const card = el('div', 'feature-card');
    card.appendChild(el('div', 'feature-title', f.name));
    card.appendChild(el('div', 'feature-tool', f.tool));
    card.appendChild(el('p', 'feature-desc', f.desc));
    if (hostCaps.message) {
      const btn = el('button', 'btn btn-primary', 'Run in chat');
      btn.type = 'button';
      btn.addEventListener('click', () => {
        app.sendMessage({ role: 'user', content: [{ type: 'text', text: f.prompt }] }).catch(() => {});
      });
      card.appendChild(btn);
    }
    grid.appendChild(card);
  }
  wrap.appendChild(grid);
  wrap.appendChild(buildFooter());
  return wrap;
}

function renderQuality(payload) {
  const wrap = el('div', 'stack');
  const s = payload.summary || {};
  const tone = riskTone(payload.status);
  wrap.appendChild(
    buildHeader(
      'OOXML Quality & Formula-Graph Gate',
      String(payload.format || 'ooxml').toUpperCase() + (payload.etag_sha256 ? ' · SHA-256 ' + payload.etag_sha256.slice(0, 12) : ''),
      String(payload.status || 'unknown').toUpperCase() + ' · ' + String(payload.score) + '/100',
      tone
    )
  );

  const kpis = el('div', 'kpi-grid');
  kpis.appendChild(kpi('Quality Score', String(payload.score) + ' / 100', tone));
  kpis.appendChild(kpi('Errors', String(s.error_count || 0), (s.error_count || 0) > 0 ? 'danger' : 'ok'));
  kpis.appendChild(kpi('Warnings', String(s.warning_count || 0), (s.warning_count || 0) > 0 ? 'warn' : 'ok'));
  if (payload.format === 'xlsx') {
    kpis.appendChild(kpi('Formulas / Cycles', String(s.formula_cells || 0) + ' / ' + String(s.circular_cycles || 0), (s.circular_cycles || 0) > 0 ? 'danger' : 'info'));
  } else if (payload.format === 'docx') {
    kpis.appendChild(kpi('Placeholders / Bookmarks', String(s.unresolved_placeholders || 0) + ' / ' + String(s.broken_bookmarks || 0), ((s.unresolved_placeholders || 0) + (s.broken_bookmarks || 0)) > 0 ? 'danger' : 'ok'));
  } else {
    kpis.appendChild(kpi('Slides / Dense', String(s.slides_inspected || 0) + ' / ' + String(s.dense_slides || 0), (s.dense_slides || 0) > 0 ? 'warn' : 'ok'));
  }
  wrap.appendChild(kpis);

  const sec = el('div', 'section');
  sec.appendChild(el('div', 'section-title', 'Quality Checks (' + String((payload.checks || []).length) + ')'));
  const checks = Array.isArray(payload.checks) ? payload.checks : [];
  if (checks.length === 0) {
    const okBox = el('div', 'item item-ok');
    okBox.appendChild(el('div', 'item-title', 'All deterministic quality & formula-graph checks passed.'));
    sec.appendChild(okBox);
  } else {
    for (const c of checks) {
      const sevCls = c.severity === 'error' ? 'danger' : c.severity === 'warning' ? 'warn' : 'info';
      const box = el('div', 'item item-' + sevCls);
      box.appendChild(
        el(
          'div',
          'item-title',
          '[' + String(c.severity || 'info').toUpperCase() + ' · ' + String(c.rule_id || '') + ' · ' + String(c.anchor || '') + '] ' + String(c.message || '')
        )
      );
      if (c.evidence) {
        box.appendChild(el('pre', 'item-code', JSON.stringify(c.evidence)));
      }
      sec.appendChild(box);
    }
  }
  wrap.appendChild(sec);
  wrap.appendChild(buildFooter());
  return wrap;
}

function renderDiff(payload) {
  const wrap = el('div', 'stack');
  const sd = payload.security_delta || {};
  const s = payload.summary || {};
  const tone = sd.risk_escalated ? 'danger' : (s.formula_hardcoded_overrides || s.formula_errors_introduced) ? 'warn' : 'ok';

  wrap.appendChild(
    buildHeader(
      'L3 Structural & Semantic OOXML Diff',
      String(payload.format || 'ooxml').toUpperCase() + ' · ' + String(s.total_changes || 0) + ' structural change(s)',
      sd.risk_escalated ? 'RISK ESCALATED' : String(sd.risk_before || 'clean').toUpperCase() + ' -> ' + String(sd.risk_after || 'clean').toUpperCase(),
      tone
    )
  );

  const alert = el('div', 'banner banner-' + (sd.risk_escalated ? 'danger' : 'ok'));
  alert.textContent =
    'Security Delta: ' +
    String(sd.risk_before || 'clean').toUpperCase() +
    ' -> ' +
    String(sd.risk_after || 'clean').toUpperCase() +
    (Array.isArray(sd.new_risks) && sd.new_risks.length > 0 ? ' · New risks: ' + sd.new_risks.join(', ') : ' · No new security risks introduced');
  wrap.appendChild(alert);

  const kpis = el('div', 'kpi-grid');
  kpis.appendChild(kpi('Total Changes', String(s.total_changes || 0), (s.total_changes || 0) > 0 ? 'info' : 'ok'));
  if (payload.format === 'xlsx') {
    kpis.appendChild(kpi('Formula Overrides', String(s.formula_hardcoded_overrides || 0), (s.formula_hardcoded_overrides || 0) > 0 ? 'danger' : 'ok'));
    kpis.appendChild(kpi('Introduced Errors', String(s.formula_errors_introduced || 0), (s.formula_errors_introduced || 0) > 0 ? 'danger' : 'ok'));
  } else if (payload.format === 'docx') {
    kpis.appendChild(kpi('Paragraphs Modified', String(s.paragraphs_modified || 0), 'info'));
    kpis.appendChild(kpi('Table Changes', String(s.table_changes || 0), (s.table_changes || 0) > 0 ? 'warn' : 'ok'));
  } else {
    kpis.appendChild(kpi('Slides Modified', String(s.slides_modified || 0), 'info'));
    kpis.appendChild(kpi('Notes Changes', String(s.speaker_notes_changes || 0), (s.speaker_notes_changes || 0) > 0 ? 'warn' : 'ok'));
  }
  if (payload.budget) {
    kpis.appendChild(kpi('Token Budget', String(payload.budget.returned_est_tokens || 0) + ' / ' + String(payload.budget.max_tokens || 0), 'info'));
  }
  wrap.appendChild(kpis);

  const sec = el('div', 'section');
  const changes = Array.isArray(payload.changes) ? payload.changes : [];
  sec.appendChild(el('div', 'section-title', 'Semantic Changes (' + String(changes.length) + ')'));
  if (changes.length === 0) {
    const okBox = el('div', 'item item-ok');
    okBox.appendChild(el('div', 'item-title', 'No visible structural or semantic differences detected.'));
    sec.appendChild(okBox);
  } else {
    for (const ch of changes) {
      const high = ch.kind === 'formula_hardcoded_override' || Boolean(ch.introduced_error) || ch.kind === 'sheet_removed' || ch.kind === 'slide_removed';
      const box = el('div', 'item item-' + (high ? 'danger' : 'warn'));
      box.appendChild(
        el(
          'div',
          'item-title',
          '[' + String(ch.kind || 'change') + (ch.introduced_error ? ' · INTRODUCED_ERROR' : '') + ' · ' + String(ch.anchor || '') + ']'
        )
      );
      const rest = {};
      for (const k of Object.keys(ch)) {
        if (k !== 'kind' && k !== 'anchor') rest[k] = ch[k];
      }
      if (Object.keys(rest).length > 0) {
        box.appendChild(el('pre', 'item-code', JSON.stringify(rest, null, 2)));
      }
      sec.appendChild(box);
    }
  }
  wrap.appendChild(sec);
  wrap.appendChild(buildFooter());
  return wrap;
}

function collectAnchors(payload) {
  const out = [];
  if (payload.manifest) {
    if (Array.isArray(payload.manifest.recommended_anchors)) {
      for (const a of payload.manifest.recommended_anchors) out.push(a);
    }
    if (Array.isArray(payload.manifest.sheets)) {
      for (const s of payload.manifest.sheets) {
        if (s && s.anchor && s.state === 'visible') out.push(s.anchor);
      }
    }
  } else if (payload.outline) {
    if (Array.isArray(payload.outline.sections)) {
      for (const s of payload.outline.sections.slice(0, 8)) {
        if (s && s.anchor) out.push(s.anchor);
      }
    }
    if (Array.isArray(payload.outline.sheets)) {
      for (const s of payload.outline.sheets.slice(0, 8)) {
        if (s && s.anchor && s.state === 'visible') out.push(s.anchor);
      }
    }
    if (Array.isArray(payload.outline.slides)) {
      for (const s of payload.outline.slides.slice(0, 8)) {
        if (s && s.anchor && !s.hidden) out.push(s.anchor);
      }
    }
  }
  return [...new Set(out)].slice(0, 10);
}

async function drillContext(level, anchor) {
  if (busy || !hostCaps.serverTools || !lastInputArgs) return;
  const baseArgs = {};
  if (lastInputArgs.file_path) baseArgs.file_path = lastInputArgs.file_path;
  else if (lastInputArgs.ooxml_base64) baseArgs.ooxml_base64 = lastInputArgs.ooxml_base64;
  else return;
  baseArgs.level = level;
  if (anchor) baseArgs.anchor = anchor;
  if (lastInputArgs.max_tokens) baseArgs.max_tokens = lastInputArgs.max_tokens;
  if (lastInputArgs.include_hidden) baseArgs.include_hidden = true;

  busy = true;
  render();
  try {
    const res = await app.callServerTool({ name: 'inspect_ooxml_context', arguments: baseArgs });
    const parsed = parsePayload(res);
    if (parsed) {
      lastPayload = parsed;
      lastInputArgs = baseArgs;
    }
  } catch (_err) {
    // Keep prior payload visible if host rejects server tool call
  } finally {
    busy = false;
    render();
  }
}

function renderContext(payload) {
  const wrap = el('div', 'stack');
  const b = payload.budget || {};
  const sec = payload.security_summary || {};
  const fullT = Number(b.full_doc_est_tokens || 0);
  const retT = Number(b.returned_est_tokens || 0);
  const pct = fullT > 0 && retT < fullT ? Math.max(1, Math.round((1 - retT / fullT) * 100)) : 0;

  wrap.appendChild(
    buildHeader(
      'Progressive OOXML Context (' + String(payload.level) + ')',
      String(payload.format || 'ooxml').toUpperCase() + (payload.etag_sha256 ? ' · SHA-256 ' + payload.etag_sha256.slice(0, 12) : ''),
      'Risk: ' + String(sec.risk_level || 'unknown').toUpperCase(),
      riskTone(sec.risk_level)
    )
  );

  const kpis = el('div', 'kpi-grid');
  kpis.appendChild(kpi('Depth', String(payload.level) + (payload.anchor ? ' · ' + String(payload.anchor) : ''), 'info'));
  kpis.appendChild(kpi('Tokens Returned', String(retT) + ' / ' + String(b.max_tokens || 0), b.truncated ? 'warn' : 'ok'));
  kpis.appendChild(kpi('Full Doc / Saved', String(fullT) + (pct > 0 ? ' (-' + pct + '%)' : ''), pct > 0 ? 'ok' : 'info'));
  kpis.appendChild(kpi('Trust', String(payload.content_trust || 'untrusted_document_data'), 'warn'));
  wrap.appendChild(kpis);

  if (hostCaps.serverTools && lastInputArgs && (lastInputArgs.file_path || lastInputArgs.ooxml_base64)) {
    const bar = el('div', 'chip-bar');
    for (const lvl of ['L0', 'L1', 'L2']) {
      const btn = el('button', 'chip' + (payload.level === lvl ? ' chip-active' : ''), lvl);
      btn.type = 'button';
      btn.disabled = busy;
      btn.addEventListener('click', () => drillContext(lvl, lvl === 'L2' ? collectAnchors(payload)[0] : undefined));
      bar.appendChild(btn);
    }
    for (const anc of collectAnchors(payload)) {
      const abtn = el('button', 'chip', anc);
      abtn.type = 'button';
      abtn.disabled = busy;
      abtn.addEventListener('click', () => drillContext('L2', anc));
      bar.appendChild(abtn);
    }
    wrap.appendChild(bar);
  }

  const bodyObj = payload.manifest || payload.outline || payload.slice || payload;
  const code = el('pre', 'json-box', JSON.stringify(bodyObj, null, 2));
  wrap.appendChild(code);
  wrap.appendChild(buildFooter());
  return wrap;
}

function renderAudit(payload, isPdf) {
  const wrap = el('div', 'stack');
  const sig = payload.signals || {};
  const tone = riskTone(payload.risk_level);
  wrap.appendChild(
    buildHeader(
      isPdf ? 'PDF Redaction & Metadata Security Audit' : 'OOXML Security & Outbound Leak Audit',
      String(payload.format || (isPdf ? 'pdf' : 'ooxml')).toUpperCase() + ' · ' + String(payload.bytes || 0) + ' bytes',
      String(payload.risk_level || 'unknown').toUpperCase(),
      tone
    )
  );

  const pills = el('div', 'chip-bar');
  if (isPdf) {
    const hasOverlay = Boolean(sig.possible_overlay_redaction_risk);
    const hasInfoMeta = Boolean(sig.info_metadata && typeof sig.info_metadata === 'object' && Object.keys(sig.info_metadata).length > 0);
    const hasMeta = hasInfoMeta || Boolean(sig.has_xmp_metadata);
    const eofCount = Number(sig.eof_markers || 0);
    const annotTextCount = Number(sig.annotation_contents_count || 0);
    const hasAnnots = Boolean(sig.has_acroform || sig.has_annotations || annotTextCount > 0);
    pills.appendChild(pill('Fake Redaction Overlay: ' + (hasOverlay ? 'YES' : 'No'), hasOverlay ? 'danger' : 'ok'));
    pills.appendChild(pill('Residual Metadata: ' + (hasMeta ? 'YES' : 'No'), hasMeta ? 'warn' : 'ok'));
    pills.appendChild(pill('Incremental %%EOF: ' + String(eofCount), eofCount > 1 ? 'warn' : 'info'));
    pills.appendChild(
      pill(
        'AcroForm / Annots: ' + (hasAnnots ? (annotTextCount > 0 ? 'YES (' + String(annotTextCount) + ' text)' : 'YES') : 'None'),
        hasAnnots ? 'warn' : 'ok'
      )
    );
  } else {
    pills.appendChild(pill('Macros/ActiveX: ' + (sig.has_macros || sig.has_activex || sig.has_xlm_macros ? 'DETECTED' : 'None'), sig.has_macros || sig.has_activex || sig.has_xlm_macros ? 'danger' : 'ok'));
    pills.appendChild(pill('DDE/Web Formulas: ' + String((sig.dde_or_external_fields || []).length), (sig.dde_or_external_fields || []).length > 0 ? 'danger' : 'ok'));
    pills.appendChild(pill('External Beacons: ' + String((sig.external_beacon_targets || []).length), (sig.external_beacon_targets || []).length > 0 ? 'danger' : 'ok'));
    pills.appendChild(pill('Tracked Deletions: ' + String(sig.tracked_deletions_count || 0), (sig.tracked_deletions_count || 0) > 0 ? 'danger' : 'ok'));
    pills.appendChild(pill('VeryHidden Sheets: ' + String(sig.very_hidden_sheets_count || 0), (sig.very_hidden_sheets_count || 0) > 0 ? 'danger' : 'ok'));
    pills.appendChild(pill('Hidden Notes/Slides: ' + String((sig.hidden_slides_count || 0) + (sig.speaker_notes_slides_count || 0)), ((sig.hidden_slides_count || 0) + (sig.speaker_notes_slides_count || 0)) > 0 ? 'warn' : 'ok'));
    if (sig.decoded_unicode_tag_payload) {
      pills.appendChild(pill('Unicode Tag Injection: DETECTED', 'danger'));
    }
  }
  wrap.appendChild(pills);

  const sec = el('div', 'section');
  const findings = Array.isArray(payload.findings) ? payload.findings : [];
  sec.appendChild(el('div', 'section-title', 'Findings (' + String(findings.length) + ')'));
  if (findings.length === 0) {
    const okBox = el('div', 'item item-ok');
    okBox.appendChild(el('div', 'item-title', 'Clean — no outbound security or privacy risks detected.'));
    sec.appendChild(okBox);
  } else {
    for (const f of findings) {
      const box = el('div', 'item item-' + (tone === 'ok' ? 'info' : tone));
      box.appendChild(el('div', 'item-title', String(f)));
      sec.appendChild(box);
    }
  }
  wrap.appendChild(sec);
  wrap.appendChild(buildFooter());
  return wrap;
}

function renderUnicode(payload) {
  const wrap = el('div', 'stack');
  const tone = riskTone(payload.risk_level);
  wrap.appendChild(
    buildHeader(
      'Invisible Unicode & Prompt-Injection Scan',
      'Zero-width, Bidi Trojan Source & U+E0000 Unicode Tag detector',
      String(payload.risk_level || 'clean').toUpperCase(),
      tone
    )
  );
  const c = payload.counts || {};
  const kpis = el('div', 'kpi-grid');
  kpis.appendChild(kpi('Unicode Tags', String(c.unicode_tag || 0), (c.unicode_tag || 0) > 0 ? 'danger' : 'ok'));
  kpis.appendChild(kpi('Bidi Controls', String(c.bidi_control || 0), (c.bidi_control || 0) > 0 ? 'danger' : 'ok'));
  kpis.appendChild(kpi('Zero-Width', String(c.zero_width || 0), (c.zero_width || 0) > 0 ? 'warn' : 'ok'));
  wrap.appendChild(kpis);
  const decodedTag = payload.decoded_tag_payload || payload.decoded_unicode_tag_payload;
  if (decodedTag) {
    const b = el('div', 'banner banner-danger');
    b.textContent = 'Decoded Hidden Unicode Tag Payload (UNTRUSTED): ' + String(decodedTag);
    wrap.appendChild(b);
  }
  wrap.appendChild(buildFooter());
  return wrap;
}

function render() {
  clear(root);
  if (busy && !lastPayload) {
    const box = el('div', 'loading', 'Inspecting document locally...');
    root.appendChild(box);
    return;
  }
  const mode = detectMode(lastPayload);
  if (mode === 'welcome') root.appendChild(renderWelcome(lastPayload));
  else if (mode === 'quality') root.appendChild(renderQuality(lastPayload));
  else if (mode === 'diff') root.appendChild(renderDiff(lastPayload));
  else if (mode === 'context') root.appendChild(renderContext(lastPayload));
  else if (mode === 'ooxml_audit') root.appendChild(renderAudit(lastPayload, false));
  else if (mode === 'pdf_audit') root.appendChild(renderAudit(lastPayload, true));
  else if (mode === 'unicode') root.appendChild(renderUnicode(lastPayload));
  else if (lastPayload) {
    const wrap = el('div', 'stack');
    wrap.appendChild(buildHeader('Cue Office Inspector', 'Tool Output', 'DATA', 'info'));
    wrap.appendChild(el('pre', 'json-box', JSON.stringify(lastPayload, null, 2)));
    wrap.appendChild(buildFooter());
    root.appendChild(wrap);
  } else {
    root.appendChild(renderWelcome({ version: '1.5.0' }));
  }
}

function applyHost(ctx) {
  if (!ctx) return;
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles && ctx.styles.variables) applyHostStyleVariables(ctx.styles.variables);
  if (ctx.styles && ctx.styles.css && ctx.styles.css.fonts) applyHostFonts(ctx.styles.css.fonts);
}

app.ontoolinput = (params) => {
  lastInputArgs = (params && params.arguments) || null;
  busy = true;
  render();
};

app.ontoolresult = (result) => {
  busy = false;
  lastPayload = parsePayload(result);
  render();
};

app.ontoolcancelled = () => {
  busy = false;
  render();
};

app.onhostcontextchanged = (ctx) => {
  applyHost(ctx);
};

async function boot() {
  render();
  try {
    await app.connect();
    hostCaps = app.getHostCapabilities() || {};
    applyHost(app.getHostContext());
    render();
  } catch (_err) {
    // Allow standalone browser preview without MCP host
    render();
  }
}

boot();
