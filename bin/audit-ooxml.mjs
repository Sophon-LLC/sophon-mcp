#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditOoxmlBuffer, MAX_OOXML_BYTES, redactBeaconTarget } from '../src/ooxml-audit.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-ooxml-audit');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const SEVERITY_RANK = { clean: 0, low: 1, medium: 2, high: 3 };
const OOXML_EXT_RE = /\.(docx|xlsx|pptx|docm|xlsm|pptm)$/i;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next']);

const SARIF_RULES = [
  {
    id: 'SOPHON-OOXML-001',
    name: 'ActiveContentOrDdeVector',
    shortDescription: { text: 'Active macros, ActiveX, DDE field codes, or external web formula detected' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-OOXML-002',
    name: 'ExternalRelationshipBeacon',
    shortDescription: { text: 'External relationship beacon, remote template, or UNC/file target detected' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-OOXML-003',
    name: 'ArchiveOrXmlSecurityAnomaly',
    shortDescription: { text: 'Zip-Slip path traversal, duplicate ZIP shadowing, or XML DTD/XXE declaration detected' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-OOXML-004',
    name: 'HiddenOrDeletedContentLeak',
    shortDescription: { text: 'Canary string, unaccepted tracked deletions, vanished text, veryHidden sheet, or invisible Unicode injection detected' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-OOXML-005',
    name: 'ReviewNotesOrHiddenStructures',
    shortDescription: { text: 'Comments, speaker notes, hidden sheets/slides, embedded objects, or tracked insertions retained' },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-OOXML-006',
    name: 'MetadataCustomXmlOrIntegrityIssue',
    shortDescription: { text: 'Residual document properties, customXml, broken internal rels, Excel formula errors, or uninspected entries' },
    defaultConfiguration: { level: 'note' },
  },
];

function displayRelPath(filePath) {
  const rel = path.relative(process.cwd(), path.resolve(filePath));
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return path.basename(filePath);
  }
  return rel.split(path.sep).join('/');
}

const INVISIBLE_DISPLAY_RE =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]|[\udb40][\udc00-\udc7f]/g;

function stripInvisibleForDisplay(str) {
  return String(str || '').replace(INVISIBLE_DISPLAY_RE, '');
}

function escapeMarkdownCell(str) {
  return stripInvisibleForDisplay(str)
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/`/g, '\\`')
    .replace(/\|/g, '\\|');
}

function escapeMarkdownCode(str) {
  return stripInvisibleForDisplay(str).replace(/[`|<>\[\]&]/g, '_');
}

function safeSarifUri(filePath) {
  return displayRelPath(filePath)
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

function buildSarifLog(results) {
  const sarifResults = [];
  for (const r of results) {
    const uri = safeSarifUri(r.file);
    const sig = r.signals || {};
    const emit = (ruleId, level, text) => {
      sarifResults.push({
        ruleId,
        level,
        message: { text: stripInvisibleForDisplay(text) },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    };
    if (sig.has_macros || sig.has_activex || sig.has_xlm_macros || sig.has_dde_or_external_fields) {
      emit('SOPHON-OOXML-001', 'error', `Active macros, ActiveX, DDE field, or external web formula detected in ${uri}.`);
    }
    if ((sig.external_beacon_targets || []).length > 0) {
      emit(
        'SOPHON-OOXML-002',
        'error',
        `External relationship beacon/remote-template target (${redactBeaconTarget(sig.external_beacon_targets[0])}) in ${uri}.`
      );
    }
    if (sig.has_zip_slip || (sig.duplicate_zip_entries_count || 0) > 0 || sig.has_xml_dtd_or_xxe) {
      emit('SOPHON-OOXML-003', 'error', `Archive/XML security anomaly (Zip-Slip, duplicate ZIP entry, or DTD/XXE) in ${uri}.`);
    }
    const u = sig.invisible_unicode_counts || {};
    if (
      sig.canary_found_in_ooxml ||
      (sig.tracked_deletions_count || 0) > 0 ||
      sig.has_hidden_text ||
      (sig.very_hidden_sheets_count || 0) > 0 ||
      (u.unicode_tag || 0) > 0 ||
      (u.bidi_control || 0) > 0
    ) {
      emit('SOPHON-OOXML-004', 'error', `High-risk hidden or deleted content leak / invisible Unicode injection detected in ${uri}.`);
    }
    if (
      (sig.tracked_insertions_count || 0) > 0 ||
      (sig.comments_count || 0) > 0 ||
      (sig.hidden_sheets_count || 0) > 0 ||
      (sig.hidden_slides_count || 0) > 0 ||
      (sig.speaker_notes_slides_count || 0) > 0 ||
      (sig.embedded_files || []).length > 0
    ) {
      emit('SOPHON-OOXML-005', 'warning', `Internal review notes, speaker notes, hidden sheets/slides, tracked insertions, or embedded files retained in ${uri}.`);
    }
    if (
      Object.keys(sig.metadata_fields || {}).length > 0 ||
      sig.has_custom_properties ||
      (sig.custom_xml_parts_count || 0) > 0 ||
      (sig.broken_internal_rels || []).length > 0 ||
      (sig.formula_error_count || 0) > 0 ||
      sig.is_encrypted ||
      (sig.uninspected_entries || 0) > 0 ||
      sig.is_invalid_or_unreadable
    ) {
      const level = sig.is_invalid_or_unreadable
        ? 'error'
        : sig.is_encrypted || (sig.broken_internal_rels || []).length > 0 || (sig.formula_error_count || 0) > 0
          ? 'warning'
          : 'note';
      emit('SOPHON-OOXML-006', level, `Metadata, customXml, structural integrity, encryption, or coverage issue in ${uri}.`);
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'sophon-ooxml-audit',
            informationUri: 'https://github.com/Sophon-LLC/sophon-mcp',
            rules: SARIF_RULES,
          },
        },
        results: sarifResults,
      },
    ],
  };
}

function usageText() {
  return 'Usage: sophon-ooxml-audit [--fail-on high|medium|low|none] [--canary TEXT] [--json] [--sarif PATH] [--summary-file PATH] [--allow-empty] <file-or-dir...>';
}

function requireFlagValue(argv, i, flagName) {
  const next = argv[i + 1];
  if (next === undefined || next.startsWith('-')) {
    console.error(`Missing value for option: ${flagName}`);
    process.exit(2);
  }
  return next;
}

function parseArgs(argv) {
  const opts = {
    failOn: 'high',
    canary: '',
    json: false,
    allowEmpty: false,
    summaryFile: '',
    sarifFile: '',
    targets: [],
  };
  let endOfOpts = false;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (endOfOpts) {
      opts.targets.push(a);
      continue;
    }
    if (a === '--') {
      endOfOpts = true;
    } else if (a === '--fail-on') {
      opts.failOn = requireFlagValue(argv, i, '--fail-on').toLowerCase();
      i += 1;
    } else if (a.startsWith('--fail-on=')) {
      opts.failOn = a.slice('--fail-on='.length).toLowerCase();
    } else if (a === '--canary') {
      opts.canary = requireFlagValue(argv, i, '--canary');
      i += 1;
    } else if (a.startsWith('--canary=')) {
      opts.canary = a.slice('--canary='.length);
    } else if (a === '--summary-file') {
      opts.summaryFile = requireFlagValue(argv, i, '--summary-file');
      i += 1;
    } else if (a.startsWith('--summary-file=')) {
      const val = a.slice('--summary-file='.length);
      if (!val) {
        console.error('Missing value for option: --summary-file');
        process.exit(2);
      }
      opts.summaryFile = val;
    } else if (a === '--sarif') {
      opts.sarifFile = requireFlagValue(argv, i, '--sarif');
      i += 1;
    } else if (a.startsWith('--sarif=')) {
      const val = a.slice('--sarif='.length);
      if (!val) {
        console.error('Missing value for option: --sarif');
        process.exit(2);
      }
      opts.sarifFile = val;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--allow-empty') {
      opts.allowEmpty = true;
    } else if ((a === '-h' || a === '--help') && argv.length === 1) {
      console.log(usageText());
      process.exit(0);
    } else if (a.startsWith('-')) {
      console.error(`Unknown option: ${a}\n${usageText()}`);
      process.exit(2);
    } else {
      opts.targets.push(a);
    }
  }
  if (!['none', 'low', 'medium', 'high'].includes(opts.failOn)) {
    console.error(`Invalid --fail-on level: ${opts.failOn} (expected high, medium, low, or none)`);
    process.exit(2);
  }
  if (opts.sarifFile && /[\r\n]/.test(opts.sarifFile)) {
    console.error('Invalid --sarif path: must not contain CR/LF newline characters.');
    process.exit(2);
  }
  if (opts.summaryFile && /[\r\n]/.test(opts.summaryFile)) {
    console.error('Invalid --summary-file path: must not contain CR/LF newline characters.');
    process.exit(2);
  }
  if (opts.targets.length === 0) {
    console.error(`Missing <file-or-dir> target.\n${usageText()}`);
    process.exit(2);
  }
  return opts;
}

function collectOoxml(targetPath, out, isExplicitTarget = false) {
  let st;
  try {
    st = fs.statSync(targetPath);
  } catch (err) {
    if (isExplicitTarget) {
      console.error(`Cannot access target '${targetPath}': ${err.message}`);
      process.exit(2);
    }
    return;
  }
  if (st.isFile()) {
    if (OOXML_EXT_RE.test(targetPath)) {
      out.push(targetPath);
    } else if (isExplicitTarget) {
      console.error(`Explicit target is not an OOXML file (.docx/.xlsx/.pptx/.docm/.xlsm/.pptm): ${targetPath}`);
      process.exit(2);
    }
    return;
  }
  if (!st.isDirectory()) {
    if (isExplicitTarget) {
      console.error(`Unsupported target type: ${targetPath}`);
      process.exit(2);
    }
    return;
  }
  let entries;
  try {
    entries = fs.readdirSync(targetPath, { withFileTypes: true });
  } catch (err) {
    console.error(`Cannot read directory '${targetPath}': ${err.message}`);
    process.exit(2);
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      collectOoxml(path.join(targetPath, entry.name), out, false);
    } else if (entry.isFile() && OOXML_EXT_RE.test(entry.name)) {
      out.push(path.join(targetPath, entry.name));
    }
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const files = [];
  for (const t of opts.targets) {
    collectOoxml(t, files, true);
  }
  const uniqueFiles = [...new Set(files)].sort();
  if (uniqueFiles.length === 0 && !opts.allowEmpty) {
    console.error('sophon-ooxml-audit: 0 OOXML files found under target path(s). Pass --allow-empty to permit empty directories.');
    process.exit(2);
  }
  const threshold = opts.failOn === 'none' ? 99 : SEVERITY_RANK[opts.failOn];

  const results = [];
  let highestRank = 0;
  let failedCount = 0;
  let hadInputError = false;

  for (const file of uniqueFiles) {
    let audit;
    let invalidReason = '';
    try {
      const st = fs.statSync(file);
      if (st.size === 0) {
        invalidReason = '0-byte file (not a valid OOXML document)';
      } else if (st.size > MAX_OOXML_BYTES) {
        invalidReason = `exceeds static audit limit of ${MAX_OOXML_BYTES} bytes (${st.size} bytes)`;
      } else {
        const buf = fs.readFileSync(file);
        audit = auditOoxmlBuffer(buf, opts.canary ? { canary: opts.canary } : {});
        if (audit.risk_level === 'invalid') {
          invalidReason = (audit.findings && audit.findings[0]) || 'invalid OOXML package';
        }
      }
    } catch (err) {
      invalidReason = err && err.code ? `read error (${err.code})` : err.message || String(err);
    }

    if (invalidReason) {
      hadInputError = true;
      console.error(`[ERROR] INVALID ${file}: ${invalidReason}`);
      results.push({
        file,
        failed: true,
        risk_level: 'invalid',
        findings: [invalidReason],
        signals: { is_invalid_or_unreadable: true, invalid_reason: invalidReason },
      });
      continue;
    }

    const rank = SEVERITY_RANK[audit.risk_level] ?? 0;
    if (rank > highestRank) highestRank = rank;
    const failed = rank >= threshold;
    if (failed) failedCount += 1;
    results.push({ file, failed, ...audit });
  }

  const highestRisk =
    hadInputError && highestRank === 0
      ? 'invalid'
      : Object.keys(SEVERITY_RANK).find((k) => SEVERITY_RANK[k] === highestRank) || 'clean';
  const payload = {
    checked_count: results.length,
    failed_count: failedCount,
    error_count: results.filter((r) => r.risk_level === 'invalid').length,
    fail_on: opts.failOn,
    highest_risk: highestRisk,
    results,
  };

  if (opts.summaryFile) {
    const lines = [
      '### Sophon OOXML Security & Outbound Leak Audit',
      '',
      `- **OOXML files audited:** ${results.length}`,
      `- **Highest risk level:** \`${highestRisk}\` (gate: \`${opts.failOn}\`)`,
      `- **Files exceeding gate:** ${failedCount}`,
      '',
    ];
    if (results.length > 0) {
      lines.push('| File | Format | Risk | Findings |');
      lines.push('| :--- | :---: | :---: | :--- |');
      for (const r of results) {
        const safeFile = escapeMarkdownCode(displayRelPath(r.file));
        const summary = r.findings.length > 0 ? escapeMarkdownCell(r.findings[0]) : 'No static issues detected';
        lines.push(`| \`${safeFile}\` | \`${escapeMarkdownCode(r.format || 'unknown')}\` | \`${escapeMarkdownCode(r.risk_level)}\` | ${summary} |`);
      }
      lines.push('');
    }
    try {
      fs.appendFileSync(opts.summaryFile, lines.join('\n') + '\n', 'utf8');
    } catch (err) {
      console.error(`Failed to write --summary-file '${opts.summaryFile}': ${err.message}`);
      process.exit(2);
    }
  }

  if (opts.sarifFile) {
    try {
      fs.writeFileSync(opts.sarifFile, JSON.stringify(buildSarifLog(results), null, 2) + '\n', 'utf8');
    } catch (err) {
      console.error(`Failed to write --sarif '${opts.sarifFile}': ${err.message}`);
      process.exit(2);
    }
  }

  if (process.env.GITHUB_OUTPUT) {
    const outLines = [
      `checked-count=${results.length}`,
      `failed-count=${failedCount}`,
      `highest-risk=${highestRisk}`,
    ];
    if (opts.sarifFile) outLines.push(`sarif-file=${opts.sarifFile}`);
    fs.appendFileSync(process.env.GITHUB_OUTPUT, outLines.join('\n') + '\n', 'utf8');
  }

  if (opts.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else if (results.length === 0) {
    console.log('sophon-ooxml-audit: 0 OOXML files found (--allow-empty).');
  } else {
    for (const r of results) {
      if (r.risk_level === 'invalid') continue;
      const icon = r.failed ? 'FAIL' : 'OK  ';
      console.log(`[${icon}] ${r.risk_level.toUpperCase().padEnd(6)} ${r.file} (${r.findings.length} finding(s))`);
      for (const f of r.findings) {
        console.log(`       - ${f}`);
      }
    }
    console.log(
      `Summary: checked=${results.length} failed=${failedCount} errors=${payload.error_count} highest_risk=${highestRisk} gate=${opts.failOn}`
    );
  }

  if (hadInputError) process.exit(2);
  process.exit(failedCount > 0 ? 1 : 0);
}

main();
