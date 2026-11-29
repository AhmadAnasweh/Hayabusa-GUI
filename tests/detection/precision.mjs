// precision.mjs - detection precision / recall against dataset ground truth.
//
// Ground truth is per FILE (no public set labels individual events):
//   --labels tactic-folder     EVTX-ATTACK-SAMPLES: first folder under --root is the ATT&CK tactic
//   --labels technique-folder  EVTX-to-MITRE-Attack: a path segment "Txxxx[.yyy]-name" is the technique
// A file counts as detected for its label if at least one Hayabusa detection in that file, at or above the
// severity threshold, carries a matching ATT&CK tag. Hayabusa output is read from the case (it is byte-identical
// to what the tool displays: see verify-parity.ps1).
//
// Every missed detection (FN) and every false positive (FP) is written to CSV with a cause:
//   data      file has no parsable records / no events the label could be detected from
//   rule      no rule fired at the threshold, or rules fired but are mapped to other ATT&CK labels
//   label     detection is for behaviour present in the sample but outside its single label (dataset label incomplete)
//   display   the tool did not show a Hayabusa detection (0 by construction when parity passes; checked)
//   linking   n/a for single-file detections
//
// Usage: node precision.mjs --case DIR --root DIR --labels tactic-folder|technique-folder --name NAME --out DIR
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const CASE = arg('--case'), ROOT = arg('--root'), MODE = arg('--labels'), NAME = arg('--name', 'dataset'), OUT = arg('--out', '.');
const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const SERVER = path.resolve(here, '..', '..', 'target', 'release', 'soc-server.exe');
const HB = path.resolve(here, '..', '..', 'vendor', 'hayabusa');
const api = (m, p = null) => JSON.parse(execFileSync(SERVER, ['call', '--case', CASE, '--hayabusa', HB, '--method', m, '--params', JSON.stringify(p)], { maxBuffer: 1 << 30, stdio: ['ignore', 'pipe', 'ignore'] }).toString());

const LEVEL = { informational: 1, low: 2, medium: 3, high: 4, critical: 5 };
// EVTX-ATTACK-SAMPLES folder tactic -> Hayabusa tactic abbreviations (defense evasion is split in newer ATT&CK)
const TACTIC_MAP = {
  'Command and Control': ['C2'], 'Credential Access': ['CredAccess'], 'Defense Evasion': ['Stealth', 'DefImpair'], Discovery: ['Disc'],
  Execution: ['Exec'], 'Lateral Movement': ['LatMov'], Persistence: ['Persis'], 'Privilege Escalation': ['PrivEsc'],
  'Initial Access': ['InitAccess'], Collection: ['Collect'], Exfiltration: ['Exfil'], Impact: ['Impact'],
};
const norm = (p) => p.replace(/\//g, '\\').replace(/\\\\+/g, '\\').toLowerCase();
const rootN = norm(path.resolve(ROOT));

const ov = api('case.overview');
const parity = api('verify.parity');
const files = ov.files.filter((f) => norm(f.path).startsWith(rootN + '\\'));

function labelOf(f) {
  const rel = norm(f.path).slice(rootN.length + 1).split('\\');
  if (MODE === 'tactic-folder') {
    const folder = f.path.replace(/\//g, '\\').split('\\')[f.path.replace(/\//g, '\\').split('\\').length - rel.length];
    return TACTIC_MAP[folder] ? { label: folder, match: TACTIC_MAP[folder], kind: 'tactic' } : null;
  }
  for (const seg of f.path.replace(/\//g, '\\').split('\\')) {
    const m = seg.match(/^(T\d{4})(?:\.(\d{3}|xxx))?/i);
    if (m) {
      const base = m[1].toUpperCase();
      const full = m[2] && m[2].toLowerCase() !== 'xxx' ? `${base}.${m[2]}` : base;
      return { label: full, base, kind: 'technique' };
    }
  }
  return null;
}

// Hayabusa detections per input file
const byFile = new Map();
for (const r of ov.runs) {
  if (!r.output_path || !fs.existsSync(r.output_path)) continue;
  for (const line of fs.readFileSync(r.output_path, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    const a = JSON.parse(line);
    const k = norm(a.EvtxFile ?? '');
    if (!byFile.has(k)) byFile.set(k, []);
    byFile.get(k).push({ level: LEVEL[String(a.Level).toLowerCase()] ?? 0, tactics: a.MitreTactics ?? [], tags: (a.MitreTags ?? []).filter((t) => /^T\d{4}/.test(t)), title: a.RuleTitle, id: a.RuleID, corr: a.RecordID === '' || a.RecordID === undefined });
  }
}

function evaluate(threshold) {
  const per = new Map(); // label -> {files, tp, fn, fp}
  const fnRows = [], fpRows = [];
  let labelled = 0, anyDetected = 0;
  const get = (l) => { if (!per.has(l)) per.set(l, { files: 0, tp: 0, fn: 0, fp: 0 }); return per.get(l); };
  for (const f of files) {
    const L = labelOf(f);
    if (!L) continue;
    labelled++;
    const alerts = (byFile.get(norm(f.path)) ?? []).filter((a) => a.level >= threshold);
    const allAlerts = byFile.get(norm(f.path)) ?? [];
    if (alerts.length) anyDetected++;
    const s = get(L.label);
    s.files++;
    let hit;
    if (L.kind === 'tactic') hit = alerts.some((a) => a.tactics.some((t) => L.match.includes(t)));
    else hit = alerts.some((a) => a.tags.some((t) => t.toUpperCase() === L.label || (!L.label.includes('.') && t.toUpperCase().startsWith(L.base))));
    const hitBase = L.kind === 'technique' && alerts.some((a) => a.tags.some((t) => t.toUpperCase().split('.')[0] === L.base));
    if (hit) s.tp++;
    else {
      s.fn++;
      let cause, why;
      if (!f.records) { cause = 'data'; why = 'file has no parsable records'; }
      else if (allAlerts.length === 0) { cause = 'rule'; why = 'no Hayabusa rule fired on any event in this file'; }
      else if (alerts.length === 0) { cause = 'rule'; why = `only detections below the threshold (${allAlerts.length} informational/low); no rule at this level covers the behaviour`; }
      else if (hitBase) { cause = 'rule'; why = 'detected under the parent technique, not the labelled sub-technique'; }
      else { cause = 'rule'; why = `rules fired (${[...new Set(alerts.map((a) => a.title))].slice(0, 3).join('; ')}) but are mapped to other ATT&CK labels or none`; }
      fnRows.push({ file: f.path, label: L.label, records: f.records, detections_at_threshold: alerts.length, cause, reason: why });
    }
    // false positives: labels the detections claim that the file is not labelled with
    const claimed = new Set();
    for (const a of alerts) {
      if (L.kind === 'tactic') for (const t of a.tactics) { if (!L.match.includes(t)) claimed.add(t); }
      else for (const t of a.tags) { const T = t.toUpperCase(); if (!(T === L.label || T.split('.')[0] === L.base)) claimed.add(T); }
    }
    for (const c of claimed) {
      const key = L.kind === 'tactic' ? Object.keys(TACTIC_MAP).find((k) => TACTIC_MAP[k].includes(c)) ?? c : c;
      get(key).fp++;
      const rules = [...new Set(alerts.filter((a) => (L.kind === 'tactic' ? a.tactics : a.tags.map((x) => x.toUpperCase())).includes(c)).map((a) => a.title))];
      fpRows.push({
        file: f.path, file_label: L.label, claimed: key, rules: rules.slice(0, 5).join('; '),
        cause: hit ? 'label' : 'rule',
        reason: hit ? 'the labelled behaviour was also detected; this detection is additional activity in the sample (single-label ground truth)' : 'only other labels were detected for this file; the rule mapping differs from the dataset label',
      });
    }
  }
  const rows = [...per.entries()].map(([label, s]) => ({ label, ...s, precision: s.tp + s.fp ? s.tp / (s.tp + s.fp) : null, recall: s.files ? s.tp / s.files : null })).sort((a, b) => a.label.localeCompare(b.label));
  const TP = rows.reduce((x, r) => x + r.tp, 0), FP = rows.reduce((x, r) => x + r.fp, 0), FN = rows.reduce((x, r) => x + r.fn, 0);
  const withFiles = rows.filter((r) => r.files > 0);
  return {
    threshold, labelled_files: labelled, files_with_any_detection: anyDetected,
    micro: { tp: TP, fp: FP, fn: FN, precision: TP + FP ? TP / (TP + FP) : null, recall: TP + FN ? TP / (TP + FN) : null },
    macro: { precision: avg(withFiles.map((r) => r.precision).filter((x) => x !== null)), recall: avg(withFiles.map((r) => r.recall)) },
    per_label: rows, fn: fnRows, fp: fpRows,
    fn_by_cause: count(fnRows, 'cause'), fp_by_cause: count(fpRows, 'cause'),
  };
}
const avg = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : null);
const count = (a, k) => a.reduce((m, r) => ((m[r[k]] = (m[r[k]] ?? 0) + 1), m), {});
const csv = (rows) => {
  if (!rows.length) return '';
  const ks = Object.keys(rows[0]);
  const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  return [ks.join(','), ...rows.map((r) => ks.map((k) => q(r[k])).join(','))].join('\n');
};

const result = {
  dataset: NAME, root: ROOT, mode: MODE, files_in_dataset: files.length,
  records: files.reduce((x, f) => x + (f.records ?? 0), 0),
  hayabusa: ov.manifest.hayabusa.version, rules_commit: ov.manifest.hayabusa.rules_commit,
  tool_display_check: { hayabusa_lines: parity.hayabusa_output_lines, tool_rows: parity.alert_rows, missing_from_tool: parity.missing_from_tool, added_by_tool: parity.added_by_tool },
  thresholds: { low: evaluate(2), medium: evaluate(3) },
};
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, `${NAME}-precision.json`), JSON.stringify(result, null, 2));
for (const t of ['low', 'medium']) {
  fs.writeFileSync(path.join(OUT, `${NAME}-${t}-missed.csv`), csv(result.thresholds[t].fn));
  fs.writeFileSync(path.join(OUT, `${NAME}-${t}-false-positives.csv`), csv(result.thresholds[t].fp));
  fs.writeFileSync(path.join(OUT, `${NAME}-${t}-per-label.csv`), csv(result.thresholds[t].per_label));
}
const p = (x) => (x === null ? 'n/a' : (100 * x).toFixed(1) + '%');
for (const t of ['low', 'medium']) {
  const r = result.thresholds[t];
  console.log(`${NAME} [>= ${t}] files=${r.labelled_files} any-detection=${r.files_with_any_detection} micro P=${p(r.micro.precision)} R=${p(r.micro.recall)} macro P=${p(r.macro.precision)} R=${p(r.macro.recall)} FN=${r.fn.length} ${JSON.stringify(r.fn_by_cause)} FP=${r.fp.length} ${JSON.stringify(r.fp_by_cause)}`);
}
