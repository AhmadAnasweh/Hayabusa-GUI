// verify-correlation-fields.mjs - guards against Hayabusa 4.4.0 behaviour #7 (docs/hayabusa-findings.md):
// a group-by field missing from the events silently puts every event in one group. For each soc-tool correlation
// rule, every detection of every referenced rule in the case must carry each group-by field with a non-empty value.
// Usage: node verify-correlation-fields.mjs --case <case dir>
import fs from 'node:fs';
import path from 'node:path';
const arg = (k) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : undefined; };
const CASE = arg('--case');
const ruleFile = path.join(CASE, 'rules', 'soc-tool-custom', '00-soc-tool-rules', 'soc_crosshost_correlations.yml');
const docs = fs.readFileSync(ruleFile, 'utf8').split(/\n---\n/);
const byName = {};
const corrs = [];
for (const d of docs) {
  const title = d.match(/^title:\s*(.+)$/m)?.[1]?.trim();
  const name = d.match(/^name:\s*(\S+)/m)?.[1];
  if (name) byName[name] = title;
  if (/^correlation:/m.test(d)) {
    const block = d.split(/^correlation:/m)[1];
    const list = (key) => (block.match(new RegExp(`^\\s+${key}:\\s*\\n((?:\\s+- .+\\n?)+)`, 'm'))?.[1] ?? '').split('\n').map((l) => l.replace(/^\s*-\s*/, '').trim()).filter(Boolean);
    corrs.push({ title, rules: list('rules'), groupBy: list('group-by'), field: block.match(/^\s+field:\s*(\S+)/m)?.[1] });
  }
}
const outs = fs.readdirSync(path.join(CASE, 'hayabusa')).filter((f) => f.endsWith('.jsonl')).map((f) => path.join(CASE, 'hayabusa', f));
const rows = outs.flatMap((f) => fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)));
const results = [];
for (const c of corrs) {
  for (const r of c.rules) {
    const title = byName[r];
    const dets = rows.filter((x) => x.RuleTitle === title);
    for (const g of [...c.groupBy, ...(c.field ? [c.field] : [])]) {
      // per-event detections carry the field in AllFieldInfo; Hayabusa's per-group aggregate rows for temporal
      // correlations (generated rule ID, no RecordID) carry it in Details
      const isAgg = (x) => x.RecordID === undefined || x.RecordID === '';
      const val = (x) => (g === 'Computer' ? x.Computer : isAgg(x) ? x.Details?.[g] : x.AllFieldInfo?.[g]);
      const missing = dets.filter((x) => { const v = val(x); return v === undefined || v === null || v === '' || v === '-'; });
      results.push({ correlation: c.title, referenced_rule: title, field: g, detections: dets.filter((x) => !isAgg(x)).length, aggregate_rows: dets.filter(isAgg).length, missing: missing.length, pass: missing.length === 0 });
    }
  }
}
console.log(JSON.stringify({ case: CASE, results, pass: results.every((r) => r.pass) }, null, 2));
process.exit(results.every((r) => r.pass) ? 0 : 1);
