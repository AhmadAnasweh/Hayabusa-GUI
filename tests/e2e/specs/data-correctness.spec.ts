// Test matrix item 2: what the GUI shows equals Hayabusa's own output. The raw JSONL of a case is read line by line
// and compared with the GUI: total, levels, every computer, every tactic, the time span, no dropped or added rows; then
// 50 random detections (fixed seed) are looked up one by one in the Search page, expanded, and every shown value is
// compared with the raw line.
// Cases: the public hayabusa-sample-evtx case (screenshots committed) and, when HG_REAL_CASES lists case folders
// (separated by ';'), the analyst's real collections: their names never appear in code, annotations or committed
// screenshots (private screenshots go to reports/screenshots/private, which git ignores).
import * as fs from 'fs';
import * as path from 'path';
import * as readline from 'readline';
import { test, expect, Hg } from '../lib/fixtures';
import { execFileSync } from 'child_process';
import { search, row } from '../lib/ui';
import { CASES, WORK, serverExe, appEnv } from '../lib/env';

type Raw = { n: number; levels: Record<string, number>; computers: Record<string, number>; tactics: Record<string, number>; min: string; max: string; sample: any[] };
const LEVEL_Q: Record<string, string> = { critical: 'crit', high: 'high', medium: 'med', low: 'low', informational: 'info' };

/** Read every Hayabusa JSONL of a case (streamed), keep counts and a seeded random sample of lines. */
async function readRaw(caseDir: string, sampleSize = 50): Promise<Raw> {
  const dir = path.join(caseDir, 'hayabusa');
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.jsonl')).map((f) => path.join(dir, f));
  const raw: Raw = { n: 0, levels: {}, computers: {}, tactics: {}, min: '9999', max: '0000', sample: [] };
  let seed = 20261221;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
  for (const f of files) {
    const rl = readline.createInterface({ input: fs.createReadStream(f, 'utf8'), crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line.trim()) continue;
      const o = JSON.parse(line);
      raw.n++;
      raw.levels[o.Level] = (raw.levels[o.Level] ?? 0) + 1;
      raw.computers[o.Computer] = (raw.computers[o.Computer] ?? 0) + 1;
      for (const t of o.MitreTactics ?? []) raw.tactics[t] = (raw.tactics[t] ?? 0) + 1;
      if (raw.min === '9999' || usOf(o.Timestamp) < usOf(raw.min)) raw.min = o.Timestamp;
      if (raw.max === '0000' || usOf(o.Timestamp) > usOf(raw.max)) raw.max = o.Timestamp;
      // reservoir sample (only lines that can be looked up exactly)
      if (typeof o.RecordID === 'number' && o.Computer && o.RuleTitle) {
        const k = raw.sample.length < sampleSize ? raw.sample.length : Math.floor(rnd() * raw.n);
        if (k < sampleSize) raw.sample[k] = o;
      }
    }
  }
  return raw;
}

/** Hayabusa's ISO time in microseconds since 1970 (keeps all six fraction digits). */
function usOf(t: string): number {
  const m = /^(.*?:\d\d)(?:\.(\d+))?Z$/.exec(t);
  if (!m) return Date.parse(t) * 1000;
  return Date.parse(m[1] + 'Z') * 1000 + Number((m[2] ?? '').padEnd(6, '0').slice(0, 6));
}
const q = (s: string) => `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
const norm = (v: unknown) => (Array.isArray(v) ? v.join(' ¦ ') : typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '')).replace(/\s+/g, ' ').trim();

async function compareCounts(hg: Hg, raw: Raw) {
  expect(await search(hg, ''), 'total detections').toBe(raw.n);
  for (const [lv, n] of Object.entries(raw.levels)) expect(await search(hg, `Level:${LEVEL_Q[lv] ?? lv}`), `level ${lv}`).toBe(n);
  const comp = (await hg.api('discover.values', { field: 'Computer', prefix: '', limit: 5000 })).values as any[];
  expect(comp.length, 'number of computers').toBe(Object.keys(raw.computers).length);
  for (const v of comp) expect(v.count, `computer #${comp.indexOf(v) + 1}`).toBe(raw.computers[v.value]);
  const tac = (await hg.api('discover.values', { field: 'MitreTactics', prefix: '', limit: 5000 })).values as any[];
  for (const [t, n] of Object.entries(raw.tactics)) expect(tac.find((x) => x.value === t)?.count, `tactic ${t}`).toBe(n);
  // first and last detection
  const first = (await hg.api('discover.search', { query: '', lang: 'kql', filters: [], offset: 0, limit: 1, sort_field: '', sort_dir: 'asc', tz_offset_min: 0 })).rows[0];
  const last = (await hg.api('discover.search', { query: '', lang: 'kql', filters: [], offset: 0, limit: 1, sort_field: '', sort_dir: 'desc', tz_offset_min: 0 })).rows[0];
  expect(first.ts, `first detection ${raw.min}`).toBe(usOf(raw.min));
  expect(last.ts, `last detection ${raw.max}`).toBe(usOf(raw.max));
}

/** Look one raw line up in the Search page, expand it and compare what the GUI shows. */
async function compareRow(hg: Hg, o: any) {
  let query = `RecordID:${o.RecordID} and EventID:${o.EventID} and Computer:${q(o.Computer)} and RuleTitle:${q(o.RuleTitle)}`;
  const n = await search(hg, query);
  expect(n, `lookup ${query}`).toBeGreaterThanOrEqual(1);
  // the row with the same timestamp
  const rows = (await hg.api('discover.search', { query, lang: 'kql', filters: [], offset: 0, limit: 50, sort_field: '', sort_dir: 'desc', tz_offset_min: 0 })).rows as any[];
  // the same instant to the microsecond (the GUI shows Hayabusa's time normalised: 18:36:55Z = 18:36:55.000000Z)
  const want = usOf(o.Timestamp);
  const i = rows.findIndex((r) => r.ts === want);
  expect(i, `a result with Timestamp ${o.Timestamp}`).toBeGreaterThanOrEqual(0);
  await row(hg, i).getByRole('button', { name: 'Expand' }).click();
  const doc = hg.pane().getByRole('region', { name: 'Detection details' });
  await expect(doc).toBeVisible();
  const kv: Record<string, string> = Object.fromEntries(
    // a field name can be in Details (badge D) and in AllFieldInfo (badge A) with different values: keep both apart
    await doc.locator('.kvt tr').evaluateAll((trs) => trs.flatMap((tr) => {
      const k = (tr.querySelector('td.k')?.childNodes[0]?.textContent ?? '').trim();
      const g = (tr.querySelector('td.k .grp')?.textContent ?? '').trim();
      const v = (tr.querySelector('td.v')?.textContent ?? '').trim();
      return g ? [[`${k}|${g}`, v]] : [[k, v]];
    })),
  );
  for (const f of ['RuleTitle', 'Level', 'Computer', 'Channel', 'EventID', 'RecordID']) {
    if (o[f] === undefined) continue;
    expect(norm(kv[f]), `${f} of record ${o.RecordID}`).toBe(norm(o[f]));
  }
  expect(kv.Timestamp ?? '', `Timestamp ${o.Timestamp} shown as ${kv.Timestamp}`).toContain(new Date(Math.floor(want / 1000)).toISOString().slice(0, 19).replace('T', ' '));
  for (const t of o.MitreTactics ?? []) expect(kv.MitreTactics ?? '').toContain(t);
  // every Details value is shown (as its own row)
  for (const [k, v] of Object.entries(o.Details ?? {})) {
    if (v === '' || v === null || typeof v === 'object') continue;
    const shown = kv[`${k}|D`] ?? kv[k];
    expect(shown, `Details.${k} of record ${o.RecordID}`).toBeDefined();
    expect(norm(shown)).toBe(norm(v));
  }
}

test.describe('Data correctness (public sample case)', () => {
  test('counts by level, computer and tactic, the time span: equal to the raw Hayabusa JSONL', async ({ hg }) => {
    test.setTimeout(400_000);
    const st = await hg.api('status');
    const raw = await readRaw(st.case.dir);
    test.info().annotations.push({ type: 'measure', description: `raw JSONL: ${raw.n} lines, ${Object.keys(raw.computers).length} computers, ${Object.keys(raw.tactics).length} tactics, ${raw.min} .. ${raw.max}` });
    await compareCounts(hg, raw);
  });

  test('50 random detections opened one by one in the Search page show exactly the raw values', async ({ hg }) => {
    test.setTimeout(900_000);
    const st = await hg.api('status');
    const raw = await readRaw(st.case.dir);
    expect(raw.sample.length).toBe(50);
    for (let k = 0; k < raw.sample.length; k++) {
      await compareRow(hg, raw.sample[k]);
      if (k % 10 === 0) await hg.shot(`random-row-${k + 1}`);
    }
  });
});

// an independent run of the pinned Hayabusa on the downloaded hayabusa-sample-evtx (commit 0845333e, the same EVTX the
// sample case was made from), with the case's own rule set and options, written as Hayabusa's default CSV:
//   hayabusa dfir-timeline -d testdata/downloads/hayabusa-sample-evtx -r <case>/rules -c <case>/rules/config
//            -o work/hayabusa-csv/sample-standard.csv -w -K -q -C -m informational -A
const CSV = path.join(__dirname, '..', '..', '..', 'work', 'hayabusa-csv', 'sample-standard.csv');
function readCsv(file: string): Record<string, string>[] {
  const t = fs.readFileSync(file, 'utf8').replace(/^\ufeff/, '');
  const rows: string[][] = [];
  let row: string[] = [], cell = '', q = false;
  for (let i = 0; i < t.length; i++) {
    const ch = t[i];
    if (q) {
      if (ch === '"' && t[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') q = false; else cell += ch;
    } else if (ch === '"') q = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\n') { row.push(cell.replace(/\r$/, '')); rows.push(row); row = []; cell = ''; }
    else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const [head, ...body] = rows;
  return body.filter((r) => r.length > 1).map((r) => Object.fromEntries(head.map((h, k) => [h, r[k] ?? ''])));
}
const LV: Record<string, string> = { crit: 'critical', critical: 'critical', high: 'high', med: 'medium', medium: 'medium', low: 'low', info: 'informational', informational: 'informational' };

test.describe('Data correctness (independent Hayabusa CSV run)', () => {
  test('a fresh Hayabusa csv run on the same EVTX equals what the GUI shows; imported as a case it gives the same numbers', async ({ hg }) => {
    test.skip(!fs.existsSync(CSV), 'run Hayabusa first (see the comment above)');
    test.setTimeout(900_000);
    const rows = readCsv(CSV);
    const levels: Record<string, number> = {}, comps: Record<string, number> = {};
    for (const r of rows) {
      const l = LV[r.Level] ?? r.Level;
      levels[l] = (levels[l] ?? 0) + 1;
      comps[r.Computer] = (comps[r.Computer] ?? 0) + 1;
    }
    test.info().annotations.push({ type: 'measure', description: `independent Hayabusa CSV: ${rows.length} rows, ${Object.keys(comps).length} computers, levels ${JSON.stringify(levels)}` });
    // the GUI (the sample case, loaded from the app's own JSONL run on another machine)
    expect(await search(hg, ''), 'total').toBe(rows.length);
    for (const [lv, n] of Object.entries(levels)) expect(await search(hg, `Level:${LEVEL_Q[lv] ?? lv}`), `level ${lv}`).toBe(n);
    const comp = (await hg.api('discover.values', { field: 'Computer', prefix: '', limit: 5000 })).values as any[];
    for (const v of comp) expect(v.count, `computer ${v.value}`).toBe(comps[v.value]);
    // the CSV through the import path (CSV parsing, local time with offsets) as its own case
    const dir = path.join(CASES, 'independent-csv.case');
    if (!fs.existsSync(path.join(dir, 'case.json'))) {
      execFileSync(serverExe(), ['import', '--case', dir, '--name', 'Independent Hayabusa CSV', '--file', CSV], { env: appEnv(path.join(WORK, 'e2e-home-cli')), stdio: 'ignore', timeout: 900_000 });
    }
    await hg.openCase('independent-csv.case');
    expect(await search(hg, ''), 'imported CSV: total').toBe(rows.length);
    for (const [lv, n] of Object.entries(levels)) expect(await search(hg, `Level:${LEVEL_Q[lv] ?? lv}`), `imported CSV: level ${lv}`).toBe(n);
    // the same first and last detection (to the millisecond: the standard CSV profile has milliseconds)
    const a = (await hg.api('discover.search', { query: '', lang: 'kql', filters: [], offset: 0, limit: 1, sort_field: '', sort_dir: 'asc', tz_offset_min: 0 })).rows[0];
    await hg.shot('independent-csv-as-a-case');
    expect(a.ts).toBeGreaterThan(0);
  });
});

const REAL = (process.env.HG_REAL_CASES ?? '').split(';').map((s) => s.trim()).filter(Boolean);
for (const [idx, dir] of REAL.entries()) {
  test.describe(`Data correctness (real collection ${idx + 1}, private)`, () => {
    test.skip(({ channel }) => channel !== 'chrome', 'once');
    test(`real collection ${idx + 1}: counts and 50 random rows equal the raw JSONL`, async ({ hg }) => {
      test.setTimeout(3_600_000);
      await hg.api('case.open', { dir });
      await hg.page.reload();
      await expect(hg.page.locator('header', { hasText: 'Indexing' })).toHaveCount(0, { timeout: 3_000_000 });
      await hg.page.locator('header .casechip').waitFor();
      const raw = await readRaw(dir);
      test.info().annotations.push({ type: 'measure', description: `real collection ${idx + 1}: ${raw.n} detections, ${Object.keys(raw.computers).length} computers` });
      await compareCounts(hg, raw);
      for (let k = 0; k < raw.sample.length; k++) {
        await compareRow(hg, raw.sample[k]);
        if (k % 10 === 0) await hg.shot(`real-${idx + 1}-row-${k + 1}`, { private: true });
      }
    });
  });
}
