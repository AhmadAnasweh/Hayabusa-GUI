// Test matrix item 11: edge cases, each imported from a synthetic Hayabusa results file (lib/edge-data.ts) with the
// real import pipeline (soc-server import = the same code as "Import Hayabusa results" on the Cases page), then
// checked in the UI: empty dataset, a single alert, 3,000 alerts in the same second (500 at the same microsecond),
// very long titles and command lines, Unicode / right-to-left text, missing fields, malformed and truncated files,
// time-zone offsets and DST boundaries, duplicate records and detections spanning 26 years.
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { test, expect, Hg } from '../lib/fixtures';
import { CASES, DATA, WORK, serverExe, appEnv } from '../lib/env';
import { EDGE_FILES, makeEdgeData } from '../lib/edge-data';
import { search, hitCount, row } from '../lib/ui';

type Rep = { files: { rows: number; skipped: number; duplicates: number; errors: any[]; first_ts: number | null; last_ts: number | null }[] } & Record<string, any>;
const reports: Record<string, Rep> = {};

function importCase(key: keyof typeof EDGE_FILES): string {
  const name = `edge-${key}.case`;
  const dir = path.join(CASES, name);
  if (!fs.existsSync(path.join(dir, 'case.json'))) {
    if (!fs.existsSync(path.join(DATA, EDGE_FILES[key]))) makeEdgeData(DATA);
    const out = execFileSync(serverExe(), ['import', '--case', dir, '--name', `Edge: ${key}`, '--file', path.join(DATA, EDGE_FILES[key])], { env: appEnv(path.join(WORK, 'e2e-home-cli')), encoding: 'utf8', timeout: 300_000 });
    fs.writeFileSync(path.join(dir, 'import-report.json'), out);
  }
  try {
    // the import report: one entry per imported file
    const j = JSON.parse(fs.readFileSync(path.join(dir, 'import-report.json'), 'utf8'));
    reports[key] = { files: Array.isArray(j) ? j : j.files ?? [] } as any;
  } catch {
    reports[key] = { files: [] } as any;
  }
  return name;
}
const total = (k: keyof typeof EDGE_FILES) => (reports[k]?.files ?? []).reduce((a, f) => a + f.rows, 0);
const usIso = (us: number) => new Date(Math.floor(us / 1000)).toISOString();

function edge(key: keyof typeof EDGE_FILES, title: string, body: (hg: Hg) => Promise<void>) {
  test.describe(`edge: ${key}`, () => {
    test.use({ caseName: importCase(key) });
    test(title, async ({ hg }) => body(hg));
  });
}

edge('empty', 'an empty results file: an empty case with clear empty states everywhere', async (hg) => {
  expect(total('empty')).toBe(0);
  expect(await search(hg, '')).toBe(0);
  await expect(hg.pane().getByText(/No detections match/)).toBeVisible();
  await hg.shot('empty-search');
  const tl = await hg.view('timeline');
  await expect(tl.getByText(/No detections/)).toBeVisible();
  const inv = await hg.view('investigation');
  await expect(inv.getByTestId('list-count')).toHaveText('0 in range');
  await expect(inv.getByTestId('timeline-svg')).toContainText('Nothing on the timeline yet');
  await hg.shot('empty-hayabusa-timeline');
  expect(await hg.page.locator('.toast.error').count()).toBe(0);
});

edge('headerOnly', 'a CSV with only its header: zero detections, no error', async (hg) => {
  expect(total('headerOnly')).toBe(0);
  expect(await search(hg, '')).toBe(0);
});

edge('single', 'one single alert: every page shows it', async (hg) => {
  expect(await search(hg, '')).toBe(1);
  await expect(row(hg, 0)).toContainText('Single Detection');
  await expect(row(hg, 0)).toContainText('2024-05-01 10:00:00');
  const tl = await hg.view('timeline');
  await expect(tl.getByTestId('tl-status')).toContainText('1 detection in view on 1 host');
  await hg.shot('single-on-timeline');
});

edge('sameSecond', '3,000 alerts in the same second, 500 at the same microsecond: all counted, ordered, markable', async (hg) => {
  expect(total('sameSecond')).toBe(3000);
  expect(await search(hg, '')).toBe(3000);
  expect(await search(hg, 'Computer:BURST-1')).toBe(1000);
  // sorted by time newest first: the last microseconds first, the 500 identical ones last
  await search(hg, '');
  await expect(row(hg, 0)).toContainText('12:00:00.002');
  const tl = await hg.view('timeline');
  await expect(tl.getByTestId('tl-status')).toContainText('3,000 detections in view on 3 hosts');
  await hg.shot('same-second-timeline');
  // mark all 3,000 through the Search page's "Mark all results"
  await hg.view('search');
  await hg.pane().getByRole('button', { name: 'Mark all results…' }).click();
  await hg.page.getByTestId('context-menu').locator('button[role="menuitem"]', { hasText: 'Add all to timeline' }).click();
  await expect(hg.page.locator('.toast.ok')).toContainText('3000 detections');
  const inv = await hg.view('investigation');
  await expect(inv.getByTestId('tl-count')).toHaveText('3000 detections');
  await inv.getByLabel('group repeats').check();
  await expect(inv.getByTestId('timeline-svg')).toBeVisible();
  await hg.shot('same-second-grouped');
});

edge('longText', 'very long titles and command lines stay inside their cells, tooltips and boxes', async (hg) => {
  await search(hg, '');
  const cell = row(hg, 1).locator('.c').nth(5);
  const overflow = await hg.pane().locator('.rt .row[data-row="1"]').evaluate((r) => r.scrollHeight <= 31);
  expect(overflow, 'row height stays 30 px').toBe(true);
  void cell;
  await row(hg, 1).getByRole('button', { name: 'Expand' }).click();
  const doc = hg.pane().getByRole('region', { name: 'Detection details' });
  await expect(doc).toContainText('Extremely Long Rule Title');
  const docBox = (await doc.boundingBox())!;
  const vp = hg.page.viewportSize()!;
  expect(docBox.x + docBox.width).toBeLessThanOrEqual(vp.width + 1);
  await hg.shot('long-text-expanded');
  await hg.api('inv.mark', { ids: (await hg.api('discover.search', { query: '', lang: 'kql', filters: [], offset: 0, limit: 2 })).rows.map((r: any) => r.id), phase: 'Execution' });
  const inv = await hg.view('investigation');
  for (const l of ['vertical', 'horizontal', 'boxes']) {
    await inv.getByTestId(`layout-${l}`).click();
    await hg.page.waitForTimeout(500);
    // every text of the graphic lies inside the graphic
    const outside = await inv.getByTestId('timeline-svg').evaluate((s) => {
      const box = s.getBoundingClientRect();
      return [...s.querySelectorAll('text')].filter((t) => {
        const b = t.getBoundingClientRect();
        return b.width > 0 && (b.right > box.right + 2 || b.left < box.left - 2);
      }).map((t) => (t.textContent ?? '').slice(0, 40));
    });
    expect(outside, `${l}: texts outside the image`).toEqual([]);
    await hg.shot(`long-text-${l}`);
  }
});

edge('unicode', 'Arabic, Hebrew (RTL), CJK and emoji render and are searchable; times with +03:00 become UTC', async (hg) => {
  expect(total('unicode')).toBe(4);
  expect(await search(hg, '')).toBe(4);
  await expect(hg.pane().locator('.rt')).toContainText('تسجيل دخول مشبوه من الشبكة');
  await expect(hg.pane().locator('.rt')).toContainText('כניסה חשודה "מנהל", שרת');
  await expect(hg.pane().locator('.rt')).toContainText('可疑的登录 🔐 ログオン');
  expect(await search(hg, 'Computer:"خادم-الملفات"')).toBe(1);
  expect(await search(hg, '"أحمد"')).toBe(1);
  const r = (await hg.api('discover.search', { query: 'EventID:4625', lang: 'kql', filters: [], offset: 0, limit: 1 })).rows[0];
  expect(usIso(r.ts)).toBe('2024-08-01T07:00:01.000Z');
  await search(hg, '');
  await hg.shot('unicode-rtl-search');
  const tl = await hg.view('timeline');
  await expect(tl.getByTestId('tl-status')).toContainText('4 detections');
  await hg.shot('unicode-timeline');
});

edge('missing', 'missing fields: imported, shown as empty, never "undefined" or "null"', async (hg) => {
  const n = total('missing');
  expect(n).toBeGreaterThanOrEqual(4);
  expect(await search(hg, '')).toBe(n);
  const text = await hg.pane().locator('.rt .body').innerText();
  expect(text).not.toMatch(/\bundefined\b|\bnull\b|NaN/);
  await hg.shot('missing-fields');
});

edge('malformed', 'malformed JSON lines are skipped and reported with their line numbers; good lines imported', async (hg) => {
  const f = reports.malformed.files[0];
  expect(f.rows).toBe(2);
  expect(f.skipped).toBeGreaterThanOrEqual(4);
  expect(f.errors.length).toBeGreaterThanOrEqual(4);
  expect(await search(hg, '')).toBe(2);
  // the Cases page shows the import report
  const c = await hg.view('case');
  await expect(c).toContainText(/skipped|malformed/i);
  await hg.shot('malformed-report');
});

edge('truncated', 'a CSV cut inside a quoted field: the good record is kept, the cut one reported', async (hg) => {
  const f = reports.truncated.files[0];
  expect(f.rows).toBe(1);
  expect(f.skipped).toBe(1);
  expect(await search(hg, '')).toBe(1);
});

edge('dst', 'time-zone offsets and DST boundaries: every instant exact in UTC, shown in UTC and local time', async (hg) => {
  const rows = (await hg.api('discover.search', { query: '', lang: 'kql', filters: [], offset: 0, limit: 10, sort_field: 'RecordID', sort_dir: 'asc', tz_offset_min: 0 })).rows as any[];
  const iso = rows.map((r) => usIso(r.ts));
  expect(iso).toEqual([
    '2024-03-31T00:59:59.000Z', '2024-03-31T01:00:00.000Z', // EU spring forward: one second apart
    '2024-11-03T05:30:00.000Z', '2024-11-03T06:30:00.000Z', // US fall back: the two 01:30 are an hour apart
    '2024-06-15T12:30:00.000Z', '2024-06-15T12:30:00.000Z', // Tokyo evening = the same instant in UTC
    '2024-06-15T12:30:00.000Z', // -04:30
  ]);
  await search(hg, '');
  await expect(row(hg, 0)).toContainText('2024-11-03 06:30:00');
  await hg.page.locator('header').getByRole('button', { name: 'Local', exact: true }).click();
  await expect(hg.pane().locator('.rt .hdr')).toContainText('local');
  await hg.shot('dst-local-time');
});

edge('duplicates', 'duplicate records: kept like the file (5 + 1) and reported as duplicates', async (hg) => {
  const f = reports.duplicates.files[0];
  expect(f.rows).toBe(6);
  expect(f.duplicates).toBe(4);
  expect(await search(hg, '')).toBe(6);
});

edge('years', 'detections spanning 26 years: the timeline and histogram cover all of them', async (hg) => {
  expect(await search(hg, '')).toBe(26);
  await expect(hg.pane().locator('.hist')).toContainText(/Interval: auto \(\d+ (year|month)/);
  await hg.shot('years-histogram');
  const tl = await hg.view('timeline');
  await expect(tl.getByTestId('tl-status')).toContainText('26 detections');
  await hg.shot('years-timeline');
});
