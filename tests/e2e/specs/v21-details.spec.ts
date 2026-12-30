// 2.1: threat names of antivirus detections, the two export versions, the list under the detection timelines, copying a
// whole column, fitting a column to its data, and what happens after an antivirus blocked an answer.
import * as path from 'path';
import { test, expect, Hg } from '../lib/fixtures';
import { CASES, DATA, ROOT, importEdgeCase } from '../lib/env';
import { EDGE_FILES, THREATS, makeEdgeData } from '../lib/edge-data';
import { DEMO } from '../lib/data';
import { exportTimeline, expectToast, menuPick, search, hitCount, submitAndWait, WITH_PHASE } from '../lib/ui';
import * as fs from 'fs';

if (!fs.existsSync(path.join(DATA, EDGE_FILES.defender))) makeEdgeData(DATA);

test.describe('antivirus detections', () => {
  test.use({ caseName: importEdgeCase('defender', path.join(DATA, EDGE_FILES.defender)) });

  test('the exact threat name is shown in the lists, the details and the timeline, and can be switched off', async ({ hg }) => {
    const rows = (await hg.api('discover.search', { query: '', lang: 'kql', filters: [], limit: 10, sort_dir: 'asc' })).rows as any[];
    expect(rows.length).toBe(4);
    await hg.api('inv.mark', { ids: rows.map((r) => r.id), phase: 'Persistence' });
    const inv = await hg.view('investigation');
    const svg = inv.getByTestId('timeline-svg');
    for (const t of ['vertical', 'horizontal', 'boxes', 'zigzag', 'killchain', 'hosts', 'table', 'cards']) {
      await inv.getByTestId(`layout-${t}`).click();
      // one name can take two lines: compare without spaces
      for (const n of THREATS) await expect.poll(async () => ((await svg.textContent()) ?? '').replace(/\s/g, ''), { message: `${t}: ${n}` }).toContain(n);
    }
    await inv.getByTestId('layout-vertical').click();
    await expect(inv.getByRole('listbox', { name: 'Detections' })).toContainText(THREATS[0]);
    await hg.shot('threat-names-on-the-timeline');
    await search(hg, '');
    for (const n of THREATS) await expect(hg.pane().locator('.rt')).toContainText(n);
    await hg.shot('threat-names-in-search');
    const al = await hg.view('alerts');
    await expect(al).toContainText(`Threat: ${THREATS[0]}`);
    await expect(al).toContainText(THREATS[1]);
    await hg.shot('threat-names-in-alerts');
    // details panel
    const s = await hg.view('search');
    await s.locator('.rt .row', { hasText: THREATS[2] }).click({ button: 'right' });
    await menuPick(hg.page, ['Open details']);
    await expect(hg.page.locator('.pane.active.with-detail')).toContainText('Threat found');
    await expect(hg.page.locator('.pane.active.with-detail')).toContainText(THREATS[2]);
    // the option
    const i2 = await hg.view('investigation');
    await i2.getByTestId('tl-threats').uncheck();
    await expect(svg).not.toContainText('IISNemes');
    await expect(i2.getByRole('listbox', { name: 'Detections' })).not.toContainText('IISNemes');
    await i2.getByTestId('tl-threats').check();
    await expect(svg).toContainText('IISNemes');
  });

  test('Export offers two versions: my timeline (no alert data) and full details (everything), both can be redacted', async ({ hg }) => {
    const rows = (await hg.api('discover.search', { query: '', lang: 'kql', filters: [], limit: 10, sort_dir: 'asc' })).rows as any[];
    await hg.api('inv.mark', { ids: [rows[0].id], phase: 'Initial Access', label: 'Web shell dropped', note: 'Seen by j.doe\nTicket 4711' });
    await hg.api('inv.mark', { ids: [rows[1].id, rows[2].id], phase: 'Persistence' });
    await hg.api('inv.manual_set', { ts: rows[0].ts - 60e6, title: 'Exchange admin reported a slow server', note: 'phone call' });
    await hg.api('inv.box_note', { phase: 'Persistence', note: 'two shells' });
    const pane = await hg.view('investigation');
    await expect(pane.getByTestId('tl-count')).toHaveText('3 detections + 1 custom event');
    await pane.getByTestId('tl-export').click();
    const dlg = hg.page.getByTestId('export-dialog');
    await expect(dlg.getByRole('region', { name: 'My timeline' })).toBeVisible();
    await expect(dlg.getByTestId('export-full-preview')).toContainText('Threat name');
    await hg.shot('two-versions');
    await hg.page.keyboard.press('Escape');
    await expect(dlg).toHaveCount(0);

    // alert data that only the full version may hold
    const DATA_ONLY = ['w3wp.exe', 'aspnet_client', 'Detection User', 'Defender.evtx', '2147000001'];
    const mine = { word: '', md: '' }, full = { word: '', html: '', md: '', csv: '' };
    for (const f of Object.keys(mine) as (keyof typeof mine)[]) mine[f] = (await exportTimeline(hg, 'mine', f)).buf.toString('utf8');
    for (const f of Object.keys(full) as (keyof typeof full)[]) full[f] = (await exportTimeline(hg, 'full', f)).buf.toString('utf8');
    for (const [f, t] of Object.entries(mine)) {
      for (const x of ['Web shell dropped', 'Ticket 4711', 'Exchange admin reported a slow server', 'phone call']) expect(t, `mine ${f}: ${x}`).toContain(x);
      for (const x of DATA_ONLY) expect(t, `mine ${f} has no alert data: ${x}`).not.toContain(x);
    }
    for (const [f, t] of Object.entries(full)) for (const x of ['Web shell dropped', 'Ticket 4711', 'Exchange admin reported a slow server', 'phone call', ...THREATS, ...DATA_ONLY, 'T1505.003', 'EXCH01', 'svc-exch']) expect(t, `full ${f}: ${x}`).toContain(x);
    for (const t of [mine.word, full.word, full.html]) expect(t).toContain('data:image/png;base64,');
    expect(full.html).toContain('two shells');
    // every entry has its own section; the free-text one says that no detection is behind it
    expect(full.html.match(/<h3 /g)?.length).toBe(4);
    expect(full.html).toMatch(/Custom event.*added manually/);
    expect(full.csv.trim().split(/\r\n(?="\d)/).length).toBe(5);

    // copied: tables for Word and text for everything else
    await pane.getByTestId('tl-export').click();
    await dlg.getByTestId('export-full-copy').click();
    await expectToast(hg.page, 'Full details copied');
    const clip = await hg.page.evaluate(async () => { const [i] = await navigator.clipboard.read(); return { html: await (await i.getType('text/html')).text(), text: await (await i.getType('text/plain')).text() }; });
    expect(clip.html).toContain('IISNemes');
    expect(clip.text).toContain('Threat Name: Trojan:Win32/Wacatac.B!ml');
    await hg.page.keyboard.press('Escape');

    // right after a reload, while the timeline is still loading: nothing can be exported before every entry is there
    await hg.page.route('**/api/inv.timeline', async (r) => { await new Promise((f) => setTimeout(f, 1500)); await r.continue(); });
    await hg.page.reload();
    await pane.getByTestId('tl-export').click();
    await expect(dlg.getByTestId('export-full-html')).toBeDisabled();
    await expect(dlg.getByTestId('export-mine-png')).toBeDisabled();
    await expect(dlg.getByTestId('export-full-html')).toBeEnabled({ timeout: 15_000 });
    await expect(dlg.getByTestId('export-full-preview')).toContainText('Threat name');
    await hg.page.unroute('**/api/inv.timeline');
    await hg.page.keyboard.press('Escape');

    // redacted: no host, account, SID, client folder in any format
    await pane.getByTestId('redact').check();
    for (const f of ['word', 'html', 'md', 'csv'] as const) {
      const t = (await exportTimeline(hg, 'full', f)).buf.toString('utf8').replace(/data:image\/png;base64,[^"]+/g, '');
      for (const x of ['EXCH01', 'svc-exch', 'corp.example', 'ACME', 'S-1-5-21-1111111111', 'jdoe', '10.1.2.3']) expect(t, `redacted ${f}: ${x}`).not.toContain(x);
      expect(t).toContain('IISNemes');
      expect(t).toContain('HOST-01');
    }
  });
});

test('real Defender events of the sample logs: the same threat names on Alerts, the timeline markers and in Search', async ({ hg }) => {
  const NAME = 'Trojan:PowerShell/Powersploit.M';
  const hits = await search(hg, `"${NAME}"`);
  expect(hits).toBeGreaterThan(0);
  await expect(hg.pane().locator('.rt .row .thr').first()).toHaveText(/^Trojan:PowerShell\/Powersploit\.M$/);
  const al = await hg.view('alerts');
  await expect(al.locator('.threats', { hasText: NAME }).first()).toBeVisible();
  await hg.shot('real-defender-alerts');
  const t = await hg.api('timeline', { from_ts: null, to_ts: null, min_level: 5, lane: 'host', max_items: 5000, bins: 100, sources: 'builtin', hosts: ['MSEDGEWIN10'] });
  expect(t.items.map((x: any) => x.threat)).toContain(NAME);
});

test.describe('list under the timelines', () => {
  const api = (hg: Hg, from: number | null, to: number | null, extra: any[] = []) => hg.api('discover.search', { query: '', lang: 'kql', filters: [{ field: 'Source', op: 'is_one_of', value: '', values: ['hayabusa', 'soc-tool'], negate: false }, ...extra], from_ts: from, to_ts: to, limit: 50, sort_dir: 'asc' });
  const n = (x: number) => `${x.toLocaleString('en-US')} detection${x === 1 ? '' : 's'}`;

  test('Detection timeline: the list holds the selected range, one host, the severity; it scrolls, marks and opens', async ({ hg }) => {
    const pane = await hg.view('timeline');
    const cnt = pane.getByTestId('range-count');
    await expect(cnt).toHaveText(n((await api(hg, null, null)).total), { timeout: 60_000 });
    // select a range by dragging on the chart
    const t0 = await hg.page.evaluate(() => (window as any).__socTimeline);
    const cb = (await pane.locator('canvas').boundingBox())!;
    const y = cb.y + t0.axisH + 40;
    const [from, to] = DEMO ? [0.6, 0.95] : [0.4, 0.75]; // a part with serious detections in it
    await hg.page.mouse.move(cb.x + t0.plotLeft + t0.plotW * from, y);
    await hg.page.mouse.down();
    await hg.page.mouse.move(cb.x + t0.plotLeft + t0.plotW * to, y, { steps: 10 });
    await hg.page.mouse.up();
    const r = (await hg.caseUi()).range;
    const want = await api(hg, r.from, r.to);
    expect(want.total).toBeGreaterThan(0);
    await expect(cnt).toHaveText(n(want.total), { timeout: 30_000 });
    const list = pane.getByTestId('range-list');
    const ids = () => list.locator('[role="option"]').evaluateAll((l) => l.slice(0, 8).map((e) => Number((e as HTMLElement).dataset.id)));
    await expect.poll(ids).toEqual(want.rows.slice(0, 8).map((x: any) => x.id));
    await hg.shot('list-of-the-selected-range');
    // a host name on the left: only that host
    const t = await hg.page.evaluate(() => (window as any).__socTimeline);
    const cb2 = (await pane.locator('canvas').boundingBox())!;
    const lane = t.lanes[0];
    await hg.page.mouse.click(cb2.x + 40, cb2.y + t.axisH + t.laneH / 2);
    await expect(pane.getByTestId('range-focus')).toContainText(lane);
    await expect(cnt).toHaveText(n((await api(hg, r.from, r.to, [{ field: 'Host', op: 'is', value: lane, negate: false }])).total));
    await pane.getByRole('button', { name: 'Show the whole range again' }).click();
    await expect(cnt).toHaveText(n(want.total));
    // the severity of the timeline applies to the list
    await pane.getByLabel(/Min severity/).selectOption('4');
    await expect(cnt).toHaveText(n((await api(hg, r.from, r.to, [{ field: 'Level', op: 'is_one_of', value: '', values: ['high', 'critical'], negate: false }])).total));
    // the end of the list is reachable; a row marks and opens like everywhere
    await list.evaluate((e) => (e.scrollTop = e.scrollHeight));
    const last = list.locator('[role="option"]').last();
    await expect(last).not.toContainText('loading');
    await last.click({ button: 'right' });
    await menuPick(hg.page, [WITH_PHASE, 'Impact']);
    await expect(last).toContainText('Impact');
    await last.click();
    await expect(hg.page.locator('.pane.active.with-detail')).toBeVisible();
    await hg.page.keyboard.press('Escape');
    // resize with the divider, switch off, and both survive a reload
    const bar = (await pane.getByRole('separator', { name: 'Resize the list' }).boundingBox())!;
    const h0 = (await list.boundingBox())!.height;
    await hg.page.mouse.move(bar.x + bar.width / 2, bar.y + 4);
    await hg.page.mouse.down();
    await hg.page.mouse.move(bar.x + bar.width / 2, bar.y - 90, { steps: 6 });
    await hg.page.mouse.up();
    expect((await list.boundingBox())!.height - h0).toBeGreaterThan(60);
    await pane.getByTestId('tl-show-list').uncheck();
    await expect(list).toHaveCount(0);
    await hg.caseUi();
    await hg.page.reload();
    await expect(pane.getByTestId('tl-show-list')).not.toBeChecked();
  });

  test('a device page has the timeline of that host with its list', async ({ hg }) => {
    const pane = await hg.view('devices');
    await pane.getByText('MSEDGEWIN10', { exact: true }).first().click();
    await pane.getByRole('tab', { name: 'Detection timeline' }).click();
    const want = await api(hg, null, null, [{ field: 'Host', op: 'is', value: 'MSEDGEWIN10', negate: false }]);
    await expect(pane.getByTestId('range-count')).toHaveText(n(want.total), { timeout: 60_000 });
    const list = (await pane.getByTestId('range-list').boundingBox())!, chart = (await pane.locator('canvas').boundingBox())!;
    expect(list.height).toBeGreaterThan(250);
    expect(chart.height).toBeGreaterThan(80);
    expect((await pane.locator('.tl').boundingBox())!.height, 'the whole lane is visible').toBeGreaterThanOrEqual(chart.height);
    await hg.shot('device-timeline');
  });

  test('Custom Sigma timeline: its own detections only', async ({ hg }) => {
    const pane = await hg.view('custom');
    const want = await hg.api('discover.search', { query: '', lang: 'kql', filters: [{ field: 'Source', op: 'is_one_of', value: '', values: ['pack', 'custom', 'ioc'], negate: false }], limit: 5 });
    await expect(pane.getByTestId('range-count')).toHaveText(n(want.total), { timeout: 30_000 });
    await hg.shot('custom-sigma-list');
  });
});

test.describe('Search columns', () => {
  const clip = (hg: Hg) => hg.page.evaluate(() => navigator.clipboard.readText());

  test('the three dots of a column copy its values: all results, unique, with counts', async ({ hg }) => {
    const total = await search(hg, 'EventID:4624');
    expect(total).toBeGreaterThan(400); // more than the rows loaded at once
    const pane = hg.pane();
    const menu = async (col: string) => { await pane.locator('.rt .hdr .hc', { hasText: col }).first().hover(); await pane.getByRole('button', { name: `Column ${col} options` }).click(); };
    await menu('Computer');
    await hg.shot('column-menu');
    await menuPick(hg.page, ['Copy the data', 'Copy all values of Computer']);
    await expectToast(hg.page, `Copied ${total.toLocaleString('en-US')} values of Computer`);
    const all = (await clip(hg)).split(/\r?\n/);
    expect(all.length).toBe(total);
    const shown = await pane.locator('.rt .row[data-row="0"] .c').nth(5).innerText();
    expect(all[0]).toBe(shown.trim());
    await menu('Computer');
    await menuPick(hg.page, ['Copy the data', 'Copy unique values with counts']);
    await expectToast(hg.page, 'different values of Computer');
    const counts = (await clip(hg)).split(/\r?\n/).map((l) => l.split('\t'));
    expect(counts.reduce((a, [, c]) => a + Number(c), 0)).toBe(total);
    expect(new Set(counts.map((c) => c[0]))).toEqual(new Set(all));
    // an event field, from the field list; the search decides which results count
    await pane.getByRole('searchbox', { name: 'Search field names' }).fill('IpAddress');
    await pane.locator('.fl .fn', { hasText: /^\S?\s*IpAddress$/ }).first().click();
    await pane.getByRole('button', { name: 'Copy values…' }).click();
    await menuPick(hg.page, ['Copy unique values']);
    await expectToast(hg.page, 'different values of IpAddress');
    const ips = (await clip(hg)).split(/\r?\n/);
    const want = await hg.api('discover.column', { query: 'EventID:4624', lang: 'kql', filters: [], field: 'IpAddress', unique: true });
    expect(ips).toEqual(want.values.map((v: any) => v.value));
    // the time column has the three dots too
    await menu('Timestamp');
    await menuPick(hg.page, ['Copy the data', 'Copy all values of Timestamp']);
    await expectToast(hg.page, 'values of Timestamp');
    expect((await clip(hg)).split(/\r?\n/)[0]).toMatch(/^\d{4}-\d\d-\d\dT/);
  });

  test('a double-click on the line right of a column makes it as wide as its data', async ({ hg }) => {
    await search(hg, 'Level:crit');
    const pane = hg.pane();
    const cut = (nth: number) => pane.locator('.rt .row .c:nth-child(' + nth + ')').evaluateAll((l) => l.filter((e) => e.scrollWidth > e.clientWidth + 1).length);
    const W = async (col: string) => Math.round((await pane.locator('.rt .hdr .colh', { has: hg.page.getByRole('button', { name: `Column ${col} options` }) }).boundingBox())!.width);
    // every column title stands exactly over its data
    const xs = await pane.locator('.rt').evaluate((t) => { const at = (q: string) => [...t.querySelector(q)!.children].map((e) => Math.round(e.getBoundingClientRect().left)); return { head: at('.hdr'), row: at('.row[data-row="0"]') }; });
    expect(xs.row).toEqual(xs.head);
    // columns: 4 fixed cells, then Level, Computer, RuleTitle, EventID, MitreTactics, Details
    expect(await cut(10), 'Details are cut before').toBeGreaterThan(0);
    const w0 = await W('Details');
    await pane.getByRole('separator', { name: 'Resize column Details' }).dblclick();
    await expect.poll(() => W('Details')).toBeGreaterThan(w0);
    expect(await cut(10), 'every value readable').toBe(0);
    // a column with little data gets narrower
    const c0 = await W('Computer');
    await pane.getByRole('separator', { name: 'Resize column Computer' }).dblclick();
    await expect.poll(() => W('Computer')).not.toBe(c0);
    expect(await cut(6)).toBe(0);
    await hg.shot('columns-fitted');
    // dragging the line still works, and the menu fits all columns
    const h = (await pane.getByRole('separator', { name: 'Resize column Computer' }).boundingBox())!;
    const c1 = await W('Computer');
    await hg.page.mouse.move(h.x + h.width / 2, h.y + 10);
    await hg.page.mouse.down();
    await hg.page.mouse.move(h.x + h.width / 2 + 60, h.y + 10, { steps: 5 });
    await hg.page.mouse.up();
    expect(Math.abs((await W('Computer')) - c1 - 60)).toBeLessThanOrEqual(2);
    await pane.locator('.rt .hdr .colh').first().hover();
    await pane.getByRole('button', { name: 'Column Level options' }).click();
    await menuPick(hg.page, ['Fit all columns']);
    await expect.poll(() => W('Computer')).toBe(c1);
    for (const i of [5, 6, 7, 8, 9, 10]) expect(await cut(i), `column ${i}`).toBe(0);
  });
});

test('an answer the antivirus blocked is not asked for again by itself; "Try again" asks once more', async ({ hg }) => {
  let sent = 0, block = true;
  await hg.page.route('**/api/discover.search', async (r) => {
    if (!(r.request().postData() ?? '').includes('KEYWORD-BLOCKED')) return r.continue();
    sent++;
    if (block) return r.fulfill({ status: 499, contentType: 'text/html', body: '<html>Request has been forbidden by antivirus</html>' });
    return r.continue();
  });
  const pane = await hg.view('search');
  const input = pane.getByTestId('query-input');
  await input.click();
  await input.fill('KEYWORD-BLOCKED');
  await input.press('Escape');
  await input.press('Enter');
  const chip = hg.page.locator('header button', { hasText: 'Antivirus blocked' });
  await expect(chip).toBeVisible();
  expect(sent).toBe(1);
  // the same search again (Enter, another page and back): no new request, no new alert
  await input.press('Enter');
  await hg.view('alerts');
  await hg.view('search');
  await hg.page.waitForTimeout(500);
  expect(sent).toBe(1);
  // paused or trusted now: Try again
  block = false;
  await chip.click();
  await hg.page.locator('.toast').getByRole('button', { name: 'Try again' }).click();
  await expect.poll(() => sent).toBeGreaterThan(1);
  expect(await hitCount(hg)).toBe(0);
  void submitAndWait;
});

test('"Create case and analyse": the evidence chosen with a new case goes straight into the analysis', async ({ hg }) => {
  test.setTimeout(300_000);
  const evidence = path.join(ROOT, 'testdata', 'evtx', 'fakelab');
  const pane = await hg.view('case');
  await pane.getByRole('button', { name: 'Close case' }).click();
  const form = hg.page.locator('.panes.nocase');
  await form.getByLabel('Case name', { exact: true }).fill('Created in one go');
  await form.getByLabel('Case location').fill(CASES);
  const ev = form.getByLabel(/^Add evidence folder.*path$/);
  await ev.fill(evidence);
  await ev.press('Enter');
  await form.getByRole('button', { name: /Create case and analyse/ }).click();
  const rules = hg.page.getByRole('dialog', { name: 'Rules for this analysis' });
  await expect(rules).toBeVisible();
  await rules.getByLabel('No', { exact: true }).check();
  await rules.getByRole('button', { name: 'Start analysis' }).click();
  await expect.poll(async () => (await hg.api('progress')).phase, { timeout: 240_000 }).toBe('done');
  expect((await hg.api('case.overview')).manifest.name).toBe('Created in one go');
  await expect.poll(async () => (await hg.api('alerts.list', { limit: 1 })).total, { timeout: 30_000 }).toBeGreaterThan(50);
});
