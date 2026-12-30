// What a review of 2.2 found (2026-12-27), each with the way a user meets it:
//  * an answer that arrives late must not replace a newer one (every page asks again while the last question is still open);
//  * a lane of the detection timeline stands for exactly its detections, also "Cross-host correlations", "(no user)" and users;
//  * Shift + click selects everything in between, also rows that were never loaded, and says so when it cannot;
//  * A adds the alert that is under the mouse now;
//  * a case whose analysis ended before Hayabusa did never looks like logs without findings;
//  * what the analyst does is saved, or says that it was not.
// Runs on made-up data (demo case, synthetic lab logs).
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import type { Page } from '@playwright/test';
import { test, expect, Hg } from '../lib/fixtures';
import { ROOT, CASES, DATA, HOME, importEdgeCase, sleep } from '../lib/env';
import { EDGE_FILES } from '../lib/edge-data';
import { menuPick, expectNote, tlEntries } from '../lib/ui';

test.use({ caseName: 'demo.case' });

/** The first answer of `method` from now on comes `ms` late. It is asked for at once: it holds the older state. */
async function firstLate(page: Page, method: string, ms: number) {
  let n = 0;
  await page.route(`**/api/${method}`, async (route) => {
    const late = n++ === 0;
    const r = await route.fetch();
    if (late) await sleep(ms);
    await route.fulfill({ response: r }).catch(() => {});
  });
  return () => n;
}
const chart = (hg: Hg) => hg.page.evaluate(() => (window as any).__socTimeline);
const ids = async (hg: Hg, query: string, cap = 1000): Promise<number[]> => (await hg.api('discover.ids', { query, lang: 'kql', filters: [], cap })).ids;
const onTimeline = async (hg: Hg): Promise<number[]> => (await hg.api('inv.list')).marks.filter((m: any) => m.on_timeline > 0).map((m: any) => m.alert_id).sort((a: number, b: number) => a - b);

test.describe('An answer that comes late', () => {
  test('detection timeline: zooming on while the last view is still loading shows the last view', async ({ hg }) => {
    const pane = await hg.view('timeline');
    await expect(pane.getByTestId('tl-status')).toContainText('337 detections');
    await sleep(600);
    const asked = await firstLate(hg.page, 'timeline', 2500);
    await pane.locator('canvas').focus();
    await hg.page.keyboard.press('+');
    await expect.poll(asked).toBe(1);
    await hg.page.keyboard.press('+');
    await hg.page.keyboard.press('+');
    await hg.page.keyboard.press('+');
    await expect.poll(asked).toBeGreaterThanOrEqual(2);
    await sleep(3200);
    const t = await chart(hg);
    const want = await hg.api('timeline', { from_ts: Math.floor(t.lo), to_ts: Math.ceil(t.hi), min_level: 1, lane: 'host', max_items: 20000, bins: 400, sources: 'builtin', hosts: [] });
    expect(want.total, 'the zoom left something out').toBeLessThan(337);
    expect(t.total, 'the chart holds the detections of the period it shows').toBe(want.total);
  });

  test('process tree: the computer chosen last is the one that is shown', async ({ hg }) => {
    const pane = await hg.view('process');
    await pane.getByLabel('only processes with detections').uncheck();
    await expect(pane.locator('.node').first()).toBeVisible();
    const asked = await firstLate(hg.page, 'process.tree', 2000);
    const host = pane.locator('select').first();
    await host.selectOption('FS01');
    await expect.poll(asked).toBe(1);
    await host.selectOption('DC01');
    await expect.poll(asked).toBe(2);
    await sleep(2800);
    const want = (await hg.api('process.tree', { host: 'DC01', search: '', only_alerted: false, limit: 8000 })).processes.map((p: any) => p.pkey);
    const shown = await pane.locator('.node .main:not([disabled])').evaluateAll((e) => e.map((x) => (x as HTMLElement).dataset.pkey));
    expect(shown.sort()).toEqual(want.sort());
  });

  test('Hayabusa Timeline: two alerts added right after each other are both on it', async ({ hg }) => {
    const [a, b] = await ids(hg, 'Level:crit');
    const pane = await hg.view('investigation');
    await pane.locator('.al .it[data-id]').first().waitFor();
    const asked = await firstLate(hg.page, 'inv.timeline', 2000);
    await hg.api('inv.mark', { ids: [a], timeline: 'add' });
    await expect.poll(asked).toBe(1);
    await hg.api('inv.mark', { ids: [b], timeline: 'add' });
    await expect.poll(asked).toBe(2);
    await sleep(2600);
    expect((await tlEntries(hg.page)).map((e) => e.key).sort()).toEqual([`a${a}`, `a${b}`].sort());
  });

  test('A pressed on two alerts quickly: both show that they are on the timeline', async ({ hg }) => {
    const pane = await hg.view('investigation');
    const row = pane.locator('.al .it[data-id]');
    await row.first().waitFor();
    const asked = await firstLate(hg.page, 'inv.list', 1500);
    await row.nth(0).hover();
    await hg.page.keyboard.press('a');
    await expect.poll(asked).toBe(1);
    await row.nth(1).hover();
    await hg.page.keyboard.press('a');
    await expect.poll(async () => (await onTimeline(hg)).length).toBe(2);
    await sleep(2200);
    await expect(row.nth(0).locator('.addb.on')).toHaveCount(1);
    await expect(row.nth(1).locator('.addb.on'), 'the second one too').toHaveCount(1);
  });
});

test.describe('A lane is exactly its detections', () => {
  test('per user: the lane without a user and a lane with one, in the menu and in the list', async ({ hg }) => {
    const pane = await hg.view('timeline');
    await expect(pane.getByTestId('tl-status')).toContainText('337 detections');
    await pane.getByLabel('Rows').selectOption('user');
    await expect.poll(async () => (await chart(hg)).lanes).toContain('(no user)');
    await sleep(500);
    const lanes = (await hg.api('timeline', { from_ts: null, to_ts: null, min_level: 1, lane: 'user', max_items: 20000, bins: 400, sources: 'builtin', hosts: [] })).lanes as { lane: string; n: number }[];
    for (const l of ['(no user)', lanes.find((x) => x.lane !== '(no user)')!.lane]) {
      const n = lanes.find((x) => x.lane === l)!.n;
      const t = await chart(hg);
      const box = (await pane.locator('canvas').boundingBox())!;
      const at = { x: box.x + 30, y: box.y + t.axisH + (t.lanes.indexOf(l) + 0.5) * t.laneH };
      await hg.page.mouse.click(at.x, at.y);
      await expect(pane.getByTestId('range-count'), `the list of ${l}`).toHaveText(`${n} detection${n === 1 ? '' : 's'}`);
      await hg.page.mouse.click(at.x, at.y, { button: 'right' });
      await expect(hg.page.getByTestId('context-menu').locator('.ttl')).toHaveText(`${n} detection${n === 1 ? '' : 's'} on ${l}`);
      await hg.page.keyboard.press('Escape');
    }
  });

  test('correlations over several computers: the menu of their lane adds them and nothing else', async ({ hg }) => {
    const file = path.join(DATA, 'cross-host.jsonl');
    const line = (s: number, title: string, computer: string, rec: number | null) =>
      JSON.stringify({ Timestamp: `2026-11-03T09:00:${String(s).padStart(2, '0')}.000000Z`, RuleTitle: title, Level: 'high', Computer: computer, Channel: 'Security', EventID: 4624, ...(rec ? { RecordID: rec, EvtxFile: 'C:\\Evidence\\Security.evtx' } : {}), RuleID: `a1b2c3d4-0000-4000-8000-0000000000${rec ? 31 : 32}`, RuleFile: 'made-up.yml', MitreTactics: [], MitreTags: [], OtherTags: [], Details: { TargetUserName: 'a.khalil' }, AllFieldInfo: { TargetUserName: 'a.khalil' } });
    fs.writeFileSync(file, [line(1, 'Logon', 'WS-017.nordwind.example', 1), line(2, 'Logon', 'FS01.nordwind.example', 2), line(3, 'Logon', 'FS01.nordwind.example', 3), line(4, 'Same account on two computers', 'WS-017 ¦ FS01', null), line(5, 'Same account on two computers', 'WS-017 ¦ DC01', null)].join('\n') + '\n');
    await hg.openCase(importEdgeCase('cross-host', file));
    const pane = await hg.view('timeline');
    await expect.poll(async () => (await chart(hg))?.lanes ?? []).toContain('Cross-host correlations');
    await sleep(500);
    const t = await chart(hg);
    const box = (await pane.locator('canvas').boundingBox())!;
    await hg.page.mouse.click(box.x + 30, box.y + t.axisH + (t.lanes.indexOf('Cross-host correlations') + 0.5) * t.laneH, { button: 'right' });
    await expect(hg.page.getByTestId('context-menu').locator('.ttl')).toHaveText('2 detections on Cross-host correlations');
    await menuPick(hg.page, ['Add all 2 to the timeline']);
    await expectNote(hg.page, '2 alerts added to the timeline');
    expect(await onTimeline(hg)).toEqual((await ids(hg, 'RuleTitle:"Same account on two computers"')).sort((a, b) => a - b));
  });
});

test.describe('Selecting a stretch with Shift', () => {
  test('from the first to the last of 3,000 rows, in the alert list, under the detection timeline and on Search', async ({ hg }) => {
    await hg.openCase(importEdgeCase('sameSecond', path.join(DATA, EDGE_FILES.sameSecond)));
    const selected = async () => ((await hg.caseUi()).selection ?? []).length;
    // the Hayabusa Timeline's list
    let pane = await hg.view('investigation');
    await expect(pane.getByTestId('list-count')).toHaveText('3,000 in range');
    await pane.locator('.al .it[data-id]').first().click();
    await pane.locator('.al .list').evaluate((e) => (e.scrollTop = e.scrollHeight));
    await sleep(500);
    await pane.locator('.al .it[data-id]').last().click({ modifiers: ['Shift'] });
    await expect(pane.getByTestId('list-selbar')).toContainText('3,000 selected');
    await hg.page.keyboard.press('Escape');
    // the list under the detection timeline
    pane = await hg.view('timeline');
    await expect(pane.getByTestId('range-count')).toHaveText('3,000 detections');
    await pane.getByTestId('range-list').locator('.it[data-id]').first().click();
    await pane.getByTestId('range-list').evaluate((e) => (e.scrollTop = e.scrollHeight));
    await sleep(500);
    await pane.getByTestId('range-list').locator('.it[data-id]').last().click({ modifiers: ['Shift'] });
    await expect(pane.getByTestId('range-selected')).toContainText('3,000 selected');
    await hg.api('ui.set', { scope: 'case', patch: { selection: null } });
    // the Search page
    pane = await hg.view('search');
    await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('3,000');
    await pane.locator('.rt .row[data-row="0"] .ck input').click();
    await pane.locator('.rt .scroll').evaluate((e) => (e.scrollTop = e.scrollHeight));
    await sleep(500);
    await pane.locator('.rt .row[data-row="2999"] .ck input').click({ modifiers: ['Shift'] });
    await expect.poll(selected).toBe(3000);
  });

  test('when the rows in between cannot be read, it says so instead of selecting a part silently', async ({ hg }) => {
    await hg.openCase(importEdgeCase('sameSecond', path.join(DATA, EDGE_FILES.sameSecond)));
    const pane = await hg.view('investigation');
    await expect(pane.getByTestId('list-count')).toHaveText('3,000 in range');
    await pane.locator('.al .it[data-id]').first().click();
    await pane.locator('.al .list').evaluate((e) => (e.scrollTop = e.scrollHeight));
    await sleep(500);
    await hg.page.route('**/api/discover.{ids,search}', (r) => r.fulfill({ status: 499, contentType: 'text/html', body: '<html>Request has been forbidden by antivirus</html>' }));
    await pane.locator('.al .it[data-id]').last().click({ modifiers: ['Shift'] });
    await expect(hg.page.locator('.toast.error')).toContainText('Not selected');
    await expect(pane.getByTestId('list-selbar')).toContainText('1 selected');
    // Select all has the same answer
    await expect(hg.page.locator('.toast.error')).toHaveCount(0, { timeout: 15_000 });
    await pane.getByTestId('list-all').click();
    await expect(hg.page.locator('.toast.error')).toContainText('Not selected');
  });
});

test('a change in another window leaves every list where it is', async ({ hg }) => {
  await hg.openCase(importEdgeCase('sameSecond', path.join(DATA, EDGE_FILES.sameSecond)));
  await sleep(4000); // an older case is brought up to date once, and says so
  const lists: [string, Parameters<Hg['view']>[0], string, string][] = [
    ['the alert list', 'investigation', '.al .list', '.al .it'],
    ['the list under the detection timeline', 'timeline', '[data-testid="range-list"]', '[data-testid="range-list"] .it'],
    ['Search', 'search', '.rt .scroll', '.rt .row'],
  ];
  for (const [name, view, scroller, row] of lists) {
    const pane = await hg.view(view);
    await pane.locator(row).first().waitFor();
    await pane.locator(scroller).evaluate((e) => (e.scrollTop = e.scrollHeight * 0.6));
    await sleep(700);
    const place = () => pane.locator(scroller).evaluate((e) => e.scrollTop);
    const text = () => pane.locator(row).evaluateAll((e) => e.slice(12, 16).map((x) => (x as HTMLElement).innerText.replace(/\s+/g, ' ')).join(' / '));
    const [at, shown] = [await place(), await text()];
    expect(at, name).toBeGreaterThan(10_000);
    expect(shown, name).not.toContain('loading');
    await hg.api('annotations.set', { target_kind: 'entity', target_id: `BURST-1 ${view}`, tag: 'suspicious', note: 'from another window' });
    await sleep(1500);
    expect(await place(), `${name}: its place`).toBe(at);
    expect(await text(), `${name}: its rows`).toBe(shown);
  }
  // the detection timeline keeps the part it was zoomed to
  const tl = await hg.view('timeline');
  await tl.locator('canvas').focus();
  for (let i = 0; i < 3; i++) await hg.page.keyboard.press('+');
  await sleep(900);
  const view = async () => { const t = await chart(hg); return [Math.round(t.lo), Math.round(t.hi)]; };
  const zoomed = await view();
  await hg.api('annotations.set', { target_kind: 'entity', target_id: 'BURST-1 zoom', tag: 'suspicious', note: 'from another window' });
  await sleep(1500);
  expect(await view(), 'the zoom of the detection timeline').toEqual(zoomed);
});

test.describe('A note in the details', () => {
  const text = 'Called the user: the mail came at 08:05';
  test('of an alert: typed, and saved with the mouse', async ({ hg }) => {
    const pane = await hg.view('investigation');
    const row = pane.locator('.al .it[data-id]').first();
    const id = Number(await row.getAttribute('data-id'));
    await row.dblclick();
    const box = pane.locator('.drawer').getByLabel('Note', { exact: true });
    await box.click();
    await hg.page.keyboard.type(text);
    await pane.locator('.drawer').getByRole('button', { name: 'Save note' }).click();
    await expect.poll(async () => (await hg.api('inv.list')).marks.find((m: any) => m.alert_id === id)?.note ?? null).toBe(text);
    await expect(box).toHaveValue(text);
  });

  test('what is being typed stays when something changes in another window', async ({ hg }) => {
    // of an alert
    let pane = await hg.view('investigation');
    await pane.locator('.al .it[data-id]').first().dblclick();
    let box = pane.locator('.drawer').getByLabel('Note', { exact: true });
    await box.click();
    await hg.page.keyboard.type(text);
    await hg.api('annotations.set', { target_kind: 'entity', target_id: 'note-1', tag: 'benign', note: 'from another window' });
    await hg.api('inv.mark', { ids: await ids(hg, 'Level:crit', 1), verdict: 'suspicious' });
    await sleep(1200);
    await expect(box).toHaveValue(text);
    // of a process
    pane = await hg.view('process');
    await pane.locator('.node .main', { hasText: 'WINWORD.EXE' }).first().click();
    box = pane.locator('.drawer').getByLabel('Analyst note');
    await box.click();
    await hg.page.keyboard.type(text);
    await hg.api('annotations.set', { target_kind: 'entity', target_id: 'note-2', tag: 'benign', note: 'from another window' });
    await sleep(1200);
    await expect(box).toHaveValue(text);
    await pane.locator('.drawer').getByRole('button', { name: 'Save annotation' }).click();
    await expect(hg.page.locator('.toast.ok')).toContainText('Annotation saved');
    expect(JSON.stringify(await hg.api('annotations.list'))).toContain(text);
  });
});

test('A adds what is under the mouse now, also when the list has changed below it', async ({ hg }) => {
  const pane = await hg.view('investigation');
  const row = pane.locator('.al .it[data-id]');
  await row.first().waitFor();
  await row.nth(0).hover();
  const before = Number(await row.nth(0).getAttribute('data-id'));
  // another window (or a filter) changes the list; the mouse stays where it is
  await hg.api('ui.set', { scope: 'case', patch: { inv: { list: { levels: [5] } } } });
  await expect(pane.getByTestId('list-count')).toHaveText('3 in range');
  const now = Number(await row.nth(0).getAttribute('data-id'));
  expect(now).not.toBe(before);
  await hg.page.keyboard.press('a');
  await expectNote(hg.page, 'Alert added to the timeline');
  expect(await onTimeline(hg)).toEqual([now]);
});

test('process tree: after "Show in process tree" the page does not jump back to that process', async ({ hg }) => {
  const [id] = await ids(hg, 'RuleTitle:"Program Runs From a User-Writable Folder"');
  let pane = await hg.view('investigation');
  await pane.getByLabel('Search the alert list').fill('RuleTitle:"Program Runs From a User-Writable Folder"');
  await hg.page.keyboard.press('Enter');
  await pane.locator(`.al .it[data-id="${id}"]`).dblclick();
  await pane.getByTestId('show-in-tree').click();
  pane = hg.page.locator('.pane.active[data-view="process"]');
  await expect(pane.locator('.node.sel')).toContainText('helper.exe');
  // on to another process, then another filter: the other process stays the one that is open
  await pane.locator('.node .main', { hasText: 'WINWORD.EXE' }).first().click();
  await expect(pane.locator('.drawer')).toContainText('Invoice_4471.docm');
  await pane.getByLabel('only processes with detections').uncheck();
  await expect(pane.locator('.node', { hasText: 'EXCEL.EXE' }).first()).toBeVisible();
  await sleep(500);
  await expect(pane.locator('.node.sel')).toContainText('WINWORD.EXE');
  await expect(pane.locator('.drawer')).toContainText('Invoice_4471.docm');
});

test.describe('What is done is saved, or says that it was not', () => {
  const REFUSED = 'The case is being written to by the running analysis, so this was not done. Try again in a moment.';
  /** The first `n` questions of this kind are refused, as while an analysis writes. */
  async function refuse(page: Page, method: string, n = 1) {
    let k = 0;
    await page.route(`**/api/${method}`, (route) => (k++ < n ? route.fulfill({ status: 400, contentType: 'application/json', body: JSON.stringify({ error: REFUSED }) }) : route.continue()));
  }
  const statusOf = async (hg: Hg, title: string) => (await hg.api('alerts.feed', { sources: ['hayabusa-high', 'custom', 'pack', 'ioc', 'anomaly'], min_level: 1, host: '', hayabusa_min_level: 3, from_ts: null, to_ts: null })).groups.find((g: any) => g.rule_title === title)?.triage ?? null;

  test('case notes and the status of an alert, with the mouse', async ({ hg }) => {
    const text = 'Seized on 12 November\nالخادم FS01 · “quoted”';
    const page = await hg.view('case');
    await page.getByLabel('Case notes').fill(text);
    await refuse(hg.page, 'case.set_notes');
    await page.getByRole('button', { name: 'Save notes' }).click();
    await expect(hg.page.locator('.toast')).toContainText('this was not done');
    await expect(page.getByLabel('Case notes'), 'the text stays').toHaveValue(text);
    await page.getByRole('button', { name: 'Save notes' }).click();
    await expect(hg.page.locator('.toast')).toContainText('Notes saved');
    expect((await hg.api('status')).case.manifest.notes).toBe(text);

    const title = 'File Sent to an Address on the Internet';
    const pane = await hg.view('alerts');
    const card = pane.locator('article.alert', { hasText: title });
    await refuse(hg.page, 'alerts.triage_set');
    await card.getByRole('button', { name: 'Acknowledge' }).click();
    await expect(hg.page.locator('.toast')).toContainText('this was not done');
    await expect(card, 'still open').toBeVisible();
    await card.getByRole('button', { name: 'Acknowledge' }).click();
    await expect(card, 'no longer among the open ones').toHaveCount(0);
    expect(await statusOf(hg, title)).toBe('acknowledged');
    await pane.getByLabel('Status').selectOption('acknowledged');
    await card.getByRole('button', { name: 'Reset' }).click();
    await expect(card).toHaveCount(0);
    await expect.poll(() => statusOf(hg, title)).toBe(null);
  });

  test('an undo that was refused can be tried again', async ({ hg }) => {
    const pane = await hg.view('investigation');
    const row = pane.locator('.al .it[data-id]').first();
    await row.hover();
    await hg.page.keyboard.press('a');
    await expect.poll(async () => (await onTimeline(hg)).length).toBe(1);
    await refuse(hg.page, 'inv.restore');
    await hg.page.keyboard.press('Control+z');
    await expect(hg.page.locator('.toast')).toContainText('this was not done');
    expect(await onTimeline(hg)).toHaveLength(1);
    await hg.page.keyboard.press('Control+z');
    await expect.poll(async () => (await onTimeline(hg)).length).toBe(0);
    await refuse(hg.page, 'inv.restore');
    await hg.page.keyboard.press('Control+y');
    await expect(hg.page.locator('.toast')).toContainText('this was not done');
    await hg.page.keyboard.press('Control+y');
    await expect.poll(async () => (await onTimeline(hg)).length).toBe(1);
  });

  test('Ctrl+Z right after a change means that change, also when it takes a while', async ({ hg }) => {
    const pane = await hg.view('investigation');
    const rows = pane.locator('.al .it[data-id]');
    await rows.first().waitFor();
    const [a, b] = await rows.evaluateAll((e) => e.slice(0, 2).map((x) => Number((x as HTMLElement).dataset.id)));
    await rows.nth(0).hover();
    await hg.page.keyboard.press('a');
    await expect(rows.nth(0).locator('.addb.on')).toBeVisible();
    // the next one takes a while, as during an analysis
    let asked = 0;
    await hg.page.route('**/api/inv.mark', async (route) => { asked++; await sleep(1500); await route.continue(); });
    await rows.nth(1).hover();
    await hg.page.keyboard.press('a');
    await hg.page.keyboard.press('Control+z');
    await expect.poll(() => asked).toBe(1);
    await sleep(3000);
    expect(await onTimeline(hg), 'the second is taken back, the first stays').toEqual([a]);
    // pressed quickly: everything back, everything again
    await hg.page.keyboard.press('Control+y');
    await hg.page.keyboard.press('Control+z');
    await hg.page.keyboard.press('Control+z');
    await expect.poll(async () => (await onTimeline(hg)).length).toBe(0);
    await hg.page.keyboard.press('Control+y');
    await hg.page.keyboard.press('Control+y');
    await expect.poll(() => onTimeline(hg)).toEqual([a, b].sort((x, y) => x - y));
  });

  test('"Undo" in a message goes when it would take back something else', async ({ hg }) => {
    const pane = await hg.view('investigation');
    const rows = pane.locator('.al .it[data-id]');
    await rows.nth(0).click({ button: 'right' });
    await menuPick(hg.page, ['Verdict', /Suspicious/]);
    const undo = hg.page.locator('.toast').getByRole('button', { name: 'Undo' });
    await expect(undo).toBeVisible();
    await rows.nth(1).hover();
    await hg.page.keyboard.press('a');
    await expect(rows.nth(1).locator('.addb.on')).toBeVisible();
    // at once: it would go by itself after 7 seconds
    await expect(undo, 'it would take the second alert off the timeline').toHaveCount(0, { timeout: 1500 });
    await hg.page.keyboard.press('Control+z');
    await expect(rows.nth(1).locator('.addb.on')).toHaveCount(0);
    await expect(hg.page.getByTestId('tiny-note'), 'that was undone already').toHaveCount(0, { timeout: 500 });
    expect((await hg.api('inv.list')).marks.map((m: any) => m.verdict)).toEqual(['suspicious']);
  });

  test('another case is opened from a second window: a change on its way stays out of it, and no row of the first one is left', async ({ hg }) => {
    const other = path.join(CASES, 'other.case');
    fs.rmSync(other, { recursive: true, force: true });
    fs.cpSync(path.join(CASES, 'demo.case'), other, { recursive: true });
    const pane = await hg.view('investigation');
    const rows = pane.locator('.al .it[data-id]');
    await rows.first().waitFor();
    // a mark that is still on its way, and lists of the other case that take a while (a cold hard disk)
    let let_go!: () => void;
    const held = new Promise<void>((r) => (let_go = r));
    await hg.page.route('**/api/inv.mark', async (route) => { await held; await route.continue(); });
    await rows.first().hover();
    await hg.page.keyboard.press('a');
    await hg.page.route('**/api/discover.search', async (route) => { await sleep(3000); await route.continue(); });
    await hg.s.call('case.open', { dir: other });
    await hg.page.locator('header .casechip[title$="other.case"]').waitFor();
    await expect(rows, 'an alert of the case before must not be there to be marked').toHaveCount(0, { timeout: 1500 });
    let_go();
    await expect(hg.page.locator('.toast')).toContainText('demo.case is no longer the open case');
    expect(await onTimeline(hg), 'the other case').toEqual([]);
    await expect(hg.api('ingest.start', { inputs: ['C:\\Evidence'], _case: path.join(CASES, 'demo.case') }), 'nor does evidence get into it').rejects.toThrow(/no longer the open case/);
    await expect(rows.first()).toBeVisible();
    await hg.s.call('case.open', { dir: path.join(CASES, 'demo.case') });
    await hg.page.locator('header .casechip[title$="demo.case"]').waitFor();
    expect(await onTimeline(hg)).toEqual([]);
  });

  test('a note on a connection that is no longer there keeps its place in the list, with words instead of a number', async ({ hg }) => {
    await hg.api('annotations.set', { target_kind: 'link', target_id: 'gone-7', tag: 'suspicious', note: 'seen before the second analysis' });
    const pane = await hg.view('annotations');
    const row = pane.getByTestId('annotation-row').filter({ hasText: 'seen before the second analysis' });
    await expect(row).toContainText('a connection that the last analysis no longer found');
    await row.click();
    await sleep(500);
    await expect(hg.page.locator('.drawer')).toHaveCount(0);
    const r = await hg.api('export', { format: 'html', from_ts: null, to_ts: null, min_level: 3, include_events: false, title: 'Names' });
    expect(fs.readFileSync(r.path, 'utf8')).toContain('link: a connection that the last analysis no longer found');
    await hg.api('annotations.set', { target_kind: 'link', target_id: 'gone-7', tag: '', note: '' });
  });
});

test.describe('Hayabusa did not finish', () => {
  test('a case from an older version without detections says so, and leads to analysing its evidence again', async ({ hg }) => {
    const dir = path.join(CASES, 'nothing.case');
    fs.rmSync(dir, { recursive: true, force: true });
    fs.cpSync(path.join(CASES, 'demo.case'), dir, { recursive: true });
    const { DatabaseSync } = require('node:sqlite');
    const db = new DatabaseSync(path.join(dir, 'case.sqlite'));
    // as an analysis of 2.1 that ended at its rules left it: the files are recorded, nothing was read, Hayabusa never ran
    db.exec("DELETE FROM alerts; DELETE FROM alert_fields; DELETE FROM hayabusa_runs; UPDATE files SET state = NULL, host = NULL, records = 0; DELETE FROM meta WHERE key IN ('detections_pending', 'last_analysis', 'finish_pending')");
    db.close();
    await hg.s.call('case.open', { dir });
    await hg.page.locator('header .casechip[title$="nothing.case"]').waitFor();
    const notice = hg.page.getByTestId('events-notice').first();
    await expect(notice).toContainText('This case has no detections');
    await expect(notice).toContainText('does not mean that the logs are clean');
    await expect(notice.getByTestId('read-events'), 'reading the events would only hide it').toHaveCount(0);
    await hg.view('alerts');
    await hg.shot('no-detections');
    await notice.getByTestId('analyse-again').click();
    const page = hg.page.locator('.pane.active[data-view="case"]');
    await expect(page).toContainText('C:\\Evidence');
    await expect(hg.page.locator('.modal')).toBeVisible(); // the rules, as before every analysis
  });

  test('Hayabusa stopped in the middle (as an antivirus does it): the case says that detections are missing until it has run through', async ({ hg }) => {
    test.setTimeout(400_000);
    const src = path.join(ROOT, 'testdata', 'evtx', 'fakelab');
    test.skip(!fs.existsSync(src), 'needs the synthetic lab logs');
    const dir = path.join(CASES, 'stopped.case');
    fs.rmSync(dir, { recursive: true, force: true });
    await hg.s.call('case.create', { dir, name: 'Stopped' });
    await hg.page.locator('header .casechip[title$="stopped.case"]').waitFor();
    await hg.s.call('ingest.start', { inputs: [src] });
    // end the Hayabusa of this instance (its folder is in this run's home) as soon as it runs
    const ended = execFileSync('powershell', ['-NoProfile', '-Command', `$t = Get-Date; while (((Get-Date) - $t).TotalSeconds -lt 180) { $p = Get-Process hayabusa* -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '${path.join(HOME, 'data')}\\*' }; if ($p) { Start-Sleep -Milliseconds 400; $p | Stop-Process -Force; 'ended'; break }; Start-Sleep -Milliseconds 100 }`], { encoding: 'utf8', timeout: 200_000 });
    expect(ended).toContain('ended');
    const over = async () => { const p = (await hg.api('status')).progress; return p.running ? 'running' : p.phase; };
    await expect.poll(over, { timeout: 120_000, intervals: [500] }).toBe('done');
    const notice = hg.page.getByTestId('events-notice').first();
    await expect(notice).toContainText('This case has no detections');
    await expect(notice).toContainText('Hayabusa stopped before it had finished');
    await hg.shot('hayabusa-was-stopped');
    await hg.s.call('ingest.start', { inputs: [src] });
    await expect.poll(over, { timeout: 200_000, intervals: [1000] }).toBe('done');
    expect((await hg.api('case.overview')).counts.alerts).toBe(97);
    await expect(hg.page.getByTestId('events-notice')).toHaveCount(0);
  });
});
