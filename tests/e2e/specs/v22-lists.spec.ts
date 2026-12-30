// Going through many detections (asked for on 2026-12-28), each the way a user meets it:
//  * detection timelines: with the details of an event open, the down and up arrows go to the next and the previous one, also when it
//    was opened on the chart; only after a click in the details they scroll the details;
//  * Search: nothing stays selected once something was put on the timeline;
//  * "Select all" is all: every result, not the rows on the screen and not the first 5,000.
// Runs on made-up data (demo case, made-up logons).
import * as fs from 'fs';
import * as path from 'path';
import type { Locator, Page } from '@playwright/test';
import { test, expect, Hg } from '../lib/fixtures';
import { DATA, importEdgeCase, sleep } from '../lib/env';
import { menuPick, expectNote, WITH_PHASE } from '../lib/ui';

test.use({ caseName: 'demo.case' });

type Row = { id: number; rec: number };
/** the detections of a list in the order it shows them */
async function order(hg: Hg, filters: any[]): Promise<Row[]> {
  const r = await hg.api('discover.search', { query: '', lang: 'kql', filters, sort_field: '', sort_dir: 'asc', offset: 0, limit: 2000 });
  return r.rows.map((x: any) => ({ id: x.id, rec: x.RecordID }));
}
const oneOf = (field: string, values: string[]) => ({ field, op: 'is_one_of', value: '', values, negate: false });
const BUILTIN = [oneOf('Source', ['hayabusa', 'soc-tool'])];
const list = (pane: Locator) => pane.getByTestId('range-list');
/** the record number of the detection the details show (every detection of the demo case has its own) */
const open = (pane: Locator) => pane.locator('.drawer').evaluate((e) => Number(/record (\d+)/.exec(e.querySelector('[data-testid="alert-meta"]')?.textContent ?? '')?.[1] ?? 0));
const marked = (pane: Locator) => list(pane).locator('.it').evaluateAll((e) => { const of = (c: string) => e.filter((x) => x.classList.contains(c)).map((x) => Number((x as HTMLElement).dataset.id)); return { cur: of('cur'), sel: of('sel') }; });
/** the details, the marked and the selected row are all this one, and it is in sight */
async function isAt(pane: Locator, want: Row, what: string) {
  await expect.poll(() => open(pane), { message: what }).toBe(want.rec);
  await expect.poll(() => marked(pane), { message: what }).toEqual({ cur: [want.id], sel: [want.id] });
  const [l, r] = [(await list(pane).boundingBox())!, (await list(pane).locator(`[data-id="${want.id}"]`).boundingBox())!];
  expect(r.y, `${what}: in sight`).toBeGreaterThanOrEqual(l.y - 1);
  expect(r.y + r.height, `${what}: in sight`).toBeLessThanOrEqual(l.y + l.height + 1);
}
const onTimeline = async (hg: Hg): Promise<number[]> => (await hg.api('inv.list')).marks.filter((m: any) => m.on_timeline > 0).map((m: any) => m.alert_id).sort((a: number, b: number) => a - b);
const chart = (hg: Hg) => hg.page.evaluate(() => (window as any).__socTimeline);
/** markers of the chart that stand alone, as places in the window */
async function lone(hg: Hg): Promise<{ x: number; y: number; id: number }[]> {
  const c = (await hg.pane().locator('canvas').boundingBox())!;
  const h = (await chart(hg)).hits.filter((x: any) => x.kind === 'alert');
  return h.filter((a: any) => h.every((b: any) => a === b || Math.hypot(a.x - b.x, a.y - b.y) > 14)).map((a: any) => ({ x: c.x + a.x, y: c.y + a.y, id: a.id }));
}
async function timeline(hg: Hg) {
  const pane = await hg.view('timeline');
  await expect(pane.getByTestId('range-count')).toHaveText('337 detections');
  await list(pane).locator('.it[data-id]').nth(3).waitFor();
  return pane;
}
const press = async (page: Page, key: string, n: number) => { for (let i = 0; i < n; i++) await page.keyboard.press(key); };

test.describe('Detection timeline: the arrow keys go through the events', () => {
  test('down and up from a row: details, mark and selection move on, far down the list, with the key held, and to both ends', async ({ hg }) => {
    const pane = await timeline(hg);
    const want = await order(hg, BUILTIN);
    expect(want).toHaveLength(337);
    await list(pane).locator('.it[data-id]').nth(2).click();
    await isAt(pane, want[2], 'the row that was clicked');
    await press(hg.page, 'ArrowDown', 1);
    await isAt(pane, want[3], 'one down');
    await hg.shot('one-down');
    await press(hg.page, 'ArrowDown', 2);
    await press(hg.page, 'ArrowUp', 1);
    await isAt(pane, want[4], 'two down, one up');
    // far past the row that was clicked: it is no longer on the page
    await press(hg.page, 'ArrowDown', 70);
    await isAt(pane, want[74], '70 further down');
    // held down, into rows that were never loaded (they come in blocks of 200)
    for (let i = 0; i < 170; i++) await hg.page.keyboard.down('ArrowDown');
    await hg.page.keyboard.up('ArrowDown');
    await isAt(pane, want[244], 'the key held for 170 rows');
    await press(hg.page, 'ArrowDown', 100);
    await isAt(pane, want[336], 'the last one');
    await press(hg.page, 'ArrowUp', 1);
    await isAt(pane, want[335], 'up from the last one');
    for (let i = 0; i < 345; i++) await hg.page.keyboard.down('ArrowUp');
    await hg.page.keyboard.up('ArrowUp');
    await isAt(pane, want[0], 'the first one');
    // a click while the key is still held down wins over the row the key was on its way to
    for (let i = 0; i < 5; i++) await hg.page.keyboard.down('ArrowDown');
    await list(pane).locator(`[data-id="${want[1].id}"]`).click();
    await hg.page.keyboard.up('ArrowDown');
    await sleep(300);
    await isAt(pane, want[1], 'the row that was clicked meanwhile');
  });

  test('opened on the chart: down goes to the event below it in the list, wherever that is', async ({ hg }) => {
    const pane = await timeline(hg);
    const want = await order(hg, BUILTIN);
    const at = (id: number) => want.findIndex((w) => w.id === id);
    const far = (await lone(hg)).find((m) => at(m.id) > 230 && at(m.id) < 330)!;
    // far first: the list has not read that part yet; two quick steps while it looks for the place
    await hg.page.mouse.click(far.x, far.y);
    await expect.poll(() => open(pane)).toBe(want[at(far.id)].rec);
    await press(hg.page, 'ArrowDown', 2);
    await isAt(pane, want[at(far.id) + 2], 'two below a marker far down');
    await sleep(600); // the chart is narrower beside the details: its markers have moved
    const near = (await lone(hg)).find((m) => at(m.id) > 20 && at(m.id) < 190)!;
    await hg.page.mouse.click(near.x, near.y);
    await expect.poll(() => open(pane)).toBe(want[at(near.id)].rec);
    await press(hg.page, 'ArrowUp', 1);
    await isAt(pane, want[at(near.id) - 1], 'one above another marker');
    // the chart shows which one it is
    await hg.shot('from-the-chart');
    // sorted another way, the list decides what is below
    await pane.getByTestId('range-list').locator('..').getByRole('button', { name: 'Level', exact: true }).click();
    const top = (await hg.api('discover.search', { query: '', lang: 'kql', filters: BUILTIN, sort_field: 'Level', sort_dir: 'desc', offset: 0, limit: 5 })).rows;
    await expect.poll(async () => Number(await list(pane).locator('.it[data-id]').first().getAttribute('data-id'))).toBe(top[0].id);
    await list(pane).locator('.it[data-id]').first().click();
    await press(hg.page, 'ArrowDown', 1);
    await isAt(pane, { id: top[1].id, rec: top[1].RecordID }, 'by severity');
  });

  test('after a click in the details the arrows scroll them; after a click anywhere else they move on again', async ({ hg }) => {
    await hg.page.setViewportSize({ width: 1500, height: 620 });
    const pane = await timeline(hg);
    const want = await order(hg, BUILTIN);
    const body = pane.locator('.drawer .body');
    const top = () => body.evaluate((e) => Math.round(e.scrollTop));
    await list(pane).locator('.it[data-id]').nth(1).click();
    await isAt(pane, want[1], 'clicked');
    // on plain text in the details
    await body.locator('.mut.small').first().click();
    await press(hg.page, 'ArrowDown', 4);
    await expect.poll(top, { message: 'the details scroll' }).toBeGreaterThan(20);
    await isAt(pane, want[1], 'the event stays');
    // on their heading, too
    await pane.locator('.drawer .head h2').click();
    await press(hg.page, 'ArrowDown', 2);
    await sleep(300);
    await isAt(pane, want[1], 'the event stays after a click on the heading');
    // a button in the details keeps the keys there
    await body.getByRole('button', { name: /Suspicious/ }).click();
    await press(hg.page, 'ArrowDown', 1);
    await sleep(300);
    await isAt(pane, want[1], 'the event stays after a verdict');
    // an empty place of the page: the next event, from its beginning
    await pane.getByTestId('tl-status').click();
    await press(hg.page, 'ArrowDown', 1);
    await isAt(pane, want[2], 'after a click beside the details');
    expect(await top(), 'the next event begins at the top').toBe(0);
    // closed with the button in the details: the keys belong to the page again
    await list(pane).locator('.it[data-id]').nth(3).click();
    await pane.getByRole('button', { name: 'Close details' }).click();
    await hg.page.keyboard.press('Control+a');
    await expect(pane.getByTestId('range-selected')).toContainText('337 selected');
  });

  test('a text field, a choice list, a menu and a dialog keep their arrows; without details only the mark moves', async ({ hg }) => {
    const pane = await timeline(hg);
    const want = await order(hg, BUILTIN);
    await list(pane).locator('.it[data-id]').nth(1).click();
    await isAt(pane, want[1], 'clicked');
    const stays = async (what: string) => { await press(hg.page, 'ArrowDown', 2); await sleep(350); expect(await open(pane), what).toBe(want[1].rec); };
    await pane.getByLabel('Range start').click();
    await stays('in a text field');
    await list(pane).locator('.it[data-id]').nth(1).click({ button: 'right' });
    await expect(hg.page.getByTestId('context-menu')).toBeVisible();
    await stays('in a menu');
    await hg.page.keyboard.press('Escape');
    await hg.page.getByRole('button', { name: 'Settings', exact: true }).click();
    await stays('behind a dialog');
    await hg.page.keyboard.press('Escape');
    await pane.getByLabel('Rows').focus();
    await press(hg.page, 'ArrowDown', 1);
    await expect(pane.getByLabel('Rows'), 'a choice list still chooses').toHaveValue('user');
    await pane.getByLabel('Rows').selectOption('host');
    // the bar between chart and list was moved with the mouse: that does not take the keys away
    const bar = (await pane.getByRole('separator', { name: 'Resize the list' }).boundingBox())!;
    await hg.page.mouse.move(bar.x + 200, bar.y + 4);
    await hg.page.mouse.down();
    await hg.page.mouse.move(bar.x + 200, bar.y - 40, { steps: 4 });
    await hg.page.mouse.up();
    await press(hg.page, 'ArrowDown', 1);
    await isAt(pane, want[2], 'after moving the bar');
    // details closed: the mark goes on, nothing opens by itself; Enter opens
    await hg.page.keyboard.press('Escape');
    await expect(pane.locator('.drawer')).toHaveCount(0);
    await list(pane).focus();
    await press(hg.page, 'ArrowDown', 2);
    await expect.poll(() => marked(pane)).toEqual({ cur: [want[4].id], sel: [want[4].id] });
    await expect(pane.locator('.drawer')).toHaveCount(0);
    await hg.page.keyboard.press('Enter');
    await isAt(pane, want[4], 'opened with Enter');
  });

  test('A and Shift+A after the arrow keys mean the event that is open, not the one under the resting mouse', async ({ hg }) => {
    const pane = await timeline(hg);
    const want = await order(hg, BUILTIN);
    await list(pane).locator('.it[data-id]').nth(1).click(); // the mouse stays here
    await press(hg.page, 'ArrowDown', 3);
    await isAt(pane, want[4], 'three down');
    await hg.page.keyboard.press('a');
    await expectNote(hg.page, 'Alert added to the timeline');
    await press(hg.page, 'ArrowDown', 1);
    await hg.page.keyboard.press('Shift+A');
    await menuPick(hg.page, ['Discovery']);
    await expect.poll(() => onTimeline(hg)).toEqual([want[4].id, want[5].id].sort((a, b) => a - b));
    // the mouse moves: it is meant again
    await list(pane).locator(`[data-id="${want[2].id}"]`).hover();
    await hg.page.keyboard.press('a');
    await expect.poll(() => onTimeline(hg)).toEqual([want[2].id, want[4].id, want[5].id].sort((a, b) => a - b));
    // the same in the alert list of the Hayabusa Timeline, and there the keys go on after the clicked row has scrolled away
    await hg.api('inv.reset', { clear_marks: true });
    const inv = await hg.view('investigation');
    const rows = inv.locator('.al .it[data-id]');
    const every = await order(hg, []);
    await rows.nth(1).click();
    await press(hg.page, 'ArrowDown', 60);
    await expect.poll(async () => (await hg.caseUi()).selection).toEqual([every[61].id]);
    await hg.page.keyboard.press('a');
    await expect.poll(() => onTimeline(hg)).toEqual([every[61].id]);
  });

  test('an event opened on the chart is the selected one: A adds it, also with the mouse over its details', async ({ hg }) => {
    const pane = await timeline(hg);
    await list(pane).locator('.it[data-id]').nth(2).click(); // another one was looked at before
    await expect(pane.locator('.drawer').getByTestId('key-data')).toBeVisible();
    await sleep(600); // the chart is narrower beside the details
    const m = (await lone(hg))[5];
    await hg.page.mouse.click(m.x, m.y);
    await expect(pane.getByTestId('range-selected')).toContainText('1 selected');
    await expect.poll(async () => (await hg.caseUi()).selection).toEqual([m.id]);
    const d = (await pane.locator('.drawer .body').boundingBox())!;
    await hg.page.mouse.move(d.x + 200, d.y + 200, { steps: 5 });
    await hg.page.keyboard.press('a');
    await expect.poll(() => onTimeline(hg)).toEqual([m.id]);
  });

  test('the same on the Custom Sigma timeline and on the page of a device', async ({ hg }) => {
    let pane = await hg.view('custom');
    await expect(pane.getByTestId('range-count')).toHaveText('6 detections');
    let want = await order(hg, [oneOf('Source', ['pack', 'custom', 'ioc'])]);
    await list(pane).locator('.it[data-id]').first().click();
    await press(hg.page, 'ArrowDown', 2);
    await isAt(pane, want[2], 'custom Sigma timeline');
    pane = await hg.view('devices');
    await pane.getByText('WS-017', { exact: true }).first().click();
    await pane.getByRole('tab', { name: 'Detection timeline' }).click();
    want = await order(hg, [...BUILTIN, { field: 'Host', op: 'is', value: 'WS-017', negate: false }]);
    await expect(pane.getByTestId('range-count')).toHaveText(`${want.length} detections`);
    await list(pane).locator('.it[data-id]').nth(1).click();
    await press(hg.page, 'ArrowDown', 1);
    await isAt(pane, want[2], "a device's page");
    await hg.page.keyboard.press('a');
    await expect.poll(() => onTimeline(hg)).toEqual([want[2].id]);
  });

  test('from one event to the next the details do not flash; a slow answer says so instead of showing the event before', async ({ hg }) => {
    const pane = await timeline(hg);
    const want = await order(hg, BUILTIN);
    await list(pane).locator('.it[data-id]').nth(1).click();
    await isAt(pane, want[1], 'clicked');
    await hg.page.evaluate(() => {
      const w = window as any;
      w.__seen = [];
      const f = () => { const b = document.querySelector('.pane.active .drawer .body') as HTMLElement | null; w.__seen.push(b ? b.innerText.trim().slice(0, 40) : 'closed'); w.__raf = requestAnimationFrame(f); };
      f();
    });
    for (let i = 0; i < 12; i++) { await hg.page.keyboard.press('ArrowDown'); await sleep(120); }
    const seen: string[] = await hg.page.evaluate(() => { cancelAnimationFrame((window as any).__raf); return (window as any).__seen; });
    expect(seen.length).toBeGreaterThan(30);
    expect(seen.filter((s) => !s || s === 'closed' || s.startsWith('Loading'))).toEqual([]);
    await isAt(pane, want[13], 'twelve down');
    // an answer that takes long
    await hg.page.route('**/api/alert.get', async (r) => { const a = await r.fetch(); await sleep(1500); await r.fulfill({ response: a }).catch(() => {}); });
    await hg.page.keyboard.press('ArrowDown');
    await sleep(500);
    await expect(pane.locator('.drawer .body')).toHaveText('Loading…');
    await isAt(pane, want[14], 'after the slow answer');
  });

  test('in half a window: the details lie over the page, the arrows still move on', async ({ hg }) => {
    await hg.page.setViewportSize({ width: 950, height: 900 });
    const pane = await timeline(hg);
    const want = await order(hg, BUILTIN);
    await list(pane).locator('.it[data-id]').nth(1).click({ position: { x: 60, y: 12 } });
    await press(hg.page, 'ArrowDown', 5);
    await isAt(pane, want[6], 'five down');
    await hg.shot('half-a-window');
  });
});

test.describe('Search: nothing stays selected once it is on the timeline', () => {
  const row = (pane: Locator, i: number) => pane.locator(`.rt .row[data-row="${i}"]`);
  const chip = (pane: Locator) => pane.locator('.selchip');
  async function nothingSelected(hg: Hg, what: string) {
    const pane = hg.pane();
    await expect(chip(pane), what).toHaveCount(0);
    await expect(pane.locator('.rt .row.sel'), what).toHaveCount(0);
    await expect(pane.locator('.rt .row .ck input:checked'), what).toHaveCount(0);
    expect((await hg.caseUi()).selection ?? [], what).toEqual([]);
  }

  test('with the button, the menu, a phase, A, the +, the details and "Mark all results"', async ({ hg }) => {
    const pane = await hg.view('search');
    await row(pane, 9).waitFor();
    // the way of the report: one check box, "Mark selected…", "Add to timeline"
    await row(pane, 2).locator('.ck input').click();
    await expect(chip(pane)).toHaveText('1 selected');
    await pane.getByRole('button', { name: 'Mark selected…' }).click();
    await menuPick(hg.page, ['Add to timeline']);
    await expectNote(hg.page, 'Alert added to the timeline');
    await nothingSelected(hg, 'one, with the button');
    await hg.shot('nothing-selected-after-adding');
    // several, right click, with a phase
    for (const i of [3, 4, 5]) await row(pane, i).locator('.ck input').click();
    await expect(chip(pane)).toHaveText('3 selected');
    await row(pane, 4).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, [WITH_PHASE, 'Discovery']);
    await expectNote(hg.page, '3 alerts added to the timeline · Discovery');
    await nothingSelected(hg, 'three, with a phase');
    // A on the selected ones
    for (const i of [6, 7]) await row(pane, i).locator('.ck input').click();
    await hg.page.keyboard.press('a');
    await expectNote(hg.page, '2 alerts added to the timeline');
    await nothingSelected(hg, 'two, with A');
    // the + of a row that is not one of the selected ones: everything is let go of, as asked
    await row(pane, 1).locator('.ck input').click();
    await row(pane, 8).hover();
    await row(pane, 8).getByRole('button', { name: 'Add to the timeline' }).click();
    await expectNote(hg.page, 'Alert added to the timeline');
    await nothingSelected(hg, 'the + of another row');
    // in the details
    await row(pane, 1).locator('.ck input').click();
    await row(pane, 1).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Open details']);
    await pane.locator('.drawer').getByRole('button', { name: 'Add to timeline' }).click();
    await expectNote(hg.page, 'Alert added to the timeline');
    await nothingSelected(hg, 'in the details');
    await pane.getByRole('button', { name: 'Close details' }).click();
    expect(await onTimeline(hg)).toHaveLength(8);
    // all results of the search
    await row(pane, 1).locator('.ck input').click();
    await pane.getByRole('button', { name: 'Mark all results…' }).click();
    await menuPick(hg.page, ['Add all to timeline']);
    await expectNote(hg.page, '343 alerts added to the timeline');
    await nothingSelected(hg, 'all results');
  });

  test('an event that was only clicked on a timeline is no selection on Search; several selected ones are, and a box ticked on Search stays', async ({ hg }) => {
    let pane = await timeline(hg);
    await list(pane).locator('.it[data-id]').nth(5).click();
    await expect(pane.getByTestId('range-selected')).toContainText('1 selected');
    pane = await hg.view('search');
    await row(pane, 3).waitFor();
    await nothingSelected(hg, 'one event clicked on the Detection timeline');
    // back where its details are open it is the selected one again, and A means it
    pane = await hg.view('timeline');
    await expect(pane.getByTestId('range-selected')).toContainText('1 selected');
    const open5 = (await order(hg, BUILTIN))[5];
    await pane.locator('.drawer .body').hover();
    await hg.page.keyboard.press('a');
    await expect.poll(() => onTimeline(hg)).toEqual([open5.id]);
    pane = await hg.view('search');
    await nothingSelected(hg, 'and on Search again');
    // a real selection made on another page
    pane = await hg.view('investigation');
    await pane.locator('.al .it[data-id]').nth(1).click();
    await pane.locator('.al .it[data-id]').nth(3).click({ modifiers: ['Shift'] });
    await expect(pane.getByTestId('list-selbar')).toContainText('3 selected');
    pane = await hg.view('search');
    await expect(chip(pane)).toHaveText('3 selected');
    await hg.page.keyboard.press('Escape');
    // one box ticked here, a look at another page, and back; and after a reload
    await row(pane, 2).locator('.ck input').click();
    await hg.view('timeline');
    pane = await hg.view('search');
    await expect(chip(pane)).toHaveText('1 selected');
    await expect(row(pane, 2).locator('.ck input')).toBeChecked();
    await hg.caseUi();
    await hg.page.reload();
    await expect(chip(pane)).toHaveText('1 selected');
  });

  test('a verdict keeps the selection; so does an adding that failed, and what is selected while it is on its way', async ({ hg }) => {
    const pane = await hg.view('search');
    await row(pane, 9).waitFor();
    for (const i of [2, 3]) await row(pane, i).locator('.ck input').click();
    await row(pane, 2).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Verdict', /Benign/]);
    await expect(hg.page.locator('.toast.ok')).toContainText('Benign');
    await expect(chip(pane)).toHaveText('2 selected');
    // refused by the server
    await hg.page.route('**/api/inv.mark', (r) => r.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"made to fail"}' }));
    await row(pane, 2).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Add to timeline']);
    await expect(hg.page.locator('.toast.error')).toContainText('made to fail');
    await expect(chip(pane)).toHaveText('2 selected');
    await hg.page.unroute('**/api/inv.mark');
    // slow (an analysis is writing): a row selected meanwhile stays selected
    await hg.page.route('**/api/inv.mark', async (r) => { const a = await r.fetch(); await sleep(1500); await r.fulfill({ response: a }); });
    await row(pane, 2).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Add to timeline']);
    await row(pane, 7).locator('.ck input').click();
    await expect(chip(pane)).toHaveText('3 selected');
    await expect(chip(pane), 'the two that were added are let go of').toHaveText('1 selected', { timeout: 8000 });
    await expect(row(pane, 7).locator('.ck input')).toBeChecked();
    // in the list of the Hayabusa Timeline the selection stays: a phase is often the next step
    await hg.page.unroute('**/api/inv.mark');
    const inv = await hg.view('investigation');
    await inv.locator('.al .it[data-id]').nth(1).click();
    await inv.locator('.al .it[data-id]').nth(3).click({ modifiers: ['Shift'] });
    await inv.getByTestId('list-selbar').getByRole('button', { name: 'Add to timeline' }).click();
    await expectNote(hg.page, '3 alerts');
    await expect(inv.getByTestId('list-selbar')).toContainText('3 selected');
  });
});

test.describe('Select all is all', () => {
  /** 12,000 harmless logons: more than the old limits of the lists (5,000) and of the undo (10,000) */
  const N = 12_000;
  function manyCase(): string {
    const file = path.join(DATA, 'many.jsonl');
    if (!fs.existsSync(file)) {
      const lines: string[] = [];
      for (let i = 0; i < N; i++) {
        const d = { TargetUserName: `user${i % 50}`, LogonType: 3 };
        lines.push(JSON.stringify({ Timestamp: new Date(Date.UTC(2026, 10, 2) + i * 20_000).toISOString().replace('Z', '000Z'), RuleTitle: 'Made-up logon', Level: 'low', Computer: `HOST-${i % 5}.nordwind.example`, Channel: 'Security', EventID: 4624, RecordID: i + 1, EvtxFile: 'C:\\Evidence\\Security.evtx', RuleID: 'a1b2c3d4-0000-4000-8000-000000000077', RuleFile: 'made-up.yml', MitreTactics: [], MitreTags: [], OtherTags: [], Details: d, AllFieldInfo: d }));
      }
      fs.writeFileSync(file, lines.join('\n') + '\n');
    }
    return importEdgeCase('many', file);
  }

  test('Search: the box in the header, the button and Ctrl+A take every result; once more lets go of them', async ({ hg }) => {
    const pane = await hg.view('search');
    await pane.locator('.rt .row[data-row="9"]').waitFor();
    const box = pane.getByRole('checkbox', { name: 'Select all results' }), chip = pane.locator('.selchip'), all = pane.getByTestId('search-all');
    const state = () => box.evaluate((e: HTMLInputElement) => (e.checked ? 'all' : e.indeterminate ? 'some' : 'none'));
    const shown = await pane.locator('.rt .row').count();
    expect(shown, 'only a part of the results is on the page').toBeLessThan(100);
    await box.click();
    await expect(chip).toHaveText('343 selected');
    await expect.poll(state).toBe('all');
    await expect(all).toHaveCount(0);
    await hg.shot('all-343');
    // really all of them, not only the number
    expect([...(await hg.caseUi()).selection].sort((a, b) => a - b)).toEqual([...(await hg.api('discover.ids', { query: '', lang: 'kql', filters: [] })).ids].sort((a: number, b: number) => a - b));
    // one taken away: a part, and the button offers the rest again
    await pane.locator('.rt .row[data-row="4"] .ck input').click();
    await expect(chip).toHaveText('342 selected');
    await expect.poll(state).toBe('some');
    await all.click();
    await expect(chip).toHaveText('343 selected');
    await expect.poll(state).toBe('all');
    await box.click();
    await expect(chip).toHaveCount(0);
    await expect.poll(state).toBe('none');
    // Ctrl+A: after a click on a row, and after a click beside the table; it no longer marks the text of the page
    await pane.locator('.rt .row[data-row="3"] .c.ts').click();
    await hg.page.keyboard.press('Control+a');
    await expect(chip).toHaveText('343 selected');
    expect(await hg.page.evaluate(() => getSelection()!.toString().length)).toBeLessThan(5);
    await hg.page.keyboard.press('Escape');
    await expect(chip).toHaveCount(0);
    await pane.getByTestId('hit-count').click();
    await hg.page.keyboard.press('Control+a');
    await expect(chip).toHaveText('343 selected');
    await hg.page.keyboard.press('Escape');
    await expect(chip).toHaveCount(0);
    // the same key with an Arabic keyboard layout
    await hg.page.evaluate(() => document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'ش', code: 'KeyA', ctrlKey: true, bubbles: true, cancelable: true })));
    await expect(chip).toHaveText('343 selected');
    await hg.page.keyboard.press('Escape');
    // in the query box it is the text, as always
    const q = pane.getByTestId('query-input');
    await q.click();
    await q.fill('Level >= medium');
    await hg.page.keyboard.press('Control+a');
    await expect(chip).toHaveCount(0);
    expect(await q.evaluate((e: HTMLTextAreaElement) => e.selectionEnd - e.selectionStart)).toBe('Level >= medium'.length);
    await hg.page.keyboard.press('Escape');
    // another search: all of that one
    await hg.page.keyboard.press('Enter');
    await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('40');
    await box.click();
    await expect(chip).toHaveText('40 selected');
    await expect.poll(state).toBe('all');
    // every one of a short result checked by hand is all, too
    await box.click();
    await q.click();
    await q.fill('Level:crit');
    await hg.page.keyboard.press('Escape');
    await hg.page.keyboard.press('Enter');
    await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('3');
    for (const i of [0, 1, 2]) await pane.locator(`.rt .row[data-row="${i}"] .ck input`).click();
    await expect.poll(state).toBe('all');
  });

  test('surrounding events: the box takes the rows of that list, and only those', async ({ hg }) => {
    const pane = await hg.view('search');
    await pane.locator('.rt .row[data-row="18"] .c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Surrounding events']);
    await expect(pane.getByRole('heading', { name: 'Surrounding events' })).toBeVisible();
    await expect(pane.locator('.rt .row')).toHaveCount(21);
    const box = pane.getByRole('checkbox', { name: 'Select all results' });
    await box.click();
    await expect.poll(async () => ((await hg.caseUi()).selection ?? []).length).toBe(21);
    await expect(box).toBeChecked();
    await box.click();
    await expect.poll(async () => ((await hg.caseUi()).selection ?? []).length).toBe(0);
  });

  test('12,000 detections: all three lists select all of them, asked before they go onto the timeline, and one Ctrl+Z takes them all off', async ({ hg }) => {
    await hg.openCase(manyCase());
    const selected = async () => ((await hg.caseUi()).selection ?? []).length;
    let pane = await hg.view('investigation');
    await expect(pane.getByTestId('list-count')).toHaveText('12,000 in range');
    await pane.getByTestId('list-all').click();
    await expect(pane.getByTestId('list-selbar')).toContainText('12,000 selected');
    await expect.poll(selected).toBe(N);
    await hg.page.keyboard.press('Escape');
    pane = await hg.view('timeline');
    await expect(pane.getByTestId('range-count')).toHaveText('12,000 detections');
    await pane.getByRole('button', { name: 'Select all', exact: true }).click();
    await expect(pane.getByTestId('range-selected')).toContainText('12,000 selected');
    await expect.poll(selected).toBe(N);
    await hg.page.keyboard.press('Escape');
    pane = await hg.view('search');
    await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('12,000');
    await pane.getByRole('checkbox', { name: 'Select all results' }).click();
    await expect(pane.locator('.selchip')).toHaveText('12,000 selected');
    // after a reload they are selected still, and only the Search page is loaded (the graphic of 12,000 entries is not what is tested)
    await hg.caseUi();
    await hg.page.reload();
    await expect(pane.locator('.selchip')).toHaveText('12,000 selected', { timeout: 60_000 });
    await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('12,000');
    // A on 12,000 selected ones may be a slip of the hand
    hg.page.removeAllListeners('dialog');
    let asked = '';
    let answer = false;
    hg.page.on('dialog', (d) => { asked = d.message(); void (answer ? d.accept() : d.dismiss()); });
    await hg.page.keyboard.press('a');
    await expect.poll(() => asked).toContain('Put 12,000 detections on the timeline?');
    await sleep(500);
    expect(await onTimeline(hg), 'No: nothing happens').toHaveLength(0);
    await expect(pane.locator('.selchip')).toHaveText('12,000 selected');
    answer = true;
    await hg.page.keyboard.press('a');
    await expectNote(hg.page, '12,000 alerts added to the timeline');
    await expect(pane.locator('.selchip')).toHaveCount(0);
    expect(await onTimeline(hg)).toHaveLength(N);
    await hg.page.keyboard.press('Control+z');
    await expect(hg.page.locator('.toast.ok')).toContainText('Undone', { timeout: 60_000 });
    expect(await onTimeline(hg), 'one Ctrl+Z takes all of them off again').toHaveLength(0);
    await hg.page.keyboard.press('Control+y');
    await expect(hg.page.locator('.toast.ok')).toContainText('Redone', { timeout: 60_000 });
    expect(await onTimeline(hg)).toHaveLength(N);
    await hg.api('inv.reset', { clear_marks: true });
  });
});
