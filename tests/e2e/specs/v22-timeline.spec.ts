// 2.2, the timelines: hold the mouse and pull to select, right-click to add with or without a phase, A / Shift+A, the small
// note, details on a double click, custom events and what the exports say about them, half a window without flicker, and
// every option of the timeline with the mouse. Runs on the made-up demo case.
import type { Page } from '@playwright/test';
import { test, expect, Hg } from '../lib/fixtures';
import { menuPick, expectNote, tlEntries, entryBox, exportTimeline, WITH_PHASE } from '../lib/ui';
const WITH_PHASE_ITEM = /Add to timeline with a phase|Change phase/;

test.use({ caseName: 'demo.case' });
const rows = (hg: Hg) => hg.pane().locator('.al .it[data-id]');
const count = (hg: Hg, t: string) => expect(hg.pane().getByTestId('tl-count')).toHaveText(t);
const onTimeline = async (hg: Hg) => (await hg.api('inv.list')).marks.filter((m: any) => m.on_timeline > 0);
const mid = async (l: any) => { const b = await l.boundingBox(); return { x: b.x + b.width / 2, y: b.y + b.height / 2 }; };
/** Press, pull in small steps, let go. */
async function pull(page: Page, from: { x: number; y: number }, to: { x: number; y: number }, during?: () => Promise<void>) {
  await page.mouse.move(from.x, from.y);
  await page.mouse.down();
  for (let i = 1; i <= 14; i++) await page.mouse.move(from.x + ((to.x - from.x) * i) / 14, from.y + ((to.y - from.y) * i) / 14);
  await during?.();
  await page.mouse.up();
}
/** The Hayabusa Timeline page with only these severities in the list. */
async function openList(hg: Hg, levels: string[]) {
  const pane = await hg.view('investigation');
  await rows(hg).first().waitFor();
  const lv = pane.getByRole('group', { name: 'Levels' });
  for (const l of levels) await lv.getByRole('button', { name: l, exact: true }).click();
  return pane;
}
const seedStory = async (hg: Hg) => {
  const PH: Record<number, string> = { 10: 'Initial Access', 11: 'Execution', 12: 'Persistence', 15: 'Privilege Escalation', 17: 'Lateral Movement', 18: 'Collection', 19: 'Exfiltration', 20: 'Defense Evasion' };
  const ids: number[] = [];
  for (const [n, phase] of Object.entries(PH)) {
    const r = await hg.api('discover.ids', { query: `RuleID:"a1b2c3d4-0000-4000-8000-${n.padStart(12, '0')}"`, lang: 'kql', filters: [], cap: 1 });
    await hg.api('inv.mark', { ids: r.ids, phase });
    ids.push(r.ids[0]);
  }
  await hg.api('inv.mark', { ids: [ids[1]], note: 'First sign of the attacker on WS-017' });
  await hg.api('inv.manual_set', { ts: Date.UTC(2026, 10, 12, 8, 5) * 1000, title: 'Mail with Invoice_4471.docm delivered', host: 'WS-017', phase: 'Initial Access', note: 'The sender was new', fields: { level: 3, user: 'a.khalil', source: 'Mail gateway' } });
  return ids;
};

test.describe('Selecting and adding', () => {
  test('hold the mouse and pull over alerts: they are selected; right-click adds them without or with a phase', async ({ hg }) => {
    const pane = await openList(hg, ['crit', 'high']);
    await expect(pane.getByTestId('list-count')).toHaveText('9 in range');
    // 1st to 4th: selected while the mouse passes, and still selected after letting go
    await pull(hg.page, await mid(rows(hg).nth(0)), await mid(rows(hg).nth(3)), () => hg.shot('pulling-over-four-alerts').then(() => {}));
    await expect(pane.getByTestId('list-selbar')).toContainText('4 selected');
    expect(await onTimeline(hg), 'selecting adds nothing').toHaveLength(0);
    await rows(hg).nth(2).click({ button: 'right' });
    await expect(hg.page.getByTestId('context-menu').locator('.ttl')).toHaveText('4 selected detections');
    await hg.shot('menu-for-four');
    await menuPick(hg.page, ['Add to timeline']);
    await expectNote(hg.page, '4 alerts added to the timeline');
    await count(hg, '4 detections');
    expect((await onTimeline(hg)).every((m: any) => m.phase === null), 'without a phase').toBe(true);
    // upwards, and with a phase; the pull starts on a row that is not selected
    await pull(hg.page, await mid(rows(hg).nth(7)), await mid(rows(hg).nth(5)));
    await expect(pane.getByTestId('list-selbar')).toContainText('3 selected');
    await rows(hg).nth(6).click({ button: 'right' });
    await menuPick(hg.page, [WITH_PHASE, 'Exfiltration']);
    await expectNote(hg.page, '3 alerts added to the timeline · Exfiltration');
    await count(hg, '7 detections');
    // Ctrl + pull adds to the selection; Escape during a pull puts the old selection back
    await hg.page.keyboard.press('Escape');
    await rows(hg).nth(0).click();
    await hg.page.keyboard.down('Control');
    await pull(hg.page, await mid(rows(hg).nth(4)), await mid(rows(hg).nth(5)));
    await hg.page.keyboard.up('Control');
    await expect(pane.getByTestId('list-selbar')).toContainText('3 selected');
    await rows(hg).nth(8).click();
    await pull(hg.page, await mid(rows(hg).nth(1)), await mid(rows(hg).nth(3)), () => hg.page.keyboard.press('Escape'));
    expect((await hg.caseUi()).selection).toHaveLength(0);
  });

  test('a long pull scrolls the list on and selects rows that were not loaded yet; Select all takes the whole list', async ({ hg }) => {
    const pane = await openList(hg, []);
    await expect(pane.getByTestId('list-count')).toHaveText('343 in range');
    const box = (await pane.locator('.al .list').boundingBox())!;
    const a = await mid(rows(hg).nth(1));
    await hg.page.mouse.move(a.x, a.y);
    await hg.page.mouse.down();
    await hg.page.mouse.move(a.x, a.y + 60, { steps: 4 });
    await hg.page.mouse.move(a.x, box.y + box.height + 60, { steps: 6 }); // below the list: it scrolls by itself
    await expect.poll(async () => pane.locator('.al .list').evaluate((e) => e.scrollTop + e.clientHeight >= e.scrollHeight - 2), { timeout: 30_000 }).toBe(true);
    await hg.page.waitForTimeout(300);
    await hg.page.mouse.up();
    await expect(pane.getByTestId('list-selbar')).toContainText('342 selected');
    await pane.getByTestId('list-all').click();
    await expect(pane.getByTestId('list-selbar')).toContainText('343 selected');
    await hg.page.keyboard.press('Escape');
    await pane.locator('.al .list').focus();
    await hg.page.keyboard.press('Control+a');
    await expect(pane.getByTestId('list-selbar')).toContainText('343 selected');
  });

  test('A adds the alert under the mouse, Shift+A asks for the phase (also with an Arabic keyboard); the + of a row; the small note', async ({ hg }) => {
    const pane = await openList(hg, ['crit']);
    await rows(hg).nth(0).hover();
    await hg.page.keyboard.press('a');
    await expectNote(hg.page, 'Alert added to the timeline');
    // the note: at the bottom, in the middle, very small, and gone by itself
    const note = hg.page.getByTestId('tiny-note');
    const b = (await note.boundingBox())!, vp = hg.page.viewportSize()!;
    expect(b.height).toBeLessThanOrEqual(24);
    expect(b.width).toBeLessThan(300);
    expect(Math.abs(b.x + b.width / 2 - vp.width / 2)).toBeLessThan(2);
    expect(vp.height - (b.y + b.height)).toBeLessThan(20);
    await hg.shot('small-note');
    await expect(note).toHaveCount(0, { timeout: 4000 });
    await count(hg, '1 detection');
    // Shift+A on another row: the phases, and "without"
    await rows(hg).nth(1).hover();
    await hg.page.keyboard.press('Shift+A');
    await menuPick(hg.page, ['Collection']);
    await expectNote(hg.page, 'Alert added to the timeline · Collection');
    await note.getByRole('button', { name: 'Undo' }).click();
    await count(hg, '1 detection');
    // the Arabic layout sends another character for the same key
    await rows(hg).nth(2).hover();
    await hg.page.evaluate(() => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'ش', code: 'KeyA', bubbles: true, cancelable: true })));
    await count(hg, '2 detections');
    // the + of a row, and its right-click
    await rows(hg).nth(1).hover();
    await rows(hg).nth(1).getByRole('button', { name: 'Add to the timeline' }).click();
    await count(hg, '3 detections');
    await rows(hg).nth(1).getByRole('button', { name: 'Remove from the timeline' }).click({ button: 'right' });
    await menuPick(hg.page, ['Impact']);
    expect((await onTimeline(hg)).filter((m: any) => m.phase === 'Impact')).toHaveLength(1);
    // A in a text field is only a letter
    await pane.getByLabel('Search the alert list').fill('a');
    await count(hg, '3 detections');
  });

  test('a double click shows the details and adds nothing; pulled onto the timeline, alerts are added', async ({ hg }) => {
    const pane = await openList(hg, ['crit', 'high']);
    await rows(hg).nth(1).dblclick();
    await expect(pane.locator('.drawer')).toContainText('Office Program Starts a Script');
    await hg.page.waitForTimeout(500);
    expect(await onTimeline(hg)).toHaveLength(0);
    await hg.page.keyboard.press('Escape');
    await expect(pane.locator('.drawer')).toHaveCount(0);
    // one alert, pulled straight over
    const canvas = (await pane.locator('[data-tl-drop]').boundingBox())!;
    const drop = { x: canvas.x + canvas.width / 2, y: canvas.y + 200 };
    await pull(hg.page, await mid(rows(hg).nth(0)), drop, async () => { await expect(hg.page.getByTestId('carry')).toContainText('1 onto the timeline'); await hg.shot('pulled-onto-the-timeline'); });
    await expectNote(hg.page, 'Alert added to the timeline');
    await count(hg, '1 detection');
    // several selected ones, dragged
    await rows(hg).nth(3).click();
    await rows(hg).nth(5).click({ modifiers: ['Shift'] });
    await rows(hg).nth(4).dragTo(pane.locator('[data-tl-drop]'), { targetPosition: { x: 200, y: 160 } });
    await count(hg, '4 detections');
    // on the graphic: a double click opens the details too
    const e = (await tlEntries(hg.page))[0];
    const b = await entryBox(hg, e.key);
    await hg.page.mouse.dblclick(b.x + 60, b.y + 12);
    await expect(pane.locator('.drawer')).toContainText('Mail Attachment Opened in Word');
  });

  test('detection timeline: a box over events selects them, right-click adds them; so does the selected time range', async ({ hg }) => {
    const pane = await hg.view('timeline');
    // 343 in the case; the six of the own rules are on the Custom Sigma timeline
    await expect(pane.getByTestId('tl-status')).toContainText('337 detections in view on 5 hosts');
    const T = () => hg.page.evaluate(() => (window as any).__socTimeline);
    const c = (await pane.locator('canvas').boundingBox())!;
    let t = await T();
    const X = (ms: number) => c.x + t.plotLeft + ((ms * 1000 - t.lo) / (t.hi - t.lo)) * t.plotW;
    const Y = (lane: string) => c.y + t.axisH + (t.lanes.indexOf(lane) + 0.5) * t.laneH;
    const from = Date.UTC(2026, 10, 12, 7), to = Date.UTC(2026, 10, 12, 12);
    // Ctrl + drag over the morning of the attack on WS-017
    await hg.page.keyboard.down('Control');
    await pull(hg.page, { x: X(from) - 4, y: Y('WS-017') - 8 }, { x: X(to) + 4, y: Y('WS-017') + 8 });
    await hg.page.keyboard.up('Control');
    const want = await hg.api('discover.search', { query: '', lang: 'kql', filters: [{ field: 'Host', op: 'is', value: 'WS-017', negate: false }, { field: 'Source', op: 'is', value: 'hayabusa', negate: false }], from_ts: Math.floor(t.lo + ((X(from) - 4 - c.x - t.plotLeft) / t.plotW) * (t.hi - t.lo)), to_ts: Math.ceil(t.lo + ((X(to) + 4 - c.x - t.plotLeft) / t.plotW) * (t.hi - t.lo)), offset: 0, limit: 1 });
    await expect(pane.getByTestId('range-count')).toHaveText(`${want.total} detections`);
    t = await T();
    expect(t.picked.n).toBe(want.total);
    expect((await hg.caseUi()).range?.from ?? null, 'the time range is not touched').toBeNull();
    await hg.shot('box-over-events');
    await hg.page.mouse.click((t.picked.x0 + t.picked.x1) / 2 + c.x, Y('WS-017') - 9, { button: 'right' });
    await expect(hg.page.getByTestId('context-menu').locator('.ttl')).toContainText(`${want.total} detections selected`);
    await menuPick(hg.page, ['Add to timeline with a phase', 'Execution']);
    await expectNote(hg.page, `${want.total} alerts added to the timeline · Execution`);
    expect(await onTimeline(hg)).toHaveLength(want.total);
    // the Select tool does the same without a key; a click on an empty place lets go of the selection
    await hg.page.mouse.click(X(Date.UTC(2026, 10, 8)), Y('DC01') + 9);
    await pane.getByTestId('tl-box-tool').click();
    await pull(hg.page, { x: X(from) - 4, y: Y(t.lanes[0]) - 8 }, { x: X(to) + 4, y: Y(t.lanes[4]) + 8 });
    expect((await T()).picked.n).toBeGreaterThan(want.total);
    await pane.getByTestId('tl-box-tool').click();
    await hg.api('inv.reset', { clear_marks: true });
    // a time range, then a right click on an empty place in it: everything of the range
    await hg.page.mouse.click(X(Date.UTC(2026, 10, 8)), Y('DC01') + 9);
    await pull(hg.page, { x: X(Date.UTC(2026, 10, 12, 8)), y: Y('DC01') + 9 }, { x: X(Date.UTC(2026, 10, 12, 12)), y: Y('DC01') + 9 });
    await expect(pane.getByTestId('range-count')).not.toHaveText(`${want.total} detections`);
    await hg.page.waitForTimeout(900);
    const n = Number(((await pane.getByTestId('range-count').innerText()).match(/[\d,]+/) ?? ['0'])[0].replace(',', ''));
    t = await T();
    // a spot between the markers
    const spot = await hg.page.evaluate((lane) => { const q = (window as any).__socTimeline; const y = q.axisH + (q.lanes.indexOf(lane) + 0.5) * q.laneH; for (let x = q.sel.a + 14; x < q.sel.b - 14; x += 5) if (!q.hits.some((h: any) => Math.hypot(h.x - x, h.y - y) < 14)) return { x, y }; return null; }, 'WEB02');
    await hg.page.mouse.click(c.x + spot!.x, c.y + spot!.y, { button: 'right' });
    await expect(hg.page.getByTestId('context-menu').locator('.ttl')).toContainText('in the selected range');
    await hg.shot('menu-of-the-selected-range');
    await menuPick(hg.page, [`Add all ${n} to the timeline`]);
    await expectNote(hg.page, `${n} alerts added to the timeline`);
    expect(await onTimeline(hg)).toHaveLength(n);
  });

  test('detection timeline: a marker under the mouse is added with A, with a phase with Shift+A; a double click opens it', async ({ hg }) => {
    const pane = await hg.view('timeline');
    await expect(pane.getByTestId('tl-status')).toContainText('337 detections');
    const c = (await pane.locator('canvas').boundingBox())!;
    // markers that stand alone
    const alone = await hg.page.evaluate(() => { const h = (window as any).__socTimeline.hits.filter((x: any) => x.kind === 'alert'); return h.filter((a: any) => h.every((b: any) => a === b || Math.hypot(a.x - b.x, a.y - b.y) > 16)).slice(0, 3).map((a: any) => ({ x: a.x, y: a.y, id: a.id })); });
    expect(alone.length).toBe(3);
    await hg.page.mouse.move(c.x + alone[0].x, c.y + alone[0].y, { steps: 3 });
    await hg.page.keyboard.press('a');
    await expectNote(hg.page, 'Alert added to the timeline');
    await hg.page.mouse.move(c.x + alone[1].x, c.y + alone[1].y, { steps: 3 });
    await hg.page.keyboard.press('Shift+A');
    await menuPick(hg.page, ['Discovery']);
    await expectNote(hg.page, 'Alert added to the timeline · Discovery');
    expect((await onTimeline(hg)).map((m: any) => [m.alert_id, m.phase]).sort()).toEqual([[alone[0].id, null], [alone[1].id, 'Discovery']].sort());
    await hg.page.mouse.dblclick(c.x + alone[2].x, c.y + alone[2].y);
    await expect(pane.locator('.drawer').getByTestId('key-data')).toBeVisible();
    expect(await onTimeline(hg), 'a double click adds nothing').toHaveLength(2);
  });

  test('custom Sigma timeline: the same box, the same menu, the same list', async ({ hg }) => {
    const pane = await hg.view('custom');
    await expect(pane.getByTestId('tl-status')).toContainText('6 detections in view');
    const c = (await pane.locator('canvas').boundingBox())!;
    const t = await hg.page.evaluate(() => (window as any).__socTimeline);
    const y = c.y + t.axisH + (t.lanes.indexOf('WS-017') + 0.5) * t.laneH;
    await hg.page.keyboard.down('Control');
    await pull(hg.page, { x: c.x + t.plotLeft + 3, y: y - 9 }, { x: c.x + t.plotLeft + t.plotW - 3, y: y + 9 });
    await hg.page.keyboard.up('Control');
    await expect(pane.getByTestId('range-count')).toHaveText('6 detections');
    const p = (await hg.page.evaluate(() => (window as any).__socTimeline)).picked;
    await hg.page.mouse.click(c.x + (p.x0 + p.x1) / 2, y - 8, { button: 'right' });
    await menuPick(hg.page, ['Add to timeline']);
    await expectNote(hg.page, '6 alerts added to the timeline');
    expect(await onTimeline(hg)).toHaveLength(6);
    await hg.shot('custom-sigma-box');
    // its list; all six are selected still, and a pull from a selected row would drag them all
    await hg.page.keyboard.press('Escape');
    await expect(pane.getByTestId('range-selected')).toHaveCount(0);
    const r = pane.locator('[data-testid="range-list"] .it[data-id]');
    await pull(hg.page, await mid(r.nth(0)), await mid(r.nth(1)));
    await r.nth(1).click({ button: 'right' });
    await menuPick(hg.page, [WITH_PHASE, 'Discovery']);
    await expectNote(hg.page, '2 alerts');
    expect((await onTimeline(hg)).filter((m: any) => m.phase === 'Discovery')).toHaveLength(2);
  });

  test('the list under a detection timeline selects by pulling too', async ({ hg }) => {
    const pane = await hg.view('timeline');
    const r = pane.locator('[data-testid="range-list"] .it[data-id]');
    await r.first().waitFor();
    await pull(hg.page, await mid(r.nth(1)), await mid(r.nth(4)));
    await expect(pane.getByTestId('range-selected')).toContainText('4 selected');
    await r.nth(2).click({ button: 'right' });
    await menuPick(hg.page, ['Add to timeline']);
    await expectNote(hg.page, '4 alerts added to the timeline');
    expect(await onTimeline(hg)).toHaveLength(4);
  });
});

test.describe('Menus and the Search page', () => {
  test('the way to the phases may cross other entries of the menu; resting on one of them opens that one', async ({ hg }) => {
    await openList(hg, ['crit', 'high']);
    const menu = hg.page.getByTestId('context-menu'), sub = hg.page.locator('.ctx.sub');
    const slide = async (to: { x: number; y: number }, from: { x: number; y: number }, steps: number, ms: number) => { for (let i = 1; i <= steps; i++) { await hg.page.mouse.move(from.x + ((to.x - from.x) * i) / steps, from.y + ((to.y - from.y) * i) / steps); await hg.page.waitForTimeout(ms); } };
    // slowly and quickly, to the lowest and to the highest phase
    for (const [phase, steps, ms] of [['Impact', 14, 45], ['Post-Exploitation', 5, 16], ['Initial Access', 14, 45]] as const) {
      await rows(hg).nth(1).click({ button: 'right' });
      const a = (await menu.getByRole('menuitem', { name: WITH_PHASE_ITEM }).boundingBox())!;
      const from = { x: a.x + 40, y: a.y + a.height / 2 };
      await hg.page.mouse.move(from.x, from.y);
      const to = await mid(sub.getByRole('menuitem', { name: phase, exact: true }));
      await slide({ x: to.x - 40, y: to.y }, from, steps, ms);
      await hg.page.mouse.click(to.x - 40, to.y);
      await expectNote(hg.page, phase);
      await expect(menu).toHaveCount(0);
    }
    await rows(hg).nth(1).click({ button: 'right' });
    await menu.getByRole('menuitem', { name: WITH_PHASE_ITEM }).hover();
    await expect(sub).toContainText('Initial Access');
    await menu.getByRole('menuitem', { name: 'Verdict' }).hover();
    await expect(sub).toContainText('Malicious');
    await menu.getByRole('menuitem', { name: 'Open details' }).hover();
    await expect(sub).toHaveCount(0);
    await hg.page.keyboard.press('Escape');
  });

  test('Search: pulling over rows selects them, A and + add them; inside one row the mouse selects text', async ({ hg }) => {
    const pane = await hg.view('search');
    const r = (i: number) => pane.locator(`.rt .row[data-row="${i}"]`);
    await r(8).waitFor();
    await pull(hg.page, await mid(r(1).locator('.c.ts')), await mid(r(5).locator('.c.ts')));
    await expect.poll(async () => (await hg.caseUi()).selection?.length).toBe(5);
    await hg.shot('search-pulled');
    await r(3).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Add to timeline']);
    await expectNote(hg.page, '5 alerts added to the timeline');
    const cell = (await r(0).locator('.c.ts').boundingBox())!;
    await pull(hg.page, { x: cell.x + 8, y: cell.y + 9 }, { x: cell.x + 120, y: cell.y + 10 });
    expect((await hg.page.evaluate(() => getSelection()!.toString())).length, 'text of one row').toBeGreaterThan(5);
    expect((await hg.caseUi()).selection ?? [], 'on Search nothing stays selected after adding, and text is no selection of rows').toEqual([]);
    await r(7).hover();
    await hg.page.keyboard.press('a');
    await expect.poll(async () => (await onTimeline(hg)).length).toBe(6);
    await r(8).hover();
    await r(8).getByRole('button', { name: 'Add to the timeline' }).click();
    await expect.poll(async () => (await onTimeline(hg)).length).toBe(7);
  });

  test('Search: an opened row begins with the command and the user and ends with the rule', async ({ hg }) => {
    const pane = await hg.view('search');
    await pane.getByTestId('query-input').fill('Level:crit and CommandLine:*');
    await hg.page.keyboard.press('Escape');
    await hg.page.keyboard.press('Enter');
    await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('2');
    await pane.locator('.rt .row[data-row="0"] .ex').click();
    const doc = pane.getByRole('region', { name: 'Detection details' });
    await expect(doc.getByTestId('key-data').locator('.big .bv')).toContainText('curl.exe -T D:\\Temp\\q3.7z');
    await expect(doc.getByTestId('key-data').locator('[data-field="User"] .main')).toContainText('support');
    const names = (await doc.locator('.kvt td.k').allInnerTexts()).map((x) => x.split('\n')[0].trim());
    const at = (n: string) => names.findIndex((x) => x.startsWith(n));
    expect(at('CommandLine')).toBeLessThan(at('Timestamp'));
    expect(at('Timestamp')).toBeLessThan(at('RuleTitle'));
    expect(at('RuleTitle')).toBeLessThan(at('RuleFile'));
    expect(names.at(-1)).toMatch(/^(Source|Rule)/);
    await hg.shot('search-row-opened');
  });
});

test.describe('Custom events', () => {
  test('added with the mouse, at their place in time; edited on a double click; the full export says what they are', async ({ hg }) => {
    await seedStory(hg);
    await hg.api('inv.reset', { clear_marks: false });
    const pane = await openList(hg, ['crit', 'high']);
    await pull(hg.page, await mid(rows(hg).nth(0)), await mid(rows(hg).nth(2)));
    await hg.page.keyboard.press('a');
    await count(hg, '3 detections');
    await pane.getByTestId('add-custom').click();
    const dlg = hg.page.getByTestId('custom-event');
    // what is missing is said in the dialog, and it stays open
    await dlg.getByTestId('custom-save').click();
    await expect(dlg.getByRole('alert')).toContainText('what happened');
    await dlg.getByLabel('What happened').fill('User called: the document did not open');
    await dlg.getByLabel(/^Time/).fill('tomorrow');
    await dlg.getByTestId('custom-save').click();
    await expect(dlg.getByRole('alert')).toContainText('YYYY-MM-DD');
    await dlg.getByLabel(/^Time/).fill('2026-11-12 08:43:00');
    await expect(dlg.getByRole('alert'), 'the message goes when it is corrected').toHaveCount(0);
    await dlg.getByLabel('Phase').selectOption('Execution');
    await dlg.getByLabel('Computer').fill('WS-017');
    await dlg.getByLabel('User').fill('a.khalil');
    await dlg.getByLabel('Command or process').fill('winword.exe Invoice_4471.docm');
    await dlg.getByLabel('IP address').fill('10.20.1.17');
    await dlg.getByLabel('Severity').selectOption('3');
    await dlg.getByLabel('Known from').fill('Phone call');
    await dlg.getByLabel('Note').fill('Help desk ticket 2291');
    await hg.shot('custom-event-dialog');
    await dlg.getByTestId('custom-save').click();
    await expectNote(hg.page, 'Custom event added to the timeline · Execution');
    await count(hg, '3 detections + 1 custom event');
    // 08:41:07, 08:41:52, [08:43:00 custom], 08:44:10
    const es = await tlEntries(hg.page);
    expect(es.map((e) => e.key[0]).join('')).toBe('aama');
    await expect(pane.getByTestId('timeline-svg')).toContainText('Custom event · Phone call');
    await hg.shot('custom-event-on-the-timeline');
    // a double click opens it again, with everything in it
    const b = await entryBox(hg, es[2].key);
    await hg.page.mouse.dblclick(b.x + 60, b.y + 12);
    await expect(dlg.getByLabel('Command or process')).toHaveValue('winword.exe Invoice_4471.docm');
    await expect(dlg.getByLabel('Severity')).toHaveValue('3');
    await dlg.getByLabel('What happened').fill('User called the help desk');
    await hg.page.keyboard.press('Control+Enter');
    await expect(dlg).toHaveCount(0);
    await expect(pane.getByTestId('timeline-svg')).toContainText('User called the help desk');
    await hg.page.keyboard.press('Control+z');
    await expect(pane.getByTestId('timeline-svg')).toContainText('the document did not open');
    // the detailed version says that it was added manually, in every format; the alerts are named as what they are
    const own = /[Cc]ustom event/, manual = /added manually/;
    const html = (await exportTimeline(hg, 'full', 'html')).buf.toString();
    expect(html).toMatch(manual);
    expect(html).toContain('It is not from the log files');
    expect(html).toContain('1 of the 4 events is a custom event');
    for (const x of ['Phone call', 'winword.exe Invoice_4471.docm', '10.20.1.17', 'Help desk ticket 2291']) expect(html).toContain(x);
    const csv = (await exportTimeline(hg, 'full', 'csv')).buf.toString().split('\r\n');
    expect(csv.filter((l) => l.includes('Custom event (added manually, not from the logs)'))).toHaveLength(1);
    expect(csv.filter((l) => l.includes('Log files (Hayabusa detection)'))).toHaveLength(3);
    const md = (await exportTimeline(hg, 'full', 'md')).buf.toString();
    expect(md).toMatch(own);
    expect(md).toMatch(manual);
    // "my timeline" without the marks on custom events does not mention it
    await pane.getByTestId('tl-custom-tags').uncheck();
    await expect(pane.getByTestId('timeline-svg')).not.toContainText('Custom event');
    expect((await exportTimeline(hg, 'mine', 'md')).buf.toString()).not.toMatch(own);
    // the investigation file carries it to another computer
    const inv = await hg.api('inv.export');
    expect(inv.manual[0]).toMatchObject({ title: 'User called: the document did not open', fields: { source: 'Phone call', level: 3 }, origin: 'custom event, added manually by the analyst' });
  });

  test('from a detection timeline: a custom event at the time under the mouse', async ({ hg }) => {
    const pane = await hg.view('timeline');
    await expect(pane.getByTestId('tl-status')).toContainText('337 detections');
    const c = (await pane.locator('canvas').boundingBox())!;
    const spot = await hg.page.evaluate(() => { const q = (window as any).__socTimeline; const y = q.axisH + 2.5 * q.laneH; for (let x = q.plotLeft + q.plotW / 2; x < q.plotLeft + q.plotW; x += 5) if (!q.hits.some((h: any) => Math.hypot(h.x - x, h.y - y) < 14)) return { x, y, ts: q.lo + ((x - q.plotLeft) / q.plotW) * (q.hi - q.lo) }; return null; });
    await hg.page.mouse.click(c.x + spot!.x, c.y + spot!.y, { button: 'right' });
    await menuPick(hg.page, ['Add a custom event at this time…']);
    const dlg = hg.page.getByTestId('custom-event');
    const got = Date.parse(`${(await dlg.getByLabel(/^Time/).inputValue()).replace(' ', 'T')}Z`);
    expect(Math.abs(got - spot!.ts / 1000)).toBeLessThan(2000);
    await hg.page.keyboard.press('Escape');
    await expect(dlg).toHaveCount(0);
  });
});

test.describe('Half a window', () => {
  const SIZES = [{ width: 960, height: 1000 }, { width: 800, height: 900 }, { width: 700, height: 860 }, { width: 1280, height: 720 }];

  test('nothing moves by itself, at any size, also where the graphic just fits', async ({ hg }) => {
    test.setTimeout(240_000);
    await seedStory(hg);
    const pane = await hg.view('investigation');
    await pane.getByTestId('timeline-svg').waitFor();
    const moves = (ms: number) => hg.page.evaluate((ms) => new Promise<number>((res) => {
      const p = document.querySelector('.pane.active')!, c = p.querySelector('.canvas')!, g = p.querySelector('[data-testid="timeline-svg"]')!;
      let last = '', n = 0; const t0 = performance.now();
      const f = () => { const k = [c, g].flatMap((e) => { const r = e.getBoundingClientRect(); return [r.x, r.y, r.width, r.height]; }).concat(c.clientWidth, c.clientHeight).map((x) => x.toFixed(1)).join(); if (last && k !== last) n++; last = k; performance.now() - t0 < ms ? requestAnimationFrame(f) : res(n); };
      requestAnimationFrame(f);
    }), ms);
    for (const s of SIZES) for (const split of [0.2, 0.42, 0.75]) {
      await hg.page.setViewportSize(s);
      await hg.s.call('ui.set', { scope: 'case', patch: { inv: { ...(await hg.caseUi()).inv, split } } });
      await hg.page.waitForTimeout(700);
      expect(await moves(1800), `${s.width}x${s.height}, list ${split * 100} %`).toBe(0); // together longer than one status poll
    }
    // the point where a scroll bar would come and go: every height around it
    await hg.page.setViewportSize({ width: 1330, height: 1100 });
    await hg.s.call('ui.set', { scope: 'case', patch: { inv: { ...(await hg.caseUi()).inv, split: 0.2 } } });
    await hg.page.waitForTimeout(800);
    const fit = await hg.page.evaluate(() => { const p = document.querySelector('.pane.active')!, c = p.querySelector('.canvas')!, g = p.querySelector('[data-testid="timeline-svg"]')!; return innerHeight - c.clientHeight + g.getBoundingClientRect().height + 46; });
    for (let d = -24; d <= 8; d += 4) {
      await hg.page.setViewportSize({ width: 1330, height: Math.round(fit + d) });
      await hg.page.waitForTimeout(350);
      expect(await moves(600), `height ${Math.round(fit + d)}`).toBe(0);
    }
  });

  test('every button is there and can be pressed; the details lie over the page', async ({ hg }) => {
    await seedStory(hg);
    await hg.view('investigation');
    for (const s of SIZES) {
      await hg.page.setViewportSize(s);
      await hg.page.waitForTimeout(500);
      // each visible control: inside the window, and nothing lies over its middle
      const bad = await hg.page.evaluate(() => [...document.querySelectorAll<HTMLElement>('header button, header .casechip, nav button, .pane.active .tb button, .pane.active .al .hd button, .pane.active .al .flt select, .pane.active .al .flt button')].filter((b) => b.checkVisibility()).map((b) => { const r = b.getBoundingClientRect(); const e = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return { t: (b.getAttribute('aria-label') || b.textContent || '').trim().slice(0, 40), ok: r.left >= -0.5 && r.right <= innerWidth + 0.5 && r.width > 4 && (!!e && (b.contains(e) || e.contains(b))), r: [r.x, r.y, r.width, r.height].map(Math.round).join() }; }).filter((x) => !x.ok));
      expect(bad, `${s.width}x${s.height}`).toEqual([]);
      await hg.shot(`half-window-${s.width}`);
    }
    await hg.page.setViewportSize({ width: 960, height: 1000 });
    await rows(hg).nth(0).dblclick();
    const d = (await hg.pane().locator('.drawer').boundingBox())!;
    expect(d.width).toBeGreaterThan(400);
    expect(d.x + d.width).toBeLessThanOrEqual(960);
    await hg.shot('half-window-details');
    // what does not fit into the header is in its menu
    await hg.page.keyboard.press('Escape');
    await hg.page.getByTestId('btn-more').click();
    await menuPick(hg.page, ['Times in local time']);
    expect((await hg.api('ui.get')).global.tz ?? 'local').toBe('local');
  });
});

test.describe('Every option of the timeline, with the mouse', () => {
  for (const [name, size] of [['full window', { width: 1600, height: 950 }], ['half a window', { width: 960, height: 1000 }]] as const) {
    test(`templates and options: ${name}`, async ({ hg }) => {
      test.setTimeout(240_000);
      await seedStory(hg);
      await hg.page.setViewportSize(size);
      const pane = await hg.view('investigation');
      const svg = pane.getByTestId('timeline-svg');
      await svg.waitFor();
      if ((await pane.getByTestId('redact').count()) === 0) await pane.getByTestId('tl-options').click();
      const text = () => svg.evaluate((s) => s.textContent ?? '');
      const opt = (label: string | RegExp) => pane.getByRole('toolbar', { name: 'Timeline options' }).getByLabel(label);
      // ---- templates: every entry is there, inside the graphic, none over another
      for (const t of ['horizontal', 'boxes', 'zigzag', 'killchain', 'hosts', 'table', 'cards', 'vertical']) {
        await pane.getByTestId(`layout-${t}`).click();
        await expect(pane.getByTestId(`layout-${t}`)).toHaveAttribute('aria-pressed', 'true');
        await hg.page.waitForTimeout(650);
        const g = await svg.evaluate((s) => { const b = s.getBoundingClientRect(); return { b: [b.left, b.top, b.right, b.bottom], e: [...s.querySelectorAll('g.it.entry rect.hit')].map((r) => { const x = r.getBoundingClientRect(); return [x.left, x.top, x.right, x.bottom]; }) }; });
        expect(g.e, t).toHaveLength(9);
        for (const e of g.e) expect(e[0] >= g.b[0] - 4 && e[2] <= g.b[2] + 4 && e[1] >= g.b[1] && e[3] <= g.b[3] + 1, `${t}: inside`).toBe(true);
        g.e.forEach((p, i) => g.e.slice(i + 1).forEach((q) => expect(p[0] < q[2] - 9 && q[0] < p[2] - 9 && p[1] < q[3] - 7 && q[1] < p[3] - 7, `${t}: two entries lie over each other`).toBe(false)));
        // no text leaves its card, none lies over another one
        const untidy = await svg.evaluate((s) => {
          const T = [...s.querySelectorAll('text')].filter((x) => x.textContent!.trim()).map((x) => ({ x, r: x.getBoundingClientRect(), s: x.textContent!.slice(0, 40) }));
          const out: string[] = [];
          for (const { x, r, s: text } of T) {
            const card = [...(x.closest('g.it.entry')?.querySelectorAll('rect:not(.hit)') ?? [])].map((c) => c.getBoundingClientRect()).filter((c) => c.width > 90 && c.height > 30).sort((a, b) => b.width - a.width)[0];
            if (card && (r.left < card.left - 1 || r.right > card.right + 1 || r.bottom > card.bottom + 2)) out.push(`"${text}" leaves its card`);
          }
          T.forEach((a, i) => T.slice(i + 1).forEach((b) => { if (a.r.left < b.r.right - 2 && b.r.left < a.r.right - 2 && a.r.top < b.r.bottom - 5 && b.r.top < a.r.bottom - 5) out.push(`"${a.s}" lies over "${b.s}"`); }));
          return out;
        });
        expect(untidy, t).toEqual([]);
        await hg.shot(`${name.replace(/ /g, '-')}-${t}`, { el: pane.locator('.tb') });
      }
      // ---- each option changes what it says, and back
      const flip = async (label: string | RegExp, has: string, onWhenChecked = true) => {
        const c = opt(label), was = await c.isChecked();
        await c.click();
        await expect.poll(async () => (await text()).includes(has), { message: `${label} ${!was}` }).toBe(onWhenChecked ? !was : was);
        await c.click();
        await expect.poll(async () => (await text()).includes(has), { message: `${label} ${was}` }).toBe(onWhenChecked ? was : !was);
      };
      await flip('hostnames', 'FS01 ');
      await flip('notes', 'First sign of the attacker');
      await flip('mark custom events', 'Custom event');
      await flip('redact', 'HOST-01');
      await pane.getByRole('button', { name: 'By time' }).click();
      await hg.page.waitForTimeout(500);
      const tall = await svg.evaluate((s) => s.getBoundingClientRect().height);
      await pane.getByRole('button', { name: 'Even', exact: true }).click();
      await expect.poll(() => svg.evaluate((s) => Math.round(s.getBoundingClientRect().height))).not.toBe(Math.round(tall));
      await pane.getByRole('group', { name: 'Time zone of the timeline' }).getByRole('button', { name: 'Local' }).click();
      await expect.poll(text).toContain('times in local time');
      await pane.getByRole('group', { name: 'Time zone of the timeline' }).getByRole('button', { name: 'UTC' }).click();
      await opt('Title').fill('Nordwind, 12 November');
      await expect.poll(text).toContain('Nordwind, 12 November');
      // fit to window: no sideways scrolling; without it the graphic has the width of the images
      const wide = () => pane.locator('.canvas').evaluate((c) => [c.scrollWidth, c.clientWidth]);
      await hg.page.waitForTimeout(400);
      expect((await wide())[0]).toBeLessThanOrEqual((await wide())[1]);
      await opt(/^Image width/).fill('1400');
      await opt('fit to window').click();
      await expect.poll(async () => (await wide())[0]).toBeGreaterThan(1100);
      await opt('fit to window').click();
      // the picture has the width asked for, whatever the window
      await pane.getByTestId('copy-image').click();
      await expect(hg.page.locator('.toast.ok')).toContainText('2800×');
      await opt(/^Image width/).fill('880');
      // colours of the graphic
      const bg = () => svg.evaluate((s) => getComputedStyle(s).backgroundColor);
      const was = await bg();
      await pane.getByTestId('tl-theme').click();
      await expect.poll(bg).not.toBe(was);
      await pane.getByTestId('tl-theme').click();
      // the Select tool: a drag that starts on an entry selects
      await pane.getByTestId('tl-select-tool').click();
      const es = await tlEntries(hg.page);
      const a = await entryBox(hg, es[0].key), z = await entryBox(hg, es[2].key);
      await pull(hg.page, { x: a.x + 30, y: a.y + 6 }, { x: z.x + 60, y: z.y + 8 });
      await expect(pane.getByTestId('tl-selbar')).toContainText('3 selected');
      await pane.getByTestId('tl-select-tool').click();
      await hg.page.keyboard.press('Escape');
      // reset asks first
      await pane.getByTestId('tl-reset').click();
      await pane.getByTestId('tl-reset-box').getByRole('button', { name: 'Cancel' }).click();
      await count(hg, '8 detections + 1 custom event');
      await pane.getByTestId('tl-reset').click();
      await pane.getByTestId('tl-reset-ok').click();
      await expect(pane.getByTestId('tl-empty')).toBeVisible();
      await hg.shot(`${name.replace(/ /g, '-')}-empty`);
      await hg.page.keyboard.press('Control+z');
      await count(hg, '8 detections + 1 custom event');
      // right click on an empty place
      const cv = (await pane.locator('.canvas').boundingBox())!;
      await hg.page.mouse.click(cv.x + 12, cv.y + 60, { button: 'right' });
      await menuPick(hg.page, ['Add a custom event…']);
      await expect(hg.page.getByTestId('custom-event')).toBeVisible();
      await hg.page.keyboard.press('Escape');
    });
  }
});
