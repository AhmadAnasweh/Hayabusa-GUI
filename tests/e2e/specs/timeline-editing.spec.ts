// Editing the Hayabusa Timeline with the mouse and the keyboard (2.1): a box pulled over entries selects them; Delete,
// moving and phase changes act on all of them as one undo step; Ctrl+Z works on every keyboard layout; notes on
// entries and on phase boxes; Reset; the templates; the small light / dark button.
import { test, expect, Hg } from '../lib/fixtures';
import { DEMO } from '../lib/data';
import { menuPick, answerDialog, tlEntries, tlBoxes, expectToast, expectNote, entryBox, dragMouse } from '../lib/ui';

const TEMPLATES = ['vertical', 'horizontal', 'boxes', 'zigzag', 'killchain', 'hosts', 'table', 'cards'] as const;
const PH = ['Initial Access', 'Execution', 'Execution', 'Persistence', 'Lateral Movement', 'Exfiltration'];

/** Six detections in time order (keys k[0..5]) and one custom event between k[1] and k[2]. */
async function seed(hg: Hg) {
  const rows = (await hg.api('discover.search', { query: DEMO ? 'Level >= low' : 'Level >= high', lang: 'kql', filters: [], offset: 0, limit: 600, sort_field: '', sort_dir: 'asc', tz_offset_min: 0 })).rows as any[];
  const pick: any[] = [];
  for (const r of rows) if (!pick.length || r.ts > pick[pick.length - 1].ts + 3600e6) { pick.push(r); if (pick.length === 6) break; }
  expect(pick.length).toBe(6);
  for (let i = 0; i < 6; i++) await hg.api('inv.mark', { ids: [pick[i].id], phase: PH[i] });
  const m = await hg.api('inv.manual_set', { ts: pick[1].ts + 60e6, title: 'User called the help desk', host: 'HELPDESK', phase: 'Execution' });
  const pane = await hg.view('investigation');
  await count(hg, '6 detections + 1 custom event');
  return { pane, pick, k: pick.map((r) => `a${r.id}`), m: `m${m.id}` };
}
const count = (hg: Hg, text: string) => expect(hg.pane().getByTestId('tl-count')).toHaveText(text);
const order = async (hg: Hg) => (await tlEntries(hg.page)).sort((a, b) => a.y - b.y).map((e) => e.key);
const selected = (hg: Hg) => hg.pane().locator('[data-testid="timeline-svg"] g.it.entry.sel').evaluateAll((l) => l.map((g) => (g as SVGGElement).dataset.key));
/** Pull a box from the empty right side over the entries from `a` to `b` (vertical template). */
async function lasso(hg: Hg, a: string, b: string, opts: { shot?: string } = {}) {
  const A = await entryBox(hg, a), B = await entryBox(hg, b);
  const svg = (await hg.pane().getByTestId('timeline-svg').boundingBox())!;
  await dragMouse(hg.page, { x: svg.x + svg.width - 12, y: A.y + 2 }, { x: A.x + 40, y: B.y + B.height - 4 }, {
    hold: async () => {
      await expect(hg.pane().getByTestId('tl-marquee')).toBeVisible();
      if (opts.shot) await hg.shot(opts.shot);
    },
  });
}

test.describe('Editing the Hayabusa Timeline', () => {
  test('hold the mouse and pull a box over entries: Delete removes them, Ctrl+Z brings them back (one step)', async ({ hg }) => {
    const { pane, k, m } = await seed(hg);
    const before = await hg.api('inv.list');
    await lasso(hg, k[1], k[2], { shot: 'box-over-three-entries' });
    expect((await selected(hg)).sort()).toEqual([k[1], m, k[2]].sort());
    await expect(pane.getByTestId('tl-selbar')).toContainText('3 selected');
    await hg.page.keyboard.press('Delete');
    await count(hg, '4 detections');
    await expectNote(hg.page, 'Removed 3 entries from the timeline');
    await expect(pane.getByTestId('tl-selbar')).toHaveCount(0);
    // one undo step brings all three back exactly as they were
    await hg.page.keyboard.press('Control+z');
    await count(hg, '6 detections + 1 custom event');
    const strip = (l: any) => ({ marks: l.marks.map(({ updated, ...x }: any) => x), manual: l.manual.map(({ updated, ...x }: any) => x) });
    expect(strip(await hg.api('inv.list'))).toEqual(strip(before));
    await hg.page.keyboard.press('Control+y');
    await count(hg, '4 detections');
    await hg.page.keyboard.press('Control+z');
    await count(hg, '6 detections + 1 custom event');

    // the Delete button of the bar does the same; Ctrl+click adds and takes away single entries
    await hg.page.keyboard.press('Escape');
    const A = await entryBox(hg, k[0]), C = await entryBox(hg, k[3]);
    await hg.page.mouse.click(A.x + 60, A.y + 12);
    await hg.page.keyboard.down('Control');
    await hg.page.mouse.click(C.x + 60, C.y + 12);
    await hg.page.keyboard.up('Control');
    expect((await selected(hg)).sort()).toEqual([k[0], k[3]].sort());
    await pane.getByTestId('tl-delete').click();
    await count(hg, '4 detections + 1 custom event');
    await hg.page.getByTestId('tiny-note').getByRole('button', { name: 'Undo' }).click();
    await count(hg, '6 detections + 1 custom event');
    // a click on an empty place clears the selection
    const svg = (await pane.getByTestId('timeline-svg').boundingBox())!;
    await hg.page.mouse.click(svg.x + svg.width - 8, A.y);
    expect(await selected(hg)).toEqual([]);
    // the keys do nothing to the timeline while a text field has them
    await hg.page.mouse.click(A.x + 60, A.y + 12);
    await pane.getByLabel('Title').click();
    await hg.page.keyboard.press('Delete');
    await count(hg, '6 detections + 1 custom event');
  });

  test('Ctrl+Z, Ctrl+Y and Delete work with an Arabic keyboard layout and after using a list or a check box', async ({ hg }) => {
    const { pane, k } = await seed(hg);
    // what Chrome reports with the Arabic layout: the Arabic letter, and the key's place on the keyboard
    const arabic = (key: string, code: string) => hg.page.evaluate(([key, code]) => {
      (document.activeElement ?? document.body).dispatchEvent(new KeyboardEvent('keydown', { key, code, ctrlKey: true, bubbles: true, cancelable: true }));
    }, [key, code]);
    const A = await entryBox(hg, k[0]);
    await hg.page.mouse.click(A.x + 60, A.y + 12);
    await hg.page.keyboard.press('Delete');
    await count(hg, '5 detections + 1 custom event');
    await arabic('ئ', 'KeyZ');
    await count(hg, '6 detections + 1 custom event');
    await arabic('غ', 'KeyY');
    await count(hg, '5 detections + 1 custom event');
    // the keyboard is on a drop-down list, then on a check box: undo still works
    await pane.getByLabel('Computer').focus();
    await hg.page.keyboard.press('Control+z');
    await count(hg, '6 detections + 1 custom event');
    await hg.page.keyboard.press('Control+y');
    await count(hg, '5 detections + 1 custom event');
    await pane.getByLabel('hostnames').click();
    await hg.page.keyboard.press('Control+z');
    await count(hg, '6 detections + 1 custom event');
    // page keys follow the place of the key too: T switches the theme
    const theme = await hg.page.evaluate(() => document.documentElement.dataset.theme);
    await hg.page.evaluate(() => document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'ف', code: 'KeyT', bubbles: true, cancelable: true })));
    await expect.poll(() => hg.page.evaluate(() => document.documentElement.dataset.theme)).not.toBe(theme);
  });

  test('selected entries move together: dragged to another place, one place with Alt+arrows, into another phase box', async ({ hg }) => {
    const { pane, k, m } = await seed(hg);
    expect(await order(hg)).toEqual([k[0], k[1], m, k[2], k[3], k[4], k[5]]);
    await lasso(hg, k[1], k[2]);
    // drag one of the three below k[4]
    const from = await entryBox(hg, m), to = await entryBox(hg, k[4]);
    await dragMouse(hg.page, { x: from.x + 70, y: from.y + 10 }, { x: from.x + 70, y: to.y + to.height * 0.85 }, { hold: async () => { await hg.shot('three-entries-dragged'); } });
    await expectToast(hg.page, 'Pinned: 3 entries keep their new place');
    await expect.poll(() => order(hg)).toEqual([k[0], k[3], k[4], k[1], m, k[2], k[5]]);
    expect((await selected(hg)).length, 'still selected').toBe(3);
    // Alt+Up: one place earlier, together; one undo per step
    await hg.page.keyboard.press('Alt+ArrowUp');
    await expect.poll(() => order(hg)).toEqual([k[0], k[3], k[1], m, k[2], k[4], k[5]]);
    await hg.page.keyboard.press('Alt+ArrowUp');
    // back at their own times: no pins left
    await expect.poll(() => order(hg)).toEqual([k[0], k[1], m, k[2], k[3], k[4], k[5]]);
    let l = await hg.api('inv.list');
    expect(l.marks.map((x: any) => x.pin)).toEqual(l.marks.map(() => null));
    await hg.page.keyboard.press('Control+z');
    await hg.page.keyboard.press('Control+z');
    await expect.poll(() => order(hg)).toEqual([k[0], k[3], k[4], k[1], m, k[2], k[5]]);
    await hg.page.keyboard.press('Control+z');
    await expect.poll(() => order(hg)).toEqual([k[0], k[1], m, k[2], k[3], k[4], k[5]]);

    // Boxes: the entries of Execution are selected with a box that starts on the empty page and go to Persistence
    for (const t of ['boxes', 'killchain'] as const) {
      await pane.getByTestId(`layout-${t}`).click();
      await hg.page.keyboard.press('Escape');
      const a = await entryBox(hg, k[1]), b = await entryBox(hg, k[2]);
      // Shift + drag selects from anywhere, also from on top of an entry
      await dragMouse(hg.page, { x: a.x + 6, y: a.y + 5 }, { x: b.x + 60, y: b.y + b.height - 5 }, { shift: true });
      expect((await selected(hg)).sort(), t).toEqual([k[1], m, k[2]].sort());
      const target = (await pane.locator('[data-testid="timeline-svg"] g.it[data-key="box:Persistence"] rect.boxhit').boundingBox())!;
      const c = await entryBox(hg, k[1]);
      await dragMouse(hg.page, { x: c.x + 30, y: c.y + 12 }, { x: target.x + target.width / 2, y: target.y + Math.min(target.height - 6, 80) }, { hold: async () => {
        // what is dragged stays on top of the boxes it passes
        const g = await pane.getByTestId('tl-ghosts').evaluate((e) => ({ n: e.children.length, above: !!(e.compareDocumentPosition([...document.querySelectorAll('.pane.active [data-testid="timeline-svg"] g.it')].pop()!) & Node.DOCUMENT_POSITION_PRECEDING) }));
        expect(g).toEqual({ n: 3, above: true });
        await hg.shot(`dropped-on-another-phase-${t}`);
      } });
      await expectToast(hg.page, '3 entries moved to Persistence');
      l = await hg.api('inv.list');
      for (const i of [1, 2]) expect(l.marks.find((x: any) => `a${x.alert_id}` === k[i]).phase).toBe('Persistence');
      expect(l.manual[0].phase).toBe('Persistence');
      expect((await tlBoxes(hg.page)).map((x) => x.key)).not.toContain('Execution');
      await hg.page.keyboard.press('Control+z');
      await expect.poll(async () => (await tlBoxes(hg.page)).map((x) => x.key)).toContain('Execution');
    }
    // inside one box: dropped below its last entry, an entry goes right after that one, not to the end of the timeline
    await hg.page.keyboard.press('Escape');
    const e1 = await entryBox(hg, k[1]), e2 = await entryBox(hg, k[2]);
    await dragMouse(hg.page, { x: e1.x + 30, y: e1.y + 12 }, { x: e2.x + 30, y: e2.y + e2.height + 16 });
    await pane.getByTestId('layout-vertical').click();
    await expect.poll(() => order(hg)).toEqual([k[0], m, k[2], k[1], k[3], k[4], k[5]]);
    await hg.page.keyboard.press('Control+z');
    await expect.poll(() => order(hg)).toEqual([k[0], k[1], m, k[2], k[3], k[4], k[5]]);
    // the menu of a selection changes all of them
    await lasso(hg, k[1], k[2]);
    await pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="${k[1]}"] rect.hit`).click({ button: 'right', position: { x: 20, y: 10 } });
    await menuPick(hg.page, ['Move all to phase', 'Impact']);
    await expect.poll(async () => (await hg.api('inv.list')).marks.filter((x: any) => x.phase === 'Impact').length).toBe(2);
  });

  test('the Select tool selects from anywhere; Ctrl+A selects all; the timeline scrolls while pulling the box', async ({ hg }) => {
    const { pane, k } = await seed(hg);
    await pane.getByTestId('tl-select-tool').click();
    const a = await entryBox(hg, k[0]), b = await entryBox(hg, k[1]);
    await dragMouse(hg.page, { x: a.x + 80, y: a.y + 8 }, { x: b.x + 120, y: b.y + 10 });
    expect((await selected(hg)).sort()).toEqual([k[0], k[1]].sort());
    expect((await hg.api('inv.list')).marks.every((x: any) => x.pin === null), 'nothing moved').toBe(true);
    await pane.getByTestId('tl-select-tool').click();
    await hg.page.keyboard.press('Control+a');
    expect((await selected(hg)).length).toBe(7);
    await hg.page.keyboard.press('Escape');
    expect((await selected(hg)).length).toBe(0);
    // many entries: hold the mouse at the lower edge, the view follows
    const more = (await hg.api('discover.search', { query: DEMO ? 'Level:info' : 'Level:crit', lang: 'kql', filters: [], offset: 0, limit: 30 })).rows.map((r: any) => r.id);
    await hg.api('inv.mark', { ids: more, timeline: 'add' });
    // the graphic has them all (30, some of which may be on it already)
    await expect(pane.getByTestId('tl-count')).toHaveText(/^(2[5-9]|3\d) detections \+ 1 custom event$/);
    const box = pane.getByRole('region', { name: /Timeline graphic/ });
    const cb = (await box.boundingBox())!;
    await hg.page.waitForTimeout(600);
    await hg.page.mouse.move(cb.x + cb.width - 40, cb.y + 130);
    await hg.page.mouse.down();
    await hg.page.mouse.move(cb.x + 200, cb.y + cb.height - 60, { steps: 8 });
    await hg.page.mouse.move(cb.x + 200, cb.y + cb.height - 3, { steps: 4 });
    await expect.poll(() => box.evaluate((e) => e.scrollTop + e.clientHeight >= e.scrollHeight - 2), { timeout: 20_000 }).toBe(true);
    await hg.page.mouse.up();
    expect((await selected(hg)).length, 'also what was below the visible part').toBeGreaterThan(20);
  });

  test('notes on entries and on phase boxes show in the graphic of every template and can be undone', async ({ hg }) => {
    const { pane, k } = await seed(hg);
    const svg = pane.getByTestId('timeline-svg');
    await pane.getByLabel('notes').uncheck(); // writing a note turns them on again
    const A = await entryBox(hg, k[0]);
    await hg.page.mouse.click(A.x + 60, A.y + 12);
    await pane.getByTestId('tl-selbar').getByRole('button', { name: 'Note…' }).click();
    await answerDialog(hg.page, 'Opened from the mail\nConfirmed by phone');
    await expect(svg).toContainText('Confirmed by phone');
    await expect(pane.getByLabel('notes')).toBeChecked();
    await pane.getByTestId('layout-boxes').click();
    await hg.page.waitForTimeout(600);
    // right-click an entry inside a box
    await pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="${k[3]}"] rect.hit`).click({ button: 'right', position: { x: 20, y: 10 } });
    await menuPick(hg.page, ['Add note…']);
    await answerDialog(hg.page, 'Service set to start automatically');
    // a note on the box itself: click its header, then Note…
    await pane.locator('[data-testid="timeline-svg"] g.it[data-key="box:Execution"] rect.boxhit').click({ position: { x: 120, y: 14 } });
    await pane.getByTestId('tl-selbar').getByRole('button', { name: 'Note…' }).click();
    await answerDialog(hg.page, 'Two computers ran the macro');
    await expect(svg).toContainText('Two computers ran the macro');
    await hg.shot('notes-in-boxes');
    for (const t of TEMPLATES) {
      await pane.getByTestId(`layout-${t}`).click();
      await expect(svg, t).toContainText('Confirmed by phone');
      await expect(svg, t).toContainText('Service set to start');
      if (t === 'boxes' || t === 'killchain') await expect(svg).toContainText('Two computers ran');
    }
    await hg.page.keyboard.press('Control+z');
    await expect.poll(async () => (await hg.api('inv.list')).boxes).toEqual([]);
    await hg.page.keyboard.press('Control+y');
    await expect.poll(async () => (await hg.api('inv.list')).boxes).toEqual([{ phase: 'Execution', note: 'Two computers ran the macro' }]);
    // reload: everything is still there
    await hg.page.reload();
    await pane.getByTestId('layout-boxes').click();
    await expect(svg).toContainText('Two computers ran the macro');
  });

  test('Reset empties the timeline after a small question, keeps the marks unless asked, and can be undone', async ({ hg }) => {
    const { pane } = await seed(hg);
    await hg.api('inv.box_note', { phase: 'Execution', note: 'box' });
    await pane.getByTestId('tl-reset').click();
    await expect(pane.getByTestId('tl-reset-box')).toContainText('6 detections and 1 custom event');
    await hg.shot('reset-question');
    await hg.page.keyboard.press('Escape');
    await expect(pane.getByTestId('tl-reset-box')).toHaveCount(0);
    await count(hg, '6 detections + 1 custom event');
    await pane.getByTestId('tl-reset').click();
    await pane.getByTestId('tl-reset-ok').click();
    await count(hg, '0 detections');
    await expect(pane.getByTestId('timeline-svg')).toContainText('Nothing on the timeline yet');
    let l = await hg.api('inv.list');
    expect([l.marks.filter((m: any) => m.phase).length, l.manual.length, l.boxes.length], 'phases stay on the detections').toEqual([6, 0, 0]);
    await expect(pane.getByTestId('tl-reset')).toBeDisabled();
    await hg.page.keyboard.press('Control+z');
    await count(hg, '6 detections + 1 custom event');
    expect((await hg.api('inv.list')).boxes.length).toBe(1);
    // with the marks
    await pane.getByTestId('tl-reset').click();
    await pane.getByLabel('also clear their phases, verdicts and notes').check();
    await pane.getByTestId('tl-reset-ok').click();
    await count(hg, '0 detections');
    l = await hg.api('inv.list');
    expect(l.marks.length).toBe(0);
    await hg.page.keyboard.press('Control+z');
    await count(hg, '6 detections + 1 custom event');
  });

  test('every template shows every entry, copies as an image and keeps the order; one small button switches light / dark', async ({ hg }) => {
    test.setTimeout(300_000);
    const { pane, k, m } = await seed(hg);
    const svg = pane.getByTestId('timeline-svg');
    for (const t of TEMPLATES) {
      await pane.getByTestId(`layout-${t}`).click();
      await expect(pane.getByTestId(`layout-${t}`)).toHaveClass(/on/);
      const es = await tlEntries(hg.page);
      expect(es.map((e) => e.key).sort(), t).toEqual([...k, m].sort());
      // no entry lies on another one, and none reaches out of the picture
      const geo = await svg.evaluate((s) => {
        const [, , W, H] = s.getAttribute('viewBox')!.split(' ').map(Number);
        return { W, H, r: [...s.querySelectorAll<SVGGElement>('g.it.entry')].map((g) => { const h = g.querySelector<SVGRectElement>('rect.hit')!; const m = /translate\(([-\d.]+)px,\s*([-\d.]+)px\)/.exec(g.style.transform)!; return { k: g.dataset.key, x: +m[1] + h.x.baseVal.value, y: +m[2] + h.y.baseVal.value, w: h.width.baseVal.value, h: h.height.baseVal.value }; }) };
      });
      for (const a of geo.r) {
        expect(a.x >= -4 && a.y >= 0 && a.x + a.w <= geo.W + 4 && a.y + a.h <= geo.H + 1, `${t}: ${a.k} inside the picture`).toBe(true);
        for (const b of geo.r) if (a.k! < b.k!) expect(a.x + 5 < b.x + b.w && b.x + 5 < a.x + a.w && a.y + 5 < b.y + b.h && b.y + 5 < a.y + a.h, `${t}: ${a.k} on ${b.k}`).toBe(false);
      }
      await hg.page.evaluate(() => navigator.clipboard.writeText(''));
      await pane.getByTestId('copy-image').click();
      await expect.poll(() => hg.page.evaluate(async () => (await navigator.clipboard.read())[0].types.join()), { message: `${t}: image on the clipboard` }).toContain('image/png');
      await hg.shot(`template-${t}`);
    }
    // a narrow window with a narrow list: the two halves fill the page
    await hg.page.setViewportSize({ width: 1200, height: 720 });
    await hg.api('ui.set', { scope: 'case', patch: { inv: { layout: 'vertical', scale: 'ordinal', split: 0.2, list: { levels: [], computer: '', tactic: '', rule: '', q: '', onlyMarked: false }, group: false } } });
    await expect.poll(() => pane.locator('.split').evaluate((e) => Math.round(e.getBoundingClientRect().right - e.lastElementChild!.getBoundingClientRect().right))).toBe(0);
    await hg.page.setViewportSize({ width: 1600, height: 950 });
    // light / dark: one press changes, the next changes back; the button is small and in the top right corner
    const b = pane.getByTestId('tl-theme');
    const bg = () => svg.evaluate((s) => getComputedStyle(s).backgroundColor);
    const light = await bg();
    await b.click();
    await expect.poll(bg).not.toBe(light);
    await hg.shot('dark');
    await b.click();
    await expect.poll(bg).toBe(light);
    const bb = (await b.boundingBox())!, tb = (await pane.locator('.tb').boundingBox())!;
    expect(bb.width).toBeLessThanOrEqual(24);
    expect(tb.x + tb.width - (bb.x + bb.width)).toBeLessThan(6);
    expect(bb.y - tb.y).toBeLessThan(12);
  });
});
