// Test matrix item 7: the Hayabusa Timeline builds itself. Add a later event, then an EARLIER one, then one in the
// middle, then remove the earliest: order, time span ("axis") and phase-box order adjust every time, in all three
// layouts. The same with free-text entries (with and without a time, edited later), pinned entries (dragged to a
// place) and entries at the same second (dragged to change their order). Marks made elsewhere (the API, like another
// window) appear live; a detection dragged from the alert list onto the graphic is added.
import { test, expect, Hg } from '../lib/fixtures';
import { menuPick, tlEntries, tlBoxes, TlEntry, expectToast } from '../lib/ui';

const fmt = (us: number) => new Date(Math.floor(us / 1000)).toISOString().slice(0, 19).replace('T', ' ');

async function span(hg: Hg): Promise<string> {
  return hg.pane().locator('[data-testid="timeline-svg"] g[data-key="hdr"]').evaluate((g) => [...g.querySelectorAll('text')].map((t) => t.textContent).join(' | '));
}
const order = (es: TlEntry[], axis: 'y' | 'x' = 'y') => [...es].sort((a, b) => a[axis] - b[axis]).map((e) => e.key);
async function layoutTo(hg: Hg, l: 'vertical' | 'horizontal' | 'boxes') {
  await hg.pane().getByTestId(`layout-${l}`).click();
  await expect(hg.pane().getByTestId(`layout-${l}`)).toHaveClass(/on/);
}
async function count(hg: Hg, text: string) {
  await expect(hg.pane().getByTestId('tl-count')).toHaveText(text);
}

test.describe('Dynamic Hayabusa Timeline', () => {
  test('later, earlier, middle, remove the earliest: order, span and phase boxes adjust (3 layouts)', async ({ hg }) => {
    test.setTimeout(300_000);
    const rows = (await hg.api('discover.search', { query: 'Level >= high', lang: 'kql', filters: [], offset: 0, limit: 600, sort_field: '', sort_dir: 'asc', tz_offset_min: 0 })).rows as any[];
    const pick = (f: number) => rows[Math.min(rows.length - 1, Math.floor(rows.length * f))];
    const [EARLY, MID, LATE, LATER] = [rows[0], pick(0.3), pick(0.6), rows[rows.length - 1]];
    expect(new Set([EARLY.ts, MID.ts, LATE.ts, LATER.ts]).size).toBe(4);
    const k = (r: any) => `a${r.id}`;
    const pane = await hg.view('investigation');
    await count(hg, '0 detections');

    // 1. a late event
    await hg.api('inv.mark', { ids: [LATE.id], phase: 'Execution' });
    await count(hg, '1 detection');
    expect(order(await tlEntries(hg.page))).toEqual([k(LATE)]);
    // 2. a later one goes after it
    await hg.api('inv.mark', { ids: [LATER.id], phase: 'Lateral Movement' });
    await count(hg, '2 detections');
    let es = await tlEntries(hg.page);
    expect(order(es)).toEqual([k(LATE), k(LATER)]);
    const yLate = es.find((e) => e.key === k(LATE))!.y;
    const span2 = await span(hg);
    expect(span2).toContain(fmt(LATE.ts).slice(0, 10));
    // 3. an EARLIER one: first, the others move down, the span starts earlier
    await hg.api('inv.mark', { ids: [EARLY.id], phase: 'Initial Access' });
    await count(hg, '3 detections');
    es = await tlEntries(hg.page);
    expect(order(es)).toEqual([k(EARLY), k(LATE), k(LATER)]);
    expect(es.find((e) => e.key === k(LATE))!.y, 'the later entries moved down').toBeGreaterThan(yLate);
    expect(await span(hg)).toContain(fmt(EARLY.ts).slice(0, 10));
    await hg.shot('vertical-earlier-event-added');
    await layoutTo(hg, 'boxes');
    expect((await tlBoxes(hg.page)).map((b) => b.key)).toEqual(['Initial Access', 'Execution', 'Lateral Movement']);
    await layoutTo(hg, 'horizontal');
    expect(order(await tlEntries(hg.page), 'x')).toEqual([k(EARLY), k(LATE), k(LATER)]);
    await layoutTo(hg, 'vertical');
    // 4. one in the middle
    await hg.api('inv.mark', { ids: [MID.id], phase: 'Persistence' });
    await count(hg, '4 detections');
    expect(order(await tlEntries(hg.page))).toEqual([k(EARLY), k(MID), k(LATE), k(LATER)]);
    await layoutTo(hg, 'boxes');
    expect((await tlBoxes(hg.page)).map((b) => b.key)).toEqual(['Initial Access', 'Persistence', 'Execution', 'Lateral Movement']);
    await hg.shot('boxes-middle-event-added');
    await layoutTo(hg, 'horizontal');
    expect(order(await tlEntries(hg.page), 'x')).toEqual([k(EARLY), k(MID), k(LATE), k(LATER)]);
    await hg.shot('horizontal-four-events');
    await layoutTo(hg, 'vertical');
    // 5. remove the earliest (its entry menu): the span starts at the middle one, its box is gone
    await pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="${k(EARLY)}"]`).click({ button: 'right' });
    await menuPick(hg.page, ['Remove from timeline']);
    await count(hg, '3 detections');
    expect(order(await tlEntries(hg.page))).toEqual([k(MID), k(LATE), k(LATER)]);
    const s5 = await span(hg);
    expect(s5).toContain(fmt(MID.ts).slice(0, 10));
    expect(s5).not.toContain(fmt(EARLY.ts).slice(0, 10));
    await layoutTo(hg, 'boxes');
    // the phase mark stays (removing from the timeline keeps it) but the box lists only timeline entries
    expect((await tlBoxes(hg.page)).map((b) => b.key)).toEqual(['Persistence', 'Execution', 'Lateral Movement']);
    await layoutTo(hg, 'vertical');
    await hg.shot('vertical-earliest-removed');
  });

  test('free-text entries, pinned entries and same-time order adjust the same way', async ({ hg }) => {
    test.setTimeout(300_000);
    const rows = (await hg.api('discover.search', { query: 'Level >= high', lang: 'kql', filters: [], offset: 0, limit: 600, sort_field: '', sort_dir: 'asc', tz_offset_min: 0 })).rows as any[];
    const A = rows[Math.floor(rows.length * 0.2)], B = rows[Math.floor(rows.length * 0.7)];
    await hg.api('inv.mark', { ids: [A.id], phase: 'Execution' });
    await hg.api('inv.mark', { ids: [B.id], phase: 'Exfiltration' });
    const pane = await hg.view('investigation');
    await count(hg, '2 detections');

    // a free-text entry before everything (UI dialog)
    const add = async (ts: string, title: string, phase: string, host = '') => {
      await pane.getByRole('button', { name: '+ Entry' }).click();
      const dlg = hg.page.getByRole('dialog', { name: /timeline entry/ });
      await dlg.getByLabel(/^Time/).fill(ts);
      if (phase) await dlg.getByLabel('Phase').selectOption(phase);
      await dlg.getByLabel('Title').fill(title);
      await dlg.getByLabel('Host').fill(host);
      await dlg.getByRole('button', { name: /^(Add|Save)$/ }).click();
      await expect(dlg).toHaveCount(0);
    };
    await add(fmt(A.ts - 3600e6), 'Phishing mail with invoice.docm received', 'Initial Access', 'MAIL01');
    await count(hg, '2 detections + 1 note');
    let es = await tlEntries(hg.page);
    const manual = (await hg.api('inv.list')).manual as any[];
    const m1 = `m${manual[0].id}`;
    expect(order(es)).toEqual([m1, `a${A.id}`, `a${B.id}`]);
    await layoutTo(hg, 'boxes');
    expect((await tlBoxes(hg.page))[0].key).toBe('Initial Access');
    await layoutTo(hg, 'vertical');
    // an entry without a time goes last
    await add('', 'User interview: clicked the link', '');
    es = await tlEntries(hg.page);
    const m2 = `m${(await hg.api('inv.list')).manual.find((m: any) => m.title.startsWith('User interview')).id}`;
    expect(order(es).at(-1)).toBe(m2);
    // edit the first one's time to after B: it moves to the end of the dated entries
    await pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="${m1}"]`).click({ button: 'right' });
    await menuPick(hg.page, ['Edit time, host…']);
    const dlg = hg.page.getByRole('dialog', { name: 'Edit timeline entry' });
    await dlg.getByLabel(/^Time/).fill(fmt(B.ts + 60e6));
    await dlg.getByRole('button', { name: 'Save' }).click();
    await expect.poll(async () => order(await tlEntries(hg.page))).toEqual([`a${A.id}`, `a${B.id}`, m1, m2]);
    await hg.shot('manual-entries');

    // pin: drag A below B (vertical layout): A keeps its new place instead of its time
    es = await tlEntries(hg.page);
    const ga = pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="a${A.id}"]`);
    const gb = pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="a${B.id}"]`);
    // the entry's own box (its hit rectangle), not the group's, whose lines and labels reach further
    const ba = (await ga.locator('rect.hit').boundingBox())!, bb = (await gb.locator('rect.hit').boundingBox())!;
    await hg.page.mouse.move(ba.x + 60, ba.y + ba.height / 2);
    await hg.page.mouse.down();
    for (let i = 1; i <= 10; i++) await hg.page.mouse.move(ba.x + 60, ba.y + ba.height / 2 + ((bb.y + bb.height * 0.8 - ba.y - ba.height / 2) * i) / 10);
    await hg.page.mouse.up();
    await expectToast(hg.page, 'Pinned');
    // a pin changes no count: wait for the re-layout itself
    await expect.poll(async () => order(await tlEntries(hg.page)).slice(0, 2)).toEqual([`a${B.id}`, `a${A.id}`]);
    expect((await hg.api('inv.list')).marks.find((m: any) => m.alert_id === A.id).pin).not.toBeNull();
    // a new event earlier than everything still goes first; the pinned one keeps its place relative to B
    const E = rows[0];
    await hg.api('inv.mark', { ids: [E.id], phase: 'Initial Access' });
    await count(hg, '3 detections + 2 notes');
    es = await tlEntries(hg.page);
    expect(order(es).slice(0, 3)).toEqual([`a${E.id}`, `a${B.id}`, `a${A.id}`]);
    // unpin: back to its time
    await ga.click({ button: 'right' });
    await menuPick(hg.page, ['Unpin (back to its time)']);
    await expect.poll(async () => order(await tlEntries(hg.page)).slice(0, 3)).toEqual([`a${E.id}`, `a${A.id}`, `a${B.id}`]);
    await hg.shot('pinned-and-unpinned');

    // two entries at the same second: drag the second above the first to change their order
    const same = fmt(B.ts + 3600e6);
    await add(same, 'Same second: first', 'Impact');
    await add(same, 'Same second: second', 'Impact');
    const ms = (await hg.api('inv.list')).manual as any[];
    const s1 = `m${ms.find((m) => m.title === 'Same second: first').id}`, s2 = `m${ms.find((m) => m.title === 'Same second: second').id}`;
    es = await tlEntries(hg.page);
    let o = order(es);
    expect(o.indexOf(s1)).toBe(o.indexOf(s2) - 1);
    const g2 = pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="${s2}"]`);
    const g1 = pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="${s1}"]`);
    const b2 = (await g2.locator('rect.hit').boundingBox())!, b1 = (await g1.locator('rect.hit').boundingBox())!;
    await hg.page.mouse.move(b2.x + 60, b2.y + b2.height / 2);
    await hg.page.mouse.down();
    for (let i = 1; i <= 10; i++) await hg.page.mouse.move(b2.x + 60, b2.y + b2.height / 2 + ((b1.y + 4 - b2.y - b2.height / 2) * i) / 10);
    await hg.page.mouse.up();
    await expect.poll(async () => { const x = order(await tlEntries(hg.page)); return x.indexOf(s2) - x.indexOf(s1); }, { message: 'the second is now before the first' }).toBe(-1);
    await hg.shot('same-second-reordered');
  });

  test('a detection dragged from the alert list onto the graphic is added; marks from another window appear live', async ({ hg }) => {
    const pane = await hg.view('investigation');
    await expect(pane.getByTestId('list-count')).not.toContainText('…');
    const first = pane.getByRole('listbox', { name: 'Detections' }).locator('[role="option"]').first();
    await first.dragTo(pane.getByRole('region', { name: /Timeline graphic/ }));
    await count(hg, '1 detection');
    // another window (here: the API with another origin) marks something: it appears without reload
    const [r] = (await hg.api('discover.search', { query: 'Level:crit', lang: 'kql', filters: [], offset: 0, limit: 1 })).rows;
    await hg.api('inv.mark', { ids: [r.id], phase: 'Credential Access' });
    await count(hg, '2 detections');
    await hg.shot('dragged-and-live');
  });
});
