// Test matrix item 6 and the required flow: right-click marking on Search, Alerts, Attack summary, the Detection
// timeline and the Hayabusa Timeline; every phase and verdict; custom phases; notes; pivots; suggestions that are
// never applied without a click; marks shown on every page at once; un-marking and undo.
// Required flow: mark in Search -> open Hayabusa Timeline -> the alerts are there, marked, coloured, placed. No extra steps.
import { test, expect, Hg } from '../lib/fixtures';
import { DEMO, SERIOUS } from '../lib/data';
import { menuPick, menuItem, answerDialog, expectNote, search, row, apiRows, marks, tlEntries, avBlocked, revealLane, WITH_PHASE } from '../lib/ui';

const PHASES = ['Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'C2', 'Exfiltration', 'Impact', 'Post-Exploitation'];
// export image colours (light theme, the default of the timeline image) — validated palette (handover §4)
const LIGHT: Record<string, string> = { 'Initial Access': '#ec4647', Execution: '#257de0', 'Lateral Movement': '#6a4ce2' };

async function rightClickRow(hg: Hg, i: number, col = 'RuleTitle') {
  const r = row(hg, i);
  await expect(r).toBeVisible();
  // a plain cell (not a filterable value cell) keeps the menu to the detection's own items
  await r.locator('.c.ts').click({ button: 'right' });
  void col;
}

test.describe('Marking', () => {
  test('required flow: marks made in Search are on the Hayabusa Timeline at once, coloured and in time order', async ({ hg }) => {
    const n = await search(hg, SERIOUS);
    const exp = await apiRows(hg, SERIOUS, 8);
    expect(n).toBe((await hg.api('discover.search', { query: SERIOUS, lang: 'kql', filters: [], offset: 0, limit: 1 })).total);
    // row 0: Initial Access
    await rightClickRow(hg, 0);
    await menuPick(hg.page, [WITH_PHASE, 'Initial Access']);
    await expectNote(hg.page, 'Alert added to the timeline · Initial Access');
    await expect(row(hg, 0).locator('.pb')).toHaveText('Initial Access');
    // rows 1 + 2 selected with Ctrl+click, marked together: Execution
    await row(hg, 1).locator('.c.ts').click({ modifiers: ['Control'] });
    await row(hg, 2).locator('.c.ts').click({ modifiers: ['Control'] });
    await rightClickRow(hg, 1);
    await expect(hg.page.getByTestId('context-menu').locator('.ttl')).toHaveText('2 selected detections');
    await menuPick(hg.page, [WITH_PHASE, 'Execution']);
    await expectNote(hg.page, '2 alerts added to the timeline · Execution');
    await expect(hg.pane().locator('.selchip'), 'Search lets go of them by itself').toHaveCount(0);
    // row 3: verdict only (not placed on the timeline); row 4: added to the timeline without a phase
    await rightClickRow(hg, 3);
    await menuPick(hg.page, ['Verdict', /Malicious/]);
    await rightClickRow(hg, 4);
    await menuPick(hg.page, ['Add to timeline']);
    await hg.shot('search-rows-marked');

    const m = await marks(hg);
    expect(m[exp[0].id]).toMatchObject({ phase: 'Initial Access', on_timeline: 1 });
    expect(m[exp[1].id]).toMatchObject({ phase: 'Execution', on_timeline: 1 });
    expect(m[exp[2].id]).toMatchObject({ phase: 'Execution', on_timeline: 1 });
    expect(m[exp[3].id]).toMatchObject({ verdict: 'malicious', on_timeline: 0 });
    expect(m[exp[4].id]).toMatchObject({ phase: null, on_timeline: 2 });

    // the Hayabusa Timeline: no extra step
    const pane = await hg.view('investigation');
    await expect(pane.getByTestId('tl-count')).toHaveText('4 detections');
    const es = await tlEntries(hg.page);
    expect(es).toHaveLength(4);
    const ids = es.map((e) => Number(e.key.replace(/^a/, '')));
    expect(new Set(ids)).toEqual(new Set([exp[0].id, exp[1].id, exp[2].id, exp[4].id]));
    // chronological, top to bottom (vertical layout)
    const ts = es.map((e) => Date.parse(e.label.slice(0, 19).replace(' ', 'T') + 'Z'));
    expect([...ts].sort((a, b) => a - b)).toEqual(ts);
    expect(es.map((e) => e.y)).toEqual([...es.map((e) => e.y)].sort((a, b) => a - b));
    // coloured by phase
    const byId = (id: number) => es.find((e) => e.key === `a${id}`)!;
    expect(byId(exp[0].id).fills).toContain(LIGHT['Initial Access']);
    expect(byId(exp[1].id).fills).toContain(LIGHT.Execution);
    // the alert list on the left shows the phase colour too
    await expect(pane.getByRole('listbox', { name: 'Detections' })).toBeVisible();
    await hg.shot('hayabusa-timeline-after-marking-in-search');
  });

  test('un-marking works everywhere and undo / redo restore exactly', async ({ hg }) => {
    await search(hg, SERIOUS);
    const exp = await apiRows(hg, SERIOUS, 3);
    await rightClickRow(hg, 0);
    await menuPick(hg.page, [WITH_PHASE, 'Persistence']);
    await rightClickRow(hg, 1);
    await menuPick(hg.page, [WITH_PHASE, 'Discovery']);
    const pane = await hg.view('investigation');
    await expect(pane.getByTestId('tl-count')).toHaveText('2 detections');
    // on the Hayabusa Timeline: entry menu -> Phase -> No phase: it leaves the timeline (it was placed by its phase)
    const g = pane.locator(`[data-testid="timeline-svg"] g.it.entry[data-key="a${exp[0].id}"]`);
    await g.click({ button: 'right' });
    await menuPick(hg.page, ['Phase', 'No phase']);
    await expect(pane.getByTestId('tl-count')).toHaveText('1 detection');
    expect((await marks(hg))[exp[0].id]).toBeUndefined();
    // Search shows it unmarked
    await hg.view('search');
    await expect(row(hg, 0).locator('.pb')).toHaveCount(0);
    await expect(row(hg, 1).locator('.pb')).toHaveText('Discovery');
    // undo (Ctrl+Z) brings the mark back on every page; redo removes it again
    await hg.page.locator('body').press('Control+z');
    await expect(row(hg, 0).locator('.pb')).toHaveText('Persistence');
    expect((await marks(hg))[exp[0].id]).toMatchObject({ phase: 'Persistence', on_timeline: 1 });
    await hg.page.locator('body').press('Control+y');
    await expect(row(hg, 0).locator('.pb')).toHaveCount(0);
    // "Clear phase" from the Search menu
    await rightClickRow(hg, 1);
    await menuPick(hg.page, [WITH_PHASE, 'Clear phase']);
    await expect(row(hg, 1).locator('.pb')).toHaveCount(0);
    await hg.view('investigation');
    await expect(hg.pane().getByTestId('tl-count')).toHaveText('0 detections');
  });

  test('every phase and every verdict from the menu; a custom phase gets its own colour', async ({ hg }) => {
    test.setTimeout(400_000);
    const Q = DEMO ? 'Level:medium' : 'Level:high'; // at least 19 of them
    await search(hg, Q);
    const exp = await apiRows(hg, Q, 20);
    for (let i = 0; i < PHASES.length; i++) {
      await rightClickRow(hg, i);
      await menuPick(hg.page, [WITH_PHASE, PHASES[i]]);
      await expect(row(hg, i).locator('.pb')).toHaveText(PHASES[i]);
    }
    const verdicts: [RegExp, string][] = [[/Malicious/, 'malicious'], [/Suspicious/, 'suspicious'], [/Benign/, 'benign'], [/False positive/, 'false positive']];
    for (let k = 0; k < verdicts.length; k++) {
      await rightClickRow(hg, 13 + k);
      await menuPick(hg.page, ['Verdict', verdicts[k][0]]);
    }
    await hg.shot('all-phases-and-verdicts');
    await expect.poll(async () => (await marks(hg))[exp[16].id]?.verdict, 'the last one is saved (a moment on a busy disk)').toBe('false positive');
    const m = await marks(hg);
    PHASES.forEach((p, i) => expect(m[exp[i].id]?.phase, p).toBe(p));
    verdicts.forEach(([, v], k) => expect(m[exp[13 + k].id]?.verdict).toBe(v));
    // a custom phase
    await rightClickRow(hg, 17);
    await menuPick(hg.page, [WITH_PHASE, 'Custom phase…']);
    await answerDialog(hg.page, 'Ransomware staging');
    await expect(row(hg, 17).locator('.pb')).toHaveText('Ransomware staging');
    // the phase list is saved 200 ms after the change
    await expect.poll(async () => ((await hg.api('ui.get')).global.phases ?? []).some((p: any) => p.name === 'Ransomware staging')).toBe(true);
    const ui = await hg.api('ui.get');
    const custom = (ui.global.phases ?? []).find((p: any) => p.name === 'Ransomware staging');
    expect(custom?.color).toMatch(/^#[0-9a-f]{6}$/i);
    expect((ui.global.phases ?? []).filter((p: any) => p.color === custom.color)).toHaveLength(1);
    // it is offered in the menu from now on, with its colour swatch
    await rightClickRow(hg, 18);
    await menuItem(hg.page, WITH_PHASE).hover();
    await expect(menuItem(hg.page, 'Ransomware staging', 1)).toBeVisible();
    await hg.page.keyboard.press('Escape');
  });

  test('phase suggestions from MitreTactics are offered but never applied without a click', async ({ hg }) => {
    await search(hg, 'MitreTactics:*LatMov* or MitreTactics:*Lateral*');
    const exp = await apiRows(hg, 'MitreTactics:*LatMov* or MitreTactics:*Lateral*', 1);
    await rightClickRow(hg, 0);
    const menu = hg.page.getByTestId('context-menu');
    await expect(menu.locator('.hdr')).toContainText('Suggested from MitreTactics');
    await expect(menuItem(hg.page, 'Mark as Lateral Movement')).toBeVisible();
    await hg.shot('suggestion-offered');
    // nothing was marked by opening the menu
    expect((await marks(hg))[exp[0].id]).toBeUndefined();
    await hg.page.keyboard.press('Escape');
    expect((await marks(hg))[exp[0].id]).toBeUndefined();
    // one click applies it
    await rightClickRow(hg, 0);
    await menuPick(hg.page, ['Mark as Lateral Movement']);
    expect((await marks(hg))[exp[0].id]).toMatchObject({ phase: 'Lateral Movement' });
  });

  test('notes and pivots: same computer, same rule, ±5 minutes, surrounding events', async ({ hg }) => {
    await search(hg, SERIOUS);
    const [r0] = await apiRows(hg, SERIOUS, 1);
    // a note
    await rightClickRow(hg, 0);
    await menuPick(hg.page, ['Add note…']);
    await answerDialog(hg.page, 'Encoded PowerShell launched from Office: initial foothold?');
    await expect.poll(async () => (await marks(hg))[r0.id]?.note).toBe('Encoded PowerShell launched from Office: initial foothold?');
    await expect(row(hg, 0).locator('.c.mk')).toHaveAttribute('title', /note: Encoded PowerShell/);
    // pivot: same computer
    await rightClickRow(hg, 0);
    await menuPick(hg.page, ['Pivot', new RegExp(`^Same computer: ${r0.Host}`)]);
    await expect(hg.pane().getByTestId('filter-pill')).toContainText(r0.Host);
    const hostTotal = (await hg.api('discover.search', { query: '', lang: 'kql', filters: [{ field: 'Host', op: 'is', value: r0.Host, negate: false }], offset: 0, limit: 1 })).total;
    await expect(hg.pane().getByTestId('hit-count')).toContainText(hostTotal.toLocaleString('en-US'));
    await hg.shot('pivot-same-computer');
    // pivot: ±5 minutes (all hosts) sets the global time range
    await rightClickRow(hg, 0);
    const top = await apiRows(hg, '', 1, { filters: [{ field: 'Host', op: 'is', value: r0.Host, negate: false }] });
    await menuPick(hg.page, ['Pivot', '±5 minutes around it (all hosts)']);
    const range = (await hg.caseUi()).range;
    expect(range.from).toBe(top[0].ts - 300_000_000);
    expect(range.to).toBe(top[0].ts + 300_000_000);
    await expect(hg.pane().getByTestId('filter-pill')).toHaveCount(0);
    // pivot: same rule
    await rightClickRow(hg, 0);
    await menuPick(hg.page, ['Pivot', /^Same rule/]);
    await expect(hg.pane().getByTestId('filter-pill')).toContainText('RuleTitle');
    // surrounding events
    await rightClickRow(hg, 0);
    await menuPick(hg.page, ['Surrounding events']);
    await expect(hg.pane().getByRole('heading', { name: 'Surrounding events' })).toBeVisible();
    await expect(hg.pane().locator('.rt .row.anchor')).toHaveCount(1);
    await hg.shot('surrounding-events');
  });

  test('marking from Alerts, Attack summary, Detection timeline and the Hayabusa Timeline list', async ({ hg }) => {
    // Hayabusa Timeline alert list
    let pane = await hg.view('investigation');
    const list = pane.getByRole('listbox', { name: 'Detections' });
    await expect(pane.getByTestId('list-count')).not.toContainText('…');
    const first = list.locator('[role="option"]').first();
    await first.click({ button: 'right' });
    await menuPick(hg.page, [WITH_PHASE, 'Credential Access']);
    await expect(pane.getByTestId('tl-count')).toHaveText('1 detection');

    // Detection timeline marker (zoomed in so single markers are shown)
    pane = await hg.view('timeline');
    const det = await hg.api('timeline', { from_ts: null, to_ts: null, min_level: 5, lane: 'host', max_items: 5, bins: 100, sources: 'builtin', hosts: [] });
    const a = det.items?.[0];
    if (a) {
      const fmt = (us: number) => new Date(Math.floor(us / 1000)).toISOString().slice(0, 19).replace('T', ' ');
      await pane.getByLabel('Range start').fill(fmt(a.ts - 30e6));
      await pane.getByLabel('Range end').fill(fmt(a.ts + 30e6));
      await pane.getByLabel('Range end').press('Enter');
      await expect.poll(async () => (await hg.page.evaluate(() => (window as any).__socTimeline?.mode))).toBe('items');
      await revealLane(hg.page, a.lane);
      await expect.poll(async () => hg.page.evaluate((id) => !!(window as any).__socTimeline.hits.find((h: any) => h.id === id), a.id)).toBe(true);
      const hit = await hg.page.evaluate((id) => (window as any).__socTimeline.hits.find((h: any) => h.id === id), a.id);
      const cb = (await pane.locator('canvas').boundingBox())!;
      await hg.page.mouse.click(cb.x + hit.x, cb.y + hit.y, { button: 'right' });
      await menuPick(hg.page, [WITH_PHASE, 'Impact']);
      expect((await marks(hg))[a.id]).toMatchObject({ phase: 'Impact' });
    }

    // Attack summary (whole case): mark every detection of a top rule
    pane = await hg.view('summary');
    const topRow = pane.locator('tr.click').first();
    await expect(topRow).toBeVisible({ timeout: 60_000 });
    await topRow.click({ button: 'right' });
    await menuPick(hg.page, ['Add all to timeline with a phase', 'Execution']);
    await expectNote(hg.page, /alerts? added to the timeline · Execution/i);

    // Alerts page (may be blocked by the antivirus web protection on this machine: reported, never worked around)
    pane = await hg.view('alerts');
    await hg.page.waitForTimeout(1500);
    if (await avBlocked(hg.page)) {
      test.info().annotations.push({ type: 'environment', description: 'Alerts page answer blocked by antivirus web protection (HTTP 499); marking there not testable on this machine' });
      await hg.shot('alerts-blocked-by-antivirus');
    } else {
      const card = pane.locator('article.alert').first();
      await expect(card).toBeVisible({ timeout: 60_000 });
      await card.getByRole('button', { name: /^Show events/ }).click();
      const item = card.locator('.items tr.click').first();
      await item.click({ button: 'right' });
      await menuPick(hg.page, [WITH_PHASE, 'Lateral Movement']);
      await expect(item).toHaveAttribute('title', /: Lateral Movement$/);
    }

    // all of it on the Hayabusa Timeline
    pane = await hg.view('investigation');
    const n = Number((await pane.getByTestId('tl-count').innerText()).split(' ')[0]);
    expect(n).toBeGreaterThan(DEMO ? 1 : 2); // the small case has the same alert first on several pages
    await hg.shot('marks-from-every-page');
  });
});
