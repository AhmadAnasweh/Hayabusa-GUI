// UI helpers shared by the specs: the right-click menu, the Search page, the Hayabusa Timeline graphic.
import type { Locator, Page } from '@playwright/test';
import * as fs from 'fs';
import { expect, Hg } from './fixtures';

/** A menu item by its label (exact), in the main menu (level 0) or an open submenu (level 1, 2...). */
export function menuItem(page: Page, label: string | RegExp, level = 0): Locator {
  const box = level === 0 ? page.getByTestId('context-menu') : page.locator('.ctx.sub').nth(level - 1);
  const lbl = typeof label === 'string' ? page.locator('.lbl').getByText(label, { exact: true }) : page.locator('.lbl').getByText(label);
  return box.locator('button[role="menuitem"]').filter({ has: lbl });
}

/** Pick a path in the open right-click menu: ['Mark as phase', 'Initial Access']. */
export async function menuPick(page: Page, path: (string | RegExp)[]) {
  await expect(page.getByTestId('context-menu')).toBeVisible();
  for (let i = 0; i < path.length; i++) {
    const it = menuItem(page, path[i], i);
    await expect(it, `menu item ${String(path[i])}`).toBeVisible();
    if (i < path.length - 1) {
      await it.hover();
      await expect(page.locator('.ctx.sub').nth(i)).toBeVisible();
    } else await it.click();
  }
  await expect(page.getByTestId('context-menu')).toHaveCount(0);
}

/** Answer the app's text dialog (notes, custom phase names, saved search names). */
export async function answerDialog(page: Page, text: string) {
  const dlg = page.locator('.modal.dlg');
  await expect(dlg).toBeVisible();
  const field = dlg.locator('textarea, input[type="text"]').first();
  await field.fill(text);
  await dlg.locator('button.primary').click();
  await expect(dlg).toHaveCount(0);
}

export async function expectToast(page: Page, text: string | RegExp, kind: 'ok' | 'error' | 'info' = 'ok') {
  await expect(page.locator(`.toast.${kind}`)).toContainText(text);
}

/** Run a query on the Search page and wait for the hit count. Returns the count. */
export async function search(hg: Hg, q: string, lang: 'kql' | 'lucene' = 'kql'): Promise<number> {
  const pane = await hg.view('search');
  await pane.getByRole('group', { name: 'Query language' }).getByRole('button', { name: lang === 'kql' ? 'KQL' : 'Lucene', exact: true }).click();
  const input = pane.getByTestId('query-input');
  await input.click();
  await input.fill(q);
  await input.press('Escape'); // close suggestions so Enter submits
  await submitAndWait(hg, () => input.press('Enter'));
  return hitCount(hg);
}

/** Do something that runs a search and wait for that search's answer (the old count may still show until then). */
export async function submitAndWait(hg: Hg, act: () => Promise<unknown>) {
  const done = hg.page.waitForResponse((r) => r.url().endsWith('/api/discover.search') && (r.request().postData() ?? '').includes('"histogram":true'), { timeout: 60_000 });
  await act();
  await done;
}

/** The settled hit count of the Search page. */
export async function hitCount(hg: Hg): Promise<number> {
  const pane = hg.pane();
  const hc = pane.getByTestId('hit-count');
  await hg.page.waitForTimeout(150); // let a search that was just started show its "updating" state
  await expect(hc).not.toHaveText('…', { timeout: 60_000 });
  await expect(pane.locator('.hist .hh', { hasText: 'updating' })).toHaveCount(0, { timeout: 60_000 });
  return Number((await hc.locator('b').innerText()).replace(/,/g, ''));
}

/** A results row of the Search page by index (rendered rows only). */
export function row(hg: Hg, i: number): Locator {
  return hg.pane().locator(`.rt .row[data-row="${i}"]`);
}

/** The same rows through the API (ids in the UI's default order: newest first). */
export async function apiRows(hg: Hg, query: string, n = 20, extra: Record<string, unknown> = {}): Promise<any[]> {
  const r = await hg.api('discover.search', { query, lang: 'kql', filters: [], from_ts: null, to_ts: null, ids: null, sort_field: '', sort_dir: 'desc', tz_offset_min: 0, offset: 0, limit: n, histogram: false, ...extra });
  return r.rows;
}

export async function marks(hg: Hg): Promise<Record<number, any>> {
  const l = await hg.api('inv.list');
  return Object.fromEntries((l.marks ?? []).map((m: any) => [m.alert_id, m]));
}

export type TlEntry = { key: string; label: string; x: number; y: number; fills: string[] };

/** The Hayabusa Timeline graphic's entries in document order, with their positions (after animations). */
export async function tlEntries(page: Page): Promise<TlEntry[]> {
  const svg = page.locator('.pane.active [data-testid="timeline-svg"]');
  await svg.waitFor();
  await page.waitForTimeout(600); // the re-layout animates for 450 ms
  return svg.evaluate((s) =>
    [...s.querySelectorAll<SVGGElement>('g.it.entry')]
      .filter((g) => !(g.dataset.key ?? '').startsWith('box:'))
      .map((g) => {
        const m = /translate\(([-\d.]+)px,\s*([-\d.]+)px\)/.exec(g.style.transform) ?? ['', '0', '0'];
        const fills = [...g.querySelectorAll('[fill]')].map((e) => (e.getAttribute('fill') ?? '').toLowerCase()).filter((f) => f.startsWith('#'));
        return { key: g.dataset.key ?? '', label: g.getAttribute('aria-label') ?? '', x: Number(m[1]), y: Number(m[2]), fills };
      }),
  );
}

/** Phase boxes of the "Boxes" layout in document order. */
export async function tlBoxes(page: Page): Promise<{ key: string; x: number; y: number }[]> {
  const svg = page.locator('.pane.active [data-testid="timeline-svg"]');
  await page.waitForTimeout(600);
  return svg.evaluate((s) =>
    [...s.querySelectorAll<SVGGElement>('g.it')]
      .filter((g) => (g.dataset.key ?? '').startsWith('box:'))
      .map((g) => {
        const m = /translate\(([-\d.]+)px,\s*([-\d.]+)px\)/.exec(g.style.transform) ?? ['', '0', '0'];
        return { key: (g.dataset.key ?? '').slice(4), x: Number(m[1]), y: Number(m[2]) };
      }),
  );
}

/** Whether the antivirus web protection replaced answers (environment, not an app bug: see TEST_REPORT). */
export async function avBlocked(page: Page): Promise<boolean> {
  return (await page.locator('header button', { hasText: 'Antivirus blocked' }).count()) > 0;
}

/** Scroll the Detection timeline so that `lane` is in view (markers are drawn and listed for visible lanes only). */
export async function revealLane(page: Page, lane: string) {
  const pane = page.locator('.pane.active');
  const t = await page.evaluate(() => (window as any).__socTimeline);
  const i = (t?.lanes ?? []).indexOf(lane);
  if (i < 0) return;
  await pane.locator('.tl').evaluate((el, y) => (el.scrollTop = Math.max(0, y - el.clientHeight / 2)), t.axisH + i * t.laneH);
  await page.waitForTimeout(300);
}

/** Export the timeline: open the dialog and press one format of one version ("mine" or "full"). */
export async function exportTimeline(hg: Hg, version: 'mine' | 'full', format: string): Promise<{ name: string; buf: Buffer }> {
  await hg.pane().getByTestId('tl-export').click();
  const dlg = hg.page.getByTestId('export-dialog');
  const b = dlg.getByTestId(`export-${version}-${format}`);
  await expect(b).toBeEnabled({ timeout: 30_000 });
  const dl = hg.page.waitForEvent('download');
  await b.click();
  const d = await dl;
  const buf = fs.readFileSync((await d.path())!);
  await dlg.getByRole('button', { name: 'Close' }).click();
  await expect(dlg).toHaveCount(0);
  return { name: d.suggestedFilename(), buf };
}

export type Box = { x: number; y: number; width: number; height: number };
/** The mouse area of a timeline entry (after the layout animation). */
export async function entryBox(hg: Hg, key: string): Promise<Box> {
  await hg.page.waitForTimeout(500);
  return (await hg.pane().locator(`[data-testid="timeline-svg"] g.it.entry[data-key="${key}"] rect.hit`).boundingBox())!;
}
/** Press, move in steps, release: a drag as a hand does it. */
export async function dragMouse(page: Page, from: { x: number; y: number }, to: { x: number; y: number }, opts: { shift?: boolean; hold?: () => Promise<void> } = {}) {
  await page.mouse.move(from.x, from.y);
  if (opts.shift) await page.keyboard.down('Shift');
  await page.mouse.down();
  for (let i = 1; i <= 12; i++) await page.mouse.move(from.x + ((to.x - from.x) * i) / 12, from.y + ((to.y - from.y) * i) / 12);
  if (opts.hold) await opts.hold();
  await page.mouse.up();
  if (opts.shift) await page.keyboard.up('Shift');
}
