// Test matrix items 4 and 10: one global store. A time range, a query, filters or a mark changed on one page show up
// on every other page and in other tabs / windows at once; "Open in new window" opens real browser windows (a whole
// page, or one panel of the Hayabusa Timeline) that stay in sync, and their position and size are remembered.
import { test, expect, Hg } from '../lib/fixtures';
import type { Page } from '@playwright/test';
import { search, hitCount, row, menuPick, WITH_PHASE, pickTheme } from '../lib/ui';
import { COUNTS } from '../lib/data';

async function paneOf(p: Page, view: string) {
  await p.locator(`nav button[data-view="${view}"]`).click();
  const pane = p.locator(`.pane.active[data-view="${view}"]`);
  await pane.waitFor();
  return pane;
}

test.describe('Global sync and multi-window', () => {
  test('range, query, filters and marks changed in one tab appear in the other tab and on every page', async ({ hg }) => {
    const B = await hg.newPage();
    const bSearch = await paneOf(B, 'search');
    await expect(bSearch.getByTestId('hit-count')).toContainText(COUNTS.all.toLocaleString('en-US'));
    // A: time range by preset on the Detection timeline
    const a = await hg.view('timeline');
    const t0 = Date.now();
    await a.getByRole('button', { name: 'Last 7d', exact: true }).click();
    const r = (await hg.caseUi()).range;
    const exp = (await hg.api('discover.search', { query: '', lang: 'kql', filters: [], from_ts: r.from, to_ts: r.to, offset: 0, limit: 1 })).total;
    await expect(bSearch.getByTestId('hit-count')).toContainText(exp.toLocaleString('en-US'), { timeout: 10_000 });
    test.info().annotations.push({ type: 'measure', description: `range change visible in the other tab after ${Date.now() - t0} ms` });
    await expect(B.locator('header').getByTestId('timepicker')).toContainText(/\d{4}-\d{2}-\d{2}/);
    // A: query on the Search page -> B's query bar and count
    await a.getByRole('button', { name: 'All', exact: true }).click();
    await search(hg, 'Level:high');
    await expect(bSearch.getByTestId('query-input')).toHaveValue('Level:high');
    await expect(bSearch.getByTestId('hit-count')).toContainText(COUNTS.high.toLocaleString('en-US'));
    // B: a filter pill -> A
    await bSearch.getByTestId('add-filter').click();
    const dlg = B.getByRole('dialog', { name: 'Add filter' });
    await dlg.getByLabel('Field').fill('Channel');
    await dlg.getByLabel('Value').fill('Security');
    await dlg.getByTestId('filter-save').click();
    await expect(hg.pane().getByTestId('filter-pill')).toContainText('Channel: Security');
    const n = await hitCount(hg);
    await expect(bSearch.getByTestId('hit-count')).toContainText(n.toLocaleString('en-US'));
    // A: a mark -> B's Search row and Hayabusa Timeline
    await row(hg, 0).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, [WITH_PHASE, 'Privilege Escalation']);
    await expect(B.locator('.pane.active .rt .row[data-row="0"] .pb')).toHaveText('Privilege Escalation');
    const bInv = await paneOf(B, 'investigation');
    await expect(bInv.getByTestId('tl-count')).toHaveText('1 detection');
    await hg.shot('tab-a');
    await B.screenshot({ path: test.info().outputPath('tab-b.png') });
    // theme and time zone are global too
    await pickTheme(hg.page, 'win11-light');
    await expect(B.locator('html')).toHaveAttribute('data-theme', 'light');
    await B.close();
  });

  test('a page in its own window stays in sync, and its size and position are remembered', async ({ hg }) => {
    await search(hg, 'Level:crit');
    const popupP = hg.page.waitForEvent('popup');
    await hg.page.getByRole('button', { name: 'Open this page in a new window' }).click();
    const pop = await popupP;
    await pop.waitForLoadState();
    await expect(pop).toHaveURL(/#\/search\?w=page/);
    await expect(pop.locator('header')).toContainText('separate window, synced');
    await expect(pop.locator('nav')).toHaveCount(0);
    const pq = pop.getByTestId('query-input');
    await expect(pq).toHaveValue('Level:crit');
    // edit in the window -> main page follows
    await pq.fill('Level:high');
    await pq.press('Escape');
    await pq.press('Enter');
    await expect(hg.pane().getByTestId('query-input')).toHaveValue('Level:high');
    await expect(hg.pane().getByTestId('hit-count')).toContainText(COUNTS.high.toLocaleString('en-US'));
    await pop.screenshot({ path: test.info().outputPath('detached-search.png') });
    // its geometry is saved (every 2.5 s and on close)
    await expect.poll(async () => (await hg.api('ui.get')).global.windows?.['search-page']?.w ?? 0, { timeout: 15_000 }).toBeGreaterThan(200);
    const g = (await hg.api('ui.get')).global.windows['search-page'];
    await pop.close();
    // reopen: same size
    const p2P = hg.page.waitForEvent('popup');
    await hg.page.getByRole('button', { name: 'Open this page in a new window' }).click();
    const p2 = await p2P;
    await p2.waitForLoadState();
    const w2 = await p2.evaluate(() => window.outerWidth);
    expect(Math.abs(w2 - g.w)).toBeLessThanOrEqual(24);
    await p2.close();
  });

  test('the Hayabusa Timeline panels detach into their own windows and stay in sync', async ({ hg }) => {
    const inv = await hg.view('investigation');
    const pP = hg.page.waitForEvent('popup');
    await inv.getByRole('button', { name: 'Open the timeline in a new window' }).click();
    const builder = await pP;
    await builder.waitForLoadState();
    await expect(builder).toHaveURL(/#\/investigation\?w=builder/);
    await expect(builder.getByTestId('timeline-svg')).toBeVisible();
    await expect(builder.getByRole('listbox', { name: 'Detections' })).toHaveCount(0);
    const lP = hg.page.waitForEvent('popup');
    await inv.getByRole('button', { name: 'Open the alert list in a new window' }).click();
    const list = await lP;
    await list.waitForLoadState();
    await expect(list.getByRole('listbox', { name: 'Detections' })).toBeVisible();
    // mark in the detached alert list -> the detached timeline and the main page update
    const first = list.getByRole('listbox', { name: 'Detections' }).locator('[role="option"]').first();
    await expect(list.getByTestId('list-count')).not.toContainText('…');
    await first.click({ button: 'right' });
    await menuPick(list, [WITH_PHASE, 'Exfiltration']);
    await expect(builder.getByTestId('tl-count')).toHaveText('1 detection');
    await expect(inv.getByTestId('tl-count')).toHaveText('1 detection');
    // layout change in the main page -> detached timeline
    await inv.getByTestId('layout-boxes').click();
    await expect(builder.getByTestId('layout-boxes')).toHaveClass(/on/);
    await builder.screenshot({ path: test.info().outputPath('detached-builder.png') });
    await list.close();
    await builder.close();
    // Ctrl+click on a page in the sidebar opens it in a new window too
    const cP = hg.page.waitForEvent('popup');
    await hg.page.locator('nav button[data-view="timeline"]').click({ modifiers: ['Control'] });
    const c = await cP;
    await expect(c).toHaveURL(/#\/timeline\?w=page/);
    await c.close();
  });

  test('another browser window with its own session (second sign-in) follows changes', async ({ hg, browser }) => {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    const { freshUrl } = await import('../lib/env');
    const { waitReady } = await import('../lib/fixtures');
    const p = await ctx.newPage();
    await p.goto(await freshUrl());
    await waitReady(p);
    const inv = await paneOf(p, 'investigation');
    await expect(inv.getByTestId('tl-count')).toHaveText('0 detections');
    await search(hg, 'Level:crit');
    await row(hg, 0).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Add to timeline']);
    await expect(inv.getByTestId('tl-count')).toHaveText('1 detection');
    await ctx.close();
  });
});
