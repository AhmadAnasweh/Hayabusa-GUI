// Test matrix item 14: keyboard navigation of the main actions, visible focus, the results table and the right-click
// menu with the keyboard only (submenus included), sensible empty states and messages, loading indicators for
// anything slower than 300 ms.
import { test, expect } from '../lib/fixtures';
import { search, row, marks } from '../lib/ui';
import { COUNTS, SERIOUS } from '../lib/data';

test.describe('Usability', () => {
  test('keyboard: page keys, / focuses the query, ? lists the shortcuts, Esc closes, T and U toggle', async ({ hg }) => {
    const p = hg.page;
    await p.locator('body').click({ position: { x: 5, y: 600 } });
    for (const [k, v] of [['4', 'search'], ['5', 'investigation'], ['6', 'timeline'], ['2', 'alerts'], ['3', 'summary'], ['1', 'case'], ['n', 'annotations'], ['e', 'export']] as const) {
      await p.keyboard.press(k);
      await expect(p.locator(`nav button[data-view="${v}"]`), `key ${k}`).toHaveAttribute('aria-current', 'page');
    }
    await p.keyboard.press('/');
    await expect(p.locator('.pane.active').getByTestId('query-input')).toBeFocused();
    await p.keyboard.press('Escape');
    await p.locator('body').click({ position: { x: 5, y: 600 } });
    await p.keyboard.press('?');
    await expect(p.getByRole('dialog', { name: 'Keyboard shortcuts' })).toBeVisible();
    await hg.shot('shortcuts');
    await p.keyboard.press('Escape');
    await expect(p.getByRole('dialog', { name: 'Keyboard shortcuts' })).toHaveCount(0);
    await p.keyboard.press('t');
    await expect(p.locator('html')).toHaveAttribute('data-theme', 'light');
    await p.keyboard.press('u');
    await expect(p.locator('header').getByRole('button', { name: 'Local', exact: true })).toHaveClass(/on/);
  });

  test('Tab moves through the controls with a visible focus ring', async ({ hg }) => {
    const p = hg.page;
    await hg.view('search');
    await p.locator('header .brand').click();
    const missing: string[] = [];
    for (let k = 0; k < 30; k++) {
      await p.keyboard.press('Tab');
      const info = await p.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return null;
        const cs = getComputedStyle(el);
        const ring = (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0) || (cs.boxShadow && cs.boxShadow !== 'none');
        return { ring, what: `${el.tagName.toLowerCase()} ${(el.getAttribute('aria-label') ?? el.textContent ?? '').trim().slice(0, 30)}` };
      });
      if (info && !info.ring) missing.push(info.what);
    }
    await hg.shot('focus-ring');
    expect(missing, 'focused controls without a visible focus indicator').toEqual([]);
  });

  test('results table and right-click menu with the keyboard only (arrows, Enter, Space, menu key, submenus)', async ({ hg }) => {
    await search(hg, SERIOUS);
    const p = hg.page;
    const grid = hg.pane().getByRole('grid', { name: 'Search results' });
    await grid.focus();
    await p.keyboard.press('ArrowDown');
    await expect(row(hg, 0)).toHaveClass(/cur/);
    await p.keyboard.press('ArrowDown');
    await expect(row(hg, 1)).toHaveClass(/cur/);
    await p.keyboard.press('Enter');
    await expect(hg.pane().getByRole('region', { name: 'Detection details' })).toBeVisible();
    await p.keyboard.press('Enter');
    await p.keyboard.press(' ');
    await expect(row(hg, 1)).toHaveClass(/sel/);
    await p.keyboard.press(' ');
    await p.keyboard.press('Shift+F10');
    const menu = p.getByTestId('context-menu');
    await expect(menu).toBeVisible();
    // walk to "Add to timeline with a phase", open it with ArrowRight, come back with ArrowLeft (focus returns to the same item)
    for (let k = 0; k < 12; k++) {
      const t = await p.evaluate(() => (document.activeElement as HTMLElement)?.innerText ?? '');
      if (t.includes('Add to timeline with a phase')) break;
      await p.keyboard.press('ArrowDown');
    }
    await p.keyboard.press('ArrowRight');
    await expect(p.locator('.ctx.sub')).toBeVisible();
    await p.keyboard.press('ArrowLeft');
    await expect(p.locator('.ctx.sub')).toHaveCount(0);
    expect(await p.evaluate(() => (document.activeElement as HTMLElement)?.innerText ?? '')).toContain('Add to timeline with a phase');
    await p.keyboard.press('ArrowRight');
    await expect(p.locator('.ctx.sub')).toBeVisible();
    await p.keyboard.press('Enter'); // first phase: Initial Access
    await expect(menu).toHaveCount(0);
    const [r1] = (await hg.api('discover.search', { query: SERIOUS, lang: 'kql', filters: [], offset: 1, limit: 1 })).rows;
    expect((await marks(hg))[r1.id]?.phase).toBe('Initial Access');
  });

  test('empty states, messages and loading indicators (> 300 ms)', async ({ hg }) => {
    await search(hg, 'Computer:"no-such-host-anywhere"');
    await expect(hg.pane().getByText(/No detections match/)).toBeVisible();
    await hg.shot('no-results');
    const inv = await hg.view('investigation');
    await expect(inv.getByTestId('timeline-svg')).toContainText('Nothing on the timeline yet');
    await hg.shot('empty-timeline');
    // a slow answer: an indicator appears within 300 ms
    await hg.view('search');
    await hg.page.route('**/api/discover.search', async (r) => {
      await new Promise((res) => setTimeout(res, 1500));
      await r.continue().catch(() => {}); // the test may be over by then
    });
    const input = hg.pane().getByTestId('query-input');
    await input.fill('Level:high');
    await input.press('Escape');
    const t0 = Date.now();
    await input.press('Enter');
    await expect(hg.pane().locator('.hist .hh', { hasText: 'updating' })).toBeVisible({ timeout: 300 });
    test.info().annotations.push({ type: 'measure', description: `loading indicator after ${Date.now() - t0} ms` });
    await hg.shot('loading-indicator');
    await hg.page.unroute('**/api/discover.search');
    await expect(hg.pane().getByTestId('hit-count')).toContainText(COUNTS.high.toLocaleString('en-US'));
  });
});
