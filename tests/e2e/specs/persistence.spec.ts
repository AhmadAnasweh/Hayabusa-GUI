// Test matrix item 8 (and the "closing the tab" part of item 1): the last state comes back after Quit and a new start;
// "Save as default" stores a baseline and "Default" returns exactly to it (marks are kept); a tab closed right after a
// change keeps that change. Runs its own launcher instance (own settings folder, own copy of the FAKELAB case) so it
// can quit and relaunch without touching the instance of the other specs.
import { test, expect, Page } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';
import { WORK, GOLDEN, HOME, startLauncher, quitInstance, freshUrl, instance, isRunning, copyDir, sleep, SLOT } from '../lib/env';
import { signIn } from '../lib/http';
import { waitReady } from '../lib/fixtures';

const PHOME = path.join(WORK, `e2e-persist-home${SLOT}`);
const PCASE = path.join(WORK, `e2e-persist-case${SLOT}`, 'FAKELAB.case');

function extracted(): Record<string, string> {
  const d = path.join(HOME, 'data');
  const x = fs.existsSync(d) ? fs.readdirSync(d).find((n) => n.startsWith('hayabusa-') && fs.existsSync(path.join(d, n, '.extracted-ok'))) : undefined;
  return x ? { SOC_HAYABUSA_DIR: path.join(d, x) } : {};
}
async function launch() {
  return startLauncher({ home: PHOME, caseDir: PCASE, tag: 'persist', env: extracted() });
}
async function open(page: Page) {
  page.on('dialog', (d) => d.accept().catch(() => {}));
  await page.goto(await freshUrl(PHOME));
  await waitReady(page);
}
async function view(page: Page, id: string) {
  await page.locator(`nav button[data-view="${id}"]`).click();
  const p = page.locator(`.pane.active[data-view="${id}"]`);
  await p.waitFor();
  return p;
}
async function caseUi() {
  await sleep(450);
  const s = await signIn(await freshUrl(PHOME));
  return (await s.call('ui.get')) as any;
}
async function runQuery(page: Page, q: string) {
  const pane = await view(page, 'search');
  const input = pane.getByTestId('query-input');
  await input.fill(q);
  await input.press('Escape');
  await input.press('Enter');
  await expect(pane.getByTestId('hit-count')).not.toHaveText('…');
  return pane;
}

test.describe('Persistence and defaults', () => {
  test.beforeAll(async () => {
    await quitInstance(PHOME);
    fs.rmSync(PHOME, { recursive: true, force: true });
    fs.rmSync(path.dirname(PCASE), { recursive: true, force: true });
    copyDir(path.join(GOLDEN, 'FAKELAB.case'), PCASE);
    await launch();
    const s = await signIn(await freshUrl(PHOME));
    await s.call('ui.set', { scope: 'global', patch: { onboarded: true } });
  });
  test.afterAll(async () => {
    await quitInstance(PHOME);
  });

  test('the whole state comes back after Quit and a new start', async ({ page }) => {
    test.skip(test.info().project.name !== 'chrome', 'one instance, one run');
    await open(page);
    await page.locator('header').getByRole('button', { name: 'Light', exact: true }).click();
    await page.locator('header').getByRole('button', { name: 'Local', exact: true }).click();
    let pane = await runQuery(page, 'Level:high');
    await pane.getByTestId('add-filter').click();
    const dlg = page.getByRole('dialog', { name: 'Add filter' });
    await dlg.getByLabel('Field').fill('Channel');
    await dlg.getByLabel('Value').fill('Security');
    await dlg.getByTestId('filter-save').click();
    await pane.getByRole('complementary', { name: 'Fields' }).getByRole('button', { name: 'Add column Channel' }).click();
    // a mark and a free-text entry
    await pane.locator('.rt .row[data-row="0"] .c.ts').click({ button: 'right' });
    await page.getByTestId('context-menu').locator('button[role="menuitem"]', { hasText: 'Mark as phase' }).hover();
    await page.locator('.ctx.sub button[role="menuitem"]', { hasText: /^\s*Execution\s*$/ }).click();
    pane = await view(page, 'investigation');
    await pane.getByTestId('layout-boxes').click();
    await pane.getByRole('button', { name: '+ Entry' }).click();
    const ed = page.getByRole('dialog', { name: 'Add timeline entry' });
    await ed.getByLabel('Title').fill('Phishing mail received');
    await ed.getByRole('button', { name: 'Add' }).click();
    await expect(pane.getByTestId('tl-count')).toHaveText('1 detection + 1 note');
    await pane.locator('input.w').fill('1000');
    // a time range, last page: Detection timeline
    pane = await view(page, 'timeline');
    await pane.getByRole('button', { name: 'Last 7d', exact: true }).click();
    const before = await caseUi();
    expect(before.case.range.from).not.toBeNull();
    await page.screenshot({ path: test.info().outputPath('before-quit.png') });

    // Quit from the UI (the confirm dialog is accepted)
    const pid = instance(PHOME)!.pid;
    await page.getByTestId('btn-quit').click();
    await expect(page.getByText('Hayabusa GUI has stopped')).toBeVisible({ timeout: 15_000 });
    await expect.poll(() => isRunning(pid), { timeout: 15_000 }).toBe(false);

    // start again: everything is back
    await launch();
    const p2 = await page.context().newPage();
    await open(p2);
    await expect(p2.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(p2.locator('header').getByRole('button', { name: 'Local', exact: true })).toHaveClass(/on/);
    await expect(p2.locator('.pane.active')).toHaveAttribute('data-view', 'timeline');
    const tl = p2.locator('.pane.active');
    await expect(tl.getByLabel('Range start')).not.toHaveValue('');
    let after = await caseUi();
    expect(after.case.range).toEqual(before.case.range);
    const s2 = await view(p2, 'search');
    await expect(s2.getByTestId('query-input')).toHaveValue('Level:high');
    await expect(s2.getByTestId('filter-pill')).toContainText('Channel: Security');
    await expect(s2.locator('.rt .hdr')).toContainText('Channel');
    const st = (await caseUi()).case;
    const expHits = (await (await signIn(await freshUrl(PHOME))).call('discover.search', { query: st.search.query, lang: st.search.lang, filters: st.search.filters, from_ts: st.range.from, to_ts: st.range.to, offset: 0, limit: 1, tz_offset_min: 0 })).total;
    await expect(s2.getByTestId('hit-count')).toContainText(expHits.toLocaleString('en-US'));
    const i2 = await view(p2, 'investigation');
    await expect(i2.getByTestId('tl-count')).toHaveText('1 detection + 1 note');
    await expect(i2.getByTestId('layout-boxes')).toHaveClass(/on/);
    await expect(i2.locator('input.w')).toHaveValue('1000');
    await p2.screenshot({ path: test.info().outputPath('after-relaunch.png') });
    after = await caseUi();
    expect(after.global.exportOpts.width).toBe(1000);
    await p2.close();
  });

  test('"Save as default" stores a baseline; "Default" returns exactly to it and keeps the marks', async ({ page }) => {
    test.skip(test.info().project.name !== 'chrome', 'one instance, one run');
    await open(page);
    // baseline
    await page.locator('header').getByRole('button', { name: 'Dark', exact: true }).click();
    await page.locator('header').getByRole('button', { name: 'UTC', exact: true }).click();
    let pane = await runQuery(page, 'EventID:4688');
    await pane.getByRole('button', { name: 'Change all filters' }).click();
    await page.getByTestId('context-menu').locator('button[role="menuitem"]', { hasText: 'Remove all' }).click();
    pane = await view(page, 'investigation');
    await pane.getByTestId('layout-horizontal').click();
    pane = await view(page, 'timeline');
    await pane.getByRole('button', { name: 'All', exact: true }).click();
    await sleep(400);
    await page.getByTestId('btn-save-default').click();
    await expect(page.locator('.toast.ok')).toContainText('Saved as default');
    const saved = (await caseUi()).defaults;
    expect(saved.case.search.query).toBe('EventID:4688');

    // change everything
    await page.locator('header').getByRole('button', { name: 'Light', exact: true }).click();
    await page.locator('header').getByRole('button', { name: 'Local', exact: true }).click();
    await runQuery(page, 'Level:crit');
    pane = await view(page, 'investigation');
    await pane.getByTestId('layout-boxes').click();
    pane = await view(page, 'timeline');
    await pane.getByRole('button', { name: 'Last 24h', exact: true }).click();
    const marksBefore = (await (await signIn(await freshUrl(PHOME))).call('inv.list')).marks.length;

    // Default
    await page.getByTestId('btn-default').click();
    await expect(page.locator('.toast.ok')).toContainText('Back to the defaults saved');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.locator('header').getByRole('button', { name: 'UTC', exact: true })).toHaveClass(/on/);
    await expect(pane.getByLabel('Range start')).toHaveValue('');
    const s = await view(page, 'search');
    await expect(s.getByTestId('query-input')).toHaveValue('EventID:4688');
    await expect(s.getByTestId('filter-pill')).toHaveCount(0);
    const i = await view(page, 'investigation');
    await expect(i.getByTestId('layout-horizontal')).toHaveClass(/on/);
    const now = await caseUi();
    expect(now.case.range).toMatchObject({ from: null, to: null });
    expect(now.case.search.query).toBe('EventID:4688');
    expect((await (await signIn(await freshUrl(PHOME))).call('inv.list')).marks.length, 'marks are kept').toBe(marksBefore);
    await page.screenshot({ path: test.info().outputPath('after-default.png') });
  });

  test('a tab closed right after a change keeps it; closing tabs leaves valid state files', async ({ page }) => {
    test.skip(test.info().project.name !== 'chrome', 'one instance, one run');
    await open(page);
    const pane = await view(page, 'search');
    const input = pane.getByTestId('query-input');
    await input.fill('EventID:4624 and LogonType:10');
    await input.press('Escape');
    await input.press('Enter');
    await page.close(); // well within the 200 ms sync delay
    await sleep(800);
    const ui = await caseUi();
    expect(ui.case.search.query).toBe('EventID:4624 and LogonType:10');
    const g = path.join(PHOME, 'settings', 'ui-state.json');
    expect(() => JSON.parse(fs.readFileSync(g, 'utf8'))).not.toThrow();
    // several tabs, each changing something and closed abruptly: the files stay valid, the last change wins
    const ctx = page.context();
    for (let k = 0; k < 4; k++) {
      const p = await ctx.newPage();
      await open(p);
      await p.locator('header').getByRole('button', { name: k % 2 ? 'Light' : 'Dark', exact: true }).click();
      await p.close();
    }
    await sleep(800);
    expect((await caseUi()).global.theme).toBe('light');
    expect(() => JSON.parse(fs.readFileSync(g, 'utf8'))).not.toThrow();
  });
});
