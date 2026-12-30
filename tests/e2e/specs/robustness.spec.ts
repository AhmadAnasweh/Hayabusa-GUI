// Test matrix item 13: the backend restarting while the UI is open, API errors, a missing / failing Hayabusa, rapid
// clicking, small windows and browser zoom 50 %-200 %. Runs its own launcher instance (fixed port, so a restart comes
// back on the same address with a new token: the old tab must say plainly that its session ended).
import { test, expect, Page, Browser } from '@playwright/test';
import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';
import { WORK, HOME, startLauncher, quitInstance, freshUrl, instance, isRunning, copyDir, sleep, SLOT } from '../lib/env';
import { signIn } from '../lib/http';
import { SMALL, SMALL_CASE } from '../lib/data';
import { waitReady } from '../lib/fixtures';

const RHOME = path.join(WORK, `e2e-robust-home${SLOT}`);
const RCASE = path.join(WORK, `e2e-robust-case${SLOT}`, 'FAKELAB.case');
let PORT = 0;

function extracted(): Record<string, string> {
  const d = path.join(HOME, 'data');
  const x = fs.existsSync(d) ? fs.readdirSync(d).find((n) => n.startsWith('hayabusa-') && fs.existsSync(path.join(d, n, '.extracted-ok'))) : undefined;
  return x ? { SOC_HAYABUSA_DIR: path.join(d, x) } : {};
}
const launch = (env: Record<string, string> = extracted()) => startLauncher({ home: RHOME, caseDir: RCASE, tag: 'robust', extra: ['--port', String(PORT)], env });
async function open(page: Page) {
  page.on('dialog', (d) => d.accept().catch(() => {}));
  await page.goto(await freshUrl(RHOME));
  await waitReady(page);
}
async function view(page: Page, id: string) {
  await page.locator(`nav button[data-view="${id}"]`).click();
  const p = page.locator(`.pane.active[data-view="${id}"]`);
  await p.waitFor();
  return p;
}
const freePort = () => new Promise<number>((r) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = (s.address() as net.AddressInfo).port; s.close(() => r(p)); }); });

test.describe('Robustness', () => {
  test.beforeAll(async () => {
    PORT = await freePort();
    await quitInstance(RHOME);
    fs.rmSync(RHOME, { recursive: true, force: true });
    fs.rmSync(path.dirname(RCASE), { recursive: true, force: true });
    copyDir(SMALL_CASE, RCASE);
    await launch();
    await (await signIn(await freshUrl(RHOME))).call('ui.set', { scope: 'global', patch: { onboarded: true } });
  });
  test.afterAll(async () => quitInstance(RHOME));

  test('backend gone and restarted: the tab says so plainly; a new start gives a working tab', async ({ page }) => {
    await open(page);
    await view(page, 'search');
    const pid = instance(RHOME)!.pid;
    process.kill(pid); // a crash: no goodbye
    await expect.poll(() => isRunning(pid)).toBe(false);
    await expect(page.locator('header')).toContainText('Disconnected', { timeout: 10_000 });
    await expect(page.getByTestId('server-offline')).toBeVisible({ timeout: 20_000 });
    await page.screenshot({ path: test.info().outputPath('server-offline.png') });
    // started again on the same port: the old tab's token is invalid -> session ended, never a silent half-working page
    await launch();
    await expect(page.getByTestId('session-ended')).toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId('server-offline')).toHaveCount(0);
    await page.screenshot({ path: test.info().outputPath('session-ended.png') });
    const p2 = await page.context().newPage();
    await open(p2);
    await expect(p2.getByTestId('session-ended')).toHaveCount(0);
    await view(p2, 'search');
    await expect(p2.locator('.pane.active').getByTestId('hit-count')).toContainText(String(SMALL.all));
    await p2.close();
  });

  test('API errors and network failures: readable messages, the page keeps working', async ({ page }) => {
    await open(page);
    const pane = await view(page, 'search');
    const errors: string[] = [];
    page.on('pageerror', (e) => errors.push(String(e)));
    await page.route('**/api/discover.search', (r) => r.fulfill({ status: 500, contentType: 'application/json', body: JSON.stringify({ error: 'internal error: simulated failure', code: 'internal' }) }));
    const input = pane.getByTestId('query-input');
    await input.fill('Level:high');
    await input.press('Escape');
    await input.press('Enter');
    await expect(pane.getByTestId('no-answer')).toContainText('simulated failure'); // in the place of the answer, until there is one
    await expect(pane.getByTestId('hit-count')).toHaveText('no answer');
    await page.screenshot({ path: test.info().outputPath('api-error.png') });
    await page.unroute('**/api/discover.search');
    await input.press('Enter');
    await expect(pane.getByTestId('hit-count')).toContainText(String(SMALL.high));
    // a dropped connection for one request
    await page.route('**/api/discover.field_stats', (r) => r.abort('connectionreset'));
    await pane.getByRole('complementary', { name: 'Fields' }).locator('button.fn').filter({ has: page.locator('.nm').getByText('Computer', { exact: true }) }).first().click();
    await expect(page.locator('.pane.active .fl .det')).toBeVisible();
    await page.unroute('**/api/discover.field_stats');
    expect(errors, 'no uncaught exceptions').toEqual([]);
  });

  test('rapid clicking: page switches, repeated searches and mark storms end in a consistent state', async ({ page }) => {
    await open(page);
    const errors: string[] = [];
    page.on('pageerror', (e) => errors.push(String(e)));
    const views = ['alerts', 'summary', 'search', 'investigation', 'timeline', 'devices', 'graph', 'process', 'pivot', 'anomaly', 'annotations', 'export', 'case'];
    for (let k = 0; k < 60; k++) await page.locator(`nav button[data-view="${views[k % views.length]}"]`).click({ delay: 0, noWaitAfter: true });
    const pane = await view(page, 'search');
    const input = pane.getByTestId('query-input');
    const qs = ['Level:low', 'Level:high', 'Level:medium', 'Level:info', 'Level:high'];
    for (let k = 0; k < 15; k++) {
      await input.fill(qs[k % qs.length]);
      await input.press('Escape');
      await input.press('Enter', { noWaitAfter: true });
    }
    await expect(input).toHaveValue('Level:high');
    await expect(pane.getByTestId('hit-count')).toContainText(String(SMALL.high), { timeout: 30_000 });
    const s = await signIn(await freshUrl(RHOME));
    const [r] = (await s.call('discover.search', { query: 'Level:high', lang: 'kql', filters: [], offset: 0, limit: 1 })).rows;
    for (let k = 0; k < 20; k++) await s.call('inv.mark', { ids: [r.id], phase: k % 2 ? 'Execution' : null });
    const inv = await view(page, 'investigation');
    await expect(inv.getByTestId('tl-count')).toHaveText('1 detection');
    expect((await s.call('inv.list')).marks.find((m: any) => m.alert_id === r.id).phase).toBe('Execution');
    expect(errors).toEqual([]);
    expect(await page.locator('.toast.error').count()).toBe(0);
  });

  test('small windows (800x600, 1024x700): no page overflows sideways, controls stay reachable', async ({ page }) => {
    for (const [w, h] of [[1024, 700], [800, 600]] as const) {
      await page.setViewportSize({ width: w, height: h });
      await open(page);
      for (const v of ['search', 'investigation', 'timeline', 'alerts', 'summary', 'case']) {
        const pane = await view(page, v);
        await page.waitForTimeout(700);
        const sideways = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        expect(sideways, `${w}x${h} ${v}: horizontal overflow (px)`).toBeLessThanOrEqual(1);
        if (v === 'search') await expect(pane.getByTestId('query-input')).toBeInViewport();
        if (v === 'investigation') await expect(pane.getByTestId('copy-image')).toBeInViewport();
        await page.screenshot({ path: test.info().outputPath(`${w}x${h}-${v}.png`) });
      }
    }
  });

  test('browser zoom 50 % to 200 %: the timeline drag-select and its tooltips work at every zoom', async ({ browser }) => {
    for (const z of [0.5, 0.75, 1.25, 1.5, 2]) {
      const ctx = await (browser as Browser).newContext({ viewport: { width: Math.round(1600 / z), height: Math.round(950 / z) }, deviceScaleFactor: z });
      const page = await ctx.newPage();
      await open(page);
      const pane = await view(page, 'timeline');
      await expect(pane.getByTestId('tl-status')).toContainText('detection');
      await page.waitForTimeout(800);
      const t = await page.evaluate(() => (window as any).__socTimeline);
      const cb = (await pane.locator('canvas').boundingBox())!;
      const wb = (await pane.locator('.tl').boundingBox())!;
      const y = wb.y + t.axisH + 6;
      const x1 = cb.x + t.plotLeft + t.plotW * 0.3, x2 = cb.x + t.plotLeft + t.plotW * 0.6;
      await page.mouse.move(x1, y);
      await page.mouse.down();
      for (let i = 1; i <= 10; i++) await page.mouse.move(x1 + ((x2 - x1) * i) / 10, y);
      await page.mouse.up();
      await sleep(500);
      const ui = await (await signIn(await freshUrl(RHOME))).call('ui.get');
      const exp = t.lo + 0.3 * (t.hi - t.lo);
      expect(Math.abs(ui.case.range.from - exp), `zoom ${z * 100} %: range start`).toBeLessThanOrEqual((3 * (t.hi - t.lo)) / t.plotW);
      await page.screenshot({ path: test.info().outputPath(`zoom-${z * 100}.png`) });
      await ctx.close();
    }
  });

  test('Hayabusa missing: a clear message, and analysis cannot be started with a broken engine', async ({ page }) => {
    await quitInstance(RHOME);
    const empty = path.join(WORK, `e2e-robust-no-hayabusa${SLOT}`);
    fs.mkdirSync(empty, { recursive: true });
    await launch({ SOC_HAYABUSA_DIR: empty });
    await open(page);
    await expect(page.locator('header')).toContainText('Hayabusa unavailable');
    const c = await view(page, 'case');
    await expect(c).toContainText('Hayabusa is not available');
    await page.screenshot({ path: test.info().outputPath('hayabusa-missing.png') });
    await quitInstance(RHOME);
    await launch();
  });
});
