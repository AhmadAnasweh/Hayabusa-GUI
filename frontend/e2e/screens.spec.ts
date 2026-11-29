// Visual walkthrough of every page on a real case. Screenshots go to $SHOTS (default ../work/shots/v2).
// Run with soc-server serving the built frontend and the case: see tests/gui/run-screens.ps1.
import { test, expect, type Page } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';

const OUT = process.env.SHOTS ?? path.resolve(__dirname, '../../work/shots/v2');
const THEME = process.env.SHOT_THEME ?? 'dark';
fs.mkdirSync(OUT, { recursive: true });
const errors: string[] = [];
let page: Page;

/** wait until no "loading…" indicator is visible (pages show it while their data is on the way) */
async function idle(max = 90_000) {
  await page.waitForFunction(() => !/loading…|Loading /.test(document.querySelector('main')?.textContent ?? ''), null, { timeout: max });
}
async function shot(name: string, full = false) {
  await idle();
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(OUT, `${THEME}-${name}.png`), fullPage: full });
}
async function view(id: string) {
  await page.click(`nav button[data-view="${id}"]`);
  await page.waitForLoadState('networkidle');
}

test.describe.configure({ mode: 'serial' });

test.beforeAll(async ({ browser }) => {
  const ctx = await browser.newContext({ viewport: { width: 1680, height: 1000 } });
  await ctx.addInitScript((t) => {
    localStorage.setItem('soc.onboarded', '1');
    localStorage.setItem('soc.theme', t);
  }, THEME);
  page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('pageerror', (e) => errors.push(String(e)));
  await page.goto('/');
  await expect(page.locator('header')).toContainText('Hayabusa GUI');
});

test('case page and rules prompt', async () => {
  await view('case');
  await page.waitForSelector('text=Provenance');
  await shot('01-case');
  const typed = page.getByLabel('Add folder…: path');
  // evidence folder for the screenshots (a public sample set; SOC_EVIDENCE overrides it)
  await typed.fill(process.env.SOC_EVIDENCE ?? 'D:\\Evidence\\EVTX-ATTACK-SAMPLES');
  await typed.press('Enter');
  await page.click('button:has-text("Start analysis")');
  await page.waitForSelector('text=Before the analysis');
  await page.click('text=Yes, run my rules');
  await page.waitForTimeout(800);
  await shot('02-rules-prompt');
  await page.click('.modal button:has-text("Cancel")');
});

test('alerts page', async () => {
  await view('alerts');
  await page.waitForSelector('article.alert');
  await shot('03-alerts');
  await page.locator('article.alert').first().locator('button:has-text("Show")').click();
  await page.waitForTimeout(800);
  await shot('04-alerts-expanded');
});

test('timelines', async () => {
  await view('timeline');
  await page.waitForSelector('canvas');
  await shot('05-hayabusa-timeline');
  await view('custom');
  await page.waitForSelector('canvas');
  await shot('06-custom-timeline');
});

test('devices', async () => {
  await view('devices');
  await page.waitForSelector('button.pc');
  await shot('07-devices', true);
  await page.locator('button.pc').first().click();
  await page.waitForSelector('.hero .kpis', { timeout: 90_000 });
  await shot('08-device-overview', true);
  await page.click('.tabs button:has-text("Connections")');
  await page.waitForTimeout(600);
  const row = page.locator('.conns tr.click').first();
  if (await row.count()) { await row.click(); await page.waitForTimeout(1200); }
  await shot('09-device-connections', true);
  await page.click('.tabs button:has-text("Hayabusa timeline")');
  await page.waitForSelector('canvas');
  await shot('10-device-timeline');
  await page.click('button:has-text("All devices")');
});

async function topo(mode: string, name: string) {
  await page.click(`.topo .seg button:has-text("${mode}")`);
  await page.waitForTimeout(500);
  await idle();
  await page.waitForTimeout(1500);
  await shot(name);
}
test('network topology', async () => {
  await view('graph');
  await page.waitForSelector('.topo');
  await idle();
  await topo('Zones', '11-topo-zones');
  // open the connection panel for the busiest edge
  const pos = await page.evaluate(() => {
    const cy = (window as any).__socTopo;
    if (!cy) return null;
    const e = cy.edges().sort((a: any, b: any) => b.data('count') - a.data('count'))[0];
    if (!e) return null;
    const m = e.renderedMidpoint();
    const r = cy.container().getBoundingClientRect();
    return { x: r.left + m.x, y: r.top + m.y };
  });
  if (pos) {
    await page.mouse.move(pos.x, pos.y);
    await page.waitForTimeout(400);
    await shot('12-topo-edge-hover');
    await page.mouse.click(pos.x, pos.y);
    await page.waitForTimeout(1500);
    await shot('13-topo-edge-panel');
  }
  await topo('Attack flow', '14-topo-flow');
  await topo('Host-centric', '15-topo-radial');
  await topo('Matrix', '16-topo-matrix');
});

test('anomaly dashboard', async () => {
  await view('anomaly');
  await page.waitForSelector('.tiles', { timeout: 90_000 });
  await page.waitForTimeout(800);
  await shot('17-anomaly', true);
  const row = page.locator('tr.click').first();
  if (await row.count()) { await row.click(); await page.waitForTimeout(1000); await shot('18-anomaly-detail'); }
});

test('no console errors', async () => {
  fs.writeFileSync(path.join(OUT, `${THEME}-console-errors.txt`), errors.join('\n'));
  expect(errors.filter((e) => !/favicon/.test(e))).toEqual([]);
});
