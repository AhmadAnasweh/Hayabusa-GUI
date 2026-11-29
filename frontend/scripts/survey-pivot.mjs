// Development aid: Indicator search with the detail panel open, and the topology in light mode.
// usage: node scripts/survey-pivot.mjs <outDir> <value> [width] [height]
import { chromium } from '@playwright/test';
import fs from 'fs';

const out = process.argv[2];
const value = process.argv[3] ?? 'svchost.exe';
const W = Number(process.argv[4] ?? 1920);
const H = Number(process.argv[5] ?? 1000);
fs.mkdirSync(out, { recursive: true });
const b = await chromium.launch({ channel: 'msedge' });
const p = await b.newPage({ viewport: { width: W, height: H } });
await p.goto('http://127.0.0.1:5173');
await p.evaluate(() => localStorage.setItem('soc.onboarded', '1'));
await p.reload();
await p.waitForSelector('nav');
await p.click('nav button[data-view="pivot"]');
await p.getByLabel('Indicator', { exact: true }).fill(value);
await p.click('.pivot form button[type=submit]');
await p.waitForSelector('table.evs', { timeout: 120000 });
await p.waitForTimeout(1500);
await p.screenshot({ path: `${out}/pivot-${W}.png`, fullPage: false });
await p.locator('table.evs tbody tr').first().click();
await p.waitForSelector('.drawer');
await p.waitForTimeout(1500);
await p.locator('table.evs').scrollIntoViewIfNeeded();
await p.screenshot({ path: `${out}/pivot-drawer-${W}.png` });
await p.locator('table.evs').screenshot({ path: `${out}/pivot-drawer-table-${W}.png` });
await p.keyboard.press('Escape');
await p.click('nav button[data-view="graph"]');
await p.waitForTimeout(4000);
await p.click('button:has-text("Light")');
await p.waitForTimeout(1500);
await p.screenshot({ path: `${out}/graph-light-${W}.png` });
// press and hold on a node
const n = await p.evaluate(() => { const cy = window.__socTopo; const nd = cy.nodes().filter((x) => !x.hasClass('zone') && !x.hasClass('colhead'))[0]; const pos = nd.renderedPosition(); const r = cy.container().getBoundingClientRect(); return { x: r.left + pos.x, y: r.top + pos.y }; });
await p.mouse.move(n.x, n.y);
await p.waitForTimeout(400);
await p.mouse.down();
await p.waitForTimeout(1200);
await p.screenshot({ path: `${out}/graph-light-hold-${W}.png` });
await p.mouse.move(n.x + 60, n.y + 40, { steps: 5 });
await p.waitForTimeout(400);
await p.screenshot({ path: `${out}/graph-light-drag-${W}.png` });
await p.mouse.up();
await p.waitForTimeout(400);
await p.screenshot({ path: `${out}/graph-light-release-${W}.png` });
await b.close();
