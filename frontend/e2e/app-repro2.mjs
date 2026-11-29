// Real app, every existing recent case, fast and slow page switching. Screenshots + main-area text per step.
// usage: node e2e/app-repro2.mjs <port> <shotsDir>
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, shots] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
const t0 = Date.now();
const log = (m) => console.log(((Date.now() - t0) / 1000).toFixed(1).padStart(6) + 's ' + m);
let browser;
for (let i = 0; ; i++) {
  try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); break; } catch (e) { if (i > 90) throw e; await new Promise((r) => setTimeout(r, 1000)); }
}
const page = browser.contexts()[0].pages()[0];
page.on('console', (m) => { if (m.type() === 'error') log(`console.error: ${m.text().slice(0, 300)}`); });
page.on('pageerror', (e) => log(`PAGE ERROR: ${String(e).slice(0, 400)}`));
await page.waitForSelector('header');
const main = () => page.evaluate(() => (document.querySelector('main')?.innerText ?? '').replace(/\s+/g, ' ').slice(0, 160));
const state = () => page.evaluate(() => ({
  alertCards: document.querySelectorAll('article.alert').length,
  topoNodes: (window).__socTopo ? (window).__socTopo.nodes().length : -1,
  canvas: (() => { const c = document.querySelector('.topo .canvas'); if (!c) return null; const r = c.getBoundingClientRect(); return `${Math.round(r.width)}x${Math.round(r.height)}`; })(),
  toasts: document.querySelector('.toast')?.textContent ?? '',
}));
const step = async (tag, v, wait) => {
  await page.click(`nav button[data-view="${v}"]`);
  await page.waitForTimeout(wait);
  const s = await state();
  log(`${tag} ${v} +${wait}ms cards=${s.alertCards} topoNodes=${s.topoNodes} canvas=${s.canvas} toast="${s.toasts}" | ${await main()}`);
  await page.screenshot({ path: path.join(shots, `${tag}-${v}-${wait}.png`) });
};
const recent = async () => page.locator('button.small[title^="Open "]').evaluateAll((bs) => bs.map((b) => b.getAttribute('title').slice(5)));
for (const pass of ['slow', 'fast']) {
  if (await page.locator('button:has-text("Close case")').count()) { await page.click('button:has-text("Close case")'); await page.waitForTimeout(800); }
  const list = await recent();
  log(`recent: ${list.join(' | ')}`);
  for (const c of [...new Set(list)]) {
    if (await page.locator('button:has-text("Close case")').count()) { await page.click('button:has-text("Close case")'); await page.waitForTimeout(800); }
    log(`== ${pass}: open ${c}`);
    await page.getByTitle(`Open ${c}`, { exact: true }).first().click();
    await page.waitForTimeout(2500);
    const s = await main();
    log(`after open: ${s}`);
    if (!/Provenance|events indexed/.test(s)) { await page.screenshot({ path: path.join(shots, `${pass}-open-failed-${list.indexOf(c)}.png`) }); continue; }
    const tag = `${pass}-${list.indexOf(c)}`;
    if (pass === 'slow') {
      await step(tag, 'alerts', 4000); await step(tag, 'graph', 5000); await step(tag, 'alerts', 4000);
    } else {
      await step(tag, 'alerts', 300); await step(tag, 'graph', 300); await step(tag, 'alerts', 300);
      await step(tag + 'b', 'graph', 200); await step(tag + 'b', 'devices', 200); await step(tag + 'b', 'alerts', 3000);
      await step(tag + 'c', 'graph', 6000); await step(tag + 'c', 'alerts', 6000);
    }
  }
}
await browser.close();
