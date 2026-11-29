// Navigation stress test in the REAL app on an existing case: reopen from Recent, then many rounds of
// Alerts <-> Network topology <-> Devices with random delays; every arrival must show its data.
// usage: node e2e/app-nav.mjs <port> <caseDir> <shotsDir> [rounds]
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, caseDir, shots, roundsArg] = process.argv.slice(2);
const rounds = Number(roundsArg ?? 12);
fs.mkdirSync(shots, { recursive: true });
const t0 = Date.now();
const log = (m) => console.log(((Date.now() - t0) / 1000).toFixed(1).padStart(7) + 's ' + m);
let browser;
for (let i = 0; ; i++) {
  try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); break; } catch (e) { if (i > 120) throw e; await new Promise((r) => setTimeout(r, 1000)); }
}
const page = browser.contexts()[0].pages()[0];
const errors = [];
page.on('pageerror', (e) => errors.push(String(e)));
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
await page.waitForSelector('header');
await page.keyboard.press('Escape'); // first-start guide of a fresh WebView profile
const results = [];
let shotN = 0;
async function expectWithin(name, fn, ms) {
  const s = Date.now();
  let why = '';
  while (Date.now() - s < ms) {
    try { const r = await fn(); if (r === true) { results.push({ name, pass: true, ms: Date.now() - s }); return true; } why = String(r); } catch (e) { why = String(e); }
    await page.waitForTimeout(150);
  }
  results.push({ name, pass: false, ms, why });
  log(`FAIL ${name}: ${why}`);
  await page.screenshot({ path: path.join(shots, `fail-${String(++shotN).padStart(3, '0')}-${name.replace(/[^a-z0-9]+/gi, '-')}.png`) });
  return false;
}
const alertsOk = async () => (await page.locator('article.alert').count()) > 0 || 'no alert cards';
const topoOk = () => page.evaluate(() => {
  const box = document.querySelector('.topo .canvas');
  const info = document.querySelector('.topo .toolbar .mut.small')?.textContent ?? '';
  const cy = window.__socTopo;
  if (!box) return 'no canvas';
  if (!/endpoints/.test(info)) return `header: "${info}"`;
  if (!cy || cy.container() !== box) return 'graph not attached to the visible canvas';
  const r = box.getBoundingClientRect();
  const vis = cy.nodes().filter((x) => { const b = x.renderedBoundingBox(); return b.x2 > 0 && b.y2 > 0 && b.x1 < r.width && b.y1 < r.height; }).length;
  return vis > 3 || `visible nodes ${vis}`;
});
const devicesOk = async () => (await page.locator('button.pc').count()) > 0 || 'no computers';
const nav = (v) => page.click(`nav button[data-view="${v}"]`);

if (await page.locator('button:has-text("Close case")').count()) { await page.click('button:has-text("Close case")'); await page.waitForTimeout(500); }
await page.getByTitle(`Open ${caseDir}`, { exact: true }).first().click();
await expectWithin('reopen from Recent shows the overview', async () => /events indexed/.test(await page.locator('main').innerText()) || 'no overview', 8000);
await nav('alerts'); await expectWithin('alerts (first)', alertsOk, 8000);
await nav('graph'); await expectWithin('topology (first)', topoOk, 10000);
await nav('alerts'); await expectWithin('alerts after topology', alertsOk, 8000);
for (let i = 0; i < rounds; i++) {
  const d = () => Math.floor(Math.random() * 800);
  await nav('graph'); await page.waitForTimeout(d());
  await nav('alerts'); await page.waitForTimeout(d());
  await nav('devices'); await page.waitForTimeout(d());
  const end = ['alerts', 'graph', 'devices'][i % 3];
  await nav(end);
  await expectWithin(`round ${i + 1}: ${end}`, end === 'alerts' ? alertsOk : end === 'graph' ? topoOk : devicesOk, 10000);
}
for (const m of ['Attack flow', 'Host-centric', 'Zones']) {
  await page.click(`.topo .seg button:has-text("${m}")`).catch(async () => { await nav('graph'); await page.click(`.topo .seg button:has-text("${m}")`); });
  await expectWithin(`topology ${m}`, topoOk, 10000);
}
await nav('alerts'); await expectWithin('alerts at the end', alertsOk, 8000);
results.push({ name: 'no page errors', pass: errors.length === 0, why: errors.slice(0, 3).join(' || ') });
fs.writeFileSync(path.join(shots, 'nav-results.json'), JSON.stringify(results, null, 1));
const bad = results.filter((r) => !r.pass);
log(`${results.length - bad.length}/${results.length} passed; slowest arrivals: ${results.filter((r) => r.ms).sort((a, b) => b.ms - a.ms).slice(0, 4).map((r) => `${r.name} ${r.ms} ms`).join(', ')}`);
await browser.close();
