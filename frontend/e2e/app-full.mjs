// Full GUI test of the REAL desktop app (Hayabusa-GUI.exe started with SOC_REMOTE_DEBUG_PORT):
// everything is done by clicking and typing in the window, nothing through the API.
// usage: node e2e/app-full.mjs <port> <newCaseDir> <evtxDir> <customRulesDir> <shotsDir>
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, caseDir, evtx, custom, shots] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
const t0 = Date.now();
const log = (m) => console.log(((Date.now() - t0) / 1000).toFixed(1).padStart(7) + 's ' + m);
const results = [];
let page;
let shotN = 0;
const shot = async (name) => page.screenshot({ path: path.join(shots, `${String(++shotN).padStart(3, '0')}-${name}.png`) });
async function check(name, fn, timeout = 30000) {
  const s = Date.now();
  let err = null;
  for (;;) {
    try { const r = await fn(); if (r === true || (r && r.ok)) { err = null; break; } err = r?.why ?? `got ${JSON.stringify(r)}`; }
    catch (e) { err = String(e).slice(0, 300); }
    if (Date.now() - s > timeout) break;
    await page.waitForTimeout(400);
  }
  const ms = Date.now() - s;
  results.push({ name, pass: !err, ms, err });
  log(`${err ? 'FAIL' : 'pass'} ${name} (${ms} ms)${err ? ' :: ' + err : ''}`);
  await shot(name.replace(/[^a-z0-9]+/gi, '-').slice(0, 60));
  return !err;
}
const nav = async (v) => { await page.click(`nav button[data-view="${v}"]`); };
const count = (sel) => page.locator(sel).count();
const mainText = () => page.evaluate(() => document.querySelector('main')?.innerText ?? '');

let browser;
for (let i = 0; ; i++) {
  try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); break; } catch (e) { if (i > 120) throw e; await new Promise((r) => setTimeout(r, 1000)); }
}
page = browser.contexts()[0].pages()[0];
const pageErrors = [];
page.on('pageerror', (e) => { pageErrors.push(String(e)); log('PAGE ERROR ' + String(e).slice(0, 300)); });
page.on('console', (m) => { if (m.type() === 'error') { pageErrors.push(m.text()); log('console.error ' + m.text().slice(0, 300)); } });
await page.waitForSelector('header');
if (await count('button:has-text("Close case")')) { await page.click('button:has-text("Close case")'); await page.waitForTimeout(800); }

// ---- 1. create the case and add the evidence, by typing in the window
await page.getByLabel('New case folder').fill(caseDir);
await page.getByLabel('Case name').fill('Example');
await page.click('button:has-text("Create case")');
await check('case created', async () => (await mainText()).includes('Add evidence'));
await page.getByLabel('Add folder…: path').fill(evtx);
await page.getByLabel('Add folder…: path').press('Enter');
await check('evidence folder listed', async () => (await mainText()).includes(evtx));

// ---- 2. Start analysis -> rules prompt -> own rules + packs
await page.click('.panel button:has-text("Start analysis")');
await check('rules prompt opens', async () => (await count('text=Before the analysis')) > 0);
await page.click('text=Yes, run my rules');
await page.getByLabel('Add rule folder…: path').fill(custom);
await page.getByLabel('Add rule folder…: path').press('Enter');
await check('own rule folder checked (2 rules converted)', async () => /2 rule file\(s\): 2 converted/.test(await page.locator('.modal').innerText()));
await check('4 community packs offered and ticked', async () => (await page.locator('.modal .pack input:checked').count()) === 4);
await page.click('.modal button:has-text("Start analysis")');

// ---- 3. progress bar, read from the window; switch pages while it runs
const progress = [];
await check('progress panel appears', async () => (await count('text=Analysis running')) > 0, 60000);
let n = 0;
for (;;) {
  const txt = await page.locator('.progress.big').innerText().catch(() => '');
  const pct = Number((txt.match(/(\d+)%/) ?? [])[1] ?? NaN);
  const eta = await page.evaluate(() => [...document.querySelectorAll('.panel .row.small span')].map((s) => s.textContent).join(' | ')).catch(() => '');
  progress.push({ t: (Date.now() - t0) / 1000, pct, eta });
  if (n % 6 === 0) { log(`progress ${pct}% · ${eta.slice(0, 90)}`); await shot(`progress-${pct}`); }
  if (n === 12) {
    // use the app while it works
    await nav('alerts'); await page.waitForTimeout(1500); await shot('alerts-during-run');
    await nav('devices'); await page.waitForTimeout(1500); await shot('devices-during-run');
    await nav('case');
  }
  n++;
  if (await count('h2:has-text("Analysis complete")')) break;
  if (await count('h2:has-text("Analysis failed")')) { log('ANALYSIS FAILED'); break; }
  await page.waitForTimeout(5000);
}
results.push({ name: 'progress never goes backwards', pass: progress.every((p, i) => i === 0 || isNaN(p.pct) || isNaN(progress[i - 1].pct) || p.pct >= progress[i - 1].pct), ms: 0 });
fs.writeFileSync(path.join(shots, 'progress.json'), JSON.stringify(progress));
await check('analysis complete, 100%', async () => (await page.locator('.progress.big').innerText()).includes('100%'));
await check('case overview shows events and detections', async () => /events indexed/.test(await mainText()) && !/^0 events/.test(await mainText()), 60000);

// ---- 4. every page, the way an analyst uses it
const alertsHaveCards = async () => (await count('article.alert')) > 0;
const topoDrawn = async () => page.evaluate(() => {
  const cy = window.__socTopo; const c = document.querySelector('.topo .canvas');
  if (!cy || !c) return { why: 'no graph yet' };
  const r = c.getBoundingClientRect();
  const visible = cy.nodes().filter((x) => { const b = x.renderedBoundingBox(); return b.x2 > 0 && b.y2 > 0 && b.x1 < r.width && b.y1 < r.height; }).length;
  return visible > 3 && r.width > 100 && r.height > 100 ? true : { why: `nodes ${cy.nodes().length}, visible ${visible}, box ${Math.round(r.width)}x${Math.round(r.height)}` };
});
await nav('alerts');
await check('Alerts: cards shown', alertsHaveCards);
await nav('graph');
await check('Topology (zones): graph drawn and visible', topoDrawn);
await nav('alerts');
await check('Alerts again after topology: cards shown (reported bug)', alertsHaveCards, 10000);
for (let i = 0; i < 5; i++) {
  await nav('graph'); await page.waitForTimeout(150 * i);
  await nav('alerts'); await page.waitForTimeout(100 * i);
}
await check('Alerts after 5 fast switches: cards shown', alertsHaveCards, 10000);
await nav('graph');
await check('Topology after fast switches: drawn', topoDrawn, 15000);
for (const m of ['Attack flow', 'Host-centric', 'Zones']) {
  await page.click(`.topo .seg button:has-text("${m}")`);
  await check(`Topology ${m}: drawn`, topoDrawn, 20000);
}
await page.click('.topo .seg button:has-text("Matrix")');
await check('Topology Matrix: cells', async () => (await count('.matrix td.cell:not(.empty)')) > 5, 20000);
await page.locator('.matrix td.cell:not(.empty)').first().click();
await check('Matrix cell opens connection details', async () => /First seen/.test(await page.locator('aside.side').innerText()), 20000);
await page.click('.topo .seg button:has-text("Entity graph")');
await check('Entity graph renders', async () => page.evaluate(() => !!window.__socCy && window.__socCy.nodes().length > 0), 60000);
await page.click('.topo .seg button:has-text("Zones")');
await check('Topology Zones again: drawn', topoDrawn, 20000);

await nav('alerts');
await check('Alerts: cards shown (3rd visit)', alertsHaveCards, 10000);
await page.locator('article.alert').first().locator('button:has-text("Show")').click();
await check('Alert card expands to its events', async () => (await count('article.alert .items tr')) > 0);
await page.locator('article.alert').first().locator('button:has-text("Open first")').click();
await check('Alert detail drawer opens', async () => (await count('aside.drawer')) > 0 && /Detection|Baseline/.test(await page.locator('aside.drawer').innerText()));
await page.keyboard.press('Escape');

await nav('timeline');
await check('Hayabusa timeline: detections drawn', async () => /detections in view/.test(await mainText()), 30000);
await nav('custom');
await check('Custom Sigma timeline: detections drawn', async () => /detections in view/.test(await mainText()), 30000);

await nav('devices');
await check('Devices: 9 computers', async () => (await count('button.pc')) === 9, 30000);
await page.locator('button.pc').first().click();
await check('Device page: KPIs', async () => (await count('.hero .kpis')) > 0, 30000);
for (const [tab, test] of [
  ['Alerts', async () => (await count('article.alert')) > 0],
  ['Hayabusa timeline', async () => /detections in view/.test(await mainText())],
  ['Custom Sigma timeline', async () => /detections in view|No detections/.test(await mainText())],
  ['Connections', async () => (await count('.conns tr.click')) > 0],
  ['Anomalies', async () => (await count('.panel tr.click')) > 0 || /No baseline anomalies/.test(await mainText())],
  ['Accounts', async () => (await count('.panel table tr')) > 1],
  ['Evidence files', async () => (await count('.panel table tr')) > 1],
]) {
  await page.click(`.tabs button:has-text("${tab}")`);
  await check(`Device tab ${tab}`, test, 30000);
}
await page.click('.tabs button:has-text("Connections")');
await page.locator('.conns tr.click').first().click();
await check('Device connection details panel', async () => /First seen/.test(await page.locator('.conns aside').innerText()), 20000);
await page.click('button:has-text("All devices")');

await nav('anomaly');
await check('Anomaly dashboard: findings', async () => /findings/.test(await mainText()) && (await count('.rule')) === 14, 30000);
await page.locator('.multiples .mult').first().waitFor({ timeout: 20000 }).catch(() => {});
await check('Anomaly charts drawn', async () => (await count('.multiples svg rect')) > 10, 20000);
await page.locator('tr.click').first().click();
await check('Anomaly detail drawer', async () => /Baseline anomaly/.test(await page.locator('aside.drawer').innerText()), 20000);
await page.keyboard.press('Escape');

await nav('search');
await page.locator('#querybar').fill('EventID:4624 AND LogonType:10');
await page.locator('#querybar').press('Enter');
await check('Search returns results', async () => /\d[\d,]* (detections|events|hits|results)/i.test(await mainText()), 60000);
for (const v of ['summary', 'process', 'annotations', 'export', 'case']) {
  await nav(v);
  await check(`Page ${v} opens`, async () => (await mainText()).length > 50, 30000);
}
// the reported sequence: close, reopen from "Recent", Alerts -> Topology -> Alerts
await page.click('button:has-text("Close case")');
await check('Recent list: no duplicates, no deleted cases', async () => {
  const t = await page.locator('button.small[title^="Open "]').evaluateAll((bs) => bs.map((b) => b.getAttribute('title').slice(5)));
  const low = t.map((x) => x.toLowerCase());
  return new Set(low).size === low.length && !t.some((x) => /Example-v2|Example-host1/.test(x)) && t.some((x) => x.toLowerCase() === caseDir.toLowerCase()) ? true : { why: t.join(' | ') };
});
const tOpen = Date.now();
await page.getByTitle(`Open ${caseDir}`, { exact: true }).first().click();
await check('Reopen from Recent: overview within 5 s', async () => /events indexed/.test(await mainText()) && /Provenance/.test(await mainText()), 5000);
log(`reopen took ${Date.now() - tOpen} ms`);
await nav('alerts'); await check('Final: Alerts', alertsHaveCards, 10000);
await nav('graph'); await check('Final: Topology', topoDrawn, 15000);
await nav('alerts'); await check('Final: Alerts again', alertsHaveCards, 10000);

results.push({ name: 'no page errors', pass: pageErrors.length === 0, ms: 0, err: pageErrors.slice(0, 5).join(' || ') });
fs.writeFileSync(path.join(shots, 'results.json'), JSON.stringify(results, null, 1));
const failed = results.filter((r) => !r.pass);
log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) log(`FAILED: ${f.name} :: ${f.err}`);
await browser.close();
