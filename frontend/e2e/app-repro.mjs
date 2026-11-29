// Reproduce: open a recent case in the REAL app, Alerts -> Network topology -> Alerts, timing every IPC call.
// usage: node e2e/app-repro.mjs <port> <caseDir> <shotsDir>
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, caseDir, shots] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
const t0 = Date.now();
const log = (m) => console.log(((Date.now() - t0) / 1000).toFixed(1).padStart(6) + 's ' + m);
let browser;
for (let i = 0; ; i++) {
  try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); break; } catch (e) { if (i > 90) throw e; await new Promise((r) => setTimeout(r, 1000)); }
}
const page = browser.contexts()[0].pages()[0];
page.on('console', (m) => log(`console.${m.type()}: ${m.text().slice(0, 300)}`));
page.on('pageerror', (e) => log(`PAGE ERROR: ${String(e).slice(0, 400)}`));
await page.waitForSelector('header');
// time every IPC call the UI makes
await page.evaluate(() => {
  const inv = window.__TAURI_INTERNALS__.invoke;
  window.__calls = [];
  window.__TAURI_INTERNALS__.invoke = async (cmd, args, opts) => {
    const s = performance.now();
    const m = args?.method ?? cmd;
    const rec = { m, start: Math.round(s), ms: null, ok: null, err: null };
    window.__calls.push(rec);
    try { const r = await inv(cmd, args, opts); rec.ok = true; return r; }
    catch (e) { rec.ok = false; rec.err = String(e).slice(0, 200); throw e; }
    finally { rec.ms = Math.round(performance.now() - s); }
  };
});
const calls = async (label) => {
  const c = await page.evaluate(() => window.__calls.splice(0));
  for (const x of c.filter((x) => x.m !== 'status')) log(`   ${label} ipc ${x.m} ${x.ms ?? 'PENDING'} ms ${x.ok === false ? 'ERROR ' + x.err : ''}`);
  const st = c.filter((x) => x.m === 'status');
  if (st.length) log(`   ${label} ipc status x${st.length}, max ${Math.max(...st.map((x) => x.ms ?? -1))} ms`);
};
const shot = (n) => page.screenshot({ path: path.join(shots, n + '.png') });
const text = () => page.evaluate(() => document.querySelector('main')?.innerText.slice(0, 300).replace(/\s+/g, ' '));

// start page: open the case from "Recent"
const caseOpen = await page.evaluate(() => !!document.querySelector('header')?.innerText.includes('Case:'));
if (caseOpen) { await page.click('button:has-text("Close case")'); await page.waitForTimeout(1000); }
await shot('00-start');
log('recent buttons: ' + (await page.locator('button.small[title^="Open "]').allInnerTexts()).join(' | '));
await page.getByTitle(`Open ${caseDir}`, { exact: true }).first().click();
await page.waitForSelector('text=Provenance', { timeout: 120000 });
await page.waitForTimeout(1500);
await calls('open'); await shot('01-case');
for (const [i, v] of [['02', 'alerts'], ['03', 'graph'], ['04', 'alerts'], ['05', 'devices'], ['06', 'graph'], ['07', 'alerts']]) {
  await page.click(`nav button[data-view="${v}"]`);
  for (const s of [1, 3, 8]) {
    await page.waitForTimeout(s === 1 ? 1000 : s === 3 ? 2000 : 5000);
    await calls(`${v}+${s}s`);
    log(`${v} after ${s}s: ${await text()}`);
    await shot(`${i}-${v}-${s}s`);
  }
}
await browser.close();
