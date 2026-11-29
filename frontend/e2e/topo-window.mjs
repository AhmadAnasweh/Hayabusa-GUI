// Network topology time window in the REAL app: activity strip, drag selection snapped to hours, typed
// From / To, hour presets, previous / next, click on a bar, wheel zoom, persistence across pages.
// usage: node e2e/topo-window.mjs <port> <caseDir> <shotsDir> <hourUTC "YYYY-MM-DD HH:00"> <expectText> <nextExpectText>
//   expectText: the "Showing …" line expected for the 1 h window starting at hourUTC (e.g. "743 connections (39 successful)")
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, caseDir, shots, hour, expect1, expectNext] = process.argv.slice(2);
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
let n = 0;
const check = (name, ok, why = '') => { results.push({ name, pass: !!ok, why: String(why) }); log(`${ok ? 'pass' : 'FAIL'} ${name}${why ? ': ' + why : ''}`); };
const shot = (name) => page.screenshot({ path: path.join(shots, `${String(++n).padStart(2, '0')}-${name}.png`) });
const foot = () => page.locator('.tw .foot').innerText();
const fromIn = page.locator('input[aria-label="Window start"]');
const toIn = page.locator('input[aria-label="Window end"]');
const topoReady = () => page.waitForFunction(() => /endpoints/.test(document.querySelector('.topo .toolbar .mut.small')?.textContent ?? '') || !!document.querySelector('.nodata'), null, { timeout: 30000 });
async function waitFoot(re, ms = 15000) {
  const s = Date.now();
  let t = '';
  while (Date.now() - s < ms) { t = await foot(); if (re.test(t)) return [true, t]; await page.waitForTimeout(150); }
  return [false, t];
}
async function type(input, text) { await input.fill(text); await input.press('Enter'); }

if (!/Case:/.test(await page.locator('header').innerText())) {
  await page.getByTitle(`Open ${caseDir}`, { exact: true }).first().click();
  await page.waitForFunction(() => /events indexed/.test(document.querySelector('main')?.innerText ?? ''), null, { timeout: 60000 });
}
await page.click('nav button[data-view="graph"]');
await page.click('.topo .seg button:has-text("Zones")');
await topoReady();
await page.waitForSelector('.tw svg path', { timeout: 30000 });
if ((await page.locator('.tw button:has-text("whole case")').isEnabled())) await page.click('.tw button:has-text("whole case")');
await topoReady();
check('activity strip has bars', (await page.locator('.tw svg path').count()) > 0, `${await page.locator('.tw svg path').count()} bar segments`);
check('whole case shown at start', /Showing the whole case/.test(await foot()), await foot());
await shot('strip-whole-case');

// drag across the right end of the strip (where the case activity is)
const box = await page.locator('.tw svg').boundingBox();
await page.mouse.move(box.x + box.width * 0.9, box.y + 25);
await page.mouse.down();
await page.mouse.move(box.x + box.width * 0.995, box.y + 25, { steps: 10 });
await page.mouse.up();
let [ok, t] = await waitFoot(/Showing \d/);
check('drag selects a window', ok, t);
const fv = await fromIn.inputValue(), tv = await toIn.inputValue();
check('dragged window is snapped to whole hours', /:00$/.test(fv) && /:00$/.test(tv), `${fv} → ${tv}`);
await topoReady();
await shot('dragged-window');

// typed times: From then To
await page.click('.tw button:has-text("whole case")');
await type(fromIn, hour);
const hourEnd = hour.replace(/(\d\d):00$/, (_, h) => String(Number(h) + 1).padStart(2, '0') + ':00');
await type(toIn, hourEnd);
[ok, t] = await waitFoot(new RegExp(`Showing 1 h · ${expect1.replace(/[()]/g, '\\$&')}`));
check(`typed ${hour} → ${hourEnd} shows that hour`, ok, t);
await topoReady();
const head = await page.locator('.topo .toolbar .mut.small').innerText();
check('topology redrawn for the typed hour', /endpoints/.test(head) || (await page.locator('.nodata').count()) > 0, head);
await page.click('.tw button:has-text("zoom to window")');
[ok, t] = await waitFoot(/bars: 1 h/);
check('zoom to window gives hourly bars', ok, t);
await shot('typed-hour-zoomed');

await page.click('.tw button:has-text("next ▶")');
[ok, t] = await waitFoot(new RegExp(`Showing 1 h · ${expectNext.replace(/[()]/g, '\\$&')}`));
check('next ▶ moves to the next hour with connections', ok, t);
await page.click('.tw button:has-text("◀ previous")');
[ok, t] = await waitFoot(new RegExp(`Showing 1 h · ${expect1.replace(/[()]/g, '\\$&')}`));
check('◀ previous comes back', ok, t);
await page.click('.tw .seg button:has-text("6 h")');
[ok, t] = await waitFoot(/Showing 6 h/);
check('6 h preset', ok, t);
check('6 h window starts at the same hour', (await fromIn.inputValue()) === hour, await fromIn.inputValue());
await topoReady();
await shot('six-hours');

// a click on a bar takes its hour
const bar = await page.locator('.tw svg path').nth(2).boundingBox();
await page.mouse.click(bar.x + bar.width / 2, bar.y + Math.max(1, bar.height / 2));
[ok, t] = await waitFoot(/Showing 1 h ·/);
check('click on a bar selects that hour', ok, t);
await page.mouse.move(bar.x + bar.width / 2, bar.y + Math.max(1, bar.height / 2));
await page.waitForTimeout(200);
const tip = (await page.locator('.tooltip').count()) ? await page.locator('.tooltip').innerText() : '';
check('bar tooltip shows count and hour', /connections/.test(tip) && /→/.test(tip), tip.replace(/\n/g, ' | '));
await shot('bar-click-tooltip');

// invalid input is refused and Escape restores it
const before = await fromIn.inputValue();
await type(fromIn, 'not a time');
check('invalid time is marked', await fromIn.evaluate((e) => e.classList.contains('bad')));
await fromIn.press('Escape');
check('Escape restores the field', (await fromIn.inputValue()) === before, await fromIn.inputValue());

// the window survives a page switch and the topology comes back at once (page cache)
const keepFrom = await fromIn.inputValue();
await page.click('nav button[data-view="alerts"]');
await page.waitForSelector('article.alert', { timeout: 30000 });
const s = Date.now();
await page.click('nav button[data-view="graph"]');
await topoReady();
const back = Date.now() - s;
check('window kept after visiting Alerts', (await fromIn.inputValue()) === keepFrom, `${await fromIn.inputValue()} (was ${keepFrom})`);
check('topology shown again within 1.5 s', back < 1500, `${back} ms`);

// display zone and light theme
await page.click('header button:has-text("Local")');
await page.waitForTimeout(300);
check('fields follow the Local zone', /local, UTC/.test(await page.locator('.tw .fields').innerText()), await fromIn.inputValue());
await page.click('header button:has-text("Light")');
await page.waitForTimeout(400);
await shot('light-local');
await page.click('header button:has-text("Dark")');
await page.click('header button:has-text("UTC")');

for (const m of ['Attack flow', 'Host-centric', 'Matrix']) {
  await page.click(`.topo .seg button:has-text("${m}")`);
  await page.waitForTimeout(1200);
  await shot(`mode-${m.replace(/\W+/g, '-')}`);
}
await page.click('.topo .seg button:has-text("Zones")');
check('no page errors', errors.length === 0, errors.slice(0, 3).join(' || '));
fs.writeFileSync(path.join(shots, 'results.json'), JSON.stringify(results, null, 1));
const bad = results.filter((r) => !r.pass);
log(`${results.length - bad.length}/${results.length} passed`);
await browser.close();
