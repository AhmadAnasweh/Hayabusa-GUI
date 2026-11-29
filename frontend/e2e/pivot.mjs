// Indicator search in the REAL app. For each expectation: type the value, check the detected type, the
// number of events, which hosts light up and which stay dark; click a lit host (list narrows to it), a rule
// (detections narrow to it), open a detection and verify its Hayabusa line ("Show line"), pivot on a
// related value. Screenshots of every search.
// usage: node e2e/pivot.mjs <port> <caseDir> <shotsDir> <expect.json>
// expect.json: [{"q": "...", "kind": "ip", "events": 10 | "events_min": 1, "hosts": [...] | "hosts_include": [...],
//                "not_hosts": [...], "rules_min": 0, "alerts_min": 0}]
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, caseDir, shots, expectFile] = process.argv.slice(2);
const expects = JSON.parse(fs.readFileSync(expectFile, 'utf8'));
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
await page.waitForSelector('header');
// tabs are remembered per case: start without them
await page.evaluate(() => { for (const k of Object.keys(localStorage)) if (k.startsWith('soc.tabs')) localStorage.removeItem(k); localStorage.setItem('soc.onboarded', '1'); });
await page.reload();
await page.waitForSelector('header');
await page.keyboard.press('Escape');
const results = [];
let n = 0;
const check = (name, ok, why = '') => { results.push({ name, pass: !!ok, why: String(why) }); log(`${ok ? 'pass' : 'FAIL'} ${name}${why ? ': ' + why : ''}`); };
const shot = (name) => page.screenshot({ path: path.join(shots, `${String(++n).padStart(2, '0')}-${name.replace(/[^a-z0-9]+/gi, '-').slice(0, 60)}.png`) });
const nav = (v) => page.click(`nav button[data-view="${v}"]`);

if (!/Case:/.test(await page.locator('header').innerText())) {
  await page.getByTitle(`Open ${caseDir}`, { exact: true }).first().click();
  await page.waitForFunction(() => /Case:/.test(document.querySelector('header')?.innerText ?? ''), null, { timeout: 60000 });
}
await nav('pivot');
await page.waitForSelector('.pivot');
const intro = await page.locator('.pivot').innerText();
check('first visit explains the page', /where it appears in the case/i.test(intro));
const starts = await page.locator('.intro .chip.link').count();
log(`starting suggestions: ${starts}`);
await shot('intro');

async function search(q) {
  const s = Date.now();
  await page.getByLabel('Indicator', { exact: true }).fill(q);
  await page.getByLabel('Indicator type', { exact: true }).selectOption('auto');
  await page.click('.pivot form button[type=submit]');
  await page.waitForFunction((v) => window.__socPivotData?.q === v, q, { timeout: 120000 });
  await page.waitForFunction(() => !!window.__socPivotEvents, null, { timeout: 60000 }); // cleared when a search starts
  return Date.now() - s;
}

for (const x of expects) {
  const ms = await search(x.q);
  const d = await page.evaluate(() => window.__socPivotData);
  const lit = d.hosts.filter((h) => h.hit).map((h) => h.host).sort();
  log(`"${x.q}": ${d.kind}, ${d.events} events, ${d.alerts} detections, lit ${lit.join(', ')} (${ms} ms)`);
  if (x.kind) check(`${x.q}: searched as ${x.kind}`, d.kind === x.kind, d.kind);
  if (x.events !== undefined) check(`${x.q}: exactly ${x.events} events`, d.events === x.events, d.events);
  if (x.events_min !== undefined) check(`${x.q}: at least ${x.events_min} events`, d.events >= x.events_min, d.events);
  if (x.alerts_min !== undefined) check(`${x.q}: at least ${x.alerts_min} detections`, d.alerts >= x.alerts_min, d.alerts);
  if (x.hosts) check(`${x.q}: lit hosts are exactly ${x.hosts.join(', ')}`, JSON.stringify(lit) === JSON.stringify([...x.hosts].sort()), lit.join(', '));
  if (x.hosts_include) check(`${x.q}: lit hosts include ${x.hosts_include.join(', ')}`, x.hosts_include.every((h) => lit.includes(h)), lit.join(', '));
  if (x.not_hosts) check(`${x.q}: ${x.not_hosts.join(', ')} stay dark`, x.not_hosts.every((h) => !lit.includes(h)), lit.join(', '));
  if (x.rules_min !== undefined) check(`${x.q}: at least ${x.rules_min} rule(s)`, d.rules.length >= x.rules_min, d.rules.length);
  check(`${x.q}: map draws the lit hosts`, await page.evaluate((k) => (window.__socPivot?.nodes('node.on').length ?? -1) === k, lit.length));
  const ev = await page.evaluate(() => window.__socPivotEvents);
  if (d.events > 0) check(`${x.q}: events listed (${d.events} in the list's total)`, ev?.hits?.length > 0 && ev.total === d.events, `${ev?.hits?.length} shown of ${ev?.total}`);
  const wide = () => page.evaluate(() => { const v = document.querySelector('.pane.active section.view'); return v ? v.scrollWidth - v.clientWidth : 0; });
  check(`${x.q}: page fits the window (no sideways scrolling)`, (await wide()) <= 2, `${await wide()} px wider`);
  await shot(`search-${x.q}`);

  // a lit host on the map: the lists narrow to it
  if (lit.length) {
    const host = lit[0];
    await page.evaluate((h) => window.__socPivot.$(`node[host = "${h}"]`).emit('tap'), host);
    await page.waitForSelector('.pane.active .pivot .side', { timeout: 10000 });
    await page.waitForFunction((h) => (window.__socPivotEvents?.hits ?? []).every((e) => e.host === h) && (document.querySelector('.pivot')?.innerText ?? '').toLowerCase().includes(`on ${h}`.toLowerCase()), host, { timeout: 30000 });
    check(`${x.q}: clicking ${host} narrows the list to it`, true);
    await page.waitForTimeout(300);
    const side = await page.locator('.pivot .side').boundingBox();
    const vw = await page.evaluate(() => window.innerWidth);
    check(`${x.q}: host panel fully on screen, page still fits`, side && side.x + side.width <= vw && (await wide()) <= 2, `panel ends at ${Math.round((side?.x ?? 0) + (side?.width ?? 0))} of ${vw}; ${await wide()} px wider`);
    await shot(`host-${x.q}`);
    await page.click('.pane.active .pivot .side button[aria-label="Close"]');
  }
  // a rule: the detections list narrows to it; one detection opened and its Hayabusa line verified
  if (d.rules.length) {
    // rules are one of the lists at the bottom; clicking a rule lists its detections there
    await page.click('.pane.active .lowerp .seg button:has-text("Rules")');
    await page.locator('.pane.active .lowerp table.grid tbody tr.click').first().click();
    await page.waitForFunction(() => /^Detections/.test(document.querySelector('.pane.active .lowerp .seg button.on')?.textContent ?? '') && (window.__socPivotEvents?.hits?.length ?? 0) > 0, null, { timeout: 30000 });
    const rule = d.rules[0];
    const narrowed = await page.waitForFunction((t) => { const h = window.__socPivotEvents?.hits ?? []; return h.length > 0 && h.every((e) => e.rule_title === t); }, rule.rule_title, { timeout: 30000 }).then(() => true, () => false);
    const evs = await page.evaluate(() => window.__socPivotEvents?.hits ?? []);
    check(`${x.q}: rule filter lists only "${rule.rule_title}"`, narrowed, `${evs.length} rows, ${rule.n} expected`);
    check(`${x.q}: rule filter count matches the rules table`, (await page.evaluate(() => window.__socPivotEvents?.total)) === rule.n, `${await page.evaluate(() => window.__socPivotEvents?.total)} vs ${rule.n}`);
    await page.locator('.pane.active .pivot table.evs tbody tr').first().click();
    await page.waitForSelector('button:has-text("Show line")', { timeout: 30000 });
    await page.click('button:has-text("Show line")');
    await page.waitForSelector('pre.rawline', { timeout: 30000 });
    check(`${x.q}: detection's Hayabusa line read back and verified`, (await page.locator('text=SHA-256 matches').count()) > 0);
    await shot(`raw-line-${x.q}`);
    await page.keyboard.press('Escape');
  }
}
// pivot on a related value (the "Related values" list)
if (await page.locator('.pane.active .lowerp .seg button:has-text("Related values")').count()) await page.click('.pane.active .lowerp .seg button:has-text("Related values")');
const rel = page.locator('.pane.active .pivot .rel .chip.link').first();
if (await rel.count()) {
  const v = (await rel.innerText()).trim();
  await rel.click();
  await page.waitForFunction((q) => window.__socPivotData?.q === q, v, { timeout: 120000 });
  check(`related value "${v}" opens its own search`, true);
  await shot('related');
}
// light theme and local time
await page.click('header button:has-text("Light")');
await page.waitForTimeout(500);
await shot('light');
await page.click('header button:has-text("Dark")');
check('no page errors', errors.length === 0, errors.slice(0, 3).join(' || '));
fs.writeFileSync(path.join(shots, 'results.json'), JSON.stringify(results, null, 1));
log(`${results.filter((r) => r.pass).length}/${results.length} passed`);
await browser.close();
