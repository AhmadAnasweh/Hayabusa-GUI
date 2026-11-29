// GUI test of the 1.1 features in the REAL app (WebView2 over the debug port), on the synthetic ACME demo case
// with the threat-intel mock (tests\gui\run-gui-test.ps1 -MockIntel 9911 -Case <ACME-demo.case>):
// tabs that keep their state, Search (free text + fields, right-click include/exclude, filter builder,
// histogram, field list), Indicator search (fits the window, no text over other columns, verdict card),
// Network topology (light theme, nothing disappears while a node is pressed), Threat intel (keys, lookup,
// verdicts, first-seen alerts), the threat-intel offer before an analysis, and every page fits the window.
// usage: node e2e/round2.mjs <port> <shotsDir> <expected-first-seen.json>
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, shots, expectFile] = process.argv.slice(2);
const expected = JSON.parse(fs.readFileSync(expectFile, 'utf8'));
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
const results = [];
let n = 0;
const check = (name, ok, why = '') => { results.push({ name, pass: !!ok, why: String(why) }); log(`${ok ? 'pass' : 'FAIL'} ${name}${why !== '' ? ': ' + why : ''}`); };
const shot = (name) => page.screenshot({ path: path.join(shots, `${String(++n).padStart(2, '0')}-${name.replace(/[^a-z0-9]+/gi, '-').slice(0, 60)}.png`) });
const A = '.pane.active';
const nav = (v, mod) => page.click(`nav button[data-view="${v}"]`, mod ? { modifiers: [mod] } : undefined);
const tabs = () => page.locator('.tabbar .tab').allInnerTexts().then((t) => t.map((x) => x.replace(/\s*✕\s*$/, '').trim()));
async function fits(label, vertical = true) {
  const m = await page.evaluate((sel) => {
    const v = document.querySelector(`${sel} section.view`);
    return v ? { w: v.scrollWidth - v.clientWidth, h: v.scrollHeight - v.clientHeight, fill: v.classList.contains('fill') } : null;
  }, A);
  check(`${label}: no sideways scrolling`, m && m.w <= 2, m ? `${m.w}px` : 'no view');
  if (vertical && m?.fill) check(`${label}: fits the window height (lists scroll inside)`, m.h <= 2, `${m.h}px taller`);
}
/** Cells whose text runs over the next column (overflow visible and wider than the cell). */
async function spills(sel) {
  return page.evaluate((s) => {
    const out = [];
    for (const td of document.querySelectorAll(s)) {
      if (td.offsetParent === null) continue;
      const cs = getComputedStyle(td);
      if (td.scrollWidth > td.clientWidth + 2 && cs.overflow === 'visible' && cs.whiteSpace === 'nowrap') out.push(td.innerText.slice(0, 50));
    }
    return out;
  }, sel);
}

// fresh start: no saved tabs, dark theme
await page.waitForSelector('header');
await page.evaluate(() => { for (const k of Object.keys(localStorage)) if (k.startsWith('soc.tabs')) localStorage.removeItem(k); localStorage.setItem('soc.onboarded', '1'); localStorage.setItem('soc.theme', 'dark'); });
await page.reload();
await page.waitForFunction(() => /Case:/.test(document.querySelector('header')?.innerText ?? ''), null, { timeout: 60000 });
await page.waitForSelector('.tabbar');
check('case opened with a tab bar', (await tabs()).length >= 1, (await tabs()).join(' | '));
await shot('start');

// ---------------- tabs
await nav('search');
await page.waitForSelector(`${A} .qb`);
await page.fill(`${A} .qb`, 'administrator EventID:4624');
await page.press(`${A} .qb`, 'Enter');
await page.waitForFunction((a) => /\d+ detections/.test(document.querySelector(`${a} [role=status]`)?.textContent ?? '') && !/searching/.test(document.querySelector(`${a} [role=status]`)?.textContent ?? ''), A, { timeout: 60000 });
await nav('alerts', 'Control');
await page.waitForSelector(`${A} .feed`);
let t = await tabs();
check('Ctrl+click opens a page in a new tab', t.length >= 3 && t.some((x) => x.startsWith('Search:')) && t.includes('Alerts'), t.join(' | '));
await page.locator('.tabbar .tab[data-view="search"]').first().click();
check('a tab keeps its query when you come back', (await page.inputValue(`${A} .qb`)) === 'administrator EventID:4624');
await nav('search', 'Control');
await page.waitForSelector(`${A} .qb`);
check('a second Search tab starts empty', (await page.inputValue(`${A} .qb`)) === '');
await page.fill(`${A} .qb`, 'mimikatz');
await page.press(`${A} .qb`, 'Enter');
await page.waitForTimeout(1500);
t = await tabs();
check('two Search tabs side by side, each with its own query', t.filter((x) => x.startsWith('Search:')).length === 2, t.join(' | '));
await shot('tabs');
// middle click closes
const before = (await tabs()).length;
await page.locator('.tabbar .tab.on').click({ button: 'middle' });
check('middle click closes a tab', (await tabs()).length === before - 1);
// tabs come back after a restart of the page (saved per case)
await page.waitForTimeout(700);
await page.reload();
await page.waitForSelector('.tabbar');
await page.waitForTimeout(800);
t = await tabs();
check('tabs are restored when the case is opened again', t.some((x) => x.startsWith('Search: administrator')) && t.includes('Alerts'), t.join(' | '));
await page.locator('.tabbar .tab[data-view="search"]').first().click();
await page.waitForSelector(`${A} .qb`);
check('a restored Search tab has its query', (await page.inputValue(`${A} .qb`)) === 'administrator EventID:4624');

// ---------------- search: raw events, right click, builder, histogram, fields
await page.click(`${A} .tabs button:has-text("Raw events")`);
await page.waitForSelector(`${A} table.res tbody tr`, { timeout: 60000 });
const total0 = await page.locator(`${A} [role=status]`).innerText();
check('free text + field query finds raw events', /^[1-9][\d,]* events/.test(total0), total0);
const row0 = page.locator(`${A} table.res tbody tr`).first();
await row0.locator('td').nth(1).click({ button: 'right' });
await page.waitForSelector('.ctx');
const menu = await page.locator('.ctx').innerText();
check('right click on a value offers include / exclude', /Include: host is/.test(menu) && /Exclude: host is not/.test(menu), menu.split('\n').slice(0, 3).join(' / '));
await shot('search-right-click');
await page.locator('.ctx button', { hasText: 'Exclude: host is not' }).click();
await page.waitForSelector(`${A} .pill.neg`);
await page.waitForTimeout(1500);
check('exclude adds a NOT filter pill', /NOT host is/.test(await page.locator(`${A} .pill.neg`).first().innerText()));
await shot('search-excluded');
// right-click the Event ID cell (the request: "press on 4624 ... include or exclude")
await page.locator(`${A} table.res tbody tr`).first().locator('td').nth(3).click({ button: 'right' });
await page.waitForSelector('.ctx');
check('right click on the Event ID offers include / exclude', /EventID is "4624"/.test(await page.locator('.ctx').innerText()));
await page.keyboard.press('Escape');
// builder
await page.click(`${A} button:has-text("Add filter")`);
await page.waitForSelector(`${A} .fe`);
await page.fill('#fe-field', 'IpAddress');
await page.locator(`${A} .fe .flist button`).first().click();
await page.selectOption('#fe-op', 'contains');
await page.fill('#fe-value', '192.0.2');
await shot('filter-builder');
await page.click(`${A} .fe button:has-text("Add filter")`);
await page.waitForTimeout(2500);
const pills = await page.locator(`${A} .pill`).allInnerTexts();
check('the builder adds "IpAddress contains 192.0.2"', pills.some((p) => /IpAddress contains 192\.0\.2/.test(p)), pills.join(' | '));
const total1 = await page.locator(`${A} [role=status]`).innerText();
check('builder filter narrows the results', /^[1-9]/.test(total1) && total1 !== total0, `${total0} -> ${total1}`);
const hasHist = await page.locator(`${A} .hist rect.bar`).count();
check('histogram of the hits is drawn', hasHist > 0, `${hasHist} bars`);
const fieldCount = await page.locator(`${A} .fields .fld`).count();
check('field list shows the fields of the results', fieldCount > 5, `${fieldCount} fields`);
await page.locator(`${A} .fields .fname`, { hasText: 'TargetUserName' }).first().click();
await page.waitForTimeout(300);
await shot('search-fields');
check('search cells never run into the next column', (await spills(`${A} table.res td`)).length === 0, (await spills(`${A} table.res td`)).join(' | '));
await fits('Search');

// ---------------- indicator search
await nav('pivot');
await page.getByLabel('Indicator', { exact: true }).fill('192.0.2.3');
await page.click(`${A} .pivot form button[type=submit]`);
await page.waitForSelector(`${A} table.evs`, { timeout: 60000 });
await page.waitForTimeout(1200);
await page.locator(`${A} table.evs tbody tr`).first().click();
await page.waitForSelector(`${A} .drawer`);
await page.waitForTimeout(1200);
await shot('pivot-with-detail');
check('Indicator search: event cells never run into the next column', (await spills(`${A} table.evs td`)).length === 0, (await spills(`${A} table.evs td`)).join(' | '));
const overlap = await page.evaluate((a) => {
  // the Event column's text ends before the What column starts, on every row
  const bad = [];
  for (const tr of document.querySelectorAll(`${a} table.evs tbody tr`)) {
    const tds = tr.querySelectorAll('td');
    const ev = tds[2], what = tds[3];
    if (!ev || !what) continue;
    const r = document.createRange();
    r.selectNodeContents(ev);
    const textRight = Math.min(r.getBoundingClientRect().right, ev.getBoundingClientRect().right + (getComputedStyle(ev).overflow === 'hidden' ? 0 : 1e6));
    if (textRight > what.getBoundingClientRect().left + 1) bad.push(ev.innerText.slice(0, 40));
  }
  return bad;
}, A);
check('Indicator search: no text overlaps with the panel open', overlap.length === 0, overlap.join(' | '));
await fits('Indicator search');
const tiCard = (await page.locator(`${A} .ticard`).count()) ? await page.locator(`${A} .ticard`).innerText() : '(none before the lookup)';

// ---------------- threat intel: keys, lookup, verdicts
await nav('intel');
log('  intel page opened');
await page.waitForSelector(`${A} .intel table`);
// the settings open by themselves while no key is saved
await page.waitForSelector(`${A} .settings`, { timeout: 10000 }).catch(async () => page.click(`${A} button:has-text("API keys & settings")`));
log('  settings shown');
await page.fill(`${A} input[aria-label="VirusTotal API key"]`, 'wrong-key');
await page.click(`${A} .key:has(input[aria-label="VirusTotal API key"]) button:has-text("Test")`);
await page.waitForSelector('.toast:has-text("key")', { timeout: 15000 });
check('a wrong VirusTotal key is reported', /refused the key/.test(await page.locator('.toast').innerText()), await page.locator('.toast').innerText());
await page.fill(`${A} input[aria-label="VirusTotal API key"]`, 'demo-vt-key');
await page.click(`${A} .key:has(input[aria-label="VirusTotal API key"]) button:has-text("Save")`);
await page.fill(`${A} input[aria-label="AbuseIPDB API key"]`, 'demo-abuse-key');
await page.click(`${A} .key:has(input[aria-label="AbuseIPDB API key"]) button:has-text("Save")`);
await page.waitForTimeout(800);
// fast rate for the mock
for (const lbl of ['VirusTotal', 'AbuseIPDB']) {
  const inp = page.locator(`${A} .key:has(h3:has-text("${lbl}")) input[type=number]`);
  await inp.fill('600');
  await inp.dispatchEvent('change');
  await page.waitForTimeout(400);
}
await shot('intel-settings');
const keyfile = await page.evaluate(() => 0);
void keyfile;
await page.click(`${A} button:has-text("Start lookup"), ${A} button:has-text("Continue")`);
await page.waitForFunction(() => window.document.querySelector('.pane.active .intel')?.innerText.includes('Finished'), null, { timeout: 120000 });
await page.waitForTimeout(2500);
await shot('intel-results');
const verdicts = await page.evaluate((a) => Object.fromEntries([...document.querySelectorAll(`${a} .intel tbody tr`)].map((tr) => [tr.querySelector('td')?.innerText.trim(), tr.querySelectorAll('td')[1]?.innerText.trim()])), A);
check('RU address marked malicious', verdicts['192.0.2.3'] === 'malicious', JSON.stringify(verdicts));
check('NL address marked malicious (high-risk country, services say clean)', verdicts['192.0.2.4'] === 'malicious');
check('CN address marked malicious (high-risk country)', verdicts['192.0.2.5'] === 'malicious');
check('US / DE addresses clean', verdicts['192.0.2.1'] === 'clean' && verdicts['192.0.2.2'] === 'clean' && verdicts['192.0.2.6'] === 'clean');
const sent = fs.existsSync(path.join(shots, 'mock-requests.jsonl')) ? fs.readFileSync(path.join(shots, 'mock-requests.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : [];
const sentIps = [...new Set(sent.filter((x) => x.key_ok && x.ip !== '127.0.0.1').map((x) => x.ip))].sort();
check('only the public addresses were sent', JSON.stringify(sentIps) === JSON.stringify(['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5', '192.0.2.6']), sentIps.join(', '));
await fits('Threat intel');

// first-seen alerts
const fs15 = await page.evaluate(async () => {
  const { invoke } = window.__TAURI_INTERNALS__;
  const r = await invoke('api', { method: 'alerts.feed', params: { sources: ['anomaly'] } });
  return r.groups.filter((g) => g.rule_id === 'BA-015' || g.rule_id === 'BA-016').map((g) => ({ rule: g.rule_id, host: g.host, n: g.n, level: g.level }));
});
const n15 = fs15.filter((g) => g.rule === 'BA-015').reduce((a, g) => a + g.n, 0);
const n16 = fs15.filter((g) => g.rule === 'BA-016').reduce((a, g) => a + g.n, 0);
check(`first-seen per device: ${expected['BA-015'].length} findings`, n15 === expected['BA-015'].length, JSON.stringify(fs15));
check(`first-seen whole case: ${expected['BA-016'].length} findings`, n16 === expected['BA-016'].length);
await nav('alerts');
await page.waitForTimeout(2500);
check('Alerts lists the first-seen rule', /First connection from this address or country to the device/.test(await page.locator(`${A} .feed`).innerText()));
await shot('alerts-first-seen');
// the verdict reaches the Indicator search
await page.locator('.tabbar .tab[data-view="pivot"]').first().click();
await page.click(`${A} .pivot form button[type=submit]`);
await page.waitForSelector(`${A} .ticard`, { timeout: 30000 });
check('Indicator search shows the verdict of an IP', /malicious/.test(await page.locator(`${A} .ticard`).innerText()), tiCard);
await shot('pivot-verdict');

// ---------------- topology: light theme, press and hold
await nav('graph');
await page.click('header button:has-text("Light")');
await page.waitForTimeout(3500);
await shot('topology-light');
const box = await page.evaluate(() => {
  const cy = window.__socTopo;
  const nd = cy.nodes().filter((x) => !x.hasClass('zone') && !x.hasClass('colhead') && x.data('kind') === 'external_ip')[0] ?? cy.nodes().filter((x) => !x.hasClass('zone') && !x.hasClass('colhead'))[0];
  const p = nd.renderedPosition();
  const r = cy.container().getBoundingClientRect();
  return { x: r.left + p.x, y: r.top + p.y, id: nd.id() };
});
await page.mouse.move(box.x, box.y);
await page.waitForTimeout(400);
const hoverMin = await page.evaluate(() => Math.min(...window.__socTopo.nodes().filter((x) => !x.hasClass('zone') && !x.hasClass('colhead')).map((x) => Number(x.style('opacity')))));
check('hovering a node keeps the others visible (light theme)', hoverMin >= 0.25, `lowest opacity ${hoverMin}`);
await page.mouse.down();
await page.waitForTimeout(1200);
const holdDim = await page.evaluate(() => window.__socTopo.elements('.dim').length);
await shot('topology-hold');
check('pressing and holding a node hides nothing', holdDim === 0, `${holdDim} dimmed`);
await page.mouse.move(box.x + 50, box.y + 30, { steps: 6 });
const dragDim = await page.evaluate(() => window.__socTopo.elements('.dim').length);
check('dragging a node hides nothing', dragDim === 0, `${dragDim} dimmed`);
await page.mouse.up();
await page.click('header button:has-text("Dark")');

// ---------------- the offer before an analysis
await nav('case');
await page.waitForTimeout(800);
// choose evidence (typed path), open the dialog that comes before every analysis, then cancel it
await page.getByLabel('Add folder…: path', { exact: true }).fill('D:\\SOC-Tools\\soc-tool\\work\\datasets\\acme-demo\\ACME-HR-LAPTOP4');
await page.keyboard.press('Enter');
await page.click(`${A} button:has-text("Start analysis")`);
await page.waitForSelector('.modal.rules', { timeout: 10000 });
await page.locator('.modal.rules label:has-text("Threat intelligence for IP addresses") input').check();
await page.waitForTimeout(300);
await shot('analysis-offer');
const offerText = await page.locator('.modal.rules').innerText();
check('before an analysis, threat intel is offered (VirusTotal / AbuseIPDB)', /Threat intelligence for IP addresses/.test(offerText) && /VirusTotal/.test(offerText) && /AbuseIPDB/.test(offerText));
check('saved keys are reused (not asked again)', /key saved/.test(offerText));
await page.click('.modal.rules button:has-text("Cancel")');
// take the evidence off the list again
await page.locator(`${A} button[aria-label^="Remove"]`).first().click().catch(() => {});

// ---------------- every page fits the window
for (const v of ['alerts', 'summary', 'timeline', 'devices', 'graph', 'pivot', 'anomaly', 'process', 'search', 'intel', 'annotations', 'export']) {
  await nav(v);
  await page.waitForTimeout(v === 'graph' || v === 'devices' ? 2500 : 1500);
  await fits(`page ${v}`, true);
}

check('no script errors', errors.length === 0, errors.slice(0, 3).join(' | '));
const failed = results.filter((r) => !r.pass);
fs.writeFileSync(path.join(shots, 'results.json'), JSON.stringify({ results, errors }, null, 1));
log(`${results.length - failed.length}/${results.length} passed`);
await browser.close();
process.exit(failed.length ? 1 : 0);
