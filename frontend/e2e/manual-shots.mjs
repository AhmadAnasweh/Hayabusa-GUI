// Screenshots for the user manual, taken in the REAL app on the synthetic ACME demo case (threat-intel answers
// from the local mock). The part of the window each step is about is marked with a numbered box drawn on
// top of the app just before the screenshot (removed right after).
// usage: node e2e/manual-shots.mjs <port> <outDir> <evidenceDir>
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, out, evidence] = process.argv.slice(2);
fs.mkdirSync(out, { recursive: true });
let browser;
for (let i = 0; ; i++) {
  try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); break; } catch (e) { if (i > 120) throw e; await new Promise((r) => setTimeout(r, 1000)); }
}
const page = browser.contexts()[0].pages()[0];
const A = '.pane.active';
const log = (m) => console.log(m);
const nav = (v, mod) => page.click(`nav button[data-view="${v}"]`, mod ? { modifiers: [mod] } : undefined);
const wait = (ms) => page.waitForTimeout(ms);

/** Draw numbered boxes over elements (locators or {x,y,width,height}), take the screenshot, remove them. */
async function shot(name, marks = []) {
  const boxes = [];
  for (const m of marks) {
    const b = m.box ?? (await page.locator(m.sel).first().boundingBox().catch(() => null));
    if (b) boxes.push({ ...b, n: m.n, label: m.label ?? '', side: m.side ?? 'top' });
    else log(`  (mark ${m.n} of ${name}: ${m.sel} not found)`);
  }
  await page.evaluate((bs) => {
    const root = document.createElement('div');
    root.id = '__marks';
    root.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:99999;font:600 13px "Segoe UI",sans-serif';
    for (const b of bs) {
      const box = document.createElement('div');
      box.style.cssText = `position:fixed;left:${b.x - 4}px;top:${b.y - 4}px;width:${b.width + 8}px;height:${b.height + 8}px;border:3px solid #ff3b30;border-radius:8px;box-shadow:0 0 0 4px rgba(255,59,48,.22)`;
      root.appendChild(box);
      const badge = document.createElement('div');
      const bx = Math.max(2, b.x - 17), by = Math.max(2, b.y - 17);
      badge.style.cssText = `position:fixed;left:${bx}px;top:${by}px;width:28px;height:28px;border-radius:50%;background:#ff3b30;color:#fff;display:grid;place-items:center;font-size:15px;font-weight:800;box-shadow:0 2px 6px rgba(0,0,0,.4)`;
      badge.textContent = String(b.n);
      root.appendChild(badge);
      if (b.label) {
        const l = document.createElement('div');
        const below = b.side === 'bottom';
        l.style.cssText = `position:fixed;left:${bx + 32}px;top:${below ? b.y + b.height + 8 : Math.max(2, b.y - 40)}px;background:#ff3b30;color:#fff;padding:3px 9px;border-radius:6px;max-width:460px;box-shadow:0 2px 6px rgba(0,0,0,.4)`;
        l.textContent = b.label;
        root.appendChild(l);
      }
    }
    document.body.appendChild(root);
  }, boxes);
  await wait(150);
  await page.screenshot({ path: path.join(out, `${name}.png`) });
  await page.evaluate(() => document.getElementById('__marks')?.remove());
  log(`shot ${name} (${boxes.length} marks)`);
}

await page.waitForSelector('header');
await page.evaluate(() => { for (const k of Object.keys(localStorage)) if (k.startsWith('soc.tabs')) localStorage.removeItem(k); localStorage.setItem('soc.onboarded', '1'); localStorage.setItem('soc.theme', 'dark'); localStorage.setItem('soc.tz', 'utc'); });
await page.reload();
await page.waitForFunction(() => /Case:/.test(document.querySelector('header')?.innerText ?? ''), null, { timeout: 60000 });
await page.waitForSelector('.tabbar');
await wait(1500);

// 1. case page
await shot('01-case', [{ sel: `${A} section.view`, n: 1, label: 'The open case: evidence, hosts, clock skew, analysis', side: 'bottom' }, { sel: 'nav', n: 2, label: 'Pages (keyboard: the key on the left)' }]);

// 2. the dialog before an analysis, with the threat-intel offer
await page.getByLabel('Add folder…: path', { exact: true }).fill(evidence);
await page.keyboard.press('Enter');
await wait(500);
await shot('02-add-evidence', [{ sel: `${A} [aria-label="Add folder…: path"]`, n: 1, label: 'Type or pick evidence: a folder of .evtx files' }, { sel: `${A} button:has-text("Start analysis")`, n: 2, label: 'Start analysis' }]);
await page.click(`${A} button:has-text("Start analysis")`);
await page.waitForSelector('.modal.rules');
await page.locator('.modal.rules label:has-text("Threat intelligence for IP addresses") input').check();
await wait(400);
await page.locator('.modal.rules section:has-text("Threat intelligence")').scrollIntoViewIfNeeded();
await shot('03-analysis-dialog-intel', [{ sel: '.modal.rules section:has-text("Threat intelligence for IP addresses")', n: 1, label: 'Optional: check every public IP with VirusTotal / AbuseIPDB after the analysis' }]);
await page.click('.modal.rules button:has-text("Cancel")');
await page.locator(`${A} button[aria-label^="Remove"]`).first().click().catch(() => {});

// 3. alerts, in a new tab
await nav('alerts');
await page.waitForSelector(`${A} .feed .alert`, { timeout: 60000 });
await wait(1200);
await shot('04-alerts', [{ sel: '.tabbar', n: 1, label: 'Tabs: every page you open stays as you left it' }, { sel: `${A} .feed .alert:has-text("First connection from this address")`, n: 2, label: 'First-seen alert (BA-015) from the threat-intel rules' }]);

// 4. tabs: several searches at once
await nav('search');
await page.waitForSelector(`${A} .qb`);
await page.fill(`${A} .qb`, 'administrator EventID:4624');
await page.press(`${A} .qb`, 'Enter');
await wait(2500);
await page.click(`${A} .tabs button:has-text("Raw events")`);
await page.waitForSelector(`${A} table.res tbody tr`, { timeout: 60000 });
await wait(2000);
await shot('05-search', [
  { sel: `${A} .qb`, n: 1, label: 'Free text and Field:value together, any letter case', side: 'bottom' },
  { sel: `${A} .hist`, n: 2, label: 'When the hits happened: drag across bars to choose a period' },
  { sel: `${A} .fields`, n: 3, label: 'Fields of the results: click one for its values, ＋ include, － exclude' },
  { sel: `${A} .tabs`, n: 4, label: 'Detections or raw events' },
]);
// right click
await page.locator(`${A} table.res tbody tr`).first().locator('td').nth(3).click({ button: 'right' });
await page.waitForSelector('.ctx');
await shot('06-search-right-click', [{ box: await page.locator(`${A} table.res tbody tr`).first().locator('td').nth(3).boundingBox(), n: 1, label: 'Right-click any value' }, { sel: '.ctx', n: 2, label: 'Include, exclude, contains, new tab, Indicator search, copy' }]);
await page.locator('.ctx button', { hasText: 'Exclude: EventID is not' }).click().catch(async () => { await page.keyboard.press('Escape'); });
await wait(1500);
// builder
await page.click(`${A} button:has-text("Add filter")`);
await page.waitForSelector(`${A} .fe`);
await page.fill('#fe-field', 'IpAddress');
await page.locator(`${A} .fe .flist button`).first().click();
await page.selectOption('#fe-op', 'contains');
await page.fill('#fe-value', '192.0.2');
await wait(300);
await shot('07-filter-builder', [{ sel: '#fe-field', n: 1, label: 'Field (suggested from this case)' }, { sel: '#fe-op', n: 2, label: 'is / is not / contains / exists / one of / between' }, { sel: '#fe-value', n: 3, label: 'Value: type it or pick one found in the results', side: 'bottom' }]);
await page.click(`${A} .fe button:has-text("Add filter")`);
await wait(2500);
await shot('08-filter-pills', [{ sel: `${A} .filters`, n: 1, label: 'Filters: click to edit, ± include/exclude, ● on/off, ✕ remove', side: 'bottom' }]);
// a second search tab
await nav('search', 'Control');
await page.waitForSelector(`${A} .qb`);
await page.fill(`${A} .qb`, 'calc.exe');
await page.press(`${A} .qb`, 'Enter');
await wait(1500);
await page.click(`${A} .tabs button:has-text("Raw events")`);
await page.waitForSelector(`${A} table.res tbody tr`, { timeout: 60000 });
await wait(1500);
await shot('09-two-search-tabs', [{ sel: '.tabbar', n: 1, label: 'Two Search tabs, each with its own query, filters and time range' }, { sel: 'nav button[data-view="search"]', n: 2, label: 'Ctrl+click (or middle click) a page: new tab' }]);
// detail panel inside the tab
await page.locator(`${A} table.res tbody tr`).first().click();
await page.waitForSelector(`${A} .drawer`);
await wait(1500);
await shot('10-detail-panel', [{ sel: `${A} .drawer`, n: 1, label: 'The detail panel opens inside the tab; right-click or ＋/－ a value', side: 'bottom' }]);
await page.keyboard.press('Escape');

// 5. indicator search with the verdict card
await nav('pivot');
await page.getByLabel('Indicator', { exact: true }).fill('192.0.2.3');
await page.click(`${A} .pivot form button[type=submit]`);
await page.waitForSelector(`${A} .ticard`, { timeout: 60000 });
await wait(2000);
await shot('11-indicator-search', [
  { sel: `${A} .pivot form`, n: 1, label: 'Any IP, user, file, hash or text', side: 'bottom' },
  { sel: `${A} .ticard`, n: 2, label: 'Threat-intel verdict of the address', side: 'bottom' },
  { sel: `${A} .lowerp .seg`, n: 3, label: 'Events, detections, rules, related values: the list scrolls inside' },
]);

// 6. threat intel
await nav('intel');
await page.waitForSelector(`${A} .intel table`);
if (!(await page.locator(`${A} .settings`).count())) await page.click(`${A} button:has-text("API keys & settings")`);
await wait(800);
await shot('12-intel-settings', [
  { sel: `${A} .keys`, n: 1, label: 'Your VirusTotal and/or AbuseIPDB API key (stored encrypted)', side: 'bottom' },
  { sel: `${A} .key:has(h3:has-text("High-risk countries"))`, n: 2, label: 'Countries that mark an address malicious (editable)' },
  { sel: `${A} .key:has(h3:has-text("First-seen rules"))`, n: 3, label: 'First-seen rules and their window in days' },
]);
await page.click(`${A} button:has-text("Hide settings")`);
await wait(500);
await shot('13-intel-results', [
  { sel: `${A} .act`, n: 1, label: 'Start / stop the lookup; progress per service' },
  { sel: `${A} .cards`, n: 2, label: 'Verdicts: click a card to list only those', side: 'bottom' },
  { sel: `${A} .tablewrap thead`, n: 3, label: 'Verdict, country, VirusTotal, AbuseIPDB and why: click an address for Indicator search' },
]);

// 7. topology, light theme
await nav('graph');
await page.click('header button:has-text("Light")');
await wait(4000);
const bad = await page.evaluate(() => {
  const cy = window.__socTopo;
  const n = cy.nodes('.ti-bad')[0];
  if (!n) return null;
  const bb = n.renderedBoundingBox({ includeLabels: true });
  const r = cy.container().getBoundingClientRect();
  return { x: r.left + bb.x1, y: r.top + bb.y1, width: bb.w, height: bb.h };
});
await shot('14-topology-light', [...(bad ? [{ box: bad, n: 1, label: 'Malicious address with its country' }] : []), { sel: 'header .seg[aria-label="Theme"]', n: 2, label: 'Light / dark theme [T]', side: 'bottom' }]);
await page.click('header button:has-text("Dark")');
await wait(800);

// 8. timeline, devices, summary, export (overview)
await nav('timeline');
await wait(3000);
await shot('15-timeline', [{ sel: `${A} section.view`, n: 1, label: 'Hayabusa detections per host over time; Shift+drag selects a time range', side: 'bottom' }]);
await nav('devices');
await wait(3000);
await shot('16-devices');
await nav('anomaly');
await wait(2500);
await shot('17-anomaly');
await nav('export');
await wait(1500);
await shot('18-export');
await browser.close();
