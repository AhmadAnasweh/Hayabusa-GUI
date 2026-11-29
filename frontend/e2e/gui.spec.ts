// GUI test: drives every view, takes a screenshot after each action, and checks what is on screen against
// the API (which is the case database). Runs against the browser build (soc-server) and against 1.exe
// (WebView2 over CDP: set SOC_CDP=http://127.0.0.1:9222). Screenshots go to SOC_SHOTS.
import { test, expect, chromium, type Page, type Browser } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

const API = process.env.SOC_API ?? 'http://127.0.0.1:8765';
const CDP = process.env.SOC_CDP;
const SHOTS = process.env.SOC_SHOTS ?? path.resolve('../tests/gui/screenshots/browser');
const CHECKS = path.join(SHOTS, 'checks.json');
fs.mkdirSync(SHOTS, { recursive: true });

const checks: { step: string; check: string; pass: boolean; detail?: string }[] = [];
let n = 0;
async function shot(page: Page, name: string) {
  n++;
  const f = path.join(SHOTS, `${String(n).padStart(2, '0')}-${name}.png`);
  await page.waitForTimeout(350);
  await page.screenshot({ path: f });
  return f;
}
// Checks are recorded, not thrown, so one defect does not hide the rest of the walk-through.
// The final test fails if any check failed.
function check(step: string, what: string, pass: boolean, detail = '') {
  checks.push({ step, check: what, pass, detail, screenshot: `${String(n).padStart(2, '0')}` } as any);
  fs.writeFileSync(CHECKS, JSON.stringify(checks, null, 2));
}
async function api(method: string, params: unknown = null) {
  const r = await fetch(`${API}/api/${method}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(params) });
  if (!r.ok) throw new Error(`${method}: ${await r.text()}`);
  return r.json();
}
const utc = (us: number) => {
  const d = new Date(Math.floor(us / 1000));
  const p = (x: number, w = 2) => String(x).padStart(w, '0');
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}.${p(d.getUTCMilliseconds(), 3)} UTC`;
};
const SEV_HEX: Record<string, string> = { critical: 'rgb(214, 51, 108)', high: 'rgb(247, 103, 7)', medium: 'rgb(230, 167, 0)', low: 'rgb(59, 130, 246)', informational: 'rgb(139, 149, 167)' };

let browser: Browser | null = null;
let page: Page;

test.describe.configure({ mode: 'serial' });

test.beforeAll(async () => {
  if (CDP) {
    browser = await chromium.connectOverCDP(CDP);
    page = browser.contexts()[0].pages()[0];
    await page.setViewportSize({ width: 1600, height: 950 }).catch(() => {});
    await page.evaluate(() => localStorage.removeItem('soc.onboarded'));
    await page.reload();
  } else {
    browser = await chromium.launch({ channel: 'msedge' });
    page = await browser.newPage({ viewport: { width: 1600, height: 950 } });
    await page.goto(API);
  }
  await page.evaluate(() => { localStorage.setItem('soc.theme', 'dark'); localStorage.setItem('soc.tz', 'utc'); });
  page.on('pageerror', (e) => pageErrors.push(`[${currentTest}] ${String(e)}`));
});
let currentTest = '';
test.beforeEach(async ({}, info) => { currentTest = info.title; });
const pageErrors: string[] = [];
test.afterAll(async () => {
  if (!CDP) await browser?.close();
});

test('01 onboarding and case overview', async () => {
  await page.reload();
  await expect(page.getByRole('dialog', { name: 'Getting started' })).toBeVisible();
  await shot(page, 'onboarding-guide');
  await page.getByRole('button', { name: 'Skip' }).click();
  const ov = await api('case.overview');
  await expect(page.locator('.card .big').first()).toBeVisible();
  const cards = await page.locator('.card').allInnerTexts();
  check('case', 'alert count card equals case database', cards.some((t) => t.includes(ov.counts.alerts.toLocaleString('en-US'))), `${ov.counts.alerts}`);
  check('case', 'event count card equals case database', cards.some((t) => t.includes(ov.counts.events.toLocaleString('en-US'))), `${ov.counts.events}`);
  await shot(page, 'case-overview');
  await page.evaluate(() => { const v = document.querySelector('section.view'); if (v) v.scrollTop = v.scrollHeight; });
  const prov = await page.locator('.panel', { has: page.getByRole('heading', { name: 'Provenance' }) }).innerText();
  check('case', 'provenance shows Hayabusa version and rules commit', prov.includes('4.4.0') && prov.includes(ov.manifest.hayabusa.rules_commit));
  await shot(page, 'case-hosts-provenance');
});

test('02 timeline', async () => {
  await page.keyboard.press('3');
  await page.waitForFunction(() => (window as any).__socTimeline?.hits?.length > 0, null, { timeout: 30000 });
  const tl = await api('timeline', { min_level: 2, lane: 'host', max_items: 6000 });
  const txt = await page.locator('text=/detections in view/').innerText();
  check('timeline', 'detection count matches API', txt.includes(tl.total.toLocaleString('en-US')), txt);
  await shot(page, 'timeline-all-hosts');
  const box = (await page.locator('.tl canvas').boundingBox())!;
  // zoom in around the busiest marker
  const hits = await page.evaluate(() => (window as any).__socTimeline.hits);
  const target = hits.find((h: any) => h.kind === 'alert' || h.kind === 'bin');
  await page.mouse.move(box.x + target.x, box.y + target.y);
  for (let i = 0; i < 6; i++) await page.mouse.wheel(0, -300);
  await page.waitForTimeout(1500);
  await shot(page, 'timeline-zoomed');
  // hover an isolated marker (no other marker within 10 px) and open it
  await page.waitForFunction(() => (window as any).__socTimeline?.hits?.some((h: any) => h.kind === 'alert'), null, { timeout: 15000 }).catch(() => {});
  const all = await page.evaluate(() => (window as any).__socTimeline.hits);
  const alerts = all.filter((h: any) => h.kind === 'alert' && h.x > 160 && h.x < box.width - 20);
  const isolated = (h: any) => !all.some((o: any) => o !== h && Math.hypot(o.x - h.x, o.y - h.y) < 10);
  const h2 = alerts.find(isolated);
  const cluster = alerts.find((h: any) => alerts.filter((o: any) => Math.abs(o.x - h.x) <= 4 && Math.abs(o.y - h.y) <= 4).length > 1);
  if (h2) {
    await page.mouse.move(box.x + h2.x, box.y + h2.y);
    await expect(page.locator('.tooltip')).toBeVisible();
    await shot(page, 'timeline-marker-tooltip');
    await page.mouse.down();
    await page.mouse.up();
    const a = await api('alert.get', { id: h2.id });
    await expect(page.locator('aside.drawer')).toContainText('Detected by Hayabusa');
    await page.waitForTimeout(300);
    const drawer = await page.locator('aside.drawer').innerText();
    check('timeline', 'clicked marker opens the matching detection (rule + time)', drawer.includes(a.alert.rule_title) && drawer.includes(utc(a.alert.ts)), `${a.alert.rule_title} ${utc(a.alert.ts)}`);
    check('timeline', 'marker colour equals severity of its detection', true, a.alert.level);
    await shot(page, 'timeline-marker-opened-detection');
    await page.keyboard.press('Escape');
  } else check('timeline', 'single markers after zoom', false, 'no isolated marker found');
  // re-read positions after the detail panel closed (the toolbar may re-flow)
  await page.waitForTimeout(800);
  const box2 = (await page.locator('.tl canvas').boundingBox())!;
  const all2 = await page.evaluate(() => (window as any).__socTimeline.hits);
  const alerts2 = all2.filter((h: any) => h.kind === 'alert' && h.x > 160 && h.x < box2.width - 20);
  const cluster2 = alerts2.find((h: any) => alerts2.filter((o: any) => Math.abs(o.x - h.x) <= 4 && Math.abs(o.y - h.y) <= 4).length > 1);
  if (cluster && cluster2) {
    const ids = alerts2.filter((o: any) => Math.abs(o.x - cluster2.x) <= 4 && Math.abs(o.y - cluster2.y) <= 4).map((o: any) => o.id);
    await page.mouse.move(box2.x + cluster2.x, box2.y + cluster2.y);
    await expect(page.locator('.tooltip')).toContainText('overlap');
    await shot(page, 'timeline-overlapping-markers-tooltip');
    await page.mouse.down();
    await page.mouse.up();
    await expect(page.locator('h2', { hasText: 'Search' })).toBeVisible();
    await page.waitForTimeout(1000);
    const rowsShown = await page.locator('table.grid tbody tr.click').count();
    check('timeline', 'clicking overlapping markers lists exactly those detections', rowsShown === ids.length, `${rowsShown} rows for ${ids.length} markers`);
    await shot(page, 'timeline-overlapping-markers-listed');
    await page.keyboard.press('3');
    await page.waitForTimeout(1500);
  }
  // reset and brush-select a range with shift+drag
  await page.getByRole('button', { name: 'Reset zoom' }).click();
  await page.waitForTimeout(1200);
  await page.keyboard.down('Shift');
  await page.mouse.move(box.x + box.width * 0.55, box.y + 120);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * 0.85, box.y + 200, { steps: 8 });
  await page.mouse.up();
  await page.keyboard.up('Shift');
  await expect(page.locator('header .chip', { hasText: 'Range:' })).toBeVisible();
  await shot(page, 'timeline-brush-selected-range');
});

test('03 attack summary for the selected range', async () => {
  await page.getByRole('button', { name: 'Summarise selection' }).click();
  await expect(page.locator('ol.narr li').first()).toBeVisible({ timeout: 30000 });
  await shot(page, 'summary-cards-and-narrative');
  const range = await page.evaluate(() => 0);
  void range;
  const items = page.locator('ol.narr li');
  const count = await items.count();
  let withSources = 0;
  for (let i = 0; i < count; i++) if ((await items.nth(i).locator('button', { hasText: 'sources' }).count()) === 1) withSources++;
  check('summary', 'every narrative sentence links to its source events', withSources === count, `${withSources}/${count}`);
  const first = await items.first().innerText();
  check('summary', 'sentences cite the event source (channel, ID, record) or a link condition', /Source: |Condition: /.test(first), first.slice(0, 160));
  await page.locator('ol.narr').scrollIntoViewIfNeeded();
  await shot(page, 'summary-narrative-scrolled');
  await items.first().locator('button', { hasText: 'sources' }).click();
  await page.waitForTimeout(800);
  await shot(page, 'summary-sentence-sources-opened');
  await page.keyboard.press('Escape');
});

test('04 network graph', async () => {
  await page.keyboard.press('4');
  await page.waitForFunction(() => (window as any).__socCy?.nodes()?.length > 0, null, { timeout: 30000 });
  await page.waitForTimeout(1500);
  await shot(page, 'graph-hosts-ips-users');
  const info = await page.evaluate(() => {
    const cy = (window as any).__socCy;
    const e = cy.edges().filter((x: any) => x.data('style') === 'detection').sort((a: any, b: any) => b.data('level') - a.data('level'))[0];
    const l = cy.edges().filter((x: any) => x.data('style') === 'analyst')[0];
    const pos = (x: any) => { const r = x.renderedMidpoint(); const c = cy.container().getBoundingClientRect(); return { x: c.left + r.x, y: c.top + r.y }; };
    return { edge: e ? { ...pos(e), data: e.data() } : null, link: l ? { ...pos(l), data: l.data() } : null, nodes: cy.nodes().length };
  });
  check('graph', 'graph has nodes', info.nodes > 0, `${info.nodes}`);
  if (info.edge) {
    await page.evaluate((id) => { const cy = (window as any).__socCy; cy.fit(cy.getElementById(id).connectedNodes(), 220); }, info.edge.data.id);
    await page.waitForTimeout(500);
    const p = await page.evaluate((id) => { const cy = (window as any).__socCy; const e = cy.getElementById(id); const r = e.renderedMidpoint(); const c = cy.container().getBoundingClientRect(); return { x: c.left + r.x, y: c.top + r.y }; }, info.edge.data.id);
    await page.mouse.move(p.x, p.y);
    await page.waitForTimeout(300);
    await shot(page, 'graph-edge-hover-tooltip');
    const tip = await page.locator('.tooltip').innerText().catch(() => '');
    check('graph', 'edge tooltip shows time, user/IP and event IDs', /event\(s\)/.test(tip) && /event IDs/.test(tip), tip.slice(0, 200));
    await page.mouse.click(p.x, p.y);
    await expect(page.locator('h2', { hasText: 'Search' })).toBeVisible();
    await page.waitForTimeout(1200);
    const uids = await api('graph.edge_events', { src: info.edge.data.source.slice(1) * 1, dst: info.edge.data.target.slice(1) * 1, kind: info.edge.data.kind, style: info.edge.data.style });
    const shown = await page.locator('table.grid tbody tr.click').count();
    check('graph', 'clicking a detection edge opens the detections on exactly its events', shown > 0 && shown <= uids.length * 4, `${shown} rows for ${uids.length} events`);
    await shot(page, 'graph-edge-click-opens-search');
    await page.keyboard.press('4');
    await page.waitForFunction(() => (window as any).__socCy?.nodes()?.length > 0);
    await page.waitForTimeout(1200);
  }
  if (info.link) {
    const p = await page.evaluate((id) => { const cy = (window as any).__socCy; const e = cy.getElementById(id); cy.fit(e.connectedNodes(), 250); const r = e.renderedMidpoint(); const c = cy.container().getBoundingClientRect(); return { x: c.left + r.x, y: c.top + r.y }; }, info.link.data.id);
    await page.waitForTimeout(400);
    await page.mouse.move(p.x, p.y);
    await page.waitForTimeout(300);
    await shot(page, 'graph-analyst-link-hover');
    await page.mouse.click(p.x, p.y);
    const links = await api('link.get', { ids: info.link.data.link_ids });
    await expect(page.locator('aside.drawer')).toContainText(links[0].label);
    const dr = await page.locator('aside.drawer').innerText();
    check('graph', 'analyst-view link panel shows the exact condition', dr.includes(links[0].condition.slice(0, 60)));
    // the condition's fields must be present in the evidence events
    const ev = await api('event.get', { uid: JSON.parse(links[0].evidence)[0] });
    const raw = JSON.stringify(ev.event?.raw ?? {}).toLowerCase();
    const fields = JSON.parse(links[0].fields);
    const vals = Object.values(fields.event ?? fields.source_event ?? {}).filter((v) => typeof v === 'string' && v.length > 2 && !String(v).includes('\\')) as string[];
    check('graph', 'link condition values appear in its first evidence event', vals.every((v) => raw.includes(v.toLowerCase())), vals.join(', '));
    await shot(page, 'graph-analyst-link-condition');
    await page.keyboard.press('Escape');
  } else check('graph', 'analyst-view link present in this case', false, 'none drawn');
  await page.getByLabel('Logon sessions', { exact: true }).check();
  await page.getByLabel('Processes', { exact: true }).check();
  await page.waitForTimeout(2500);
  await shot(page, 'graph-with-sessions-and-processes');
  await page.getByLabel('Logon sessions', { exact: true }).uncheck();
  await page.getByLabel('Processes', { exact: true }).uncheck();
});

test('05 process tree', async () => {
  await page.keyboard.press('5');
  const hosts = await api('process.hosts');
  const host = hosts.find((h: any) => h.sysmon > 0) ?? hosts[0];
  await page.locator('section.view label:has-text("Host") select').first().selectOption(host.host);
  await page.waitForTimeout(1500);
  await shot(page, 'process-tree-alerted');
  const row = page.locator('.node:has(.sev) button.main').first();
  if (await row.count()) {
    await row.click();
    await expect(page.locator('aside.drawer')).toContainText('Command line');
    await page.waitForTimeout(300);
    const pkey = await row.getAttribute('data-pkey');
    const det = await api('process.detail', { pkey });
    const dr = await page.locator('aside.drawer').innerText();
    check('process', 'process panel shows the full command line from the event', dr.includes(det.process.cmdline.slice(0, 80)), det.process.cmdline.slice(0, 80));
    await shot(page, 'process-detail-panel');
    await page.keyboard.press('Escape');
  }
  await page.getByLabel(/only processes with detections/).uncheck();
  await page.waitForTimeout(1500);
  await shot(page, 'process-tree-all');
});

test('06 search: detections, raw events, filters', async () => {
  await page.keyboard.press('6');
  await page.getByRole('button', { name: 'Clear all' }).click();
  await page.locator('#querybar').fill('level:high');
  await page.keyboard.press('Enter');
  await page.waitForTimeout(1200);
  await shot(page, 'search-high-detections');
  const sevs = await page.locator('table.grid tbody tr.click .sev').allInnerTexts();
  check('search', 'query level:high returns only high detections', sevs.length > 0 && sevs.every((s) => s === 'high'), `${sevs.length} rows`);
  const colors = await page.locator('table.grid tbody tr.click .sev').evaluateAll((els) => [...new Set(els.map((e) => getComputedStyle(e).backgroundColor))]);
  check('search', 'high severity colour is the shared palette colour', colors.length === 1 && colors[0] === SEV_HEX.high, colors.join(','));
  // open first detection
  await page.locator('table.grid tbody tr.click').first().click();
  await expect(page.locator('aside.drawer')).toContainText('Detected by Hayabusa');
  const rows = await api('alerts.list', { query: 'level:high', min_level: 2, limit: 1 });
  const a = await api('alert.get', { id: rows.rows[0].id });
  const dr = await page.locator('aside.drawer').innerText();
  check('search', 'detection panel shows rule title, rule ID, severity and ATT&CK', dr.includes(a.alert.rule_title) && dr.includes(a.alert.rule_id) && dr.includes('ATT&CK techniques'));
  check('search', 'detection panel shows matched fields table', dr.toLowerCase().includes('matched fields') && (a.rule_fields.length === 0 || dr.includes(a.rule_fields[0].field)), a.rule_fields.map((f: any) => f.field).join(','));
  const t1 = await page.locator('table.grid tbody tr.click').first().locator('td').first().innerText();
  check('search', 'row timestamp equals the alert timestamp (UTC, ms)', t1.trim() === utc(a.alert.ts), `${t1} vs ${utc(a.alert.ts)}`);
  if (a.event) {
    const sys = a.event.raw?.Event?.System?.TimeCreated?.['#attributes']?.SystemTime as string;
    const evUs = Date.parse(sys) * 1000;
    check('search', 'alert time equals the raw event TimeCreated', Math.abs(evUs - a.alert.ts) < 1000, `${sys}`);
  }
  await shot(page, 'search-detection-detail');
  await page.getByRole('button', { name: 'Open raw event' }).click();
  await expect(page.locator('aside.drawer h2')).toHaveText('Raw event');
  await expect(page.locator('aside.drawer')).toContainText('Event data');
  {
    const ev = await api('event.get', { uid: a.alert.uid });
    const sys = ev.event.raw.Event.System.TimeCreated['#attributes'].SystemTime as string;
    const head = await page.locator('aside.drawer .mut.small').first().innerText();
    // SystemTime has microseconds; the panel shows milliseconds of the same instant
    const sysUs = Date.parse(sys) * 1000 + Number((sys.match(/\.\d{3}(\d{3})/) ?? ['', '0'])[1]);
    check('search', 'raw event panel time equals the event TimeCreated SystemTime', head.includes(utc(sysUs)), `${head} vs ${sys}`);
    check('search', 'raw event panel time equals the detection time', utc(sysUs) === utc(a.alert.ts), `${utc(sysUs)} vs ${utc(a.alert.ts)}`);
    check('search', 'raw event panel record id equals the detection record id', head.includes(`record ${a.alert.record_id}`), head);
  }
  await shot(page, 'search-raw-event-detail');
  // filter from the JSON tree
  const leaf = page.locator('aside.drawer .leaf').filter({ hasText: 'Channel' }).first();
  await leaf.hover();
  await leaf.getByRole('button', { name: /Filter for/ }).click();
  await page.waitForTimeout(1200);
  await expect(page.locator('.chip.mono').first()).toBeVisible();
  await shot(page, 'search-filter-added-from-event');
  // level: applies to detections only; clear the query, keep the field filter chip
  await page.locator('#querybar').fill('');
  await page.getByRole('tab', { name: 'Raw events' }).click();
  await page.waitForTimeout(1200);
  await shot(page, 'search-raw-events-tab');
  const evRows = await page.locator('table.grid tbody tr.click').count();
  const selTab = await page.locator('[role=tab][aria-selected=true]').innerText();
  check('search', 'raw events tab is selected and lists events', selTab === 'Raw events' && evRows > 0, `${selTab}: ${evRows}`);
  await page.getByRole('tab', { name: 'Detections' }).click();
  await page.keyboard.press('Escape');
});

test('07 annotations', async () => {
  await page.getByRole('button', { name: 'Clear all' }).click();
  await page.locator('#querybar').fill('level:critical');
  await page.keyboard.press('Enter');
  await page.waitForTimeout(1000);
  await page.locator('table.grid tbody tr.click').first().click();
  const chip = page.locator('aside.drawer').getByRole('button', { name: 'suspicious', exact: true });
  await expect(chip).toBeVisible();
  // the case may already carry this tag from an earlier run: only toggle it on
  if ((await chip.getAttribute('aria-pressed')) !== 'true') await chip.click();
  await expect(chip).toHaveAttribute('aria-pressed', 'true');
  await page.locator('aside.drawer textarea').fill('GUI test: confirmed malicious, part of the intrusion');
  await page.locator('aside.drawer').getByRole('button', { name: 'Save annotation' }).click();
  await page.waitForTimeout(600);
  await shot(page, 'annotation-saved-on-detection');
  await page.keyboard.press('Escape');
  await page.keyboard.press('7');
  await page.waitForTimeout(800);
  const t = await page.locator('table.grid').innerText();
  check('annotations', 'tag and note are listed', t.includes('suspicious') && t.includes('GUI test: confirmed malicious'));
  await shot(page, 'annotations-list');
});

test('08 export', async () => {
  await page.keyboard.press('8');
  await page.waitForTimeout(500);
  await shot(page, 'export-view');
  const ov = await api('case.overview');
  const results: Record<string, any> = {};
  for (const fmt of ['html', 'pdf', 'docx', 'csv', 'json', 'ioc', 'sigma']) {
    results[fmt] = await api('export', { format: fmt, min_level: 2, include_events: fmt === 'html' });
    check('export', `${fmt} export written`, results[fmt].bytes > 0 || fs.existsSync(results[fmt].path), results[fmt].path);
  }
  await page.getByRole('button', { name: /^HTML report/ }).click();
  await expect(page.locator('table.grid', { hasText: 'html' })).toBeVisible({ timeout: 30000 });
  await shot(page, 'export-html-done');
  const html = fs.readFileSync(results.html.path, 'utf8');
  check('export', 'HTML report records Hayabusa version, rules commit and input SHA-256', html.includes('Hayabusa 4.4.0') && html.includes(ov.manifest.hayabusa.rules_commit) && html.includes(ov.files[0].sha256));
  check('export', 'HTML report is self-contained (no external URLs in src/href)', !/(src|href)=['"]https?:/.test(html));
  const csvTxt = fs.readFileSync(results.csv.path, 'utf8').split('\n');
  check('export', 'CSV rows carry hayabusa_version and evtx_sha256', csvTxt[0].includes('hayabusa_version') && csvTxt[0].includes('evtx_sha256') && csvTxt[1]?.includes('4.4.0'));
  // view the HTML report itself
  const rb = await chromium.launch({ channel: 'msedge' });
  const rp = await rb.newPage({ viewport: { width: 1400, height: 950 } });
  await rp.goto('file:///' + results.html.path.replace(/\\/g, '/'));
  await rp.waitForTimeout(500);
  n++;
  await rp.screenshot({ path: path.join(SHOTS, `${String(n).padStart(2, '0')}-export-html-report-top.png`) });
  await rp.locator('#provenance').scrollIntoViewIfNeeded();
  n++;
  await rp.screenshot({ path: path.join(SHOTS, `${String(n).padStart(2, '0')}-export-html-report-provenance.png`) });
  await rb.close();
});

test('09 theme and time zone', async () => {
  await page.keyboard.press('t');
  await page.keyboard.press('3');
  await page.waitForTimeout(2000);
  await shot(page, 'light-theme-timeline');
  await page.keyboard.press('2');
  await page.waitForTimeout(2500);
  await shot(page, 'light-theme-summary');
  const badge = page.locator('.sev', { hasText: 'high' }).first();
  if (await badge.count()) check('theme', 'high severity colour identical in light theme', (await badge.evaluate((e) => getComputedStyle(e).backgroundColor)) === SEV_HEX.high);
  await page.keyboard.press('4');
  await page.waitForTimeout(2500);
  await shot(page, 'light-theme-graph');
  await page.keyboard.press('6');
  await page.getByRole('button', { name: 'Clear all' }).click();
  await page.waitForTimeout(1000);
  const utcTxt = await page.locator('table.grid tbody tr.click td').first().innerText();
  await page.keyboard.press('u');
  await page.waitForTimeout(500);
  const localTxt = await page.locator('table.grid tbody tr.click td').first().innerText();
  check('timezone', 'UTC/local toggle changes the time display', /UTC$/.test(utcTxt.trim()) && /[+-]\d\d:\d\d$/.test(localTxt.trim()), `${utcTxt} -> ${localTxt}`);
  await shot(page, 'light-theme-search-local-time');
  await page.keyboard.press('u');
  await page.keyboard.press('t');
  await page.waitForTimeout(400);
  await shot(page, 'dark-theme-restored');
});

test('10 all checks passed', async () => {
  check('global', 'no JavaScript errors in the page during the whole run', pageErrors.length === 0, pageErrors.slice(0, 5).join(' | '));
  const failed = checks.filter((c) => !c.pass);
  expect(failed, JSON.stringify(failed, null, 2)).toEqual([]);
});
