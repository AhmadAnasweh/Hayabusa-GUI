// Records the moving pictures of the help (frontend/public/assets/guide/<id>.gif): drives the real app in Chrome on the
// made-up demo case (tests/e2e/lib/demo-case.cjs), one short film per guide. Four at a time, each worker with its own server
// and its own copy of the case.
//   node scripts/demo/guides.cjs [id ...]        needs a soc-server build (HG_SERVER) and the web UI in frontend/dist
// Frames go to work/demo/guides/<id>/; scripts/demo/make_guides.py makes the GIFs of them. HG_WORKERS=2 on a busy computer.
const { chromium } = require('../../tests/e2e/node_modules/@playwright/test');
const { makeDemoCase } = require('../../tests/e2e/lib/demo-case.cjs');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..', '..');
const OUT = path.join(ROOT, 'work', 'demo', 'guides');
const EXE = path.resolve(ROOT, process.env.HG_SERVER ?? 'target/debug/soc-server.exe');
const W = 960, H = 600; // half a window: the text stays readable in a small picture
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const day = (d, h = 0, m = 0) => Date.UTC(2026, 10, d, h, m) * 1000;
const RULE = (n) => `RuleID:"a1b2c3d4-0000-4000-8000-${String(n).padStart(12, '0')}"`;

const ENV = (home) => ({ ...process.env, HAYABUSA_GUI_HOME: home, TMP: path.join(ROOT, 'work', 'tmp'), TEMP: path.join(ROOT, 'work', 'tmp') });
/** The case is made once (a minute on a slow disk) and copied for each worker; made again when the server is newer. */
function baseCase() {
  const dir = path.join(OUT, '_case', 'Nordwind.case'), made = path.join(dir, 'case.json');
  if (!fs.existsSync(made) || fs.statSync(made).mtimeMs < fs.statSync(EXE).mtimeMs) {
    fs.mkdirSync(path.join(OUT, '_case', 'home'), { recursive: true });
    makeDemoCase(dir, { server: EXE, env: ENV(path.join(OUT, '_case', 'home')), name: 'Nordwind', own: [13, 14, 15] });
  }
  return dir;
}

/** A signed-in page on its own server, and the hand that is seen in the films. */
async function studio(worker, browser) {
  const at = path.join(OUT, `_${worker}`), home = path.join(at, 'home'), dir = path.join(at, 'cases', 'Nordwind.case'), dist = path.join(at, 'dist');
  fs.rmSync(at, { recursive: true, force: true });
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(path.join(ROOT, 'work', 'tmp'), { recursive: true });
  fs.cpSync(baseCase(), dir, { recursive: true });
  fs.cpSync(path.join(ROOT, 'frontend', 'dist'), dist, { recursive: true }); // a build meanwhile does not change the film
  const srv = spawn(EXE, ['serve', '--port', '0', '--static', dist, '--hayabusa', path.join(ROOT, 'vendor', 'hayabusa'), '--case', dir], { env: ENV(home), stdio: ['pipe', 'pipe', 'ignore'] });
  const url = await new Promise((res) => { let s = ''; srv.stdout.on('data', (d) => { s += d; const m = /^(http\S+)/m.exec(s); if (m) res(m[1]); }); });
  const ctx = await browser.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 1.5, permissions: ['clipboard-read', 'clipboard-write'], acceptDownloads: true });
  ctx.setDefaultTimeout(9000);
  const page = await ctx.newPage();
  // the drives of the computer that records are nobody's business: made-up ones instead
  const GB = 1024 ** 3;
  const drives = [{ root: 'C:\\', kind: 'nvme', label: 'NVMe SSD', model: '', free_bytes: 412 * GB, total_bytes: 931 * GB, fast: true }, { root: 'D:\\', kind: 'hdd', label: 'hard disk', model: '', free_bytes: 1480 * GB, total_bytes: 3726 * GB, fast: false }];
  await page.route('**/api/fs.storage', (r) => { const p = r.request().postDataJSON() ?? {}; r.fulfill({ json: { target: p.path ? drives.find((d) => d.root[0] === p.path[0].toUpperCase()) ?? null : null, drives, memory: { total_bytes: 32 * GB, available_bytes: 20 * GB }, evidence_bytes: (p.evidence ?? []).length ? 1.3 * GB : 0, evidence_files: (p.evidence ?? []).length ? 204 : 0 } }); });
  page.on('dialog', (d) => d.accept());
  await page.addInitScript(() => { window.__hgTest = true; });
  await page.route('**/api/case.import_report', (r) => r.fulfill({ json: [] })); // how the made-up case came into being
  await page.goto(url);
  await page.locator('.shell').waitFor();
  const api = (m, p = null) => page.evaluate(async ([m, p]) => (await fetch('/api/' + m, { method: 'POST', headers: { 'content-type': 'application/json', 'x-hg-token': document.querySelector('meta[name="hg-token"]').content }, body: JSON.stringify(p) })).json(), [m, p]);
  for (let i = 0; i < 100 && !(await api('discover.status')).ready; i++) await sleep(150);
  let frames = '', film = '';
  let list = [];
  let cur = { x: W * 0.55, y: H * 0.6 }, caption = '';
  /** a second window of the app, shown as one that lies over the first */
  let second = null;
  const HAND = `(() => { if (document.getElementById('hand')) return; const d = document.createElement('div'); d.id = 'hand'; d.style.cssText = 'position:fixed;left:0;top:0;z-index:2147483647;pointer-events:none'; d.innerHTML = '<svg width="30" height="34" viewBox="0 0 26 30" style="overflow:visible"><circle id="hand-ring" cx="4" cy="4" r="0" fill="rgba(255,176,32,.25)" stroke="#ffb020" stroke-width="2.6"/><path d="M3 2l0 20 5.2-4.6 3.4 8 3.8-1.6-3.4-7.8 7-.6z" fill="#fff" stroke="#111" stroke-width="1.6" stroke-linejoin="round"/></svg><div id="hand-key" style="position:absolute;left:30px;top:22px;font:700 15px Segoe UI;background:#ffb020;color:#111;border-radius:6px;padding:2px 9px;display:none;white-space:nowrap;box-shadow:0 2px 8px rgba(0,0,0,.4)"></div>'; document.body.appendChild(d); })()`;
  // folders of the computer that records are nobody's business either: examples stand in their place, in every picture
  const MASK = ([root]) => {
    const said = (t) => t.split(root).map((x, i) => (i === 0 ? x : /^[^"' ]*Nordwind\.case/.test(x) ? 'C:\\Hayabusa-Cases\\' + x.slice(x.indexOf('Nordwind.case')) : 'C:\\Users\\analyst\\AppData\\Roaming\\soc-tool' + x.replace(/^[^"' ]*/, ''))).join('');
    const w = document.createTreeWalker(document.body, 4);
    while (w.nextNode()) if (w.currentNode.nodeValue.includes(root)) w.currentNode.nodeValue = said(w.currentNode.nodeValue);
    for (const i of document.querySelectorAll('input, textarea')) if (i.value.includes(root)) i.value = said(i.value);
    return document.body.innerText.includes(root);
  };
  const frame = async (ms, { press = false, key = '' } = {}) => {
    await page.evaluate(HAND);
    if (await page.evaluate(MASK, [ROOT])) throw new Error('a folder of this computer is in the picture');
    if (second) {
      const pic = 'data:image/png;base64,' + (await second.page.screenshot({ animations: 'allow' })).toString('base64');
      await page.evaluate(async ([src, x, y, w, h, t]) => {
        let d = document.getElementById('second');
        if (!d) { d = document.createElement('div'); d.id = 'second'; d.style.cssText = `position:fixed;left:${x}px;top:${y}px;width:${w}px;z-index:2147483000;pointer-events:none;border:1px solid #6b7688;border-radius:9px;overflow:hidden;box-shadow:0 14px 44px rgba(0,0,0,.65);background:#2b3240`; d.innerHTML = `<div style="height:26px;display:flex;align-items:center;gap:8px;padding:0 10px;color:#e8edf3;font:600 12px Segoe UI"><span style="width:12px;height:12px;border-radius:3px;background:#4aa3ff"></span>${t}<span style="margin-left:auto;opacity:.75;letter-spacing:9px">─□✕</span></div><img style="display:block;width:${w}px;height:${h}px">`; document.body.appendChild(d); }
        const i = d.querySelector('img'); i.src = src; await i.decode();
      }, [pic, second.x, second.y, second.w, second.h, second.title]);
    }
    await page.evaluate(([x, y, p, k]) => { document.getElementById('hand').style.transform = `translate(${x - 3}px,${y - 2}px)`; document.getElementById('hand-ring').setAttribute('r', p ? '12' : '0'); const e = document.getElementById('hand-key'); e.style.display = k ? 'block' : 'none'; e.textContent = k; }, [cur.x, cur.y, press, key]);
    const f = `f${String(list.length).padStart(4, '0')}.png`;
    await page.screenshot({ path: path.join(frames, f), animations: 'allow' });
    list.push({ f, ms, caption });
  };
  const glide = async (x, y, n = 5, o = {}) => {
    const a = { ...cur };
    for (let i = 1; i <= n; i++) { const k = i / n, e = k < 0.5 ? 2 * k * k : 1 - (-2 * k + 2) ** 2 / 2; cur = { x: a.x + (x - a.x) * e, y: a.y + (y - a.y) * e }; await page.mouse.move(cur.x, cur.y); await frame(55, o); }
  };
  const mid = async (l, dx = 0.5, dy = 0.5) => { if (Array.isArray(l)) return l; await l.scrollIntoViewIfNeeded(); const r = await l.boundingBox(); return [r.x + r.width * dx, r.y + r.height * dy]; };
  const S = {
    /** a fresh start for the next film: nothing marked, factory settings, the page loaded anew */
    async begin(id) {
      film = id;
      frames = path.join(OUT, id, 'frames');
      fs.rmSync(path.join(OUT, id), { recursive: true, force: true });
      fs.mkdirSync(frames, { recursive: true });
      [list, caption, cur] = [[], '', { x: W * 0.55, y: H * 0.6 }];
      if (second) { await second.page.close(); second = null; }
      await page.unroute('**/api/rules.*').catch(() => {});
      if (!(await api('status')).case) await api('case.open', { dir });
      const l = await api('inv.list');
      await api('inv.restore', { items: (l.marks ?? []).map((m) => ({ alert_id: m.alert_id, state: null })), manual: (l.manual ?? []).map((m) => ({ id: m.id, state: null })), boxes: [] });
      await api('ui.set', { scope: 'case', patch: { range: null, search: null, selection: null, inv: null, pages: null, lastView: null } });
      await api('ui.set', { scope: 'global', patch: { theme: null, themeId: null, tz: null, exportOpts: null, fitTimeline: null, columns: null, history: null, savedSearches: null, phases: null, popular: null, threats: null, onboarded: true, guideButton: true, hints: { off: true, closed: [] } } });
      for (const a of (await api('annotations.list')).rows) if (a.target_kind !== 'alert') await api('annotations.set', { target_kind: a.target_kind, target_id: a.target_id, tag: '', note: '' });
      await api('alerts.feed', { sources: ['custom', 'hayabusa-high'], min_level: 0, host: '', hayabusa_min_level: 4 }).then(async (r) => { for (const g of r.groups ?? []) if (g.triage) await api('alerts.triage_set', { key: `${g.kind}|${g.source}|${g.rule_id}|${g.host ?? ''}`, status: '' }); }).catch(() => {});
      if (id === 'new-case' || id === 'import') { await api('case.close'); await api('ui.set', { scope: 'global', patch: { lastCase: '' } }); }
      await page.goto('about:blank');
      await page.goto(new URL('/', url).href);
      await page.locator('.shell').waitFor();
      await page.addStyleTag({ content: '[data-testid="tl-empty"] img { display: none }' }); // no film within the film
      await sleep(900);
    },
    end() {
      fs.writeFileSync(path.join(OUT, film, 'frames.json'), JSON.stringify(list));
      console.log(`${film}: ${list.length} frames, ${(list.reduce((a, f) => a + f.ms, 0) / 1000).toFixed(1)} s`);
    },
    page, api, ctx, dir, frame, glide, mid, sleep,
    pane: () => page.locator('.pane.active'),
    say: (t) => { caption = t; },
    menu: (t) => page.locator('.ctx button[role="menuitem"]', { hasText: t }).first(),
    async click(l, o = {}) { const [x, y] = await mid(l, o.dx, o.dy); await glide(x, y, o.n ?? 5); await frame(130, { press: true, key: o.button === 'right' ? 'right click' : o.count === 2 ? 'double click' : '' }); await page.mouse.click(x, y, { button: o.button ?? 'left', clickCount: o.count ?? 1 }); await sleep(o.wait ?? 350); await frame(o.hold ?? 600); },
    async point(l, o = {}) { const [x, y] = await mid(l, o.dx, o.dy); await glide(x, y, o.n ?? 4); await sleep(o.wait ?? 250); await frame(o.hold ?? 450); },
    async drag(from, to, o = {}) { const [x, y] = await mid(from), [u, v] = await mid(to); await glide(x, y, 5); await frame(250, { press: true, key: o.key ?? 'hold' }); if (o.ctrl) await page.keyboard.down('Control'); await page.mouse.down(); await glide(u, v, o.n ?? 9, { press: true, key: o.key ?? 'hold' }); await frame(o.over ?? 300, { press: true, key: o.key ?? 'hold' }); await page.mouse.up(); if (o.ctrl) await page.keyboard.up('Control'); await sleep(o.wait ?? 400); await frame(o.hold ?? 700); },
    async key(k, shown, o = {}) { await frame(260, { key: shown }); await page.keyboard.press(k); await sleep(o.wait ?? 400); await frame(o.hold ?? 900, { key: shown }); },
    async type(t, every = 2) { for (let i = 0; i < t.length; i += every) { await page.keyboard.type(t.slice(i, i + every)); await frame(65); } },
    async nav(v, wait = 900) { await page.evaluate((v) => { location.hash = `#/${v}`; }, v); await page.locator(`.pane.active[data-view="${v}"]`).waitFor(); await sleep(wait); },
    /** a window of its own beside the first one, w x h large, at x / y of the film */
    async window(view, title, x, y, w, h) {
      const p = await ctx.newPage(); await p.setViewportSize({ width: w, height: h });
      await p.goto(new URL(`/#/${view}`, url).href); await p.locator('.shell').waitFor(); await sleep(1300);
      second = { page: p, title, x, y, w, h };
      return p;
    },
    /** the entry of the header, which is behind the three dots in a window this small */
    async more(t, o = {}) { await S.click(page.getByTestId('btn-more'), { hold: 500 }); await S.click(S.menu(t), o); },
    async inv(o = {}) { await api('ui.set', { scope: 'case', patch: { inv: { layout: 'vertical', scale: 'ordinal', split: o.split ?? 0.5, group: false, list: { levels: o.levels ?? [4, 5], computer: '', tactic: '', rule: '', q: '', onlyMarked: false } }, selection: [], range: null } }); await S.nav('investigation', 1100); },
    async story(which = [10, 11, 12, 15, 17, 18, 19, 20]) { const PH = { 10: 'Initial Access', 11: 'Execution', 12: 'Persistence', 15: 'Privilege Escalation', 17: 'Lateral Movement', 18: 'Collection', 19: 'Exfiltration', 20: 'Defense Evasion' }; for (const n of which) await api('inv.mark', { ids: (await api('discover.ids', { query: RULE(n), lang: 'kql', filters: [], cap: 1 })).ids, phase: PH[n] }); },
    async close() { await ctx.close(); srv.kill(); },
  };
  return S;
}

const row = (s, n) => s.pane().locator('.al .it[data-id]').nth(n);
const FILMS = {
  async 'new-case'(s) {
    s.say('Give the case a name');
    await s.frame(700);
    await s.click(s.page.getByLabel('Case name', { exact: true }), { hold: 120 });
    await s.type('Nordwind', 2);
    s.say('Choose where it is kept (an SSD is faster)');
    await s.click(s.page.locator('.chip.drive').first(), { wait: 700, hold: 700 });
    s.say('Add the folder with the .evtx files');
    await s.click(s.page.getByLabel(/^Add evidence folder.*path$/), { hold: 120 });
    await s.type('D:\\Evidence\\KAPE', 2);
    await s.key('Enter', 'Enter', { wait: 600, hold: 600 });
    s.say('"Create case and analyse" does the rest');
    await s.point(s.page.getByRole('button', { name: /Create case and analyse/ }), { hold: 300 });
    await s.frame(700, { press: true });
    // the case is not created here (nothing is written outside the work folder): the finished one is opened instead
    s.say('When it is done, the alerts are there');
    await s.api('case.open', { dir: s.dir });
    await s.page.locator('header .casechip').waitFor(); await s.sleep(900);
    await s.nav('alerts', 1200); await s.frame(2200);
  },
  async 'read-alert'(s) {
    await s.inv({ levels: [5], split: 0.62 });
    s.say('Double-click an alert (on other pages: click it)');
    await s.frame(700);
    await s.click(row(s, 0), { count: 2, wait: 900, hold: 700 });
    s.say('On top: the command, the program, the user');
    await s.point(s.pane().getByTestId('key-data').locator('.big').first(), { hold: 1400 });
    await s.point(s.pane().getByTestId('key-data').locator('.grid2'), { hold: 1100 });
    s.say('See what started it, and what it started');
    await s.click(s.pane().getByTestId('show-in-tree'), { wait: 1300, hold: 1900 });
  },
  async 'add-to-timeline'(s) {
    await s.inv();
    s.say('Right-click an alert: Add to timeline');
    await s.frame(600);
    await s.click(row(s, 1), { button: 'right', hold: 700 });
    await s.click(s.menu('Add to timeline'), { wait: 500, hold: 1300 });
    s.say('Or with a phase of the attack');
    await s.click(row(s, 2), { button: 'right', hold: 500 });
    await s.point(s.menu('Add to timeline with a phase'), { hold: 500 });
    await s.click(s.menu('Persistence'), { wait: 600, hold: 1300 });
    s.say('Faster: point at it and press A');
    await s.point(row(s, 4), { hold: 200 });
    await s.key('a', 'A', { hold: 1700 });
  },
  async 'select-many'(s) {
    await s.inv({ levels: [] });
    s.say('Show only critical and high');
    await s.frame(500);
    const lv = s.pane().getByRole('group', { name: 'Levels' });
    await s.click(lv.getByRole('button', { name: 'crit', exact: true }), { hold: 200 });
    await s.click(lv.getByRole('button', { name: 'high', exact: true }), { hold: 600 });
    s.say('Hold the mouse and pull over the alerts');
    await s.drag(row(s, 1), row(s, 5), { hold: 800 });
    s.say('Right-click: it counts for all of them');
    await s.click(row(s, 3), { button: 'right', hold: 800 });
    await s.click(s.menu('Add to timeline'), { wait: 700, hold: 1500 });
    s.say('"Select all" takes the whole list');
    await s.click(s.pane().getByTestId('list-all'), { wait: 500, hold: 1700 });
  },
  async 'custom-event'(s) {
    await s.story([10, 11, 12]); await s.inv({ split: 0.36 });
    s.say('Press "+ Custom event"');
    await s.frame(600);
    await s.click(s.pane().getByTestId('add-custom'), { hold: 400 });
    s.say('Write what happened, and when');
    const d = s.page.getByTestId('custom-event');
    await d.getByLabel('What happened').click(); await s.type('User called: the file did not open', 3);
    await s.click(d.getByLabel(/^Time/), { hold: 100 }); await s.page.keyboard.press('Control+a'); await s.type('2026-11-12 08:43:00', 4);
    await s.click(d.getByLabel('Known from'), { hold: 100 }); await s.type('Phone call', 3);
    await s.click(d.getByTestId('custom-save'), { wait: 800, hold: 900 });
    s.say('It stands at its time between the alerts');
    await s.point(s.pane().locator('g.it.entry[data-key^="m"] rect.hit'), { hold: 2000 });
  },
  async 'edit-timeline'(s) {
    await s.story(); await s.inv({ split: 0.3 });
    s.say('Pull a box over entries: move or delete them');
    await s.frame(500);
    const hit = (n) => s.pane().locator('[data-testid="timeline-svg"] g.it.entry rect.hit').nth(n);
    const cv = await s.pane().locator('.canvas').boundingBox(), a = await hit(1).boundingBox(), z = await hit(2).boundingBox();
    await s.drag([cv.x + cv.width - 34, a.y + 1], [a.x + 70, z.y + z.height - 3], { hold: 700 });
    await s.click(s.pane().getByTestId('tl-delete'), { wait: 700, hold: 800 });
    s.say('Ctrl+Z brings them back');
    await s.key('Control+z', 'Ctrl + Z', { wait: 700, hold: 900 });
    s.say('Pick another template');
    for (const t of ['boxes', 'killchain', 'zigzag', 'cards']) await s.click(s.pane().getByTestId(`layout-${t}`), { n: 3, wait: 750, hold: 800 });
  },
  async export(s) {
    await s.story(); await s.inv({ split: 0.3 });
    s.say('"Copy image", then Ctrl+V in Word');
    await s.frame(500);
    await s.click(s.pane().getByTestId('copy-image'), { wait: 900, hold: 1200 });
    s.say('Or export: your timeline, or every detail');
    await s.click(s.pane().getByTestId('tl-export'), { wait: 1300, hold: 1100 });
    await s.point(s.page.getByTestId('export-mine-word'), { hold: 900 });
    await s.point(s.page.getByTestId('export-full-word'), { hold: 1500 });
  },
  async 'time-range'(s) {
    await s.nav('timeline', 1500);
    s.say('Hold the mouse and pull over a period');
    await s.frame(700);
    const c = await s.pane().locator('canvas').boundingBox(), t = await s.page.evaluate(() => window.__socTimeline);
    const X = (us) => c.x + t.plotLeft + ((us - t.lo) / (t.hi - t.lo)) * t.plotW, y = c.y + t.axisH + 60;
    await s.drag([X(day(12, 6)), y], [X(day(12, 20)), y], { wait: 1500, hold: 900 });
    s.say('The list and every page now show that period');
    await s.point(s.pane().locator('[data-testid="range-list"] .it').nth(3), { hold: 1500 });
    s.say('"Reset" shows the whole case again');
    await s.click(s.pane().getByRole('button', { name: 'Reset', exact: true }), { wait: 1200, hold: 1200 });
  },
  async 'select-events'(s) {
    await s.api('ui.set', { scope: 'case', patch: { range: { from: day(12, 6), to: day(12, 13), preset: '' } } });
    await s.nav('timeline', 1700);
    s.say('Press "Select events" (or hold Ctrl)');
    await s.frame(600);
    await s.click(s.pane().getByTestId('tl-box-tool'), { hold: 500 });
    s.say('Pull a box over the events');
    const c = await s.pane().locator('canvas').boundingBox(), t = await s.page.evaluate(() => window.__socTimeline);
    const X = (us) => c.x + t.plotLeft + ((us - t.lo) / (t.hi - t.lo)) * t.plotW, Y = (l) => c.y + t.axisH + (t.lanes.indexOf(l) + 0.5) * t.laneH;
    await s.drag([X(day(12, 8, 30)), Y('WS-017') - 9], [X(day(12, 9, 25)), Y('WS-017') + 9], { wait: 900, hold: 800 });
    s.say('Right-click them: onto the timeline');
    await s.click([X(day(12, 9, 10)), Y('WS-017') - 8], { button: 'right', hold: 800 });
    await s.point(s.menu('Add to timeline with a phase'), { hold: 500 });
    await s.click(s.menu('Execution'), { wait: 600, hold: 1700 });
  },
  async search(s) {
    await s.nav('search', 1300);
    s.say('Type a query. Fields and values are suggested');
    await s.click(s.pane().getByTestId('query-input'), { hold: 200 });
    await s.type('Level >= high and User:*khalil*', 2);
    await s.page.keyboard.press('Escape'); await s.page.keyboard.press('Enter'); await s.sleep(900); await s.frame(1000);
    s.say('Open a row for all of its fields');
    await s.click(s.pane().locator('.rt .row[data-row="0"] .ex'), { wait: 700, hold: 1200 });
    s.say('Click a field for its values, then filter');
    await s.click(s.pane().getByRole('complementary', { name: 'Fields' }).locator('button.fn', { hasText: 'RuleTitle' }).first(), { wait: 800, hold: 1700 });
  },
  async 'process-tree'(s) {
    await s.nav('process', 1300);
    s.say('Every process under the one that started it');
    await s.page.getByLabel('Host').selectOption('WS-017').catch(() => {}); await s.sleep(700); await s.frame(900);
    s.say('Click one for its command, alerts and connections');
    await s.click(s.pane().locator('.node .main', { hasText: 'helper.exe --quiet' }).first(), { wait: 900, hold: 1500 });
    s.say('Or show everything that ran');
    await s.click(s.pane().getByLabel('only processes with detections'), { wait: 900, hold: 1600 });
  },
  async devices(s) {
    await s.nav('devices', 1400);
    s.say('Every computer, the most serious first');
    await s.frame(900);
    await s.click(s.pane().locator('.pc', { hasText: 'FS01' }), { wait: 1500, hold: 1500 });
    s.say('Network topology: who talked to whom');
    await s.nav('graph', 2200);
    await s.pane().locator('.canvas').evaluate((c) => c.scrollIntoView({ block: 'end' })); await s.sleep(300); await s.frame(1500);
    await s.click(s.pane().getByRole('tab', { name: 'Attack flow' }), { wait: 1300, hold: 300 });
    await s.pane().locator('.canvas').evaluate((c) => c.scrollIntoView({ block: 'end' })); await s.sleep(300); await s.frame(1900);
  },
  async anomaly(s) {
    await s.nav('anomaly', 1400);
    s.say('Compared with its own normal days');
    await s.frame(1000);
    s.say('Click a rule for its findings');
    await s.click(s.pane().locator('.rule:not(.none)').nth(1), { wait: 600, hold: 900 });
    const f = s.pane().locator('table.grid tr.click').first();
    s.say('Click a finding for the numbers behind it');
    await s.click(f, { wait: 1000, hold: 1900 });
  },
  async indicator(s) {
    await s.nav('pivot', 1200);
    s.say('Type an address, a user, a file or a hash');
    const box = s.pane().locator('input').first();
    await s.click(box, { hold: 200 });
    await s.type('10.20.1.17', 2); await s.page.keyboard.press('Enter'); await s.sleep(1600); await s.frame(1300);
    s.say('Where it appears, when, and in which alerts');
    await s.point([W * 0.6, H * 0.7], { hold: 1800 });
  },
  async summary(s) {
    await s.nav('summary', 1400);
    s.say('What was found, counted');
    await s.frame(900);
    s.say('Click a row for its detections');
    await s.click(s.pane().locator('tr.click', { hasText: 'Office Program Starts a Script' }).first(), { wait: 1300, hold: 1500 });
    await s.nav('summary', 900);
    s.say('"What happened" tells it in sentences');
    await s.pane().getByRole('button', { name: /^sources/ }).first().evaluate((b) => b.scrollIntoView({ block: 'center' })); await s.sleep(250); await s.frame(1100);
    s.say('"sources" opens the events behind one');
    await s.click(s.pane().getByRole('button', { name: /^sources/ }).nth(1), { wait: 1100, hold: 1900 });
  },
  async annotate(s) {
    await s.nav('process', 1300);
    s.say('Open anything, for example a process');
    await s.page.getByLabel('Host').selectOption('WS-017').catch(() => {}); await s.sleep(700); await s.frame(600);
    await s.click(s.pane().locator('.node .main', { hasText: 'helper.exe --quiet' }).first(), { wait: 900, hold: 500 });
    s.say('At the bottom: a tag and a note');
    const d = s.pane().locator('.drawer');
    await s.click(d.getByRole('button', { name: 'suspicious', exact: true }), { hold: 350 });
    await s.click(d.getByLabel('Analyst note'), { hold: 100 }); await s.type('Started by the script of the invoice', 3);
    await s.click(d.getByRole('button', { name: 'Save annotation' }), { wait: 500, hold: 500 });
    s.say('The Annotations page lists all of them');
    await s.story([11, 17]); await s.api('inv.mark', { ids: (await s.api('discover.ids', { query: RULE(19), lang: 'kql', filters: [], cap: 1 })).ids, verdict: 'malicious', note: 'The archive with the finance folder' });
    await s.nav('annotations', 1100); await s.frame(2400);
  },
  async 'threat-intel'(s) {
    await s.nav('intel', 1300);
    s.say('Your own key (both have a free plan)');
    await s.frame(700);
    await s.click(s.pane().locator('input[type="password"]').first(), { hold: 120 }); await s.type('0000000000000000', 2);
    await s.point(s.pane().getByRole('button', { name: 'Save' }).first(), { hold: 700 }); // not pressed: nothing is stored
    s.say('Only public addresses are sent, only then');
    await s.point(s.pane().getByRole('button', { name: /^Start lookup/ }), { hold: 1300 });
    s.say('Countries that count as high risk: your choice');
    await s.point(s.pane().locator('.chip.cc').nth(2), { hold: 1700 });
  },
  async report(s) {
    await s.nav('export', 1100);
    s.say('From which severity on?');
    await s.frame(600);
    const sev = s.pane().locator('select').first();
    await s.click(sev, { hold: 100 }).catch(() => {}); await s.page.keyboard.press('Escape'); await sev.selectOption({ index: 1 }); await s.sleep(200); await s.frame(500);
    s.say('Press a format: HTML, PDF, Word, CSV ...');
    for (const n of [0, 1, 2]) await s.point(s.pane().locator('button.fmt').nth(n), { hold: 450 });
    // where the file went names a folder of this computer: shown as the example folder instead
    await s.page.evaluate(() => new MutationObserver(() => { const w = document.createTreeWalker(document.body, 4); while (w.nextNode()) { const n = w.currentNode; if (!n.nodeValue.includes('Hayabusa-Cases') && /[A-Z]:\\[^ ]*\\Nordwind\.case/i.test(n.nodeValue)) n.nodeValue = n.nodeValue.replace(/[A-Z]:\\[^ ]*\\Nordwind\.case/gi, 'C:\\Hayabusa-Cases\\Nordwind.case'); } }).observe(document.body, { childList: true, subtree: true, characterData: true }));
    await s.click(s.pane().locator('button.fmt').first(), { wait: 2500, hold: 500 });
    s.say('It is in the exports folder of the case');
    await s.frame(2200);
  },
  async import(s) {
    s.say('Results that Hayabusa has written already');
    const box = s.page.getByLabel('Name of the imported case');
    await box.evaluate((e) => e.closest('.col').scrollIntoView({ block: 'center' })); await s.sleep(250);
    await s.frame(800);
    await s.click(box, { hold: 120 }); await s.type('Results of Berlin', 3);
    s.say('Where the case is kept');
    await s.click(s.page.getByLabel('Choose where to save it…: path'), { hold: 100 }); await s.type('C:\\Hayabusa-Cases', 4); await s.key('Enter', 'Enter', { wait: 300, hold: 500 });
    s.say('The file of csv-timeline or json-timeline');
    await s.click(s.page.getByLabel('Add results file(s)…: path'), { hold: 100 }); await s.type('D:\\From-Berlin\\timeline.csv', 4); await s.key('Enter', 'Enter', { wait: 300, hold: 600 });
    s.say('"Import as a new case"');
    await s.point(s.page.getByTestId('import-new'), { hold: 400 });
    await s.frame(600, { press: true });
    // nothing is imported here (the file is made up): the finished case is opened instead
    s.say('Searching, marking and the timeline work with it');
    await s.api('case.open', { dir: s.dir });
    await s.page.locator('header .casechip').waitFor(); await s.sleep(900);
    await s.nav('search', 1500); await s.frame(2300);
  },
  async 'own-rules'(s) {
    const D = 'C:\\Rules\\nordwind';
    const packs = [['mdecrevoisier', 335, 'CC0-1.0', 'Windows and AD attack detections'], ['joesecurity', 119, 'GPL-3.0', 'Behaviour of malware']].map(([name, files, license, description]) => ({ name, files, license, description, path: `C:\\Tools\\rules\\packs\\${name}`, source: 'github.com', commit: 'a1b2c3d4', commit_date: '2026-10-02' }));
    await s.page.route('**/api/rules.sources', (r) => r.fulfill({ json: { custom_default: 'C:\\Tools\\Hayabusa-GUI\\rules\\custom', custom_default_files: 0, rules_root: 'C:\\Tools\\Hayabusa-GUI\\rules', recent: [], packs } }));
    await s.page.route('**/api/rules.preview_dir', (r) => r.fulfill({ json: { files: 42, converted: 38, passed_through: 4, failed: [] } }));
    await s.nav('case', 1300);
    s.say('Add the logs, then "Start analysis"');
    const add = s.pane().getByLabel('Add folder…: path');
    await s.click(add, { hold: 100 }); await s.type('D:\\Evidence\\KAPE', 4); await s.key('Enter', 'Enter', { wait: 300, hold: 500 });
    await s.click(s.pane().getByRole('button', { name: 'Start analysis' }), { wait: 900, hold: 900 });
    const d = s.page.getByRole('dialog', { name: 'Rules for this analysis' });
    s.say('"Yes, run my rules", and the folder with them');
    await s.click(d.getByText('Yes, run my rules'), { hold: 500 });
    await s.click(d.getByLabel('Add rule folder…: path'), { hold: 100 }); await s.type(D, 3); await s.key('Enter', 'Enter', { wait: 500, hold: 900 });
    s.say('It says at once how many can be used');
    await s.point(d.locator('.dirrow'), { hold: 1500 });
    // the analysis is not started here (nothing is written outside the work folder): the finished case is shown
    await d.getByRole('button', { name: 'Cancel' }).evaluate((b) => b.click());
    s.say('What they found: the Custom Sigma timeline');
    await s.nav('custom', 1700); await s.frame(2300);
  },
  async triage(s) {
    await s.nav('alerts', 1500);
    await s.pane().getByLabel(/Baseline anomalies/).uncheck(); await s.sleep(700);
    s.say('One card for each rule on each computer');
    const card = (t) => s.pane().locator('article.alert', { hasText: t }).first();
    const top = (t) => card(t).evaluate((e) => e.scrollIntoView({ block: 'start' }));
    await s.frame(700); await top('File Sent to an Address'); await s.sleep(200); await s.frame(900);
    s.say('"Show events" opens what is behind it');
    await s.click(card('File Sent to an Address').getByRole('button', { name: 'Show events' }), { wait: 700, hold: 1200 });
    await s.pane().locator('.feed').evaluate((e) => (e.scrollTop += 90)); await s.sleep(150); await s.frame(1100); await top('File Sent to an Address');
    s.say('"Escalate" marks it for a closer look');
    await s.click(card('File Sent to an Address').getByRole('button', { name: 'Escalate' }), { wait: 500, hold: 1000 });
    s.say('"Acknowledge" takes it off the open ones');
    const other = card('Office Program Starts a Script'); await top('Office Program Starts a Script'); await s.sleep(150); await s.frame(500);
    await s.click(other.getByRole('button', { name: 'Acknowledge' }), { wait: 700, hold: 1300 });
    s.say('"Status" shows again what was put away');
    const st = s.pane().locator('label', { hasText: 'Status' }).locator('select');
    await st.scrollIntoViewIfNeeded(); await s.point(st, { hold: 300 }); await st.selectOption('acknowledged'); await s.sleep(500); await s.frame(1900);
  },
  async verdict(s) {
    await s.nav('search', 1200);
    await s.api('ui.set', { scope: 'case', patch: { search: { query: 'Level >= high', lang: 'kql', filters: [], sortField: 'Timestamp', sortDir: 'desc', columns: ['Level', 'RuleTitle', 'Computer'], widths: { RuleTitle: 330 }, ids: null, idsLabel: '', dataView: 'alerts' } } }); await s.sleep(1200);
    const cell = (n) => s.pane().locator(`.rt .row[data-row="${n}"] .c.ts`);
    s.say('Right-click an alert: Verdict');
    await s.frame(700);
    await s.click(cell(1), { button: 'right', hold: 600 });
    await s.point(s.menu('Verdict'), { hold: 600 });
    await s.click(s.page.locator('.ctx.sub').getByText('Malicious'), { wait: 600, hold: 1100 });
    s.say('"Add note…" keeps the reason');
    await s.click(cell(1), { button: 'right', hold: 400 });
    await s.click(s.menu('Add note'), { hold: 300 });
    await s.type('The user confirmed: this was not them', 3);
    await s.click(s.page.locator('.modal.dlg button.primary'), { wait: 600, hold: 800 });
    s.say('Find them again: Verdict:malicious');
    const q = s.pane().getByTestId('query-input');
    await s.click(q, { hold: 100 }); await s.page.keyboard.press('Control+a'); await s.type('Verdict:malicious', 3); await s.page.keyboard.press('Escape'); await s.page.keyboard.press('Enter'); await s.sleep(1000); await s.frame(1200);
    s.say('All of them: the Annotations page');
    await s.nav('annotations', 1000); await s.frame(2200);
  },
  async filters(s) {
    await s.nav('search', 1400);
    const f = s.pane().getByRole('complementary', { name: 'Fields' });
    s.say('Click a field: its most frequent values');
    await s.frame(500);
    await s.click(f.locator('button.fn', { hasText: 'Computer' }).first(), { wait: 800, hold: 900 });
    s.say('⊕ shows only that value');
    await s.click(f.getByRole('button', { name: /^Filter for WS-017/ }), { wait: 1000, hold: 1300 });
    s.say('The filter stands under the query. Click it');
    await s.click(s.pane().getByTestId('filter-pill').locator('.pt'), { wait: 400, hold: 1000 });
    s.say('"Exclude results" turns it round');
    await s.click(s.menu('Exclude results'), { wait: 1000, hold: 1500 });
    s.say('✕ takes it away');
    await s.click(s.pane().getByTestId('filter-pill').locator('.px'), { wait: 900, hold: 1400 });
  },
  async columns(s) {
    await s.nav('search', 1400);
    await s.api('ui.set', { scope: 'case', patch: { search: { query: 'EventID:1 and Level >= medium', lang: 'kql', filters: [], sortField: 'Timestamp', sortDir: 'desc', columns: ['Level', 'RuleTitle'], widths: { RuleTitle: 170 }, ids: null, idsLabel: '', dataView: 'alerts' } } }); await s.sleep(1200);
    const f = s.pane().getByRole('complementary', { name: 'Fields' });
    s.say('+ beside a field: it becomes a column');
    await s.frame(500);
    const find = f.getByLabel('Search field names');
    await s.click(find, { hold: 100 }); await s.type('Command', 2); await s.sleep(300); await s.frame(500);
    await s.click(f.getByRole('button', { name: 'Add column CommandLine' }).first(), { wait: 700, hold: 1000 });
    s.say('Double-click the line: as wide as its data');
    const line = s.pane().getByRole('separator', { name: 'Resize column RuleTitle' });
    { const [x, y] = await s.mid(line); await s.glide(x, y, 5); await s.frame(160, { press: true, key: 'double click' }); await s.page.mouse.dblclick(x, y); await s.sleep(400); await s.frame(1100); }
    s.say('⋮ copies the values of all results');
    await s.pane().locator('.rt .colh').nth(1).hover();
    await s.click(s.pane().getByRole('button', { name: 'Column RuleTitle options' }), { hold: 500 });
    await s.point(s.menu('Copy the data'), { hold: 600 });
    await s.click(s.page.locator('.ctx.sub').getByText('Copy unique values', { exact: true }), { wait: 700, hold: 1900 });
  },
  async 'saved-searches'(s) {
    await s.nav('search', 1300);
    const q = s.pane().getByTestId('query-input');
    s.say('A query that you will need again');
    await s.click(q, { hold: 100 }); await s.type('EventID:4625 and Computer:FS01*', 3); await s.page.keyboard.press('Escape'); await s.page.keyboard.press('Enter'); await s.sleep(900); await s.frame(900);
    s.say('★, then "Save the current search…"');
    await s.click(s.pane().getByRole('button', { name: 'Saved searches' }), { hold: 500 });
    await s.click(s.page.getByRole('menuitem', { name: 'Save the current search…' }), { hold: 300 });
    await s.type('Wrong passwords on FS01', 3);
    await s.click(s.page.locator('.modal.dlg button.primary'), { wait: 500, hold: 700 });
    await s.click(q, { hold: 100 }); await s.page.keyboard.press('Control+a'); await s.type('Level:crit', 3); await s.page.keyboard.press('Escape'); await s.page.keyboard.press('Enter'); await s.sleep(800); await s.frame(700);
    s.say('One click brings it back, in every case');
    await s.click(s.pane().getByRole('button', { name: 'Saved searches' }), { hold: 600 });
    await s.click(s.page.getByRole('menuitem', { name: /Wrong passwords/ }), { wait: 1000, hold: 2000 });
  },
  async pivot(s) {
    await s.nav('search', 1200);
    await s.api('ui.set', { scope: 'case', patch: { search: { query: 'Level:crit', lang: 'kql', filters: [], sortField: 'Timestamp', sortDir: 'asc', columns: ['Level', 'RuleTitle', 'Computer'], widths: { RuleTitle: 320 }, ids: null, idsLabel: '', dataView: 'alerts' } } }); await s.sleep(1100);
    s.say('Right-click an alert: Pivot');
    await s.frame(700);
    await s.click(s.pane().locator('.rt .row[data-row="0"] .c.ts'), { button: 'right', hold: 600 });
    await s.point(s.menu('Pivot'), { hold: 700 });
    s.say('±5 minutes on the same computer');
    await s.click(s.page.locator('.ctx.sub').getByText('±5 minutes on the same computer'), { wait: 1300, hold: 2300 });
    s.say('✕ beside the time: the whole case again');
    await s.click(s.page.getByRole('button', { name: 'Clear time range' }), { wait: 1100, hold: 1500 });
  },
  async 'select-all'(s) {
    await s.nav('search', 1300);
    s.say('Search until only what you want is left');
    await s.click(s.pane().getByTestId('query-input'), { hold: 100 }); await s.type('Level >= high', 2); await s.page.keyboard.press('Escape'); await s.page.keyboard.press('Enter'); await s.sleep(900); await s.frame(900);
    s.say('The box on top selects every result (Ctrl+A)');
    await s.click(s.pane().getByLabel('Select all results'), { wait: 500, hold: 1300 });
    s.say('Right-click one: it counts for all');
    await s.click(s.pane().locator('.rt .row[data-row="2"] .c.ts'), { button: 'right', hold: 700 });
    await s.click(s.menu('Add to timeline'), { wait: 900, hold: 900 });
    await s.api('ui.set', { scope: 'case', patch: { inv: { layout: 'vertical', scale: 'ordinal', split: 0.3, group: false, list: { levels: [], computer: '', tactic: '', rule: '', q: '', onlyMarked: false } } } });
    s.say('All of them are on the Hayabusa Timeline');
    await s.nav('investigation', 1500); await s.frame(2100);
  },
  async templates(s) {
    await s.story(); await s.inv({ split: 0.2 });
    s.say('The small pictures are the templates');
    await s.frame(700);
    const T = { horizontal: 'Horizontal', boxes: 'Boxes: one for each phase', zigzag: 'Two sides', killchain: 'Kill chain', hosts: 'By host: how the attack moved on', table: 'Table, for a report', cards: 'Story, with room for notes' };
    for (const [t, name] of Object.entries(T)) { s.say(name); await s.click(s.pane().getByTestId(`layout-${t}`), { n: 3, wait: 800, hold: 1050 }); }
    s.say('☀ and ☾ switch its colours');
    await s.click(s.pane().getByTestId('tl-theme'), { wait: 600, hold: 1700 });
  },
  async notes(s) {
    await s.story([10, 11, 12, 17, 19]); await s.inv({ split: 0.24 });
    const hit = (n) => s.pane().locator('[data-testid="timeline-svg"] g.it.entry rect.hit').nth(n);
    s.say('Click an entry, then "Note…"');
    await s.frame(500);
    await s.click(hit(1), { hold: 500 });
    await s.click(s.pane().getByTestId('tl-selbar').getByRole('button', { name: 'Note…' }), { hold: 250 });
    await s.type('The script came with the invoice', 3);
    await s.click(s.page.locator('.modal.dlg button.primary'), { wait: 800, hold: 1100 });
    s.say('In "Boxes" a phase can have a note, too');
    await s.click(s.pane().getByTestId('layout-boxes'), { n: 3, wait: 900, hold: 500 });
    const box = s.pane().locator('[data-testid="timeline-svg"] g.it rect.boxhit').first();
    await s.click(box, { dx: 0.4, dy: 0.06, hold: 600 });
    await s.click(s.pane().getByTestId('tl-selbar').getByRole('button', { name: 'Note…' }), { hold: 250 });
    await s.type('The mail passed the filter at 08:39', 3);
    await s.click(s.page.locator('.modal.dlg button.primary'), { wait: 900, hold: 2100 });
  },
  async redact(s) {
    await s.story([10, 11, 12, 17, 19, 20]); await s.inv({ split: 0.2 });
    s.say('Real names, before the picture is shared');
    await s.frame(1300);
    const o = s.pane().getByTestId('tl-options');
    s.say('"Options", then "redact"');
    if ((await o.getAttribute('aria-expanded')) !== 'true') await s.click(o, { hold: 500 });
    await s.click(s.pane().getByTestId('redact'), { wait: 900, hold: 1700 });
    s.say('The same computer keeps the same stand-in');
    await s.click(s.pane().getByTestId('layout-hosts'), { n: 3, wait: 900, hold: 1500 });
    s.say('Copied pictures and exports are masked as well');
    await s.click(s.pane().getByTestId('copy-image'), { wait: 900, hold: 1900 });
  },
  async 'arrow-keys'(s) {
    await s.api('ui.set', { scope: 'case', patch: { range: { from: day(12, 8), to: day(12, 12), preset: '' }, pages: { 'tl-builtin': { listShare: 0.62 } } } });
    await s.nav('timeline', 1800);
    await s.pane().getByLabel('Min severity').selectOption('3').catch(() => {}); await s.sleep(900);
    const r = (n) => s.pane().locator('[data-testid="range-list"] .it[data-id]').nth(n);
    s.say('Click an event: its details open');
    await s.frame(600);
    await s.click(r(0), { dx: 0.2, wait: 900, hold: 1200 });
    s.say('↓ goes to the next one, ↑ to the one before');
    for (let i = 0; i < 3; i++) await s.key('ArrowDown', '↓', { wait: 700, hold: 950 });
    await s.key('ArrowUp', '↑', { wait: 700, hold: 950 });
    s.say('A puts it on the timeline');
    await s.key('a', 'A', { wait: 600, hold: 2000 });
  },
  async 'time-picker'(s) {
    await s.nav('summary', 1500);
    s.say('Click the time at the top');
    await s.frame(600);
    await s.click(s.page.getByTestId('timepicker'), { wait: 400, hold: 900 });
    const p = s.page.getByRole('dialog', { name: 'Time range' });
    s.say('The last 24 hours of the case ...');
    await s.click(p.getByRole('button', { name: 'Last 24 hours' }), { wait: 1300, hold: 1200 });
    s.say('... or type a start and an end');
    await s.click(s.page.getByTestId('timepicker'), { wait: 400, hold: 300 });
    await s.click(p.getByLabel('Start', { exact: true }), { hold: 80 }); await s.page.keyboard.press('Control+a'); await s.type('2026-11-12 08:00', 4);
    await s.click(p.getByLabel('End', { exact: true }), { hold: 80 }); await s.page.keyboard.press('Control+a'); await s.type('2026-11-12 09:00', 4);
    await s.key('Enter', 'Enter', { wait: 1300, hold: 1100 });
    s.say('› goes on to the next hour');
    await s.click(s.page.getByRole('button', { name: 'Next period' }), { wait: 1200, hold: 1300 });
    s.say('✕ shows the whole case again');
    await s.click(s.page.getByRole('button', { name: 'Clear time range' }), { wait: 1200, hold: 1300 });
  },
  async 'hour-by-hour'(s) {
    await s.nav('graph', 2300);
    await s.pane().locator('.timebar').evaluate((e) => e.scrollIntoView({ block: 'start' })); await s.sleep(300);
    const strip = async () => s.pane().locator('.tw svg').first().boundingBox();
    s.say('Drag over the strip: only that time is drawn');
    await s.frame(800);
    let b = await strip();
    await s.drag([b.x + b.width * 0.8605, b.y + 20], [b.x + b.width * 0.884, b.y + 20], { wait: 1800, hold: 1500 });
    s.say('One hour, and "next ▶" for the following one');
    await s.click(s.pane().getByRole('button', { name: '1 h', exact: true }), { wait: 1500, hold: 900 });
    for (let i = 0; i < 3; i++) await s.click(s.pane().getByRole('button', { name: 'next ▶' }), { n: 2, wait: 1500, hold: 1200 });
    s.say('"whole case" shows everything again');
    await s.click(s.pane().getByRole('button', { name: 'whole case' }), { wait: 1700, hold: 1700 });
  },
  async windows(s) {
    await s.story([10, 11]);
    await s.api('ui.set', { scope: 'case', patch: { inv: { layout: 'vertical', scale: 'ordinal', split: 0.5, group: false, list: { levels: [], computer: '', tactic: '', rule: '', q: '', onlyMarked: false } }, search: { query: 'Level >= high', lang: 'kql', filters: [], sortField: 'Timestamp', sortDir: 'asc', columns: ['Level', 'RuleTitle'], widths: { RuleTitle: 300 }, ids: null, idsLabel: '', dataView: 'alerts' } } });
    await s.nav('search', 1500);
    s.say('Ctrl+click a page: a window of its own');
    await s.frame(500);
    { const [x, y] = await s.mid(s.page.locator('nav button[data-view="investigation"]')); await s.glide(x, y, 5); await s.frame(500, { press: true, key: 'Ctrl + click' }); }
    await s.window('investigation?w=builder', 'Hayabusa Timeline', 446, 186, 500, 380);
    await s.frame(1300);
    s.say('Marked in the one, there in the other');
    for (const n of [2, 3, 5]) { await s.point(s.pane().locator(`.rt .row[data-row="${n}"] .c.ck`), { hold: 150 }); await s.key('a', 'A', { wait: 900, hold: 1000 }); }
    await s.frame(1600);
  },
  async phases(s) {
    await s.story([10, 11, 12, 17]); await s.inv({ split: 0.36 });
    s.say('Settings: behind ⋯ in a small window');
    await s.frame(500);
    await s.more(/^\s*Settings\s*$/, { wait: 500, hold: 800 });
    const d = s.page.getByRole('dialog', { name: 'Settings' });
    s.say('Another colour for a phase');
    const c = d.getByLabel('Colour (light)').nth(1); await s.point(c, { hold: 400 });
    await c.evaluate((e) => { e.value = '#0ca678'; e.dispatchEvent(new Event('input', { bubbles: true })); }); await s.sleep(200); await s.frame(900);
    s.say('Or a phase of your own');
    await s.click(d.getByRole('button', { name: '+ Add phase' }), { hold: 300 });
    const n = d.getByLabel('Phase name').last(); await s.click(n, { hold: 80 }); await s.page.keyboard.press('Control+a'); await s.type('Ransom note', 2); await s.frame(500);
    s.say('"Save phases": it counts everywhere at once');
    await s.click(d.getByRole('button', { name: 'Save phases' }), { wait: 900, hold: 2300 });
  },
  async defaults(s) {
    await s.api('ui.save_default', { global: {}, case: {} }).catch(() => {});
    await s.nav('search', 1300);
    s.say('Arrange it as you like to work ...');
    await s.page.evaluate(() => 0);
    await s.api('ui.set', { scope: 'global', patch: { themeId: 'flow' } }); await s.sleep(500);
    await s.api('ui.set', { scope: 'case', patch: { search: { query: 'Level >= high', lang: 'kql', filters: [], sortField: 'Timestamp', sortDir: 'desc', columns: ['Level', 'RuleTitle', 'Computer'], widths: { RuleTitle: 300 }, ids: null, idsLabel: '', dataView: 'alerts' } } }); await s.sleep(1100); await s.frame(1200);
    s.say('... and save it as your default');
    await s.more('Save these settings as default', { wait: 600, hold: 1300 });
    s.say('Later, when everything looks different ...');
    await s.api('ui.set', { scope: 'global', patch: { themeId: 'win11-light' } });
    await s.api('ui.set', { scope: 'case', patch: { search: { query: 'EventID:4624', lang: 'kql', filters: [{ field: 'Computer', op: 'is', value: 'DC01.nordwind.example', negate: true }], sortField: 'EventID', sortDir: 'asc', columns: ['EventID', 'Channel', 'Details'], widths: {}, ids: null, idsLabel: '', dataView: 'alerts' } } }); await s.sleep(1200); await s.frame(1300);
    s.say('... "Default" brings your setup back');
    await s.more('Default settings', { wait: 1300, hold: 2300 });
  },
  async themes(s) {
    await s.story(); await s.inv({ split: 0.45 });
    s.say('Press "Themes" and pick one');
    await s.frame(500);
    await s.click(s.page.getByTestId('btn-themes'), { hold: 700 });
    for (const t of ['win11-light', 'glow', 'flow', 'motion', 'win11-dark']) await s.click(s.page.locator(`[data-theme-id="${t}"]`), { n: 3, wait: 350, hold: 800 });
    s.say('T switches between light and dark');
    await s.page.keyboard.press('Escape');
    await s.key('t', 'T', { hold: 900 }); await s.key('t', 'T', { hold: 1100 });
  },
};
module.exports = { FILMS, studio };
if (require.main === module) (async () => {
  const ids = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(FILMS);
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  const failed = [];
  const queue = [...ids];
  baseCase();
  await Promise.all(Array.from({ length: Math.min(Number(process.env.HG_WORKERS ?? 4), ids.length) }, async (_, n) => {
    const s = await studio(`w${n}`, browser);
    for (let id = queue.shift(); id; id = queue.shift()) {
      try { await s.begin(id); await FILMS[id](s); } catch (e) { failed.push(`${id}: ${String(e).split('\n').slice(0, 9).join(' | ')} ${String(e.stack).match(/guides\.cjs:\d+/g)}`); }
      s.end();
    }
    await s.close();
  }));
  await browser.close();
  if (failed.length) { console.log('FAILED', failed); process.exitCode = 1; }
})();
