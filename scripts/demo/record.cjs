// Records the README's demo GIF: drives the real application in Chrome on the public hayabusa-sample-evtx logs and
// saves one picture per frame (work/demo/frames + frames.json); make_gif.py turns them into docs/media/hayabusa-gui.gif.
//   node scripts/demo/record.cjs [--keep-case]      needs dist\Hayabusa-GUI.exe and testdata\downloads\hayabusa-sample-evtx
// Everything it writes stays in work\demo. Paths on screen are shortened (D:\Evidence, D:\Cases); nothing else is staged.
const { chromium } = require('../../tests/e2e/node_modules/@playwright/test');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..', '..');
const DEMO = path.join(ROOT, 'work', 'demo');
const FRAMES = path.join(DEMO, 'frames');
const EXE = process.env.HG_LAUNCHER ? path.resolve(ROOT, process.env.HG_LAUNCHER) : path.join(ROOT, 'dist', 'Hayabusa-GUI.exe');
const EVIDENCE = path.join(ROOT, 'testdata', 'downloads', 'hayabusa-sample-evtx');
const CASES = path.join(DEMO, 'cases');
const keep = process.argv.includes('--keep-case');
const W = 1280, H = 760;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const SHOWN = [[EVIDENCE, 'D:\\Evidence'], [CASES, 'D:\\Cases'], [path.dirname(EXE), 'C:\\Tools\\Hayabusa-GUI']];
const js = (s) => JSON.stringify(s).slice(1, -1); // as written inside JSON
const toReal = (s) => SHOWN.reduce((t, [real, shown]) => t.split(js(shown)).join(js(real)), s);
const toShown = (s) => SHOWN.reduce((t, [real, shown]) => t.split(js(real)).join(js(shown)), s);

(async () => {
  fs.rmSync(FRAMES, { recursive: true, force: true });
  fs.mkdirSync(FRAMES, { recursive: true });
  const home = path.join(DEMO, 'home');
  if (!keep) { fs.rmSync(CASES, { recursive: true, force: true }); fs.rmSync(home, { recursive: true, force: true }); }
  fs.mkdirSync(CASES, { recursive: true });
  const urlFile = path.join(DEMO, 'url.txt');
  const launch = async (extra = []) => {
    fs.rmSync(urlFile, { force: true });
    const tmp = path.join(ROOT, 'work', 'tmp');
    spawn(EXE, ['--no-browser', '--no-tray', '--idle-exit-min', '2', '--url-file', urlFile, ...extra], { env: { ...process.env, HAYABUSA_GUI_HOME: home, TMP: tmp, TEMP: tmp }, detached: true, stdio: 'ignore' }).unref();
    for (let i = 0; i < 1200 && !(fs.existsSync(urlFile) && fs.readFileSync(urlFile, 'utf8').includes('\n')); i++) await sleep(100);
    return fs.readFileSync(urlFile, 'utf8').split('\n')[0].trim();
  };
  const url = await launch();
  const b = await chromium.launch({ channel: 'chrome', headless: true });
  const ctx = await b.newContext({ viewport: { width: W, height: H }, permissions: ['clipboard-read', 'clipboard-write'], acceptDownloads: true });
  const page = await ctx.newPage();
  page.on('dialog', (d) => d.accept());
  await page.route('**/api/*', async (r) => {
    const m = r.request().url().split('/').pop();
    if (m === '_events') return r.continue();
    const resp = await r.fetch({ postData: toReal(r.request().postData() ?? 'null') });
    let body = toShown(await resp.text());
    if (m === 'fs.storage') { const j = JSON.parse(body); body = JSON.stringify({ ...j, target: null, drives: [] }); } // the recording PC's disks
    return r.fulfill({ status: resp.status(), headers: resp.headers(), body });
  });

  // ---------- frames
  const list = [];
  let caption = '', step = 0;
  let cur = { x: W / 2, y: H / 2 };
  const CURSOR = `(() => { if (document.getElementById('demo-cur')) return; const d = document.createElement('div'); d.id = 'demo-cur'; d.style.cssText = 'position:fixed;left:0;top:0;width:26px;height:30px;z-index:2147483647;pointer-events:none;transform:translate(-100px,-100px)'; d.innerHTML = '<svg width="26" height="30" viewBox="0 0 26 30"><circle id="demo-ring" cx="4" cy="4" r="0" fill="none" stroke="#ffb020" stroke-width="3"/><path d="M3 2l0 20 5.2-4.6 3.4 8 3.8-1.6-3.4-7.8 7-.6z" fill="#fff" stroke="#111" stroke-width="1.6" stroke-linejoin="round"/></svg>'; d.style.overflow = 'visible'; d.firstChild.style.overflow = 'visible'; document.body.appendChild(d); })()`;
  const putCursor = async (press = false) => {
    await page.evaluate(CURSOR);
    await page.evaluate(([x, y, p]) => { const d = document.getElementById('demo-cur'); d.style.transform = `translate(${x - 3}px,${y - 2}px)`; document.getElementById('demo-ring').setAttribute('r', p ? '13' : '0'); }, [cur.x, cur.y, press]);
  };
  const frame = async (ms, press = false) => {
    await putCursor(press);
    const f = `f${String(list.length).padStart(4, '0')}.png`;
    await page.screenshot({ path: path.join(FRAMES, f), animations: 'allow' });
    list.push({ f, ms, caption, step });
    fs.writeFileSync(path.join(FRAMES, 'frames.json'), JSON.stringify(list)); // usable even when a later step fails
  };
  const say = (n, t) => { step = n; caption = t; };
  const glide = async (x, y, n = 5, down = false) => {
    const a = { ...cur };
    for (let i = 1; i <= n; i++) {
      const k = i / n, e = k < 0.5 ? 2 * k * k : 1 - (-2 * k + 2) ** 2 / 2;
      cur = { x: a.x + (x - a.x) * e, y: a.y + (y - a.y) * e };
      await page.mouse.move(cur.x, cur.y);
      await frame(50, down);
    }
  };
  const mid = async (loc, dx = 0.5, dy = 0.5) => { await loc.scrollIntoViewIfNeeded(); const r = await loc.boundingBox(); return [r.x + r.width * dx, r.y + r.height * dy]; };
  const click = async (loc, o = {}) => {
    const [x, y] = Array.isArray(loc) ? loc : await mid(loc, o.dx, o.dy);
    await glide(x, y, o.n ?? 5);
    await frame(130, true);
    await page.mouse.click(x, y, { button: o.button ?? 'left', clickCount: o.count ?? 1 });
    await sleep(o.wait ?? 350);
    await frame(o.hold ?? 500);
  };
  const type = async (text, every = 3) => {
    for (let i = 0; i < text.length; i += every) {
      await page.keyboard.type(text.slice(i, i + every));
      await frame(70);
    }
  };
  const pane = () => page.locator('.pane.active');
  const nav = (v) => page.locator(`nav button[data-view="${v}"]`);
  const menu = (t) => page.locator('.ctx button[role="menuitem"]', { hasText: t }).first();

  // ---------- 1. start
  const icon = fs.readFileSync(path.join(ROOT, 'crates', 'app', 'icons', '128x128.png')).toString('base64');
  await page.setContent(`<body style="margin:0;height:100vh;background:radial-gradient(circle at 30% 20%,#274b7a,#0d1726 70%);font-family:Segoe UI"><div id="ic" style="position:absolute;left:90px;top:80px;width:130px;text-align:center;color:#fff;padding:10px 4px;border-radius:6px"><img src="data:image/png;base64,${icon}" width="72"><div style="margin-top:8px;font-size:15px;text-shadow:0 1px 3px #000">Hayabusa-GUI.exe</div></div><div style="position:absolute;left:330px;top:210px;color:#fff"><div style="font-size:52px;font-weight:700">Hayabusa GUI</div><div style="font-size:23px;margin-top:10px;opacity:.9">From Windows event logs to a finished attack timeline</div><div style="font-size:17px;margin-top:22px;opacity:.75">No installation · runs on your PC only · free and open source</div></div></body>`);
  cur = { x: 560, y: 520 };
  say(1, 'Double-click Hayabusa-GUI.exe. It opens in your browser, on your PC only.');
  await frame(1500);
  await glide(155, 130, 7);
  await page.evaluate(() => (document.getElementById('ic').style.background = 'rgba(120,180,255,.35)'));
  await frame(140, true); await frame(90); await frame(140, true); await frame(500);

  // ---------- 2. case and analysis
  await page.goto(url);
  await page.locator('.shell').waitFor();
  await page.evaluate(() => fetch('/api/ui.set', { method: 'POST', headers: { 'content-type': 'application/json', 'x-hg-token': document.querySelector('meta[name="hg-token"]').content }, body: JSON.stringify({ scope: 'global', patch: { onboarded: true, hints: { off: true, closed: [] } } }) }));
  await page.reload();
  await page.locator('.shell').waitFor();
  await sleep(700);
  say(2, 'Name the case and choose the folder with the .evtx files.');
  const api = (m, p = null) => page.evaluate(async ([m, p]) => (await fetch('/api/' + m, { method: 'POST', headers: { 'content-type': 'application/json', 'x-hg-token': document.querySelector('meta[name="hg-token"]').content }, body: JSON.stringify(p) })).json(), [m, p]);
  if (!keep) {
    await frame(700);
    await click(page.getByLabel('Case name', { exact: true }), { hold: 150 });
    await type('Attack samples', 4);
    await click(page.getByLabel('Case location'), { hold: 100 });
    await page.keyboard.press('Control+a');
    await type('D:\\Cases', 4);
    await click(page.getByLabel(/^Add evidence folder.*path$/), { hold: 100 });
    await type('D:\\Evidence', 4);
    await page.keyboard.press('Enter');
    await sleep(700);
    await frame(800);
    await click(page.getByRole('button', { name: /Create case and analyse/ }), { wait: 1500, hold: 700 });
    say(2, 'Hayabusa runs over the logs, with its own rules and any Sigma rules you add.');
    const rules = page.getByRole('dialog', { name: 'Rules for this analysis' });
    const no = rules.locator('label', { hasText: /^\s*No\s*$/ }).first();
    await no.waitFor({ timeout: 15_000 });
    await click(no, { dx: 0.3, hold: 500 });
    await click(rules.getByRole('button', { name: 'Start analysis' }), { wait: 1200, hold: 400 });
    let last = -10;
    const t0 = Date.now();
    for (;;) {
      if (last < 0 && Date.now() - t0 > 60_000) throw new Error('the analysis did not start');
      const p = await api('progress');
      if (!p.running && p.phase !== 'starting') { if (last >= 0 || p.phase === 'done') break; }
      if ((p.pct ?? 0) - last >= 12) { last = p.pct ?? 0; await frame(260); }
      await sleep(400);
    }
    await sleep(2500);
    await frame(1100);
  }
  for (;;) { const s = await api('discover.status'); if (s.ready) break; await sleep(500); }

  // the attack this film follows: one computer of the sample logs, 18 and 19 July 2019
  await api('inv.reset', { clear_marks: true });
  const day = (d, h = 0, m = 0) => Date.UTC(2019, 6, d, h, m) * 1000;
  const range = (a, b) => api('ui.set', { scope: 'case', patch: { range: a === null ? null : { from: a, to: b, preset: '' } } });
  await api('ui.set', { scope: 'case', patch: { inv: { layout: 'vertical', scale: 'ordinal', split: 0.27, list: { levels: [4, 5], computer: '', tactic: '', rule: '', q: '', onlyMarked: false }, group: false }, search: null, pages: null } });

  // ---------- 3. alerts, search
  say(3, 'Alerts first, ready to read. Then search everything like in Kibana.');
  await click(nav('alerts'), { wait: 1800, hold: 1300 });
  await range(day(18), day(20));
  await click(nav('search'), { wait: 1200, hold: 500 });
  await click(pane().getByTestId('query-input'), { hold: 200 });
  await type('Computer:MSEDGEWIN10 and Level >= high', 4);
  await page.keyboard.press('Escape');
  await page.keyboard.press('Enter');
  await sleep(1300);
  await frame(1200);
  say(3, 'Double-click a column line to fit it. The three dots copy the whole column.');
  const line = pane().getByRole('separator', { name: 'Resize column RuleTitle' });
  { const [x, y] = await mid(line); await glide(x, y, 5); await frame(120, true); await frame(80); await page.mouse.dblclick(x, y); await sleep(300); await frame(800); }
  await pane().locator('.rt .colh').nth(1).hover();
  await click(pane().getByRole('button', { name: 'Column Computer options' }), { hold: 400 });
  { const [x, y] = await mid(menu('Copy the data')); await glide(x, y, 3); await sleep(300); await frame(900); }
  await page.keyboard.press('Escape'); await page.keyboard.press('Escape');

  // ---------- 4. mark
  say(4, 'Right-click a detection and mark its attack phase. It goes on the timeline by itself.');
  await click(pane().locator('.rt .row[data-row="1"] .c').nth(6), { button: 'right', hold: 700 });
  { const [x, y] = await mid(menu('Add to timeline with a phase')); await glide(x, y, 3); await sleep(300); await frame(450); }
  await click(menu('Credential Access'), { hold: 900 });
  // the rest of the story, marked the same way (through the same calls the menu makes)
  const story = [
    ['Antivirus - Web Shell Detection Signature', 'Persistence'], ['Potential Startup Shortcut Persistence Via PowerShell.EXE', 'Execution'], ['Shadow Copies Deletion Using Operating Systems Utilities', 'Impact'],
    ['BITSAdmin Downloading Malicious Binaries', 'C2'], ["Suspicious 'Admin' Local User Creation with Net Command", 'Privilege Escalation'], ['Dumping of Sensitive Hives Via Reg.EXE', 'Credential Access'], ['File Decoded From Base64/Hex Via Certutil.EXE', 'Defense Evasion'],
  ];
  for (const [title, phase] of story) {
    const r = await api('discover.search', { query: '', lang: 'kql', filters: [{ field: 'Host', op: 'is', value: 'MSEDGEWIN10', negate: false }, { field: 'RuleTitle', op: 'is', value: title, negate: false }], from_ts: day(18), to_ts: day(20), limit: 1, sort_dir: 'asc' });
    if (!r.rows?.length) { console.log('nothing for', title, r.error?.message ?? ''); continue; }
    await api('inv.mark', { ids: [r.rows[0].id], phase });
  }
  await api('inv.manual_set', { ts: day(18, 20, 30), title: 'Phishing mail with invoice.doc opened', host: 'MAIL01', phase: 'Initial Access', note: 'From the mail gateway log' });

  // ---------- 5. detection timeline
  say(5, 'Drag over the detection timeline: the list below shows what happened in that period.');
  await range(null);
  await click(nav('timeline'), { wait: 2200, hold: 700 });
  {
    const c = await pane().locator('canvas').boundingBox();
    const t = await page.evaluate(() => window.__socTimeline);
    const y = c.y + t.axisH + 60, X = (us) => c.x + t.plotLeft + ((us - t.lo) / (t.hi - t.lo)) * t.plotW, x0 = X(day(1)) - 10, x1 = X(Date.UTC(2020, 11, 31) * 1000);
    await glide(x0, y, 4);
    await page.mouse.down();
    await glide(x1, y, 8, true);
    await page.mouse.up();
    await sleep(1600);
    await frame(1500);
  }
  await range(null);

  // ---------- 6. the attack timeline
  say(6, 'The Hayabusa Timeline builds itself from what you marked.');
  await click(nav('investigation'), { wait: 1800, hold: 1300 });
  const svg = pane().getByTestId('timeline-svg');
  const hit = (n) => svg.locator('g.it.entry rect.hit').nth(n);
  say(6, 'Hold the mouse and pull a box over entries, then delete or move them together. Ctrl+Z undoes it.');
  {
    const s = await svg.boundingBox(), a = await hit(1).boundingBox(), z = await hit(2).boundingBox();
    const c = await pane().getByRole('region', { name: /Timeline graphic/ }).boundingBox();
    await glide(Math.min(s.x + s.width, c.x + c.width) - 24, a.y + 2, 5);
    await page.mouse.down();
    await glide(a.x + 60, z.y + z.height - 4, 9, true);
    await page.mouse.up();
    await frame(900);
    await click(pane().getByTestId('tl-delete'), { wait: 700, hold: 900 });
    await page.keyboard.press('Control+z');
    await sleep(900);
    await frame(900);
    await page.keyboard.press('Escape');
  }
  say(6, 'Add notes, and pick one of eight templates.');
  await click(hit(0), { hold: 200 });
  await click(pane().getByTestId('tl-selbar').getByRole('button', { name: 'Note…' }), { hold: 200 });
  await page.keyboard.press('Control+a');
  await type('Opened by the user at 20:34', 5);
  await click(page.locator('.modal.dlg button.primary'), { wait: 800, hold: 600 });
  await page.keyboard.press('Escape');
  for (const t of ['boxes', 'zigzag', 'killchain', 'hosts', 'table', 'cards']) await click(pane().getByTestId(`layout-${t}`), { n: 3, wait: 750, hold: 850 });

  // ---------- 7. export
  say(7, 'Export your timeline for the report, or everything about every alert. Done.');
  await click(pane().getByTestId('tl-export'), { wait: 1800, hold: 1800 });
  await click(page.getByTestId('export-full-word'), { wait: 1200, hold: 1800 });
  console.log(`${list.length} frames, ${(list.reduce((a, f) => a + f.ms, 0) / 1000).toFixed(1)} s`);
  await api('app.quit', { force: true }).catch(() => {});
  await b.close();
})().catch((e) => { console.error(e); process.exit(1); });
