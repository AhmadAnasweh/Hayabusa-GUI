// Drives the REAL desktop app (Hayabusa-GUI.exe started with SOC_REMOTE_DEBUG_PORT) through a complete
// analysis: creates a case, starts the ingest through the same IPC call the Start button makes, keeps the
// Case page open (it polls status every second, the path that used to start whoami.exe), and saves
// screenshots of the app's own page (never the desktop) while the progress bar runs.
// usage: node e2e/app-run.mjs <port> <caseDir> <evtxDir> <shotsDir> <customRulesDir> <packsDir>
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, caseDir, evtx, shots, custom, packsDir] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
const log = (m) => console.log(new Date().toISOString().slice(11, 19), m);

// the first start after a rebuild extracts the embedded Hayabusa bundle before the window opens
let browser;
for (let i = 0; ; i++) {
  try {
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
    break;
  } catch (e) {
    if (i > 60) throw e;
    await new Promise((r) => setTimeout(r, 1000));
  }
}
const page = browser.contexts()[0].pages()[0];
await page.waitForSelector('header');
const api = (method, params) => page.evaluate(([m, p]) => window.__TAURI_INTERNALS__.invoke('api', { method: m, params: p }), [method, params]);

await api('case.create', { dir: caseDir, name: 'Example (desktop run)' });
const packs = fs.readdirSync(packsDir).map((d) => path.join(packsDir, d)).filter((d) => fs.existsSync(path.join(d, 'PACK.json')));
await page.reload();
await page.waitForSelector('header');
await page.click('nav button[data-view="case"]');
await api('ingest.start', { inputs: [evtx], custom_rule_dirs: [custom], rule_packs: packs, host_from: 'computer', options: { min_level: 'informational', enable_noisy: false, enable_all_rules: true } });
log('ingest started');
const samples = [];
let n = 0;
for (;;) {
  const st = await api('progress', null);
  samples.push({ t: st.elapsed_s, pct: st.pct, eta: st.eta_s, phase: st.phase });
  if (n % Number(process.env.SHOT_EVERY ?? 6) === 0) {
    await page.screenshot({ path: path.join(shots, `app-progress-${String(n).padStart(3, '0')}.png`) });
    log(`${st.pct.toFixed(1)}% eta ${st.eta_s ? Math.round(st.eta_s) + 's' : '-'} ${st.phase}`);
  }
  n++;
  if (!st.running) break;
  await page.waitForTimeout(5000);
}
await page.waitForTimeout(3000);
await page.screenshot({ path: path.join(shots, 'app-progress-done.png') });
fs.writeFileSync(path.join(shots, 'app-progress-samples.json'), JSON.stringify(samples));
const st = await api('progress', null);
log(`finished: phase ${st.phase} error ${st.error ?? 'none'}`);
const rep = await api('rules.case_report', null);
fs.writeFileSync(path.join(shots, 'app-rules-report.json'), JSON.stringify(rep, null, 1));
// the custom-rule pages, inside the real app
await page.click('nav button[data-view="alerts"]');
await page.waitForSelector('article.alert', { timeout: 120000 });
await page.waitForTimeout(1500);
await page.screenshot({ path: path.join(shots, 'app-alerts.png') });
await page.click('nav button[data-view="custom"]');
await page.waitForFunction(() => !/loading…/.test(document.querySelector('main')?.textContent ?? ''), null, { timeout: 120000 });
await page.waitForTimeout(1500);
await page.screenshot({ path: path.join(shots, 'app-custom-timeline.png') });
await browser.close();
log('done');
