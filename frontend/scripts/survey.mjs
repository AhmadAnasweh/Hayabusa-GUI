// Development aid: screenshots of every page in the browser build (soc-server + vite), at a given window size,
// with a report of pages that are wider than the window (sideways scrolling) and of table cells whose text
// spills over the next cell.
// usage: node scripts/survey.mjs <outDir> [width] [height] [url]
import { chromium } from '@playwright/test';
import fs from 'fs';

const out = process.argv[2] ?? '../work/shots/survey';
const W = Number(process.argv[3] ?? 1920);
const H = Number(process.argv[4] ?? 1000);
const url = process.argv[5] ?? 'http://127.0.0.1:5173';
fs.mkdirSync(out, { recursive: true });
const b = await chromium.launch({ channel: 'msedge' });
const p = await b.newPage({ viewport: { width: W, height: H } });
const errors = [];
p.on('pageerror', (e) => errors.push(String(e)));
await p.goto(url);
await p.evaluate(() => localStorage.setItem('soc.onboarded', '1'));
await p.reload();
await p.waitForSelector('nav');
await p.waitForTimeout(800);

async function overflow() {
  return p.evaluate(() => {
    const res = { page: 0, spills: [] };
    const v = document.querySelector('section.view:not([hidden])') ?? document.querySelector('section.view');
    if (v) res.page = v.scrollWidth - v.clientWidth;
    res.doc = document.documentElement.scrollWidth - document.documentElement.clientWidth;
    for (const td of document.querySelectorAll('td, th')) {
      if (td.offsetParent === null) continue;
      if (td.scrollWidth > td.clientWidth + 2 && getComputedStyle(td).overflow === 'visible') {
        res.spills.push((td.innerText || '').slice(0, 60));
        if (res.spills.length > 8) break;
      }
    }
    return res;
  });
}
const views = await p.$$eval('nav button[data-view]', (bs) => bs.map((b) => b.dataset.view));
for (const v of views) {
  await p.click(`nav button[data-view="${v}"]`);
  await p.waitForTimeout(v === 'graph' || v === 'devices' || v === 'pivot' ? 3500 : 1800);
  for (let i = 0; i < 60 && (await p.locator('text=/loading|Loading|searching/').count()) > 0; i++) await p.waitForTimeout(1000);
  await p.screenshot({ path: `${out}/${v}.png` });
  console.log(v, 'height', await p.evaluate(() => { const s = document.querySelector('section.view'); return s ? s.scrollHeight + '/' + s.clientHeight : ''; }));
  console.log(v, JSON.stringify(await overflow()));
}
console.log('errors', JSON.stringify(errors));
await b.close();
