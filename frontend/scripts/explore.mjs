// Quick exploratory screenshots of every view (development aid; the real GUI test is tests/gui/*.spec.ts).
import { chromium } from '@playwright/test';
const out = process.argv[2] ?? '../work/shots';
const url = process.env.SOC_URL ?? 'http://127.0.0.1:8765';
const b = await chromium.launch({ channel: 'msedge' });
const p = await b.newPage({ viewport: { width: 1600, height: 950 } });
const errors = [];
p.on('pageerror', (e) => errors.push(String(e)));
p.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
await p.goto(url);
await p.waitForTimeout(800);
await p.screenshot({ path: `${out}/00-onboarding.png` });
await p.keyboard.press('Escape');
await p.waitForTimeout(300);
await p.screenshot({ path: `${out}/01-case.png`, fullPage: false });
for (const [k, name] of [['2', 'summary'], ['3', 'timeline'], ['4', 'graph'], ['5', 'process'], ['6', 'search'], ['7', 'annotations'], ['8', 'export']]) {
  await p.keyboard.press(k);
  await p.waitForTimeout(name === 'graph' ? 4000 : 1800);
  await p.screenshot({ path: `${out}/${k.padStart(2, '0')}-${name}.png` });
}
console.log(JSON.stringify(errors, null, 1));
await b.close();
