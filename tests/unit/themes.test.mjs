// Contrast of every theme, computed (WCAG 2.2): node tests/unit/themes.test.mjs
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ts = await import(path.join(root, 'tests', 'e2e', 'node_modules', 'typescript', 'lib', 'typescript.js')).catch(() => import(path.join(root, 'frontend', 'node_modules', 'typescript', 'lib', 'typescript.js')).catch(() => import('file:///' + path.join(root, 'frontend', 'node_modules', 'typescript', 'lib', 'typescript.js').replace(/\\/g, '/'))));
const load = async (f) => {
  const out = (ts.default ?? ts).transpileModule(readFileSync(path.join(root, f), 'utf8'), { compilerOptions: { module: 99, target: 99 } }).outputText;
  return import('data:text/javascript;base64,' + Buffer.from(out).toString('base64'));
};
const { THEMES, themeById } = await load('frontend/src/lib/themes.ts');
const lum = (h) => { const n = parseInt(h.slice(1), 16); const f = (c) => { c /= 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f((n >> 16) & 255) + 0.7152 * f((n >> 8) & 255) + 0.0722 * f(n & 255); };
const cr = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
const SURF = ['--bg', '--bg2', '--panel', '--panel2', '--input', '--hover', '--sel'];
let bad = 0, checked = 0;
const keys = Object.keys(THEMES[0].vars).sort().join();
const say = (t, m) => { bad++; console.log(`FAIL ${t.id}: ${m}`); };
for (const t of THEMES) {
  const v = t.vars, hc = t.group === 'High contrast';
  if (Object.keys(v).sort().join() !== keys) say(t, 'has other variables than the first theme');
  if (!themeById(t.pair) || themeById(t.pair).base === t.base) say(t, `the T key would not switch between dark and light (pair ${t.pair})`);
  const need = (a, b, min) => { checked++; const c = cr(v[a], v[b]); if (c < min) say(t, `${a} ${v[a]} on ${b} ${v[b]} = ${c.toFixed(2)} (needs ${min})`); };
  for (const s of SURF) {
    need('--fg', s, hc ? 7 : 7);
    need('--fg2', s, hc ? 7 : 4.5);
    need('--mut', s, hc ? 7 : 4.5);
    for (const c of ['--accent', '--bad', '--good', '--amber', '--link']) need(c, s, s === '--sel' || s === '--hover' ? 3 : 4.5);
  }
  need('--accent-fg', '--accent', 4.5);
  for (const k of ['warn', 'err', 'ok']) need(`--${k}-fg`, `--${k}-bg`, hc ? 7 : 4.5);
  // the edges of controls and cards
  need('--line2', '--panel', hc ? 4.5 : 1.4);
  need('--line2', '--bg', hc ? 4.5 : 1.4);
}
console.log(`${THEMES.length} themes, ${checked} pairs checked, ${bad} problem(s)`);
process.exit(bad ? 1 : 0);
