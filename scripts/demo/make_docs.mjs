// docs/how-it-works.md from the guides of the app (frontend/src/lib/guides.ts): every task as a moving picture with its steps.
//   node scripts/demo/make_docs.mjs                 writes docs/how-it-works.md
//   node scripts/demo/make_docs.mjs --site <dir>    also copies the pictures into <dir>/notes/files and prints the gallery for the web manual
import { GUIDES, TOPICS } from '../../frontend/src/lib/guides.ts';
import fs from 'node:fs';
import path from 'node:path';
const ROOT = path.resolve(import.meta.dirname, '..', '..');
const PIC = path.join(ROOT, 'frontend', 'public', 'assets', 'guide');
const slug = (t) => t.toLowerCase().replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '-');
const missing = GUIDES.filter((g) => !fs.existsSync(path.join(PIC, `${g.id}.gif`)));
if (missing.length) throw new Error('no picture for ' + missing.map((g) => g.id).join(', '));

const out = ['# How it works, in moving pictures', '',
  `The ${GUIDES.length} pictures of the help that is built into Hayabusa GUI (**F1**, **? Help**, **Show me how**), with their steps. They show the real program on a made-up`,
  'case; no real investigation data is in them. Made by `scripts/demo/guides.cjs` and `make_guides.py`; this page by `make_docs.mjs`.', '',
  ...TOPICS.map((t) => `* **[${t}](#${slug(t)})**: ${GUIDES.filter((g) => g.topic === t).map((g) => `[${g.title}](#${slug(g.title)})`).join(' · ')}`), ''];
for (const t of TOPICS) {
  out.push(`## ${t}`, '');
  for (const g of GUIDES.filter((x) => x.topic === t)) out.push(`### ${g.title}`, '', `${g.about}.`, '', `![${g.title}](../frontend/public/assets/guide/${g.id}.gif)`, '', ...g.steps.map((s, i) => `${i + 1}. ${s.replace(/\*/g, '\\*')}`), '');
}
fs.writeFileSync(path.join(ROOT, 'docs', 'how-it-works.md'), out.join('\n').replace(/\n+$/, '\n'));
console.log(`docs/how-it-works.md: ${GUIDES.length} guides, ${TOPICS.length} topics`);

const at = process.argv.indexOf('--site');
if (at > 0) {
  const files = path.join(process.argv[at + 1], 'notes', 'files');
  let kb = 0;
  for (const g of GUIDES) { fs.copyFileSync(path.join(PIC, `${g.id}.gif`), path.join(files, `hayabusa-gui-how-${g.id}.gif`)); kb += fs.statSync(path.join(PIC, `${g.id}.gif`)).size / 1024; }
  console.log(`${GUIDES.length} pictures copied, ${(kb / 1024).toFixed(1)} MB`);
}
