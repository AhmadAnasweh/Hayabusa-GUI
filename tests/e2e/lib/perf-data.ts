// The large synthetic data set of the performance tests: the public hayabusa-sample-evtx Hayabusa JSONL repeated
// `copies` times, each copy shifted in time (90 days apart) and with its hosts renamed (HOST-S<k>), so the result looks
// like one long, many-host investigation (14 copies of the 40,653 detections = 569,142). Public data only.
import * as fs from 'fs';
import * as path from 'path';
import * as readline from 'readline';

export async function makePerfJsonl(sampleCase: string, out: string, copies = 14): Promise<number> {
  if (fs.existsSync(out) && fs.statSync(out).size > 0) {
    // already made: count its lines cheaply from the side file
    const meta = out + '.count';
    if (fs.existsSync(meta)) return Number(fs.readFileSync(meta, 'utf8'));
  }
  fs.mkdirSync(path.dirname(out), { recursive: true });
  const dir = path.join(sampleCase, 'hayabusa');
  const src = fs.readdirSync(dir).filter((f) => f.endsWith('.jsonl')).map((f) => path.join(dir, f));
  const lines: string[] = [];
  for (const f of src) {
    const rl = readline.createInterface({ input: fs.createReadStream(f, 'utf8'), crlfDelay: Infinity });
    for await (const l of rl) if (l.trim()) lines.push(l);
  }
  const w = fs.createWriteStream(out, 'utf8');
  let n = 0;
  for (let k = 0; k < copies; k++) {
    const shift = k * 90 * 86400e3;
    for (const l of lines) {
      const o = JSON.parse(l);
      const t = Date.parse(o.Timestamp);
      if (Number.isFinite(t)) o.Timestamp = new Date(t + shift).toISOString().replace(/\.(\d{3})Z$/, (_m, ms) => `.${ms}${(o.Timestamp.match(/\.\d{3}(\d{3})Z$/)?.[1] ?? '000')}Z`);
      if (o.Computer) o.Computer = `${o.Computer}-S${k}`;
      if (!w.write(JSON.stringify(o) + '\n')) await new Promise((r) => w.once('drain', r));
      n++;
    }
  }
  await new Promise((r) => w.end(r));
  fs.writeFileSync(out + '.count', String(n));
  return n;
}
