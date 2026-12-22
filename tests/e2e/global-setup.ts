// Prepares a clean run: public test cases copied fresh from golden copies (their detections index built once), the
// synthetic edge-case files generated, a new settings folder, and the release launcher started on the sample case.
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { ROOT, RUN, HOME, CASES, GOLDEN, DATA, appEnv, serverExe, startLauncher, quitInstance, copyDir } from './lib/env';
import { makeEdgeData } from './lib/edge-data';

const PUBLIC_CASES = ['sample-evtx.case', 'FAKELAB.case'];

export default async function globalSetup() {
  fs.mkdirSync(RUN, { recursive: true });
  // specs that start their own instances (launcher.spec.ts) need none of this: HG_NO_MAIN_INSTANCE=1
  if (process.env.HG_NO_MAIN_INSTANCE === '1') return;
  await quitInstance(HOME);
  // golden copies of the public cases, with the detections index built once
  for (const c of PUBLIC_CASES) {
    const g = path.join(GOLDEN, c);
    if (!fs.existsSync(path.join(g, 'discover', 'CURRENT')) || !fs.readFileSync(path.join(g, 'discover', 'CURRENT'), 'utf8').trim()) {
      copyDir(path.join(ROOT, 'testdata', 'recent', c), g);
      execFileSync(serverExe(), ['call', '--case', g, '--method', 'discover.fields'], { env: appEnv(path.join(ROOT, 'work', 'e2e-home-cli')), stdio: 'ignore', timeout: 600_000 });
    }
  }
  fs.rmSync(CASES, { recursive: true, force: true });
  for (const c of PUBLIC_CASES) copyDir(path.join(GOLDEN, c), path.join(CASES, c));
  makeEdgeData(DATA);
  // a new settings folder; the unpacked Hayabusa stays (5,000 small files; the launcher checks its hash at every start, and
  // launcher.spec tests the first unpacking)
  if (fs.existsSync(HOME)) {
    for (const d of fs.readdirSync(HOME)) if (d !== 'data') fs.rmSync(path.join(HOME, d), { recursive: true, force: true });
    const data = path.join(HOME, 'data');
    if (fs.existsSync(data)) for (const d of fs.readdirSync(data)) if (!d.startsWith('hayabusa-4')) fs.rmSync(path.join(data, d), { recursive: true, force: true });
  }
  const { url, port, pid } = await startLauncher({ caseDir: path.join(CASES, 'sample-evtx.case'), timeoutMs: 300_000 });
  fs.writeFileSync(path.join(RUN, 'state.json'), JSON.stringify({ port, pid, firstUrl: url }, null, 2));
}
