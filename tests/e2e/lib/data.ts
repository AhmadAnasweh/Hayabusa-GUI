// The case the specs work on. The public sample logs hold real attack commands, and an antivirus that reads web traffic
// (seen with Kaspersky) cuts such answers out on their way to the browser: every test on them then fails, whatever the app
// does. HG_DATA=demo runs the specs that test behaviour, not data, on the made-up case instead (demo-case.cjs: no attack
// strings). The specs about the data itself (data-correctness, scenarios) always need the sample logs.
import * as path from 'path';
import { CASES, GOLDEN } from './env';

export const DEMO = process.env.HG_DATA === 'demo';
export const MAIN_CASE = DEMO ? 'demo.case' : 'sample-evtx.case';
/** a small case for the specs that start their own instance; they copy it */
export const SMALL_CASE = DEMO ? path.join(CASES, 'demo-copy.case') : path.join(GOLDEN, 'FAKELAB.case');
/** detections by level: hayabusa-sample-evtx from its Hayabusa JSONL (re-checked by data-correctness.spec), and the demo case */
export const COUNTS = DEMO ? { crit: 3, high: 6, med: 31, low: 23, info: 280, all: 343 } : { crit: 44, high: 5698, med: 6007, low: 6202, info: 22702, all: 40653 };
export const SMALL = DEMO ? { high: 6, all: 343 } : { high: 36, all: 97 };
/** a query with at least eight serious detections */
export const SERIOUS = DEMO ? 'Level >= high' : 'Level:crit';
