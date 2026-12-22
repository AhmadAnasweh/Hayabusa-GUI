import { defineConfig } from '@playwright/test';

// a second run next to the first one (run.ps1 -Slot b) writes its results beside it
const SLOT = process.env.HG_SLOT ? `-${process.env.HG_SLOT}` : '';

// End-to-end tests of the real application: the release launcher (dist\Hayabusa-GUI.exe) is started by the global
// setup with its own settings folder (work\e2e-home) on fresh copies of public test cases, and the tests drive it in
// real Chrome and Edge windows (headed) with mouse and keyboard.
//   run:  powershell -File tests\e2e\run.ps1            (both browsers)
//         powershell -File tests\e2e\run.ps1 -Project chrome -Grep "Search"
export default defineConfig({
  testDir: './specs',
  timeout: 240_000,
  expect: { timeout: 25_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  globalSetup: './global-setup.ts',
  globalTeardown: './global-teardown.ts',
  reporter: [
    ['list'],
    ['json', { outputFile: `../../reports/e2e-results${SLOT}.json` }],
    ['html', { outputFolder: `../../work/e2e-report${SLOT}`, open: 'never' }],
  ],
  outputDir: `../../work/e2e-output${SLOT}`,
  use: {
    viewport: { width: 1600, height: 950 },
    headless: process.env.HG_HEADLESS === '1',
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
    permissions: ['clipboard-read', 'clipboard-write'],
    actionTimeout: 20_000,
  },
  projects: [
    { name: 'chrome', use: { channel: 'chrome' } },
    { name: 'msedge', use: { channel: 'msedge' } },
  ],
});
