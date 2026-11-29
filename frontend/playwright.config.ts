import { defineConfig } from '@playwright/test';

// The GUI test drives the built frontend served by soc-server (same core as 1.exe) in Microsoft Edge.
// Start the server first (tests/gui/run-gui-tests.ps1 does this).
export default defineConfig({
  testDir: './e2e',
  timeout: 120_000,
  expect: { timeout: 20_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [['list'], ['json', { outputFile: '../tests/gui/results/playwright-results.json' }]],
  use: {
    baseURL: process.env.SOC_URL ?? 'http://127.0.0.1:8765',
    channel: 'msedge',
    viewport: { width: 1600, height: 950 },
    deviceScaleFactor: 1,
    screenshot: 'off',
    trace: 'off',
  },
});
