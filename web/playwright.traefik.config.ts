import { defineConfig } from '@playwright/test';

// Runs against a live Traefik + Pocket ID + Compendium stack: see deploy/traefik-test/run.sh
export default defineConfig({
  testDir: './e2e',
  testMatch: /traefik\.spec\.ts/,
  timeout: 90_000,
  workers: 1,
  reporter: [['list']],
  use: { baseURL: 'https://compendium.localtest.me:8443', ignoreHTTPSErrors: true, trace: 'retain-on-failure', screenshot: 'only-on-failure' },
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } }],
});
