import { defineConfig } from '@playwright/test';

const PORT = 18100;
export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  workers: 1,
  reporter: [['list']],
  use: { baseURL: `http://127.0.0.1:${PORT}`, trace: 'retain-on-failure', screenshot: 'only-on-failure' },
  projects: [
    { name: 'chromium', use: { browserName: 'chromium' } },
    // Playwright's Firefox build fails to start on this Mac ("Could not find profile folder"); enable when fixed.
    // { name: 'firefox', use: { browserName: 'firefox' } },
  ],
  webServer: {
    command: `D=$(mktemp -d) && COMPENDIUM_DATA_DIR=$D COMPENDIUM_BIND=127.0.0.1:${PORT} COMPENDIUM_DEV_INSECURE=1 ${process.env.E2E_EMBEDDED ? '' : `COMPENDIUM_WEB_DIR=${process.cwd()}/dist `}../target/debug/compendium-server`,
    url: `http://127.0.0.1:${PORT}/healthz`,
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
