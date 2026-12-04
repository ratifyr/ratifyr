import { defineConfig, devices } from "@playwright/test";

// Smoke test on `next dev` with the E2E sign-in bypass (src/lib/e2e.ts) and a dummy AUTH_SECRET:
// Auth.js refuses to start without one. No agent and no GitHub token: pages must degrade cleanly.
const PORT = 3100;

export default defineConfig({
  testDir: "e2e",
  timeout: 60_000,
  retries: process.env.CI ? 1 : 0,
  use: { baseURL: `http://localhost:${PORT}`, trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: `npx next dev -p ${PORT}`,
    url: `http://localhost:${PORT}/third-party-notices.txt`,
    timeout: 180_000,
    reuseExistingServer: !process.env.CI,
    env: {
      AIDW_E2E_MODE: "1",
      AUTH_SECRET: "e2e-smoke-dummy-secret-not-for-production",
      AUTH_TRUST_HOST: "true",
      NEXT_TELEMETRY_DISABLED: "1",
    },
  },
});
