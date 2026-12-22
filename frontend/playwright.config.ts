import { defineConfig, devices } from "@playwright/test";

/**
 * The one Playwright run the specification asks for: sign in, pay, scan, open a
 * finding, change its status. It needs the whole Compose stack up and seeded.
 *
 *   make up && make seed && npm run e2e
 */
export default defineConfig({
  testDir: "./e2e",
  timeout: 12 * 60 * 1000,
  expect: { timeout: 20_000 },
  fullyParallel: false,
  retries: 0,
  workers: 1,
  reporter: [["list"], ["html", { open: "never", outputFolder: "playwright-report" }]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://127.0.0.1:5173",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "off",
    ...devices["Desktop Chrome"],
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
