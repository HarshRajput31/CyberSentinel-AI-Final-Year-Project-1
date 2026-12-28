import { defineConfig, devices } from "@playwright/test";

// E2E runs against the Vite dev server with the backend mocked via page.route
// (see e2e/). This keeps auth / navigation / access-control tests deterministic and
// independent of a live API.
export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  fullyParallel: true,
  // One retry absorbs cold-start flakes from the shared dev server compiling route
  // chunks on first hit; a genuinely broken test still fails on the retry.
  retries: 1,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:5173",
    trace: "on-first-retry",
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "mobile", use: { ...devices["Pixel 5"] } },
  ],
  webServer: {
    command: "npm run dev",
    url: "http://127.0.0.1:5173",
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
  },
});
