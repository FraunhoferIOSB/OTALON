import { defineConfig, devices } from '@playwright/test'

const port = Number(process.env.TIMESERIES_BROWSER_PORT ?? 4173)
const baseURL = `http://127.0.0.1:${port}`
const chromiumExecutable = process.env.OTALON_PLAYWRIGHT_CHROMIUM_EXECUTABLE?.trim()

// Run `npm run build` first; a built server prevents dev-module reloads in the oracle.
export default defineConfig({
  testDir: './tests/browser',
  testMatch: 'timeseries-refresh.spec.ts',
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers: 1,
  timeout: 45_000,
  expect: { timeout: 7_000 },
  reporter: 'list',
  use: {
    ...devices['Desktop Chrome'],
    baseURL,
    browserName: 'chromium',
    headless: true,
    serviceWorkers: 'block',
    ...(chromiumExecutable ? { launchOptions: { executablePath: chromiumExecutable } } : {}),
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
  },
  webServer: {
    command: 'node .output/server/index.mjs',
    url: baseURL,
    reuseExistingServer: false,
    timeout: 120_000,
    env: {
      NITRO_HOST: '127.0.0.1',
      NITRO_PORT: String(port),
      NUXT_API_PROXY_TARGET: 'http://127.0.0.1:4199',
      NUXT_TELEMETRY_DISABLED: '1',
    },
  },
})
