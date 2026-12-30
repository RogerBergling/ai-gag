import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : [['list']],
  use: {
    baseURL: 'http://127.0.0.1:4173',
    headless: true,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
  },
  webServer: {
    command: 'node server/dist/app.mjs',
    url: 'http://127.0.0.1:4173/healthz',
    reuseExistingServer: false,
    timeout: 60_000,
    env: {
      DEMO_MODE: 'true',
      DEMO_AUTOLOAD_FIXTURE: 'true',
      AI_ENABLED: 'false',
      PORT: '4173',
      HOST: '127.0.0.1',
      STATIC_DIR: 'dist',
      APP_DATA_DIR: '/tmp/ai-gag-e2e-data',
      SANITIZED_WORKSPACE_DIR: '/tmp/ai-gag-e2e-workspace',
      MAX_UPLOAD_MB: '20',
    },
  },
})
