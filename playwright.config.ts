import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './e2e',
  workers: 1,
  timeout: 55_000,
  use: { baseURL: 'http://localhost:5187', channel: process.env.PLAYWRIGHT_CHANNEL || undefined, trace: 'retain-on-failure' },
  webServer: [
    { command: 'node e2e/server.mjs', url: 'http://127.0.0.1:8087/api/health', timeout: 60_000, reuseExistingServer: false },
    { command: 'npm run dev -- --port 5187', url: 'http://localhost:5187', timeout: 60_000, reuseExistingServer: false, env: { SENTINEL_API_PROXY: 'http://127.0.0.1:8087' } },
  ],
})
