import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { defineConfig } from '@playwright/test'

// End-to-end suite: a real Chrome drives the *production build* (with its CSP) against its own
// backend and a throwaway database, so it never touches the dev servers on :3001 / :5174.
const API_PORT = 3101
const WEB_PORT = 4199
// One database per run (the main process's pid), removed again by e2e/teardown.ts.
export const database = join(tmpdir(), `penguwave-e2e-${process.pid}.db`)

export default defineConfig({
  testDir: './e2e',
  globalTeardown: './e2e/teardown.ts',
  workers: 1, // one shared backend: tests run in order and create their own users
  timeout: 30_000,
  reporter: [['list']],
  use: {
    baseURL: `http://localhost:${WEB_PORT}`,
    channel: 'chrome',
    headless: true,
  },
  webServer: [
    {
      command: `rm -f ${database} ${database}-wal ${database}-shm && ../backend/.venv/bin/python -m app`,
      cwd: '../backend',
      url: `http://127.0.0.1:${API_PORT}/api/auth/me`,
      reuseExistingServer: false,
      env: {
        PENGUWAVE_PORT: String(API_PORT),
        PENGUWAVE_DATABASE_URL: `sqlite:///${database}`,
        PENGUWAVE_COOKIE_SECURE: 'false', // plain http on localhost
        PENGUWAVE_ALLOWED_ORIGINS: `["http://localhost:${WEB_PORT}"]`,
        PENGUWAVE_LOGIN_MAX_ATTEMPTS: '5',
        PENGUWAVE_SEED_DEMO_USERS: 'true',
        PENGUWAVE_SESSION_IDLE_MINUTES: '1', // the idle sign-out test waits for it (production: 30)
        // Test-only passwords for the throwaway database (see e2e/helpers.ts).
        PENGUWAVE_SEED_ADMIN_PASSWORD: 'e2e-admin-password',
        PENGUWAVE_SEED_ANALYST_PASSWORD: 'e2e-analyst-password',
        PENGUWAVE_SEED_VIEWER_PASSWORD: 'e2e-viewer-password',
      },
    },
    {
      command: `npm run build && npx vite preview --port ${WEB_PORT} --strictPort`,
      url: `http://localhost:${WEB_PORT}`,
      reuseExistingServer: false,
      timeout: 120_000,
      // Re-check the session every time the tab becomes visible (production: at most once a
      // minute), so tests can watch it work without waiting.
      env: { PENGUWAVE_API: `http://127.0.0.1:${API_PORT}`, VITE_SESSION_RECHECK_MS: '0' },
    },
  ],
})
