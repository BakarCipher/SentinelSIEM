import { mkdtempSync, rmSync, rmdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { spawn, spawnSync } from 'node:child_process'

const directory = resolve(mkdtempSync('.playwright-runtime-'))
const python = process.env.PLAYWRIGHT_PYTHON || (process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python')
const env = { ...process.env, DATABASE_URL: 'sqlite:///' + join(directory, 'e2e.sqlite').replaceAll('\\', '/'),
  APP_ORIGIN: 'http://localhost:5187', SECURE_COOKIES: 'false', DEV_EMAIL: 'true',
  INITIAL_ADMIN_USERNAME: 'browser-admin', INITIAL_ADMIN_EMAIL: 'browser-admin@example.org',
  INITIAL_ADMIN_PASSWORD: 'browser-test-temporary-password' }
for (const args of [['alembic', 'upgrade', 'head'], ['sentinel.cli', 'bootstrap-admin']]) {
  const result = spawnSync(python, ['-m', ...args], { env, stdio: 'inherit' })
  if (result.status !== 0) process.exit(result.status || 1)
}
const api = spawn(python, ['-m', 'uvicorn', 'sentinel.main:app', '--host', '127.0.0.1', '--port', '8087'], { env, stdio: 'inherit' })
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => api.kill())
api.on('exit', code => { rmSync(join(directory, 'e2e.sqlite'), { force: true }); rmdirSync(directory); process.exit(code || 0) })
