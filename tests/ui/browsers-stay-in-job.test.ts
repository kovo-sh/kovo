/**
 * The real start behind tests/browsers-stay-in-job.test.ts: the installed headless shell, started by a job in a real
 * systemd scope, is still in that scope after a second one that was given the session bus has left it.
 */
import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'
import { chromium } from 'playwright-core'
import { withoutBusOverrides, withSessionBus } from '../../scripts/lib/session-bus-env.mts'
import { wrapInvocation } from '../../scripts/lib/worker-memcap.mjs'

test('a real browser stays in the real scope of its job', async t => {
  const exe = chromium.executablePath().replace(/chromium-(\d+)\/.*/, 'chromium_headless_shell-$1')
  const shell = [
    'chrome-headless-shell-linux64/chrome-headless-shell',
    'chrome-linux/headless_shell',
  ]
    .map(p => join(exe, p))
    .find(p => existsSync(p))
  if (shell === undefined) return t.skip(`no headless shell in ${exe}`)
  const real = withSessionBus(process.env)
  const scope = ['--user', '--scope', '--quiet', '--collect']
  const can = spawnSync('systemd-run', [...scope, '--', 'true'], { env: real, encoding: 'utf8' })
  if (can.status !== 0) return t.skip(`no user systemd: ${String(can.error ?? can.stderr).trim()}`)
  // The job starts the browser, then a second one that is given the bus. Chromium leaves some time after it started:
  // once the second one is gone from the scope, the first has had longer to leave than Chromium takes.
  const job = `
    const { spawn } = require('node:child_process'), fs = require('node:fs'), path = require('node:path')
    const cgroup = pid => fs.readFileSync('/proc/' + pid + '/cgroup', 'utf8').trim()
    const start = env => new Promise(up => {
      const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'browser-in-job-'))
      const flags = ['--headless', '--no-sandbox', '--remote-debugging-port=0', '--user-data-dir=' + dir, 'about:blank']
      const b = spawn(${JSON.stringify(shell)}, flags, { env, stdio: ['ignore', 'ignore', 'pipe'] })
      b.on('close', () => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }))
      b.stderr.on('data', d => String(d).includes('DevTools listening') && up(b))
    })
    void (async () => {
      const browser = await start(process.env)
      const withBus = await start({ ...process.env, DBUS_SESSION_BUS_ADDRESS: process.env.KOVO_SESSION_BUS_ADDRESS })
      const job = cgroup('self')
      for (let i = 0; i < 100 && cgroup(withBus.pid) === job; i++) await new Promise(r => setTimeout(r, 50))
      console.log(JSON.stringify({ job, browser: cgroup(browser.pid), withBus: cgroup(withBus.pid) }))
      for (const b of [browser, withBus]) b.kill('SIGKILL')
    })()`
  const inv = {
    command: process.execPath,
    args: ['-e', job],
    env: { ...real, ...withoutBusOverrides(real) },
  }
  const unit = `kovo-browser-in-job-${process.pid}`
  const config = { slice: 'kovo-workers.slice', memMaxBytes: 2 * 1024 ** 3 }
  const { command, args, env } = wrapInvocation(inv, { unit, config })
  const { stdout, stderr } = await promisify(execFile)(command, args, { env })
  assert.ok(stdout, stderr)
  const at = JSON.parse(stdout) as { job: string; browser: string; withBus: string }
  assert.ok(at.job.endsWith(`/${unit}.scope`), at.job)
  assert.equal(at.browser, at.job)
  if (at.withBus === at.job) t.diagnostic('this Chromium stays in the scope even with the bus')
})
