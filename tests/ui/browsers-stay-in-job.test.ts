/**
 * The real start behind tests/browsers-stay-in-job.test.ts: the installed headless shell, started by a job in a real
 * systemd scope, is still in that scope after a second one that was given the session bus has left it. The same for the
 * browser of a scan (launch.ts), whose job keeps the bus.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser } from 'playwright-core'
import { chromium } from 'playwright-core'
import { withoutBusOverrides, withSessionBus } from '../../scripts/lib/session-bus-env.mts'
import { wrapInvocation } from '../../scripts/lib/worker-memcap.mjs'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { spawnDisposable } from '../helpers/disposable.ts'

const real = withSessionBus(process.env)

/** The headless shell Playwright installed, or why this computer cannot tell. */
function headlessShell(): { readonly shell: string } | { readonly lack: string } {
  if (process.platform !== 'linux') return { lack: 'only Linux has a session bus' }
  const dir = chromium.executablePath().replace(/chromium-(\d+)\/.*/, 'chromium_headless_shell-$1')
  const shell = [
    'chrome-headless-shell-linux64/chrome-headless-shell',
    'chrome-linux/headless_shell',
  ]
    .map(p => join(dir, p))
    .find(p => existsSync(p))
  if (shell === undefined) return { lack: `no headless shell in ${dir}` }
  const scope = ['--user', '--scope', '--quiet', '--collect', '--', 'true']
  const can = spawnSync('systemd-run', scope, { env: real, encoding: 'utf8' })
  if (can.status === 0) return { shell }
  return { lack: `no user systemd: ${String(can.error ?? can.stderr).trim()}` }
}

const cgroup = (pid: number | 'self') => readFileSync(`/proc/${pid}/cgroup`, 'utf8').trim()

/**
 * Starts a browser that is given the bus and waits until it has left the cgroup it was started in. Chromium leaves some
 * time after its start: a browser that started earlier has then had longer to leave than Chromium takes.
 */
async function untilOneWithBusLeft(t: TestContext, shell: string): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'browser-with-bus-'))
  const flags = [
    '--headless',
    '--no-sandbox',
    '--remote-debugging-port=0',
    `--user-data-dir=${dir}`,
  ]
  const opts = { env: real, stdio: 'ignore' } as const
  const { child } = spawnDisposable(t, shell, [...flags, 'about:blank'], opts)
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5 }))
  assert.ok(child.pid)
  const home = cgroup('self')
  for (let i = 0; i < 100; i++) {
    if (cgroup(child.pid) !== home) return
    await delay(50)
  }
  t.diagnostic('this Chromium stays in its cgroup even with the bus')
}

/** A process that starts the browser and prints its pid. */
const JOB = `
  const { spawn } = require('node:child_process')
  const [shell, dir] = process.argv.slice(1)
  const flags = ['--headless', '--no-sandbox', '--remote-debugging-port=0', '--user-data-dir=' + dir, 'about:blank']
  const b = spawn(shell, flags, { stdio: ['ignore', 'ignore', 'pipe'] })
  let said = false
  b.stderr.on('data', d => {
    if (said || !String(d).includes('DevTools listening')) return
    said = true
    console.log(b.pid)
  })`

test('a browser started by a job stays in the real scope of the job', async t => {
  const host = headlessShell()
  if ('lack' in host) return t.skip(host.lack)
  const dir = mkdtempSync(join(tmpdir(), 'browser-in-job-'))
  const unit = `kovo-browser-in-job-${process.pid}`
  const { command, args, env } = wrapInvocation(
    {
      command: process.execPath,
      args: ['-e', JOB, host.shell, dir],
      env: { ...real, ...withoutBusOverrides(real) },
    },
    { unit, config: { slice: 'kovo-workers.slice', memMaxBytes: 2 * 1024 ** 3 } },
  )
  const { child: job } = spawnDisposable(t, command, args, {
    env,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5 }))
  const closed = new Promise(done => job.on('close', done))
  const said = new Promise(up => job.stdout?.once('data', d => up(String(d))))
  const pid = Number(await Promise.race([said, closed]))
  assert.ok(pid, 'the browser of the job came up')
  await untilOneWithBusLeft(t, host.shell)
  const at = cgroup(pid)
  assert.ok(at.endsWith(`/${unit}.scope`), at)
})

test('the browser of a scan stays in the cgroup of the scan, whose job has the bus', async t => {
  const host = headlessShell()
  if ('lack' in host) return t.skip(host.lack)
  const was = { ...process.env }
  t.after(() => void Object.assign(process.env, was))
  Object.assign(process.env, real)
  const children = () =>
    readFileSync(`/proc/self/task/${process.pid}/children`, 'utf8').trim().split(' ')
  const before = new Set(children())
  const browser = await launchPlaywrightChromium<Browser>(buildPlaywrightChromiumLaunchOptions())
  t.after(() => browser.close())
  const [pid] = children().filter(p => !before.has(p))
  assert.ok(pid)
  await untilOneWithBusLeft(t, host.shell)
  assert.equal(cgroup(Number(pid)), cgroup('self'))
})
