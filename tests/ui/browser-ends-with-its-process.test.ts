/**
 * A process that a signal ends leaves no browser behind, now that Playwright does not listen for signals: the real Chromium,
 * started through the real `launch.ts`, ends when the DevTools pipe to its parent closes.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { chromium } from 'playwright-core'
import { spawnDisposable } from '../helpers/disposable.ts'

const LAUNCH = new URL('../../src/server/boundary/browser/launch.ts', import.meta.url).href
const PROGRAM = `
  import { execFileSync } from 'node:child_process'
  import { buildPlaywrightChromiumLaunchOptions, launchPlaywrightChromium } from ${JSON.stringify(LAUNCH)}
  const browser = await launchPlaywrightChromium(buildPlaywrightChromiumLaunchOptions({ insecureNoSandbox: true }))
  await (await browser.newPage()).setContent('<p>open</p>')
  const rows = execFileSync('ps', ['-eo', 'pid=,ppid=,pgid='], { encoding: 'utf8' }).trim().split('\\n')
  const own = rows.map(row => row.trim().split(/\\s+/).map(Number))
    .find(([pid, ppid, pgid]) => ppid === process.pid && pid === pgid)
  console.log('browser ' + own[0])
  setInterval(() => {}, 1000)`

/** Whether any process of the browser's own group is left. */
function isGroupAlive(pgid: number): boolean {
  try {
    process.kill(-pgid, 0)
    return true
  } catch {
    return false
  }
}

const skip = existsSync(chromium.executablePath()) ? false : 'Chromium is not installed'

describe('the browser ends with its process', { skip, concurrency: true }, () => {
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGKILL'] as const)
    test(signal, async t => {
      const args = ['--input-type=module-typescript', '-e', PROGRAM]
      const { child } = spawnDisposable(t, process.execPath, args, {
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let output = ''
      for (const stream of [child.stdout!, child.stderr!])
        stream.on('data', chunk => (output += String(chunk)))
      const exited = once(child, 'exit')
      let pgid = 0
      while (pgid === 0) {
        assert.equal(child.exitCode, null, output)
        pgid = Number(/^browser (\d+)$/m.exec(output)?.[1] ?? 0)
        await delay(20)
      }
      t.after(() => void (isGroupAlive(pgid) && process.kill(-pgid, 'SIGKILL')))
      assert.equal(isGroupAlive(pgid), true)
      child.kill(signal)
      assert.deepEqual(await exited, [null, signal], 'the process ends by the signal itself')
      for (let i = 0; i < 250 && isGroupAlive(pgid); i++) await delay(20)
      assert.equal(isGroupAlive(pgid), false, 'a process of the browser is left')
    })
})
