/**
 * A scan that is told to end by a signal ends: once the exit hooks have removed its sandboxes, it starts no other shell
 * command. Each case is a real process (`helpers/scan-stop-signal-child.ts`) with the real exit hooks; with a browser,
 * Playwright's own signal listeners are there too, as `launch.ts` starts it.
 *
 * Red on purpose where a browser is open: the hooks see Playwright's listener, take it for one that ends the process, and
 * do not send the signal again. On SIGTERM and SIGHUP that listener only closes the browser; on SIGINT it ends the process
 * too, but after the browser has closed, and commands start until then.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { standInBrowserEnv } from './helpers/scan-stop-signal-child.ts'
import { startForTest } from './helpers/spawn-async.ts'

const CHILD = fileURLToPath(new URL('./helpers/scan-stop-signal-child.ts', import.meta.url))
const SIGNALS = ['SIGTERM', 'SIGHUP', 'SIGINT'] as const
/** A process that has not ended this long after the signal goes on. */
const GOES_ON_AFTER_MS = 1_000

async function afterSignal(
  t: TestContext,
  signal: (typeof SIGNALS)[number],
  browser: 'browser' | 'no-browser',
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-stop-signal-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const browsers = join(dir, 'browsers')
  mkdirSync(browsers)
  const { child, output } = startForTest(t, process.execPath, [CHILD, dir, browser], {
    cwd: dir,
    env: { ...process.env, ...standInBrowserEnv(browsers) },
  })
  const closed = once(child, 'close')
  while (!output().includes('ready\n')) {
    assert.equal(child.exitCode, null, output())
    await delay(10)
  }
  child.kill(signal)
  await Promise.race([closed, delay(GOES_ON_AFTER_MS, null, { ref: false })])
  const lines = output().split('\n')
  return {
    reaped: lines.includes('reaped'),
    ended: child.exitCode !== null || child.signalCode !== null,
    // The kinds only: how many there are depends on the machine.
    commandsAfterStop: [...new Set(lines.filter(line => line.startsWith('command ')))],
  }
}

describe('a signal ends the process, and no command starts after it', { concurrency: true }, () => {
  for (const browser of ['no-browser', 'browser'] as const)
    for (const signal of SIGNALS)
      test(`${signal}, ${browser}`, async t => {
        assert.deepEqual(await afterSignal(t, signal, browser), {
          reaped: true,
          ended: true,
          commandsAfterStop: [],
        })
      })
})
