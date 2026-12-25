/**
 * Rung-1 (<5s) guard for the BrowserCaptureManager concurrency-cap TOCTOU: the cap slot must be reserved
 * synchronously before `startInteractiveLoginCapture` awaits, overflow callers must be rejected while
 * earlier starts are still in flight, and reserved slots must never leak when startup fails or the manager
 * is disposed mid-start.
 */
import { asAuthBrowserDriver } from './helpers/auth-browser-driver-fake.ts'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { type TestContext, test } from 'node:test'
import { BrowserCaptureManager } from '../src/server/boundary/auth/browser-session-auth.ts'

const CAP_ERROR = /Maximum concurrent browser sign-in sessions \(2\) reached/

interface GatedLauncher {
  readonly launch: () => Promise<AuthBrowserDriver>
  readonly launches: () => number
  readonly browserCloses: () => number
  /** Settle every launch currently parked on the gate (and re-arm the gate for later launches). */
  readonly release: (outcome: 'fail' | 'succeed') => void
}

function gatedLauncher(): GatedLauncher {
  let launches = 0
  let browserCloses = 0
  let parked: Array<(outcome: 'fail' | 'succeed') => void> = []
  const browser = (): AuthBrowserDriver =>
    asAuthBrowserDriver({
      async newContext() {
        let currentUrl = 'https://app.mock.example/'
        const page = {
          async goto(url: string) {
            currentUrl = url
          },
          async waitForTimeout() {},
          url: () => currentUrl,
          async title() {
            return 'Mock Login'
          },
          on() {},
          async close() {},
        }
        return {
          async newPage() {
            return page
          },
          async newCDPSession() {
            return {
              async send() {},
              on() {},
              async detach() {},
            }
          },
          async addInitScript() {},
          async storageState() {
            return { cookies: [], origins: [] }
          },
          async close() {},
        }
      },
      async close() {
        browserCloses += 1
      },
    })
  return {
    launch: async () => {
      launches += 1
      const outcome = await new Promise<'fail' | 'succeed'>(resolve => parked.push(resolve))
      if (outcome === 'fail') throw new Error('benign canary: browser launch failed')
      return browser()
    },
    launches: () => launches,
    browserCloses: () => browserCloses,
    release: outcome => {
      const waiting = parked
      parked = []
      for (const settle of waiting) settle(outcome)
    },
  }
}

async function until(predicate: () => boolean, label: string): Promise<void> {
  for (let i = 0; i < 500; i += 1) {
    if (predicate()) return
    await new Promise(resolve => setImmediate(resolve))
  }
  assert.fail(`timed out waiting for ${label}`)
}

function startOptions(launcher: GatedLauncher) {
  return {
    projectId: randomUUID(),
    targetOrigin: 'https://app.mock.example',
    launchBrowser: launcher.launch,
    resolveHost: async () => ['93.184.216.34'],
  }
}

const RUNG1 = { timeout: 5_000 }

/** Fail fast on regression: never leave launches parked or captures open after a failed assertion. */
function armCleanup(t: TestContext, launcher: GatedLauncher, manager: BrowserCaptureManager): void {
  t.after(async () => {
    launcher.release('fail')
    await manager.disposeAll()
  })
}

test(
  'concurrent startCapture beyond the cap rejects overflow callers while earlier starts are in flight',
  RUNG1,
  async t => {
    const launcher = gatedLauncher()
    const manager = new BrowserCaptureManager({ maxConcurrent: 2 })
    armCleanup(t, launcher, manager)
    const starts = Array.from({ length: 5 }, () => manager.startCapture(startOptions(launcher)))
    const settled = Promise.allSettled(starts)

    await until(() => launcher.launches() === 2, 'two in-flight launches')
    // Overflow callers were rejected synchronously at the reservation check, never reaching the launcher.
    const overflow = await Promise.allSettled(starts.slice(2))
    for (const result of overflow) {
      assert.equal(result.status, 'rejected')
      assert.match(String((result as PromiseRejectedResult).reason), CAP_ERROR)
    }

    launcher.release('succeed')
    const results = await settled
    assert.deepEqual(
      results.map(r => r.status),
      ['fulfilled', 'fulfilled', 'rejected', 'rejected', 'rejected'],
    )
    assert.equal(launcher.launches(), 2)
    assert.equal(manager.activeCount, 2)
    await assert.rejects(manager.startCapture(startOptions(launcher)), CAP_ERROR)

    await manager.disposeAll()
    assert.equal(manager.activeCount, 0)
    assert.equal(launcher.browserCloses(), 2)
  },
)

test(
  'failed or aborted startCapture releases its reserved slot (no leaked reservations)',
  RUNG1,
  async t => {
    const launcher = gatedLauncher()
    const manager = new BrowserCaptureManager({ maxConcurrent: 2 })
    armCleanup(t, launcher, manager)

    for (let round = 1; round <= 3; round += 1) {
      const starts = [
        manager.startCapture(startOptions(launcher)),
        manager.startCapture(startOptions(launcher)),
      ]
      const settled = Promise.allSettled(starts)
      await until(() => launcher.launches() === round * 2, `round ${round} launches`)
      await assert.rejects(manager.startCapture(startOptions(launcher)), CAP_ERROR)
      launcher.release('fail')
      for (const result of await settled) {
        assert.equal(result.status, 'rejected')
        assert.match(
          String((result as PromiseRejectedResult).reason),
          /benign canary: browser launch failed/,
        )
      }
      assert.equal(manager.activeCount, 0)
    }

    // Disposal while a start is in flight tears the late session down and frees its slot.
    const pending = manager.startCapture(startOptions(launcher))
    await until(() => launcher.launches() === 7, 'in-flight launch before dispose')
    await manager.disposeAll()
    launcher.release('succeed')
    await assert.rejects(pending, /disposed while the session was starting/)
    assert.equal(manager.activeCount, 0)
    assert.equal(launcher.browserCloses(), 1)

    // Both slots are free again: two fresh starts reach the launcher.
    const fresh = [
      manager.startCapture(startOptions(launcher)),
      manager.startCapture(startOptions(launcher)),
    ]
    await until(() => launcher.launches() === 9, 'fresh launches after failures')
    launcher.release('succeed')
    await Promise.all(fresh)
    assert.equal(manager.activeCount, 2)
    await manager.disposeAll()
  },
)
