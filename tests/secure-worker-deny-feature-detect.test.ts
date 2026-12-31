import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { runInNewContext } from 'node:vm'
import { installBrowserContextEgressGuards } from '../src/server/boundary/browser/launch.ts'
import { UNRECORDED_WS_TAP } from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import type { BrowserWsDialCustody } from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import { WsConnectPermits } from '../src/server/boundary/browser/ws-connect-permits.ts'

/** The init scripts a context gets under `dial`, run in a fresh window realm that has a native-looking `Worker`. */
async function windowUnder(dial: BrowserWsDialCustody) {
  const scripts: string[] = []
  await installBrowserContextEgressGuards(
    { addInitScript: async script => void scripts.push(script) },
    {
      blockedReason: 'blocked',
      allowWebSocket: () => true,
      wsRelay: { tap: UNRECORDED_WS_TAP, admitClientMessage: async () => undefined, dial },
    },
  )
  const spawned: string[] = []
  class Worker {
    constructor(url: string) {
      spawned.push(url)
    }
  }
  const realm: Record<string, unknown> = { Worker, SharedWorker: class {}, DOMException, URL }
  realm.window = realm
  realm.self = realm
  realm.origin = 'http://app-a.example'
  for (const script of scripts) runInNewContext(script, realm)
  /** A page that feature-detects Workers and falls back to the main thread. */
  const pageRuns = (): string =>
    runInNewContext(
      `(() => { if (window.Worker) { new Worker('/w.js'); return 'worker' } return 'main-thread' })()`,
      realm,
    ) as string
  return { realm, pageRuns, spawned, Worker }
}

describe('a context whose wss: dials the relay grants', () => {
  const custodies: BrowserWsDialCustody[] = [
    { kind: 'refused', reason: 'test: unattended' },
    { kind: 'permitted', permits: new WsConnectPermits() },
  ]

  test('reads Worker as absent, so a feature-detecting page falls back instead of crashing', async () => {
    for (const dial of custodies) {
      const { realm, pageRuns, spawned } = await windowUnder(dial)
      assert.equal(pageRuns(), 'main-thread', dial.kind)
      assert.deepEqual(spawned, [], `${dial.kind}: no Worker was ever constructed`)
      assert.equal(runInNewContext(`typeof Worker`, realm), 'undefined', dial.kind)
      assert.equal(runInNewContext(`typeof SharedWorker`, realm), 'undefined', dial.kind)
    }
  })

  test('the page cannot put a Worker back', async () => {
    for (const dial of custodies) {
      const { realm, spawned, Worker } = await windowUnder(dial)
      runInNewContext(
        `try { delete window.Worker } catch {}; try { window.Worker = function () {} } catch {}`,
        realm,
      )
      assert.equal(realm.Worker, undefined, dial.kind)
      const spawn = `(() => { try { new Worker('/w.js'); return 'spawned' } catch (e) { return e.name } })()`
      assert.equal(runInNewContext(spawn, realm), 'TypeError', dial.kind)
      assert.deepEqual(spawned, [], dial.kind)
      assert.notEqual(realm.Worker, Worker)
    }
  })
})

test('an open dial leaves the page its Worker', async () => {
  const { pageRuns, spawned } = await windowUnder({
    kind: 'open',
    reason: 'test: proxy judges tunnels',
  })
  assert.equal(pageRuns(), 'worker')
  assert.deepEqual(spawned, ['/w.js'])
})
