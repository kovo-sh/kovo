/**
 * The check of a captured browser session that never reached the app judges nobody: an app that is down, one that is too slow,
 * and an address Kovo itself refused. The session is then neither ended nor refused, and the app's own answers still decide.
 *
 * Real headless Chromium behind the production egress proxy, on a loopback app; skips (with the launch error) when this node
 * has no Playwright Chromium.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  createBrowserSessionPersona,
  personaRevocationEpoch,
} from '../src/server/boundary/custody/vault.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { asAuthBrowserDriver, idleBrowserCdp } from './helpers/auth-browser-driver-fake.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { PERIODIC } from './helpers/refresh-trigger.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'
import { withEnv } from './helpers/with-env.ts'

const LAB_HOST = 'shop-0123abcd-web'
const SESSION = 'lab_session_first_0123456789abcdef'
const SIGNED_IN = '<main>Signed in</main>'
/** One more than the failures that open the pool's circuit. */
const TRIES = 4

type Answer = (res: ServerResponse) => void
const signedIn: Answer = res =>
  void res.writeHead(200, { 'content-type': 'text/html' }).end(SIGNED_IN)
const withStatus =
  (status: number): Answer =>
  res =>
    void res.writeHead(status, { 'content-type': 'text/html' }).end('<p>No</p>')

test('a page that did not open in time is an unchecked session, and any other failed load keeps its own error', async () => {
  const opens = (error: Error) =>
    refreshBrowserSessionForTest({
      ...{ storageState: { cookies: [], origins: [] }, targetOrigin: 'https://app.example.test' },
      ...{ verifyPath: '/home?ticket=secret123', resolveHost: async () => ['93.184.216.34'] },
      launchBrowser: async () =>
        asAuthBrowserDriver({
          newContext: async () => ({
            newPage: async () => ({
              goto: async () => {
                throw error
              },
              url: () => 'about:blank',
              on() {},
              async close() {},
            }),
            browser: idleBrowserCdp,
            async addInitScript() {},
            async route() {},
            async routeWebSocket() {},
            async close() {},
          }),
          async close() {},
        }),
    })
  const late = Object.assign(new Error('page.goto: Timeout 20000ms exceeded.'), {
    name: 'TimeoutError',
  })
  await assert.rejects(opens(late), (err: unknown) => {
    assert.ok(err instanceof SignInFailed, String(err))
    assert.equal(err.kind, 'session_unchecked')
    assert.match(err.message, /did not answer GET https:\/\/app\.example\.test\/home within/)
    assert.ok(!err.message.includes('secret123'), err.message)
    return true
  })
  const cut = new Error('page.goto: net::ERR_TUNNEL_CONNECTION_FAILED')
  await assert.rejects(opens(cut), cut)
})

/** A run that holds the captured session of a lab account; `app.answer` and `app.addresses` may change while it goes on. */
async function runOf(t: TestContext) {
  const app = { answer: signedIn, addresses: ['127.0.0.1'] }
  const { port } = await listenDisposable(t, (req, res) => {
    req.resume()
    app.answer(res)
  })
  const origin = `http://${LAB_HOST}:${port}`
  const dir = mkdtempSync(join(tmpdir(), 'kovo-session-not-asked-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Lab', seeds: [origin] },
  })
  const cookie = {
    ...{ name: 'sid', value: SESSION, domain: LAB_HOST, path: '/', expires: -1 },
    ...{ httpOnly: true, secure: false, sameSite: 'Lax' as const },
  }
  const persona = createBrowserSessionPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'User A' },
    ...{ originAllowlist: [origin], verifyPath: '/home' },
    storageState: {
      ...{ v: 1, kind: 'browser_session', targetOrigin: origin, capturedAt: Date.now() },
      storageState: { cookies: [cookie], origins: [] },
      // Signed out, the app answers 403: Kovo's own refusal has the same status.
      livenessCalibration: {
        ...{ url: `${origin}/home`, expectedStatus: 200, anonymousStatus: 403 },
        authenticatedBodyFp: 'a'.repeat(32),
      },
    },
  })
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'refresh' },
    ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 5, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const manager = new PersonaAuthManager({
    ...{ resolveHost: async () => [...app.addresses], timeoutMs: 5_000 },
    killSwitch: new GlobalKillSwitch(),
    sessionPoolOptions: { minRefreshIntervalMs: 0, failureBackoffBaseMs: 0 },
  })
  t.after(() => manager.stopAll())
  await manager.startRunRefreshers(storage, runId, projectId, [persona.id])
  return {
    app,
    renew: () => manager.sessions.refresh('ada', PERIODIC, runId),
    revocations: () => personaRevocationEpoch(runId, persona.id),
    said: () => {
      storage.flushNow()
      return storage
        .eventsAfter(runId, 0, 1_000)
        .filter(({ kind }) => kind === 'persona.refresh_failed')
        .map(({ message }) => message)
    },
  }
}

describe('a captured session whose check did not reach the app', () => {
  let missing: string | null = null
  before(async () => {
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions(),
      )
      await browser.close()
    } catch (err) {
      missing = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  test('is renewed as soon as the app is back, however often it was down', async t => {
    if (missing !== null) return t.skip(missing)
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const run = await runOf(t)
    run.app.answer = res => void res.socket?.destroy()
    const outcomes: string[] = []
    for (let i = 0; i < TRIES; i += 1) outcomes.push(await run.renew())
    assert.deepEqual(outcomes, Array(TRIES).fill('failed'), 'a down app never opens the circuit')
    const said = run.said()
    assert.equal(said.length, 1, 'said once until the session is renewed')
    assert.match(said[0]!, /The app closed the connection before it answered GET http:\/\/shop-/)
    assert.doesNotMatch(said[0]!, /returned HTTP 502|re-capture/i)
    assert.equal(run.revocations(), 0)
    run.app.answer = signedIn
    assert.equal(await run.renew(), 'refreshed')
  })

  test('has not ended when Kovo itself refused the address', async t => {
    if (missing !== null) return t.skip(missing)
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const run = await runOf(t)
    // The lab's name now leads out of the lab, where no session goes.
    run.app.addresses = ['93.184.216.34']
    assert.equal(await run.renew(), 'failed')
    assert.equal(run.revocations(), 0, 'nobody judged the session')
    assert.match(run.said()[0]!, /Kovo refused to open http:\/\/shop-.*nobody judged the session/)
  })

  test("still ends by the app's own 403, and a 500 of the app decides nothing", async t => {
    if (missing !== null) return t.skip(missing)
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const run = await runOf(t)
    run.app.answer = withStatus(500)
    assert.equal(await run.renew(), 'failed')
    assert.equal(run.revocations(), 0)
    assert.match(run.said()[0]!, /liveness probe inconclusive \(server_error\)/)
    run.app.answer = withStatus(403)
    assert.equal(await run.renew(), 'failed')
    assert.equal(run.revocations(), 1)
    assert.match(run.said()[1]!, /liveness probe dead \(unauthorized_status\)/)
    // Each of these counts as a failure of the account's session, as before.
    assert.equal(await run.renew(), 'failed')
    assert.equal(await run.renew(), 'circuit-open')
  })
})
