/**
 * What the readers of a failed sign-in do with each kind of failure (`SignInFailure`), on the real manager, pool and store
 * with scripted pages and a loopback app:
 *   - an app that could not be reached refused nobody: each sign-in is followed by a short pause, and however many of them
 *     fail, the session is renewed at the first one after the app is back;
 *   - an app that asks a JSON login for a second factor blocked the sign-in, as it does in a browser.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { PERIODIC } from './helpers/refresh-trigger.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

/** A local lab with one account at `origin`, and a run that may use it. */
function accountAt(t: TestContext, origin: string, loginConfig: object) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sign-in-arms-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Arms', seeds: [origin], environment: 'local-lab' },
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ authKind: 'login', originAllowlist: [origin], secret: 'first-pass-51c9' },
    canaryMarkers: [],
    loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test', ...loginConfig },
  })
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Arms', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [personaId], budgetUsd: 5, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  return { storage, projectId, personaId, runId }
}

for (const [name, down, renewed] of [
  [
    'an app that is down refused nobody: the first sign-in after it is back works',
    { status: 502, headers: { 'x-kovo-egress-denied': 'lab_not_running' } },
    'refreshed',
  ],
  [
    'an app that answers the sign-in page with an error was reached',
    { status: 503 },
    'circuit-open',
  ],
] as const)
  test(name, async t => {
    const app = { isDown: false }
    let offsetMs = 0
    const { origin } = await listenDisposable(t, (req, res) => {
      req.resume()
      res.writeHead(app.isDown ? 503 : 200).end('{}')
    })
    const { storage, projectId, personaId, runId } = accountAt(t, origin, {
      refreshIntervalSec: 3_600,
    })
    const page = () => ({
      signedIn: async () => {},
      cookies: [{ name: 'sid', value: 'Kp3xV9rTq2LmZ8wB' }],
      opened: () => (app.isDown ? down : null),
    })
    const manager = new ScriptedSignInManager(origin, page, {
      ...{ timeoutMs: 2_000, resolveHost: async () => ['127.0.0.1'] },
      sessionPoolOptions: { minRefreshIntervalMs: 0, now: () => Date.now() + offsetMs },
    })
    t.after(() => manager.stopAll())
    await manager.startRunRefreshers(storage, runId, projectId, [personaId])
    const renew = () => manager.sessions.refresh('ada', PERIODIC, runId)
    app.isDown = true
    for (let i = 0; i < 3; i += 1) {
      assert.equal(await renew(), 'failed')
      // The longest pause between the sign-ins before the third one that fails.
      offsetMs += 4_000
    }
    app.isDown = false
    assert.equal(await renew(), renewed)
  })

for (const [name, answer, outcome] of [
  ['a second factor', { status: 401, body: '{"code":"needs_second_factor"}' }, 'blocked'],
  ['a CAPTCHA', { status: 400, body: '{"error":"captcha_required"}' }, 'blocked'],
  ['another password', { status: 401, body: '{"error":"no"}' }, 'rejected'],
] as const)
  test(`a JSON login whose app asks for ${name} is ${outcome}`, async t => {
    const { origin } = await listenDisposable(t, (req, res) => {
      req.resume()
      res.writeHead(answer.status, { 'content-type': 'application/json' }).end(answer.body)
    })
    const { storage, projectId, personaId } = accountAt(t, origin, {
      ...{ adapter: 'json', loginUrl: `${origin}/login` },
    })
    const broker = new RequestBroker({ transport: async () => assert.fail('no page is checked') })
    const input = { projectId, personaId }
    const check = await testPersonaAuth(storage, broker, input, new PersonaAuthManager())
    assert.deepEqual([check.outcome, check.signIn], [outcome, null])
    assert.ok(!check.authHint.includes('first-pass-51c9'))
    assert.equal(listProjectPersonas(storage, projectId)[0]?.signInCheck?.outcome, outcome)
  })
