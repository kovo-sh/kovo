/**
 * How often Kovo opens a sign-in browser while an account's sign-in page refuses connections and the rest of the app goes on
 * refusing its session: the real broker, custody, session pool and auth manager, with a scripted page and a loopback app.
 * Each sign-in that fails is followed by a pause, and nobody is called refused: the circuit never opens.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { createProjectPersona, type ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import { err } from '../src/server/core/fx/result.ts'
import { ExecutionPersonaCustody } from '../src/server/orchestration/execution-persona-custody.ts'
import { projects } from '../src/server/storage/schema.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { LAB_ORIGIN, labPersona, personaBrokerLab } from './helpers/persona-broker-lab.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

/** What Kovo's egress proxy answers for an app that refuses the connection. */
const REFUSED = { status: 502, headers: { 'x-kovo-egress-denied': 'lab_not_running' } }

/** The pool's first pause after a renewal that failed. */
const PAUSE_MS = 2_000

/** A run whose account `ada` is signed in, at an app whose sign-in page then goes down. */
async function signedInRun(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = { isDown: false, signIns: 0, sessionLives: true }
  let offsetMs = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    res.writeHead(200).end('{}')
  })
  const page = () => {
    app.signIns += 1
    return {
      signedIn: async () => void (app.sessionLives = true),
      cookies: [{ name: 'sid', value: `Kp3xV9rTq2LmZ8wB${app.signIns}` }],
      opened: () => (app.isDown ? REFUSED : null),
    }
  }
  const manager = new ScriptedSignInManager(origin, page, {
    ...{ timeoutMs: 2_000, resolveHost: async () => ['127.0.0.1'] },
    sessionPoolOptions: { now: () => Date.now() + offsetMs },
  })
  const pool = manager.sessions
  const ada: ResolvedPersona = {
    ...labPersona('ada', 'cookie', 'unused'),
    authKind: 'login',
    session: {
      ...{ headerType: 'cookie', adapterUsed: 'browser_session' },
      get value() {
        return pool.session('ada', lab.runId)?.value ?? ''
      },
      get generation() {
        return pool.generation('ada', lab.runId)
      },
    },
  }
  const lab = personaBrokerLab(t, {
    personas: [ada],
    route: ({ cookie }) => ({ status: cookie !== '' && app.sessionLives ? 200 : 401 }),
    reauth: (handle, runId, _origin, { trigger, signal }) =>
      manager.requestReauthOutcome(handle, trigger, runId, signal),
  })
  // The account's app is a local lab: one that refuses connections is then told as an app that is not running.
  lab.storage.db
    .update(projects)
    .set({ seeds: [origin], defaultScope: [origin] })
    .where(eq(projects.id, lab.projectId))
    .run()
  const { id: personaId } = createProjectPersona(lab.storage, {
    ...{ requestId: randomUUID(), projectId: lab.projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ authKind: 'login', originAllowlist: [origin], secret: 'first-pass-51c9' },
    canaryMarkers: [],
    loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' },
  })
  const custody = new ExecutionPersonaCustody(lab.broker, pool)
  custody.bind(lab.runId)
  t.after(() => {
    custody.release(lab.runId)
    manager.stopAll()
  })
  await manager.startRunRefreshers(lab.storage, lab.runId, lab.projectId, [personaId])
  assert.equal(app.signIns, 1)
  return {
    app,
    failures: () =>
      lab.storage
        .eventsAfter(lab.runId, 0, 10_000)
        .filter(({ kind }) => kind === 'persona.refresh_failed'),
    renew: () => pool.refresh('ada', expiredAt(1), lab.runId),
    get: async (path: string) =>
      await lab.send('ada', 'GET', path).then(
        r => String(r.status),
        (err: { reasonCode?: string }) => `refused ${err.reasonCode}`,
      ),
    later: (ms: number) => {
      offsetMs += ms
      lab.advance(ms)
    },
  }
}

/** What the run's start and one sign-in at the app that is down make together. */
const START_AND_ONE = 2

test('a session that no page served yet: requests in a row open one sign-in browser', async t => {
  const { app, get } = await signedInRun(t)
  Object.assign(app, { isDown: true, sessionLives: false })
  for (let i = 0; i < 6; i += 1) assert.equal(await get(`/api/items/${i}`), '401')
  assert.equal(app.signIns, START_AND_ONE)
})

test('a session that was served: the broker refuses the requests after the first one before they leave', async t => {
  const { app, get } = await signedInRun(t)
  assert.equal(await get('/api/me'), '200')
  Object.assign(app, { isDown: true, sessionLives: false })
  assert.equal(await get('/api/items/0'), '401')
  for (let i = 1; i < 6; i += 1)
    assert.equal(await get(`/api/items/${i}`), 'refused persona_degraded')
  assert.equal(app.signIns, START_AND_ONE)
})

test('each pause is over after a moment, no circuit opens, and the first sign-in after the app is back works', async t => {
  const { app, renew, later, failures } = await signedInRun(t)
  app.isDown = true
  for (let i = 0; i < 5; i += 1) {
    assert.deepEqual([await renew(), await renew(), await renew()], ['failed', 'paced', 'paced'])
    assert.equal(app.signIns, START_AND_ONE + i)
    later(PAUSE_MS)
  }
  // Said once until the session is renewed, and as what it is.
  assert.equal(failures().length, 1)
  assert.match(failures()[0]?.message ?? '', /The lab app at \S+ is not running/)
  app.isDown = false
  assert.equal(await renew(), 'refreshed')
})

for (const [name, failure, next] of [
  [
    'an open page that reached nobody started no sign-in: no pause',
    { kind: 'unreachable', message: 'not reached', observation: null, signInTried: false },
    'failed',
  ],
  [
    'a sign-in without a page that reached nobody is followed by a pause',
    { kind: 'unreachable', message: 'not reached', observation: null, signInTried: true },
    'paced',
  ],
  [
    'a sign-in whose turn never came is followed by a pause',
    { kind: 'no_turn', message: 'no turn' },
    'paced',
  ],
] as const)
  test(name, async () => {
    let now = 1_000_000
    const pool = new PersonaSessionPool({ now: () => now })
    const session = { headerType: 'cookie', value: 'sid=g1', adapterUsed: 'json' } as const
    pool.register('ada', { session, allowlist: [LAB_ORIGIN], refresh: async () => err(failure) })
    const renew = () => pool.refresh('ada', expiredAt(1))
    // More often than failures of the account open its circuit.
    for (let i = 0; i < 5; i += 1) {
      assert.deepEqual([await renew(), await renew()], ['failed', next])
      now += PAUSE_MS
    }
  })
