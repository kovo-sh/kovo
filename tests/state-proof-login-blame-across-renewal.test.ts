/**
 * State proof 3.3: a write accepted on one login must not be blamed, and blocked, for the death of the next login.
 *
 * Real: the run's store, grant, broker, sign-ins, session pool, custody binding and the timer that renews the login
 * (`real-grant.ts`), and the HTTP between them and the app. Scripted: the app, a loopback server, and the clock.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test, { type TestContext } from 'node:test'
import { updatePersona } from '../src/domain/persona.ts'
import { poolReauthOf } from '../src/server/app/compose/compose-app.ts'
import { resolveRunPersonas, updateProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { ExecutionPersonaCustody } from '../src/server/orchestration/execution-persona-custody.ts'
import { cloneWorkerPersona } from '../src/server/session-isolation.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realGrant } from './helpers/real-grant.ts'
import { withEnv } from './helpers/with-env.ts'

/** Longer than the fence of a degraded account and the pace of a renewal. */
const WAIT_MS = 6_000
/** The run renews each login by the clock this often. */
const RENEW_SEC = 60

/** An app with short logins and a refresh grant. It can end every session and can stop letting people in, by either way. */
async function memberApp(t: TestContext) {
  const sessions = new Set<string>()
  let logins = 0
  const state = { letsPeopleIn: true }
  const { origin } = await listenDisposable(t, async (request, response) => {
    const { pathname } = new URL(request.url ?? '/', 'http://app')
    for await (const _ of request); // the request is read to its end
    const reply = (status: number, value: object) =>
      response.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    if (pathname === '/login' || pathname === '/oauth/token') {
      if (!state.letsPeopleIn) return reply(401, { error: 'try again' })
      const nth = (logins += 1)
      const access_token = `alice-session-${nth}-4f8e2a91c7d05b63`
      sessions.add(access_token)
      return reply(200, { access_token, refresh_token: `alice-refresh-${nth}-a91c7d05b634f8e2` })
    }
    if (!sessions.has(request.headers.authorization?.replace('Bearer ', '') ?? ''))
      return reply(401, { error: 'unauthenticated' })
    return reply(200, { id: 'usr_alice', page: pathname })
  })
  return { origin, state, logins: () => logins, endSessions: () => sessions.clear() }
}

async function signedInRun(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  t.mock.timers.enable({ apis: ['Date', 'setInterval'], now: Date.now() })
  const app = await memberApp(t)
  const { origin } = app
  const made = realGrant(t, {
    origins: [origin],
    personas: [
      {
        ...{ handle: 'alice', authKind: 'login', signedIn: { cookies: [] } },
        jsonLogin: { email: 'alice@app-a.example' },
      },
    ],
  })
  const { broker, graph, run, stored, assignmentId } = made
  const { store, projectId } = stored
  // The operator names the page each sign-in is checked on.
  for (const [handle, { id: personaId }] of made.personas)
    updateProjectPersona(
      store,
      updatePersona.parse({
        ...{ requestId: randomUUID(), projectId, personaId, roleLabel: handle },
        ...{ privilege: 'member', originAllowlist: [origin], authKind: 'login' },
        loginConfig: {
          ...{ adapter: 'json', email: `${handle}@app-a.example`, loginUrl: `${origin}/login` },
          ...{ tokenJsonPath: 'access_token', verifyPath: '/api/me' },
          ...{ refreshIntervalSec: RENEW_SEC, refreshUrl: `${origin}/oauth/token` },
        },
      }),
    )
  // From here on as `Execution` does it: the broker's re-login, the custody binding, the sign-ins, a worker's own clones.
  const { personaAuth } = graph
  broker.setReauth(poolReauthOf(personaAuth))
  const custody = new ExecutionPersonaCustody(broker, personaAuth.sessions)
  custody.bind(run.id)
  t.after(() => {
    custody.release(run.id)
    personaAuth.stopAll()
  })
  await personaAuth.startRunRefreshers(store, run.id, projectId, run.approvedPersonaIds)
  const personas = new Map(
    [...resolveRunPersonas(store, projectId, run.approvedPersonaIds)].map(([handle, persona]) => {
      const cloned = cloneWorkerPersona(
        ...([persona, assignmentId] as const),
        (h, worker) => personaAuth.cloneSession(h, worker, run.id),
        h => personaAuth.sessions.session(h, run.id),
        run.id,
      )
      assert.ok(cloned, `${handle} is signed in`)
      return [handle, cloned.persona] as const
    }),
  )
  const grant = { ...made.grant, personas }
  const send = async (method: 'GET' | 'POST', pathAndQuery: string) => {
    const { status, evidenceInvalid } = await broker.executeHttp(
      {
        ...{ origin, personaHandle: 'alice', runId: run.id, assignmentId, method },
        ...{ pathAndQuery, hopCustody: 'host_choreography' },
        egress: { plane: 'script_http', roundId: null },
      },
      grant,
      AbortSignal.timeout(10_000),
    )
    return { path: pathAndQuery, status, invalid: evidenceInvalid ?? null }
  }
  return {
    ...{ app, send },
    count: (kind: string) => stored.events(kind).length,
    wait: () => t.mock.timers.tick(WAIT_MS),
    /** The run's own timer renews the login; returns once the broker has heard of it. */
    renewedByTheClock: async () => {
      const heard = Promise.withResolvers<void>()
      const unsubscribe = store.onRunEvent(run.id, ({ kind }) => {
        if (kind === 'broker.persona_auth.pool_rotation_synced') heard.resolve()
      })
      t.mock.timers.tick(RENEW_SEC * 1_000)
      await heard.promise
      unsubscribe()
    },
  }
}

const QUARANTINED = 'broker.session_self_brick_quarantined'

/** The app ends the login in use and lets nobody sign in, so the account is given up. */
async function loseLogin(s: Awaited<ReturnType<typeof signedInRun>>): Promise<void> {
  s.app.endSessions()
  s.app.state.letsPeopleIn = false
  s.wait()
  assert.equal((await s.send('GET', '/api/notes')).status, 401)
  assert.equal(s.count('broker.persona_auth.degraded'), 1, 'a confirmed death')
}

/** The app lets people sign in again, the account comes back, and the write is tried once more. */
async function writeAfterReturn(s: Awaited<ReturnType<typeof signedInRun>>): Promise<string> {
  s.app.state.letsPeopleIn = true
  s.wait()
  assert.equal((await s.send('GET', '/api/notes')).status, 200)
  assert.equal(s.count('broker.persona_auth.healed'), 1)
  return s.send('POST', '/api/profile').then(
    ({ status }) => `answered ${status}`,
    (error: unknown) => `refused: ${error instanceof Error ? error.message : String(error)}`,
  )
}

/** One read and one accepted write on the first login. */
async function readAndWrite(t: TestContext) {
  const s = await signedInRun(t)
  assert.equal((await s.send('GET', '/api/notes')).status, 200)
  s.wait()
  assert.equal((await s.send('POST', '/api/profile')).status, 200)
  return s
}

test('BUG 3.3: a write on the first login is not blamed for the death of the second', async t => {
  const s = await readAndWrite(t)
  await s.renewedByTheClock()
  assert.equal(s.app.logins(), 2)
  await loseLogin(s)
  const quarantined = s.count(QUARANTINED)
  assert.deepEqual(
    { quarantined, write: await writeAfterReturn(s) },
    { quarantined: 0, write: 'answered 200' },
    'the second login never saw that write',
  )
})

test('normal: a read on the second login clears the write, and its route stays open', async t => {
  const s = await readAndWrite(t)
  await s.renewedByTheClock()
  assert.equal((await s.send('GET', '/api/notes')).status, 200)
  await loseLogin(s)
  assert.equal(s.count(QUARANTINED), 0)
  assert.equal(await writeAfterReturn(s), 'answered 200')
})

test('normal: a write on the very login that died next is blamed, and its route is blocked', async t => {
  const s = await readAndWrite(t)
  await loseLogin(s)
  assert.equal(s.count(QUARANTINED), 1)
  assert.match(await writeAfterReturn(s), /^refused: .*Quarantined: POST/)
})
