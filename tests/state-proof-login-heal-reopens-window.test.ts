/**
 * State proof 3.2: an account that is reported healed must also be usable again, whichever page healed it.
 *
 * Real: the run's store, grant, broker, sign-ins, session pool and custody binding (`real-grant.ts`), and the HTTP between
 * them and the app. Scripted: the app, a loopback server that for a while knows no session, and the clock (`Date`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import test, { type TestContext } from 'node:test'
import { updatePersona } from '../src/domain/persona.ts'
import { poolReauthOf } from '../src/server/app/compose/compose-app.ts'
import { resolveRunPersonas, updateProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { ExecutionPersonaCustody } from '../src/server/orchestration/execution-persona-custody.ts'
import { cloneWorkerPersona } from '../src/server/session-isolation.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realGrant } from './helpers/real-grant.ts'
import { withEnv } from './helpers/with-env.ts'

/** Longer than the fence of a degraded account and the pace of its re-probe. */
const WAIT_MS = 6_000

async function bodyOf(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of request) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks).toString('utf8')
}

/** An app whose session store can be out of reach: it then takes everybody for a visitor and lets nobody sign in. */
async function memberApp(t: TestContext) {
  const sessions = new Map<string, string>()
  let logins = 0
  const state = { knowsSessions: true, takesPasswords: true }
  const { origin } = await listenDisposable(t, async (request, response) => {
    const { pathname } = new URL(request.url ?? '/', 'http://app')
    const body = await bodyOf(request)
    const reply = (status: number, value: object) =>
      response.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    if (pathname === '/login') {
      if (!state.takesPasswords) return reply(401, { error: 'try again' })
      const [who = ''] = String((JSON.parse(body) as { email: string }).email).split('@')
      const token = `${who}-session-${(logins += 1)}-4f8e2a91c7d05b63`
      sessions.set(token, who)
      return reply(200, { access_token: token })
    }
    const token = request.headers.authorization?.replace('Bearer ', '') ?? ''
    const who = state.knowsSessions ? sessions.get(token) : undefined
    // `/api/closed` turns everybody away.
    if (who === undefined || pathname === '/api/closed')
      return reply(401, { error: 'unauthenticated' })
    return reply(200, pathname === '/api/me' ? { id: `usr_${who}` } : { page: pathname, of: who })
  })
  return { origin, state, logins: () => logins, endSessions: () => sessions.clear() }
}

async function signedInRun(t: TestContext, handles: readonly string[]) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() })
  const app = await memberApp(t)
  const { origin } = app
  const made = realGrant(t, {
    origins: [origin],
    personas: handles.map(handle => ({
      ...{ handle, authKind: 'login', signedIn: { cookies: [] } },
      jsonLogin: { email: `${handle}@app-a.example` },
    })),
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
  const read = async (pathAndQuery: string) => {
    const { status, evidenceInvalid } = await broker.executeHttp(
      {
        ...{ origin, personaHandle: 'alice', runId: run.id, assignmentId, method: 'GET' },
        ...{ pathAndQuery, hopCustody: 'host_choreography' },
        egress: { plane: 'script_http', roundId: null },
      },
      grant,
      AbortSignal.timeout(10_000),
    )
    return { path: pathAndQuery, status, invalid: evidenceInvalid ?? null }
  }
  return {
    ...{ app, read, stored },
    count: (kind: string) => stored.events(kind).length,
    wait: () => t.mock.timers.tick(WAIT_MS),
  }
}

const good = (path: string) => ({ path, status: 200, invalid: null })

/** The app forgets its sessions for one request and remembers them again, while it still lets nobody sign in. */
async function forgetsAndRecovers(s: Awaited<ReturnType<typeof signedInRun>>): Promise<void> {
  assert.deepEqual(await s.read('/api/notes'), good('/api/notes'))
  Object.assign(s.app.state, { knowsSessions: false, takesPasswords: false })
  assert.equal((await s.read('/api/notes')).status, 401)
  assert.equal(s.count('broker.persona_auth.degraded'), 1)
  s.app.state.knowsSessions = true
  s.wait()
}

for (const [who, handles] of [
  ['the only account', ['alice']],
  ['one of two accounts', ['alice', 'bob']],
] as const)
  for (const [how, page, status] of [
    ['the page it was last served', '/api/notes', 200],
    ['the re-probe after a refused page', '/api/closed', 401],
  ] as const)
    test(`BUG 3.2: ${who}, healed by ${how}, is served evidence again`, async t => {
      const s = await signedInRun(t, handles)
      await forgetsAndRecovers(s)
      assert.equal((await s.read(page)).status, status)
      assert.equal(s.count('broker.persona_auth.healed'), 1, 'the run was told the account is back')
      assert.equal(s.app.logins(), handles.length, 'on the session it had all along')
      s.wait()
      const next = [await s.read('/api/files'), await s.read('/api/notes')]
      assert.deepEqual(next, [good('/api/files'), good('/api/notes')], 'a healed account proves')
    })

test('BUG 3.2: the only account stays unusable even after its check page served it', async t => {
  const s = await signedInRun(t, ['alice'])
  await forgetsAndRecovers(s)
  await s.read('/api/notes')
  assert.equal(s.count('broker.persona_auth.healed'), 1)
  assert.equal((await s.read('/api/me')).status, 200)
  assert.deepEqual(await s.read('/api/files'), good('/api/files'), 'the check page reopened it')
})

test('normal: with two accounts, a visit to the check page makes the healed account usable', async t => {
  const s = await signedInRun(t, ['alice', 'bob'])
  await forgetsAndRecovers(s)
  await s.read('/api/notes')
  assert.equal(s.count('broker.persona_auth.healed'), 1)
  assert.deepEqual(await s.read('/api/me'), good('/api/me'))
  assert.deepEqual(await s.read('/api/files'), good('/api/files'))
})

test('normal: a new login after the same outage makes the account usable', async t => {
  const s = await signedInRun(t, ['alice'])
  assert.deepEqual(await s.read('/api/notes'), good('/api/notes'))
  s.app.endSessions()
  assert.deepEqual(await s.read('/api/notes'), good('/api/notes'), 'renewed and sent again')
  assert.equal(s.app.logins(), 2)
  assert.deepEqual(await s.read('/api/files'), good('/api/files'))
})
