/**
 * An account that signs in with a JSON request, while nobody answers at its app: the real auth manager, session pool and
 * credential transport against a loopback app. Nobody judged the account then, so its circuit stays closed, and the first
 * renewal after the app is back works. An app that does answer, with a refusal, closes the account as ever.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { personaBrokerLab } from './helpers/persona-broker-lab.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'
import { dnsError, systemDns } from './helpers/system-dns.ts'
import { withEnv } from './helpers/with-env.ts'
import { eq } from 'drizzle-orm'
import { projects } from '../src/server/storage/schema.ts'

/** The pool's first pause after a renewal that failed. */
const PAUSE_MS = 2_000
const TIME_LIMIT_MS = 400

type Answer = (req: IncomingMessage, res: ServerResponse) => void

const json =
  (status: number, body: object): Answer =>
  (_req, res) =>
    void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
const hangsUp: Answer = req => void req.socket.destroy()
const neverAnswers: Answer = () => undefined
const stopsInTheBody: Answer = (_req, res) => {
  res.writeHead(200, { 'content-type': 'application/json', 'content-length': '500' })
  res.write('{"access_token":', () => res.destroy())
}

/** An app on a port of its own, which can go away and come back. */
async function jsonApp(t: TestContext) {
  const port = await claimPort(t)
  const asked: string[] = []
  const signsIn: Answer = (req, res) =>
    json(200, { access_token: `access-${asked.length}`, refresh_token: `once-${asked.length}` })(
      req,
      res,
    )
  const routes: Record<string, Answer> = { '/login': signsIn, '/refresh': signsIn }
  const serve = () =>
    listenDisposable(
      t,
      (req, res) => {
        req.resume()
        asked.push(req.url ?? '')
        ;(routes[req.url ?? ''] ?? json(404, {}))(req, res)
      },
      { port },
    )
  let server = await serve()
  return {
    ...{ port, asked, routes, signsIn },
    goAway: () => server.close(),
    comeBack: async () => void (server = await serve()),
  }
}

/** A run whose account `ada` signed in at `origin` with a JSON request; the pool's clock moves by `later`. */
async function signedInRun(
  t: TestContext,
  origin: string,
  { allowlist = [origin], ...login }: Partial<PersonaLoginConfig> & { allowlist?: string[] } = {},
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let offsetMs = 0
  const manager = new PersonaAuthManager({
    timeoutMs: TIME_LIMIT_MS,
    sessionPoolOptions: { now: () => Date.now() + offsetMs },
  })
  t.after(() => manager.stopAll())
  const lab = personaBrokerLab(t, { personas: [], route: () => ({ status: 200 }) })
  const { storage, runId, projectId } = lab
  storage.db
    .update(projects)
    .set({ seeds: allowlist, defaultScope: allowlist })
    .where(eq(projects.id, projectId))
    .run()
  const { id } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ authKind: 'login', originAllowlist: allowlist, secret: 'first-pass-51c9' },
    canaryMarkers: [],
    loginConfig: {
      ...{ adapter: 'json', email: 'ada@app-a.test', loginUrl: `${origin}/login` },
      ...{ refreshUrl: `${origin}/refresh`, refreshIntervalSec: 3_600 },
      ...{ tokenJsonPath: 'access_token', ...login },
    },
  })
  await manager.startRunRefreshers(storage, runId, projectId, [id])
  return {
    renew: () =>
      manager.sessions.refresh('ada', expiredAt(manager.sessions.generation('ada', runId)), runId),
    later: (ms: number) => void (offsetMs += ms),
    said: () =>
      storage
        .eventsAfter(runId, 0, 10_000)
        .filter(({ kind }) => kind === 'persona.refresh_failed')
        .map(({ message }) => message),
    signIn: () => manager.authenticatePersona(storage, projectId, id),
  }
}

type Run = Awaited<ReturnType<typeof signedInRun>>

/** One renewal that fails, and two that wait: each failure is followed by one pause, always as long. */
async function failsAndPauses({ renew, later }: Run, times: number): Promise<void> {
  for (let i = 0; i < times; i += 1) {
    assert.deepEqual([await renew(), await renew(), await renew()], ['failed', 'paced', 'paced'])
    later(PAUSE_MS)
  }
}

test('an app that refuses connections closes no account, and the first renewal after it is back works', async t => {
  const app = await jsonApp(t)
  const run = await signedInRun(t, `http://127.0.0.1:${app.port}`)
  await app.goAway()
  await failsAndPauses(run, 3)
  assert.equal(run.said().length, 1, run.said().join('\n'))
  assert.match(run.said()[0] ?? '', /ECONNREFUSED/)
  await app.comeBack()
  assert.equal(await run.renew(), 'refreshed')
})

test('a name lookup that fails closes no account either', async t => {
  const app = await jsonApp(t)
  systemDns(t, '127.0.0.1')
  const run = await signedInRun(t, `http://app-a-web:${app.port}`)
  for (const code of ['ESERVFAIL', 'EAI_AGAIN']) {
    systemDns(t, dnsError(code))
    await failsAndPauses(run, 3)
  }
  systemDns(t, '127.0.0.1')
  assert.equal(await run.renew(), 'refreshed')
})

test('control: an app that refuses the sign-in three times closes the account', async t => {
  const app = await jsonApp(t)
  const run = await signedInRun(t, `http://127.0.0.1:${app.port}`)
  Object.assign(app.routes, { '/refresh': json(401, {}), '/login': json(401, {}) })
  for (let i = 0; i < 3; i += 1) {
    assert.equal(await run.renew(), 'failed')
    run.later(10_000)
  }
  assert.equal(await run.renew(), 'circuit-open')
  Object.assign(app.routes, { '/refresh': app.signsIn, '/login': app.signsIn })
  assert.equal(await run.renew(), 'circuit-open')
  run.later(60_000)
  assert.equal(await run.renew(), 'refreshed')
})
