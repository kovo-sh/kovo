/**
 * An account that signs in with a JSON request, while nobody answers at its app: the real auth manager, session pool and
 * credential transport against a loopback app. Nobody judged the account then, so its circuit stays closed, and the first
 * renewal after the app is back works. An app that does answer, with a refusal, closes the account as ever.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { NoTurn, SignInFailure } from '../src/server/boundary/auth/sign-in-failure.ts'
import { checkedSignInOf } from '../src/server/boundary/auth/sign-in-failure-outcome.ts'
import { isErr, type Err } from '../src/server/core/fx/result.ts'
import { projects } from '../src/server/storage/schema.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { personaBrokerLab } from './helpers/persona-broker-lab.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'
import { dnsError, systemDns } from './helpers/system-dns.ts'
import { withEnv } from './helpers/with-env.ts'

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
  // A check of the account says the same, and not that the app turned it away.
  const { error } = (await run.signIn()) as Err<Exclude<SignInFailure, NoTurn>>
  assert.throws(() => checkedSignInOf(error, said => said), /ECONNREFUSED/)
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

/** Each leaves open whether the app had the request. */
const CUT_OFF = {
  'hangs up': hangsUp,
  'does not answer in time': neverAnswers,
  'stops in the middle of its answer': stopsInTheBody,
}

for (const [how, answer] of Object.entries(CUT_OFF)) {
  test(`a renewal at an app that ${how} may have used up its token: the sign-in follows at once`, async t => {
    const app = await jsonApp(t)
    const run = await signedInRun(t, `http://127.0.0.1:${app.port}`)
    app.routes['/refresh'] = answer
    assert.equal(await run.renew(), 'refreshed')
    assert.deepEqual(app.asked, ['/login', '/refresh', '/login'])
    assert.equal(run.said().length, 1)
  })

  test(`a sign-in at an app that ${how} closes no account`, async t => {
    const app = await jsonApp(t)
    const run = await signedInRun(t, `http://127.0.0.1:${app.port}`)
    Object.assign(app.routes, { '/refresh': answer, '/login': answer })
    await failsAndPauses(run, 4)
    assert.equal(run.said().length, 1, run.said().join('\n'))
    Object.assign(app.routes, { '/refresh': app.signsIn, '/login': app.signsIn })
    assert.equal(await run.renew(), 'refreshed')
  })
}

test('the server that renews sessions is down and the one that signs in is not: the sign-in renews', async t => {
  const [app, tokens] = [await jsonApp(t), await jsonApp(t)]
  const [origin, other] = [`http://127.0.0.1:${app.port}`, `http://127.0.0.1:${tokens.port}`]
  const run = await signedInRun(t, origin, {
    allowlist: [origin, other],
    refreshUrl: `${other}/refresh`,
  })
  await tokens.goAway()
  assert.equal(await run.renew(), 'refreshed')
  assert.deepEqual([app.asked, tokens.asked], [['/login', '/login'], []])
})

const garbled: Answer = (_req, res) =>
  void res.writeHead(200, { 'content-encoding': 'gzip' }).end('this is no gzip')

for (const [what, answer, says] of [
  ['an answer that Kovo cannot read', garbled, /./],
  ['an answer with status 999', json(999, {}), /The answer has status 999/],
] as const)
  test(`${what} is an answer: it counts against the account as ever`, async t => {
    const app = await jsonApp(t)
    const run = await signedInRun(t, `http://127.0.0.1:${app.port}`)
    Object.assign(app.routes, { '/refresh': answer, '/login': answer })
    for (let i = 0; i < 3; i += 1) {
      assert.equal(await run.renew(), 'failed')
      run.later(10_000)
    }
    assert.equal(await run.renew(), 'circuit-open')
    assert.match(run.said()[0] ?? '', says)
  })

test('a replay that gets no answer ends the sign-in, whichever it is: it is no refusal and no control', async t => {
  const app = await jsonApp(t)
  const token = 'Zk4vQ9sLw2Xn7Rb1Tq8Yd5Hc3Jf6Mg0P'
  // The app needs the token; the cookie is no session, and no answer may make it one.
  app.routes['/login'] = (_req, res) =>
    void res
      .writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'locale=en; Path=/' })
      .end(JSON.stringify({ session: token }))
  let [replays, lost] = [0, Infinity]
  app.routes['/me'] = (req, res) => {
    replays += 1
    if (replays === lost) return hangsUp(req, res)
    return json(req.headers.authorization === `Bearer ${token}` ? 200 : 401, {})(req, res)
  }
  const run = await signedInRun(t, `http://127.0.0.1:${app.port}`, {
    ...{ tokenJsonPath: undefined, refreshUrl: undefined, verifyPath: '/me' },
  })
  const all = replays
  assert.ok(all >= 4, 'a baseline, the token, and a made-up one before and after it')
  for (lost = 1; lost <= all; lost += 1) {
    replays = 0
    const ended = await run.signIn()
    assert.ok(isErr(ended), `replay ${lost} of ${all}`)
    assert.equal(ended.error.kind, 'unreachable')
    assert.equal(replays, lost, 'nothing is asked after it')
  }
})
