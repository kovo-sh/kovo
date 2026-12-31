/**
 * Rung 1 (<5s, `$0`, loopback only): the one verdict of a session check, for each order in which a limit, a session that is
 * over, a comparison that already differed and a failure can meet. Real `Store` and `RequestBroker`, a scripted app.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

const TOKEN = 'tok_9fK2mQ7xLp4RzW8s'
type Asker = 'account' | 'nobody' | 'made-up'
interface Answer {
  readonly status: number
  readonly headers?: Record<string, string>
  readonly body?: object
}
/** The answer to the `n`th request of `who` (from 1); `drop` ends the connection without one. */
type App = (who: Asker, n: number, path: string) => Answer | 'drop'

const me: Answer = { status: 200, body: { id: 7 } }
const unauthorized: Answer = { status: 401, body: { error: 'unauthorized' } }
const limited: Answer = { status: 429, headers: { 'retry-after': '30' } }
const over: Answer = {
  status: 403,
  headers: { 'www-authenticate': 'Bearer error="invalid_token"' },
  body: { message: 'Your session is over' },
}

/** One check of `GET /api/me` with a stored token, on a new store and broker. */
async function check(t: TestContext, app: App, killSwitch = new GlobalKillSwitch()) {
  const asked: Asker[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const { authorization } = req.headers
    const own = authorization === `Bearer ${TOKEN}`
    const who = own ? 'account' : authorization === undefined ? 'nobody' : 'made-up'
    asked.push(who)
    const answer = app(who, asked.filter(a => a === who).length, req.url!)
    if (answer === 'drop') return void req.socket.destroy()
    res.writeHead(answer.status, { 'content-type': 'application/json', ...answer.headers })
    res.end(JSON.stringify(answer.body ?? {}))
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-session-verdict-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'One verdict', seeds: [origin], environment: 'local-lab' },
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member', secret: TOKEN },
    ...{ authKind: 'bearer', originAllowlist: [origin], canaryMarkers: [], tenantRef: 'ada' },
  })
  const broker = new RequestBroker({ rejectUnauthorized: false, killSwitch })
  const [settled] = await Promise.allSettled([
    testPersonaAuth(storage, broker, { projectId, personaId, path: '/api/me' }),
  ])
  const recorded = () => listProjectPersonas(storage, projectId)[0]?.signInCheck ?? null
  return { asked, settled, recorded }
}

/** What a check that came to an end says, in the fields the verdict decides. */
async function verdictOf(t: TestContext, app: App) {
  const { asked, settled, recorded } = await check(t, app)
  if (settled.status === 'rejected') throw settled.reason
  const { ok, outcome, retryAfterSec, signedOut, madeUp, refusal, path, authHint } = settled.value
  assert.equal(recorded()?.outcome, outcome)
  return { asked, authHint, path, said: [ok, outcome, retryAfterSec, signedOut, madeUp, refusal] }
}

test('a throttled answer to a session that is over as well is a wait, and names both', async t => {
  const both = { ...over, headers: { ...over.headers, 'retry-after': '30' } }
  const wait = await verdictOf(t, () => both)
  assert.deepEqual(wait.said, [false, 'rate_limited', 30, null, null, null], wait.authHint)
  assert.match(wait.authHint, /is rate limiting Kovo: .* · Session expired \(HTTP 403\)$/)
  assert.deepEqual(wait.asked, ['account'])

  const ended = await verdictOf(t, () => over)
  const words = 'Your session is over'
  assert.deepEqual(ended.said, [false, 'expired', null, null, null, words], ended.authHint)
})

test('a limit met behind the redirect of the page is the verdict, at the address it led to', async t => {
  const { said, path, asked, authHint } = await verdictOf(t, (_who, _n, at) =>
    at === '/home' ? limited : { status: 302, headers: { location: '/home' } },
  )
  assert.deepEqual(said, [false, 'rate_limited', 30, null, null, null], authHint)
  assert.deepEqual([path, asked], ['/home', ['account', 'account']])
})

test('a limit on the second signed-out answer leaves the first difference unproven', async t => {
  const { said, asked, authHint } = await verdictOf(t, (who, n) =>
    who === 'account' ? me : n === 1 ? unauthorized : limited,
  )
  assert.deepEqual(said, [false, 'rate_limited', 30, null, null, null], authHint)
  assert.deepEqual(asked, ['account', 'nobody', 'nobody'])
})

for (const { at, app, asked } of [
  {
    at: 'the made-up credential',
    app: who => (who === 'account' ? me : who === 'nobody' ? unauthorized : limited),
    asked: ['account', 'nobody', 'nobody', 'made-up'],
  },
  {
    at: 'the account after the made-up credential was refused',
    app: (who, n) => (who !== 'account' ? unauthorized : n === 1 ? me : limited),
    asked: ['account', 'nobody', 'nobody', 'made-up', 'account'],
  },
] satisfies { at: string; app: App; asked: Asker[] }[])
  test(`signed out differs, then a limit on ${at}: a wait that keeps the first comparison`, async t => {
    const wait = await verdictOf(t, app)
    assert.deepEqual(wait.said, [false, 'rate_limited', 30, 'differs', null, null], wait.authHint)
    assert.deepEqual(wait.asked, asked)
  })

for (const [dropped, signedOut, named] of [
  ['nobody', null, 'anonymous'],
  ['made-up', 'differs', 'made-up credential'],
] as const)
  test(`no answer to ${dropped} is no answer that differs: the check is undecided`, async t => {
    const { said, authHint } = await verdictOf(t, who =>
      who === dropped ? 'drop' : who === 'account' ? me : unauthorized,
    )
    assert.deepEqual(said, [false, 'inconclusive', null, signedOut, null, null], authHint)
    assert.ok(authHint.includes(`Inconclusive: ${named} comparison request failed (`), authHint)
  })

test('the kill switch during the second comparison ends the check without a verdict', async t => {
  const killSwitch = new GlobalKillSwitch()
  const { settled, recorded } = await check(
    t,
    who => {
      if (who === 'made-up') killSwitch.trip({ reason: 'stop now' })
      return who === 'account' ? me : unauthorized
    },
    killSwitch,
  )
  assert.ok(settled.status === 'rejected' && settled.reason instanceof KillSwitchTrippedError)
  assert.equal(recorded(), null)
})

test('both comparisons differ: signed in', async t => {
  const { said, authHint } = await verdictOf(t, who => (who === 'account' ? me : unauthorized))
  assert.deepEqual(said, [true, 'ok', null, 'differs', 'differs', null], authHint)
})
