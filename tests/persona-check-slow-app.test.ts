/**
 * An app that is slow is not a broken one: each answer of a sign-in check has 20 seconds, and the check as a whole has no limit.
 * The first answer that does not come in time ends it, and the message names that request; nothing of that check is remembered. `kovo persona test` says meanwhile how
 * far the check is, and `--json` stays one envelope.
 * Loopback apps on a fake clock that moves only while the event loop turns: nothing waits for real.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { personaCheckProgress } from '../src/server/boundary/auth/persona-check-ask.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { hostRuntimeOver } from '../src/server/core/fx/host-runtime.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const load = (file: string) =>
  import(pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', file)).href)
const { runCli } = await load('cli.mjs')
const wire = await load('wire.mjs')

const SECOND = 1_000
const TOKEN = 'tok_9fK2mQ7xLp4RzW8s'

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-slow-app-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The broker's clock, by the timers and the `Date` of the moment: the real ones until {@link startFakeClock}. */
const CLOCK = hostRuntimeOver({
  monotonicNow: () => Date.now(),
  wallNow: () => Date.now(),
  schedule: (ms, fire) => {
    const timer = setTimeout(fire, ms)
    return { dispose: () => clearTimeout(timer) }
  },
})

/** Time stands still from now on, but for a little at each turn of the event loop, so whatever is on its way arrives first. */
function startFakeClock(t: TestContext) {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() })
  let on = true
  const turn = () => {
    if (!on) return
    t.mock.timers.tick(20)
    setImmediate(turn)
  }
  turn()
  t.after(() => void (on = false))
}

/**
 * An app that knows one account and shows everybody else, with whatever credential, the same welcome page, so a check needs all 15
 * answers. `needs(n)`: the milliseconds until its n-th answer, or null when that never comes.
 */
async function slowApp(t: TestContext, needs: (n: number) => number | null) {
  const asked: number[] = []
  let signIns = 0
  let sessionLives = true
  const isAccount = ({ headers: { authorization, cookie } }: IncomingMessage) =>
    authorization === `Bearer ${TOKEN}` || (sessionLives && cookie === 'sid=Kp3xV9rTq2LmZ8wB')
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const _chunk of req);
    asked.push(Date.now())
    const ms = needs(asked.length)
    if (ms === null) return
    const page = isAccount(req) ? { id: 'ada' } : { page: 'Welcome' }
    const answer = () =>
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(page))
    setTimeout(answer, ms)
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Slow app', seeds: [origin], environment: 'local-lab' },
  })
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, {
      signedIn: async () => {
        signIns += 1
        sessionLives = true
      },
      cookies: [{ name: 'sid', value: 'Kp3xV9rTq2LmZ8wB' }],
    }),
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  const broker = new RequestBroker({ rejectUnauthorized: false, runtime: CLOCK })
  const add = (authKind: 'bearer' | 'login') =>
    createProjectPersona(storage, {
      ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member', authKind },
      ...{ secret: TOKEN, originAllowlist: [origin], canaryMarkers: [], tenantRef: 'a' },
      ...(authKind === 'login'
        ? { loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' } }
        : {}),
    }).id
  const check = (personaId: string) =>
    testPersonaAuth(storage, broker, { projectId, personaId, path: '/api/me' }, manager)
  /** The app restarts: it knows no session from before. */
  const restart = () => void (sessionLives = false)
  return { origin, asked, add, check, restart, signIns: () => signIns }
}

test('an app that needs 5 seconds for each of 15 answers: the account counts', async t => {
  const app = await slowApp(t, () => 5 * SECOND)
  startFakeClock(t)
  const began = Date.now()
  const id = app.add('bearer')
  const { outcome, unanswered, authHint } = await app.check(id)
  assert.deepEqual([outcome, unanswered, app.asked.length], ['ok', null, 15], authHint)
  assert.ok(Date.now() - began >= 75 * SECOND)
  assert.deepEqual(personaCheckProgress(id), { kind: 'none' }, 'nothing is left of the check')
})

test('an app that answers four times and then not at all: the check ends after 20 seconds', async t => {
  const app = await slowApp(t, n => (n <= 4 ? 10 : null))
  startFakeClock(t)
  const id = app.add('bearer')
  const checking = app.check(id)
  while (app.asked.length < 5) await new Promise(resolve => setImmediate(resolve))
  const asked = `GET ${app.origin}/api/me with a made-up credential`
  assert.deepEqual(personaCheckProgress(id), { kind: 'asking', asked, answers: 4, most: 15 })
  const { outcome, unanswered, authHint } = await checking
  const waited = Date.now() - app.asked.at(-1)!
  assert.ok(waited >= 19 * SECOND && waited <= 21 * SECOND, `${waited} ms`)
  assert.deepEqual([outcome, unanswered, app.asked.length], ['inconclusive', asked, 5])
  assert.ok(authHint.includes(`The app did not answer ${asked} within 20 seconds`), authHint)

  const { code, env } = await kovo(t, { outcome, unanswered, origin: app.origin })
  assert.notEqual(code, 0)
  assert.equal(env.status, 'inconclusive')
  assert.ok(env.data.message.includes(`It got no answer to ${asked}.`), env.data.message)
  assert.doesNotMatch(env.data.message, /the same signed out/)
})

test('an app that never answers: the message names the first request', async t => {
  const app = await slowApp(t, () => null)
  startFakeClock(t)
  const message = `The app did not answer GET ${app.origin}/api/me as the account within 20 seconds.`
  await assert.rejects(app.check(app.add('bearer')), { message })
  assert.equal(app.asked.length, 1)
})

test('an app that stops answering a session Kovo holds is not signed in to once more', async t => {
  let stopped = false
  const app = await slowApp(t, () => (stopped ? null : 10))
  const id = app.add('login')
  assert.equal((await app.check(id)).outcome, 'ok')
  const before = app.signIns()
  stopped = true
  startFakeClock(t)
  await assert.rejects(app.check(id), /did not answer GET \S+\/api\/me as the account within 20 s/)
  assert.equal(app.signIns(), before)
})

test('a check that ran out of time remembers nothing: the next one signs in again when the session is gone', async t => {
  let stuckFrom = Infinity
  const app = await slowApp(t, n => (n >= stuckFrom ? null : 10))
  const id = app.add('login')
  assert.equal((await app.check(id)).outcome, 'ok')
  startFakeClock(t)
  // The account gets its answer, and the comparison does not.
  stuckFrom = app.asked.length + 2
  const slow = await app.check(id)
  assert.deepEqual([slow.outcome, slow.session], ['inconclusive', 'reused'], slow.authHint)
  assert.notEqual(slow.unanswered, null)

  stuckFrom = Infinity
  app.restart()
  const before = app.signIns()
  const next = await app.check(id)
  assert.doesNotMatch(next.authHint, /nothing changed since the last sign-in/)
  assert.deepEqual([next.outcome, next.session], ['ok', 'signed_in'], next.authHint)
  assert.ok(app.signIns() > before)
})

/** `kovo persona test ada --json` against a server that ends the check once Kovo has asked `steps` times how far it is. */
async function kovo(t: TestContext, answer: object, steps: readonly object[] = []) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const row = {
    ...{ id: 'id-ada', handle: 'ada', roleLabel: 'Member', tenantRef: 'a', authKind: 'bearer' },
    ...{ originAllowlist: ['http://app-a-web:3000'], signInCheck: null },
  }
  const check = Promise.withResolvers<void>()
  if (steps.length === 0) check.resolve()
  const limits: number[] = []
  let polls = 0
  const request = async (url: string, { timeoutMs }: { timeoutMs: number }) => {
    const name = names.get(new URL(url).pathname.split('/').at(-1)!)
    let result: unknown = { personas: [row] }
    if (name === 'testPersonaAuthAction') {
      limits.push(timeoutMs)
      await check.promise
      const base = { origin: 'http://app-a-web:3000', path: '/api/me', method: 'GET', status: 200 }
      result = { ...base, signIn: null, ...answer }
    } else if (name === 'personaCheckProgressAction') {
      result = steps[Math.min(polls++, steps.length - 1)]
      if (polls > steps.length) check.resolve()
    }
    return { status: 200, headers: {}, text: JSON.stringify(wire.encodePayload({ result }).t) }
  }
  const home = tempDir(t)
  let [stdout, stderr, now] = ['', '', 0]
  const connection = ['--url', 'http://127.0.0.1:8000', '--token', 'a'.repeat(64), '--dir', home]
  const project = ['--project', '11111111-1111-4111-8111-111111111111']
  const code = await runCli(['persona', 'test', 'ada', ...project, ...connection, '--json'], {
    ...{ env: {}, homedir: home, cwd: home, request, pollMs: 1, now: () => (now += 10 * SECOND) },
    stdout: (chunk: string) => (stdout += chunk),
    stderr: (chunk: string) => (stderr += chunk),
  })
  return { code, env: JSON.parse(stdout), stderr, limits }
}

test('kovo persona test says how far the check is, without a limit of its own, and --json stays one envelope', async t => {
  const asking = (answers: number) => ({
    ...{ kind: 'asking', asked: 'GET http://app-a-web:3000/api/me signed out', answers, most: 15 },
  })
  const steps = [{ kind: 'signing_in' }, asking(1), asking(1), asking(2), { kind: 'none' }]
  const { code, env, stderr, limits } = await kovo(t, { outcome: 'ok' }, steps)
  assert.deepEqual([code, env.status, limits], [0, 'ok', [0]])
  const waiting = 'Waiting for GET http://app-a-web:3000/api/me signed out.'
  assert.deepEqual(stderr.trimEnd().split('\n'), [
    'Kovo is signing ada in.',
    `Checking ada: the app has given 1 answer(s), and a check needs at most 15. ${waiting}`,
    `Checking ada: the app has given 2 answer(s), and a check needs at most 15. ${waiting}`,
    'Still checking ada.',
  ])
})
