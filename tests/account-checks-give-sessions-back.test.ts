/**
 * Any number of test accounts can be checked, one after the other: a sign-in check runs under a name of its own and gives its
 * sessions back when it ends, also when it fails, runs out of time or runs beside another one. Kovo's limit on the sessions it
 * holds at once stays, and meeting it reads as what it is, never as a wrong password.
 *
 * What a scan does with more accounts than half that limit is written down here too.
 * Loopback app and in-process transports; a fake clock moves only while the event loop turns.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { hostRuntimeOver } from '../src/server/core/fx/host-runtime.ts'
import { MAX_JARS_PER_ASSIGNMENT } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { brokerRunStateCounts } from './helpers/broker-run-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { labPersona, LAB_ORIGIN } from './helpers/persona-broker-lab.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const load = (file: string) =>
  import(pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', file)).href)

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-account-checks-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const CLOCK = hostRuntimeOver({
  monotonicNow: () => Date.now(),
  wallNow: () => Date.now(),
  schedule: (ms, fire) => {
    const timer = setTimeout(fire, ms)
    return { dispose: () => clearTimeout(timer) }
  },
})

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

type Fate = 'works' | 'refused' | 'hangs_up' | 'never_answers'

/**
 * An app that starts a visit for whoever carries none and answers with an anti-forgery token, so each check holds a session
 * for the account and one for the made-up one. `fates`: what becomes of each account's requests.
 */
async function site(t: TestContext, fates: readonly Fate[]) {
  /** The visits of each account, one for each request: the one it carried, or the new one it was given. */
  const visits = new Map<string, string[]>()
  let started = 0
  let beforeAnswer: (account: string, n: number) => Promise<void> = async () => {}
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const _chunk of req);
    const cookie = req.headers.cookie ?? ''
    const account = /sid=session-of-(\d+)-Kp3xV9rTq2LmZ8wB/.exec(cookie)?.[1]
    const fate = account === undefined ? 'works' : fates[Number(account)]
    if (fate === 'never_answers') return
    if (fate === 'hangs_up') return void req.socket.destroy()
    const carried = /visit=(v\d+)/.exec(cookie)?.[1]
    const visit = carried ?? `v${(started += 1)}00000`
    if (account !== undefined) {
      const seen = visits.get(account) ?? []
      visits.set(account, [...seen, visit])
      await beforeAnswer(account, seen.length + 1)
    }
    const signedIn = account !== undefined && fate === 'works'
    res.writeHead(signedIn ? 200 : 401, {
      'content-type': 'text/html',
      'set-cookie': `visit=${visit}; Path=/; HttpOnly`,
    })
    const token = `<meta name="csrf-token" content="token-for-${visit}-0123456789">`
    res.end(
      `<html><head>${token}</head><body>${signedIn ? `user ${account}` : 'Sign in'}</body></html>`,
    )
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{
      requestId: randomUUID(),
      name: 'Many accounts',
      seeds: [origin],
      environment: 'local-lab',
    },
  })
  const ids = fates.map(
    (_, i) =>
      createProjectPersona(storage, {
        ...{ requestId: randomUUID(), projectId, handle: `account-${i}`, roleLabel: 'Member' },
        ...{ authKind: 'cookie', secret: `sid=session-of-${i}-Kp3xV9rTq2LmZ8wB` },
        ...{ originAllowlist: [origin], canaryMarkers: [], tenantRef: 'a' },
      }).id,
  )
  const broker = new RequestBroker({ rejectUnauthorized: false, runtime: CLOCK })
  t.after(() => broker.closeTransport())
  return {
    ...{ broker, visits },
    check: (i: number, over: RequestBroker = broker) =>
      testPersonaAuth(storage, over, { projectId, personaId: ids[i]!, path: '/me' }),
    held: () => brokerRunStateCounts(broker, 'default').sessionJars,
    lastCheck: (i: number) =>
      listProjectPersonas(storage, projectId).find(p => p.id === ids[i])?.signInCheck ?? null,
    onAnswer: (hook: typeof beforeAnswer) => void (beforeAnswer = hook),
  }
}

test('20 accounts one after the other, some of them failing: each gets its own verdict, and nothing is held after', async t => {
  const failing: Record<number, Fate> = { 3: 'refused', 7: 'hangs_up', 11: 'never_answers' }
  const fates = Array.from({ length: 20 }, (_, i): Fate => failing[i] ?? 'works')
  const app = await site(t, fates)
  startFakeClock(t)
  for (const [i, fate] of fates.entries()) {
    const ended = await app.check(i).then(
      ({ outcome, authHint }) => (outcome === 'ok' ? 'ok' : `${outcome}: ${authHint}`),
      (err: Error) => err.message,
    )
    if (fate === 'works') assert.equal(ended, 'ok', `account ${i}`)
    else assert.notEqual(ended, 'ok', `account ${i}`)
    if (fate === 'never_answers') assert.match(ended, /did not answer .* within 20 seconds/)
    assert.equal(app.held(), 0, `after account ${i} (${fate})`)
  }
})

test('two checks at the same time: the one that ends first takes nothing from the other', async t => {
  for (const [name, first, second] of [
    ['two accounts', 0, 1],
    ['the same account twice', 0, 0],
  ] as const) {
    await t.test(name, async t => {
      const app = await site(t, ['works', 'works'])
      // The second check gets its second answer only when the first check is over.
      const over = Promise.withResolvers<void>()
      const waits = Promise.withResolvers<void>()
      app.onAnswer(async (account, n) => {
        if (Number(account) !== second || n !== 2) return
        waits.resolve()
        await over.promise
      })
      const late = app.check(second)
      await waits.promise
      assert.ok(app.held() >= 1, 'the waiting check holds its session')
      const done = await app.check(first)
      assert.equal(done.outcome, 'ok', done.authHint)
      assert.ok(app.held() >= 1, 'the other check still holds its session')
      over.resolve()
      const { outcome, authHint } = await late
      assert.equal(outcome, 'ok', authHint)
      assert.equal(app.held(), 0)
      // Each check stays in the one visit its first answer started, to its end.
      const visits = new Set([...app.visits.values()].flat())
      assert.equal(visits.size, 2, JSON.stringify([...app.visits]))
    })
  }
})

// --- The limit itself ---

const LIMITED_RUN = 'run-many-accounts'

/** A scan's broker, and an app that gives everyone who asks for `/visit` a cookie. */
function scan(t: TestContext, accounts: number) {
  const handles = Array.from({ length: accounts }, (_, i) => `account-${i}`)
  const personas = handles.map(
    h => [h, labPersona(h, 'bearer', `tok_${h}_Kp3xV9rTq2LmZ8wB`)] as const,
  )
  const grant: Grant = {
    ...{ origin: LAB_ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 10_000 },
    ...{ canRead: o => o === LAB_ORIGIN, audit: () => {}, personas: new Map(personas) },
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  let visits = 0
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({
      status: 200,
      headers: {
        'content-type': 'application/json',
        'set-cookie': [`visit=v${(visits += 1)}00000`],
      },
      body: '{}',
    }),
  })
  t.after(() => broker.closeTransport())
  const read = (persona: string, session?: string) => {
    const req: BrokerHttpRequest = {
      ...{ origin: LAB_ORIGIN, method: 'GET', pathAndQuery: '/visit', persona, runId: LIMITED_RUN },
      ...{ assignmentId: 'worker-1', hopCustody: 'shared_explore' },
      egress: { plane: 'script_http', roundId: null },
      ...(session === undefined ? {} : { session }),
    }
    return broker.executeHttp(req, grant, AbortSignal.timeout(5_000))
  }
  const refusals = async (reads: readonly Promise<unknown>[]) =>
    (await Promise.allSettled(reads)).flatMap(r => (r.status === 'rejected' ? [r.reason] : []))
  return { broker, handles, read, refusals }
}

/** What Kovo says at its limit: plain words and what helps, nothing of passwords. */
function assertPlainLimit(refusal: unknown, helps: RegExp) {
  assert.ok(refusal instanceof BrokerDenied, String(refusal))
  assert.equal(refusal.reasonCode, 'jar_budget_exhausted')
  assert.match(
    refusal.message,
    /already holds 12 sessions for this work, the most it keeps at once/,
  )
  assert.match(refusal.message, helps)
  assert.doesNotMatch(refusal.message, /password|sign-in address|secret|\bjar|custody|fail/i)
}

test('a scan with eight accounts: its shared reads and one script at a time stay below the limit', async t => {
  const { broker, handles, read, refusals } = scan(t, 8)
  assert.deepEqual(await refusals(handles.map(h => read(h))), [])
  for (const round of ['round-1', 'round-2', 'round-3']) {
    assert.deepEqual(await refusals(handles.map(h => read(h, round))), [], round)
    assert.equal(broker.releaseRoundSessionJar(LIMITED_RUN, round), 8)
  }
})

test('a scan meets the limit when one worker runs two scripts at once as eight accounts, and with a 13th account', async t => {
  const two = scan(t, 8)
  const both = ['round-1', 'round-2'].flatMap(round => two.handles.map(h => two.read(h, round)))
  const refused = await two.refusals(both)
  assert.equal(refused.length, 2 * 8 - MAX_JARS_PER_ASSIGNMENT)
  for (const refusal of refused) assertPlainLimit(refusal, /Let what is still running finish/)

  const many = scan(t, MAX_JARS_PER_ASSIGNMENT + 1)
  const last = await many.refusals(many.handles.map(h => many.read(h)))
  assert.equal(last.length, 1)
  assertPlainLimit(last[0], /use fewer accounts in one scan/)
})

test('a check that meets the limit says so, and says nothing of the account', async t => {
  const app = await site(t, ['works'])
  const { handles, read, refusals } = scan(t, MAX_JARS_PER_ASSIGNMENT + 1)
  const [limit] = await refusals(handles.map(h => read(h, 'round-1')))
  assert.equal((await app.check(0)).outcome, 'ok')
  const good = app.lastCheck(0)
  /** The app's own broker, but the limit is met at the first request of `who`. */
  const limitedFor = (who: RegExp) => {
    const { broker } = app
    return new Proxy(broker, {
      get(target, key) {
        if (key === 'executeHttp')
          return (...args: Parameters<RequestBroker['executeHttp']>) =>
            who.test(args[0].persona ?? '') ? Promise.reject(limit) : target.executeHttp(...args)
        const value: unknown = Reflect.get(target, key, target)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })
  }
  for (const who of [/^account-0$/, /:made-up$/])
    await assert.rejects(
      app.check(0, limitedFor(who)),
      /^Error: SESSION_LIMIT: Kovo already holds 12/,
    )
  assert.deepEqual(app.lastCheck(0), good, 'the last good check still counts')
  assert.equal(app.held(), 0)
})

test('kovo persona test at the limit: what happened and what helps, no advice about the password', async t => {
  const wire = await load('wire.mjs')
  const { createContext } = await load('util.mjs')
  const { cmdPersonaTest } = await load('persona.mjs')
  const project = randomUUID()
  const origin = 'http://app:3000'
  const ada = {
    ...{ id: 'pe_ada', handle: 'ada', roleLabel: 'Member', tenantRef: 'a', authKind: 'login' },
    ...{ adapter: 'browser_session', accountKey: 'ada@app-a.test', originAllowlist: [origin] },
  }
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const server = createServer((req, res) => {
    req.resume().on('end', () => {
      const name = names.get(new URL(req.url!, 'http://x').pathname.split('/').at(-1)!)
      const answer =
        name === 'testPersonaAuthAction'
          ? {
              error: { message: 'SESSION_LIMIT: Kovo already holds 12 sessions. Try again later.' },
            }
          : { result: { personas: [ada] } }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload(answer).t))
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => void (server.closeAllConnections(), server.close()))
  const home = tempDir(t)
  let stdout = ''
  const ctx = createContext({
    ...{ env: {}, homedir: home, cwd: home, stderr: () => {} },
    stdout: (text: string) => (stdout += text),
  })
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const flags = { dir: home, url, token: 'a'.repeat(64), project, json: true }
  assert.equal(await cmdPersonaTest(ctx, flags, ['ada']), 1, stdout)
  const env = JSON.parse(stdout)
  assert.match(
    env.data.message,
    /ada was not checked: Kovo already holds 12 sessions\. Try again later\./,
  )
  assert.doesNotMatch(stdout, /SESSION_LIMIT|password|secret|credential|login-url|persona remove/)
  assert.match(env.remediation[0].command, /^kovo persona test ada /)
})
