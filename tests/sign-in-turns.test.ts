/**
 * Form sign-ins at one sign-in provider take turns: one at a time in the whole server, first come, first served, and a wait
 * that the provider asks for holds for everybody at it. The sign-ins that rounds make for themselves take turns by account.
 *   - The line alone, on a clock the test moves.
 *   - Its callers on the real manager, store and run, with scripted pages (`helpers/scripted-sign-in-browser.ts`) and a loopback
 *     app: the start of a run, a proof's own session and `kovo persona test`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import type { SignInFailure } from '../src/server/boundary/auth/sign-in-failure.ts'
import { serverSignInTurns, SignInTurns } from '../src/server/boundary/auth/sign-in-turns.ts'
import type { SignInEmailCode } from '../src/server/boundary/custody/lab-sign-in-providers.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { issuedHeaderLab } from './helpers/issued-header-lab.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { withEnv } from './helpers/with-env.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'
import { err, isErr, ok, type Result } from '../src/server/core/fx/result.ts'

const SECOND = 1_000
const A = 'https://idp-a.example.test'
const B = 'https://idp-b.example.test'
const APP = 'https://app-a.example.test'
const BLAME = new Set(['broker.persona_auth.degraded', 'broker.isolated_relogin_mint_failed'])

/** Accounts that each need ten seconds for a sign-in, and when (in seconds) each one began and ended. */
function lineOf() {
  const clock = virtualHostRuntime()
  const turns = new SignInTurns(clock)
  const killSwitch = new GlobalKillSwitch()
  const log: string[] = []
  const say = (what: string) => void log.push(`${clock.monotonicNow() / SECOND} ${what}`)
  const signIn = (
    name: string,
    providers: readonly string[],
    { ends, signal }: { ends?: () => SignInFailure; signal?: AbortSignal } = {},
  ): Promise<unknown> =>
    turns
      .take({ providers, signal, killSwitch, tenantId: null }, async () => {
        say(`${name} begins`)
        await clock.sleep(10 * SECOND, signal ?? new AbortController().signal)
        const failure = ends?.()
        return failure === undefined ? ok(name) : err(failure)
      })
      .then(outcomeOf, (error: unknown) => error)
      .finally(() => say(`${name} ends`))
  /** A round's own sign-in; `answers` are its failures in order, then it works. */
  const ownSignIn = (account: string, answers: SignInFailure[] = [], signal?: AbortSignal) =>
    turns
      .takeUntilLetIn({ account, app: APP, signal, killSwitch, tenantId: null }, async () => {
        say(`${account} tries`)
        const failure = answers.shift()
        return failure === undefined ? ok(account) : err(failure)
      })
      .then(outcomeOf, (error: unknown) => error)
  return { clock, turns, killSwitch, log, signIn, ownSignIn }
}

/** What a sign-in came to, in one step: another one would move what the log says next. */
const outcomeOf = (result: Result<unknown, SignInFailure>): unknown =>
  isErr(result) ? new SignInFailed(result.error) : result.value

const throttled = (retryAfterSec: number | null) => (): SignInFailure => ({
  ...{ kind: 'rate_limited', message: 'The provider is rate limiting Kovo.', retryAfterSec },
  observation: null,
})
const refusal: SignInFailure = { kind: 'credentials_refused', message: 'No.', observation: null }

describe('the line of one provider', () => {
  test('one after the other, in the order they came; another provider and accounts without one are not held back', async () => {
    const { clock, log, signIn } = lineOf()
    const all = ['ada', 'bea', 'cleo'].map(name => signIn(name, [A]))
    all.push(signIn('other', [B]), signIn('free', []), signIn('free too', []))
    await clock.advance(30 * SECOND)
    assert.deepEqual(await Promise.all(all), ['ada', 'bea', 'cleo', 'other', 'free', 'free too'])
    assert.deepEqual(log.toSorted(), [
      ...['0 ada begins', '0 free begins', '0 free too begins', '0 other begins'],
      ...['10 ada ends', '10 bea begins', '10 free ends', '10 free too ends', '10 other ends'],
      ...['20 bea ends', '20 cleo begins', '30 cleo ends'],
    ])
    assert.equal(clock.pendingTimers(), 0)
  })

  test('an account of two providers waits for both, and whoever came after it waits for it', async () => {
    const { clock, log, signIn } = lineOf()
    void signIn('at a', [A])
    void signIn('at both', [A, B])
    void signIn('at b', [B])
    await clock.advance(30 * SECOND)
    assert.deepEqual(
      log.filter(line => line.endsWith('begins')),
      ['0 at a begins', '10 at both begins', '20 at b begins'],
    )
  })

  test('a sign-in that fails, or whose run ends meanwhile, gives its turn back', async () => {
    const { clock, log, signIn } = lineOf()
    const run = new AbortController()
    const failed = signIn('fails', [A], { ends: () => refusal })
    const ended = signIn('stops', [A], { signal: run.signal })
    void signIn('last', [A])
    await clock.advance(15 * SECOND)
    run.abort(new Error('The run is over.'))
    await clock.advance(0)
    assert.match(String(await failed), /No\./)
    assert.match(String(await ended), /The run is over\./)
    assert.deepEqual(log.slice(-2), ['15 stops ends', '15 last begins'])
  })

  test('whoever waits can leave: the end of its run or the kill switch takes it out, and the others keep their places', async () => {
    const { clock, killSwitch, log, signIn } = lineOf()
    const run = new AbortController()
    void signIn('ada', [A])
    const left = signIn('bea', [A], { signal: run.signal })
    void signIn('cleo', [A])
    const dan = signIn('dan', [A])
    await clock.advance(5 * SECOND)
    run.abort(new Error('The run is over.'))
    assert.match(String(await left), /The run is over\./)
    await clock.advance(7 * SECOND)
    assert.deepEqual(log, ['0 ada begins', '5 bea ends', '10 ada ends', '10 cleo begins'])
    killSwitch.trip({ reason: 'stop now' })
    assert.ok((await dan) instanceof KillSwitchTrippedError)
    assert.equal(killSwitch.activeControllerCount(), 0, 'whoever left or began is let go')
    await clock.advance(20 * SECOND)
    assert.ok(!log.some(line => line.includes('dan begins') || line.includes('bea begins')))
  })

  test('a run that is over before it asks takes no place', async () => {
    const { log, signIn } = lineOf()
    void signIn('ada', [A])
    const late = await signIn('bea', [A], { signal: AbortSignal.abort(new Error('Over.')) })
    assert.match(String(late), /Over\./)
    assert.deepEqual(log, ['0 ada begins', '0 bea ends'])
  })

  test('a wait the provider named is for everybody at it, also when whoever waited it out leaves', async () => {
    const { clock, log, signIn } = lineOf()
    const run = new AbortController()
    void signIn('ada', [A], { ends: throttled(7) })
    void signIn('bea', [A], { signal: run.signal })
    void signIn('cleo', [A])
    void signIn('other', [B])
    void signIn('other too', [B])
    await clock.advance(12 * SECOND)
    run.abort(new Error('The run is over.'))
    await clock.advance(20 * SECOND)
    const begins = log.filter(line => line.endsWith('begins'))
    assert.deepEqual(begins, [
      ...['0 ada begins', '0 other begins', '10 other too begins', '17 cleo begins'],
    ])
    // The wait is over for good: the next one starts at once.
    void signIn('dan', [A])
    await clock.advance(0)
    assert.equal(log.at(-1), '32 dan begins')
  })

  test('without a named wait nothing is made up: the next one goes on', async () => {
    const { clock, log, signIn } = lineOf()
    void signIn('ada', [A], { ends: throttled(null) })
    void signIn('bea', [A])
    await clock.advance(10 * SECOND)
    assert.equal(log.at(-1), '10 bea begins')
  })

  test('a wait longer than a timer of Node can be is still waited for', async () => {
    const { clock, log, signIn } = lineOf()
    const days = 30 * 24 * 60 * 60
    void signIn('ada', [A], { ends: throttled(days) })
    void signIn('bea', [A])
    await clock.advance((10 + days) * SECOND - 1)
    assert.ok(!log.some(line => line.includes('bea')))
    await clock.advance(1)
    assert.equal(log.at(-1), `${10 + days} bea begins`)
  })

  test('time that ends during such a wait says that the provider asked for it', async () => {
    const { clock, signIn } = lineOf()
    void signIn('ada', [A], { ends: throttled(60) })
    const { signal } = clock.deadline(30 * SECOND)
    const late = signIn('bea', [A], { signal })
    await clock.advance(30 * SECOND)
    const error = await late
    assert.ok(error instanceof SignInFailed, String(error))
    assert.equal(error.kind, 'no_turn')
    assert.match(
      error.message,
      /other accounts were signing in .*idp-a.* had asked Kovo to wait\.$/,
    )
  })

  test("a round's throttled sign-in keeps its turn and goes again after the named wait, which holds for the whole app", async () => {
    const { clock, log, ownSignIn } = lineOf()
    const all = [
      ownSignIn('ada', [throttled(7)(), throttled(7)()]),
      ownSignIn('ada'),
      ownSignIn('bea', [throttled(3)()]),
    ]
    await clock.advance(20 * SECOND)
    assert.deepEqual(await Promise.all(all), ['ada', 'ada', 'bea'])
    assert.deepEqual(log, [
      ...['0 ada tries', '0 bea tries', '7 ada tries'],
      ...['14 ada tries', '14 ada tries', '14 bea tries'],
    ])
  })

  test("without a named wait a round's sign-in waits as at any throttled address, and another failure ends it", async () => {
    const { clock, log, ownSignIn } = lineOf()
    const own = ownSignIn('ada', [throttled(null)(), throttled(0)(), throttled(null)(), refusal])
    await clock.advance(20 * SECOND)
    const ended = await own
    assert.equal(ended instanceof SignInFailed && ended.failure, refusal)
    assert.deepEqual(log, ['0 ada tries', '1 ada tries', '3 ada tries', '7 ada tries'])
  })

  test('a round that ends while it waits gives its turn back', async () => {
    const { clock, log, killSwitch, ownSignIn } = lineOf()
    const round = new AbortController()
    const left = ownSignIn('ada', [throttled(60)()], round.signal)
    const next = ownSignIn('ada')
    await clock.advance(5 * SECOND)
    round.abort(new Error('The round is over.'))
    assert.match(String(await left), /The round is over\./)
    await clock.advance(55 * SECOND)
    assert.equal(await next, 'ada')
    assert.deepEqual(log, ['0 ada tries', '60 ada tries'])
    assert.deepEqual([clock.pendingTimers(), killSwitch.activeControllerCount()], [0, 0])
  })

  test('the two copies of this module in one server share the line', async () => {
    const copy: typeof import('../src/server/boundary/auth/sign-in-turns.ts') = await import(
      `../src/server/boundary/auth/sign-in-turns.ts?copy=${randomUUID()}`
    )
    assert.notEqual(copy.SignInTurns, SignInTurns)
    assert.equal(copy.serverSignInTurns(), serverSignInTurns())
  })
})

interface Answer {
  readonly status: number
  readonly headers?: Record<string, string>
}
interface Lab {
  /** Where each account signs in; none for one that is not listed. */
  readonly providers?: Readonly<Record<string, readonly string[]>>
  /** The answer to the `n`th password in all (from 1); signed in by default. */
  readonly toPassword?: (n: number) => Answer
  /** The page asks for a code after the password: what Kovo has for it, and the answer to it. */
  readonly code?: { readonly held: SignInEmailCode; readonly answer: Answer }
}

/** An app of a local lab with the accounts `handles`, the real manager over scripted pages, and one run. */
async function labOf(t: TestContext, handles: readonly string[], lab: Lab = {}) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  /** Who signed in, in order, and with which password; how many browsers are open, and were at the most. */
  const seen = { accounts: [] as string[], passwords: [] as string[], open: 0, most: 0 }
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const reply = ({ status, headers }: Answer) => void res.writeHead(status, headers).end('{}')
    if (req.url === '/auth/code') return reply(lab.code?.answer ?? { status: 200 })
    if (req.url !== '/auth/sign_in') return reply({ status: 200 })
    const typed = JSON.parse(raw) as { email: string; password: string }
    seen.accounts.push(typed.email.split('@')[0]!)
    seen.passwords.push(typed.password)
    reply(lab.toPassword?.(seen.accounts.length) ?? { status: 200 })
  })
  const clock = virtualHostRuntime()
  const turns = new SignInTurns(clock)
  class Manager extends ScriptedSignInManager {
    protected override signInTurns(): SignInTurns {
      return turns
    }
    protected override signInOf(...args: Parameters<ScriptedSignInManager['signInOf']>) {
      const idpOrigins = lab.providers?.[args[3].split('@')[0]!] ?? []
      const emailCode = lab.code?.held ?? { kind: 'none' as const }
      return { ...super.signInOf(...args), idpOrigins, emailCode }
    }
  }
  const page = () => {
    let open = true
    seen.open += 1
    seen.most = Math.max(seen.most, seen.open)
    return {
      signedIn: async () => {},
      cookies: [{ name: 'sid', value: 'Kp3xV9rTq2LmZ8wB' }],
      ...(lab.code ? { oneTimeCode: true as const } : {}),
      staysOpen: {
        openedAgain: () => ({ status: 200 }),
        closed: () => {
          if (open) seen.open -= 1
          open = false
        },
      },
    }
  }
  const killSwitch = new GlobalKillSwitch()
  const manager = new Manager(origin, page, {
    ...{ timeoutMs: 2_000, killSwitch, resolveHost: async () => ['127.0.0.1'] },
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sign-in-turns-'))
  const storage = new Store(dir)
  t.after(() => {
    manager.stopAll()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Turns', seeds: [origin], environment: 'local-lab' },
  })
  const accountOf = (handle: string, secret: string) => ({
    ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member' },
    ...{ authKind: 'login' as const, originAllowlist: [origin], secret, canaryMarkers: [] },
    loginConfig: { adapter: 'browser_session' as const, email: `${handle}@app-a.test` },
  })
  const ids = handles.map(
    handle => createProjectPersona(storage, accountOf(handle, 'first-pass-51c9')).id,
  )
  const idOf = (handle: string): string => ids[handles.indexOf(handle)] ?? assert.fail(handle)
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Turns', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: ids, budgetUsd: 5, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  /** The provider A is taken, by a sign-in that ends when `release` is called. */
  const takeA = () => {
    const { promise, resolve: release } = Promise.withResolvers<void>()
    const request = { providers: [A], signal: undefined, killSwitch, tenantId: null }
    return { taken: turns.take(request, () => promise.then(() => ok(null))), release }
  }
  return {
    ...{ clock, killSwitch, manager, seen, storage, projectId, runId, takeA },
    start: (...who: string[]) =>
      manager.startRunRefreshers(storage, runId, projectId, who.map(idOf)),
    signIn: (handle: string, signal?: AbortSignal) =>
      manager.authenticatePersona(storage, projectId, idOf(handle), signal).then(succeeded),
    /** The session a proof signs in for by itself. */
    ownSession: (handle: string) =>
      manager.mintIsolatedPersonaSession(handle, runId, {
        ...{ storage, projectId, personaId: idOf(handle), universe: { kind: 'canonical' } },
        waiting: new AbortController().signal,
      }),
    check: (handle: string) => {
      const broker = new RequestBroker({
        ...{ runtime: clock, killSwitch },
        transport: async () => assert.fail('no request is sent without a sign-in'),
      })
      return testPersonaAuth(storage, broker, { projectId, personaId: idOf(handle) }, manager)
    },
    /** The broker of the run, whose rounds sign in at the app. The app refuses the first request of each round. */
    scan: () => {
      const refusedOnce = new Set<number>()
      const personas = resolveRunPersonas(storage, projectId, ids)
      const grant: Grant = {
        ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 500, personas },
        ...{ canRead: target => target === origin, audit: () => {} },
      }
      let signedIn = 0
      const broker = new SealedRunBroker({
        ...{ runtime: clock, killSwitch, storage },
        mintIsolatedSession: async ({ personaHandle, runId: run, ...asked }) => {
          const minted = await manager.mintIsolatedPersonaSession(personaHandle, run, {
            ...{ storage, ...asked },
          })
          assert.ok(minted.kind === 'minted')
          // The scripted browser holds one cookie: each sign-in gets its own.
          return mintedLogin({ headers: { Cookie: `sid=own-session-${(signedIn += 1)}` } })
        },
        transport: async (_url, _address, _signal, options) => {
          const own = Number(/own-session-(\d+)/.exec(options?.headers?.Cookie ?? '')?.[1] ?? 0)
          const refuses = own > 0 && own <= 10 && !refusedOnce.has(own)
          refusedOnce.add(own)
          const headers = { 'content-type': 'application/json' }
          return { status: refuses || own === 0 ? 401 : 200, headers, body: '{}' }
        },
      })
      t.after(() => broker.disposeRun(runId))
      const ask = async (round: number, signal: AbortSignal) => {
        const req = {
          ...{ origin, method: 'GET' as const, pathAndQuery: '/api/me', persona: 'ada' },
          ...{ runId, session: brokerSessionHandle(`r${round}:1`), assignmentId: 'a1' },
          ...{ hopCustody: 'host_choreography' as const },
          egress: { plane: 'script_http' as const, roundId: null },
        }
        return (await broker.executeHttp(req, grant, signal)).status
      }
      /** What was recorded against an account. */
      const blamed = () =>
        storage
          .eventsAfter(runId, 0, 10_000)
          .map(({ kind }) => kind)
          .filter(kind => BLAME.has(kind))
      return { ask, blamed }
    },
    checked: (handle: string) =>
      storage.boundaryRows.findProjectPersona(projectId, idOf(handle))?.signInCheck ?? null,
    newPassword: (handle: string, secret: string) =>
      updateProjectPersona(storage, { ...accountOf(handle, secret), personaId: idOf(handle) }),
  }
}

describe('who takes a turn', () => {
  test('a run with three accounts at one provider signs them in one by one; without a provider all at once', async t => {
    const handles = ['ada', 'bea', 'cleo']
    const providers = { ada: [A], bea: [A], cleo: [A] }
    const atOne = await labOf(t, handles, { providers })
    assert.equal((await atOne.start(...handles)).length, 3)
    assert.deepEqual([atOne.seen.accounts, atOne.seen.most], [handles, 1])
    const free = await labOf(t, handles)
    assert.equal((await free.start(...handles)).length, 3)
    assert.equal(free.seen.most, 3)
  })

  test("a run's account and a proof's own session at the same time", async t => {
    const lab = await labOf(t, ['ada', 'bea'], { providers: { ada: [A], bea: [A] } })
    const [started, own] = await Promise.all([lab.start('ada'), lab.ownSession('bea')])
    assert.deepEqual([started.length, own.kind], [1, 'minted'])
    assert.deepEqual([lab.seen.accounts, lab.seen.most], [['ada', 'bea'], 1])
  })

  test('a throttled sign-in: the next account waits as long as the provider asked', async t => {
    const toPassword = (n: number) =>
      n === 1 ? { status: 429, headers: { 'retry-after': '7' } } : { status: 200 }
    const lab = await labOf(t, ['ada', 'bea'], { providers: { ada: [A], bea: [A] }, toPassword })
    const first = lab.signIn('ada')
    const next = lab.signIn('bea')
    await assert.rejects(first, { kind: 'rate_limited', retryAfterSec: 7 })
    await lab.clock.advance(7 * SECOND - 1)
    assert.deepEqual(lab.seen.accounts, ['ada'])
    await lab.clock.advance(1)
    assert.equal((await next).handle, 'bea')
  })

  test('a pair of sign-ins is one turn, and the wait of its throttled second one counts although the first is enough', async t => {
    const org = 'org_2Zk8Wq4Lm'
    const sid = 'Kp3xV9rTq2LmZ8wB'
    // The tenant's header is no session, so the account signs in twice, and its cookie then is one.
    const lab = await issuedHeaderLab(t, {
      ...{ issue: () => ({ 'x-org-id': org }), pages: ['/api/workspace', '/api/me'] },
      answer: (headers, path) =>
        headers['x-org-id'] === org &&
        (path === '/api/workspace' || headers.cookie === `sid=${sid}`)
          ? { status: 200 }
          : { status: 401 },
      refuse: n => (n === 2 ? { status: 429, headers: { 'retry-after': '7' } } : undefined),
      cookies: [{ name: 'sid', value: sid }],
    })
    const clock = virtualHostRuntime()
    const turns = new SignInTurns(clock)
    const signInOf = lab.manager['signInOf'].bind(lab.manager)
    Object.assign(lab.manager, {
      signInTurns: () => turns,
      signInOf: (...args: Parameters<typeof signInOf>) => ({
        ...signInOf(...args),
        idpOrigins: [A],
      }),
    })
    const first = lab.signIn('ada')
    const next = lab.signIn('bea')
    assert.equal((await first).headerType, 'cookie')
    await clock.advance(7 * SECOND - 1)
    assert.equal(lab.signIns(), 2, 'both of them the first account')
    await clock.advance(1)
    await next
    assert.equal(lab.signIns(), 4)
  })

  for (const [name, stop] of [
    ['the run stops', ({ manager, runId }: TurnLab) => manager.stopRunRefreshers(runId, 'run')],
    [
      'the kill switch trips',
      ({ killSwitch }: TurnLab) => void killSwitch.trip({ reason: 'stop' }),
    ],
  ] as const)
    test(`${name} while its account waits: no browser opens for it`, async t => {
      const lab = await labOf(t, ['ada'], { providers: { ada: [A] } })
      const { taken, release } = lab.takeA()
      const started = assert.rejects(lab.start('ada'))
      await lab.clock.advance(SECOND)
      stop(lab)
      await started
      release()
      await taken
      assert.deepEqual([lab.seen.accounts, lab.seen.most], [[], 0])
    })

  test('an account whose password changed while it waited signs in with the new one', async t => {
    const lab = await labOf(t, ['ada'], { providers: { ada: [A] } })
    const { release } = lab.takeA()
    const signedIn = lab.signIn('ada')
    lab.newPassword('ada', 'second-pass-7d2e')
    release()
    await signedIn
    assert.deepEqual(lab.seen.passwords, ['second-pass-7d2e'])
  })

  test('ten rounds that each need a sign-in of their own, at an app that lets three in ten seconds pass', async t => {
    let [passed, last, refused] = [0, Number.NEGATIVE_INFINITY, 0]
    const lab: TurnLab = await labOf(t, ['ada'], {
      toPassword: () => {
        const now = lab.clock.monotonicNow()
        if (now - last >= 10 * SECOND) passed = 0
        if (passed === 3) {
          refused += 1
          const left = Math.ceil((last + 10 * SECOND - now) / SECOND)
          return { status: 429, headers: { 'x-retry-after': String(left) } }
        }
        ;[passed, last] = [passed + 1, now]
        return { status: 200 }
      },
    })
    await lab.start('ada')
    const { ask, blamed } = lab.scan()
    // Every session is refused once, so each round signs in twice: at its first request, and again.
    const statuses = Array.from({ length: 10 }, (_, round) =>
      ask(round, new AbortController().signal),
    )
    const all = Promise.all(statuses)
    let done = false
    void all.finally(() => (done = true)).catch(() => {})
    while (!done) {
      await new Promise(resolve => setTimeout(resolve, 1))
      await lab.clock.advance(SECOND / 4)
    }
    assert.deepEqual(await all, Array(10).fill(200))
    assert.ok(refused > 0, 'the limit was met')
    assert.equal(lab.seen.accounts.length - refused, 1 + 20)
    assert.equal(lab.seen.most, 1, 'one after the other')
    assert.deepEqual(blamed(), [])
  })

  test('a round that ends while the app lets nobody sign in blames nobody; a sign-in that fails still does', async t => {
    let answer: Answer = { status: 200 }
    const lab: TurnLab = await labOf(t, ['ada'], { toPassword: () => answer })
    await lab.start('ada')
    const { ask, blamed } = lab.scan()
    // Its first sign-in works, the one after the refusal is throttled.
    const firstOnly = async (then: Answer, round: number, signal: AbortSignal) => {
      const before = lab.seen.accounts.length
      answer = { status: 200 }
      const asked = ask(round, signal).catch((error: unknown) => error)
      while (lab.seen.accounts.length === before) await new Promise(setImmediate)
      answer = then
      return { asked, signedInTwice: () => lab.seen.accounts.length === before + 2 }
    }
    const round = new AbortController()
    const throttledAt = { status: 429, headers: { 'x-retry-after': '60' } }
    const left = await firstOnly(throttledAt, 1, round.signal)
    while (!left.signedInTwice()) await new Promise(setImmediate)
    round.abort(new Error('The round is over.'))
    await left.asked
    assert.deepEqual(blamed(), [])
    await lab.clock.advance(60 * SECOND)
    const failed = await firstOnly({ status: 401 }, 2, new AbortController().signal)
    await failed.asked
    assert.ok(blamed().includes('broker.isolated_relogin_mint_failed'))
  })

  test('a check whose time ends while it waits says why, blames nobody and records nothing', async t => {
    const lab = await labOf(t, ['ada'], { providers: { ada: [A] } })
    const { release } = lab.takeA()
    const check = lab.check('ada').then(
      () => assert.fail('its turn never came'),
      (error: unknown) => String(error),
    )
    await lab.clock.advance(150 * SECOND)
    const said = await check
    assert.match(
      said,
      /SESSION_LIMIT: The sign-in could not start in time: other accounts were signing in at the provider/,
    )
    assert.ok(said.includes(A), said)
    assert.deepEqual([lab.checked('ada'), lab.seen.accounts], [null, []])
    release()
  })
})
type TurnLab = Awaited<ReturnType<typeof labOf>>

describe('the answer to the one-time code', () => {
  const held = { kind: 'vendor_test_code', code: '424242' } as const
  const ended = async (t: TestContext, code: NonNullable<Lab['code']>) => {
    const lab = await labOf(t, ['ada'], { code })
    const error: unknown = await lab.signIn('ada').then(
      () => assert.fail('nobody is signed in'),
      (failure: unknown) => failure,
    )
    assert.ok(error instanceof SignInFailed, String(error))
    return error
  }

  test('too many tries: said as that, with the wait', async t => {
    const answer = { status: 429, headers: { 'retry-after': '7' } }
    const error = await ended(t, { held, answer })
    assert.equal(error.kind, 'rate_limited', error.message)
    assert.equal(error.retryAfterSec, 7)
    assert.match(
      error.message,
      /is rate limiting Kovo: .*\/auth\/code with HTTP 429 and asked to wait 7 s/,
    )
    assert.doesNotMatch(error.message, /Multi-factor/)
  })

  test('a wrong code, and an account without a code: a second factor is required', async t => {
    const wrong = await ended(t, { held, answer: { status: 422 } })
    const none = await ended(t, { held: { kind: 'none' }, answer: { status: 200 } })
    for (const { kind, by, message } of [wrong, none]) {
      assert.deepEqual([kind, by], ['blocked', 'second_factor'])
      assert.match(message, /Multi-factor authentication .* is required for ada@app-a\.test/)
    }
    assert.deepEqual(
      [wrong, none].map(({ observation }) => observation?.cause.kind),
      ['error_answer', 'code_step'],
    )
  })
})
