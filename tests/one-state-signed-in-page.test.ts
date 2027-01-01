/**
 * The renewal of a signed-in page, driven in the event orders its state has to keep apart: the page has news, is throttled or
 * loses an address while Kovo waits, looks or opens it again. The sign-in, its open page and the renewer are the real ones; the
 * pages are scripted (`helpers/scripted-sign-in-browser.ts`), the clock is the test's, and the test stands where the pool does.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { mock, test, type TestContext } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { PersonaSessionRenewer } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { FailedRenewal } from '../src/server/boundary/auth/sign-in-failure.ts'
import { BrowserRefreshAbortedError } from '../src/server/boundary/auth/refresh-abort.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { expiredAt, PERIODIC } from './helpers/refresh-trigger.ts'
import { ScriptedSignInManager, type PageScript } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'

const PROVIDER = 'https://idp.example.test'
const START = 1_800_000_000_000
const SECOND = 1_000
const LIFE = 60 * SECOND
const REFUSED = expiredAt(1)

type StaysOpen = NonNullable<PageScript['staysOpen']>
type Listen = NonNullable<StaysOpen['answers']>

/** One account, signed in, whose page does only what the test says. */
async function openPage(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'], now: START })
  t.after(() => mock.timers.reset())
  for (const method of ['info', 'warn', 'log'] as const) t.mock.method(console, method, () => {})

  const mint = (): string => {
    const iat = Date.now() / 1_000
    const claims = { iss: PROVIDER, sub: 'ada', iat, exp: iat + LIFE / 1_000, jti: randomUUID() }
    return [{ alg: 'HS256', typ: 'JWT' }, claims, 'signature-bytes']
      .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
      .join('.')
  }
  const { origin } = await listenDisposable(t, (_req, res) => void res.end('{}'))
  const told = Promise.withResolvers<Parameters<Listen>>()
  const page = {
    token: mint(),
    ...{ reads: 0, openings: 0, looks: 0 },
    /** What happens while Kovo reads the page, by the number of the reading. */
    whileRead: (_nth: number): void => {},
    whileOpened: (): void => {},
    answer: { status: 200 } as ReturnType<StaysOpen['openedAgain']>,
  }
  let signedIn = false
  const script: PageScript = {
    signedIn: async () => {},
    cookies: () => {
      const held = [{ name: '__session', value: page.token }]
      if (signedIn) page.whileRead(++page.reads)
      return held
    },
    staysOpen: {
      openedAgain: () => {
        page.openings += 1
        page.whileOpened()
        return page.answer
      },
      closed: () => {},
      answers: (...both) => told.resolve(both),
    },
  }
  class Manager extends ScriptedSignInManager {
    protected override signInOf(...args: Parameters<ScriptedSignInManager['signInOf']>) {
      return { ...super.signInOf(...args), idpOrigins: [PROVIDER] }
    }
  }
  const manager = new Manager(origin, script, {
    ...{ timeoutMs: 15_000, killSwitch: new GlobalKillSwitch() },
    resolveHost: async () => ['127.0.0.1'],
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-one-state-page-'))
  const store = new Store(dir)
  const stop = new AbortController()
  t.after(() => {
    stop.abort()
    manager.stopAll()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'One page', seeds: [origin], environment: 'local-lab' },
  })
  const { id: personaId } = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ authKind: 'login', originAllowlist: [origin], secret: 'one-page-pass-7d20' },
    ...{ canaryMarkers: [], loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' } },
  })
  const afterSignIn = {
    ...{ kind: 'keep_open' as const, until: stop.signal, changedByRun: () => false },
  }
  const { refresh } = succeeded(
    await manager.authenticatePersona(
      ...([store, projectId, personaId, undefined, undefined] as const),
      { afterSignIn },
    ),
  )
  signedIn = true
  const [tell, lose] = await told.promise
  const settled = async (): Promise<void> => {
    for (let quiet = 0; quiet < 12; quiet += 1) await turn()
  }
  const renewer = refresh ?? assert.fail('the page did not stay open')
  const renew = (...args: Parameters<PersonaSessionRenewer>) => renewer(...args).then(succeeded)
  /** When the timer would ask next, in seconds after the sign-in. */
  const dueAt = (): number =>
    ((renewer.nextRenewalAtMs?.(() => void (page.looks += 1)) ?? NaN) - START) / SECOND
  dueAt()
  // The provider answered the page before: only then is it missed later.
  tell(`${PROVIDER}/tokens`, { status: 200 })
  await settled()
  assert.equal(page.looks, 0)
  return {
    ...{ page, renew, dueAt, settled, stop, tell, lose, mint },
    /** The app set a cookie. */
    news: () => tell(`${origin}/renew`, { status: 200, headers: { 'set-cookie': 'a=1' } }),
    throttle: (seconds: number) =>
      tell(`${PROVIDER}/tokens`, { status: 429, headers: { 'retry-after': String(seconds) } }),
    at: (seconds: number) => mock.timers.setTime(START + seconds * SECOND),
  }
}
const REFRESH_POINT = 45
const END = LIFE / SECOND

/** `threw`: the page brought nothing, and no failure with a name says why. */
const failed = (kind: FailedRenewal['kind'] | 'threw', words: RegExp) => (error: unknown) => {
  if (kind === 'threw') assert.equal((error as Error).constructor, PersonaAuthError)
  else assert.equal(error instanceof SignInFailed && error.kind, kind)
  assert.match((error as Error).message, words)
  return true
}
const NOTHING_NEWER = failed('threw', /brought no newer one, also when Kovo opened/)

test('news while the timer looks: Kovo looks once more, and takes what came', async t => {
  const { page, renew, dueAt, news, mint, at } = await openPage(t)
  at(REFRESH_POINT)
  page.whileRead = nth => {
    if (nth !== 1) return
    page.token = mint()
    news()
  }
  assert.equal(await renew(undefined, PERIODIC), 'renewed')
  assert.deepEqual([page.reads, page.openings, page.looks], [2, 0, 0])
  assert.equal(dueAt(), REFRESH_POINT + REFRESH_POINT, 'the refresh point of the new token')
})

test('news while Kovo looks for a refused request: it opens the page, and does not look first', async t => {
  const { page, renew, dueAt, news } = await openPage(t)
  page.whileRead = nth => void (nth === 1 && news())
  await assert.rejects(renew(undefined, REFUSED), NOTHING_NEWER)
  assert.deepEqual([page.reads, page.openings, page.looks], [2, 1, 0])
  assert.equal(dueAt(), REFRESH_POINT, 'the failed renewal left the timer where it was')
})

test('news asks for a look only after the timer found nothing, in every phase, and until the end of the token', async t => {
  const { page, renew, dueAt, news, settled, at } = await openPage(t)
  news()
  await settled()
  assert.equal(page.looks, 0, 'the timer has not asked yet')
  at(REFRESH_POINT)
  assert.equal(await renew(undefined, PERIODIC), 'unchanged')
  assert.equal(dueAt(), END)
  news()
  await settled()
  assert.equal(page.looks, 1, 'while Kovo waits')
  const during: number[] = []
  page.whileRead = nth => {
    if (nth === 2) news()
    during.push(dueAt())
  }
  page.whileOpened = () => {
    during.push(dueAt(), page.looks)
    news()
  }
  await assert.rejects(renew(undefined, REFUSED), NOTHING_NEWER)
  assert.deepEqual(during, [END, END, 2, END], 'while it looks')
  assert.equal(page.looks, 3, 'while it opens the page')
  assert.equal(dueAt(), END, 'the failed renewal changed nothing')
  at(END)
  news()
  await settled()
  assert.equal(page.looks, 3)
})

test('a wait that the provider named outlives a look, holds off the opening, and is over in time', async t => {
  const { page, renew, throttle, at } = await openPage(t)
  throttle(50)
  at(REFRESH_POINT)
  assert.equal(await renew(undefined, PERIODIC), 'unchanged')
  await assert.rejects(renew(undefined, REFUSED), { retryAfterSec: 5 })
  assert.equal(page.openings, 0)
  at(50)
  await assert.rejects(renew(undefined, REFUSED), NOTHING_NEWER)
  assert.equal(page.openings, 1)
})

test('a throttling answer while Kovo looks holds off the opening of the same renewal', async t => {
  const { page, renew, throttle } = await openPage(t)
  page.whileRead = nth => void (nth === 1 && throttle(30))
  await assert.rejects(renew(undefined, REFUSED), failed('rate_limited', /wait 30 s/))
  assert.equal(page.openings, 0)
})

test('a newer token ends the wait, although it was named for longer', async t => {
  const { page, renew, throttle, mint, at } = await openPage(t)
  throttle(3_600)
  at(REFRESH_POINT)
  page.token = mint()
  assert.equal(await renew(undefined, PERIODIC), 'renewed')
  await assert.rejects(renew(undefined, REFUSED), NOTHING_NEWER)
  assert.equal(page.openings, 1)
})

test('the app throttles the page and the provider is lost: the wait counts first, then who is missing', async t => {
  const { page, renew, lose, at } = await openPage(t)
  page.answer = { status: 429, headers: { 'retry-after': '10' } }
  page.whileOpened = () => lose(`${PROVIDER}/script.js`, 'net::ERR_TUNNEL_CONNECTION_FAILED')
  for (const openings of [1, 1]) {
    await assert.rejects(renew(undefined, REFUSED), failed('rate_limited', /wait 10 s/))
    assert.equal(page.openings, openings)
  }
  at(10)
  page.answer = { status: 200 }
  await assert.rejects(renew(undefined, REFUSED), failed('unreachable', /not be reached/))
  assert.equal(page.openings, 2)
})

test('throttled after an opening that reached nobody: when the wait is over, Kovo opens the same address', async t => {
  const { page, renew, throttle, dueAt, at } = await openPage(t)
  page.answer = { unanswered: `${PROVIDER}/handshake` }
  await assert.rejects(renew(undefined, REFUSED), failed('unreachable', /not be reached/))
  // The page stands at the browser's error page now.
  throttle(10)
  await assert.rejects(renew(undefined, REFUSED), failed('rate_limited', /wait 10 s/))
  assert.equal(page.openings, 1)
  at(10)
  page.answer = { status: 200 }
  await assert.rejects(renew(undefined, REFUSED), NOTHING_NEWER)
  assert.deepEqual([page.openings, dueAt()], [2, REFRESH_POINT])
})

test('a newer token also ends the memory of where the page stood', async t => {
  const { page, renew, mint, at } = await openPage(t)
  page.answer = { unanswered: `${PROVIDER}/handshake` }
  await assert.rejects(renew(undefined, REFUSED), failed('unreachable', /not be reached/))
  at(REFRESH_POINT)
  page.token = mint()
  assert.equal(await renew(undefined, PERIODIC), 'renewed')
  await assert.rejects(
    renew(undefined, REFUSED),
    failed('threw', /does not stand at the app any more/),
  )
  assert.equal(page.openings, 1)
})

test('an address that was lost before the opening is not missed in it', async t => {
  const { page, renew, lose } = await openPage(t)
  const lost = () => lose(`${PROVIDER}/script.js`, 'net::ERR_TUNNEL_CONNECTION_FAILED')
  lost()
  page.whileRead = lost
  await assert.rejects(renew(undefined, REFUSED), NOTHING_NEWER)
  page.whileOpened = lost
  await assert.rejects(renew(undefined, REFUSED), failed('unreachable', /not be reached/))
  assert.equal(page.openings, 2)
})

for (const phase of ['looks', 'opens'] as const)
  test(`the run stops while Kovo ${phase}: the renewal is cancelled, and news asks for nothing`, async t => {
    const { page, renew, news, settled, stop, at } = await openPage(t)
    at(REFRESH_POINT)
    assert.equal(await renew(undefined, PERIODIC), 'unchanged')
    const end = () => {
      stop.abort()
      news()
    }
    if (phase === 'looks') page.whileRead = end
    else page.whileOpened = end
    await assert.rejects(renew(undefined, REFUSED), BrowserRefreshAbortedError)
    await settled()
    assert.deepEqual([page.openings, page.looks], [phase === 'looks' ? 0 : 1, 0])
  })
