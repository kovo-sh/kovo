/**
 * An account signs in once per scan: the browser of its sign-in stays open, the app's own page renews the session there, and Kovo
 * reads it. The clock is the test's, the pages are scripted (`helpers/scripted-sign-in-browser.ts`), and the run, its pool, its
 * timers and its store are the real ones. With a real browser: `tests/ui/signed-in-page-renews-real-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { mock, test, type TestContext } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'
import type { AuthenticateResult } from '../src/server/boundary/auth/persona-auth-types.ts'
import { registerLabVendorRoutesSchema } from '../src/domain.ts'
import { registerLabGateway } from '../src/server/boundary/custody/lab-gateway.ts'
import { registerLabVendorRoutes } from '../src/server/boundary/custody/lab-vendor-routes.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'
import { recordWrite } from './helpers/refresher-inputs-store.ts'
import { scriptedFirebase } from './helpers/scripted-firebase-service.ts'
import { ScriptedSignInManager, type PageScript } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const PROVIDER = 'https://idp.example.test'
const PASSWORD = 'signed-in-page-pass-51c9'
const START = 1_800_000_000_000
const SECOND = 1_000
const MINUTE = 60 * SECOND
const HOUR = 60 * MINUTE

/** What the page and the server of the stand-in app do about a token that ends. */
interface App {
  readonly lifeMs: number
  /** The age at which an open page swaps its token for a new one; null: it never does. */
  readonly pageRenewsAtMs: number | null
  /** Whether the server gives a new token to a page that opens after its token ended. */
  readonly serverRenews: boolean
  /** Where the page keeps the token: a cookie, or its storage, from where it sends it as a bearer once. */
  readonly keeps?: 'cookie' | 'storage'
  /** The lab's gateway, which takes the provider's tokens for this audience: the app's own. */
  readonly gateway?: { readonly origin: string; readonly audience: string }
  /** An API origin of the app that its page has not called yet. */
  readonly api?: string
  /** What the browser holds beside the token when the sign-in ends. */
  readonly cookies?: readonly { readonly name: string; readonly value: string }[]
}

interface OpenPage {
  readonly account: string
  open: boolean
  openings: number
  /** Another account's token stands in the page from now on. */
  subject: string
  crashed: boolean
  /** The cookies beside its token. */
  cookies: readonly { readonly name: string; readonly value: string }[]
  /** What the page is answered with when Kovo opens it again. */
  answer: ReturnType<Page['openedAgain']>
  /** Its server cannot renew either, as it asks the same provider. */
  providerDown: boolean
  /** What the page asks for while Kovo opens it again. */
  asks: () => void
  tell: Parameters<NonNullable<Page['answers']>>[0]
  lose: Parameters<NonNullable<Page['answers']>>[1]
}
type Page = NonNullable<PageScript['staysOpen']>

async function scanOf(t: TestContext, app: App, handles: readonly string[] = ['ada']) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'], now: START })
  t.after(() => mock.timers.reset())
  const printed: string[] = []
  for (const method of ['info', 'warn', 'log', 'error'] as const)
    t.mock.method(console, method, (...said: unknown[]) => void printed.push(said.join(' ')))

  const issued: string[] = []
  const signIns: string[] = []
  /** The provider ended these sessions: no page and no server renews them. */
  const ended = new Set<string>()
  const pages: OpenPage[] = []
  const mint = (subject: string, atMs: number): string => {
    const claims = {
      iss: PROVIDER,
      sub: subject,
      iat: atMs / 1_000,
      exp: (atMs + app.lifeMs) / 1_000,
      ...(app.gateway ? { aud: app.gateway.audience } : {}),
    }
    const parts = [
      { alg: 'HS256', typ: 'JWT' },
      { ...claims, jti: randomUUID() },
      'signature-bytes',
    ]
    const token = parts
      .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
      .join('.')
    issued.push(token)
    return token
  }
  const claimsOf = (token: string): { sub: string; exp: number } =>
    JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString())
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    if (req.url !== '/auth/sign_in') return void res.end('{}')
    const { email } = JSON.parse(raw) as { email: string }
    signIns.push(email)
    ended.delete(email)
    res.end(JSON.stringify({ email, token: mint(email, Date.now()) }))
  })

  const script = (): PageScript => {
    let token = ''
    let mintedAt = 0
    const renew = (atMs: number) => {
      token = mint(page.subject, atMs)
      mintedAt = atMs
    }
    const page: OpenPage = {
      ...{ account: '', open: true, openings: 0, subject: '', crashed: false },
      cookies: app.cookies ?? [],
      ...{ answer: { status: 200 }, asks: () => {}, providerDown: false },
      ...{ tell: () => assert.fail('no browser yet'), lose: () => assert.fail('no browser yet') },
    }
    /** What a timer of the page would have done by now. */
    const current = (): string => {
      if (page.crashed) throw new Error('Target page, context or browser has been closed')
      const { pageRenewsAtMs } = app
      while (
        token !== '' &&
        pageRenewsAtMs !== null &&
        !ended.has(page.subject) &&
        Date.now() >= mintedAt + pageRenewsAtMs
      )
        renew(mintedAt + pageRenewsAtMs)
      return token
    }
    const inStorage = app.keeps === 'storage'
    return {
      ...(app.gateway ? { asksFirebase: true as const } : {}),
      signedIn: async (send, { body }) => {
        const given = JSON.parse(body) as { email: string; token: string }
        Object.assign(page, { account: given.email, subject: given.email })
        token = given.token
        mintedAt = Date.now()
        pages.push(page)
        if (inStorage) await send('GET', '/api/me', { authorization: `Bearer ${token}` })
      },
      cookies: () => [
        ...page.cookies,
        ...(inStorage ? [] : [{ name: '__session', value: current() }]),
      ],
      storage: () =>
        inStorage
          ? [{ origin, localStorage: [{ name: 'auth', value: JSON.stringify({ t: current() }) }] }]
          : [],
      staysOpen: {
        openedAgain: () => {
          if (page.crashed) throw new Error(`page.goto: Page crashed at ${origin}/app?t=${token}`)
          page.openings += 1
          page.asks()
          if ('unanswered' in page.answer) return page.answer
          const over = Date.now() >= mintedAt + app.lifeMs
          const renews = app.serverRenews && !page.providerDown && page.answer.status < 400
          if (renews && over && !ended.has(page.subject)) renew(Date.now())
          return page.answer
        },
        closed: () => void (page.open = false),
        answers: (tell, lose) => void Object.assign(page, { tell, lose }),
      },
    }
  }

  let signingIn = 0
  class Manager extends ScriptedSignInManager {
    protected override signInOf(...args: Parameters<ScriptedSignInManager['signInOf']>) {
      return { ...super.signInOf(...args), idpOrigins: [PROVIDER] }
    }
    override async authenticatePersona(
      ...args: Parameters<ScriptedSignInManager['authenticatePersona']>
    ): ReturnType<ScriptedSignInManager['authenticatePersona']> {
      signingIn += 1
      try {
        return await super.authenticatePersona(...args)
      } finally {
        signingIn -= 1
      }
    }
  }
  const killSwitch = new GlobalKillSwitch()
  const manager = new Manager(origin, script, {
    ...{ timeoutMs: 15_000, killSwitch, resolveHost: async () => ['127.0.0.1'] },
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-signed-in-page-'))
  const store = new Store(dir)
  t.after(() => {
    manager.stopAll()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const origins = [
    origin,
    ...(app.gateway ? [app.gateway.origin] : []),
    ...(app.api ? [app.api] : []),
  ]
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'Pages stay open', seeds: origins },
  })
  if (app.gateway) {
    const { origin: at, audience } = app.gateway
    const gateway = {
      kind: 'gateway' as const,
      ...{ origin: at, publicHeaders: [] },
      tokens: { kind: 'audience' as const, audience, issuer: PROVIDER },
      calledAs: { kind: 'itself' as const },
    }
    registerLabGateway(store, { requestId: randomUUID(), projectId, gateway })
    // The lab's sign-in service names whoever signs in.
    const routes = await scriptedFirebase(t, email => mint(email, Date.now()))
    const asked = { requestId: randomUUID(), projectId, routes }
    registerLabVendorRoutes(store, registerLabVendorRoutesSchema.parse(asked))
  }
  const personaIds = handles.map(
    handle =>
      createProjectPersona(store, {
        ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member', authKind: 'login' },
        ...{ originAllowlist: origins, secret: PASSWORD, canaryMarkers: [] },
        loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
      }).id,
  )
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Pages stay open' },
    ...{ capabilityTier: 2, approvedPersonaIds: personaIds, budgetUsd: 5, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })

  /** Everything that needs no more time is done. */
  const settled = async (): Promise<void> => {
    for (let quiet = 0; quiet < 12; quiet = signingIn > 0 ? 0 : quiet + 1) await turn()
  }
  const tokenOf = (handle: string): string => {
    const session = manager.sessions.session(handle, runId)
    const cookie = session?.bundle?.cookies?.find(({ name }) => name === '__session')
    return cookie?.value ?? session?.value ?? assert.fail(`no session of ${handle}`)
  }
  let refused = 0
  /** One request of the scan: the app takes a token until it ends, and never one of an ended session. */
  const ask = async (handle: string): Promise<number> => {
    const generation = manager.sessions.generation(handle, runId)
    const { sub, exp } = claimsOf(tokenOf(handle))
    if (exp * 1_000 > Date.now() && !ended.has(sub)) {
      manager.sessions.noteSuccess(handle, generation, runId)
      return 200
    }
    refused += 1
    const asked = manager.requestReauthOutcome(handle, expiredAt(generation), runId)
    await settled()
    await asked
    return 401
  }
  const events = () => {
    store.flushNow()
    return store.eventsAfter(runId, 0, 10_000)
  }
  return {
    ...{
      manager,
      runId,
      pages,
      signIns,
      ended,
      killSwitch,
      tokenOf,
      claimsOf,
      ask,
      settled,
      printed,
    },
    ...{ store, origin, projectId, personaIds },
    refused: () => refused,
    warnings: () => events().filter(({ kind }) => kind === 'persona.refresh_failed'),
    start: async () => {
      const started = manager.startRunRefreshers(store, runId, projectId, personaIds)
      const results = await started
      await settled()
      return results
    },
    /** Moves the clock on, second by second, while the scan asks once a second as each account. */
    pass: async (ms: number, asks = true): Promise<void> => {
      for (let gone = 0; gone < ms; gone += SECOND) {
        mock.timers.tick(SECOND)
        await settled()
        if (asks) for (const handle of handles) await ask(handle)
      }
    },
    assertNothingLeaked: () => {
      const told = [...printed, ...events().map(event => JSON.stringify(event))].join('\n')
      for (const secret of [PASSWORD, ...issued]) assert.ok(!told.includes(secret), told)
    },
  }
}

const CLERK_LIKE: App = { lifeMs: MINUTE, pageRenewsAtMs: 40 * SECOND, serverRenews: true }

test('three accounts, one hour, a token of one minute: three sign-ins, no refused request and no warning', async t => {
  const scan = await scanOf(t, CLERK_LIKE, ['ada', 'bea', 'cleo'])
  await scan.start()
  await scan.pass(HOUR)
  assert.equal(scan.signIns.length, 3)
  assert.equal(scan.refused(), 0)
  assert.deepEqual(scan.warnings(), [])
  assert.deepEqual(
    scan.pages.map(({ openings, open }) => [openings, open]),
    Array(3).fill([0, true]),
    'the page itself renewed, and nobody opened it again',
  )
  scan.assertNothingLeaked()
})

test('a page that renews only in the last five seconds is asked again when the token ends', async t => {
  const scan = await scanOf(t, { ...CLERK_LIKE, pageRenewsAtMs: 56 * SECOND })
  await scan.start()
  await scan.pass(10 * MINUTE)
  assert.deepEqual([scan.signIns.length, scan.refused()], [1, 0])
  assert.equal(scan.pages[0]?.openings, 0)
  assert.deepEqual(scan.warnings(), [])
})

for (const [name, tells] of [
  [
    'the provider answered it',
    (page: OpenPage) => page.tell(`${PROVIDER}/tokens`, { status: 200 }),
  ],
  [
    'the app set a cookie',
    (page: OpenPage, origin: string) =>
      page.tell(`${origin}/renew`, { status: 200, headers: { 'set-cookie': 'a=1' } }),
  ],
] as const)
  test(`a page that renews 2 s after Kovo looked is read at once: ${name}`, async t => {
    const scan = await scanOf(t, { ...CLERK_LIKE, pageRenewsAtMs: 47 * SECOND })
    await scan.start()
    const [page] = scan.pages
    assert.ok(page)
    const token = scan.tokenOf('ada')
    await scan.pass(46 * SECOND)
    tells(page, scan.origin)
    await scan.settled()
    assert.equal(scan.tokenOf('ada'), token, 'nothing newer was there yet')
    await scan.pass(SECOND)
    page.tell(`${scan.origin}/api/me`, { status: 200 })
    await scan.settled()
    assert.equal(scan.tokenOf('ada'), token, 'an answer that stored nothing')
    tells(page, scan.origin)
    await scan.settled()
    assert.notEqual(scan.tokenOf('ada'), token)
    // The timer goes on with the new token.
    await scan.pass(5 * MINUTE)
    assert.deepEqual([scan.signIns.length, scan.refused(), page.openings], [1, 0, 0])
    assert.deepEqual(scan.warnings(), [])
  })

/** What a page meets that Kovo opens while the network is down, and who then could not be reached. */
const UNREACHABLE = [
  [
    'the provider, where the app sends the page',
    (page: OpenPage) =>
      void (page.answer = { unanswered: `${PROVIDER}/v1/client/handshake?token=in-the-address` }),
    'the sign-in provider \\(idp\\.example\\.test\\)',
  ],
  [
    'the provider, from where the page loads its script',
    (page: OpenPage) => {
      page.providerDown = true
      page.asks = () =>
        page.lose(`${PROVIDER}/clerk.js?token=in-the-address`, 'net::ERR_BLOCKED_BY_CLIENT')
    },
    'the sign-in provider \\(idp\\.example\\.test\\)',
  ],
  [
    'the app, over https',
    (page: OpenPage, origin: string) => void (page.answer = { unanswered: `${origin}/app` }),
    'the app \\(127\\.0\\.0\\.1:\\d+\\)',
  ],
  [
    "the app, for which Kovo's proxy answers",
    (page: OpenPage) =>
      void (page.answer = {
        status: 502,
        headers: { 'x-kovo-own-answer': 'connection_refused' },
      }),
    'the app \\(127\\.0\\.0\\.1:\\d+\\)',
  ],
] as const
for (const [name, breaks, who] of UNREACHABLE)
  test(`two minutes without ${name}: three accounts go on without a new sign-in`, async t => {
    const handles = ['ada', 'bea', 'cleo']
    const scan = await scanOf(t, { ...CLERK_LIKE, pageRenewsAtMs: null }, handles)
    await scan.start()
    for (const page of scan.pages) page.tell(`${PROVIDER}/tokens`, { status: 200 })
    await scan.pass(30 * SECOND)
    for (const page of scan.pages) breaks(page, scan.origin)
    await scan.pass(2 * MINUTE)
    assert.ok(scan.refused() > 0)
    const back = { answer: { status: 200 }, asks: () => {}, providerDown: false }
    for (const page of scan.pages) Object.assign(page, back)
    for (const handle of handles) {
      await scan.ask(handle)
      assert.equal(await scan.ask(handle), 200)
    }
    const refused = scan.refused()
    await scan.pass(5 * MINUTE)
    assert.deepEqual([scan.signIns.length, scan.refused()], [3, refused])
    const said = scan.warnings().map(({ message }) => message)
    assert.equal(said.length, 3, 'one for each account')
    for (const handle of handles)
      assert.match(
        said.find(message => message.includes(`persona ${handle}:`)) ?? '',
        new RegExp(
          `^Session refresh warning for persona ${handle}: The session of ${handle} was not renewed: ${who} could not be ` +
            `reached\\. ${handle} goes on as soon as it can be reached again\\.$`,
        ),
      )
    scan.assertNothingLeaked()
  })

for (const [name, breaks] of [
  [
    'a provider that answers and refuses',
    (page: OpenPage) => page.tell(`${PROVIDER}/tokens`, { status: 401 }),
  ],
  [
    'a provider that never answered the page, not even at its sign-in',
    (page: OpenPage) =>
      page.lose('https://idp.example.test/x', 'net::ERR_TUNNEL_CONNECTION_FAILED'),
  ],
  [
    'a provider that answered one request, while Kovo refused another',
    (page: OpenPage) => {
      page.tell(`${PROVIDER}/tokens`, { status: 401 })
      page.lose(`${PROVIDER}/beacon`, 'net::ERR_BLOCKED_BY_CLIENT')
    },
  ],
] as const)
  test(`${name}: one new sign-in`, async t => {
    const scan = await scanOf(t, { ...CLERK_LIKE, pageRenewsAtMs: null, serverRenews: false })
    await scan.start()
    const [page] = scan.pages
    assert.ok(page)
    page.asks = () => breaks(page)
    await scan.pass(65 * SECOND)
    assert.deepEqual([scan.signIns.length, page.open], [2, false])
    assert.match(scan.warnings()[0]?.message ?? '', /brought no newer one, also when Kovo opened/)
  })

test('when only the server renews, and only a token that is over, Kovo opens the page again', async t => {
  const scan = await scanOf(t, { ...CLERK_LIKE, pageRenewsAtMs: null })
  await scan.start()
  await scan.pass(59 * SECOND)
  assert.equal(scan.pages[0]?.openings, 0, 'not while the token is good')
  await scan.pass(9 * MINUTE)
  assert.deepEqual([scan.signIns.length, scan.refused()], [1, 0])
  assert.ok((scan.pages[0]?.openings ?? 0) >= 9)
  assert.deepEqual(scan.warnings(), [])
})

test('a token of one hour: nothing is opened and nobody signs in before its end', async t => {
  const scan = await scanOf(t, { lifeMs: HOUR, pageRenewsAtMs: null, serverRenews: true })
  await scan.start()
  await scan.pass(HOUR - SECOND)
  assert.deepEqual([scan.signIns.length, scan.pages[0]?.openings, scan.refused()], [1, 0, 0])
  await scan.pass(MINUTE)
  assert.deepEqual([scan.signIns.length, scan.pages[0]?.openings, scan.refused()], [1, 1, 0])
})

test('the page sent its token once: its successor is what stands in the same storage entry', async t => {
  const scan = await scanOf(t, { ...CLERK_LIKE, keeps: 'storage' })
  const [result] = await scan.start()
  assert.equal(result?.headerType, 'bearer')
  await scan.pass(10 * MINUTE)
  assert.deepEqual([scan.signIns.length, scan.refused(), scan.pages[0]?.openings], [1, 0, 0])
  scan.assertNothingLeaked()
})

test('a session that the page renewed still says where the page sends its token', async t => {
  const scan = await scanOf(t, { ...CLERK_LIKE, keeps: 'storage' })
  const { store, projectId, personaIds, origin } = scan
  const usesStored = () => {
    const [persona] = resolveRunPersonas(store, projectId, personaIds).values()
    return persona?.custodyManifest?.credentialUses
  }
  await scan.start()
  const uses = [{ origin, method: 'GET', path: '/api/me', place: 'both' }]
  assert.deepEqual(usesStored(), uses)
  const token = scan.tokenOf('ada')
  await scan.pass(2 * MINUTE)
  assert.notEqual(scan.tokenOf('ada'), token)
  assert.equal(scan.signIns.length, 1, 'the page renewed it, not a new sign-in')
  assert.deepEqual(usesStored(), uses)
})

for (const [name, breaks] of [
  [
    'the provider ended the session',
    (page: OpenPage, ended: Set<string>) => void ended.add(page.account),
  ],
  ['the browser crashed', (page: OpenPage) => void (page.crashed = true)],
] as const)
  test(`${name}: one new sign-in, and the next renewal comes from its browser`, async t => {
    const scan = await scanOf(t, CLERK_LIKE)
    await scan.start()
    await scan.pass(5 * SECOND)
    const [first] = scan.pages
    assert.ok(first)
    breaks(first, scan.ended)
    await scan.pass(2 * MINUTE)
    const [, second, ...more] = scan.pages
    assert.deepEqual([scan.signIns.length, more.length], [2, 0])
    assert.deepEqual(
      [first.open, second?.open],
      [false, true],
      'the new browser replaced the old one',
    )
    assert.equal(scan.warnings().length, 1, 'the reason of the new sign-in, once')
    const token = scan.tokenOf('ada')
    await scan.pass(MINUTE)
    assert.notEqual(scan.tokenOf('ada'), token)
    assert.equal(scan.signIns.length, 2)
    scan.assertNothingLeaked()
  })

for (const [name, throttle] of [
  [
    'the provider throttles the renewal of the page',
    (page: OpenPage) =>
      page.tell(`${PROVIDER}/v1/tokens`, { status: 429, headers: { 'retry-after': '120' } }),
  ],
  [
    'the app throttles the page that Kovo opens again',
    (page: OpenPage) => void (page.answer = { status: 429, headers: { 'retry-after': '65' } }),
  ],
] as const)
  test(`${name}: nobody signs in before the wait it named is over`, async t => {
    const scan = await scanOf(t, { ...CLERK_LIKE, pageRenewsAtMs: null, serverRenews: false })
    await scan.start()
    const [page] = scan.pages
    assert.ok(page)
    throttle(page)
    await scan.pass(118 * SECOND)
    assert.equal(scan.signIns.length, 1)
    const [warning] = scan.warnings()
    assert.match(warning?.message ?? '', /rate limiting Kovo: it answered POST \S+ with HTTP 429/)
    page.answer = { status: 200 }
    await scan.pass(20 * SECOND)
    assert.equal(scan.signIns.length, 2, 'then by the form')
    scan.assertNothingLeaked()
  })

test('a token of another account in the page is refused, and the account signs in anew', async t => {
  const scan = await scanOf(t, CLERK_LIKE)
  await scan.start()
  const [page] = scan.pages
  assert.ok(page)
  page.subject = 'mallory@app-a.test'
  await scan.pass(50 * SECOND)
  assert.equal(scan.claimsOf(scan.tokenOf('ada')).sub, 'ada@app-a.test')
  assert.deepEqual([scan.signIns.length, page.open], [2, false])
  assert.match(scan.warnings()[0]?.message ?? '', /holds a token of another account/)
  scan.assertNothingLeaked()
})

test('ten requests refused at once are one renewal, also while the timer only looks', async t => {
  const scan = await scanOf(t, { ...CLERK_LIKE, pageRenewsAtMs: null })
  await scan.start()
  mock.timers.tick(45 * SECOND) // the timer has begun to read the page, and nothing else ran yet
  const { manager, runId } = scan
  const asked = Array.from({ length: 10 }, () =>
    manager.requestReauthOutcome('ada', expiredAt(1), runId),
  )
  await scan.settled()
  const outcomes = (await Promise.all(asked)).map(({ kind }) => kind)
  assert.equal(outcomes.filter(kind => kind === 'refreshed').length, 1, String(outcomes))
  assert.equal(outcomes.filter(kind => kind === 'already_fresh').length, 9, String(outcomes))
  assert.deepEqual([scan.signIns.length, scan.pages[0]?.openings], [2, 1])
  assert.equal(manager.sessions.refreshCount('ada', runId), 1)
})

test('a page that the run has changed is not opened again', async t => {
  const scan = await scanOf(t, { ...CLERK_LIKE, pageRenewsAtMs: null })
  await scan.start()
  recordWrite(scan.store, { runId: scan.runId, origin: scan.origin, pathAndQuery: '/app' })
  await scan.pass(65 * SECOND)
  assert.deepEqual([scan.signIns.length, scan.pages[0]?.openings], [2, 0])
  assert.match(scan.warnings()[0]?.message ?? '', /the run has changed that page/)
})

for (const [name, end] of [
  ['the run stops', ({ manager, runId }: Scan) => manager.stopRunRefreshers(runId, 'run')],
  ['the kill switch trips', ({ killSwitch }: Scan) => void killSwitch.trip({ reason: 'stop now' })],
] as const)
  test(`${name}, with a renewal under way or without: no browser is left, and nobody is warned`, async t => {
    const scan = await scanOf(t, CLERK_LIKE, ['ada', 'bea'])
    await scan.start()
    void scan.manager.requestReauthOutcome('ada', expiredAt(1), scan.runId)
    end(scan)
    await scan.settled()
    assert.deepEqual(
      scan.pages.map(({ open }) => open),
      [false, false],
    )
    await scan.pass(2 * MINUTE, false)
    assert.equal(scan.signIns.length, 2)
    assert.deepEqual(scan.warnings(), [])
  })
type Scan = Awaited<ReturnType<typeof scanOf>>

test('an account whose session does not end, and any other sign-in, closes its browser as ever', async t => {
  const scan = await scanOf(t, { ...CLERK_LIKE, lifeMs: HOUR })
  const { manager, store, projectId, personaIds } = scan
  const [ada = ''] = personaIds
  const result = succeeded(await manager.authenticatePersona(store, projectId, ada))
  await scan.settled()
  assert.deepEqual([scan.pages[0]?.open, result.refresh], [false, undefined])
})

test("after an hour the lab's gateway gets the renewed token of each account, and never the other one's", async t => {
  const gateway = { origin: 'http://app-a-firestore:8080', audience: 'app-a' }
  const app: App = { lifeMs: HOUR, pageRenewsAtMs: 55 * MINUTE, serverRenews: true, gateway }
  const handles = ['ada', 'bea']
  const scan = await scanOf(t, { ...app, keeps: 'storage' }, handles)
  await scan.start()
  const sentThere = () => {
    const personas = resolveRunPersonas(scan.store, scan.projectId, scan.personaIds)
    return handles.map(handle => {
      const persona = [...personas.values()].find(one => one.handle === handle) ?? assert.fail()
      // As the run holds it: with the session of its last sign-in or renewal.
      const headers = buildPersonaHeader(persona, requireCanonicalOrigin(gateway.origin))
      return headers?.Authorization?.slice('Bearer '.length) ?? assert.fail(`none of ${handle}`)
    })
  }
  const first = sentThere()
  await scan.pass(61 * MINUTE, false)
  const later = sentThere()
  for (const [at, handle] of handles.entries()) {
    const [before, now] = [first[at]!, later[at]!].map(scan.claimsOf)
    assert.ok(before!.sub.startsWith(`${handle}@`) && now!.sub === before!.sub)
    assert.ok(now!.exp > before!.exp && now!.exp * SECOND > Date.now())
  }
  assert.equal(scan.signIns.length, 2)
  scan.assertNothingLeaked()
})

/** The bearer that a request of the run to `api` carries now, and whether the page renewed the session by then. */
async function sentToApi(
  t: TestContext,
  cookies: App['cookies'],
  during: (page: OpenPage) => void,
) {
  const api = 'http://app-a-api:8080'
  const scan = await scanOf(t, { ...CLERK_LIKE, keeps: 'storage', api, cookies: cookies ?? [] })
  await scan.start()
  const sentTo = (to: string) => {
    const [persona] = resolveRunPersonas(scan.store, scan.projectId, scan.personaIds).values()
    const headers = buildPersonaHeader(persona ?? assert.fail(), requireCanonicalOrigin(to))
    return headers?.Authorization ?? null
  }
  const read = () => ({ app: sentTo(scan.origin), api: sentTo(api) })
  const first = read()
  during(scan.pages[0] ?? assert.fail('no page'))
  await scan.pass(2 * MINUTE, false)
  const later = read()
  assert.ok(first.app !== null && later.app !== null)
  assert.notEqual(later.app, first.app, 'the page renewed the token')
  assert.equal(scan.signIns.length, 1, 'with no new sign-in')
  scan.assertNothingLeaked()
  return { first, later }
}

const THEME = [{ name: 'theme', value: 'dark' }]

for (const [name, during] of [
  ['no cookie', () => {}],
  ['a cookie that came after the sign-in', (page: OpenPage) => void (page.cookies = THEME)],
] as const)
  test(`a renewed lone bearer still goes to the API the page never called: ${name}`, async t => {
    const { first, later } = await sentToApi(t, [], during)
    assert.equal(first.api, first.app, 'the sign-in gave it to the API')
    assert.equal(later.api, later.app, 'and so does the renewal')
  })

test('a bearer beside a cookie of the sign-in never goes to an API the page did not call', async t => {
  const { first, later } = await sentToApi(t, THEME, () => {})
  assert.deepEqual([first.api, later.api], [null, null])
})
