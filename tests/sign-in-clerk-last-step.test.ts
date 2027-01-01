/**
 * The last step of a sign-in at a provider whose library ends it with a POST to the app, and waits for the answer before
 * it stores the session (`@clerk/nextjs` 5 and 6: `onBeforeSetActive` awaits a server action on the current page, and a
 * refused one never settles). Kovo sends no such POST: it opens the app again, where the library reads its session from the
 * provider with a GET, and signs in only when the app's cookies then hold what the provider gave after its yes.
 *   - The production sign-in browser on a loopback app whose page does the same (skipped, with the launch error, when this
 *     node has no Playwright Chromium).
 *   - The gate alone, with the production reader of what crosses the wire.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage } from 'node:http'
import { before, describe, test, type TestContext } from 'node:test'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  deliveredValues,
  readSignInRequest,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { asRawCallerHeaders, toLosslessHeaderList } from '../src/server/core/http/header-planes.ts'
import { ACCOUNT, signInResultAt } from './helpers/form-login-driver.ts'
import { routedProvider, signInFlowApp } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const CODE = '424242'
const CLIENT = 'dvb_2kovoLabClientToken0123456789'
const SESSION_TOKEN = 'sess_token_kovo_lab_0123456789abcdef'

/** What the provider's library does on every page of the app. `extra` runs where the library waits for its own POST. */
const library = (provider: string, extra: string): string => `<main></main><script type="module">
  const main = document.querySelector('main')
  const cookie = name => document.cookie.split('; ').find(c => c.startsWith(name + '='))?.split('=')[1]
  const ask = async (method, path, fields) => {
    const url = '${provider}/v1/' + path + '?client=' + (cookie('client_token') ?? '')
    const res = await fetch(url, { method, ...(fields ? { body: new URLSearchParams(fields) } : {}) })
    return { ok: res.ok, ...(await res.json()) }
  }
  const say = (name, sent) =>
    sent.then(() => 'sent', () => 'refused').then(how => fetch('/seen?' + name + '=' + how))
  const store = token => { document.cookie = 'app_session=' + token + '; Path=/' }
  if (!cookie('client_token'))
    document.cookie = 'client_token=' + (await ask('POST', 'client')).token + '; Path=/'
  const { session } = await ask('GET', 'client')
  if (session) {
    store(session.token)
    if (location.pathname === '/login') location.replace('/')
    else await say('landing', fetch('/graphql', { method: 'POST', body: '{}' }))
  } else if (location.pathname === '/login') {
    main.innerHTML = '<form><input name="email" type="email"><input name="password" type="password">' +
      '<button type="submit">Go</button></form>'
    main.firstChild.addEventListener('submit', async event => {
      event.preventDefault()
      await ask('POST', 'sign_ins', { identifier: event.target.elements.email.value })
      main.innerHTML = '<input name="code" autocomplete="one-time-code"><p role="alert"></p>'
      main.firstChild.addEventListener('input', async ({ target }) => {
        if (target.value.length < 6) return
        const signedIn = await ask('POST', 'attempt', { code: target.value })
        if (!signedIn.ok) return void (main.lastChild.textContent = 'Wrong code')
        if (!signedIn.session) return void fetch('/telemetry', { method: 'POST', body: '{}' })
        ${extra}
        await new Promise(resolve => {
          void fetch(location.pathname, { method: 'POST', headers: { 'next-action': 'a1' }, body: '[]' })
            .then(() => resolve())
        })
        store(signedIn.session.token)
        location.href = '/'
      })
    })
  }
</script>`

interface LabOptions {
  /** What the page does besides, right after the provider's yes. */
  readonly extra?: string
  /** The provider says yes to the code and then knows no session: the client reads none. */
  readonly forgets?: boolean
  /** The app sends whoever has no session cookie from `/` to its sign-in page. */
  readonly guarded?: boolean
  /** The code the provider takes. */
  readonly code?: string
  /** What the provider answers any other code with, instead of an HTTP error; the page then reports it to the app. */
  readonly saysNoWith200?: Readonly<Record<string, unknown>>
}

async function libraryLab(t: TestContext, options: LabOptions = {}) {
  const { extra = '', forgets = false, guarded = false, code = CODE, saysNoWith200 } = options
  let signedIn = false
  const cors = { 'access-control-allow-origin': '*' }
  const session = () => ({ token: SESSION_TOKEN })
  const provider = await routedProvider(t, 'provider-a', (req, body) => {
    const { pathname, searchParams } = new URL(req.url ?? '/', 'https://idp.example.test')
    const known = searchParams.get('client') === CLIENT
    if (`${req.method} ${pathname}` === 'POST /v1/client')
      return { headers: cors, json: { token: CLIENT } }
    if (pathname === '/v1/attempt') {
      const right = known && new URLSearchParams(body).get('code') === code
      signedIn ||= right && !forgets
      if (!right && saysNoWith200 !== undefined) return { headers: cors, json: saysNoWith200 }
      return right
        ? { headers: cors, json: { status: 'complete', session: session() } }
        : { status: 422, headers: cors, json: { errors: [{ code: 'form_code_incorrect' }] } }
    }
    if (pathname === '/v1/sign_ins')
      return { headers: cors, json: { status: 'needs_second_factor', id: 'sia_1' } }
    return { headers: cors, json: { session: known && signedIn ? session() : null } }
  })
  const html = { body: library(provider.origin, extra) }
  const homes: string[] = []
  const app = await signInFlowApp(t, {
    'GET /login': html,
    'GET /': (req: IncomingMessage) => {
      const known = req.headers.cookie?.includes(`app_session=${SESSION_TOKEN}`) === true
      homes.push(known ? 'signed in' : 'signed out')
      return guarded && !known ? { status: 307, headers: { location: '/login' } } : html
    },
  })
  /** What Kovo held back in the last sign-in that worked: the path, and whether it can have made nothing. */
  const heldBack: [string, boolean][] = []
  const signIn = async () => {
    const options = { vendorRoutes: provider.routes, timeoutMs: 8_000 }
    try {
      const { session, heldBack: held } = await signInResultAt(app.origin, options)
      heldBack.splice(
        0,
        Infinity,
        ...held.map(one => [new URL(one.url).pathname, one.makesNothing] as [string, boolean]),
      )
      return session ?? new Error('no session')
    } catch (error) {
      return error instanceof Error ? error : new Error(String(error))
    }
  }
  return { ...app, homes, heldBack, signIn }
}

describe('a page that ends its sign-in with a POST to the app, in Chromium', () => {
  let missing: string | null = null
  before(async () => {
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions(),
      )
      await browser.close()
    } catch (err) {
      missing = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  for (const guarded of [false, true])
    test(`signs in, and no write reaches the app (${guarded ? 'its first page needs a session' : 'its first page is public'})`, async t => {
      if (missing !== null) return t.skip(missing)
      const lab = await libraryLab(t, { guarded })
      const session = await lab.signIn()
      assert.ok(!(session instanceof Error), String(session))
      assert.ok(session.value.includes(`app_session=${SESSION_TOKEN}`), session.value)
      assert.deepEqual(lab.writes, [], 'neither its last step nor the write of the signed-in page')
      assert.deepEqual(new Set(lab.seen), new Set(['landing=refused']))
      assert.equal(lab.homes.at(-1), 'signed in', 'the app itself answered the session')
      assert.deepEqual(lab.heldBack, [
        ['/login', true],
        ['/graphql', false],
      ])
    })

  test('any other write of that page is refused, before its last step and after it', async t => {
    if (missing !== null) return t.skip(missing)
    const write = (name: string) =>
      `say('${name}', fetch('/api/${name}', { method: 'POST', body: '{}' }))`
    const extra = `await ${write('orders')}; setTimeout(() => ${write('second')}, 100)`
    const lab = await libraryLab(t, { extra })
    const session = await lab.signIn()
    assert.ok(!(session instanceof Error), String(session))
    assert.deepEqual(lab.writes, [])
    assert.deepEqual(
      new Set(lab.seen),
      new Set(['orders=refused', 'second=refused', 'landing=refused']),
    )
    // The app's own writes stay a loss, beside the library's.
    assert.deepEqual(
      lab.heldBack.filter(([, makesNothing]) => makesNothing),
      [['/login', true]],
    )
    for (const path of ['/api/orders', '/api/second', '/graphql'])
      assert.ok(
        lab.heldBack.some(held => held[0] === path && !held[1]),
        path,
      )
  })

  test('is no sign-in when the provider then knows no session, and only what Kovo saw is said', async t => {
    if (missing !== null) return t.skip(missing)
    const lab = await libraryLab(t, { forgets: true })
    const failed = await lab.signIn()
    assert.ok(failed instanceof PersonaAuthError, String(failed))
    assert.equal(failed.code, 'AUTH_FAILED')
    assert.match(
      failed.message,
      /^Kovo blocked a request the sign-in page needs, \/login \(its headers/,
    )
    assert.match(failed.message, /the identity provider accepted what Kovo typed/i)
    assert.doesNotMatch(failed.message, /MFA|factor|credentials/i)
    const [blocked] = failed.observation?.blockedRequests ?? []
    assert.deepEqual([blocked?.needed, blocked?.refusedBy], [true, 'write_gate'])
    assert.deepEqual(lab.writes, [])
  })

  test('a code the provider refuses stays a refused code', async t => {
    if (missing !== null) return t.skip(missing)
    const lab = await libraryLab(t, { code: '131313' })
    const failed = await lab.signIn()
    assert.ok(failed instanceof PersonaAuthError, String(failed))
    assert.equal(failed.code, 'MFA_REQUIRED')
    assert.deepEqual([lab.writes, lab.homes], [[], []], 'and the app is not opened again')
  })

  for (const [name, saysNoWith200] of [
    ['refuses the code', { errors: [{ code: 'form_code_incorrect' }], request_id: 'req-1' }],
    ['asks for a code again', { status: 'needs_second_factor', id: 'sia_2' }],
  ] as const)
    test(`a provider that ${name} with status 200 is never said to have accepted it`, async t => {
      if (missing !== null) return t.skip(missing)
      const lab = await libraryLab(t, { code: '131313', saysNoWith200 })
      const failed = await lab.signIn()
      assert.ok(failed instanceof PersonaAuthError, String(failed))
      assert.equal(failed.code, 'AUTH_FAILED')
      assert.match(
        failed.message,
        /Kovo cannot tell whether the identity provider accepted what Kovo typed: it answered without an HTTP error/,
      )
      assert.match(failed.message, /the page still asked for a one-time code/)
      assert.doesNotMatch(failed.message, /(^|\. )The identity provider accepted/)
      assert.deepEqual(lab.writes, [])
    })
})

describe('what the gate remembers of a provider that said yes', () => {
  const [APP, IDP] = ['https://app-a.example', 'https://idp.example.test']
  const SECRET: SignInStepIntent = {
    ...{ kind: 'secret', typed: ACCOUNT.password, account: ACCOUNT.email },
  }
  const MFA: SignInStepIntent = { kind: 'mfa', typed: CODE }
  const IDENTIFIER: SignInStepIntent = { kind: 'identifier', typed: ACCOUNT.email }
  let hops = 0
  const send = async (
    gate: SignInCustodyGate,
    href: string,
    ask: {
      method?: string
      cookie?: string
      body?: unknown
      navigates?: boolean
      /** It calls that function of the app's server. */
      action?: string
    } = {},
    answer: { status?: number; json?: unknown; setsCookie?: boolean } = {},
  ) => {
    const { method = 'POST', cookie, body = {}, navigates = false, action } = ask
    const url = new URL(href, APP)
    const read = method === 'GET'
    const request = await readSignInRequest({
      ...{ id: `last-${++hops}`, method, url },
      destination: url.origin === APP ? 'exact' : 'idp',
      target: navigates ? 'page_navigation' : 'subresource',
      headers: asRawCallerHeaders({
        ...(read ? {} : { 'content-type': 'application/json' }),
        ...(cookie === undefined ? {} : { cookie }),
        ...(action === undefined ? {} : { 'next-action': action }),
      }),
      body: read ? { kind: 'none' } : { kind: 'bytes', bytes: Buffer.from(JSON.stringify(body)) },
      sentBy: 'app_page',
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
    const ruling = await gate.onBeforeRequest(request)
    if (ruling.kind === 'refuse') return ruling
    const { status = 200, json = {}, setsCookie = false } = answer
    const inspected = gate.inspects(request)
    const headers = toLosslessHeaderList({})
    const values = deliveredValues({ url, status, headers, body: JSON.stringify(json) })
    gate.onBeforeResponse(request, {
      ...{ kind: 'answered', status, redirect: null },
      delivery:
        inspected === 'nothing'
          ? { kind: 'not_inspected' }
          : { kind: 'read', setsCookie, values: inspected === 'everything' ? values : [] },
    })
    return ruling
  }
  const typed = (intent: SignInStepIntent) => ({
    body: 'typed' in intent ? { t: intent.typed } : {},
  })
  const JAR = `client_token=${CLIENT}`
  /** The provider knows the browser before anything is typed, as it does when the page loads. */
  const known = async () => {
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    gate.beginAnonymous()
    await send(gate, `${IDP}/client`, {}, { json: { token: CLIENT } })
    return gate
  }
  const yes = { json: { session: { token: SESSION_TOKEN } } }

  for (const intent of [SECRET, MFA])
    test(`its yes to the ${intent.kind}, then a refused write: the step hears of it and the page writes nothing`, async () => {
      const gate = await known()
      await gate.withSubmit(intent, 5, async ({ stopped, over }) => {
        await send(gate, `${IDP}/attempt`, typed(intent), yes)
        assert.deepEqual([stopped.aborted, gate.stoppedAfterProvider()], [false, false])
        for (const path of ['/login', '/login', '/api/orders']) {
          const last = await send(gate, path, { cookie: JAR })
          assert.ok(last.kind === 'refuse', path)
          assert.match(last.reason, /a value an identity provider had given/)
        }
        assert.deepEqual([stopped.aborted, gate.stoppedAfterProvider()], [true, true])
        assert.equal(over.aborted, false, 'the sign-in itself may still leave')
      })
      assert.equal(gate.cameWithProviderYes([SESSION_TOKEN]), true)
      assert.equal(gate.cameWithProviderYes([CLIENT, 'other']), false, 'it had that one before')
      // Opening the app again admits reads alone.
      const again = { method: 'GET', cookie: JAR, navigates: true }
      assert.equal((await send(gate, '/', again)).kind, 'continue')
      assert.equal(gate.stoppedAfterProvider(), false, 'the page is another one')
      const later = `${JAR}; app_session=${SESSION_TOKEN}`
      for (const cookie of [JAR, later])
        assert.equal((await send(gate, '/api/orders', { cookie })).kind, 'refuse')
      await send(gate, `${IDP}/client`, { method: 'GET' }, { json: { token: 'renewed-1' } })
      assert.equal(gate.cameWithProviderYes(['renewed-1']), true, 'what it gives on the way counts')
      gate.markSignedIn()
      assert.equal((await send(gate, '/login', { cookie: later })).kind, 'refuse')
    })

  for (const [name, intent, answer] of [
    ['no', MFA, { status: 422 }],
    ['yes to an account name', IDENTIFIER, yes],
  ] as const)
    test(`its ${name} is no sign-in`, async () => {
      const gate = await known()
      await gate.withSubmit(intent, 5, async ({ stopped }) => {
        await send(gate, `${IDP}/attempt`, typed(intent), answer)
        assert.equal((await send(gate, '/login', { cookie: JAR })).kind, 'refuse')
        assert.equal(stopped.aborted, false)
      })
      assert.equal(gate.stoppedAfterProvider(), false)
      assert.equal(gate.cameWithProviderYes([SESSION_TOKEN, CLIENT]), false)
    })

  test('its yes to the password says nothing of the code after it', async () => {
    const gate = await known()
    await gate.withSubmit(SECRET, 5, async () => {
      await send(gate, `${IDP}/attempt`, typed(SECRET), { json: { pending: 'p-1' } })
      await send(gate, '/telemetry', { cookie: JAR })
      assert.equal(gate.stoppedAfterProvider(), true)
    })
    await gate.withSubmit(MFA, 5, async () => {
      await send(gate, `${IDP}/attempt`, typed(MFA), { status: 422 })
      await send(gate, '/telemetry', { cookie: JAR })
    })
    assert.equal(gate.stoppedAfterProvider(), false)
    assert.equal(gate.cameWithProviderYes(['p-1']), false)
  })

  test('of its refused writes only a call without argument, before the page holds the session, makes nothing', async () => {
    const gate = await known()
    const call = { cookie: `${JAR}; seen=1`, action: 'a1', body: [] }
    const makesNothing = async (ask: Parameters<typeof send>[2], path = '/sign-in?to=%2Fhome') => {
      const ruled = await send(gate, path, ask)
      assert.ok(ruled.kind === 'refuse', path)
      return ruled.makesNothing
    }
    await gate.withSubmit(SECRET, 5, async () => {
      assert.equal(await makesNothing(call), false, 'before the provider said yes')
      await send(gate, `${IDP}/attempt`, typed(SECRET), yes)
      assert.equal(await makesNothing(call), true)
      const { action: _, ...plain } = call
      for (const [what, ask] of Object.entries({
        'an argument': { ...call, body: ['ada'] },
        'an empty argument': { ...call, body: [[]] },
        'the same text as an argument': { ...call, body: ['[]'] },
        'an object': { ...call, body: {} },
        'no server function': plain,
        'the session as a cookie': { ...call, cookie: `${JAR}; app_session=${SESSION_TOKEN}` },
        'another method': { ...call, method: 'PUT' },
      }))
        assert.equal(await makesNothing(ask), false, what)
      assert.equal(await makesNothing(call), true)
      // The app may know who that is by a cookie of its own, which nobody can tell from another.
      await send(gate, '/callback', { method: 'GET', cookie: JAR }, { setsCookie: true })
      assert.equal(await makesNothing(call), false)
    })
  })

  test('a hand-off the app answered is a sign-in at the app, and nothing is opened again', async () => {
    const gate = await known()
    await gate.withSubmit(SECRET, 5, async ({ over }) => {
      await send(gate, `${IDP}/attempt`, typed(SECRET), yes)
      const handOff = { body: { idToken: SESSION_TOKEN } }
      assert.equal((await send(gate, '/api/session', handOff)).kind, 'continue')
      assert.equal(over.aborted, true)
      assert.equal((await send(gate, '/api/session', handOff)).kind, 'refuse', 'a second one')
    })
    assert.equal(gate.stoppedAfterProvider(), false)
  })
})
