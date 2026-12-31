/**
 * A sign-in page that asks its app for something by POST before it shows a control (an RPC, GraphQL or tRPC app): while
 * the browser holds nothing of the account's the page may, and never after. The first part is the production driver, CDP
 * gate and block recorder over a loopback app, with a scripted single-page app for a browser; the rest is the gate alone.
 */
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  SignInCustodyGate,
  type SignInAnswer,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { createSignInBlockRecorder } from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import type { SignInTimers } from '../src/server/boundary/auth/sign-in-page-activity.ts'
import { readSignInRequest } from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { ACCOUNT, SESSION, signInAt } from './helpers/form-login-driver.ts'
import { inFormField } from './helpers/auth-browser-driver-fake.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const JSON_TYPE = { 'content-type': 'application/json' }

interface SpaOptions {
  /** Headers of the page's own reads. */
  readonly headers?: Record<string, string>
  /** Cookies the browser holds before the page opens. */
  readonly held?: readonly string[]
}

/** A browser on a page that shows its form once its two POST reads were answered, and tells CDP of every request. */
function spaBrowser(origin: string, { headers = {}, held = [] }: SpaOptions = {}) {
  type Listener = (value: unknown) => void
  const events = () => {
    const listeners = new Map<string, Listener[]>()
    return {
      on: (event: string, listener: Listener) =>
        void listeners.set(event, [...(listeners.get(event) ?? []), listener]),
      emit: (event: string, value: unknown) => listeners.get(event)?.forEach(on => on(value)),
    }
  }
  const [pageEvents, contextEvents, cdp, own] = [events(), events(), events(), events()]
  const jar = new Map(held.map(value => ['sid', value]))
  const typed = new Map<string, string>()
  const paused = new Map<string, (left: boolean) => void>()
  const waiting = new Set<() => void>()
  let [hops, shows, signedIn] = [0, false, false]

  const ask = async (path: string, body: string): Promise<boolean> => {
    const url = origin + path
    const cookie = [...jar].map(pair => pair.join('=')).join('; ')
    const sent = {
      ...JSON_TYPE,
      ...(path === '/api/login' ? {} : headers),
      ...(cookie && { cookie }),
    }
    const request = {
      ...{ url: () => url, method: () => 'POST', resourceType: () => 'fetch', frame: () => null },
      ...{ headers: () => sent, allHeaders: async () => sent, postData: () => body },
      ...{ isNavigationRequest: () => false, postDataBuffer: () => Buffer.from(body) },
    }
    const say = (event: string, value: unknown) => {
      pageEvents.emit(event, value)
      contextEvents.emit(event, value)
    }
    say('request', request)
    const id = `hop-${++hops}`
    own.emit('Network.requestWillBeSent', { requestId: id, request: { url, method: 'POST' } })
    const pause = (answer: object) => {
      const { promise, resolve: told } = Promise.withResolvers<boolean>()
      paused.set(id, told)
      const postDataEntries = [{ bytes: Buffer.from(body).toString('base64') }]
      cdp.emit('Fetch.requestPaused', {
        ...{ requestId: id, networkId: id, frameId: 'main', resourceType: 'Fetch', ...answer },
        request: { url, method: 'POST', headers: sent, hasPostData: true, postDataEntries },
      })
      return promise
    }
    if (!(await pause({}))) {
      say('requestfailed', request)
      return false
    }
    const res = await fetch(url, { method: 'POST', headers: sent, body })
    const [text, answered] = [await res.text(), Object.fromEntries(res.headers)]
    own.emit('Network.responseReceivedExtraInfo', { requestId: id, headers: answered })
    const responseHeaders = Object.entries(answered).map(([name, value]) => ({ name, value }))
    if (!(await pause({ responseStatusCode: res.status, responseHeaders }))) return false
    for (const line of res.headers.getSetCookie()) {
      const pair = line.split(';')[0] ?? ''
      jar.set(pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1))
    }
    say('response', {
      ...{ url: () => url, status: () => res.status, request: () => request, frame: () => null },
      ...{ headers: () => answered, allHeaders: async () => answered, text: async () => text },
    })
    say('requestfinished', request)
    return res.ok
  }
  const changed = () => {
    for (const look of waiting) look()
  }
  const load = async () => {
    const read = await Promise.all([ask('/api/auth.info', '{}'), ask('/api/auth.config', '{}')])
    shows = read.every(Boolean)
    changed()
  }
  const submit = async () => {
    signedIn = await ask('/api/login', JSON.stringify(Object.fromEntries(typed)))
    changed()
    // The page the sign-in lands on writes at once.
    await ask('/api/presence', '{}')
  }
  const locator = (selector: string) => {
    const field = ['password', 'email'].find(name => selector.includes(`type="${name}"`))
    const shown = () => field !== undefined && shows && !signedIn
    const self = {
      ...{ first: () => self, and: () => self, filter: () => self },
      count: async () => (shown() ? 1 : 0),
      isVisible: async () => shown(),
      waitFor: ({ state, timeout }: { state: string; timeout: number }) =>
        new Promise<void>((done, fail) => {
          const look = () => {
            if (shown() !== (state === 'visible')) return
            clearTimeout(timer)
            waiting.delete(look)
            done()
          }
          const timer = setTimeout(() => (waiting.delete(look), fail(new Error(state))), timeout)
          timer.unref()
          waiting.add(look)
          look()
        }),
      ...inFormField,
      fill: async (value: string) => void typed.set(field ?? '', value),
      ...{ click: submit, press: submit },
    }
    return self
  }
  const page = {
    ...{ on: pageEvents.on, locator, url: () => `${origin}/${signedIn ? 'home' : 'login'}` },
    goto: async () => (void load(), null),
    ...{ waitForTimeout: async () => {}, waitForLoadState: async () => {} },
    ...{ getByRole: () => fakeRoleButtons(), mainFrame: () => null, frames: () => [] },
    ...{ evaluate: async () => [], close: async () => {} },
  }
  const send = async (method: string, { requestId = '' }: { requestId?: string } = {}) => {
    if (method.startsWith('Fetch.continue')) paused.get(requestId)?.(true)
    if (method === 'Fetch.failRequest') paused.get(requestId)?.(false)
    return method === 'Target.getTargetInfo' ? { targetInfo: { targetId: 'main' } } : {}
  }
  const context = {
    ...{ route: async () => {}, addInitScript: async () => {}, routeWebSocket: async () => {} },
    ...{ on: contextEvents.on, newPage: async () => page, close: async () => {} },
    browser: () => ({
      newBrowserCDPSession: async () => ({ send, on: cdp.on, detach: async () => {} }),
    }),
    newCDPSession: async () => ({ send, on: own.on }),
    storageState: async () => ({ cookies: [], origins: [] }),
    cookies: async () =>
      [...jar].map(([name, value]) => ({
        ...{ name, value, domain: new URL(origin).hostname, path: '/', expires: -1 },
        ...{ httpOnly: true, secure: false, sameSite: 'Lax' },
      })),
  }
  return async () =>
    ({
      newContext: async () => context,
      close: async () => {},
    }) as unknown as AuthBrowserDriver
}

/** Every quiet window is over at once: the page above answers its driver only when it is done. */
const timers: SignInTimers = {
  schedule: (_ms, fire) => {
    const timer = setImmediate(fire)
    return { dispose: () => clearImmediate(timer) }
  },
}
const READS = ['/api/auth.info', '/api/auth.config']

describe('a sign-in page that posts for its configuration before it shows a form', () => {
  const app = (t: Parameters<typeof signInFlowApp>[0]) =>
    signInFlowApp(t, {
      'POST /api/auth.info': { json: { user: null } },
      'POST /api/auth.config': { json: { providers: ['email'] } },
      'POST /api/login': { json: { ok: true }, headers: SESSION },
    })
  const drive = (origin: string, options: SpaOptions, timeoutMs: number) =>
    signInAt(origin, { timeoutMs, timers, launchBrowser: spaBrowser(origin, options) })
  async function refused(origin: string, options: SpaOptions) {
    const failed = await drive(origin, options, 100)
    assert.ok(failed instanceof PersonaAuthError, String(failed))
    const { observation } = failed
    assert.ok(observation)
    return { message: failed.message, observation }
  }

  test('signs in, and the page it lands on still writes nothing', async t => {
    const { origin, writes } = await app(t)
    const session = await drive(origin, {}, 5_000)
    assert.ok(!(session instanceof Error), String(session))
    assert.match(session.value, /sid=loopback_session_/)
    assert.deepEqual(writes.slice(0, 2).sort(), READS.map(path => `POST ${path}`).sort())
    assert.deepEqual(writes.slice(2), ['POST /api/login'])
  })

  for (const [name, options, reason] of [
    ['signs them with a credential header', { headers: { 'x-api-key': 'k-1' } }, /"x-api-key"/],
    ['runs in a browser that holds a session', { held: ['held-1'] }, /no sign-in step was/],
  ] as const satisfies readonly (readonly [string, SpaOptions, RegExp])[])
    test(`that ${name}: none leaves, and the failure lists each one`, async t => {
      const { origin, writes } = await app(t)
      const { message, observation } = await refused(origin, options)
      assert.deepEqual(writes, [])
      assert.match(
        message,
        /^Kovo's sign-in browser refused 2 requests the page sent before it showed a sign-in control\. Could not locate/,
      )
      const { blockedRequests } = observation
      const listed = blockedRequests.map(({ url, needed }) => [url, needed])
      assert.deepEqual(
        listed,
        READS.map(path => [origin + path, true]),
        'the page then showed no control, so it needed them',
      )
      for (const blocked of blockedRequests) {
        assert.match(blocked.reason, reason)
        assert.match(blocked.reason, /so the POST was not sent$/)
      }
      const observed = pathToFileURL(
        resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'),
      )
      const cli = await import(observed.href)
      const said = cli.parseSignInObservation(JSON.parse(JSON.stringify(observation)))
      assert.deepEqual(said.blockedRequests, blockedRequests, 'data.check.signIn has them')
    })
})

describe('the gate alone', () => {
  const [APP, IDP] = ['https://app-a.example', 'https://idp.example.test']
  const SECRET: SignInStepIntent = {
    ...{ kind: 'secret', typed: ACCOUNT.password, account: ACCOUNT.email },
  }
  let hops = 0
  interface Ask {
    readonly method?: string
    readonly headers?: Record<string, string>
    readonly body?: unknown
    readonly target?: 'page_navigation' | 'foreign_navigation' | 'subresource'
  }
  const request = (path: string, ask: Ask = {}) => {
    const { method = 'POST', headers = {}, body = {}, target = 'subresource' } = ask
    const url = new URL(path, APP)
    const bytes = Buffer.from(JSON.stringify(body))
    return readSignInRequest({
      ...{ id: `hop-${++hops}`, method, url, target },
      destination: url.origin === APP ? 'exact' : 'idp',
      headers: asRawCallerHeaders({ ...JSON_TYPE, ...headers }),
      body: method === 'GET' ? { kind: 'none' } : { kind: 'bytes', bytes },
      sentBy: 'app_page',
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
  }
  const anonymous = () => {
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    gate.beginAnonymous()
    return gate
  }
  const ruling = async (gate: SignInCustodyGate, path: string, ask?: Ask) =>
    await gate.onBeforeRequest(await request(path, ask))
  const refusal = async (gate: SignInCustodyGate, path: string, ask?: Ask) => {
    const ruled = await ruling(gate, path, ask)
    assert.ok(ruled.kind === 'refuse', `${path} left`)
    return ruled
  }
  const read = (values: readonly string[]): SignInAnswer => ({
    ...{ kind: 'answered', status: 200, redirect: null },
    delivery: { kind: 'read', setsCookie: false, values },
  })
  const turn = () => new Promise(done => setImmediate(done))

  test('an empty browser lets any number leave, but none that is signed or navigates', async () => {
    const gate = anonymous()
    assert.equal(gate.allowsPlaintextWriteNow(), true)
    for (const path of READS) assert.equal((await ruling(gate, path)).kind, 'continue')
    const keyed = await refusal(gate, '/api/any', { headers: { authorization: 'Bearer k-1' } })
    assert.match(keyed.reason, /credential header \("authorization"\)/)
    const framed = await refusal(gate, '/poll', { target: 'foreign_navigation' })
    assert.match(framed.reason, /nothing shows that the sign-in page itself sent it/)
    const itself = await refusal(gate, '/logout', { target: 'page_navigation' })
    assert.match(itself.reason, /a form that Kovo had not pressed/)
  })

  test('a browser nobody saw to be empty lets none leave', async () => {
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    assert.equal(gate.allowsPlaintextWriteNow(), false)
    const { reason, lostSignIn } = await refusal(gate, READS[0]!, { headers: { cookie: 'sid=1' } })
    assert.deepEqual([reason, lostSignIn], ['no sign-in step was under way', null])
  })

  test('it ends for good with what the host types, a step, or an identity provider', async () => {
    const endings: Record<string, (gate: SignInCustodyGate) => Promise<unknown>> = {
      typing: async gate => gate.beforeTyping(),
      'a step': gate => gate.withSubmit(SECRET, 5, async () => undefined),
      'going to a provider': gate =>
        ruling(gate, `${IDP}/authorize`, { method: 'GET', target: 'page_navigation' }),
      'writing to a provider': gate => ruling(gate, `${IDP}/session`),
      'the end of the sign-in': async gate => gate.markSignedIn(),
    }
    for (const [name, end] of Object.entries(endings)) {
      const gate = anonymous()
      await end(gate)
      assert.equal((await ruling(gate, READS[0]!)).kind, 'refuse', name)
      assert.equal(gate.allowsPlaintextWriteNow(), false, name)
      assert.throws(() => gate.beginAnonymous(), /only before it starts/, name)
    }
  })

  test('a value an earlier answer gave, of the app or a provider, signs no write between steps', async () => {
    const gate = anonymous()
    await gate.withSubmit(SECRET, 5, async () => {
      const hashed = await request('/api/login', { body: { hash: 'c0ffee' } })
      assert.equal((await gate.onBeforeRequest(hashed)).kind, 'continue')
      gate.onBeforeResponse(hashed, read(['t0k3nabc']))
    })
    const order = await refusal(gate, '/orders', { headers: { 'x-custom-auth': 't0k3nabc' } })
    assert.equal(order.evidence, true, 'the session is still captured')

    const loaded = anonymous()
    const config = await request(`${IDP}/config`, { method: 'GET' })
    assert.equal((await loaded.onBeforeRequest(config)).kind, 'continue')
    loaded.onBeforeResponse(config, read(['idp-key-1']))
    const { reason } = await refusal(loaded, '/any', { headers: { 'x-any': 'idp-key-1' } })
    assert.match(reason, /an identity provider had given/)
    assert.equal((await ruling(loaded, READS[0]!)).kind, 'continue', 'its script is nobody yet')
  })

  test('one still under way is let through the proxy, and the sign-in waits for its answer', async () => {
    const gate = anonymous()
    const slow = await request(READS[0]!)
    assert.equal((await gate.onBeforeRequest(slow)).kind, 'continue')
    gate.beforeTyping()
    assert.equal(gate.allowsPlaintextWriteNow(), true)
    await gate.withSubmit(SECRET, 5, async () => {
      let left = false
      const body = { password: ACCOUNT.password }
      const signIn = ruling(gate, '/api/login', { body }).then(ruled => {
        left = ruled.kind === 'continue'
      })
      await turn()
      assert.equal(left, false, 'it could still take the cookies the sign-in sets')
      gate.onBeforeResponse(slow, read([]))
      await signIn
      assert.equal(left, true)
    })
  })
})

test('a refused write stays listed after the control it came from led nowhere, as a background one', () => {
  const blocks = createSignInBlockRecorder()
  const announce = { url: () => 'http://app-a:3000/api/start', resourceType: () => 'fetch' }
  blocks.attach({
    on: (_event: string, listener: (request: unknown) => void) => listener(announce),
  } as unknown as Parameters<typeof blocks.attach>[0])
  const refuse = (query: string, lostSignIn: boolean) =>
    blocks.onRefusedWrite({
      ...{ kind: 'write', method: 'POST' },
      ...{ url: `http://app-a:3000/api/start${query}`, origin: 'http://app-a:3000' },
      ...{ code: 'scope_denied', reason: 'why', lostSignIn, makesNothing: false },
    })
  const undo = blocks.checkpoint()
  refuse('?n=1', false)
  refuse('', true)
  assert.deepEqual(
    blocks.blockedRequests([]).map(({ needed }) => needed),
    [true],
  )
  // A sign-in that worked names it, without what it hides, but nothing of another origin or that the page got past.
  let past = false
  const service = 'https://service.example.test'
  blocks.onRefusedWrite({
    ...{ kind: 'at_service', method: 'PUT', url: `${service}/me/secret-1?t=secret-1` },
    ...{ origin: service, code: 'scope_denied', reason: 'no secret-1', lostSignIn: false },
    makesNothing: false,
    gotPast: () => past,
  })
  const url = 'http://app-a:3000/api/start'
  const start = { method: 'POST', url, reason: 'why', makesNothing: false, toOwnPage: false }
  const heldBack = (of: string) => blocks.heldBack(['secret-1'], origin => origin.startsWith(of))
  assert.deepEqual(heldBack('http://'), [start])
  assert.deepEqual(heldBack('http'), [
    start,
    {
      method: 'PUT',
      url: `${service}/me/[redacted]`,
      reason: 'no [redacted]',
      makesNothing: false,
      toOwnPage: false,
    },
  ])
  past = true
  assert.deepEqual(heldBack('http'), [start])
  undo()
  assert.deepEqual(heldBack('http'), [])
  const [listed, ...more] = blocks
    .blockedRequests([])
    .filter(({ url }) => !url?.startsWith(service))
  assert.deepEqual(
    [listed?.url, listed?.needed, listed?.reason, more.length],
    [...['http://app-a:3000/api/start', false, 'why', 0]],
  )
})

test('a held back write that makes nothing never hides another one to the same address', () => {
  const url = 'http://app-a:3000/sign-in'
  for (const order of [
    [true, false],
    [false, true],
  ]) {
    const blocks = createSignInBlockRecorder()
    for (const makesNothing of order)
      blocks.onRefusedWrite({
        ...{ kind: 'write', method: 'POST', url, origin: 'http://app-a:3000' },
        ...{ code: 'scope_denied', reason: 'why', lostSignIn: true, makesNothing },
      })
    assert.deepEqual(
      blocks.heldBack([], () => true),
      order.map(makesNothing => ({
        ...{ method: 'POST', url, reason: 'why', makesNothing, toOwnPage: false },
      })),
    )
  }
})

test('only a page the sign-in went on to is one that asks its own address, and only by a script', () => {
  const APP = 'http://app-a:3000'
  const heldBackAt = (path: string, resourceType: string, goesOn: boolean) => {
    const blocks = createSignInBlockRecorder()
    const listeners = new Map<string, (event: unknown) => void>()
    const on = (event: string, listener: (event: unknown) => void) => listeners.set(event, listener)
    blocks.attachWindows({ on } as unknown as Parameters<typeof blocks.attachWindows>[0])
    const url = `${APP}${path}`
    blocks.attach({
      on: (_event: string, listener: (request: unknown) => void) =>
        listener({ url: () => url, resourceType: () => resourceType }),
    } as unknown as Parameters<typeof blocks.attach>[0])
    const opens = (to: string) => {
      const frame = () => ({ parentFrame: () => null })
      const request = { url: () => APP + to, isNavigationRequest: () => true, frame }
      listeners.get('request')?.(request)
      const answer = { request: () => request, url: request.url, headers: () => ({}) }
      listeners.get('response')?.({ ...answer, status: () => 200 })
    }
    const opened = blocks.openPage()
    opens('/login')
    opened({ kind: 'answered', status: 200 })
    if (goesOn) opens('/home')
    blocks.onRefusedWrite({
      ...{ kind: 'write', method: 'POST', url, origin: APP, code: 'scope_denied', reason: 'why' },
      ...{ lostSignIn: true, makesNothing: false },
    })
    return blocks.heldBack([], () => true).map(({ toOwnPage }) => toOwnPage)
  }
  assert.deepEqual(heldBackAt('/home', 'fetch', true), [true])
  assert.deepEqual(heldBackAt('/home', 'document', true), [false], 'a form that submits itself')
  assert.deepEqual(heldBackAt('/api/records', 'fetch', true), [false])
  assert.deepEqual(heldBackAt('/login', 'fetch', true), [false], 'the page had gone on')
  assert.deepEqual(heldBackAt('/login', 'fetch', false), [false], 'the sign-in page itself')
})
