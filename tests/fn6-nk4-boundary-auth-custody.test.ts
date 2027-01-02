/**
 * Boundary auth custody: each confirming case beside the clean twin that must stay refused.
 *  - redirect liveness: a dead session bounced to a page nobody recorded is found by its anonymous control alone;
 *  - credential grammars: signed cookies and `id|secret` bearers are credentials, plain data is not;
 *  - token replay: a target may refuse a missing and a forged bearer differently, a public page confirms nothing;
 *  - token carriers and sources: a JSON login's refresh reads and sends its token the way the login did;
 *  - pasted cookies, session headers of a sign-in by hand, and an operator-declared refresh URL.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { createAuthWireObserver } from '../src/server/boundary/auth/auth-wire-observer.ts'
import { CaptureEscrowStore } from '../src/server/boundary/auth/browser-session-auth-escrow.ts'
import { bearerOf } from '../src/server/boundary/auth/auth-credential-codec.ts'
import {
  traceCredentialProvenance,
  type CapturedExchange,
} from '../src/server/boundary/auth/credential-provenance.ts'
import { challengedTokenScheme } from '../src/server/boundary/auth/http-auth-challenge.ts'
import { settleInteractiveSessionHeaders } from '../src/server/boundary/auth/interactive-session-headers.ts'
import { issuedSessionHeaders } from '../src/server/boundary/auth/issued-session-headers.ts'
import type { SignInPass } from '../src/server/boundary/auth/issued-session-custody.ts'
import {
  admittedRefreshTuples,
  isRefreshRequestAllowed,
  type CustodyEvent,
} from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  discoverLoginTokenCandidates,
  selectLoginToken,
} from '../src/server/boundary/auth/persona-token-discovery.ts'
import {
  classifyLivenessProbe,
  detectSessionExpiry,
} from '../src/server/boundary/auth/session-liveness.ts'
import { observeWireBearer } from '../src/server/boundary/auth/session-wire-truth.ts'
import {
  buildPersonaHeader,
  captureDocumentOf,
  createBrowserSessionPersona,
  createProjectPersona,
  decodeCapture,
  readProjectPersonaLoginConfig,
  resolveRunPersonas,
  scopeToPersona,
  updateBrowserSessionPersona,
  type ResolvedPersona,
} from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { Store } from '../src/server/store.ts'
import { ok } from '../src/server/core/fx/result.ts'
import {
  egressVerdict,
  interactivePolicy,
  refreshPolicy,
} from './helpers/auth-origin-policy-helpers.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const APP = requireCanonicalOrigin('https://app.nk4.example')
const API = requireCanonicalOrigin('https://api.nk4.example')
const IDP = 'https://idp.nk4-auth.example'
const OPAQUE = 'q7Hk2mZp9XwL4vRt8NcY3bFs'

// ---------------------------------------------------------------------------
// Unattributed redirects
// ---------------------------------------------------------------------------

test('a redirect to no recorded login page is unattributed, never an expiry by itself', () => {
  const redirect = { status: 302, headers: { location: '/welcome' }, requestOrigin: APP }
  assert.deepEqual(detectSessionExpiry(redirect), {
    expired: false,
    reason: null,
    inconclusive: 'unattributed_redirect',
    redirectTarget: `${APP}/welcome`,
  })
  // The browser refresh has no anonymous control, so its verdict is what it was.
  assert.deepEqual(
    classifyLivenessProbe(
      { status: 302, location: '/welcome' },
      { verifyMethod: 'GET', verifyPath: '/home', requestOrigin: APP },
    ),
    { status: 'inconclusive', reason: 'unexpected_status' },
  )
})

/** A broker whose persona has no recorded login page; `answer` decides from the path and whether the token is live. */
function redirectBroker(
  t: TestContext,
  answer: (path: string, token: string | null) => { status: number; location?: string },
) {
  const persona: ResolvedPersona = {
    ...{ id: 'persona-a', handle: 'principal_a', roleLabel: 'member', originAllowlist: [APP] },
    ...{ authKind: 'login', headerName: null, secret: 'pw', canaryMarkers: [] },
    loginConfig: { adapter: 'browser_session' } as PersonaLoginConfig,
    session: { headerType: 'bearer', value: 'token-generation-1', adapterUsed: 'browser_session' },
  }
  const sent: Array<{ path: string; token: string | null }> = []
  const counts = { reauth: 0 }
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    reauth: async () => {
      counts.reauth += 1
      const value = `token-generation-${counts.reauth + 1}`
      persona.session = { headerType: 'bearer', value, adapterUsed: 'browser_session' }
      return { kind: 'refreshed' } as const
    },
    transport: async (url, _address, _signal, options) => {
      const headers = new Headers(options?.headers as Record<string, string>)
      const token = bearerOf(headers.get('authorization'))
      sent.push({ path: url.pathname, token })
      const { status, location } = answer(url.pathname, token)
      return {
        status,
        headers: { 'content-type': 'text/html', ...(location ? { location } : {}) },
        body: status === 200 ? '<html>page</html>' : '',
      }
    },
  })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    ...{ origin: APP, tier: 2, allowLocalLab: false, maxRpsPerOrigin: 50 },
    canRead: origin => origin === APP,
    audit: () => {},
    personas: new Map([['principal_a', persona]]),
  }
  const get = (pathAndQuery: string) =>
    broker.executeHttp(
      {
        ...{ origin: APP, method: 'GET', pathAndQuery, persona: 'principal_a' },
        ...{ hopCustody: 'host_choreography', followRedirects: false },
        egress: { plane: 'script_http', roundId: null },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  return { get, sent, counts }
}

test('a dead session bounced exactly like a signed-out visitor is signed in again', async t => {
  let live = 'token-generation-1'
  const { get, counts } = redirectBroker(t, (_path, token) =>
    token === live ? { status: 200 } : { status: 302, location: '/x/entry' },
  )
  assert.equal((await get('/dashboard')).status, 200)
  live = 'token-generation-2'
  assert.equal((await get('/dashboard')).status, 200, 'retried with the renewed session')
  assert.equal(counts.reauth, 1)
})

test('clean twin: a live session redirected elsewhere than a signed-out visitor is never signed in again', async t => {
  let finished = false
  const { get, sent, counts } = redirectBroker(t, (_path, token) => {
    if (token === null) return { status: 302, location: '/x/entry' }
    return finished ? { status: 302, location: '/next-step' } : { status: 200 }
  })
  assert.equal((await get('/wizard')).status, 200)
  finished = true
  assert.equal((await get('/wizard')).status, 302)
  assert.equal(counts.reauth, 0)
  assert.equal(sent.filter(({ token }) => token === null).length, 1, 'one anonymous control')
})

test('clean twin: a redirect on a template never seen allowed is not probed at all', async t => {
  const { get, sent, counts } = redirectBroker(t, () => ({ status: 302, location: '/x/entry' }))
  assert.equal((await get('/never-seen')).status, 302)
  assert.equal(sent.length, 1)
  assert.equal(counts.reauth, 0)
})

// ---------------------------------------------------------------------------
// Cookie and bearer grammars
// ---------------------------------------------------------------------------

const cookieLogin = (value: string): CapturedExchange[] => [
  {
    requestBody: { kind: 'empty' },
    ...{ method: 'POST', url: `${APP}/login`, requestHeaders: {}, status: 200 },
    responseHeaders: { 'set-cookie': `sid=${value}; Path=/; HttpOnly` },
  },
  {
    requestBody: { kind: 'empty' },
    ...{ method: 'GET', url: `${APP}/me`, requestHeaders: { cookie: `sid=${value}` } },
    ...{ status: 200, responseHeaders: {} },
  },
]

test('signed, percent-encoded and sealed cookies trace to the login that minted them', () => {
  for (const value of [
    's%3Aq7Hk2mZp9XwL4vRt8NcY3bFs.Zk4vQ9sLw2Xn7Rb1',
    'eyJpdiI6Ik1qZz09Iiwi%3D%3Dq7Hk2mZp9X',
    'Fe26.2**0f1e2d3c4b5a*q7Hk2mZp9XwL4vRt*8NcY3bFs',
    's:q7Hk2mZp9XwL4vRt8NcY3bFs.Zk4vQ9sLw2Xn7Rb1',
  ])
    assert.deepEqual(
      traceCredentialProvenance(cookieLogin(value)).links.map(({ minter, source }) => [
        minter.path,
        source.kind,
      ]),
      [['/login', 'set_cookie']],
      value,
    )
})

test('clean twin: short, wordy and never-sent cookies trace to nothing', () => {
  for (const value of [
    'en%2DUS',
    'theme%3Ddark%3Blayout%3Dwide',
    'https%3A%2F%2Fapp.nk4.example%2Fitems%2F42',
    '0000000000000000000000',
  ])
    assert.equal(traceCredentialProvenance(cookieLogin(value)).links.length, 0, value)
  const [login] = cookieLogin('s%3Aq7Hk2mZp9XwL4vRt8NcY3bFs.Zk4vQ9sLw2Xn7Rb1')
  assert.equal(traceCredentialProvenance([login!]).links.length, 0)
})

test('an id|secret bearer is discovered and observed whole; a timestamp or a cookie-only value is not', () => {
  const piped = `42|${OPAQUE}`
  const { candidates } = discoverLoginTokenCandidates({
    ...{ token: piped, at: '2026-12-08T10:00:00.123Z', sealed: `s%3A${OPAQUE}` },
  })
  assert.deepEqual(
    candidates.map(({ value }) => value),
    [piped],
  )
  assert.equal(bearerOf(`Bearer ${piped}`), piped)
  assert.equal(bearerOf(`Token ${piped}`), null)
  assert.equal(bearerOf('Bearer a|b c'), null)
  const sink = new Map<string, Record<string, string>>()
  observeWireBearer(sink, `${API}/me`, { authorization: `Bearer ${piped}` }, () => true)
  assert.deepEqual(sink.get(API), { Authorization: `Bearer ${piped}` })
})

test('an id|secret decoy keeps its segments, so a format check never refuses it for its shape', async () => {
  const piped = `42|${OPAQUE}`
  const decoys: string[] = []
  const verdict = await selectLoginToken(discoverLoginTokenCandidates({ token: piped }), {
    hasCookieSession: false,
    probe: async bearer => {
      if (bearer === piped) return { status: 200, body: 'me' }
      if (bearer !== null) decoys.push(bearer)
      return { status: 401, body: 'denied' }
    },
  })
  assert.equal(verdict.token?.value, piped)
  assert.equal(decoys.length, 2)
  for (const decoy of decoys) {
    const [id = '', secret = '', ...rest] = decoy.split('|')
    assert.match(id, /^\d\d$/)
    assert.equal(secret.length, OPAQUE.length)
    assert.notEqual(secret, OPAQUE)
    assert.equal(rest.length, 0)
  }
})

// ---------------------------------------------------------------------------
// Replay controls
// ---------------------------------------------------------------------------

interface ReplayTarget {
  readonly none: number
  readonly forged: readonly [before: number, after: number]
  readonly valid: number
  readonly bodies?: { readonly none?: string; readonly forged?: string; readonly valid?: string }
}

/** The verdict on one opaque value against a target that answers as described. */
async function replayVerdict({ none, forged, valid, bodies = {} }: ReplayTarget) {
  let decoys = 0
  const { verdict } = await selectLoginToken(discoverLoginTokenCandidates({ token: OPAQUE }), {
    hasCookieSession: false,
    probe: async bearer => {
      if (bearer === null) return { status: none, body: bodies.none ?? 'none' }
      if (bearer === OPAQUE) return { status: valid, body: bodies.valid ?? 'member home' }
      return { status: forged[decoys++ === 0 ? 0 : 1], body: bodies.forged ?? 'forged' }
    },
  })
  return verdict
}

test('a missing and a forged bearer refused with different 4xx still confirm the real one', async () => {
  for (const status of [401, 403, 422])
    assert.equal(
      await replayVerdict({ none: 401, forged: [status, status], valid: 200 }),
      'confirmed',
      String(status),
    )
  // Optional auth: signed out the page is public, and the member's page is another document.
  assert.equal(
    await replayVerdict({
      ...{ none: 200, forged: [401, 401], valid: 200 },
      bodies: { none: 'public home', valid: 'member home' },
    }),
    'confirmed',
  )
})

test('clean twins: public, unverified, throttled and drifting targets confirm nothing', async () => {
  const same = { none: 'public home', valid: 'public home', forged: 'public home' }
  const refused: Record<string, ReplayTarget> = {
    'optional auth, same public page': { none: 200, forged: [401, 401], valid: 200, bodies: same },
    'any well-formed bearer accepted': { none: 401, forged: [200, 200], valid: 200 },
    'throttled decoys': { none: 401, forged: [429, 429], valid: 200 },
    'throttled baseline': { none: 429, forged: [401, 401], valid: 200 },
    'failing baseline': { none: 503, forged: [401, 401], valid: 200 },
    'decoys refused differently': { none: 401, forged: [403, 422], valid: 200 },
    'closing decoy accepted': { none: 401, forged: [403, 200], valid: 200 },
  }
  for (const [label, target] of Object.entries(refused))
    assert.equal(await replayVerdict(target), 'ambiguous', label)
})

// ---------------------------------------------------------------------------
// JSON logins: carrier and source
// ---------------------------------------------------------------------------

function openStore(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-nk4-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'NK4',
    seeds: [APP, API],
  })
  return { storage, projectId }
}

/** Signs a JSON persona in against `app`; `session()` reads what the vault stored. */
async function jsonLogin(
  t: TestContext,
  loginConfig: Partial<PersonaLoginConfig>,
  app: (path: string, headers: Headers) => Response,
) {
  const { storage, projectId } = openStore(t)
  const { id } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'principal_a', roleLabel: 'Member' },
    ...{ originAllowlist: [APP], authKind: 'login', secret: 'Password!31', canaryMarkers: [] },
    loginConfig: {
      adapter: 'json',
      email: 'a@nk4.example',
      loginUrl: `${APP}/api/login`,
      refreshUrl: `${APP}/api/refresh`,
      verifyPath: '/api/me',
      ...loginConfig,
    },
  })
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input))
      return app(url.pathname, new Headers(init?.headers))
    },
  })
  t.after(() => manager.stopAll())
  const result = succeeded(await manager.authenticatePersona(storage, projectId, id))
  const persona = () => resolveRunPersonas(storage, projectId, [id]).get('principal_a')!
  return { result, headers: () => buildPersonaHeader(persona(), APP) }
}

const denied = (challenge: string) =>
  new Response('denied', { status: 401, headers: { 'www-authenticate': challenge } })

test('a token goes under the scheme the app challenges for, and stays there when it rotates', async t => {
  let current = OPAQUE
  const { result, headers } = await jsonLogin(t, {}, (path, sent) => {
    if (path === '/api/login') return Response.json({ key: current, refresh_token: 'refresh-1' })
    if (path === '/api/refresh') {
      current = 'Z3n8Wq1Lx6Rv0Tk5Hm2Yp7Jc'
      return Response.json({ key: current })
    }
    return sent.get('authorization') === `Token ${current}`
      ? Response.json({ me: 'a' })
      : denied('Basic realm="x", Token')
  })
  assert.equal(result.headerType, 'header')
  assert.deepEqual({ ...headers() }, { Authorization: `Token ${OPAQUE}` })
  succeeded(await result.refresh!())
  assert.deepEqual({ ...headers() }, { Authorization: `Token ${current}` })
  assert.notEqual(current, OPAQUE)
})

test('a declared token header is replayed, stored and rotated bare in that header', async t => {
  let current = OPAQUE
  const { result, headers } = await jsonLogin(
    t,
    { tokenCarrier: { kind: 'header', name: 'x-app-token' } },
    (path, sent) => {
      if (path === '/api/login') return Response.json({ key: current, refresh_token: 'refresh-1' })
      if (path === '/api/refresh') return Response.json({ key: (current = `${OPAQUE}2`) })
      return sent.get('x-app-token') === current ? Response.json({ me: 'a' }) : denied('Bearer')
    },
  )
  assert.deepEqual({ ...headers() }, { 'x-app-token': OPAQUE })
  succeeded(await result.refresh!())
  assert.deepEqual({ ...headers() }, { 'x-app-token': `${OPAQUE}2` })
})

test('clean twin: a trace id no scheme signs in with is refused under the challenged scheme too', async t => {
  await assert.rejects(
    jsonLogin(t, {}, path =>
      path === '/api/login' ? Response.json({ trace: OPAQUE }) : denied('Token'),
    ),
    /none could be confirmed/,
  )
})

test('only one unambiguous token scheme is read from a challenge', () => {
  const scheme = (value: string) => challengedTokenScheme({ 'www-authenticate': value })
  assert.equal(scheme('Token'), 'Token')
  assert.equal(scheme('Token realm="api", Bearer error="invalid_token"'), 'Bearer')
  assert.equal(scheme('Basic realm="Token, please"'), null)
  assert.equal(scheme('Token, ApiKey'), null)
  assert.equal(scheme('To ken "'), null)
})

test('a bearer issued in the Authorization response header is refreshed from that header', async t => {
  let issued = OPAQUE
  const { result, headers } = await jsonLogin(t, {}, path => {
    if (path === '/api/refresh') issued = 'Z3n8Wq1Lx6Rv0Tk5Hm2Yp7Jc'
    const body = path === '/api/login' ? { refresh_token: 'refresh-1' } : { ok: true }
    return Response.json(body, { headers: { authorization: `Bearer ${issued}` } })
  })
  succeeded(await result.refresh!())
  assert.notEqual(issued, OPAQUE)
  assert.deepEqual({ ...headers() }, { Authorization: `Bearer ${issued}` })
})

test('clean twin: a refresh without that header fails closed, whatever its body calls a token', async t => {
  const { result, headers } = await jsonLogin(t, {}, path =>
    path === '/api/login'
      ? Response.json(
          { refresh_token: 'refresh-1' },
          { headers: { authorization: `Bearer ${OPAQUE}` } },
        )
      : Response.json({ access_token: 'Z3n8Wq1Lx6Rv0Tk5Hm2Yp7Jc' }),
  )
  await assert.rejects(
    result.refresh!().then(succeeded) as Promise<unknown>,
    /missing access token/,
  )
  assert.deepEqual({ ...headers() }, { Authorization: `Bearer ${OPAQUE}` })
})

// ---------------------------------------------------------------------------
// Pasted cookies
// ---------------------------------------------------------------------------

test('a pasted Cookie header reaches every allowlisted origin and no other', async t => {
  const { storage, projectId } = openStore(t)
  const { id } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'principal_a', roleLabel: 'Member' },
    ...{ originAllowlist: [APP, API], authKind: 'login', canaryMarkers: [] },
    ...{ loginConfig: { adapter: 'imported' }, secret: `sid=${OPAQUE}; theme=dark` },
  })
  const manager = new PersonaAuthManager({ fetchImpl: async () => new Response('unused') })
  t.after(() => manager.stopAll())
  succeeded(await manager.authenticatePersona(storage, projectId, id))
  const persona = resolveRunPersonas(storage, projectId, [id]).get('principal_a')!
  for (const origin of [APP, API])
    assert.equal(buildPersonaHeader(persona, origin)?.Cookie, `sid=${OPAQUE}; theme=dark`, origin)
  assert.equal(
    buildPersonaHeader(persona, requireCanonicalOrigin('https://other.nk4.example')),
    null,
  )
  const domains = persona.session?.bundle?.cookies?.map(({ domain }) => domain)
  assert.deepEqual([...new Set(domains)].sort(), ['api.nk4.example', 'app.nk4.example'])
})

// ---------------------------------------------------------------------------
// Session headers of a sign-in by hand
// ---------------------------------------------------------------------------

/** What a page did when a person signed in: the app answered `token` and `workspace`, and the page sent both back. */
const handSignIn = (token: string, workspace = 'ws-77'): CapturedExchange[] => [
  {
    requestBody: { kind: 'empty' },
    ...{ method: 'GET', url: `${APP}/login`, requestHeaders: { 'x-build': 'b-1' }, status: 200 },
    responseHeaders: {},
  },
  {
    requestBody: { kind: 'empty' },
    ...{ method: 'POST', url: `${APP}/api/session`, requestHeaders: { 'x-build': 'b-1' } },
    ...{ status: 200, responseHeaders: {} },
    responseBody: JSON.stringify({ token, workspace, build: 'b-1' }),
  },
  {
    requestBody: { kind: 'empty' },
    ...{ method: 'GET', url: `${APP}/api/me`, status: 200, responseHeaders: {} },
    requestHeaders: { 'x-app-session': token, 'x-workspace': workspace, 'x-build': 'b-1' },
  },
]

/** The app behind {@link handSignIn}: `isMember` judges the headers of a replayed `GET`. */
async function settleByHand(
  exchanges: readonly CapturedExchange[],
  pass: SignInPass,
  isMember: (headers: Headers) => boolean,
) {
  return await settleInteractiveSessionHeaders({
    ...{ exchanges, pass, cookies: [], plaintext: 'https_only' },
    origins: { verifyOrigin: APP, capturedAppOrigins: [APP], capturedIdpOrigins: [] },
    deps: {
      timeoutMs: 5_000,
      assertCredentialTarget: async raw =>
        ok({ url: new URL(raw), addresses: [], exactAllowlisted: true, labOrigin: false }),
      credentialFetch: async (_url, init) =>
        ok(new Response('', { status: isMember(new Headers(init.headers)) ? 200 : 401 })),
    },
  })
}

test('by hand, a header counts from the answer that issued its value; one the page always sent does not', () => {
  const candidates = (signIn: Parameters<typeof issuedSessionHeaders>[0]['signIn']) =>
    issuedSessionHeaders({
      exchanges: handSignIn('Zk4vQ9sLw2Xn7Rb1'),
      signIn,
      issuesSessions: origin => origin === APP,
      receivesCredentials: origin => origin === APP,
    }).get(APP)
  assert.deepEqual(Object.fromEntries(candidates({ kind: 'interactive_capture' })!.headers), {
    'x-app-session': 'Zk4vQ9sLw2Xn7Rb1',
    'x-workspace': 'ws-77',
  })
  assert.equal(candidates({ kind: 'typed_credentials', typed: [] }), undefined)
})

test('one sign-in by hand asks for a second, which proves the session header and only it', async () => {
  const live = new Set(['session-one-11aa', 'session-two-22bb'])
  const isMember = (headers: Headers) =>
    live.has(headers.get('x-app-session') ?? '') && headers.get('x-workspace') === 'ws-77'
  const one = await settleByHand(handSignIn('session-one-11aa'), { kind: 'first' }, isMember)
  assert.ok(one.needsSecondSignIn)
  assert.match(one.notice ?? '', /sign in once more with the same account/)
  assert.equal(one.headersByOrigin.size, 0, 'nothing unproven is sent')
  assert.ok(one.custody?.retired.includes('session-one-11aa'), 'but it is redacted')

  const two = await settleByHand(
    handSignIn('session-two-22bb'),
    { kind: 'second', first: one.needsSecondSignIn },
    isMember,
  )
  assert.equal(two.needsSecondSignIn, null)
  assert.deepEqual(two.headersByOrigin.get(APP), { 'x-app-session': 'session-two-22bb' })
  assert.deepEqual(two.custody?.minted, { [APP]: ['x-app-session'] })
  assert.deepEqual(two.custody?.companions, { [APP]: { 'x-workspace': 'ws-77' } })

  // The proof survives the capture document, and leaves out origins the persona does not allow.
  const capture = decodeCapture({
    ...{ v: 1, kind: 'browser_session', targetOrigin: APP, capturedAt: 1_000 },
    storageState: { cookies: [], origins: [] },
    observedHeaders: two.headersByOrigin.get(APP),
    headerCustody: two.custody,
  })
  const reread = decodeCapture(JSON.stringify(captureDocumentOf(capture)))
  assert.deepEqual(scopeToPersona(reread, [APP]).headerCustody?.minted, {
    [APP]: ['x-app-session'],
  })
  const elsewhere = scopeToPersona(reread, [API]).headerCustody
  assert.deepEqual([elsewhere?.minted, elsewhere?.companions], [{}, {}])
  assert.ok(elsewhere?.retired.includes('ws-77'))
})

test('clean twin: an echoed header the app never checks is not a session header', async () => {
  const first = { byOrigin: new Map(), usedTotpStep: null, cookies: 'undecided' } as const
  const pass: SignInPass = { kind: 'second', first }
  const open = await settleByHand(handSignIn('session-one-11aa'), pass, () => true)
  assert.equal(open.headersByOrigin.size, 0)
  assert.deepEqual(open.custody?.minted, {})
  // Nothing issued, nothing asked: the page of an ordinary cookie app costs no replay.
  const none = await settleByHand(handSignIn('session-one-11aa').slice(0, 2), pass, () => {
    throw new Error('unexpected replay')
  })
  assert.deepEqual([none.custody, none.notice], [undefined, null])
})

test('a refresh follows the rotation of a proven header and of no other custom one', () => {
  const snapshotWith = (provenHeaderNames: ReadonlySet<string>) => {
    const observer = createAuthWireObserver({
      policy: interactivePolicy({
        ...{ allowLocalLab: false, targetOrigins: [APP], scopePolicy: undefined },
      }),
      ...{ exactOriginHeadersOnly: true, recordCustody: false, onNavigationOrigin: undefined },
      ...{ publicHeaders: [], provenHeaderNames },
    })
    const headers = { 'X-App-Session': 'rotated-33cc', 'x-workspace-id': 'ws-77' }
    observer.observeRouted({ url: () => `${APP}/api/me`, headers: () => headers })
    return observer.snapshot().headersByOrigin.get(APP)
  }
  assert.deepEqual(snapshotWith(new Set(['x-app-session'])), { 'X-App-Session': 'rotated-33cc' })
  assert.equal(snapshotWith(new Set()), undefined)
})

test('the escrow pairs a second capture only with the one the operator names, inside its project', () => {
  const escrow = new CaptureEscrowStore()
  const bundle = decodeCapture({
    ...{ kind: 'browser_session', targetOrigin: APP, observedHeaders: { 'x-api-key': OPAQUE } },
    storageState: { cookies: [], origins: [] },
  })
  const firstSignIn = { byOrigin: new Map(), usedTotpStep: null, cookies: 'undecided' } as const
  const asked = escrow.store({ projectId: 'p1', bundle, firstSignIn })
  const plain = escrow.store({ projectId: 'p1', bundle })
  assert.deepEqual(
    [asked.summary.needsSecondSignIn, plain.summary.needsSecondSignIn],
    [true, false],
  )
  assert.equal(escrow.firstSignInOf(asked.captureToken, 'p1'), firstSignIn)
  assert.equal(escrow.firstSignInOf(plain.captureToken, 'p1'), null)
  assert.throws(() => escrow.firstSignInOf(asked.captureToken, 'p2'), /does not belong/)
  assert.ok(escrow.redeemWithMetadata(asked.captureToken, 'p1').bundle, 'reading it spent nothing')
  assert.throws(() => escrow.firstSignInOf(asked.captureToken, 'p1'), /already used/)
  escrow.clear()
})

// ---------------------------------------------------------------------------
// Operator-declared refresh URL
// ---------------------------------------------------------------------------

test('a declared refresh URL admits exactly its POST, beside the observed minters', () => {
  const events: CustodyEvent[] = []
  const tuples = admittedRefreshTuples(undefined, `${IDP}/session/renew?client=web`)
  const allowed = (method: string, url: string) =>
    isRefreshRequestAllowed(tuples, { method, url: new URL(url) }, event => events.push(event))
  assert.equal(allowed('POST', `${IDP}/session/renew`), true)
  for (const [method, url] of [
    ['DELETE', `${IDP}/session/renew`],
    ['POST', `${IDP}/session/revoke`],
    ['POST', `${IDP}/session/renew/all`],
    ['POST', `${APP}/session/renew`],
  ] as const)
    assert.equal(allowed(method, url), false, `${method} ${url}`)
  assert.deepEqual(
    events.map(event => event.type === 'auth.custody_manifest.enforced' && event.source),
    ['operator_declared', null, null, null, null],
  )
  assert.deepEqual(admittedRefreshTuples(undefined, undefined), [])
  // Undeclared, the refresher policy still refuses every write.
  const policy = refreshPolicy({ targetUrl: new URL(APP), allowLocalLab: false })
  const url = new URL('/session/renew', APP)
  assert.equal(egressVerdict(policy, APP, 'POST', url).allowed, false)
})

test('the vault keeps a refresh URL on an approved origin and refuses any other before it stores one', t => {
  const { storage, projectId } = openStore(t)
  const input = {
    ...{ projectId, roleLabel: 'Member', originAllowlist: [APP] },
    storageState: { cookies: [], origins: [], observedHeaders: {} },
  }
  const create = (handle: string, refreshUrl: string, idpOrigins?: string[]) =>
    createBrowserSessionPersona(storage, {
      ...{ ...input, requestId: randomUUID(), handle, refreshUrl, idpOrigins },
    })
  const stored = (personaId: string) =>
    readProjectPersonaLoginConfig(storage, projectId, personaId)?.loginConfig?.refreshUrl
  assert.equal(stored(create('own', `${APP}/renew`).id), `${APP}/renew`)
  const { id } = create('provider', `${IDP}/renew`, [IDP])
  assert.equal(stored(id), `${IDP}/renew`)
  assert.throws(() => create('stray', `${IDP}/renew`), /not approved for this persona/)

  const update = (patch: { refreshUrl?: string | null; idpOrigins?: string[] }) =>
    updateBrowserSessionPersona(storage, {
      ...{ ...input, storageState: undefined, requestId: randomUUID(), personaId: id, ...patch },
    })
  update({})
  assert.equal(stored(id), `${IDP}/renew`, 'an edit that does not name it keeps it')
  assert.throws(() => update({ idpOrigins: [] }), /not approved for this persona/)
  assert.equal(stored(id), `${IDP}/renew`)
  update({ refreshUrl: null, idpOrigins: [] })
  assert.equal(stored(id), undefined)
})
