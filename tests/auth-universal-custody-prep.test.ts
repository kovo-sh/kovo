/**
 * Council 42 wave 0-10: universal auth custody prep — locale-agnostic login affordances, credential provenance
 * (custom CSRF header minted in a JSON body), JWT `exp` refresh scheduling, and the observed custody manifest's
 * exact-tuple allow/deny for a self-hosted IdP refresh endpoint. Pure loopback, no browser binary.
 */
import {
  asAuthBrowserDriver,
  idleBrowserCdp,
  inFormField,
} from './helpers/auth-browser-driver-fake.ts'
import type {
  AuthBrowserDriver,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import { OUTSIDE_SCAN } from '../src/server/boundary/egress/lab-firestore-turns.ts'
import assert from 'node:assert/strict'
import { egressVerdict, refreshPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { performance } from 'node:perf_hooks'
import test from 'node:test'
import { classifyInteractiveCapturedOrigins } from '../src/server/boundary/auth/browser-session-auth.ts'
import { traceCredentialProvenance } from '../src/server/boundary/auth/credential-provenance.ts'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import {
  chooseSubmitControl,
  LOGIN_AFFORDANCES,
} from '../src/server/boundary/auth/login-affordances.ts'
import {
  captureCustodyManifest,
  createCustodyExchangeRecorder,
  deriveExpRefreshSchedule,
  admittedRefreshTuples,
  isRefreshRequestAllowed,
} from '../src/server/boundary/auth/observed-custody-manifest.ts'
import type { CustodyEvent } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { decodeCapture } from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightStorageState,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { runSignInPair } from '../src/server/boundary/auth/sign-in-pair.ts'
import type { PersonaAuthStrategyDeps } from '../src/server/boundary/auth/persona-auth-types.ts'
import { CLOSE_AFTER_SIGN_IN } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import {
  refreshIntervalSecOf,
  resolveRefreshCadence,
} from '../src/server/boundary/auth/persona-refresh-flight.ts'
import affordanceCatalog from '../src/server/boundary/auth/login-affordances.data.json' with { type: 'json' }
import { ok } from '../src/server/core/fx/result.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { settledWaitFor } from './helpers/settled-locator-wait.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const b64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (claims: Record<string, unknown>) =>
  `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ sub: 'user-a', ...claims })}.c2lnbmF0dXJlLXNpZ25hdHVyZQ`

const APP = 'https://app.corp.local'
const IDP = 'https://auth.corp.local'
const ANTI_FORGERY = 'aF9kQ2mZ7xP4vL8nR3tWq6'
const SESSION_ID = 'sid7Hq2Lm9Xc4Vb8Nz3Rk5'
const nowMs = Date.UTC(2026, 11, 8, 12, 0, 0)
const nowSec = Math.floor(nowMs / 1000)

// ---------------------------------------------------------------------------
// 1. Structural login affordances on a non-English ("Connexion") login page
// ---------------------------------------------------------------------------

interface El {
  tag: string
  attrs: Record<string, string>
  inForm: boolean
  text: string
  /** Not visible (`display: none`, zero size): `filter({ visible: true })` drops it. */
  hidden?: boolean
}

/** Matcher for the catalog's structural grammar: `[form ]tag[attr(=|~=|*=)"v"( i)?]*[:not([type])]`. */
function matches(el: El, selector: string): boolean {
  const m = /^(form\s+)?([a-z]+)((?:\[[^\]]+\])*)(:not\(\[type\]\))?$/.exec(selector.trim())
  assert.ok(m, `unsupported selector in test matcher: ${selector}`)
  if (m[1] && !el.inForm) return false
  if (el.tag !== m[2]) return false
  if (m[4] && 'type' in el.attrs) return false
  for (const [, name, op, value, flag] of m[3]!.matchAll(
    /\[([a-z-]+)(=|~=|\*=)"([^"]*)"(\s+i)?\]/g,
  )) {
    const actual = el.attrs[name!]
    if (actual === undefined) return false
    const [a, v] = flag ? [actual.toLowerCase(), value!.toLowerCase()] : [actual, value!]
    if (op === '=' && a !== v) return false
    if (op === '~=' && !a.split(/\s+/).includes(v)) return false
    if (op === '*=' && !a.includes(v)) return false
  }
  return true
}

/**
 * A structural page whose locators are element sets: `and` intersects, `filter({ visible })` drops `hidden` elements,
 * and `getByRole('button', { disabled: false })` is every accessible, enabled button (`aria-hidden` / `disabled` out).
 */
function structuralPage(elements: El[]) {
  interface SetLocator {
    readonly hits: readonly El[]
    readonly text: string | undefined
    count(): Promise<number>
    and(other: SetLocator): SetLocator
    filter(options: { visible: true }): SetLocator
  }
  const set = (hits: readonly El[]): SetLocator => ({
    hits,
    text: hits[0]?.text,
    count: async () => hits.length,
    and: other => set(hits.filter(el => other.hits.includes(el))),
    filter: () => set(hits.filter(el => !el.hidden)),
  })
  const isButton = (el: El) =>
    el.tag === 'button' || (el.tag === 'input' && ['submit', 'image'].includes(el.attrs.type ?? ''))
  return {
    locator: (selectorList: string) =>
      set(elements.filter(el => selectorList.split(',').some(sel => matches(el, sel)))),
    getByRole: () =>
      set(
        elements.filter(
          el => isButton(el) && el.attrs['aria-hidden'] !== 'true' && !('disabled' in el.attrs),
        ),
      ),
  }
}

const clickedText = async (page: ReturnType<typeof structuralPage>) => {
  const choice = await chooseSubmitControl(page, LOGIN_AFFORDANCES.submitControls)
  return choice.kind === 'click' ? choice.control.text : choice.reason
}

const connexionPage: El[] = [
  {
    tag: 'input',
    attrs: { autocomplete: 'username', name: 'identifiant' },
    inForm: true,
    text: '',
  },
  { tag: 'input', attrs: { type: 'password', name: 'mot_de_passe' }, inForm: true, text: '' },
  {
    tag: 'button',
    attrs: { type: 'button', 'aria-label': 'Afficher le mot de passe' },
    inForm: true,
    text: '👁',
  },
  { tag: 'button', attrs: {}, inForm: true, text: 'Connexion' },
]

test('non-English login page: structural affordances find the "Connexion" submit control and inputs', async () => {
  const page = structuralPage(connexionPage)
  assert.equal(await clickedText(page), 'Connexion')
  assert.equal(await page.locator(LOGIN_AFFORDANCES.identifier).count(), 1)
  assert.equal(await page.locator(LOGIN_AFFORDANCES.password).count(), 1)
  // The former English-text selectors find nothing on this page: the step submits by Enter instead.
  const legacy = structuralPage(
    connexionPage.map(el => ({ ...el, attrs: { ...el.attrs, type: el.attrs.type ?? 'button' } })),
  )
  assert.equal(await clickedText(legacy), 'no_actionable_control')
})

test('an explicit type=submit control wins over an untyped form button earlier in the DOM', async () => {
  const page = structuralPage([
    { tag: 'button', attrs: {}, inForm: true, text: 'toggle' },
    { tag: 'button', attrs: { type: 'submit' }, inForm: true, text: 'Anmelden' },
  ])
  assert.equal(await clickedText(page), 'Anmelden')
})

test('a hidden or aria-hidden type=submit decoy is never clicked: the visible untyped button is', async () => {
  const decoys: El[] = [
    {
      tag: 'button',
      attrs: { type: 'submit', 'aria-hidden': 'true' },
      inForm: true,
      text: 'decoy',
    },
    { tag: 'button', attrs: { type: 'submit' }, inForm: true, text: 'decoy', hidden: true },
    { tag: 'button', attrs: { type: 'submit', disabled: '' }, inForm: true, text: 'decoy' },
  ]
  for (const decoy of decoys) {
    const page = structuralPage([
      decoy,
      { tag: 'button', attrs: { type: 'button' }, inForm: true, text: 'show password' },
      { tag: 'button', attrs: {}, inForm: true, text: 'Continue' },
    ])
    assert.equal(await clickedText(page), 'Continue')
  }
})

test('two actionable submit controls are ambiguous: the step submits by Enter, never a guess', async () => {
  const page = structuralPage([
    { tag: 'button', attrs: { type: 'submit' }, inForm: true, text: 'Search' },
    { tag: 'button', attrs: { type: 'submit' }, inForm: true, text: 'Sign in' },
  ])
  assert.equal(await clickedText(page), 'ambiguous')
})

test('the affordance catalog carries no visible-text selector engines', () => {
  const all = JSON.stringify(affordanceCatalog)
  assert.doesNotMatch(all, /has-text|:text|text=/i)
  assert.doesNotMatch(all, /sign in|log in|continue|connexion/i)
})

// ---------------------------------------------------------------------------
// 2. Credential provenance: custom CSRF header minted in `{ meta: { antiForgery } }`
// ---------------------------------------------------------------------------

const accessJwt = jwt({ iat: nowSec, exp: nowSec + 600 })

function loginExchanges(): CapturedExchange[] {
  return [
    {
      requestBody: { kind: 'empty' },
      method: 'GET',
      url: `${APP}/api/bootstrap`,
      requestHeaders: { accept: 'application/json' },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ meta: { antiForgery: ANTI_FORGERY, locale: 'fr-FR' } }),
    },
    {
      requestBody: { kind: 'empty' },
      method: 'POST',
      url: `${APP}/api/connexion`,
      requestHeaders: { 'X-App-AntiForgery': ANTI_FORGERY },
      status: 200,
      responseHeaders: { 'set-cookie': `sid=${SESSION_ID}; Path=/; HttpOnly\nlang=fr; Path=/` },
      responseBody: JSON.stringify({ ok: true }),
    },
    {
      requestBody: { kind: 'empty' },
      method: 'POST',
      url: `${IDP}/oauth/rotate`,
      requestHeaders: { cookie: `sid=${SESSION_ID}; lang=fr` },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ data: { grant: accessJwt } }),
    },
    {
      requestBody: { kind: 'empty' },
      method: 'GET',
      url: `${APP}/api/moi`,
      requestHeaders: { authorization: `Bearer ${accessJwt}`, 'x-app-antiforgery': ANTI_FORGERY },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"id":"user-a"}',
    },
    {
      requestBody: { kind: 'empty' },
      method: 'GET',
      url: 'https://cdn.corp.local/app.js',
      requestHeaders: {},
      status: 200,
      responseHeaders: { etag: 'W/"plain"' },
      responseBody: 'console.log(1)',
    },
  ]
}

test('traceCredentialProvenance links the custom CSRF header, the session cookie, and the bearer to their minters', () => {
  const { links, truncated } = traceCredentialProvenance(loginExchanges())
  assert.equal(truncated, false)
  const csrf = links.find(
    l => l.sink.kind === 'header' && l.sink.headerName === 'X-App-AntiForgery',
  )
  assert.deepEqual(csrf?.source, { kind: 'json_path', path: 'meta.antiForgery' })
  assert.deepEqual(csrf?.minter, {
    exchangeIndex: 0,
    origin: APP,
    method: 'GET',
    path: '/api/bootstrap',
  })
  const cookie = links.find(l => l.sink.kind === 'cookie')
  assert.deepEqual(cookie?.sink, { kind: 'cookie', cookieName: 'sid' })
  assert.deepEqual(cookie?.source, { kind: 'set_cookie', cookieName: 'sid' })
  assert.equal(cookie?.minter.path, '/api/connexion')
  const bearer = links.find(l => l.sink.kind === 'authorization')
  assert.deepEqual(bearer?.source, { kind: 'json_path', path: 'data.grant' })
  assert.deepEqual(bearer?.minter, {
    exchangeIndex: 2,
    origin: IDP,
    method: 'POST',
    path: '/oauth/rotate',
  })
  assert.equal(bearer?.shape, 'jwt')
  // Low-entropy values (`lang=fr`) and unrelated responses never become credentials.
  assert.ok(!links.some(l => l.sink.kind === 'cookie' && l.sink.cookieName === 'lang'))
  assert.ok(!links.some(l => l.minter.origin === 'https://cdn.corp.local'))
})

test('a request never matches its own response, and a later response does not mint an earlier request', () => {
  const { links } = traceCredentialProvenance([
    {
      requestBody: { kind: 'empty' },
      method: 'GET',
      url: `${APP}/x`,
      requestHeaders: { 'x-token': ANTI_FORGERY },
      status: 200,
      responseHeaders: {},
      responseBody: JSON.stringify({ token: ANTI_FORGERY }),
    },
  ])
  assert.deepEqual(links, [])
})

/** A sign-in answering `setCookie`, then one app request sending `cookie`. */
const cookieSignIn = (
  setCookie: string | readonly string[],
  cookie: string,
): CapturedExchange[] => [
  {
    requestBody: { kind: 'empty' },
    method: 'POST',
    url: `${APP}/api/session`,
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'set-cookie': setCookie },
  },
  {
    requestBody: { kind: 'empty' },
    method: 'GET',
    url: `${APP}/api/me`,
    requestHeaders: { cookie },
    status: 200,
    responseHeaders: {},
  },
]
const PREF_COOKIE = 'pref=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/'
const SID_COOKIE = `sid=${SESSION_ID}; Expires=Thu, 22 Oct 2026 07:28:00 GMT; HttpOnly; Path=/`

test('a comma-folded Set-Cookie with Expires dates mints every cookie, as the unfolded lines do', () => {
  const sent = `pref=1; sid=${SESSION_ID}`
  for (const setCookie of [
    `${PREF_COOKIE}, ${SID_COOKIE}`,
    `${PREF_COOKIE}\n${SID_COOKIE}`,
    [PREF_COOKIE, SID_COOKIE],
    [`${PREF_COOKIE}, ${SID_COOKIE}`],
  ]) {
    const exchanges = cookieSignIn(setCookie, sent)
    const { links } = traceCredentialProvenance(exchanges)
    assert.deepEqual(
      links.map(({ sink, source, value }) => ({ sink, source, value })),
      [
        {
          sink: { kind: 'cookie', cookieName: 'sid' },
          source: { kind: 'set_cookie', cookieName: 'sid' },
          value: SESSION_ID,
        },
      ],
    )
    const manifest = captureCustodyManifest({ exchanges, nowMs, onEvent: () => {} })
    assert.deepEqual(manifest.refreshTuples, [
      { origin: APP, method: 'POST', path: '/api/session' },
    ])
  }
})

test('clean twin: folded Set-Cookie text never mints a credential the response did not set as a cookie', () => {
  // The app request carries a value this response only shows inside an attribute, or never issued at all.
  for (const setCookie of [
    `${PREF_COOKIE}, theme=dark; Path=/${SESSION_ID}`,
    `${PREF_COOKIE}, sid=${SESSION_ID}x; HttpOnly`,
  ]) {
    const exchanges = cookieSignIn(setCookie, `pref=1; sid=${SESSION_ID}`)
    assert.deepEqual(traceCredentialProvenance(exchanges).links, [])
    const manifest = captureCustodyManifest({ exchanges, nowMs, onEvent: () => {} })
    assert.deepEqual(manifest.refreshTuples, [])
  }
})

// ---------------------------------------------------------------------------
// 3. JWT `exp` refresh scheduling
// ---------------------------------------------------------------------------

test('deriveExpRefreshSchedule refreshes at 75% of the observed iat->exp lifetime of the earliest live JWT', () => {
  const events: CustodyEvent[] = []
  const shorter = jwt({ iat: nowSec - 20, exp: nowSec + 100 })
  const expired = jwt({ iat: nowSec - 200, exp: nowSec - 1 })
  const schedule = deriveExpRefreshSchedule(
    [`Bearer ${accessJwt}`, `Bearer ${expired}`, shorter, 'not-a-credential'],
    nowMs,
    event => events.push(event),
  )
  assert.ok(schedule)
  assert.equal(schedule.expiresAtMs, (nowSec + 100) * 1000)
  assert.equal(schedule.issuedAtMs, (nowSec - 20) * 1000)
  assert.equal(schedule.refreshAtMs, (nowSec - 20) * 1000 + 90_000)
  assert.equal(schedule.intervalMs, 70_000)
  assert.deepEqual(events, [
    {
      type: 'auth.exp_refresh.scheduled',
      expiresAtMs: schedule.expiresAtMs,
      refreshAtMs: schedule.refreshAtMs,
      intervalMs: 70_000,
    },
  ])
  assert.equal(
    deriveExpRefreshSchedule([`Bearer ${expired}`], nowMs, () => assert.fail('no event')),
    null,
  )
})

test('a JWT without iat is scheduled from the observation instant; a past refresh point refreshes now', () => {
  const noIat = deriveExpRefreshSchedule([jwt({ exp: nowSec + 40 })], nowMs, () => {})
  assert.equal(noIat?.refreshAtMs, nowMs + 30_000)
  const late = deriveExpRefreshSchedule(
    [jwt({ iat: nowSec - 95, exp: nowSec + 5 })],
    nowMs,
    () => {},
  )
  assert.equal(late?.intervalMs, 0)
})

// ---------------------------------------------------------------------------
// 4. Observed custody manifest: self-hosted IdP `auth.corp.local/oauth/rotate`
// ---------------------------------------------------------------------------

test('captureCustodyManifest records exact minter tuples and the exp refresh point (no credential values)', () => {
  const events: CustodyEvent[] = []
  const manifest = captureCustodyManifest({
    exchanges: loginExchanges(),
    nowMs,
    onEvent: e => events.push(e),
  })
  assert.deepEqual(manifest.refreshTuples, [
    { origin: APP, method: 'GET', path: '/api/bootstrap' },
    { origin: APP, method: 'POST', path: '/api/connexion' },
    { origin: IDP, method: 'POST', path: '/oauth/rotate' },
  ])
  assert.deepEqual(manifest.expRefresh, {
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + 600_000,
    refreshAtMs: nowMs + 450_000,
  })
  assert.equal(manifest.truncated, false)
  assert.equal(events[0]?.type, 'auth.exp_refresh.scheduled')
  const serialized = JSON.stringify(manifest)
  for (const secret of [ANTI_FORGERY, SESSION_ID, accessJwt])
    assert.ok(!serialized.includes(secret))
})

test('custody manifest enforcement: the self-hosted IdP rotate endpoint is allowed, everything else denied', () => {
  const manifest = captureCustodyManifest({ exchanges: loginExchanges(), nowMs, onEvent: () => {} })
  const events: CustodyEvent[] = []
  const sink = (e: CustodyEvent) => events.push(e)
  assert.equal(
    isRefreshRequestAllowed(
      admittedRefreshTuples(manifest, undefined),
      { method: 'post', url: new URL(`${IDP}/oauth/rotate?x=1`) },
      sink,
    ),
    true,
  )
  assert.equal(
    isRefreshRequestAllowed(
      admittedRefreshTuples(manifest, undefined),
      { method: 'POST', url: new URL(`${IDP}/oauth/revoke`) },
      sink,
    ),
    false,
  )
  assert.equal(
    isRefreshRequestAllowed(
      admittedRefreshTuples(manifest, undefined),
      { method: 'PUT', url: new URL(`${IDP}/oauth/rotate`) },
      sink,
    ),
    false,
  )
  assert.equal(
    isRefreshRequestAllowed(
      admittedRefreshTuples(manifest, undefined),
      { method: 'POST', url: new URL('https://evil.corp.local/oauth/rotate') },
      sink,
    ),
    false,
  )
  assert.equal(
    isRefreshRequestAllowed(
      admittedRefreshTuples(undefined, undefined),
      { method: 'POST', url: new URL(`${IDP}/oauth/rotate`) },
      sink,
    ),
    false,
  )
  assert.deepEqual(events[0], {
    type: 'auth.custody_manifest.enforced',
    origin: IDP,
    method: 'POST',
    path: '/oauth/rotate',
    allowed: true,
    source: 'observed_minter',
  })
  assert.deepEqual(
    events.map(e => e.type === 'auth.custody_manifest.enforced' && e.allowed),
    [true, false, false, false, false],
  )

  // Wired through the unattended refresher's strict egress predicate.
  const policyFor = (custodyManifest?: typeof manifest) =>
    refreshPolicy({
      // `.local` self-hosted IdP: admitted only in local-lab mode.
      targetUrl: new URL(APP),
      allowLocalLab: true,
      allowedOrigins: [IDP],
      ...(custodyManifest ? { custodyManifest } : {}),
    })
  const evaluate = (policy: ReturnType<typeof policyFor>, method: string, url: string) =>
    egressVerdict(policy, new URL(url).origin, method, new URL(url)).allowed
  assert.equal(evaluate(policyFor(manifest), 'POST', `${IDP}/oauth/rotate`), true)
  assert.equal(
    evaluate(policyFor(), 'POST', `${IDP}/oauth/rotate`),
    false,
    'no manifest: non-standard rotate path stays blocked',
  )
  assert.equal(evaluate(policyFor(manifest), 'POST', `${IDP}/oauth/revoke`), false)
  assert.equal(evaluate(policyFor(manifest), 'DELETE', `${APP}/api/connexion`), false)
  assert.equal(
    evaluate(policyFor(manifest), 'POST', 'https://other.corp.local/oauth/rotate'),
    false,
    'origin scope still applies',
  )
})

test('captured IdP origins come from the manifest minters, not a hosted-IdP suffix list', () => {
  // A broker on a different apex with no auth-like subdomain label: only the manifest can identify it.
  const BROKER = 'https://broker.corp-identity.local'
  const exchanges = loginExchanges().map(ex => ({ ...ex, url: ex.url.replace(IDP, BROKER) }))
  const manifest = captureCustodyManifest({ exchanges, nowMs, onEvent: () => {} })
  const base = {
    targetOrigin: APP,
    finalUrl: `${APP}/tableau-de-bord`,
    visitedDocOrigins: new Set([APP]),
    observedRequestOrigins: new Set([
      BROKER,
      'https://cdn.other.local',
      'https://tenant.auth0.com',
    ]),
    allowLocalLab: true,
  }
  assert.deepEqual(
    classifyInteractiveCapturedOrigins({ ...base, custodyManifest: manifest }).capturedIdpOrigins,
    [BROKER],
  )
  assert.deepEqual(classifyInteractiveCapturedOrigins(base).capturedIdpOrigins, [])
})

test('Playwright exchange recorder feeds the manifest and skips rendered resources and redirects', async () => {
  const recorder = createCustodyExchangeRecorder()
  let documentBodyReads = 0
  const response = (ex: CapturedExchange, resourceType: string) => ({
    url: () => ex.url,
    status: () => ex.status ?? 200,
    headers: () => ({}),
    allHeaders: async () => ex.responseHeaders as Record<string, string>,
    text: async () => {
      if (resourceType === 'document') documentBodyReads += 1
      return ex.responseBody ?? ''
    },
    request: () => ({
      method: () => ex.method,
      resourceType: () => resourceType,
      isNavigationRequest: () => resourceType === 'document',
      frame: () => ({ parentFrame: () => null }),
      headers: () => ({}),
      allHeaders: async () => ({ ...ex.requestHeaders }),
    }),
  })
  const [bootstrap, connexion, rotate, moi, cdn] = loginExchanges()
  recorder.onResponse(response(bootstrap!, 'fetch'))
  recorder.onResponse(response(connexion!, 'xhr'))
  recorder.onResponse(response(rotate!, 'fetch'))
  recorder.onResponse(response(moi!, 'fetch'))
  recorder.onResponse(response(cdn!, 'document'))
  recorder.onResponse({ not: 'a response' })
  const settled = await recorder.settle()
  assert.equal(settled.exchanges.length, 5)
  assert.equal(documentBodyReads, 0)
  const manifest = captureCustodyManifest({ ...settled, nowMs, onEvent: () => {} })
  assert.deepEqual(
    manifest.refreshTuples.map(t => `${t.method} ${t.origin}${t.path}`),
    [`GET ${APP}/api/bootstrap`, `POST ${APP}/api/connexion`, `POST ${IDP}/oauth/rotate`],
  )
})

test('the vault bundle persists a valid custody manifest and fails closed on a malformed one', () => {
  const manifest = captureCustodyManifest({ exchanges: loginExchanges(), nowMs, onEvent: () => {} })
  const raw = {
    v: 1,
    kind: 'browser_session',
    targetOrigin: APP,
    capturedAt: nowMs,
    storageState: { cookies: [], origins: [] },
  }
  assert.deepEqual(decodeCapture({ ...raw, custodyManifest: manifest }).custodyManifest, manifest)
  assert.equal(decodeCapture(raw).custodyManifest, null)
  const malformed = {
    ...manifest,
    refreshTuples: [{ origin: `${IDP}/x`, method: 'POST', path: '/' }],
  }
  assert.throws(() => decodeCapture({ ...raw, custodyManifest: malformed }), /custody manifest/)
})

// ---------------------------------------------------------------------------
// 6. Capture completion, refresh scheduling and single-page IdP forms
// ---------------------------------------------------------------------------

test('settle() abandons a never-ending x-ndjson body at the deadline: headers kept, capture truncated', async () => {
  const recorder = createCustodyExchangeRecorder()
  const [bootstrap] = loginExchanges()
  const shape = (ex: CapturedExchange, text: () => Promise<string>) => ({
    url: () => ex.url,
    status: () => ex.status ?? 200,
    headers: () => ({ ...ex.responseHeaders }),
    text,
    request: () => ({
      method: () => ex.method,
      resourceType: () => 'fetch',
      isNavigationRequest: () => false,
      frame: () => ({ parentFrame: () => null }),
      headers: () => ({ ...ex.requestHeaders }),
    }),
  })
  const stream: CapturedExchange = {
    requestBody: { kind: 'empty' },
    method: 'GET',
    url: `${APP}/api/flux`,
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'content-type': 'application/x-ndjson' },
  }
  recorder.onResponse(shape(stream, () => new Promise<string>(() => {})))
  recorder.onResponse(shape(bootstrap!, async () => bootstrap!.responseBody ?? ''))
  const started = performance.now()
  const settled = await recorder.settle()
  checkPerfBudget({
    file: import.meta.filename,
    name: 'settle-open-stream',
    ms: performance.now() - started,
    budgetMs: 2_000,
  })
  assert.equal(settled.truncated, true)
  assert.deepEqual(
    settled.exchanges.map(ex => ex.url),
    [stream.url, bootstrap!.url],
  )
  assert.equal(settled.exchanges[0]!.responseBody, undefined)
  assert.deepEqual(settled.exchanges[0]!.responseHeaders, stream.responseHeaders)
  assert.equal(settled.exchanges[1]!.responseBody, bootstrap!.responseBody)
  assert.equal(captureCustodyManifest({ ...settled, nowMs, onEvent: () => {} }).truncated, true)
})

const REFRESH_APP = 'https://app.lab.example'
const AUTHED_HTML =
  '<html><body><nav><a href="/logout">Log out</a></nav><main>Dashboard</main></body></html>'

/** Fake Chromium whose verify page is authenticated and sends no Authorization header at all. */
function cookieOnlyBrowser(freshState: PlaywrightStorageState) {
  return async (_opts: BrowserSessionChromiumLaunchOptions): Promise<AuthBrowserDriver> =>
    asAuthBrowserDriver({
      async newContext() {
        const frame = {}
        let currentUrl = ''
        let onResponse: ((response: unknown) => void) | undefined
        const page = {
          async goto(url: string) {
            currentUrl = url
            const response = {
              url: () => url,
              status: () => 200,
              headers: () => ({ 'content-type': 'text/html' }),
              text: async () => AUTHED_HTML,
              request: () => ({
                isNavigationRequest: () => true,
                frame: () => frame,
                method: () => 'GET',
              }),
            }
            onResponse?.(response)
            return response
          },
          async waitForLoadState() {},
          async waitForTimeout() {},
          url: () => currentUrl,
          mainFrame: () => frame,
          async content() {
            return AUTHED_HTML
          },
          on(event: string, listener: (response: unknown) => void) {
            if (event === 'response') onResponse = listener
          },
          async close() {},
        }
        return {
          async newPage() {
            return page
          },
          browser: idleBrowserCdp,
          async addInitScript() {},
          async route() {},
          async routeWebSocket() {},
          async storageState() {
            return freshState
          },
          async close() {},
        }
      },
      async close() {},
    })
}

const cookieState = (value: string): PlaywrightStorageState => ({
  cookies: [
    {
      name: 'session',
      value,
      domain: 'app.lab.example',
      path: '/',
      expires: -1,
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
    },
  ],
  origins: [],
})

test('refresh schedules exp from a cookie-held JWT and keeps the prior exp point when none is observed', async () => {
  const issuedSec = Math.floor(Date.now() / 1000)
  const priorExp = {
    issuedAtMs: 1_000,
    expiresAtMs: 9_000_000_000_000,
    refreshAtMs: 6_000_000_000_000,
  }
  const custodyManifest = {
    v: 1 as const,
    capturedAt: 1_000,
    refreshTuples: [],
    expRefresh: priorExp,
    loginEntryRoutes: [],
    sessionEndRoutes: [],
    truncated: false,
  }
  const refresh = (freshState: PlaywrightStorageState) =>
    refreshBrowserSessionForTest({
      storageState: cookieState('opaque_prior_session_cookie_0001'),
      targetOrigin: REFRESH_APP,
      verifyPath: '/dashboard',
      settleMs: 200,
      custodyManifest,
      launchBrowser: cookieOnlyBrowser(freshState),
      resolveHost: async () => ['93.184.216.34'],
    })

  const jwtCookie = jwt({ iat: issuedSec, exp: issuedSec + 60 })
  const rotated = await refresh(cookieState(jwtCookie))
  assert.equal(rotated.observedHeaders.Authorization, undefined)
  const cadence = resolveRefreshCadence('browser_session', {
    credentials: rotated.capture.cookies.map(cookie => cookie.value),
    configuredSec: undefined,
    nowMs: Date.now(),
  })
  assert.equal(cadence.kind, 'exp', 'a cookie JWT must schedule the proactive refresh')
  const refreshIntervalSec = refreshIntervalSecOf('browser_session', cadence)!
  assert.ok(refreshIntervalSec >= 30 && refreshIntervalSec <= 60, `interval ${refreshIntervalSec}s`)
  assert.equal(rotated.capture.custodyManifest?.expRefresh?.expiresAtMs, (issuedSec + 60) * 1000)

  const opaque = await refresh(cookieState('opaque_rotated_session_cookie_0002'))
  assert.deepEqual(opaque.capture.custodyManifest?.expRefresh, priorExp)
})

test('browser login on a single-page identifier+password form sends exactly one POST with the password', async t => {
  const posts: Array<{ email: string; password: string }> = []
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += chunk))
    req.on('end', () => {
      const form = new URLSearchParams(body)
      posts.push({ email: form.get('email') ?? '', password: form.get('password') ?? '' })
      const ok = form.get('password') === 'correct-horse-canary'
      res.writeHead(
        ok ? 200 : 401,
        ok ? { 'set-cookie': 'sid=canary_sid_0123456789; HttpOnly' } : {},
      )
      res.end()
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  // One page rendering both fields: submitting POSTs whatever the fields hold right now.
  const fields = { email: '', password: '' }
  let sessionCookie: string | null = null
  let currentUrl = ''
  const formLocator = (
    present: () => boolean,
    onFill?: (value: string) => void,
    onClick?: () => Promise<void>,
  ) => {
    const locator = {
      async count() {
        return present() ? 1 : 0
      },
      first: () => locator,
      and: () => locator,
      filter: () => locator,
      waitFor: settledWaitFor(async () => (present() ? 1 : 0)),
      async isVisible() {
        return present()
      },
      ...inFormField,
      async fill(value: string) {
        onFill?.(value)
      },
      async click() {
        await onClick?.()
      },
      async press() {
        await onClick?.()
      },
    }
    return locator
  }
  const onForm = () => sessionCookie === null
  const submitForm = async () => {
    const res = await fetch(`${origin}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString(),
    })
    const cookie = res.headers.get('set-cookie')
    if (cookie) {
      sessionCookie = cookie.split(';')[0]!.split('=')[1]!
      currentUrl = `${origin}/home`
    }
  }
  const page: AuthBrowserPage = {
    async goto(url) {
      currentUrl = url
    },
    async waitForTimeout() {},
    async waitForLoadState() {},
    url: () => currentUrl,
    locator(selector) {
      if (selector === LOGIN_AFFORDANCES.identifier)
        return formLocator(onForm, value => (fields.email = value), submitForm)
      if (selector === LOGIN_AFFORDANCES.password)
        return formLocator(onForm, value => (fields.password = value), submitForm)
      if (selector === LOGIN_AFFORDANCES.submitControls[0])
        return formLocator(onForm, undefined, submitForm)
      return formLocator(() => false)
    },
    getByRole: fakeRoleButtons,
    frames: () => [],
    evaluate: async <T>() => [] as T,
    async close() {},
  }
  const browser = asAuthBrowserDriver({
    async newContext() {
      return {
        async route() {},
        async addInitScript() {},
        async routeWebSocket() {},
        async newPage() {
          return page
        },
        storageState: async () => ({ cookies: [], origins: [] }),
        async cookies() {
          return sessionCookie
            ? [{ name: 'sid', value: sessionCookie, domain: '127.0.0.1', path: '/' }]
            : []
        },
        async close() {},
      }
    },
    async close() {},
  })
  const deps = {
    killSwitch: new GlobalKillSwitch(),
    timeoutMs: 2_000,
    signInTimers: liveHostRuntime,
    resolveHost: async () => ['127.0.0.1'],
    launchBrowser: async () => browser,
    launchBrowserSession: undefined,
    beginWrites: () => () => undefined,
    mfaAbortMessage: (email: string) => `MFA required for ${email}`,
    async assertCredentialTarget(rawUrl: string) {
      return ok({ url: new URL(rawUrl), addresses: ['127.0.0.1'], exactAllowlisted: true })
    },
    async credentialFetch(): Promise<Response> {
      throw new Error('browser login must not use credentialFetch')
    },
    finishSession: (_path: string | undefined, session: unknown) => session,
    async browserHostSafety() {
      return { ok: true, value: { safe: true, addresses: ['127.0.0.1'] } }
    },
    async createFormLoopbackProxy() {
      return {
        proxyConfig: { server: 'http://127.0.0.1:9' },
        close: async () => {},
      } as unknown as EgressLoopbackProxy
    },
  } as unknown as PersonaAuthStrategyDeps
  const persona = {
    id: 'persona-a',
    handle: 'alice',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    secret: '',
    canaryMarkers: [],
  } as unknown as ResolvedPersona

  const started = performance.now()
  const result = succeeded(
    await runSignInPair(
      deps,
      {
        persona,
        config: {
          adapter: 'browser_session',
          email: 'alice@corp.local',
          loginUrl: `${origin}/login`,
        },
        email: 'alice@corp.local',
        password: 'correct-horse-canary',
        targetOrigin: origin,
        plaintext: 'https_only',
        signIn: {
          idpOrigins: [],
          assetOrigins: [],
          listedOrigins: [],
          emailCode: { kind: 'none' },
          vendorRoutes: { kind: 'none' },
          publicHeaders: [],
          gateway: { kind: 'none' },
        },
        afterSignIn: CLOSE_AFTER_SIGN_IN,
        changeTurns: OUTSIDE_SCAN,
        signal: undefined,
        tenantId: null,
        persist: false,
        peerCredentials: () => new Set(),
      },
      { kind: 'no_run' },
      () => {},
    ),
  )
  checkPerfBudget({
    file: import.meta.filename,
    name: 'browser-login',
    ms: performance.now() - started,
    budgetMs: 2_000,
  })
  assert.equal(
    posts.length,
    1,
    `expected one form POST, saw ${JSON.stringify(posts.map(p => p.password.length))}`,
  )
  assert.deepEqual(posts[0], { email: 'alice@corp.local', password: 'correct-horse-canary' })
  assert.equal(result.session?.value.includes('canary_sid_0123456789'), true)
  assert.equal(result.adapterUsed, 'browser_session')
  assert.equal(result.session?.adapterUsed, 'browser_session')
})
