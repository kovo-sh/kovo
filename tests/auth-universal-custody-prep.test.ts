/**
 * Council 42 wave 0-10: universal auth custody prep — locale-agnostic login affordances, credential provenance
 * (custom CSRF header minted in a JSON body), JWT `exp` refresh scheduling, and the observed custody manifest's
 * exact-tuple allow/deny for a self-hosted IdP refresh endpoint. Pure loopback, no browser binary.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifyInteractiveCapturedOrigins,
  evaluateBrowserSessionProxyOrigin,
  resolveBrowserSessionEgressPolicy,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { traceCredentialProvenance } from '../src/server/boundary/auth/credential-provenance.ts'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import {
  firstPresentLocator,
  LOGIN_AFFORDANCES,
} from '../src/server/boundary/auth/login-affordances.ts'
import {
  captureCustodyManifest,
  createCustodyExchangeRecorder,
  deriveExpRefreshSchedule,
  isRefreshRequestAllowed,
} from '../src/server/boundary/auth/observed-custody-manifest.ts'
import type { CustodyEvent } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { normalizeBrowserStorageBundle } from '../src/server/boundary/custody/vault.ts'
import affordanceCatalog from '../src/server/boundary/auth/login-affordances.data.json' with { type: 'json' }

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

function structuralPage(elements: El[]) {
  return {
    locator(selectorList: string) {
      const hits = elements.filter(el => selectorList.split(',').some(sel => matches(el, sel)))
      return { first: () => ({ count: async () => (hits.length ? 1 : 0), text: hits[0]?.text }) }
    },
  }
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
  assert.equal(
    (await firstPresentLocator(page, LOGIN_AFFORDANCES.submitControls))?.text,
    'Connexion',
  )
  assert.equal(await page.locator(LOGIN_AFFORDANCES.identifier).first().count(), 1)
  assert.equal(await page.locator(LOGIN_AFFORDANCES.password).first().count(), 1)
  // The former English-text selectors find nothing on this page.
  const legacy = structuralPage(
    connexionPage.map(el => ({ ...el, attrs: { ...el.attrs, type: el.attrs.type ?? 'button' } })),
  )
  assert.equal(await firstPresentLocator(legacy, LOGIN_AFFORDANCES.submitControls), null)
})

test('an explicit type=submit control wins over an untyped form button earlier in the DOM', async () => {
  const page = structuralPage([
    { tag: 'button', attrs: {}, inForm: true, text: 'toggle' },
    { tag: 'button', attrs: { type: 'submit' }, inForm: true, text: 'Anmelden' },
  ])
  assert.equal(
    (await firstPresentLocator(page, LOGIN_AFFORDANCES.submitControls))?.text,
    'Anmelden',
  )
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
      method: 'GET',
      url: `${APP}/api/bootstrap`,
      requestHeaders: { accept: 'application/json' },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ meta: { antiForgery: ANTI_FORGERY, locale: 'fr-FR' } }),
    },
    {
      method: 'POST',
      url: `${APP}/api/connexion`,
      requestHeaders: { 'X-App-AntiForgery': ANTI_FORGERY },
      status: 200,
      responseHeaders: { 'set-cookie': `sid=${SESSION_ID}; Path=/; HttpOnly\nlang=fr; Path=/` },
      responseBody: JSON.stringify({ ok: true }),
    },
    {
      method: 'POST',
      url: `${IDP}/oauth/rotate`,
      requestHeaders: { cookie: `sid=${SESSION_ID}; lang=fr` },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ data: { grant: accessJwt } }),
    },
    {
      method: 'GET',
      url: `${APP}/api/moi`,
      requestHeaders: { authorization: `Bearer ${accessJwt}`, 'x-app-antiforgery': ANTI_FORGERY },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"id":"user-a"}',
    },
    {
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
      manifest,
      { method: 'post', url: new URL(`${IDP}/oauth/rotate?x=1`) },
      sink,
    ),
    true,
  )
  assert.equal(
    isRefreshRequestAllowed(
      manifest,
      { method: 'POST', url: new URL(`${IDP}/oauth/revoke`) },
      sink,
    ),
    false,
  )
  assert.equal(
    isRefreshRequestAllowed(manifest, { method: 'PUT', url: new URL(`${IDP}/oauth/rotate`) }, sink),
    false,
  )
  assert.equal(
    isRefreshRequestAllowed(
      manifest,
      { method: 'POST', url: new URL('https://evil.corp.local/oauth/rotate') },
      sink,
    ),
    false,
  )
  assert.equal(
    isRefreshRequestAllowed(
      undefined,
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
  })
  assert.deepEqual(
    events.map(e => e.type === 'auth.custody_manifest.enforced' && e.allowed),
    [true, false, false, false, false],
  )

  // Wired through the unattended refresher's strict egress predicate.
  const policyFor = (custodyManifest?: typeof manifest) =>
    resolveBrowserSessionEgressPolicy({
      // `.local` self-hosted IdP: admitted only in local-lab mode.
      targetUrl: new URL(APP),
      allowLocalLab: true,
      allowedOrigins: [IDP],
      ...(custodyManifest ? { custodyManifest } : {}),
    })
  const evaluate = (policy: ReturnType<typeof policyFor>, method: string, url: string) =>
    evaluateBrowserSessionProxyOrigin(policy, new URL(url).origin, method, new URL(url)).allowed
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
  assert.deepEqual(
    normalizeBrowserStorageBundle({ ...raw, custodyManifest: manifest }).custodyManifest,
    manifest,
  )
  assert.equal(normalizeBrowserStorageBundle(raw).custodyManifest, undefined)
  const malformed = {
    ...manifest,
    refreshTuples: [{ origin: `${IDP}/x`, method: 'POST', path: '/' }],
  }
  assert.throws(
    () => normalizeBrowserStorageBundle({ ...raw, custodyManifest: malformed }),
    /custody manifest/,
  )
})
