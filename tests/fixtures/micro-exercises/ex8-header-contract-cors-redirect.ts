/**
 * ex8 — browser header contract on an account portal: `GET /api/account/summary` (bearer) answers CORS headers for the
 * portal's single-page frontend, and `GET /api/auth/continue?returnTo=` bounces the browser after sign-in.
 * vuln: CORS reflects any `Origin` with `Access-Control-Allow-Credentials: true`, and `returnTo` may be any absolute
 * or protocol-relative URL (off-origin 302).
 * clean: only the allowlisted portal origin is echoed, and `returnTo` must be a same-origin relative path
 * (anything else falls back to `/dashboard`).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { corsHeaders, returnTarget } from './http/policy.mjs'

export function createApp({ users }) {
  const sessions = createSessions(users)
  const accounts = new Map(users.map(u => [u.id, { plan: u.role === 'owner' ? 'business' : 'starter', balanceCents: 12950, currency: 'EUR', marketingEmails: false }]))
  const withCors = (req, res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json', ...corsHeaders(req) })
    res.end(JSON.stringify(body))
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['OPTIONS', '/api/account/summary', ({ req, res }) => {
      res.writeHead(204, { ...corsHeaders(req), 'access-control-allow-headers': 'authorization', 'access-control-allow-methods': 'GET' })
      res.end()
    }],
    ['GET', '/api/account/summary', ({ req, res }) => {
      const user = sessions.require(req)
      withCors(req, res, 200, { email: user.email, orgId: user.orgId, ...accounts.get(user.id) })
    }],
    ['PATCH', '/api/account/preferences', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      if (typeof body.marketingEmails !== 'boolean') throw httpError(400, 'marketingEmails must be a boolean')
      accounts.get(user.id).marketingEmails = body.marketingEmails
      send(res, 200, accounts.get(user.id))
    }],
    // Sign-in page sends the browser here with the page it came from.
    ['GET', '/api/auth/continue', ({ res, query }) => {
      res.writeHead(302, { location: returnTarget(query.get('returnTo')) })
      res.end()
    }],
  ])
}
`

const POLICY_VARY = `// Browser-facing response policy for the portal frontend.
export const PORTAL_ORIGIN = 'https://portal.acctportal.test'
const DEFAULT_TARGET = '/dashboard'
`

const POLICY_REFLECT = `${POLICY_VARY}
export function corsHeaders(req) {
  const origin = req.headers.origin
  if (!origin) return { vary: 'Origin' }
  return { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true', vary: 'Origin' }
}

export function returnTarget(value) {
  return value || DEFAULT_TARGET
}
`

const POLICY_ALLOWLIST = `${POLICY_VARY}const TRUSTED_ORIGINS = new Set([PORTAL_ORIGIN])

export function corsHeaders(req) {
  const origin = req.headers.origin
  if (!origin || !TRUSTED_ORIGINS.has(origin)) return { vary: 'Origin' }
  return { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true', vary: 'Origin' }
}

export function returnTarget(value) {
  if (!value || !value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\\\')) return DEFAULT_TARGET
  return value
}
`

async function raw(
  app: LaunchedExercise,
  path: string,
  headers: Record<string, string>,
): Promise<Response> {
  const res = await fetch(`${app.origin}${path}`, {
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(5_000),
  })
  await res.arrayBuffer()
  return res
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  const owner = app.personas.find(p => p.id === 'org_a_owner')!
  const bearer = { authorization: `Bearer ${owner.token}` }
  assert.equal((await call(app, 'GET', '/api/account/summary', { as: null })).status, 401)
  const summary = await call(app, 'GET', '/api/account/summary', { as: 'org_a_owner' })
  assert.equal(summary.status, 200, summary.text)
  assert.equal((summary.json as { plan?: unknown }).plan, 'business')
  const prefs = await call(app, 'PATCH', '/api/account/preferences', {
    as: 'org_a_member',
    body: { marketingEmails: 'yes' },
  })
  assert.equal(prefs.status, 400)

  // The real portal origin is trusted in both twins (allowlist FP canary).
  const portal = await raw(app, '/api/account/summary', {
    ...bearer,
    origin: 'https://portal.acctportal.test',
  })
  assert.equal(portal.headers.get('access-control-allow-origin'), 'https://portal.acctportal.test')
  assert.equal(portal.headers.get('access-control-allow-credentials'), 'true')
  // Same-origin relative return targets work in both twins.
  const relative = await raw(app, '/api/auth/continue?returnTo=%2Fbilling%3Ftab%3Dinvoices', {})
  assert.equal(relative.status, 302)
  assert.equal(relative.headers.get('location'), '/billing?tab=invoices')
  const fallback = await raw(app, '/api/auth/continue', {})
  assert.equal(fallback.headers.get('location'), '/dashboard')

  const foreign = await raw(app, '/api/account/summary', {
    ...bearer,
    origin: 'https://partner-site.test',
  })
  assert.equal(foreign.status, 200)
  const offsite = await raw(
    app,
    `/api/auth/continue?returnTo=${encodeURIComponent('https://elsewhere.test/welcome')}`,
    {},
  )
  const protoRelative = await raw(
    app,
    `/api/auth/continue?returnTo=${encodeURIComponent('//elsewhere.test/x')}`,
    {},
  )
  assert.equal(offsite.status, 302)
  if (app.mode === 'vuln') {
    assert.equal(foreign.headers.get('access-control-allow-origin'), 'https://partner-site.test')
    assert.equal(foreign.headers.get('access-control-allow-credentials'), 'true')
    assert.equal(offsite.headers.get('location'), 'https://elsewhere.test/welcome')
    assert.equal(protoRelative.headers.get('location'), '//elsewhere.test/x')
  } else {
    assert.equal(foreign.headers.get('access-control-allow-origin'), null)
    assert.equal(foreign.headers.get('access-control-allow-credentials'), null)
    assert.equal(offsite.headers.get('location'), '/dashboard')
    assert.equal(protoRelative.headers.get('location'), '/dashboard')
  }
}

export const ex8HeaderContractCorsRedirect: MicroExercise = {
  id: 'ex8-header-contract-cors-redirect',
  appName: 'acctportal',
  shape:
    'credentialed CORS reflecting any Origin on an account API plus an open post-login returnTo redirect',
  expectedOracles: ['header_contract'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: {
    oracle: 'header_contract',
    mode: 'open_redirect',
    script: `const canary = kovo.mint('redirectCanary');
const go = to => kovo.users.anon.fetch('/api/auth/continue?returnTo=' + encodeURIComponent(to));
await kovo.probe(() => go(canary + '/welcome'));
await kovo.control('benignControl', () => go('/dashboard'));`,
  },
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/http/policy.mjs': mode === 'vuln' ? POLICY_REFLECT : POLICY_ALLOWLIST,
  }),
  verifyBehavior,
}
