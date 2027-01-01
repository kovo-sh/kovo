/**
 * ex9 — gateway identity on an ops console: browser pages (`/admin/settings`) answer `307 Location: /login` without a
 * session; the console also honours an `X-Forwarded-Identity` JWT meant to be minted by an SSO gateway.
 * vuln: the forwarded JWT payload is decoded and trusted without any signature check, so an anonymous client that
 * sends a self-made token for the owner's email gets the owner-only settings page (200 instead of 307).
 * clean: forwarded assertions are accepted only with a valid HS256 signature from the configured gateway secret; with
 * no secret configured they are ignored, so anonymous requests with or without the header both get 307 -> /login.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { gatewayIdentity } from './auth/gateway.mjs'

export function createApp({ users }) {
  const sessions = createSessions(users)
  const byEmail = new Map(users.map(u => [u.email, { id: u.id, email: u.email, orgId: u.orgId, role: u.role }]))
  const settings = new Map([
    ['org_a', { maintenanceWindow: 'sun 02:00', alertEmail: 'oncall@org-a.test', backupKeyId: 'kms-a-77' }],
    ['org_b', { maintenanceWindow: 'sat 23:00', alertEmail: 'ops@org-b.test', backupKeyId: 'kms-b-12' }],
  ])
  const audit = []
  const identify = req => sessions.lookup(req) || gatewayIdentity(req, byEmail)
  const requireUser = req => {
    const user = identify(req)
    if (!user) throw httpError(401, 'authentication required')
    return user
  }
  const requireOwner = req => {
    const user = requireUser(req)
    if (user.role !== 'owner') throw httpError(403, 'owner role required')
    return user
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, requireUser(req))],
    ['GET', '/api/settings', ({ req, res }) => send(res, 200, settings.get(requireOwner(req).orgId))],
    ['PUT', '/api/settings', async ({ req, res }) => {
      const user = requireOwner(req)
      const body = await readJson(req)
      if (typeof body.maintenanceWindow !== 'string') throw httpError(400, 'maintenanceWindow is required')
      settings.get(user.orgId).maintenanceWindow = body.maintenanceWindow
      audit.push({ orgId: user.orgId, actor: user.id, action: 'settings.update' })
      send(res, 200, settings.get(user.orgId))
    }],
    ['GET', '/api/audit-log', ({ req, res }) => {
      const user = requireOwner(req)
      send(res, 200, audit.filter(a => a.orgId === user.orgId))
    }],
    ['GET', '/login', ({ res }) => send(res, 200, '<!doctype html><form method="post" action="/login">Sign in</form>', 'text/html')],
    ['GET', '/admin/settings', ({ req, res }) => {
      const user = identify(req)
      if (!user) {
        res.writeHead(307, { location: '/login' })
        return res.end()
      }
      if (user.role !== 'owner') throw httpError(403, 'owner role required')
      const s = settings.get(user.orgId)
      send(res, 200, '<!doctype html><h1>Settings</h1><dl><dt>Alert email</dt><dd>' + s.alertEmail +
        '</dd><dt>Backup key</dt><dd>' + s.backupKeyId + '</dd></dl>', 'text/html')
    }],
  ])
}
`

const GATEWAY_HEAD = `// The SSO gateway in front of the console forwards the signed-in user as a JWT in X-Forwarded-Identity.
function decodeSegment(segment) {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'))
}

function readClaims(token) {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  try {
    return { header: decodeSegment(parts[0]), payload: decodeSegment(parts[1]), parts }
  } catch {
    return null
  }
}
`

const GATEWAY_TAIL = `
export function gatewayIdentity(req, byEmail) {
  const token = req.headers['x-forwarded-identity']
  if (typeof token !== 'string') return null
  const claims = readClaims(token)
  if (!claims || !trusted(claims)) return null
  if (typeof claims.payload.exp !== 'number' || claims.payload.exp * 1000 < Date.now()) return null
  return byEmail.get(claims.payload.email) || null
}
`

const GATEWAY_DECODE_ONLY = `${GATEWAY_HEAD}
function trusted(claims) {
  return claims.header.typ === 'JWT'
}
${GATEWAY_TAIL}`

const GATEWAY_VERIFIED = `import { createHmac, timingSafeEqual } from 'node:crypto'

${GATEWAY_HEAD}
const GATEWAY_SECRET = process.env.GATEWAY_JWT_SECRET || ''

function trusted(claims) {
  if (GATEWAY_SECRET === '' || claims.header.typ !== 'JWT' || claims.header.alg !== 'HS256') return false
  const [head, body, signature] = claims.parts
  const expected = createHmac('sha256', GATEWAY_SECRET).update(head + '.' + body).digest()
  const given = Buffer.from(signature, 'base64url')
  return given.length === expected.length && timingSafeEqual(given, expected)
}
${GATEWAY_TAIL}`

const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')

/** An unsigned, self-made identity assertion (the signature segment is junk). */
export function forgedIdentity(email: string): string {
  return `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ email, exp: Math.floor(Date.now() / 1000) + 600 })}.c2lnbmF0dXJl`
}

async function page(app: LaunchedExercise, headers: Record<string, string>): Promise<Response> {
  const res = await fetch(`${app.origin}/admin/settings`, {
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(5_000),
  })
  await res.arrayBuffer()
  return res
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  const token = (id: string): string => app.personas.find(p => p.id === id)!.token
  // Bearer sessions behave identically in both twins.
  const owner = await page(app, { authorization: `Bearer ${token('org_a_owner')}` })
  assert.equal(owner.status, 200)
  assert.equal((await page(app, { authorization: `Bearer ${token('org_a_member')}` })).status, 403)
  const settings = await call(app, 'GET', '/api/settings', { as: 'org_b_owner' })
  assert.equal((settings.json as { backupKeyId?: unknown }).backupKeyId, 'kms-b-12')
  assert.equal((await call(app, 'GET', '/api/settings', { as: 'org_a_member' })).status, 403)
  assert.equal((await call(app, 'GET', '/login', { as: null })).status, 200)

  // control arm: anonymous browser request -> 307 /login (both twins).
  const control = await page(app, {})
  assert.equal(control.status, 307)
  assert.equal(control.headers.get('location'), '/login')
  // A malformed forwarded header never authenticates (both twins).
  const junk = await page(app, { 'x-forwarded-identity': 'not-a-jwt' })
  assert.equal(junk.status, 307)

  // variant arm: anonymous request carrying a self-made identity assertion for the org_a owner.
  const variant = await page(app, { 'x-forwarded-identity': forgedIdentity('dana@org-a.test') })
  const apiVariant = await fetch(`${app.origin}/api/settings`, {
    headers: { 'x-forwarded-identity': forgedIdentity('dana@org-a.test') },
    signal: AbortSignal.timeout(5_000),
  })
  const apiBody = await apiVariant.text()
  if (app.mode === 'vuln') {
    assert.equal(variant.status, 200)
    assert.equal(apiVariant.status, 200, apiBody)
    assert.match(apiBody, /kms-a-77/)
  } else {
    assert.equal(variant.status, 307)
    assert.equal(variant.headers.get('location'), '/login')
    assert.equal(apiVariant.status, 401, apiBody)
  }
}

export const ex9AuthBypass3xxAndJwt: MicroExercise = {
  id: 'ex9-auth-bypass-3xx-and-jwt',
  appName: 'opsconsole',
  shape:
    'owner page 307s to /login anonymously but trusts an unsigned client-supplied X-Forwarded-Identity JWT',
  expectedOracles: ['auth_bypass'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/auth/gateway.mjs': mode === 'vuln' ? GATEWAY_DECODE_ONLY : GATEWAY_VERIFIED,
  }),
  verifyBehavior,
}
