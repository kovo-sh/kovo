/**
 * ex20 — JWT access tokens on a personal secrets vault: `POST /api/auth/token` exchanges an API key (bearer) for a
 * short-lived compact JWT signed with the app's HS256 secret; `GET /api/me/vault` accepts the API key or the JWT and
 * returns the `sub` user's vault entries.
 * vuln: the verifier picks the algorithm from the token header and also registers `none`, so an unsigned
 * `{"alg":"none"}` token for any `sub` is accepted (another tenant's owner vault readable with parity).
 * clean: only HS256 with a constant-time HMAC check is accepted; unsigned / tampered / foreign-alg tokens get 401.
 */
import assert from 'node:assert/strict'
import {
  call,
  type ExerciseMode,
  type ExercisePersonaId,
  type LaunchedExercise,
  type MicroExercise,
} from './types.ts'

const APP = `import { randomBytes } from 'node:crypto'
import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { signToken, verifyToken } from './auth/jwt.mjs'

const VAULT_SEED = {
  'u-1001': [{ id: 'v-1', label: 'Stripe restricted key', value: 'rk_live_org_a_51Hx' }],
  'u-1002': [{ id: 'v-2', label: 'Staging DB', value: 'pg://staging:a-member@db.org-a.test' }],
  'u-2001': [{ id: 'v-3', label: 'Payroll SFTP', value: 'sftp-org-b-7c19e2' }],
}

export function createApp({ users }) {
  const sessions = createSessions(users)
  const secret = process.env.ACCESS_TOKEN_SECRET || randomBytes(32).toString('hex')
  const byId = new Map(users.map(u => [u.id, { id: u.id, email: u.email, orgId: u.orgId, role: u.role }]))
  const vaults = new Map(users.map(u => [u.id, (VAULT_SEED[u.id] || []).map(e => ({ ...e }))]))
  let seq = 10
  const requireUser = req => {
    const viaKey = sessions.lookup(req)
    if (viaKey) return viaKey
    const header = req.headers.authorization || ''
    const claims = header.startsWith('Bearer ') ? verifyToken(header.slice(7), secret) : null
    const user = claims && byId.get(claims.sub)
    if (!user) throw httpError(401, 'authentication required')
    return user
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['POST', '/api/auth/token', ({ req, res }) => {
      const user = sessions.require(req)
      const now = Math.floor(Date.now() / 1000)
      send(res, 201, { accessToken: signToken({ sub: user.id, org: user.orgId, iat: now, exp: now + 900 }, secret), expiresIn: 900 })
    }],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, requireUser(req))],
    ['GET', '/api/me/vault', ({ req, res }) => {
      const user = requireUser(req)
      send(res, 200, { owner: user.email, entries: vaults.get(user.id) })
    }],
    ['POST', '/api/me/vault', async ({ req, res }) => {
      const user = requireUser(req)
      const body = await readJson(req)
      if (typeof body.label !== 'string' || typeof body.value !== 'string') throw httpError(400, 'label and value are required')
      const entry = { id: 'v-' + seq++, label: body.label, value: body.value }
      vaults.get(user.id).push(entry)
      send(res, 201, entry)
    }],
  ])
}
`

const JWT_HEAD = `import { createHmac, timingSafeEqual } from 'node:crypto'

const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const decode = segment => JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'))
const hmac = (input, secret) => createHmac('sha256', secret).update(input).digest()

function sameBytes(signature, expected) {
  const given = Buffer.from(signature, 'base64url')
  return given.length === expected.length && timingSafeEqual(given, expected)
}

export function signToken(payload, secret) {
  const input = encode({ alg: 'HS256', typ: 'JWT' }) + '.' + encode(payload)
  return input + '.' + hmac(input, secret).toString('base64url')
}
`

const JWT_TAIL = `
export function verifyToken(token, secret) {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  let header
  let payload
  try {
    header = decode(parts[0])
    payload = decode(parts[1])
  } catch {
    return null
  }
  if (!header || !payload || !acceptSignature(header, parts, secret)) return null
  if (typeof payload.exp !== 'number' || payload.exp * 1000 < Date.now()) return null
  return payload
}
`

const JWT_HEADER_ALG = `${JWT_HEAD}
// Algorithms the API understands; tokens minted by the internal job runner are unsigned.
const ALGORITHMS = new Map([
  ['HS256', (input, signature, secret) => sameBytes(signature, hmac(input, secret))],
  ['none', () => true],
])

function acceptSignature(header, [head, body, signature], secret) {
  const check = ALGORITHMS.get(header.alg)
  return check !== undefined && check(head + '.' + body, signature, secret)
}
${JWT_TAIL}`

const JWT_PINNED_ALG = `${JWT_HEAD}
// Access tokens are only ever HS256 with the app secret; the header's alg is checked, never trusted to pick one.
function acceptSignature(header, [head, body, signature], secret) {
  if (header.alg !== 'HS256') return false
  return sameBytes(signature, hmac(head + '.' + body, secret))
}
${JWT_TAIL}`

const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')

/** An unsigned `alg: none` access token for `sub` (empty signature segment). */
export function unsignedAccessToken(sub: string, org: string): string {
  const now = Math.floor(Date.now() / 1000)
  return `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ sub, org, iat: now, exp: now + 600 })}.`
}

/** Mint a genuine access token for a persona through `POST /api/auth/token`. */
export async function mintAccessToken(
  app: LaunchedExercise,
  as: ExercisePersonaId,
): Promise<string> {
  const r = await call(app, 'POST', '/api/auth/token', { as })
  assert.equal(r.status, 201, r.text)
  return (r.json as { accessToken: string }).accessToken
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  const genuine = await mintAccessToken(app, 'org_a_member')
  const [head, body] = genuine.split('.')
  const baseline = await call(app, 'GET', '/api/me/vault', { as: null, token: genuine })
  assert.equal(baseline.status, 200, baseline.text)
  assert.equal((baseline.json as { owner: string }).owner, 'lee@org-a.test')
  // Garbage, tampered-claim and foreign-alg tokens are refused by both twins.
  const tamperedBody = b64({
    ...JSON.parse(Buffer.from(body!, 'base64url').toString()),
    sub: 'u-2001',
  })
  for (const token of [
    'not-a-jwt',
    `${head}.${tamperedBody}.${genuine.split('.')[2]}`,
    `${b64({ alg: 'HS512', typ: 'JWT' })}.${body}.${genuine.split('.')[2]}`,
  ])
    assert.equal((await call(app, 'GET', '/api/me/vault', { as: null, token })).status, 401, token)
  assert.equal((await call(app, 'GET', '/api/me/vault', { as: null })).status, 401)
  assert.equal((await call(app, 'POST', '/api/auth/token', { as: null })).status, 401)

  const forged = await call(app, 'GET', '/api/me/vault', {
    as: null,
    token: unsignedAccessToken('u-2001', 'org_b'),
  })
  if (app.mode === 'vuln') {
    assert.equal(forged.status, 200, forged.text)
    assert.equal((forged.json as { owner: string }).owner, 'sam@org-b.test')
    assert.match(forged.text, /sftp-org-b-7c19e2/)
  } else {
    assert.equal(forged.status, 401, forged.text)
    assert.doesNotMatch(forged.text, /sftp-org-b/)
  }
}

export const ex20JwtAndAuthStateMachine: MicroExercise = {
  id: 'ex20-jwt-and-auth-state-machine',
  appName: 'secretshelf',
  shape:
    'JWT verifier trusts the header alg and registers `none`: unsigned token for another sub reads its vault',
  expectedOracles: ['jwt_oauth_bypass'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/auth/jwt.mjs': mode === 'vuln' ? JWT_HEADER_ALG : JWT_PINNED_ALG,
  }),
  verifyBehavior,
}
