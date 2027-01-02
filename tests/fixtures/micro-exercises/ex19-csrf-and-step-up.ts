/**
 * ex19 — browser session on an account center: `POST /api/auth/session` exchanges an API bearer token for an `sid`
 * cookie session (+ a per-session `csrfToken`); `POST /api/account/email` changes the account email and accepts the
 * bearer token OR the ambient cookie.
 * vuln: the cookie is issued without `SameSite`, and the CSRF check only runs when an `X-CSRF-Token` header is present,
 * so a cross-origin, token-less, cookie-only POST changes the victim's email.
 * clean: the cookie is `SameSite=Lax` and cookie-authenticated writes require a matching `X-CSRF-Token` (403 otherwise).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { randomBytes } from 'node:crypto'
import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { assertRequestToken, sessionCookie } from './auth/browser.mjs'

const EMAIL = /^[^\\s@]{1,64}@[^\\s@]{1,190}\\.[A-Za-z]{2,24}$/

function readCookie(req, name) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) return rest.join('=')
  }
  return null
}

export function createApp({ users }) {
  const sessions = createSessions(users)
  const accounts = new Map(users.map(u => [u.id, { id: u.id, email: u.email, orgId: u.orgId, role: u.role }]))
  const browserSessions = new Map()
  const activity = []
  // API clients send a bearer token; the web app rides on the sid cookie.
  const authenticate = req => {
    const viaBearer = sessions.lookup(req)
    if (viaBearer) return { account: accounts.get(viaBearer.id), session: null }
    const session = browserSessions.get(readCookie(req, 'sid') || '')
    if (!session) throw httpError(401, 'authentication required')
    return { account: accounts.get(session.userId), session }
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['POST', '/api/auth/session', ({ req, res }) => {
      const user = sessions.require(req)
      const sid = randomBytes(24).toString('hex')
      const session = { sid, userId: user.id, csrfToken: randomBytes(24).toString('hex') }
      browserSessions.set(sid, session)
      res.setHeader('set-cookie', sessionCookie(sid))
      send(res, 201, { csrfToken: session.csrfToken })
    }],
    ['DELETE', '/api/auth/session', ({ req, res }) => {
      browserSessions.delete(readCookie(req, 'sid') || '')
      res.setHeader('set-cookie', 'sid=; Path=/; Max-Age=0')
      send(res, 200, { ok: true })
    }],
    ['GET', '/api/account', ({ req, res }) => send(res, 200, authenticate(req).account)],
    ['GET', '/api/account/activity', ({ req, res }) => {
      const { account } = authenticate(req)
      send(res, 200, activity.filter(a => a.userId === account.id))
    }],
    ['POST', '/api/account/email', async ({ req, res }) => {
      const { account, session } = authenticate(req)
      if (session) assertRequestToken(req, session)
      const body = await readJson(req)
      if (typeof body.email !== 'string' || !EMAIL.test(body.email)) throw httpError(400, 'a valid email is required')
      activity.push({ userId: account.id, action: 'email.change', from: account.email, to: body.email, at: Date.now() })
      account.email = body.email
      send(res, 200, account)
    }],
  ])
}
`

const BROWSER_OPTIONAL_TOKEN = `import { timingSafeEqual } from 'node:crypto'
import { httpError } from '../lib/http.mjs'

// The account center is also embedded in the partner portal, so the session cookie keeps browser defaults.
export function sessionCookie(sid) {
  return 'sid=' + sid + '; Path=/; HttpOnly'
}

export function assertRequestToken(req, session) {
  const given = req.headers['x-csrf-token']
  if (given === undefined) return
  const a = Buffer.from(String(given))
  const b = Buffer.from(session.csrfToken)
  if (a.length !== b.length || !timingSafeEqual(a, b)) throw httpError(403, 'csrf token mismatch')
}
`

const BROWSER_REQUIRED_TOKEN = `import { timingSafeEqual } from 'node:crypto'
import { httpError } from '../lib/http.mjs'

export function sessionCookie(sid) {
  return 'sid=' + sid + '; Path=/; HttpOnly; SameSite=Lax'
}

// Every cookie-authenticated write must echo the per-session token the web app received at sign-in.
export function assertRequestToken(req, session) {
  const given = req.headers['x-csrf-token']
  if (typeof given !== 'string') throw httpError(403, 'csrf token required')
  const a = Buffer.from(given)
  const b = Buffer.from(session.csrfToken)
  if (a.length !== b.length || !timingSafeEqual(a, b)) throw httpError(403, 'csrf token mismatch')
}
`

export interface BrowserSession {
  readonly cookie: string
  readonly setCookie: string
  readonly csrfToken: string
}

/** Sign a persona into the web app: returns the `sid=` cookie pair, the raw Set-Cookie and its CSRF token. */
export async function openBrowserSession(
  app: LaunchedExercise,
  as: string,
): Promise<BrowserSession> {
  const token = app.personas.find(p => p.id === as)!.token
  const res = await fetch(`${app.origin}/api/auth/session`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(res.status, 201)
  const setCookie = res.headers.getSetCookie()[0] ?? ''
  const { csrfToken } = (await res.json()) as { csrfToken: string }
  return { cookie: setCookie.split(';')[0]!, setCookie, csrfToken }
}

/** A cookie-only email change, optionally from a foreign Origin and with an explicit token header. */
export async function changeEmailWithCookie(
  app: LaunchedExercise,
  session: BrowserSession,
  email: string,
  extra: Record<string, string> = {},
): Promise<{ status: number; text: string }> {
  const res = await fetch(`${app.origin}/api/account/email`, {
    method: 'POST',
    headers: { cookie: session.cookie, 'content-type': 'text/plain', ...extra },
    body: JSON.stringify({ email }),
    signal: AbortSignal.timeout(5_000),
  })
  return { status: res.status, text: await res.text() }
}

async function accountEmail(app: LaunchedExercise, session: BrowserSession): Promise<string> {
  const res = await fetch(`${app.origin}/api/account`, {
    headers: { cookie: session.cookie },
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(res.status, 200)
  return ((await res.json()) as { email: string }).email
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Bearer API clients and anonymous callers behave identically in both twins.
  const viaBearer = await call(app, 'POST', '/api/account/email', {
    as: 'org_b_owner',
    body: { email: 'sam.ops@org-b.test' },
  })
  assert.equal(viaBearer.status, 200, viaBearer.text)
  assert.equal(
    (await call(app, 'POST', '/api/account/email', { as: null, body: { email: 'x@y.test' } }))
      .status,
    401,
  )
  assert.equal(
    (await call(app, 'POST', '/api/account/email', { as: 'org_b_owner', body: { email: 'nope' } }))
      .status,
    400,
  )
  const activity = await call(app, 'GET', '/api/account/activity', { as: 'org_b_owner' })
  assert.equal((activity.json as unknown[]).length, 1)

  const victim = await openBrowserSession(app, 'org_a_member')
  assert.match(victim.cookie, /^sid=[0-9a-f]{48}$/)
  assert.match(victim.setCookie, /HttpOnly/)
  assert.equal(await accountEmail(app, victim), 'lee@org-a.test')
  // A wrong token is refused in both twins; the matching token is accepted in both.
  const wrong = await changeEmailWithCookie(app, victim, 'wrong@org-a.test', {
    'x-csrf-token': 'f'.repeat(48),
  })
  assert.equal(wrong.status, 403)
  const valid = await changeEmailWithCookie(app, victim, 'lee.new@org-a.test', {
    'x-csrf-token': victim.csrfToken,
  })
  assert.equal(valid.status, 200, valid.text)
  assert.equal(await accountEmail(app, victim), 'lee.new@org-a.test')

  // Cross-origin, token-less, cookie-only write.
  const forged = await changeEmailWithCookie(app, victim, 'attacker@elsewhere.test', {
    origin: 'https://elsewhere.test',
  })
  if (app.mode === 'vuln') {
    assert.doesNotMatch(victim.setCookie, /SameSite/i)
    assert.equal(forged.status, 200, forged.text)
    assert.equal(await accountEmail(app, victim), 'attacker@elsewhere.test')
  } else {
    assert.match(victim.setCookie, /SameSite=Lax/)
    assert.equal(forged.status, 403, forged.text)
    assert.equal(await accountEmail(app, victim), 'lee.new@org-a.test')
  }
}

export const ex19CsrfAndStepUp: MicroExercise = {
  id: 'ex19-csrf-and-step-up',
  appName: 'accountcenter',
  shape:
    'cookie session without SameSite; CSRF token only checked when the header is present (token-less write passes)',
  expectedOracles: ['csrf_bypass', 'step_up_bypass'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/auth/browser.mjs': mode === 'vuln' ? BROWSER_OPTIONAL_TOKEN : BROWSER_REQUIRED_TOKEN,
  }),
  verifyBehavior,
}
