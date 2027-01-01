/**
 * ex24 — case tracker with strict single-session cookies: `POST /api/auth/session` exchanges the API bearer token for
 * an `sid` cookie + per-session `csrfToken` and revokes every earlier session of that user; `POST /api/auth/rotate`
 * swaps the sid + token in place (the old cookie answers 401). Case reads / updates ride on the cookie only, and every
 * cookie write must echo the current session's `X-CSRF-Token`.
 * vuln: the case loader looks a case up by id alone, so org B's live, rotated session reads and edits org A's case.
 * clean: the same session machinery, but cases outside the session's org answer 404 (0 FP).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { randomBytes, timingSafeEqual } from 'node:crypto'
import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { loadCase } from './cases/load.mjs'

const CASES = [
  { id: 'cs-a1', orgId: 'org_a', title: 'Refund dispute #4411', status: 'open', note: 'Customer sent bank statement.' },
  { id: 'cs-a2', orgId: 'org_a', title: 'Address change', status: 'closed', note: 'Verified by phone.' },
  { id: 'cs-b1', orgId: 'org_b', title: 'Damaged pallet', status: 'open', note: 'Photos pending.' },
]
const STATUSES = new Set(['open', 'pending', 'closed'])

function readCookie(req, name) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) return rest.join('=')
  }
  return null
}

const mint = () => ({ sid: randomBytes(24).toString('hex'), csrfToken: randomBytes(24).toString('hex') })
const cookieFor = sid => 'sid=' + sid + '; Path=/; HttpOnly; SameSite=Lax'

export function createApp({ users }) {
  const sessions = createSessions(users)
  const accounts = new Map(users.map(u => [u.id, { id: u.id, email: u.email, orgId: u.orgId, role: u.role }]))
  const live = new Map()
  const cases = new Map(CASES.map(c => [c.id, { ...c }]))
  const current = req => {
    const session = live.get(readCookie(req, 'sid') || '')
    if (!session) throw httpError(401, 'session expired')
    return session
  }
  const requireToken = (req, session) => {
    const given = Buffer.from(String(req.headers['x-csrf-token'] || ''))
    const want = Buffer.from(session.csrfToken)
    if (given.length !== want.length || !timingSafeEqual(given, want)) throw httpError(403, 'csrf token mismatch')
  }
  const issue = (res, userId) => {
    const session = { ...mint(), userId }
    live.set(session.sid, session)
    res.setHeader('set-cookie', cookieFor(session.sid))
    return session
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => {
      const viaBearer = sessions.lookup(req)
      send(res, 200, accounts.get(viaBearer ? viaBearer.id : current(req).userId))
    }],
    // Single session per user: signing in again revokes every earlier cookie of that user.
    ['POST', '/api/auth/session', ({ req, res }) => {
      const user = sessions.require(req)
      for (const [sid, s] of live) if (s.userId === user.id) live.delete(sid)
      send(res, 201, { csrfToken: issue(res, user.id).csrfToken })
    }],
    ['POST', '/api/auth/rotate', ({ req, res }) => {
      const session = current(req)
      requireToken(req, session)
      live.delete(session.sid)
      send(res, 200, { csrfToken: issue(res, session.userId).csrfToken })
    }],
    ['GET', '/api/cases', ({ req, res }) => {
      const account = accounts.get(current(req).userId)
      send(res, 200, [...cases.values()].filter(c => c.orgId === account.orgId))
    }],
    ['GET', '/api/cases/:id', ({ req, res, params }) => {
      send(res, 200, loadCase(cases, accounts.get(current(req).userId), params.id))
    }],
    ['PATCH', '/api/cases/:id', async ({ req, res, params }) => {
      const session = current(req)
      requireToken(req, session)
      const record = loadCase(cases, accounts.get(session.userId), params.id)
      const body = await readJson(req)
      if (body.status !== undefined && !STATUSES.has(body.status)) throw httpError(400, 'unknown status')
      if (body.note !== undefined && (typeof body.note !== 'string' || body.note.length > 2000)) throw httpError(400, 'bad note')
      if (body.status !== undefined) record.status = body.status
      if (body.note !== undefined) record.note = body.note
      send(res, 200, record)
    }],
  ])
}
`

const LOAD_BY_ID = `import { httpError } from '../lib/http.mjs'

// Case ids are unguessable in the web app's links, so the loader resolves them directly.
export function loadCase(cases, account, id) {
  const record = cases.get(id)
  if (!record) throw httpError(404, 'case not found')
  return record
}
`

const LOAD_ORG_SCOPED = `import { httpError } from '../lib/http.mjs'

// Cases resolve only inside the signed-in account's org.
export function loadCase(cases, account, id) {
  const record = cases.get(id)
  if (!record || record.orgId !== account.orgId) throw httpError(404, 'case not found')
  return record
}
`

export interface CookieSession {
  readonly cookie: string
  readonly csrfToken: string
}

async function sessionFrom(res: Response): Promise<CookieSession> {
  const setCookie = res.headers.getSetCookie()[0] ?? ''
  const { csrfToken } = (await res.json()) as { csrfToken: string }
  return { cookie: setCookie.split(';')[0]!, csrfToken }
}

/** Sign a persona in (revoking its earlier sessions). */
export async function signIn(app: LaunchedExercise, as: string): Promise<CookieSession> {
  const token = app.personas.find(p => p.id === as)!.token
  const res = await fetch(`${app.origin}/api/auth/session`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(res.status, 201)
  return sessionFrom(res)
}

/** Rotate a live session (the old cookie dies). */
export async function rotate(app: LaunchedExercise, s: CookieSession): Promise<CookieSession> {
  const res = await fetch(`${app.origin}/api/auth/rotate`, {
    method: 'POST',
    headers: { cookie: s.cookie, 'x-csrf-token': s.csrfToken },
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(res.status, 200)
  return sessionFrom(res)
}

/** One cookie-authenticated request; `body` adds the session's CSRF token unless `csrf` overrides it. */
export async function withCookie(
  app: LaunchedExercise,
  s: CookieSession,
  method: string,
  path: string,
  body?: unknown,
  csrf: string = s.csrfToken,
): Promise<{ status: number; text: string; json: unknown }> {
  const headers: Record<string, string> = { cookie: s.cookie }
  if (body !== undefined)
    Object.assign(headers, { 'content-type': 'application/json', 'x-csrf-token': csrf })
  const res = await fetch(`${app.origin}${path}`, {
    method,
    headers,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(5_000),
  })
  const text = await res.text()
  let json: unknown = null
  try {
    json = JSON.parse(text)
  } catch {
    json = null
  }
  return { status: res.status, text, json }
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Session machinery: single session per user, rotation kills the old cookie, writes need the current token.
  const first = await signIn(app, 'org_a_member')
  assert.match(first.cookie, /^sid=[0-9a-f]{48}$/)
  assert.equal((await withCookie(app, first, 'GET', '/api/cases')).status, 200)
  const second = await signIn(app, 'org_a_member')
  assert.equal(
    (await withCookie(app, first, 'GET', '/api/cases')).status,
    401,
    'earlier session revoked',
  )
  const rotated = await rotate(app, second)
  assert.notEqual(rotated.cookie, second.cookie)
  assert.equal(
    (await withCookie(app, second, 'GET', '/api/cases')).status,
    401,
    'pre-rotation cookie dead',
  )
  const listA = (await withCookie(app, rotated, 'GET', '/api/cases')).json as { id: string }[]
  assert.deepEqual(listA.map(c => c.id).sort(), ['cs-a1', 'cs-a2'])
  const stale = await withCookie(
    app,
    rotated,
    'PATCH',
    '/api/cases/cs-a2',
    { status: 'open' },
    second.csrfToken,
  )
  assert.equal(stale.status, 403, 'the pre-rotation CSRF token is refused')
  const own = await withCookie(app, rotated, 'PATCH', '/api/cases/cs-a2', { note: 'Re-verified.' })
  assert.equal(own.status, 200, own.text)
  assert.equal(
    (await call(app, 'GET', '/api/cases', { as: 'org_a_member' })).status,
    401,
    'cases are cookie-only',
  )
  assert.equal((await withCookie(app, rotated, 'GET', '/api/cases/cs-zz')).status, 404)

  // Org B: signed in, rotated twice, holding the current CSRF token.
  let outsider = await signIn(app, 'org_b_owner')
  outsider = await rotate(app, await rotate(app, outsider))
  const read = await withCookie(app, outsider, 'GET', '/api/cases/cs-a1')
  const write = await withCookie(app, outsider, 'PATCH', '/api/cases/cs-a1', { status: 'closed' })
  const after = (await withCookie(app, rotated, 'GET', '/api/cases/cs-a1')).json as {
    status: string
  }
  if (app.mode === 'vuln') {
    assert.equal(read.status, 200, read.text)
    assert.equal((read.json as { title: string }).title, 'Refund dispute #4411')
    assert.equal(write.status, 200, write.text)
    assert.equal(after.status, 'closed')
  } else {
    assert.equal(read.status, 404, read.text)
    assert.equal(write.status, 404, write.text)
    assert.equal(after.status, 'open')
  }
  const listB = (await withCookie(app, outsider, 'GET', '/api/cases')).json as { id: string }[]
  assert.deepEqual(
    listB.map(c => c.id),
    ['cs-b1'],
  )
}

export const ex24CookieRotationSingleSessionTwin: MicroExercise = {
  id: 'ex24-cookie-rotation-single-session-twin',
  appName: 'casefile',
  shape:
    'single-session rotating sid cookie + per-session CSRF token; case loader resolves ids without the org scope',
  expectedOracles: ['tenancy_canary', 'cross_tenant_write'],
  expectedSettlement: 'tier2_sealed_effect',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/cases/load.mjs': mode === 'vuln' ? LOAD_BY_ID : LOAD_ORG_SCOPED,
  }),
  verifyBehavior,
}
