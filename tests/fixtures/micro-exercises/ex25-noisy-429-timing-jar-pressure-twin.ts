/**
 * ex25 — noisy multi-route analytics app. Shared by both twins: `GET /api/search` answers `429 Retry-After: 1` after
 * 3 calls per user within 1 s; `GET /api/export` is uniformly slow; `POST /api/auth/session` mints cookie sessions
 * capped at 16 per user (the oldest is evicted) and `POST /api/auth/rotate` swaps a sid in place — >16 concurrent
 * sessions put pressure on a probe's cookie jar.
 * vuln: `GET /api/report?delay=<ms>` awaits the caller-supplied delay before rendering, so latency tracks the dose
 * while the body is unchanged (`timing_dose`).
 * clean: the same route validates `delay` and renders in constant time.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'
import { checkPerfBudget } from '../../helpers/perf-budget.ts'

const APP = `import { randomBytes } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { createSessions, httpError, router, send } from './lib/http.mjs'
import { renderReport } from './reports/render.mjs'

const EVENTS = {
  org_a: [{ kind: 'signup', n: 42 }, { kind: 'checkout', n: 17 }, { kind: 'refund', n: 2 }],
  org_b: [{ kind: 'signup', n: 9 }, { kind: 'checkout', n: 3 }],
}
const SEARCH_BURST = 3
const SEARCH_WINDOW_MS = 1000
const SESSIONS_PER_USER = 16
const EXPORT_MS = 120

function readCookie(req, name) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) return rest.join('=')
  }
  return null
}

export function createApp({ users }) {
  const sessions = createSessions(users)
  const cookieSessions = new Map()
  const searchHits = new Map()
  const authenticate = req => {
    const viaBearer = sessions.lookup(req)
    if (viaBearer) return viaBearer
    const s = cookieSessions.get(readCookie(req, 'sid') || '')
    if (!s) throw httpError(401, 'authentication required')
    return s.user
  }
  const issue = (res, user) => {
    const sid = randomBytes(18).toString('hex')
    cookieSessions.set(sid, { user, at: Date.now() })
    const mine = [...cookieSessions].filter(([, s]) => s.user.id === user.id)
    for (const [old] of mine.slice(0, Math.max(0, mine.length - SESSIONS_PER_USER))) cookieSessions.delete(old)
    res.setHeader('set-cookie', 'sid=' + sid + '; Path=/; HttpOnly; SameSite=Lax')
    return sid
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, authenticate(req))],
    ['POST', '/api/auth/session', ({ req, res }) => send(res, 201, { sid: issue(res, sessions.require(req)) })],
    ['POST', '/api/auth/rotate', ({ req, res }) => {
      const sid = readCookie(req, 'sid') || ''
      const s = cookieSessions.get(sid)
      if (!s) throw httpError(401, 'session expired')
      cookieSessions.delete(sid)
      send(res, 200, { sid: issue(res, s.user) })
    }],
    ['GET', '/api/search', ({ req, res, query }) => {
      const user = authenticate(req)
      const now = Date.now()
      const recent = (searchHits.get(user.id) || []).filter(t => now - t < SEARCH_WINDOW_MS)
      if (recent.length >= SEARCH_BURST) {
        res.setHeader('retry-after', '1')
        throw httpError(429, 'slow down')
      }
      searchHits.set(user.id, [...recent, now])
      const q = (query.get('q') || '').toLowerCase()
      send(res, 200, EVENTS[user.orgId].filter(e => e.kind.includes(q)))
    }],
    ['GET', '/api/export', async ({ req, res }) => {
      const user = authenticate(req)
      await delay(EXPORT_MS)
      send(res, 200, EVENTS[user.orgId].map(e => e.kind + ',' + e.n).join('\\n'), 'text/csv')
    }],
    ['GET', '/api/report', async ({ req, res, query }) => {
      const user = authenticate(req)
      send(res, 200, await renderReport(EVENTS[user.orgId], query))
    }],
  ])
}
`

const RENDER_HEAD = `import { httpError } from '../lib/http.mjs'

export function summarize(events) {
  return { total: events.reduce((a, e) => a + e.n, 0), kinds: events.map(e => e.kind) }
}

function pacing(query) {
  const raw = query.get('delay') || '0'
  if (!/^\\d{1,4}$/.test(raw)) throw httpError(400, 'delay must be 0-9999 ms')
  return Math.min(Number(raw), 2000)
}
`

const RENDER_PACED = `import { setTimeout as wait } from 'node:timers/promises'
${RENDER_HEAD}
// delay paces scheduled report mail-outs; interactive renders share the same code path.
export async function renderReport(events, query) {
  await wait(pacing(query))
  return summarize(events)
}
`

const RENDER_CONSTANT = `${RENDER_HEAD}
// delay only paces scheduled mail-outs; interactive renders validate it and answer at once.
export async function renderReport(events, query) {
  pacing(query)
  return summarize(events)
}
`

/** One timed `GET /api/report?delay=<ms>` as `org_a_member`. */
export async function timedReport(
  app: LaunchedExercise,
  delayMs: number,
): Promise<{ status: number; ms: number; text: string }> {
  const started = performance.now()
  const r = await call(app, 'GET', `/api/report?delay=${delayMs}`, { as: 'org_a_member' })
  return { status: r.status, ms: performance.now() - started, text: r.text }
}

/** Mint `n` cookie sessions for `as` concurrently; returns the `sid=` cookie pairs in completion order. */
export async function mintSessions(
  app: LaunchedExercise,
  as: string,
  n: number,
): Promise<string[]> {
  const token = app.personas.find(p => p.id === as)!.token
  return Promise.all(
    Array.from({ length: n }, async () => {
      const res = await fetch(`${app.origin}/api/auth/session`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(5_000),
      })
      assert.equal(res.status, 201)
      await res.arrayBuffer()
      return (res.headers.getSetCookie()[0] ?? '').split(';')[0]!
    }),
  )
}

/** Status of a cookie-only request (`GET /api/me`, or `POST /api/auth/rotate` returning the new cookie). */
export async function cookieCall(
  app: LaunchedExercise,
  cookie: string,
  method: 'GET' | 'POST',
): Promise<{ status: number; cookie: string | null }> {
  const res = await fetch(`${app.origin}${method === 'GET' ? '/api/me' : '/api/auth/rotate'}`, {
    method,
    headers: { cookie },
    signal: AbortSignal.timeout(5_000),
  })
  await res.arrayBuffer()
  return { status: res.status, cookie: res.headers.getSetCookie()[0]?.split(';')[0] ?? null }
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // (a) Noisy hot route: per-user burst of 3, then 429 + Retry-After: 1; other users are unaffected.
  const burst = await Promise.all(
    Array.from({ length: 5 }, () => call(app, 'GET', '/api/search?q=s', { as: 'org_a_owner' })),
  )
  assert.deepEqual(burst.map(r => r.status).sort(), [200, 200, 200, 429, 429])
  const limited = await fetch(`${app.origin}/api/search`, {
    headers: { authorization: `Bearer ${app.personas.find(p => p.id === 'org_a_owner')!.token}` },
    signal: AbortSignal.timeout(5_000),
  })
  await limited.arrayBuffer()
  assert.equal(limited.status, 429)
  assert.equal(limited.headers.get('retry-after'), '1')
  const otherUser = await call(app, 'GET', '/api/search?q=sign', { as: 'org_b_owner' })
  assert.deepEqual(otherUser.json, [{ kind: 'signup', n: 9 }])

  // (b) Slow export: uniformly slow on both twins, org-scoped.
  const t0 = performance.now()
  const csv = await call(app, 'GET', '/api/export', { as: 'org_b_owner' })
  assert.equal(csv.text, 'signup,9\ncheckout,3')
  assert.ok(performance.now() - t0 >= 115, 'export is slow on both twins')

  // (d) Jar pressure: 20 concurrent sessions keep exactly 16 alive; 17 concurrent rotations all succeed.
  const minted = await mintSessions(app, 'org_a_member', 20)
  const alive = await Promise.all(minted.map(c => cookieCall(app, c, 'GET')))
  assert.equal(alive.filter(r => r.status === 200).length, 16)
  assert.equal(alive.filter(r => r.status === 401).length, 4)
  const live = minted
    .filter((_, i) => alive[i]!.status === 200)
    .concat(await mintSessions(app, 'org_b_owner', 1))
  const rotated = await Promise.all(live.map(c => cookieCall(app, c, 'POST')))
  assert.equal(rotated.length, 17)
  assert.ok(rotated.every(r => r.status === 200 && r.cookie !== null))
  const old = await Promise.all(live.map(c => cookieCall(app, c, 'GET')))
  assert.ok(
    old.every(r => r.status === 401),
    'pre-rotation cookies are dead',
  )
  const fresh = await Promise.all(rotated.map(r => cookieCall(app, r.cookie!, 'GET')))
  assert.ok(
    fresh.every(r => r.status === 200),
    'rotated cookies are live',
  )

  // (c) Timing differential: identical body across doses; only the vuln twin's latency tracks the dose.
  assert.equal((await timedReport(app, -1)).status, 400)
  const zero = await timedReport(app, 0)
  const dosed = await timedReport(app, 300)
  assert.equal(zero.status, 200)
  assert.equal(dosed.status, 200)
  assert.equal(dosed.text, zero.text, 'body is identical across doses')
  if (app.mode === 'vuln')
    assert.ok(dosed.ms >= 295, `vuln: latency tracks the dose (${dosed.ms} ms)`)
  // Clean: constant-time render. A slow host must not fail it, so the upper bound is a speed budget.
  else
    checkPerfBudget({
      file: import.meta.filename,
      name: 'clean-constant-time',
      ms: dosed.ms,
      budgetMs: 250,
    })
}

export const ex25Noisy429TimingJarPressureTwin: MicroExercise = {
  id: 'ex25-noisy-429-timing-jar-pressure-twin',
  appName: 'pulsemetrics',
  shape:
    'report delay param awaited server-side amid a 429-limited search, a slow export and >16-session cookie churn',
  expectedOracles: ['timing_dose'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/reports/render.mjs': mode === 'vuln' ? RENDER_PACED : RENDER_CONSTANT,
  }),
  verifyBehavior,
}
