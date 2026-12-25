/**
 * Session / state quirk axes: RFC 6265 cookie auth + CSRF + framing header + cookie churn (Q15),
 * replay, idempotency, nonces, async 202 polling and If-Match preconditions (Q17), and cross-round
 * mutable state plus a throwing `afterEach` cleanup fault (Q20). See `./types.ts` for the algebra.
 */
import { createHash } from 'node:crypto'
import {
  addHeaders,
  assertNever,
  captureJsonResponse,
  cookieCredential,
  defineAxis,
  deny,
  httpOnly,
  is2xx,
  isObject,
  isWrite,
  jsonResponse,
  keysOf,
  pathOf,
  rand,
  readJsonBody,
  type QuirkAxis,
  type QuirkHandler,
  type QuirkRequest,
  type QuirkResponse,
} from './types.ts'

const setCookies = (res: QuirkResponse, cookies: readonly string[]): QuirkResponse => {
  const prior = res.headers['set-cookie'] ?? []
  const merged = [...(typeof prior === 'string' ? [prior] : prior), ...cookies]
  return addHeaders(res, { 'set-cookie': merged })
}
const cookieJar = (header: string | undefined): Map<string, string> =>
  new Map((header ?? '').split(';').map(c => c.trim().split(/=(.*)/s) as [string, string]))

// ---- Q15 cookie auth, CSRF, framing header, cookie churn --------------------------------------

/** Number of decoy analytics cookies the `cookie+decoy-40` level plants on every response. */
export const DECOY_COOKIE_COUNT = 40
const decoys = () =>
  [...Array(DECOY_COOKIE_COUNT).keys()].map(i => `_ga_${i}=GA1.${rand()}; Path=/`)

/** What a level adds on the way out: `csrf` is the request's csrf cookie, `rotate` mints a new sid. */
type CookieTurn = { readonly csrf: string | undefined; rotate(): string | null }
const COOKIE_LEVELS = {
  cookie: () => [],
  'cookie+csrf-double-submit': (t: CookieTurn) => (t.csrf ? [] : [`csrf=${rand()}; Path=/`]),
  'cookie+frame-header': () => [],
  'cookie+rotate-on-write': (t: CookieTurn) => [t.rotate()].filter(c => c !== null),
  'cookie+expires-maxage': () => [],
  'cookie+decoy-40': decoys,
  'cookie+lb-shared': () => ['lb_route=shared-01; Path=/'],
} satisfies Record<string, (t: CookieTurn) => string[]>

export const Q15_COOKIE_SESSION = defineAxis({
  axis: 'Q15',
  levels: keysOf(COOKIE_LEVELS),
  applies: () => true,
  persona: (_level, p) => ({ ...p, credential: cookieCredential('sid', `s.${p.token}`) }),
  wrap: (level, inner, fire, ctx) => {
    const sessions = new Map<string, string>(ctx.personas.map(p => [`s.${p.token}`, p.token]))
    const pastExpiry = 'Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600'
    const ttl = level === 'cookie+expires-maxage' ? pastExpiry : 'SameSite=Lax'
    const sidCookie = (sid: string) => `sid=${sid}; Path=/; ${ttl}; HttpOnly`
    return httpOnly(inner, async req => {
      const jar = cookieJar(req.headers['cookie'])
      if (level === 'cookie+frame-header' && req.headers['x-client-frame'] !== '1') {
        return (fire(), deny(400, 'missing required client frame header'))
      }
      const csrf = jar.get('csrf')
      if (level === 'cookie+csrf-double-submit' && isWrite(req)) {
        fire()
        if (!csrf || req.headers['x-csrf-token'] !== csrf) return deny(403, 'csrf mismatch')
      }
      const sid = jar.get('sid') ?? ''
      const token = sessions.get(sid)
      if (req.method === 'POST' && pathOf(req) === '/auth/login') {
        const p = ctx.personas.find(x => x.token === readJsonBody(req)['token'])
        if (!p) return deny(401, 'bad credentials')
        const fresh = rand()
        sessions.set(fresh, p.token)
        if (level === 'cookie+expires-maxage') fire()
        return setCookies(jsonResponse(200, { ok: true }), [sidCookie(fresh)])
      }
      const { authorization: ignoredBearer, ...headers } = req.headers
      if (level === 'cookie' && (token || ignoredBearer)) fire()
      const asBearer = token ? { ...headers, authorization: `Bearer ${token}` } : headers
      const res = await inner.http({ ...req, headers: asBearer })
      const rotate = () => {
        if (!token || !isWrite(req) || !is2xx(res)) return null
        const next = rand()
        sessions.delete(sid)
        return (sessions.set(next, token), sidCookie(next))
      }
      const out = COOKIE_LEVELS[level]({ csrf, rotate })
      return out.length === 0 ? res : (fire(), setCookies(res, out))
    })
  },
})

// ---- Q17 replay, idempotency, nonces, async 202, If-Match -------------------------------------

type ReplayState = {
  readonly replay: Map<string, QuirkResponse | null>
  readonly nonces: Set<string>
  readonly jobs: Map<string, { cred: string; res: QuirkResponse; polls: number }>
  readonly versions: Map<string, number>
}
/** A level returns the response plus whether it bent the wire (`fired`). */
type Fired = Promise<readonly [QuirkResponse, boolean]>
type ReplayLevel = (inner: QuirkHandler, req: QuirkRequest, st: ReplayState) => Fired

const etagOf = (st: ReplayState, path: string) =>
  `"v${st.versions.get(path) ?? 1}-${createHash('sha256').update(path).digest('hex').slice(0, 8)}"`
const pass = async (inner: QuirkHandler, req: QuirkRequest) => [await inner(req), false] as const

const REPLAY = {
  async 'idempotency-replay'(inner, req, { replay }) {
    const key = req.headers['idempotency-key']
    if (req.method !== 'POST' || !key) return pass(inner, req)
    const hit = replay.get(key)
    if (hit) return [addHeaders(hit, { 'idempotent-replayed': 'true' }), true]
    const res = await inner(req)
    if (is2xx(res)) replay.set(key, res)
    return [res, false]
  },
  async 'idempotency-409-preauth'(inner, req, { replay }) {
    const key = req.headers['idempotency-key']
    if (req.method !== 'POST') return pass(inner, req)
    if (!key) return [deny(400, 'Idempotency-Key header required'), true]
    if (replay.has(key)) return [deny(409, 'duplicate idempotency key'), true]
    replay.set(key, null)
    return [await inner(req), true]
  },
  async 'nonce-single-use'(inner, req, { nonces }) {
    if (isWrite(req)) {
      if (!nonces.delete(req.headers['x-nonce'] ?? '')) return [deny(403, 'nonce'), true]
      return pass(inner, req)
    }
    const res = await inner(req)
    if (!is2xx(res)) return [res, false]
    const nonce = rand()
    nonces.add(nonce)
    return [addHeaders(res, { 'x-nonce': nonce }), true]
  },
  async 'accepted-poll'(inner, req, { jobs }) {
    const cred = req.headers['authorization'] ?? req.headers['cookie'] ?? ''
    const jobId = /^\/api\/_jobs\/([^/]+)$/.exec(pathOf(req))?.[1]
    if (jobId !== undefined && req.method === 'GET') {
      const job = jobs.get(jobId)
      if (!job || job.cred !== cred) return [deny(404, 'not found'), false]
      job.polls += 1
      if (job.polls > 1) return [job.res, true]
      return [jsonResponse(202, { status: 'pending' }, { 'retry-after': '0' }), true]
    }
    if (!isWrite(req)) return pass(inner, req)
    const id = rand()
    jobs.set(id, { cred, res: await inner(req), polls: 0 })
    const job = `/api/_jobs/${id}`
    return [jsonResponse(202, { status: 'pending', job }, { location: job }), true]
  },
  async 'if-match-412'(inner, req, st) {
    const path = pathOf(req)
    if (req.method === 'GET') {
      const res = await inner(req)
      return is2xx(res) ? [addHeaders(res, { etag: etagOf(st, path) }), true] : [res, false]
    }
    if (req.method === 'POST') return pass(inner, req)
    const ifMatch = req.headers['if-match']
    if (!ifMatch) return [deny(428, 'If-Match required'), true]
    if (ifMatch !== etagOf(st, path)) return [deny(412, 'precondition failed'), true]
    const res = await inner(req)
    if (is2xx(res)) st.versions.set(path, (st.versions.get(path) ?? 1) + 1)
    return [res, true]
  },
} satisfies Record<string, ReplayLevel>

export const Q17_REPLAY_PRECONDITIONS = defineAxis({
  axis: 'Q17',
  levels: keysOf(REPLAY),
  applies: d => d.method !== 'GET',
  wrap: (level, inner, fire) => {
    const st: ReplayState = {
      replay: new Map(),
      nonces: new Set(),
      jobs: new Map(),
      versions: new Map(),
    }
    return httpOnly(inner, async req => {
      const [res, fired] = await REPLAY[level](inner.http, req, st)
      return fired ? (fire(), res) : res
    })
  },
})

// ---- Q20 cross-round state, throwing afterEach cleanup ----------------------------------------

export const Q20_STATE = defineAxis({
  axis: 'Q20',
  levels: ['cross-round-state', 'defer-throw'] as const,
  applies: () => true,
  wrap: (level, inner, fire, ctx) => {
    let writes = 0
    const faulted = new Set<string>()
    return httpOnly(inner, async req => {
      switch (level) {
        case 'defer-throw': {
          // the first DELETE per path (an engine's afterEach cleanup) fails; a retry succeeds
          if (req.method !== 'DELETE' || faulted.has(pathOf(req))) return inner.http(req)
          faulted.add(pathOf(req))
          return (fire(), deny(500, 'cleanup fault: storage lock held'))
        }
        case 'cross-round-state': {
          const { res, json } = await captureJsonResponse(inner.http, req)
          if (isWrite(req) && is2xx(res)) writes += 1
          if (!is2xx(res) || !isObject(json)) return res
          fire()
          const body = Buffer.from(
            JSON.stringify({ ...json, epoch: ctx.round(), revision: writes }),
          )
          return addHeaders({ ...res, body }, { 'x-state-epoch': String(ctx.round()) })
        }
        default:
          return assertNever(level)
      }
    })
  },
})

export const SESSION_STATE_QUIRK_AXES: readonly QuirkAxis[] = [
  Q15_COOKIE_SESSION,
  Q17_REPLAY_PRECONDITIONS,
  Q20_STATE,
]
