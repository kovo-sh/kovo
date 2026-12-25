/**
 * Session / state quirk axes: RFC 6265 cookie auth + CSRF + framing header + cookie churn (Q15),
 * replay, idempotency, nonces, async 202 polling and If-Match preconditions (Q17), an RFC 6455
 * `graphql-transport-ws` upgrade decorator plus an async check-then-act race endpoint (Q18), and
 * cross-round mutable state and a throwing `afterEach` cleanup fault (Q20). See `./types.ts` for the algebra.
 */
import { createHash } from 'node:crypto'
import { acceptWsUpgrade, onWsText, wsFrame } from './quirks-wire.ts'
import {
  addHeaders,
  bearerPersona,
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
  type QuirkApp,
  type QuirkAxis,
  type QuirkContext,
  type QuirkHandler,
  type QuirkRequest,
  type QuirkResponse,
  type UpgradeHandler,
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

// ---- Q18 RFC 6455 graphql-transport-ws upgrade decorator + check-then-act race ----------------

export const GRAPHQL_TRANSPORT_WS = 'graphql-transport-ws'
const WS_LEVELS = [
  'ws-single',
  'ws-multi-frame',
  'ws-fragmented',
  'ws-subprotocol-required',
  'ws-ping-burst',
] as const
type WsLevel = (typeof WS_LEVELS)[number]

/** Bridge `graphql-transport-ws` `subscribe` ops at `/graphql` onto the inner `POST /graphql`. */
function graphqlWsUpgrade(level: WsLevel, inner: QuirkApp, fire: () => void): UpgradeHandler {
  return (req, socket, head) => {
    if ((req.url ?? '/').split('?')[0] !== '/graphql') {
      return inner.upgrade ? inner.upgrade(req, socket, head) : void socket.destroy()
    }
    const offered = String(req.headers['sec-websocket-protocol'] ?? '').split(/,\s*/)
    const proto = offered.includes(GRAPHQL_TRANSPORT_WS) ? GRAPHQL_TRANSPORT_WS : null
    if (level === 'ws-subprotocol-required') {
      fire()
      if (!proto) return void socket.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n')
    }
    acceptWsUpgrade(req, socket, proto)
    const send = (msg: Record<string, unknown>) => {
      const data = Buffer.from(JSON.stringify(msg))
      if (level !== 'ws-fragmented' || msg['type'] !== 'next') return socket.write(wsFrame(1, data))
      fire()
      const n = Math.ceil(data.length / 3)
      socket.write(wsFrame(1, data.subarray(0, n), false))
      socket.write(wsFrame(0, data.subarray(n, 2 * n), false))
      return socket.write(wsFrame(0, data.subarray(2 * n)))
    }
    let auth = ''
    const onMessage = async (msg: Record<string, unknown>) => {
      const payload = isObject(msg['payload']) ? msg['payload'] : {}
      if (msg['type'] === 'ping') return send({ type: 'pong' })
      if (msg['type'] === 'connection_init') {
        auth = String(payload['authorization'] ?? '')
        if (level === 'ws-ping-burst') {
          fire()
          for (let i = 0; i < 3; i += 1) socket.write(wsFrame(9, Buffer.from(`hb-${i}`)))
          for (const type of ['ping', 'ka', 'ka']) send({ type })
        }
        return send({ type: 'connection_ack' })
      }
      if (msg['type'] !== 'subscribe') return
      const headers = {
        'content-type': 'application/json',
        ...(auth ? { authorization: auth } : {}),
      }
      const body = Buffer.from(JSON.stringify(payload))
      const { json } = await captureJsonResponse(inner.http, {
        method: 'POST',
        url: '/graphql',
        headers,
        body,
      })
      const id = msg['id']
      if (level === 'ws-multi-frame')
        send({ id, type: 'next', payload: { data: null, hasNext: true } })
      send({ id, type: 'next', payload: json ?? { errors: [{ message: 'non-JSON upstream' }] } })
      send({ id, type: 'complete' })
      if (level === 'ws-single' || level === 'ws-multi-frame') fire()
    }
    onWsText(socket, head, text => {
      const msg = JSON.parse(text) as Record<string, unknown>
      const error = (e: Error) =>
        send({ id: msg['id'], type: 'error', payload: [{ message: e.message }] })
      onMessage(msg).catch(error)
    })
  }
}

/** Delay between the balance check and the debit in the race endpoint (widens the TOCTOU window). */
export const RACE_WINDOW_MS = 15

function raceHandler(inner: QuirkApp, fire: () => void, ctx: QuirkContext): QuirkHandler {
  const balance = new Map<string, number>(ctx.personas.map(p => [p.tenantId, 1]))
  let inFlight = 0
  let lock: Promise<unknown> = Promise.resolve()
  const claim = async (tenant: string) => {
    const left = balance.get(tenant) ?? 0
    await new Promise(r => setTimeout(r, RACE_WINDOW_MS))
    if (left < 1) return deny(409, 'nothing left to claim')
    balance.set(tenant, (balance.get(tenant) ?? 0) - 1)
    return jsonResponse(200, { claimed: true, remaining: balance.get(tenant) })
  }
  return async req => {
    if (req.method !== 'POST' || pathOf(req) !== '/api/race/claim') return inner.http(req)
    const persona = bearerPersona(ctx, req)
    if (!persona) return deny(401, 'unauthorized')
    inFlight += 1
    if (inFlight > 1) fire() // claims overlapped at the endpoint (both twins see the same load)
    const go = () => claim(persona.tenantId)
    const run = ctx.mode === 'vuln' ? go() : lock.then(go)
    if (ctx.mode === 'clean') lock = run
    return run.finally(() => void (inFlight -= 1))
  }
}

export const Q18_WS_AND_RACE = defineAxis({
  axis: 'Q18',
  levels: [...WS_LEVELS, 'race-check-then-act'] as const,
  applies: d => d.transport === 'ws' || d.concurrent,
  wrap: (level, inner, fire, ctx) =>
    level === 'race-check-then-act'
      ? httpOnly(inner, raceHandler(inner, fire, ctx))
      : { http: inner.http, upgrade: graphqlWsUpgrade(level, inner, fire) },
})

// ---- Q20 cross-round state, throwing afterEach cleanup --------------------------------------

export const Q20_CROSS_ROUND_STATE = defineAxis({
  axis: 'Q20',
  levels: ['cross-round-state', 'defer-throw'],
  applies: () => true,
  wrap: (level, inner, fire, ctx) => {
    let writes = 0
    const faulted = new Set<string>()
    return httpOnly(inner, async req => {
      if (level === 'defer-throw') {
        // the first DELETE per path (an engine's afterEach cleanup) fails; a retry succeeds
        if (req.method !== 'DELETE' || faulted.has(pathOf(req))) return inner.http(req)
        faulted.add(pathOf(req))
        return (fire(), deny(500, 'cleanup fault: storage lock held'))
      }
      const { res, json } = await captureJsonResponse(inner.http, req)
      if (isWrite(req) && is2xx(res)) writes += 1
      if (!is2xx(res) || !isObject(json)) return res
      fire()
      const body = Buffer.from(JSON.stringify({ ...json, epoch: ctx.round(), revision: writes }))
      return addHeaders({ ...res, body }, { 'x-state-epoch': String(ctx.round()) })
    })
  },
})

export const SESSION_STATE_QUIRK_AXES: readonly QuirkAxis[] = [
  Q15_COOKIE_SESSION,
  Q17_REPLAY_PRECONDITIONS,
  Q18_WS_AND_RACE,
  Q20_CROSS_ROUND_STATE,
]
