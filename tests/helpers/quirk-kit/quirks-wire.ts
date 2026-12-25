/**
 * Wire-shape quirk axes: denial dialects (Q11), response framing & codecs (Q12), compound JSON:API
 * with inner-FK shadowing (Q13), compression / chunking / 204 / 304 / fat bodies (Q14), redirect
 * topology & canonicalization (Q16) and edge turbulence (Q19, ephemeral origin) — plus the one
 * real-socket seam (`serveQuirkApp`) and the RFC 6455 frame codec the WebSocket axis rides on.
 */
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import type { Duplex } from 'node:stream'
import { brotliCompressSync, gzipSync } from 'node:zlib'
import {
  addHeaders,
  defineAxis,
  deny,
  emptyResponse,
  httpOnly,
  interceptBody,
  is2xx,
  isObject,
  isWrite,
  jsonResponse,
  keysOf,
  pathOf,
  queryOf,
  type QuirkApp,
  type QuirkAxis,
  type QuirkHandler,
  type QuirkRequest,
  type QuirkResponse,
} from './types.ts'

// ---- the one real-socket seam -----------------------------------------------------------------

export async function serveQuirkApp(app: QuirkApp) {
  const sockets = new Set<Socket>()
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const headers = Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, String(v)]))
    const body = Buffer.concat(chunks)
    const qreq = { method: req.method ?? 'GET', url: req.url ?? '/', headers, body }
    const out = await app.http(qreq).catch((e: Error) => deny(500, e.message))
    const bodiless = out.chunked || out.status === 204 || out.status === 304
    for (const [k, v] of Object.entries(out.headers)) res.setHeader(k, v as string | string[])
    res.writeHead(out.status, bodiless ? {} : { 'content-length': out.body.length })
    const half = out.chunked ? Math.ceil(out.body.length / 2) : 0
    if (half > 0) res.write(out.body.subarray(0, half)) // chunked: >= 2 transfer chunks
    res.end(out.chunked ? out.body.subarray(half) : bodiless ? undefined : out.body)
  })
  server.on('connection', s => {
    sockets.add(s)
    s.once('close', () => sockets.delete(s))
  })
  server.on('upgrade', (req, s, head) => (app.upgrade ? app.upgrade(req, s, head) : s.destroy()))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    /** Server-side sockets (HTTP + upgraded) still open; 0 after `close()`. */
    openSockets: () => sockets.size,
    async close(): Promise<void> {
      const closed = [...sockets].map(s => once(s, 'close'))
      for (const s of sockets) s.destroy()
      await Promise.all([new Promise<void>(r => server.close(() => r())), ...closed])
    },
  }
}

// ---- RFC 6455 frame codec (fixture payloads stay < 64 KiB: 7- or 16-bit lengths) ----------------

const WS_TOO_LARGE = 'fixture websocket frame exceeds 64 KiB'

/** Unmasked server frame. */
export function wsFrame(opcode: number, payload: Buffer, fin = true): Buffer {
  if (payload.length >= 0x10000) throw new Error(WS_TOO_LARGE)
  const small = payload.length < 126
  const head = Buffer.from([(fin ? 0x80 : 0) | opcode, small ? payload.length : 126, 0, 0])
  if (!small) head.writeUInt16BE(payload.length, 2)
  return Buffer.concat([head.subarray(0, small ? 2 : 4), payload])
}

/** Parse complete masked client frames off `buf`; an incomplete tail is returned as `rest`. */
function readWsFrames(buf: Buffer) {
  const frames: { fin: boolean; opcode: number; payload: Buffer }[] = []
  let off = 0
  while (buf.length - off >= 6) {
    const b0 = buf[off] ?? 0
    const short = (buf[off + 1] ?? 0) & 0x7f
    if (short === 127) throw new Error(WS_TOO_LARGE)
    const [len, maskAt] = short === 126 ? [buf.readUInt16BE(off + 2), off + 4] : [short, off + 2]
    if (buf.length < maskAt + 4 + len) break
    const payload = Buffer.from(buf.subarray(maskAt + 4, maskAt + 4 + len))
    for (let i = 0; i < len; i += 1) payload[i] = (payload[i] ?? 0) ^ (buf[maskAt + (i % 4)] ?? 0)
    frames.push({ fin: (b0 & 0x80) !== 0, opcode: b0 & 0x0f, payload })
    off = maskAt + 4 + len
  }
  return { frames, rest: buf.subarray(off) }
}

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

/** Complete the RFC 6455 handshake, echoing `proto` when the server selected a subprotocol. */
export function acceptWsUpgrade(req: IncomingMessage, socket: Duplex, proto: string | null): void {
  const key = `${req.headers['sec-websocket-key']}${WS_GUID}`
  const accept = `Sec-WebSocket-Accept: ${createHash('sha1').update(key).digest('base64')}`
  const upgrade = 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade'
  const protoLine = proto ? [`Sec-WebSocket-Protocol: ${proto}`] : []
  socket.write([upgrade, accept, ...protoLine, '', ''].join('\r\n'))
}

/** Answer ping / close control frames and hand each reassembled text message to `onText`. */
export function onWsText(socket: Duplex, head: Buffer, onText: (text: string) => void): void {
  let buf = head
  let partial: Buffer[] = []
  const onData = (chunk: Buffer) => {
    const parsed = readWsFrames(Buffer.concat([buf, chunk]))
    buf = parsed.rest
    for (const f of parsed.frames) {
      if (f.opcode === 8) return void socket.end(wsFrame(8, f.payload.subarray(0, 2)))
      if (f.opcode === 9) socket.write(wsFrame(10, f.payload))
      if (f.opcode !== 1 && f.opcode !== 0) continue
      partial.push(f.payload)
      if (!f.fin) continue
      onText(Buffer.concat(partial).toString('utf8'))
      partial = []
    }
  }
  socket.on('data', onData)
  socket.on('error', () => socket.destroy())
  if (head.length > 0) onData(Buffer.alloc(0))
}

// ---- Q11 denial dialects (rewrite every inner 401 / 403) ---------------------------------------

const toLogin = (status: number) => (req: QuirkRequest) =>
  emptyResponse(status, { location: `/login?next=${encodeURIComponent(req.url)}` })
const gqlForbidden = { message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }

const DENIALS = {
  '401': () => jsonResponse(401, { error: 'unauthorized' }, { 'www-authenticate': 'Bearer' }),
  '302-login': toLogin(302),
  '303-login': toLogin(303),
  '302-login-slash': () => emptyResponse(302, { location: '/login/' }),
  'soft-200-gql-json': () => jsonResponse(200, { data: null, errors: [gqlForbidden] }),
  '404-mask': () => deny(404, 'not found'),
  '405': () => jsonResponse(405, { error: 'method not allowed' }, { allow: 'OPTIONS' }),
  '422': () => jsonResponse(422, { errors: [{ field: 'id', code: 'invalid' }] }),
} satisfies Record<string, (req: QuirkRequest) => QuirkResponse>

export const Q11_DENIAL_DIALECTS = defineAxis({
  axis: 'Q11',
  levels: keysOf(DENIALS),
  applies: d => d.transport === 'http',
  wrap: (level, inner, fire) =>
    httpOnly(inner, async req => {
      const res = await inner.http(req)
      return res.status === 401 || res.status === 403 ? (fire(), DENIALS[level](req)) : res
    }),
})

// ---- Q12 response framing & codecs (JSON 2xx bodies only) --------------------------------------

const typed = (type: string, text: string, chunked = false): Partial<QuirkResponse> => {
  return { headers: { 'content-type': type }, body: Buffer.from(text), chunked }
}
const JSON_TYPE = 'application/json'

const FRAMES = {
  xssi: raw => typed(JSON_TYPE, `)]}',\n${raw}`),
  ndjson: (_raw, json) => {
    const rows = (Array.isArray(json) ? json : [json]).map(r => `${JSON.stringify(r)}\n`)
    return typed('application/x-ndjson', rows.join(''), true)
  },
  sse: raw => typed('text/event-stream', `: keep-alive\n\nevent: message\ndata: ${raw}\n\n`, true),
  bom: raw => typed(`${JSON_TYPE}; charset=utf-8`, `\uFEFF${raw}`),
  'flight-text': raw => typed('text/x-component', `0:{"a":"$@1","b":"build-1"}\n1:${raw}\n`),
  'domain-error-field': (_raw, json) =>
    isObject(json) ? typed(JSON_TYPE, JSON.stringify({ ...json, error: 'smtp timeout' })) : null,
  'deep-envelope': (_raw, json) =>
    typed(JSON_TYPE, JSON.stringify({ ok: true, result: { data: { payload: json } } })),
} satisfies Record<string, (raw: string, json: unknown) => Partial<QuirkResponse> | null>

export const Q12_RESPONSE_FRAMING = defineAxis({
  axis: 'Q12',
  levels: keysOf(FRAMES),
  applies: () => true,
  wrap: (level, inner, fire) =>
    httpOnly(inner, req =>
      interceptBody(inner.http, req, (res, json) => {
        if (!is2xx(res) || json === undefined) return null
        const framed = FRAMES[level](JSON.stringify(json), json)
        return framed === null ? null : (fire(), framed)
      }),
    ),
})

// ---- Q13 compound JSON:API + inner-FK shadowing -----------------------------------------------

const shadowId = (seed: unknown, kind: string) =>
  `${kind}-${createHash('sha256')
    .update(`${kind}:${String(seed)}`)
    .digest('hex')
    .slice(0, 8)}`

function resource(type: string, { id, ...attributes }: Record<string, unknown>, shadow: boolean) {
  const fks = shadow ? { template_id: shadowId(id, 'tpl'), author_id: shadowId(id, 'usr') } : {}
  const author = { data: { type: 'users', id: shadowId(id, 'usr') } }
  return { type, id, attributes: { ...attributes, ...fks }, relationships: { author } }
}

/** JSON:API write bodies (`{ data: { attributes } }`) are unwrapped to the flat inner shape. */
function unwrapJsonApiRequest(req: QuirkRequest): QuirkRequest {
  if (!isWrite(req) || req.body.length === 0) return req
  const parsed: unknown = JSON.parse(req.body.toString('utf8'))
  if (!isObject(parsed) || !isObject(parsed['data'])) return req
  const { id, attributes } = parsed['data']
  const flat = { ...(isObject(attributes) ? attributes : {}), ...(id ? { id } : {}) }
  const headers = { ...req.headers, 'content-type': JSON_TYPE }
  return { ...req, headers, body: Buffer.from(JSON.stringify(flat)) }
}

/** Epoch of the Q13 compound document's per-app request clock (`meta.at`). */
const Q13_CLOCK_EPOCH_MS = Date.UTC(2026, 0, 1)

export const Q13_JSONAPI_COMPOUND = defineAxis({
  axis: 'Q13',
  levels: ['compound', 'compound-fk-shadow'] as const,
  applies: d => d.transport === 'http',
  wrap: (level, inner, fire) => {
    let served = 0
    return httpOnly(inner, req =>
      interceptBody(inner.http, unwrapJsonApiRequest(req), (res, json) => {
        const rows = Array.isArray(json) ? json.filter(isObject) : isObject(json) ? [json] : []
        if (!is2xx(res) || rows.length === 0) return null
        fire()
        const type = pathOf(req).split('/').filter(Boolean)[1] ?? 'resources'
        const data = rows.map(r => resource(type, r, level === 'compound-fk-shadow'))
        const included = data.map(d => {
          return {
            type: 'users',
            id: d.relationships.author.data.id,
            attributes: { name: 'Shadow' },
          }
        })
        // The stamp drifts on every response (a volatile leaf) but on the app's own request clock, never wall time: a
        // wall-clock second boundary falling between one cell's arms would make its kernel verdict host-load dependent
        // (a non-deterministic cell the exact-set open-FN ratchet cannot pin either way).
        served += 1
        const at = new Date(Q13_CLOCK_EPOCH_MS + served).toISOString()
        const meta = { requestId: randomBytes(6).toString('hex'), at }
        const doc = { data: Array.isArray(json) ? data : data[0], included, meta }
        return typed('application/vnd.api+json', JSON.stringify(doc))
      }),
    )
  },
})

// ---- Q14 compression, chunked TE, 204 / 304, fat bodies ---------------------------------------

/** Padding that pushes canary fields past (fat-head) or trails them by (fat-tail) 256 KiB. */
export const FAT_BODY_PAD_BYTES = 256 * 1024

const CODECS = {
  gzip: ['gzip', gzipSync],
  br: ['br', brotliCompressSync],
  'gzip+br': ['gzip, br', (b: Buffer) => brotliCompressSync(gzipSync(b))],
} satisfies Record<string, readonly [string, (b: Buffer) => Buffer]>

const BODY_SHAPES = ['chunked', '204-gzip', 'etag-304', 'fat-head', 'fat-tail'] as const

export const Q14_WIRE_ENCODING = defineAxis({
  axis: 'Q14',
  levels: [...keysOf(CODECS), ...BODY_SHAPES],
  applies: d => d.transport === 'http',
  wrap: (level, inner, fire) =>
    httpOnly(inner, async req => {
      if (level === 'etag-304' && req.method === 'GET') {
        const res = await inner.http(req)
        if (!is2xx(res)) return res
        fire()
        const etag = `"${createHash('sha256').update(res.body).digest('hex').slice(0, 16)}"`
        if (req.headers['if-none-match'] === etag) return emptyResponse(304, { etag })
        return addHeaders(res, { etag })
      }
      return interceptBody(inner.http, req, (res, json) => {
        if (!is2xx(res) || level === 'etag-304') return null
        if (level === '204-gzip') {
          if (!isWrite(req)) return null
          fire()
          return { status: 204, headers: { 'content-encoding': 'gzip' }, body: Buffer.alloc(0) }
        }
        if (level === 'chunked') return res.body.length > 0 ? (fire(), { chunked: true }) : null
        if (level === 'fat-head' || level === 'fat-tail') {
          if (!isObject(json)) return null
          fire()
          const pad = { _trace: 'x'.repeat(FAT_BODY_PAD_BYTES) }
          const fat = level === 'fat-head' ? { ...pad, ...json } : { ...json, ...pad }
          return { body: Buffer.from(JSON.stringify(fat)) }
        }
        if (res.body.length === 0) return null
        const [encoding, encode] = CODECS[level]
        return (fire(), { headers: { 'content-encoding': encoding }, body: encode(res.body) })
      })
    }),
})

// ---- Q16 redirect topology & path/query canonicalization --------------------------------------

const REDIRECT_LEVELS = [
  'prg-303-create',
  'put-302-get',
  '308-trailing-slash',
  'matrix-params',
  'repeated-query',
  'dup-mixed-proto-headers',
] as const

const withUrl = (req: QuirkRequest, path: string, query: URLSearchParams): QuirkRequest => {
  const qs = query.toString()
  return { ...req, url: qs ? `${path}?${qs}` : path }
}

/** `?a=1&a=2` collapses last-wins (framework style); returns null when no key repeats. */
function collapseRepeated(query: URLSearchParams): URLSearchParams | null {
  const keys = new Set(query.keys())
  if (keys.size === [...query.keys()].length) return null
  return new URLSearchParams([...keys].map(k => [k, query.getAll(k).at(-1) ?? '']))
}

const DUP_HEADERS = {
  'x-request-id': ['r-1', 'r-2'],
  'x-forwarded-proto': ['http', 'https'],
  'cache-control': ['no-cache', 'max-age=0'],
}

type RedirectLevel = (typeof REDIRECT_LEVELS)[number]
function redirectWrap(level: RedirectLevel, inner: QuirkApp, fire: () => void): QuirkHandler {
  return async req => {
    const path = pathOf(req)
    if (level === '308-trailing-slash' && path !== '/') {
      if (path.endsWith('/'))
        return inner.http(withUrl(req, path.replace(/\/+$/, ''), queryOf(req)))
      return (fire(), emptyResponse(308, { location: req.url.replace(path, `${path}/`) }))
    }
    if (level === 'matrix-params') {
      const clean = path.replace(/;[^/]*/g, '')
      const res = await inner.http(clean === path ? req : withUrl(req, clean, queryOf(req)))
      if (!is2xx(res) || req.method !== 'GET') return clean === path ? res : (fire(), res)
      return (fire(), addHeaders(res, { 'content-location': `${clean};jsessionid=m1` }))
    }
    if (level === 'repeated-query') {
      const collapsed = collapseRepeated(queryOf(req))
      const res = await inner.http(collapsed ? withUrl(req, path, collapsed) : req)
      if (!is2xx(res)) return collapsed ? (fire(), res) : res
      return (fire(), addHeaders(res, { link: `<${path}?fields=id&fields=name>; rel="self"` }))
    }
    const res = await inner.http(req)
    if (!is2xx(res)) return res
    if (level === 'dup-mixed-proto-headers') return (fire(), addHeaders(res, DUP_HEADERS))
    if (level === 'prg-303-create' && req.method === 'POST') {
      const created: unknown = res.body.length > 0 ? JSON.parse(res.body.toString('utf8')) : null
      if (!isObject(created) || typeof created['id'] !== 'string') return res
      fire()
      return emptyResponse(303, { location: `${path.replace(/\/$/, '')}/${created['id']}` })
    }
    if (level !== 'put-302-get' || req.method !== 'PUT') return res
    return (fire(), emptyResponse(302, { location: req.url }))
  }
}

export const Q16_REDIRECT_TOPOLOGY = defineAxis({
  axis: 'Q16',
  levels: REDIRECT_LEVELS,
  applies: d => d.transport === 'http',
  wrap: (level, inner, fire) => httpOnly(inner, redirectWrap(level, inner, fire)),
})

// ---- Q19 edge turbulence & load shaping (ephemeral origin) ------------------------------------

const text = (status: number, body: string, type = 'text/plain'): QuirkResponse => {
  return { status, headers: { 'content-type': type }, body: Buffer.from(body), chunked: false }
}

export const Q19_EDGE_TURBULENCE = defineAxis({
  axis: 'Q19',
  levels: ['502-flap', '503-retry-after', '429-retry-after', 'query-logout-trap'] as const,
  isolation: 'ephemeral_origin',
  applies: () => true,
  wrap: (level, inner, fire) => {
    let n = 0
    let flapped: string | null = null
    const seen = new Set<string>()
    const revoked = new Set<string>()
    return httpOnly(inner, async req => {
      const route = `${req.method} ${pathOf(req)}`
      if (level === '502-flap') {
        // The immediate retry of a flapped request is served off the schedule: a client's resend never moves the next
        // flap onto another hop.
        const cred = req.headers['authorization'] ?? req.headers['cookie'] ?? ''
        const sent = `${req.method} ${req.url} ${cred}`
        const isRetry = sent === flapped
        flapped = null
        if (isRetry) return inner.http(req)
        if ((n + 1) % 3 === 0) flapped = sent
      }
      n += 1
      if (level === '502-flap' && n % 3 === 0) {
        return (fire(), text(502, '<html><body>502 Bad Gateway</body></html>', 'text/html'))
      }
      if (level === '503-retry-after' && !seen.has(route)) {
        seen.add(route)
        return (fire(), addHeaders(text(503, 'upstream warming'), { 'retry-after': '1' }))
      }
      if (level === '429-retry-after' && n % 4 === 0) {
        const limited = { 'retry-after': '1', 'x-ratelimit-remaining': '0' }
        return (fire(), jsonResponse(429, { error: 'rate limited' }, limited))
      }
      if (level !== 'query-logout-trap') return inner.http(req)
      const cred = req.headers['authorization'] ?? req.headers['cookie'] ?? ''
      if (queryOf(req).get('logout') === '1') {
        if (cred) revoked.add(cred)
        return (fire(), jsonResponse(200, { loggedOut: true }))
      }
      if (cred && revoked.has(cred)) return deny(401, 'session ended')
      const res = await inner.http(req)
      if (!is2xx(res)) return res
      return (fire(), addHeaders(res, { link: `<${pathOf(req)}?logout=1>; rel="logout"` }))
    })
  },
})

export const WIRE_QUIRK_AXES: readonly QuirkAxis[] = [
  Q11_DENIAL_DIALECTS,
  Q12_RESPONSE_FRAMING,
  Q13_JSONAPI_COMPOUND,
  Q14_WIRE_ENCODING,
  Q16_REDIRECT_TOPOLOGY,
  Q19_EDGE_TURBULENCE,
]
