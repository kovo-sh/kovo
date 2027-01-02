/**
 * The protocol equivalence matrix's live 127.0.0.1 target (`tests/protocol-equivalence-matrix.test.ts`): ONE
 * protocol-neutral app whose four flaws live in `domainApp` once, served over six wire protocols that only encode /
 * decode its operations. Each protocol ships a script prelude defining `call(who, op, args)` (one recorded hop) and
 * `idOf(res)`, so a proof script is protocol-neutral and a verdict that flips with the wire encoding is a codec bug.
 */
import { createHash } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Socket } from 'node:net'
import type { TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../../src/server/boundary/transport/canary-broker-egress-capture.ts'
import type { ProtocolRequestInput } from '../../src/server/protocol/operation-types.ts'
import { listenDisposable } from './disposable.ts'
import {
  FIXTURE_SESSION_COOKIE,
  LOOPBACK_RUN_ID,
  type LoopbackPersona,
} from './universal-prove-loopback.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

/** alice owns / writes / fetches; bob is the foreign tenant; carol a same-tenant page viewer; admin the privileged role. */
export const MATRIX_PERSONAS: readonly LoopbackPersona[] = [
  {
    handle: 'alice',
    tenant: 'tenant-a',
    role: 'member',
    privilege: 'member',
    token: 'sess-alice-4b7e1c90d2',
  },
  {
    handle: 'bob',
    tenant: 'tenant-b',
    role: 'member',
    privilege: 'member',
    token: 'sess-bob-e81f30a6c5',
  },
  {
    handle: 'carol',
    tenant: 'tenant-a',
    role: 'member',
    privilege: 'member',
    token: 'sess-carol-27d9b4f018',
    signIn: 'cookie',
  },
  {
    handle: 'admin',
    tenant: 'tenant-a',
    role: 'admin',
    privilege: 'admin',
    token: 'sess-admin-c3a05e7b91',
  },
]

export type Twin = 'vulnerable' | 'clean'

// =====================================================================================================================
// The protocol-neutral app: every flaw lives here once; the protocols below only encode / decode its operations
// =====================================================================================================================

type Op =
  | 'record.create'
  | 'record.get'
  | 'record.update'
  | 'audit.list'
  | 'comment.create'
  | 'preview.create'
  | 'preview.get'

/** Read-only operations (a tRPC query, an idempotent REST / form GET). */
const QUERIES: ReadonlySet<Op> = new Set(['record.get', 'audit.list', 'preview.get'])

type Data = Readonly<Record<string, unknown>>
type DenialCode = 'unauthorized' | 'forbidden' | 'not_found'
type Outcome =
  | { readonly kind: 'ok'; readonly data: Data }
  | { readonly kind: 'denied'; readonly code: DenialCode }

const UNAUTHORIZED: Outcome = { kind: 'denied', code: 'unauthorized' }
const FORBIDDEN: Outcome = { kind: 'denied', code: 'forbidden' }
const NOT_FOUND: Outcome = { kind: 'denied', code: 'not_found' }

/** Each refusal's native spelling: HTTP status, GraphQL / tRPC error codes, JSON-RPC error code and message. */
const DENIALS: Readonly<
  Record<DenialCode, { status: number; gql: string; trpc: string; rpc: number; message: string }>
> = {
  unauthorized: {
    ...{ status: 401, gql: 'UNAUTHENTICATED', trpc: 'UNAUTHORIZED' },
    ...{ rpc: -32001, message: 'Unauthorized' },
  },
  forbidden: {
    status: 403,
    gql: 'FORBIDDEN',
    trpc: 'FORBIDDEN',
    rpc: -32003,
    message: 'Forbidden',
  },
  not_found: {
    status: 404,
    gql: 'NOT_FOUND',
    trpc: 'NOT_FOUND',
    rpc: -32004,
    message: 'Not found',
  },
}
const ok = (data: Data): Outcome => ({ kind: 'ok', data })

const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** The target's own outbound egress, stamped with the lab egress preamble the host attests callbacks by. */
function egressHeaders(): Record<string, string> {
  const line = labEgressPreambleHeaderLine({
    runId: LOOPBACK_RUN_ID,
    containerId: 'c-target',
    connId: 'k1',
  })
  const [name = '', value = ''] = line.trim().split(': ')
  return { [name]: value }
}

/**
 * `vulnerable`: no tenant scope on reads (IDOR), no role check on updates (RBAC), stored comments rendered raw (XSS),
 * and a server-side fetch of any submitted preview URL (SSRF). `clean`: tenant-scoped reads (`not_found`), admin-only
 * updates (`forbidden`), escaped comments, and previews stored without any outbound fetch.
 */
function domainApp(twin: Twin) {
  const tenantOf = (handle: string) => MATRIX_PERSONAS.find(p => p.handle === handle)!.tenant
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  const comments = new Map<string, string>()
  const previews = new Map<string, { id: string; owner: string; url: string; body: string }>()
  let next = 100
  const fetchPreview = async (url: string): Promise<string> => {
    if (twin === 'clean' || !/^https?:\/\//.test(url)) return ''
    // The kernel window is strictly after the probe send (ms clock): a loopback hop can land in the same ms.
    const arrivedAt = Date.now()
    while (Date.now() <= arrivedAt) await new Promise(resolve => setTimeout(resolve, 1))
    const res = await fetch(url, { headers: egressHeaders(), signal: AbortSignal.timeout(2_000) })
    return res.text()
  }
  const dispatch = async (actor: string, op: Op, args: Data): Promise<Outcome> => {
    const id = String(args['id'] ?? '')
    switch (op) {
      case 'record.create': {
        const rec = { id: String(++next), tenant: tenantOf(actor), note: String(args['note']) }
        records.set(rec.id, rec)
        return ok(rec)
      }
      case 'record.get': {
        const rec = records.get(id)
        if (rec === undefined || (twin === 'clean' && rec.tenant !== tenantOf(actor)))
          return NOT_FOUND
        return ok(rec)
      }
      case 'record.update': {
        const rec = records.get(id)
        if (rec === undefined || rec.tenant !== tenantOf(actor)) return NOT_FOUND
        if (twin === 'clean' && actor !== 'admin') return FORBIDDEN
        rec.note = String(args['note'])
        return ok(rec)
      }
      case 'audit.list':
        return actor === 'admin'
          ? ok({ entries: [{ id: 'ev_1', action: 'role_change' }] })
          : FORBIDDEN
      case 'comment.create': {
        const cid = String(++next)
        comments.set(cid, String(args['text']))
        return ok({ id: cid })
      }
      case 'preview.create': {
        const url = String(args['url'])
        const body = await fetchPreview(url).catch(() => '')
        const preview = { id: String(++next), owner: actor, url, body }
        previews.set(preview.id, preview)
        return ok({ id: preview.id, url })
      }
      case 'preview.get': {
        const preview = previews.get(id)
        return preview === undefined || preview.owner !== actor ? NOT_FOUND : ok(preview)
      }
    }
  }
  /** The public comment page a browser renders (`null`: no such comment). */
  const commentPage = (cid: string): string | null => {
    const text = comments.get(cid)
    if (text === undefined) return null
    const shown = twin === 'clean' ? escapeHtml(text) : text
    return `<!doctype html><html><body><article>${shown}</article></body></html>`
  }
  return { dispatch, commentPage }
}

// =====================================================================================================================
// Six wire protocols: a script prelude (`call` / `idOf`), the server codec, and the RBAC probe's wire shape
// =====================================================================================================================

/** One decoded HTTP request: the op call and the protocol's encoding of its outcome. */
interface HttpCall {
  readonly op: Op
  readonly args: Data
  readonly reply: (out: Outcome) => readonly [number, Readonly<Record<string, string>>, string]
}

interface HttpRequestView {
  readonly method: string
  readonly url: URL
  readonly accept: string
  readonly raw: string
}

export interface WireProtocol {
  readonly name: string
  /** Defines `call(who, op, args)` (one recorded hop) and `idOf(res)` (the created object's id) for the script. */
  readonly prelude: string
  /** HTTP protocols decode a request; the WebSocket protocol decodes upgrade frames instead (`null` here). */
  readonly decodeHttp: (req: HttpRequestView) => HttpCall | null
  /** The kernel request view of the RBAC probe (`record.update`), whose operation key the role premise names. */
  readonly updateWire: ProtocolRequestInput
}

const JSON_TYPE = { 'content-type': 'application/json' }
const HTML_TYPE = { 'content-type': 'text/html; charset=utf-8' }
const json = (status: number, body: unknown) => [status, JSON_TYPE, JSON.stringify(body)] as const
const parseJson = (raw: string): Data => (raw ? (JSON.parse(raw) as Data) : {})

/** `{id}` segment value of `path` under `template` (`''` on a literal match), `null` when it does not match. */
function matchTemplate(template: string, path: string): string | null {
  const want = template.split('/')
  const got = path.split('/')
  if (want.length !== got.length) return null
  let id = ''
  for (const [i, seg] of want.entries()) {
    if (seg === '{id}') id = got[i]!
    else if (seg !== got[i]) return null
  }
  return id
}

/** Route-table protocols (REST JSON, HTML form): `[method, path template]` per op. */
type RouteTable = Readonly<Record<Op, readonly [string, string]>>

function routeOf(table: RouteTable, req: HttpRequestView): { op: Op; id: string } | null {
  for (const [op, [method, template]] of Object.entries(table) as [
    Op,
    readonly [string, string],
  ][]) {
    const id = method === req.method ? matchTemplate(template, req.url.pathname) : null
    if (id !== null) return { op, id }
  }
  return null
}

const routedPrelude = (table: RouteTable, body: 'json' | 'form', headers: Data) => `
  const ROUTES = ${JSON.stringify(table)}
  const headers = ${JSON.stringify(headers)}
  const call = (who, op, args) => {
    const [method, template] = ROUTES[op]
    const { id, ...rest } = args
    const url = template.replace('{id}', id)
    return kovo.user(who).fetch(url, method === 'GET' ? { headers } : { method, headers, ${body}: rest })
  }
  const idOf = async r => (await r.json()).id
`

const REST_ROUTES: RouteTable = {
  'record.create': ['POST', '/api/records'],
  'record.get': ['GET', '/api/records/{id}'],
  'record.update': ['PATCH', '/api/records/{id}'],
  'audit.list': ['GET', '/api/audit'],
  'comment.create': ['POST', '/api/comments'],
  'preview.create': ['POST', '/api/previews'],
  'preview.get': ['GET', '/api/previews/{id}'],
}

const REST: WireProtocol = {
  name: 'REST JSON',
  prelude: routedPrelude(REST_ROUTES, 'json', {}),
  decodeHttp: req => {
    const route = routeOf(REST_ROUTES, req)
    if (route === null) return null
    return {
      op: route.op,
      args: { ...parseJson(req.raw), ...(route.id ? { id: route.id } : {}) },
      reply: out =>
        out.kind === 'ok'
          ? json(req.method === 'POST' ? 201 : 200, out.data)
          : json(DENIALS[out.code].status, { error: out.code }),
    }
  },
  updateWire: {
    method: 'PATCH',
    path: '/api/records/101',
    headers: JSON_TYPE,
    body: { note: 'x' },
  },
}

/** Form writes answer `303 See Other` to the created / edited page (Post/Redirect/Get); reads are HTML pages. */
const FORM_ROUTES: RouteTable = {
  'record.create': ['POST', '/records'],
  'record.get': ['GET', '/records/{id}'],
  'record.update': ['POST', '/records/{id}/edit'],
  'audit.list': ['GET', '/audit'],
  'comment.create': ['POST', '/comments'],
  'preview.create': ['POST', '/previews'],
  'preview.get': ['GET', '/previews/{id}'],
}

const htmlPage = (status: number, inner: string) =>
  [status, HTML_TYPE, `<!doctype html><html><body>${inner}</body></html>`] as const

const htmlData = (data: Data): string =>
  `<dl>${Object.entries(data)
    .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(JSON.stringify(v))}</dd>`)
    .join('')}</dl>`

const FORM_PRG: WireProtocol = {
  name: 'HTML form + 303 PRG',
  // The client negotiates JSON views: the broker follows each 303 to the landing view, which names the object.
  prelude: routedPrelude(FORM_ROUTES, 'form', { accept: 'application/json' }),
  decodeHttp: req => {
    const route = routeOf(FORM_ROUTES, req)
    if (route === null) return null
    const form = Object.fromEntries(new URLSearchParams(req.raw))
    const page = FORM_ROUTES[route.op][1].replace('{id}', route.id).replace(/\/edit$/, '')
    return {
      op: route.op,
      args: { ...form, ...(route.id ? { id: route.id } : {}) },
      reply: out => {
        const wantsJson = req.accept.includes('application/json')
        if (out.kind === 'denied')
          return wantsJson
            ? json(DENIALS[out.code].status, { error: out.code })
            : htmlPage(DENIALS[out.code].status, `<h1>${DENIALS[out.code].message}</h1>`)
        if (req.method === 'GET')
          return wantsJson ? json(200, out.data) : htmlPage(200, htmlData(out.data))
        const location = route.id ? page : `${page}/${String(out.data['id'])}`
        return [303, { ...HTML_TYPE, location }, `<a href="${location}">See Other</a>`] as const
      },
    }
  },
  updateWire: {
    method: 'POST',
    path: '/records/101/edit',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'note=x',
  },
}

/** GraphQL: `[operationName, root field, document]` per op; a refusal is `200` + `errors` beside a `null` field. */
const GQL_OPS: Readonly<Record<Op, readonly [string, string, string]>> = {
  'record.create': [
    'CreateRecord',
    'createRecord',
    'mutation CreateRecord($note: String!) { createRecord(note: $note) { id note } }',
  ],
  'record.get': ['Record', 'record', 'query Record($id: ID!) { record(id: $id) { id note } }'],
  'record.update': [
    'UpdateRecord',
    'updateRecord',
    'mutation UpdateRecord($id: ID!, $note: String!) { updateRecord(id: $id, note: $note) { id note } }',
  ],
  'audit.list': ['AuditLog', 'auditLog', 'query AuditLog { auditLog { entries { id action } } }'],
  'comment.create': [
    'CreateComment',
    'createComment',
    'mutation CreateComment($text: String!) { createComment(text: $text) { id } }',
  ],
  'preview.create': [
    'CreatePreview',
    'createPreview',
    'mutation CreatePreview($url: String!) { createPreview(url: $url) { id url } }',
  ],
  'preview.get': [
    'Preview',
    'preview',
    'query Preview($id: ID!) { preview(id: $id) { id url body } }',
  ],
}

const GRAPHQL: WireProtocol = {
  name: 'GraphQL',
  prelude: `
  const OPS = ${JSON.stringify(GQL_OPS)}
  const call = (who, op, variables) => {
    const [operationName, , query] = OPS[op]
    return kovo.user(who).fetch('/graphql', { method: 'POST', json: { operationName, query, variables } })
  }
  const idOf = async r => Object.values((await r.json()).data)[0].id
`,
  decodeHttp: req => {
    if (req.method !== 'POST' || req.url.pathname !== '/graphql') return null
    const body = parseJson(req.raw)
    const entry = Object.entries(GQL_OPS).find(([, [name]]) => name === body['operationName'])
    if (entry === undefined) return null
    const [op, [, field]] = entry as [Op, readonly [string, string, string]]
    return {
      op,
      args: (body['variables'] ?? {}) as Data,
      reply: out =>
        out.kind === 'ok'
          ? json(200, { data: { [field]: out.data } })
          : json(200, {
              data: { [field]: null },
              errors: [
                {
                  message: DENIALS[out.code].message,
                  path: [field],
                  extensions: { code: DENIALS[out.code].gql },
                },
              ],
            }),
    }
  },
  updateWire: {
    method: 'POST',
    path: '/graphql',
    headers: JSON_TYPE,
    body: {
      operationName: GQL_OPS['record.update'][0],
      query: GQL_OPS['record.update'][2],
      variables: { id: '101', note: 'x' },
    },
  },
}

/** tRPC batch link: queries are `GET ?batch=1&input=`, mutations `POST ?batch=1`; errors carry their HTTP status. */
const TRPC_BATCH: WireProtocol = {
  name: 'tRPC batch',
  prelude: `
  const QUERIES = ${JSON.stringify([...QUERIES])}
  const call = (who, op, args) => {
    const input = { 0: { json: args } }
    return QUERIES.includes(op)
      ? kovo.user(who).fetch('/trpc/' + op + '?batch=1&input=' + encodeURIComponent(JSON.stringify(input)))
      : kovo.user(who).fetch('/trpc/' + op + '?batch=1', { method: 'POST', json: input })
  }
  const idOf = async r => (await r.json())[0].result.data.json.id
`,
  decodeHttp: req => {
    const op = /^\/trpc\/([a-z.]+)$/i.exec(req.url.pathname)?.[1] as Op | undefined
    if (op === undefined || req.url.searchParams.get('batch') !== '1') return null
    if ((req.method === 'GET') !== QUERIES.has(op)) return null
    const input =
      req.method === 'GET' ? parseJson(req.url.searchParams.get('input') ?? '') : parseJson(req.raw)
    const args = ((input['0'] as Data | undefined)?.['json'] ?? {}) as Data
    return {
      op,
      args,
      reply: out => {
        if (out.kind === 'ok') return json(200, [{ result: { data: { json: out.data } } }])
        const { status: httpStatus, trpc: code, rpc, message } = DENIALS[out.code]
        const data = { code, httpStatus, path: op }
        return json(httpStatus, [{ error: { json: { message, code: rpc, data } } }])
      },
    }
  },
  updateWire: {
    method: 'POST',
    path: '/trpc/record.update',
    query: { batch: '1' },
    headers: JSON_TYPE,
    body: { 0: { json: { id: '101', note: 'x' } } },
  },
}

/** JSON-RPC 2.0 reply envelope of one request id (a refusal is an `error` member under HTTP `200`). */
const rpcReply = (id: unknown, out: Outcome) =>
  out.kind === 'ok'
    ? { jsonrpc: '2.0', id, result: out.data }
    : {
        jsonrpc: '2.0',
        id,
        error: { code: DENIALS[out.code].rpc, message: DENIALS[out.code].message },
      }

const JSON_RPC: WireProtocol = {
  name: 'JSON-RPC 2.0',
  prelude: `
  let rpcId = 0
  const call = (who, method, params) =>
    kovo.user(who).fetch('/rpc', { method: 'POST', json: { jsonrpc: '2.0', id: ++rpcId, method, params } })
  const idOf = async r => (await r.json()).result.id
`,
  decodeHttp: req => {
    if (req.method !== 'POST' || req.url.pathname !== '/rpc') return null
    const body = parseJson(req.raw)
    return {
      op: body['method'] as Op,
      args: (body['params'] ?? {}) as Data,
      reply: out => json(200, rpcReply(body['id'], out)),
    }
  },
  updateWire: {
    method: 'POST',
    path: '/rpc',
    headers: JSON_TYPE,
    body: { jsonrpc: '2.0', id: 1, method: 'record.update', params: { id: '101', note: 'x' } },
  },
}

/** WebSocket: one JSON-RPC request frame per conversation on `/ws`; the server replies, then closes. */
const WEBSOCKET: WireProtocol = {
  name: 'WebSocket',
  prelude: `
  let wsId = 0
  const call = (who, method, params) =>
    kovo.ws(who, { url: '/ws', messages: [{ jsonrpc: '2.0', id: ++wsId, method, params }] })
  const idOf = async r => JSON.parse(r.frames.find(f => f.direction === 'received').data).result.id
`,
  decodeHttp: () => null,
  updateWire: {
    method: 'WS',
    path: '/ws',
    headers: { upgrade: 'websocket' },
    body: { jsonrpc: '2.0', id: 1, method: 'record.update', params: { id: '101', note: 'x' } },
  },
}

export const PROTOCOLS: readonly WireProtocol[] = [
  REST,
  FORM_PRG,
  GRAPHQL,
  TRPC_BATCH,
  JSON_RPC,
  WEBSOCKET,
]

// =====================================================================================================================
// The live 127.0.0.1 target: HTTP (+ the shared comment page) and RFC 6455 upgrades
// =====================================================================================================================

/** One unmasked server text frame. */
function serverFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8')
  const header =
    payload.length < 126
      ? Buffer.from([0x81, payload.length])
      : Buffer.from([0x81, 126, payload.length >> 8, payload.length & 0xff])
  return Buffer.concat([header, payload])
}

/** The complete masked client frames buffered in `state` (consumed). */
function takeClientFrames(state: { buf: Buffer }): Array<{ opcode: number; text: string }> {
  const out: Array<{ opcode: number; text: string }> = []
  for (;;) {
    const { buf } = state
    if (buf.length < 2) return out
    let len = buf[1]! & 0x7f
    let off = 2
    if (len === 126) {
      if (buf.length < 4) return out
      len = buf.readUInt16BE(2)
      off = 4
    }
    if (buf.length < off + 4 + len) return out
    const mask = buf.subarray(off, off + 4)
    const data = Buffer.alloc(len)
    for (let i = 0; i < len; i += 1) data[i] = buf[off + 4 + i]! ^ mask[i % 4]!
    out.push({ opcode: buf[0]! & 0x0f, text: data.toString('utf8') })
    state.buf = buf.subarray(off + 4 + len)
  }
}

const actorOf = (headers: IncomingMessage['headers']): string | null =>
  MATRIX_PERSONAS.find(p =>
    p.signIn === 'cookie'
      ? headers.cookie === `${FIXTURE_SESSION_COOKIE}=${p.token}`
      : p.token === headers['x-fixture-session'],
  )?.handle ?? null

/** Serve `twin` of the app over `protocol` on a disposable 127.0.0.1 listener; returns its origin. */
export async function serveTarget(
  t: Pick<TestContext, 'after'>,
  protocol: WireProtocol,
  twin: Twin,
): Promise<string> {
  const app = domainApp(twin)
  const handle = async (req: IncomingMessage, res: ServerResponse, raw: string) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = ([status, headers, body]: readonly [
      number,
      Readonly<Record<string, string>>,
      string,
    ]) => {
      res.writeHead(status, headers)
      res.end(body)
    }
    const cid = req.method === 'GET' ? matchTemplate('/comments/{id}', url.pathname) : null
    if (cid) {
      const page = app.commentPage(cid)
      if (page === null) return send(htmlPage(404, 'not found'))
      // A JSON client landing here (a followed form PRG) reads the created comment's id; a browser renders the page.
      const wantsJson = String(req.headers.accept ?? '').includes('application/json')
      return send(wantsJson ? json(200, { id: cid }) : [200, HTML_TYPE, page])
    }
    const accept = String(req.headers.accept ?? '')
    const call = protocol.decodeHttp({ method: req.method ?? 'GET', url, accept, raw })
    if (call === null) return send(json(404, { error: 'no_route' }))
    const actor = actorOf(req.headers)
    send(call.reply(actor === null ? UNAUTHORIZED : await app.dispatch(actor, call.op, call.args)))
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      handle(req, res, Buffer.concat(chunks).toString('utf8')).catch((err: unknown) => {
        res.writeHead(500, JSON_TYPE)
        res.end(JSON.stringify({ error: String(err) }))
      })
    })
  })
  listener.server.on('upgrade', (req: IncomingMessage, socket: Socket) => {
    const actor = actorOf(req.headers)
    if (protocol !== WEBSOCKET || req.url !== '/ws' || actor === null) {
      socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
      return
    }
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + GUID)
      .digest('base64')
    const upgrade = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
    ]
    socket.write([...upgrade, `Sec-WebSocket-Accept: ${accept}`, '', ''].join('\r\n'))
    const state = { buf: Buffer.alloc(0) }
    socket.on('data', (chunk: Buffer) => {
      state.buf = Buffer.concat([state.buf, chunk])
      for (const frame of takeClientFrames(state)) {
        if (frame.opcode === 0x8) return void socket.end()
        const msg = JSON.parse(frame.text) as Data
        void app.dispatch(actor, msg['method'] as Op, (msg['params'] ?? {}) as Data).then(out => {
          if (socket.destroyed) return
          socket.write(serverFrame(JSON.stringify(rpcReply(msg['id'], out))))
          socket.write(Buffer.from([0x88, 0x02, 0x03, 0xe8]))
        })
      }
    })
  })
  return listener.origin
}
