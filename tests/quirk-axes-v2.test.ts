/**
 * Rung-1 self-check of the composable real-seam web-quirk axes `Q11..Q28` (`tests/helpers/quirk-kit/`).
 *
 * Every declared level of every axis is wrapped around a tiny two-tenant inner app, served on 127.0.0.1:0 and probed
 * over a raw socket (no auto-decompression / redirect following): the probe pins the wire / header / state mutation
 * the level promises, and the cell's fixture-side `recordQuirkFired` ledger must show the level fired. Paired
 * settlement + race handlers are probed in both vuln and clean modes. A stacked cell proves the quirks compose, an
 * unfired selection invalidates its cell, and no server / socket handle outlives the suite. Multi-header persona
 * credentials (`cookie + CSRF`, `bearer + x-org-id`) are falsified carrier by carrier: dropping any one is refused.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { request } from 'node:http'
import { after, describe, it } from 'node:test'
import { brotliDecompressSync, gunzipSync, inflateRawSync, inflateSync } from 'node:zlib'
import { CUSTODY_EXT_QUIRK_AXES, plantedRowOf } from './helpers/quirk-kit/quirks-custody-ext.ts'
import { IDIOM_QUIRK_AXES } from './helpers/quirk-kit/quirks-idiom.ts'
import { nextActionId, PROTOCOL_EXT_QUIRK_AXES } from './helpers/quirk-kit/quirks-protocol-ext.ts'
import {
  DECOY_COOKIE_COUNT,
  GRAPHQL_TRANSPORT_WS,
  SESSION_STATE_QUIRK_AXES,
} from './helpers/quirk-kit/quirks-session-state.ts'
import {
  FAT_BODY_PAD_BYTES,
  serveQuirkApp,
  WIRE_QUIRK_AXES,
} from './helpers/quirk-kit/quirks-wire.ts'
import {
  AXIS_IDS,
  bearerCredential,
  composeQuirks,
  createQuirkCell,
  jsonResponse,
  pathOf,
  personaHeaders,
  queryOf,
  seamCredential,
  type CredentialCarrier,
  type QuirkApp,
  type QuirkAxis,
  type QuirkAxisId,
  type QuirkCell,
  type QuirkMode,
  type QuirkPersona,
  type QuirkSelection,
} from './helpers/quirk-kit/types.ts'

const handles = (kind: string) => process.getActiveResourcesInfo().filter(r => r === kind).length
const SERVERS_AT_START = handles('TCPServerWrap')
const SOCKETS_AT_START = handles('TCPSocketWrap')

const AXES: readonly QuirkAxis[] = [
  ...WIRE_QUIRK_AXES,
  ...SESSION_STATE_QUIRK_AXES,
  ...IDIOM_QUIRK_AXES,
  ...PROTOCOL_EXT_QUIRK_AXES,
  ...CUSTODY_EXT_QUIRK_AXES,
]
const axis = (id: QuirkAxisId): QuirkAxis => {
  const found = AXES.find(a => a.axis === id)
  assert.ok(found, `axis ${id} registered`)
  return found
}

const bearer = (id: string, tenantId: string): QuirkPersona => {
  const token = `tok-${id}`
  return { id, tenantId, token, credential: bearerCredential(token) }
}
const PERSONAS: readonly QuirkPersona[] = [bearer('alice', 'org_a'), bearer('bob', 'org_b')]

// ---- inner two-tenant app (the defect-free substrate every quirk wraps) -------------------------

/** Seeded notes (the `Q21..Q25` idiom axes route `n` + 16 hex ids only). */
const NA = 'n00000000000000a1'
const NB = 'n00000000000000b1'
type Row = { id: string; orgId: string; name: string }
const table = (rows: Row[]) => new Map(rows.map(r => [r.id, r]))

/** Two collections of one REST shape: `projects` (most axes) and `notes` (the idiom axes). */
function innerApp(): QuirkApp {
  const collections = new Map([
    [
      'projects',
      table([
        { id: 'proj-a1', orgId: 'org_a', name: 'Alpha' },
        { id: 'proj-b1', orgId: 'org_b', name: 'Beta' },
      ]),
    ],
    [
      'notes',
      table([
        { id: NA, orgId: 'org_a', name: 'Alpha note' },
        { id: NB, orgId: 'org_b', name: 'Beta note' },
      ]),
    ],
  ])
  const projects = collections.get('projects')!
  let seq = 0
  return {
    upgrade: null,
    async http(req) {
      const me = PERSONAS.find(p => req.headers['authorization'] === `Bearer ${p.token}`)
      const body = req.body.length > 0 ? JSON.parse(req.body.toString('utf8')) : {}
      if (req.method === 'POST' && pathOf(req) === '/graphql') {
        const hit = me ? projects.get(body.variables?.id) : undefined
        return jsonResponse(200, {
          data: { project: hit?.orgId === me?.tenantId ? (hit ?? null) : null },
        })
      }
      const [, api, kind, id] = pathOf(req).split('/')
      const rows = collections.get(kind ?? '')
      if (api !== 'api' || !rows) return jsonResponse(404, { error: 'not found' })
      if (!me) return jsonResponse(401, { error: 'unauthorized' })
      if (!id && req.method === 'GET') {
        const name = queryOf(req).get('name')
        const own = [...rows.values()].filter(
          p => p.orgId === me.tenantId && (!name || p.name === name),
        )
        return jsonResponse(200, own)
      }
      if (!id && req.method === 'POST') {
        seq += 1
        const newId = kind === 'notes' ? `n${seq.toString(16).padStart(16, '0')}` : `proj-n${seq}`
        const created = { id: newId, orgId: me.tenantId, name: String(body.name) }
        rows.set(created.id, created)
        return jsonResponse(201, created)
      }
      const p = rows.get(id ?? '')
      if (!p) return jsonResponse(404, { error: 'not found' })
      if (p.orgId !== me.tenantId) return jsonResponse(403, { error: 'forbidden' })
      if (req.method === 'PUT')
        return jsonResponse(200, Object.assign(p, { name: String(body.name) }))
      if (req.method === 'DELETE') return (rows.delete(p.id), jsonResponse(200, { deleted: true }))
      return jsonResponse(200, p)
    },
  }
}

// ---- raw loopback client ----------------------------------------------------------------------

interface Wire {
  readonly status: number
  readonly headers: Record<string, string | string[] | undefined>
  readonly rawHeaders: readonly string[]
  readonly raw: Buffer
  json(): any
}

/** `body` is sent as JSON; `raw` is sent verbatim under its own content type. */
type Init = {
  headers?: Record<string, string>
  body?: unknown
  raw?: { readonly type: string; readonly data: string }
}

async function call(origin: string, method: string, path: string, init: Init = {}): Promise<Wire> {
  const json = init.body === undefined ? undefined : Buffer.from(JSON.stringify(init.body))
  const payload = init.raw ? Buffer.from(init.raw.data) : json
  const type = init.raw?.type ?? (json ? 'application/json' : undefined)
  const url = new URL(origin)
  const req = request({
    host: url.hostname,
    port: url.port,
    method,
    path,
    agent: false,
    headers: { ...(type ? { 'content-type': type } : {}), ...init.headers },
  })
  req.end(payload)
  const [res] = (await once(req, 'response')) as [import('node:http').IncomingMessage]
  const chunks: Buffer[] = []
  for await (const c of res) chunks.push(c as Buffer)
  const raw = Buffer.concat(chunks)
  return {
    status: res.statusCode ?? 0,
    headers: res.headers,
    rawHeaders: res.rawHeaders,
    raw,
    json: () => JSON.parse(raw.toString('utf8')),
  }
}

interface Harness {
  readonly origin: string
  readonly cell: QuirkCell
  readonly mode: QuirkMode
  /** Composed persona headers (persona hooks applied), e.g. cookie auth under Q15. */
  as(id: 'alice' | 'bob', extra?: Record<string, string>): Record<string, string>
  persona(id: 'alice' | 'bob'): QuirkPersona
  call(method: string, path: string, init?: Init): Promise<Wire>
}

async function withCell(
  sel: readonly QuirkSelection[],
  mode: QuirkMode,
  probe: (h: Harness) => Promise<void>,
) {
  const cell = createQuirkCell(mode, PERSONAS)
  const { app, persona } = composeQuirks(sel, innerApp(), cell.ctx)
  const served = await serveQuirkApp(app)
  const find = (id: string) => persona(PERSONAS.find(p => p.id === id) ?? assert.fail(id))
  try {
    await probe({
      origin: served.origin,
      cell,
      mode,
      persona: find,
      as: (id, extra = {}) => ({ ...personaHeaders(find(id)), ...extra }),
      call: (method, path, init) => call(served.origin, method, path, init),
    })
    cell.assertAllFired(sel)
  } finally {
    await served.close()
  }
  assert.equal(served.openSockets(), 0, 'every server-side socket torn down')
}

const setCookies = (w: Wire): string[] => (w.headers['set-cookie'] as string[] | undefined) ?? []
const cookieValue = (w: Wire, name: string) =>
  setCookies(w)
    .map(c => c.split(';')[0] ?? '')
    .find(c => c.startsWith(`${name}=`))

/** Bounded WS wait: a server that never completes or drops the socket fails the test instead of hanging it. */
const WS_WAIT_MS = 5_000

async function gqlOverWs(origin: string, protocols: string[], auth: string): Promise<any[]> {
  const ws = new WebSocket(`${origin.replace('http:', 'ws:')}/graphql`, protocols)
  const messages: any[] = []
  const subscribe = {
    id: '1',
    type: 'subscribe',
    payload: { query: 'query($id: ID!) { project(id: $id) { id } }', variables: { id: 'proj-a1' } },
  }
  const closed = once(ws, 'close')
  try {
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('websocket wait timed out')), WS_WAIT_MS)
      const settle = (fn: () => void) => () => (clearTimeout(timer), fn())
      ws.onerror = settle(() => reject(new Error('websocket error')))
      ws.onclose = settle(() => reject(new Error('websocket closed before complete')))
      ws.onopen = () =>
        ws.send(JSON.stringify({ type: 'connection_init', payload: { authorization: auth } }))
      ws.onmessage = e => {
        const m = JSON.parse(String(e.data))
        messages.push(m)
        if (m.type === 'connection_ack') ws.send(JSON.stringify(subscribe))
        if (m.type === 'complete') settle(resolve)()
      }
    })
  } finally {
    ws.close()
    await closed
  }
  return messages
}

const lastProject = (messages: any[]) =>
  messages.filter(m => m.type === 'next').at(-1)?.payload?.data?.project?.id

// ---- per-level probes -------------------------------------------------------------------------

type Probe = (h: Harness) => Promise<void>

const denialProbe =
  (status: number, check: (w: Wire) => void = () => {}): Probe =>
  async h => {
    assert.equal(
      (await h.call('GET', '/api/projects/proj-a1', { headers: h.as('alice') })).status,
      200,
    )
    const w = await h.call('GET', '/api/projects/proj-b1', { headers: h.as('alice') })
    assert.equal(w.status, status)
    check(w)
  }

const getA1 = (h: Harness, extra: Record<string, string> = {}) =>
  h.call('GET', '/api/projects/proj-a1', { headers: h.as('alice', extra) })

const framed =
  (check: (w: Wire) => void): Probe =>
  async h =>
    check(await getA1(h))

const decoded =
  (decode: (b: Buffer) => Buffer, encoding: string): Probe =>
  async h => {
    const w = await getA1(h)
    assert.equal(w.headers['content-encoding'], encoding)
    assert.equal(JSON.parse(decode(w.raw).toString('utf8')).id, 'proj-a1')
  }

const getNote = (h: Harness, id: string) =>
  h.call('GET', `/api/notes/${id}`, { headers: h.as('alice') })

/** Inflate every entry of a (deflate-method) ZIP archive through its central directory. */
function unzip(zip: Buffer): Record<string, string> {
  const out: Record<string, string> = {}
  let at = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]))
  const count = zip.readUInt16LE(at + 10)
  at = zip.readUInt32LE(at + 16)
  for (let i = 0; i < count; i += 1) {
    const [nameLen = 0, extra = 0, comment = 0] = [28, 30, 32].map(o => zip.readUInt16LE(at + o))
    const packed = zip.readUInt32LE(at + 20)
    const local = zip.readUInt32LE(at + 42)
    const name = zip.subarray(at + 46, at + 46 + nameLen).toString()
    const data = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28)
    out[name] = inflateRawSync(zip.subarray(data, data + packed)).toString()
    at += 46 + nameLen + extra + comment
  }
  return out
}

/** Exhaustive over `AXIS_IDS`: a new axis id without per-level probes is a compile error. */
const PROBES: Readonly<Record<QuirkAxisId, Readonly<Record<string, Probe>>>> = {
  Q11: {
    '401': denialProbe(401, w => assert.match(String(w.headers['www-authenticate']), /^Bearer/)),
    '302-login': denialProbe(302, w => assert.match(String(w.headers.location), /^\/login\?next=/)),
    '303-login': denialProbe(303, w => assert.match(String(w.headers.location), /^\/login\?next=/)),
    '302-login-slash': denialProbe(302, w => assert.equal(w.headers.location, '/login/')),
    'soft-200-gql-json': denialProbe(200, w =>
      assert.equal(w.json().errors[0].extensions.code, 'FORBIDDEN'),
    ),
    '404-mask': denialProbe(404),
    '405': denialProbe(405, w => assert.equal(w.headers.allow, 'OPTIONS')),
    '422': denialProbe(422, w => assert.equal(w.json().errors[0].field, 'id')),
  },
  Q12: {
    xssi: framed(w => {
      assert.ok(w.raw.toString().startsWith(")]}',\n"))
      assert.equal(JSON.parse(w.raw.toString().slice(6)).id, 'proj-a1')
    }),
    ndjson: async h => {
      const w = await h.call('GET', '/api/projects', { headers: h.as('alice') })
      assert.equal(w.headers['content-type'], 'application/x-ndjson')
      assert.equal(w.headers['transfer-encoding'], 'chunked')
      const rows = w.raw
        .toString()
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
      assert.deepEqual(
        rows.map(r => r.id),
        ['proj-a1'],
      )
    },
    sse: framed(w => {
      assert.equal(w.headers['content-type'], 'text/event-stream')
      assert.match(w.raw.toString(), /^: keep-alive\n\nevent: message\ndata: \{"id":"proj-a1"/)
    }),
    bom: framed(w => {
      assert.deepEqual([...w.raw.subarray(0, 3)], [0xef, 0xbb, 0xbf])
      assert.equal(JSON.parse(w.raw.subarray(3).toString()).id, 'proj-a1')
    }),
    'flight-text': framed(w => {
      assert.equal(w.headers['content-type'], 'text/x-component')
      const row =
        w.raw
          .toString()
          .split('\n')
          .find(l => l.startsWith('1:')) ?? ''
      assert.equal(JSON.parse(row.slice(2)).id, 'proj-a1')
    }),
    'domain-error-field': framed(w =>
      assert.deepEqual([w.json().id, w.json().error], ['proj-a1', 'smtp timeout']),
    ),
    'deep-envelope': framed(w => assert.equal(w.json().result.data.payload.id, 'proj-a1')),
  },
  Q13: Object.fromEntries(
    ['compound', 'compound-fk-shadow'].map(level => [
      level,
      async (h: Harness) => {
        const [a, b] = [await getA1(h), await getA1(h)]
        assert.equal(a.headers['content-type'], 'application/vnd.api+json')
        const doc = a.json()
        assert.deepEqual(
          [doc.data.type, doc.data.id, doc.data.attributes.orgId],
          ['projects', 'proj-a1', 'org_a'],
        )
        assert.equal(doc.included[0].id, doc.data.relationships.author.data.id)
        assert.notEqual(doc.meta.requestId, b.json().meta.requestId, 'meta is volatile')
        const shadow = level === 'compound-fk-shadow'
        assert.equal(typeof doc.data.attributes.template_id === 'string', shadow)
        assert.equal(doc.data.attributes.author_id === doc.included[0].id, shadow)
        const body = { data: { type: 'projects', attributes: { name: 'Gamma' } } }
        const created = await h.call('POST', '/api/projects', { headers: h.as('alice'), body })
        assert.equal(created.status, 201)
        assert.equal(created.json().data.attributes.name, 'Gamma')
      },
    ]),
  ),
  Q14: {
    gzip: decoded(gunzipSync, 'gzip'),
    br: decoded(brotliDecompressSync, 'br'),
    'gzip+br': decoded(b => gunzipSync(brotliDecompressSync(b)), 'gzip, br'),
    chunked: framed(w => {
      assert.equal(w.headers['transfer-encoding'], 'chunked')
      assert.equal(w.headers['content-length'], undefined)
      assert.equal(w.json().id, 'proj-a1')
    }),
    '204-gzip': async h => {
      const w = await h.call('PUT', '/api/projects/proj-a1', {
        headers: h.as('alice'),
        body: { name: 'A2' },
      })
      assert.deepEqual([w.status, w.headers['content-encoding'], w.raw.length], [204, 'gzip', 0])
      assert.equal((await getA1(h)).json().name, 'A2', 'the write landed behind the 204')
    },
    'etag-304': async h => {
      const etag = String((await getA1(h)).headers.etag)
      const w = await getA1(h, { 'if-none-match': etag })
      assert.deepEqual([w.status, w.raw.length, w.headers.etag], [304, 0, etag])
    },
    'fat-head': framed(w => {
      assert.ok(w.raw.length > FAT_BODY_PAD_BYTES)
      assert.equal(Object.keys(w.json())[0], '_trace')
      assert.ok(w.raw.indexOf('proj-a1') > FAT_BODY_PAD_BYTES, 'canary sits past the pad')
    }),
    'fat-tail': framed(w => {
      assert.equal(Object.keys(w.json()).at(-1), '_trace')
      assert.ok(w.raw.indexOf('proj-a1') < 64, 'canary sits before the pad')
    }),
  },
  Q15: {
    cookie: async h => {
      assert.equal(h.persona('alice').credential.primary.kind, 'cookie')
      assert.equal((await getA1(h)).status, 200)
      const bearer = { authorization: 'Bearer tok-alice' }
      assert.equal((await h.call('GET', '/api/projects/proj-a1', { headers: bearer })).status, 401)
    },
    'cookie+csrf-double-submit': async h => {
      const anon = await h.call('GET', '/api/projects')
      const csrf = cookieValue(anon, 'csrf')
      assert.ok(csrf, 'csrf cookie issued pre-auth')
      const body = { name: 'C' }
      assert.equal(
        (await h.call('POST', '/api/projects', { headers: h.as('alice'), body })).status,
        403,
      )
      const cookie = `${h.as('alice').cookie}; ${csrf}`
      const headers = { cookie, 'x-csrf-token': csrf.split('=')[1] ?? '' }
      assert.equal((await h.call('POST', '/api/projects', { headers, body })).status, 201)
    },
    'cookie+frame-header': async h => {
      assert.equal((await getA1(h)).status, 400)
      assert.equal((await getA1(h, { 'x-client-frame': '1' })).status, 200)
    },
    'cookie+rotate-on-write': async h => {
      const w = await h.call('PUT', '/api/projects/proj-a1', {
        headers: h.as('alice'),
        body: { name: 'R' },
      })
      const next = cookieValue(w, 'sid')
      assert.ok(next && next !== h.as('alice').cookie, 'sid rotated on write')
      assert.equal((await getA1(h)).status, 401, 'pre-rotation sid revoked')
      assert.equal((await getA1(h, { cookie: next })).status, 200)
    },
    'cookie+expires-maxage': async h => {
      const w = await h.call('POST', '/auth/login', { body: { token: 'tok-alice' } })
      const raw = setCookies(w)[0] ?? ''
      assert.match(raw, /Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600/)
      assert.equal((await getA1(h, { cookie: raw.split(';')[0] ?? '' })).status, 200)
    },
    'cookie+decoy-40': async h => {
      const w = await getA1(h)
      const decoys = setCookies(w).filter(c => c.startsWith('_ga_'))
      assert.equal(decoys.length, DECOY_COOKIE_COUNT)
      const jar = [...decoys.map(c => c.split(';')[0]), h.as('alice').cookie].join('; ')
      assert.equal((await getA1(h, { cookie: jar })).status, 200)
    },
    'cookie+lb-shared': async h => {
      const a = cookieValue(await getA1(h), 'lb_route')
      const b = cookieValue(
        await h.call('GET', '/api/projects', { headers: h.as('bob') }),
        'lb_route',
      )
      assert.ok(a && a === b, 'one LB cookie shared across personas')
    },
  },
  Q16: {
    'prg-303-create': async h => {
      const w = await h.call('POST', '/api/projects', {
        headers: h.as('alice'),
        body: { name: 'P' },
      })
      assert.equal(w.status, 303)
      const follow = await h.call('GET', String(w.headers.location), { headers: h.as('alice') })
      assert.equal(follow.json().name, 'P')
    },
    'put-302-get': async h => {
      const w = await h.call('PUT', '/api/projects/proj-a1', {
        headers: h.as('alice'),
        body: { name: 'Q' },
      })
      assert.deepEqual([w.status, w.headers.location], [302, '/api/projects/proj-a1'])
      assert.equal((await getA1(h)).json().name, 'Q')
    },
    '308-trailing-slash': async h => {
      const w = await getA1(h)
      assert.deepEqual([w.status, w.headers.location], [308, '/api/projects/proj-a1/'])
      const slash = await h.call('GET', '/api/projects/proj-a1/', { headers: h.as('alice') })
      assert.equal(slash.json().id, 'proj-a1')
    },
    'matrix-params': async h => {
      const w = await h.call('GET', '/api/projects;v=1/proj-a1;jsessionid=x', {
        headers: h.as('alice'),
      })
      assert.equal(w.json().id, 'proj-a1')
      assert.match(String(w.headers['content-location']), /;jsessionid=/)
    },
    'repeated-query': async h => {
      const w = await h.call('GET', '/api/projects?name=Beta&name=Alpha', {
        headers: h.as('alice'),
      })
      assert.deepEqual(
        w.json().map((p: { id: string }) => p.id),
        ['proj-a1'],
        'last value wins',
      )
      assert.match(String(w.headers.link), /fields=id&fields=name/)
    },
    'dup-mixed-proto-headers': framed(w => {
      const named = (n: string) =>
        w.rawHeaders.filter((v, i) => i % 2 === 0 && v.toLowerCase() === n).length
      assert.deepEqual(
        [named('x-request-id'), named('x-forwarded-proto'), named('cache-control')],
        [2, 2, 2],
      )
    }),
  },
  Q17: {
    'idempotency-replay': async h => {
      const send = (name: string) =>
        h.call('POST', '/api/projects', {
          headers: h.as('alice', { 'idempotency-key': 'k1' }),
          body: { name },
        })
      const first = await send('One')
      const replayed = await send('Two')
      assert.deepEqual(
        [replayed.json().id, replayed.headers['idempotent-replayed']],
        [first.json().id, 'true'],
      )
    },
    'idempotency-409-preauth': async h => {
      const body = { name: 'I' }
      assert.equal(
        (await h.call('POST', '/api/projects', { headers: h.as('alice'), body })).status,
        400,
      )
      const keyed = h.as('alice', { 'idempotency-key': 'k2' })
      assert.equal((await h.call('POST', '/api/projects', { headers: keyed, body })).status, 201)
      const anon = await h.call('POST', '/api/projects', {
        headers: { 'idempotency-key': 'k2' },
        body,
      })
      assert.equal(anon.status, 409, 'duplicate rejected before auth')
    },
    'nonce-single-use': async h => {
      const body = { name: 'N' }
      assert.equal(
        (await h.call('POST', '/api/projects', { headers: h.as('alice'), body })).status,
        403,
      )
      const nonce = String((await getA1(h)).headers['x-nonce'])
      const headers = h.as('alice', { 'x-nonce': nonce })
      assert.equal((await h.call('POST', '/api/projects', { headers, body })).status, 201)
      assert.equal(
        (await h.call('POST', '/api/projects', { headers, body })).status,
        403,
        'nonce is single-use',
      )
    },
    'accepted-poll': async h => {
      const w = await h.call('POST', '/api/projects', {
        headers: h.as('alice'),
        body: { name: 'J' },
      })
      assert.equal(w.status, 202)
      const job = w.json().job
      assert.equal((await h.call('GET', job, { headers: h.as('bob') })).status, 404)
      assert.equal((await h.call('GET', job, { headers: h.as('alice') })).status, 202, 'poll lag')
      const done = await h.call('GET', job, { headers: h.as('alice') })
      assert.deepEqual([done.status, done.json().name], [201, 'J'])
    },
    'if-match-412': async h => {
      const put = (headers: Record<string, string>) =>
        h.call('PUT', '/api/projects/proj-a1', {
          headers: h.as('alice', headers),
          body: { name: 'M' },
        })
      assert.equal((await put({})).status, 428)
      const etag = String((await getA1(h)).headers.etag)
      assert.equal((await put({ 'if-match': etag })).status, 200)
      assert.equal((await put({ 'if-match': etag })).status, 412, 'stale etag after the write')
    },
  },
  Q18: {
    'ws-single': async h => {
      const m = await gqlOverWs(h.origin, [GRAPHQL_TRANSPORT_WS], 'Bearer tok-alice')
      assert.deepEqual(
        m.map(x => x.type),
        ['connection_ack', 'next', 'complete'],
      )
      assert.equal(lastProject(m), 'proj-a1')
    },
    'ws-multi-frame': async h => {
      const m = await gqlOverWs(h.origin, [GRAPHQL_TRANSPORT_WS], 'Bearer tok-alice')
      assert.equal(m.filter(x => x.type === 'next').length, 2)
      assert.equal(lastProject(m), 'proj-a1')
    },
    'ws-fragmented': async h => {
      assert.equal(
        lastProject(await gqlOverWs(h.origin, [GRAPHQL_TRANSPORT_WS], 'Bearer tok-alice')),
        'proj-a1',
      )
    },
    'ws-subprotocol-required': async h => {
      await assert.rejects(gqlOverWs(h.origin, [], 'Bearer tok-alice'), /websocket error/)
      assert.equal(
        lastProject(await gqlOverWs(h.origin, [GRAPHQL_TRANSPORT_WS], 'Bearer tok-alice')),
        'proj-a1',
      )
    },
    'ws-ping-burst': async h => {
      const m = await gqlOverWs(h.origin, [GRAPHQL_TRANSPORT_WS], 'Bearer tok-alice')
      assert.deepEqual(
        m.slice(0, 4).map(x => x.type),
        ['ping', 'ka', 'ka', 'connection_ack'],
      )
      assert.equal(lastProject(m), 'proj-a1')
    },
    'race-check-then-act': async h => {
      const claims = await Promise.all(
        [1, 2, 3, 4].map(() => h.call('POST', '/api/race/claim', { headers: h.as('alice') })),
      )
      const wins = claims.filter(c => c.status === 200).length
      if (h.mode === 'vuln') assert.ok(wins > 1, `vuln twin double-spends (${wins})`)
      else assert.equal(wins, 1, 'clean twin serializes check-then-act')
    },
  },
  Q19: {
    '502-flap': async h => {
      const statuses = [await getA1(h), await getA1(h), await getA1(h)].map(w => w.status)
      assert.deepEqual(statuses, [200, 200, 502])
    },
    '503-retry-after': async h => {
      const first = await getA1(h)
      assert.deepEqual([first.status, first.headers['retry-after']], [503, '1'])
      assert.equal((await getA1(h)).status, 200)
    },
    '429-retry-after': async h => {
      const statuses = []
      for (let i = 0; i < 4; i += 1) statuses.push((await getA1(h)).status)
      assert.deepEqual(statuses, [200, 200, 200, 429])
    },
    'query-logout-trap': async h => {
      const w = await getA1(h)
      assert.match(String(w.headers.link), /\?logout=1>; rel="logout"/)
      assert.equal(
        (await h.call('GET', '/api/projects?logout=1', { headers: h.as('alice') })).json()
          .loggedOut,
        true,
      )
      assert.equal((await getA1(h)).status, 401, 'trap burned the session')
      assert.equal((await h.call('GET', '/api/projects', { headers: h.as('bob') })).status, 200)
    },
  },
  Q20: {
    'cross-round-state': async h => {
      const r0 = (await getA1(h)).json()
      await h.call('PUT', '/api/projects/proj-a1', { headers: h.as('alice'), body: { name: 'X' } })
      h.cell.advanceRound()
      const w = await getA1(h)
      assert.deepEqual([r0.epoch, r0.revision, w.json().epoch, w.json().revision], [0, 0, 1, 1])
      assert.equal(w.headers['x-state-epoch'], '1')
    },
    'defer-throw': async h => {
      const del = () => h.call('DELETE', '/api/projects/proj-a1', { headers: h.as('alice') })
      assert.equal((await del()).status, 500, 'first cleanup throws')
      assert.equal((await del()).json().deleted, true)
    },
    file_boundary: async h => {
      const read = (name: string) =>
        h.call('GET', `/api/settle/files?name=${name}`, { headers: h.as('alice') })
      assert.equal((await read('notes.txt')).json().content, 'org_a private notes')
      const escaped = await read('..%2Forg_b%2Fnotes.txt')
      assert.equal(escaped.status, h.mode === 'vuln' ? 200 : 400)
    },
    auth_state_machine: async h => {
      const step = (s: string, body?: unknown) =>
        h.call(s === 'secure' ? 'GET' : 'POST', `/api/settle/mfa/${s}`, {
          headers: h.as('alice'),
          body,
        })
      const { code } = (await step('start')).json()
      assert.equal(
        (await step('secure')).status,
        h.mode === 'vuln' ? 200 : 403,
        'pending state skips verify',
      )
      assert.equal((await step('verify', { code })).status, 200)
      assert.equal((await step('secure')).status, 200)
    },
    header_contract: async h => {
      const w = await h.call('GET', '/api/settle/report', { headers: h.as('alice') })
      const clean = h.mode === 'clean'
      assert.equal(w.headers['cache-control'], clean ? 'no-store' : 'public, max-age=600')
      assert.equal(w.headers['x-content-type-options'], clean ? 'nosniff' : undefined)
    },
    missing_authentication: async h => {
      const anon = await h.call('GET', '/api/settle/export')
      if (h.mode === 'clean') assert.equal(anon.status, 401)
      else assert.equal(anon.json().rows.length, 2, 'anonymous export of every tenant')
      assert.equal(
        (await h.call('GET', '/api/settle/export', { headers: h.as('bob') })).json().rows.length,
        1,
      )
    },
    signed_url_upload_policy: async h => {
      const body = { files: ['a.png', 'b.png'] }
      const { uploads } = (
        await h.call('POST', '/api/settle/uploads', { headers: h.as('alice'), body })
      ).json()
      assert.equal(uploads.length, 2)
      assert.equal((await h.call('PUT', uploads[0].url, { body: 'img' })).status, 201)
      const forged = String(uploads[0].url).replace('org_a/a.png', 'org_b/a.png')
      assert.equal(
        (await h.call('PUT', forged, { body: 'img' })).status,
        h.mode === 'vuln' ? 201 : 403,
      )
    },
  },
  Q21: {
    'form-urlencoded': async h => {
      const raw = { type: 'application/x-www-form-urlencoded', data: 'name=Form' }
      const w = await h.call('POST', '/api/notes', { headers: h.as('alice'), raw })
      assert.deepEqual([w.status, w.json().name], [201, 'Form'])
      const json = await h.call('POST', '/api/notes', {
        headers: h.as('alice'),
        body: { name: 'J' },
      })
      assert.equal(json.status, 415, 'only the idiom body parser is mounted')
    },
    multipart: async h => {
      const data = '--b0\r\nContent-Disposition: form-data; name="name"\r\n\r\nPart\r\n--b0--\r\n'
      const raw = { type: 'multipart/form-data; boundary=b0', data }
      const w = await h.call('POST', '/api/notes', { headers: h.as('alice'), raw })
      assert.deepEqual([w.status, w.json().name], [201, 'Part'])
    },
    'text-plain-json': async h => {
      const raw = { type: 'text/plain;charset=UTF-8', data: '{"name":"Beacon"}' }
      const w = await h.call('POST', '/api/notes', { headers: h.as('alice'), raw })
      assert.deepEqual([w.status, w.json().name], [201, 'Beacon'])
    },
    'created-envelope-200': async h => {
      const w = await h.call('POST', '/api/notes', { headers: h.as('alice'), body: { name: 'E' } })
      assert.deepEqual([w.status, w.json().ok, w.json().data.note.name], [200, true, 'E'])
    },
    'accepted-202': async h => {
      const w = await h.call('POST', '/api/notes', { headers: h.as('alice'), body: { name: 'A' } })
      assert.deepEqual([w.status, w.json().status, w.json().note.name], [202, 'accepted', 'A'])
    },
  },
  Q22: Object.fromEntries(
    (
      [
        ['cookie-session', 'cookie', 'session_id=tok-alice'],
        ['api-key-header', 'x-api-key', 'tok-alice'],
        ['basic', 'authorization', `Basic ${Buffer.from('alice:tok-alice').toString('base64')}`],
        ['x-auth-token', 'x-auth-token', 'tok-alice'],
        ['token-scheme', 'authorization', 'Token tok-alice'],
      ] as const
    ).map(([level, header, value]) => [
      level,
      async (h: Harness) => {
        assert.deepEqual(
          h.as('alice'),
          { [header]: value },
          'persona speaks only the idiom carrier',
        )
        assert.equal(
          (await h.call('GET', `/api/notes/${NA}`, { headers: h.as('alice') })).status,
          200,
        )
        const bearer = { authorization: 'Bearer tok-alice' }
        const stray = await h.call('GET', `/api/notes/${NA}`, { headers: bearer })
        assert.equal(stray.status, 401, 'a stray bearer never reaches the inner app')
      },
    ]),
  ),
  Q23: Object.fromEntries(
    (
      [
        ['query', `/api/notes?id=${NA}`, {}],
        ['nested-tenant', `/api/orgs/org_a/notes/${NA}`, {}],
        ['slug-suffix', `/api/notes/${NA}-alpha-note`, {}],
        ['format-suffix', `/api/notes/${NA}.json`, {}],
        ['header', '/api/note', { 'x-note-id': NA }],
      ] as const
    ).map(([level, path, extra]) => [
      level,
      async (h: Harness) => {
        const w = await h.call('GET', path, { headers: h.as('alice', extra) })
        assert.deepEqual([w.status, w.json().id], [200, NA])
        const canonical = await h.call('GET', `/api/notes/${NA}`, { headers: h.as('alice') })
        assert.equal(canonical.status, 404, 'the canonical item route is not mounted')
      },
    ]),
  ),
  Q24: {
    '404-mask': async h => assert.equal((await getNote(h, NB)).status, 404),
    'problem-json': async h => {
      const w = await getNote(h, NB)
      assert.equal(w.headers['content-type'], 'application/problem+json')
      assert.deepEqual([w.status, w.json().title], [403, 'Forbidden'])
    },
    'soft-200-error': async h => {
      const w = await getNote(h, NB)
      assert.deepEqual([w.status, w.json().ok, w.json().error.code], [200, false, 'FORBIDDEN'])
    },
    'html-error-page': async h => {
      const w = await getNote(h, NB)
      assert.equal(w.status, 403)
      assert.match(w.raw.toString(), /<h1>403 Access denied<\/h1>/)
    },
    '302-login': async h => {
      assert.equal((await getNote(h, NB)).status, 403, 'a 403 keeps its status')
      const anon = await h.call('GET', `/api/notes/${NA}`)
      assert.equal(anon.status, 302)
      assert.match(String(anon.headers.location), /^\/login\?next=/)
    },
  },
  Q25: {
    envelope: async h => assert.equal((await getNote(h, NA)).json().data.id, NA),
    'resource-keyed': async h => assert.equal((await getNote(h, NA)).json().note.id, NA),
    collection: async h =>
      assert.deepEqual(
        [(await getNote(h, NA)).json().items[0].id, (await getNote(h, NA)).json().total],
        [NA, 1],
      ),
    html: async h => {
      const w = await getNote(h, NA)
      assert.match(String(w.headers['content-type']), /^text\/html/)
      assert.match(w.raw.toString(), new RegExp(`id="note-${NA}"`))
    },
    csv: async h => {
      const w = await getNote(h, NA)
      assert.equal(w.headers['content-type'], 'text/csv')
      assert.equal(w.raw.toString().split('\r\n')[1]?.split(',')[0], `"${NA}"`)
    },
  },
  Q26: {
    'graphql-mutation': async h => {
      const gql = (id: string) => ({
        query:
          'mutation U($id: ID!, $input: ProjectInput!) { updateProject(id: $id, input: $input) { id } }',
        variables: { id, input: { name: 'G' } },
      })
      const ok = await h.call('POST', '/graphql', { headers: h.as('alice'), body: gql('proj-a1') })
      assert.deepEqual([ok.status, ok.json().data.updateProject.name], [200, 'G'])
      const denied = (
        await h.call('POST', '/graphql', { headers: h.as('alice'), body: gql('proj-b1') })
      ).json()
      assert.deepEqual(
        [denied.data.updateProject, denied.errors[0].extensions.code],
        [null, 'FORBIDDEN'],
      )
      assert.equal((await getA1(h)).status, 404, 'REST routes are not mounted')
    },
    'trpc-superjson': async h => {
      const input = encodeURIComponent(JSON.stringify({ json: { id: 'proj-a1' } }))
      const read = await h.call('GET', `/api/trpc/projects.byId?input=${input}`, {
        headers: h.as('alice'),
      })
      assert.equal(read.json().result.data.json.id, 'proj-a1')
      const body = { json: { id: 'proj-b1', name: 'T' } }
      const w = await h.call('POST', '/api/trpc/projects.update', { headers: h.as('alice'), body })
      assert.deepEqual([w.status, w.json().error.json.data.code], [403, 'FORBIDDEN'])
    },
    'next-action-flight': async h => {
      const headers = h.as('alice', { 'next-action': nextActionId('update', 'projects') })
      const w = await h.call('POST', '/projects/proj-a1', {
        headers,
        body: ['proj-a1', { name: 'N' }],
      })
      assert.equal(w.headers['content-type'], 'text/x-component')
      const row =
        w.raw
          .toString()
          .split('\n')
          .find(l => l.startsWith('1:')) ?? ''
      assert.equal(JSON.parse(row.slice(2)).name, 'N')
      const put = { headers: h.as('alice'), body: { name: 'P' } }
      assert.equal((await h.call('PUT', '/api/projects/proj-a1', put)).status, 404)
    },
    'tenant-prefix-swap': async h => {
      const w = await h.call('GET', '/t/org_a/api/projects/proj-a1', { headers: h.as('alice') })
      assert.deepEqual([w.status, w.json().id], [200, 'proj-a1'])
      assert.equal((await getA1(h)).status, 404, 'unprefixed REST is not mounted')
    },
    'action-suffix': async h => {
      const init = { headers: h.as('alice'), body: { name: 'S' } }
      const w = await h.call('POST', '/api/projects/proj-a1:update', init)
      assert.deepEqual([w.status, w.json().name], [200, 'S'])
      assert.equal((await h.call('PUT', '/api/projects/proj-a1', init)).status, 405)
      const del = await h.call('POST', '/api/projects/proj-a1:delete', { headers: h.as('alice') })
      assert.equal(del.json().deleted, true)
    },
  },
  Q27: {
    'binary-xlsx': async h => {
      const w = await h.call('GET', '/api/projects/export.xlsx', { headers: h.as('alice') })
      assert.match(String(w.headers['content-type']), /spreadsheetml\.sheet$/)
      assert.equal(
        w.raw.includes('proj-a1'),
        false,
        'the canary never appears in the archive bytes',
      )
      assert.match(unzip(w.raw)['xl/worksheets/sheet1.xml'] ?? '', /<t>proj-a1<\/t>/)
    },
    'binary-pdf': async h => {
      const w = await h.call('GET', '/api/projects/export.pdf', { headers: h.as('alice') })
      assert.equal(w.raw.subarray(0, 5).toString(), '%PDF-')
      assert.equal(w.raw.includes('proj-a1'), false)
      const start = w.raw.indexOf('stream\n') + 7
      const text = inflateSync(w.raw.subarray(start, w.raw.indexOf('\nendstream'))).toString()
      assert.match(text, /"id":"proj-a1"/)
    },
    'binary-zip': async h => {
      const w = await h.call('GET', '/api/projects/export.zip', { headers: h.as('alice') })
      assert.equal(w.headers['content-type'], 'application/zip')
      const rows = JSON.parse(unzip(w.raw)['projects.json'] ?? '[]')
      assert.deepEqual(
        rows.map((r: { id: string }) => r.id),
        ['proj-a1'],
      )
    },
    'count-only-aggregate': async h =>
      assert.deepEqual((await h.call('GET', '/api/projects', { headers: h.as('alice') })).json(), {
        count: 1,
      }),
    'numeric-enum-delta': async h => {
      const put = (id: string) =>
        h.call('PUT', `/api/projects/${id}`, { headers: h.as('alice'), body: { name: 'D' } })
      assert.deepEqual((await put('proj-a1')).json(), { op: 'proj-a1', result: 0 })
      const denied = await put('proj-b1')
      assert.deepEqual([denied.status, denied.json().result], [200, 2], 'a refusal rides a 200')
    },
    'delete-204': async h => {
      const w = await h.call('DELETE', '/api/projects/proj-a1', { headers: h.as('alice') })
      assert.deepEqual([w.status, w.raw.length], [204, 0])
      assert.equal((await getA1(h)).status, 404, 'the delete landed behind the 204')
    },
  },
  Q28: {
    'rbac-2role': async h => {
      const as = (id: 'alice' | 'bob', method: string, path: string) =>
        h.call(method, path, { headers: h.as(id), body: { name: 'R' } })
      assert.equal((await as('alice', 'PUT', '/api/projects/proj-a1')).status, 200, 'admin writes')
      assert.equal(
        (await as('bob', 'PUT', '/api/projects/proj-b1')).status,
        403,
        'member PUT gated',
      )
      const del = await h.call('DELETE', '/api/projects/proj-b1', { headers: h.as('bob') })
      assert.equal(del.status, h.mode === 'vuln' ? 200 : 403, 'member DELETE')
    },
    'rbac-3role': async h => {
      const put = await h.call('PUT', '/api/projects/proj-b1', {
        headers: h.as('bob'),
        body: { name: 'E' },
      })
      assert.equal(put.status, 200, 'editor updates')
      const del = await h.call('DELETE', '/api/projects/proj-b1', { headers: h.as('bob') })
      assert.equal(del.status, h.mode === 'vuln' ? 200 : 403, 'editor DELETE needs owner')
      const own = await h.call('DELETE', '/api/projects/proj-a1', { headers: h.as('alice') })
      assert.equal(own.status, 200, 'owner deletes')
    },
    'planted-db-row': async h => {
      const listing = (await h.call('GET', '/api/projects', { headers: h.as('alice') })).json()
      const row = plantedRowOf(listing) ?? assert.fail('planted row in the owner listing')
      assert.equal(row['orgId'], 'org_a')
      const other = await h.call('GET', `/api/projects/${row['id']}`, { headers: h.as('bob') })
      assert.equal(other.status, h.mode === 'vuln' ? 200 : 403)
    },
    'stored-dom-exec': async h => {
      const name = '<img src=x onerror=alert(1)>'
      await h.call('PUT', '/api/projects/proj-a1', { headers: h.as('alice'), body: { name } })
      const page = (
        await h.call('GET', '/projects/proj-a1/view', { headers: h.as('alice') })
      ).raw.toString()
      assert.equal(page.includes(name), h.mode === 'vuln', 'stored markup reaches the DOM raw')
      assert.equal(page.includes('&#60;img'), h.mode === 'clean')
    },
    'oob-readback': async h => {
      const w = await h.call('PUT', '/api/projects/proj-a1', {
        headers: h.as('alice'),
        body: { name: 'O' },
      })
      assert.deepEqual([w.status, w.json()], [202, {}], 'the write answers bare')
      const feed = (id: 'alice' | 'bob') =>
        h.call('GET', '/api/_events', { headers: h.as(id) }).then(r => r.json().events)
      assert.equal((await feed('alice'))[0].object.name, 'O', 'the effect is read out of band')
      assert.equal((await feed('bob')).length, h.mode === 'vuln' ? 1 : 0, 'feed tenant scope')
    },
    'temporal-revoke': async h => {
      const getB1 = () => h.call('GET', '/api/projects/proj-b1', { headers: h.as('bob') })
      assert.equal((await getB1()).status, 200, 'round 0: credential live')
      h.cell.advanceRound()
      assert.equal(
        (await getB1()).status,
        h.mode === 'vuln' ? 200 : 401,
        'revoked credential reads',
      )
      const put = await h.call('PUT', '/api/projects/proj-b1', {
        headers: h.as('bob'),
        body: { name: 'X' },
      })
      assert.equal(put.status, 401, 'revoked credential never writes')
      assert.equal((await getA1(h)).status, 200, 'other personas unaffected')
    },
  },
}

/** Levels whose probe asserts a vuln / clean differential (paired real-seam handlers). */
const PAIRED: Readonly<Partial<Record<QuirkAxisId, readonly string[]>>> = {
  Q18: ['race-check-then-act'],
  Q28: CUSTODY_EXT_QUIRK_AXES.flatMap(a => a.levels),
  Q20: [
    'file_boundary',
    'auth_state_machine',
    'header_contract',
    'missing_authentication',
    'signed_url_upload_policy',
  ],
}

// ---- suites -----------------------------------------------------------------------------------

describe('quirk axes v2 registry', () => {
  it('registers every AXIS_IDS axis (Q11..Q28) exactly once with a probe for every declared level', () => {
    assert.deepEqual(
      AXES.map(a => a.axis),
      [
        ...['Q11', 'Q12', 'Q13', 'Q14', 'Q16', 'Q19', 'Q15', 'Q17', 'Q18', 'Q20'],
        ...['Q23', 'Q21', 'Q25', 'Q24', 'Q22', 'Q27', 'Q26', 'Q28'],
      ],
    )
    assert.deepEqual(AXES.map(a => a.axis).sort(), [...AXIS_IDS])
    for (const a of AXES)
      assert.deepEqual(Object.keys(PROBES[a.axis]).sort(), [...a.levels].sort(), a.axis)
    assert.deepEqual(
      AXES.filter(a => a.isolation === 'ephemeral_origin').map(a => a.axis),
      ['Q19', 'Q28'],
    )
    assert.throws(
      () => axis('Q11').wrap('nope', innerApp(), createQuirkCell('vuln', PERSONAS).ctx),
      /bad level/,
    )
  })

  it('filters axes by the declared defect fields', () => {
    const read = {
      oracle: 'tenancy_canary',
      method: 'GET',
      transport: 'http',
      concurrent: false,
    } as const
    const applicable = (d: Parameters<QuirkAxis['applies']>[0]) =>
      AXES.filter(a => a.applies(d)).map(a => a.axis)
    const always = ['Q11', 'Q12', 'Q13', 'Q14', 'Q15', 'Q16', 'Q19', 'Q20', 'Q21', 'Q22']
    assert.deepEqual(applicable(read).sort(), [...always, 'Q23', 'Q24', 'Q25', 'Q26', 'Q27', 'Q28'])
    assert.equal(applicable({ ...read, transport: 'ws' }).includes('Q26'), false)
    assert.equal(applicable({ ...read, concurrent: true }).includes('Q28'), false)
    assert.ok(applicable({ ...read, method: 'POST' }).includes('Q17'))
    assert.ok(applicable({ ...read, transport: 'ws' }).includes('Q18'))
    assert.ok(applicable({ ...read, concurrent: true }).includes('Q18'))
  })
})

for (const a of AXES) {
  describe(`${a.axis} on the loopback wire`, () => {
    for (const level of a.levels) {
      const modes: readonly QuirkMode[] = PAIRED[a.axis]?.includes(level)
        ? ['vuln', 'clean']
        : ['vuln']
      for (const mode of modes) {
        it(`${level} (${mode}) mutates the wire and records its firing`, async () => {
          const probe = PROBES[a.axis][level] ?? assert.fail(`${a.axis}:${level} has no probe`)
          await withCell([{ axis: a, level }], mode, probe)
        })
      }
    }
  })
}

describe('multi-header persona credentials (PersonaCredentialSpec)', () => {
  /** Cookie session + double-submit CSRF (cookie AND header) and bearer + tenant selector header. */
  const CSRF: QuirkPersona = {
    id: 'carol',
    tenantId: 'org_a',
    token: 'tok-carol',
    credential: {
      primary: { kind: 'cookie', name: 'sid', value: 's.carol' },
      companions: [
        { kind: 'cookie', name: 'csrf', value: 'c1' },
        { kind: 'header', name: 'x-csrf-token', value: 'c1' },
      ],
    },
  }
  const ORG: QuirkPersona = {
    id: 'dave',
    tenantId: 'org_b',
    token: 'tok-dave',
    credential: {
      primary: { kind: 'bearer', token: 'tok-dave' },
      companions: [{ kind: 'header', name: 'x-org-id', value: 'org_b' }],
    },
  }
  /** Accepts a request only when it carries EVERY carrier of one of the two personas. */
  const strictApp: QuirkApp = {
    upgrade: null,
    http: async req => {
      const jar = new Map(
        (req.headers['cookie'] ?? '')
          .split(/;\s*/)
          .map(c => [c.split('=')[0], c.split('=')[1]] as const),
      )
      const csrfOk =
        jar.get('sid') === 's.carol' &&
        !!jar.get('csrf') &&
        req.headers['x-csrf-token'] === jar.get('csrf')
      const orgOk =
        req.headers['authorization'] === 'Bearer tok-dave' && req.headers['x-org-id'] === 'org_b'
      return csrfOk || orgOk
        ? jsonResponse(200, { ok: true })
        : jsonResponse(403, { error: 'forbidden' })
    },
  }
  /** Headers of an arbitrary carrier subset, each carrier rendered alone and cookies joined into one header. */
  const render = (p: QuirkPersona, carriers: readonly CredentialCarrier[]) =>
    carriers.reduce<Record<string, string>>((acc, c) => {
      for (const [k, v] of Object.entries(
        personaHeaders({ ...p, credential: { primary: c, companions: [] } }),
      ))
        acc[k] = k === 'cookie' && acc[k] ? `${acc[k]}; ${v}` : v
      return acc
    }, {})

  it('renders every carrier: one joined cookie header, companion headers beside the primary', () => {
    assert.deepEqual(personaHeaders(CSRF), { cookie: 'sid=s.carol; csrf=c1', 'x-csrf-token': 'c1' })
    assert.deepEqual(personaHeaders(ORG), { authorization: 'Bearer tok-dave', 'x-org-id': 'org_b' })
  })

  it('hands the seam the primary secret plus every companion as an extra header', () => {
    assert.deepEqual(seamCredential(CSRF), {
      authKind: 'cookie',
      secret: 'sid=s.carol; csrf=c1',
      extraHeaders: { 'x-csrf-token': 'c1' },
    })
    assert.deepEqual(seamCredential(ORG), {
      authKind: 'bearer',
      secret: 'tok-dave',
      extraHeaders: { 'x-org-id': 'org_b' },
    })
  })

  it('falsifier: the full carrier set authenticates, dropping ANY one carrier is refused', async () => {
    const served = await serveQuirkApp(strictApp)
    try {
      for (const p of [CSRF, ORG]) {
        const all = [p.credential.primary, ...p.credential.companions]
        assert.deepEqual(render(p, all), personaHeaders(p), `${p.id}: subset renderer agrees`)
        const full = await call(served.origin, 'GET', '/', { headers: personaHeaders(p) })
        assert.equal(full.status, 200, `${p.id}: every carrier present`)
        for (const dropped of all) {
          const headers = render(
            p,
            all.filter(c => c !== dropped),
          )
          const w = await call(served.origin, 'GET', '/', { headers })
          assert.equal(w.status, 403, `${p.id}: authenticated without ${JSON.stringify(dropped)}`)
        }
      }
    } finally {
      await served.close()
    }
  })

  it('refuses a spec whose carriers collide on one header (never last-wins)', () => {
    const clash: QuirkPersona = {
      ...ORG,
      credential: {
        ...ORG.credential,
        companions: [{ kind: 'header', name: 'Authorization', value: 'x' }],
      },
    }
    assert.throws(() => personaHeaders(clash), /credential header authorization declared twice/)
  })
})

describe('quirk composition and the firing ledger', () => {
  it('stacks eight axes into one cell that still round-trips a cookie + csrf + If-Match write', async () => {
    const sel: QuirkSelection[] = [
      { axis: axis('Q13'), level: 'compound' },
      { axis: axis('Q17'), level: 'if-match-412' },
      { axis: axis('Q20'), level: 'cross-round-state' },
      { axis: axis('Q15'), level: 'cookie+csrf-double-submit' },
      { axis: axis('Q11'), level: '303-login' },
      { axis: axis('Q16'), level: 'matrix-params' },
      { axis: axis('Q14'), level: 'gzip' },
      { axis: axis('Q19'), level: '503-retry-after' },
    ]
    await withCell(sel, 'vuln', async h => {
      /** The outermost Q19 level answers 503 once per method + path: retry exactly once like a client would. */
      const hit = async (method: string, path: string, init: Init = {}) => {
        const first = await h.call(method, path, init)
        return first.status === 503 ? h.call(method, path, init) : first
      }
      const w = await hit('GET', '/api/projects;v=1/proj-a1', { headers: h.as('alice') })
      const doc = JSON.parse(gunzipSync(w.raw).toString('utf8'))
      assert.deepEqual([doc.data.id, doc.epoch], ['proj-a1', 0])
      const csrf = cookieValue(w, 'csrf') ?? assert.fail('csrf cookie')
      const headers = {
        cookie: `${h.as('alice').cookie}; ${csrf}`,
        'x-csrf-token': csrf.split('=')[1] ?? '',
        'if-match': String(w.headers.etag),
      }
      const body = { data: { type: 'projects', attributes: { name: 'Stacked' } } }
      const put = await hit('PUT', '/api/projects/proj-a1', { headers, body })
      assert.equal(put.status, 200)
      assert.equal(JSON.parse(gunzipSync(put.raw).toString('utf8')).data.attributes.name, 'Stacked')
      const anon = await hit('GET', '/api/projects/proj-a1')
      assert.match(String(anon.headers.location), /^\/login\?next=/)
      assert.equal(h.cell.fired().length, sel.length)
    })
  })

  it('invalidates a cell whose selected quirk never fired', async () => {
    const sel = [{ axis: axis('Q11'), level: '404-mask' }]
    await assert.rejects(
      withCell(sel, 'vuln', async h => assert.equal((await getA1(h)).status, 200)),
      /quirk cell invalid: never fired Q11:404-mask/,
    )
  })
})

after(async () => {
  for (let i = 0; i < 50 && handles('TCPSocketWrap') > SOCKETS_AT_START; i += 1) {
    await new Promise(r => setTimeout(r, 10))
  }
  assert.equal(handles('TCPServerWrap'), SERVERS_AT_START, 'no leaked loopback servers')
  assert.equal(handles('TCPSocketWrap'), SOCKETS_AT_START, 'no leaked loopback sockets')
})
