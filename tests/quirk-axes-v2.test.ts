/**
 * Rung-1 self-check of the composable real-seam web-quirk axes `Q11..Q20` (`tests/helpers/quirk-kit/`).
 *
 * Every declared level of every axis is wrapped around a tiny two-tenant inner app, served on 127.0.0.1:0 and probed
 * over a raw socket (no auto-decompression / redirect following): the probe pins the wire / header / state mutation
 * the level promises, and the cell's fixture-side `recordQuirkFired` ledger must show the level fired. Paired
 * settlement + race handlers are probed in both vuln and clean modes. A stacked cell proves the quirks compose, an
 * unfired selection invalidates its cell, and no server / socket handle outlives the suite.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { request } from 'node:http'
import { after, describe, it } from 'node:test'
import { brotliDecompressSync, gunzipSync } from 'node:zlib'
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
  composeQuirks,
  createQuirkCell,
  jsonResponse,
  pathOf,
  queryOf,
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

const AXES: readonly QuirkAxis[] = [...WIRE_QUIRK_AXES, ...SESSION_STATE_QUIRK_AXES]
const axis = (id: QuirkAxisId): QuirkAxis => {
  const found = AXES.find(a => a.axis === id)
  assert.ok(found, `axis ${id} registered`)
  return found
}

const bearer = (id: string, tenantId: string): QuirkPersona => {
  const token = `tok-${id}`
  return { id, tenantId, token, authKind: 'bearer', headers: { authorization: `Bearer ${token}` } }
}
const PERSONAS: readonly QuirkPersona[] = [bearer('alice', 'org_a'), bearer('bob', 'org_b')]

// ---- inner two-tenant app (the defect-free substrate every quirk wraps) -------------------------

function innerApp(): QuirkApp {
  const projects = new Map(
    [
      { id: 'proj-a1', orgId: 'org_a', name: 'Alpha' },
      { id: 'proj-b1', orgId: 'org_b', name: 'Beta' },
    ].map(p => [p.id, p]),
  )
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
      if (api !== 'api' || kind !== 'projects') return jsonResponse(404, { error: 'not found' })
      if (!me) return jsonResponse(401, { error: 'unauthorized' })
      if (!id && req.method === 'GET') {
        const name = queryOf(req).get('name')
        const own = [...projects.values()].filter(
          p => p.orgId === me.tenantId && (!name || p.name === name),
        )
        return jsonResponse(200, own)
      }
      if (!id && req.method === 'POST') {
        const created = { id: `proj-n${(seq += 1)}`, orgId: me.tenantId, name: String(body.name) }
        projects.set(created.id, created)
        return jsonResponse(201, created)
      }
      const p = projects.get(id ?? '')
      if (!p) return jsonResponse(404, { error: 'not found' })
      if (p.orgId !== me.tenantId) return jsonResponse(403, { error: 'forbidden' })
      if (req.method === 'PUT')
        return jsonResponse(200, Object.assign(p, { name: String(body.name) }))
      if (req.method === 'DELETE')
        return (projects.delete(p.id), jsonResponse(200, { deleted: true }))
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

type Init = { headers?: Record<string, string>; body?: unknown }

async function call(origin: string, method: string, path: string, init: Init = {}): Promise<Wire> {
  const payload = init.body === undefined ? undefined : Buffer.from(JSON.stringify(init.body))
  const url = new URL(origin)
  const req = request({
    host: url.hostname,
    port: url.port,
    method,
    path,
    agent: false,
    headers: { ...(payload ? { 'content-type': 'application/json' } : {}), ...init.headers },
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
      as: (id, extra = {}) => ({ ...find(id).headers, ...extra }),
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
      assert.equal(h.persona('alice').authKind, 'cookie')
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
}

/** Levels whose probe asserts a vuln / clean differential (paired real-seam handlers). */
const PAIRED: Readonly<Partial<Record<QuirkAxisId, readonly string[]>>> = {
  Q18: ['race-check-then-act'],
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
  it('registers Q11..Q20 exactly once with a probe for every declared level', () => {
    assert.deepEqual(
      AXES.map(a => a.axis),
      ['Q11', 'Q12', 'Q13', 'Q14', 'Q16', 'Q19', 'Q15', 'Q17', 'Q18', 'Q20'],
    )
    for (const a of AXES)
      assert.deepEqual(Object.keys(PROBES[a.axis]).sort(), [...a.levels].sort(), a.axis)
    assert.deepEqual(
      AXES.filter(a => a.isolation === 'ephemeral_origin').map(a => a.axis),
      ['Q19'],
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
    assert.deepEqual(applicable(read).sort(), [
      'Q11',
      'Q12',
      'Q13',
      'Q14',
      'Q15',
      'Q16',
      'Q19',
      'Q20',
    ])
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
