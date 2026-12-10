/**
 * SL2-12 F1..F5 — non-AuthZ `ctx.prove.*` carrier matrix over a real 127.0.0.1 loopback (< 5s, zero LLM):
 *   - every carrier (JSON, form, multipart, tRPC GET on a custom mount, GraphQL GET, URL query) drives the real
 *     `handleProveDifferential` boolean oracle: vulnerable endpoint -> confirmed, clean twin -> rejected (0 FP);
 *   - `ctx.prove` arms and `kovo.http` encode `json` / `form` / `multipart` / `bodyBase64` byte-identically (F1);
 *   - reserved characters (`+ & % # =`) round-trip identically on form bodies and query strings (F4);
 *   - captured-slot param maps read identically across REST, GraphQL GET, tRPC GET and multipart (F3);
 *   - tRPC is recognized by wire shape on custom mounts while clean REST twins stay REST (F5).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'
import { normalizeProveHttpCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { liftTemplateCarriers } from '../src/server/verify/inline/arm-request-document.ts'
import { replaceParam } from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import { wrapGraphqlDocumentArm } from '../src/server/verify/inline/request-document-shaping.ts'
import {
  normalizeArmTarget,
  paramMapFromArmArgs,
  renderTemplateStrings,
  type ProveHandlerHost,
} from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import { handleProveDifferential } from '../src/server/verify-prove-handlers.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

let server: Server
let origin = ''
const echoes: Array<{ path: string; contentType: string; body: string }> = []

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  return Buffer.concat(chunks).toString('utf8')
}

/** The `id` field each carrier transports (decoded the way a real framework would). */
function carriedId(url: URL, contentType: string, raw: string): string | null {
  const kind = url.pathname.split('/')[2]
  if (kind === 'json') return String((JSON.parse(raw) as { id: unknown }).id)
  if (kind === 'form') return new URLSearchParams(raw).get('id')
  if (kind === 'multipart') {
    const boundary = /boundary=([^;]+)/.exec(contentType)?.[1] ?? ''
    for (const part of raw.split(`--${boundary}`)) {
      const m = /name="id"\r\n\r\n([\s\S]*)\r\n$/.exec(part)
      if (m) return m[1]!
    }
    return null
  }
  if (kind === 'rpc')
    return String(
      (JSON.parse(url.searchParams.get('input') ?? '{}') as { json: { id: unknown } }).json.id,
    )
  if (kind === 'graphql')
    return String((JSON.parse(url.searchParams.get('variables') ?? '{}') as { id: unknown }).id)
  return url.searchParams.get('id')
}

/** Vulnerable: evaluates the appended predicate; clean twin: exact literal lookup (never evaluates). */
function matches(vulnerable: boolean, id: string | null): boolean {
  if (id === null) return false
  if (!vulnerable) return id === '7'
  const m = /AND (\d+)=(\d+)/.exec(id)
  return id.startsWith('7') && !(m && m[1] !== m[2])
}

before(async () => {
  server = createServer((req, res) => {
    void readBody(req).then(raw => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const contentType = String(req.headers['content-type'] ?? '')
      if (url.pathname.startsWith('/echo')) {
        echoes.push({ path: req.url ?? '', contentType, body: raw })
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
        return
      }
      const hit = matches(url.pathname.startsWith('/v/'), carriedId(url, contentType, raw))
      const data = hit
        ? { id: 7, rows: 1, status: 'active' }
        : { id: null, rows: 0, status: 'empty' }
      const payload = url.pathname.includes('/rpc/')
        ? { result: { data } }
        : url.pathname.endsWith('/graphql')
          ? { data: { item: data } }
          : data
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(payload))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(() => new Promise<void>(resolve => server.close(() => resolve())))

function loopbackHost(runId: string): ProveHandlerHost {
  const transcript = new TranscriptStore()
  let seq = 0
  return {
    runId,
    transcript,
    defaultOrigin: origin,
    canaryBroker: undefined,
    scrubRecord: v => v,
    async runOob() {
      return {}
    },
    async runRace() {
      return {}
    },
    async runHttpExchange(args, nonce, stamps) {
      seq += 1
      const method = String(args.method ?? 'GET').toUpperCase()
      const pathAndQuery = String(args.path ?? '/')
      const headers = (args.headers ?? {}) as Record<string, string>
      const started = Date.now()
      const res = await fetch(`${origin}${pathAndQuery}`, {
        method,
        headers,
        ...(typeof args.body === 'string' ? { body: args.body } : {}),
      })
      const body = await res.text()
      const durationMs = Date.now() - started
      const reqBody = typeof args.body === 'string' ? args.body : ''
      const rec = transcript.record({
        op: 'http',
        startedAt: 1_000 + seq * 50,
        durationMs,
        request: {
          origin,
          method,
          pathAndQuery,
          headers,
          bodyBytes: Buffer.byteLength(reqBody),
          bodySha256: createHash('sha256').update(reqBody).digest('hex'),
          nonce,
          sessionRole: String(args.sessionGroupRole ?? 'probe'),
        },
        body,
        ...(reqBody ? { rawRequestBody: reqBody } : {}),
        response: {
          status: res.status,
          headers: { 'content-type': 'application/json' },
          bodyBytes: Buffer.byteLength(body),
          bodySha256: '1'.repeat(64),
          mediaType: 'application/json',
          redirectOrigins: [],
        },
        ...(stamps?.hostBooleanPair ? { hostBooleanPair: stamps.hostBooleanPair } : {}),
      })
      return {
        exchangeId: rec.exchangeId,
        status: res.status,
        method,
        pathAndQuery,
        headers: { 'content-type': 'application/json' },
        body,
        bodyPreview: body.slice(0, 120),
        bodyBytes: Buffer.byteLength(body),
        bodySha256: '1'.repeat(64),
        durationMs,
        personaHandle: null,
      }
    },
  }
}

/** One canonical request-object arm per placeholder, shaped by carrier (form/multipart = raw `body` + content-type). */
const FORM_CT = { 'content-type': 'application/x-www-form-urlencoded' }
const MULTIPART_CT = { 'content-type': 'multipart/form-data; boundary=kovoCarrier' }
const CARRIERS: Record<string, (prefix: string, ph: string) => Record<string, unknown>> = {
  query: (p, ph) => ({ path: `/${p}/query?id=${ph}` }),
  json: (p, ph) => ({ method: 'POST', path: `/${p}/json`, json: { id: ph } }),
  form: (p, ph) => ({ method: 'POST', path: `/${p}/form`, headers: FORM_CT, body: `id=${ph}` }),
  multipart: (p, ph) => ({
    method: 'POST',
    path: `/${p}/multipart`,
    headers: MULTIPART_CT,
    body: `--kovoCarrier\r\nContent-Disposition: form-data; name="id"\r\n\r\n${ph}\r\n--kovoCarrier--\r\n`,
  }),
  trpc_get: (p, ph) => ({
    path: `/${p}/rpc/items.byId`,
    query: { input: JSON.stringify({ json: { id: ph } }) },
  }),
  graphql_get: (p, ph) => ({
    path: `/${p}/graphql`,
    query: {
      query: 'query Q($id: String!) { item(id: $id) { id } }',
      variables: JSON.stringify({ id: ph }),
    },
  }),
}

async function differential(carrier: string, prefix: 'v' | 't'): Promise<Record<string, unknown>> {
  const shape = CARRIERS[carrier]!
  return (await handleProveDifferential(
    loopbackHost(`run-carrier-${carrier}-${prefix}`),
    {
      mode: 'boolean',
      booleanBase: '7',
      booleanStyle: 'numeric',
      rounds: 2,
      baseline: shape(prefix, '{{boolBase}}'),
      control: shape(prefix, '{{boolTrue}}'),
      variant: shape(prefix, '{{boolFalse}}'),
    },
    `n-carrier-${carrier}-${prefix}`,
  )) as Record<string, unknown>
}

describe('SL2-12 non-AuthZ ctx.prove carrier matrix (loopback, vulnerable vs clean twin)', () => {
  for (const carrier of Object.keys(CARRIERS)) {
    test(`${carrier}: vulnerable confirms, clean twin rejects (0 FP)`, async () => {
      const vuln = await differential(carrier, 'v')
      assert.equal(
        vuln.ok,
        true,
        `${carrier} vulnerable: ${String(vuln.reason ?? vuln.rejectedBy ?? '')}`,
      )
      const twin = await differential(carrier, 't')
      assert.equal(twin.ok, false, `${carrier} clean twin must not confirm`)
    })
  }
})

describe('SL2-12-F1 ctx.prove arms share the kovo.http body encoder', () => {
  const BYTES = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x0a, 0x41]).toString('base64')
  const CASES: Record<string, Record<string, unknown>> = {
    json: { json: { id: 7, tags: ['a', 'b'] } },
    form: { form: { id: 7, tag: ['a', 'b'] } },
    body_object: { body: { id: 7 } },
    body_params: { body: new URLSearchParams({ id: '7' }) },
    multipart: { multipart: [{ name: 'id', value: '7' }] },
    bodyBase64: { bodyBase64: BYTES },
  }
  for (const [name, carrier] of Object.entries(CASES)) {
    test(`${name}: same wire body and content type as kovo.http`, () => {
      const arm = normalizeArmTarget(origin, { method: 'POST', path: '/echo', ...carrier })
      const http = normalizeProveHttpCall('alice', '/echo', { method: 'POST', ...carrier }).req
      const ct = (h: unknown) => (h as Record<string, string>)['content-type']?.split(';')[0]
      if (http.json === undefined) assert.equal(ct(arm.headers), ct(http.headers))
      if (name === 'multipart') {
        const boundary = /boundary=(\S+)/.exec(
          (arm.headers as Record<string, string>)['content-type']!,
        )![1]!
        assert.match(
          String(arm.body),
          new RegExp(`^--${boundary}\\r\\nContent-Disposition: form-data; name="id"`),
        )
        return
      }
      if (http.json !== undefined) {
        // kovo.http keeps `json` structured; its host serializes it as application/json.
        assert.equal(arm.body, JSON.stringify(http.json))
        assert.equal((arm.headers as Record<string, string>)['content-type'], 'application/json')
        return
      }
      assert.equal(arm.body, http.body)
    })
  }
  test('two carriers, a nested form value, or a non-JSON value fail closed with an explicit error', () => {
    assert.throws(
      () => normalizeArmTarget(origin, { path: '/x', json: { a: 1 }, form: { a: 1 } }),
      /only one body carrier/,
    )
    assert.throws(
      () => normalizeArmTarget(origin, { path: '/x', form: { a: { b: 1 } } }),
      /form\.a/,
    )
    assert.throws(
      () => normalizeArmTarget(origin, { path: '/x', json: { a: () => 1 } }),
      /non-JSON function/,
    )
    // A host override carrier replaces the arm's carrier (never a conflict).
    const overridden = normalizeArmTarget(origin, { path: '/x', json: { a: 1 } }, { body: 'b=2' })
    assert.equal(overridden.body, 'b=2')
  })
})

describe('SL2-12-F2/F4 reserved characters and GET documents reach the wire exactly once', () => {
  const RESERVED = 'a+b&c=d%e#f g'
  test('form body and query string round-trip `+ & % # =` identically after template render', async () => {
    const lifted = liftTemplateCarriers({
      control: { method: 'POST', path: '/echo/form?q={{v}}', body: 'k=1&f={{v}}' },
    })
    const rendered = renderTemplateStrings(lifted.control, { '{{v}}': RESERVED })
    const arm = normalizeArmTarget(origin, rendered)
    await fetch(`${origin}${String(arm.path)}`, {
      method: 'POST',
      headers: arm.headers as Record<string, string>,
      body: String(arm.body),
    })
    const seen = echoes.at(-1)!
    assert.equal(new URLSearchParams(seen.path.split('?')[1]).get('q'), RESERVED)
    assert.equal(new URLSearchParams(seen.body).get('f'), RESERVED)
    assert.equal(new URLSearchParams(seen.body).get('k'), '1')
    assert.equal(seen.contentType, 'application/x-www-form-urlencoded')
  })
  test('replaceParam rewrites form / query leaves structurally (no raw splice)', () => {
    const base = normalizeArmTarget(origin, {
      method: 'POST',
      path: '/x?q=1',
      form: { f: '1', g: '2' },
    })
    const formArm = normalizeArmTarget(
      origin,
      renderTemplateStrings(replaceParam(base, 'body:f', '{{v}}'), { '{{v}}': RESERVED }),
    )
    assert.equal(new URLSearchParams(String(formArm.body)).get('f'), RESERVED)
    assert.equal(new URLSearchParams(String(formArm.body)).get('g'), '2')
    const queryArm = normalizeArmTarget(
      origin,
      renderTemplateStrings(replaceParam(base, 'q', '{{v}}'), { '{{v}}': RESERVED }),
    )
    assert.equal(new URLSearchParams(String(queryArm.path).split('?')[1]).get('q'), RESERVED)
  })
  test('a placeholder in a query key is never lifted (rendering only rewrites values)', () => {
    const args = { control: '/x?{{delayToken}}' }
    assert.equal(liftTemplateCarriers(args), args)
  })
  test('explicit GET GraphQL document arms carry query / variables / operationName in the URL', () => {
    const arm = normalizeArmTarget(
      origin,
      wrapGraphqlDocumentArm({
        method: 'GET',
        path: '/graphql',
        query: '{ me { id } }',
        variables: { id: 7 },
        operationName: 'Me',
      }),
    )
    const q = new URLSearchParams(String(arm.path).split('?')[1])
    assert.equal(q.get('query'), '{ me { id } }')
    assert.deepEqual(JSON.parse(q.get('variables')!), { id: 7 })
    assert.equal(q.get('operationName'), 'Me')
    assert.equal(arm.body, undefined)
  })
  test('tRPC GET input objects JSON-encode; unsupported query values fail closed', () => {
    const arm = normalizeArmTarget(origin, {
      path: '/rpc/items.byId',
      query: { input: { json: { id: 7 } } },
    })
    assert.deepEqual(
      JSON.parse(new URLSearchParams(String(arm.path).split('?')[1]).get('input')!),
      { json: { id: 7 } },
    )
    assert.throws(
      () => normalizeArmTarget(origin, { path: '/x', query: { s: Symbol('x') } }),
      /query\.s/,
    )
  })
})

describe('SL2-12-F3 arm param maps decode through the shared protocol codecs', () => {
  test('REST JSON, GraphQL GET, tRPC GET and multipart expose the same captured slot leaf', () => {
    const rest = normalizeArmTarget(origin, {
      method: 'POST',
      path: '/api/items',
      json: { id: '7' },
    })
    const trpcGet = normalizeArmTarget(origin, {
      path: '/rpc/items.byId',
      query: { input: { json: { id: '7' } } },
    })
    const trpcPost = normalizeArmTarget(origin, {
      method: 'POST',
      path: '/rpc/items.byId',
      json: { json: { id: '7' } },
    })
    const gqlGet = normalizeArmTarget(origin, {
      path: '/graphql',
      query: { query: 'query { a }', variables: { id: '7' } },
    })
    const gqlPost = normalizeArmTarget(origin, {
      method: 'POST',
      path: '/graphql',
      json: { query: 'query { a }', variables: { id: '7' } },
    })
    const multipart = normalizeArmTarget(origin, {
      method: 'POST',
      path: '/api/items',
      multipart: [{ name: 'id', value: '7' }],
    })
    assert.equal(paramMapFromArmArgs(rest)['body:id'], '7')
    assert.equal(paramMapFromArmArgs(multipart)['body:id'], '7')
    assert.deepEqual(paramMapFromArmArgs(trpcGet), paramMapFromArmArgs(trpcPost))
    assert.deepEqual(paramMapFromArmArgs(gqlGet), paramMapFromArmArgs(gqlPost))
    assert.equal(paramMapFromArmArgs(gqlGet)['body:variables.id'], '7')
  })
  test('a GET-carried document leaf is rewritten inside its URL document', () => {
    const trpcGet = normalizeArmTarget(origin, {
      path: '/rpc/items.byId',
      query: { input: { json: { id: '7' } } },
    })
    const next = normalizeArmTarget(origin, replaceParam(trpcGet, 'body:json.id', '8'))
    assert.equal(paramMapFromArmArgs(next)['body:json.id'], '8')
  })
})

describe('SL2-12-F5 tRPC by wire shape on custom mounts (clean REST twins stay REST)', () => {
  const sj = encodeURIComponent(JSON.stringify({ json: { id: 7 } }))
  const batch = encodeURIComponent(JSON.stringify({ 0: { id: 7 } }))
  test('request shape: SuperJSON GET input and index-keyed batches decode as tRPC', () => {
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: `/rpc/items.byId?input=${sj}` }).transport,
      'trpc',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: `/x/items.byId?batch=1&input=${batch}` })
        .transport,
      'trpc',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'POST', path: '/x/items.add?batch=1', body: '{"0":{"n":1}}' })
        .transport,
      'trpc',
    )
  })
  test('clean REST twins stay REST', () => {
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: '/api/search?input=hello' }).transport,
      'rest',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: `/api/search?input=${sj}&page=2` }).transport,
      'rest',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: '/api/items?batch=1' }).transport,
      'rest',
    )
    const restRes = decodeProtocolResponse(
      { method: 'GET', path: '/api/items?page=1' },
      { status: 200, body: '{"result":{"data":{"id":1}}}' },
    )
    assert.equal(restRes.transport, 'rest')
  })
  test('response envelope settles an `input` request on a custom mount (200 error envelope is never ok)', () => {
    const req = { method: 'GET', path: `/rpc/items.byId?input=${encodeURIComponent('{"id":7}')}` }
    assert.equal(decodeProtocolRequest(req).transport, 'rest')
    const denied = decodeProtocolResponse(req, {
      status: 200,
      body: '[{"error":{"json":{"data":{"code":"UNAUTHORIZED"}}}}]',
    })
    assert.equal(denied.transport, 'trpc')
    assert.equal(denied.outcome, 'denied')
    const ok = decodeProtocolResponse(req, { status: 200, body: '{"result":{"data":{"id":7}}}' })
    assert.equal(ok.transport, 'trpc')
    assert.equal(ok.outcome, 'ok')
  })
  test('R3-05: a non-2xx answer keeps REST status semantics (auth redirect stays denied)', () => {
    const req = { method: 'GET', path: `/rpc/items.byId?input=${encodeURIComponent('{"id":7}')}` }
    const body = '{"result":{"data":{"id":7}}}'
    const redirect = decodeProtocolResponse(req, {
      status: 302,
      headers: { location: '/login' },
      body,
    })
    assert.equal(redirect.transport, 'rest')
    assert.equal(redirect.outcome, 'denied')
    const forbidden = decodeProtocolResponse(req, { status: 403, body })
    assert.equal(forbidden.transport, 'rest')
    assert.equal(forbidden.hasSubstantiveData, false)
  })
})
