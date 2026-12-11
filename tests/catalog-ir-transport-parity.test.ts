/**
 * Codec parity contract: the Plane-2 `WireTemplateCatalog` exemplar `transport` is a pure projection of THE Operation
 * IR transport (`decodeProtocolRequest`) for every mapped transport (GraphQL / tRPC / Next-Action / REST / JSON-RPC).
 * Look-alike bodies on non-protocol paths (a SuperJSON-shaped REST body, a `query` search field) must follow the IR,
 * never a private shape heuristic. Request bodies stay in the Plane-1 vault (`hasRequestBody` only).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CapturedWireTransport } from '../src/server/core/ports/run-graph.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import {
  decodeProtocolRequest,
  type ProtocolTransport,
} from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app.example.test'
const BOUNDARY = 'kovoCatalogBoundary19c2'
const MULTIPART = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
const JSON_CT = { 'content-type': 'application/json' }

type Part = readonly [name: string, value: string, filename?: string]

function multipartBody(parts: readonly Part[]): string {
  const framed = parts.map(([name, value, filename]) => {
    const disposition = filename
      ? `Content-Disposition: form-data; name="${name}"; filename="${filename}"\r\nContent-Type: text/plain`
      : `Content-Disposition: form-data; name="${name}"`
    return `--${BOUNDARY}\r\n${disposition}\r\n\r\n${value}\r\n`
  })
  return `${framed.join('')}--${BOUNDARY}--\r\n`
}

const UPLOAD_QUERY = 'mutation Upload($file: Upload!) { uploadAttachment(file: $file) { id } }'
const UPLOAD_ENVELOPE = { operationName: 'Upload', query: UPLOAD_QUERY, variables: { file: null } }
const GQL_UPLOAD_BODY = multipartBody([
  ['operations', JSON.stringify(UPLOAD_ENVELOPE)],
  ['map', '{"0":["variables.file"]}'],
  ['0', 'file bytes', 'a.txt'],
])

interface Row {
  readonly name: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  readonly transport: ProtocolTransport
  /** Plane-1 transport when it differs from the IR transport (JSON-RPC rides `rest`; non-GraphQL form bodies `form`). */
  readonly wire?: CapturedWireTransport
}

const ROWS: readonly Row[] = [
  {
    name: 'GraphQL JSON POST',
    method: 'POST',
    path: '/graphql',
    headers: JSON_CT,
    body: JSON.stringify({ query: 'query ListItems { items { id } }', variables: { first: 5 } }),
    transport: 'graphql',
  },
  {
    name: 'GraphQL GET ?query= with empty body',
    method: 'GET',
    path: `/graphql?query=${encodeURIComponent('query Me { viewer { id } }')}`,
    headers: {},
    body: '',
    transport: 'graphql',
  },
  {
    name: 'GraphQL multipart upload',
    method: 'POST',
    path: '/graphql',
    headers: MULTIPART,
    body: GQL_UPLOAD_BODY,
    transport: 'graphql',
  },
  {
    name: 'tRPC POST /api/trpc/post.update',
    method: 'POST',
    path: '/api/trpc/post.update',
    headers: JSON_CT,
    body: JSON.stringify({ json: { id: 'post-1', title: 'Hello' } }),
    transport: 'trpc',
  },
  {
    name: 'tRPC batch /trpc/a.list,b.get?batch=1',
    method: 'POST',
    path: '/trpc/a.list,b.get?batch=1',
    headers: JSON_CT,
    body: JSON.stringify({ 0: { json: { page: 1 } }, 1: { json: { id: 'b-1' } } }),
    transport: 'trpc',
  },
  {
    name: 'SuperJSON-looking body on a non-tRPC REST path',
    method: 'POST',
    path: '/api/items',
    headers: JSON_CT,
    body: JSON.stringify({ json: { name: 'widget' } }),
    transport: 'rest',
  },
  {
    name: '`query` search body on a REST path',
    method: 'POST',
    path: '/api/search',
    headers: JSON_CT,
    body: JSON.stringify({ query: 'blue shoes' }),
    transport: 'rest',
  },
  {
    name: 'Next-Action header POST with JSON array body',
    method: 'POST',
    path: '/projects',
    headers: {
      'next-action': 'a1b2c3d4e5f6a7b8c9d0'.repeat(2),
      'content-type': 'text/plain;charset=UTF-8',
    },
    body: JSON.stringify([{ projectId: 'p-1', limit: 25 }]),
    transport: 'next-action',
  },
  {
    name: 'url-encoded form POST',
    method: 'POST',
    path: '/account/profile',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'displayName=Alice&timezone=UTC',
    transport: 'rest',
    wire: 'form',
  },
  {
    name: 'plain multipart non-GraphQL upload',
    method: 'POST',
    path: '/api/attachments',
    headers: MULTIPART,
    body: multipartBody([
      ['label', 'receipt'],
      ['upload', 'plain file contents', 'notes.txt'],
    ]),
    transport: 'rest',
    wire: 'form',
  },
  {
    name: 'JSON-RPC 2.0 call',
    method: 'POST',
    path: '/rpc',
    headers: JSON_CT,
    body: JSON.stringify({ jsonrpc: '2.0', method: 'items.list', id: 1 }),
    transport: 'jsonrpc',
    wire: 'rest',
  },
  {
    name: 'text/plain body',
    method: 'POST',
    path: '/api/notes',
    headers: { 'content-type': 'text/plain' },
    body: 'just a benign note',
    transport: 'rest',
  },
]

test('parity table covers >= 10 rows across every mapped transport', () => {
  assert.ok(ROWS.length >= 10)
  const transports = new Set(ROWS.map(r => r.transport))
  for (const t of ['graphql', 'trpc', 'next-action', 'rest', 'jsonrpc'] as const)
    assert.ok(transports.has(t), t)
})

for (const row of ROWS) {
  test(`exemplar transport follows the IR transport: ${row.name}`, () => {
    const decoded = decodeProtocolRequest({
      origin: ORIGIN,
      method: row.method,
      path: row.path,
      headers: row.headers,
      body: row.body,
    })
    assert.equal(decoded.transport, row.transport, 'IR transport')
    const ex = new WireTemplateCatalog().record({
      origin: ORIGIN,
      method: row.method,
      path: row.path,
      requestHeaders: row.headers,
      requestBody: row.body,
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{}',
      personaLabel: 'alice',
    })
    assert.ok(ex)
    assert.equal(ex.transport, row.wire ?? decoded.transport)
    assert.equal(ex.hasRequestBody, row.body.trim().length > 0)
  })
}

test('WireTemplateCatalog.record projects a multipart GraphQL upload frame to the IR transport', () => {
  const catalog = new WireTemplateCatalog()
  const ex = catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { ...MULTIPART, 'apollo-require-preflight': 'true' },
    requestBody: GQL_UPLOAD_BODY,
    responseStatus: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ data: { uploadAttachment: { id: 'att-1' } } }),
    personaLabel: 'alice',
  })
  assert.ok(ex)
  const decoded = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    headers: MULTIPART,
    body: GQL_UPLOAD_BODY,
  })
  assert.equal(decoded.transport, 'graphql')
  assert.equal(ex.transport, 'graphql')
  assert.equal(ex.operationKey, decoded.operationKey)
  assert.ok(
    !JSON.stringify(ex).includes('uploadAttachment(file'),
    'request body never reaches Plane 2',
  )
})
