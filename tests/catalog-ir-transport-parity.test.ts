/**
 * Codec parity contract: the Plane-2 `WireTemplateCatalog` body skeleton `kind` is a pure projection of THE Operation
 * IR transport (`decodeProtocolRequest`). GraphQL <-> `graphql`, tRPC <-> `trpc`, Next-Action <-> `next_action`, and
 * every other transport (REST / JSON-RPC) <-> `json` | `form` | `text` (or `null` for an empty body). Look-alike bodies
 * on non-protocol paths (a SuperJSON-shaped REST body, a `query` search field) must follow the IR, never a private
 * shape heuristic.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildRedactedBodySkeleton,
  extractSafeProtocolHeaders,
  type WireBodyKind,
  WireTemplateCatalog,
} from '../src/server/engine/wire-template-catalog.ts'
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

/** The one allowed skeleton-kind set per IR transport. */
function allowedKinds(transport: ProtocolTransport): ReadonlyArray<WireBodyKind | null> {
  switch (transport) {
    case 'graphql':
      return ['graphql']
    case 'trpc':
      return ['trpc']
    case 'next-action':
      return ['next_action']
    case 'rest':
    case 'jsonrpc':
      return ['json', 'form', 'text', null]
    default:
      return []
  }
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
  readonly kind: WireBodyKind | null
  readonly check?: (skeleton: ReturnType<typeof buildRedactedBodySkeleton>) => void
}

const ROWS: readonly Row[] = [
  {
    name: 'GraphQL JSON POST',
    method: 'POST',
    path: '/graphql',
    headers: JSON_CT,
    body: JSON.stringify({ query: 'query ListItems { items { id } }', variables: { first: 5 } }),
    transport: 'graphql',
    kind: 'graphql',
    check: s => {
      assert.equal(s?.graphqlOperationName, 'ListItems')
      assert.deepEqual(s?.variablesShape, { first: 5 })
    },
  },
  {
    name: 'GraphQL GET ?query= with empty body',
    method: 'GET',
    path: `/graphql?query=${encodeURIComponent('query Me { viewer { id } }')}`,
    headers: {},
    body: '',
    transport: 'graphql',
    kind: 'graphql',
    check: s => {
      assert.ok(s?.graphqlQuery?.includes('viewer'), 'graphqlQuery present')
      assert.equal(s?.graphqlOperationName, 'Me')
    },
  },
  {
    name: 'GraphQL multipart upload',
    method: 'POST',
    path: '/graphql',
    headers: MULTIPART,
    body: GQL_UPLOAD_BODY,
    transport: 'graphql',
    kind: 'graphql',
    check: s => {
      assert.equal(
        s?.graphqlOperationName,
        UPLOAD_ENVELOPE.operationName,
        'operationName from the envelope',
      )
      assert.ok(s?.graphqlQuery?.includes('uploadAttachment'))
      assert.deepEqual(s?.variablesShape, { file: null })
    },
  },
  {
    name: 'tRPC POST /api/trpc/post.update',
    method: 'POST',
    path: '/api/trpc/post.update',
    headers: JSON_CT,
    body: JSON.stringify({ json: { id: 'post-1', title: 'Hello' } }),
    transport: 'trpc',
    kind: 'trpc',
  },
  {
    name: 'tRPC batch /trpc/a.list,b.get?batch=1',
    method: 'POST',
    path: '/trpc/a.list,b.get?batch=1',
    headers: JSON_CT,
    body: JSON.stringify({ 0: { json: { page: 1 } }, 1: { json: { id: 'b-1' } } }),
    transport: 'trpc',
    kind: 'trpc',
  },
  {
    name: 'SuperJSON-looking body on a non-tRPC REST path',
    method: 'POST',
    path: '/api/items',
    headers: JSON_CT,
    body: JSON.stringify({ json: { name: 'widget' } }),
    transport: 'rest',
    kind: 'json',
  },
  {
    name: '`query` search body on a REST path',
    method: 'POST',
    path: '/api/search',
    headers: JSON_CT,
    body: JSON.stringify({ query: 'blue shoes' }),
    transport: 'rest',
    kind: 'json',
    check: s => assert.equal(s?.graphqlQuery, undefined),
  },
  {
    name: 'Next-Action header POST with JSON array body',
    method: 'POST',
    path: '/projects',
    headers: { 'next-action': 'a1b2c3d4e5f6a7b8c9d0', 'content-type': 'text/plain;charset=UTF-8' },
    body: JSON.stringify([{ projectId: 'p-1', limit: 25 }]),
    transport: 'next-action',
    kind: 'next_action',
  },
  {
    name: 'url-encoded form POST',
    method: 'POST',
    path: '/account/profile',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'displayName=Alice&timezone=UTC',
    transport: 'rest',
    kind: 'form',
    check: s => assert.deepEqual(s?.formFields, ['displayName', 'timezone']),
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
    kind: 'form',
    check: s => {
      assert.ok(s?.formFields?.includes('label'))
      assert.ok(s?.formFields?.includes('upload'))
    },
  },
  {
    name: 'JSON-RPC 2.0 call',
    method: 'POST',
    path: '/rpc',
    headers: JSON_CT,
    body: JSON.stringify({ jsonrpc: '2.0', method: 'items.list', id: 1 }),
    transport: 'jsonrpc',
    kind: 'json',
  },
  {
    name: 'text/plain body',
    method: 'POST',
    path: '/api/notes',
    headers: { 'content-type': 'text/plain' },
    body: 'just a benign note',
    transport: 'rest',
    kind: 'text',
  },
]

test('parity table covers >= 10 rows across every mapped transport', () => {
  assert.ok(ROWS.length >= 10)
  const transports = new Set(ROWS.map(r => r.transport))
  for (const t of ['graphql', 'trpc', 'next-action', 'rest', 'jsonrpc'] as const)
    assert.ok(transports.has(t), t)
})

for (const row of ROWS) {
  test(`skeleton kind follows the IR transport: ${row.name}`, () => {
    const decoded = decodeProtocolRequest({
      origin: ORIGIN,
      method: row.method,
      path: row.path,
      headers: row.headers,
      body: row.body,
    })
    assert.equal(decoded.transport, row.transport, 'IR transport')
    const skeleton = buildRedactedBodySkeleton(
      row.body,
      row.path,
      extractSafeProtocolHeaders(row.headers),
      [],
      {
        method: row.method,
        requestHeaders: row.headers,
      },
    )
    const kind = skeleton?.kind ?? null
    assert.ok(
      allowedKinds(decoded.transport).includes(kind),
      `kind ${String(kind)} is not a projection of IR transport ${decoded.transport}`,
    )
    assert.equal(kind, row.kind)
    row.check?.(skeleton)
  })
}

test('WireTemplateCatalog.record projects a multipart GraphQL upload frame to the IR-mapped kind', () => {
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
  const kind = ex.redactedBodySkeleton?.kind ?? null
  assert.deepEqual([kind], allowedKinds(decoded.transport))
  assert.equal(ex.redactedBodySkeleton?.graphqlOperationName, 'Upload')
  assert.equal(ex.operationKey, decoded.operationKey)
})

// Regression pins for two catalog defects found while locking IR parity (both fixed in this change).

test('multipart GraphQL skeleton graphqlOperationName follows the envelope operationName in a multi-operation document', () => {
  const envelope = {
    operationName: 'Second',
    query:
      'mutation First { ping } mutation Second($file: Upload!) { uploadAvatar(file: $file) { id } }',
    variables: { file: null },
  }
  const body = multipartBody([
    ['operations', JSON.stringify(envelope)],
    ['map', '{"0":["variables.file"]}'],
    ['0', 'file bytes', 'a.txt'],
  ])
  const decoded = decodeProtocolRequest({
    method: 'POST',
    path: '/graphql',
    headers: MULTIPART,
    body,
  })
  assert.equal(decoded.opId, 'gql:mutation:uploadAvatar')
  const s = buildRedactedBodySkeleton(body, '/graphql', extractSafeProtocolHeaders(MULTIPART), [], {
    method: 'POST',
    requestHeaders: MULTIPART,
  })
  assert.equal(s?.graphqlOperationName, 'Second')
})

test('multipart form skeleton formFields lists field names only (never a file part filename)', () => {
  const body = multipartBody([
    ['label', 'receipt'],
    ['upload', 'plain file contents', 'notes.txt'],
  ])
  const s = buildRedactedBodySkeleton(
    body,
    '/api/attachments',
    extractSafeProtocolHeaders(MULTIPART),
    [],
    {
      method: 'POST',
      requestHeaders: MULTIPART,
    },
  )
  assert.deepEqual(s?.formFields, ['label', 'upload'])
})
