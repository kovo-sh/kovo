/**
 * Golden canonical operation keys (defensive QA, pure in-process, no network): the verbatim `CanonicalOperationKey` every
 * transport decodes to today, so a codec split or a typed-operation cutover cannot move one persisted key byte.
 *
 * Only the public Operation IR surface is imported (never `codecs/*`), so the pins survive codec file moves. The corpus
 * law reads every recorded exchange under `tests/parity/corpus/`; its golden keys are a presence check, so adding a
 * corpus case never edits this file.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  formatOperationKey,
  type ProtocolRequestInput,
  type ProtocolTransport,
} from '../src/server/protocol/operation-ir.ts'
import { mintOperationKey, protocolOpIdOf } from '../src/server/protocol/operation-key.ts'

interface Golden {
  readonly name: string
  readonly req: ProtocolRequestInput
  readonly key: string
  /** Sub-operations of a batch, in wire order; absent = the request is not a batch. */
  readonly batch?: readonly string[]
  readonly read?: true
}

const ACTION_ID = '7f3c91ab2d84e0a1b2c3d4e5f60718293a4b5c6d'
const SIO_WS = '/socket.io/?EIO=4&transport=websocket'
const SIO_POLL = '/socket.io/?EIO=4&transport=polling'
const call = (method: string, id: number) => ({ jsonrpc: '2.0', method, id })
const post = (path: string, body: unknown): ProtocolRequestInput => ({ method: 'POST', path, body })
const ws = (path: string, body?: unknown): ProtocolRequestInput => ({ method: 'WS', path, body })

/** Keyed by the closed transport union: a new transport without a golden key fails `tsc`. */
const GOLDEN: Readonly<Record<ProtocolTransport, readonly Golden[]>> = {
  rest: [
    {
      name: 'id segment and query fold into the template',
      req: { method: 'get', path: '/api/projects/42/members?page=1' },
      key: 'GET /api/projects/:id/members',
      read: true,
    },
    {
      name: 'absolute URL drops its origin',
      req: {
        method: 'DELETE',
        path: 'https://app-a.test/api/projects/9b2f6c1e-3d4a-4f7b-8c2d-1e5f6a7b8c9d',
      },
      key: 'DELETE /api/projects/:id',
    },
    {
      name: 'a bare id + method body is not JSON-RPC',
      req: post('/api/webhooks', { id: 42, method: 'get' }),
      key: 'POST /api/webhooks',
    },
    {
      name: 'a JSON body over the parse bound keeps an explicit identity',
      req: post('/api/import', `{"rows":[${'0,'.repeat(140_000)}0]}`),
      key: 'POST /api/import#oversized_body',
    },
  ],
  graphql: [
    {
      name: 'mutation keys on its root field',
      req: post('/graphql', { query: 'mutation { deleteProject(id: "p1") { id } }' }),
      key: 'POST /graphql#gql:mutation:deleteProject',
    },
    {
      name: 'root fields sort and the client-chosen name is ignored',
      req: post('/graphql', { query: 'query N { b { id } a { id } }', operationName: 'N' }),
      key: 'POST /graphql#gql:query:a,b',
      read: true,
    },
    {
      name: 'meta-only document',
      req: post('/graphql', { query: '{ __typename }' }),
      key: 'POST /graphql#gql:query:__typename',
      read: true,
    },
    {
      name: 'GET query carrier',
      req: { method: 'GET', path: `/graphql?query=${encodeURIComponent('{ me { id } }')}` },
      key: 'GET /graphql#gql:query:me',
      read: true,
    },
    {
      name: 'persisted hash',
      req: post('/graphql', {
        operationName: 'GetA',
        extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } },
      }),
      key: `POST /graphql#gql:persisted:${'a'.repeat(64)}`,
    },
    {
      name: 'batch keeps wire order',
      req: post('/graphql', [{ query: '{ a { id } }' }, { query: 'mutation { b { id } }' }]),
      key: 'POST /graphql#gql:batch:[gql:query:a|gql:mutation:b]',
      batch: ['gql:query:a', 'gql:mutation:b'],
    },
  ],
  trpc: [
    {
      name: 'query procedure lives in the path',
      req: {
        method: 'GET',
        path: `/api/trpc/project.get?input=${encodeURIComponent('{"json":{"id":"p1"}}')}`,
      },
      key: 'GET /api/trpc/project.get',
      read: true,
    },
    {
      name: 'batch keeps wire order in the path',
      req: post('/api/trpc/project.get,project.remove?batch=1', { 0: { json: 1 }, 1: { json: 2 } }),
      key: 'POST /api/trpc/project.get,project.remove',
      batch: ['trpc:project.get', 'trpc:project.remove'],
    },
  ],
  'next-action': [
    {
      name: 'action id lowercases from any header case',
      req: {
        ...post('/settings', '["p1"]'),
        headers: {
          'Next-Action': ACTION_ID.toUpperCase(),
          'content-type': 'text/plain;charset=UTF-8',
        },
      },
      key: `POST /settings#next-action:${ACTION_ID}`,
    },
  ],
  jsonrpc: [
    {
      name: 'single call',
      req: post('/rpc', call('project.remove', 1)),
      key: 'POST /rpc#jsonrpc:project.remove',
    },
    {
      name: 'JSON-RPC 1.0 call under the declared media type',
      req: {
        ...post('/rpc', { method: 'a', params: [], id: 1 }),
        headers: { 'content-type': 'application/json-rpc' },
      },
      key: 'POST /rpc#jsonrpc:a',
    },
    {
      name: 'a method spelled like a batch is escaped',
      req: post('/rpc', call('batch:a', 1)),
      key: 'POST /rpc#jsonrpc:batch\\:a',
    },
    {
      name: 'batch keeps wire order',
      req: post('/rpc', [call('b', 1), call('a', 2)]),
      key: 'POST /rpc#jsonrpc:batch:b,a',
      batch: ['jsonrpc:b', 'jsonrpc:a'],
    },
    {
      name: 'an undecodable batch member keeps its position',
      req: post('/rpc', [call('a', 1), { note: 'not a call' }]),
      key: 'POST /rpc#jsonrpc:batch:a,+invalid',
      batch: ['jsonrpc:a', 'jsonrpc:+invalid'],
    },
  ],
  ws: [
    { name: 'frameless upgrade', req: ws('/ws'), key: 'WS /ws#msg:handshake' },
    {
      name: 'typed frame',
      req: ws('/ws', { type: 'project.remove' }),
      key: 'WS /ws#msg:project.remove',
    },
    { name: 'untyped frame', req: ws('/ws', { note: 'x' }), key: 'WS /ws#msg:unknown' },
    { name: 'non-JSON frame', req: ws('/ws', 'not json'), key: 'WS /ws#msg:unknown' },
    {
      name: 'a type spelled like a JSON-RPC call is escaped',
      req: ws('/ws', { type: 'jsonrpc:a' }),
      key: 'WS /ws#msg:jsonrpc\\:a',
    },
    { name: 'JSON-RPC call frame', req: ws('/ws', call('a', 1)), key: 'WS /ws#msg:jsonrpc:a' },
    {
      name: 'JSON-RPC batch frame',
      req: ws('/ws', [call('a', 1), call('b', 2)]),
      key: 'WS /ws#msg:jsonrpc:batch:a,b',
      batch: ['jsonrpc:a', 'jsonrpc:b'],
    },
    {
      name: 'GraphQL-over-WS subscribe frame',
      req: ws('/graphql', {
        id: '1',
        type: 'subscribe',
        payload: { query: 'subscription { projectUpdated { id } }' },
      }),
      key: 'WS /graphql#msg:subscribe|gql:subscription:projectUpdated',
    },
  ],
  socketio: [
    {
      name: 'namespaced event',
      req: ws(SIO_WS, '42/admin,1["listUsers"]'),
      key: 'socketio:EVENT /socket.io#ns:/admin|event:listUsers',
    },
    {
      name: 'event name percent-encodes delimiters',
      req: ws(SIO_WS, '42/admin,["evt #x?y|z"]'),
      key: 'socketio:EVENT /socket.io#ns:/admin|event:evt%20%23x%3Fy%7Cz',
    },
    {
      name: 'connect',
      req: ws(SIO_WS, '40/admin,'),
      key: 'socketio:CONNECT /socket.io#ns:/admin|connect',
    },
    { name: 'ack', req: ws(SIO_WS, '433["ok"]'), key: 'socketio:ACK /socket.io#ns:/|ack' },
    {
      name: 'malformed packet',
      req: ws(SIO_WS, '42/admin,["listUsers"'),
      key: 'socketio:ENGINE /socket.io#engineio:malformed',
    },
    {
      name: 'polling handshake',
      req: { method: 'GET', path: SIO_POLL },
      key: 'socketio:ENGINE /socket.io#engineio:handshake',
      read: true,
    },
    {
      name: 'polling batch keeps wire order',
      req: post(`${SIO_POLL}&sid=s1`, '42/admin,["listUsers"]\x1e42/billing,["refund"]'),
      key: 'socketio:BATCH /socket.io#batch:ns:/admin|event:listUsers,ns:/billing|event:refund',
      batch: ['ns:/admin|event:listUsers', 'ns:/billing|event:refund'],
    },
  ],
}

/** Every opId a codec mints is recognised verbatim; a REST opId never is, except the oversized-body one. */
function assertOpIdRecognised(req: ProtocolRequestInput): void {
  const { transport, opId } = decodeProtocolRequest(req)
  const minted = transport !== 'rest' || opId === 'oversized_body'
  assert.equal(protocolOpIdOf(opId), minted ? opId : '', `${transport} ${opId}`)
}

describe('golden operation keys per transport', () => {
  for (const [transport, rows] of Object.entries(GOLDEN))
    for (const { name, req, key, batch, read } of rows)
      test(`${transport}: ${name}`, () => {
        const decoded = decodeProtocolRequest(req)
        assert.equal(decoded.operationKey, key)
        assert.equal(decoded.transport, transport)
        assert.equal(decoded.isReadOperation, read === true)
        assert.equal(decoded.isBatch === true, batch !== undefined)
        assert.deepEqual(decoded.isBatch ? decoded.subOperations : undefined, batch)
        assertOpIdRecognised(req)
      })

  test('a JSON-RPC batch past the call bound names its full size', () => {
    const calls = Array.from({ length: 33 }, (_, i) => call('m', i))
    const members = [...Array.from({ length: 32 }, () => 'm'), '+overflow:33'].join(',')
    assert.equal(
      decodeProtocolRequest(post('/rpc', calls)).operationKey,
      `POST /rpc#jsonrpc:batch:${members}`,
    )
  })
})

/** Keys recorded corpus traffic decodes to today; each must still be produced by at least one recorded exchange. */
const CORPUS_KEYS: readonly string[] = [
  'GET /api/notes/:id',
  'DELETE /api/orgs/:id/members/:id',
  'POST /graphql#gql:mutation:enterWorkspace,markSeen',
  'POST /graphql#gql:persisted:invalid',
  'POST /graphql#gql:persisted:name:GetRecord',
  'POST /graphql#gql:persisted:raw:notes%3Acreate',
  'POST /graphql#gql:persisted:utf16:006e006f007400650073002d006300720065006100740065002dd800',
  'POST /graphql#gql:batch:[gql:query:getRecord|gql:query:recordPreview]',
  'POST /graphql#gql:batch:[gql:query:recordPreview|gql:query:getRecord]',
  'GET /api/trpc/project.byId',
  'GET /api/trpc/record.get,record.preview',
  'GET /api/trpc/record.preview,record.get',
  'POST /dashboard/notes#next-action:4a7c1e9d03b25f68e1d4c7a9b0f3e2d16c58a4b7',
  'PUT /admin/templates/:id#next-action:7f3a9c0d2e',
  'POST /rpc#jsonrpc:members.setRole',
  'POST /rpc#jsonrpc:batch:getRecord,previewRecord',
  'POST /api/app/rpc#jsonrpc:batch:admin.users.create,+invalid',
  'WS /ws/projects#msg:project.delete',
  'WS /ws#msg:[msg:jsonrpc:documents.get,msg:ping]',
  'WS /ws#msg:[msg:jsonrpc:batch:session.resume\\,msg\\\\:watch_document,msg:ping]',
  'WS /graphql#msg:[msg:connection_init,msg:subscribe|gql:subscription:documentEdited]',
  'WS /graphql#msg:subscribe\\:gql\\:subscription\\:documentEdited',
  'socketio:EVENT /socket.io#ns:/docs:live|event:watch',
  'socketio:EVENT /socket.io#ns:/docs|event:live:watch',
  'socketio:BATCH /socket.io#batch:ns:/billing|connect,ns:/billing|event:invoice_get',
  'socketio:ENGINE /socket.io#engineio:control,+overflow',
]

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')

/** Every distinct request recorded anywhere in the corpus (transcripts, controls and pins share the member names). */
function corpusRequests(): readonly ProtocolRequestInput[] {
  const out = new Map<string, ProtocolRequestInput>()
  const walk = (node: unknown): void => {
    if (typeof node !== 'object' || node === null) return
    const o = node as Record<string, unknown>
    const path = o.pathAndQuery ?? o.path
    if (typeof o.method === 'string' && typeof path === 'string') {
      const headers = o.requestHeaders as Record<string, string> | undefined
      const req = { method: o.method, path, headers, body: o.requestBody ?? o.requestJson }
      out.set(JSON.stringify(req), req)
    }
    Object.values(o).forEach(walk)
  }
  for (const file of readdirSync(CORPUS_DIR))
    if (file.endsWith('.json')) walk(JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')))
  return [...out.values()]
}

test('recorded corpus traffic keeps its golden keys and one serialized identity', () => {
  const keys = new Set<string>()
  const transports = new Set<string>()
  for (const req of corpusRequests()) {
    const decoded = decodeProtocolRequest(req)
    assert.equal(formatOperationKey(decoded.key), decoded.operationKey)
    assert.equal(mintOperationKey(decoded), decoded.operationKey)
    assertOpIdRecognised(req)
    keys.add(decoded.operationKey)
    transports.add(decoded.transport)
  }
  assert.deepEqual([...transports].sort(), Object.keys(GOLDEN).sort())
  assert.deepEqual(
    CORPUS_KEYS.filter(key => !keys.has(key)),
    [],
  )
})
