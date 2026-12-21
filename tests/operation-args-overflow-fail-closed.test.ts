/**
 * Argument metadata fails closed on codec overflow: a JSON-RPC batch over the call bound, positional params over the
 * param bound, or a Socket.IO payload over the packet bound keeps only a decoded prefix, so `decodeSucceeded` must be
 * false (never a truncated selector list that hides a later call's capability). Also pins that a GraphQL persisted-query
 * hash is embedded verbatim only when it is a well-formed sha256 (any other id is percent-encoded: no forged `|` / `,`).
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  decodeProtocolRequest,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { decodeRequestArgsMeta } from '../src/server/protocol/operation-args.ts'

const ORIGIN = 'http://app.test'
const meta = (req: ProtocolRequestInput) => decodeRequestArgsMeta(req, decodeProtocolRequest(req))
const rpc = (body: unknown): ProtocolRequestInput => ({
  origin: ORIGIN,
  method: 'POST',
  path: '/rpc',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})
const call = (i: number, params: unknown = { id: `rec_${i}` }) => ({
  jsonrpc: '2.0',
  id: i,
  method: 'item.read',
  params,
})

test('JSON-RPC batch over the call bound decodes as not-succeeded; at the bound it succeeds', () => {
  const at = meta(rpc(Array.from({ length: 32 }, (_, i) => call(i))))
  assert.equal(decodeProtocolRequest(rpc([call(0)])).transport, 'jsonrpc')
  assert.equal(at.decodeSucceeded, true)
  assert.equal(meta(rpc(Array.from({ length: 35 }, (_, i) => call(i)))).decodeSucceeded, false)
})

test('JSON-RPC positional params over the param bound decode as not-succeeded', () => {
  const p = (n: number) => Array.from({ length: n }, (_, i) => `v_${i}`)
  assert.equal(meta(rpc(call(0, p(32)))).decodeSucceeded, true)
  assert.equal(meta(rpc(call(0, p(33)))).decodeSucceeded, false)
  assert.equal(meta(rpc([call(0), call(1, p(40))])).decodeSucceeded, false)
})

test('Socket.IO polling payload over the packet bound decodes as not-succeeded', () => {
  const pkt = (i: number) => `42["item:read",{"id":"rec_${i}"}]`
  const sio = (n: number): ProtocolRequestInput => ({
    origin: ORIGIN,
    method: 'POST',
    path: '/socket.io/?EIO=4&transport=polling&sid=s1',
    headers: { 'content-type': 'text/plain;charset=UTF-8' },
    body: Array.from({ length: n }, (_, i) => pkt(i)).join('\x1e'),
  })
  const small = decodeProtocolRequest(sio(2))
  assert.equal(small.transport, 'socketio')
  assert.equal(meta(sio(2)).decodeSucceeded, true)
  const big = decodeProtocolRequest(sio(35))
  assert.ok(big.opId.endsWith(',+overflow'))
  assert.equal(meta(sio(35)).decodeSucceeded, false)
})

test('GraphQL persisted-query opId embeds only a well-formed sha256 verbatim', () => {
  const gql = (sha256Hash: string): ProtocolRequestInput => ({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ extensions: { persistedQuery: { version: 1, sha256Hash } } }),
  })
  const good = 'a'.repeat(64)
  assert.equal(decodeProtocolRequest(gql(good)).opId, `gql:persisted:${good}`)
  const forged = decodeProtocolRequest(gql(`${good}|gql:mutation:deleteItem`)).opId
  assert.equal(forged, `gql:persisted:raw:${encodeURIComponent(`${good}|gql:mutation:deleteItem`)}`)
  assert.ok(!forged.includes('|'))
})
