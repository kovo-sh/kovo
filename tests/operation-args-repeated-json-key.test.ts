/**
 * P1 c60-17da93cd4a: `decodeRequestArgsMeta` fails closed on a JSON body that repeats an object key, as it already does
 * for a repeated form or query key. `JSON.parse` folds `{"id":1,"id":2}` last-wins while a first-wins server may act on
 * the shadowed copy, so the argument reading is ambiguous (`decodeSucceeded: false`). Covers REST JSON bodies, GraphQL
 * `variables` (object and JSON-string encodings), a repeated GraphQL envelope `query`, and tRPC JSON input (POST body
 * and GET `input` query); unique-key controls still decode.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as ir from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1:1'
const JSON_HDR = { 'content-type': 'application/json' }
const post = (path: string, body: string): ir.ProtocolRequestInput => ({
  origin: ORIGIN,
  method: 'POST',
  path,
  headers: JSON_HDR,
  body,
})
const meta = (req: ir.ProtocolRequestInput) =>
  ir.decodeRequestArgsMeta(req, ir.decodeProtocolRequest(req))
const transportOf = (req: ir.ProtocolRequestInput): string =>
  ir.decodeProtocolRequest(req).transport

const QUERY = 'query Q($id: ID!) { item(id: $id) { id } }'

describe('decodeRequestArgsMeta: repeated JSON keys fail closed', () => {
  test('REST JSON body: a repeated key fails closed, the unique twin decodes', () => {
    const dup = post('/api/items/7', '{"ownerId":"u-1","ownerId":"u-2"}')
    const uniq = post('/api/items/7', '{"ownerId":"u-2"}')
    assert.equal(transportOf(dup), 'rest')
    assert.equal(meta(dup).decodeSucceeded, false)
    assert.equal(meta(uniq).decodeSucceeded, true)
  })

  test('REST JSON body: a key repeated in a nested object fails closed', () => {
    const dup = post('/api/items/7', '{"owner":{"id":"u-1","id":"u-2"},"name":"x"}')
    assert.equal(meta(dup).decodeSucceeded, false)
  })

  test('GraphQL object variables: a repeated variable fails closed, the unique twin decodes', () => {
    const dup = post(
      '/graphql',
      `{"query":${JSON.stringify(QUERY)},"variables":{"id":"1","id":"2"}}`,
    )
    const uniq = post('/graphql', JSON.stringify({ query: QUERY, variables: { id: '2' } }))
    assert.equal(transportOf(dup), 'graphql')
    assert.equal(meta(dup).decodeSucceeded, false)
    assert.equal(meta(uniq).decodeSucceeded, true)
  })

  test('GraphQL JSON-string variables: a repeated variable inside the string fails closed', () => {
    const dup = post('/graphql', JSON.stringify({ query: QUERY, variables: '{"id":"1","id":"2"}' }))
    const uniq = post('/graphql', JSON.stringify({ query: QUERY, variables: '{"id":"2"}' }))
    assert.equal(transportOf(dup), 'graphql')
    assert.equal(meta(dup).decodeSucceeded, false)
    assert.equal(meta(uniq).decodeSucceeded, true)
  })

  test('GraphQL envelope: a repeated `query` member fails closed', () => {
    const shadow = 'query Q { item(id: "1") { id } }'
    const dup = post(
      '/graphql',
      `{"query":${JSON.stringify(shadow)},"query":${JSON.stringify(QUERY)}}`,
    )
    assert.equal(transportOf(dup), 'graphql')
    assert.equal(meta(dup).decodeSucceeded, false)
  })

  test('tRPC POST body: a repeated input key fails closed, the unique twin decodes', () => {
    const dup = post('/api/trpc/item.update', '{"id":"1","id":"2"}')
    const uniq = post('/api/trpc/item.update', '{"id":"2"}')
    assert.equal(transportOf(dup), 'trpc')
    assert.equal(meta(dup).decodeSucceeded, false)
    assert.equal(meta(uniq).decodeSucceeded, true)
  })

  test('tRPC GET input query: a repeated key inside `input` fails closed', () => {
    const get = (input: string): ir.ProtocolRequestInput => ({
      origin: ORIGIN,
      method: 'GET',
      path: `/api/trpc/item.byId?input=${encodeURIComponent(input)}`,
    })
    assert.equal(transportOf(get('{"id":"1","id":"2"}')), 'trpc')
    assert.equal(meta(get('{"id":"1","id":"2"}')).decodeSucceeded, false)
    assert.equal(meta(get('{"id":"2"}')).decodeSucceeded, true)
  })

  test('a form body is never read as JSON (no repeated-key false refusal)', () => {
    const form: ir.ProtocolRequestInput = {
      origin: ORIGIN,
      method: 'POST',
      path: '/api/items/7',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'name=a&note=b',
    }
    assert.equal(meta(form).decodeSucceeded, true)
  })
})
