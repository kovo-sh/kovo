/**
 * Boundary of the cross-transport public veto beside a GraphQL read: an anonymous plain `GET` 200 is set apart only when
 * the replies show the server ran the probe's document and the anonymous caller got none of its fields.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
} from '../src/server/protocol/operation-ir.ts'

const JSON_CT = { 'content-type': 'application/json' }
const reply = (body: unknown, status = 200): ProtocolResponseInput => ({
  status,
  headers: JSON_CT,
  body: typeof body === 'string' ? body : JSON.stringify(body),
})
const read = (query: string): ProtocolRequestInput => ({
  method: 'POST',
  path: '/graphql',
  headers: JSON_CT,
  body: JSON.stringify({ query }),
})
const GET: ProtocolRequestInput = { method: 'GET', path: '/graphql', headers: {} }
const HTML: ProtocolResponseInput = {
  status: 200,
  headers: { 'content-type': 'text/html' },
  body: '<!doctype html><html></html>',
}
const PROBE = read('{ mine: invoice(id: "i1") { id } }')
const SERVED = reply({ data: { mine: { id: 'i1' } } })
const overlap = (
  anonRes: ProtocolResponseInput,
  { anon = GET, probe = PROBE, probeRes = SERVED } = {},
): boolean => protocolOperationsOverlapForPublicVeto(anon, anonRes, probe, probeRes)

describe('anonymous plain GET beside a GraphQL read', () => {
  test('TP twins: an HTML page or a JSON banner without the read fields is apart', () => {
    assert.equal(overlap(HTML), false)
    assert.equal(overlap(reply({ status: 'ready' })), false)
  })

  test('clean twins: an anonymous reply that holds a read field overlaps', () => {
    const invoice = { id: 'i1' }
    for (const body of [{ invoice }, { data: { invoice } }, { mine: invoice }, [invoice]])
      assert.equal(overlap(reply(body)), true, JSON.stringify(body))
  })

  test('clean twins: a reply the host cannot read as HTML or JSON overlaps', () => {
    assert.equal(overlap(reply('{"invoice":{"id":')), true)
    assert.equal(overlap({ status: 200, headers: {} }), true)
    assert.equal(overlap(reply('{"invoice":{"id":"i1"},"invoice":null}')), true)
  })

  test('clean twins: a forged `query` member the server never ran overlaps', () => {
    for (const body of [{ id: 'i1' }, { data: { id: 'i1' } }, { data: { mine: 1, total: 2 } }])
      assert.equal(overlap(HTML, { probeRes: reply(body) }), true, JSON.stringify(body))
  })

  test('clean twins: another anonymous method, one shared address or a write overlaps', () => {
    assert.equal(overlap(HTML, { anon: { ...GET, method: 'POST' } }), true)
    const url = { ...GET, path: '/graphql?query={mine:invoice{id}}' }
    assert.equal(overlap(HTML, { probe: url }), true)
    assert.equal(overlap(HTML, { probe: read('mutation { mine: invoice { id } }') }), true)
  })
})
