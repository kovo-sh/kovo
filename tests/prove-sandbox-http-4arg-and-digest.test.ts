import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const misuse = (fragment: string) => (err: unknown) =>
  err instanceof ProveSandboxApiMisuseError && err.message.includes(fragment)

describe('kovo.http call shapes', () => {
  it('keeps the 2-arg and 3-arg shapes', () => {
    const two = normalizeProveHttpCall('alice', 'POST /api/items')
    assert.equal(two.persona, 'alice')
    assert.equal(two.req.method, 'POST')
    assert.equal(two.req.url, '/api/items')
    const twoReq = normalizeProveHttpCall('alice', { url: '/api/items', method: 'DELETE' })
    assert.equal(twoReq.req.method, 'DELETE')
    const three = normalizeProveHttpCall('alice', '/api/items', { method: 'PUT', json: { a: 1 } })
    assert.equal(three.req.method, 'PUT')
    assert.equal(three.req.url, '/api/items')
  })

  it('accepts (persona, METHOD, url, opts?) with or without options', () => {
    const four = normalizeProveHttpCall('alice', 'patch', '/api/items/1', { json: { a: 1 } })
    assert.equal(four.persona, 'alice')
    assert.equal(four.req.method, 'PATCH')
    assert.equal(four.req.url, '/api/items/1')
    assert.deepEqual(
      normalizeProveHttpCall('alice', 'PATCH', '/api/items/1', { json: { a: 1 } }).req,
      normalizeProveHttpCall('alice', '/api/items/1', { method: 'PATCH', json: { a: 1 } }).req,
    )
    const bare = normalizeProveHttpCall('alice', 'DELETE', '/api/items/1')
    assert.equal(bare.req.method, 'DELETE')
    assert.equal(normalizeProveHttpCall('alice', 'GET', '/x', undefined).req.method, 'GET')
  })

  it('rejects 5+ args and malformed 4-arg shapes fail-closed', () => {
    assert.throws(
      () => normalizeProveHttpCall('alice', 'GET', '/x', {}, {}),
      misuse('at most 4 arguments, got 5'),
    )
    assert.throws(() => normalizeProveHttpCall('alice', '/x', {}, {}), misuse('4th argument'))
    assert.throws(
      () => normalizeProveHttpCall('alice', 'GET', '/x', 'nope'),
      misuse('4th argument'),
    )
    assert.throws(() => normalizeProveHttpCall('alice', 7, '/x'), misuse('bare method'))
    assert.throws(() => normalizeProveHttpCall('alice', 'GET /y', '/x'), misuse('bare method'))
    assert.throws(() => normalizeProveHttpCall('alice', 'GET', 'POST /x'), misuse('verb-free url'))
    assert.throws(
      () => normalizeProveHttpCall('alice', 'GET', '/x', { method: 'POST' }),
      misuse('method given twice'),
    )
    assert.throws(
      () => normalizeProveHttpCall('alice', 'GET', '/x', { url: '/y' }),
      misuse('pass the url once'),
    )
    assert.throws(() => normalizeProveHttpCall('alice', 'GET', '/x', { bogus: 1 }), misuse('bogus'))
  })
})
