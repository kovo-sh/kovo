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

  it('refuses a bare method argument and more than three arguments, naming where the method goes', () => {
    for (const args of [
      ['alice', 'DELETE', '/api/items/1'],
      ['alice', 'PATCH', '/api/items/1', { json: { a: 1 } }],
    ])
      assert.throws(() => normalizeProveHttpCall(...args), misuse("({ method: 'POST' })"))
    assert.throws(
      () => normalizeProveHttpCall('alice', '/x', { bogus: 1 }),
      misuse('unknown option key(s): bogus'),
    )
  })
})
