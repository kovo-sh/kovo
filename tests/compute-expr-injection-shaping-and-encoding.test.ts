/**
 * Host-side `ctx.prove.injection` strict canonical intake, query-`#` encoding, key-replacing `withQueryObject`, and
 * fail-closed arm identity rejection (unit + hermetic vulnerable vs. 0-FP clean-twin loopback over the real verify
 * RPC seam and untouched confirmation kernel).
 *
 * Strictly generic synthetic fixtures only (R2/R4 clean).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { encodeQueryHashInPath } from '../src/server/verify/inline/prove-arg-schemas.ts'
import { normalizeArmTarget } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const STATIC_ORIGIN = 'http://127.0.0.1:9'
const ROUTE = '/app/get/SpaceA/DocEntry'

describe('injection URL encoding units', () => {
  test('encodeQueryHashInPath encodes # after ? only and keeps hash-less paths intact', () => {
    assert.equal(
      encodeQueryHashInPath(`${ROUTE}?fmt=feed&q=#calc({{expr}})#end`),
      `${ROUTE}?fmt=feed&q=%23calc({{expr}})%23end`,
    )
    assert.equal(
      encodeQueryHashInPath(`http://127.0.0.1:8080${ROUTE}?fmt=feed&q=#calc({{expr}})`),
      `http://127.0.0.1:8080${ROUTE}?fmt=feed&q=%23calc({{expr}})`,
    )
    assert.equal(encodeQueryHashInPath(`${ROUTE}#section`), `${ROUTE}#section`)
    assert.equal(
      encodeQueryHashInPath(`${ROUTE}?fmt=feed&q=%23already`),
      `${ROUTE}?fmt=feed&q=%23already`,
    )
  })

  test('withQueryObject replaces colliding query keys, keeps non-colliding keys, and JSON-encodes documents', () => {
    const replaced = normalizeArmTarget(STATIC_ORIGIN, {
      path: '/app?fmt=feed&q=kovo',
      query: { q: '[[311*419]]' },
    })
    assert.equal(replaced.path, '/app?fmt=feed&q=%5B%5B311*419%5D%5D')

    const nonColliding = normalizeArmTarget(STATIC_ORIGIN, {
      path: '/s?page=1',
      query: { q: 'a b&c', tag: ['x', 2], skip: { nested: 1 } },
    })
    assert.equal(nonColliding.path, '/s?page=1&q=a+b%26c&tag=x&tag=2&skip=%7B%22nested%22%3A1%7D')

    // SL2-12-F2: an object value is a JSON document (tRPC `input`, GraphQL `variables`), never silently dropped.
    const documentOverride = normalizeArmTarget(STATIC_ORIGIN, {
      path: '/app?fmt=feed&q=kovo',
      query: { q: { nested: 1 } },
    })
    assert.equal(documentOverride.path, '/app?fmt=feed&q=%7B%22nested%22%3A1%7D')
    assert.throws(
      () => normalizeArmTarget(STATIC_ORIGIN, { path: '/app', query: { q: () => 1 } }),
      /query\.q/,
    )
  })
})
