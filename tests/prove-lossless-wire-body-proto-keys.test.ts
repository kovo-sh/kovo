/**
 * `systemic-2728c69c45`: a multipart field the sender names like an `Object.prototype` member folds as an own field
 * (`foldPairs`), alone and through the recorded-request view that protocol-state settlement reads (`requestJsonOf`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { requestJsonOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { foldPairs } from '../src/server/verify/coding-prove/prove-lossless-wire-body.ts'

const PROTO_NAMES = ['__proto__', 'constructor', 'toString'] as const
const PAIRS: readonly (readonly [string, string])[] = [
  ['__proto__', 'p1'],
  ['constructor', 'c'],
  ['toString', 't'],
  ['__proto__', 'p2'],
  ['constructor', 'c2'],
  ['__proto__', 'p3'],
]
const FOLDED = [
  ['__proto__', ['p1', 'p2', 'p3']],
  ['constructor', ['c', 'c2']],
  ['toString', 't'],
]

describe('lossless wire body fold: prototype-named keys', () => {
  it('keeps every value of every key as an own property, in order', () => {
    const out = foldPairs(PAIRS)
    assert.equal(Object.getPrototypeOf(out), null)
    assert.deepEqual(Object.entries(out), FOLDED)
  })

  it('an unsent prototype name reads as absent', () => {
    const out = foldPairs([['n', '1']])
    for (const k of PROTO_NAMES) assert.equal(out[k], undefined, k)
  })

  it('a recorded multipart body keeps the same fields', () => {
    const parts = PAIRS.map(
      ([k, v]) => `--b0\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`,
    )
    const json = requestJsonOf({
      requestJson: undefined,
      requestBody: `${parts.join('')}--b0--\r\n`,
      requestHeaders: { 'Content-Type': 'multipart/form-data; boundary=b0' },
    })
    assert.deepEqual(Object.entries(json as object), FOLDED)
  })
})
