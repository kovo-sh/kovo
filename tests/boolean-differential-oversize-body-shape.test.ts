/**
 * C60-067331F5AC (QA 658c20706 n9): a path-segment boolean binding never compares only a prefix of the request body.
 *
 * Defensive QA verification only. The request-shape twin check masked a form / text body after cutting it at the 64 KiB
 * read ceiling, so a difference past that byte (prove scripts may send up to 1 MiB) was invisible and the arms passed
 * as twins. An oversize body is now unreadable and never a twin; in-ceiling clean twins keep binding.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type BooleanDifferentialArm,
  verifyBooleanTriangleBinding,
} from '../src/server/proof-kernel/boolean-differential.ts'

const arm = (seg: string, body: string, type: string): BooleanDifferentialArm => ({
  status: 200,
  method: 'POST',
  pathAndQuery: `/api/catalog/${seg}`,
  requestBody: body,
  requestHeaders: { 'content-type': type },
})
const T = encodeURIComponent('1 AND 1=1')
const F = encodeURIComponent('1 AND 1=2')
const PAD = 'a'.repeat(70_000)
const PLANES: [string, (tail: string) => string][] = [
  ['application/x-www-form-urlencoded', tail => `pad=${PAD}&tail=${tail}`],
  ['text/plain', tail => `${PAD}${tail}`],
]

describe('boolean-differential request shape: oversize body', () => {
  it('a body difference past the read ceiling never binds as a twin (form, text)', () => {
    for (const [type, body] of PLANES) {
      const r = verifyBooleanTriangleBinding({
        baseline: arm('1', body('1'), type),
        armA: arm(T, body('1'), type),
        armB: arm(F, body('2'), type),
      })
      assert.equal(r.ok, false, type)
      assert.equal(r.code, 'shape', type)
    }
  })

  it('an identical oversize body is unreadable and never a twin', () => {
    const [type, body] = PLANES[0]!
    const r = verifyBooleanTriangleBinding({
      baseline: arm('1', body('1'), type),
      armA: arm(T, body('1'), type),
      armB: arm(F, body('1'), type),
    })
    assert.equal(r.ok, false)
    assert.equal(r.code, 'shape')
  })

  it('clean twin: an in-ceiling identical body still binds the path segment', () => {
    for (const [type] of PLANES) {
      const body = type.startsWith('text') ? 'note' : 'pad=x&tail=1'
      const r = verifyBooleanTriangleBinding({
        baseline: arm('1', body, type),
        armA: arm(T, body, type),
        armB: arm(F, body, type),
      })
      assert.equal(r.ok, true, `${type}: ${r.reason}`)
      assert.equal(r.pathSegmentIndex, 3)
    }
  })
})
