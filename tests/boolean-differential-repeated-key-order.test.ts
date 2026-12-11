/**
 * BH79: the boolean-differential request shape keeps the relative order of a repeated key.
 *
 * Defensive QA verification only. A last-wins server reads a different value when two arms only reorder a repeated
 * non-param key, so those arms are two different requests and must fail the `shape` check. The query string and
 * url-encoded form bodies share one canonicaliser (pairs stably sorted by key), so both planes are pinned here.
 * Clean twins (identical repeated-key order, distinct keys reordered across arms) still bind.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type BooleanDifferentialArm,
  verifyBooleanTriangleBinding,
} from '../src/server/proof-kernel/boolean-differential.ts'

const BASE = '7'
const TRUE_ARM = '7 AND 734=734'
const FALSE_ARM = '7 AND 734=743'

const queryArm = (q: string): BooleanDifferentialArm => ({
  status: 200,
  method: 'GET',
  pathAndQuery: `/api/items?${q}`,
})
const formArm = (body: string): BooleanDifferentialArm => ({
  status: 200,
  method: 'POST',
  pathAndQuery: '/api/items',
  requestBody: body,
})
const enc = encodeURIComponent

describe('boolean differential request shape: repeated-key order', () => {
  it('rejects query arms that only reorder a repeated non-param key', () => {
    const r = verifyBooleanTriangleBinding({
      baseline: queryArm(`q=${enc(BASE)}&id=999&id=7`),
      armA: queryArm(`q=${enc(TRUE_ARM)}&id=999&id=7`),
      armB: queryArm(`q=${enc(FALSE_ARM)}&id=7&id=999`),
      param: 'q',
    })
    assert.equal(r.ok, false)
    assert.equal(r.code, 'shape')
  })

  it('rejects form-body arms that only reorder a repeated non-param key', () => {
    const r = verifyBooleanTriangleBinding({
      baseline: formArm(`q=${enc(BASE)}&id=999&id=7`),
      armA: formArm(`q=${enc(TRUE_ARM)}&id=999&id=7`),
      armB: formArm(`q=${enc(FALSE_ARM)}&id=7&id=999`),
      param: 'q',
    })
    assert.equal(r.ok, false)
    assert.equal(r.code, 'shape')
  })

  it('rejects arms where an encoded separator in a repeated value aliases split pairs (query and form)', () => {
    for (const mk of [queryArm, formArm]) {
      const r = verifyBooleanTriangleBinding({
        baseline: mk(`q=${enc(BASE)}&id=999&id=7%26ix%3Da`),
        armA: mk(`q=${enc(TRUE_ARM)}&id=999&id=7%26ix%3Da`),
        armB: mk(`q=${enc(FALSE_ARM)}&id=999&id=7&ix=a`),
        param: 'q',
      })
      assert.equal(r.ok, false)
      assert.equal(r.code, 'shape')
    }
  })

  it('clean twin: same repeated-key order with distinct keys reordered still binds (query and form)', () => {
    const q = verifyBooleanTriangleBinding({
      baseline: queryArm(`q=${enc(BASE)}&id=999&sort=a&id=7`),
      armA: queryArm(`sort=a&id=999&q=${enc(TRUE_ARM)}&id=7`),
      armB: queryArm(`id=999&id=7&sort=a&q=${enc(FALSE_ARM)}`),
      param: 'q',
    })
    assert.equal(q.ok, true, q.reason)
    const f = verifyBooleanTriangleBinding({
      baseline: formArm(`q=${enc(BASE)}&id=999&sort=a&id=7`),
      armA: formArm(`sort=a&id=999&q=${enc(TRUE_ARM)}&id=7`),
      armB: formArm(`id=999&id=7&sort=a&q=${enc(FALSE_ARM)}`),
      param: 'q',
    })
    assert.equal(f.ok, true, f.reason)
  })
})
