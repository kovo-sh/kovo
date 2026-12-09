/**
 * Rung-1 (< 5s, zero I/O): the `body:<field>` leaf rewrite in `arm-request-document.ts` never walks the prototype
 * chain. `__proto__` / `constructor` / `prototype` segments fail closed (throw) through both `withArmDocumentLeaf`
 * and `replaceParam`, inherited keys are never traversed, and `Object.prototype` stays untouched.
 */
import assert from 'node:assert/strict'
import { afterEach, describe, test } from 'node:test'

import { withArmDocumentLeaf } from '../src/server/verify/inline/arm-request-document.ts'
import { replaceParam } from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'

const jsonArm = {
  method: 'POST',
  path: '/api/items',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ a: { b: 1 }, list: [{ id: 1 }] }),
}
const formArm = {
  method: 'POST',
  path: '/api/items',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: 'a=1&b=2',
}
const POLLUTING_FIELDS = [
  '__proto__.polluted',
  'constructor.prototype.polluted',
  'a.__proto__.polluted',
  'list[0].constructor.prototype.polluted',
  'prototype.polluted',
  '__proto__',
]

function assertPrototypeClean(): void {
  assert.equal(Object.hasOwn(Object.prototype, 'polluted'), false)
  assert.equal(({} as Record<string, unknown>).polluted, undefined)
}

describe('arm-request-document prototype guard', () => {
  afterEach(() => {
    // Never leak pollution into sibling tests even if an assertion regresses.
    delete (Object.prototype as Record<string, unknown>).polluted
  })

  for (const field of POLLUTING_FIELDS) {
    test(`withArmDocumentLeaf rejects "${field}" without mutating Object.prototype`, () => {
      for (const arm of [jsonArm, formArm]) {
        assert.throws(() => withArmDocumentLeaf(arm, field, 'yes'), /prototype segment/)
        assertPrototypeClean()
      }
    })

    test(`replaceParam rejects "body:${field}" without mutating Object.prototype`, () => {
      for (const arm of [jsonArm, formArm]) {
        assert.throws(() => replaceParam(arm, `body:${field}`, 'yes'), /prototype segment/)
        assertPrototypeClean()
      }
    })
  }

  test('inherited (non-own) keys are never traversed', () => {
    assert.equal(withArmDocumentLeaf(jsonArm, 'toString.polluted', 'yes'), null)
    assert.equal(withArmDocumentLeaf(jsonArm, 'hasOwnProperty.polluted', 'yes'), null)
    assert.equal(withArmDocumentLeaf(jsonArm, 'list.length.polluted', 'yes'), null)
    assertPrototypeClean()
  })

  test('own nested leaves still rewrite structurally', () => {
    assert.deepEqual(withArmDocumentLeaf(jsonArm, 'a.b', 'x')?.json, {
      a: { b: 'x' },
      list: [{ id: 1 }],
    })
    assert.deepEqual(replaceParam(jsonArm, 'body:list[0].id', '7').json, {
      a: { b: 1 },
      list: [{ id: '7' }],
    })
    assert.deepEqual(withArmDocumentLeaf(formArm, 'c', 'z')?.form, { a: '1', b: '2', c: 'z' })
    assert.deepEqual(JSON.parse(jsonArm.body), { a: { b: 1 }, list: [{ id: 1 }] })
  })
})
