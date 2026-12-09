import assert from 'node:assert/strict'
import test from 'node:test'
import { approvalDecisionCopy, joinCopy } from '../src/components/run/format.ts'

const RAW_NULLISH = /\b(?:undefined|null|NaN)\b/

test('joinCopy drops empty, nullish and false parts without double spaces', () => {
  assert.equal(joinCopy('Approved', undefined, null, '', '  ', false, 'POST', 0), 'Approved POST 0')
  assert.equal(joinCopy(), '')
  assert.equal(joinCopy(' a ', 'b'), 'a b')
})

test('approval decision copy names method, host and path', () => {
  const a = { method: 'POST', origin: 'https://api.example.test/', pathAndQuery: '/v1/items?x=1' }
  assert.equal(approvalDecisionCopy('Approved', a), 'Approved POST api.example.test/v1/items?x=1')
})

test('approval decision copy never renders raw nullish values or stray spaces for partial or missing rows', () => {
  const cases = [
    undefined,
    {},
    { method: null, origin: null, pathAndQuery: null },
    { method: 'GET', origin: undefined, pathAndQuery: undefined },
    { origin: 'https://h.example.test', pathAndQuery: null },
  ]
  for (const a of cases) {
    const copy = approvalDecisionCopy('Denied', a)
    assert.doesNotMatch(copy, RAW_NULLISH, JSON.stringify(a))
    assert.equal(copy, copy.trim().replace(/\s{2,}/g, ' '), JSON.stringify(a))
    assert.ok(copy.startsWith('Denied'))
  }
  assert.equal(approvalDecisionCopy('Denied', undefined), 'Denied')
  assert.equal(approvalDecisionCopy('Denied', { method: 'GET' }), 'Denied GET')
})
