/**
 * Exact-value carrier matching of the session-end shield (`session-end-carrier-values.ts`): host custody is matched by
 * exact value under each carrier's wire grammar, never by substring containment; an undecodable body fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  carriedValues,
  carriesAnyValue,
  type CarrierRequest,
} from '../src/server/boundary/transport/session-end-carrier-values.ts'

const SECRET = 'cust_tok_9f2c6a15e3'
const hop = (over: Partial<CarrierRequest>): CarrierRequest => ({
  pathAndQuery: '/account/sessions',
  body: { kind: 'none' },
  callerHeaders: {},
  ...over,
})
const carries = (over: Partial<CarrierRequest>, needles = [SECRET]): boolean =>
  carriesAnyValue(carriedValues(hop(over)), needles)

describe('carriedValues: every carrier by its wire grammar', () => {
  test('path segment, ;param, query, form, JSON leaf, auth bare form, cookie pair and URL header query', () => {
    assert.ok(carries({ pathAndQuery: `/sessions/${SECRET}` }))
    assert.ok(carries({ pathAndQuery: `/sessions/${encodeURIComponent(SECRET)}` }))
    assert.ok(carries({ pathAndQuery: `/sessions;sid=${SECRET}` }))
    assert.ok(carries({ pathAndQuery: `/sessions?token=${SECRET}` }))
    assert.ok(carries({ body: { kind: 'form', text: `token=${SECRET}` } }))
    assert.ok(carries({ body: { kind: 'json', text: JSON.stringify({ a: [{ token: SECRET }] }) } }))
    assert.ok(carries({ callerHeaders: { 'x-session': `Bearer ${SECRET}` } }))
    assert.ok(carries({ callerHeaders: { cookie: `a=1; sid=${SECRET}` } }))
    assert.ok(carries({ callerHeaders: { referer: `https://app-a.example/next?t=${SECRET}` } }))
  })

  test('a custody value merely contained in a longer carrier value is not carried', () => {
    assert.equal(carries({ pathAndQuery: `/sessions/x${SECRET}y` }), false)
    assert.equal(
      carries({ body: { kind: 'json', text: JSON.stringify({ note: `id ${SECRET}!` }) } }),
      false,
    )
    assert.equal(carries({ callerHeaders: { 'x-trace': `${SECRET}-suffix` } }), false)
  })

  test('an opaque or undecodable body may carry any non-blank needle (fail closed); blank needles never match', () => {
    assert.ok(carries({ body: { kind: 'opaque', text: 'binary' } }))
    assert.ok(carries({ body: { kind: 'json', text: '{not json' } }))
    assert.equal(carries({ body: { kind: 'opaque', text: 'binary' } }, ['  ']), false)
    assert.equal(carries({}, []), false)
  })
})
