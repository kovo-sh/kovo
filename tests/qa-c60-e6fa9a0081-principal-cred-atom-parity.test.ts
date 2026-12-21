/**
 * QA c60-e6fa9a0081: `principalCredParity`'s header-plane branch contrasts credential atoms
 * (`credentialValueAtoms` + `credentialAtomContrast`) exactly as `custodyParity` contrasts sealed HMAC atoms. Two
 * header planes sharing one `Authorization` token or session cookie beside a differing jar/CSRF cookie never read as
 * `distinct`; only wholly disjoint planes do.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { principalCredParity } from '../src/server/kernel/support/request-credentials.ts'

function facts(...raws: Array<Partial<RawFactExchangeInput>>): FactExchange[] {
  const exchanges = raws.map((r, i) => ({
    exchangeId: `x${i}`,
    seq: i,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: '/docs',
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '[]',
    wireAuthCustody: null,
    ...r,
  })) as RawFactExchangeInput[]
  return [...buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }).exchanges]
}

const pair = (
  a: Record<string, string>,
  b: Record<string, string>,
  personas: readonly [string, string] = ['owner', 'member'],
): readonly [FactExchange, FactExchange] => {
  const [x, y] = facts(
    { actorPersona: personas[0], requestHeaders: a },
    { actorPersona: personas[1], requestHeaders: b },
  )
  return [x!, y!]
}

test('proof 04e6c332fe #1: a shared Bearer token beside a differing jar cookie is never distinct', () => {
  const [owner, member] = pair(
    { authorization: 'Bearer shared-tok', cookie: 'ui=1' },
    { authorization: 'Bearer shared-tok', cookie: 'ui=2' },
  )
  assert.notEqual(principalCredParity(owner, member), 'distinct')
  assert.notEqual(principalCredParity(member, owner), 'distinct')
  assert.equal(principalCredParity(owner, member), 'unknown')
})

test('proof 04e6c332fe #2: a shared session cookie beside a rotated CSRF cookie is never distinct', () => {
  const [a, b] = pair(
    { cookie: 'sid=s-owner-77; csrf=c-1' },
    { cookie: 'sid=s-owner-77; csrf=c-2' },
    ['owner', 'owner'],
  )
  assert.notEqual(principalCredParity(a, b), 'distinct')
  assert.equal(principalCredParity(a, b), 'unknown')
})

test('identical credential planes stay same (cookie pair order ignored)', () => {
  const [a, b] = pair(
    { authorization: 'Bearer tok-1', cookie: 'sid=s1; ui=1' },
    { authorization: 'Bearer tok-1', cookie: 'ui=1; sid=s1' },
  )
  assert.equal(principalCredParity(a, b), 'same')
})

test('wholly disjoint credential planes stay distinct', () => {
  const [a, b] = pair(
    { authorization: 'Bearer tok-1', cookie: 'ui=1' },
    { authorization: 'Bearer tok-2', cookie: 'ui=2' },
  )
  assert.equal(principalCredParity(a, b), 'distinct')
  const [c, d] = pair({ authorization: 'Bearer tok-1' }, { cookie: 'sid=s-2' })
  assert.equal(principalCredParity(c, d), 'distinct')
})

test('one credential re-carried across carriers is never distinct', () => {
  const [a, b] = pair({ authorization: 'Bearer tok-x' }, { cookie: 'token=tok-x' })
  assert.notEqual(principalCredParity(a, b), 'distinct')
})

test('malformed or ambiguous cookie planes fail closed (never distinct)', () => {
  for (const bad of ['sid=s-1; =orphan', 'sid=s-1; sid=s-2', 'sid=s-1; novalue', 'bad name=v']) {
    const [a, b] = pair({ cookie: bad }, { authorization: 'Bearer tok-other' })
    assert.notEqual(principalCredParity(a, b), 'distinct', bad)
    assert.notEqual(principalCredParity(b, a), 'distinct', bad)
  }
})

test('anonymous exchanges keep none / unknown', () => {
  const [a, b] = pair({}, {})
  assert.equal(principalCredParity(a, b), 'none')
  const [c, d] = pair({}, { authorization: 'Bearer tok-1' })
  assert.equal(principalCredParity(c, d), 'unknown')
})
