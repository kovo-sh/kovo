/**
 * @kernel owner-planted object id against a credential the same create answered (`answersAsObjectId`): the host folds case
 * when it compares ids, so a credential spelled in another case is the same value. A mixed-case bearer or session token
 * the create also echoes under its id key must never pass for the object's id (it could otherwise bind a terminal that
 * merely replays the credential: an FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { answersAsObjectId, type Entry } from '../src/server/kernel/authz/owner-planted-wire.ts'

const answered = (json: unknown, responseHeaders: Record<string, string> = {}): Entry => ({
  exchangeId: 'ex_setup',
  step: {
    ...{ id: 'ex_setup', arm: 'setup', method: 'POST', route: '/api/notes', status: 201 },
    actor: { handle: 'user_a', role: 'member', tenant: null, auth: 'bearer', sameSite: null },
    body: JSON.stringify(json),
    responseHeaders: { 'content-type': 'application/json', ...responseHeaders },
  },
})

const MIXED_BEARER = 'eyJhbGciOi.MixedCaseBearer.QwErTy9Zx'
const MIXED_SESSION = 'SeSsIoN-7fA3bC9dE1'

test('FP: a mixed-case credential echoed under the id key is no object id', () => {
  const e = answered({ access_token: MIXED_BEARER, id: MIXED_BEARER, note: { id: 'n-48213' } })
  assert.equal(answersAsObjectId(e, MIXED_BEARER), false)
  assert.equal(answersAsObjectId(e, 'n-48213'), true, 'TP twin: the other id still counts')
})

test('FP: the order of the credential and the echoed id does not matter', () => {
  const e = answered({ id: MIXED_SESSION, session_token: MIXED_SESSION })
  assert.equal(answersAsObjectId(e, MIXED_SESSION), false)
  const swapped = answered({ session_token: MIXED_SESSION, id: MIXED_SESSION })
  assert.equal(answersAsObjectId(swapped, MIXED_SESSION), false)
})

test('FP: a case-variant spelling of the credential is the credential', () => {
  for (const id of [MIXED_BEARER.toUpperCase(), MIXED_BEARER.toLowerCase()])
    assert.equal(answersAsObjectId(answered({ access_token: MIXED_BEARER, id }), id), false, id)
})

test('TP twin: a mixed-case id beside an unrelated credential is the object id', () => {
  const e = answered({ access_token: MIXED_BEARER, id: 'NoTe-ObJ-91Kq' })
  assert.equal(answersAsObjectId(e, 'NoTe-ObJ-91Kq'), true)
  assert.equal(answersAsObjectId(e, MIXED_BEARER), false)
})
