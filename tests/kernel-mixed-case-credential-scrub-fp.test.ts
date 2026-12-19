/**
 * @kernel victim-setup IDOR response credential scrub (`collectSetupResponseIdLeaves`): setup id tokens are
 * case-folded, so the scrub of credential values echoed in the same setup response must fold too. A mixed-case
 * bearer / session token that the setup response also echoes under a non-credential key must never survive as a
 * minted victim object id (it could otherwise bind a terminal request that merely replays the credential: an FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  collectSetupResponseIdLeaves,
  type ResponseVocabulary,
} from '../src/server/kernel/invariants/victim-setup-idor-response.ts'
import { sha256Hex } from '../src/server/kernel/invariants/crypto-forgery.ts'

const VOCAB: ResponseVocabulary = {
  credentialKey: k => k === 'access_token' || k === 'session_token',
  scopeKey: k => k === 'tenant_id',
  nonSubstantiveKey: () => false,
  denialValue: () => false,
}

const leaves = (json: unknown) =>
  collectSetupResponseIdLeaves({ step: { json, body: JSON.stringify(json) } }, sha256Hex, VOCAB)

const MIXED_BEARER = 'eyJhbGciOi.MixedCaseBearer.QwErTy9Zx'
const MIXED_SESSION = 'SeSsIoN-7fA3bC9dE1'

test('mixed-case credential echoed under a non-credential key is scrubbed from setup id tokens', () => {
  const r = leaves({ access_token: MIXED_BEARER, id: MIXED_BEARER, note: { ref: 'n-48213' } })
  assert.equal(r.walk, 'complete')
  assert.ok(!r.tokens.has(MIXED_BEARER.toLowerCase()), 'credential must not survive as a setup id')
  assert.ok(r.tokens.has('n-48213'), 'clean twin: the non-credential id still survives')
  assert.ok(
    r.credentialDigests.has(sha256Hex(MIXED_BEARER)),
    'credential digest keeps the wire case',
  )
})

test('scrub is order-independent: credential key after the echoed id', () => {
  const r = leaves({ sessionRef: MIXED_SESSION, session_token: MIXED_SESSION })
  assert.ok(!r.tokens.has(MIXED_SESSION.toLowerCase()))
  assert.equal(r.tokens.size, 0)
})

test('case-variant spelling of the credential is scrubbed too (tokens fold case)', () => {
  const r = leaves({ access_token: MIXED_BEARER, id: MIXED_BEARER.toUpperCase() })
  assert.ok(!r.tokens.has(MIXED_BEARER.toLowerCase()))
})

test('clean twin: a mixed-case non-credential id with no credential echo survives (folded)', () => {
  const r = leaves({ access_token: MIXED_BEARER, id: 'NoTe-ObJ-91Kq' })
  assert.ok(r.tokens.has('note-obj-91kq'))
  assert.ok(!r.tokens.has(MIXED_BEARER.toLowerCase()))
})

test('a case-variant echo of a credential joins the wire-case credential digests (bound-digest veto)', () => {
  const variant = MIXED_SESSION.toLowerCase()
  const r = leaves({ session_token: MIXED_SESSION, id: variant, note: 'n-48213' })
  assert.ok(r.credentialDigests.has(sha256Hex(MIXED_SESSION)), 'wire-case credential digest kept')
  assert.ok(
    r.credentialDigests.has(sha256Hex(variant)),
    'case-variant echo digest is a credential digest',
  )
  assert.ok(
    !r.credentialDigests.has(sha256Hex('n-48213')),
    'clean twin: unrelated leaf stays a non-credential',
  )
})

test('a case-variant credential echoed in a non-transport response header joins the credential digests', () => {
  const variant = MIXED_SESSION.toUpperCase()
  const r = collectSetupResponseIdLeaves(
    {
      step: {
        json: { session_token: MIXED_SESSION },
        body: JSON.stringify({ session_token: MIXED_SESSION }),
        responseHeaders: { 'x-object-ref': variant },
      },
    },
    sha256Hex,
    VOCAB,
  )
  assert.ok(r.credentialDigests.has(sha256Hex(variant)))
})
