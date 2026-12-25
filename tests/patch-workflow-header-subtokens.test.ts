/**
 * Header sub-tokens ride the one RFC 9110 §11.4 credentials grammar (`core/http/auth-credentials.ts`), never a 4-scheme
 * wordlist: the remainder is the scheme remainder for ANY scheme, byte-identical to the retired capture for the legacy
 * `Bearer` / `Basic` / `Token` / `ApiKey` schemes; a scheme-less value has none.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  credentialBareForms,
  credentialRemainder,
  parseAuthCredentials,
} from '../src/server/core/http/auth-credentials.ts'

const JWT = 'eyJhbGciOi.eyJzdWIi.c2ln'
const DIGEST = 'Digest username="alice", response="r3sp", nonce=n0'

/** The retired wordlist capture, kept here only as the byte-identity oracle for the legacy schemes. */
const retiredCapture = (v: string): string | undefined =>
  /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(v.trim())?.[1]?.trim()

test('credentialRemainder is byte-identical to the retired capture for the four legacy schemes', () => {
  for (const v of [
    'Bearer abc',
    'basic dTpw',
    'Token token="x"',
    'ApiKey k1',
    'Bearer a:b',
    '  Token  t1 ',
  ]) {
    assert.equal(credentialRemainder(v), retiredCapture(v), v)
    assert.ok(credentialBareForms(v).includes(retiredCapture(v)!), v)
  }
  assert.equal(credentialRemainder(DIGEST), 'username="alice", response="r3sp", nonce=n0')
})

test('a raw JWT or API key has no remainder and no bare forms even though it parses as a bare scheme', () => {
  assert.notEqual(parseAuthCredentials(JWT), null)
  assert.equal(credentialRemainder(JWT), null)
  assert.deepEqual(credentialBareForms(JWT), [])
  assert.equal(credentialRemainder('k-raw-123'), null)
})
