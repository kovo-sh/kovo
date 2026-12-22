/**
 * Proof (P1 candidate 4, `duplicate-key-fold`): the canonical refusal reading decides whether a GraphQL `2xx` read was
 * served from the builder's last-wins `responseJson`. A raw body that repeats `data` (first a non-null root holding the
 * record, then `data: null`) beside a typed FORBIDDEN error served the record on the wire, so it must never read as a
 * refusal. The clean twin (only `data: null` + FORBIDDEN) stays an attested `auth_denied` refusal.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  exchangeRefusal,
  isAttestedRefusal,
} from '../src/server/kernel/support/canonical-refusal.ts'

const QUERY = JSON.stringify({ query: 'query { note(id: "n-1") { id body } }' })
const ERR = '"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}]'

const exchangeOf = (id: string, responseBody: string): RawFactExchangeInput => ({
  exchangeId: id,
  seq: 1,
  origin: 'http://127.0.0.1:4000',
  method: 'POST',
  pathAndQuery: '/graphql',
  requestHeaders: { 'content-type': 'application/json', authorization: 'Bearer user-b' },
  requestBody: QUERY,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody,
  actorPersona: 'user-b',
})

const factOf = (x: RawFactExchangeInput) => {
  const f = buildEvidenceFactGraph({ exchanges: [x], mintedCanaries: [] }).exchanges[0]
  assert.ok(f)
  assert.equal(f.transport, 'graphql')
  assert.equal(f.isReadOperation, true)
  return f
}

test('clean twin: data:null beside a typed FORBIDDEN is an attested refusal', () => {
  const f = factOf(exchangeOf('clean', `{"data":null,${ERR}}`))
  assert.equal(exchangeRefusal(f), 'auth_denied')
  assert.equal(isAttestedRefusal(f), true)
})

test('repeated data key: a served root followed by data:null is never a refusal', () => {
  const body = `{"data":{"note":{"id":"n-1","body":"owner-a private record"}},"data":null,${ERR}}`
  const f = factOf(exchangeOf('dup', body))
  assert.equal(exchangeRefusal(f), 'none')
  assert.equal(isAttestedRefusal(f), false)
})
