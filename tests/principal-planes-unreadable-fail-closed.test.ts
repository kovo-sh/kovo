/**
 * pmr-566d9408f6a9: the sealed JSON reader (`sealedResponseJsonReadings`) never reads an `unreadable` response plane
 * (a body the capture flagged truncated) as the builder's last-wins fold alone. A truncated GraphQL envelope whose
 * recorded text repeats `data` (a served root, then `data: null`) beside a typed FORBIDDEN folds last-wins to a clean
 * refusal; it must read `cut` (fail closed: never a refusal, may have committed). The untruncated single-key clean twin
 * still reads normally and stays an attested refusal.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { mutationMayHaveCommitted } from '../src/server/kernel/fact-graph/builder.ts'
import {
  exchangeRefusal,
  isAttestedRefusal,
} from '../src/server/kernel/support/canonical-refusal.ts'
import {
  principalPlanesOf,
  sealedResponseJsonReadings,
  structuredResultOf,
} from '../src/server/kernel/support/principal-planes.ts'

const ERR = '"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}]'
const CLEAN = `{"data":null,${ERR}}`
const DUP = `{"data":{"note":{"id":"n-1","body":"owner-a private record"}},"data":null,${ERR}}`

const exchangeOf = (
  id: string,
  query: string,
  responseBody: string,
  truncated: boolean,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq: 1,
  origin: 'http://127.0.0.1:4000',
  method: 'POST',
  pathAndQuery: '/graphql',
  requestHeaders: { 'content-type': 'application/json', authorization: 'Bearer user-b' },
  requestBody: JSON.stringify({ query }),
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody,
  ...(truncated
    ? { responseBinary: { bodyBase64: Buffer.from(responseBody).toString('base64'), truncated } }
    : {}),
  actorPersona: 'user-b',
})

const factOf = (x: RawFactExchangeInput) => {
  const f = buildEvidenceFactGraph({ exchanges: [x], mintedCanaries: [] }).exchanges[0]
  assert.ok(f)
  assert.equal(f.transport, 'graphql')
  return f
}
const READ = 'query { note(id: "n-1") { id body } }'
const WRITE = 'mutation { deleteNote(id: "n-1") { id } }'

test('clean twin: an untruncated single-key envelope reads whole and stays an attested refusal', () => {
  const f = factOf(exchangeOf('clean', READ, CLEAN, false))
  const sealed = sealedResponseJsonReadings(f)
  assert.equal(sealed.kind, 'read')
  assert.ok(sealed.kind === 'read' && sealed.readings.length > 0)
  assert.equal(principalPlanesOf(f).response.kind, 'whole')
  assert.equal(structuredResultOf(f, principalPlanesOf(f)), 'none')
  assert.equal(exchangeRefusal(f), 'auth_denied')
  assert.equal(isAttestedRefusal(f), true)
  assert.equal(mutationMayHaveCommitted(factOf(exchangeOf('clean-w', WRITE, CLEAN, false))), false)
})

test('truncated envelope: the unreadable plane is cut, never the last-wins fold', () => {
  const f = factOf(exchangeOf('dup-cut', READ, DUP, true))
  assert.deepEqual(principalPlanesOf(f).response, { kind: 'unreadable', cause: 'unobserved' })
  assert.deepEqual(sealedResponseJsonReadings(f), { kind: 'cut' })
  assert.equal(structuredResultOf(f, principalPlanesOf(f)), 'cut')
  assert.equal(isAttestedRefusal(f), false)
  assert.equal(mutationMayHaveCommitted(factOf(exchangeOf('dup-cut-w', WRITE, DUP, true))), true)
})

test('truncated envelope: even a single-key refusal body fails closed when flagged truncated', () => {
  const f = factOf(exchangeOf('clean-cut', READ, CLEAN, true))
  assert.deepEqual(sealedResponseJsonReadings(f), { kind: 'cut' })
  assert.equal(isAttestedRefusal(f), false)
})

test('pre-parsed-only body: the host record is its one reading (unreadable, never cut)', () => {
  const { responseBody: _omit, ...rest } = exchangeOf('pre', READ, CLEAN, false)
  const f = factOf({ ...rest, responseJson: JSON.parse(CLEAN) })
  assert.deepEqual(principalPlanesOf(f).response, { kind: 'unreadable', cause: 'pre_parsed' })
  const sealed = sealedResponseJsonReadings(f)
  assert.equal(sealed.kind, 'read')
  assert.equal(isAttestedRefusal(f), true)
})
