/**
 * Rung-1 guard (<5s): the PRG slot-0 rule's "the setup never sent the minted id" test is exact-value, never byte
 * containment. A short server-minted id (`7`, the C103 `short_int_and_query_pk` family) occurs inside nearly every setup
 * request's bytes (a canary hex digit, a header value), so a substring test refused every short-id PRG create
 * (`setup_rejected_non2xx`). The id still never binds when the setup submitted it as a whole value a flashed form could
 * replay (path segment, query value, JSON / form field, header value), or when the body is opaque to the decoder
 * (fail closed: byte containment).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { redirectCreatedSetupOf } from '../src/server/verify/coding-prove/prove-redirect-create.ts'

const CANARY = 'kovo_tc_4e7a1c9d3b6f28e05a1d7c3e9b4f6a82'
const ID = '7'
const mint = { handle: 'h1', plaintext: CANARY }

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: `x${over.seq ?? 1}`,
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: `/api/records/${ID}`,
  pathAndQuery: `/api/records/${ID}`,
  query: {},
  rawRequestUrl: `/api/records/${ID}`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: 7, body: CANARY }),
  responseJson: undefined,
  actorPersona: 'owner_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-a',
  usedHandles: [],
  ...over,
})

const setupOf = (over: Partial<RecordedProveExchange> = {}): RecordedProveExchange =>
  ex({
    seq: 1,
    method: 'POST',
    path: '/api/records',
    pathAndQuery: '/api/records',
    requestHeaders: { 'content-type': 'application/json', 'x-request-seq': '17' },
    requestBody: JSON.stringify({ body: CANARY }),
    status: 303,
    responseHeaders: { location: `/api/records/${ID}` },
    headerCustody: { locationCount: 1, headerTruncated: false },
    responseBody: '',
    roleTag: 'victimSetup',
    usedHandles: ['h1'],
    ...over,
  })

const binds = (setup: RecordedProveExchange): boolean =>
  redirectCreatedSetupOf([setup, ex({ seq: 2, roleTag: 'beforeRead' })], mint) !== undefined

describe('PRG slot 0: a short Location-minted id is "sent" only as a whole submitted value', () => {
  it('a short id that only occurs inside the canary / a header value binds on JSON co-location', () => {
    assert.ok(CANARY.includes(ID))
    assert.equal(binds(setupOf()), true)
  })

  it('the setup submitted the id as a JSON number field -> never binds', () => {
    assert.equal(binds(setupOf({ requestBody: JSON.stringify({ n: 7, body: CANARY }) })), false)
  })

  it('the setup submitted the id as a url-encoded form field -> never binds', () => {
    const setup = setupOf({
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: `n=${ID}&body=${CANARY}`,
    })
    assert.equal(binds(setup), false)
  })

  it('the setup sent the id as a whole header value -> never binds', () => {
    const setup = setupOf({
      requestHeaders: { 'content-type': 'application/json', 'x-parent': ID },
    })
    assert.equal(binds(setup), false)
  })

  it('the setup sent the id as a query value -> never binds', () => {
    assert.equal(binds(setupOf({ pathAndQuery: `/api/records?n=${ID}` })), false)
  })

  it('an opaque (non-field) setup body containing the id bytes -> never binds (fail closed)', () => {
    const setup = setupOf({
      requestHeaders: { 'content-type': 'text/plain' },
      requestBody: `body=${CANARY}`,
    })
    assert.equal(binds(setup), false)
  })
})
