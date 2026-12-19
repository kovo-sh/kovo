/**
 * Rung-1 guard (<5s): a PRG (302 / 303 See Other) owner create binds on its FIRST follow-up read only under the
 * kernel's slot-0 rule (`object-binding-audience.ts` `causalAnchor`): the read addresses the server-minted id the
 * custodied `Location` names (a path segment the setup request never sent), and its unique-key JSON holds the canary
 * beside that id in ONE object. A one-shot flash replay of a failed create's form input can never supply that id.
 * Every other first read still never binds alone (the second read keeps binding as before).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { redirectCreatedSetupOf } from '../src/server/verify/coding-prove/prove-redirect-create.ts'

const CANARY = 'kovo_tc_4e7a1c9d3b6f28e05a1d7c3e9b4f6a82'
const ID = 'rec7f3a91c'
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
  responseBody: JSON.stringify({ id: ID, body: CANARY }),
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
    requestBody: JSON.stringify({ body: CANARY }),
    status: 303,
    responseHeaders: { location: `/api/records/${ID}` },
    headerCustody: { locationCount: 1, headerTruncated: false },
    responseBody: '',
    roleTag: 'victimSetup',
    usedHandles: ['h1'],
    ...over,
  })

const firstRead = (over: Partial<RecordedProveExchange> = {}): RecordedProveExchange =>
  ex({ seq: 2, roleTag: 'beforeRead', ...over })

const binds = (exchanges: readonly RecordedProveExchange[]): boolean =>
  redirectCreatedSetupOf(exchanges, mint) !== undefined

describe('PRG create: first read binds only via JSON co-location with the Location-minted id', () => {
  for (const status of [302, 303]) {
    it(`${status} + first read of the Location echoing {id, canary} in one object -> binds`, () => {
      assert.equal(binds([setupOf({ status }), firstRead()]), true)
    })
  }

  it('first read addressing the minted id by query value -> binds', () => {
    const read = firstRead({
      path: '/api/records',
      pathAndQuery: `/api/records?id=${ID}`,
      query: { id: ID },
    })
    assert.equal(binds([setupOf(), read]), true)
  })

  it('303 to the login sink never binds (an auth refusal disguised as PRG)', () => {
    const setup = setupOf({ responseHeaders: { location: '/login?next=%2Fapi%2Frecords' } })
    assert.equal(binds([setup, firstRead()]), false)
    assert.equal(binds([setup, firstRead(), ex({ seq: 3 })]), false)
  })

  it('303 with no follow-up readback never binds', () => {
    assert.equal(binds([setupOf()]), false)
  })

  it('an unattested Location header (no broker custody) never names the minted id', () => {
    const { headerCustody: _unattested, ...setup } = setupOf()
    assert.equal(binds([setup, firstRead()]), false)
  })

  it('a first-read page that merely shows the canary (flash replay) never binds alone', () => {
    const page = { 'content-type': 'text/html' }
    const html = `<p>${ID}</p><input value="${CANARY}">`
    assert.equal(
      binds([setupOf(), firstRead({ responseHeaders: page, responseBody: html })]),
      false,
    )
    // The existing recipe still binds: one more owner read after the flash slot.
    const second = ex({ seq: 3, responseHeaders: page, responseBody: html })
    assert.equal(
      binds([setupOf(), firstRead({ responseHeaders: page, responseBody: html }), second]),
      true,
    )
  })

  it('canary and id in different JSON objects never bind', () => {
    const body = JSON.stringify({ record: { id: ID }, flash: { body: CANARY } })
    assert.equal(binds([setupOf(), firstRead({ responseBody: body })]), false)
  })

  it('an id the setup request itself sent (client-supplied, replayable by flash) never binds', () => {
    const setup = setupOf({ requestBody: JSON.stringify({ id: ID, body: CANARY }) })
    assert.equal(binds([setup, firstRead()]), false)
  })

  it('a redirect back to an id already in the setup request path never binds', () => {
    const setup = setupOf({
      path: `/api/records/${ID}/comments`,
      pathAndQuery: `/api/records/${ID}/comments`,
    })
    assert.equal(binds([setup, firstRead()]), false)
  })

  it('a first read that does not address the minted id never binds', () => {
    const read = firstRead({ path: '/api/records', pathAndQuery: '/api/records' })
    assert.equal(binds([setupOf(), read]), false)
  })

  it('a duplicate-key JSON first read never binds', () => {
    const body = `{"id":"${ID}","body":"${CANARY}","id":"other"}`
    assert.equal(binds([setupOf(), firstRead({ responseBody: body })]), false)
  })

  it('a first read whose own request carries the canary (reflection) never binds', () => {
    const read = firstRead({ pathAndQuery: `/api/records/${ID}?q=${CANARY}` })
    assert.equal(binds([setupOf(), read]), false)
  })
})
