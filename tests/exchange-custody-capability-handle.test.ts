/**
 * Capability custody after the never-populated derived-credential store was deleted: a capability-authenticated
 * send records only its canonical `cap:` handle (no invented derived-credential id or digest), and fact-log replay
 * attributes each exchange to its host-recorded actor alone (an unattributed capability hop stays unattributed).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { captureV9ExchangeCustody } from '../src/server/engine/exchange-custody-helpers.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { parseJsonSafe } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { buildRecordedExchangesFromFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4010'

function capture(capabilityId: string | null): Record<string, unknown> {
  const { recorded } = captureV9ExchangeCustody({
    exchangeId: 'ex_cap_1',
    usePersona: false,
    capabilityId,
    responseBody: '{}',
    responseHeaders: {},
    timestampMs: 1,
    brokerResult: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/items/1',
      personaHandle: null,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      bodySha256: 'a'.repeat(64),
    },
  })
  return { ...recorded }
}

test('capability sends stamp the canonical cap: handle and nothing derived', () => {
  for (const id of ['api_key_b', 'cap:api_key_b', '  api_key_b  ']) {
    const rec = capture(id)
    assert.deepEqual(rec.consumedCapabilities, ['cap:api_key_b'], id)
    assert.equal('derivedCredentialId' in rec, false, id)
    assert.equal('injectedRequestDigests' in rec, false, id)
  }
  for (const id of [null, '', '   '])
    assert.equal('consumedCapabilities' in capture(id), false, String(id))
})

test('fact-log replay keeps host-recorded actors and never attributes an unattributed capability hop', () => {
  const log = new HostFactLog()
  log.recordExchange({
    seq: 1,
    exchangeId: 'ex_owner',
    origin: '',
    method: 'GET',
    pathAndQuery: '/api/items/1',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: {},
    rawResponseBody: '{"id":1}',
    actor: 'owner_a',
  })
  log.recordExchange({
    seq: 2,
    exchangeId: 'ex_cap',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/items/1',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: {},
    rawResponseBody: '{"id":1}',
    actor: null,
    consumedCapabilities: ['cap:api_key_b'],
    consumedCapabilityId: 'cap:api_key_b',
  })
  const out = buildRecordedExchangesFromFactLog(log, new Map([['ex_owner', ORIGIN]]))
  const byId = new Map(
    out.map(ex => [ex.exchangeId, ex as typeof ex & { consumedCapabilities?: readonly string[] }]),
  )
  assert.equal(byId.get('ex_owner')?.persona, 'owner_a')
  assert.equal(
    byId.get('ex_owner')?.origin,
    ORIGIN,
    'origin filled from the host-recorded exchange origins',
  )
  assert.equal(byId.get('ex_cap')?.persona, undefined)
  assert.deepEqual(byId.get('ex_cap')?.consumedCapabilities, ['cap:api_key_b'])
})

test('fact-log replay body decoding: RSC Flight NDJSON decodes its first data row; malformed input stays undefined', () => {
  assert.deepEqual(parseJsonSafe('0:{"a":"$@1"}\n1:{"id":"doc_1","title":"t"}\n'), {
    id: 'doc_1',
    title: 't',
  })
  assert.deepEqual(parseJsonSafe('0:["$@1",["dev"]]\r\n1:{"ok":true}'), { ok: true })
  assert.equal(
    parseJsonSafe('0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n'),
    undefined,
    'auth-denial frame fails closed',
  )
  assert.equal(parseJsonSafe('hello world'), undefined)
  assert.equal(parseJsonSafe('{"broken":'), undefined)
  assert.deepEqual(parseJsonSafe(' {"a":1} '), { a: 1 })
})
