/**
 * Rung 1 (`<5s`, `$0`, unmocked): an anonymous `200` kept as binary custody.
 *   - TP: a typed refusal whose message holds one non-UTF-8 octet is still a refusal, so it never makes the object public;
 *   - CLEAN: bytes no codec reads, a cut refusal, and a record beside an error are served data on every transport.
 * SYNTHETIC capsules on a generic app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { isBinaryResource } from '../src/server/core/http/binary-resource.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  probedObjectServedAnonymously,
  servesAnonymously,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const MINT = 'kovo-Planted-7f1C09d2E4'
const JSON_TYPE = { 'content-type': 'application/json' }
const SSE_TYPE = { 'content-type': 'text/event-stream' }

/** The recorded custody of a body in a single-byte charset: `é` is one octet that is no UTF-8. */
function binaryBody(text: string, headers: Record<string, string> = JSON_TYPE): Partial<KisFact> {
  const bytes = Buffer.from(text, 'latin1')
  assert.ok(isBinaryResource(bytes), 'the broker keeps this body as binary custody')
  return {
    responseHeaders: headers,
    responseBody: bytes.toString('utf8'),
    responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
  }
}
const OPAQUE = binaryBody('PK\x03\x04\xff\xfe\x00\x81', {
  'content-type': 'application/octet-stream',
})

const REST = { method: 'GET', path: '/api/records/41' }
const REST_WRITE = { method: 'POST', path: '/api/records/41', requestBody: '{"note":"x"}' }
const GRAPHQL = {
  method: 'POST',
  path: '/graphql',
  requestHeaders: JSON_TYPE,
  requestBody: JSON.stringify({ query: 'query { record(id: "41") { id note } }' }),
}
const RPC = {
  method: 'POST',
  path: '/rpc',
  requestHeaders: JSON_TYPE,
  requestBody: JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'records.get',
    params: { id: 41 },
  }),
}
const REST_REFUSAL = '{"error":{"code":"FORBIDDEN","message":"accès refusé"}}'
const GRAPHQL_REFUSAL =
  '{"data":null,"errors":[{"message":"accès refusé","extensions":{"code":"FORBIDDEN"}}]}'
const RPC_REFUSAL = '{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"accès refusé"}}'

const anon = (request: Partial<KisFact>, reply: Partial<KisFact>): KisFact => ({
  exchangeId: 'anon',
  seq: 2,
  origin: ORIGIN,
  method: 'GET',
  path: REST.path,
  requestHeaders: {},
  status: 200,
  actorPersona: null,
  actorTenant: null,
  isAnonymous: true,
  ...request,
  ...reply,
})

const REFUSALS: ReadonlyArray<readonly [string, Partial<KisFact>, Partial<KisFact>]> = [
  ['a REST read', REST, binaryBody(REST_REFUSAL)],
  ['a REST write', REST_WRITE, binaryBody(REST_REFUSAL)],
  ['a GraphQL read', GRAPHQL, binaryBody(GRAPHQL_REFUSAL)],
  ['a JSON-RPC call', RPC, binaryBody(RPC_REFUSAL)],
  ['a streamed JSON-RPC call', RPC, binaryBody(`data: ${RPC_REFUSAL}\n\n`, SSE_TYPE)],
]

describe('an anonymous binary-custody reply', () => {
  for (const [name, request, reply] of REFUSALS) {
    test(`TP: the typed refusal of ${name} served nothing`, () =>
      assert.equal(servesAnonymously(anon(request, reply)), false))

    test(`CLEAN: the same refusal of ${name}, cut, proves no refusal`, () => {
      const cut = { bodyBase64: reply.responseBinary!.bodyBase64, truncated: true }
      assert.equal(servesAnonymously(anon(request, { ...reply, responseBinary: cut })), true)
      const marked = { ...reply.responseHeaders, 'x-kovo-truncated': '1' }
      assert.equal(servesAnonymously(anon(request, { ...reply, responseHeaders: marked })), true)
    })

    test(`CLEAN: bytes no codec reads, answering ${name}, are data`, () =>
      assert.equal(servesAnonymously(anon(request, OPAQUE)), true))
  }

  test('CLEAN: a record served in the same charset, alone or beside an error, is data', () => {
    const record = binaryBody('{"id":41,"note":"privé"}')
    assert.equal(servesAnonymously(anon(REST, record)), true)
    const partial = binaryBody(
      '{"data":{"record":{"id":"41","note":"privé"}},"errors":[{"message":"x"}]}',
    )
    assert.equal(servesAnonymously(anon(GRAPHQL, partial)), true)
  })
})

describe('the thin wire of a member served a counterparty value', () => {
  const settle = (reply: Partial<KisFact>) => {
    const beside = anon(REST, reply)
    const probe: KisFact = {
      ...anon(REST, {}),
      exchangeId: 'probe',
      seq: 1,
      actorPersona: 'member-a',
      actorTenant: 'tenant-a',
      isAnonymous: false,
      responseHeaders: JSON_TYPE,
      responseBody: JSON.stringify({ id: 41, note: MINT }),
    }
    const snapshot = captureHostGapSnapshot(
      {
        oracle: 'tenancy_canary',
        reasonCode: 'visibility_row_not_withheld',
        reason: 'host rejected the round',
        missingFact: null,
        facts: [probe, beside],
        claims: { probe: 'probe', anonControls: [], controls: [], transcript: ['probe'] },
        canaries: [
          {
            value: MINT,
            purpose: 'victim_seed',
            ownerPersona: 'owner-b',
            ownerTenant: 'tenant-b',
            mintedInExchangeId: null,
            mintedSeq: 0,
          },
        ],
      },
      {
        personas: [
          { handle: 'member-a', tenantRef: 'tenant-a', role: 'member' },
          { handle: 'owner-b', tenantRef: 'tenant-b', role: 'member' },
        ],
      },
    )
    return {
      isPublic: probedObjectServedAnonymously(snapshot, probe),
      effect: thinWireEffectOf(snapshot, WIRE_ONLY),
    }
  }

  test('TP: an anonymous refusal in binary custody keeps the disclosure', () => {
    const { isPublic, effect } = settle(binaryBody(REST_REFUSAL))
    assert.equal(isPublic, false)
    assert.equal(effect.kind, 'live_effect')
  })

  test('CLEAN: an anonymous binary download refutes it', () => {
    const { isPublic, effect } = settle(OPAQUE)
    assert.equal(isPublic, true)
    assert.equal(effect.kind === 'refused' && effect.reason, 'anonymous_public_object')
  })
})
