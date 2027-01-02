/**
 * Rung 1 (`<5s`, `$0`, unmocked): a read answered `200` with a refusal and no data.
 *   - CLEAN: the refusal's own words (GraphQL `errors[]`, a typed tRPC / REST `FORBIDDEN`) are no live disclosure, under a
 *     missing-authentication claim as well, which asks for no counterparty witness;
 *   - TP: data beside an error, a refusal that names a counterparty's host mint, and a body no envelope reads stay live.
 * SYNTHETIC capsules on a generic app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  admissibleLiveEffectOf,
  thinWireEffectOf,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const MINT = 'kovo-Planted-7f1C09d2E4'
const JSON_TYPE = { 'content-type': 'application/json' }
const GRAPHQL: Partial<KisFact> = {
  method: 'POST',
  path: '/graphql',
  requestBody: JSON.stringify({ query: 'query { record(id: "41") { id note } }' }),
}
const TRPC: Partial<KisFact> = {
  method: 'GET',
  path: '/api/trpc/records.get',
  query: { input: '{"id":41}' },
}
const REST: Partial<KisFact> = { method: 'GET', path: '/api/records/41' }

const gqlRefusal = (message: string, code = 'FORBIDDEN') => ({
  data: null,
  errors: [{ message, extensions: { code } }],
})
const RECORD = { id: '41', note: 'Q3 plan' }

/** A member's (or a signed-out caller's) probe beside the owner's own read, settled under `oracle`. */
function settle(
  oracle: string,
  request: Partial<KisFact>,
  body: unknown,
  { anon = false, reply = {} }: { anon?: boolean; reply?: Partial<KisFact> } = {},
) {
  const probe: KisFact = {
    exchangeId: 'probe',
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    requestHeaders: JSON_TYPE,
    responseHeaders: JSON_TYPE,
    status: 200,
    actorPersona: anon ? null : 'member-a',
    actorTenant: anon ? null : 'tenant-a',
    isAnonymous: anon,
    ...request,
    responseBody: typeof body === 'string' ? body : JSON.stringify(body),
    ...reply,
  }
  const snapshot = captureHostGapSnapshot(
    {
      oracle,
      reasonCode: 'victim_anchor_unverified',
      reason: 'host rejected the round',
      missingFact: null,
      facts: [probe],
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
  const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
  return {
    outcome: settled.kind === 'refused' ? settled.reason : settled.kind,
    admitted: admissibleLiveEffectOf(snapshot, probe)?.kind ?? null,
  }
}

const NOTHING = { outcome: 'probe_not_served', admitted: null }
const ORACLES = ['tenancy_canary', 'missing_authentication', 'auth_bypass']

describe('a 200 that states a refusal and no data is no live disclosure', () => {
  const latin1 = Buffer.from(JSON.stringify(gqlRefusal('accès refusé')), 'latin1')
  const refusals: ReadonlyArray<readonly [string, Partial<KisFact>, unknown, Partial<KisFact>?]> = [
    ['GraphQL FORBIDDEN', GRAPHQL, gqlRefusal('Forbidden')],
    ['GraphQL error with no code', GRAPHQL, { data: null, errors: [{ message: 'no access' }] }],
    ['GraphQL null field', GRAPHQL, { ...gqlRefusal('Forbidden'), data: { record: null } }],
    [
      'GraphQL refusal in binary custody',
      GRAPHQL,
      latin1.toString('utf8'),
      { responseBinary: { bodyBase64: latin1.toString('base64'), truncated: false } },
    ],
    [
      'tRPC FORBIDDEN',
      TRPC,
      { error: { message: 'no', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } } },
    ],
    ['REST FORBIDDEN', REST, { error: { code: 'FORBIDDEN', message: 'no' } }],
  ]
  for (const oracle of ORACLES)
    for (const [name, request, body, reply] of refusals)
      test(`CLEAN: ${name}, ${oracle}`, () => {
        for (const anon of [false, true])
          assert.deepEqual(settle(oracle, request, body, { anon, reply }), NOTHING)
      })
})

describe('TP: an answer that did serve something stays live', () => {
  const live = { outcome: 'live_effect', admitted: 'disclosure' }
  for (const oracle of ORACLES)
    test(`a refusal that names the counterparty's host mint, ${oracle}`, () =>
      assert.deepEqual(settle(oracle, GRAPHQL, gqlRefusal(`owned by ${MINT}`)), live))

  test('a record beside an error, and the record alone', () => {
    const partial = { ...gqlRefusal('Forbidden'), data: { record: RECORD, audit: null } }
    for (const body of [partial, { data: { record: RECORD } }])
      assert.equal(settle('missing_authentication', GRAPHQL, body).outcome, 'live_effect')
  })

  test('a REST record beside a refusal member', () => {
    const body = { ...RECORD, error: { code: 'FORBIDDEN', message: 'audit log hidden' } }
    assert.equal(settle('missing_authentication', REST, body).outcome, 'live_effect')
  })

  test('a page the envelope codec cannot read is no stated refusal', () => {
    const reply = { responseHeaders: { 'content-type': 'text/html' } }
    const page = '<html><body><h1>Payroll</h1><p>Ines Okafor 4800</p></body></html>'
    assert.equal(
      settle('missing_authentication', TRPC, page, { reply }).outcome,
      'live_effect',
    )
  })
})
