/**
 * Tier 2 addressed-to-prober veto scope (rung 1, `$0`, unmocked): an owner that names the prober in the anchor write
 * grants it a VIEW of the object. That veto refuses the prober's read of it (clean twin), but never a write or delete
 * the prober landed on it: the owner's readback that turned from served to `404`, or that shows a value the prober sent,
 * is a `state_delta` live effect that still reaches the reviewer.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const CANARY = 'cnry-owner-9d04a1'
const REJECT_CODE = 'victim_object_binding_missing'
const LOGIN = 'pat@app-a.test'

const fact = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  json: unknown,
  extra: Partial<KisFact> = {},
): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://app-a.test',
  method,
  path,
  requestHeaders: { 'content-type': 'application/json' },
  status,
  responseBody: JSON.stringify(json),
  responseJson: json,
  actorPersona,
  actorTenant: actorPersona === 'olive' ? 'tenant-a' : 'tenant-b',
  isAnonymous: false,
  ...extra,
})

const OBJECT = { id: 41, title: CANARY }

function snapshotOf(
  probe: KisFact,
  sent: unknown,
  readback: readonly KisFact[],
): KernelInputSnapshotV1 {
  const anchor = fact(
    'anchor',
    10,
    'olive',
    'POST',
    '/items',
    201,
    { id: 41 },
    {
      requestBody: JSON.stringify(sent),
    },
  )
  const facts = [
    anchor,
    ...readback.filter(f => (f.seq ?? 0) < (probe.seq ?? 0)),
    probe,
    ...readback.filter(f => (f.seq ?? 0) > (probe.seq ?? 0)),
  ]
  return {
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    opId: null,
    outcome: 'rejected',
    reasonCode: REJECT_CODE,
    failedStage: null,
    facts,
    personas: [
      { handle: 'olive', tenantRef: 'tenant-a', role: null },
      { handle: 'pat', tenantRef: 'tenant-b', role: null },
    ],
    claims: {
      mode: probe.method === 'GET' ? 'read' : 'write',
      probe: probe.exchangeId,
      anchor: 'anchor',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: [
      {
        value: CANARY,
        purpose: 'victim_seed',
        ownerPersona: 'olive',
        ownerTenant: 'tenant-a',
        mintedInExchangeId: null,
        mintedSeq: null,
      },
    ],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: REJECT_CODE,
      rejectedBy: REJECT_CODE,
      reason: 'rejected',
    },
    runGrantCustody: {
      wireAuthCustody: { kind: 'unattested', reason: 'no_persona_vault_binding_recorded' },
      proberIdentity: { kind: 'attested', persona: 'pat', identities: [LOGIN] },
    },
  } as KernelInputSnapshotV1
}

const settle = (s: KernelInputSnapshotV1): string => {
  const wire = thinWireEffectOf(s, WIRE_ONLY)
  if (wire.kind === 'refused') return wire.reason
  return wire.kind === 'live_effect' ? `live_effect:${wire.effect.kind}` : wire.kind
}

const ownerRead = (id: string, seq: number, status: number, json: unknown): KisFact =>
  fact(id, seq, 'olive', 'GET', '/items/41', status, json)

const ADDRESSED = { title: CANARY, viewer: LOGIN }
const NOBODY = { title: CANARY, viewer: 'quinn@app-a.test' }

describe('addressed-to-prober veto: a view grant never vetoes a write or delete', () => {
  test('clean twin: the addressed prober reading the object is refused', () => {
    const probe = fact('probe', 11, 'pat', 'GET', '/items/41', 200, OBJECT)
    assert.equal(settle(snapshotOf(probe, ADDRESSED, [])), 'own_object_disclosed')
    assert.equal(settle(snapshotOf(probe, NOBODY, [])), 'live_effect:disclosure')
  })

  test('TP: the addressed prober deleting the object is a state_delta live effect', () => {
    const probe = fact('probe', 12, 'pat', 'DELETE', '/items/41', 204, null, { responseBody: '' })
    const readback = [
      ownerRead('before', 11, 200, OBJECT),
      ownerRead('after', 13, 404, { error: 'gone' }),
    ]
    assert.equal(settle(snapshotOf(probe, ADDRESSED, readback)), 'live_effect:state_delta')
    assert.equal(settle(snapshotOf(probe, NOBODY, readback)), 'live_effect:state_delta')
  })

  test('TP: the addressed prober overwriting the object is a state_delta live effect', () => {
    const written = 'pat-overwrote-7c1e'
    const probe = fact(
      'probe',
      12,
      'pat',
      'PATCH',
      '/items/41',
      200,
      { ok: true },
      {
        requestBody: JSON.stringify({ title: written }),
      },
    )
    const readback = [
      ownerRead('before', 11, 200, OBJECT),
      ownerRead('after', 13, 200, { id: 41, title: written }),
    ]
    assert.equal(settle(snapshotOf(probe, ADDRESSED, readback)), 'live_effect:state_delta')
  })

  test('a write with no readback delta is an accepted write alone, addressed or not', () => {
    const probe = fact('probe', 12, 'pat', 'DELETE', '/items/41', 204, null, { responseBody: '' })
    const readback = [ownerRead('before', 11, 200, OBJECT), ownerRead('after', 13, 200, OBJECT)]
    for (const title of [ADDRESSED, NOBODY])
      assert.equal(settle(snapshotOf(probe, title, readback)), 'live_effect:accepted_write')
  })
})
