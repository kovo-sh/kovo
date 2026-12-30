/**
 * FP e4547913, seam (a) (rung 1, `<5s`, `$0`, unmocked): a rejected cross-site browser lead beside a same-site write.
 *   - clean twin: the same-site `state_delta` (HTTP readback or DB sensor) or served read never promotes the lead to
 *     Tier 2, whoever reads the change back; every wire refusal still holds;
 *   - TP twin: the same wire under a cross-tenant write claim, read back by the object's owner, stays a live effect.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { routeEffectPlaneOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { selectionClassOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import {
  thinWireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'

const BROWSER_ORACLES = [
  'browser_csrf',
  'browser_clickjacking',
  'browser_cswsh',
  'browser_sso',
] as const

const PERSONAS = [
  { handle: 'member-a', tenantRef: 'tenant-a', role: 'member' },
  { handle: 'owner-b', tenantRef: 'tenant-b', role: 'member' },
]

/** SYNTHETIC: a DB sensor that bracketed the probe cleanly and saw no row change. */
const SENSOR_SAW_NOOP: SealedEffectSource = {
  runId: 'run',
  port: {
    kind: 'bound',
    effectForProbe: (_runId, probeExchangeId) => ({
      kind: 'db_row_noop',
      probeExchangeId,
      plane: 'db_row',
      custody: 'bracketed_clean',
      captureIntegrity: 'complete',
      attestationSha256: 'e'.repeat(64),
    }),
  },
}

type Reader = 'member-a' | 'owner-b'

const readOf = (exchangeId: string, seq: number, theme: string, reader: Reader): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://127.0.0.1:4000',
  method: 'GET',
  path: '/fixture-b/prefs/41',
  requestHeaders: {},
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: 41, theme }),
  actorPersona: reader,
  actorTenant: reader === 'member-a' ? 'tenant-a' : 'tenant-b',
})

/** SYNTHETIC: `member-a` sends one same-site `PUT`, between two reads of the object by `reader`. */
function sameSiteWrite(
  oracle: string,
  reader: Reader,
  answer: Partial<KisFact> = {},
): { readonly snapshot: KernelInputSnapshotV1; readonly probe: KisFact } {
  const probe: KisFact = {
    ...readOf('probe', 2, 'midnight', 'member-a'),
    method: 'PUT',
    requestHeaders: {
      'content-type': 'application/json',
      origin: 'http://127.0.0.1:4000',
      'sec-fetch-site': 'same-origin',
    },
    requestBody: { theme: 'midnight' },
    ...answer,
  }
  const snapshot = captureHostGapSnapshot(
    {
      oracle,
      reasonCode: 'host_gap',
      reason: 'host rejected the round',
      missingFact: null,
      facts: [
        readOf('before', 1, 'daylight', reader),
        probe,
        readOf('after', 3, 'midnight', reader),
      ],
      claims: {
        probe: 'probe',
        before: 'before',
        after: 'after',
        anonControls: [],
        controls: [],
        transcript: ['before', 'probe', 'after'],
      },
      canaries: [],
    },
    { personas: PERSONAS },
  )
  return { snapshot, probe }
}

describe('clean twin: a same-site effect is no cross-site browser effect', () => {
  for (const oracle of BROWSER_ORACLES) {
    test(`${oracle}: a same-site state_delta alone never promotes to Tier 2`, () => {
      assert.equal(routeEffectPlaneOf(oracle), 'cross_site_boundary')
      for (const reader of ['member-a', 'owner-b'] as const)
        for (const effects of [WIRE_ONLY, SENSOR_SAW_MUTATION]) {
          const s = thinWireEffectOf(sameSiteWrite(oracle, reader).snapshot, effects)
          assert.ok(s.kind === 'source_only', `${reader}: ${s.kind}`)
          const { witness } = s
          assert.deepEqual(witness, { kind: 'served_only', probeExchangeId: 'probe', status: 200 })
        }
    })

    test(`${oracle}: the delta does not select the rejected attempt as a control gap`, () => {
      const { snapshot, probe } = sameSiteWrite(oracle, 'owner-b')
      assert.equal(
        selectionClassOf(snapshot, probe, 'flash_suppliable', 'missing_anon'),
        'flash_suppliable',
      )
    })

    test(`${oracle}: a same-site served read never promotes to Tier 2`, () => {
      const read = { method: 'GET', requestBody: undefined } as const
      const s = thinWireEffectOf(sameSiteWrite(oracle, 'owner-b', read).snapshot, WIRE_ONLY)
      assert.notEqual(s.kind, 'live_effect')
    })

    test(`${oracle}: the plane lifts no refusal`, () => {
      const denied = thinWireEffectOf(
        sameSiteWrite(oracle, 'member-a', { status: 403 }).snapshot,
        WIRE_ONLY,
      )
      assert.ok(denied.kind === 'refused' && denied.reason === 'probe_not_served')
      const { snapshot } = sameSiteWrite(oracle, 'member-a', { requestBody: { theme: 'unseen' } })
      const noop = thinWireEffectOf(snapshot, SENSOR_SAW_NOOP)
      // A readback that moved without the probe's value proves no write, so the sensor's no-op stands.
      assert.ok(noop.kind === 'refused' && noop.reason === 'db_sensor_confirmed_noop')
    })
  }
})

test('TP twin: a cross-tenant write its owner reads back still promotes to Tier 2', () => {
  for (const oracle of ['cross_tenant_write', 'tenancy_canary']) {
    assert.equal(routeEffectPlaneOf(oracle), 'state')
    const { snapshot, probe } = sameSiteWrite(oracle, 'owner-b')
    const s = thinWireEffectOf(snapshot, WIRE_ONLY)
    assert.ok(s.kind === 'live_effect' && s.effect.kind === 'state_delta', oracle)
    assert.deepEqual(s.effect.changed, ['.theme'])
    assert.equal(
      selectionClassOf(snapshot, probe, 'flash_suppliable', 'missing_anon'),
      'control_gap',
    )
  }
})
