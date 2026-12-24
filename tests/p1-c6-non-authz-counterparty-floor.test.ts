/**
 * The counterparty-witness floor (`thin-wire-effect.ts` `isUnwitnessedRead`) is scoped like the anonymous-public veto
 * (`anonVetoScopeOf`): a non-authz claim never rests on another principal's data, so a mint-less disclosure stays
 * reviewable, while the same read under an access-control / tenancy claim is still refused (rung 1, `$0`, unmocked).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { anonVetoScopeOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const BODY = { id: 41, state: 'archived', title: 'quarterly-notes' }
const PROBE: KisFact = {
  exchangeId: 'prb',
  seq: 1,
  origin: 'http://app-a.test',
  method: 'GET',
  path: '/api/items/41',
  status: 200,
  responseBody: JSON.stringify(BODY),
  responseJson: BODY,
  actorPersona: 'member_a',
  actorTenant: 'tenant-a',
  actorRole: 'member',
  isAnonymous: false,
}

const hostGap = (oracle: string): KernelInputSnapshotV1 =>
  captureHostGapSnapshot({
    oracle,
    reasonCode: 'host_gap',
    reason: 'the round reached no kernel oracle',
    missingFact: null,
    facts: [PROBE],
    claims: { probe: 'prb', anonControls: [], controls: [], transcript: null },
    canaries: [],
  })

const settle = (s: KernelInputSnapshotV1): string => {
  const r = thinWireEffectOf(s, WIRE_ONLY)
  return r.kind === 'refused' ? r.reason : r.kind === 'live_effect' ? r.effect.kind : r.kind
}

test('a non-authz claim with a mint-less disclosure is not refused for lacking a counterparty', () => {
  const s = hostGap('protocol_state')
  assert.equal(anonVetoScopeOf(s), 'non_authz')
  assert.equal(settle(s), 'disclosure')
})

test('clean twin: the same mint-less read under a tenancy claim keeps the counterparty floor', () => {
  const s = hostGap('tenancy_canary')
  assert.equal(anonVetoScopeOf(s), 'access_control_or_tenancy')
  assert.equal(settle(s), 'wire_read_lacks_counterparty_data')
})
