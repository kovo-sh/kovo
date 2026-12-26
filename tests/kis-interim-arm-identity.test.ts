/** Arm-Identity W1 interim: only a capsule whose every arm is the interim stamp is read as its pre-W1 live input. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isMintedPreW1ArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { asLiveInterimCapsule } from './helpers/kis-interim-arm-identity.ts'

const UNBOUND = { kind: 'unattested', reason: 'fact_log_unbound' }

const capsule = (arms: readonly unknown[], stamp: object = { armIdentitySchemaVersion: 1 }) =>
  ({
    schemaVersion: 1,
    ...stamp,
    oracle: 'tenancy_canary',
    facts: arms.map((armIdentity, i) => ({
      exchangeId: `ex-${i}`,
      seq: i,
      origin: 'http://app-a.test',
      method: 'GET',
      path: '/',
      status: 200,
      actorPersona: null,
      actorTenant: null,
      armIdentity,
    })),
    personas: [],
    canaries: [],
    claims: { probe: 'ex-0', anonControls: [], controls: [], transcript: null },
    verdict: { confirmed: true },
  }) as unknown as KernelInputSnapshotV1

const armsOf = (s: KernelInputSnapshotV1) =>
  s.facts.map(f => (f as { armIdentity?: unknown }).armIdentity)

test('an all-interim capsule reads as pre-W1, and the recorded one is left untouched', () => {
  const recorded = capsule([UNBOUND, UNBOUND])
  const live = asLiveInterimCapsule(recorded)
  assert.equal(live.armIdentitySchemaVersion, undefined)
  assert.ok(armsOf(live).every(isMintedPreW1ArmIdentity))
  assert.equal(recorded.armIdentitySchemaVersion, 1)
  assert.deepEqual(armsOf(recorded), [UNBOUND, UNBOUND])
})

test('a capsule with any attested or otherwise unattested arm is never normalized', () => {
  const others = [
    { kind: 'attested' },
    { kind: 'unattested', reason: 'truncated' },
    { kind: 'unattested', reason: 'malformed_record' },
    { kind: 'unattested', reason: 'header_parse_failed' },
    undefined,
    null,
  ]
  for (const other of others) {
    for (const arms of [[other], [UNBOUND, other]]) {
      const recorded = capsule(arms)
      assert.equal(asLiveInterimCapsule(recorded), recorded, JSON.stringify(arms))
    }
  }
  for (const recorded of [capsule([]), capsule([UNBOUND], {})])
    assert.equal(asLiveInterimCapsule(recorded), recorded)
})
