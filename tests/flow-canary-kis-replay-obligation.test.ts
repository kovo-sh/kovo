/**
 * pmr-3c494dcdf11c: the offline KIS replay (`evaluateSnapshot`) must carry a flow-canary host-order reject's typed
 * `obligation_arm` citation (the frozen `Before` UNSAT diff), exactly as it carries tenancy / RBAC citations.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { evaluateFlowCanary } from '../src/server/kernel/oracles/flow-canary.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  hydrateFlowCanaryInput,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const CANARY = 'Qx7Zk2Vb9Wm4Np8Rt3Ys'
const ORIGIN = 'http://127.0.0.1:4400'

function snapshot(mintedSeq: number): KernelInputSnapshotV1 {
  const fact = (f: Omit<KisFact, 'origin' | 'requestHeaders'>): KisFact => ({
    origin: ORIGIN,
    requestHeaders: { accept: 'application/json' },
    ...f,
  })
  const facts: KisFact[] = [
    fact({
      exchangeId: 'seed',
      seq: 2,
      method: 'POST',
      path: '/api/notes',
      requestBody: `{"body":"${CANARY}"}`,
      status: 201,
      responseBody: '{"id":"n1"}',
      actorPersona: 'alice',
      actorTenant: 'org-a',
    }),
    fact({
      exchangeId: 'probe',
      seq: 3,
      method: 'GET',
      path: '/api/notes/n1',
      requestBody: '',
      status: 200,
      responseBody: `{"id":"n1","body":"${CANARY}"}`,
      actorPersona: 'mallory',
      actorTenant: 'org-b',
    }),
    fact({
      exchangeId: 'anon',
      seq: 4,
      method: 'GET',
      path: '/api/notes/n1',
      requestBody: '',
      status: 401,
      responseBody: '{"error":"authentication_required"}',
      actorPersona: 'anon',
      actorTenant: null,
      isAnonymous: true,
    }),
  ]
  return {
    schemaVersion: 1,
    oracle: 'flow_canary',
    opId: 'GET /api/notes/:id',
    outcome: 'rejected',
    reasonCode: null,
    failedStage: null,
    facts,
    personas: [
      { handle: 'alice', tenantRef: 'org-a', role: 'owner' },
      { handle: 'mallory', tenantRef: 'org-b', role: 'owner' },
      { handle: 'anon', tenantRef: null, role: null },
    ],
    canaries: [
      {
        value: CANARY,
        purpose: 'tenancy_seed',
        ownerPersona: 'alice',
        ownerTenant: 'org-a',
        mintedInExchangeId: null,
        mintedSeq,
      },
    ],
    policyPremise: null,
    claims: {
      probe: 'probe',
      anchor: 'seed',
      anonControls: ['anon'],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
      victimCanary: CANARY,
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: '' },
  }
}

test('KIS replay: a flow-canary seq_order reject keeps the unmet Before leg citation', () => {
  const late = snapshot(5) // canary minted after the seed write: `mint < seed` is unmet.
  const live = evaluateFlowCanary(hydrateFlowCanaryInput(late))
  assert.equal(live.reasonCode, 'seq_order')
  assert.ok(live.obligation, 'kernel reject carries its Before UNSAT diff')
  const replay = evaluateSnapshot(late)
  assert.ok(replay)
  assert.equal(replay.confirmed, false)
  assert.equal(replay.reasonCode, 'seq_order')
  assert.deepEqual(replay.citations, live.obligation.citations)
  assert.equal(replay.citations?.role, 'obligation_arm')
  assert.ok(replay.citations?.exchangeIds.includes('seed'))
})

test('KIS replay: a confirmed flow-canary snapshot carries no reject citation', () => {
  const replay = evaluateSnapshot(snapshot(1))
  assert.ok(replay)
  assert.equal(replay.confirmed, true, replay.reason)
  assert.equal('citations' in replay, false)
})
