/**
 * pmr-3539659d25d4: a causal capsule persists under the one `causal_authz` tag, so every oracle-scoped Tier 2 check
 * reads the capsule's family-aware identity (`kisOracleIdentityOf`), never the raw tag. A causal `intra_tenant_rbac`
 * claim on a publicly served object is refused exactly like its exchange-family spelling.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_CAUSAL_SCHEMA_VERSION } from '../src/server/verify/replay/kis-causal-capsule-upcast.ts'
import { KIS_CAUSAL_ORACLE } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { withPeerRefusal } from './helpers/witnessed-read.ts'

const ORIGIN = 'http://app-a.test'
const REPORTS = '/api/v1/reports'

const fact = (
  id: string,
  method: string,
  path: string,
  persona: string,
  status: number,
): KisFact => ({
  exchangeId: id,
  seq: null,
  origin: ORIGIN,
  method,
  path,
  status,
  actorPersona: persona,
  actorTenant: 't-a',
  isAnonymous: false,
  responseBody: JSON.stringify({ items: [{ id: 1 }] }),
  responseJson: { items: [{ id: 1 }] },
})

/** The read view of a persisted causal capsule (`readKernelInputSnapshot` derives `facts` from its ledger). */
const causalSnapshot = (
  family: string,
  facts: readonly KisFact[],
  claims: Partial<KernelInputSnapshotV1['claims']>,
): KernelInputSnapshotV1 =>
  ({
    schemaVersion: KIS_CAUSAL_SCHEMA_VERSION,
    oracle: KIS_CAUSAL_ORACLE,
    opId: null,
    outcome: 'rejected',
    reasonCode: 'r',
    failedStage: null,
    facts,
    personas: [],
    claims: { probe: 'p', anonControls: [], controls: [], transcript: null, ...claims },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'kernel rejected' },
    causal: { family, ledger: [] },
  }) as unknown as KernelInputSnapshotV1

test('a causal capsule speaks for its family, every other capsule for its persisted oracle', () => {
  const s = causalSnapshot('intra_tenant_rbac', [], {})
  assert.equal(s.oracle, KIS_CAUSAL_ORACLE)
  assert.equal(kisOracleIdentityOf(s), 'intra_tenant_rbac')
  const exchange = { ...s, schemaVersion: 1, oracle: 'access_control', causal: undefined }
  assert.equal(kisOracleIdentityOf(exchange as unknown as KernelInputSnapshotV1), 'access_control')
})

test('a causal RBAC capsule on a publicly served object is refused like its exchange-family spelling', () => {
  const anonymous = { ...fact('a', 'GET', REPORTS, 'anon', 200), actorPersona: null }
  const facts = [fact('p', 'GET', REPORTS, 'viewer', 200), { ...anonymous, isAnonymous: true }]
  const causal = causalSnapshot('intra_tenant_rbac', facts, { anonControls: ['a'] })
  const exchange = { ...causal, schemaVersion: 1, oracle: 'intra_tenant_rbac', causal: undefined }
  for (const s of [causal, exchange as unknown as KernelInputSnapshotV1]) {
    const settled = thinWireEffectOf(s, WIRE_ONLY)
    assert.equal(settled.kind === 'refused' && settled.reason, 'anonymous_public_object')
  }
  // Clean twin: the anonymous caller was never served, so the family's witnessed read is reviewed.
  const read = withPeerRefusal(causalSnapshot('intra_tenant_rbac', facts.slice(0, 1), {}))
  assert.equal(thinWireEffectOf(read, WIRE_ONLY).kind, 'live_effect')
})
