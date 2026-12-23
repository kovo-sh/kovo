/**
 * pmr-3539659d25d4: a causal capsule persists under the one `causal_authz` tag, so every oracle-scoped Tier 2 check
 * reads the capsule's family-aware identity (`kisOracleIdentityOf`), never the raw tag. A causal `intra_tenant_rbac`
 * GET with no host-minted restricted canary is refused exactly like its exchange-family spelling, and its RBAC
 * controls must sit on the probe's own operation; a non-RBAC causal family keeps the generic anchor path.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  checkTier2WireGate,
  type Tier2WireGateResult,
} from '../src/server/verify/policy-corroboration/wire-gate.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_CAUSAL_SCHEMA_VERSION } from '../src/server/verify/replay/kis-causal-capsule-upcast.ts'
import { KIS_CAUSAL_ORACLE } from '../src/server/verify/replay/kis-causal-capsule.ts'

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

const refused = (r: Tier2WireGateResult, reason: string, detail: string): void => {
  assert.equal(r.ok, false, JSON.stringify(r))
  if (!r.ok) {
    assert.equal(r.reason, reason)
    assert.ok(r.detail.includes(detail), r.detail)
  }
}

test('a causal capsule speaks for its family, every other capsule for its persisted oracle', () => {
  const s = causalSnapshot('intra_tenant_rbac', [], {})
  assert.equal(s.oracle, KIS_CAUSAL_ORACLE)
  assert.equal(kisOracleIdentityOf(s), 'intra_tenant_rbac')
  const exchange = { ...s, schemaVersion: 1, oracle: 'access_control', causal: undefined }
  assert.equal(kisOracleIdentityOf(exchange as unknown as KernelInputSnapshotV1), 'access_control')
})

test('a canary-less causal intra_tenant_rbac GET with a distinct-principal 2xx anchor is refused', () => {
  const s = causalSnapshot(
    'intra_tenant_rbac',
    [fact('p', 'GET', REPORTS, 'viewer', 200), fact('a', 'GET', REPORTS, 'admin', 200)],
    { anchor: 'a' },
  )
  refused(
    checkTier2WireGate(s, 'not_observed'),
    'wire_read_lacks_counterparty_data',
    'intra_tenant_rbac read without a host-minted restricted counterparty canary',
  )
})

test('a causal intra_tenant_rbac control on another operation is refused control_operation_mismatch', () => {
  const s = causalSnapshot(
    'intra_tenant_rbac',
    [
      fact('p', 'DELETE', `${REPORTS}/1`, 'viewer', 200),
      fact('c', 'DELETE', '/api/v1/users/9', 'member', 403),
    ],
    { controls: ['c'] },
  )
  refused(
    checkTier2WireGate(s, 'not_observed'),
    'control_operation_mismatch',
    'is not the probe operation',
  )
})

test('clean twin: a non-RBAC causal family keeps the generic distinct-principal anchor read path', () => {
  const s = causalSnapshot(
    'missing_authentication',
    [fact('p', 'GET', REPORTS, 'viewer', 200), fact('a', 'GET', REPORTS, 'admin', 200)],
    { anchor: 'a' },
  )
  const r = checkTier2WireGate(s, 'not_observed')
  assert.ok(r.ok || !r.detail.includes('restricted counterparty canary'), JSON.stringify(r))
})
