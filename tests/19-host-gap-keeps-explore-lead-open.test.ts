/**
 * P1-19 Rung-1 (<1s, `$0`, no network): a round-close `custody: 'host_gap'` capsule (a round the host rejected before
 * any kernel oracle ran) never counts as a judged prove attempt, so it never suppresses the operation's
 * `explore_unproved` lead.
 *   TP   explore hit + host-gap capsule on the same operation: `attemptedOperations` stays empty, the lead admits;
 *   TRAP the kernel-sealed twin (same reject code, same wire facts, no host custody) still settles the operation and
 *        the explore lead drops as `operation_prove_attempted` (unchanged).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { selectUnprovedExploreLeads } from '../src/server/verify/leads/explore-lead-admission.ts'
import { createWireLeadAccumulator } from '../src/server/verify/leads/lead-admission.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { wireSummariesOf, type RecordedRow } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CODE = 'causal_write_unarmed'

const fact = (
  exchangeId: string,
  seq: number,
  persona: string | null,
  status: number,
): KisFact => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/orgs/5/members',
  status,
  actorPersona: persona,
  actorTenant: persona ? 'tenant-a' : null,
  actorRole: persona ? 'member' : null,
  isAnonymous: persona === null,
})
const FACTS = [fact('prb', 1, 'member_a', 200), fact('anon', 2, null, 401)]
const CLAIMS = { probe: 'prb', anonControls: ['anon'], controls: [], transcript: null }

const hostGap = (): KernelInputSnapshotV1 =>
  captureHostGapSnapshot({
    oracle: 'protocol_state',
    reasonCode: CODE,
    reason: 'the round reached no kernel oracle',
    missingFact: null,
    facts: FACTS,
    claims: CLAIMS,
    canaries: [],
  })

/** The same rejected round, sealed by a kernel oracle (no host custody tag). */
const kernelSealed = (): KernelInputSnapshotV1 => {
  const { custody: _custody, ...rest } = hostGap() as KernelInputSnapshotV1 & { custody?: string }
  return rest as KernelInputSnapshotV1
}

let n = 0
const ex = (persona: string | null, status: number, path: string): RecordedRow => ({
  id: `bx-${++n}`,
  origin: ORIGIN,
  finalOrigin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  personaHandle: persona,
  status,
})
const EXPLORE: readonly RecordedRow[] = [
  ex('admin_a', 200, '/api/admin/users'),
  ex('member_a', 403, '/api/admin/users'),
  ex('member_a', 200, '/api/orgs/5/members'),
  ex('member_b', 403, '/api/orgs/5/members'),
]

const intake = (snapshot: KernelInputSnapshotV1) => {
  const acc = createWireLeadAccumulator()
  acc.add({ id: 'kis-1', snapshot })
  const attempted = acc.attemptedOperations()
  return {
    attempted,
    ...selectUnprovedExploreLeads({ rows: wireSummariesOf(EXPLORE), attempted, confirmed: [] }),
  }
}

test('TP: a host_gap capsule settles no attempt and keeps the explore_unproved lead open', () => {
  const { attempted, leads, drops } = intake(hostGap())
  assert.deepEqual(attempted, [])
  assert.equal(drops.get('operation_prove_attempted'), undefined)
  assert.deepEqual(
    leads.map(l => l.operationKey),
    ['GET /api/orgs/:id/members'],
  )
})

test('TRAP: the kernel-sealed twin still settles the operation and drops the explore lead', () => {
  const { attempted, leads, drops } = intake(kernelSealed())
  assert.deepEqual(attempted, [{ origin: ORIGIN, operationKey: 'GET /api/orgs/:id/members' }])
  assert.deepEqual(leads, [])
  assert.equal(drops.get('operation_prove_attempted'), 1)
})
