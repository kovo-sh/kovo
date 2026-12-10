/**
 * C32 W1 pre-swarm class guards (hermetic, < 1s):
 *   - the registered stage deadline clamps only the concurrent stage to its hard ceiling;
 *   - every unconfirmed differential anomaly becomes a dossier + lead, including anomalies a deadline-cut
 *     confirmation never reached (already-settled anomalies are not duplicated).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { resolvePreSwarmStageDeadlines } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import {
  AUTORIZE_UNREACHED_REJECTION,
  autorizeDifferentialLeads,
  unreachedAnomalyDossiers,
} from '../src/server/engine/autorize-handoff.ts'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'

const ORIGIN = 'https://plane1-deadline.example.test'

describe('pre-swarm hard stage deadline', () => {
  it('clamps only the concurrent stage to the hard ceiling', () => {
    assert.deepEqual(resolvePreSwarmStageDeadlines(900_000, true), { stageMs: 120_000 })
    assert.deepEqual(resolvePreSwarmStageDeadlines(400, true), { stageMs: 400 })
    assert.deepEqual(resolvePreSwarmStageDeadlines(900_000, false), { stageMs: 900_000 })
    assert.equal(
      resolvePreSwarmStageDeadlines(Number.POSITIVE_INFINITY, false).stageMs,
      Number.POSITIVE_INFINITY,
    )
  })
})

// Only the identity + arm fields the dossier/lead primitives read (observations are irrelevant to them).
const anomaly = (captureId: string, kind: AutorizeAnomaly['kind']): AutorizeAnomaly =>
  ({
    kind,
    captureId,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: `/api/notes/${captureId}`,
    pathTemplate: '/api/notes/:id',
    transport: 'rest',
    operationKey: 'GET /api/notes/:id',
    isMutation: false,
    ownerPersona: 'owner-a',
    victimTenant: 'org-a',
    attackerPersona: 'member-b',
    attackerTenant: 'org-b',
    attackerRole: 'member',
    hostExchangeIds: {
      owner: `ex-o-${captureId}`,
      variant: `ex-v-${captureId}`,
      anon: `ex-n-${captureId}`,
    },
  }) as unknown as AutorizeAnomaly

describe('Plane-1 differential leads', () => {
  it('an anomaly the confirmation stage never reached still becomes a dossier + lead', () => {
    const reached = unreachedAnomalyDossiers([anomaly('c1', 'ANOMALY_CROSS_TENANT_READ')], [])
    const all = unreachedAnomalyDossiers(
      [anomaly('c1', 'ANOMALY_CROSS_TENANT_READ'), anomaly('c2', 'ANOMALY_INTRA_TENANT_RBAC')],
      reached,
    )
    assert.equal(all.length, 1, 'already-settled anomalies are not duplicated')
    assert.equal(all[0]?.rejectedBy, AUTORIZE_UNREACHED_REJECTION)
    assert.deepEqual(all[0]?.armExchangeIds, {
      owner: 'ex-o-c2',
      probe: 'ex-v-c2',
      anon: 'ex-n-c2',
      attackerBaseline: null,
    })
    const leads = autorizeDifferentialLeads([...reached, ...all])
    assert.deepEqual(
      leads.map(l => [l.vulnClass, l.targetOracle, l.operationKey]),
      [
        ['cross_tenant_data_access', 'authz', 'GET /api/notes/:id'],
        ['bfla', 'authz', 'GET /api/notes/:id'],
      ],
    )
    assert.equal(autorizeDifferentialLeads([{ ...reached[0]!, status: 'confirmed' }]).length, 0)
  })
})
