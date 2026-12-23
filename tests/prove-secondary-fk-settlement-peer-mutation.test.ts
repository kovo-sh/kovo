/**
 * pmr-d70202f5c4bf: a `secondary_fk_write` round whose FK anchor is an equal-rank same-tenant teammate must bind the
 * probe's transmitted mutation mint. No seed owner mint exists on this path (the anchor's 2xx response named the
 * victim id), so the peer owner is the attested anchor exchange itself; without it the kernel input carried no
 * `mutationCanary` and admission always settled `mutation_canary_missing_or_weak`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  planSecondaryFkSettlement,
  type SecondaryFkBindingRejection,
  type SecondaryFkSettlementPlan,
} from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import type { ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const ID = '7f3c2a1e-9b4d-4e8a-a1c2-3d4e5f6a7b8c'
const MUT = 'm'.repeat(32)

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: over.responseJson === undefined ? '' : JSON.stringify(over.responseJson),
  responseJson: undefined,
  actorPersona: 'anonymous',
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})

const anchorOf = (role: string): RecordedProveExchange =>
  ex({
    exchangeId: 'anchor',
    seq: 1,
    method: 'POST',
    path: '/api/folders',
    roleTag: 'victimSetup',
    status: 201,
    responseJson: { id: ID },
    actorPersona: 'user_b',
    actorTenant: 'org-1',
    actorRole: role,
    credentialFingerprint: 'fp-b',
  })
const probe = ex({
  exchangeId: 'probe',
  seq: 2,
  method: 'POST',
  path: '/api/notes',
  roleTag: 'probe',
  status: 201,
  requestJson: { folder_id: ID, title: MUT },
  actorPersona: 'user_a',
  actorTenant: 'org-1',
  actorRole: 'member',
  credentialFingerprint: 'fp-a',
  usedHandles: ['h-mut'],
})

function planFor(anchorRole: string): SecondaryFkSettlementPlan | SecondaryFkBindingRejection {
  const canaries: ProveCanaryMint[] = [{ handle: 'h-mut', kind: 'mutationCanary', plaintext: MUT }]
  return planSecondaryFkSettlement({
    credentialCustodyOf: hopCustody,
    exchanges: [anchorOf(anchorRole), probe],
    canaries,
    adopted: [{ exchangeId: 'anchor', value: ID, pointer: '/id' }],
    fkLeafPath: ['folder_id'],
  })
}

describe('secondary_fk_write: a same-tenant peer anchor binds the mutation canary', () => {
  it('an equal-rank teammate anchor yields mutationCanary + attacker_mutation + peerIsolation', () => {
    const plan = planFor('member')
    assert.ok('kernelInput' in plan, JSON.stringify(plan))
    const input = plan.kernelInput([], { kind: 'single_worker_transcript', reason: 'unit' })
    assert.equal(input.mutationCanary, MUT)
    assert.equal(input.peerIsolation, true)
    const mutation = input.hostMintLedger.find(m => m.purpose === 'attacker_mutation')
    assert.equal(mutation?.ownerPersona, 'user_a')
    assert.equal(mutation?.mintedInExchangeId, 'probe')
  })

  it('an elevated same-tenant anchor stays refused (no peer relation, no mutation bind)', () => {
    const plan = planFor('admin')
    assert.ok(!('kernelInput' in plan))
    assert.equal(plan.reasonCode, 'same_tenant_non_peer_probe')
  })
})
