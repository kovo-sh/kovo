/**
 * Rung-1 (<5s, `$0`, no network) pins for the typed `missing_role_restriction_premise` facts (c74 M1):
 *   - write-denial witnesses dedupe into `METHOD <path template>` routes;
 *   - the RBAC settlement hands the same facts it renders into its hint (`facts` beside `hint`), so the
 *     `ProveRejectionDiff` witness and the hint never disagree.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { BoundKernel } from '../src/server/kernel/index.ts'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  settleProveIntraTenantRbac,
  writeDenialFactsOf,
} from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RolePremiseGapFacts } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { NO_SMALL_DOMAIN_K6, NO_WIRE_AUTH_CUSTODY } from './helpers/prove-host-test-ports.ts'

const CODE = 'missing_role_restriction_premise'

const gap = (over: Partial<RolePremiseGapFacts>): RolePremiseGapFacts => ({
  kind: 'role_premise_gap',
  probeMethod: 'PATCH',
  probePath: '/api/boards/:id',
  probePersona: 'staff',
  denialWitnessCount: 1,
  unresolved: null,
  writeDenialWitnesses: 0,
  writeDenialRoutes: [],
  autoGuardUnresolved: null,
  peerPivot: null,
  ...over,
})

const ledger = [
  { method: 'DELETE', pathAndQuery: '/api/project/1/keys/2' },
  { method: 'delete', pathAndQuery: '/api/project/7/keys/9?x=1' },
  { method: 'POST', pathAndQuery: '/api/project/1/users' },
  { method: 'GET', pathAndQuery: '/api/project/1/keys' },
]

describe('write-denial facts', () => {
  it('write-denial facts dedupe state-changing witnesses into METHOD <path template>', () => {
    assert.deepEqual(writeDenialFactsOf(ledger), {
      writeDenialWitnesses: 3,
      writeDenialRoutes: ['DELETE /api/project/:id/keys/:id', 'POST /api/project/:id/users'],
    })
  })
})

describe('the RBAC settlement hands the facts its hint renders', () => {
  const exchange = (exchangeId: string, actorPersona: string, seq: number, roleTag: string) =>
    ({
      origin: 'http://127.0.0.1:9',
      method: 'PUT',
      path: '/api/boards/7',
      pathAndQuery: '/api/boards/7',
      query: {},
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"id":"7"}',
      responseJson: { id: '7' },
      actorTenant: 'tenant-a',
      actorRole: null,
      credentialFingerprint: `fp-${actorPersona}`,
      usedHandles: [],
      exchangeId,
      seq,
      actorPersona,
      roleTag,
    }) as unknown as RecordedProveExchange
  const personas = [
    { id: 'lead', tenant: 'tenant-a', role: 'owner' },
    { id: 'staff', tenant: 'tenant-a', role: 'member' },
  ]
  const unguarded: ProveGuardAnchorPort = {
    kind: 'mounted',
    verify: () => ({ verified: false, reason: 'unused' }),
    resolve: () => ({ kind: 'unresolved', reason: 'no_verified_route_guard' }),
    list: () => [],
  }
  const kernel = {
    evaluateIntraTenantRbac: () => ({
      confirmed: false,
      rejectedBy: CODE,
      reason: 'explicit role premise required',
      oracleId: 'intra_tenant_rbac',
    }),
  } as unknown as BoundKernel

  it('missing premise: typed facts beside the hint', async () => {
    const out = await settleProveIntraTenantRbac(
      {
        kernel,
        personas,
        personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
        ensureAnonControl: async () => undefined,
        guardAnchors: unguarded,
        scriptGuardAnchor: null,
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
        onCounter: () => undefined,
        hostOrder: () => ({ sentOrder: null, doneOrder: null }),
        factLogSeqOf: () => null,
        memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      [exchange('c', 'lead', 1, 'privilegedControl'), exchange('p', 'staff', 2, 'probe')],
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      undefined,
    )
    assert.equal(out.reasonCode, CODE, JSON.stringify(out))
    assert.deepEqual(
      out.facts,
      gap({
        probeMethod: 'PUT',
        denialWitnessCount: 0,
        autoGuardUnresolved: 'no_verified_route_guard',
      }),
    )
    assert.match(
      out.hint ?? '',
      /probe=PUT \/api\/boards\/:id status=200 typedDenial=false denialWitnessCount=0 writeDenialWitnesses=0/,
    )
    assert.match(out.hint ?? '', / auto_guard_anchor_unresolved=no_verified_route_guard/)
  })
})
