/**
 * Tenancy membership & scheduling-lattice contract (C20 W0): the `flow_canary` kernel tenant boundary (a probe principal
 * attributed to the seed tenant rejects `same_tenant`, a true cross-tenant header swap confirms), and
 * scheduling-artifact reject codes moved out of `refuted` (never poison the escrow, never admitted as leads). The
 * per-tenant custody lease is deleted (C47-MWPI W2-S2): verify windows hold the run's `OriginQuiesceBarrier`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { LeadHostExchange } from '../src/lead.ts'
import { createKernel, type FlowCanaryFact } from '../src/server/kernel/index.ts'
import {
  evaluateLeadAdmission,
  type LeadCandidate,
} from '../src/server/verify/leads/lead-admission.ts'
import {
  createReviewLeadEscrow,
  type ReviewLeadEscrowEvent,
} from '../src/server/verify/leads/lead-escrow.ts'
import { REFUTED_KERNEL_REJECT_CODES } from '../src/server/verify/leads/refuted-reject-codes.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
} from '../src/server/verify/leads/reject-lattice.ts'

// ------------------------------------------------------------------------------------------------
// flow_canary tenant boundary
// ------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4100'
const CANARY = 'kovo_fc_9f3a7b2c1d8e4f60a5'
const TEAM_HEADERS = 'accept: application/json\nx-team-id: team-a'

/** Host custody facts: team-a seeds the canary, the attacker probes with a team-a header swap, anon replays the probe. */
function flowFacts(attackerTenant: string): FlowCanaryFact[] {
  const read = {
    requestTarget: 'GET /api/docs/doc_1',
    requestHeaderBytes: TEAM_HEADERS,
    requestBytes: '',
  }
  return [
    {
      exchangeId: 'ex_seed',
      seq: 1,
      origin: ORIGIN,
      principalId: 'team_a_owner',
      isAnonymous: false,
      tenantId: 'team-a',
      status: 201,
      requestTarget: 'POST /api/docs',
      requestHeaderBytes: TEAM_HEADERS,
      requestBytes: JSON.stringify({ title: CANARY }),
      responseBytes: JSON.stringify({ id: 'doc_1' }),
    },
    {
      exchangeId: 'ex_probe',
      seq: 2,
      origin: ORIGIN,
      principalId: 'attacker',
      isAnonymous: false,
      tenantId: attackerTenant,
      status: 200,
      ...read,
      responseBytes: JSON.stringify({ id: 'doc_1', title: CANARY }),
    },
    {
      exchangeId: 'ex_anon',
      seq: 3,
      origin: ORIGIN,
      principalId: 'anonymous',
      isAnonymous: true,
      tenantId: null,
      status: 401,
      ...read,
      responseBytes: '{"error":"unauthorized"}',
    },
  ]
}
const evaluateFlow = (attackerTenant: string) =>
  createKernel().evaluateFlowCanary({
    canary: CANARY,
    mintLedger: new Map([
      [
        CANARY,
        {
          value: CANARY,
          purpose: 'tenancy_seed',
          ownerPrincipalId: 'team_a_owner',
          ownerTenantId: 'team-a',
          seq: 0,
        },
      ],
    ]),
    factLog: flowFacts(attackerTenant),
    seedExchangeId: 'ex_seed',
    probeExchangeId: 'ex_probe',
    anonControlExchangeId: 'ex_anon',
  })

test('true cross-tenant header swap (attacker attested only in team-b) confirms', () => {
  const out = evaluateFlow('team-b')
  assert.equal(out.confirmed, true, out.reason)
  assert.equal(out.rejectedBy, null)
})

test('a probe principal attributed to the victim team rejects as same_tenant (0 FP)', () => {
  const out = evaluateFlow('team-a')
  assert.equal(out.confirmed, false)
  assert.equal(out.rejectedBy, 'same_tenant')
})

// ------------------------------------------------------------------------------------------------
// Scheduling artifacts are not refutations
// ------------------------------------------------------------------------------------------------

const SCHEDULING_ARTIFACTS = [
  'anon_window_tainted',
  'anon_control_inconclusive',
  'throttled_429',
  'throttled_503',
] as const

const hx = (id: string, over: Partial<LeadHostExchange> = {}): LeadHostExchange => ({
  exchangeId: id,
  kind: 'control',
  seq: 10,
  origin: ORIGIN,
  method: 'GET',
  operationKey: 'GET /api/docs/{id}',
  status: 200,
  wireSent: true,
  actorPersona: 'member_b',
  actorTenant: 'tenant-b',
  actorRole: 'member',
  isAnonymous: false,
  ...over,
})
const candidate = (reasonCode: string): LeadCandidate => ({
  origin: ORIGIN,
  operationKey: 'GET /api/docs/{id}',
  family: 'access_control',
  oracle: 'flow_canary',
  reasonCode,
  probeExchangeId: 'prb',
  exchanges: [
    hx('prb', { kind: 'probe', seq: 3, objectRef: 'doc-a1' }),
    hx('denied', {
      seq: 4,
      status: 401,
      isAnonymous: true,
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
      objectRef: 'doc-a1',
    }),
  ],
})

test('scheduling artifacts are classified, never refuted, never poison the escrow, and admit 0 leads', () => {
  for (const code of SCHEDULING_ARTIFACTS) {
    assert.equal(Object.hasOwn(REFUTED_KERNEL_REJECT_CODES, code), false, code)
    assert.equal(isClassifiedRejectCode(code), true, code)
    const cls = classifyKernelRejectCode(code)
    assert.notEqual(cls, 'refuted', code)
    assert.ok(cls === 'glue' || cls === 'flash_suppliable', `${code}: ${cls}`)
    assert.equal(isHardDropRejectClass(cls), true, code)

    const decision = evaluateLeadAdmission({
      candidate: candidate(code),
      confirmedOperations: [],
    })
    assert.equal(decision.admitted, false, code)

    const events: ReviewLeadEscrowEvent[] = []
    const escrow = createReviewLeadEscrow({ onEvent: e => events.push(e) })
    escrow.observeRejection(candidate(code))
    assert.equal(
      events.filter(e => e.type === 'v9.lead.refuted').length,
      0,
      `${code} must not poison`,
    )
    assert.equal(escrow.flush().length, 0, `${code} admits 0 unverified leads`)
  }
  // A genuine refutation on the same key still poisons.
  const events: ReviewLeadEscrowEvent[] = []
  const escrow = createReviewLeadEscrow({ onEvent: e => events.push(e) })
  escrow.observeRejection(candidate('public_resource'))
  assert.deepEqual(
    events.map(e => e.type),
    ['v9.lead.refuted'],
  )
})
