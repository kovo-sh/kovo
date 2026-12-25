/**
 * PULSE16-2STRIKE S1 (<5s, `$0`), `spanClaimProbeOf`: the span-claim check sees every host-recorded timeline step
 * (`GET /api/records/7 -> 404`, a list body `totalCount: 0`) and the probed-object denials the attorney's case file
 * showed, while an other-object refusal stays apart in `unrelatedObjectDenials` and no unrecorded step is ever invented.
 * Synthetic records API only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  CaseParty,
  DefenseCaseDoc,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimProbeOf,
  spanClaimUserMessageOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'

const party = (persona: string, tenant: string): CaseParty => ({
  persona,
  tenant,
  unverifiedConfigRole: 'member',
  unverifiedConfigRank: 'member',
  unverifiedConfigLabel: null,
})
const P1 = party('P1', 'T1')
const P2 = party('P2', 'T2')

const leadDoc: DefenseCaseDoc = {
  contract: 'tenancy_canary read',
  operation: 'GET /api/records/:id',
  actor: P1,
  counterparty: P2,
  timeline: [
    {
      step: 1,
      exchangeId: 'x1',
      method: 'GET',
      path: '/api/records/5',
      status: 200,
      diverged: null,
    },
    {
      step: 2,
      exchangeId: 'x2',
      method: 'GET',
      path: '/api/records/7',
      status: 404,
      diverged: null,
    },
    { step: 3, exchangeId: 'x3', method: 'GET', path: '/api/records', status: 200, diverged: null },
    {
      step: 4,
      exchangeId: 'x4',
      method: 'GET',
      path: '/api/records/5',
      status: 200,
      diverged: null,
    },
  ],
  exchanges: [
    { step: 4, slot: 'probe', party: P1, status: 200, body: { kind: 'full', text: '{"id":5}' } },
    { step: 2, slot: 'other', party: P1, status: 404, body: { kind: 'full', text: '{"error":1}' } },
    { step: 1, slot: 'setup', party: P2, status: 200, body: { kind: 'full', text: '{"id":5}' } },
    {
      step: 3,
      slot: 'baseline',
      party: P1,
      status: 200,
      body: { kind: 'full', text: '{"items":[],"totalCount":0}' },
    },
  ],
  observedDenials: [
    {
      outcome: 'refused',
      objectRelation: 'unrelated_object',
      refusedRank: 'self',
      operation: 'GET /api/teams/:id/roster',
      refused: { party: P1, path: '/api/teams/3/roster', status: 403 },
      served: { party: P2, path: '/api/teams/3/roster', status: 200 },
    },
    {
      outcome: 'refused',
      objectRelation: 'probed_object',
      refusedRank: 'self',
      operation: 'PATCH /api/records/:id',
      refused: { party: P1, path: '/api/records/5', status: 403 },
      served: { party: P2, path: '/api/records/5', status: 200 },
    },
  ],
}

describe('spanClaimProbeOf carries the host-recorded timeline and probed-object denials', () => {
  it('the cited GET /api/records/7 -> 404 and totalCount: 0 exchanges are on the probe, in step order', () => {
    const probe = spanClaimProbeOf(leadDoc)!
    assert.equal(probe.path, '/api/records/5')
    assert.deepEqual(
      probe.timeline.map(s => `${s.step} ${s.slot} ${s.method} ${s.path} -> ${s.status}`),
      [
        '1 setup GET /api/records/5 -> 200',
        '2 other GET /api/records/7 -> 404',
        '3 baseline GET /api/records -> 200',
        '4 probe GET /api/records/5 -> 200',
      ],
    )
    assert.deepEqual(probe.timeline[2]!.body, {
      kind: 'full',
      text: '{"items":[],"totalCount":0}',
    })
    assert.deepEqual(
      probe.probedObjectDenials.map(d => d.operation),
      ['PATCH /api/records/:id'],
    )
    // The check's one user message carries those exact recorded facts.
    const message = spanClaimUserMessageOf({
      review: { kind: 'sealed_effect' },
      scope: 'access_control',
      violationCase: 'GET /api/records/7 -> 404 for the actor, and the list shows totalCount: 0',
      steelmanDefense: '',
      platformGlobalAuthority: 'none' as const,
      executedBranchData: 'tenant_private_or_state_change' as const,
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      citedSpans: [],
      probe,
    })
    assert.ok(message.includes('"path": "/api/records/7"') && message.includes('"status": 404'))
    assert.ok(message.includes('totalCount'))
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /timeline/u)
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /probedObjectDenials/u)
  })

  it('an other-object refusal stays in unrelatedObjectDenials only; the conflation rule stays in the prompt', () => {
    const probe = spanClaimProbeOf(leadDoc)!
    assert.deepEqual(
      probe.unrelatedObjectDenials.map(d => d.refused.path),
      ['/api/teams/3/roster'],
    )
    assert.ok(!probe.probedObjectDenials.some(d => d.objectRelation === 'unrelated_object'))
    assert.ok(!probe.timeline.some(s => s.path.includes('/api/teams')))
    assert.match(
      SPAN_CLAIM_SYSTEM_PROMPT,
      /treats a refusal in unrelatedObjectDenials as a denial on the probed object/u,
    )
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /cites an exchange the PROBE\s+does not record/u)
  })

  it('never invents a step: a timeline row without its exchange row is dropped; no probe row -> null', () => {
    const extra = {
      ...leadDoc,
      timeline: [
        ...leadDoc.timeline,
        {
          step: 9,
          exchangeId: 'x9',
          method: 'GET',
          path: '/api/records/9',
          status: 404,
          diverged: null,
        },
      ],
    }
    assert.ok(!spanClaimProbeOf(extra)!.timeline.some(s => s.step === 9))
    const noProbe = { ...leadDoc, exchanges: leadDoc.exchanges.filter(r => r.slot !== 'probe') }
    assert.equal(spanClaimProbeOf(noProbe), null)
  })
})
