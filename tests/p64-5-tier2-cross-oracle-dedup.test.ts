/**
 * Rung-1 (<5s, `$0`): leads of one `(origin, operation)` whose probe evidence overlaps buy ONE Tier 2 review, whatever
 * oracle sealed them; leads with disjoint evidence, or on another operation, keep their own (recall is never folded away).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { oneReviewPerProbeExchange } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, onPath, probedBy, REVOKE, stripped } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const under = (oracle: string, s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  oracle,
})

test('a real close: an alternate witness on the other lead’s probe buys one review', async t => {
  const s = await closeScan(t)
  s.seal(stripped()) // argued on `prb`
  s.seal(probedBy(stripped(), 'viewer_a')) // the same lead, witnessed again on `prb-2`
  s.seal(under('bola', probedBy(stripped(), 'viewer_a'))) // argued on `prb-2`
  s.seal(onPath(under('bola', stripped()), REVOKE)) // another operation
  const { argued } = await s.close(s.open(), 'complete')
  const leads = s.leads()
  assert.equal(leads.length, 3, 'every per-oracle row stays stored')
  assert.equal(argued.length, 2)
  const folded = s.storage
    .eventsAfter(s.runId, 0)
    .filter(e => e.kind === TIER2_JUDGED_EVENT.leadDeduplicated)
    .map(e => e.detail)
  assert.equal(folded.length, 1)
  const [{ leadId, reviewedAs, probeExchangeId }] = folded as [Record<string, unknown>]
  assert.equal(probeExchangeId, 'prb-2')
  assert.ok(argued.includes(String(reviewedAs)) && !argued.includes(String(leadId)))
  const operationOf = (id: unknown) => leads.find(l => l.id === id)?.operationKey
  assert.equal(operationOf(leadId), operationOf(reviewedAs))
})

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path: DOC, status },
  stateUniverse: { kind: 'canonical' },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})

/** The prober reads a record a higher-ranked peer is refused; `beside` are the capsule's other recorded exchanges. */
const attempt = (
  oracle: string,
  probeId: string,
  beside: readonly KisFact[] = [],
): KernelInputSnapshotV1 => {
  const probe = fact(probeId, 'prober', 'GET', 200, { responseBody: '{"id":7,"title":"Plan"}' })
  const refused = fact('peer', 'reviewer', 'GET', 403)
  const anchor = fact('anchor', 'author', 'PUT', 200, { requestBody: { title: 'Plan' } })
  return {
    ...{ schemaVersion: 1, oracle, opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [anchor, probe, refused, ...rankedAbove(refused, probe), ...beside],
    personas: [],
    claims: {
      ...{ probe: probeId, anchor: 'anchor', anonControls: [], controls: [] },
      ...{ transcript: ['anchor', probeId, 'peer'], priorRunGrants: [] },
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

const leadOf = (id: string, over: Partial<StoredVerificationLead> = {}): StoredVerificationLead =>
  ({
    ...{ id, origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
    ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
    ...{ kisSnapshotId: `kis-${id}`, operatorDisposition: 'open' },
    ...over,
  }) as StoredVerificationLead

const RBAC = 'intra_tenant_rbac'
const TENANCY = 'tenancy_canary'

function fold(
  ...cases: readonly (readonly [StoredVerificationLead, ...KernelInputSnapshotV1[]])[]
) {
  const attempts = new Map(cases.map(([lead, ...own]) => [lead.id, own]))
  const { leads, duplicates } = oneReviewPerProbeExchange(
    {
      witnessesOf: lead =>
        leadWitnessesOf(
          attempts.get(lead.id)!.map((s, i) => leadWitness(lead, s, `kis-${lead.id}-${i}`)),
        ),
      ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, source: NO_SOURCE_FACTS, isAcquitted: () => false },
    },
    cases.map(([lead]) => lead),
  )
  return {
    kept: leads.map(l => l.id),
    folded: duplicates.map(d => [d.lead.id, d.reviewedAs.id, d.probeExchangeId]),
  }
}

describe('overlapping probe evidence', () => {
  const [a, b] = [leadOf('a'), leadOf('b')]

  test('cross-oracle leads sharing an alternate witness fold to one', () => {
    assert.deepEqual(
      fold([a, attempt(RBAC, 'ex1'), attempt(RBAC, 'ex2')], [b, attempt(TENANCY, 'ex2')]),
      { kept: ['a'], folded: [['b', 'a', 'ex2']] },
    )
  })

  test('a capsule that recorded the sibling’s argued probe overlaps it', () => {
    const recorded = fact('ex2', 'member', 'GET', 200, { responseBody: '{"id":7}' })
    assert.deepEqual(fold([a, attempt(RBAC, 'ex1', [recorded])], [b, attempt(TENANCY, 'ex2')]), {
      kept: ['a'],
      folded: [['b', 'a', 'ex2']],
    })
  })

  test('a re-verify request stands for the shared evidence', () => {
    const asked = leadOf('b', { operatorDisposition: 'reverify_requested' })
    assert.deepEqual(
      fold([a, attempt(RBAC, 'ex1'), attempt(RBAC, 'ex2')], [asked, attempt(TENANCY, 'ex2')]),
      { kept: ['b'], folded: [['a', 'b', 'ex2']] },
    )
  })

  test('a trailing slash or default port names the same origin', () => {
    for (const origin of [`${ORIGIN}/`, `${ORIGIN}:80`])
      assert.deepEqual(
        fold([a, attempt(RBAC, 'ex1')], [leadOf('b', { origin }), attempt(TENANCY, 'ex1')]),
        { kept: ['a'], folded: [['b', 'a', 'ex1']] },
        origin,
      )
  })
})

describe('TP twins: distinct evidence keeps its own review', () => {
  const [a, b, c] = [leadOf('a'), leadOf('b'), leadOf('c')]

  test('disjoint probes on one operation', () => {
    assert.deepEqual(fold([a, attempt(RBAC, 'ex1')], [b, attempt(TENANCY, 'ex2')]), {
      kept: ['a', 'b'],
      folded: [],
    })
  })

  test('the same exchange on another operation or origin', () => {
    for (const over of [
      { operationKey: 'GET /api/files/:id' },
      { origin: 'http://app-b.test' },
      { origin: `${ORIGIN}:8080` },
    ])
      assert.deepEqual(
        fold([a, attempt(RBAC, 'ex1')], [leadOf('b', over), attempt(TENANCY, 'ex1')]),
        { kept: ['a', 'b'], folded: [] },
      )
  })

  test('two leads that only both overlap a third never stand for each other', () => {
    const cases = {
      a: [a, attempt(RBAC, 'ex1')],
      b: [b, attempt(TENANCY, 'ex1'), attempt(TENANCY, 'ex2')],
      c: [c, attempt('bola', 'ex2')],
    } as const
    assert.deepEqual(fold(cases.a, cases.b, cases.c), {
      kept: ['a', 'c'],
      folded: [['b', 'a', 'ex1']],
    })
    assert.deepEqual(fold(cases.b, cases.a, cases.c), {
      kept: ['b'],
      folded: [
        ['a', 'b', 'ex1'],
        ['c', 'b', 'ex2'],
      ],
    })
  })
})
