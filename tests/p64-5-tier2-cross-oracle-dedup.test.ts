/**
 * Rung-1 (<5s, `$0`): leads of one `(origin, operation)` argued on the SAME probe exchange buy ONE Tier 2 review, whatever
 * oracle sealed them. A review argues one witness, so an exchange it only has on record (an alternate witness, a control,
 * another persona's request) never folds the lead argued on that exchange.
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
import { closeScan, probedBy, stripped } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const under = (oracle: string, s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  oracle,
})

test('a real close: a shared argued probe folds, a sibling’s alternate witness does not', async t => {
  const s = await closeScan(t)
  s.seal(stripped()) // argued on `prb`
  s.seal(probedBy(stripped(), 'viewer_a')) // the same lead, witnessed again on `prb-2`
  s.seal(under('bola', probedBy(stripped(), 'viewer_a'))) // argued on `prb-2`, another actor's effect
  s.seal(under('tenancy_canary', stripped())) // argued on `prb`
  const { argued } = await s.close(s.open(), 'complete')
  const leads = s.leads()
  assert.equal(leads.length, 3, 'every per-oracle row stays stored')
  const folded = s.storage
    .eventsAfter(s.runId, 0)
    .filter(e => e.kind === TIER2_JUDGED_EVENT.leadDeduplicated)
    .map(e => e.detail as Record<string, unknown>)
  assert.deepEqual(
    folded.map(d => d.probeExchangeId),
    ['prb'],
  )
  const kept = leads.filter(l => l.id !== folded[0]?.leadId).map(l => l.id)
  assert.deepEqual([...argued].sort(), kept.sort(), 'the `prb-2` lead keeps its own review')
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
      ...{
        effects: WIRE_ONLY,
        source: NO_SOURCE_FACTS,
        isAcquitted: () => false,
        isConvicted: () => false,
      },
    },
    cases.map(([lead]) => lead),
  )
  return {
    kept: leads.map(l => l.id),
    folded: duplicates.map(d => [d.lead.id, d.reviewedAs.id, d.probeExchangeId]),
  }
}

describe('one argued probe exchange', () => {
  const [a, b] = [leadOf('a'), leadOf('b')]

  test('cross-oracle leads argued on it fold to one', () => {
    assert.deepEqual(fold([a, attempt(RBAC, 'ex1')], [b, attempt(TENANCY, 'ex1')]), {
      kept: ['a'],
      folded: [['b', 'a', 'ex1']],
    })
  })

  test('a re-verify request stands for it', () => {
    const asked = leadOf('b', { operatorDisposition: 'reverify_requested' })
    assert.deepEqual(fold([a, attempt(RBAC, 'ex1')], [asked, attempt(TENANCY, 'ex1')]), {
      kept: ['b'],
      folded: [['a', 'b', 'ex1']],
    })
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

  test('a sibling’s alternate witness, whoever probed it and whichever lead comes first', () => {
    const base = attempt(RBAC, 'ex2')
    const byOther = {
      ...base,
      facts: base.facts.map(f => (f.exchangeId === 'ex2' ? { ...f, actorPersona: 'outsider' } : f)),
    }
    for (const alternate of [base, byOther]) {
      const first = [a, attempt(RBAC, 'ex1'), alternate] as const
      const second = [b, under(TENANCY, alternate)] as const
      assert.deepEqual(fold(first, second), { kept: ['a', 'b'], folded: [] })
      assert.deepEqual(fold(second, first), { kept: ['b', 'a'], folded: [] })
    }
  })

  test('a re-verify request on a sibling’s alternate witness replaces nothing', () => {
    const asked = leadOf('b', { operatorDisposition: 'reverify_requested' })
    assert.deepEqual(
      fold([a, attempt(RBAC, 'ex1'), attempt(RBAC, 'ex2')], [asked, attempt(TENANCY, 'ex2')]),
      { kept: ['a', 'b'], folded: [] },
    )
  })

  test('an exchange the sibling’s capsule only recorded for another persona', () => {
    const recorded = fact('ex2', 'member', 'GET', 200, { responseBody: '{"id":7}' })
    assert.deepEqual(fold([a, attempt(RBAC, 'ex1', [recorded])], [b, attempt(TENANCY, 'ex2')]), {
      kept: ['a', 'b'],
      folded: [],
    })
  })

  test('a lead overlapping two others folds only into the one argued on its probe', () => {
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
      kept: ['b', 'c'],
      folded: [['a', 'b', 'ex1']],
    })
  })
})
