/**
 * Rung-1 (<5s, `$0`, no network, no model): one Tier 2 review per probe exchange, argued on the witness that shows most.
 *   DEDUP    a real close over a real store: two leads that would argue one exchange buy one review and the wall of one;
 *            a lead an earlier close acquitted stands for no other one;
 *            leads on other exchanges or operations, and one only refused on its own capsule, never fold a live one away;
 *   WITNESS  between equal witnesses, the one whose object's owner the wire ranks above the prober is argued; the wire
 *            settlement, a sibling denial and pollution still decide first.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { resolveTier2JudgedWallMs } from '../src/server/run-safety-budgets.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  oneReviewPerProbeExchange,
  selectUnifiedReviewCandidates,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, onPath, probedBy, REVOKE, stripped } from './helpers/close-scan.ts'
import { withProvenFlip } from './helpers/earlier-grants.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { ORIGIN as SCAN_ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const under = (oracle: string, s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  oracle,
})

/** Long enough that every further case buys a longer wall. */
const RUN_WALL_MS = 400_000

async function closeOver(t: TestContext, capsules: readonly KernelInputSnapshotV1[]) {
  const s = await closeScan(t)
  for (const capsule of capsules) s.seal(capsule)
  const { argued } = await s.close({ ...s.open(), maxDurationMs: RUN_WALL_MS }, 'complete')
  const detailsOf = (kind: string) =>
    s.storage.eventsAfter(s.runId, 0).flatMap(e => (e.kind === kind ? [e.detail] : []))
  const [started] = detailsOf(TIER2_JUDGED_EVENT.started)
  return {
    argued,
    leads: s.leads().map(l => l.id),
    wall: started?.['maxWallMs'],
    folded: detailsOf(TIER2_JUDGED_EVENT.leadDeduplicated),
  }
}
const wallOf = (cases: number): number => resolveTier2JudgedWallMs(RUN_WALL_MS, cases)

describe('one review per probe exchange', () => {
  test('two leads on one exchange buy one review and the wall of one', async t => {
    assert.notEqual(wallOf(1), wallOf(2))
    const run = await closeOver(t, [stripped(), under('bola', stripped())])
    assert.equal(run.leads.length, 2, 'both leads stay stored')
    assert.equal(run.argued.length, 1)
    assert.equal(run.wall, wallOf(1))
    const [reviewedAs] = run.argued
    const leadId = run.leads.find(id => id !== reviewedAs)
    assert.deepEqual(run.folded, [{ leadId, reviewedAs, probeExchangeId: 'prb', ciExitPolicy: 0 }])
  })

  test('TP twin: another exchange, or another operation, keeps its own review', async t => {
    for (const other of [
      under('bola', probedBy(stripped(), 'viewer_a')),
      onPath(stripped(), REVOKE),
    ]) {
      const run = await closeOver(t, [stripped(), other])
      assert.equal(run.leads.length, 2)
      assert.deepEqual([...run.argued].sort(), [...run.leads].sort())
      assert.equal(run.wall, wallOf(2))
      assert.deepEqual(run.folded, [])
    }
  })
})

describe('leads that recorded the very same exchanges', () => {
  /** One actor reads the record twice, and both reads are on record; `probe` is the one the lead argues. */
  const both = (probe: 'read-1' | 'read-2'): KernelInputSnapshotV1 => {
    const other = fact(probe === 'read-1' ? 'read-2' : 'read-1', 'prober', 'GET', DOC, 200, {
      responseBody: '{"id":7,"title":"Plan"}',
    })
    const s = attempt(probe, 'outranks', { extra: [other] })
    return { ...s, facts: s.facts.map(f => ({ ...f, origin: SCAN_ORIGIN })) }
  }

  test('TP: another probe under another question is argued, even when the first is acquitted', async t => {
    const s = await closeScan(t)
    s.seal(both('read-1'))
    s.seal(under('bola', both('read-2')))
    const { argued } = await s.close(s.open(), 'complete', async () => ACQUITS)
    const leads = s.leads().map(l => l.id)
    assert.equal(leads.length, 2)
    assert.deepEqual([...argued].sort(), [...leads].sort())
  })

  test('CLEAN: one probe under two questions still buys one review', async t => {
    const run = await closeOver(t, [both('read-1'), under('bola', both('read-1'))])
    assert.equal(run.leads.length, 2)
    assert.equal(run.argued.length, 1)
    assert.equal(run.folded.length, 1)
  })
})

describe('a resumed close over an acquitted lead', () => {
  test('TP: a lead sealed later on the acquitted exchange is argued; CLEAN: no acquitted one is argued again', async t => {
    const s = await closeScan(t)
    const close = () => s.closePaused(s.open(), async () => ACQUITS)
    s.seal(stripped())
    const first = await close()
    assert.equal(first.argued.length, 1)

    s.seal(under('bola', stripped()))
    const second = await close()
    const sibling = s
      .leads()
      .map(l => l.id)
      .filter(id => !first.argued.includes(id))
    assert.equal(sibling.length, 1)
    assert.deepEqual(second.argued, sibling)
    const folded = s.storage
      .eventsAfter(s.runId, 0)
      .filter(e => e.kind === TIER2_JUDGED_EVENT.leadDeduplicated)
    assert.deepEqual(folded, [])

    assert.deepEqual((await close()).argued, [])
  })
})

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
type Owner = 'outranks' | 'peer'

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status },
  stateUniverse: { kind: 'canonical' },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})

/** The prober reads a record of `owner`'s that a higher-ranked peer is refused: a live effect whoever owns it. */
const attempt = (
  probeId: string,
  owner: Owner,
  over: { readonly status?: number; readonly extra?: readonly KisFact[] } = {},
): KernelInputSnapshotV1 => {
  const probe = fact(probeId, 'prober', 'GET', DOC, over.status ?? 200, {
    responseBody: '{"id":7,"title":"Plan"}',
  })
  const refused = fact('peer', 'reviewer', 'GET', DOC, 403)
  const anchor = fact('anchor', 'author', 'PUT', DOC, 200, { requestBody: { title: 'Plan' } })
  const ranks = [refused, ...(owner === 'outranks' ? [anchor] : [])].flatMap(above =>
    rankedAbove(above, probe).map(f => ({
      ...f,
      exchangeId: `${f.exchangeId}-${above.exchangeId}`,
    })),
  )
  const extra = over.extra ?? []
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [anchor, probe, refused, ...ranks, ...extra],
    personas: [],
    claims: {
      ...{ probe: probeId, anchor: 'anchor', anonControls: [], controls: [] },
      transcript: ['anchor', probeId, 'peer'],
      priorRunGrants: extra.map(f => f.exchangeId),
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

const inputOver = (
  attemptsOf: (lead: StoredVerificationLead) => readonly KernelInputSnapshotV1[],
) => ({
  witnessesOf: (lead: StoredVerificationLead) =>
    leadWitnessesOf(attemptsOf(lead).map((s, i) => leadWitness(lead, s, `kis-${lead.id}-${i}`))),
  settledChoices: new Map(),
  observedDenialsOf: () => [],
  authority: NO_RUN_AUTHORITY,
  effects: WIRE_ONLY,
  source: NO_SOURCE_FACTS,
})

/** The probe exchange a lead of these attempts is argued on, or the kind of the decision that ends it. */
function arguedOn(...attempts: readonly KernelInputSnapshotV1[]): string {
  const [entry] = selectUnifiedReviewCandidates(
    { ...inputOver(() => attempts), leads: [leadOf('one')], secrets: [] },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  if (entry.kind === 'review') return entry.case.effect.probeExchangeId
  return entry.kind === 'excluded' ? entry.reason : entry.kind
}

describe('the argued witness', () => {
  const higher = attempt('higher', 'outranks')
  const peer = attempt('peer-owned', 'peer')

  test('an owner the wire ranks above the prober wins a tie, in either order', () => {
    assert.equal(arguedOn(peer, higher), 'higher')
    assert.equal(arguedOn(higher, peer), 'higher')
  })

  test('a full tie keeps witness order', () => {
    assert.equal(arguedOn(peer, attempt('peer-2', 'peer')), 'peer-owned')
    assert.equal(arguedOn(higher, attempt('higher-2', 'outranks')), 'higher')
  })

  test('CLEAN: a refused or polluted attempt on a higher owner never wins', () => {
    const refused = attempt('higher', 'outranks', { status: 403 })
    assert.equal(arguedOn(refused, peer), 'peer-owned')
    const share = fact('g', 'author', 'POST', `${DOC}/shares`, 201, {
      requestBody: { to: 'viewer' },
      stateUniverse: { kind: 'fork', forkId: 'fork-a' },
    })
    const onFork = attempt('higher', 'outranks', { extra: [share] })
    const shared = {
      ...onFork,
      facts: onFork.facts.map(f => ({
        ...f,
        stateUniverse: { kind: 'fork' as const, forkId: 'fork-a' },
      })),
    }
    const polluted = withProvenFlip(shared, 'g')
    assert.equal(arguedOn(shared), 'higher', 'a share across no refusal is shown')
    assert.equal(arguedOn(polluted), 'state_pollution')
    assert.equal(arguedOn(polluted, peer), 'peer-owned')
  })
})

describe('which lead stands for a shared exchange', () => {
  const fold = (
    leads: readonly StoredVerificationLead[],
    attempts: Record<string, KernelInputSnapshotV1>,
    acquitted: readonly string[] = [],
  ) => {
    const { leads: kept, duplicates } = oneReviewPerProbeExchange(
      {
        ...inputOver(lead => [attempts[lead.id]!]),
        isAcquitted: ({ lead }) => acquitted.includes(lead.id),
        isConvicted: () => false,
      },
      leads,
    )
    return { kept: kept.map(l => l.id), folded: duplicates.map(d => [d.lead.id, d.reviewedAs.id]) }
  }
  const [a, b] = [leadOf('a'), leadOf('b')]

  test('the better witness, then the earlier lead; a re-verify request before both', () => {
    const [peer, higher] = [attempt('p', 'peer'), attempt('p', 'outranks')]
    assert.deepEqual(fold([a, b], { a: peer, b: peer }), { kept: ['a'], folded: [['b', 'a']] })
    assert.deepEqual(fold([a, b], { a: peer, b: higher }), { kept: ['b'], folded: [['a', 'b']] })
    const asked = leadOf('b', { operatorDisposition: 'reverify_requested' })
    assert.deepEqual(fold([a, asked], { a: higher, b: peer }), {
      kept: ['b'],
      folded: [['a', 'b']],
    })
  })

  test('TP: an acquitted lead, even on the better witness, neither folds nor replaces a live one', () => {
    const attempts = { a: attempt('p', 'outranks'), b: attempt('p', 'peer') }
    assert.deepEqual(fold([a, b], attempts, ['a']), { kept: ['a', 'b'], folded: [] })
    const c = leadOf('c')
    const third = { ...attempts, c: attempt('p', 'peer') }
    assert.deepEqual(fold([a, b, c], third, ['a']), { kept: ['a', 'b'], folded: [['c', 'b']] })
  })

  test('TP: a lead the intake settles at $0 neither folds nor replaces a live one', () => {
    const live = attempt('p', 'peer')
    const refused = attempt('p', 'peer', { status: 403 })
    assert.deepEqual(fold([a, b], { a: refused, b: live }), { kept: ['a', 'b'], folded: [] })
  })
})
