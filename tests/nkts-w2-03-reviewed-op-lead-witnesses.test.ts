/**
 * Rung 1 (<5s): what a review was opened on and which witnesses it may argue, through the production intake, verdict
 * decode and review pass.
 *   - A board lead records no request, so its method alone never refutes a write restriction; a decoded read still does.
 *   - A lead with a lost alternate witness is never argued: a readable veto still refuses it, else it stays unresolved.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  decodeSubmitVerdict,
  selfContradictionOf,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  selectUnifiedReviewCandidates,
  type LeadWitnesses,
  type UnifiedIntakeInput,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type { ReviewPremise } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { reviewedOperationOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { bothRoles, NO_SOURCE_FACTS, offerOf, WIRE_ONLY } from './helpers/review-offer.ts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'

const ORIGIN = 'http://app-a.test'

const intakeOf = (over: Partial<UnifiedIntakeInput>) =>
  selectUnifiedReviewCandidates(
    {
      leads: [],
      witnessesOf: () => ({ kind: 'unreadable' }),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: NO_SOURCE_FACTS,
      ...over,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )

const convictionOn = (restrictionBasis: string) => ({
  violationCase: 'A sibling write of the item requires an admin; this one checks nothing.',
  steelmanDefense: 'Members may be meant to do this.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis,
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: bothRoles({ path: 'src/items.js', startLine: 1, endLine: 2 }),
})
const WRITE_BASIS = 'same_entity_same_operation_restricted'
const LABELS = DEFENSE_ATTORNEY_LABELS as LabelPermutation
const decodeOn = (premise: ReviewPremise, basis = WRITE_BASIS) =>
  decodeSubmitVerdict(convictionOn(basis), offerOf(LABELS, premise))

/** The premise the intake opens the one access-control review of a board post on `route` under. */
function boardPremiseOf(route: string): ReviewPremise {
  const [entry] = intakeOf({
    source: {
      ...NO_SOURCE_FACTS,
      approvedOrigins: [ORIGIN],
      boardLeads: [
        {
          ...{ id: 'post-1', area: 'src/items', route, origin: null, routePath: null },
          ...{ oracle: 'intra_tenant_rbac', text: 'The handler checks no role.' },
        },
      ],
    },
  })
  assert.ok(entry?.kind === 'source_review')
  return entry.case.premise
}

const ITEM = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
const LIVE = g4SnapshotOf(ITEM)
const LEAD = storedLeadOf(
  'run',
  selectWireLeads({ rows: [{ id: ITEM.id, snapshot: LIVE }], confirmed: [] }).leads[0]!,
)

describe('ReviewedOperation', () => {
  test('TP: a state-changing GET board lead may rest on a write restriction, with nothing sticky', () => {
    const premise = boardPremiseOf('GET /items/:id/delete')
    assert.deepEqual(premise.operation, { kind: 'method_only', method: 'GET' })
    const decoded = decodeOn(premise)
    assert.equal(decoded.kind, 'parsed')
    assert.equal(selfContradictionOf(decoded), null)
    assert.deepEqual(boardPremiseOf('POST /items/:id').operation, {
      kind: 'method_only',
      method: 'POST',
    })
  })

  test('clean twin: a method-only claim still never convicts on a basis that restricts nothing', () => {
    const premise = boardPremiseOf('GET /items/:id/delete')
    for (const basis of ['explicit_read_grant_or_write_only', 'different_entity_only', 'none']) {
      const decoded = decodeOn(premise, basis)
      assert.ok(decoded.kind === 'fact_rejected', basis)
      assert.equal(decoded.reason, 'restriction_contradicts_restriction_basis')
    }
  })

  test('clean twin: a read the host decoded from the wire still vetoes a write restriction', () => {
    const operation = reviewedOperationOf(LIVE)
    assert.deepEqual(operation, { kind: 'decoded', effect: 'read' })
    const decoded = decodeOn({ scope: 'access_control', operation })
    assert.ok(decoded.kind === 'fact_rejected')
    assert.equal(decoded.reason, 'restriction_basis_operation_mismatch')
    assert.equal(
      decoded.detail,
      `EXPLICIT_RESTRICTION_VIOLATED with restrictionBasis ${WRITE_BASIS} on a read operation`,
    )
    assert.notEqual(selfContradictionOf(decoded), null)
  })

  test('a decoded write and a capsule with no probe both leave a write restriction open', () => {
    const missing = { ...LIVE, claims: { ...LIVE.claims, probe: 'absent' } }
    assert.deepEqual(reviewedOperationOf(missing), { kind: 'unstated' })
    const operations = [reviewedOperationOf(missing), { kind: 'decoded', effect: 'write' }] as const
    for (const operation of operations)
      assert.equal(decodeOn({ scope: 'access_control', operation }).kind, 'parsed', operation.kind)
  })
})

describe('LeadWitnesses', () => {
  const lost = leadWitness(LEAD, LIVE, 'kis-lost').ref
  const probe = LIVE.facts.find(f => f.exchangeId === LIVE.claims.probe)!
  /** The same round, with an anonymous caller served the probed object. */
  const publicObject = g4SnapshotOf({
    ...ITEM,
    wireTruthTable: [
      ...ITEM.wireTruthTable,
      {
        ...ITEM.wireTruthTable.find(r => r.slot === 'probe')!,
        ...({ slot: 'other', principal: 'anonymous', tenant: 'none' } as const),
      },
    ],
  })
  const unserved: KernelInputSnapshotV1 = {
    ...LIVE,
    facts: LIVE.facts.map(f => (f === probe ? { ...f, status: 500 } : f)),
  }
  const decide = (witnesses: LeadWitnesses): string => {
    const [entry] = intakeOf({ leads: [LEAD], witnessesOf: () => witnesses })
    assert.ok(entry)
    return entry.kind === 'refused' ? entry.refusal.reason : entry.kind
  }
  const setOf = (snapshots: readonly KernelInputSnapshotV1[], unreadable = [lost]) =>
    leadWitnessesOf(
      snapshots.map((s, i) => leadWitness(LEAD, s, `kis-${i}`)),
      unreadable,
    )

  test('TP: a complete witness set is argued, on the wire or from source', () => {
    assert.equal(decide(setOf([LIVE], [])), 'review')
    assert.equal(decide(setOf([servedOnlyCapsule(LIVE)], [])), 'source_review')
  })

  test('clean twin: a partial set with no veto is unresolved, whatever its readable witnesses show', () => {
    for (const snapshot of [LIVE, servedOnlyCapsule(LIVE), unserved])
      assert.equal(decide(setOf([snapshot])), 'snapshot_unresolved')
    assert.equal(decide({ kind: 'unreadable' }), 'snapshot_unresolved')
  })

  test('a readable veto still refuses a partial set, and still answers the board post on that object', () => {
    assert.equal(decide(setOf([LIVE, publicObject])), 'anonymous_public_object')
    const boardOn = (witnesses: LeadWitnesses) =>
      intakeOf({
        leads: [LEAD],
        witnessesOf: () => witnesses,
        source: {
          ...NO_SOURCE_FACTS,
          approvedOrigins: [LEAD.origin],
          boardLeads: [
            {
              ...{
                id: 'post-1',
                area: 'src',
                route: LEAD.operationKey,
                origin: null,
                routePath: probe.path,
              },
              ...{ oracle: LEAD.vulnClass, text: 'The read checks no tenant.' },
            },
          ],
        },
      }).map(e => (e.kind === 'excluded' ? e.reason : e.kind))
    assert.deepEqual(boardOn(setOf([LIVE, publicObject])), ['refused', 'refuted_on_wire'])
    // A lost alternate refutes nothing: the post keeps its own source review.
    assert.deepEqual(boardOn(setOf([LIVE])), ['snapshot_unresolved', 'source_review'])
  })

  test('the production pass opens no conversation on a live effect whose alternate cannot be read back', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-w2-03-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const repo = await stageAppRepo(ITEM.app, dir)
    const passOf = async (alternate: KernelInputSnapshotV1 | null) => {
      const summary = await runTier2JudgedPass({
        timeline: UNRECORDED_REVIEW,
        onAbstain: () => undefined,
        source: NO_SOURCE_FACTS,
        authority: NO_RUN_AUTHORITY,
        effects: WIRE_ONLY,
        lanes: 1,
        onProviderStrain: () => () => undefined,
        repo,
        leads: [
          {
            ...LEAD,
            pathTemplate: ITEM.pathTemplate,
            evidence: { alternateKisSnapshotIds: ['alternate'] },
          },
        ],
        snapshotOf: (_, w) =>
          w.kind === 'sealed' && w.kisSnapshotId === 'alternate' ? alternate : LIVE,
        observedDenialsOf: () => [],
        record: () => undefined,
        attorney: {
          spanClaims: SCRIPTED_SPAN_CLAIMS,
          argue: async () => ({
            kind: 'submitted',
            args: {
              ...convictionOn('same_entity_read_restricted'),
              citations: ITEM.truthCitations.flatMap(bothRoles),
            },
          }),
        },
        liveness: LEXICAL_SPAN_LIVENESS,
        random: { kind: 'seeded', seed: 1 },
        secrets: [],
        signal: new AbortController().signal,
      })
      return [summary.argued, summary.judged, summary.witnessesSettled, summary.outcomes]
    }
    assert.deepEqual(await passOf(null), [0, 0, 1, { 'suspected.snapshot_unresolved': 1 }])
    const [argued, judged, settled] = await passOf(LIVE)
    assert.deepEqual([argued, judged, settled], [1, 1, 2])
  })
})
