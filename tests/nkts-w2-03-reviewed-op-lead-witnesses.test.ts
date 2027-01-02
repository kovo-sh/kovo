/**
 * Rung 1 (<5s): what a review was opened on and which witnesses it may argue, through the production intake, verdict
 * decode and review pass.
 *   - A capsule that records no probe never refutes a write restriction; a decoded read still does.
 *   - A lead with a lost alternate witness is never argued: a readable veto still refuses it, else it stays unresolved.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  selectUnifiedReviewCandidates,
  type LeadWitnesses,
  type UnifiedIntakeInput,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type { ReviewPremise } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  VERDICT_CONFIDENCES,
  type ConfidenceOrder,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { reviewedOperationOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, offerOf, WIRE_ONLY } from './helpers/review-offer.ts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'

const intakeOf = (over: Partial<UnifiedIntakeInput>) =>
  selectUnifiedReviewCandidates(
    {
      leads: [],
      witnessesOf: () => ({ kind: 'unreadable' }),
      settledChoices: new Map(),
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
  reasoning: 'A sibling write of the item requires an admin; this one checks nothing.',
  ...statedAs('high'),
  citations: [{ path: 'src/items.js', startLine: 1, endLine: 2 }],
})
const WRITE_BASIS = 'same_entity_same_operation_restricted'
const LABELS = VERDICT_CONFIDENCES as ConfidenceOrder
const decodeOn = (premise: ReviewPremise, basis = WRITE_BASIS) =>
  decodeSubmitVerdict(convictionOn(basis), offerOf(LABELS, premise))

const ITEM = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
const LIVE = g4SnapshotOf(ITEM)
const LEAD = storedLeadOf(
  'run',
  selectWireLeads({ rows: [{ id: ITEM.id, snapshot: LIVE }], confirmed: [] }).leads[0]!,
)

const operationOf = (snapshot: KernelInputSnapshotV1) =>
  reviewedOperationOf(snapshot, thinWireEffectOf(snapshot, WIRE_ONLY))

describe('ReviewedOperation', () => {
  test('a read the host decoded from the wire owes the data it disclosed', () => {
    assert.deepEqual(operationOf(LIVE), { kind: 'decoded', effect: 'read' })
  })

  test('a decoded write and a capsule with no probe both leave a write restriction open', () => {
    const missing = { ...LIVE, claims: { ...LIVE.claims, probe: 'absent' } }
    assert.deepEqual(operationOf(missing), { kind: 'unstated' })
    const operations = [operationOf(missing), { kind: 'decoded', effect: 'write' }] as const
    for (const operation of operations)
      assert.equal(
        decodeOn({
          operation,
          gatedCredential: 'none',
        }).kind,
        'parsed',
        operation.kind,
      )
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

  test('TP: a complete witness set is argued on its live effect; one that shows none is excluded', () => {
    assert.equal(decide(setOf([LIVE], [])), 'review')
    assert.equal(decide(setOf([servedOnlyCapsule(LIVE)], [])), 'excluded')
  })

  test('clean twin: a partial set with no veto is unresolved, whatever its readable witnesses show', () => {
    for (const snapshot of [LIVE, servedOnlyCapsule(LIVE), unserved])
      assert.equal(decide(setOf([snapshot])), 'snapshot_unresolved')
    assert.equal(decide({ kind: 'unreadable' }), 'snapshot_unresolved')
  })

  test('a readable veto still refuses a partial set, and the board post on that object gets no decision', () => {
    assert.equal(decide(setOf([LIVE, publicObject])), 'anonymous_public_object')
    const boardOn = (witnesses: LeadWitnesses) =>
      intakeOf({
        leads: [LEAD],
        witnessesOf: () => witnesses,
        source: {
          ...NO_SOURCE_FACTS,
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
    assert.deepEqual(boardOn(setOf([LIVE, publicObject])), ['refused'])
    assert.deepEqual(boardOn(setOf([LIVE])), ['snapshot_unresolved'])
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
        settledChoices: new Map(),
        observedDenialsOf: () => [],
        record: () => undefined,
        attorney: {
          argue: async () => ({
            kind: 'submitted',
            args: {
              ...convictionOn('same_entity_read_restricted'),
              citations: ITEM.truthCitations,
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
