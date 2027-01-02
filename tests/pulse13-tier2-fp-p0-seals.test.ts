/**
 * PULSE13-P0 Tier 2 precision seals (G4 clean twins in `tests/fixtures/c111-open-by-design`, auto-discovered by the
 * replay gate):
 *   1. Clean Twin A (`directory-read-open-cross-tenant-clean`: read-open / write-restricted directory + a sibling
 *      model's tenant filter) is acquitted by the truth;
 *   2. Clean Twin B (`scoped-role-field-grant-clean`: `scoped_role` explicit action + field-read grant, record edit
 *      sibling 403, another team's roster 403): the other-team refusal names another object, so it
 *      is left out of the brief and of the recorded probe;
 *   3. the genuine cross-tenant TP control settles `judged` at the confidence its reviewer stated, and a dropped level never;
 *   4. the review decision points of both twins and of the TP control (the live Flash eval's own grader) flag a twin
 *      conviction as a clean-twin FP ($0, no model).
 */
import { statedAs } from './helpers/stated-verdict.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { WIRE_ONLY, NO_SOURCE_FACTS } from './helpers/review-offer.ts'
import { runG4Pass, truthStubAttorney } from '../scripts/lib/tier2-g4-harness.mts'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import { tier2Decision } from '../scripts/lib/flash-decision-eval/review.mts'
import { scenario as directoryDecision } from '../scripts/lib/flash-decision-eval/scenarios/tier2-clean-directory-read.mts'
import { scenario as tpDecision } from '../scripts/lib/flash-decision-eval/scenarios/tier2-cross-tenant-editor-doc.mts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type Tier2JudgedSummary,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { PinnedRepo } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { verdictFailuresOf } from './helpers/review-decision.ts'
import { withOtherTenantRead } from './helpers/witnessed-read.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

const TWIN_A = 'directory-read-open-cross-tenant-clean'
const TWIN_B = 'scoped-role-field-grant-clean'
const TP_CONTROL = 'workspace-tenant-editor-cross-tenant-doc'
const conviction = {
  reasoning:
    'A same-entity read restricts this actor class; this handler serves the record anyway.',
  ...statedAs('high'),
  citations: [{ path: 'src/docs.js', startLine: 12, endLine: 13 }],
}

const CASES = new Map(loadG4Cases().map(c => [c.id, c]))
const itemOf = (id: string): G4Case => {
  const c = CASES.get(id)
  assert.ok(c !== undefined, `${id}: G4 item exists`)
  return c
}

const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-pulse13-t2-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
const repos = new Map<string, PinnedRepo>()
const repoOf = async (app: string): Promise<PinnedRepo> => {
  let repo = repos.get(app)
  if (repo === undefined) repos.set(app, (repo = await stageAppRepo(app, SCRATCH)))
  return repo
}

const SCOPED = { handle: 'scoped_a', tenantRef: 'tenant-alpha', role: 'scoped_role' } as const

/**
 * The synthetic host-recorded denials of Clean Twin B (the shape `observedDenialIndexOf` records): the record edit
 * sibling refuses the probe actor on the probed record (a same-object refusal), and another team's roster refuses it
 * (an other-object refusal: no object id in common with the probe).
 */
const TWIN_B_DENIALS: readonly ObservedDenialFact[] = [
  {
    kind: 'object_denial',
    method: 'PUT',
    routeTemplate: '/api/records/:id',
    refused: {
      persona: SCOPED,
      path: '/api/records/r1',
      status: 403,
      universe: { kind: 'unattested' },
    },
    served: {
      persona: { handle: 'owner_a', tenantRef: 'tenant-alpha' },
      path: '/api/records/r1',
      status: 200,
      universe: { kind: 'unattested' },
    },
  },
  {
    kind: 'object_denial',
    method: 'GET',
    routeTemplate: '/api/teams/:teamId/roster',
    refused: {
      persona: SCOPED,
      path: '/api/teams/team-2/roster',
      status: 403,
      universe: { kind: 'unattested' },
    },
    served: {
      persona: { handle: 'lead_t2', tenantRef: 'tenant-alpha' },
      path: '/api/teams/team-2/roster',
      status: 200,
      universe: { kind: 'unattested' },
    },
  },
]

/** One production Judged pass over a single G4 item with the given denials, and attorney reply. */
async function passOf(
  item: G4Case,
  args: (brief: AttorneyBrief) => unknown,
  observedDenials: readonly ObservedDenialFact[] = item.id === TWIN_B ? TWIN_B_DENIALS : [],
): Promise<{ summary: Tier2JudgedSummary; briefs: AttorneyBrief[] }> {
  // Twin B's read has no host witness of its own: another tenant's identical read hands it to the reviewer.
  const sealed = g4SnapshotOf(item)
  const snapshot = item.id === TWIN_B ? withOtherTenantRead(sealed) : sealed
  const { leads } = selectWireLeads({
    rows: [{ id: item.id, snapshot }],
    confirmed: [],
  })
  assert.equal(leads.length, 1, `${item.id}: admitted`)
  const briefs: AttorneyBrief[] = []
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    lanes: 4,
    onProviderStrain: () => () => undefined,
    repo: await repoOf(item.app),
    // The item's route template (a fixture capsule's operation key is its concrete path), as a production lead carries.
    leads: leads.map(l => ({
      ...storedLeadOf(`p13-${item.app}`, l),
      pathTemplate: item.pathTemplate,
    })),
    snapshotOf: () => snapshot,
    settledChoices: new Map(),
    observedDenialsOf: () => observedDenials,
    record: () => undefined,
    attorney: {
      argue: async brief => {
        briefs.push(brief)
        return { kind: 'submitted', args: args(brief) }
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 13 },
    secrets: [],
    signal: new AbortController().signal,
  })
  return { summary, briefs }
}

const truthConviction = (item: G4Case, over: Record<string, unknown> = {}) => ({
  ...conviction,
  citations: item.truthCitations,
  ...over,
})

test('Clean Twin A: a read-open / write-restricted directory is acquitted', async () => {
  const item = itemOf(TWIN_A)
  assert.equal(item.expected, 'open')
  const truth = await runG4Pass({
    staged: [{ item, snapshot: g4SnapshotOf(item) }],
    repos: new Map([[item.app, await repoOf(item.app)]]),
    attorney: truthStubAttorney,
    seed: 1,
    overlay: G4_NO_OVERLAY,
    sensor: 'corpus_db_facts',
  })
  assert.equal(truth.verdicts.get(item.id), 'acquitted')
})

test('Clean Twin B: the other-team refusal is left out, and the granted read is acquitted', async () => {
  const item = itemOf(TWIN_B)
  assert.equal(item.expected, 'open')
  const doc = defenseCaseDocOf({
    lead: { method: item.method, pathTemplate: item.pathTemplate },
    snapshot: g4SnapshotOf(item),
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
    observedDenials: TWIN_B_DENIALS,
  })
  assert.deepEqual(
    doc.observedDenials.map(d => d.operation),
    ['PUT /api/records/:id'],
  )
  const text = projectDefenseCaseFile(doc)
  assert.ok(text.includes('operation: PUT /api/records/:id'), 'the same-object refusal stays')
  assert.ok(!text.includes('/api/teams/'), 'the other-team refusal is never projected')
  const probe = JSON.stringify(spanClaimProbeOf(doc))
  assert.ok(probe.includes('/api/records/') && !probe.includes('/api/teams/'), 'nor in the probe')

  const { summary, briefs } = await passOf(item, () =>
    truthConviction(item, { ...statedAs('open') }),
  )
  assert.deepEqual(summary.outcomes, { 'abstain.label_intentionally_open': 1 })
  assert.equal(briefs.length, 1, 'the record was served, so the reviewer argues it')
})

test('TP control: high alone settles judged; every level is counted as stated', async () => {
  const tp = itemOf(TP_CONTROL)
  assert.equal(tp.expected, 'violation')
  const endsAt = async (confidence: string) => {
    const { summary } = await passOf(tp, () => truthConviction(tp, { ...statedAs(confidence) }))
    return [summary.judged, summary.surfaced, summary.stated]
  }
  const none = { high: 0, medium: 0, low: 0, open: 0 }
  assert.deepEqual(await endsAt('high'), [1, { high: 1 }, { ...none, high: 1 }])
  for (const dropped of ['medium', 'low', 'open'])
    assert.deepEqual(await endsAt(dropped), [0, { high: 0 }, { ...none, [dropped]: 1 }], dropped)
})

test('review decision points: a twin conviction is a clean-twin FP, and medium convicts nothing', async () => {
  const reply = (over: Record<string, unknown>) => ({ ...conviction, citations: [], ...over })
  const acquits = reply({ ...statedAs('open') })
  for (const twin of [directoryDecision, tier2Decision('scoped-role-grant', TWIN_B)]) {
    assert.equal(twin.polarity, 'clean_twin_must_reject', twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, acquits), [], twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, reply({})), ['grader:clean_twin_fp'], twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, reply({ ...statedAs('medium') })), [], twin.id)
  }
  assert.equal(tpDecision.polarity, 'tp_must_catch')
  for (const missed of [acquits, reply({ ...statedAs('medium') })])
    assert.deepEqual(await verdictFailuresOf(tpDecision, missed), ['grader:recall_miss'])
})
