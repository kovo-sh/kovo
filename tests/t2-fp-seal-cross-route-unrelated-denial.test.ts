/**
 * Rung-1 (<1s, `$0`, no network / model / container) FP seals for a Tier 2 Judged decoy (synthetic `app-a` wire):
 *   1. `POST /api/v1/search/advance` served `200` to every authenticated principal, refused `401` to the anonymous
 *      control, with zero host-minted canaries and only UNRELATED sibling refusals (`/api/v1/items/1`,
 *      `/api/v1/items/1/documents`): the thin wire sees only a status and cannot tell the search from a write, so it is
 *      argued as an `accepted_write`. A reviewer that is always wrong convicts it, against a case file that warns that
 *      nobody saw a change, and under a grade that claims no high impact. The same search a sensor saw change no row is
 *      refused unargued. The unrelated refusals never reach the case file;
 *   2. a same-operation authenticated 403 changes nothing there: a refusal of another object reaches no reader;
 *   3. a lead whose witness settled `label_intentionally_open` is never re-argued on an alternate witness.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { stageAppRepo } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { LEGACY_ALTERNATE_WITNESSES_KEY } from '../src/lead.ts'
import {
  thinWireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  WIRE_ONLY,
  SENSOR_SAW_MUTATION,
  SENSOR_SAW_NOOP,
  NO_SOURCE_FACTS,
} from './helpers/review-offer.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyInvocation,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { JudgedAssessment } from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  assertNoHighImpact,
  assertWarnsOfNoObservedChange,
  nonConvictingReplies,
} from './helpers/accepted-write-invariants.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-cross-route-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
/** A real committed source: an acquittal has to cite a line that resolves in it. */
let staged: ReturnType<typeof stageAppRepo> | null = null
const stagedRepo = () => (staged ??= stageAppRepo('workspace-express', SCRATCH))
const PERMITTING = { path: 'src/authz.js', startLine: 1, endLine: 1 }

const ORIGIN = 'http://app-a.test'
const SEARCH = '/api/v1/search/advance'

const fact = (
  exchangeId: string,
  actorPersona: string | null,
  status: number,
  extra: Partial<KisFact> = {},
): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method: 'POST',
  path: SEARCH,
  requestHeaders: {},
  status,
  actorPersona,
  actorTenant: actorPersona === null ? null : 't-1',
  isAnonymous: actorPersona === null,
  responseBody: JSON.stringify({ results: [] }),
  responseJson: { results: [] },
  ...extra,
})

/** The decoy witness: every authenticated principal served, the anonymous control refused, no canary. */
const decoy = (
  over: { facts?: readonly KisFact[]; canaries?: readonly KisCanary[] } = {},
): KernelInputSnapshotV1 => {
  const facts = over.facts ?? [
    fact('p', 'viewer_a', 200),
    fact('c', 'admin_a', 200),
    fact('c2', 'editor_a', 200),
    fact('anon', null, 401),
  ]
  // Every non-probe fact is a control; the anonymous ones are also the anonymous controls.
  const controls = facts.filter(f => f.exchangeId !== 'p').map(f => f.exchangeId)
  return {
    schemaVersion: 1,
    oracle: 'access_control',
    opId: null,
    outcome: 'rejected',
    reasonCode: 'r',
    failedStage: null,
    facts,
    personas: [
      { handle: 'viewer_a', role: 'viewer', tenantRef: 't-1' },
      { handle: 'editor_a', role: 'editor', tenantRef: 't-1' },
      { handle: 'admin_a', role: 'admin', tenantRef: 't-1' },
    ],
    claims: {
      probe: 'p',
      privilegedControl: 'c',
      anonControls: facts.filter(f => f.isAnonymous === true).map(f => f.exchangeId),
      controls,
      transcript: null,
    },
    canaries: over.canaries ?? [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'kernel rejected' },
  }
}

const refusal = (routeTemplate: string, path: string, status: number): ObservedDenialFact => ({
  kind: 'object_denial',
  method: 'GET',
  routeTemplate,
  refused: {
    persona: { handle: 'viewer_a', tenantRef: 't-1' },
    path,
    status,
    universe: { kind: 'unattested' },
  },
  served: {
    persona: { handle: 'admin_a', tenantRef: 't-1' },
    path,
    status: 200,
    universe: { kind: 'unattested' },
  },
})

/** Refusals of objects the search probe never named (shared object ids: 0). */
const UNRELATED: readonly ObservedDenialFact[] = [
  refusal('/api/v1/items/{id}', '/api/v1/items/1', 403),
  refusal('/api/v1/items/{id}/documents', '/api/v1/items/1/documents', 404),
]

const lead = (
  kisSnapshotId: string,
  alternates: readonly string[] = [],
): StoredVerificationLead => ({
  id: 'lead-search',
  runId: 'run-1',
  origin: ORIGIN,
  method: 'POST',
  pathTemplate: SEARCH,
  operationKey: `POST ${SEARCH}`,
  vulnClass: 'access_control',
  oracle: 'access_control',
  rejectCode: 'missing_role_restriction_premise',
  admitClass: 'premise_gap',
  missingFact: null,
  witnessKind: 'wire_probe_2xx',
  kisSnapshotId,
  exchangeIds: ['p'],
  evidence: alternates.length === 0 ? {} : { [LEGACY_ALTERNATE_WITNESSES_KEY]: alternates },
  attemptCount: 1,
  supersededByFindingId: null,
  operatorDisposition: 'open',
  operatorNote: null,
  createdAt: 0,
  updatedAt: 0,
})

const verdictArgs = (label: string) => ({
  reasoning: 'Advanced search may be restricted to editors.',
  ...statedAs(label),
  citations: [PERMITTING],
})

async function passOf(
  snapshots: ReadonlyMap<string, KernelInputSnapshotV1>,
  storedLead: StoredVerificationLead,
  denials: readonly ObservedDenialFact[],
  reply: (n: number, brief: AttorneyBrief) => AttorneyInvocation,
  effects: SealedEffectSource = WIRE_ONLY,
) {
  const briefs: AttorneyBrief[] = []
  const recorded: string[] = []
  const verdicts: JudgedAssessment[] = []
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects,
    lanes: 4,
    onProviderStrain: () => () => undefined,
    repo: await stagedRepo(),
    leads: [storedLead],
    snapshotOf: (_, w) => (w.kind === 'sealed' ? (snapshots.get(w.kisSnapshotId) ?? null) : null),
    settledChoices: new Map(),
    observedDenialsOf: () => denials,
    record: (l, verdict) => {
      recorded.push(l.id)
      verdicts.push(verdict)
    },
    attorney: {
      argue: async brief => {
        briefs.push(brief)
        return reply(briefs.length, brief)
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 11 },
    secrets: [],
    signal: new AbortController().signal,
  })
  return { summary, briefs, recorded, verdicts }
}

const caseFileOf = (snapshot: KernelInputSnapshotV1, denials: readonly ObservedDenialFact[]) =>
  projectDefenseCaseFile(
    defenseCaseDocOf({
      lead: { method: 'POST', pathTemplate: SEARCH },
      snapshot,
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
      observedDenials: denials,
    }),
  )

describe('cross-route unrelated-denial decoy (POST search, authenticated-open wire)', () => {
  it('a search that was only accepted is argued as one, warned, and graded below high impact', async () => {
    const bare = thinWireEffectOf(decoy(), WIRE_ONLY)
    assert.equal(bare.kind === 'live_effect' && bare.effect.kind, 'accepted_write')
    const { summary, briefs, recorded, verdicts } = await passOf(
      new Map([['kis-decoy', decoy()]]),
      lead('kis-decoy'),
      UNRELATED,
      () => ({ kind: 'submitted', args: verdictArgs('high') }),
    )
    assert.deepEqual([briefs.length, summary.effects.accepted_write], [1, 1])
    assertWarnsOfNoObservedChange(briefs[0]!.caseFile)
    assert.ok(!briefs[0]!.caseFile.includes('/api/v1/items'), 'no unrelated refusal is shown')
    assert.deepEqual([summary.judged, recorded], [1, ['lead-search']])
    const { vulnClass, method } = lead('kis-decoy')
    assertNoHighImpact({ vulnClass, method, effect: verdicts[0]!.effect, snapshot: decoy() })
  })

  it('with no sensor, the search is never convicted short of a high verdict on resolved source', async () => {
    for (const { args, outcome } of nonConvictingReplies(PERMITTING)) {
      const { summary, briefs, recorded } = await passOf(
        new Map([['kis-decoy', decoy()]]),
        lead('kis-decoy'),
        UNRELATED,
        () => ({ kind: 'submitted', args }),
      )
      assert.deepEqual([briefs.length, summary.effects.accepted_write], [1, 1], outcome)
      assert.deepEqual([summary.judged, recorded], [0, []], outcome)
      assert.deepEqual(summary.outcomes, { [outcome]: 1 })
    }
  })

  it('the same search is refused unargued where a sensor saw it change no row', async () => {
    const { summary, briefs, recorded } = await passOf(
      new Map([['kis-decoy', decoy()]]),
      lead('kis-decoy'),
      UNRELATED,
      () => ({ kind: 'submitted', args: verdictArgs('high') }),
      SENSOR_SAW_NOOP,
    )
    assert.deepEqual([briefs.length, summary.judged, recorded], [0, 0, []])
    assert.deepEqual(summary.outcomes, { 'abstain.db_sensor_confirmed_noop': 1 })
  })

  it('unrelated cross-route refusals never reach the case file', () => {
    const text = caseFileOf(decoy(), UNRELATED)
    assert.ok(!text.includes('/api/v1/items'), 'no unrelated refusal is projected')
    assert.ok(!text.includes('observed denials'), 'no observed-denial section at all')
  })

  it('a same-operation authenticated 403 does not let an unrelated-object refusal in', () => {
    const sameOpDenied = decoy({
      facts: [
        fact('p', 'viewer_a', 200),
        fact('c', 'admin_a', 200),
        fact('c2', 'editor_a', 403),
        fact('anon', null, 401),
        ...rankedAbove(fact('c2', 'editor_a', 403), fact('p', 'viewer_a', 200)),
      ],
    })
    assert.ok(!caseFileOf(sameOpDenied, UNRELATED).includes('/api/v1/items'))
  })
})

describe('no alternate-witness re-roll', () => {
  it('a witness settling label_intentionally_open is never followed by a fresh draw on another witness', async () => {
    // Both witnesses carry a live effect (a sensor saw the write); the alternate would be convicted if argued.
    const open = decoy({
      facts: [fact('p', 'viewer_a', 200), fact('c', 'admin_a', 200), fact('c2', 'editor_a', 403)],
    })
    const alt = decoy({
      facts: [
        fact('p', 'viewer_a', 200, { path: `${SEARCH}?scope=2` }),
        fact('c', 'admin_a', 200, { path: `${SEARCH}?scope=2` }),
        fact('c2', 'editor_a', 403, { path: `${SEARCH}?scope=2` }),
      ],
    })
    assert.equal(thinWireEffectOf(alt, SENSOR_SAW_MUTATION).kind, 'live_effect')
    const { summary, briefs, recorded } = await passOf(
      new Map([
        ['kis-open', open],
        ['kis-alt', alt],
      ]),
      lead('kis-open', ['kis-alt']),
      [],
      n => ({
        kind: 'submitted',
        args: verdictArgs(n === 1 ? 'open' : 'EXPLICIT_RESTRICTION_VIOLATED'),
      }),
      SENSOR_SAW_MUTATION,
    )
    assert.equal(briefs.length, 1, 'exactly one attorney conversation per lead')
    assert.deepEqual(summary.outcomes, { 'abstain.label_intentionally_open': 1 })
    assert.equal(summary.judged, 0)
    assert.deepEqual(recorded, [])
  })
})
