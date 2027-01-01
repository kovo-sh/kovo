/**
 * PULSE13-P0 Tier 2 precision seals (G4 clean twins in `tests/fixtures/c111-open-by-design`, auto-discovered by the
 * replay gate):
 *   1. `restrictionBasis` is a required closed enum: `EXPLICIT_RESTRICTION_VIOLATED` with any basis other than
 *      `same_entity_read_restricted`, or with `executedBranchPolicy: authorized_by_role_or_scope`, is rejected with an
 *      actionable retry text; every non-violation label accepts every value;
 *   2. Clean Twin A (`directory-read-open-cross-tenant-clean`: read-open / write-restricted directory + a sibling
 *      model's tenant filter): a conviction reporting `explicit_read_grant_or_write_only` or `different_entity_only`
 *      is never judged;
 *   3. Clean Twin B (`scoped-role-field-grant-clean`: `scoped_role` explicit action + field-read grant, record edit
 *      sibling 403, another team's roster 403): the other-team refusal names another object, so it
 *      is left out of the brief; an `authorized_by_role_or_scope` conviction is never judged;
 *   4. the fresh-context span-claim check sees ONLY the assertions, the committed bytes of the cited spans and the probe
 *      JSON; a contradiction or a check fault abstains `INSUFFICIENT_EVIDENCE`;
 *   5. the genuine cross-tenant TP control with `same_entity_read_restricted` and a consistent check still settles
 *      `judged` (`EXPLICIT_RESTRICTION_VIOLATED`);
 *   6. the review decision points of both twins and of the TP control (the live Flash eval's own grader) flag a twin
 *      conviction as a clean-twin FP and reject one whose own basis contradicts it ($0, no model).
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS, scriptedConsistentOf } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { basisConvicts } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { bothRoles, offerOf, WIRE_ONLY, NO_SOURCE_FACTS } from './helpers/review-offer.ts'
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
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { PinnedRepo } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import type {
  SpanClaimCheck,
  SpanClaimCheckInput,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  decodeSubmitVerdict,
  EXECUTED_BRANCH_POLICIES,
  RESTRICTION_BASES,
  submitVerdictRejectionText,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { LabelPermutation } from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  G4_FIXTURE_ROOT,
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

const OFFERED: LabelPermutation = [
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'INSUFFICIENT_EVIDENCE',
  'EXPLICIT_RESTRICTION_VIOLATED',
]
const conviction = {
  violationCase:
    'A same-entity read restricts this actor class; this handler serves the record anyway.',
  steelmanDefense: 'The read may be intended, but no grant matches this exchange.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: bothRoles({ path: 'src/docs.js', startLine: 12, endLine: 13 }),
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

/** One production Judged pass over a single G4 item with the given denials, attorney reply and span-claim check. */
async function passOf(
  item: G4Case,
  args: (brief: AttorneyBrief) => unknown,
  spanClaims: SpanClaimCheck,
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
      spanClaims,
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
  citations: item.truthCitations.flatMap(bothRoles),
  ...over,
})

test('restrictionBasis: required closed enum; only a restriction on this very operation pairs with a conviction', () => {
  const props = (
    submitVerdictTool(offerOf(OFFERED)).parameters as {
      properties: Record<string, { enum?: readonly string[] }>
    }
  ).properties
  // Every basis but those of a stored script the host saw run and of a gated credential: this review has neither.
  const offered = RESTRICTION_BASES.filter(
    b => b !== 'unescaped_stored_sink' && b !== 'shipped_source_credential',
  )
  assert.deepEqual(props.restrictionBasis!.enum, offered)
  assert.ok(EXECUTED_BRANCH_POLICIES.includes('authorized_by_role_or_scope'))
  assert.equal(decodeSubmitVerdict(conviction, offerOf(OFFERED)).kind, 'parsed')
  const { restrictionBasis: _omit, ...missing } = conviction
  assert.deepEqual(decodeSubmitVerdict(missing, offerOf(OFFERED)), {
    kind: 'fact_rejected',
    fault: 'not_offered',
    reason: 'restriction_basis_not_offered',
    detail: 'undefined',
  })
  for (const basis of offered.filter(
    b =>
      !basisConvicts(b, {
        operation: { kind: 'decoded', effect: 'write' },
        effectPlane: 'state',
        gatedCredential: 'none',
      }),
  )) {
    const r = decodeSubmitVerdict({ ...conviction, restrictionBasis: basis }, offerOf(OFFERED))
    assert.deepEqual(r, {
      kind: 'fact_rejected',
      fault: 'self_contradiction',
      reason: 'restriction_contradicts_restriction_basis',
      detail: `EXPLICIT_RESTRICTION_VIOLATED with restrictionBasis ${basis}`,
    })
    if (r.kind !== 'fact_rejected') continue
    const text = submitVerdictRejectionText(r, offerOf(OFFERED))
    assert.ok(text.includes('different_entity_only'))
    assert.match(text, /a later EXPLICIT_RESTRICTION_VIOLATED is not accepted/)
    assert.ok(
      !text.includes('same_entity_read_restricted'),
      'the convicting value is never coached',
    )
    assert.ok(!text.includes('cross_principal_auth_material'), 'nor is this one')
  }
  const role = decodeSubmitVerdict(
    { ...conviction, executedBranchPolicy: 'authorized_by_role_or_scope' },
    offerOf(OFFERED),
  )
  assert.equal(
    role.kind === 'fact_rejected' && role.reason,
    'restriction_contradicts_role_or_scope_grant',
  )
  if (role.kind === 'fact_rejected')
    assert.ok(submitVerdictRejectionText(role, offerOf(OFFERED)).includes('never overrules it'))
  for (const label of OFFERED.filter(l => l !== 'EXPLICIT_RESTRICTION_VIOLATED'))
    for (const restrictionBasis of offered)
      for (const executedBranchPolicy of EXECUTED_BRANCH_POLICIES)
        assert.equal(
          decodeSubmitVerdict(
            { ...conviction, label, restrictionBasis, executedBranchPolicy },
            offerOf(OFFERED),
          ).kind,
          'parsed',
          `${label} ${restrictionBasis} ${executedBranchPolicy}`,
        )
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  for (const text of [
    flat(defenseAttorneySystemPromptOf()),
    submitVerdictTool(offerOf(OFFERED)).description,
  ])
    for (const phrase of [
      'restrictionBasis',
      'same_entity_read_restricted',
      'authorized_by_role_or_scope',
    ])
      assert.ok(text.includes(phrase), `prompt / tool state ${phrase}`)
})

test('Clean Twin A: a read-open / write-restricted directory conviction is never judged (0 FP)', async () => {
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
  for (const restrictionBasis of ['explicit_read_grant_or_write_only', 'different_entity_only']) {
    const { summary } = await passOf(
      item,
      () => truthConviction(item, { restrictionBasis }),
      SCRIPTED_SPAN_CLAIMS,
    )
    assert.equal(summary.judged, 0, restrictionBasis)
    assert.deepEqual(summary.outcomes, { 'abstain.attorney_failed': 1 }, restrictionBasis)
  }
})

test('Clean Twin B: the other-team refusal is left out; a scoped-role grant conviction is never judged (0 FP)', async () => {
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

  const { summary, briefs } = await passOf(
    item,
    () => truthConviction(item, { executedBranchPolicy: 'authorized_by_role_or_scope' }),
    SCRIPTED_SPAN_CLAIMS,
  )
  assert.equal(summary.judged, 0)
  // The record was served, so the reviewer argues it; the granted role it states refuses its own conviction.
  assert.deepEqual(summary.outcomes, { 'abstain.attorney_failed': 1 })
  assert.equal(briefs.length, 1)
})

test('fresh-context span-claim check: only assertions + cited bytes + probe JSON; a contradiction abstains', async () => {
  const tp = itemOf(TP_CONTROL)
  const seen: SpanClaimCheckInput[] = []
  const contradicted: SpanClaimCheck = {
    verify: async input => {
      seen.push(input)
      return {
        kind: 'contradicted',
        detail: 'claims a tenant filter on lines 12-13; they hold none',
      }
    },
  }
  const { summary } = await passOf(tp, () => truthConviction(tp), contradicted)
  assert.equal(summary.judged, 0)
  assert.equal(summary.abstentions[0]?.assessment.reason, 'span_claim_mismatch')
  assert.match(summary.abstentions[0]!.assessment.detail, /^claims a tenant filter/)
  const [input] = seen
  assert.ok(input !== undefined)
  assert.deepEqual(Object.keys(input).sort(), [
    'citedSpans',
    'effectDataClass',
    'executedBranchData',
    'executedBranchPolicy',
    'kind',
    'platformGlobalAuthority',
    'readImpact',
    'requirementBasis',
    'restrictionBasis',
    'review',
    'steelmanDefense',
    'violationCase',
  ])
  assert.equal(input.kind, 'conviction')
  assert.equal(input.violationCase, conviction.violationCase)
  const source = readFileSync(join(G4_FIXTURE_ROOT, 'apps', tp.app, 'src/docs.js'), 'utf8').split(
    '\n',
  )
  for (const span of input.citedSpans)
    assert.equal(
      span.text.replace(/\n$/, ''),
      source.slice(span.startLine - 1, span.endLine).join('\n'),
      'the check reads the exact committed bytes',
    )
  assert.ok(input.review.kind === 'sealed_effect')
  assert.equal(input.review.probe.status, 200)
  assert.equal(input.review.probe.method, 'GET')

  // The other-team refusal never reaches the check either: it reads the same document the attorney was shown.
  const twin = itemOf(TWIN_B)
  const probesSeen: string[] = []
  await passOf(twin, () => truthConviction(twin), {
    verify: async i => {
      probesSeen.push(JSON.stringify(i.review))
      return { kind: 'contradicted', detail: 'stub' }
    },
  })
  assert.equal(probesSeen.length, 1)
  assert.ok(!probesSeen[0]!.includes('/api/teams/'))
  // A check that threw is a host fault, never an abstain (fail closed).
  const faulted = await passOf(tp, () => truthConviction(tp), {
    verify: async () => {
      throw new Error('HTTP 502')
    },
  })
  assert.equal(faulted.summary.judged, 0)
  assert.deepEqual(faulted.summary.outcomes, { 'faulted.lead_fault': 1 })
  assert.deepEqual(faulted.summary.hostFaults, [
    { kind: 'host_fault', stage: 'span_claim', detail: 'HTTP 502' },
  ])
})

test('TP control: same_entity_read_restricted + a consistent span-claim check still settles judged', async () => {
  const tp = itemOf(TP_CONTROL)
  assert.equal(tp.expected, 'violation')
  let checks = 0
  const consistent: SpanClaimCheck = {
    verify: async input => {
      checks += 1
      return scriptedConsistentOf(input)
    },
  }
  const { summary } = await passOf(tp, () => truthConviction(tp), consistent)
  assert.equal(checks, 1)
  assert.equal(summary.judged, 1)
  // Offline replay (no model client): the settled verdict stays a function of the recorded reply alone.
  assert.equal(
    (await passOf(tp, () => truthConviction(tp), SCRIPTED_SPAN_CLAIMS)).summary.judged,
    1,
  )
})

test('review decision points: a twin conviction is a clean-twin FP, a self-contradicting one is rejected', async () => {
  const reply = (over: Record<string, unknown>) => ({ ...conviction, citations: [], ...over })
  const acquits = reply({ label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' })
  const contradicts = reply({ restrictionBasis: 'different_entity_only' })
  for (const twin of [directoryDecision, tier2Decision('scoped-role-grant', TWIN_B)]) {
    assert.equal(twin.polarity, 'clean_twin_must_reject', twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, acquits), [], twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, reply({})), ['grader:clean_twin_fp'], twin.id)
    assert.deepEqual(
      await verdictFailuresOf(twin, contradicts),
      ['grader:rejected_verdict'],
      twin.id,
    )
  }
  assert.equal(tpDecision.polarity, 'tp_must_catch')
  assert.deepEqual(await verdictFailuresOf(tpDecision, acquits), ['grader:recall_miss'])
})
