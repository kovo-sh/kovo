/**
 * A host error of a review (a thrown sandbox, provider or budget fault) settles `faulted.lead_fault`, never an abstain the
 * model gave; and the span-claim check reads a probe exactly when the review rests on recorded exchanges.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyPort,
  type Tier2JudgedPass,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { hostReviewFaultOf } from '../src/server/verify/policy-corroboration/host-review-fault.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  spanClaimSystemPromptOf,
  spanClaimUserMessageOf,
  type SpanClaimCheckInput,
  type SpanClaimFinding,
  type SpanClaimProbe,
  type SpanClaimReview,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { FactScope } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { bothRoles, NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-w2-02-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))

const item = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
const repo = await stageAppRepo(item.app, SCRATCH)
const live = g4SnapshotOf(item)
const lead = storedLeadOf(
  'w2-02',
  selectWireLeads({ rows: [{ id: item.id, snapshot: live }], confirmed: [] }).leads[0]!,
)
const ORIGIN = g4OriginOf(item.app)

const CONVICTION = {
  violationCase: 'A same-entity read restricts this actor class; this handler serves it anyway.',
  steelmanDefense: 'The read may be intended, but no grant matches it.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: item.truthCitations.flatMap(bothRoles),
} as const

type Evidence = SpanClaimReview['kind']
const EVIDENCES: readonly Evidence[] = ['sealed_effect', 'recorded_wire_unproved', 'source_claim']

/** The leads of one case resting on `evidence`. */
function caseOf(evidence: Evidence): Pick<Tier2JudgedPass, 'leads' | 'snapshotOf' | 'source'> {
  const facts = { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN] }
  if (evidence !== 'source_claim') {
    const snapshot = evidence === 'sealed_effect' ? live : servedOnlyCapsule(live)
    return { leads: [lead], snapshotOf: () => snapshot, source: facts }
  }
  const post = {
    ...{ id: 'claimed', area: 'src', route: 'GET /claimed', origin: null, routePath: null },
    ...{ oracle: 'intra_tenant_rbac', text: 'A viewer can read what only an editor may.' },
  }
  const routes = [{ origin: ORIGIN, method: 'GET', pathTemplate: '/claimed' }]
  return {
    leads: [],
    snapshotOf: () => null,
    source: { ...facts, boardLeads: [post], routes },
  }
}

const submits: AttorneyPort['argue'] = async () => ({ kind: 'submitted', args: CONVICTION })

/** One production pass over that case: its summary, what the span-claim check read, and the persisted verdicts. */
async function passOf(
  evidence: Evidence,
  argue: AttorneyPort['argue'],
  verify: () => Promise<SpanClaimFinding> = async () => ({ kind: 'consistent' }),
  signal: AbortSignal = new AbortController().signal,
  patch: Partial<Pick<Tier2JudgedPass, 'snapshotOf'>> = {},
) {
  const checked: SpanClaimCheckInput[] = []
  const persisted: string[] = []
  const abstained: string[] = []
  const { leads, snapshotOf, source } = caseOf(evidence)
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    ...{ repo, leads, snapshotOf, signal, secrets: [], lanes: 1 },
    onProviderStrain: () => () => undefined,
    source: { ...source, record: () => void persisted.push('source_evidenced') },
    observedDenialsOf: () => [],
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    record: () => void persisted.push('judged'),
    onAbstain: o => void abstained.push(o.kind),
    attorney: {
      argue,
      spanClaims: {
        verify: input => {
          checked.push(input)
          return verify()
        },
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 7 },
    ...patch,
  })
  return { summary, checked, persisted, abstained }
}

const throws = async (): Promise<never> => {
  throw new Error('run budget exhausted')
}

describe('HostReviewFault', () => {
  for (const evidence of EVIDENCES) {
    const abstainOf = evidence === 'sealed_effect' ? 'abstain' : 'source_abstain'

    test(`${evidence}: a thrown conversation or claim check is a lead fault, never an abstain`, async () => {
      for (const [stage, run] of [
        ['attorney', () => passOf(evidence, throws)],
        ['span_claim', () => passOf(evidence, submits, throws)],
      ] as const) {
        const { summary, persisted, abstained } = await run()
        assert.deepEqual(summary.outcomes, { 'faulted.lead_fault': 1 }, stage)
        assert.equal(summary.faulted, 1)
        assert.deepEqual(summary.hostFaults, [
          { kind: 'host_fault', stage, detail: 'run budget exhausted' },
        ])
        assert.deepEqual([persisted, abstained], [[], []], 'nothing is settled')
        assert.deepEqual(summary.spanClaims, { consistent: 0, contradicted: 0, unverifiable: 0 })
      }
    })

    test(`${evidence}: a model that gives no verdict or no usable report still abstains`, async () => {
      const silent = await passOf(evidence, async () => ({ kind: 'no_verdict', detail: 'ended' }))
      const unread = await passOf(evidence, submits, async () => ({
        kind: 'unverifiable',
        detail: 'no report',
      }))
      for (const [{ summary, persisted }, reason] of [
        [silent, 'attorney_failed'],
        [unread, 'span_claim_check_failed'],
      ] as const) {
        assert.deepEqual(summary.outcomes, { [`${abstainOf}.${reason}`]: 1 })
        assert.deepEqual([summary.faulted, summary.hostFaults, persisted], [0, [], []])
      }
    })

    test(`${evidence}: a consistent conviction settles in its own tier; a contradicted one never does`, async () => {
      const convicted = await passOf(evidence, submits)
      const tier = evidence === 'sealed_effect' ? 'judged' : 'source_evidenced'
      assert.deepEqual(convicted.persisted, [tier], JSON.stringify(convicted.summary.outcomes))
      assert.equal(convicted.summary.faulted, 0)
      const refuted = await passOf(evidence, submits, async () => ({
        kind: 'contradicted',
        detail: 'd',
      }))
      assert.deepEqual(refuted.summary.outcomes, { [`${abstainOf}.span_claim_mismatch`]: 1 })
      assert.deepEqual(refuted.persisted, [])
    })
  }

  test('a fault the attorney port reports itself settles the same way', async () => {
    const { summary } = await passOf('sealed_effect', async () =>
      hostReviewFaultOf('attorney', 'sandbox gone'),
    )
    assert.deepEqual(summary.outcomes, { 'faulted.lead_fault': 1 })
    assert.equal(summary.hostFaults[0]?.detail, 'sandbox gone')
  })

  test('a conversation the wall cut is unsettled, not a fault', async () => {
    const wall = new AbortController()
    const cut = await passOf(
      'sealed_effect',
      async () => {
        wall.abort(new Error('wall'))
        throw new Error('aborted')
      },
      undefined,
      wall.signal,
    )
    assert.deepEqual(cut.summary.outcomes, { 'unsettled.wall_exhausted': 1 })
    assert.deepEqual([cut.summary.faulted, cut.summary.hostFaults], [0, []])
  })
})

describe('the probe of a span-claim check', () => {
  const messagesOf = (input: SpanClaimCheckInput) => ({
    system: spanClaimSystemPromptOf(input.review, input.scope),
    user: spanClaimUserMessageOf(input),
  })

  test('a review over recorded exchanges always carries its probe, and reads how to use it', async () => {
    for (const evidence of ['sealed_effect', 'recorded_wire_unproved'] as const) {
      const [input] = (await passOf(evidence, submits)).checked
      assert.ok(input?.review.kind === evidence)
      assert.equal(input.review.probe.status, 200)
      const { system, user } = messagesOf(input)
      assert.match(system, /PROBE: the recorded HTTP exchange under review/)
      assert.match(system, /states a status, field or value that\s+no PROBE exchange/)
      assert.ok(user.endsWith(`\nPROBE\n${JSON.stringify(input.review.probe, null, 2)}`))
    }
  })

  test('a source claim is never told of a probe, in either scope', async () => {
    const [input] = (await passOf('source_claim', submits)).checked
    assert.deepEqual(input?.review, { kind: 'source_claim', operation: 'GET /claimed' })
    for (const scope of ['access_control', 'not_access_control'] as const satisfies FactScope[]) {
      const { system, user } = messagesOf({ ...input!, scope })
      assert.doesNotMatch(system + user, /probe/i, scope)
      assert.match(system, /No HTTP exchange was recorded/)
      // The rules that need no probe stay: a claim the cited lines refute is still contradicted.
      assert.match(system, /literally contradicted by the CITED SPANS:\n/)
      assert.match(system, /the unguarded_path lines\s+do not contain the code violationCase/)
      assert.ok(user.includes('\noperation: GET /claimed\n'))
    }
  })

  test('a recorded case whose capsule holds no probe exchange is never argued', async () => {
    const facts = live.facts.filter(f => f.exchangeId !== live.claims.probe)
    const run = await passOf('sealed_effect', submits, undefined, undefined, {
      snapshotOf: () => ({ ...live, facts }),
    })
    assert.deepEqual([run.summary.argued, run.checked, run.persisted], [0, [], []])
    assert.equal(run.summary.leads, 1, JSON.stringify(run.summary.outcomes))
  })

  test('by type, no review over recorded exchanges exists without a probe, and no claim has one', () => {
    const operation = 'GET /x'
    // @ts-expect-error a sealed effect names its probe
    const sealed: SpanClaimReview = { kind: 'sealed_effect', probe: null }
    // @ts-expect-error so does a review over exchanges that proved nothing
    const recorded: SpanClaimReview = { kind: 'recorded_wire_unproved', operation }
    const probe = {} as SpanClaimProbe
    // @ts-expect-error a claim about the source has none
    const claim: SpanClaimReview = { kind: 'source_claim', operation, probe }
    assert.equal(new Set([sealed, recorded, claim]).size, 3)
  })
})
