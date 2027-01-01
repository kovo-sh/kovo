/**
 * A host error of a review (a thrown sandbox, provider or budget fault) settles `faulted.lead_fault`, never an abstain the
 * model gave; and the span-claim check always reads the probe its review rests on.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { scriptedConsistentOf } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyPort,
  type Tier2JudgedPass,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { hostReviewFaultOf } from '../src/server/verify/policy-corroboration/host-review-fault.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimPromptOf,
  type ConvictionClaims,
  type SpanClaimCheckInput,
  type SpanClaimFinding,
  type SpanClaimProbe,
  type SpanClaimReview,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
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

const submits: AttorneyPort['argue'] = async () => ({ kind: 'submitted', args: CONVICTION })

/** One production pass over that case: its summary, what the span-claim check read, and the persisted verdicts. */
async function passOf(
  argue: AttorneyPort['argue'],
  verify: (input: SpanClaimCheckInput) => Promise<SpanClaimFinding> = async input =>
    scriptedConsistentOf(input),
  signal: AbortSignal = new AbortController().signal,
  patch: Partial<Pick<Tier2JudgedPass, 'snapshotOf'>> = {},
) {
  const checked: SpanClaimCheckInput[] = []
  const persisted: string[] = []
  const abstained: string[] = []
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    ...{ repo, leads: [lead], snapshotOf: () => live, signal, secrets: [], lanes: 1 },
    onProviderStrain: () => () => undefined,
    source: NO_SOURCE_FACTS,
    settledChoices: new Map(),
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
          return verify(input)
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
  test('a thrown conversation or claim check is a lead fault, never an abstain', async () => {
    for (const [stage, run] of [
      ['attorney', () => passOf(throws)],
      ['span_claim', () => passOf(submits, throws)],
    ] as const) {
      const { summary, persisted, abstained } = await run()
      assert.deepEqual(summary.outcomes, { 'faulted.lead_fault': 1 }, stage)
      assert.equal(summary.faulted, 1)
      assert.deepEqual(summary.hostFaults, [
        { kind: 'host_fault', stage, detail: 'run budget exhausted' },
      ])
      assert.deepEqual([persisted, abstained], [[], []], 'nothing is settled')
      assert.deepEqual(summary.spanClaims, {
        ...{ consistent: 0, contradicted: 0 },
        ...{ not_established: 0, decode_failed: 0 },
      })
    }
  })

  test('a model that gives no verdict or no usable report still abstains', async () => {
    const silent = await passOf(async () => ({ kind: 'no_verdict', detail: 'ended' }))
    const unread = await passOf(submits, async () => ({
      kind: 'decode_failed',
      detail: 'no report',
    }))
    for (const [{ summary, persisted }, reason] of [
      [silent, 'attorney_failed'],
      [unread, 'span_claim_decode_failed'],
    ] as const) {
      assert.deepEqual(summary.outcomes, { [`abstain.${reason}`]: 1 })
      assert.deepEqual([summary.faulted, summary.hostFaults, persisted], [0, [], []])
    }
  })

  test('a consistent conviction is judged; a contradicted one never is', async () => {
    const convicted = await passOf(submits)
    assert.deepEqual(convicted.persisted, ['judged'], JSON.stringify(convicted.summary.outcomes))
    assert.equal(convicted.summary.faulted, 0)
    const refuted = await passOf(submits, async () => ({
      kind: 'contradicted',
      detail: 'd',
    }))
    assert.deepEqual(refuted.summary.outcomes, { 'abstain.span_claim_mismatch': 1 })
    assert.deepEqual(refuted.persisted, [])
  })

  test('a fault the attorney port reports itself settles the same way', async () => {
    const { summary } = await passOf(async () => hostReviewFaultOf('attorney', 'sandbox gone'))
    assert.deepEqual(summary.outcomes, { 'faulted.lead_fault': 1 })
    assert.equal(summary.hostFaults[0]?.detail, 'sandbox gone')
  })

  test('a conversation the wall cut is unsettled, not a fault', async () => {
    const wall = new AbortController()
    const cut = await passOf(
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
  const messagesOf = (input: ConvictionClaims) => ({
    system: SPAN_CLAIM_SYSTEM_PROMPT,
    user: spanClaimPromptOf(input, 'standard').user,
  })

  test('a review over recorded exchanges always carries its probe, and reads how to use it', async () => {
    const [input] = (await passOf(submits)).checked
    assert.ok(input?.kind === 'conviction' && input.review.kind === 'sealed_effect')
    assert.equal(input.review.probe.status, 200)
    const { system, user } = messagesOf(input)
    assert.match(system, /PROBE: the recorded HTTP exchange under review/)
    assert.match(system, /states a status, field or value that\s+no PROBE exchange/)
    const {
      hostMints: _own,
      credentialSignIn,
      mintedCredential,
      gatedCredential,
      authorityGain,
      ...shown
    } = input.review.probe
    for (const unrecorded of [credentialSignIn, mintedCredential, gatedCredential, authorityGain])
      assert.equal(unrecorded, 'none')
    assert.ok(user.endsWith(`\nPROBE\n${JSON.stringify(shown, null, 2)}`))
    assert.match(system, /literally contradicted by the CITED SPANS or the PROBE:\n/)
  })

  test('a recorded case whose capsule holds no probe exchange is never argued', async () => {
    const facts = live.facts.filter(f => f.exchangeId !== live.claims.probe)
    const run = await passOf(submits, undefined, undefined, {
      snapshotOf: () => ({ ...live, facts }),
    })
    assert.deepEqual([run.summary.argued, run.checked, run.persisted], [0, [], []])
    assert.equal(run.summary.leads, 1, JSON.stringify(run.summary.outcomes))
  })

  test('by type, no review exists without a probe', () => {
    // @ts-expect-error a sealed effect names its probe
    const without: SpanClaimReview = { kind: 'sealed_effect' }
    // @ts-expect-error and `null` is none
    const none: SpanClaimReview = { kind: 'sealed_effect', probe: null }
    assert.notEqual(without, none)
  })
})
