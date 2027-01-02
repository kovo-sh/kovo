/**
 * A host error of a review (a thrown sandbox, provider or budget fault) settles `faulted.lead_fault`, never an abstain the
 * model gave; a conviction never asks the span-claim check, and what that check reads always holds the probe. Its own fault is
 * `1-span-claim-probe-size-and-fault.test.ts`.
 */
import { UNWATCHED_FACT_CHECK } from '../src/server/observability/post-loop-verdict-records.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { disclaimerInputOf } from './helpers/disclaimer-review.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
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
  POLICY_DISCLAIMER_SYSTEM_PROMPT,
  policyDisclaimerPromptOf,
} from '../src/server/verify/policy-corroboration/policy-disclaimer-check.ts'
import {
  spanClaimProbeOf,
  type SpanClaimCheckInput,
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
          return SCRIPTED_SPAN_CLAIMS.verify(input, signal, UNWATCHED_FACT_CHECK)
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
  test('a thrown conversation is a lead fault, never an abstain', async () => {
    const { summary, persisted, abstained } = await passOf(throws)
    assert.deepEqual(summary.outcomes, { 'faulted.lead_fault': 1 })
    assert.equal(summary.faulted, 1)
    assert.deepEqual(summary.hostFaults, [
      { kind: 'host_fault', stage: 'attorney', detail: 'run budget exhausted' },
    ])
    assert.deepEqual([persisted, abstained], [[], []], 'nothing is settled')
    assert.deepEqual(summary.spanClaims, {
      ...{ consistent: 0, contradicted: 0 },
      ...{ not_established: 0, decode_failed: 0 },
    })
  })

  test('a model that gives no verdict still abstains', async () => {
    const { summary, persisted } = await passOf(async () => ({
      kind: 'no_verdict',
      detail: 'ended',
    }))
    assert.deepEqual(summary.outcomes, { 'abstain.attorney_failed': 1 })
    assert.deepEqual([summary.faulted, summary.hostFaults, persisted], [0, [], []])
  })

  test('a conviction is judged without a check', async () => {
    const convicted = await passOf(submits)
    assert.deepEqual(convicted.persisted, ['judged'], JSON.stringify(convicted.summary.outcomes))
    assert.deepEqual([convicted.summary.faulted, convicted.checked], [0, []])
  })

  test('a fault the attorney port reports itself settles the same way', async () => {
    const { summary } = await passOf(async () => hostReviewFaultOf('attorney', 'sandbox gone'))
    assert.deepEqual(summary.outcomes, { 'faulted.lead_fault': 1 })
    assert.equal(summary.hostFaults[0]?.detail, 'sandbox gone')
  })

  test('a conversation the wall cut is unsettled, not a fault', async () => {
    const wall = new AbortController()
    const cut = await passOf(async () => {
      wall.abort(new Error('wall'))
      throw new Error('aborted')
    }, wall.signal)
    assert.deepEqual(cut.summary.outcomes, { 'unsettled.wall_exhausted': 1 })
    assert.deepEqual([cut.summary.faulted, cut.summary.hostFaults], [0, []])
  })
})

describe('the probe of a span-claim check', () => {
  test('a review over recorded exchanges always carries its probe, and reads how to use it', () => {
    const doc = defenseCaseDocOf({
      lead: { method: item.method, pathTemplate: item.pathTemplate },
      ...{ snapshot: live, secrets: [], observedDenials: [] },
      draw: hostDrawOf({ kind: 'seeded', seed: 7 }),
    })
    const probe = spanClaimProbeOf(doc)
    assert.equal(probe?.status, 200)
    const input = disclaimerInputOf({ review: { kind: 'sealed_effect', probe } })
    const { user } = policyDisclaimerPromptOf(input, 'standard')
    assert.match(POLICY_DISCLAIMER_SYSTEM_PROMPT, /PROBE: the recorded HTTP exchange under review/)
    const {
      hostMints: _own,
      credentialSignIn,
      mintedCredential,
      gatedCredential,
      authorityGain,
      ...shown
    } = probe
    for (const unrecorded of [credentialSignIn, mintedCredential, gatedCredential, authorityGain])
      assert.equal(unrecorded, 'none')
    assert.ok(user.endsWith(`\nPROBE\n${JSON.stringify(shown, null, 2)}`))
  })

  test('a recorded case whose capsule holds no probe exchange is never argued', async () => {
    const facts = live.facts.filter(f => f.exchangeId !== live.claims.probe)
    const run = await passOf(submits, undefined, {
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
