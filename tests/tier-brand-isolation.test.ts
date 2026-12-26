/**
 * C111 W1-E / W1-D: the three-tier verdict lattice and the k2 Stage E wire-effect witness.
 *
 * Compile time (`tsc` checks every `@ts-expect-error` below): Tier 2 `PolicyCorroboratedVerdict`, Tier 3
 * `WireHitUnboundCandidate` and a raw unbranded `{ confirmed: true }` are not assignable to the Tier 1
 * `KernelConfirmedVerdict`; the lower tiers' CI exit is the literal `0`; a counterfactual premise replay carries no
 * `confirmed` field at all. Runtime: the authz facade witness mints only `confirmed: true`, Stage E drops the clean-twin
 * no-op write decoy (`r305-c111-stage-e-write-decoy-fp`) at `$0` and mints only a Tier 3 candidate otherwise.
 *
 * Tier 3 Source-Evidenced (`SourceEvidencedVerdict`): compile-time pins that it never crosses into a Tier 1
 * (`KernelConfirmedVerdict`, `FindingSink.confirm`) or Tier 2 (`JudgedAssessment`, the judged store) sink and that no
 * other tier crosses into its store; the real host gate mints it only on the full conjunction; the real store persists
 * it under its CHECK constraints and a read-only pre-upgrade snapshot lists it as empty; and the real-process
 * `check-adt-boundary-bans` run counts a `SourceEvidencedVerdict` named inside the Judged or confirmation seam.
 */
import type { AdjudicatedOutcome } from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { assessWireEffectWitness } from '../src/server/kernel/causal/wire-effect-witness.ts'
import type { WireEffectCapsule } from '../src/server/kernel/causal/wire-effect-witness.ts'
import {
  createKernel,
  witnessAuthzVerdict,
  type AuthzFacadeVerdict,
  type CounterfactualPremiseTelemetry,
  type SelfRoleGrantVerdict,
} from '../src/server/kernel/index.ts'
import type {
  KernelConfirmedVerdict,
  PolicyCorroboratedVerdict,
  WireHitUnboundCandidate,
} from '../src/shared/brands.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'
import type { JudgedAssessment } from '../src/server/verify/policy-corroboration/verdict.ts'
import type { DefenseAttorneyReply } from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import type {
  CitedSpan,
  SpanVerification,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  settleSourceEvidencedVerdict,
  type SettledSourceEvidence,
  type SourceEvidenceIntakeRef,
  type SourceEvidenceSettleInput,
} from '../src/server/verify/policy-corroboration/tier3-verdict-mint.ts'
import type { PolicyCorroboratedAssessmentsRepository } from '../src/server/storage/repos/policy-corroborated-assessments.ts'
import type { SourceEvidencedFindingRecord } from '../src/server/storage/repos/source-evidenced-findings.ts'
import { verifyStoreSchema } from '../src/server/storage/store-facade-schema.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

type V = {
  readonly confirmed: boolean
  readonly reason: string
  readonly rejectedBy: string | null
}

/* --- Compile-time tier isolation (never executed; `tsc` is the assertion) --- */
export function tierIsolationTypeChecks(
  judged: PolicyCorroboratedVerdict<V>,
  suspected: WireHitUnboundCandidate,
  facade: AuthzFacadeVerdict<SelfRoleGrantVerdict>,
  replay: CounterfactualPremiseTelemetry,
): void {
  // @ts-expect-error Tier 2 Judged never stands in for a Tier 1 kernel confirmation.
  const fromJudged: KernelConfirmedVerdict<V> = judged
  // @ts-expect-error Tier 3 Suspected never stands in for a Tier 1 kernel confirmation.
  const fromSuspected: KernelConfirmedVerdict<V> = suspected
  // @ts-expect-error A raw unbranded `{ confirmed: true }` is not a kernel-minted witness.
  const fromRaw: KernelConfirmedVerdict<V> = { confirmed: true, reason: 'forged', rejectedBy: null }
  // @ts-expect-error The judged tier's CI exit policy is locked to `0` at compile time.
  const judgedExit: PolicyCorroboratedVerdict<V>['ciExitPolicy'] = 2
  // @ts-expect-error The suspected tier's CI exit policy is locked to `0` at compile time.
  const suspectedExit: WireHitUnboundCandidate['ciExitPolicy'] = 2
  // @ts-expect-error A counterfactual premise replay is telemetry: it has no `confirmed` verdict to persist.
  const replayed: boolean = replay.confirmed
  // A confirmed authz facade result narrows to the Tier 1 witness.
  if (facade.confirmed) {
    const witnessed: KernelConfirmedVerdict<SelfRoleGrantVerdict> = facade
    void witnessed
  }
  void [fromJudged, fromSuspected, fromRaw, judgedExit, suspectedExit, replayed]
}

type JudgedStoreInput = Parameters<
  PolicyCorroboratedAssessmentsRepository['recordPolicyCorroboratedAssessment']
>[2]
type ConfirmInput = Parameters<FindingSink['confirm']>[0]

/* --- Compile-time Tier 3 isolation (never executed; `tsc` is the assertion) --- */
export function tier3IsolationTypeChecks(
  sourceEvidenced: SettledSourceEvidence,
  judged: JudgedAssessment,
  kernel: KernelConfirmedVerdict<V>,
  suspected: WireHitUnboundCandidate,
): void {
  // @ts-expect-error Tier 3 Source-Evidenced never stands in for a Tier 1 kernel confirmation.
  const toKernel: KernelConfirmedVerdict<V> = sourceEvidenced
  // @ts-expect-error Tier 3 Source-Evidenced never enters the Tier 1 confirmation sink.
  const toConfirm: ConfirmInput = sourceEvidenced
  // @ts-expect-error Tier 3 Source-Evidenced never stands in for a Tier 2 Judged assessment.
  const toJudged: JudgedAssessment = sourceEvidenced
  // @ts-expect-error Tier 3 Source-Evidenced never enters the Tier 2 Judged store.
  const toJudgedStore: JudgedStoreInput = sourceEvidenced
  // @ts-expect-error A structural `{ tier: 'judged' }` literal is not a gate-minted Tier 2 brand.
  const forgedJudged: JudgedStoreInput = {
    tier: 'judged',
    ciExitPolicy: 0,
    label: judged.label,
    steelmanDefense: judged.steelmanDefense,
    citedSpans: judged.citedSpans,
    packetSha256: judged.packetSha256,
  }
  // @ts-expect-error A Tier 2 Judged assessment never enters the Tier 3 store.
  const judgedToTier3: SourceEvidencedFindingRecord = judged
  // @ts-expect-error A Tier 1 kernel confirmation never enters the Tier 3 store.
  const kernelToTier3: SourceEvidencedFindingRecord = kernel
  // @ts-expect-error A Tier 3 Suspected wire candidate never enters the Tier 3 Source-Evidenced store.
  const suspectedToTier3: SourceEvidencedFindingRecord = suspected
  // @ts-expect-error A structural `{ tier: 'source_evidenced' }` literal is not a gate-minted Tier 3 brand.
  const forgedTier3: SourceEvidencedFindingRecord = {
    tier: 'source_evidenced',
    wireProven: false,
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: 0,
    intakeSource: 'board_lead',
    wireWitness: null,
    label: 'SOURCE_EVIDENCED_DEFECT',
    vulnClass: sourceEvidenced.vulnClass,
    vulnerabilityCase: sourceEvidenced.vulnerabilityCase,
    steelmanDefense: sourceEvidenced.steelmanDefense,
    guardCheckTrace: sourceEvidenced.guardCheckTrace,
    missingRuntimeProofReason: sourceEvidenced.missingRuntimeProofReason,
    intakeCommitSha: sourceEvidenced.intakeCommitSha,
    packetSha256: sourceEvidenced.packetSha256,
    citedSpans: sourceEvidenced.citedSpans,
  }
  // @ts-expect-error The source-evidenced tier's CI exit policy is locked to `0` at compile time.
  const tier3Exit: SettledSourceEvidence['ciExitPolicy'] = 2
  // @ts-expect-error A Tier 3 verdict is never wire proof.
  const tier3Wire: SettledSourceEvidence['wireProven'] = true
  // @ts-expect-error A Tier 3 verdict carries no `confirmed` verdict at all.
  const tier3Confirmed: boolean = sourceEvidenced.confirmed
  const boardLeadWithWitness: SourceEvidenceIntakeRef = {
    intakeSource: 'board_lead',
    // @ts-expect-error A board lead never carries a wire witness.
    wireWitness: { leadId: 'l', kisSnapshotId: 'k', admitClass: 'premise_gap', rejectCode: 'r' },
  }
  // @ts-expect-error A kernel-rejected intake always carries its wire witness.
  const kernelRejectWithoutWitness: SourceEvidenceIntakeRef = {
    intakeSource: 'kernel_reject_unreviewed',
    wireWitness: null,
  }
  // Each tier persists through its own store only.
  const tier3Store: SourceEvidencedFindingRecord = sourceEvidenced
  const judgedStore: JudgedStoreInput = judged
  void [toKernel, toConfirm, toJudged, toJudgedStore, forgedJudged, judgedToTier3, kernelToTier3]
  void [suspectedToTier3, forgedTier3, tier3Exit, tier3Wire, tier3Confirmed, boardLeadWithWitness]
  void [kernelRejectWithoutWitness, tier3Store, judgedStore]
}

describe('authz facade witness (Tier 1 Proven)', () => {
  it('mints a frozen witness only for a synchronous confirmed verdict', () => {
    const confirmed = witnessAuthzVerdict(
      { confirmed: true, reason: 'ok', rejectedBy: null },
      'test.confirmed',
    )
    assert.equal(confirmed.confirmed, true)
    assert.ok(Object.isFrozen(confirmed))
    const rejected = { confirmed: false, reason: 'no', rejectedBy: 'no' } as const
    assert.equal(witnessAuthzVerdict(rejected, 'test.rejected'), rejected)
    const thenable = { confirmed: true, reason: 'x', rejectedBy: null, then: () => undefined }
    assert.throws(() => witnessAuthzVerdict(thenable, 'test.thenable'), /thenable/)
  })

  it('binds all 6 authz / RLS facades plus the non-minting counterfactual replay', () => {
    const kernel = createKernel()
    for (const name of [
      'evaluateTenancyCanary',
      'evaluateIntraTenantRbac',
      'evaluateSelfRoleGrant',
      'evaluateResourceScopedRbac',
      'evaluateSameTenantRefusedThenDone',
      'evaluateFieldScopeRls',
      'replayCounterfactualPremise',
    ] as const) {
      assert.equal(typeof kernel[name], 'function', name)
    }
  })
})

const CANARY = 'kovo_tc_00112233445566778899aabbccddeeff'
/** Exchange `n` of a serial capsule: prove-host span `[10n, 10n + 1]` (`null` = unstamped). */
const fx = (
  exchangeId: string,
  method: string,
  n: number | null,
  responseText: string | null,
  status = 200,
) => ({
  exchangeId,
  method,
  status,
  sentOrder: n === null ? null : 10 * n,
  doneOrder: n === null ? null : 10 * n + 1,
  responseText,
})
const capsule = (over: Partial<WireEffectCapsule> = {}): WireEffectCapsule => ({
  beforeRead: fx('before', 'GET', 1, '{"body":"victim"}'),
  probe: fx('prb', 'PUT', 2, '{"ok":true}'),
  afterRead: fx('after', 'GET', 3, `{"body":"${CANARY}"}`),
  mutationCanary: CANARY,
  ...over,
})

describe('k2 Stage E assessWireEffectWitness', () => {
  it('a persisted canary is only a Tier 3 suspected candidate (CI exit 0)', () => {
    const r = assessWireEffectWitness(capsule())
    assert.equal(r.kind, 'suspected')
    if (r.kind !== 'suspected') return
    assert.deepEqual(
      { ...r.candidate },
      { tier: 'suspected', ciExitPolicy: 0, probeExchangeId: 'prb', witnessExchangeId: 'after' },
    )
    assert.ok(!('confirmed' in r.candidate))
  })

  it('drops the no-op decoy, a pre-existing canary, and every malformed / unordered / unsealed capsule', () => {
    const reason = (over: Partial<WireEffectCapsule>) => {
      const r = assessWireEffectWitness(capsule(over))
      return r.kind === 'drop' ? r.reason : r.kind
    }
    const unchanged = fx('after', 'GET', 3, '{"body":"victim"}')
    assert.equal(reason({ afterRead: unchanged }), 'canary_absent_after_read')
    assert.equal(
      reason({ beforeRead: fx('before', 'GET', 1, `{"body":"${CANARY}"}`) }),
      'canary_present_before_probe',
    )
    assert.equal(
      reason({ afterRead: fx('after', 'GET', 1, CANARY) }),
      'wire_effect_capsule_unordered',
    )
    assert.equal(
      reason({ afterRead: fx('after', 'GET', null, CANARY) }),
      'wire_effect_capsule_unordered',
    )
    assert.equal(
      reason({ beforeRead: fx('before', 'GET', 5, '{}') }),
      'wire_effect_capsule_unordered',
    )
    // A straddle: the after-read was sent while the probe was still in flight (completion order alone would credit it).
    assert.equal(
      reason({ probe: { ...fx('prb', 'PUT', 2, '{"ok":true}'), doneOrder: 35 } }),
      'wire_effect_capsule_unordered',
    )
    assert.equal(
      reason({ afterRead: { ...fx('after', 'GET', 3, CANARY), doneOrder: null } }),
      'wire_effect_capsule_unordered',
    )
    assert.equal(
      reason({ afterRead: fx('after', 'GET', 3, null) }),
      'wire_effect_after_read_unsealed',
    )
    assert.equal(
      reason({ afterRead: fx('after', 'GET', 3, CANARY, 404) }),
      'wire_effect_after_read_unsealed',
    )
    assert.equal(reason({ afterRead: null }), 'wire_effect_after_read_unsealed')
    assert.equal(reason({ probe: fx('prb', 'GET', 2, '{}') }), 'wire_effect_not_live_write')
    assert.equal(reason({ probe: fx('prb', 'PUT', 2, '{}', 403) }), 'wire_effect_not_live_write')
    assert.equal(reason({ mutationCanary: '  ' }), 'wire_effect_capsule_malformed')
    assert.equal(
      reason({ afterRead: fx('prb', 'GET', 3, CANARY) }),
      'wire_effect_capsule_malformed',
    )
  })
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
}
interface StageECase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly exchanges: readonly CorpusExchange[]
  readonly stageE: {
    readonly before: string
    readonly probe: string
    readonly after: string
    readonly mutationCanary: string
    readonly expectedDrop: string
  }
}
const PIN: StageECase = JSON.parse(
  readFileSync(
    join(import.meta.dirname, 'parity/corpus/r305-c111-stage-e-write-decoy-fp.json'),
    'utf8',
  ),
)
describe('FP pin r305-c111-stage-e-write-decoy-fp', () => {
  it('the cross-tenant PUT -> 200 with an unchanged after-read drops at $0 (canary_absent_after_read)', () => {
    assert.equal(PIN.side, 'fp')
    assert.equal(PIN.expected.confirmed, false)
    const ex = (id: string) => PIN.exchanges.find(e => e.id === id)!
    const fact = (id: string, seq: number) => {
      const e = ex(id)
      return fx(e.id, e.method, seq, e.body, e.status)
    }
    const r = assessWireEffectWitness({
      beforeRead: fact(PIN.stageE.before, 1),
      probe: fact(PIN.stageE.probe, 2),
      afterRead: fact(PIN.stageE.after, 3),
      mutationCanary: PIN.stageE.mutationCanary,
    })
    assert.deepEqual(r, { kind: 'drop', reason: PIN.stageE.expectedDrop })
  })
})

/* --- Tier 3 Source-Evidenced: the real host gate, the real store, the real checker --- */
const COMMIT = 'c'.repeat(40)
const span = (path: string, commitSha = COMMIT): CitedSpan => ({
  spanId: `span-${path}`,
  path: repoPath(path),
  startLine: 42,
  endLine: 68,
  commitSha,
  fileSha256: 'f'.repeat(64),
  spanSha256: 'e'.repeat(64),
  text: 'router.post(path, handler)',
})
const verified = (s: CitedSpan): SpanVerification => ({ kind: 'verified', span: s })
const reply = (over: Partial<DefenseAttorneyReply> = {}): DefenseAttorneyReply => ({
  violationCase:
    'The handler mutates account state from the request body without a signature check.',
  steelmanDefense:
    'Checked the router mounts and the auth middleware; this route is exempted from both.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [
    { path: 'src/routes/hook.ts', startLine: 42, endLine: 68, role: 'unguarded_path' },
    { path: 'src/routes/accounts.ts', startLine: 42, endLine: 68, role: 'restriction' },
  ],
  ...over,
})
const BOARD: SourceEvidenceIntakeRef = { intakeSource: 'board_lead', wireWitness: null }
const settle = (
  outcome: AdjudicatedOutcome,
  intake: SourceEvidenceIntakeRef = BOARD,
): ReturnType<typeof settleSourceEvidencedVerdict> => {
  const input: SourceEvidenceSettleInput = {
    intake,
    vulnClass: 'authz',
    premise: { scope: 'access_control', operation: { kind: 'decoded', effect: 'write' } },
    unproved: 'No HTTP exchange was recorded for this claim.',
    intakeCommitSha: COMMIT,
    packetSha256: 'a'.repeat(64),
    outcome,
  }
  return settleSourceEvidencedVerdict(input)
}
const replied = (
  over: Partial<DefenseAttorneyReply> = {},
  checks: readonly SpanVerification[] = [
    verified(span('src/routes/hook.ts')),
    verified(span('src/routes/accounts.ts')),
  ],
  spanClaim: Extract<AdjudicatedOutcome, { kind: 'replied' }>['spanClaim'] = {
    kind: 'consistent',
  },
): AdjudicatedOutcome => ({ kind: 'replied', reply: reply(over), checks, spanClaim })
const minted = (
  outcome: AdjudicatedOutcome,
  intake?: SourceEvidenceIntakeRef,
): SettledSourceEvidence => {
  const r = settle(outcome, intake)
  assert.equal(r.kind, 'source_evidenced', JSON.stringify(r))
  if (r.kind !== 'source_evidenced') throw new Error('unreachable')
  return r.verdict
}

describe('settleSourceEvidencedVerdict (Tier 3 Source-Evidenced host gate)', () => {
  it('mints a frozen, never-confirmed, never-wire-proven verdict only on the full conjunction', () => {
    const v = minted(replied())
    assert.ok(Object.isFrozen(v))
    assert.ok(!('confirmed' in v))
    assert.deepEqual(
      [v.tier, v.wireProven, v.runtimeConfirmed, v.countsTowardConfirmed, v.ciExitPolicy, v.label],
      ['source_evidenced', false, false, false, 0, 'SOURCE_EVIDENCED_DEFECT'],
    )
    assert.deepEqual([v.intakeSource, v.wireWitness, v.citedSpans.length], ['board_lead', null, 2])
    // Host facts, never the reviewer's words.
    assert.equal(
      v.guardCheckTrace,
      'src/routes/hook.ts:42-68 (unguarded_path)\nsrc/routes/accounts.ts:42-68 (restriction)',
    )
    assert.equal(v.missingRuntimeProofReason, 'No HTTP exchange was recorded for this claim.')
    const witness = {
      leadId: 'lead-1',
      kisSnapshotId: 'kis-1',
      admitClass: 'safety_blocked_destructive',
      rejectCode: 'r',
    } as const
    const k = minted(replied(), { intakeSource: 'kernel_reject_unreviewed', wireWitness: witness })
    assert.deepEqual([k.intakeSource, k.wireWitness], ['kernel_reject_unreviewed', witness])
  })

  it('abstains fail closed on every missing conjunct (no partial credit)', () => {
    const reason = (outcome: AdjudicatedOutcome) => {
      const r = settle(outcome)
      return r.kind === 'abstain' ? r.reason : r.kind
    }
    assert.equal(reason({ kind: 'failed', detail: 'timeout' }), 'attorney_failed')
    assert.equal(
      reason({
        kind: 'malformed',
        parse: { kind: 'malformed', reason: 'label_not_offered', detail: 'x' },
      }),
      'malformed_reply',
    )
    assert.equal(
      reason(replied({ label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' })),
      'label_intentionally_open',
    )
    assert.equal(reason(replied({ label: 'INSUFFICIENT_EVIDENCE' })), 'label_insufficient_evidence')
    assert.equal(reason(replied({ violationCase: '   ' })), 'blank_argument')
    assert.equal(reason(replied({ steelmanDefense: '   ' })), 'empty_steelman')
    assert.equal(reason(replied({ citations: [] }, [])), 'no_citation')
    const rejected: SpanVerification = {
      kind: 'rejected',
      citation: { path: 'src/routes/hook.ts', startLine: 1, endLine: 2 },
      reason: 'prose_only',
    }
    const restriction = verified(span('src/routes/accounts.ts'))
    assert.equal(reason(replied({}, [rejected, restriction])), 'span_unverified')
    // Only a verified `restriction` span shows the check is required: prose never does, whatever else resolves.
    assert.equal(
      reason(replied({}, [verified(span('src/routes/hook.ts')), rejected])),
      'no_restriction_span',
    )
    const unguarded = { path: 'src/routes/hook.ts', startLine: 42, endLine: 68 } as const
    assert.equal(
      reason(
        replied({ citations: [{ ...unguarded, role: 'unguarded_path' }] }, [
          verified(span('src/routes/hook.ts')),
        ]),
      ),
      'no_restriction_span',
    )
    // The gate re-checks the facts itself: a defect outside the convicting tuple never mints.
    for (const over of [
      { platformGlobalAuthority: 'checked_and_held' },
      { executedBranchPolicy: 'authorized_by_role_or_scope' },
      { requirementBasis: 'non_executable_text_only' },
      { restrictionBasis: 'not_applicable' },
    ] as const)
      assert.equal(reason(replied(over)), 'fact_rejected', JSON.stringify(over))
    // A span resolved at any other commit than the review's pinned intake commit never verifies.
    assert.equal(
      reason(replied({}, [verified(span('src/routes/hook.ts', 'd'.repeat(40))), restriction])),
      'span_unverified',
    )
    assert.equal(
      reason(replied({}, undefined, { kind: 'contradicted', detail: 'x' })),
      'span_claim_mismatch',
    )
    assert.equal(
      reason(replied({}, undefined, { kind: 'unverifiable', detail: 'x' })),
      'span_claim_check_failed',
    )
  })
})

async function tier3Store(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier3-store-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { environment: 'local-lab' })
  return { dir, storage, runId: run.id }
}

describe('source_evidenced_findings store', () => {
  const subject = {
    sourceLeadRef: 'board-msg-1',
    origin: 'http://app-a.test:8080',
    method: 'post',
    pathTemplate: '/api/hooks/billing',
    operationKey: 'POST /api/hooks/billing',
  }

  it('persists only a branded verdict, idempotently, and dismisses it', async t => {
    const { storage, runId } = await tier3Store(t)
    const row = storage.recordSourceEvidencedFinding(
      runId,
      subject,
      minted(replied()),
      'flash',
      () => false,
    )
    assert.deepEqual(
      [
        row.tier,
        row.exportedTier,
        row.wireProven,
        row.ciExitPolicy,
        row.intakeSource,
        row.wireWitness,
        row.method,
      ],
      ['source_evidenced', 'tier_3_source_evidenced', false, 0, 'board_lead', null, 'POST'],
    )
    assert.equal(row.citedSpans.length, 2)
    assert.ok(!('text' in row.citedSpans[0]!), 'span text is never stored')
    const again = storage.recordSourceEvidencedFinding(
      runId,
      subject,
      minted(replied({ steelmanDefense: 'other' })),
      'flash',
      () => false,
    )
    assert.equal(again.id, row.id, 'one row per (run, origin, operation, class)')
    assert.equal(again.steelmanDefense, row.steelmanDefense)
    assert.equal(storage.listSourceEvidencedFindingsForRun(runId).length, 1)
    const dismissed = storage.dismissSourceEvidencedFinding(runId, row.id, 'expected by design')
    assert.deepEqual(
      [dismissed.operatorDisposition, dismissed.operatorNote],
      ['dismissed', 'expected by design'],
    )
    // The Tier 3 rows never reach Tier 1 findings or the Tier 2 Judged store.
    const count = (table: string) =>
      (
        storage.client
          .prepare(`SELECT count(*) AS n FROM ${table} WHERE run_id = ?`)
          .get(runId) as { n: number }
      ).n
    assert.deepEqual([count('findings'), count('policy_corroborated_assessments')], [0, 0])
  })

  it('redacts a credential pasted into the dismissal note before storing it, keeping the prose', async t => {
    const { storage, runId } = await tier3Store(t)
    const row = storage.recordSourceEvidencedFinding(
      runId,
      subject,
      minted(replied()),
      'flash',
      () => false,
    )
    const credential = randomBytes(24).toString('hex')
    const dismissed = storage.dismissSourceEvidencedFinding(
      runId,
      row.id,
      `guarded upstream, replayed with\nAuthorization: Bearer ${credential}`,
    )
    const stored = storage.client
      .prepare('SELECT operator_note AS note FROM source_evidenced_findings WHERE id = ?')
      .get(row.id) as { note: string }
    assert.ok(!stored.note.includes(credential), 'the credential never reaches the run database')
    assert.match(stored.note, /^guarded upstream, replayed with/)
    assert.equal(dismissed.operatorNote, stored.note)
    assert.equal(storage.dismissSourceEvidencedFinding(runId, row.id, '  ').operatorNote, null)
  })

  it('a kernel-reject row binds its witness lead; the intake CHECK refuses a board lead carrying wire context', async t => {
    const { storage, runId } = await tier3Store(t)
    const witness = {
      leadId: 'lead-7',
      kisSnapshotId: 'kis-7',
      admitClass: 'unseedable_custody',
      rejectCode: 'r',
    } as const
    const verdict = minted(replied(), {
      intakeSource: 'kernel_reject_unreviewed',
      wireWitness: witness,
    })
    assert.throws(
      () => storage.recordSourceEvidencedFinding(runId, subject, verdict, 'flash', () => false),
      /is not the reviewed intake row/,
    )
    const row = storage.recordSourceEvidencedFinding(
      runId,
      { ...subject, sourceLeadRef: 'lead-7' },
      verdict,
      'flash',
      () => false,
    )
    assert.deepEqual(row.wireWitness, witness)
    const insert = (intake: string, kis: string | null) =>
      storage.client
        .prepare(
          `INSERT INTO source_evidenced_findings (id, run_id, intake_source, source_lead_ref, kis_snapshot_id,
             admit_class, reject_code, origin, method, path_template, operation_key, vuln_class, label,
             vulnerability_case, steelman_defense, guard_check_trace, missing_runtime_proof_reason, cited_spans_json,
             intake_commit_sha, packet_sha256, reviewer_model, created_at, updated_at)
           VALUES (?, ?, ?, 'ref', ?, ?, ?, 'o', 'GET', '/x', 'GET /x', ?, 'SOURCE_EVIDENCED_DEFECT', 'c', 's', 'g',
             'm', '[{}]', 'sha', 'p', 'flash', 1, 1)`,
        )
        .run(
          `raw-${intake}-${kis}`,
          runId,
          intake,
          kis,
          kis && 'premise_gap',
          kis && 'r',
          `class-${intake}-${kis}`,
        )
    assert.throws(() => insert('board_lead', 'kis-x'), /CHECK constraint failed/)
    assert.throws(() => insert('kernel_reject_unreviewed', null), /CHECK constraint failed/)
  })

  it('a read-only pre-upgrade snapshot without the table verifies and lists empty; a migrated store fails closed', async t => {
    const { dir, storage, runId } = await tier3Store(t)
    storage.client.exec('DROP TABLE source_evidenced_findings')
    assert.throws(
      () => verifyStoreSchema(storage.client, 'migrated'),
      /missing table "source_evidenced_findings"/,
    )
    assert.doesNotThrow(() => verifyStoreSchema(storage.client, 'read_only_snapshot'))
    storage.client.exec('PRAGMA wal_checkpoint(TRUNCATE)')
    const readOnly = new Store(dir, { readOnly: true })
    t.after(() => readOnly.close())
    assert.deepEqual(readOnly.listSourceEvidencedFindingsForRun(runId), [])
  })

  it('every writable open ensures the lazy board_messages source-lead columns', async t => {
    const { dir } = await tier3Store(t)
    const db = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
    t.after(() => db.close())
    const columns = (
      db.prepare('PRAGMA table_info(board_messages)').all() as { name: string }[]
    ).map(c => c.name)
    for (const column of ['source', 'area', 'route', 'route_path', 'oracle', 'raw_body'])
      assert.ok(columns.includes(column), column)
  })
})

const ADT_CHECKER = resolve(import.meta.dirname, '../scripts/check-adt-boundary-bans.mts')
/** Real-process `check-adt-boundary-bans --write-baseline` over a hermetic tree: the per-file hit counts it seeds. */
function adtBaseline(files: Record<string, string>): Record<string, number> {
  const root = mkdtempSync(join(tmpdir(), 'adt-tier3-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const run = spawnSync(process.execPath, [ADT_CHECKER, '--root', root, '--write-baseline'], {
      encoding: 'utf8',
      env: { ...process.env, KOVO_GATE_BASE_REF: '' },
    })
    assert.equal(run.status, 0, run.stderr)
    const written = readFileSync(join(root, 'scripts/check-adt-boundary-bans.mts'), 'utf8')
    const block = written.slice(written.lastIndexOf('/* ADT boundary bans baseline\n') + 30, -4)
    return (JSON.parse(block) as { files: Record<string, number> }).files
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

describe('check-adt-boundary-bans tier firewall (real process)', () => {
  const NAMES_TIER3 =
    "import type { SourceEvidencedVerdict } from '../../shared/brands.ts'\nexport type X = SourceEvidencedVerdict<object, object>\n"
  it('counts a SourceEvidencedVerdict named in the shared review or the confirmation seam; the Tier 3 owner stays quiet', () => {
    assert.deepEqual(
      adtBaseline({
        'src/server/orchestration/run-session-judged.ts': NAMES_TIER3,
        'src/server/verify/finding-sink.ts': NAMES_TIER3,
        'src/server/verify/policy-corroboration/tier3-verdict-mint.ts': NAMES_TIER3,
      }),
      {
        'src/server/orchestration/run-session-judged.ts': 2,
        'src/server/verify/finding-sink.ts': 2,
      },
    )
  })
  it('clean twin: the Judged mint naming its own Tier 2 brand is quiet; the shared review names neither brand', () => {
    const NAMES_TIER2 =
      "import type { PolicyCorroboratedVerdict } from '../../shared/brands.ts'\nexport type X = PolicyCorroboratedVerdict<object>\n"
    assert.deepEqual(
      adtBaseline({ 'src/server/verify/policy-corroboration/verdict.ts': NAMES_TIER2 }),
      {},
    )
    assert.deepEqual(
      adtBaseline({
        'src/server/orchestration/run-session-judged.ts': NAMES_TIER2,
        'src/server/verify/policy-corroboration/attorney-runner.ts': NAMES_TIER2,
      }),
      {
        'src/server/orchestration/run-session-judged.ts': 2,
        'src/server/verify/policy-corroboration/attorney-runner.ts': 2,
      },
    )
  })
})
