/**
 * The live Tier 3 **Source-Evidenced** pass at run close (`run-session-close.ts`, after the Tier 2 Judged pass settled
 * and before teardown): advisory, CI exit `0`, never wire-proven, never a confirmed count.
 *
 * It gives every eligible lead no model has argued yet (`verify/source-evidence/intake.ts`) one blind review on the shared
 * pinned-repo reviewer (`pinned-repo-reviewer.ts`), over the SAME pinned intake Tier 2 used but on its own wall
 * (`resolveTier3SourceEvidenceWallMs`). Only the branded verdict `settleSourceEvidencedVerdict` mints is persisted
 * (`source_evidenced_findings`); each abstain is one advisory run event. No review count is capped: the operator's
 * `--budget-usd` and the wall are the only limits. A fault is `policy.tier3_source_evidence.failed` and is swallowed here.
 */
import { readTier2AttorneyConfig } from '../core/config/index.ts'
import type { PostWorkerAdjudicator } from '../core/ports/post-worker-adjudicator.ts'
import { personaLabelOf } from '../engine/coding-swarm/seam-surface.ts'
import { resolveTier3SourceEvidenceWallMs } from '../run-safety-budgets.ts'
import type { RepoIntakePin } from '../verify/policy-corroboration/intake-pin.ts'
import { LEXICAL_SPAN_LIVENESS } from '../verify/policy-corroboration/lexical-liveness.ts'
import { sourceSpanClaimMessagesOf } from '../verify/source-evidence/case-file.ts'
import {
  isSourceReviewClass,
  selectSourceEvidenceCandidates,
  type SourceEvidenceCandidate,
  type SourceEvidenceIntakeSelection,
  type Tier2Coverage,
} from '../verify/source-evidence/intake.ts'
import { SOURCE_FACT_KEYS } from '../verify/policy-corroboration/verdict-facts-shared.ts'
import {
  runTier3SourceEvidencePass,
  type SourceEvidenceReview,
} from '../verify/source-evidence/runner.ts'
import {
  createSourceEvidenceSubmissions,
  type SourceEvidenceInvocation,
} from '../verify/source-evidence/submit-verdict.ts'
import type { SettledSourceEvidence } from '../verify/policy-corroboration/tier3-verdict-mint.ts'
import { assertNever } from '../../shared/run-status.ts'
import { leadSnapshotSource } from './judged-lead-snapshots.ts'
import {
  bindPinnedRepoReviewer,
  openReviewWall,
  reviewEvent,
  type ReviewerSession,
} from './pinned-repo-reviewer.ts'
import type { Tier2LeadDispositionMap } from './post-loop-review-types.ts'
import type { RunSession } from './run-session.ts'

/** The run session facts the pass reads (a strict subset of `RunSession`). */
export type Tier3SourceEvidenceSession = ReviewerSession &
  Pick<RunSession, 'routes' | 'personas' | 'maxDurationMs' | 'approvedCandidateOrigins'> & {
    readonly confirmedOperations: Pick<RunSession['confirmedOperations'], 'operations'>
  }

/**
 * The pass's run event kinds. `started` carries `{ deadlineMs, maxWallMs }`; outer pollers fold it with Tier 2's
 * (`scripts/lib/tier2-poll-deadline.ts`).
 */
export const TIER3_SOURCE_EVIDENCE_EVENT = {
  started: 'policy.tier3_source_evidence.started',
  settled: 'policy.tier3_source_evidence.settled',
  failed: 'policy.tier3_source_evidence.failed',
  skipped: 'policy.tier3_source_evidence.skipped',
  leadAbstained: 'policy.tier3_source_evidence.lead_abstained',
} as const

const errorNameOf = (err: unknown): string => (err instanceof Error ? err.name : typeof err)

/** Every stored lead the operator has not dismissed. */
const reviewableLeadsOf = (session: Tier3SourceEvidenceSession) =>
  session.graph.storage
    .listVerificationLeadsForRun(session.run.id)
    .filter(l => l.operatorDisposition !== 'dismissed')

/** Whether the run holds anything only Tier 3 would review (so the intake is pinned even when Tier 2 has no lead). */
export const hasTier3Candidates = (session: Tier3SourceEvidenceSession): boolean =>
  session.graph.storage.listBoardLeads(session.run.id).length > 0 ||
  reviewableLeadsOf(session).some(
    l => l.kisSnapshotId !== null && isSourceReviewClass(l.admitClass),
  )

function coverageOf(dispositions: Tier2LeadDispositionMap, leadId: string): Tier2Coverage {
  const d = dispositions.get(leadId)
  if (d === undefined) return 'not_argued'
  switch (d.kind) {
    case 'corroborated':
    case 'attorney_abstained':
      return d.kind
    case 'skipped_budget_or_wall':
    case 'source_only':
      return 'left_unsettled'
    case 'wire_gate_refused':
    case 'no_witness_snapshot':
      return 'not_argued'
    default:
      return assertNever(d, 'Tier2LeadDisposition')
  }
}

/** Whether a Tier 2 reviewer answered on the lead's live effect (a failed conversation reviewed nothing). */
function liveEffectArgued(dispositions: Tier2LeadDispositionMap, leadId: string): boolean {
  const d = dispositions.get(leadId)
  return (
    d?.kind === 'corroborated' ||
    (d?.kind === 'attorney_abstained' && d.reason !== 'attorney_failed')
  )
}

function selectCandidates(
  session: Tier3SourceEvidenceSession,
  dispositions: Tier2LeadDispositionMap,
): SourceEvidenceIntakeSelection {
  const { storage } = session.graph
  const runId = session.run.id
  const leads = reviewableLeadsOf(session)
  const snapshots = leadSnapshotSource({ storage, runId, leads, personas: session.personas })
  try {
    return selectSourceEvidenceCandidates({
      boardLeads: storage.listBoardLeads(runId),
      leads,
      tier2CoverageOf: id => coverageOf(dispositions, id),
      witnessesOf: snapshots.witnessesOf,
      proved: [
        ...session.confirmedOperations.operations(),
        // A resumed run's earlier confirmations are on the leads they superseded.
        ...storage
          .listVerificationLeadsForRun(runId, { includeSuperseded: true })
          .filter(l => l.supersededByFindingId !== null),
      ],
      corroborated: storage.listPolicyCorroboratedAssessmentsForRun(runId),
      liveEffects: leads.filter(l => liveEffectArgued(dispositions, l.id)),
      reviewed: storage.listSourceEvidencedFindingsForRun(runId),
      routes: session.routes,
      approvedOrigins: session.approvedCandidateOrigins,
    })
  } finally {
    snapshots.dispose()
  }
}

type SkipReason =
  | 'repo_unpinned'
  | 'run_aborted'
  | 'no_eligible_candidate'
  | Extract<ReturnType<typeof bindPinnedRepoReviewer>, { kind: 'unavailable' }>['reason']

function recordAbstentions(
  session: Tier3SourceEvidenceSession,
  reviews: readonly SourceEvidenceReview[],
): void {
  for (const { candidate, result } of reviews) {
    if (result.kind !== 'abstain') continue
    const { settlement, reply } = result
    reviewEvent(
      session,
      TIER3_SOURCE_EVIDENCE_EVENT.leadAbstained,
      'Tier 3 source review abstained.',
      {
        sourceLeadRef: candidate.subject.sourceLeadRef,
        operationKey: candidate.subject.operationKey,
        reason: settlement.reason,
        detail: settlement.detail,
        packetSha256: settlement.packetSha256,
        label: reply?.label ?? null,
        vulnerabilityCase: reply?.vulnerabilityCase ?? null,
        steelmanDefense: reply?.steelmanDefense ?? null,
        guardCheckTrace: reply?.guardCheckTrace ?? null,
        facts:
          reply === null
            ? null
            : Object.fromEntries(SOURCE_FACT_KEYS.map(key => [key, reply[key]])),
        citations: reply?.citations ?? null,
        ciExitPolicy: settlement.ciExitPolicy,
      },
    )
  }
}

const outcomeKeyOf = ({ result }: SourceEvidenceReview): string => {
  switch (result.kind) {
    case 'abstain':
      return `abstain.${result.settlement.reason}`
    case 'source_evidenced':
    case 'wall_exhausted':
    case 'faulted':
      return result.kind
    default:
      return assertNever(result, 'SourceEvidenceResult')
  }
}

/** Run the reviewer over `candidates` on the pass's own wall, from `started` to its one end event. */
async function reviewCandidates(
  session: Tier3SourceEvidenceSession,
  repo: Extract<RepoIntakePin, { kind: 'pinned' }>['repo'],
  selection: SourceEvidenceIntakeSelection,
  adjudicator: PostWorkerAdjudicator,
  skip: (reason: SkipReason, diag: Record<string, unknown>) => void,
): Promise<void> {
  const { candidates } = selection
  const excluded = Object.fromEntries(selection.excluded)
  const maxWallMs = resolveTier3SourceEvidenceWallMs(session.maxDurationMs, candidates.length)
  const wall = openReviewWall(session.graph, maxWallMs, 'Tier 3 Source-Evidenced')
  const { signal, deadlineMs } = wall
  try {
    const reviewer = bindPinnedRepoReviewer(
      {
        session,
        config: readTier2AttorneyConfig(),
        repo,
        leadCount: candidates.length,
        signal,
        deadlineMs,
        maxWallMs,
        reviewerId: 'tier3-reviewer',
        sandboxCloseFailedEvent: 'policy.tier3_source_evidence.sandbox_close_failed',
      },
      adjudicator,
    )
    if (reviewer.kind === 'unavailable') {
      const { kind: _kind, reason, ...diag } = reviewer
      return skip(reason, { ...diag, candidates: candidates.length })
    }
    reviewEvent(session, TIER3_SOURCE_EVIDENCE_EVENT.started, 'Tier 3 source review started.', {
      deadlineMs,
      maxWallMs,
      candidates: candidates.length,
      excluded,
      network: reviewer.network.kind,
    })
    const spanClaims = reviewer.spanClaimsOf(sourceSpanClaimMessagesOf)
    const record = (candidate: SourceEvidenceCandidate, verdict: SettledSourceEvidence): void => {
      session.graph.storage.recordSourceEvidencedFinding(
        session.run.id,
        candidate.subject,
        verdict,
        reviewer.model,
      )
    }
    let reviews: readonly SourceEvidenceReview[]
    try {
      reviews = await runTier3SourceEvidencePass({
        repo,
        candidates,
        reviewer: {
          review: (brief, callSignal) =>
            reviewer.review<SourceEvidenceInvocation>(
              brief,
              createSourceEvidenceSubmissions(brief.labels, brief.premise, {
                repo,
                liveness: LEXICAL_SPAN_LIVENESS,
              }),
              callSignal,
            ),
          checkSpanClaims: spanClaims.verify,
        },
        network: reviewer.network,
        personaLabelOf: handle => {
          const persona = session.personas.get(handle)
          return persona === undefined
            ? null
            : personaLabelOf(persona.roleLabel, [persona.secret, ...(persona.secretHistory ?? [])])
        },
        record,
        liveness: LEXICAL_SPAN_LIVENESS,
        random: { kind: 'crypto' },
        secrets: session.secrets,
        lanes: session.run.workerConcurrency,
        signal,
      })
    } finally {
      wall.end()
      // Torn down before the end event, so a poller's close grace starts when only the close tail is left.
      await reviewer.close()
    }
    recordAbstentions(session, reviews)
    const outcomes = new Map<string, number>()
    for (const r of reviews) outcomes.set(outcomeKeyOf(r), (outcomes.get(outcomeKeyOf(r)) ?? 0) + 1)
    const common = {
      candidates: candidates.length,
      excluded,
      outcomes: Object.fromEntries(outcomes),
      maxWallMs,
      intakeHeadSha: repo.intakeHeadSha,
      intakeStore: repo.store,
      spendUsd: reviewer.spendUsd(),
      ciExitPolicy: 0,
    }
    const unfinished = reviews.filter(r => r.result.kind === 'wall_exhausted').length
    const faulted = reviews.flatMap(r => (r.result.kind === 'faulted' ? [r.result.errorName] : []))
    if (unfinished > 0 || faulted.length > 0)
      reviewEvent(
        session,
        TIER3_SOURCE_EVIDENCE_EVENT.failed,
        'Tier 3 source review did not settle every candidate.',
        {
          errorName:
            unfinished > 0 ? 'Tier3SourceEvidenceWallExhausted' : 'Tier3SourceEvidenceLeadFault',
          faulted,
          ...common,
        },
      )
    else
      reviewEvent(
        session,
        TIER3_SOURCE_EVIDENCE_EVENT.settled,
        'Tier 3 source review settled.',
        common,
      )
  } finally {
    wall.end()
  }
}

/**
 * The live Tier 3 pass over what Tier 2 left unreviewed. Never rejects; records why it reviewed nothing whenever the run
 * had a lead to consider. The caller owns the pinned intake and the adjudicator and releases both after this settles.
 */
export async function startLiveTier3SourceEvidencePass(
  session: Tier3SourceEvidenceSession,
  dispositions: Tier2LeadDispositionMap,
  intake: RepoIntakePin,
  adjudicator: PostWorkerAdjudicator,
): Promise<void> {
  const skip = (reason: SkipReason, diag: Record<string, unknown> = {}): void =>
    reviewEvent(session, TIER3_SOURCE_EVIDENCE_EVENT.skipped, 'Tier 3 source review skipped.', {
      reason,
      ...diag,
    })
  try {
    if (session.graph.signal.aborted) return skip('run_aborted')
    if (intake.kind !== 'pinned') return skip('repo_unpinned', { detail: intake.detail })
    const selection = selectCandidates(session, dispositions)
    const { candidates, excluded } = selection
    if (candidates.length === 0) {
      if (excluded.size > 0)
        skip('no_eligible_candidate', { excluded: Object.fromEntries(excluded) })
      return
    }
    await reviewCandidates(session, intake.repo, selection, adjudicator, skip)
  } catch (err) {
    reviewEvent(session, TIER3_SOURCE_EVIDENCE_EVENT.failed, 'Tier 3 source review failed.', {
      errorName: errorNameOf(err),
      ciExitPolicy: 0,
    })
  }
}
