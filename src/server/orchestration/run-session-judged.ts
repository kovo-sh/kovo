/**
 * The live Tier 2 **Judged** pass at run close: advisory, CI exit `0`, strictly BEFORE teardown.
 *
 * Phase 2 of the run close (`run-session-close.ts#startPostLoopReview`) starts it right after `settleRunSessionLeads` persisted the run's open `verification_leads` and
 * BEFORE `dispose_clones` / `stop_refreshers` / `release_live_claim` / `settle_run_status`, so persona clones and
 * refreshers are still live while it runs; the close tail waits for it, bounded by the pass's own registered wall
 * (`resolveTier2JudgedWallMs(session.maxDurationMs, leads)`: Phase 1 already spent the run wall). The pass records its deadline
 * on `policy.tier2_judged.started`, so the outer poller extends its stop past it. Every lead runs one uncaged
 * Defense-Attorney conversation concurrently on the shared pinned-repo reviewer (`pinned-repo-reviewer.ts`: a turn driver
 * whose tool surface is `bash` + `submit_verdict`):
 *   - `bash` runs in the attorney's own sandbox (`createSeamSandbox`: `/repos` read-only, a fresh `/kovo-scratch`,
 *     `/kovo-shared/kovo.d.ts` + `docs/*.md`), never `kovo-board`; when the scan completed, its live broker stays open
 *     READ-ONLY past `engine.run` (the post-worker adjudicator, disposed by `closeRunSession` once Phase 2 settled)
 *     and a plain `kovo-run` call is one `GET` / `HEAD`-only explore round over it (`liveReadOnlyKovoRun`); the prompt
 *     and tool text say `There is no network.` only when no live broker is bound (`AttorneyNetwork`);
 *   - `/repos` is an export of the pinned intake commit, never the live checkout (`intake-pin.ts`);
 *   - the conversation ends at a `submit_verdict` that is its turn's only tool call (or a text-only turn / refused
 *     turn: abstain, never Judged);
 *   - once the pass wall enters its wrap-up window (`reviewWrapUpNoticeOf`), ONE `[host notice]` user message is
 *     appended (earlier turns untouched) asking for `submit_verdict` now; no turn count is ever capped.
 * Each case file also carries the run's host-recorded same-origin observed denials (`judged-observed-denials.ts`: the
 * probe actor refused 401/403 on a sibling route an object another persona was served 2xx; raw broker facts only).
 * Phase 2 starts on a fresh run provider circuit (Phase 1's cooldowns are not inherited) and its stall-credited horizon
 * is hard-stopped at the pass wall, so no provider wait can outlive `maxWallMs`. Each lead settles on its own: a lead
 * still arguing at the wall never erases a sibling's persisted verdict.
 * The model is operator-configurable (`KOVO_TIER2_ATTORNEY_PROFILE`, any provider family). Every citation is
 * resolved at the run's pinned intake commit; ONLY a `judged` verdict is persisted (`policy_corroborated_assessments`);
 * each `abstain` is one advisory `policy.tier2_judged.lead_abstained` run event (reason, detail, reply, packet hash).
 * What the pass did with each lead is returned (`Tier2LeadDispositionMap`) so Tier 3 never re-reviews an argued one.
 * A fault is recorded as `policy.tier2_judged.failed` and swallowed here: Tier 2 never changes the CLI exit code.
 */
import { readTier2AttorneyConfig } from '../core/config/index.ts'
import type { PostWorkerAdjudicator } from '../core/ports/post-worker-adjudicator.ts'
import { LEXICAL_SPAN_LIVENESS } from '../verify/policy-corroboration/lexical-liveness.ts'
import { bootstrapV9Routes } from '../engine/live-bootstrap.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { resolveTier2JudgedBudget, resolveTier2JudgedWallMs } from '../run-safety-budgets.ts'
import type {
  AttorneyNetwork,
  ObservedDenialFact,
} from '../verify/policy-corroboration/case-file.ts'
import { personaLabelOf } from '../engine/coding-swarm/seam-surface.ts'
import { observedDenialIndexOf } from './judged-observed-denials.ts'
import { judgedSpanClaimMessagesOf } from './run-session-span-claims.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import { leadSnapshotSource } from './judged-lead-snapshots.ts'
import {
  runTier2JudgedPass,
  settlePostRun,
  type AttorneyInvocation,
  type AttorneyPort,
  type LeadAbstention,
} from '../verify/policy-corroboration/attorney-runner.ts'
import type { PinnedRepo, RepoIntakePin } from '../verify/policy-corroboration/intake-pin.ts'
import { submitTurnVerdict } from '../verify/policy-corroboration/judged-turn-verdict-guard.ts'
import { createVerdictSubmissions } from '../verify/policy-corroboration/verdict-submissions.ts'
import type { JudgedAssessment } from '../verify/policy-corroboration/verdict.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { Tier2LeadDisposition, Tier2LeadDispositionMap } from './post-loop-review-types.ts'
import {
  bindPinnedRepoReviewer,
  openReviewWall,
  reviewEvent,
  type ReviewerSession,
  type ReviewerUnavailable,
  type ReviewPassWindow,
} from './pinned-repo-reviewer.ts'
import type { RunSession } from './run-session.ts'

/** Why the pass did not run (every open lead stays Tier 3 Suspected; recorded on `policy.tier2_judged.skipped`). */
export type Tier2SkipReason =
  | 'no_mounted_repo'
  | 'repo_unpinned'
  | 'no_open_leads'
  | ReviewerUnavailable['reason']

/** The run session facts the pass reads (a strict subset of `RunSession`). */
export type Tier2JudgedSession = ReviewerSession &
  Pick<RunSession, 'repoDir' | 'intakeSnapshotParent' | 'routes' | 'personas' | 'maxDurationMs'> & {
    readonly graph: Pick<RunSession['graph'], 'trace'>
  }

/** What a binder hands the pass: a bound attorney (closed after the pass), or why none can run. */
export type Tier2AttorneyBinding =
  | {
      readonly kind: 'bound'
      readonly port: AttorneyPort
      /** What the attorney's `bash` reaches beyond its sandbox (picks the prompt + tool network text). */
      readonly network: AttorneyNetwork
      readonly close: () => Promise<void>
      readonly spendUsd: () => number
    }
  | ReviewerUnavailable

export interface Tier2AttorneyBindInput extends ReviewPassWindow {
  readonly session: Tier2JudgedSession
}

export type Tier2AttorneyBinder = (input: Tier2AttorneyBindInput) => Tier2AttorneyBinding

/**
 * The pass's run event kinds. `started` carries `{ deadlineMs, maxWallMs }` (the pass wall) and is followed by
 * a `settled` or `failed` once the pass ends; outer pollers read the pair (`scripts/lib/tier2-poll-deadline.ts`).
 */
export const TIER2_JUDGED_EVENT = {
  started: 'policy.tier2_judged.started',
  settled: 'policy.tier2_judged.settled',
  failed: 'policy.tier2_judged.failed',
  skipped: 'policy.tier2_judged.skipped',
  leadAbstained: 'policy.tier2_judged.lead_abstained',
  leadJudged: 'policy.tier2_judged.lead_judged',
} as const

type PassSummary = Awaited<ReturnType<typeof runTier2JudgedPass>>

/**
 * One `policy.tier2_judged.lead_abstained` event per abstained lead (advisory telemetry: never a finding, CI exit `0`).
 * Returns the summary without `abstentions`, so the pass end event carries counts only.
 */
function recordAbstentions(
  session: Tier2JudgedSession,
  summary: PassSummary,
  denialCounts: ReadonlyMap<string, number>,
): Omit<PassSummary, 'abstentions' | 'sourceOnly'> & { readonly sourceOnly: number } {
  const { abstentions, sourceOnly, ...counts } = summary
  for (const a of abstentions)
    reviewEvent(session, TIER2_JUDGED_EVENT.leadAbstained, 'Tier 2 Judged lead abstained.', {
      ...abstainDetailOf(a),
      // An empty denial index is visible per lead (`null`: the lead's case file was never built).
      observedDenialCount: denialCounts.get(a.lead.id) ?? null,
    })
  return { ...counts, sourceOnly: sourceOnly.length }
}

/** The pass's activation counters: what it argued, on which sealed effects, and how many sandboxes were open at once. */
function countReview(session: Tier2JudgedSession, summary: PassSummary): void {
  const { trace } = session.graph
  const { state_delta, disclosure, db_row } = summary.effects
  trace.count('policy.review.effect.state_delta', state_delta)
  trace.count('policy.review.effect.disclosure', disclosure)
  trace.count('policy.review.effect.db_row', db_row)
  trace.count('policy.review.effect.served_only', summary.sourceOnly.length)
  trace.count('policy.review.candidates_argued', summary.argued)
  trace.count('policy.review.peak_sandboxes', summary.peakSandboxes)
}

/**
 * The routes the denial index joins against, read at pass time: the session-open routes (Phase-0 catalogs) plus every
 * route persisted since (live surface probing), deduplicated by `routeKey` with the session-open route kept.
 */
function judgedRoutesOf(session: Tier2JudgedSession): readonly GridRoute[] {
  const byKey = new Map(session.routes.map(r => [r.routeKey, r]))
  for (const r of bootstrapV9Routes(session.graph.storage, session.run))
    if (!byKey.has(r.routeKey)) byKey.set(r.routeKey, r)
  return [...byKey.values()]
}

const abstainDetailOf = ({ lead, assessment, reply }: LeadAbstention): Record<string, unknown> => ({
  leadId: lead.id,
  operation: assessment.operation,
  reason: assessment.reason,
  detail: assessment.detail,
  packetSha256: assessment.packetSha256,
  label: reply?.label ?? null,
  violationCase: reply?.violationCase ?? null,
  platformGlobalAuthority: reply?.platformGlobalAuthority ?? null,
  executedBranchData: reply?.executedBranchData ?? null,
  executedBranchPolicy: reply?.executedBranchPolicy ?? null,
  restrictionBasis: reply?.restrictionBasis ?? null,
  requirementBasis: reply?.requirementBasis ?? null,
  steelmanDefense: reply?.steelmanDefense ?? null,
  citations: reply?.citations ?? null,
  ciExitPolicy: assessment.ciExitPolicy,
})

type PassEnd =
  | { readonly kind: 'settled'; readonly summary: PassSummary }
  | { readonly kind: 'faulted'; readonly error: unknown }
  | { readonly kind: 'lead_faulted'; readonly summary: PassSummary }
  | { readonly kind: 'wall_exhausted'; readonly summary: PassSummary }

/** A settled pass's end: unsettled leads (the wall aborted them) outrank per-lead faults, then a clean settle. */
const passEndOf = (summary: PassSummary): PassEnd =>
  summary.wallExhausted > 0
    ? { kind: 'wall_exhausted', summary }
    : summary.faulted > 0
      ? { kind: 'lead_faulted', summary }
      : { kind: 'settled', summary }

/** The open leads one Judged pass argues, and the judgeable ones its operator budget left out. */
export interface Tier2JudgedPlan {
  readonly leads: readonly StoredVerificationLead[]
  readonly truncated: readonly StoredVerificationLead[]
}

const skipJudged = (
  session: Tier2JudgedSession,
  reason: Tier2SkipReason,
  diag: Record<string, unknown> = {},
): void =>
  reviewEvent(session, TIER2_JUDGED_EVENT.skipped, 'Tier 2 Judged pass skipped.', {
    reason,
    ...diag,
  })

/** The run's judgeable leads, or `null` when the pass has nothing to argue (the skip is recorded). */
export function planTier2JudgedPass(session: Tier2JudgedSession): Tier2JudgedPlan | null {
  if (session.repoDir === null) {
    skipJudged(session, 'no_mounted_repo')
    return null
  }
  const budget = resolveTier2JudgedBudget({ runWorkload: session.routes.length })
  // Every lead the operator has not dismissed: an operator Re-verify (`reverify_requested`) asks for MORE scrutiny, so
  // it must never starve the lead out of Defense-Attorney corroboration (repeat upserts keep the disposition).
  const open = session.graph.storage
    .listVerificationLeadsForRun(session.run.id)
    .filter(l => l.operatorDisposition !== 'dismissed')
  // Sealed-capsule leads first; an `explore_unproved` lead (no capsule) is argued over its cited raw wire rows
  // (`judged-lead-snapshots.ts`), under the run's own state pollution, and must still pass the host wire gate before
  // any attorney call.
  const judgeable = [
    ...open.filter(l => l.kisSnapshotId !== null),
    ...open.filter(l => l.kisSnapshotId === null && l.admitClass === 'explore_unproved'),
  ]
  if (judgeable.length === 0) {
    skipJudged(session, 'no_open_leads')
    return null
  }
  return {
    leads: judgeable.slice(0, budget.maxCalls),
    truncated: judgeable.slice(budget.maxCalls),
  }
}

/** Whether the `$0` host wire gate refused the lead (no model was called), or a model call preceded the abstain. */
function abstainDispositionOf({ lead, assessment }: LeadAbstention): Tier2LeadDisposition {
  const { reason, packetSha256 } = assessment
  switch (reason) {
    case 'probe_unrecorded':
    case 'probe_not_served':
    case 'wire_read_lacks_counterparty_data':
    case 'anonymous_public_object':
    case 'own_object_disclosed':
    case 'db_sensor_confirmed_noop':
    case 'intervening_state_pollution':
      return { kind: 'wire_gate_refused', leadId: lead.id, reason }
    case 'effect_served_only':
      return { kind: 'source_only', leadId: lead.id }
    case 'attorney_failed':
    case 'malformed_reply':
    case 'label_intentionally_open':
    case 'label_insufficient_evidence':
    case 'empty_steelman':
    case 'no_citation':
    case 'span_unverified':
    case 'span_claim_mismatch':
    case 'span_claim_check_failed':
      return { kind: 'attorney_abstained', leadId: lead.id, reason, packetSha256 }
    default:
      return assertNever(reason, 'AbstainReason')
  }
}

/**
 * Run the Judged pass over the run's pinned intake (`run-session-close.ts` pins it once for every review tier and owns
 * its release). Settles within `resolveTier2JudgedWallMs` with what the pass did with each lead; an unpinned intake is
 * the `repo_unpinned` skip. Never rejects: a fault is `policy.tier2_judged.failed`.
 */
export async function startTier2JudgedPass(
  session: Tier2JudgedSession,
  plan: Tier2JudgedPlan,
  intake: RepoIntakePin,
  binder: Tier2AttorneyBinder,
): Promise<Tier2LeadDispositionMap> {
  const { leads } = plan
  const dispositions = new Map<string, Tier2LeadDisposition>()
  const settle = (d: Tier2LeadDisposition): void => void dispositions.set(d.leadId, d)
  for (const l of plan.truncated) settle({ kind: 'skipped_budget_or_wall', leadId: l.id })
  if (intake.kind !== 'pinned') {
    const sealAborted = session.graph.signal.aborted
    skipJudged(session, 'repo_unpinned', { sealAborted, detail: intake.detail })
    return dispositions
  }
  // The pass wall: registered, proportional to the run wall and the passed lead count (no separate Judged wall knob).
  const maxWallMs = resolveTier2JudgedWallMs(session.maxDurationMs, leads.length)
  const wall = openReviewWall(session.graph, maxWallMs, 'Tier 2 Judged')
  const { signal, deadlineMs } = wall
  try {
    await judgeOver(intake.repo)
  } catch (err) {
    reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged pass failed.', {
      errorName: err instanceof Error ? err.name : typeof err,
      ciExitPolicy: 0,
    })
  } finally {
    wall.end()
  }
  return dispositions

  /** The pass over the sealed intake (returns at once when no attorney binds: the skip or failure is recorded). */
  async function judgeOver(repo: PinnedRepo): Promise<void> {
    let binding: Tier2AttorneyBinding
    try {
      binding = binder({
        session,
        config: readTier2AttorneyConfig(),
        repo,
        leadCount: leads.length,
        signal,
        deadlineMs,
        maxWallMs,
      })
    } catch (err) {
      reviewEvent(
        session,
        TIER2_JUDGED_EVENT.failed,
        'Tier 2 Judged attorney could not be bound.',
        {
          errorName: err instanceof Error ? err.name : typeof err,
          ciExitPolicy: 0,
        },
      )
      return
    }
    if (binding.kind === 'unavailable') {
      // Fail closed, self-diagnosing: the requested profile id and the graph's profile count ride the skip event.
      const { kind: _kind, reason, ...diag } = binding
      return skipJudged(session, reason, diag)
    }
    reviewEvent(session, TIER2_JUDGED_EVENT.started, 'Tier 2 Judged pass started.', {
      deadlineMs,
      maxWallMs,
      leads: leads.length,
      network: binding.network.kind,
    })
    let recording = true
    const snapshots = leadSnapshotSource({
      storage: session.graph.storage,
      runId: session.run.id,
      leads,
      personas: session.personas,
    })
    // Built once, on first use inside the pass (a store fault settles the pass `failed`), released at its end.
    let denialsOf: ((lead: StoredVerificationLead) => readonly ObservedDenialFact[]) | null = null
    const denialCounts = new Map<string, number>()
    const observedDenialsOf = (lead: StoredVerificationLead): readonly ObservedDenialFact[] => {
      const facts = (denialsOf ??= observedDenialIndexOf({
        rows: session.graph.storage.findingsRepo.listRunBrokerOriginRows(session.run.id),
        routes: judgedRoutesOf(session),
        personas: session.personas,
      }))(lead)
      denialCounts.set(lead.id, facts.length)
      return facts
    }
    const record = (lead: StoredVerificationLead, verdict: JudgedAssessment): void => {
      // A verdict arriving after the wall budget closed the pass is dropped (the lead stays Tier 3), never persisted late.
      if (!recording) return
      session.graph.storage.recordPolicyCorroboratedAssessment(session.run.id, lead, verdict)
      settle({ kind: 'corroborated', leadId: lead.id, packetSha256: verdict.packetSha256 })
      // The conviction's argued case and branch facts, keyed to its `(runId, leadId)` row (`lead_abstained` carries the
      // same reply fields).
      reviewEvent(session, TIER2_JUDGED_EVENT.leadJudged, 'Tier 2 Judged lead judged.', {
        leadId: lead.id,
        operation: verdict.operation,
        packetSha256: verdict.packetSha256,
        violationCase: verdict.violationCase,
        platformGlobalAuthority: verdict.platformGlobalAuthority,
        executedBranchData: verdict.executedBranchData,
        executedBranchPolicy: verdict.executedBranchPolicy,
        restrictionBasis: verdict.restrictionBasis,
        requirementBasis: verdict.requirementBasis,
        effect: verdict.effect,
        ciExitPolicy: verdict.ciExitPolicy,
      })
    }
    const ownWitness = new Map(leads.map(l => [l.id, l.kisSnapshotId]))
    const end = await runTier2JudgedPass({
      repo,
      leads,
      snapshotOf: lead => {
        const snapshot = snapshots.snapshotOf(lead)
        // The pass argues a lead only when its OWN witness resolves (an unreadable alternate is just left out).
        if (snapshot === null && ownWitness.get(lead.id) === lead.kisSnapshotId)
          settle({ kind: 'no_witness_snapshot', leadId: lead.id })
        return snapshot
      },
      observedDenialsOf,
      personaLabelOf: handle => {
        const persona = session.personas.get(handle)
        return persona === undefined
          ? null
          : personaLabelOf(persona.roleLabel, [persona.secret, ...(persona.secretHistory ?? [])])
      },
      record,
      attorney: binding.port,
      network: binding.network,
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'crypto' },
      secrets: session.secrets,
      effects: {
        runId: session.run.id,
        port: session.graph.storage.sealedEffectFacts.port(),
      },
      lanes: session.run.workerConcurrency,
      signal,
    }).then(passEndOf, (error: unknown): PassEnd => ({ kind: 'faulted', error }))
    // The pass resolves at the wall abort itself (every lead races the signal): completed verdicts are already persisted.
    recording = false
    snapshots.dispose()
    denialsOf = null
    wall.end()
    if (end.kind !== 'faulted') {
      const { abstentions, sourceOnly, wallExhausted, faulted } = end.summary
      countReview(session, end.summary)
      for (const a of abstentions) settle(abstainDispositionOf(a))
      for (const leadId of sourceOnly) settle({ kind: 'source_only', leadId })
      // A lead with no outcome was cut by the wall; beside a per-lead fault the summary cannot tell the two apart, so
      // both stay out of the map (fail closed: Tier 3 never reviews a lead whose Tier 2 outcome is unknown).
      if (wallExhausted > 0 && faulted === 0)
        for (const l of leads)
          if (!dispositions.has(l.id)) settle({ kind: 'skipped_budget_or_wall', leadId: l.id })
    }
    // Torn down before the end event: a poller reads `settled` / `failed` as "the next tier, or the close tail, is next".
    const closeFault = await binding.close().then(
      () => null,
      (error: unknown) => ({ error }),
    )
    const common = {
      leadsTruncated: plan.truncated.length,
      maxWallMs,
      intakeHeadSha: repo.intakeHeadSha,
      intakeStore: repo.store,
      spendUsd: binding.spendUsd(),
      observedDenialCount: [...denialCounts.values()].reduce((a, b) => a + b, 0),
      ciExitPolicy: 0,
    }
    switch (end.kind) {
      case 'settled':
        reviewEvent(session, TIER2_JUDGED_EVENT.settled, 'Tier 2 Judged pass settled.', {
          ...recordAbstentions(session, end.summary, denialCounts),
          ...common,
        })
        break
      case 'faulted':
        reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged pass failed.', {
          errorName: end.error instanceof Error ? end.error.name : typeof end.error,
          ...common,
        })
        break
      case 'lead_faulted':
        reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged lead settlement failed.', {
          errorName: 'Tier2JudgedLeadFault',
          ...recordAbstentions(session, end.summary, denialCounts),
          ...common,
        })
        break
      case 'wall_exhausted':
        reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged pass hit its wall budget.', {
          errorName: 'Tier2JudgedWallBudgetExhausted',
          ...recordAbstentions(session, end.summary, denialCounts),
          ...common,
        })
        break
      default:
        assertNever(end, 'PassEnd')
    }
    if (closeFault !== null)
      reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged attorney teardown failed.', {
        errorName: closeFault.error instanceof Error ? closeFault.error.name : 'unknown',
        ...common,
      })
  }
}

/**
 * Production binder: the shared pinned-repo reviewer (`pinned-repo-reviewer.ts`) with Tier 2's verdict handling: one
 * sticky-contradiction, one-span-resubmission `submit_verdict` conversation per lead (`verdict-submissions.ts`).
 */
export function bindLiveAttorney(
  input: Tier2AttorneyBindInput,
  adjudicator: PostWorkerAdjudicator,
): Tier2AttorneyBinding {
  const reviewer = bindPinnedRepoReviewer(
    {
      ...input,
      reviewerId: 'tier2-attorney',
      sandboxCloseFailedEvent: 'policy.tier2_judged.sandbox_close_failed',
    },
    adjudicator,
  )
  if (reviewer.kind === 'unavailable') return reviewer
  const { network, spendUsd, close } = reviewer
  const argue: AttorneyPort['argue'] = async (brief, signal) => {
    const submissions = createVerdictSubmissions(brief, {
      repo: input.repo,
      liveness: LEXICAL_SPAN_LIVENESS,
    })
    const { end, postRun } = await reviewer.review<AttorneyInvocation>(
      brief,
      {
        submit: (turnToolCalls, raw) => {
          const checked = submitTurnVerdict(submissions, turnToolCalls, raw)
          return checked.kind === 'accepted'
            ? { kind: 'accepted', end: checked.invocation }
            : { kind: 'rejected', toolResult: checked.toolResult }
        },
        unfinished: submissions.unfinished,
      },
      signal,
    )
    return settlePostRun(end, postRun)
  }
  return {
    kind: 'bound',
    port: { argue, spanClaims: reviewer.spanClaimsOf(judgedSpanClaimMessagesOf) },
    network,
    spendUsd,
    close,
  }
}

/** The live pass over the operator's attorney config and the scan's post-worker adjudicator (released by the close). */
export const startLiveTier2JudgedPass = (
  session: Tier2JudgedSession,
  plan: Tier2JudgedPlan,
  intake: RepoIntakePin,
  adjudicator: PostWorkerAdjudicator,
): Promise<Tier2LeadDispositionMap> =>
  startTier2JudgedPass(session, plan, intake, input => bindLiveAttorney(input, adjudicator))
