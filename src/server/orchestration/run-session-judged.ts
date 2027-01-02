/**
 * The ONE Tier 2 review pass at run close: advisory, CI exit `0`, offline. The reviews the scan already started
 * (`streaming-tier2-coordinator.ts`) are its first reviews; it argues the rest.
 *
 * Phase 2 of the run close (`run-session-close.ts#startPostLoopReview`) starts it after `settleRunSessionLeads` persisted
 * the run's open `verification_leads` and `releaseLiveTargets` tore down the world state, persona clones, refreshers and
 * forks, and BEFORE `finalizeRun` settles the run row and writes the report. The report waits for it, bounded by the
 * pass's one registered wall (`resolveTier2JudgedWallMs(session.maxDurationMs, cases)`: Phase 1 already spent the run
 * wall). The pass records its deadline on `policy.tier2_judged.started`, so the outer poller extends its stop past it.
 * It reviews every open lead the host sealed a live effect for (`unified-intake.ts`; every other lead and every
 * `kovo-board lead` post is excluded at `$0`), each in one uncaged
 * Defense-Attorney conversation on the shared pinned-repo reviewer (`pinned-repo-reviewer.ts`: a turn driver whose tool
 * surface is `bash` + `submit_verdict`), every case at once while budget remains (`attorneyLanesOf`) and the provider
 * serves cleanly (`attorney-burst-pacer.ts`):
 *   - each `bash` command leases a wiped read-only container of the pass's warm pool (`/repos`,
 *     `/kovo-shared/kovo.d.ts` + `docs/*.md`) and reaches no network and no host builtin but `kovo-graph`;
 *   - `/repos` is ONE export of the pinned intake commit, never the live checkout (`intake-pin.ts`);
 *   - the conversation ends at a `submit_verdict` that is its turn's only tool call (or a text-only turn / refused
 *     turn: abstain, never a verdict);
 *   - once the pass wall enters its wrap-up window (`reviewWrapUpNoticeOf`), ONE `[host notice]` user message is
 *     appended (earlier turns untouched) asking for `submit_verdict` now; no turn, call or lead count is ever capped:
 *     the operator's `--budget-usd` and the wall are the only limits.
 * Each case file of a sealed effect also carries the run's host-recorded same-origin observed denials
 * (`judged-observed-denials.ts`: the probe actor refused 401/403 on a sibling route an object another persona was served
 * 2xx, a parent of it, or a request naming no object; raw broker facts only), and what the application answered that actor
 * on reads that name no object.
 * Phase 2 starts on a fresh run provider circuit (Phase 1's cooldowns are not inherited) and its stall-credited horizon
 * is hard-stopped at the pass wall, so no provider wait can outlive `maxWallMs`. Each case settles on its own: one
 * still arguing at the wall never erases a sibling's persisted verdict.
 * The model is operator-configurable (`KOVO_TIER2_ATTORNEY_PROFILE`, any provider family). Every citation is resolved at
 * the run's pinned intake commit. A sealed live effect persists ONLY a `judged` verdict (Tier 2,
 * `policy_corroborated_assessments`); each abstain is one advisory `policy.tier2_judged.lead_abstained` run event (`review`,
 * reason, detail, reply, packet hash). A lead whose review faulted is named in the end event's `faultedLeads`, and the pass still
 * settles on its siblings. A fault of the pass, or of every review it argued, is recorded as `policy.tier2_judged.failed` and swallowed here: the review
 * never changes the CLI exit code.
 */
import { foldedConvictionKeysOf, standingRootCausesOf } from './judged-root-causes.ts'
import { readTier2AttorneyConfig } from '../core/config/index.ts'
import { tier2CvssOf } from '../verify/tier2-cvss-facts.ts'
import { LEXICAL_SPAN_LIVENESS } from '../verify/policy-corroboration/lexical-liveness.ts'
import { bootstrapV9Routes } from '../engine/live-bootstrap.ts'
import { JUDGING_SHORT_OF_MONEY_EVENT } from '../core/ports/llm-spend.ts'
import { judgingAccount } from '../engine/llm-spend-ledger.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { runProviderCircuit } from '../engine/run-provider-circuit.ts'
import type { ObservedDenialFact } from '../verify/policy-corroboration/case-file.ts'
import { deriveVaultProberIdentities } from '../boundary/auth/vault-auth-custody-facts.ts'
import { judgedAttemptOf } from './judged-attempt.ts'
import {
  relabelJarAccountDenialRows,
  relabelledBy,
  settlingReadsOf,
  siblingFactReaderOf,
  type SiblingFactReader,
} from './jar-denial-relabel.ts'
import { caseFundingOf, judgingPricesOf } from './judging-money.ts'
import { reviewLeadOriginsOf } from './review-lead-origins.ts'
import { judgedSpanClaimMessagesOf } from './run-session-span-claims.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { ReviewTimeline } from '../observability/post-loop-review.ts'
import type { RunEvidence } from './run-evidence.ts'
import type { ReviewLeadSet } from './run-session-leads.ts'
import {
  runTier2JudgedPass,
  type AbstainedOutcome,
  type AttorneyInvocation,
  type AttorneyPort,
  type Tier2JudgedPass,
} from '../verify/policy-corroboration/attorney-runner.ts'
import { acquittedReviewIn } from '../verify/policy-corroboration/acquittal-cache.ts'
import { SealedDeliveryFactsRepository } from '../storage/repos/sealed-delivery-facts.ts'
import type { SealedEffectSource } from '../verify/policy-corroboration/thin-wire-effect.ts'
import type { ProviderStrainFeed } from '../verify/policy-corroboration/attorney-burst-pacer.ts'
import type { PinnedRepo, RepoIntakePin } from '../verify/policy-corroboration/intake-pin.ts'
import { NO_FIRST_REVIEWS, type FirstReviews } from '../verify/policy-corroboration/first-review.ts'
import { createVerdictSubmissions } from '../verify/policy-corroboration/verdict-submissions.ts'
import { sealedAbstainDetailOf } from '../verify/policy-corroboration/attorney-outcomes.ts'
import {
  oneReviewPerProbeExchange,
  type BoardLeadPost,
  type SettledChoice,
} from '../verify/policy-corroboration/unified-intake.ts'
import { assertNever } from '../../shared/run-status.ts'
import {
  bindPinnedRepoReviewer,
  reviewEvent,
  type ReviewerPoolStats,
  type ReviewerProviderHealth,
  type ReviewWall,
  type ReviewerSession,
  type ReviewerUnavailable,
  type ReviewPassWindow,
} from './pinned-repo-reviewer.ts'
import type { RunSession } from './run-session.ts'

/** Why no lead is left to argue: the run has none (`no_open_leads`), or a settlement fault hides them. */
type EmptyLeadSetReason =
  | 'no_open_leads'
  | 'lead_selection_unreadable'
  | 'lead_persist_failed'
  | 'lead_settle_faulted'

/** Why the pass did not run (every open lead stays an internal investigation lead; recorded on `policy.tier2_judged.skipped`). */
export type Tier2SkipReason =
  | 'repo_unpinned'
  /** The review's signal aborted after the pin, before its wall opened (`startPostLoopReview`). */
  | 'aborted_before_review'
  | EmptyLeadSetReason
  | ReviewerUnavailable['reason']

/** The run session facts the pass reads (a strict subset of `RunSession`). */
export type Tier2JudgedSession = ReviewerSession &
  Pick<
    RunSession,
    | 'repoDir'
    | 'intakeSnapshotParent'
    | 'routes'
    | 'personas'
    | 'maxDurationMs'
    | 'approvedCandidateOrigins'
  > & {
    readonly confirmedOperations: Pick<RunSession['confirmedOperations'], 'operations'>
    readonly graph: Pick<RunSession['graph'], 'trace'>
  }

/** What a binder hands the pass: a bound attorney (closed after the pass), or why none can run. */
export type Tier2AttorneyBinding =
  | {
      readonly kind: 'bound'
      readonly port: AttorneyPort
      /** The lead model of the reviewer's pool (a Tier 3 row names it). */
      readonly model: string
      readonly close: () => Promise<void>
      readonly spendUsd: () => number
    }
  | ReviewerUnavailable

/** The pool stats of each live binding (`bindLiveAttorney`); a scripted binding has no pool and no entry. */
const livePoolStats = new WeakMap<
  Extract<Tier2AttorneyBinding, { kind: 'bound' }>,
  () => ReviewerPoolStats
>()

export interface Tier2AttorneyBindInput extends ReviewPassWindow {
  readonly session: ReviewerSession
}

export type Tier2AttorneyBinder = (input: Tier2AttorneyBindInput) => Tier2AttorneyBinding

/**
 * The pass's run event kinds. `started` carries `{ deadlineMs, maxWallMs }` (the pass wall) and is followed by
 * a `settled` or `failed` once the pass ends; outer pollers read the pair (`scripts/lib/tier2-poll-deadline.ts`).
 * Every `settled` / `failed` carries `spendUsd`, what the reviewer spent so far.
 */
export const TIER2_JUDGED_EVENT = {
  started: 'policy.tier2_judged.started',
  settled: 'policy.tier2_judged.settled',
  failed: 'policy.tier2_judged.failed',
  skipped: 'policy.tier2_judged.skipped',
  leadAbstained: 'policy.tier2_judged.lead_abstained',
  leadJudged: 'policy.tier2_judged.lead_judged',
  /** `{ leadId, reviewedAs, probeExchangeId }`: another lead's review covers that probe exchange, or (`rootCause`) its defect. */
  leadDeduplicated: 'policy.tier2_judged.lead_deduplicated',
} as const

type PassSummary = Awaited<ReturnType<typeof runTier2JudgedPass>>

/** The summary's counts, for the pass end event (each abstain has its own event). */
function countsOf(summary: PassSummary): Record<string, unknown> {
  const { abstentions: _sealed, sourceOnly, ...counts } = summary
  return { ...counts, sourceOnly: sourceOnly.length }
}

/** The acquittal keys every earlier close of the run recorded on its `lead_abstained` events. */
export function acquittedKeysOf(session: Tier2JudgedSession): ReadonlySet<string> {
  const rows = session.graph.storage.client
    .prepare(
      `SELECT json_extract(detail, '$.acquittalKey') AS key FROM events
       WHERE run_id = ? AND kind = ? AND json_extract(detail, '$.acquittalKey') IS NOT NULL`,
    )
    .all(session.run.id, TIER2_JUDGED_EVENT.leadAbstained)
  return new Set(rows.map(({ key }) => String(key)))
}

/**
 * The keys of the convictions earlier closes of the run recorded on `lead_judged` events, each only while its lead's
 * assessment row is stored, and those of the leads folded into one that stands.
 */
export function convictedKeysOf(session: Tier2JudgedSession): ReadonlySet<string> {
  const rows = session.graph.storage.client
    .prepare(
      `SELECT json_extract(e.detail, '$.convictionKey') AS key FROM events e
       JOIN policy_corroborated_assessments a
         ON a.run_id = e.run_id AND a.lead_id = json_extract(e.detail, '$.leadId')
       WHERE e.run_id = ? AND e.kind = ? AND json_extract(e.detail, '$.convictionKey') IS NOT NULL`,
    )
    .all(session.run.id, TIER2_JUDGED_EVENT.leadJudged)
  const folded = foldedConvictionKeysOf(session, TIER2_JUDGED_EVENT.leadDeduplicated)
  return new Set([...rows.map(({ key }) => String(key)), ...folded])
}

/** The leads of the run a conviction is stored for. */
export const convictedLeadIdsOf = ({ graph, run }: Tier2JudgedSession): ReadonlySet<string> =>
  new Set(graph.storage.listPolicyCorroboratedAssessmentsForRun(run.id).map(a => a.leadId))

/**
 * The pass's activation counters: what it argued and on which sealed effects, how many sandboxes were open at once, what
 * the span-claim check reported on would-be convictions, and the rows each tier persisted.
 */
function countReview(session: Tier2JudgedSession, summary: PassSummary): void {
  const { trace } = session.graph
  const { state_delta, disclosure, stored_sink_execution, db_row, opaque_bytes } = summary.effects
  const { consistent, contradicted, not_established, decode_failed } = summary.spanClaims
  trace.count('policy.review.effect.state_delta', state_delta)
  trace.count('policy.review.effect.disclosure', disclosure)
  trace.count('policy.review.effect.authority_gain', summary.effects.authority_gain)
  trace.count('policy.review.effect.credential_takeover', summary.effects.credential_takeover)
  trace.count(
    'policy.review.effect.minted_credential_reach',
    summary.effects.minted_credential_reach,
  )
  trace.count('policy.review.effect.stored_sink_execution', stored_sink_execution)
  trace.count(
    'policy.review.effect.admin_equals_member_identical_body',
    summary.effects.admin_equals_member_identical_body,
  )
  trace.count('policy.review.effect.db_row', db_row)
  trace.count('policy.review.mint_carrier.opaque_bytes', opaque_bytes)
  trace.count('policy.review.mint_carrier.sealed_delivery', summary.effects.sealed_delivery)
  trace.count('policy.review.source_only', summary.sourceOnly.length)
  trace.count('policy.review.candidates_argued', summary.argued)
  trace.count('policy.review.witnesses_settled', summary.witnessesSettled)
  trace.count('policy.review.observed_denials', summary.observedDenialCount)
  trace.count('policy.review.actor_identity_reads', summary.actorIdentityCount)
  trace.count('policy.review.owner_identity_reads', summary.ownerIdentityCount)
  trace.count('policy.review.suspected_grants_shown', summary.suspectedGrantCount)
  for (const reason of [
    'unwitnessed_source_only',
    'already_acquitted',
    'already_judged',
    'highest_ranked_actor_only',
  ] as const)
    trace.count(
      `policy.review.excluded.${reason}`,
      summary.outcomes[`source_excluded.${reason}`] ?? 0,
    )
  trace.count('policy.review.peak_sandboxes', summary.peakSandboxes)
  trace.count('policy.review.span_claim.consistent', consistent)
  trace.count('policy.review.span_claim.contradicted', contradicted)
  trace.count('policy.review.span_claim.not_established', not_established)
  trace.count('policy.review.span_claim.decode_failed', decode_failed)
  trace.count('policy.review.span_claim.sent_back', summary.spanClaimsSentBack)
  trace.count('policy.review.insufficient.clarified', summary.insufficientClarified)
  trace.count('policy.review.insufficient.retried', summary.insufficientRetried)
  trace.count('policy.review.sibling_spans.reopened', summary.siblingReopened)
  trace.count('policy.tier2_live_verified.persisted', summary.judged)
}

/**
 * The routes the denial index joins against and a lead is shown under, read at pass time: the session-open
 * routes (Phase-0 catalogs) plus every route persisted since (live surface probing), deduplicated by `routeKey` with the
 * session-open route kept.
 */
export function judgedRoutesOf(session: Tier2JudgedSession): readonly GridRoute[] {
  const byKey = new Map(session.routes.map(r => [r.routeKey, r]))
  for (const r of bootstrapV9Routes(session.graph.storage, session.run))
    if (!byKey.has(r.routeKey)) byKey.set(r.routeKey, r)
  return [...byKey.values()]
}

type PassEnd =
  | { readonly kind: 'settled'; readonly summary: PassSummary }
  | { readonly kind: 'faulted'; readonly error: unknown }
  | { readonly kind: 'lead_faulted'; readonly summary: PassSummary }
  | { readonly kind: 'wall_exhausted'; readonly summary: PassSummary }

/**
 * A settled pass's end: unsettled leads (the wall aborted them) come first. A fault is its own lead's (`faultedLeads`): the
 * pass failed only when no review it argued got past one, and otherwise settled with every sibling's verdict.
 */
const passEndOf = (summary: PassSummary): PassEnd =>
  summary.wallExhausted > 0
    ? { kind: 'wall_exhausted', summary }
    : summary.faulted > 0 && summary.faulted >= summary.argued
      ? { kind: 'lead_faulted', summary }
      : { kind: 'settled', summary }

/** What a close hands its review: the lead set it settled, and the recorded evidence it reconciled them from. */
export interface ReviewedRun {
  readonly leadSet: ReviewLeadSet
  readonly evidence: RunEvidence
  /** Records the pass under the attempt of its close. */
  readonly timeline: ReviewTimeline
}

/**
 * The reviews the operator budget pays for at once: every case, for as long as it has money left. A review waiting on the
 * model holds no container. The provider's own headroom paces the turns (each takes a permit of its profile's adaptive
 * governor, `llm-concurrency-governor.ts`), and its drops and stalls pace the reviews (`providerStrainOf`). With nothing left to spend each review is refused at its first turn.
 */
export const attorneyLanesOf = (pass: {
  readonly caseCount: number
  readonly remainingUsd: number
}): number => (pass.remainingUsd > 0 ? pass.caseCount : 1)

/**
 * The stream drops and stalls of the run's provider circuit, which the reviewer's turn drivers record on even when a
 * failover hides them from the conversation. A fault a sibling provider absorbs (it is healthy and serving) is no strain:
 * the turn moves there, so a narrower pass would relieve nothing. Once the sibling faults too, every fault counts again.
 * Subscribe after the bind: it opens Phase 2's fresh circuit.
 */
export const providerStrainOf =
  (session: Pick<Tier2JudgedSession, 'run' | 'graph'>): ProviderStrainFeed =>
  listener => {
    const circuit = runProviderCircuit(session.run.id, {
      now: session.graph.runtime.monotonicNow,
    })
    return circuit.onFaultEpisode((fault, providerId) => {
      switch (fault) {
        case 'stream_drop':
        case 'stall_timeout':
          return circuit.siblingServesCleanly(providerId) ? undefined : listener(fault)
        case 'rate_limited': // the governor's own signal
        case 'server':
          return
        default:
          return assertNever(fault, 'ProviderFailbackFaultKind')
      }
    })
  }

/** Everything one review pass decides on: the run's open leads, and every stored board lead (excluded, one timeline row each). */
export interface Tier2JudgedPlan extends ReviewedRun {
  /** The reviewable leads of `leadSet`, one per argued probe exchange (never empty). */
  readonly leads: readonly StoredVerificationLead[]
  readonly boardLeads: readonly BoardLeadPost[]
  /** What the dedup settled of `leads`, which the briefs are built from; emptied once they are (it holds capsules). */
  readonly settledChoices: Map<StoredVerificationLead, SettledChoice>
  /** The pass's one registered wall (`resolveTier2JudgedWallMs` over the run wall and `leads`; opened after the seal). */
  readonly maxWallMs: number
}

/** Record why no pass ran. */
export function skipJudged(
  session: Tier2JudgedSession,
  timeline: ReviewTimeline,
  reason: Tier2SkipReason,
  diag: Record<string, unknown> = {},
): void {
  timeline.skipped(reason, diag)
  reviewEvent(session, TIER2_JUDGED_EVENT.skipped, 'Tier 2 Judged pass skipped.', {
    reason,
    ...diag,
  })
}

/** The leads `leadSet` hands the pass, and what its skip records when it holds none. */
function reviewableLeadsOf(leadSet: ReviewLeadSet): {
  readonly leads: readonly StoredVerificationLead[]
  readonly whenEmpty: EmptyLeadSetReason
  readonly diag: Record<string, unknown>
} {
  switch (leadSet.kind) {
    case 'reconciled':
      return { leads: leadSet.leads, whenEmpty: 'no_open_leads', diag: {} }
    case 'selection_unreadable': {
      const { unreadableSnapshots } = leadSet
      return { leads: [], whenEmpty: 'lead_selection_unreadable', diag: { unreadableSnapshots } }
    }
    case 'persist_failed': {
      const { admitted, errorName } = leadSet
      return { leads: [], whenEmpty: 'lead_persist_failed', diag: { admitted, errorName } }
    }
    case 'settle_faulted':
      return { leads: [], whenEmpty: 'lead_settle_faulted', diag: {} }
    default:
      return assertNever(leadSet, 'ReviewLeadSet')
  }
}

/** The host-recorded sibling facts a lead's case file may show, over the run's whole recorded wire. */
export const observedDenialsReaderOf = (
  { personas }: Tier2JudgedSession,
  evidence: RunEvidence,
  routes: readonly GridRoute[],
): SiblingFactReader => {
  const rows = evidence.wire()
  const identities = deriveVaultProberIdentities(personas)
  const { authority, readExchange } = evidence
  return siblingFactReaderOf(
    { ...{ rows, routes, personas, identities }, flips: authority.flips, readExchange },
    (lead, capsules) =>
      capsules === undefined
        ? relabelJarAccountDenialRows(rows, evidence, [lead])
        : relabelledBy(rows, capsules),
  )
}

/**
 * Only the deliveries the round closes sealed report beside the capsules: a DB bracket is sealed in the capsule it was read
 * around (`db-row-effect.ts`).
 */
export const sealedEffectsOf = ({
  run: { id: runId },
  graph,
}: Pick<Tier2JudgedSession, 'run' | 'graph'>): SealedEffectSource => {
  const sealed = new SealedDeliveryFactsRepository(graph.storage, runId)
  return { runId, port: { kind: 'deliveries', deliveriesOf: id => sealed.ofProbe(id) } }
}

/** `open` with one lead per probe exchange its review would argue, and what each kept lead is argued on. Records nothing. */
export const reviewChoicesOf = (
  session: Tier2JudgedSession,
  {
    evidence,
    routes,
    observedDenialsOf,
  }: {
    readonly evidence: RunEvidence
    readonly routes: readonly GridRoute[]
    readonly observedDenialsOf: SiblingFactReader
  },
  open: readonly StoredVerificationLead[],
  intakeHeadSha: string,
  /** What earlier closes acquitted; a caller settling many groups reads it once. */
  acquitted: ReadonlySet<string> = acquittedKeysOf(session),
  convicted: ReadonlySet<string> = convictedLeadIdsOf(session),
): ReturnType<typeof oneReviewPerProbeExchange> =>
  oneReviewPerProbeExchange(
    {
      ...settlingReadsOf(evidence, observedDenialsOf),
      effects: sealedEffectsOf(session),
      authority: evidence.authority,
      source: { routes },
      isAcquitted: acquittedReviewIn(intakeHeadSha, acquitted),
      isConvicted: lead => convicted.has(lead.id),
    },
    open,
  )

/**
 * What there is to review: the leads this close reconciled (`settleRunSessionLeads`, never a re-read of the store, which may
 * still hold a row the operator kept and newer evidence refuted). `null` when there is none, whatever the board holds: a
 * board post is never argued, so it buys no wall, lane or reviewer container (the skip is recorded,
 * under the fault's own reason when the settlement failed).
 */
export function openLeadsToReview(
  session: Tier2JudgedSession,
  { leadSet, timeline }: ReviewedRun,
): readonly StoredVerificationLead[] | null {
  const { leads: open, whenEmpty, diag } = reviewableLeadsOf(leadSet)
  if (open.length === 0) {
    skipJudged(session, timeline, whenEmpty, diag)
    return null
  }
  return open
}

/** What the run left besides its leads, read at pass time. */
const sourceFactsOf = (
  session: Tier2JudgedSession,
  { boardLeads }: Tier2JudgedPlan,
  routes: readonly GridRoute[],
): Tier2JudgedPass['source'] => ({
  ...{ boardLeads, routes },
  ...{ acquitted: acquittedKeysOf(session), convicted: convictedKeysOf(session) },
  rootCauses: standingRootCausesOf(session, TIER2_JUDGED_EVENT.leadJudged),
})

/**
 * Run the review over the run's pinned intake under the pass's one wall (`run-session-close.ts` pins the intake, opens
 * the wall after the seal and the target teardown, and owns both releases). Settles within `plan.maxWallMs`; an unpinned intake is the `repo_unpinned`
 * skip. Never rejects: a fault is `policy.tier2_judged.failed`.
 */
export async function startTier2JudgedPass(
  session: Tier2JudgedSession,
  plan: Tier2JudgedPlan,
  intake: RepoIntakePin,
  wall: ReviewWall,
  binder: Tier2AttorneyBinder,
  /** The reviews the scan already started (`streaming-tier2-coordinator.ts`). */
  firstReviews: FirstReviews = NO_FIRST_REVIEWS,
): Promise<void> {
  const { leads, settledChoices, evidence, timeline, maxWallMs } = plan
  const caseCount = leads.length
  const { signal, deadlineMs } = wall
  if (intake.kind !== 'pinned') {
    const { detail } = intake
    skipJudged(session, timeline, 'repo_unpinned', { sealAborted: signal.aborted, detail })
    return
  }
  const money = judgingAccount(session.graph.storage, session.run.id)
  // `0` until a reviewer is bound: nothing can have been spent.
  let spendUsd = (): number => 0
  try {
    await judgeOver(intake.repo)
  } catch (err) {
    timeline.ended({ error: err })
    reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged pass failed.', {
      errorName: err instanceof Error ? err.name : typeof err,
      spendUsd: spendUsd(),
      ciExitPolicy: 0,
    })
  } finally {
    money.stop()
    settledChoices.clear() // a pass that bound no reviewer built no brief
  }

  /** The pass over the sealed intake (returns at once when no attorney binds: the skip or failure is recorded). */
  async function judgeOver(repo: PinnedRepo): Promise<void> {
    // Read before the bind: a store fault here leaves no bound reviewer to close.
    const beforeBind = session.graph.storage.run(session.run.id)
    const lanes = attorneyLanesOf({
      caseCount,
      remainingUsd: beforeBind.budgetUsd - beforeBind.spentUsd - beforeBind.reservedUsd,
    })
    let binding: Tier2AttorneyBinding
    try {
      binding = binder({
        session,
        config: readTier2AttorneyConfig(),
        repo,
        leadCount: caseCount,
        signal,
        deadlineMs,
        expireWallIfDue: wall.expireIfDue,
        maxWallMs,
        timeline,
      })
    } catch (err) {
      timeline.ended({ error: err })
      reviewEvent(
        session,
        TIER2_JUDGED_EVENT.failed,
        'Tier 2 Judged attorney could not be bound.',
        {
          errorName: err instanceof Error ? err.name : typeof err,
          spendUsd: spendUsd(),
          ciExitPolicy: 0,
        },
      )
      return
    }
    if (binding.kind === 'unavailable') {
      // Fail closed, self-diagnosing: the requested profile id and the graph's profile count ride the skip event.
      const { kind: _kind, reason, ...diag } = binding
      return skipJudged(session, timeline, reason, diag)
    }
    spendUsd = binding.spendUsd
    reviewEvent(session, TIER2_JUDGED_EVENT.started, 'Tier 2 Judged pass started.', {
      deadlineMs,
      maxWallMs,
      leadSet: plan.leadSet.kind,
      leads: leads.length,
      boardLeads: plan.boardLeads.length,
      lanes,
    })
    const { model: reviewerModel } = binding
    timeline.reviewersReady(() => {
      const { budgetUsd, spentUsd } = session.graph.storage.run(session.run.id)
      return {
        ...{ model: reviewerModel, lanes, maxWallMs, deadlineMs },
        budget: {
          limitUsd: budgetUsd,
          spentUsd,
          remainingUsd: Math.max(0, budgetUsd - spentUsd),
        },
      }
    })
    const { storage } = session.graph
    timeline.leadOrigins(() => reviewLeadOriginsOf(storage, session.run.id, leads, plan.boardLeads))
    session.graph.trace.count('policy.blind_judge.offline_only')
    let recording = true
    // Built once, on first use inside the pass (a store fault settles the pass `failed`), released with the evidence.
    let denialsOf: ((lead: StoredVerificationLead) => readonly ObservedDenialFact[]) | null = null
    const observedDenialsIn =
      (routes: readonly GridRoute[]) =>
      (lead: StoredVerificationLead): readonly ObservedDenialFact[] => {
        denialsOf ??= observedDenialsReaderOf(session, evidence, routes)
        return denialsOf(lead)
      }
    const record: Tier2JudgedPass['record'] = (lead, verdict, convictionKey, claims, standing) => {
      // A verdict arriving after the wall budget closed the pass is dropped (the lead stays internal), never persisted late.
      if (!recording) return
      const { effect } = verdict
      const { rootCause } = standing
      if (standing.kind === 'folded') {
        const { reviewedAs } = standing
        const { probeExchangeId } = effect
        reviewEvent(
          session,
          TIER2_JUDGED_EVENT.leadDeduplicated,
          'The conviction of another lead has the same root cause.',
          {
            leadId: lead.id,
            reviewedAs,
            probeExchangeId,
            convictionKey,
            rootCause,
            ciExitPolicy: 0,
          },
        )
        return
      }
      const cvss = tier2CvssOf({
        ...{ vulnClass: lead.vulnClass, method: lead.method, effect },
        effectDataClass: verdict.effectDataClass,
        snapshot: judgedAttemptOf(storage, session.run.id, lead, effect.probeExchangeId),
      })
      storage.recordPolicyCorroboratedAssessment(session.run.id, lead, verdict, cvss)
      // The conviction's argued case and branch facts, keyed to its `(runId, leadId)` row (`lead_abstained` carries the
      // same reply fields).
      reviewEvent(session, TIER2_JUDGED_EVENT.leadJudged, 'Tier 2 Judged lead judged.', {
        leadId: lead.id,
        operation: verdict.operation,
        packetSha256: verdict.packetSha256,
        ...{ convictionKey, claims, rootCause },
        violationCase: verdict.violationCase,
        platformGlobalAuthority: verdict.platformGlobalAuthority,
        executedBranchData: verdict.executedBranchData,
        executedBranchPolicy: verdict.executedBranchPolicy,
        restrictionBasis: verdict.restrictionBasis,
        requirementBasis: verdict.requirementBasis,
        effect: verdict.effect,
        effectDataClass: verdict.effectDataClass,
        verifiedCitedDefectClass: verdict.verifiedCitedDefectClass ?? null,
        ciExitPolicy: verdict.ciExitPolicy,
      })
    }
    // Durable as each case settles: a crash later in the pass never costs a resumed run its acquittals.
    const onAbstain = ({ abstention }: AbstainedOutcome): void => {
      if (!recording) return
      const detail = sealedAbstainDetailOf(abstention)
      reviewEvent(session, TIER2_JUDGED_EVENT.leadAbstained, 'Post-loop review abstained.', detail)
    }
    const { port: attorney } = binding
    const prices = judgingPricesOf(session)
    if (prices !== null) money.begin(prices)
    const reviewAll = async (): Promise<PassEnd> => {
      const routes = judgedRoutesOf(session)
      const settling = runTier2JudgedPass(
        {
          repo,
          leads,
          settledChoices,
          source: sourceFactsOf(session, plan, routes),
          snapshotOf: (_lead, witness) => evidence.snapshotOf(witness),
          authority: evidence.authority,
          observedDenialsOf: observedDenialsIn(routes),
          record,
          onAbstain,
          timeline,
          attorney,
          liveness: LEXICAL_SPAN_LIVENESS,
          random: { kind: 'crypto' },
          secrets: session.secrets,
          effects: sealedEffectsOf(session),
          lanes,
          onProviderStrain: providerStrainOf(session),
          signal,
        },
        firstReviews,
        // No recorded body is held through the conversations.
        releaseEvidence,
        caseFundingOf(money),
      )
      return passEndOf(await settling)
    }
    const releaseEvidence = (): void => {
      denialsOf = null
      settledChoices.clear()
      evidence.release()
    }
    const end = await reviewAll().catch((error: unknown): PassEnd => ({ kind: 'faulted', error }))
    // The pass resolves at the wall abort itself (every lead races the signal): completed verdicts are already persisted.
    recording = false
    timeline.ended(end.kind === 'faulted' ? { error: end.error } : null)
    session.graph.trace.count('policy.review.pollution_fork_scoped', evidence.forkScoped())
    releaseEvidence()
    wall.end()
    if (end.kind !== 'faulted') {
      countReview(session, end.summary)
      const { notPaid, leads: decided } = end.summary
      if (notPaid > 0)
        reviewEvent(
          session,
          JUDGING_SHORT_OF_MONEY_EVENT,
          `The budget could not pay to judge ${notPaid} of ${decided} possible findings. The most serious were judged first.`,
          { notJudged: notPaid, leads: decided },
        )
    }
    // Read before the teardown, which empties the pool.
    const poolStats = livePoolStats.get(binding)?.() ?? null
    // Torn down before the end event: a poller reads `settled` / `failed` as "the close tail is next".
    const closeFault = await binding.close().then(
      () => null,
      (error: unknown) => ({ error }),
    )
    const common = {
      maxWallMs,
      intakeHeadSha: repo.intakeHeadSha,
      intakeStore: repo.store,
      spendUsd: spendUsd(),
      ...(poolStats !== null ? { poolStats } : {}),
      ciExitPolicy: 0,
    }
    switch (end.kind) {
      case 'settled':
        reviewEvent(session, TIER2_JUDGED_EVENT.settled, 'Tier 2 Judged pass settled.', {
          ...countsOf(end.summary),
          ...common,
        })
        break
      case 'faulted':
        reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged pass failed.', {
          errorName: end.error instanceof Error ? end.error.name : typeof end.error,
          observedDenialCount: null, // no summary: what the case files showed is unknown
          ...common,
        })
        break
      case 'lead_faulted':
        reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged lead settlement failed.', {
          errorName: 'Tier2JudgedLeadFault',
          ...countsOf(end.summary),
          ...common,
        })
        break
      case 'wall_exhausted':
        reviewEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged pass hit its wall budget.', {
          errorName: 'Tier2JudgedWallBudgetExhausted',
          ...countsOf(end.summary),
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
 * Production binder: the shared pinned-repo reviewer (`pinned-repo-reviewer.ts`) with the one verdict handling: a
 * sticky-contradiction, one-span-resubmission `submit_verdict` conversation per case (`verdict-submissions.ts`), which a
 * conviction the span-claim check contradicts and a well-cited `INSUFFICIENT_EVIDENCE` each re-enter once.
 */
export function bindLiveAttorney(
  input: Tier2AttorneyBindInput,
  providerHealth: ReviewerProviderHealth = 'fresh',
): Tier2AttorneyBinding {
  const reviewer = bindPinnedRepoReviewer(
    {
      ...input,
      // The close may move them under a reviewer the scan bound.
      get deadlineMs() {
        return input.deadlineMs
      },
      get maxWallMs() {
        return input.maxWallMs
      },
      reviewerId: 'tier2-attorney',
      sandboxCloseFailedEvent: 'policy.tier2_judged.sandbox_close_failed',
    },
    providerHealth,
  )
  if (reviewer.kind === 'unavailable') return reviewer
  const { model, spendUsd, poolStats, close } = reviewer
  const argue: AttorneyPort['argue'] = (brief, signal, correctionOf, exchangeRead) => {
    const submissions = createVerdictSubmissions(brief, {
      repo: input.repo,
      liveness: LEXICAL_SPAN_LIVENESS,
    })
    return reviewer.review<AttorneyInvocation>(
      brief,
      {
        submit: async (turnToolCalls, raw) => {
          const checked = submissions.submit(turnToolCalls, raw)
          if (checked.kind === 'rejected')
            return { kind: 'rejected', toolResult: checked.toolResult }
          const { kind, invocation } = checked
          const correction =
            kind === 'accepted' && invocation.kind === 'submitted'
              ? await correctionOf(invocation.args)
              : null
          return correction === null
            ? { kind: 'accepted', end: invocation }
            : { kind: 'rejected', toolResult: correction }
        },
        turnEnded: submissions.turnEnded,
        exchangeRead,
        unfinished: submissions.unfinished,
      },
      signal,
    )
  }
  const bound: Extract<Tier2AttorneyBinding, { kind: 'bound' }> = {
    kind: 'bound',
    port: { argue, spanClaims: reviewer.spanClaimsOf(judgedSpanClaimMessagesOf) },
    model,
    spendUsd,
    close,
  }
  livePoolStats.set(bound, poolStats)
  return bound
}
