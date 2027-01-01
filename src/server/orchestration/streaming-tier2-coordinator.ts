/**
 * The run's ONE Tier 2 review coordinator, from the session's first moment to its close.
 *
 *   start  (`driveRunSession`, t=0) pins the repo intake and listens to the run's sealed attempts
 *          (`Store.observeKernelSnapshots`);
 *   scan   a rejected attempt reads what the run recorded since the last one (`RunEvidenceHistory`) and argues every open
 *          lead the unchanged intake admits
 *          (`unified-intake.ts`), at once: one review per lead, never two at a time on one `(origin, operationKey)`. The
 *          provider's health paces them (`attorney-burst-pacer.ts`) and the operator's `--budget-usd` pays for them: money for
 *          every case not yet judged is kept back from the scan itself (`judging-money.ts`). A Tier 1
 *          confirmation cuts the review of its operation, queued or open, and voids an answer it already gave;
 *   close  `handOverHistory` ends the pass under way and gives the close what the scan read, so its settlement and its plan
 *          read only the rest; `drainAndFinalize` hands the pin, the reviewer and the early reviews to the one close pass
 *          (`startPostLoopReview` -> `startTier2JudgedPass`). It plans on the final evidence, waits for the early reviews still
 *          open, argues the leads that have none on the probe they now argue, and reopens an early answer only when its
 *          resource gained a sibling citation since, or, for an acquittal, a sibling fact (`first-review.ts`).
 *
 * One pass over the open leads runs at a time, on the evidence as it began: it lets the event loop turn between capsules,
 * witnesses, operations and briefs, so the scan's own streams are served. An attempt sealed meanwhile gets the next pass.
 *
 * An early answer is held in memory and never recorded before the close: what the run refuted, polluted or confirmed later
 * settles nothing, and only the close pass writes an advisory row. A run that streamed nothing closes on the same path.
 */
import { readTier2AttorneyConfig } from '../core/config/index.ts'
import { withoutObjectSelector } from '../core/url/lead-operation-key.ts'
import type { HostTimer } from '../core/fx/host-runtime.ts'
import { brandPhase2AbortSignal, type Phase2AbortSignal } from '../core/lifecycle/phase-signals.ts'
import { judgingAccount, type JudgingAccount } from '../engine/llm-spend-ledger.ts'
import { releaseRunProviderCircuit } from '../engine/run-provider-circuit.ts'
import {
  TIER2_JUDGED_DRAIN_HOLD_MS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../run-safety-budgets.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import { confirmationCovers, leadOrigin } from '../verify/leads/confirmed-operation.ts'
import type { LedgerOperation } from '../verify/leads/lead-admission.ts'
import {
  createAttorneyBurstPacer,
  type AttorneyBurstPacer,
} from '../verify/policy-corroboration/attorney-burst-pacer.ts'
import type { BriefedCase } from '../verify/policy-corroboration/attorney-runner.ts'
import {
  argueFirstReview,
  type AnsweredFirstReview,
  type FirstReviews,
} from '../verify/policy-corroboration/first-review.ts'
import { hostDrawOf } from '../verify/policy-corroboration/host-draw.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
  type PinnedRepo,
  type RepoIntakePin,
} from '../verify/policy-corroboration/intake-pin.ts'
import { LEXICAL_SPAN_LIVENESS } from '../verify/policy-corroboration/lexical-liveness.ts'
import { prepare } from '../verify/policy-corroboration/prepared-pass.ts'
import { canonicalSealedEffectKeyOf } from '../verify/policy-corroboration/sealed-effect-claims.ts'
import type { SettledChoice } from '../verify/policy-corroboration/unified-intake.ts'
import { judgingPricesOf, judgingRequestBytes, seriousnessOf } from './judging-money.ts'
import type { ReviewerProviderHealth } from './pinned-repo-reviewer.ts'
import { reviewChoicesByOperation } from './review-choices-by-operation.ts'
import {
  createRunEvidenceHistory,
  heldRoutesOf,
  readRunEvidence,
  type RunEvidenceHistory,
} from './run-evidence.ts'
import { startPostLoopReview } from './run-session-close.ts'
import {
  acquittedKeysOf,
  attorneyLanesOf,
  convictedKeysOf,
  judgedRoutesOf,
  observedDenialsReaderOf,
  providerStrainOf,
  sealedEffectsOf,
  startTier2JudgedPass,
  type ReviewedRun,
  type Tier2AttorneyBinder,
  type Tier2AttorneyBinding,
  type Tier2AttorneyBindInput,
} from './run-session-judged.ts'
import { reconcileOpenLeads } from './run-session-leads.ts'
import type { RunSession } from './run-session.ts'
import {
  readWitnessesOf,
  reportLeadFault,
  reportReviewFault,
  type OnLeadFault,
} from './tier2-lead-faults.ts'
import { assertNever } from '../../shared/run-status.ts'

export { TIER2_STREAM_FAULT_EVENT } from './tier2-lead-faults.ts'

export interface StreamingTier2Coordinator {
  /** Pin the intake and start listening. A session that can review nothing starts nothing. */
  readonly start: () => void
  /** Tier 1 confirmed an operation (`session.confirmedOperations` holds it already). */
  readonly onConfirmedOperation: () => void
  /**
   * The close reads the evidence from here on: no pass starts, and the history is its own once the pass under way let go
   * of it (a promise only while there is one). The reviews already open go on.
   */
  readonly handOverHistory: () => RunEvidenceHistory | Promise<RunEvidenceHistory>
  /** The close's one review. `null`: nothing is reviewable (the skip is recorded). */
  readonly drainAndFinalize: (
    reviewed: ReviewedRun,
    parent: Phase2AbortSignal,
    targetsReleased: Promise<void>,
  ) => Promise<void> | null
  /** The close ran no review: drop what was streamed. Does nothing once a drain began. */
  readonly abandon: () => void
  /** Cut every review and release the reviewer and the pin (never rejects). */
  readonly dispose: () => Promise<void>
}

type BoundAttorney = Extract<Tier2AttorneyBinding, { readonly kind: 'bound' }>

/** Binds the run's reviewer: during the scan on the scan's own provider health, at the close on a fresh one. */
export type StreamingAttorneyBinder = (
  input: Tier2AttorneyBindInput,
  providerHealth: ReviewerProviderHealth,
) => Tier2AttorneyBinding

interface StreamedReview {
  readonly sealed: BriefedCase
  /** The sealed effect it argues (`canonicalSealedEffectKeyOf`): no other lead opens a review of it. */
  readonly canonicalEffectKey: string
  readonly cut: AbortController
  readonly ended: Promise<AnsweredFirstReview | null>
  /** `void`: cut, failed or superseded, so it answers nothing. `convicted`: it answered, with a conviction. */
  state: 'open' | 'answered' | 'convicted' | 'void'
  /** The close pass uses it, and records how its case ended. */
  claimed: boolean
}

type ReviewedLead = Pick<StoredVerificationLead, 'origin' | 'operationKey'>
const operationIdOf = ({ origin, operationKey }: ReviewedLead): string =>
  JSON.stringify([leadOrigin(origin), withoutObjectSelector(operationKey)])

/** `null` once `signal` aborts, whatever `work` does then. */
async function untilAborted<T>(signal: AbortSignal, work: Promise<T>): Promise<T | null> {
  if (signal.aborted) return null
  const aborted = Promise.withResolvers<null>()
  const onAbort = (): void => aborted.resolve(null)
  signal.addEventListener('abort', onAbort, { once: true })
  try {
    return await Promise.race([work, aborted.promise])
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

/** Abort `target` with `source`; returns the unlink. */
function abortWith(source: AbortSignal, target: AbortController): () => void {
  const onAbort = (): void => target.abort(source.reason)
  if (source.aborted) onAbort()
  else source.addEventListener('abort', onAbort, { once: true })
  return () => source.removeEventListener('abort', onAbort)
}

/** `null`: the intake settled the lead without a review. */
const effectKeyOf = (lead: StoredVerificationLead, { choice }: SettledChoice): string | null =>
  choice.kind === 'argued'
    ? canonicalSealedEffectKeyOf(lead, choice.settled.effect, choice.storedSink)
    : null

/** The first request of the conversation that judges the case. */
const sizeOf = ({ brief }: BriefedCase): number => judgingRequestBytes(brief)

/** Tier 1 proved the lead's operation, so no early review of it is wanted. */
const isConfirmed = (
  { origin, operationKey, oracle }: StoredVerificationLead,
  confirmed: readonly LedgerOperation[],
): boolean => {
  const operation = { origin: leadOrigin(origin), operationKey }
  return confirmed.some(c => confirmationCovers(c, operation, oracle))
}

/** When the next pass is due; each value outranks the ones before it. */
type NextPass =
  | 'unneeded'
  /** A lead was left whose operation is under review, or that the money was short for. */
  | 'once_a_review_ends'
  /** Something was recorded that the pass under way does not read. */
  | 'at_once'

type PassState =
  /** What is recorded meanwhile is read by the first pass, once the intake is pinned. */
  | { readonly kind: 'unpinned' }
  | {
      readonly kind: 'idle'
      readonly repo: PinnedRepo
      readonly next: Exclude<NextPass, 'at_once'>
    }
  | { readonly kind: 'scheduled'; readonly repo: PinnedRepo; readonly timer: HostTimer }
  | {
      readonly kind: 'passing'
      readonly repo: PinnedRepo
      readonly next: NextPass
      readonly ended: Promise<void>
    }
  /** Stopped in the middle of a pass: it ends at the step it is in. */
  | { readonly kind: 'ending'; readonly ended: Promise<void> }
  /** No further early review opens: the close took over, or none can run. */
  | { readonly kind: 'stopped' }

/** When the scan's passes over the open leads run: one at a time, until `stop`. `passOver` never rejects. */
function createPasses(
  { runtime }: Pick<RunSession['graph'], 'runtime'>,
  money: JudgingAccount,
  passOver: (pinned: PinnedRepo) => Promise<void>,
) {
  let state: PassState = { kind: 'unpinned' }

  const schedule = (repo: PinnedRepo): void => {
    money.setOpening(true)
    state = { kind: 'scheduled', repo, timer: runtime.schedule(0, () => begin(repo), 'unref') }
  }
  const begin = (repo: PinnedRepo): void => {
    // Held before its first step runs, so nothing recorded in that step starts a second pass.
    const ended = Promise.resolve()
      .then(() => passOver(repo))
      .then(passEnded)
    state = { kind: 'passing', repo, next: 'unneeded', ended }
  }
  const passEnded = (): void => {
    if (state.kind !== 'passing') state = { kind: 'stopped' }
    else if (state.next === 'at_once') return schedule(state.repo)
    else state = { kind: 'idle', repo: state.repo, next: state.next }
    money.setOpening(false)
  }
  /** Coalesces the seals of one turn, or of one pass; the read happens after the sealing transaction committed. */
  const readSoon = (): void => {
    switch (state.kind) {
      case 'idle':
        return schedule(state.repo)
      case 'passing':
        state = { ...state, next: 'at_once' }
        return
      case 'unpinned':
      case 'scheduled':
      case 'ending':
      case 'stopped':
        return
      default:
        return assertNever(state)
    }
  }

  return {
    readSoon,
    /** The intake is pinned: the first pass reads what is there, as a resumed run may already hold open leads. */
    pinned: (repo: PinnedRepo): void => {
      if (state.kind === 'unpinned') schedule(repo)
    },
    /** The pass under way leaves a lead that the end of a review may make room for. */
    leadWaits: (): void => {
      if (state.kind === 'passing' && state.next === 'unneeded')
        state = { ...state, next: 'once_a_review_ends' }
    },
    /** A review ended, or will never open: a lead that waits for it gets the next pass. */
    reviewEnded: (): void => {
      if ((state.kind === 'idle' || state.kind === 'passing') && state.next !== 'unneeded')
        readSoon()
    },
    isStopped: (): boolean => state.kind === 'ending' || state.kind === 'stopped',
    /** No pass starts any more. Returns the end of the one under way, `null` when there is none. */
    stop: (): Promise<void> | null => {
      if (state.kind === 'passing') state = { kind: 'ending', ended: state.ended }
      if (state.kind === 'ending') return state.ended
      if (state.kind === 'scheduled') state.timer.dispose()
      state = { kind: 'stopped' }
      money.setOpening(false)
      return null
    },
  }
}

/** The reviewer of the whole run, and how many of its early conversations are open at once. */
interface Reviewer {
  readonly attorney: BoundAttorney
  readonly lanes: AttorneyBurstPacer
}

/** What the stream must still release. The close takes the pin first, then the attorney; the early reviews keep their lanes. */
type Held =
  | { readonly kind: 'nothing' }
  | { readonly kind: 'pin'; readonly pin: Promise<RepoIntakePin> }
  | ({ readonly kind: 'pin_and_reviewer'; readonly pin: Promise<RepoIntakePin> } & Reviewer)
  | ({ readonly kind: 'reviewer' } & Reviewer)
  | { readonly kind: 'lanes'; readonly lanes: AttorneyBurstPacer }

type Life =
  | { readonly kind: 'scanning'; readonly held: Held }
  /** The close's one review began: it ends the stream itself. */
  | { readonly kind: 'draining'; readonly held: Held }
  | { readonly kind: 'releasing'; readonly held: Held; readonly released: Promise<void> }

export function createStreamingTier2Coordinator(
  session: RunSession,
  binder: StreamingAttorneyBinder,
): StreamingTier2Coordinator {
  const { graph, run } = session
  const { runtime, storage, trace } = graph
  const timeline = session.closeTimeline.review
  /** Every early conversation answers to it; Phase 1's own signal ends with a deadline stop the review outlives. */
  const stream = new AbortController()
  const reviews = new Map<string, StreamedReview>()
  /** The money of the cases: kept back while they wait, theirs while they are open. */
  const money = judgingAccount(storage, run.id)
  const detach: (() => void)[] = []
  let life: Life = { kind: 'scanning', held: { kind: 'nothing' } }
  const hold = (held: Held): void => {
    life = { ...life, held }
  }
  /** What bounds a conversation: until the close opens the pass wall, the latest moment it could end at. */
  let limits: Pick<Tier2AttorneyBindInput, 'deadlineMs' | 'maxWallMs' | 'expireWallIfDue'> = {
    get deadlineMs() {
      return session.deadlineMs + TIER2_JUDGED_DRAIN_HOLD_MS
    },
    maxWallMs: TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs,
    expireWallIfDue: () => undefined,
  }
  /** What every reading of the scan took in, until the close takes it over. */
  let history = createRunEvidenceHistory()
  let queued = 0

  const fault = (step: string, error: unknown): void => reportReviewFault(session, step, error)
  /** Leads whose own step threw: no pass reads them again, and the close settles them. */
  const faulted = new Set<string>()
  const onLeadFault: OnLeadFault = (lead, error) => {
    reportLeadFault(session, 'review_open_lead', lead, error)
    faulted.add(lead.id)
    passes.readSoon() // a sibling that stood behind this lead gets its turn
  }

  /** One pass, each step on its own turn of the event loop; a stop ends it at the step it is in. */
  const passOver = async (pinned: PinnedRepo): Promise<void> => {
    try {
      for (const _step of reviewOpenLeads(pinned)) {
        await new Promise<void>(resolve => setImmediate(resolve))
        if (passes.isStopped()) break
      }
    } catch (error) {
      fault('review_open_leads', error)
    }
  }

  const passes = createPasses(graph, money, passOver)

  /** The reviewer, bound by the first case. `null`: none can run, and the close records why. */
  const reviewerOver = (repo: PinnedRepo): Reviewer | null => {
    const { held } = life
    switch (held.kind) {
      case 'pin_and_reviewer':
      case 'reviewer':
        return held
      case 'nothing':
      case 'lanes':
        return null // the close has the pin, and its pass binds its own
      case 'pin':
        break
      default:
        return assertNever(held)
    }
    // Read first: once bound, nothing may fail before the reviewer is held.
    const affordable = attorneyLanesOf({
      caseCount: Number.MAX_SAFE_INTEGER,
      remainingUsd: remainingUsd(),
    })
    const input: Tier2AttorneyBindInput = {
      session,
      config: readTier2AttorneyConfig(),
      repo,
      // Unknown until the close: the live sandbox capacity alone sizes the pool.
      leadCount: Number.MAX_SAFE_INTEGER,
      signal: brandPhase2AbortSignal(stream.signal), // outlives a deadline stop: only a cancel or the close ends it
      get deadlineMs() {
        return limits.deadlineMs
      },
      get maxWallMs() {
        return limits.maxWallMs
      },
      expireWallIfDue: () => limits.expireWallIfDue(),
      timeline,
    }
    const attorney = binder(input, 'shared_with_scan')
    if (attorney.kind === 'unavailable') {
      passes.stop()
      money.stop()
      return null
    }
    const lanes = createAttorneyBurstPacer({
      ...{ affordable, onProviderStrain: providerStrainOf(session), signal: stream.signal },
    })
    hold({ kind: 'pin_and_reviewer', pin: held.pin, attorney, lanes })
    return { attorney, lanes }
  }

  const argue = async (
    sealed: BriefedCase,
    signal: AbortSignal,
    repoOfRun: PinnedRepo,
    { attorney: { port }, lanes }: Reviewer,
  ): Promise<AnsweredFirstReview | null> => {
    if (!(await lanes.admit(queued++))) return null
    let answered: AnsweredFirstReview | null = null
    try {
      if (signal.aborted) return null
      timeline.opened(sealed)
      trace.count('policy.review.streamed.opened')
      const pass = {
        ...{ repo: repoOfRun, attorney: port, liveness: LEXICAL_SPAN_LIVENESS, timeline, signal },
      }
      answered = await untilAborted(signal, argueFirstReview(pass, sealed))
      return answered
    } finally {
      lanes.release(answered === null ? 'neutral' : 'healthy')
    }
  }

  const open = (sealed: BriefedCase, pinned: PinnedRepo, reviewer: Reviewer): void => {
    const cut = new AbortController()
    const signal = AbortSignal.any([stream.signal, cut.signal])
    const ended = argue(sealed, signal, pinned, reviewer)
      .catch((error: unknown) => {
        timeline.threw(sealed, error)
        fault('review', error)
        return null
      })
      .then(answered => {
        const isJudged = answered?.review.verdict.tier === 'judged'
        if (review.state === 'open')
          review.state = answered === null ? 'void' : isJudged ? 'convicted' : 'answered'
        if (review.state === 'void' && !review.claimed)
          timeline.settled(
            sealed,
            signal.aborted ? { kind: 'aborted', reason: signal.reason } : { kind: 'faulted' },
          )
        passes.reviewEnded() // first: the main part waits for the case this one makes room for
        money.ended(sealed.leadId)
        return answered
      })
    const { lead, effect, entry } = sealed
    const canonicalEffectKey = canonicalSealedEffectKeyOf(lead, effect, entry.storedSink)
    const review: StreamedReview = {
      ...{ sealed, canonicalEffectKey, cut, ended, state: 'open', claimed: false },
    }
    reviews.set(sealed.leadId, review)
  }

  /** What is left of the operator's budget. */
  const remainingUsd = (): number => {
    const { budgetUsd, spentUsd } = storage.run(run.id)
    return budgetUsd - spentUsd
  }

  /**
   * Argue every open lead that has no review yet and whose operation has none under way. Whatever ran between two steps may
   * have stopped the stream (`passOver` ends it there), spent the budget or confirmed an operation.
   */
  function* reviewOpenLeads(pinned: PinnedRepo): Generator<void> {
    const evidence = readRunEvidence(
      graph,
      run.id,
      session.confirmedOperations,
      () => heldRoutesOf(session),
      () => history,
    )
    try {
      yield* evidence.readInSteps()
      const unread = reconcileOpenLeads(graph, run, evidence).filter(
        l => !reviews.has(l.id) && !faulted.has(l.id),
      )
      const waiting = yield* readWitnessesOf(evidence, unread, onLeadFault)
      if (waiting.length === 0) return money.setWaiting(new Map())
      const routes = judgedRoutesOf(session)
      const observedDenialsOf = observedDenialsReaderOf(session, evidence, routes)
      yield
      const { leads, settledChoices } = yield* reviewChoicesByOperation(
        session,
        { evidence, routes, observedDenialsOf },
        waiting,
        pinned.intakeHeadSha,
        onLeadFault,
      )
      const { next, busy } = unreviewedOf(leads, settledChoices)
      /** What the case of each lead sends first; one that waits for its operation is taken to be as large as the case there. */
      const keepFor = (cases: readonly BriefedCase[]): void => {
        const known = [...cases, ...[...reviews.values()].map(r => r.sealed)]
        const sizes = new Map(known.map(c => [operationIdOf(c.lead), sizeOf(c)]))
        const behind = busy.map(l => [l.id, sizes.get(operationIdOf(l)) ?? 0] as const)
        money.setWaiting(new Map([...behind, ...cases.map(c => [c.leadId, sizeOf(c)] as const)]))
      }
      if (next.length === 0) return keepFor([])
      const pass = {
        ...{ repo: pinned, settledChoices, observedDenialsOf },
        snapshotOf: (
          _lead: StoredVerificationLead,
          witness: Parameters<typeof evidence.snapshotOf>[0],
        ) => evidence.snapshotOf(witness),
        source: {
          ...{ boardLeads: [], routes },
          ...{ acquitted: acquittedKeysOf(session), convicted: convictedKeysOf(session) },
        },
        effects: sealedEffectsOf(session),
        authority: evidence.authority,
        secrets: session.secrets,
      }
      const draw = hostDrawOf({ kind: 'crypto' })
      const cases: BriefedCase[] = []
      for (const lead of next) {
        yield
        try {
          for (const sealed of prepare({ ...pass, leads: [lead] }, draw).briefed) cases.push(sealed)
        } catch (error) {
          onLeadFault(lead, error)
        }
      }
      keepFor(cases)
      cases.sort((a, b) => seriousnessOf(b) - seriousnessOf(a))
      for (const sealed of cases) {
        yield
        const { lead } = sealed
        if (isConfirmed(lead, session.confirmedOperations.operations())) {
          money.ended(sealed.leadId)
          // Another question about the operation may have waited for this review.
          passes.reviewEnded()
          continue
        }
        // Short beside the scan's own calls: the end of a review, or the close, asks again.
        if (!money.tryOpen(sealed.leadId, sizeOf(sealed))) {
          passes.leadWaits()
          continue
        }
        const reviewer = reviewerOver(pinned)
        if (reviewer === null) return
        open(sealed, pinned, reviewer)
      }
    } finally {
      evidence.release()
    }
  }

  /**
   * The leads to argue now: one per operation, none under review, confirmed or resting on an effect already argued.
   * `busy`: those that wait for the review of their operation.
   */
  const unreviewedOf = (
    leads: readonly StoredVerificationLead[],
    settledChoices: ReadonlyMap<StoredVerificationLead, SettledChoice>,
  ): {
    readonly next: readonly StoredVerificationLead[]
    readonly busy: readonly StoredVerificationLead[]
  } => {
    const confirmed = session.confirmedOperations.operations()
    const known = [...reviews.values()]
    const taken = new Set(
      known.flatMap(r => (r.state === 'open' ? [operationIdOf(r.sealed.lead)] : [])),
    )
    const busy: StoredVerificationLead[] = []
    const argued = new Set(known.map(r => r.canonicalEffectKey))
    const next = leads.filter(lead => {
      const choice = settledChoices.get(lead)
      const key = choice === undefined ? null : effectKeyOf(lead, choice)
      if (key === null || argued.has(key)) return false
      if (isConfirmed(lead, confirmed)) return false
      const operation = operationIdOf(lead)
      if (taken.has(operation)) {
        passes.leadWaits()
        busy.push(lead)
        return false
      }
      taken.add(operation)
      return true
    })
    return { next, busy }
  }

  /** Whether every operation a sealed attempt can name has had its review: a repeat proves nothing new to it. */
  const isReviewed = (opId: string | null): boolean => {
    if (opId === null) return false
    const known = new Set([...reviews.values()].map(r => operationIdOf(r.sealed.lead)))
    return session.approvedOrigins.every(origin =>
      known.has(operationIdOf({ origin, operationKey: opId })),
    )
  }

  /** What the scan read, for one owner: the stream holds none of it any more. */
  const takeHistory = (): RunEvidenceHistory => {
    const taken = history
    history = createRunEvidenceHistory()
    return taken
  }

  /** Returns the end of the pass under way, if there is one. */
  const stopListening = (): Promise<void> | null => {
    const passing = passes.stop()
    for (const undo of detach.splice(0)) undo()
    return passing
  }

  const firstReviews: FirstReviews = {
    claim: ({ lead }) => {
      const review = reviews.get(lead.id)
      if (review === undefined || review.state === 'void') return null
      const { sealed } = review
      const askedAgain =
        lead.operatorDisposition === 'reverify_requested' &&
        sealed.lead.operatorDisposition !== 'reverify_requested'
      if (askedAgain) return null
      review.claimed = true
      trace.count('policy.review.streamed.claimed')
      return { sealed, ended: review.ended }
    },
    releaseUnclaimed: () => {
      for (const { claimed, cut } of reviews.values())
        if (!claimed) cut.abort(new Error('The final evidence argues this case no more'))
    },
  }

  const release = async (): Promise<void> => {
    const passing = stopListening()
    money.stop()
    stream.abort(new Error('Streaming Tier 2 review ended'))
    await passing // it opens nothing more, and lets go of the store
    takeHistory()
    await Promise.all([...reviews.values()].map(r => r.ended))
    reviews.clear()
    faulted.clear()
    const { held } = life
    hold({ kind: 'nothing' })
    if ('lanes' in held) held.lanes.dispose()
    try {
      if ('attorney' in held) await held.attorney.close()
    } catch (error) {
      fault('close_reviewer', error)
    }
    try {
      if ('pin' in held) releaseRepoIntake(await held.pin)
    } catch (error) {
      fault('release_pin', error)
    }
  }
  const dispose = (): Promise<void> => {
    if (life.kind === 'releasing') return life.released
    const released = release()
    life = { kind: 'releasing', held: life.held, released }
    return released
  }

  /** The pin for the close, which then releases it. `null`: the stream has none. */
  const takePin = (): Promise<RepoIntakePin> | null => {
    const { held } = life
    if (!('pin' in held)) return null
    const { pin, ...rest } = held
    hold(rest.kind === 'pin' ? { kind: 'nothing' } : { ...rest, kind: 'reviewer' })
    return pin
  }
  /** The scan's reviewer for the close, which then closes it. `null`: no case bound one. */
  const takeAttorney = (): BoundAttorney | null => {
    const { held } = life
    if (held.kind !== 'reviewer') return null // the close took the pin before its pass began
    hold({ kind: 'lanes', lanes: held.lanes })
    return held.attorney
  }

  /** Before the first call of the scan; the first pass adds what an earlier session of the run left open. */
  const keepMoneyFromStart = (): void => {
    try {
      const prices = judgingPricesOf(session)
      if (prices !== null) money.begin(prices)
    } catch (error) {
      fault('keep_money', error) // the reviewer itself then says why it cannot run
    }
  }

  return {
    start: () => {
      const { repoDir } = session
      if (repoDir === null || session.turnSource === 'null' || graph.backend === null) return
      if (life.held.kind !== 'nothing' || passes.isStopped()) return
      graph.scope.defer('streaming-tier2', dispose)
      keepMoneyFromStart()
      detach.push(
        storage.observeKernelSnapshots(run.id, ({ outcome, opId }) => {
          if (outcome === 'rejected' && !isReviewed(opId)) passes.readSoon()
        }),
      )
      // Before the deadline an abort is a cancel; after it the close decides whether its review still has a mandate.
      const onRunAbort = (): void => {
        if (runtime.wallNow() >= session.deadlineMs) return
        stopListening()
        stream.abort(graph.signal.reason)
      }
      if (graph.signal.aborted) return onRunAbort()
      graph.signal.addEventListener('abort', onRunAbort, { once: true })
      detach.push(() => graph.signal.removeEventListener('abort', onRunAbort))
      const pin = pinRepoIntake(
        repoDir,
        session.intakeSnapshotParent,
        brandPhase2AbortSignal(stream.signal), // the pin outlives a deadline stop with the reviews on it
      )
      hold({ kind: 'pin', pin })
      void pin.then(intake => {
        if (intake.kind === 'pinned') return passes.pinned(intake.repo)
        fault('pin_intake', new Error(intake.detail))
        if (life.held.kind === 'pin') hold({ kind: 'nothing' }) // the close pins for itself
      })
    },
    onConfirmedOperation: () => {
      const confirmed = session.confirmedOperations.operations()
      for (const review of reviews.values()) {
        if (review.state === 'void' || !isConfirmed(review.sealed.lead, confirmed)) continue
        review.state = 'void'
        trace.count('policy.review.streamed.superseded')
        review.cut.abort(new Error('Tier 1 confirmed the operation'))
      }
    },
    handOverHistory: () => {
      const passing = passes.stop()
      return passing === null ? takeHistory() : passing.then(takeHistory)
    },
    drainAndFinalize: (reviewed, parent, targetsReleased) => {
      if (life.kind === 'scanning') life = { kind: 'draining', held: life.held }
      stopListening()
      takeHistory()
      const unlinkParent = abortWith(parent, stream)
      const review = startPostLoopReview(
        session,
        reviewed,
        async (s, plan, intake, wall) => {
          limits = {
            ...{ deadlineMs: wall.deadlineMs, maxWallMs: plan.maxWallMs },
            expireWallIfDue: wall.expireIfDue,
          }
          const unlinkWall = abortWith(wall.signal, stream)
          /** The scan's reviewer goes on under the close wall, on a circuit that inherits none of Phase 1's cooldowns. */
          const handOver: Tier2AttorneyBinder = input => {
            const attorney = takeAttorney()
            if (attorney === null) return binder(input, 'fresh')
            releaseRunProviderCircuit(run.id)
            return attorney
          }
          try {
            await startTier2JudgedPass(s, plan, intake, wall, handOver, firstReviews)
          } finally {
            unlinkWall()
          }
        },
        parent,
        targetsReleased,
        repoDir => takePin() ?? pinRepoIntake(repoDir, session.intakeSnapshotParent, parent),
        // A cut close still records these; its aborted wall opens no conversation.
        () => [...reviews.values()].some(r => r.state === 'convicted'),
      )
      const end = (): Promise<void> => {
        unlinkParent()
        return dispose()
      }
      if (review === null) {
        void end()
        return null
      }
      return review.finally(end)
    },
    abandon: () => {
      if (life.kind !== 'draining') void dispose()
    },
    dispose,
  }
}
