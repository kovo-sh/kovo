/**
 * The neutral pinned-repo reviewer the post-loop review runs on (`run-session-judged.ts`): one coding-swarm LLM conversation per brief on the run's configured scan model (`createSeamLlmPort` over a turn driver whose tool surface is `bash` + the brief's
 * verdict tool), torn down after the pass.
 *   - `/repos` is an export of the pinned intake commit, never the live checkout (`intake-pin.ts`), and `/kovo-shared` is
 *     the pass's own plane, so the scan's scratch and wire index stay unseen. Both are read-only: the reviews share a
 *     warm container pool, one lease per command, wiped before the next (`judged-attorney-sandbox.ts`);
 *   - it is offline, also while the scan still runs (`streaming-tier2-coordinator.ts`): its containers reach no network, and
 *     the prompt and tool text say `There is no network.`;
 *   - a case that left recorded exchanges out also offers the two in-process tools that read them
 *     (`omitted-exchange-tools.ts`);
 *   - its one host builtin is the read-only `kovo-graph` (`judged-attorney-shell.ts`) over a code graph built from that
 *     same export onto the pass's own plane; a graph that cannot be built fails open to `rg`;
 *   - the conversation ends when the caller's `ReviewSubmissions` accept a verdict call (or on a second text-only
 *     turn: the first gets ONE `[host notice]` asking for a tool call, and a reply cut at the output ceiling continues);
 *   - it also ends `unfinished` on zero progress: a rejection repeated with nothing read in between
 *     (`verdict-submissions.ts`), or more than `SWARM_EMPTY_RESPONSE_RETRIES` cut replies in a row without a tool call;
 *   - every conversation and span-claim check of the pass shares one turn-driver substrate, so one stall or dead profile
 *     is seen by all; a lone profile's stalls and broken streams are re-sent `defaultMaxTransportRetries` times, and its
 *     fast refusals (429, 5xx) until the pass wall;
 *   - once the pass wall enters its wrap-up window ONE `[host notice]` is appended (earlier turns untouched); no turn
 *     or call count is ever capped: the operator budget (`llm-spend-ledger.ts`) and the pass wall are the only limits.
 * It imports no tier's verdict, gate or store (`scripts/static-invariants/tier3-source-evidence-isolation.mts`): the
 * caller passes its brief and submission handling in, and settles the returned end itself.
 */
import { randomUUID } from 'node:crypto'
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../core/budgets/run-safety-budgets-swarm.ts'
import { brandPhase2AbortSignal, type Phase2AbortSignal } from '../core/lifecycle/phase-signals.ts'
import type { Tier2AttorneyConfig } from '../core/config/index.ts'
import { assertTier2AttorneyNotAnthropic } from '../core/config/schema.ts'
import type { JudgingConversation } from '../core/ports/llm-spend.ts'
import type { ReviewCodeGraph, ReviewTimeline } from '../observability/post-loop-review.ts'
import { createStallCreditedRunTimeHorizon } from '../engine/coding-swarm/seam-contracts.ts'
import { createSeamLlmPort } from '../engine/coding-swarm/seam-llm-port.ts'
import type { SwarmLlmMessage, SwarmLlmToolDef } from '../engine/coding-swarm/swarm-llm-types.ts'
import { ATTORNEY_BASH_TOOL, attorneyBashPiToolOf } from '../engine/coding-swarm/tool-surface.ts'
import { codeGraphStatus } from '../engine/coding-swarm/code-graph-plane.ts'
import { LENGTH_CONTINUATION_NOTICE } from '../engine/coding-swarm/worker-turn-shape.ts'
import type { V9LiveMetrics } from '../engine/live-bootstrap.ts'
import { resolveLiveSandboxReplCapacity } from '../core/budgets/run-safety-budgets-workload.ts'
import { assertRunLimit, checkRunLimit } from '../engine/live-egress.ts'
import {
  createTurnDriverSubstrate,
  createV9TurnDriver,
  type V9TurnDriverDeps,
} from '../engine/live-turn-driver.ts'
import { releaseRunProviderCircuit } from '../engine/run-provider-circuit.ts'
import { resolveSwarmContextBudget } from '../engine/swarm-worker.ts'
import { createWorkerShellPool } from '../engine/worker-shell-pool.ts'
import { SLOW_WORKER_START } from '../runtime/sandbox/worker-create-wait.ts'
import {
  resolvePoolMinContextWindow,
  resolveProviderRuntimePolicy,
} from '../provider-runtime-policy.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { resolveProfilePoolForRole } from '../runtime/llm/model-settings.ts'
import { defaultMaxTransportRetries } from '../runtime/llm/provider-core-options.ts'
import type { ReviewLimitEnd } from '../verify/policy-corroboration/host-review-fault.ts'
import { exportPinnedTree, type PinnedRepo } from '../verify/policy-corroboration/intake-pin.ts'
import {
  omittedExchangeToolsOf,
  serveOmittedExchangeTool,
  type ExchangeReadSink,
  type OmittedExchangeCatalog,
} from '../verify/policy-corroboration/omitted-exchange-tools.ts'
import type { PriorExchangeBody } from '../verify/policy-corroboration/prior-exchange-bodies.ts'
import { packetOf } from '../verify/policy-corroboration/review-packet.ts'
import { LEXICAL_SPAN_LIVENESS } from '../verify/policy-corroboration/lexical-liveness.ts'
import type { SpanClaimCheckInput } from '../verify/policy-corroboration/span-claim-check.ts'
import { assertNever } from '../../shared/run-status.ts'
import {
  attorneyCommandOf,
  createAttorneyShell,
  createPinnedCodeGraph,
} from './judged-attorney-shell.ts'
import type { RunSession } from './run-session.ts'
import { orLimitEnd, ReviewWallExhaustedError, withRefusalCause } from './review-failure.ts'
import { openReviewerConversations } from './reviewer-conversation.ts'
import { liveSpanClaimCheckOf, type SpanClaimMessagesOf } from './run-session-span-claims.ts'

/** The run session facts a review pass binds its reviewer from (a strict subset of `RunSession`). */
export type ReviewerSession = Pick<RunSession, 'run' | 'assignment' | 'secrets' | 'turnSource'> & {
  readonly graph: Pick<
    RunSession['graph'],
    'storage' | 'signal' | 'backend' | 'profiles' | 'runtime'
  >
}

/** Durable review-pass run event; a closed store is reported as one process warning (never silently dropped). */
export function reviewEvent(
  session: {
    readonly run: { readonly id: string }
    readonly graph: Pick<ReviewerSession['graph'], 'storage'>
  },
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  try {
    session.graph.storage.event(session.run.id, kind, message, detail)
  } catch (err) {
    process.emitWarning(`${kind} not recorded (${err instanceof Error ? err.name : typeof err}).`, {
      code: 'KOVO_SESSION_CLOSE',
    })
  }
}

/** One pass's own wall: its signal aborts at the registered wall, at the run's abort, or when the pass ends. */
export interface ReviewWall {
  readonly signal: Phase2AbortSignal
  readonly deadlineMs: number
  /** Abort the wall now if its deadline passed: the limit checks see the deadline a tick before the timer fires. */
  readonly expireIfDue: () => void
  readonly end: () => void
}

/** Start the review's one wall now. */
export function openReviewWall(
  parent: Pick<ReviewerSession['graph'], 'runtime'> & { readonly signal: Phase2AbortSignal },
  maxWallMs: number,
): ReviewWall {
  const wall = new AbortController()
  const deadlineMs = parent.runtime.wallNow() + maxWallMs
  const expire = (): void => wall.abort(new ReviewWallExhaustedError())
  const timer = parent.runtime.schedule(maxWallMs, expire, 'ref')
  return {
    signal: brandPhase2AbortSignal(AbortSignal.any([parent.signal, wall.signal])),
    deadlineMs,
    expireIfDue: () => {
      if (parent.runtime.wallNow() >= deadlineMs) expire()
    },
    end: () => {
      timer.dispose()
      wall.abort(new Error('Post-loop review ended'))
    },
  }
}

/** Why no reviewer can run. */
export type ReviewerUnavailable =
  | {
      readonly kind: 'unavailable'
      readonly reason: 'attorney_off' | 'llm_disabled' | 'no_sandbox_backend'
    }
  | {
      readonly kind: 'unavailable'
      readonly reason: 'attorney_profile_unavailable'
      /** The pinned `KOVO_TIER2_ATTORNEY_PROFILE` id (`null`: the run's tactical pool resolved empty). */
      readonly requestedProfileId: string | null
      /** Resolved model profiles the run graph holds (a stale pinned UUID reads `> 0` here). */
      readonly availableProfiles: number
    }

/** The review pass's wall and pin, as it hands them to its binder. */
export interface ReviewPassWindow {
  readonly config: Tier2AttorneyConfig
  /** The pinned intake commit the pass resolves citations at. */
  readonly repo: PinnedRepo
  readonly leadCount: number
  readonly signal: Phase2AbortSignal
  /** Read at every use, like `maxWallMs`: the close moves both once for a reviewer bound during the scan. */
  readonly deadlineMs: number
  /** The wall's own `expireIfDue`. */
  readonly expireWallIfDue: () => void
  readonly maxWallMs: number
  /** Records the pass; it adds nothing to a brief or a message. */
  readonly timeline: ReviewTimeline
}

export interface PinnedRepoReviewerInput extends ReviewPassWindow {
  readonly session: ReviewerSession
  /** The pass's id prefix for its sandboxes and conversations (`tier2-attorney`). */
  readonly reviewerId: string
  /** The pass's run event for a sandbox whose close failed. */
  readonly sandboxCloseFailedEvent: string
}

/** The reviewer's ENTIRE input: the system prompt, the case file with the files it names, and this call's verdict tool. */
export interface PinnedReviewBrief extends OmittedExchangeCatalog {
  readonly leadId: string
  readonly system: string
  readonly caseFile: string
  /** The recorded bodies the case file names under `/kovo-shared/prior-exchanges/`. */
  readonly priorBodies: readonly PriorExchangeBody[]
  readonly verdictTool: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

type SubmissionAnswer<End> =
  | { readonly kind: 'accepted'; readonly end: End }
  | { readonly kind: 'rejected'; readonly toolResult: string }

/** One conversation's verdict handling, owned by the caller: an accepted call ends it, a rejected one is a tool result. */
export interface ReviewSubmissions<End> {
  /** One raw verdict call of a turn that made `turnToolCalls` tool calls in total. */
  readonly submit: (
    turnToolCalls: number,
    rawArguments: string,
  ) => SubmissionAnswer<End> | Promise<SubmissionAnswer<End>>
  /** One turn's tool calls are all answered; `explored`: a `bash` call, or a read of the omitted exchanges, was among them. */
  readonly turnEnded: (explored: boolean) => void
  /** The conversation read one of the exchanges its case file leaves out. */
  readonly exchangeRead: ExchangeReadSink
  /** What the conversation settles with when it ends without an accepted call. */
  readonly unfinished: () => End
}

/** The reviewer's container pool: sessions opened so far, dedicated leases and parked waiters now. */
export interface ReviewerPoolStats {
  readonly created: number
  readonly dedicated: number
  readonly waiting: number
}

export interface BoundPinnedRepoReviewer {
  readonly kind: 'bound'
  /** The lead model of the reviewer's pool. */
  readonly model: string
  readonly review: <End>(
    brief: PinnedReviewBrief,
    submissions: ReviewSubmissions<End>,
    signal: AbortSignal,
  ) => Promise<End | ReviewLimitEnd>
  /** The fresh-context span-claim check on the same pool (`messagesOf` states the claims). */
  readonly spanClaimsOf: (
    messagesOf: SpanClaimMessagesOf<SpanClaimCheckInput>,
  ) => ReturnType<typeof liveSpanClaimCheckOf<SpanClaimCheckInput>>
  readonly spendUsd: () => number
  /** Read before `close`, which wakes every waiter and releases every dedicated lease. */
  readonly poolStats: () => ReviewerPoolStats
  readonly close: () => Promise<void>
}

/** The wrap-up window: the last 15% of the pass wall, never less than one minute. */
const REVIEW_WRAP_UP_WALL_FRACTION = 0.15
const REVIEW_WRAP_UP_MIN_MS = 60_000

/**
 * The one `[host notice]` appended once the pass wall's remaining time enters the wrap-up window (`null` before it).
 * It reports the raw remaining wall and asks for the pass's verdict tool; it never ends the conversation or caps a turn.
 */
export function reviewWrapUpNoticeOf(f: {
  readonly nowMs: number
  readonly deadlineMs: number
  readonly maxWallMs: number
  /** The verdict tool the notice asks for. */
  readonly verdictTool: string
}): string | null {
  const remainingMs = f.deadlineMs - f.nowMs
  const windowMs = Math.max(REVIEW_WRAP_UP_MIN_MS, f.maxWallMs * REVIEW_WRAP_UP_WALL_FRACTION)
  if (remainingMs > windowMs) return null
  const left = Math.max(0, Math.round(remainingMs / 1000))
  return (
    `[host notice] wall=${left}s/${Math.round(f.maxWallMs / 1000)}s remaining. The pass aborts at the wall and an ` +
    `unsubmitted verdict is discarded: call ${f.verdictTool} now with the evidence you already have.`
  )
}

/** The one `[host notice]` after the first turn that called no tool; it names both tools and favors no verdict. */
const reviewTextOnlyNoticeOf = (bashTool: string, verdictTool: string): string =>
  `[host notice] That reply called no tool, so nothing was recorded. Call ${bashTool} to keep reading or ${verdictTool} ` +
  'to submit your verdict. Another reply without a tool call ends this review.'

/**
 * The attorney's model pool: the run's tactical pool, or the operator's pinned profile. Throws
 * `TIER2_ATTORNEY_ANTHROPIC_FORBIDDEN` when any resolved profile is an Anthropic model (Flash-only policy).
 */
export function attorneyPoolOf(
  config: Extract<Tier2AttorneyConfig, { kind: 'run_pool' | 'profile' }>,
  profiles: readonly ResolvedModelProfile[],
): readonly ResolvedModelProfile[] {
  let pool: readonly ResolvedModelProfile[]
  switch (config.kind) {
    case 'run_pool':
      pool = resolveProfilePoolForRole('tactical', profiles)
      break
    case 'profile':
      pool = profiles.filter(p => p.id === config.profileId)
      break
    default:
      return assertNever(config, 'Tier2AttorneyConfig')
  }
  for (const p of pool)
    assertTier2AttorneyNotAnthropic(`profile ${p.id}`, p.id, p.model, p.endpoint)
  return pool
}

const hostToolDefOf = (t: PinnedReviewBrief['verdictTool']): SwarmLlmToolDef => ({
  type: 'function',
  function: { name: t.name, description: t.description, parameters: t.parameters },
})

/** The graph on the reviewers' plane once its stage ended, with the counts of its build. */
function builtGraphOf(planeDir: string, counts: ReadonlyMap<string, number>): ReviewCodeGraph {
  const status = codeGraphStatus(planeDir)
  switch (status.kind) {
    case 'ready':
      return {
        kind: 'built',
        fileCount: counts.get('surface.code_graph.files') ?? 0,
        parseErrorFileCount: counts.get('surface.code_graph.parse_error_files') ?? 0,
      }
    case 'failed':
      return { kind: 'failed', reason: status.reason }
    case 'pending':
    case 'absent':
      return { kind: 'not_ready' }
    default:
      return assertNever(status, 'code graph status')
  }
}

/**
 * Whose provider health a reviewer starts on: a `fresh` circuit (Phase 1 is over), or the one the scan is `shared_with_scan`
 * on right now, which must never be dropped under it.
 */
export type ReviewerProviderHealth = 'fresh' | 'shared_with_scan'

/** Bind one pass's reviewer over the pinned intake commit. */
export function bindPinnedRepoReviewer(
  input: PinnedRepoReviewerInput,
  providerHealth: ReviewerProviderHealth = 'fresh',
): BoundPinnedRepoReviewer | ReviewerUnavailable {
  const { session, config, signal, reviewerId } = input
  const { graph, run } = session
  if (config.kind === 'off') return { kind: 'unavailable', reason: 'attorney_off' }
  if (session.turnSource === 'null') return { kind: 'unavailable', reason: 'llm_disabled' }
  if (graph.backend === null) return { kind: 'unavailable', reason: 'no_sandbox_backend' }
  const pool = attorneyPoolOf(config, graph.profiles)
  if (pool.length === 0)
    return {
      kind: 'unavailable',
      reason: 'attorney_profile_unavailable',
      requestedProfileId: config.kind === 'profile' ? config.profileId : null,
      availableProfiles: graph.profiles.length,
    }
  // Phase 1 is over: its cooled profiles are not the attorney's health evidence. The turn drivers below lazily open a
  // fresh run circuit that the attorneys share among themselves.
  if (providerHealth === 'fresh') releaseRunProviderCircuit(run.id)
  const [lead] = pool
  const poolMinContextWindow = resolvePoolMinContextWindow(pool)
  const runtime = resolveProviderRuntimePolicy(lead, {
    role: 'tactical',
    purpose: 'worker',
    ...(poolMinContextWindow !== undefined ? { poolMinContextWindow } : {}),
  })
  // `/repos` is the pinned intake commit itself, never the live checkout: what is read is what a citation resolves to.
  const mounted = exportPinnedTree(input.repo)
  const shells = createWorkerShellPool({
    backend: graph.backend,
    assignmentId: `${session.assignment.id}-${reviewerId}`,
    runId: run.id,
    reposDir: mounted.dir,
    // Containers, not reviews: a review holds one only while its command runs.
    capacity: Math.min(input.leadCount, resolveLiveSandboxReplCapacity()),
    onCloseFailed: err =>
      reviewEvent(session, input.sandboxCloseFailedEvent, 'Reviewer sandbox close failed.', {
        errorName: err instanceof Error ? err.name : typeof err,
      }),
    onSlowStart: () => reviewEvent(session, 'sandbox.slow_start', SLOW_WORKER_START, {}),
  })
  /** Code-graph and shell counts of this pass, recorded as one run event at close. */
  const graphCounts = new Map<string, number>()
  const bumpGraph = (name: string, delta = 1): void => {
    graphCounts.set(name, (graphCounts.get(name) ?? 0) + delta)
  }
  const codeGraph = createPinnedCodeGraph(mounted.dir, graph.runtime, bumpGraph)
  const shell = createAttorneyShell({
    pool: shells,
    runtime: graph.runtime,
    signal,
    bump: bumpGraph,
    onWipeFailed: failure =>
      reviewEvent(
        session,
        'post_loop_review.sandbox_wipe_failed',
        'Reviewer sandbox not proven clean; its container is replaced.',
        failure,
      ),
    seedGraph: (planeDir, seedSignal) =>
      input.timeline.codeGraph(
        () => codeGraph.seed(planeDir, seedSignal),
        () => builtGraphOf(planeDir, graphCounts),
      ),
  })
  const metrics: V9LiveMetrics = {
    probesSent: 0,
    costUsd: 0,
    tokens: 0,
    confirmedPersisted: 0,
    startedAt: graph.runtime.wallNow(),
    terminationReason: 'completed',
  }
  // Hard-stopped at the pass wall: credited stalls, cooldown and Retry-After waits all stay inside `maxWallMs`.
  const horizon = createStallCreditedRunTimeHorizon({
    baseDeadlineMs: input.deadlineMs,
    maxDurationMs: input.maxWallMs,
    signal,
    hardStop: { hardStopMs: input.deadlineMs, wrapReserveMs: 0 },
    runtime: graph.runtime,
  })
  const { runtime: hostRuntime, storage } = graph
  // Judging goes on after the main part stopped at the budget, until the money itself is spent; that never pauses the run. It
  // sends the target nothing, so the run's request budget does not count here.
  const limits = {
    signal,
    runtime: hostRuntime,
    storage: {
      checkBudgetExceeded: (runId: string): boolean => {
        const { spentUsd, budgetUsd } = storage.run(runId)
        return spentUsd >= budgetUsd
      },
    },
  }
  const deadline = (): number => Math.min(horizon.deadlineMs, input.deadlineMs)
  /** The pass's limits; a passed deadline aborts the shared wall on the same tick, so every sibling settles with it. */
  const checkLimit = (): ReturnType<typeof checkRunLimit> => {
    const reason = checkRunLimit(limits, run.id, metrics, deadline)
    if (reason === 'timed_out') input.expireWallIfDue()
    return reason
  }
  const assertLimit = (): void => {
    checkLimit()
    assertRunLimit(limits, run.id, metrics, deadline)
  }
  const spender = { storage, run, runtime: hostRuntime, metrics }
  const substrate = createTurnDriverSubstrate(spender, 'judging')
  const bashTool = ATTORNEY_BASH_TOOL
  const bashPiTool = attorneyBashPiToolOf(bashTool)
  /**
   * One LLM port over the attorney pool whose turn driver declares exactly `tools` (reviewer or span-claim check). The
   * driver answers to the pass's signal, whose abort it latches on the shared `metrics`; `callSignal` ends its own requests.
   */
  const llmOf = (
    { tools, purpose }: Required<Pick<V9TurnDriverDeps, 'tools' | 'purpose'>>,
    callSignal: AbortSignal,
    /** Whose money its calls spend: what one judging and one check cost decides what is kept for the next. */
    conversation: JudgingConversation,
  ): ReturnType<typeof createSeamLlmPort> => {
    const { spend } = createTurnDriverSubstrate(spender, conversation)
    const port = createSeamLlmPort(
      {
        turnDriver: createV9TurnDriver({
          storage,
          runtime: hostRuntime,
          signal,
          run,
          pool,
          secrets: session.secrets,
          metrics,
          horizon,
          tools,
          purpose,
          substrate: { ...substrate, spend },
          maxTransportRetries: defaultMaxTransportRetries,
          checkRunLimit: checkLimit,
          assertRunLimit: assertLimit,
        }),
        model: runtime.model,
        contextWindow: resolveSwarmContextBudget(runtime.contextBudget).effectiveContextWindow,
      },
      () => undefined,
    )
    return {
      ...port,
      complete: req =>
        port
          .complete({
            ...req,
            signal: req.signal ? AbortSignal.any([req.signal, callSignal]) : callSignal,
          })
          .catch((err: unknown) => {
            // A review cut on its own was interrupted, though the pass goes on and latched nothing.
            const limit = metrics.terminationReason
            throw withRefusalCause(
              err,
              limit === 'completed' && callSignal.aborted ? 'aborted' : limit,
            )
          }),
    }
  }
  const conversations = openReviewerConversations({
    dataDir: storage.directory,
    runId: run.id,
    reviewerId,
    secrets: session.secrets,
    runtime: hostRuntime,
    timeline: input.timeline,
  })
  /** Conversations opened per lead: a second one shares no id, provider session or saved branch with the first. */
  const openedOf = new Map<string, number>()
  const converse = async <End>(
    brief: PinnedReviewBrief,
    submissions: ReviewSubmissions<End>,
    callSignal: AbortSignal,
  ): Promise<End> => {
    assertLimit()
    const verdictTool = brief.verdictTool
    const omittedTools = omittedExchangeToolsOf(brief)
    const tools = [bashPiTool, ...omittedTools, verdictTool]
    const llm = llmOf({ tools, purpose: 'worker' }, callSignal, {
      kind: 'judge',
      caseId: brief.leadId,
    })
    const offered = [bashTool, ...omittedTools.map(hostToolDefOf), hostToolDefOf(verdictTool)]
    const readNames = [bashTool.function.name, ...omittedTools.map(tool => tool.name)]
    const bash = await shell.open(brief.priorBodies)
    const nth = (openedOf.get(brief.leadId) ?? 0) + 1
    openedOf.set(brief.leadId, nth)
    const draw = nth === 1 ? '' : `.${nth}`
    const conversation = conversations.open(packetOf(brief), draw)
    const tell = (content: string): void => {
      messages.push({ role: 'user', content })
      conversation.hostMessage(content)
    }
    const messages: SwarmLlmMessage[] = [
      { role: 'system', content: brief.system },
      { role: 'user', content: brief.caseFile },
    ]
    try {
      const conversationId = `${reviewerId}.${brief.leadId}${draw}`
      let wrapUpNoticed = false
      let textOnlyNoticed = false
      let cutStreak = 0
      for (let turn = 0; ; turn++) {
        const notice = wrapUpNoticed
          ? null
          : reviewWrapUpNoticeOf({
              nowMs: hostRuntime.wallNow(),
              deadlineMs: input.deadlineMs,
              maxWallMs: input.maxWallMs,
              verdictTool: verdictTool.name,
            })
        if (turn > 0 && notice !== null) {
          tell(notice)
          wrapUpNoticed = true
        }
        const res = await conversation.ask(() =>
          llm.complete({
            messages: [...messages],
            tools: offered,
            conversation: { id: conversationId, turn },
            signal: callSignal,
          }),
        )
        messages.push({
          role: 'assistant',
          content: res.text,
          tool_calls: res.toolCalls,
          ...(res.reasoning ? { reasoning: res.reasoning } : {}),
        })
        if (res.toolCalls.length === 0) {
          // Cut at the provider's output ceiling: nothing was concluded, so the reply continues (never a text-only turn).
          if (res.finishReason === 'length') {
            cutStreak += 1
            if (cutStreak > SWARM_EMPTY_RESPONSE_RETRIES) return submissions.unfinished()
            tell(LENGTH_CONTINUATION_NOTICE)
            continue
          }
          cutStreak = 0
          if (textOnlyNoticed) return submissions.unfinished()
          tell(reviewTextOnlyNoticeOf(bashTool.function.name, verdictTool.name))
          textOnlyNoticed = true
          continue
        }
        cutStreak = 0
        for (const call of res.toolCalls) {
          const { name, arguments: raw } = call.function
          let content: string
          if (name === verdictTool.name) {
            // A rejected verdict is the tool result (the model resubmits); only a valid one ends the conversation.
            const checked = await submissions.submit(res.toolCalls.length, raw)
            if (checked.kind === 'accepted') {
              conversation.accepted(call)
              return checked.end
            }
            messages.push({ role: 'tool', tool_call_id: call.id, content: checked.toolResult })
            conversation.sentBack(call, checked.toolResult)
            continue
          }
          if (name === bashTool.function.name) {
            const parsed = attorneyCommandOf(raw)
            content = typeof parsed === 'string' ? parsed : await bash(parsed.command, callSignal)
          } else {
            const omitted = omittedTools.find(tool => tool.name === name)
            content =
              omitted === undefined
                ? `unknown tool ${name}: use ${readNames.join(', ')} or ${verdictTool.name}`
                : serveOmittedExchangeTool(omitted.name, raw, brief, submissions.exchangeRead)
          }
          messages.push({ role: 'tool', tool_call_id: call.id, content })
          conversation.toolResult(call, content)
        }
        submissions.turnEnded(res.toolCalls.some(c => readNames.includes(c.function.name)))
      }
    } finally {
      conversation.end()
    }
  }
  return {
    kind: 'bound',
    model: lead!.model,
    review: (brief, submissions, callSignal) =>
      orLimitEnd(() => converse(brief, submissions, callSignal)),
    // One question, one report: a judge's windows, never a coding worker's. Its reads see the pass's own pinned commit.
    spanClaimsOf: messagesOf =>
      liveSpanClaimCheckOf(
        (tools, s) =>
          llmOf({ tools, purpose: 'dedupe-judge' }, s, {
            kind: 'check',
            checkId: randomUUID(),
          }),
        messagesOf,
        ({ review }) => ({
          repo: input.repo,
          liveness: LEXICAL_SPAN_LIVENESS,
          probe: review.probe,
        }),
      ),
    spendUsd: () => metrics.costUsd,
    poolStats: () => {
      const { created, dedicated, waiting } = shells.stats()
      return { created, dedicated, waiting }
    },
    close: async () => {
      const conversationsSaved = conversations.close() // beside the teardown, which takes longer
      try {
        await codeGraph.drain() // before the plane it writes to and the tree it reads are removed
        if (graphCounts.size > 0)
          reviewEvent(session, 'post_loop_review.code_graph', 'Reviewer code graph.', {
            ...Object.fromEntries(graphCounts),
          })
        await shell.close()
      } finally {
        mounted.release()
        await conversationsSaved
      }
    },
  }
}
