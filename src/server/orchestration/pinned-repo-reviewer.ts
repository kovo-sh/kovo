/**
 * The neutral pinned-repo reviewer the post-loop review runs on (`run-session-judged.ts`): one fresh sandbox + coding-swarm LLM conversation per brief on
 * the run's configured scan model (`createSeamLlmPort` over a turn driver whose tool surface is `bash` + the brief's
 * verdict tool), torn down after the pass.
 *   - `/repos` is an export of the pinned intake commit, never the live checkout (`intake-pin.ts`); the sandbox gets a
 *     fresh plane (`runScratchDir: null`), so the scan's scratch and wire index stay unseen;
 *   - a `live` adjudicator (the scan's broker, disposed by the run close) serves `kovo-run` as `GET` / `HEAD`-only
 *     explore rounds, each sealed as `post_run`; without one the reviewer is repo-only and its prompt says so;
 *   - the conversation ends when the caller's `ReviewSubmissions` accept a verdict call (or on a second text-only
 *     turn: the first gets ONE `[host notice]` asking for a tool call, and a reply cut at the output ceiling continues);
 *   - once the pass wall enters its wrap-up window ONE `[host notice]` is appended (earlier turns untouched); no turn
 *     or call count is ever capped: the operator budget (`checkRunLimit`) and the pass wall are the only limits.
 * It imports no tier's verdict, gate or store (`scripts/static-invariants/tier3-source-evidence-isolation.mts`): the
 * caller passes its brief and submission handling in, and settles the returned end itself.
 */
import { brandPhase2AbortSignal, type Phase2AbortSignal } from '../core/lifecycle/phase-signals.ts'
import type { Tier2AttorneyConfig } from '../core/config/index.ts'
import { assertTier2AttorneyNotAnthropic } from '../core/config/schema.ts'
import {
  POST_RUN_SEALED_EVENT,
  type PostWorkerAdjudicator,
} from '../core/ports/post-worker-adjudicator.ts'
import { parseCodingSwarmCommand } from '../engine/coding-swarm/builtin-command-parser.ts'
import { kovoRunScriptOf } from '../engine/coding-swarm/kovo-run-inline.ts'
import {
  kovoRunRouteUsageError,
  parseKovoRunArgv,
  renderExploreRun,
} from '../engine/coding-swarm/kovo-run-render.ts'
import type { SwarmSandboxPort } from '../engine/coding-swarm/run-artifacts.ts'
import { createStallCreditedRunTimeHorizon } from '../engine/coding-swarm/seam-contracts.ts'
import { createSeamLlmPort } from '../engine/coding-swarm/seam-llm-port.ts'
import { createSeamSandbox } from '../engine/coding-swarm/seam-workspace.ts'
import type { SwarmLlmMessage, SwarmLlmToolDef } from '../engine/coding-swarm/swarm-llm-types.ts'
import { attorneyBashPiToolOf, attorneyBashToolDefOf } from '../engine/coding-swarm/tool-surface.ts'
import { LENGTH_CONTINUATION_NOTICE } from '../engine/coding-swarm/worker-turn-shape.ts'
import type { V9LiveMetrics } from '../engine/live-bootstrap.ts'
import { assertRunLimit, checkRunLimit } from '../engine/live-egress.ts'
import { createV9TurnDriver } from '../engine/live-turn-driver.ts'
import { releaseRunProviderCircuit } from '../engine/run-provider-circuit.ts'
import { resolveSwarmContextBudget } from '../engine/swarm-worker.ts'
import { createWorkerShellPool } from '../engine/worker-shell-pool.ts'
import {
  resolvePoolMinContextWindow,
  resolveProviderRuntimePolicy,
} from '../provider-runtime-policy.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { resolveProfilePoolForRole } from '../runtime/llm/model-settings.ts'
import { scriptCallsKovoProve } from '../verify/coding-prove/kovo-run-unified-route.ts'
import type { AttorneyNetwork } from '../verify/policy-corroboration/case-file.ts'
import { exportPinnedTree, type PinnedRepo } from '../verify/policy-corroboration/intake-pin.ts'
import {
  createPostRunRecorder,
  POST_RUN_NOTICE,
  type PostRunExchange,
} from '../verify/policy-corroboration/post-run-exchanges.ts'
import type { SpanClaimCheckInput } from '../verify/policy-corroboration/span-claim-check.ts'
import { assertNever } from '../../shared/run-status.ts'
import { attorneyCommandOf, runSandboxCommand } from './judged-attorney-shell.ts'
import type { RunSession } from './run-session.ts'
import { liveSpanClaimCheckOf, type SpanClaimMessages } from './run-session-span-claims.ts'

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
  readonly end: () => void
}

/** Start the review's one wall now. */
export function openReviewWall(
  parent: Pick<ReviewerSession['graph'], 'runtime'> & { readonly signal: Phase2AbortSignal },
  maxWallMs: number,
): ReviewWall {
  const wall = new AbortController()
  const deadlineMs = parent.runtime.wallNow() + maxWallMs
  const timer = parent.runtime.schedule(
    maxWallMs,
    () => wall.abort(new Error('Post-loop review wall budget exhausted')),
    'ref',
  )
  return {
    signal: brandPhase2AbortSignal(AbortSignal.any([parent.signal, wall.signal])),
    deadlineMs,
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
  readonly deadlineMs: number
  readonly maxWallMs: number
}

export interface PinnedRepoReviewerInput extends ReviewPassWindow {
  readonly session: ReviewerSession
  /** The pass's id prefix for its sandboxes and conversations (`tier2-attorney`). */
  readonly reviewerId: string
  /** The pass's run event for a sandbox whose close failed. */
  readonly sandboxCloseFailedEvent: string
}

/** The reviewer's ENTIRE input: the system prompt, the case file and this call's verdict tool. */
export interface PinnedReviewBrief {
  readonly leadId: string
  readonly system: string
  readonly caseFile: string
  readonly verdictTool: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

/** One conversation's verdict handling, owned by the caller: an accepted call ends it, a rejected one is a tool result. */
export interface ReviewSubmissions<End> {
  /** One raw verdict call of a turn that made `turnToolCalls` tool calls in total. */
  readonly submit: (
    turnToolCalls: number,
    rawArguments: string,
  ) =>
    | { readonly kind: 'accepted'; readonly end: End }
    | { readonly kind: 'rejected'; readonly toolResult: string }
  /** What the conversation settles with when it ends without an accepted call. */
  readonly unfinished: () => End
}

/** A conversation's end plus the live requests it sent after the scan (`[]`: none, or an offline reviewer). */
export interface ReviewConversationEnd<End> {
  readonly end: End
  readonly postRun: readonly PostRunExchange[]
}

export interface BoundPinnedRepoReviewer {
  readonly kind: 'bound'
  /** What the reviewer's `bash` reaches beyond its sandbox (picks the prompt + tool network text). */
  readonly network: AttorneyNetwork
  /** The lead model of the reviewer's pool. */
  readonly model: string
  readonly review: <End>(
    brief: PinnedReviewBrief,
    submissions: ReviewSubmissions<End>,
    signal: AbortSignal,
  ) => Promise<ReviewConversationEnd<End>>
  /** The fresh-context span-claim check on the same pool (`messagesOf` states the claims). */
  readonly spanClaimsOf: (
    messagesOf: (input: SpanClaimCheckInput) => SpanClaimMessages,
  ) => ReturnType<typeof liveSpanClaimCheckOf<SpanClaimCheckInput>>
  readonly spendUsd: () => number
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

const verdictToolDefOf = (t: PinnedReviewBrief['verdictTool']): SwarmLlmToolDef => ({
  type: 'function',
  function: { name: t.name, description: t.description, parameters: t.parameters },
})

/** One attorney conversation's read-only `kovo-run` context (its lead, cancellation and remaining pass wall). */
export interface AttorneyKovoRunCall {
  readonly argv: readonly string[]
  readonly stdin: string | undefined
  /** The conversation's explore script id (`r<N>`), the rendered table's header. */
  readonly scriptId: string
  readonly leadId: string
  readonly signal: AbortSignal
  /** The review pass wall's epoch deadline: the round's wall clock and the adjudicator egress run limit. */
  readonly passDeadlineMs: number
  /** The review pass wall's own signal: the adjudicator egress aborts on it (`signal` is this conversation's). */
  readonly passSignal: Phase2AbortSignal
  readonly nowMs: () => number
}

const ATTORNEY_KOVO_RUN_DISPOSED =
  "kovo-run: the live application is no longer reachable (the scan's broker is closed); no request was sent. " +
  'Judge from the source and the case file.'

/**
 * The attorney's `kovo-run`: ONE read-only explore round over the post-worker adjudicator (`GET` / `HEAD` only; the
 * seam send refuses anything else before the wire), rendered as the scan workers' explore table. `--prove`, `--premise`
 * and `kovo.prove(...)` scripts are refused (an attorney never settles); a disposed broker sends zero requests.
 */
export async function liveReadOnlyKovoRun(
  adjudicator: Extract<PostWorkerAdjudicator, { kind: 'live' }>,
  call: AttorneyKovoRunCall,
): Promise<string> {
  const args = parseKovoRunArgv(call.argv)
  if (typeof args === 'string') return args
  const source = kovoRunScriptOf(args.inline, call.stdin)
  if ('usage' in source) return source.usage
  const settles = args.prove !== undefined || scriptCallsKovoProve(source.script ?? '')
  if (settles || args.premise !== undefined)
    return 'kovo-run: read-only: only explore scripts are served here (--prove, --premise, kovo.prove(...) are not).'
  const routeUsage = kovoRunRouteUsageError(args, 'explore')
  if (routeUsage !== null) return routeUsage
  if (source.script === undefined)
    return "kovo-run: provide an explore script (kovo-run <<'EOF' ... EOF)"
  try {
    const res = await adjudicator.explore({
      script: source.script,
      args: args.args ?? null,
      leadId: call.leadId,
      signal: call.signal,
      timeoutMs: Math.max(1, call.passDeadlineMs - call.nowMs()),
      passDeadlineMs: call.passDeadlineMs,
      passSignal: call.passSignal,
    })
    switch (res.kind) {
      case 'ran':
        return `${POST_RUN_NOTICE}\n${renderExploreRun(call.scriptId, res.outcome)}`
      case 'disposed':
        return ATTORNEY_KOVO_RUN_DISPOSED
      default:
        return assertNever(res, 'AdjudicatorExploreResult')
    }
  } catch (err) {
    return `kovo-run: host error: ${err instanceof Error ? err.message : String(err)}`
  }
}

/**
 * One attorney `bash` call: offline, every command runs in the attorney's own sandbox; with a live adjudicator a plain
 * `kovo-run` invocation is the read-only explore round (`liveReadOnlyKovoRun`) and `kovo-board` is never served.
 */
async function runAttorneyBash(
  sandbox: Pick<SwarmSandboxPort, 'execBash'>,
  rawArguments: string,
  adjudicator: PostWorkerAdjudicator,
  call: Omit<AttorneyKovoRunCall, 'argv' | 'stdin'>,
): Promise<string> {
  const parsedArgs = attorneyCommandOf(rawArguments)
  if (typeof parsedArgs === 'string') return parsedArgs
  const { command } = parsedArgs
  if (adjudicator.kind === 'unavailable') return runSandboxCommand(sandbox, command, call.nowMs())
  const parsed = parseCodingSwarmCommand(command, undefined, 'execute')
  switch (parsed.kind) {
    case 'shell':
      return runSandboxCommand(sandbox, command, call.nowMs())
    case 'error':
      return parsed.message
    case 'relay':
      return 'bash: run kovo-run as the whole command line (no pipes or chaining); post-process its output in a later call.'
    case 'builtin':
      return parsed.builtin === 'kovo-run'
        ? liveReadOnlyKovoRun(adjudicator, { ...call, argv: parsed.argv, stdin: parsed.stdin })
        : `${parsed.builtin}: not served to the attorney`
    default:
      return assertNever(parsed, 'ParsedCodingSwarmCommand')
  }
}

/** Bind one pass's reviewer over the pinned intake commit and the scan's post-worker adjudicator. */
export function bindPinnedRepoReviewer(
  input: PinnedRepoReviewerInput,
  adjudicator: PostWorkerAdjudicator,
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
  releaseRunProviderCircuit(run.id)
  const [lead] = pool
  const runtime = resolveProviderRuntimePolicy(lead, {
    role: 'tactical',
    purpose: 'worker',
    poolMinContextWindow: resolvePoolMinContextWindow(pool),
  })
  // `/repos` is the pinned intake commit itself, never the live checkout: what is read is what a citation resolves to.
  const mounted = exportPinnedTree(input.repo)
  const shells = createWorkerShellPool({
    backend: graph.backend,
    assignmentId: `${session.assignment.id}-${reviewerId}`,
    runId: run.id,
    reposDir: mounted.dir,
    capacity: input.leadCount,
    onCloseFailed: err =>
      reviewEvent(session, input.sandboxCloseFailedEvent, 'Reviewer sandbox close failed.', {
        errorName: err instanceof Error ? err.name : typeof err,
      }),
  })
  // `runScratchDir: null`: a fresh plane per pass, never the scan's (`wire-index`, worker scratch stay unseen).
  const sandbox = createSeamSandbox({
    pool: shells,
    leaseMode: 'sticky_workspace',
    runSignal: signal,
    bump: () => undefined,
    seedSharedPlane: () => undefined,
    runScratchDir: null,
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
  const limits = { signal, storage, runtime: hostRuntime }
  const deadline = (): number => horizon.deadlineMs
  const network: AttorneyNetwork =
    adjudicator.kind === 'live' ? { kind: 'live_read_only' } : { kind: 'offline' }
  const bashTool = attorneyBashToolDefOf(network)
  const bashPiTool = attorneyBashPiToolOf(bashTool)
  /** One LLM port over the attorney pool whose turn driver declares exactly `tools` (reviewer or span-claim check). */
  const llmOf = (
    tools: Parameters<typeof createV9TurnDriver>[0]['tools'],
    callSignal: AbortSignal,
  ): ReturnType<typeof createSeamLlmPort> =>
    createSeamLlmPort(
      {
        turnDriver: createV9TurnDriver({
          storage,
          runtime: hostRuntime,
          signal: callSignal,
          run,
          pool,
          secrets: session.secrets,
          metrics,
          horizon,
          tools,
          checkRunLimit: () => checkRunLimit(limits, run.id, metrics, deadline),
          assertRunLimit: () => assertRunLimit(limits, run.id, metrics, deadline),
        }),
        model: runtime.model,
        contextWindow: resolveSwarmContextBudget(runtime.contextBudget).effectiveContextWindow,
      },
      [],
      () => undefined,
    )
  const review = async <End>(
    brief: PinnedReviewBrief,
    submissions: ReviewSubmissions<End>,
    callSignal: AbortSignal,
  ): Promise<ReviewConversationEnd<End>> => {
    // A spent operator budget opens no sandbox: the refusal is the conversation's failure.
    assertRunLimit(limits, run.id, metrics, deadline)
    const verdictTool = brief.verdictTool
    const llm = llmOf([bashPiTool, verdictTool], callSignal)
    const workspace = await sandbox.openWorkspace(`${reviewerId}-${brief.leadId}`, callSignal)
    try {
      const messages: SwarmLlmMessage[] = [
        { role: 'system', content: brief.system },
        { role: 'user', content: brief.caseFile },
      ]
      const conversationId = `${reviewerId}.${brief.leadId}`
      let wrapUpNoticed = false
      let textOnlyNoticed = false
      const live = createPostRunRecorder(adjudicator, session.secrets, seal =>
        reviewEvent(session, POST_RUN_SEALED_EVENT, 'Reviewer live round sealed.', { ...seal }),
      )
      let exploreSeq = 0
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
          messages.push({ role: 'user', content: notice })
          wrapUpNoticed = true
        }
        const res = await llm.complete({
          messages: [...messages],
          tools: [bashTool, verdictToolDefOf(verdictTool)],
          conversation: { id: conversationId, turn },
          signal: callSignal,
        })
        messages.push({
          role: 'assistant',
          content: res.text,
          tool_calls: res.toolCalls,
          ...(res.reasoning ? { reasoning: res.reasoning } : {}),
        })
        if (res.toolCalls.length === 0) {
          // Cut at the provider's output ceiling: nothing was concluded, so the reply continues (never a text-only turn).
          if (res.finishReason === 'length') {
            messages.push({ role: 'user', content: LENGTH_CONTINUATION_NOTICE })
            continue
          }
          if (textOnlyNoticed) return { end: submissions.unfinished(), postRun: live.exchanges() }
          messages.push({
            role: 'user',
            content: reviewTextOnlyNoticeOf(bashTool.function.name, verdictTool.name),
          })
          textOnlyNoticed = true
          continue
        }
        for (const call of res.toolCalls) {
          const { name, arguments: raw } = call.function
          let content: string
          if (name === verdictTool.name) {
            // A rejected verdict is the tool result (the model resubmits); only a valid one ends the conversation.
            const checked = submissions.submit(res.toolCalls.length, raw)
            if (checked.kind === 'accepted') return { end: checked.end, postRun: live.exchanges() }
            content = checked.toolResult
          } else
            content =
              name === bashTool.function.name
                ? await runAttorneyBash(workspace.sandbox, raw, live.adjudicator, {
                    scriptId: `r${++exploreSeq}`,
                    leadId: brief.leadId,
                    signal: callSignal,
                    passDeadlineMs: input.deadlineMs,
                    passSignal: signal,
                    nowMs: hostRuntime.wallNow,
                  })
                : `unknown tool ${name}: use bash or ${verdictTool.name}`
          messages.push({ role: 'tool', tool_call_id: call.id, content })
        }
      }
    } finally {
      await workspace.release()
    }
  }
  return {
    kind: 'bound',
    network,
    model: lead!.model,
    review,
    spanClaimsOf: messagesOf => liveSpanClaimCheckOf((tool, s) => llmOf([tool], s), messagesOf),
    spendUsd: () => metrics.costUsd,
    close: async () => {
      try {
        await sandbox.dispose()
        await shells.close()
      } finally {
        mounted.release()
      }
    },
  }
}
