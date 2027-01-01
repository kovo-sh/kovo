/**
 * Coding-swarm role cost attribution (C43 W0; C47-MWPI W1-S4): every LLM turn an engine serves is metered onto exactly
 * one role, so Root overhead is always measured explicitly (never inferred from totals):
 *   - `coordinator`: turns of the Universal Root Agent's conversation family (`SWARM_COORDINATOR_CONVERSATION_ID` and
 *     its checkpoint-reset `.r<n>` sessions, `coordinator-engine.ts`): structural id read, never text matching;
 *   - `worker`: every other turn that extends a conversation (sub-worker sessions, their `<id>.r<n>` resets included);
 *   - `untagged`: one-shot calls that extend no conversation (e.g. tool-less route triage).
 * The meter is a pure observing decorator over the engine-facing LLM port: requests and responses pass through
 * unchanged (KV prefix untouched), and a run with no LLM port reports the explicit all-zero breakdown.
 */

import type { TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import { ROOT_TERMINAL_DISPOSITIONS } from './coordinator-tool-surface.ts'
import type { OriginLivenessLoss } from './origin-liveness.ts'
import type { SwarmWorkspace } from './run-artifacts.ts'

/** Conversation id (and board / worker id) of the run's Universal Root Agent session (`coordinator-engine.ts`). */
export const SWARM_COORDINATOR_CONVERSATION_ID = 'coordinator'

/** `true` for the Root's conversation and its checkpoint-reset sessions (`coordinator`, `coordinator.r<n>`). */
export function isRootConversationId(id: string): boolean {
  return (
    id === SWARM_COORDINATOR_CONVERSATION_ID ||
    id.startsWith(`${SWARM_COORDINATOR_CONVERSATION_ID}.`)
  )
}

/** Run counter: LLM turns whose provider reported cached (KV-prefix reused) input tokens (Root + sub-workers). */
export const PREFIX_CACHE_HIT_TURNS_COUNTER = 'coding_swarm.llm.prefix_cache_hit_turns'

/** Run counter whose total is the peak number of concurrently live agents (the Root + running sub-workers). */
export const PEAK_CONCURRENCY_COUNTER = 'coding_swarm.peak_concurrency'

/** Run counter prefix of the engine's ONE terminal disposition (`coding_swarm.root.disposition.<d>` = 1). */
export const TERMINAL_DISPOSITION_COUNTER_PREFIX = 'coding_swarm.root.disposition.'

/** The run's typed terminal disposition from its counters; `null` when the engine reported none (or not exactly one). */
export function terminalDispositionOf(
  counters: Readonly<Record<string, number>>,
): TerminalDisposition | null {
  const hit = ROOT_TERMINAL_DISPOSITIONS.filter(
    d => (counters[`${TERMINAL_DISPOSITION_COUNTER_PREFIX}${d}`] ?? 0) > 0,
  )
  return hit.length === 1 ? hit[0]! : null
}

/** Run counter prefix of the engine's ONE measured stop reason (`coding_swarm.stop.<reason>` = 1, every exit path). */
export const STOP_REASON_COUNTER_PREFIX = 'coding_swarm.stop.'

/**
 * Run counter prefix bumped ONCE when the engine's run stop gate first trips (`coding_swarm.stop_gate.<reason>`); the
 * seam bridge checkpoints the run's counters on it (`seam-counters-checkpoint.ts`).
 */
export const STOP_GATE_TRIPPED_COUNTER_PREFIX = 'coding_swarm.stop_gate.'

/** The run's measured stop reason from its counters; `null` when the engine reported none (or not exactly one). */
export function stopReasonOf(counters: Readonly<Record<string, number>>): string | null {
  const hit = Object.keys(counters).filter(
    k => k.startsWith(STOP_REASON_COUNTER_PREFIX) && (counters[k] ?? 0) > 0,
  )
  return hit.length === 1 ? hit[0]!.slice(STOP_REASON_COUNTER_PREFIX.length) : null
}

const SWARM_STOP_REASONS: Readonly<Record<SwarmStopReason, true>> = {
  finished: true,
  usd_budget: true,
  turn_budget: true,
  deadline: true,
  upstream_aborted: true,
  origin_liveness_lost: true,
  root_empty_response: true,
  worker_failed: true,
  root_failed: true,
  engine_error: true,
}

/** {@link stopReasonOf} as the closed union; `null` also for a reason no swarm reports. */
export function swarmStopReasonOf(
  counters: Readonly<Record<string, number>>,
): SwarmStopReason | null {
  const isSwarms = (raw: string): raw is SwarmStopReason => Object.hasOwn(SWARM_STOP_REASONS, raw)
  const raw = stopReasonOf(counters)
  return raw !== null && isSwarms(raw) ? raw : null
}

/** Measured per-role usage of one run (every field always present; zero when the role served no turn). */
export interface SwarmRoleBreakdown {
  readonly coordinatorUsd: number
  readonly workerUsd: number
  readonly untaggedUsd: number
  readonly coordinatorCalls: number
  readonly workerCalls: number
  readonly untaggedCalls: number
  readonly coordinatorInputTokens: number
  readonly coordinatorCachedInputTokens: number
  readonly workerInputTokens: number
  readonly workerCachedInputTokens: number
}

/** Role cost headline + breakdown. Cached-input shares are `cached / input` tokens (0 when the role read none). */
export interface SwarmRoleCost {
  readonly coordinatorSpendUsd: number
  readonly workerSpendUsd: number
  readonly coordinatorCachedInputShare: number
  readonly workerCachedInputShare: number
  readonly roleBreakdown: SwarmRoleBreakdown
}

export const EMPTY_SWARM_ROLE_BREAKDOWN: SwarmRoleBreakdown = Object.freeze({
  coordinatorUsd: 0,
  workerUsd: 0,
  untaggedUsd: 0,
  coordinatorCalls: 0,
  workerCalls: 0,
  untaggedCalls: 0,
  coordinatorInputTokens: 0,
  coordinatorCachedInputTokens: 0,
  workerInputTokens: 0,
  workerCachedInputTokens: 0,
})

const share = (cached: number, input: number): number => (input > 0 ? cached / input : 0)

/** Derive the headline role cost from a breakdown (the single place shares are computed). */
export function swarmRoleCostOf(b: SwarmRoleBreakdown): SwarmRoleCost {
  return {
    coordinatorSpendUsd: b.coordinatorUsd,
    workerSpendUsd: b.workerUsd,
    coordinatorCachedInputShare: share(b.coordinatorCachedInputTokens, b.coordinatorInputTokens),
    workerCachedInputShare: share(b.workerCachedInputTokens, b.workerInputTokens),
    roleBreakdown: { ...b },
  }
}

/** Sum two breakdowns field by field (per-engine aggregation over cells). */
export function addSwarmRoleBreakdown(
  a: SwarmRoleBreakdown,
  b: SwarmRoleBreakdown,
): SwarmRoleBreakdown {
  const out: Record<keyof SwarmRoleBreakdown, number> = { ...EMPTY_SWARM_ROLE_BREAKDOWN }
  for (const k of Object.keys(out) as (keyof SwarmRoleBreakdown)[]) out[k] = a[k] + b[k]
  return out
}

/** Usage block every engine-facing LLM response carries. */
interface RoleMeteredUsage {
  readonly inputTokens: number
  readonly cachedInputTokens: number
  readonly costUsd: number
}

/** The engine-facing LLM port shape the meter decorates (request / response types pass through unchanged). */
export interface RoleMeterableLlm<
  Req extends object,
  Res extends { readonly usage: RoleMeteredUsage },
> {
  readonly model: string
  complete(req: Req): Promise<Res>
  calls(): number
  spendUsd(): number
}

export interface SwarmRoleMeter {
  /** Decorate `llm`: every served turn is attributed to its role; the port is otherwise passed through. */
  wrap<
    Req extends object,
    Res extends { readonly usage: RoleMeteredUsage },
    P extends RoleMeterableLlm<Req, Res>,
  >(
    llm: P,
  ): P
  snapshot(): SwarmRoleCost
}

/** The conversation id a request extends, or null when it extends none (structural read, never text matching). */
function conversationIdOf(req: object): string | null {
  if (!('conversation' in req)) return null
  const c = req.conversation
  return typeof c === 'object' && c !== null && 'id' in c && typeof c.id === 'string' ? c.id : null
}

/** One run-scoped role meter (the caller owns its lifetime; nothing is retained beyond the counters). */
export function createSwarmRoleMeter(): SwarmRoleMeter {
  const b: Record<keyof SwarmRoleBreakdown, number> = { ...EMPTY_SWARM_ROLE_BREAKDOWN }
  const record = (req: object, usage: RoleMeteredUsage): void => {
    const id = conversationIdOf(req)
    if (id === null) {
      b.untaggedUsd += usage.costUsd
      b.untaggedCalls += 1
    } else if (isRootConversationId(id)) {
      b.coordinatorUsd += usage.costUsd
      b.coordinatorCalls += 1
      b.coordinatorInputTokens += usage.inputTokens
      b.coordinatorCachedInputTokens += usage.cachedInputTokens
    } else {
      b.workerUsd += usage.costUsd
      b.workerCalls += 1
      b.workerInputTokens += usage.inputTokens
      b.workerCachedInputTokens += usage.cachedInputTokens
    }
  }
  return {
    wrap(llm) {
      return {
        ...llm,
        async complete(req) {
          const res = await llm.complete(req)
          record(req, res.usage)
          return res
        },
        calls: () => llm.calls(),
        spendUsd: () => llm.spendUsd(),
      }
    },
    snapshot: () => swarmRoleCostOf(b),
  }
}

// ---- C87 W0-S1: closed run-level ADTs (the stop gate / root-finish telemetry adopt them in Wave 1) ----

/**
 * Every reason the run stop gate (`RunStopGate.stop`, `coordinator-engine.ts`) trips on. The FIRST trip is the run's
 * recorded stop reason; `run_end` is the teardown trip of the `finally` block and is never recorded as one.
 */
export type SwarmGateStopReason =
  | 'usd_budget'
  | 'deadline'
  | 'turn_budget'
  | 'upstream_aborted'
  | 'origin_liveness_lost'
  | 'worker_failed'
  | 'root_failed'
  | 'engine_error'
  | 'run_end'

/** How the run body ended when no stop gate tripped (`unGatedStopReason`). */
export type SwarmBodyStopReason = 'engine_error' | 'root_empty_response' | 'finished'

/** The run's ONE recorded stop reason (`coding_swarm.stop.<reason>`): a gate's first trip or the body end. */
export type SwarmStopReason = Exclude<SwarmGateStopReason, 'run_end'> | SwarmBodyStopReason

/**
 * The operator's run budget. USD is always set; the wall clock binds only when the operator set a deadline (the host
 * never invents one), so "no deadline" is its own variant instead of an optional `deadlineMs`.
 */
export type OperatorBudget =
  | { readonly kind: 'usd_and_deadline'; readonly budgetUsd: number; readonly deadlineMs: number }
  | { readonly kind: 'usd_only'; readonly budgetUsd: number }

/** Where a run's scratch root lives (`MinimalSwarmRuntime.runScratchDir`: `<dataDir>/scratch/<runId>`, or temp). */
export type SwarmRunScratch =
  | { readonly kind: 'persistent'; readonly runScratchDir: string }
  | { readonly kind: 'ephemeral' }

/** One run's identity, operator budget and scratch root (every per-run map / handle is disposed with it). */
export interface SwarmRunScope {
  readonly runId: string
  readonly budget: OperatorBudget
  readonly scratch: SwarmRunScratch
}

/**
 * Where one worker (Root or sub-worker) runs its shell: its dedicated host-provisioned sandbox (`workspaces`,
 * `/kovo-scratch` mounted) or, when the run provisions none, a private host scratch dir.
 */
export type WorkerWorkspaceBinding =
  | { readonly kind: 'sandbox'; readonly workerId: string; readonly workspace: SwarmWorkspace }
  | { readonly kind: 'host_scratch'; readonly workerId: string; readonly scratchDir: string }

/**
 * The run's target-origin liveness: exactly two states. A suspect origin (breaker re-opened, restart grace pending)
 * stays `live` until the recovery probe settles; only a probe-attested loss moves it to `lost` (terminal).
 */
export type OriginLivenessState =
  | { readonly kind: 'live' }
  | { readonly kind: 'lost'; readonly loss: OriginLivenessLoss }
