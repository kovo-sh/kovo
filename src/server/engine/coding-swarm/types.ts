/**
 * Coding-swarm role cost attribution (C43 W0): every LLM turn an engine serves is metered onto exactly one role, so
 * coordinator overhead is always measured explicitly (never inferred from totals):
 *   - `coordinator`: turns whose `conversation.id` is a declared coordinator conversation
 *     (`SWARM_COORDINATOR_CONVERSATION_ID` and its `.h<n>` handoff generations, `coordinator-engine.ts`);
 *   - `worker`: every other turn that extends a conversation (worker sessions, checkpoint-reset `<id>.r<n>` included);
 *   - `untagged`: one-shot calls that extend no conversation (e.g. tool-less route triage).
 * The meter is a pure observing decorator over the engine-facing LLM port: requests and responses pass through
 * unchanged (KV prefix untouched), and a run with no LLM port reports the explicit all-zero breakdown.
 */

/** Conversation id of the swarm Coordinator's append-only session (`coordinator-engine.ts`). */
export const SWARM_COORDINATOR_CONVERSATION_ID = 'coordinator'

/**
 * Termination reason reported when the host has no attested metric for why a run ended. It is never `completed`:
 * fairness gates treat it as a non-budget stop, so an unexplained early exit cannot pass as a finished run.
 */
export const UNKNOWN_TERMINATION_REASON = 'unknown_termination'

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
export function createSwarmRoleMeter(
  coordinatorConversationIds: ReadonlySet<string> = new Set([SWARM_COORDINATOR_CONVERSATION_ID]),
): SwarmRoleMeter {
  const b: Record<keyof SwarmRoleBreakdown, number> = { ...EMPTY_SWARM_ROLE_BREAKDOWN }
  const record = (req: object, usage: RoleMeteredUsage): void => {
    const id = conversationIdOf(req)
    if (id === null) {
      b.untaggedUsd += usage.costUsd
      b.untaggedCalls += 1
    } else if (coordinatorConversationIds.has(id)) {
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
