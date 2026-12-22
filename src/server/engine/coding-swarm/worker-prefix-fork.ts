/**
 * KOVO-NEXT-P3 byte-identical KV-prefix worker fork for pass@k `attempt_group` siblings (`SwarmWorkerPool`).
 *
 *   - Every sibling of one attempt group runs over the SAME frozen head: the run-constant worker system prompt
 *     (`buildWorkerSystemPrompt`, built once per session by `worker-loop.ts`). The pool's per-child LLM port hands
 *     every provider-bound request to `observeRequest`, and `forkWorkerPrefix` verifies its head with the provider
 *     seam's own `createKvPrefixGuard` (the group is one branch key: the first request freezes the head, every later
 *     request of any sibling must re-send it byte for byte). A drifted head fails closed (throws): a fork never
 *     silently runs over a different prefix.
 *   - The group cancels its running siblings on the FIRST kernel `CONFIRMED` receipt of any member: each sibling's own
 *     `AbortController` (the pool's `stop_worker` path, so its report still reaches the Root); later confirmations of
 *     the same group cancel nothing more.
 *   - Branch factor: how many of the group's `k` forks the live burn-bound width (`resolveBurnBoundMaxSubWorkers`)
 *     funds right now (`forkBranchFactor`): never a static concurrency count.
 *
 * Run-scoped and bounded: a member leaves on settle and an empty group is deleted.
 */
import type { LiveMaxSubWorkers } from '../../core/budgets/run-safety-budgets-workload.ts'
import { createKvPrefixGuard, type KvPrefixGuard } from '../live-turn-kv-prefix.ts'
import type { ContextMessage } from '../engine-contracts.ts'
import type { SwarmLlmMessage } from './swarm-llm-types.ts'

/** Concurrent forks of a `k`-attempt group the live width funds at a spawn (`active`: children running before it). */
export function forkBranchFactor(k: number, live: LiveMaxSubWorkers, active: number): number {
  return Math.max(0, Math.min(k, live.maxChildren - active))
}

/** One verified fork: the frozen head the sibling opens over and its provider KV-prefix hash. */
export interface WorkerPrefixFork {
  readonly workerId: string
  readonly prefix: readonly ContextMessage[]
  readonly kvPrefixHash: string
}

/** The frozen head of a provider request: its leading system message (the run-constant worker system prompt). */
function requestHeadOf(messages: readonly SwarmLlmMessage[]): readonly ContextMessage[] {
  const head = messages[0]
  return head === undefined ? [] : [{ role: head.role, content: head.content ?? '' }]
}

/**
 * Verify one sibling request head over the group's KV prefix through `guard` (one branch key per group, `turn` = the
 * group's request ordinal): the first freezes the head; a later head that drifted throws (fail closed).
 */
export function forkWorkerPrefix(
  guard: KvPrefixGuard,
  group: string,
  turn: number,
  workerId: string,
  messages: readonly SwarmLlmMessage[],
): WorkerPrefixFork {
  const out = guard.apply(`attempt_group:${group}`, turn, requestHeadOf(messages))
  if (out.driftedIndexes.length > 0 || !guard.telemetry().kvPrefixStable)
    throw new Error(
      `forkWorkerPrefix: attempt group '${group}' fork ${workerId} drifted from the frozen KV prefix ` +
        `(indexes ${out.driftedIndexes.join(',') || 'role'})`,
    )
  return { workerId, prefix: out.messages, kvPrefixHash: out.kvPrefixHash }
}

interface AttemptGroupState {
  readonly guard: KvPrefixGuard
  /** Provider requests verified so far (any sibling). */
  requests: number
  kvPrefixHash: string | null
  /** Running members and their cancel (the pool's per-worker `AbortController` via `stop_worker`). */
  readonly members: Map<string, (reason: string) => void>
  confirmedBy: string | null
}

/** The pool's run-scoped attempt-group fork registry. */
export class AttemptGroupForks {
  private readonly groups = new Map<string, AttemptGroupState>()
  private readonly groupOf = new Map<string, string>()
  private readonly counter: (name: string, delta?: number) => void

  constructor(counter: (name: string, delta?: number) => void) {
    this.counter = counter
  }

  /** Fork `workerId` into `group` (its cancel: the pool's per-worker `AbortController` via `stop_worker`). */
  join(group: string, workerId: string, cancel: (reason: string) => void): void {
    let g = this.groups.get(group)
    if (g === undefined) {
      const guard = createKvPrefixGuard({ prefixMessages: 1 })
      g = { guard, requests: 0, kvPrefixHash: null, members: new Map(), confirmedBy: null }
      this.groups.set(group, g)
    }
    g.members.set(workerId, cancel)
    this.groupOf.set(workerId, group)
    this.counter('fork.attempt_group_joined')
  }

  /**
   * One provider-bound request of `workerId`: a group member's head is verified byte-identical to the group's frozen
   * KV prefix (throws on drift); `null` outside any group.
   */
  observeRequest(workerId: string, messages: readonly SwarmLlmMessage[]): WorkerPrefixFork | null {
    const group = this.groupOf.get(workerId)
    const g = group === undefined ? undefined : this.groups.get(group)
    if (group === undefined || g === undefined) return null
    const fork = forkWorkerPrefix(g.guard, group, g.requests, workerId, messages)
    if (g.kvPrefixHash !== null && g.kvPrefixHash !== fork.kvPrefixHash)
      throw new Error(
        `AttemptGroupForks: attempt group '${group}' fork ${workerId} changed the KV prefix hash`,
      )
    if (g.kvPrefixHash !== null) this.counter('fork.kv_prefix_shared')
    g.kvPrefixHash = fork.kvPrefixHash
    g.requests += 1
    return fork
  }

  /**
   * A member's kernel confirmation: on the group's FIRST one, cancel every other running member and return their ids;
   * a later confirmation (or a worker outside any group) cancels nothing.
   */
  onConfirmed(workerId: string): readonly string[] {
    const group = this.groupOf.get(workerId)
    const g = group === undefined ? undefined : this.groups.get(group)
    if (g === undefined || g.confirmedBy !== null) return []
    g.confirmedBy = workerId
    const siblings = [...g.members.keys()].filter(id => id !== workerId)
    for (const id of siblings) g.members.get(id)!(`attempt_group ${group} confirmed by ${workerId}`)
    this.counter('fork.siblings_cancelled', siblings.length)
    return siblings
  }

  /** A member settled: drop it, and its group once empty. */
  leave(workerId: string): void {
    const group = this.groupOf.get(workerId)
    if (group === undefined) return
    this.groupOf.delete(workerId)
    const g = this.groups.get(group)
    g?.members.delete(workerId)
    if (g !== undefined && g.members.size === 0) this.groups.delete(group)
  }
}
