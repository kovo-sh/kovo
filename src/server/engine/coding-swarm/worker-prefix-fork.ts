/**
 * KOVO-NEXT-P3 byte-identical KV-prefix worker fork for pass@k `attempt_group` siblings (`SwarmWorkerPool`).
 *
 *   - Every sibling of one attempt group runs over the SAME frozen head: `messages[0]` the run-constant worker system
 *     prompt (`buildWorkerSystemPrompt`) and `messages[1]` the write-once app prelude (`worker-prelude.ts`); the
 *     sibling's own assignment starts at `messages[2]`. The pool's per-child LLM port hands
 *     every provider-bound request to `observeRequest`, and `forkWorkerPrefix` verifies its head with the provider
 *     seam's own `createKvPrefixGuard` (the group is one branch key: the first request freezes the head, every later
 *     request of any sibling must re-send it byte for byte). A drifted head fails closed (throws): a fork never
 *     silently runs over a different prefix.
 *     A sibling that inherited an auditor's conversation (`worker-context-fork.ts`) opens on the auditor's head, so its
 *     requests are held to the head it opened with itself, until a rollover puts it on the group's.
 *   - A member's kernel `CONFIRMED` receipt cancels exactly the running siblings whose own anchored lead (`spawn_worker`
 *     `lead`) it settles (`confirmationSettlesLead`: same operation, oracle class and input): each
 *     sibling's own `AbortController` (the pool's `stop_worker` path, so its report still reaches the Root). An
 *     unrelated confirmation, or a sibling whose lead names no route or no oracle, cancels nothing: the board's `attempt_group` fact
 *     already tells every sibling, and the model decides.
 *   - Branch factor: how many of the group's `k` forks the live burn-bound width (`resolveBurnBoundMaxSubWorkers`)
 *     funds right now (`forkBranchFactor`): never a static concurrency count.
 *
 * Run-scoped and bounded: a member leaves on settle and an empty group is deleted.
 */
import { normalizeMutatedInput, type MutatedInput } from '../../core/dedup/finding-fingerprint.ts'
import type { LiveMaxSubWorkers } from '../../core/budgets/run-safety-budgets-workload.ts'
import { createKvPrefixGuard, type KvPrefixGuard } from '../live-turn-kv-prefix.ts'
import type { ContextMessage } from '../engine-contracts.ts'
import {
  oracleRefSettles,
  parseOracleRef,
  routesOfLabel,
  type OracleRef,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { assertNever } from './seam-contracts.ts'
import { operationMatchesLeadRoute, type LeadAnchor, type SwarmBoardEvent } from './swarm-board.ts'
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

/** Frozen head size: the system prompt and the app prelude. */
const FORK_PREFIX_MESSAGES = 2

/** The frozen head of a provider request. */
const requestHeadOf = (messages: readonly SwarmLlmMessage[]): readonly ContextMessage[] =>
  messages.slice(0, FORK_PREFIX_MESSAGES).map(m => ({ role: m.role, content: m.content ?? '' }))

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
  const head = requestHeadOf(messages)
  // The guard passes a short array through unverified, so a request without the whole head is refused here.
  if (head.length < FORK_PREFIX_MESSAGES)
    throw new Error(
      `forkWorkerPrefix: attempt group '${group}' fork ${workerId} sent ${head.length} of the ` +
        `${FORK_PREFIX_MESSAGES} frozen KV prefix messages`,
    )
  const out = guard.apply(`attempt_group:${group}`, turn, head)
  if (out.driftedIndexes.length > 0 || !guard.telemetry().kvPrefixStable)
    throw new Error(
      `forkWorkerPrefix: attempt group '${group}' fork ${workerId} drifted from the frozen KV prefix ` +
        `(indexes ${out.driftedIndexes.join(',') || 'role'})`,
    )
  return { workerId, prefix: out.messages, kvPrefixHash: out.kvPrefixHash }
}

/** One running attempt: what settles its lead (the board's rule) and its cancel (the pool's per-worker `AbortController`). */
export interface AttemptGroupMember {
  readonly isSettledBy: (c: AttemptConfirmation) => boolean
  readonly cancel: (reason: string) => void
}

/** A member's boarded confirmation (the board's `confirmed` event). */
export type AttemptConfirmation = Pick<
  Extract<SwarmBoardEvent, { readonly kind: 'confirmed' }>,
  'workerId' | 'oracle' | 'settles' | 'operationKey' | 'origin' | 'mutation'
>

/** What a lead says is flawed in its operation. */
export type LeadInput =
  | { readonly kind: 'named'; readonly input: MutatedInput }
  /** Its oracle is a claim about the operation itself (access control, protocol state), whatever input was sent. */
  | { readonly kind: 'whole_operation' }
  /** Its oracle is about one input and the poster named none. */
  | { readonly kind: 'unstated' }

/** A lead as a confirmation is matched to it. */
export type SettleableLead = LeadAnchor & { readonly input: LeadInput }

/**
 * The input scope of a lead naming `oracle`, posted with `named` (`null`: the poster named no input). Only a flaw that shows
 * at a sink is one input's; a flaw in state or across sites is the operation's.
 */
export function leadInputOf(oracle: string | null, named: MutatedInput | null): LeadInput {
  const routes = oracle === null ? [] : routesOfLabel(oracle)
  if (routes.length > 0 && routes.every(r => r.spec.effectPlane !== 'sink_boundary'))
    return { kind: 'whole_operation' }
  const input = normalizeMutatedInput(named)
  return input === null ? { kind: 'unstated' } : { kind: 'named', input }
}

/** `body:name`, or the bare name when no location is stated. */
export const mutatedInputLabel = ({ location, name }: MutatedInput): string =>
  location === undefined ? name : `${location}:${name}`

/** Whether a proof on `proved` is on the input a lead names; a location only one side states tells them apart in nothing. */
export function sameInput(named: MutatedInput, proved: MutatedInput): boolean {
  const [a, b] = [normalizeMutatedInput(named), normalizeMutatedInput(proved)]
  if (a === null || b === null || a.kind !== b.kind || a.name !== b.name) return false
  return a.location === undefined || b.location === undefined || a.location === b.location
}

/**
 * Whether a confirmation settles a lead: it names the lead's route and oracle, and the host attests it on the lead's input.
 * One parameter's proof says nothing of the next, so a lead that names no input stays open beside it.
 */
export function confirmationSettlesLead(lead: SettleableLead, c: AttemptConfirmation): boolean {
  if (!confirmationNamesLead(lead, c)) return false
  switch (lead.input.kind) {
    case 'whole_operation':
      return true
    case 'unstated':
      return false
    case 'named':
      return c.mutation.kind === 'input' && sameInput(lead.input.input, c.mutation.input)
    default:
      return assertNever(lead.input, 'LeadInput')
  }
}

/**
 * What a lead naming `oracle` is about: the oracle itself, or the one route sealed under that name, since a lead may name
 * the claim (`access_control`) instead of the route (`intra_tenant_rbac`). A name several routes are sealed under is neither's.
 */
export function leadOracleRefOf(oracle: string): OracleRef {
  const named = parseOracleRef(oracle)
  const [route, ...others] = named.kind === 'unlisted' ? routesOfLabel(oracle) : []
  return route === undefined || others.length > 0 ? named : parseOracleRef(route.canonical)
}

/**
 * Whether a confirmation is of the route `anchor` names (on its origin, when it names one) AND its
 * oracle, compared as `OracleRef`s so an alias (`idor`) or the claim its route is sealed under (`access_control`) matches its
 * route but a sibling class of the route never does
 * (a lead naming no oracle: never, whoever confirmed; `settleClaimedOracleAgnosticLead` settles the prover's own).
 */
export function confirmationNamesLead(anchor: LeadAnchor, c: AttemptConfirmation): boolean {
  if (anchor.route === null || anchor.oracle === null || c.operationKey === null) return false
  const named = leadOracleRefOf(anchor.oracle)
  if (!c.settles.some(proved => oracleRefSettles(named, proved))) return false
  const { origin, route } = anchor
  return operationMatchesLeadRoute(
    { origin, route },
    { origin: c.origin, operationKey: c.operationKey },
  )
}

interface AttemptGroupState {
  readonly guard: KvPrefixGuard
  /** Provider requests verified so far (any sibling). */
  requests: number
  kvPrefixHash: string | null
  /** Members on an inherited conversation: the guard of their own head. */
  readonly inherited: Map<string, { readonly guard: KvPrefixGuard; requests: number }>
  /** Running members; `settled` once a confirmation settled the member's lead (its own, or the one that cancelled it). */
  readonly members: Map<string, AttemptGroupMember & { settled: boolean }>
}

/** The pool's run-scoped attempt-group fork registry. */
export class AttemptGroupForks {
  private readonly groups = new Map<string, AttemptGroupState>()
  private readonly groupOf = new Map<string, string>()
  private readonly counter: (name: string, delta?: number) => void

  constructor(counter: (name: string, delta?: number) => void) {
    this.counter = counter
  }

  /** Fork `workerId` into `group`. */
  join(group: string, workerId: string, member: AttemptGroupMember): void {
    let g = this.groups.get(group)
    if (g === undefined) {
      const guard = createKvPrefixGuard({ prefixMessages: FORK_PREFIX_MESSAGES })
      g = { guard, requests: 0, kvPrefixHash: null, inherited: new Map(), members: new Map() }
      this.groups.set(group, g)
    }
    g.members.set(workerId, { ...member, settled: false })
    this.groupOf.set(workerId, group)
    this.counter('fork.attempt_group_joined')
  }

  /**
   * One provider-bound request of `workerId`: a group member's head is verified byte-identical to the group's frozen
   * KV prefix, or to its own while it is on an inherited conversation (throws on drift); `null` outside any group.
   */
  observeRequest(
    workerId: string,
    messages: readonly SwarmLlmMessage[],
    isInherited = false,
  ): WorkerPrefixFork | null {
    const group = this.groupOf.get(workerId)
    const g = group === undefined ? undefined : this.groups.get(group)
    if (group === undefined || g === undefined) return null
    if (isInherited) {
      const own = g.inherited.get(workerId) ?? {
        guard: createKvPrefixGuard({ prefixMessages: FORK_PREFIX_MESSAGES }),
        requests: 0,
      }
      g.inherited.set(workerId, own)
      return forkWorkerPrefix(own.guard, group, own.requests++, workerId, messages)
    }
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
   * A member's kernel confirmation: cancel every other running member whose anchored lead it settles, once each, and
   * return their ids. A member that confirmed its own lead is never cancelled by a sibling's later confirmation.
   */
  onConfirmed(c: AttemptConfirmation): readonly string[] {
    const group = this.groupOf.get(c.workerId)
    const g = group === undefined ? undefined : this.groups.get(group)
    if (g === undefined) return []
    const cancelled: string[] = []
    for (const [id, m] of g.members) {
      if (m.settled || !m.isSettledBy(c)) continue
      m.settled = true
      if (id === c.workerId) continue
      cancelled.push(id)
      m.cancel(
        `attempt_group ${group} confirmed by ${c.workerId}: ${c.oracle} on ${c.operationKey}`,
      )
    }
    if (cancelled.length > 0) this.counter('fork.siblings_cancelled', cancelled.length)
    return cancelled
  }

  /** A member settled: drop it, and its group once empty. */
  leave(workerId: string): void {
    const group = this.groupOf.get(workerId)
    if (group === undefined) return
    this.groupOf.delete(workerId)
    const g = this.groups.get(group)
    g?.members.delete(workerId)
    g?.inherited.delete(workerId)
    if (g !== undefined && g.members.size === 0) this.groups.delete(group)
  }
}
