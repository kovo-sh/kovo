/**
 * Authoritative persisted lifecycle transition contract (`R3-20`), hosted in `core` so the storage
 * layer enforces it without importing `app`:
 *  1. Total transition tables for persisted entities (`run`, `worker`, `chainStep`,
 *     `approval`, `lease`, `boardMember`) in warn mode by default (structured telemetry)
 *     or enforced mode (`KOVO_LIFECYCLE_ENFORCE=1` -> `TransitionEnforcement` `{ mode: 'enforce' }`).
 *  2. The per-store startup-recovery marker and reclaimed `lab_containers` stash.
 *
 * SQL co-transitions and startup crash recovery live in `storage/repos/lifecycle-persistence.ts`;
 * `src/server/lifecycle.ts` re-exports both and adds the emit-only liveness checker.
 */
import type { RunStatus, WorkerStatus } from '../../../domain.ts'
import { STEP_STATUS, type ChainStepStatus } from '../../../step-status.ts'
import { assertNever } from '../../run-status.ts'

export type ApprovalRequestStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'canceled'
export type ApprovalLeaseStatus = 'active' | 'exhausted' | 'expired' | 'revoked'
export type BoardMemberLifecycleState = 'waiting' | 'working' | 'retired'

export type LifecycleEntityKind =
  | 'run'
  | 'worker'
  | 'chainStep'
  | 'approval'
  | 'lease'
  | 'boardMember'

export interface ReclaimedLabContainerRef {
  runId: string
  containerName: string
}

const pendingStoreStartupReclaimedContainers = new WeakMap<object, ReclaimedLabContainerRef[]>()
const recoveredStartupStores = new WeakSet<object>()

/** Record that `storeKey` has completed startup recovery at open (preventing duplicate recovery after live runs start). */
export function markStoreStartupRecovered(storeKey: object): void {
  recoveredStartupStores.add(storeKey)
}

/** True when `storeKey` already executed startup recovery (at `Store` open or `AppRuntime.startupRecover()`). */
export function isStoreStartupRecovered(storeKey: object): boolean {
  return recoveredStartupStores.has(storeKey)
}

/**
 * Stash `lab_containers` rows reclaimed during standalone `Store` startup so a subsequent
 * `AppRuntime.startupRecover()` or `Execution.start()` call still hands them to `LabRunner.ensureStartupRecovery`.
 */
export function recordStoreStartupReclaimedContainers(
  storeKey: object,
  containers: readonly ReclaimedLabContainerRef[],
): void {
  markStoreStartupRecovered(storeKey)
  if (containers.length === 0) return
  const existing = pendingStoreStartupReclaimedContainers.get(storeKey) ?? []
  pendingStoreStartupReclaimedContainers.set(storeKey, [...existing, ...containers])
}

/** Drain and return any stashed reclaimed `lab_containers` rows for `storeKey`. */
export function consumeStoreStartupReclaimedContainers(storeKey: object): ReclaimedLabContainerRef[] {
  const existing = pendingStoreStartupReclaimedContainers.get(storeKey)
  if (!existing || existing.length === 0) return []
  pendingStoreStartupReclaimedContainers.delete(storeKey)
  return existing
}

/**
 * Directed lifecycle edges keyed by source state. The mapped type demands every member of `S` as a key (no extras),
 * so adding a status to its union is a `tsc` error until its outgoing edges are declared.
 */
type TransitionEdges<S extends string> = { readonly [K in S]: readonly S[] }

/** Frozen adjacency view of a `TransitionEdges` map: `table[from].has(to)` answers one transition. */
type TransitionTable<S extends string> = Readonly<Record<S, ReadonlySet<S>>>

/** The one builder every persisted lifecycle table goes through: a total, typed edge map -> frozen adjacency sets. */
function transitionTable<S extends string>(edges: TransitionEdges<S>): TransitionTable<S> {
  const table = {} as Record<S, ReadonlySet<S>>
  for (const from of Object.keys(edges) as S[]) table[from] = new Set(edges[from])
  return Object.freeze(table)
}

const CHAIN_STEP_STATUSES = Object.keys(STEP_STATUS) as ChainStepStatus[]
/** Terminal step statuses can only be tainted on retroactive scope revocation or re-opened to ready by retry/requeue. */
const TERMINAL_STEP_EXITS: readonly ChainStepStatus[] = ['tainted', 'ready']

/**
 * Total persisted transition tables for all 6 lifecycle entities.
 * Terminal run statuses (`stopped`, `failed`, `complete`) have ZERO outgoing edges.
 */
export const LIFECYCLE_TRANSITION_TABLES = Object.freeze({
  run: transitionTable<RunStatus>({
    waiting: ['running', 'paused', 'stopped', 'failed', 'complete'],
    running: ['waiting', 'paused', 'budget_paused', 'stopped', 'failed', 'complete'],
    paused: ['waiting', 'running', 'budget_paused', 'stopped', 'failed', 'complete'],
    budget_paused: ['waiting', 'running', 'paused', 'stopped', 'failed', 'complete'],
    stopped: [],
    failed: [],
    complete: [],
  }),
  worker: transitionTable<WorkerStatus>({
    queued: ['running', 'paused', 'waiting_approval', 'complete', 'canceled', 'failed'],
    running: ['queued', 'paused', 'waiting_approval', 'complete', 'canceled', 'failed'],
    paused: ['queued', 'running', 'canceled', 'failed'],
    waiting_approval: ['queued', 'running', 'paused', 'canceled', 'failed'],
    complete: [],
    canceled: [],
    failed: [],
  }),
  chainStep: transitionTable<ChainStepStatus>({
    pending: ['ready', 'blocked', 'tainted', 'canceled', 'running'],
    ready: ['running', 'blocked', 'tainted', 'canceled', 'pending'],
    // A running step may settle into any other status.
    running: CHAIN_STEP_STATUSES.filter(s => s !== 'running'),
    blocked: ['pending', 'ready', 'tainted', 'canceled'],
    complete: TERMINAL_STEP_EXITS,
    canceled: TERMINAL_STEP_EXITS,
    infra_failed: TERMINAL_STEP_EXITS,
    turn_capped: TERMINAL_STEP_EXITS,
    nudged_out: TERMINAL_STEP_EXITS,
    rotated_partial: TERMINAL_STEP_EXITS,
    model_failure: TERMINAL_STEP_EXITS,
    tainted: [],
  }),
  approval: transitionTable<ApprovalRequestStatus>({
    pending: ['approved', 'denied', 'expired', 'canceled'],
    approved: [],
    denied: [],
    expired: [],
    canceled: [],
  }),
  lease: transitionTable<ApprovalLeaseStatus>({
    active: ['exhausted', 'expired', 'revoked'],
    exhausted: ['active', 'revoked'],
    expired: ['active', 'revoked'],
    revoked: [],
  }),
  boardMember: transitionTable<BoardMemberLifecycleState>({
    waiting: ['working', 'retired'],
    working: ['waiting', 'retired'],
    retired: ['waiting'],
  }),
})

export class IllegalLifecycleTransitionError extends Error {
  readonly code = 'ILLEGAL_LIFECYCLE_TRANSITION'
  readonly entity: LifecycleEntityKind
  readonly from: string
  readonly to: string

  constructor(entity: LifecycleEntityKind, from: string, to: string, context?: string) {
    super(`Illegal ${entity} lifecycle transition: ${from} -> ${to}${context ? ` (${context})` : ''}.`)
    this.name = 'IllegalLifecycleTransitionError'
    this.entity = entity
    this.from = from
    this.to = to
  }
}

/**
 * Scope of one persisted transition check. Every field is required so callers state "no run / no entity" explicitly
 * (`null`) and always supply the warn-mode telemetry sink; the enforcement mode itself is resolved once from
 * `KOVO_LIFECYCLE_ENFORCE` into a `TransitionEnforcement`.
 */
export interface TransitionValidationOptions {
  readonly context: string
  readonly runId: string | null
  readonly entityId: string | null
  readonly onWarning: (warning: LifecycleTransitionWarning) => void
}

/** How an illegal transition is handled: `enforce` throws; `warn` reports to its (required) telemetry sink. */
export type TransitionEnforcement =
  | { readonly mode: 'enforce' }
  | { readonly mode: 'warn'; readonly onWarning: (warning: LifecycleTransitionWarning) => void }

export interface LifecycleTransitionWarning {
  readonly entity: LifecycleEntityKind
  readonly from: string
  readonly to: string
  readonly context: string
  readonly runId: string | null
  readonly entityId: string | null
  readonly at: number
}

export type TransitionValidationResult =
  | { readonly allowed: true; readonly sameState: boolean }
  | {
      readonly allowed: false
      readonly sameState: false
      readonly warning: LifecycleTransitionWarning
    }

/** Resolve the enforcement ADT: `KOVO_LIFECYCLE_ENFORCE=1` enforces, otherwise warn into `onWarning`. */
export function resolveTransitionEnforcement(
  env: NodeJS.ProcessEnv,
  onWarning: (warning: LifecycleTransitionWarning) => void,
): TransitionEnforcement {
  return env.KOVO_LIFECYCLE_ENFORCE === '1' ? { mode: 'enforce' } : { mode: 'warn', onWarning }
}

/**
 * Check one transition against `LIFECYCLE_TRANSITION_TABLES` under an explicit `TransitionEnforcement`: throws
 * `IllegalLifecycleTransitionError` in `enforce` mode, emits the structured warning in `warn` mode.
 */
export function enforceLifecycleTransition(
  entity: LifecycleEntityKind,
  from: string,
  to: string,
  scope: Omit<TransitionValidationOptions, 'onWarning'>,
  enforcement: TransitionEnforcement,
): TransitionValidationResult {
  if (from === to) return { allowed: true, sameState: true }
  const table = LIFECYCLE_TRANSITION_TABLES[entity] as Readonly<Record<string, ReadonlySet<string>>>
  const allowedNext = table[from]
  if (allowedNext && allowedNext.has(to)) {
    return { allowed: true, sameState: false }
  }
  switch (enforcement.mode) {
    case 'enforce':
      throw new IllegalLifecycleTransitionError(entity, from, to, scope.context)
    case 'warn': {
      const warning: LifecycleTransitionWarning = {
        entity,
        from,
        to,
        context: scope.context,
        runId: scope.runId,
        entityId: scope.entityId,
        at: Date.now(),
      }
      enforcement.onWarning(warning)
      return { allowed: false, sameState: false, warning }
    }
    default:
      return assertNever(enforcement)
  }
}

/**
 * Validate a persisted lifecycle transition against `LIFECYCLE_TRANSITION_TABLES`.
 * Runs in warn mode with structured telemetry by default; throws `IllegalLifecycleTransitionError`
 * when `KOVO_LIFECYCLE_ENFORCE=1`.
 */
export function validateLifecycleTransition(
  entity: LifecycleEntityKind,
  from: string,
  to: string,
  options: TransitionValidationOptions,
): TransitionValidationResult {
  const { onWarning, ...scope } = options
  return enforceLifecycleTransition(
    entity,
    from,
    to,
    scope,
    resolveTransitionEnforcement(process.env, onWarning),
  )
}
