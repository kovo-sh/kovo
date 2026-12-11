/**
 * Exec dispatch scheduler facade. Public API is unchanged: types live in `exec-dispatch-types.ts`,
 * planning primitives in `exec-dispatch-plan.ts`, pure helpers in `exec-dispatch-helpers.ts`, and the
 * per-run state shape in `exec-dispatch-runner.ts`; all are re-exported below. This module keeps the
 * store-backed and env-backed entry points, origin-unavailability reconciliation, the
 * re-investigation guard, the open-chain stop hold, and `RunOrchestrationStateStore`.
 */
import { normalizeEndpointTemplate } from '../../core/dedup/index.ts'
import { resolveTargetLoadPolicy } from '../../target-load-policy.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import {
  collectOpenChainHypotheses,
  evaluateOpenChainHold,
  type OpenChainHoldDecision,
} from '../../discovery/graph/world-graph.ts'
import { isTerminalStepStatus } from '../../../step-status.ts'
import type { ChainStep, Run, Store } from '../../store.ts'
import type {
  OriginQuarantineReason,
  PhaseRequestBudgets,
  ReconcileUnavailableOriginStepsInput,
  ReconcileUnavailableOriginStepsResult,
  ReinvestigationVerdict,
  StructuredStepTarget,
} from './exec-dispatch-types.ts'
import { isStepOriginUnavailable } from './exec-dispatch-plan.ts'
import { confirmedCategoryFamily } from './exec-dispatch-helpers.ts'
import {
  createRunOrchestrationState,
  extractPrefixedRunId,
  makeBackedMap,
  makeBackedSet,
  type DisposeRunStateHooks,
  type RunBooleanField,
  type RunOptionalField,
  type RunOrchestrationState,
  type RunSubMapField,
  type RunSubSetField,
} from './exec-dispatch-runner.ts'

export type {
  AssignmentBolaQueueInput, AssignmentBudgetClass, AssignmentStepDescriptor, AssignmentThroughputMetrics,
  BolaConsumerVariant, BolaTestQueueItem, CodeLeadTarget, CoordinatorSchedulerState, DetLeadEvidenceGate,
  DetectQuarantinedOriginsInput, DetectQuarantinedOriginsResult, DispatchFunnelCountKey, DispatchFunnelCounts,
  DispatchFunnelStep, DispatchLane, DispatchLaneStep, DispatchStopEvaluation, DispatchStopReason,
  EffectivePhaseBConcurrencyInput, HighRiskEndpointCandidate, LlmPlannerGateDecision, LlmPlannerGateInput,
  LlmPlannerGateReason, OriginQuarantineReason, PassOneCoverage, PassOneCoverageStep,
  PerOriginFairnessOptions, PhaseBConcurrencyControllerOptions, PhaseBConcurrencySnapshot, PhaseBPressureKind,
  PhaseRequestBudgets, ProbeSelection, QuarantineObservedExchange, QuarantinedOriginRecord,
  ReconcileUnavailableOriginStepsInput, ReconcileUnavailableOriginStepsResult, ReinvestigationVerdict,
  StepOriginSource, StructuredStepTarget, TransientProviderRetryDecision, TransientProviderRetryInput,
  TurnLatencySummary, TypedStepDispatchMeta, WorkerSessionExitStatus,
} from './exec-dispatch-types.ts'
export {
  DISPATCH_FUNNEL_COUNT_KEYS, FrontierWaveController, STRANDED_READY_STOP_REASONS, circuitBreakAction,
  dispatchableReadySteps, emptyDispatchFunnel, evaluateDispatchStop,
  isStepOriginUnavailable, normalizeDispatchStopReason, permanentlyBlockedStepIds,
} from './exec-dispatch-plan.ts'
export type {
  FrontierDispatchOptions, FrontierDispatchPlan, FrontierWaveControllerOptions, RoundRobinDispatchOptions,
  RoundRobinDispatchPlan,
} from './exec-dispatch-plan.ts'
export {
  PROVIDER_STALL_TURN_MS, classifyWorkerErrorToStepStatus, collectAllPages, confirmedCategoryFamily,
  detectQuarantinedOrigins, hasAuthenticatedPersonaForOrigin, isDetLeadDispatchStep,
  isLiveNon401HttpStatus, percentile, summarizeTurnLatencies,
} from './exec-dispatch-helpers.ts'
export {
  createRunOrchestrationState,
} from './exec-dispatch-runner.ts'
export type {
  DisposeRunStateHooks, RunAgenticLaneJob, RunGapValidationCounts, RunOobDrainSummary, RunOrchestrationState,
  RunPlannerErrorState, RunProofObligationCounts,
} from './exec-dispatch-runner.ts'

export const hardChainStepsCeiling = 300

/**
 * v6 budget split (Phase-B starvation fix). The run's `budgetRequests` is one shared ledger, but
 * its consumption is accounted per phase:
 *
 *  - Phase A (deterministic floor) may spend at most `floor` requests, measured from the moment
 *    the floor starts (Phase-0 discovery/scope requests are not charged to it);
 *  - Phase B (agentic investigation and later agent-driven work) may spend at most `agent`
 *    requests, measured from the moment the floor settles;
 *  - neither phase may borrow the other's allowance;
 *  - the run-total request budget (and the USD/wall caps) still applies as a hard outer bound.
 *
 * Split budgets are opt-in. Without an option or env var the engine keeps the legacy single
 * shared budget (the floor is capped only by what remains of `run.budgetRequests`).
 */
export const DEFAULT_FLOOR_REQUEST_BUDGET = 6_000
export const DEFAULT_AGENT_REQUEST_BUDGET = 25_000

function positiveRequestBudget(value: unknown): number | undefined {
  const parsed = Number(value)
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.trunc(parsed)
}

/**
 * Resolve the split request budgets. Returns `null` for the legacy single-budget path (no option
 * and no env var set). A single configured phase keeps the other phase's default so a run can
 * never accidentally starve a phase by configuring only one half.
 */
export function resolvePhaseRequestBudgets(
  options: { floorRequestBudget?: number; agentRequestBudget?: number } = {},
  env: NodeJS.ProcessEnv = process.env,
): PhaseRequestBudgets | null {
  const floor = positiveRequestBudget(options.floorRequestBudget)
    ?? positiveRequestBudget(env.KOVO_FLOOR_REQUEST_BUDGET)
  const agent = positiveRequestBudget(options.agentRequestBudget)
    ?? positiveRequestBudget(env.KOVO_AGENT_REQUEST_BUDGET)
  if (floor === undefined && agent === undefined) return null
  return {
    floor: floor ?? DEFAULT_FLOOR_REQUEST_BUDGET,
    agent: agent ?? DEFAULT_AGENT_REQUEST_BUDGET,
  }
}

/** clamp(24, crownJewels*2 + suspects, 200); grey-box runs with surface but no SAST suspects get a surface-scaled 80-step floor. */
export function computeDynamicStepBudget(storage: Store, runId: string, opts: { greyBox?: boolean } = {}): number {
  const endpoints = storage.listEndpoints(runId)
  const crownJewels = endpoints.filter(e => e.riskScore >= 80).length
  const suspects = storage.listFacts(runId, { includeTainted: false, kind: 'code_audit_suspect', limit: 500 }).length
  if (opts.greyBox === true && suspects === 0 && endpoints.length > 0) return Math.max(80, Math.min(200, crownJewels * 3 + Math.ceil(endpoints.length * 0.4)))
  return Math.max(24, Math.min(200, crownJewels * 2 + suspects))
}

/** Canonical `(origin, METHOD, normalizedRoute, classFamily)` coverage key. */
export function structuredCoverageKey(target: StructuredStepTarget): string {
  const origin = (target.origin ?? '').trim()
  const method = (target.method ?? 'ANY').trim().toUpperCase() || 'ANY'
  const rawRoute = (target.route ?? '').trim().replace(/^[A-Za-z]+\s+/, '')
  const normalizedRoute = normalizeEndpointTemplate(rawRoute.split(/[?#]/, 1)[0] ?? rawRoute)
  const family = confirmedCategoryFamily((target.vulnClass ?? '').trim() || 'unknown')
  return `${origin}\u0000${method}\u0000${normalizedRoute}\u0000${family}`
}

const ORIGIN_QUARANTINE_SKILL_PREFIX = 'kovo:origin_quarantined:'
const ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG = 'kovo:quarantine_dependent_tainted'
const CIRCUIT_OPEN_SKILL_TAG = 'kovo:circuit_open'

function isOriginQuarantinedBlockedStep(step: Pick<ChainStep, 'status' | 'skills'>): boolean {
  return step.status === 'blocked' && step.skills.some(s => s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX))
}

function isOriginQuarantineDependentTaintedStep(step: Pick<ChainStep, 'status' | 'skills'>): boolean {
  return step.status === 'tainted' && step.skills.includes(ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)
}

/**
 * Single authoritative terminal-transition & restore primitive for BOTH origin quarantine and
 * circuit-open steps (`R4-H-12`).
 *
 * 1. When a previously quarantined origin is released (e.g. live response or authenticated persona),
 *    restores `blocked` steps tagged `kovo:origin_quarantined:*` (and any dependents tainted solely
 *    by them) to `pending` so `refreshReadyChainSteps` promotes them back to `ready`.
 * 2. Transitions every non-running active (`ready` / `pending`) step whose origins are all
 *    quarantined or circuit-open to typed `blocked` with a structured gap tag + coverage gap, then
 *    invokes `refreshReadyChainSteps` so downstream dependents never wedge in `pending`.
 */
export function reconcileUnavailableOriginSteps(
  input: ReconcileUnavailableOriginStepsInput,
): ReconcileUnavailableOriginStepsResult {
  const { storage, run, quarantinedOrigins, circuitOpenOrigins, activeAssignmentIds } = input
  const unavailableOrigins = new Set<string>()
  if (quarantinedOrigins) {
    for (const origin of quarantinedOrigins.keys()) unavailableOrigins.add(origin)
  }
  if (circuitOpenOrigins) {
    for (const origin of circuitOpenOrigins) unavailableOrigins.add(origin)
  }

  const steps = storage.listChainSteps(run.id, run.goalRevision)
  const restoredStepIds: string[] = []
  const restoredSet = new Set<string>()

  // 1. Restore steps whose quarantined origin(s) have since become available.
  for (const step of steps) {
    if (!isOriginQuarantinedBlockedStep(step)) continue
    if (isStepOriginUnavailable(step, unavailableOrigins)) continue
    const cleanedSkills = step.skills.filter(s => !s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX))
    storage.updateChainStep(step.id, { status: 'pending', skills: cleanedSkills })
    restoredStepIds.push(step.id)
    restoredSet.add(step.id)
  }
  if (restoredSet.size > 0) {
    // Also restore downstream dependents that were tainted solely by a restored quarantined step.
    let restoredMore = true
    while (restoredMore) {
      restoredMore = false
      for (const step of steps) {
        if (restoredSet.has(step.id) || !isOriginQuarantineDependentTaintedStep(step)) continue
        if (isStepOriginUnavailable(step, unavailableOrigins)) continue
        if (!step.dependsOnStepIds.some(sid => restoredSet.has(sid))) continue
        const cleanedSkills = step.skills.filter(s => s !== ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)
        storage.updateChainStep(step.id, { status: 'pending', skills: cleanedSkills })
        restoredStepIds.push(step.id)
        restoredSet.add(step.id)
        restoredMore = true
      }
    }
  }

  // 2. Transition non-running active steps whose origins are all unavailable to `blocked`.
  const blockedForQuarantineIds: string[] = []
  const blockedForCircuitIds: string[] = []
  const recordedGapOrigins = new Set<string>()
  if (unavailableOrigins.size > 0) {
    for (const step of steps) {
      if (step.status === 'running') continue
      if (step.assignedWorkerId && activeAssignmentIds?.has(step.assignedWorkerId)) continue
      if (isTerminalStepStatus(step.status)) continue
      if (!isStepOriginUnavailable(step, unavailableOrigins)) continue

      const stepOrigins = step.sourceOrigins.map(o => o.trim()).filter(Boolean)
      const allCircuit = Boolean(
        circuitOpenOrigins && circuitOpenOrigins.size > 0 && stepOrigins.every(o => circuitOpenOrigins.has(o)),
      )
      if (allCircuit) {
        const nextSkills = step.skills.includes(CIRCUIT_OPEN_SKILL_TAG)
          ? step.skills
          : [...step.skills, CIRCUIT_OPEN_SKILL_TAG]
        storage.updateChainStep(step.id, { status: 'blocked', skills: nextSkills })
        blockedForCircuitIds.push(step.id)
      } else {
        let primaryReason: OriginQuarantineReason = 'edge_protected'
        for (const o of stepOrigins) {
          if (quarantinedOrigins?.get(o)?.reason === 'unreachable') {
            primaryReason = 'unreachable'
            break
          }
        }
        const tag = `${ORIGIN_QUARANTINE_SKILL_PREFIX}${primaryReason}`
        const nextSkills = [
          ...step.skills.filter(s => !s.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX)),
          tag,
        ]
        storage.updateChainStep(step.id, { status: 'blocked', skills: nextSkills })
        blockedForQuarantineIds.push(step.id)

        for (const origin of stepOrigins) {
          const rec = quarantinedOrigins?.get(origin)
          if (!rec) continue
          const gapKey = `${origin}\0${rec.reason}`
          if (recordedGapOrigins.has(gapKey)) continue
          recordedGapOrigins.add(gapKey)
          const category = rec.reason === 'edge_protected' ? 'auth-identity' : 'misconfig-exposure'
          const summary = rec.reason === 'edge_protected'
            ? `Host quarantined (edge_protected): ${rec.detail}. Queued steps transitioned to blocked until an authenticated persona or live response unlocks this origin.`
            : `Host quarantined (unreachable): ${rec.detail}. Queued steps transitioned to blocked until a live response confirms recovery.`
          try {
            storage.upsertCoverageEntry(run, 'planner:host-quarantine', {
              origin,
              category,
              status: 'needs_follow_up',
              summary,
              proofGapReason: rec.reason,
            })
          } catch { /* coverage gap recording is best-effort */ }
        }
      }
    }
  }

  const changed = restoredStepIds.length > 0 || blockedForQuarantineIds.length > 0 || blockedForCircuitIds.length > 0
  if (changed) {
    storage.refreshReadyChainSteps(run.id, run.goalRevision)
    try {
      if (blockedForQuarantineIds.length > 0 || blockedForCircuitIds.length > 0) {
        storage.event(
          run.id,
          'scheduler.steps_blocked_origin_unavailable',
          `Transitioned ${blockedForQuarantineIds.length} quarantined-origin and ${blockedForCircuitIds.length} circuit-open step(s) to blocked.`,
          {
            blockedForQuarantineIds,
            blockedForCircuitIds,
            quarantinedOrigins: [...(quarantinedOrigins?.keys() ?? [])],
            circuitOpenOrigins: [...(circuitOpenOrigins ?? [])],
          },
        )
      }
      if (restoredStepIds.length > 0) {
        storage.event(
          run.id,
          'scheduler.steps_restored_origin_unquarantined',
          `Restored ${restoredStepIds.length} previously quarantined step(s) after origin recovery.`,
          { restoredStepIds },
        )
      }
    } catch { /* telemetry is best-effort */ }
  }

  return {
    blockedForQuarantineIds,
    blockedForCircuitIds,
    restoredStepIds,
    refreshed: changed,
  }
}

/**
 * v7 precision guard: a `(normalizedRoute, vulnClass)` pair may be re-investigated at most this
 * many times unless new chain-primitive/parent evidence unlocks another pass. Tail-scraping the
 * same route/class is the dominant source of late-run false positives.
 */
export const REINVESTIGATION_CAP = 2

/**
 * Deterministic per-route+class reinvestigation counter. Pure bookkeeping: a caller records the
 * attempt and obeys `allowed`. `unlocked` (new chain primitive or parent evidence) lets the
 * investigation proceed beyond {@link REINVESTIGATION_CAP}.
 */
export class ReinvestigationGuard {
  private readonly counts = new Map<string, number>()
  private capped = 0
  readonly cap: number

  constructor(cap = REINVESTIGATION_CAP) {
    this.cap = Math.max(1, Math.floor(cap))
  }

  countFor(key: string): number {
    return this.counts.get(key) ?? 0
  }

  /** Record one investigation attempt for the route/class key. */
  record(key: string, unlocked = false): ReinvestigationVerdict {
    const previous = this.countFor(key)
    const allowed = unlocked || previous < Math.max(1, this.cap)
    if (!allowed) {
      this.capped += 1
      return { allowed: false, count: previous, capped: true, unlocked }
    }
    const count = previous + 1
    this.counts.set(key, count)
    return { allowed: true, count, capped: false, unlocked }
  }

  cappedCount(): number {
    return this.capped
  }

  /** Snapshot of the capped counter and per-key counts (telemetry only). */
  snapshot(): { capped: number; counts: Record<string, number> } {
    return { capped: this.capped, counts: Object.fromEntries([...this.counts.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) }
  }
}

/** Explicit operator env override (`KOVO_PHASE_B_CONCURRENCY` or `KOVO_WORKER_CONCURRENCY`) via `resolveTargetLoadPolicy().lanes` (DD-05). */
export function parseEnvPhaseBConcurrencyOverride(env: NodeJS.ProcessEnv = process.env): number | undefined {
  return resolveTargetLoadPolicy({ env }).lanes.phaseBConcurrencyOverride ?? undefined
}

/** Lever 1 stop hold: converted open chain hypotheses keep the high-priority queue open within run bounds. */
export function openChainHoldForRun(storage: Store, run: Run, opts: { maxDurationMs: number }): OpenChainHoldDecision {
  const openChainCount = collectOpenChainHypotheses(storage, run).filter(c => c.converted && !c.exhausted).length
  return evaluateOpenChainHold({
    openChainCount, deferredSuspectCount: 0, elapsedMs: Date.now() - run.createdAt, maxDurationMs: opts.maxDurationMs,
    budgetUsdSpent: run.spentUsd, budgetUsdLimit: run.budgetUsd, requestsSpent: run.spentRequests, requestBudget: run.budgetRequests,
  })
}

/**
 * Cohesive per-run state store backing `Execution` and `ExecReconPlanner`.
 * Exposes live `Map`/`Set` projection views for legacy external adapters while guaranteeing that
 * a single `disposeRun(runId)` call cancels timers/controllers and reclaims every field atomically.
 */
export class RunOrchestrationStateStore {
  private readonly byRun = new Map<string, RunOrchestrationState>()

  get size(): number { return this.byRun.size }
  has(runId: string): boolean { return this.byRun.has(runId) }
  get(runId: string): RunOrchestrationState | undefined { return this.byRun.get(runId) }
  runIds(): string[] { return [...this.byRun.keys()] }

  ensure(runId: string): RunOrchestrationState {
    let state = this.byRun.get(runId)
    if (!state) {
      state = createRunOrchestrationState(runId)
      this.byRun.set(runId, state)
    }
    return state
  }

  /** Single-call atomic cleanup of all per-run orchestration state, timers, and abort controllers. */
  disposeRun(runId: string, hooks?: DisposeRunStateHooks): boolean {
    const state = this.byRun.get(runId)
    if (!state) return false
    try { state.plannerTimerCancel?.() } catch { /* ignore */ }
    try { state.runAuthInFlight?.abort() } catch { /* ignore */ }
    try { state.agenticLaneJob?.controller.abort(new Error('run disposed')) } catch { /* ignore */ }
    try { state.runLifecycleUnsub?.() } catch { /* ignore */ }
    if (state.stepIds && hooks?.onStepIds) hooks.onStepIds(state.stepIds)
    if (state.detLeadConsumedIds && hooks?.onDetLeadConsumedIds) hooks.onDetLeadConsumedIds(state.detLeadConsumedIds)
    this.byRun.delete(runId)
    return true
  }

  clear(hooks?: DisposeRunStateHooks): void {
    for (const runId of [...this.byRun.keys()]) this.disposeRun(runId, hooks)
  }

  /** Live `Map<runId, V>` projection over an optional field of `RunOrchestrationState`. */
  mapView<K extends RunOptionalField>(field: K): Map<string, NonNullable<RunOrchestrationState[K]>> {
    type V = NonNullable<RunOrchestrationState[K]>
    const byRun = this.byRun
    return makeBackedMap<V>({
      *entries() {
        for (const [runId, state] of byRun.entries()) {
          const val = state[field]
          if (val !== undefined) yield [runId, val as V]
        }
      },
      size() {
        let n = 0
        for (const state of byRun.values()) if (state[field] !== undefined) n += 1
        return n
      },
      get: runId => byRun.get(runId)?.[field] as V | undefined,
      has: runId => byRun.get(runId)?.[field] !== undefined,
      set: (runId, value) => { (this.ensure(runId) as unknown as Record<string, unknown>)[field] = value },
      delete: runId => {
        const state = byRun.get(runId)
        if (!state || state[field] === undefined) return false
        ;(state as unknown as Record<string, unknown>)[field] = undefined
        return true
      },
      clear: () => {
        for (const state of byRun.values()) (state as unknown as Record<string, unknown>)[field] = undefined
      },
    })
  }

  /** Live `Set<runId>` projection over a boolean flag of `RunOrchestrationState`. */
  setView(field: RunBooleanField): Set<string> {
    const byRun = this.byRun
    return makeBackedSet({
      *values() { for (const [runId, state] of byRun.entries()) if (state[field]) yield runId },
      size() {
        let n = 0
        for (const state of byRun.values()) if (state[field]) n += 1
        return n
      },
      has: runId => Boolean(byRun.get(runId)?.[field]),
      add: runId => { this.ensure(runId)[field] = true },
      delete: runId => {
        const state = byRun.get(runId)
        if (!state || !state[field]) return false
        state[field] = false
        return true
      },
      clear: () => { for (const state of byRun.values()) state[field] = false },
    })
  }

  /** Live `Map<prefixedKey, V>` projection where keys carry `${runId}${delimiter}...`. */
  prefixedMapView<V, K extends RunSubMapField<V>>(field: K, delimiter: ':' | '\0'): Map<string, V> {
    const byRun = this.byRun
    const sub = (key: string) => byRun.get(extractPrefixedRunId(key, delimiter))?.[field] as Map<string, V> | undefined
    return makeBackedMap<V>({
      *entries() {
        for (const state of byRun.values()) yield* (state[field] as Map<string, V>).entries()
      },
      size() {
        let n = 0
        for (const state of byRun.values()) n += (state[field] as Map<string, V>).size
        return n
      },
      get: key => sub(key)?.get(key),
      has: key => Boolean(sub(key)?.has(key)),
      set: (key, value) => { (this.ensure(extractPrefixedRunId(key, delimiter))[field] as Map<string, V>).set(key, value) },
      delete: key => Boolean(sub(key)?.delete(key)),
      clear: () => { for (const state of byRun.values()) (state[field] as Map<string, V>).clear() },
    })
  }

  /** Live `Set<prefixedKey>` projection where keys carry `${runId}${delimiter}...`. */
  prefixedSetView(field: RunSubSetField, delimiter: ':' | '\0'): Set<string> {
    const byRun = this.byRun
    const sub = (key: string) => byRun.get(extractPrefixedRunId(key, delimiter))?.[field] as Set<string> | undefined
    return makeBackedSet({
      *values() {
        for (const state of byRun.values()) yield* (state[field] as Set<string>).values()
      },
      size() {
        let n = 0
        for (const state of byRun.values()) n += (state[field] as Set<string>).size
        return n
      },
      has: key => Boolean(sub(key)?.has(key)),
      add: key => { (this.ensure(extractPrefixedRunId(key, delimiter))[field] as Set<string>).add(key) },
      delete: key => Boolean(sub(key)?.delete(key)),
      clear: () => { for (const state of byRun.values()) (state[field] as Set<string>).clear() },
    })
  }
}

const autoDisposedRunStates = new Set<WeakRef<RunOrchestrationStateStore>>()
registerRunDisposer('exec-dispatch:auto-run-states', runId => { for (const r of [...autoDisposedRunStates]) { const s = r.deref(); if (!s) autoDisposedRunStates.delete(r); else s.disposeRun(runId) } })
