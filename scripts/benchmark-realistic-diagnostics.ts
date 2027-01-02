// realistic-bench model mode, agentic preflight, assignment/funnel/budget diagnostics and cell store.
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { randomUUID } from 'node:crypto'
import { isLocalModelEnvEnabled } from '../src/domain.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { redact } from '../src/server/redact.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import type { VerifierBackendKind } from './benchmark-backend.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { resolveWorkerConcurrency } from './benchmark-realistic-args.ts'
import type { RealisticArgs } from './benchmark-realistic-args.ts'

// ---------------------------------------------------------------------------------------------
// Cell execution
// ---------------------------------------------------------------------------------------------

export interface ModelInfo {
  mode: 'agentic' | 'deterministic-no-llm'
  profiles: Array<{ name: string; model: string; protocol: string }>
}

export function describeModelMode(profiles: ResolvedModelProfile[]): ModelInfo {
  return {
    mode: profiles.length ? 'agentic' : 'deterministic-no-llm',
    profiles: profiles.map(p => ({ name: p.name, model: p.model, protocol: p.protocol })),
  }
}

// ---------------------------------------------------------------------------------------------
// Backend capability + agentic preflight
// ---------------------------------------------------------------------------------------------

/** A configuration error that must terminate the harness with exit code 2. */
export class PreflightError extends Error {
  readonly exitCode = 2
  constructor(message: string) {
    super(message)
    this.name = 'PreflightError'
  }
}

export interface WorkerSessionCapability {
  supported: boolean
  detail: string
}

/**
 * Prove worker-session support by actually opening (and closing) a session. This is
 * deliberately not a name check: LocalJqBackend throws, and Docker fails here when the
 * daemon/socket/image is unavailable.
 */
export async function detectWorkerSessions(
  backend: Pick<WorkerBackend, 'openSession'>,
  timeoutMs = 20_000,
): Promise<WorkerSessionCapability> {
  let session: Awaited<ReturnType<WorkerBackend['openSession']>> | undefined
  try {
    session = await backend.openSession(randomUUID(), AbortSignal.timeout(timeoutMs))
    return { supported: true, detail: 'worker session opened and closed' }
  } catch (error) {
    const detail = redact(error instanceof Error ? error.message : String(error)).slice(0, 240)
    return { supported: false, detail: detail || 'worker session could not be opened' }
  } finally {
    if (session) await session.close().catch(() => undefined)
  }
}

export interface AgenticPreflightInput {
  hasProfiles: boolean
  noLlm: boolean
  allowInertWorkers: boolean
  backendKind: VerifierBackendKind
  workerSessions: boolean
  workerSessionsDetail?: string
  profileEndpoints?: readonly string[]
  localModelEnabled?: boolean
}

function findBlockedLoopbackModelOrigin(endpoints: readonly string[] | undefined): string | null {
  if (!endpoints?.length) return null
  for (const raw of endpoints) {
    try {
      const url = new URL(raw)
      const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '')
      if (
        url.protocol === 'http:' &&
        (host === '127.0.0.1' || host === 'localhost' || host === '::1')
      ) {
        return url.origin
      }
    } catch {
      // Invalid URLs are rejected by profile schema validation.
    }
  }
  return null
}

/**
 * Fail fast instead of producing an inert run: a model profile will send work to
 * specialist workers, and only a worker-session-capable backend (docker) can run them.
 * Loopback HTTP model profiles (such as the matrix ModelGate) also require
 * `KOVO_ALLOW_LOCAL_MODEL=1` or `EgressGateway` will reject every turn before egress.
 */
export function assertAgenticPreflight(input: AgenticPreflightInput): void {
  if (!input.hasProfiles || input.noLlm || input.allowInertWorkers) return
  const blockedLoopback = findBlockedLoopbackModelOrigin(input.profileEndpoints)
  if (blockedLoopback && !(input.localModelEnabled ?? isLocalModelEnvEnabled())) {
    throw new PreflightError(
      `agentic model profile points to loopback HTTP endpoint (${blockedLoopback}) without KOVO_ALLOW_LOCAL_MODEL=1; ` +
        'EgressGateway will block all model requests (peak=0). Set KOVO_ALLOW_LOCAL_MODEL=1 for loopback ModelGate/fixtures ' +
        'or pass --no-model-gate to dial HTTPS provider endpoints directly.',
    )
  }
  if (input.workerSessions) return
  const detail = input.workerSessionsDetail ? ` (${input.workerSessionsDetail})` : ''
  if (input.backendKind === 'docker') {
    throw new PreflightError(
      `agentic Execution requires a worker-session-capable verifier backend; --verifier docker could not open a worker session${detail}. ` +
        "Docker worker sessions need socket access: re-run under `newgrp docker -c '<command>'` and verify " +
        '`docker images` contains kovo-worker:v4.',
    )
  }
  throw new PreflightError(
    'agentic Execution requires a worker-session-capable verifier backend (docker); ' +
      'use --verifier docker or --no-llm' +
      (input.allowInertWorkers
        ? ''
        : ' (or --allow-inert-workers to explicitly record an inert run)') +
      ` — ${input.backendKind} cannot run worker sessions${detail}.`,
  )
}

export interface AssignmentDiagnosticInput {
  status: string
  outcome?: string | null
  title?: string
  phase?: string
}

export interface AssignmentDiagnostics {
  total: number
  completed: number
  failed: number
  canceled: number
  investigationTotal: number
  investigationCompleted: number
  investigationFailed: number
  topFailureReasons: string[]
}

/**
 * Corrected det_lead funnel. `floorLeadsConsumed` used to increment when a lead was *queued*, so
 * "emitted > 0 => consumed > 0" could pass with zero investigation. `investigated` counts leads
 * whose bound upgrade step reached a completed assignment (a verdict); `dispatched` additionally
 * counts leads whose step reached any assignment, and `queued` preserves the queue-time count.
 */
export interface LeadFunnelMetrics {
  emitted: number
  queued: number
  dispatched: number
  investigated: number
  source: 'events'
}

export function summarizeLeadFunnel(input: {
  events: ReadonlyArray<{ kind: string; detail?: Record<string, unknown> | null }>
  assignments: ReadonlyArray<{ stepId?: string | null; status: string }>
  /** Chain steps, used to follow a lead fact into a re-queued/multi-trial upgrade step. */
  steps?: ReadonlyArray<{
    id: string
    title?: string | null
    dependsOnFactIds?: readonly string[] | null
  }>
}): LeadFunnelMetrics {
  let emitted = 0
  const queued = new Map<string, { factId: string | null; stepId: string | null }>()
  for (const event of input.events) {
    if (event.kind === 'deterministic_engine.lead') {
      emitted += 1
      continue
    }
    if (event.kind !== 'deterministic_lane.lead_consumed') continue
    const detail = event.detail ?? {}
    const factId = typeof detail.factId === 'string' ? detail.factId : null
    const stepId = typeof detail.stepId === 'string' ? detail.stepId : null
    const key = factId ?? stepId
    if (key) queued.set(key, { factId, stepId })
  }
  // A lead may be re-bound to a multi-trial (`[trial 2]`) upgrade step instead of the step that
  // was queued, so follow the fact into det_lead upgrade steps only (never broad planner steps,
  // which would count an unrelated verdict as lead investigation).
  const upgradeStepsByFact = new Map<string, string[]>()
  for (const step of input.steps ?? []) {
    if (!step.title?.startsWith('det_lead upgrade')) continue
    for (const factId of step.dependsOnFactIds ?? []) {
      const list = upgradeStepsByFact.get(factId) ?? []
      list.push(step.id)
      upgradeStepsByFact.set(factId, list)
    }
  }
  const statusesByStep = new Map<string, string[]>()
  for (const assignment of input.assignments) {
    if (!assignment.stepId) continue
    const statuses = statusesByStep.get(assignment.stepId) ?? []
    statuses.push(assignment.status)
    statusesByStep.set(assignment.stepId, statuses)
  }
  let dispatched = 0
  let investigated = 0
  for (const entry of queued.values()) {
    const candidateSteps = new Set<string>()
    if (entry.stepId) candidateSteps.add(entry.stepId)
    if (entry.factId)
      for (const stepId of upgradeStepsByFact.get(entry.factId) ?? []) candidateSteps.add(stepId)
    if (!candidateSteps.size) continue
    const statuses = [...candidateSteps].flatMap(stepId => statusesByStep.get(stepId) ?? [])
    if (!statuses.length) continue
    dispatched += 1
    // A verdict requires the assignment to close normally; killed/canceled/failed work did not
    // investigate the lead to an outcome (partial closure is reported separately by the engine).
    if (statuses.includes('complete')) investigated += 1
  }
  return { emitted, queued: queued.size, dispatched, investigated, source: 'events' }
}

/**
 * Split request-budget telemetry ingested from the run's own phase events. Meta is written before
 * `engine.stop()` finalizes the run, so it must not rely on the final `deterministic_floor.summary`
 * alone: `request_budget.floor_settled` / `request_budget.phase_ended` / `request_budget.agent_exhausted`
 * are emitted exactly at the phase boundaries and are the authoritative source here.
 */
export interface RequestBudgetMeta {
  mode: 'split' | 'single'
  floorRequestBudget: number | null
  agentRequestBudget: number | null
  totalRequestBudget: number | null
  floorRequests: number | null
  agentRequests: number | null
  totalRequests: number
  floorBudgetExhausted: boolean
  agentBudgetExhausted: boolean
  /** Honest phase termination: `agent_budget_exhausted` when ready steps were left unfunded. */
  terminationReason: string | null
}

export function summarizeRequestBudgets(input: {
  events: ReadonlyArray<{ kind: string; detail?: Record<string, unknown> | null }>
  spentRequests: number
  floorRequestBudget?: number | null
  agentRequestBudget?: number | null
  totalRequestBudget?: number | null
}): RequestBudgetMeta {
  const num = (value: unknown): number | null =>
    typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null
  let floorRequests: number | null = null
  let floorExhausted = false
  let agentRequests: number | null = null
  let spentAtFloorSettle: number | null = null
  let agentExhausted = false
  let terminationReason: string | null = null
  let engineReportedFloor = 0
  let sawEngineSummary = false
  for (const event of input.events) {
    const detail = event.detail ?? {}
    if (event.kind === 'deterministic_engine.summary') {
      const used = num(detail.requestsUsed)
      if (used !== null) {
        engineReportedFloor += used
        sawEngineSummary = true
      }
    } else if (event.kind === 'request_budget.floor_settled') {
      floorRequests = num(detail.floorRequests)
      spentAtFloorSettle = num(detail.spentRequestsAtSettle)
      if (detail.floorBudgetExhausted === true) floorExhausted = true
    } else if (event.kind === 'request_budget.floor_exhausted') {
      floorExhausted = true
    } else if (event.kind === 'request_budget.phase_ended') {
      const used = num(detail.agentRequests)
      if (used !== null) agentRequests = used
      if (detail.agentBudgetExhausted === true) agentExhausted = true
      if (typeof detail.terminationReason === 'string') terminationReason = detail.terminationReason
    } else if (event.kind === 'request_budget.agent_exhausted') {
      agentExhausted = true
      if (typeof detail.reason === 'string') terminationReason = detail.reason
      const used = num(detail.agentRequests)
      if (used !== null) agentRequests = used
    }
  }
  if (floorRequests === null && sawEngineSummary) floorRequests = engineReportedFloor
  // A wall stop mid-Phase-B never reaches `request_budget.phase_ended`; the settle event still
  // gives an honest consumption delta (verification has not run yet).
  if (agentRequests === null && spentAtFloorSettle !== null) {
    agentRequests = Math.max(0, input.spentRequests - spentAtFloorSettle)
  }
  const split = input.floorRequestBudget != null || input.agentRequestBudget != null
  return {
    mode: split ? 'split' : 'single',
    floorRequestBudget: input.floorRequestBudget ?? null,
    agentRequestBudget: input.agentRequestBudget ?? null,
    totalRequestBudget: input.totalRequestBudget ?? null,
    floorRequests,
    agentRequests,
    totalRequests: input.spentRequests,
    floorBudgetExhausted: floorExhausted,
    agentBudgetExhausted: agentExhausted,
    terminationReason,
  }
}

/** An agentic run that never completed an investigation assignment is inert, not a result. */
export function isInertAgenticRun(input: {
  agentic: boolean
  submittedFindings: number
  facts: number
  investigationCompleted: number
}): boolean {
  return (
    input.agentic &&
    input.submittedFindings === 0 &&
    input.facts === 0 &&
    input.investigationCompleted === 0
  )
}

/** Errors for graded cells whose scorecard does not measure recall; any entry makes the harness exit non-zero. */
export function invalidCellErrors(
  cells: ReadonlyArray<{
    app: string
    seed: number
    terminalStatus: string
    terminalPhase: string
    inert: boolean
  }>,
): Array<{ message: string; exitCode: number }> {
  const errors = cells
    .filter(cell => cell.terminalStatus === 'failed')
    .map(cell => ({
      message:
        `${cell.app} seed=${cell.seed}: the engine ended the run as failed (phase ${cell.terminalPhase}); ` +
        'its scorecard does not measure recall',
      exitCode: 1,
    }))
  const inert = cells.filter(cell => cell.inert).length
  if (inert) {
    errors.push({
      message:
        `${inert} agentic cell(s) were inert (no facts, no findings, no completed investigation); ` +
        'their scorecards are not investigation evidence',
      exitCode: 2,
    })
  }
  return errors
}

/** Summarize assignment outcomes without leaking secrets or raw variant-input strings. */
export function summarizeAssignments(
  assignments: readonly AssignmentDiagnosticInput[],
  fallbackReasons: readonly string[] = [],
  secrets: readonly NamedSecret[] = [],
): AssignmentDiagnostics {
  let completed = 0
  let failed = 0
  let canceled = 0
  let investigationTotal = 0
  let investigationCompleted = 0
  let investigationFailed = 0
  const reasons = new Map<string, number>()
  const addReason = (raw: string | null | undefined) => {
    if (!raw) return
    const clean = redact(String(raw), secrets).replace(/\s+/g, ' ').trim().slice(0, 240)
    if (!clean) return
    reasons.set(clean, (reasons.get(clean) ?? 0) + 1)
  }
  for (const assignment of assignments) {
    const investigation = assignment.phase === 'investigation'
    if (investigation) investigationTotal += 1
    if (assignment.status === 'complete') {
      completed += 1
      if (investigation) investigationCompleted += 1
    } else if (assignment.status === 'failed') {
      failed += 1
      if (investigation) investigationFailed += 1
      addReason(assignment.outcome)
    } else if (assignment.status === 'canceled') {
      canceled += 1
      if (investigation) investigationFailed += 1
      addReason(assignment.outcome)
    }
  }
  if (failed + canceled > 0 && reasons.size === 0) {
    for (const reason of fallbackReasons) addReason(reason)
  }
  const topFailureReasons = [...reasons.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 5)
    .map(([reason]) => reason)
  return {
    total: assignments.length,
    completed,
    failed,
    canceled,
    investigationTotal,
    investigationCompleted,
    investigationFailed,
    topFailureReasons,
  }
}

/** Paginate every event for a run (a deep floor emits >3k rows; a single page truncates). */
export function collectRunEvents(
  storage: Store,
  runId: string,
): Array<{ kind: string; detail?: Record<string, unknown> | null }> {
  const out: Array<{ kind: string; detail?: Record<string, unknown> | null }> = []
  let after = 0
  for (;;) {
    const page = storage.eventsAfter(runId, after, 1_000)
    if (!page.length) break
    for (const event of page) {
      out.push({
        kind: event.kind,
        detail: (event.detail ?? null) as Record<string, unknown> | null,
      })
    }
    after = page[page.length - 1]!.id
    if (page.length < 1_000) break
  }
  return out
}

export function countTableRows(storage: Store, table: string): number {
  try {
    const row = storage.client.prepare(`select count(*) as c from ${table}`).get() as
      | { c?: number }
      | undefined
    return Number(row?.c ?? 0)
  } catch {
    return 0
  }
}

/** Open a cell Store; turn the source-data-dir lock into an actionable preflight error. */
export function openCellStore(directory: string): Store {
  try {
    return new Store(directory)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    if (/Another Kovo server is using this data directory/.test(message)) {
      throw new PreflightError(
        `${message} Parallel cells need isolated stores: add --isolate-data-dir ` +
          '(it is on by default when --concurrency > 1) or use a distinct --data-dir per cell.',
      )
    }
    throw error
  }
}

/**
 * Effective in-run worker slots for this invocation. `--concurrency` (parallel cells) must never
 * leak into this: the benchmark used to pass cell concurrency into `runs.worker_concurrency`,
 * leaving an agentic cell with one slot for 20+ ready steps.
 */
export function runWorkerConcurrency(
  args: Pick<RealisticArgs, 'workerConcurrency' | 'noLlm'>,
): number {
  return resolveWorkerConcurrency(args.workerConcurrency, { noLlm: args.noLlm })
}

/** The two concurrency values recorded in cell meta, kept separate by construction. */
export function concurrencyMeta(
  args: Pick<RealisticArgs, 'concurrency' | 'workerConcurrency' | 'noLlm'>,
): { cellConcurrency: number; workerConcurrency: number } {
  return {
    cellConcurrency: Math.max(1, Math.trunc(args.concurrency)),
    workerConcurrency: runWorkerConcurrency(args),
  }
}
