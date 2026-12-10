import { randomUUID } from 'node:crypto'
import { resolve } from 'node:path'
import { getAppRuntime, type AppRuntime, type KillSwitchState } from './app-runtime.ts'
import {
  maxWorkerConcurrency,
  type CheckCoverage,
} from '../domain.ts'
import {
  StateChangeApprovalLedger,
} from './boundary/transport/approval-judge.ts'
import { WarmSpecialistController } from './board-tools.ts'
import {
  RequestBroker,
  type BrokerOptions,
  type Grant,
} from './boundary/transport/broker.ts'
import type { CanaryBroker, SecondOrderStore } from './boundary/transport/canary-broker.ts'
import { defaultMaxBodyBytes } from './boundary/transport/broker-types.ts'
import { resetRunCustodyBudgets } from './boundary/custody/derived.ts'
import { getOrCreatePrincipalCustodyStore, mergeRunSecretsWithCustody } from './boundary/custody/principal.ts'
import { deferRunCleanup, disposeRunScope, type RunScopeDisposeResult } from './run-disposers.ts'
import { clearRunLivenessState } from './orchestration/execution-liveness.ts'
import { RunWallClockBudgets, type ExecutionWallClockOptions } from './orchestration/run-wallclock-helper.ts'
import { readEngineRunConfig } from './core/config/index.ts'
import { resolveLlmTurnTimeoutBudgets } from './run-safety-budgets.ts'
import { AssignmentClaimRegistry, claimAssignment, purgeActiveJobsForRun } from './assignment-claim.ts'
import {
  findFindingRow,
  type ExecActiveJob,
  type ExecCoordinatorTask,
  type ExecCoreServices,
} from './orchestration/exec-exchange.ts'
import {
  ExecReconPlanner,
} from './orchestration/planner/exec-recon-planner.ts'
import { ExecVerifier } from './verify/inline/exec-verify.ts'
import { ExecWorkerRunner } from './orchestration/assignments/exec-worker-runner.ts'
export { agentProofAttribution, probeCanaryClass, runV8AgentScriptProof } from './verify/inline/exec-verify.ts'
import { joinScanStartRepoSync } from './orchestration/startup-parallel.ts'
import type { LabRunner } from './lab-runner.ts'
import { assertV9ModelConfigured } from './engine/live-adapters.ts'
import { runRunSession } from './orchestration/run-session.ts'
import { closeUnsettledRun } from './orchestration/run-session-close.ts'
import { createLlmTurnSource, createNullTurnSource } from './orchestration/run-session-turn-sources.ts'
import { openV9RunWorldState, releaseV9RunWorldState } from './engine/run-world-state.ts'
import type { V9TurnTimeoutOverrides } from './engine/live-turn-driver.ts'
import type { ResolvedModelProfile } from './runtime/llm/model-settings.ts'

import type { PersonaAuthManager, PersonaSessionClone } from './boundary/auth/persona-auth.ts'
import { personaSecrets, resolveRunPersonas } from './boundary/custody/vault.ts'
import { redact, type NamedSecret } from './redact.ts'
import {
  PhaseRequestBudgetTracker,
  RunActor,
  RunTier3ApprovalCoordinator,
  pauseRunsForKillSwitch,
} from './run-actor.ts'
export {
  PHASE_A_FLOOR_MAX_WALL_CLOCK_MS,
  PHASE_A_FLOOR_MIN_WALL_CLOCK_MS,
  PHASE_A_FLOOR_WALL_CLOCK_SHARE,
  recordVerificationOrRetestFailure,
  resolvePhaseAFloorWallClockMs,
  rollbackRejectedWorkerSpawn,
} from './run-actor.ts'
import type { RunDrainReport } from './run-context.ts'
import type { ScopedBrowser } from './boundary/browser/scoped-browser.ts'
import { bindScopedBrowserToGrant, registerScopedBrowserForRun } from './verify/script/verify-support.ts'
import { releaseScopedBrowserForRun } from './orchestration/browser-lifecycle.ts'
import { cloneWorkerPersona } from './session-isolation.ts'
import {
  dataDirectory,
  store,
  type Assignment,
  type PatchProposal,
  type Run,
  type Store,
} from './store.ts'
import type { WorkerBackend } from './runtime/sandbox/worker-backend.ts'
export { DEFAULT_OOB_DRAIN_MS, OOB_DRAIN_POLL_MS, resolveOobDrainMs } from './orchestration/assignments/oob-drain.ts'
export { extractResourceRefsFromExchange as extractPersonaResourcesFromExchange } from './store.ts'
import {
  resolvePhaseRequestBudgets,
  STRANDED_READY_STOP_REASONS,
  permanentlyBlockedStepIds,
  dispatchableReadySteps,
  evaluateDispatchStop,
  RunOrchestrationStateStore,
  type PhaseRequestBudgets,
  type DispatchStopReason,
  type AssignmentThroughputMetrics,
  type RunOobDrainSummary,
} from './orchestration/assignments/exec-dispatch.ts'
export * from './orchestration/assignments/exec-dispatch.ts'
import { ExecBoardManager } from './orchestration/frontier/exec-board.ts'
import { getExecutionRegistry } from './orchestration/execution-run-lifecycle.ts'
import { ExecutionWake } from './orchestration/execution-wake.ts'

type Active = ExecActiveJob

/** BH24-01: the one triage-aware Gate-6 advisory band (`false_positive`/`accepted_risk`/`severityOverride` honored). */
export { gate6AdvisoryBand, isGate6AdvisoryEligible } from './core/dedup/gate6-advisory-band.ts'
export {
  isGate6CertifiedPatch,
  type Gate6AdvisoryExporter,
  type Gate6AdvisoryExportResult,
} from './orchestration/execution-patch-workflow.ts'
import {
  autoCertifyGate6Patch,
  runExecutionPatchWorkflow,
  type Gate6AdvisoryExporter,
  type PatchWorkflowHost,
} from './orchestration/execution-patch-workflow.ts'
type CoordinatorTask = ExecCoordinatorTask

/** Fixture body read bounded in bytes: keeps at most `cap` bytes, cancels the stream past it, and reports truncation. */
async function readFixtureBody(response: Response, cap: number): Promise<{ body: string; bodyBytes: number; bodyTruncated: boolean }> {
  const reader = response.body?.getReader()
  const chunks: Uint8Array[] = []
  let kept = 0
  while (reader) {
    const { done, value } = await reader.read()
    if (done) break
    if (value.byteLength > cap - kept) {
      chunks.push(value.subarray(0, cap - kept))
      await reader.cancel()
      return { body: new TextDecoder().decode(Buffer.concat(chunks)), bodyBytes: cap, bodyTruncated: true }
    }
    chunks.push(value)
    kept += value.byteLength
  }
  return { body: new TextDecoder().decode(Buffer.concat(chunks)), bodyBytes: kept, bodyTruncated: false }
}

export function createBroker(options: {
  storage: SecondOrderStore
  canaryBroker: CanaryBroker
  reauth?: BrokerOptions['reauth']
  mintIsolatedSession?: BrokerOptions['mintIsolatedSession']
}) {
  const target = process.env.KOVO_NETWORK_FIXTURE
  const sharedOpts = { // shared by all three production brokers: `{}` = default run-scoped pre-dial wire budget + tarpit quarantine (C14)
    originBudgetBreaker: {}, ...(options.reauth ? { reauth: options.reauth } : {}),
    ...(options.mintIsolatedSession ? { mintIsolatedSession: options.mintIsolatedSession } : {}),
  }
  if (!target) {
    return process.env.KOVO_OFFLINE === '1'
      ? new RequestBroker({ resolve: async () => [], storage: options.storage, canaryBroker: options.canaryBroker, ...sharedOpts })
      : new RequestBroker({ storage: options.storage, canaryBroker: options.canaryBroker, ...sharedOpts })
  }
  const fixture = new URL(target)
  if (fixture.origin !== target || fixture.hostname !== '127.0.0.1' || fixture.protocol !== 'http:' || !fixture.port) {
    throw new Error('KOVO_NETWORK_FIXTURE must identify a loopback HTTP origin.')
  }
  return new RequestBroker({
    storage: options.storage,
    canaryBroker: options.canaryBroker,
    ...sharedOpts,
    source: 'fixture response',
    resolve: async host => host.endsWith('.private-fixture.example')
      ? [{ address: '127.0.0.1', family: 4 }]
      : [{ address: '93.184.216.34', family: 4 }],
    transport: async (url, _address, signal, options) => {
      const reqHeaders: Record<string, string> = {
        ...(options?.headers ?? {}),
        'x-kovo-fixture-target': url.href,
      }
      const response = await fetch(fixture, {
        method: options?.method ?? 'GET',
        headers: reqHeaders,
        body: options?.body,
        signal,
        redirect: 'manual',
      })
      const read = options?.readBody === false
        ? (await response.body?.cancel(), { body: '', bodyBytes: 0, bodyTruncated: false })
        : await readFixtureBody(response, options?.maxBodyBytes ?? defaultMaxBodyBytes)
      return { status: response.status, headers: Object.fromEntries(response.headers), ...read }
    },
  })
}

export interface ExecutionOptions extends ExecutionWallClockOptions {
  broker?: RequestBroker
  browser?: ScopedBrowser
  canaryBroker?: CanaryBroker
  backend?: WorkerBackend
  personaAuth?: PersonaAuthManager
  labRunner?: LabRunner
  /**
   * Explicit `--no-llm` deterministic path: the deterministic engine runs and no model profile is
   * ever loaded. When false (default) pure v9 owns every live run (it fails loudly without a model).
   */
  deterministicOnly?: boolean
  /**
   * @deprecated Inert since Kill-v8 Stage 2: the v6 agentic floor sibling lane it toggled was deleted with
   * the v8 engine (pure v9 owns live runs; `--no-llm` always runs the deterministic engine). Accepted only
   * so existing callers compile; scheduled for removal in Kill-v8 Stage 3.
   */
  deterministicSweep?: boolean | 'always'
  /**
   * Wall-clock ceiling the harness will allow for the whole run. The concurrent lane derives its
   * own deadline as `min(240 s, 40% × maxDurationMs)`. Falls back to
   * `KOVO_MAX_DURATION_MS`, then 600 s (which keeps the 240 s lane cap).
   */
  maxDurationMs?: number
  /**
   * Phase/planner-round boundary hook (v5.1 snapshot resume). Called *outside* SQLite
   * transactions with a run id and a boundary label; the harness may capture a checkpoint here.
   * Throwing is swallowed so a best-effort snapshot can never disturb the engine.
   */
  onCheckpoint?: (event: { runId: string; checkpoint: ExecutionCheckpoint }) => void
  /**
   * v6 budget split: per-phase request allowances (see `PhaseRequestBudgets`). Omit both to keep
   * the legacy single shared `run.budgetRequests` behavior. `KOVO_FLOOR_REQUEST_BUDGET` /
   * `KOVO_AGENT_REQUEST_BUDGET` are the env equivalents.
   */
  floorRequestBudget?: number
  agentRequestBudget?: number
  /**
   * Optional explicit Phase-B worker concurrency override (takes precedence over dynamic AIMD); it also pins the live
   * seam's Root Agent topology (`concurrencyTopology.explicitOverride`, `sessionSeamRunFields`).
   */
  workerConcurrencyOverride?: number
  /**
   * Live v9 per-turn provider timeout overrides threaded to `composeRun`. Production factories (`execution()`, the CLI)
   * always pass `productionTurnTimeouts()`; tests pass explicit short windows.
   */
  turnTimeouts?: V9TurnTimeoutOverrides
  /** Optional AppRuntime composition root (defaults to `getAppRuntime()`). */
  runtime?: AppRuntime
}

export type ExecutionCheckpoint = 'phase0' | 'deterministic-lane' | 'post-floor' | 'planner-round'

export class Execution extends ExecutionWake {
  protected readonly storage: Store
  readonly broker: RequestBroker
  readonly browser: ScopedBrowser
  /** True when this engine created `browser` itself, so `stop()` must close its Chromium pool + loopback proxy. */
  protected readonly ownsBrowser: boolean
  readonly canaryBroker: CanaryBroker
  readonly backend: WorkerBackend
  readonly personaAuth: PersonaAuthManager
  readonly labRunner: LabRunner
  protected readonly active = new Map<string, Active>()
  /** Unified per-run orchestration state (Move O5: single-call atomic cleanup on run disposal). */
  readonly runState = new RunOrchestrationStateStore()
  // Live projection views over `runState` keeping legacy external hosts & test seams intact.
  protected readonly coordinator = this.runState.mapView('coordinatorTask')
  protected readonly threatModeling = this.runState.mapView('threatModelingTask')
  protected readonly plannerTasks = this.runState.mapView('plannerTask')
  private readonly plannerDoneRound = this.runState.mapView('plannerDoneRound')
  protected readonly dryStreakObserved = this.runState.mapView('dryStreakObserved')
  protected readonly deferredAuditSuspects = this.runState.mapView('deferredAuditSuspects')
  /** Phase-0 ranked probe plans (probe breadth hint; the endpoint store stays lossless). */
  protected readonly dispatchFunnels = this.runState.mapView('dispatchFunnel')
  protected readonly strandedReadyEvents = this.runState.mapView('strandedReadyEvents')
  protected readonly reinvestigationGuards = this.runState.mapView('reinvestigationGuard')
  protected readonly circuitNotified = this.runState.prefixedSetView('circuitNotified', ':')
  protected readonly runAuthStarted = this.runState.mapView('runAuthStarted')
  protected readonly runAuthInFlight = this.runState.mapView('runAuthInFlight')
  protected readonly startedLabRuns = this.runState.setView('startedLabRun')
  protected readonly startedLabHandles = this.runState.mapView('startedLabHandle')
  private readonly pendingTier3ApprovalKeys = new Set<string>()
  /** Exact, single-use Tier-3 approvals consumed by the broker fast path (see authorizeStateChange). */
  protected readonly stateChangeApprovals = new StateChangeApprovalLedger()
  protected readonly burstApprovalInstances = new Map<string, { remaining: number; expiresAt: number }>()
  protected readonly deterministicOnly: boolean
  /** Host-level default wall-clock (explicit option > `KOVO_MAX_DURATION_MS` > base); per-run readers use `runMaxDurationMs(run)`. */
  private readonly maxDurationMs: number
  /** C2-B: per-run workload-scaled wall-clock budget, resolved + persisted once (`run.wall_clock_budget`). */
  protected readonly wallClock: RunWallClockBudgets
  protected readonly agenticLaneJobs = this.runState.mapView('agenticLaneJob')
  protected readonly agenticLaneStopping = this.runState.setView('agenticLaneStopping')
  protected readonly agenticLaneAssignmentIds = new Set<string>()
  /** Floor assignment IDs explicitly launched to overlap Phase A (`threat_model` -> `investigation`). */
  protected readonly verificationDraining = this.runState.setView('verificationDraining')
  /** Post-completion drain/throughput summaries (retained after disposeRun, cleared on deleteRun). */
  protected readonly lastOobDrain = new Map<string, RunOobDrainSummary>()
  /** assignmentId → per-worker composite persona session clones (v6 credential isolation); disposed per run (R7). */
  protected readonly workerSessionClones = new Map<string, Array<{ handle: string; clone: PersonaSessionClone; runId: string }>>()
  protected readonly laneStartedAt = this.runState.mapView('laneStartedAt')
  protected readonly laneWallByRun = this.runState.mapView('laneWallMs')
  protected readonly assignmentWallByRun = this.runState.mapView('assignmentWalls')
  protected readonly completedAssignmentWallByRun = this.runState.mapView('completedAssignmentWalls')
  protected readonly turnLatencyByRun = this.runState.mapView('turnLatencies')
  protected readonly earlyExitTurnsSavedByRun = this.runState.mapView('earlyExitTurnsSaved')
  protected readonly proofObligationByRun = this.runState.mapView('proofObligation')
  protected readonly gapValidationByRun = this.runState.mapView('gapValidation')
  protected readonly providerStallTurnsByRun = this.runState.mapView('providerStallTurns')
  protected readonly providerStallRetriesByRun = this.runState.mapView('providerStallRetries')
  protected readonly providerStallTimeoutsByRun = this.runState.mapView('providerStallTimeouts')
  protected readonly providerStallWallSavedByRun = this.runState.mapView('providerStallWallSaved')
  protected readonly wallClockRotationsByRun = this.runState.mapView('wallClockRotations')
  protected readonly warmPoolPolicyRotationsByRun = this.runState.mapView('warmPoolPolicyRotations')
  protected readonly lastAssignmentMetrics = new Map<string, AssignmentThroughputMetrics>()
  protected readonly agenticFloorDispatchedAt = this.runState.mapView('agenticFloorDispatchedAt')
  protected readonly agenticFloorStartedAt = this.runState.mapView('agenticFloorStartedAt')
  protected readonly agenticFloorFinishedAt = this.runState.mapView('agenticFloorFinishedAt')
  /** v6 budget split: null = legacy single shared budget. */
  protected readonly phaseRequestBudgets: PhaseRequestBudgets | null
  protected readonly budgetTracker: PhaseRequestBudgetTracker
  protected readonly runtime: AppRuntime
  protected readonly ownsLabRunner: boolean
  protected readonly actors = new Map<string, RunActor>()
  protected readonly timedOutActors = new Map<string, RunActor>()
  protected readonly disposingRuns = new Map<string, Promise<RunDrainReport | null>>()
  protected readonly livenessEmittedByRun = new Map<string, Set<string>>()
  protected readonly maintenanceTasks = new Set<Promise<unknown>>()
  protected releaseRejectionGuard: (() => void) | null = null
  protected unregisterRuntimeDisposer: (() => void) | null = null
  protected unsubKillSwitch: (() => void) | null = null
  protected stopPromise: Promise<void> | null = null
  protected activeDetLeadRunId: string | null = null
  protected readonly detLeadConsumed = new Set<string>()
  protected readonly detLeadConsumedByRun = this.runState.mapView('detLeadConsumedIds')
  /** Tier-A Program-Graph facts/steps: seeded first, exempt from the generic lead cap. */
  private readonly tierAStepIds = new Set<string>()
  protected readonly onCheckpoint?: (event: { runId: string; checkpoint: ExecutionCheckpoint }) => void
  private readonly workerConcurrencyOverride?: number
  private readonly turnTimeouts?: V9TurnTimeoutOverrides
  /** v5 M5: chain-scoped warm specialist lifecycle (pure in-memory; mirrored to board_members). */
  protected readonly warm = new WarmSpecialistController()
  protected readonly stagingTaggedMutations = this.runState.mapView('stagingTaggedMutations')
  protected readonly stagingUntaggedSkipped = this.runState.mapView('stagingUntaggedSkipped')
  protected readonly stagingCleaned = this.runState.mapView('stagingCleaned')
  protected readonly stagingCreatedEntities = this.runState.mapView('stagingCreatedEntities')
  protected readonly stagingGrants = this.runState.mapView('stagingGrant')
  private readonly boardHandleByAssignment = new Map<string, string>()
  protected readonly claimRegistry = new AssignmentClaimRegistry()
  protected readonly board: ExecBoardManager
  protected readonly verifier: ExecVerifier
  protected readonly reconPlanner: ExecReconPlanner
  private readonly workerRunner: ExecWorkerRunner
  protected readonly tier3Approvals: RunTier3ApprovalCoordinator
  protected readonly capabilityVaults = this.runState.mapView('capabilityVault')
  protected safetyTimer?: NodeJS.Timeout
  protected reclaimTimer?: NodeJS.Timeout
  protected unsubWake?: () => void
  protected wakeScheduled = false
  /** Set by stop(); prevents queued microtasks/timers from touching a closed store. */
  protected stopped = false

  /** Read-only view of whether `stop()` has been invoked on this Execution instance. */
  get isStopped(): boolean { return this.stopped }

  constructor(storage: Store, options: ExecutionOptions = {}) {
    super()
    this.storage = storage
    this.deterministicOnly = options.deterministicOnly === true
    this.wallClock = new RunWallClockBudgets({ storage, approvedHostCount: run => this.approvedOriginsSet(run).size, mountedRepoCount: projectId => this.projectReposMount(projectId).mountedRepos.length, event: (id, k, m, d) => this.safeEvent(id, k, m, d) }, options.maxDurationMs, options.requestedMaxDurationMs)
    this.maxDurationMs = this.wallClock.defaultMs
    this.onCheckpoint = options.onCheckpoint
    if (options.turnTimeouts) this.turnTimeouts = { ...options.turnTimeouts }
    const concOverride = Number(options.workerConcurrencyOverride)
    this.workerConcurrencyOverride = Number.isFinite(concOverride) && concOverride > 0
      ? Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(concOverride)))
      : undefined
    this.phaseRequestBudgets = resolvePhaseRequestBudgets({
      ...(options.floorRequestBudget !== undefined ? { floorRequestBudget: options.floorRequestBudget } : {}),
      ...(options.agentRequestBudget !== undefined ? { agentRequestBudget: options.agentRequestBudget } : {}),
    })
    this.budgetTracker = new PhaseRequestBudgetTracker(
      this.storage,
      this.phaseRequestBudgets,
      (runId, kind, message, detail) => this.safeEvent(runId, kind, message, detail),
    )
    const baseDetLeadAdd = this.detLeadConsumed.add.bind(this.detLeadConsumed)
    this.detLeadConsumed.add = (factId: string) => {
      baseDetLeadAdd(factId)
      this.trackDetLeadConsumed(factId)
      return this.detLeadConsumed
    }
    this.runtime = options.runtime ?? getAppRuntime({
      dataDir: storage.directory,
      store: storage,
    })
    // Composition root (`app/compose/compose-app.ts`): every collaborator default is resolved once, never `?? new X()` here.
    const services = this.runtime.composeExecutionServices(storage, options, createBroker)
    this.canaryBroker = services.canaryBroker
    this.unregisterRuntimeDisposer = this.runtime.registerDisposer(
      `execution:${randomUUID()}`,
      () => this.stop(),
    )
    this.unsubKillSwitch = this.runtime.killSwitch.onChange(state => {
      if (state.active) this.handleKillSwitchTripped(state)
      else if (!this.stopped) this.scheduleWake()
    })
    this.personaAuth = services.personaAuth
    this.broker = services.broker
    this.ownsBrowser = services.ownsBrowser
    this.browser = services.browser
    this.backend = services.backend
    this.ownsLabRunner = services.ownsLabRunner
    this.labRunner = services.labRunner
    const core: ExecCoreServices = {
      storage: this.storage, broker: this.broker, browser: this.browser,
      canaryBroker: this.canaryBroker, backend: this.backend,
    }
    const approvedOriginsSet = (run: Run) => this.approvedOriginsSet(run)
    const permitted = (run: Run, origin: string) => this.permitted(run, origin)
    const buildGrant = (job: Active, run: Run, allowed: ReadonlySet<string>) => this.buildGrant(job, run, allowed)
    const projectReposMount = (projectId: string) => this.projectReposMount(projectId)
    const completeWorker = (w: Assignment, r: Run, o: string, e: string[], c?: CheckCoverage[], s?: readonly NamedSecret[]) =>
      this.completeWorker(w, r, o, e, c, s)

    this.board = new ExecBoardManager({
      storage: this.storage, warm: this.warm, boardHandleByAssignment: this.boardHandleByAssignment,
      approvedOriginsSet, scheduleWake: () => this.scheduleWake(),
    })
    this.verifier = new ExecVerifier({
      ...core, approvedOriginsSet, permitted, buildGrant, projectReposMount, completeWorker,
      check: job => this.check(job),
      isCanaryDnsConfigured: () => this.isCanaryDnsConfigured(),
      isCanaryListenerConfigured: () => this.isCanaryListenerConfigured(),
      markEndpointCoverage: (run, o, m, p, c) => this.markEndpointCoverage(run, o, m, p, c),
      markReplaySpecCoverage: (run, spec, c) => this.markReplaySpecCoverage(run, spec, c),
      waitForTier3Approval: (job, input, signal) => this.waitForTier3Approval(job, input, signal),
      postVerificationVerdict: (run, opts) => this.postVerificationVerdict(run, opts),
      cancelSiblingTrialsOnConfirmation: (run, stepId, findingId) => { this.cancelSiblingTrialsForStep(run, stepId, null, findingId) },
      recordSpecVerification: (runId, specId, feedback, summary) =>
        this.storage.recordReplaySpecVerification(runId, specId, feedback, summary),
      resolveInlineVerdictRow: (runId, findingRow) => {
        const verdictRow = findingRow ? findFindingRow(this.storage, runId, findingRow.id) : undefined
        return verdictRow
      },
      capabilityVaultFor: runId => this.capabilityVaultFor(runId),
    })
    this.reconPlanner = new ExecReconPlanner({
      ...core, runState: this.runState, maxDurationMs: this.maxDurationMs,
      runMaxDurationMs: run => this.runMaxDurationMs(run),
      active: this.active, coordinator: this.coordinator,
      plannerDoneRound: this.plannerDoneRound,
      dispatchFunnels: this.dispatchFunnels, detLeadConsumed: this.detLeadConsumed,
      tierAStepIds: this.tierAStepIds,
      approvedOriginsSet, buildGrant, projectReposMount, completeWorker,
      authorize: job => this.authorize(job),
      currentCoordinator: (runId, task) => this.currentCoordinator(runId, task),
      baselineFinding: (r, a, rev) => this.baselineFinding(r, a, rev),
      saveBaselineFinding: (r, a, rev, st, reason, eIds, exId) => this.verifier.saveBaselineFinding(r, a, rev, st, reason, eIds, exId),
      endpointGraphCatalog: runId => this.endpointGraphCatalog(runId),
      noteDryStreak: run => this.noteDryStreak(run),
      reinvestigationGuardFor: runId => this.reinvestigationGuardFor(runId),
      highPriorityQueueEmpty: run => this.highPriorityQueueEmpty(run),
      noteCappedReinvestigation: (run, key, attempted) => this.noteCappedReinvestigation(run, key, attempted),
      recordDispatchFunnel: (runId, f) => this.recordDispatchFunnel(runId, f),
      noteStrandedReadySteps: (runId, d) => this.noteStrandedReadySteps(runId, d),
      shouldCoordinatorAnswer: content => this.shouldCoordinatorAnswer(content),
      resetBoardHops: run => this.board.resetBoardHops(run),
      spawnRunTask: (runId, label, fn, opts) => this.spawnRunTask(runId, label, fn, opts),
    })
    this.workerRunner = new ExecWorkerRunner({ ...core, workerSessionClones: this.workerSessionClones })
    this.tier3Approvals = new RunTier3ApprovalCoordinator({
      storage: this.storage,
      broker: this.broker,
      active: this.active,
      pendingTier3ApprovalKeys: this.pendingTier3ApprovalKeys,
      stateChangeApprovals: this.stateChangeApprovals,
      burstApprovalInstances: this.burstApprovalInstances,
      authorize: job => this.authorize(job),
      check: job => this.check(job),
      phaseRequestRemaining: run => this.phaseRequestRemaining(run),
      postApprovalCard: (run, aid, input, secrets) => this.postApprovalCard(run, aid, input, secrets),
      postApprovalResolution: (run, aid, input) => this.postApprovalResolution(run, aid, input),
      registerTimer: (runId, name, timer) => this.ensureRunActor(runId).registerTimer(name, timer),
      scheduleWake: () => this.scheduleWake(),
    })
  }

  /** Clear per-run state; the returned promise settles once the run's `RunScope` (fx-2) is LIFO-disposed. */
  protected cleanupRunState(runId: string, actor?: RunActor): Promise<RunScopeDisposeResult> {
    purgeActiveJobsForRun(this.active, runId, this.claimRegistry)
    this.reconPlanner.clearRunState(runId)
    this.runState.disposeRun(runId, { onDetLeadConsumedIds: ids => { for (const factId of ids) this.detLeadConsumed.delete(factId) } })
    this.budgetTracker.deleteRun(runId)
    this.board.cleanupRun(runId)
    this.broker.disposeRun(runId)
    this.disposeRunWorkerSessionClones(runId)
    deferRunCleanup(runId, 'scoped-browser:release', () => releaseScopedBrowserForRun(this.browser, runId)) // fx-4: awaited in the LIFO scope drain below (no-op if adopted at actor start); per-run contexts only, the shared pool stays warm
    resetRunCustodyBudgets(runId)
    clearRunLivenessState(this.livenessEmittedByRun, runId)
    this.wallClock.dispose(runId)
    if (!actor || this.actors.get(runId) === actor) this.actors.delete(runId)
    // fx-2: abort scope.signal → LIFO run-scoped resources → registerRunDisposer drain (errors reported, never thrown)
    return disposeRunScope(runId, (id, k, m, d) => this.safeEvent(id, k, m, d))
  }

  private handleKillSwitchTripped(state: KillSwitchState): void {
    if (this.stopped) return
    pauseRunsForKillSwitch(
      this.storage,
      state,
      (id, kind, msg, detail) => this.safeEvent(id, kind, msg, detail),
      runId => { this.scheduleRunDisposal(runId, 'canceled', 'kill switch tripped') },
    )
    for (const [runId, actor] of [...this.actors.entries()]) {
      if (state.tenantId === null || actor.context.tenantId === state.tenantId) {
        this.scheduleRunDisposal(runId, 'canceled', 'kill switch tripped')
      }
    }
  }

  private buildGrant(job: Active, run: Run, permittedAtAdmission: ReadonlySet<string>): {
    grant: Grant
    secrets: NamedSecret[]
    currentSecrets: () => NamedSecret[]
  } {
    const project = this.storage.project(run.projectId)
    const resolvedPersonas = resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds)
    const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: this.storage.directory })
    custody.registerPersonas(resolvedPersonas)
    if (!this.capabilityVaults.has(run.id)) this.capabilityVaults.set(run.id, custody.vault)
    // v6: every worker (always-on floor lane and agentic specialists alike) gets its own composite
    // session clone. A logout/rotation in one clone can never 401 a sibling worker. A re-grant replaces prior clones.
    this.disposeWorkerSessionClones(job.assignment.id)
    const personas = new Map(
      [...resolvedPersonas.entries()].map(([handle, persona]) => {
        let usedUnscopedClone = false
        const cloned = cloneWorkerPersona(
          persona,
          job.assignment.id,
          (h, wid) => {
            const scoped = this.personaAuth.cloneSession(h, wid, run.id)
            if (scoped) return scoped
            // Backwards-compatible fallback ONLY for legacy unscoped pool entries (`entry.runId === undefined`);
            // never attach a clone belonging to a different run.
            const fallback = this.personaAuth.cloneSession(h, wid)
            if (fallback && !fallback.runId) {
              usedUnscopedClone = true
              return fallback
            }
            fallback?.dispose()
            return null
          },
          h => this.personaAuth.sessions.session(h, run.id)
            ?? (usedUnscopedClone ? this.personaAuth.sessions.session(h) : null),
          run.id,
        )
        if (!cloned) return [handle, persona] as const
        const tracked = this.workerSessionClones.get(job.assignment.id) ?? []
        tracked.push({ handle: cloned.persona.handle, clone: cloned.clone, runId: run.id })
        this.workerSessionClones.set(job.assignment.id, tracked)
        return [handle, cloned.persona] as const
      }),
    )
    const secrets = mergeRunSecretsWithCustody([], personaSecrets(personas), custody)
    const currentSecrets = () => mergeRunSecretsWithCustody(secrets, personaSecrets(personas), custody)
    const allowLocalLab = project.environment === 'local-lab'
    const readLiveMaxRpsPerOrigin = (): number => {
      try {
        return this.storage.run(run.id)?.maxRpsPerOrigin ?? run.maxRpsPerOrigin
      } catch {
        return run.maxRpsPerOrigin
      }
    }

    const grant: Grant = {
      tier: run.capabilityTier,
      tenantId: project.tenantId,
      get maxRpsPerOrigin() {
        return readLiveMaxRpsPerOrigin()
      },
      getMaxRpsPerOrigin: readLiveMaxRpsPerOrigin,
      allowLocalLab,
      personas,
      secrets,
      ...(project.sandboxWriteAllowlist?.length ? { sandboxWriteAllowlist: project.sandboxWriteAllowlist } : {}),
      // Second-order canary scanning needs both the store and the minting broker; without these
      // the broker/browser silently skip `scanSecondOrderMarkers`.
      storage: this.storage,
      canaryBroker: this.canaryBroker,
      scopeRevision: run.scopeRevision,
      // v6 Layer-1: every request is evaluated against the run's 3-tier origin policy, and an
      // explicit operator lease (never a body-hash token) authorizes an otherwise-refused route.
      scopePolicy: this.storage.scopePolicy(run),
      approvalPolicy: run.approvalPolicy,
      // Explicit operator leases authorize otherwise-refused routes for long-lived engagements.
      // Ephemeral local labs keep the exact single-use fingerprint ledger authoritative, so a
      // consumed instance can never be replayed.
      approvalLeases: (origin, method, pathAndQuery, personaHandle) => {
        if (project.environment === 'local-lab') return false
        return this.storage.approvalLeaseAuthorizer(run.id)(origin, method, pathAndQuery, personaHandle)
      },
      mintCanary: (purpose, origin) => {
        const minted = this.canaryBroker.mintCanary(run.id, purpose, origin, {
          storage: this.storage,
          assignmentId: job.assignment.id,
        })
        return { httpUrl: minted.httpUrl, url: minted.url }
      },
      canRead: origin => {
        if (!this.authorize(job)) return false
        const fresh = this.storage.run(run.id)
        return permittedAtAdmission.has(origin) && this.permitted(fresh, origin)
      },
      isStateChangeApproved: this.grantStateChangeApprover(job, run, project, allowLocalLab, currentSecrets),
      audit: this.grantAuditHook(job, run, currentSecrets),
    }
    if (run.capabilityTier >= 1) {
      bindScopedBrowserToGrant(grant, this.browser)
      registerScopedBrowserForRun(run.id, this.browser)
    }
    return { grant, secrets, currentSecrets }
  }

  /** SQLite endpoint-parameter and API-dependency catalog, resolved to route/method display keys. */
  private endpointGraphCatalog(runId: string) {
    const byId = new Map(this.storage.listEndpoints(runId, { limit: 2000 }).map(ep => [ep.id, ep]))
    const endpointParams = this.storage.listEndpointParams(runId).slice(0, 400).map(param => {
      const ep = byId.get(param.endpointId)
      return {
        endpoint: ep ? `${ep.method} ${ep.pathTemplate}` : param.endpointId,
        origin: ep?.origin ?? '', method: ep?.method ?? '', name: param.name, location: param.location,
        inferredType: param.inferredType, isCsrf: param.isCsrf, isObjectId: param.isObjectId, source: param.source,
      }
    })
    const apiDependencies = this.storage.listApiDependencies(runId).slice(0, 200).map(dep => {
      const producer = byId.get(dep.producerEndpointId)
      const consumer = byId.get(dep.consumerEndpointId)
      return {
        producer: producer ? `${producer.method} ${producer.pathTemplate}` : dep.producerEndpointId,
        consumer: consumer ? `${consumer.method} ${consumer.pathTemplate}` : dep.consumerEndpointId,
        ...(producer?.origin ? { producerOrigin: producer.origin } : {}),
        ...(consumer?.origin ? { consumerOrigin: consumer.origin } : {}),
        resourceKey: dep.resourceKey, personaHandle: dep.personaHandle, testedBola: dep.testedBola,
      }
    })
    return { endpointParams, apiDependencies }
  }


  // --- Phase 1: Round-0 Threat Model & Initial Baseline Checks ---

  /** Composition-root inputs for `composeRun` (app-lifetime collaborators + this engine's scope/claim/quarantine hooks). */
  private runComposeDeps(
    run: Run, profiles: readonly ResolvedModelProfile[], signal: AbortSignal): Parameters<AppRuntime['composeRun']>[0] {
    return {
      storage: this.storage, broker: this.broker, browser: this.browser,
      personaAuth: this.personaAuth, canaryBroker: this.canaryBroker, backend: this.backend,
      maxDurationMs: this.runMaxDurationMs(run), profiles, signal, permitted: (r, o) => this.permitted(r, o),
      ...(this.turnTimeouts ? { turnTimeouts: this.turnTimeouts } : {}),
      claimLiveAssignment: a => {
        const registry = this.claimRegistry, reportError: typeof this.safeEvent = (id, k, m, d) => this.safeEvent(id, k, m, d)
        const h = claimAssignment(this.storage, { runId: a.runId, assignmentId: a.id, leaseKind: 'investigation', registry, reportError })
        return h ? () => { this.claimRegistry.unregister(a.id, h.lease) } : null
      },
      priorQuarantine: r => [...this.reconPlanner.getQuarantinedOriginRecords(r).values()],
      oobCustodySink: attestation => this.verifier.attestOobCustody(run.id, attestation),
    }
  }

  protected startThreatModel(run: Run, profiles: readonly ResolvedModelProfile[]) {
    const useV9 = !this.deterministicOnly, controller = new AbortController() // pure v9 owns live runs; `--no-llm` always runs the Recall v10 matrix sweep (the sole `--no-llm` path)
    const task: CoordinatorTask = { controller, goalRevision: run.goalRevision, scopeRevision: run.scopeRevision }
    this.threatModeling.set(run.id, task)
    const spawned = this.spawnRunTask(run.id, useV9 ? 'v9-option7' : 'v10-matrix-nollm', async signal => {
      const worldState = openV9RunWorldState(run.id) // run's WireTemplateCatalog registered BEFORE Phase-0 (prepareRunForV9) and adopted by the v9 seam; released on every exit path below
      try { if (useV9) assertV9ModelConfigured(this.storage, run, profiles); await joinScanStartRepoSync(this.storage, run, signal) // fail fast without a model on live runs; REPO-SYNC-DESIGN(a): refresh linked repos + pin scanned HEAD SHAs before discovery
        const prepared = await this.reconPlanner.prepareRunForV9(run, task)
        const concurrency = {
          approvedHosts: () => this.approvedOriginsSet(run).size,
          mountedRepos: () => this.projectReposMount(run.projectId).mountedRepos.length,
          explicitOverride: this.workerConcurrencyOverride,
        }
        // ONE composition root per run (`RunGraph`) + ONE shared `RunSession`; the mode is only the `TurnSource`.
        const graph = this.runtime.composeRun(this.runComposeDeps(run, profiles, signal), prepared)
        if (useV9) await runRunSession(graph, prepared, createLlmTurnSource(concurrency))
        else await runRunSession(graph, prepared, createNullTurnSource())
      } catch (error) {
        if (!this.currentCoordinator(run.id, task)) return
        const msg = redact(error instanceof Error ? error.message : String(error)).slice(0, 300)
        this.storage.transaction(() => {
          const current = this.storage.run(run.id)
          this.storage.setStatus(current, 'failed')
          this.storage.event(run.id, 'threat_model.failed', `Threat modeling failed: ${msg}`)
          this.storage.writeReport(this.storage.run(run.id), true)
        })
      } finally {
        this.threatModeling.delete(run.id)
        releaseV9RunWorldState(run.id, worldState)
        closeUnsettledRun(this.storage, run.id, controller.signal.aborted || signal.aborted)
        this.scheduleWake()
      }
    }, { controller })
    if (!spawned.started) this.threatModeling.delete(run.id)
  }

  // --- Phase 2: Closed-Loop Investigation & Debounced Stateless Planner ---

  /**
   * Run-meta emission: the structured dispatch funnel for the whole run, plus the stranded-ready
   * invariant verdict. `stopReason` comes from the persisted run status so a wall-clock/budget stop
   * is reported as such (and therefore never counted as a violation).
   */
  protected recordDispatchFunnelSummary(runId: string): void {
    const funnel = this.dispatchFunnels.get(runId)
    if (!funnel) return
    let currentRun: Run
    try { currentRun = this.storage.run(runId) } catch { return }
    const status = currentRun.status
    const stopReason: DispatchStopReason = status === 'paused'
      ? 'run_paused'
      : status === 'stopped' ? 'run_stopped' : funnel.stopReason
    const latestSteps = this.storage.listChainSteps(runId)
    const knownFacts = new Set(this.reconPlanner.pageAll((offset, limit) =>
      this.storage.listFacts(runId, { includeTainted: true, limit, offset })).map(fact => fact.id))
    const unavailableOrigins = this.reconPlanner.unavailableOriginsForRun(currentRun)
    const remainingReady = dispatchableReadySteps(latestSteps, knownFacts, unavailableOrigins).length
    const dispatched = latestSteps.filter(step => step.assignedWorkerId !== null).length
    const blocked = permanentlyBlockedStepIds(latestSteps, knownFacts, unavailableOrigins).length
    const evaluation = evaluateDispatchStop({
      decision: STRANDED_READY_STOP_REASONS.includes(stopReason) ? 'stop' : 'continue',
      reason: stopReason,
      remainingReady,
      freeSlots: 0,
      inFlight: latestSteps.filter(step => step.status === 'running').length,
      budgetExhausted: stopReason === 'budget_exhausted',
      requestExhausted: stopReason === 'requests_exhausted',
      wallExhausted: stopReason === 'wallclock_exhausted' || stopReason === 'run_stopped',
    })
    const strandedEventsBefore = this.strandedReadyEvents.get(runId) ?? 0
    if (evaluation.stranded) {
      this.noteStrandedReadySteps(runId, {
        roundNo: funnel.roundNo, stopReason, remainingReady, dispatched, planned: funnel.planned,
      })
    }
    const strandedEvents = this.strandedReadyEvents.get(runId) ?? 0
    try {
      this.storage.event(
        runId,
        'planner.funnel.summary',
        `Dispatch funnel: planned ${funnel.planned}, enqueued ${funnel.enqueued}, dispatched ${dispatched}, ready ${remainingReady}, blocked ${blocked}, stop ${stopReason}, stranded events ${strandedEvents}.`,
        {
          ...funnel, stopReason, remainingReadyAtStop: status === 'running' ? 0 : remainingReady,
          dispatched, filteredDep: blocked, strandedEvents,
          stranded: evaluation.stranded || strandedEventsBefore > 0,
        },
      )
    } catch { /* metrics are best-effort */ }
  }

  // --- On-Demand / Opt-In Air-Gapped Verified Patch Workflow (§4.6) ---

  async runPatchWorkflow(
    runId: string,
    findingId: string,
    repoOverride?: string,
    signal?: AbortSignal,
  ): Promise<PatchProposal> {
    const host: PatchWorkflowHost = {
      storage: this.storage, broker: this.broker, browser: this.browser, canaryBroker: this.canaryBroker,
      backend: this.backend, labRunner: this.labRunner, claimRegistry: this.claimRegistry,
      projectReposMount: projectId => this.projectReposMount(projectId),
      getLabTargetHandle: id => this.getLabTargetHandle(id),
      approvedOriginsSet: r => this.approvedOriginsSet(r),
      buildGrant: (job, r, allowed) => this.buildGrant(job, r, allowed),
      disposeWorkerSessionClones: assignmentId => this.disposeWorkerSessionClones(assignmentId),
      safeEvent: (id, k, m, d) => this.safeEvent(id, k, m, d),
    }
    return runExecutionPatchWorkflow(host, runId, findingId, repoOverride, signal)
  }

  /**
   * Gate-6 auto-certification for confirmed CVSS >= 7.0 findings (`isGate6AdvisoryEligible`): run the verified patch
   * workflow (Gate-6 lab retest when a lab is up), then hand the proposal to the configured local advisory exporter.
   * Below-band findings return `null` untouched; nothing is ever submitted upstream.
   */
  async autoCertifyHighSeverityPatch(runId: string, findingId: string, exportBundle: Gate6AdvisoryExporter, signal?: AbortSignal) {
    const host = { storage: this.storage, safeEvent: this.safeEvent.bind(this), runPatchWorkflow: this.runPatchWorkflow.bind(this) }
    return autoCertifyGate6Patch(host, runId, findingId, exportBundle, signal)
  }

  private completeWorker(
    worker: Assignment,
    run: Run,
    summary: string,
    artifactIds: string[],
    checks?: CheckCoverage[],
    secrets: readonly NamedSecret[] = [],
  ) {
    return this.workerRunner.completeWorker(worker, run, summary, artifactIds, checks, secrets)
  }
}
/** Authoritative production `ExecutionOptions.turnTimeouts` (`KOVO_LLM_TURN_TIMEOUT_MS` bounded by run-safety budgets). */
export function productionTurnTimeouts(): V9TurnTimeoutOverrides {
  return resolveLlmTurnTimeoutBudgets(readEngineRunConfig())
}

export function execution(): Execution {
  const key = resolve(dataDirectory())
  const reg = getExecutionRegistry()
  let existing = reg.get(key)
  if (!existing) {
    existing = new Execution(store(), { turnTimeouts: productionTurnTimeouts() })
    reg.set(key, existing)
  }
  return existing
}
