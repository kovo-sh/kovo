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
  type RawHttpResponse,
} from './boundary/transport/broker.ts'
import type { CanaryBroker, SecondOrderStore } from './boundary/transport/canary-broker.ts'
import { defaultMaxBodyBytes } from './boundary/transport/broker-types.ts'
import { request as httpRequest } from 'node:http'
import { parseRawHeadersNullProto } from './boundary/egress/gateway.ts'
import { rawHeaderCustody, readCappedResponseBody } from './boundary/egress/gateway-http1.ts'
import type { ResponseWireCustody } from './boundary/egress/gateway-types.ts'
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
import { joinScanStartRepoSync } from './orchestration/startup-parallel.ts'
import type { LabRunner } from './lab-runner.ts'
import { assertV9ModelConfigured } from './engine/live-adapters.ts'
import { runRunSession } from './orchestration/run-session.ts'
import { closeUnsettledRun } from './orchestration/run-session-close.ts'
import { createLlmTurnSource, createNullTurnSource } from './orchestration/run-session-turn-sources.ts'
import type { KovoEngine } from './core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from './engine/coding-swarm/coordinator-engine.ts'
import { openV9RunWorldState, releaseV9RunWorldState } from './engine/run-world-state.ts'
import type { V9TurnTimeoutOverrides } from './engine/live-turn-driver.ts'
import type { RunHardStop } from './engine/provider-stall-credit.ts'
import type { ResolvedModelProfile } from './runtime/llm/model-settings.ts'

import type { PersonaAuthManager, PersonaSessionClone } from './boundary/auth/persona-auth.ts'
import { personaSecrets, resolveRunPersonas } from './boundary/custody/vault.ts'
import { projectLabVendorRoutes } from './boundary/custody/lab-vendor-routes.ts'
import type { LabVendorRoutes } from '../domain/lab-vendor-routes.ts'
import { redact, type NamedSecret } from './redact.ts'
import {
  PhaseRequestBudgetTracker,
  RunActor,
  RunTier3ApprovalCoordinator,
  pauseRunsForKillSwitch,
} from './run-actor.ts'
export { resolvePhaseAFloorWallClockMs } from './run-actor.ts'
import type { RunDrainReport } from './run-context.ts'
import type { ScopedBrowser } from './boundary/browser/scoped-browser.ts'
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
export { extractResourceRefsFromExchange as extractPersonaResourcesFromExchange } from './store.ts'
import {
  resolvePhaseRequestBudgets,
  RunOrchestrationStateStore,
  type PhaseRequestBudgets,
  type RunOobDrainSummary,
} from './orchestration/assignments/exec-dispatch.ts'
export * from './orchestration/assignments/exec-dispatch.ts'
import { releaseOwnedTaskSlot } from './orchestration/run-revision-ownership.ts'
import { ExecBoardManager } from './orchestration/frontier/exec-board.ts'
import {
  disposeRun,
  disposeRunWorkerSessionClones,
  disposeWorkerSessionClones,
  ensureRunActor,
  getExecutionRegistry,
  isCanaryDnsConfigured,
  isCanaryListenerConfigured,
  safeExecutionEvent,
  scheduleRunDisposal,
  scheduleWake,
  startExecution,
  stopExecution,
  trackDetLeadConsumed,
} from './orchestration/execution-run-lifecycle.ts'
import {
  approvedOriginsSet,
  authorize,
  capabilityVaultFor,
  check,
  currentCoordinator,
  grantAuditHook,
  grantStateChangeApprover,
  markEndpointCoverage,
  markReplaySpecCoverage,
  permitted,
  projectReposMount,
} from './orchestration/execution-grants.ts'
import { cancelSiblingTrialsForStep, phaseRequestRemaining } from './orchestration/execution-lanes.ts'
import { drainPendingOob, driveVerification, scheduleFinalReport } from './orchestration/execution-scheduling.ts'
import { wakeExecution } from './orchestration/execution-wake.ts'
import type { RunActorDisposeOptions, SpawnTaskOptions, SupervisedTask, TerminalRunActorState } from './run-actor.ts'
import type { OobDrainOptions, OobDrainResult } from './orchestration/assignments/oob-drain.ts'
import type { DerivedCapabilityVault } from './boundary/custody/derived.ts'
import type { LabTargetHandle } from './lab-runner.ts'
import { isExecutionRunTrackedActive } from './orchestration/run-actor-helpers.ts'
import { ExecutionPersonaCustody } from './orchestration/execution-persona-custody.ts'
import { lookupRunTokenTelemetry, type RunTelemetryLookup } from './runtime/llm/token-telemetry.ts'

type Active = ExecActiveJob

/** BH24-01: the one triage-aware Gate-6 advisory band (`false_positive`/`accepted_risk`/`severityOverride` honored). */
export { gate6AdvisoryBand, isGate6AdvisoryEligible } from './core/dedup/gate6-advisory-band.ts'
export { isGate6CertifiedPatch, type Gate6AdvisoryExportResult } from './orchestration/execution-patch-workflow.ts'
import {
  autoCertifyGate6Patch,
  runExecutionPatchWorkflow,
  type Gate6AdvisoryExporter,
  type PatchWorkflowHost,
} from './orchestration/execution-patch-workflow.ts'
type CoordinatorTask = ExecCoordinatorTask

/** One loopback fixture exchange read by the shared lossless capped reader (identical body + header custody to live). */
function dialFixture(
  fixture: URL, signal: AbortSignal,
  o: { method: string; headers: Record<string, string>; body: string | undefined; readBody: boolean; cap: number },
): Promise<RawHttpResponse & ResponseWireCustody> {
  return new Promise((resolve, reject) => {
    let done = false
    const fail = (err: unknown) => {
      if (done) return
      done = true
      req.destroy()
      reject(err)
    }
    const req = httpRequest(fixture, { method: o.method, headers: o.headers, signal, agent: false }, res => {
      try {
        const headers = parseRawHeadersNullProto(res.rawHeaders)
        const base = { status: res.statusCode ?? 0, ...rawHeaderCustody(res.rawHeaders, headers) }
        if (!o.readBody || o.method === 'HEAD') {
          done = true
          resolve({ ...base, headers, body: '', rawBytes: Buffer.alloc(0), bodyBytes: 0, bodyTruncated: false })
          res.destroy()
          return
        }
        readCappedResponseBody({
          wire: res, headers, cap: o.cap, label: 'Fixture HTTP/1.1 response', isDone: () => done,
          wireComplete: () => res.complete, cancelWire: () => res.destroy(), trailers: () => res.trailers, fail,
          settle: read => {
            done = true
            resolve({ ...base, ...read })
          },
        })
      } catch (err) {
        fail(err)
      }
    })
    req.on('error', fail)
    req.end(o.body)
  })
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
      const headers: Record<string, string> = Object.fromEntries(
        Object.entries(options?.headers ?? {}).filter(([k]) => k.toLowerCase() !== 'content-length'),
      )
      headers['x-kovo-fixture-target'] = url.href
      if (options?.body !== undefined) headers['content-length'] = String(Buffer.byteLength(options.body))
      return dialFixture(fixture, signal, {
        method: (options?.method ?? 'GET').toUpperCase(), headers, body: options?.body,
        readBody: options?.readBody !== false, cap: options?.maxBodyBytes ?? defaultMaxBodyBytes,
      })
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
  /** Engine collaborator, defaulting to the production coding swarm in both turn-source modes. */
  engine?: KovoEngine
}

export type ExecutionCheckpoint = 'phase0' | 'deterministic-lane' | 'post-floor' | 'planner-round'

/**
 * The scheduler facade: owns run state, collaborators and composition wiring, and composes the standalone
 * `orchestration/execution-*` helpers over itself as their explicit `ExecutionContext`.
 */
export class Execution {
  readonly storage: Store
  readonly broker: RequestBroker
  readonly browser: ScopedBrowser
  /** True when this engine created `browser` itself, so `stop()` must close its Chromium pool + loopback proxy. */
  readonly ownsBrowser: boolean
  readonly canaryBroker: CanaryBroker
  readonly backend: WorkerBackend
  readonly personaAuth: PersonaAuthManager
  private readonly personaCustody: ExecutionPersonaCustody // run-scoped custody <-> session pool binding (in-process parity)
  readonly labRunner: LabRunner
  readonly active = new Map<string, Active>()
  /** Unified per-run orchestration state (Move O5: single-call atomic cleanup on run disposal). */
  readonly runState = new RunOrchestrationStateStore()
  // Live projection views over `runState` keeping legacy external hosts & test seams intact.
  readonly coordinator = this.runState.mapView('coordinatorTask')
  readonly threatModeling = this.runState.mapView('threatModelingTask')
  readonly plannerTasks = this.runState.mapView('plannerTask')
  readonly circuitNotified = this.runState.prefixedSetView('circuitNotified', ':')
  readonly runAuthStarted = this.runState.mapView('runAuthStarted')
  readonly runAuthInFlight = this.runState.mapView('runAuthInFlight')
  private readonly pendingTier3ApprovalKeys = new Set<string>()
  /** Exact, single-use Tier-3 approvals consumed by the broker fast path (see authorizeStateChange). */
  readonly stateChangeApprovals = new StateChangeApprovalLedger()
  readonly burstApprovalInstances = new Map<string, { remaining: number; expiresAt: number }>()
  readonly deterministicOnly: boolean
  /** C2-B: per-run workload-scaled wall-clock budget, resolved + persisted once (`run.wall_clock_budget`). */
  readonly wallClock: RunWallClockBudgets
  readonly agenticLaneJobs = this.runState.mapView('agenticLaneJob')
  readonly agenticLaneAssignmentIds = new Set<string>()
  /** Floor assignment IDs explicitly launched to overlap Phase A (`threat_model` -> `investigation`). */
  readonly verificationDraining = this.runState.setView('verificationDraining')
  /** Post-completion drain/throughput summaries (retained after disposeRun, cleared by forgetDeletedRun on run/project delete). */
  readonly lastOobDrain = new Map<string, RunOobDrainSummary>()
  /** assignmentId → per-worker composite persona session clones (v6 credential isolation); disposed per run (R7). */
  readonly workerSessionClones = new Map<string, Array<{ handle: string; clone: PersonaSessionClone; runId: string }>>()
  readonly laneStartedAt = this.runState.mapView('laneStartedAt')
  readonly laneWallByRun = this.runState.mapView('laneWallMs')
  readonly assignmentWallByRun = this.runState.mapView('assignmentWalls')
  readonly completedAssignmentWallByRun = this.runState.mapView('completedAssignmentWalls')
  readonly turnLatencyByRun = this.runState.mapView('turnLatencies')
  readonly earlyExitTurnsSavedByRun = this.runState.mapView('earlyExitTurnsSaved')
  readonly proofObligationByRun = this.runState.mapView('proofObligation')
  readonly gapValidationByRun = this.runState.mapView('gapValidation')
  readonly providerStallTurnsByRun = this.runState.mapView('providerStallTurns')
  readonly providerStallRetriesByRun = this.runState.mapView('providerStallRetries')
  readonly providerStallTimeoutsByRun = this.runState.mapView('providerStallTimeouts')
  readonly providerStallWallSavedByRun = this.runState.mapView('providerStallWallSaved')
  readonly wallClockRotationsByRun = this.runState.mapView('wallClockRotations')
  readonly warmPoolPolicyRotationsByRun = this.runState.mapView('warmPoolPolicyRotations')
  readonly agenticFloorDispatchedAt = this.runState.mapView('agenticFloorDispatchedAt')
  readonly agenticFloorStartedAt = this.runState.mapView('agenticFloorStartedAt')
  readonly agenticFloorFinishedAt = this.runState.mapView('agenticFloorFinishedAt')
  /** v6 budget split: null = legacy single shared budget. */
  readonly phaseRequestBudgets: PhaseRequestBudgets | null
  readonly budgetTracker: PhaseRequestBudgetTracker
  readonly runtime: AppRuntime
  readonly ownsLabRunner: boolean
  readonly actors = new Map<string, RunActor>()
  readonly timedOutActors = new Map<string, RunActor>()
  readonly disposingRuns = new Map<string, Promise<RunDrainReport | null>>()
  readonly livenessEmittedByRun = new Map<string, Set<string>>()
  readonly maintenanceTasks = new Set<Promise<unknown>>()
  releaseRejectionGuard: (() => void) | null = null
  unregisterRuntimeDisposer: (() => void) | null = null
  unsubKillSwitch: (() => void) | null = null
  stopPromise: Promise<void> | null = null
  activeDetLeadRunId: string | null = null
  readonly detLeadConsumed = new Set<string>()
  readonly detLeadConsumedByRun = this.runState.mapView('detLeadConsumedIds')
  readonly onCheckpoint?: (event: { runId: string; checkpoint: ExecutionCheckpoint }) => void
  private readonly workerConcurrencyOverride?: number
  private readonly turnTimeouts?: V9TurnTimeoutOverrides
  private readonly engine: KovoEngine
  /** Outer abort-timer hard stops armed by the run's driver (the CLI poll loop), consumed by the run's session. */
  private readonly runHardStops = new Map<string, RunHardStop>()
  /** v5 M5: chain-scoped warm specialist lifecycle (pure in-memory; mirrored to board_members). */
  readonly warm = new WarmSpecialistController()
  readonly stagingTaggedMutations = this.runState.mapView('stagingTaggedMutations')
  readonly stagingUntaggedSkipped = this.runState.mapView('stagingUntaggedSkipped')
  readonly stagingCleaned = this.runState.mapView('stagingCleaned')
  readonly stagingCreatedEntities = this.runState.mapView('stagingCreatedEntities')
  readonly stagingGrants = this.runState.mapView('stagingGrant')
  private readonly boardHandleByAssignment = new Map<string, string>()
  readonly claimRegistry = new AssignmentClaimRegistry()
  readonly board: ExecBoardManager
  readonly verifier: ExecVerifier
  readonly reconPlanner: ExecReconPlanner
  private readonly workerRunner: ExecWorkerRunner
  readonly tier3Approvals: RunTier3ApprovalCoordinator
  readonly capabilityVaults = this.runState.mapView('capabilityVault')
  safetyTimer?: NodeJS.Timeout
  reclaimTimer?: NodeJS.Timeout
  unsubWake?: () => void
  wakeScheduled = false
  /** Set by stop(); prevents queued microtasks/timers from touching a closed store. */
  stopped = false
  /** The in-flight / settled `start()` (null when stopped): `start()` is idempotent and shares it. */
  startup: Promise<void> | null = null

  /** Read-only view of whether `stop()` has been invoked on this Execution instance. */
  get isStopped(): boolean { return this.stopped }

  constructor(storage: Store, options: ExecutionOptions = {}) {
    this.storage = storage
    this.deterministicOnly = options.deterministicOnly === true
    this.engine = options.engine ?? codingSwarmEngine
    this.wallClock = new RunWallClockBudgets({
      storage, approvedHostCount: run => approvedOriginsSet(run).size,
      mountedRepoCount: projectId => this.projectReposMount(projectId).mountedRepos.length,
      event: (id, k, m, d) => this.safeEvent(id, k, m, d),
    }, options.maxDurationMs, options.requestedMaxDurationMs)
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
      trackDetLeadConsumed(this, factId)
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
    this.personaCustody = new ExecutionPersonaCustody(services.broker, services.personaAuth.sessions)
    this.ownsBrowser = services.ownsBrowser
    this.browser = services.browser
    this.backend = services.backend
    this.ownsLabRunner = services.ownsLabRunner
    this.labRunner = services.labRunner
    const core: ExecCoreServices = {
      storage: this.storage, broker: this.broker, browser: this.browser,
      canaryBroker: this.canaryBroker, backend: this.backend,
    }
    const buildGrant = (job: Active, run: Run, allowed: ReadonlySet<string>) => this.buildGrant(job, run, allowed)
    const reposMount = (projectId: string) => this.projectReposMount(projectId)
    const completeWorker = (w: Assignment, r: Run, o: string, e: string[], c?: CheckCoverage[], s?: readonly NamedSecret[]) =>
      this.completeWorker(w, r, o, e, c, s)

    this.board = new ExecBoardManager({
      storage: this.storage, warm: this.warm, boardHandleByAssignment: this.boardHandleByAssignment,
      approvedOriginsSet, scheduleWake: () => this.scheduleWake(),
    })
    this.verifier = new ExecVerifier({
      ...core, approvedOriginsSet, permitted, buildGrant, projectReposMount: reposMount, completeWorker,
      check: job => check(this, job),
      isCanaryDnsConfigured,
      isCanaryListenerConfigured,
      markEndpointCoverage: (run, o, m, p, c) => markEndpointCoverage(this, run, o, m, p, c),
      markReplaySpecCoverage: (run, spec, c) => markReplaySpecCoverage(this, run, spec, c),
      waitForTier3Approval: (job, input, signal) => this.tier3Approvals.waitForTier3Approval(job, input, signal),
      postVerificationVerdict: (run, opts) => this.board.postVerificationVerdict(run, opts),
      cancelSiblingTrialsOnConfirmation: (run, stepId, findingId) => { cancelSiblingTrialsForStep(this, run, stepId, null, findingId) },
      recordSpecVerification: (runId, specId, feedback, summary) =>
        this.storage.recordReplaySpecVerification(runId, specId, feedback, summary),
      resolveInlineVerdictRow: (runId, findingRow) => {
        const verdictRow = findingRow ? findFindingRow(this.storage, runId, findingRow.id) : undefined
        return verdictRow
      },
      capabilityVaultFor: runId => this.capabilityVaultFor(runId),
    })
    this.reconPlanner = new ExecReconPlanner({
      ...core, active: this.active, coordinator: this.coordinator,
      buildGrant, projectReposMount: reposMount, completeWorker,
      authorize: job => authorize(this, job),
      currentCoordinator: (runId, task) => currentCoordinator(this, runId, task),
      shouldCoordinatorAnswer: content => this.board.shouldCoordinatorAnswer(content),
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
      authorize: job => authorize(this, job),
      check: job => check(this, job),
      phaseRequestRemaining: run => phaseRequestRemaining(this, run),
      postApprovalCard: (run, aid, input, secrets) => this.board.postApprovalCard(run, aid, input, secrets),
      postApprovalResolution: (run, aid, input) => this.board.postApprovalResolution(run, aid, input),
      registerTimer: (runId, name, timer) => this.ensureRunActor(runId).registerTimer(name, timer),
      scheduleWake: () => this.scheduleWake(),
    })
  }

  // --- Scheduler API & dispatch seams: bodies live in the `orchestration/execution-*` helpers over `this` ---

  start(): Promise<void> { return startExecution(this) }
  stop(): Promise<void> { return stopExecution(this) }
  wake(): void { wakeExecution(this) }
  scheduleWake(): void { scheduleWake(this) }
  safeEvent(runId: string, kind: string, message: string, detail?: Record<string, unknown>): void {
    safeExecutionEvent(this, runId, kind, message, detail)
  }
  /** Return the active `RunActor` for `runId`, if initialized. */
  getRunActor(runId: string): RunActor | undefined { return this.actors.get(runId) }
  ensureRunActor(runOrId: Run | string): RunActor { return ensureRunActor(this, runOrId) }
  /** Spawn a structured async job bound to the run's `RunActor` + `TaskSupervisor`. */
  spawnRunTask<T = void>(
    runId: string, label: string, fn: (signal: AbortSignal) => Promise<T> | T, options?: SpawnTaskOptions,
  ): SupervisedTask<T> {
    return this.ensureRunActor(runId).spawn(label, fn, options)
  }
  /** Run a background action (e.g. subdomain discovery) supervised by `RunActor` + `TaskSupervisor`. */
  runSupervisedBackgroundTask(runId: string, label: string, fn: (signal: AbortSignal) => Promise<void>): Promise<void> {
    return this.spawnRunTask(runId, label, fn).promise.then(() => undefined)
  }
  /** True when `runId` has any tracked in-flight actor task, worker, planner, lane, or drain. */
  isRunTrackedActive(runId: string): boolean { return isExecutionRunTrackedActive(runId, this) }
  scheduleRunDisposal(runId: string, terminalState: TerminalRunActorState, reason: string): Promise<RunDrainReport | null> {
    return scheduleRunDisposal(this, runId, terminalState, reason)
  }
  disposeRun(runId: string, options: RunActorDisposeOptions = {}): Promise<RunDrainReport | null> {
    return disposeRun(this, runId, options)
  }
  /**
   * R7 run-delete disposal (`DeleteExecutionControl.forgetDeletedRun`): drops the per-run state deliberately retained
   * past `disposeRun` — the OOB drain summary.
   * Called by the guarded run/project delete paths once the run's rows are gone; never on a live run.
   */
  forgetDeletedRun(runId: string): void {
    this.lastOobDrain.delete(runId)
  }
  /** The run's live lab target; LabRunner's per-run record is the single source of truth (no shadow copy). */
  getLabTargetHandle(runId: string): LabTargetHandle | undefined { return this.labRunner.getTarget(runId) }
  projectReposMount(projectId: string): { reposDir?: string; mountedRepos: string[] } { return projectReposMount(this, projectId) }
  /** C2-B single authoritative per-run wall-clock reader (see `RunWallClockBudgets.resolve`). */
  runMaxDurationMs(run?: { id: string; maxDurationMs?: number } | null): number { return this.wallClock.resolve(run) }
  /** Return (or lazily create) the single run-scoped Layer-1 DerivedCapabilityVault shared across all workers. */
  capabilityVaultFor(runId: string): DerivedCapabilityVault { return capabilityVaultFor(this, runId) }
  drainPendingOob(runOrId: Pick<Run, 'id'> | string, options: OobDrainOptions = {}): Promise<OobDrainResult> {
    return drainPendingOob(this, runOrId, options)
  }
  scheduleFinalReport(run: Run): void { scheduleFinalReport(this, run) }
  driveVerification(run: Run): void { driveVerification(this, run) }
  /** Live structured per-run token, prompt-cache, cost, stall, rotation & tool-bloat telemetry snapshot. */
  getRunTokenTelemetry(runId: string): RunTelemetryLookup { return lookupRunTokenTelemetry(runId) }

  /** Clear per-run state; the returned promise settles once the run's `RunScope` (fx-2) is LIFO-disposed. */
  cleanupRunState(runId: string, actor?: RunActor): Promise<RunScopeDisposeResult> {
    purgeActiveJobsForRun(this.active, runId, this.claimRegistry)
    this.reconPlanner.clearRunState(runId)
    this.runState.disposeRun(runId, { onDetLeadConsumedIds: ids => { for (const factId of ids) this.detLeadConsumed.delete(factId) } })
    this.budgetTracker.deleteRun(runId)
    this.board.cleanupRun(runId)
    this.personaCustody.release(runId)
    this.broker.disposeRun(runId)
    disposeRunWorkerSessionClones(this, runId)
    deferRunCleanup(runId, 'scoped-browser:release', () => releaseScopedBrowserForRun(this.browser, runId)) // fx-4: awaited in the LIFO scope drain below (no-op if adopted at actor start); per-run contexts only, the shared pool stays warm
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
    this.personaCustody.bind(run.id)
    const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: this.storage.directory })
    custody.registerPersonas(resolvedPersonas)
    if (!this.capabilityVaults.has(run.id)) this.capabilityVaults.set(run.id, custody.vault)
    // v6: every worker (always-on floor lane and agentic specialists alike) gets its own composite
    // session clone. A logout/rotation in one clone can never 401 a sibling worker. A re-grant replaces prior clones.
    disposeWorkerSessionClones(this, job.assignment.id)
    const personas = new Map(
      [...resolvedPersonas.entries()].map(([handle, persona]) => {
        // Run-scoped pool entries only: a clone never attaches to another run's (or an unscoped) session.
        const cloned = cloneWorkerPersona(
          persona,
          job.assignment.id,
          (h, wid) => this.personaAuth.cloneSession(h, wid, run.id),
          h => this.personaAuth.sessions.session(h, run.id),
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
    const allowLocalLab = project.environment === 'local-lab', storage = this.storage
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
      // Same live read as the agentic grant (`buildV9Grant`): recon, inline verify, replay and retest browsers follow
      // a lab app's redirect to its faked vendor host exactly as the session does (`lab-vendor-route.ts`).
      get labVendorRoutes(): LabVendorRoutes {
        return projectLabVendorRoutes(storage, project.id)
      },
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
        if (!authorize(this, job)) return false
        const fresh = this.storage.run(run.id)
        return permittedAtAdmission.has(origin) && permitted(fresh, origin)
      },
      isStateChangeApproved: grantStateChangeApprover(this, job, run, project, allowLocalLab, currentSecrets),
      audit: grantAuditHook(this, job, run, currentSecrets),
    }
    return { grant, secrets, currentSecrets }
  }


  /**
   * Arm the run's outer abort-timer hard stop (the CLI's `--timeout-sec` poll stop, computed at wake) BEFORE waking it:
   * the session deadline and every provider-stall credit are capped inside it, so the engine drains before the stop.
   */
  armRunHardStop(runId: string, hardStop: RunHardStop): void {
    this.runHardStops.set(runId, hardStop)
  }

  // --- Phase 1: Round-0 Threat Model & Initial Baseline Checks ---

  /** Composition-root inputs for `composeRun` (app-lifetime collaborators + this engine's scope/claim/quarantine hooks). */
  private runComposeDeps(
    run: Run, profiles: readonly ResolvedModelProfile[], signal: AbortSignal,
    hardStop?: RunHardStop): Parameters<AppRuntime['composeRun']>[0] {
    return {
      storage: this.storage, broker: this.broker, browser: this.browser,
      personaAuth: this.personaAuth, canaryBroker: this.canaryBroker, backend: this.backend,
      maxDurationMs: this.runMaxDurationMs(run), profiles, signal, permitted,
      ...(this.turnTimeouts ? { turnTimeouts: this.turnTimeouts } : {}),
      ...(hardStop === undefined ? {} : { hardStop }),
      claimLiveAssignment: a => {
        const registry = this.claimRegistry, reportError: typeof this.safeEvent = (id, k, m, d) => this.safeEvent(id, k, m, d)
        const h = claimAssignment(this.storage, { runId: a.runId, assignmentId: a.id, leaseKind: 'investigation', registry, reportError })
        return h ? () => { this.claimRegistry.unregister(a.id, h.lease) } : null
      },
      priorQuarantine: r => this.reconPlanner.transportDeadOrigins(r.id),
    }
  }

  startThreatModel(run: Run, profiles: readonly ResolvedModelProfile[]): void {
    const useV9 = !this.deterministicOnly, controller = new AbortController() // pure v9 owns live runs; `--no-llm` always runs the Recall v10 matrix sweep (the sole `--no-llm` path)
    const task: CoordinatorTask = { controller, goalRevision: run.goalRevision, scopeRevision: run.scopeRevision }
    this.threatModeling.set(run.id, task)
    let spawned: ReturnType<typeof this.spawnRunTask>
    try { spawned = this.spawnRunTask(run.id, useV9 ? 'v9-option7' : 'v10-matrix-nollm', async signal => {
      let hardStop: RunHardStop | undefined // armed by the driver at wake; consumed by this run's one session
      const worldState = openV9RunWorldState(run.id) // run's WireTemplateCatalog registered BEFORE Phase-0 (prepareRunForV9) and adopted by the v9 seam; released on every exit path below
      try { if (useV9) assertV9ModelConfigured(this.storage, run, profiles); await joinScanStartRepoSync(this.storage, run, signal) // fail fast without a model on live runs; REPO-SYNC-DESIGN(a): refresh linked repos + pin scanned HEAD SHAs before discovery
        const prepared = await this.reconPlanner.prepareRunForV9(run, task)
        const concurrency = {
          approvedHosts: () => approvedOriginsSet(run).size,
          mountedRepos: () => this.projectReposMount(run.projectId).mountedRepos.length,
          explicitOverride: this.workerConcurrencyOverride,
        }
        // ONE composition root per run (`RunGraph`) + ONE shared `RunSession`; the mode is only the `TurnSource`.
        this.personaCustody.bind(run.id) // before any persona exchange of the run (in-process seam parity)
        const deps = this.runComposeDeps(run, profiles, signal, (hardStop = this.runHardStops.get(run.id)))
        const graph = this.runtime.composeRun(deps, prepared)
        const source = useV9 ? createLlmTurnSource(concurrency, this.engine) : createNullTurnSource(this.engine)
        await runRunSession(graph, prepared, source)
      } catch (error) {
        if (!currentCoordinator(this, run.id, task)) return
        const msg = redact(error instanceof Error ? error.message : String(error)).slice(0, 300)
        this.storage.transaction(() => {
          const current = this.storage.run(run.id)
          this.storage.setStatus(current, 'failed')
          this.storage.event(run.id, 'threat_model.failed', `Threat modeling failed: ${msg}`)
          this.storage.writeReport(this.storage.run(run.id), true)
        })
      } finally {
        // owner-checked: never evict a resumed successor's task slot or its armed hard stop (run-scoped disposal)
        if (releaseOwnedTaskSlot(this.threatModeling, run.id, task)) this.runHardStops.delete(run.id)
        else if (hardStop !== undefined) releaseOwnedTaskSlot(this.runHardStops, run.id, hardStop)
        releaseV9RunWorldState(run.id, worldState)
        closeUnsettledRun(this.storage, run.id, controller.signal.aborted || signal.aborted)
        this.scheduleWake()
      }
    }, { controller }) } catch (error) {
      // A synchronous spawn fault must free the slot so the next wake retries; the wake's `wakeStep` reports it.
      releaseOwnedTaskSlot(this.threatModeling, run.id, task)
      throw error
    }
    if (!spawned.started) releaseOwnedTaskSlot(this.threatModeling, run.id, task)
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
      approvedOriginsSet,
      buildGrant: (job, r, allowed) => this.buildGrant(job, r, allowed),
      disposeWorkerSessionClones: assignmentId => disposeWorkerSessionClones(this, assignmentId),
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
