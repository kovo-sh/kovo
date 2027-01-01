/**
 * The production coding-swarm engine (`coding-swarm-coordinator`, Council #43 W1 `COUNCIL-43-PERMANENT-ARCH: a`;
 * C47-MWPI W1-S4 fused Universal Root Agent cutover, `FUSE-SOLO-AND-COORDINATOR: a`).
 *
 * The host sends nothing of its own before the Root's Turn 0. A run without a seam LLM port
 * (`--no-llm`) fails closed (`NO_LLM_RETIRED`): there is no deterministic crawl to fall back to. The model then runs:
 *   - ONE continuous Universal Root Agent from Turn 0 (`worker-loop.ts` role `root`, `root-session.ts`) owns the full
 *     read / explore / prove loop (`bash` / `kovo-run` / `kovo-board`), spawning only on its own judgment
 *     (`root-orchestration.ts`: `spawn_worker` area workers up to the live burn-bound `max_children`,
 *     `message_worker`, `finish_scan`); an area worker proves the leads it posts. A tool-less Root turn is never terminal; checkpoint resets (`coordinator.r<n>`); an
 *     accepted `finish_scan` ends the Root session.
 *   - H2: `PassiveRunFactsLedger` emits the host fairness summary at stop (only the operator's `cfg.maxTurns` caps).
 *   - ONE `SwarmBoard`; the Root's brief points at the run-shared plane files; every unconfirmed kernel prove appends one
 *     `outcome: 'rejected'` fact line to `/kovo-shared/confirmed-findings.jsonl` (`recordReject`) for every peer.
 *   - ONE run clock: `RunStopGate` (`run-stop-gate.ts`) arms a reactive timer at the live (stall-credited) deadline;
 *     the post-stop drain is bounded by the registered flush grace, so the stop reason and host summary always commit.
 * LLM turns are metered per role (`coding_swarm.role.*`); a soft provider outage of any session is slept through within the
 * run horizon (`root-provider-outage.ts`); failures fail the run closed as ONE typed `SwarmRunFailedError`.
 */
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import { resolveToolOutputMaxBytes } from '../../core/budgets/run-safety-budgets-llm.ts'
import { createTurnGate } from '../../core/budgets/turn-gate.ts'
import {
  PassiveRunFactsLedger,
  type HostRunTerminalFacts,
} from '../../core/coverage/host-run-telemetry.ts'
import type {
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
  TerminalDisposition,
} from '../../core/ports/kovo-scan-runtime.ts'
import { REPO_TREE_DOC } from '../../discovery/repo-topology.ts'
import { PLAIN_STEP } from '../../observability/turn0-timeline.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import { redact } from '../../redact.ts'
import { leadPacketReader } from './anchor-packet-attach.ts'
import type { SwarmHostFacts } from './swarm-host-facts.ts'
import { renderRootBrief, type RootBriefFacts } from './coordinator-prompts.ts'
import { createGraphqlIntrospectionProbe } from './graphql-introspection-probe.ts'
import { openEngineScratch } from './engine-scratch.ts'
import { recordFrontierConvergence, ROUTE_COVERAGE_FILE } from './root-finish-telemetry.ts'
import { reconcileBoardLedger } from './host-confirmation-boarding.ts'
import { absorbProviderOutages, type RunOutageAccount } from './root-provider-outage.ts'
import { RunRoundLedger, type RunProveTally } from './run-round-ledger.ts'
import { RunSurfaceAdapter } from './seam-surface-adapter.ts'
import { RefusedWriteFrontier, refusedWriteLeadSink } from './refused-write-lead.ts'
import { withRootIdentity } from './seam-worker-identity.ts'
import { planeDeclaredGraphqlOf } from './declared-graphql-surface.ts'
import { planeOpenapiRoutesOf } from './seam-surface.ts'
import {
  RootOrchestrator,
  type OracleClassSplit,
  type RootOrchestrationHost,
} from './root-orchestration.ts'
import { readLiveSourceDirs } from './live-source-dirs.ts'
import { bindOriginLiveness, type OriginLivenessMonitor } from './origin-liveness.ts'
import { authenticatedPersonaSends } from './persona-auth-401-rate.ts'
import { personaExchangeCounts } from './persona-exchange-coverage.ts'
import { bindDroppedCases } from './dropped-cases.ts'
import { bindPersonaAuthNotes, type PersonaAuthNotesBinding } from './persona-auth-notes.ts'
import {
  openSwarmWorkspace,
  sharedWireIndexFile,
  WorkerScratch,
  type SwarmWorkspace,
} from './run-artifacts.ts'
import { classifySwarmRunFailure, SwarmRunFailedError } from './run-failure-settlement.ts'
import { deadShellAtRunEnd } from './shell-health.ts'
import { loopStopReasonOf } from './loop-end-facts.ts'
import {
  engineHorizonKind,
  RunStopGate,
  runStopReason,
  terminalDisposition,
} from './run-stop-gate.ts'
import { servedLeadRowsOf } from './served-lead-rows.ts'
import { assertNever } from './seam-contracts.ts'
import {
  countWireIndexFrames,
  planePath,
  publishRepoTree,
  SharedFactMirror,
} from './shared-plane-surface.ts'
import { SharedReceiptCapsules } from './shared-plane-receipts.ts'
import { buildBoardVaultScrubber, SwarmBoard, WHOLE_TARGET_LEASE_AREA } from './swarm-board.ts'
import { isSwarmNonAuthzOracle } from './swarm-floor.ts'
import { isolatableOutageStatus } from '../live-turn-exhaustion.ts'
import { COORDINATOR_BOARD_ID, SwarmWorkerPool } from './swarm-worker-loop.ts'
import { bindTargetCollapseWatchdog } from './target-collapse-watchdog.ts'
import {
  createSwarmRoleMeter,
  STOP_REASON_COUNTER_PREFIX,
  TERMINAL_DISPOSITION_COUNTER_PREFIX,
  type SwarmRoleCost,
} from './types.ts'
import { createSwarmRunLedger, runMinimalCodingWorker } from './worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  MinimalWorkerStopReason,
  SwarmLlmPort,
  SwarmRunLedger,
} from './worker-loop.ts'

export const CODING_SWARM_COORDINATOR_ID = 'coding-swarm-coordinator'
const HOST_ID = 'host'
/** The failure of a run bound without an LLM port. */
const NO_LLM_RETIRED =
  'NO_LLM_RETIRED: --no-llm has no engine path (the pre-LLM deterministic crawl was removed); bind a model profile.'
/** The Root's worker / board / conversation id (its role-meter family: `coordinator`, `coordinator.r<n>`). */
const ROOT_ID = COORDINATOR_BOARD_ID
/** The Root's area label: the whole authorized target (sub-workers take sub-areas). */
const ROOT_AREA = WHOLE_TARGET_LEASE_AREA

/** The engine result with the measured per-role LLM cost of the run. */
export type CoordinatorEngineResult = KovoEngineResult &
  Pick<
    SwarmRoleCost,
    | 'coordinatorSpendUsd'
    | 'workerSpendUsd'
    | 'coordinatorCachedInputShare'
    | 'workerCachedInputShare'
  >

type Counter = (name: string, delta?: number) => void

interface AgenticContext {
  readonly srt: MinimalSwarmRuntime
  readonly cfg: KovoEngineConfig
  readonly llm: SwarmLlmPort
  /** The run's one board (Root, sub-workers). */
  readonly board: SwarmBoard
  readonly ledger: SwarmRunLedger
  /** The run's one surface-ledger adapter, fed by the hop tap since the run opened. */
  readonly routeLedger: RunSurfaceAdapter
  readonly gate: RunStopGate
  readonly failures: unknown[]
  /** The target origin's broker-fed liveness: relabels unconfirmed proves `infra_unavailable` once lost. */
  readonly liveness: OriginLivenessMonitor
  readonly counter: Counter
  readonly now: () => number
  /** Every non-dry-run kernel prove of the Root or a sub-worker. */
  readonly provesRun: RunProveTally
  /** Refused shared-explore writes no isolated round has sent since. */
  readonly refusedWrites: RefusedWriteFrontier
  /** Settlement facts the agentic phase measures before its scratch is released (read by the host summary). */
  readonly settlement: { wireIndexFrames: number }
  /** Tells the run timeline that the loop is over (observes only); the gate's first trip may already have. */
  readonly loopOver: () => void
  /** The board's durable `shared-facts.jsonl` mirror, bound to the run plane once the Root's scratch exists. */
  readonly factMirror: SharedFactMirror
  /** The board's scrubbed `receipts/<id>.json` + `confirmed-findings.jsonl` writer, bound with the fact mirror. */
  readonly receiptCapsules: SharedReceiptCapsules
}

/** What the Root's brief needs beyond the run context. */
interface RootBriefInput {
  readonly ctx: AgenticContext
  readonly scratch: WorkerScratch
  readonly maxChildren: number
}

/**
 * The Root's brief: source mount, sub-worker topology and the run-shared plane file pointers, rendered
 * ONCE here, so every checkpoint reset re-delivers it verbatim. F3: a run whose advisory `/surface/` projection
 * holds zero templates is a degraded advisory stage (`session.advisory_stage.degraded`).
 */
function renderRootBriefFor(i: RootBriefInput): string {
  const { srt, cfg } = i.ctx
  const plane = i.scratch.shared
  const { rootBrief, files } = srt.timeline
  const projection = rootBrief.trace({
    ...PLAIN_STEP,
    atom: { kind: 'surface_snapshot_read' },
    run: () => srt.surface.read(),
    succeeded: () => ({ kind: 'surface_snapshot_read' }),
  })
  if ((projection?.templates ?? []).length === 0)
    srt.telemetry.recordCounter('session.advisory_stage.degraded', 1)
  const repoTree = projection?.repoTree ?? null
  if (repoTree !== null)
    rootBrief.trace({
      ...PLAIN_STEP,
      atom: { kind: 'brief_repo_tree_published' },
      run: () => publishRepoTree(plane, repoTree),
      succeeded: () => ({
        kind: 'brief_repo_tree_published',
        files: files(plane.hostDir, [REPO_TREE_DOC]),
      }),
    })
  const facts: RootBriefFacts = {
    target: cfg.target,
    maxChildren: i.maxChildren,
    wireIndex: { path: planePath(plane, WIRE_INDEX_FILE) },
    ...(cfg.focusReport ? { focusReport: cfg.focusReport } : {}),
    ...(cfg.focusEndpoints ? { focusEndpoints: cfg.focusEndpoints } : {}),
  }
  return rootBrief.trace({
    ...PLAIN_STEP,
    atom: { kind: 'brief_rendered' },
    run: () => renderRootBrief(facts),
    succeeded: brief => ({ kind: 'brief_rendered', text: redact(brief, srt.vaultSecrets()) }),
  })
}

/** Per-oracle confirmations split by the shared non-AuthZ classifier (footer facts and the engine result). */
function oracleClassSplit(byOracle: Readonly<Record<string, number>>): OracleClassSplit {
  let authz = 0
  let nonAuthz = 0
  for (const [oracle, n] of Object.entries(byOracle))
    if (isSwarmNonAuthzOracle(oracle)) nonAuthz += n
    else authz += n
  return { authz, nonAuthz }
}

/** How the agentic phase ended: the Root's accepted disposition and its loop exit (`null` = the Root never ran). */
interface AgenticOutcome {
  readonly accepted: TerminalDisposition | null
  readonly rootExit: MinimalWorkerStopReason | null
}

/** The run's source checkout, or a throw: no agent starts without one. */
function sourceRootOf({ repo }: MinimalSwarmRuntime): string {
  if (repo === null) throw new Error('coding swarm: the run has no source checkout')
  return repo.rootDir
}

/**
 * Agentic phase: ONE Universal Root Agent from Turn 0 (the shared worker loop, role `root`) over the run's
 * `RootOrchestrator` + sub-worker pool, inside a run-scoped scratch root. Returns the Root's disposition + exit.
 */
async function runAgentic(ctx: AgenticContext): Promise<AgenticOutcome> {
  const { srt, cfg, llm, gate, counter } = ctx
  const repoRoot = sourceRootOf(srt)
  const contextWindow = resolveProfileContextWindow({
    model: llm.model,
    ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
  })
  counter(`seam.horizon.${engineHorizonKind(cfg)}`)
  // Live read: on the live seam `cfg.deadlineMs` moves with every credited provider stall (one run clock).
  const deadlineMs = (): number | null => cfg.deadlineMs ?? null
  const { timeline } = srt
  const engineScratch = await openEngineScratch(
    CODING_SWARM_COORDINATOR_ID,
    srt.runScratchDir ?? null,
    timeline.workspace,
  )
  const { root: scratchRoot, hostPlane } = engineScratch
  let pool: SwarmWorkerPool | null = null
  let workspace: SwarmWorkspace | undefined
  let wireIndexFile: string | null = null
  let settleIntrospection = async (): Promise<void> => {} // bound with the round ledger
  let closeCoverage = async (): Promise<void> => {} // bound with the run plane
  let disposeRoot = (): void => {} // bound with the orchestrator
  try {
    const admitTurn = createTurnGate({
      ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
      withinBudget: () => gate.open(),
      onTurnBudget: () => gate.stop('turn_budget'),
    })
    const { routeLedger, refusedWrites } = ctx
    const { sourceRoutes } = ctx.ledger
    const liveSourceDirs = readLiveSourceDirs(repoRoot, counter)
    const rounds = new RunRoundLedger({
      srt,
      liveness: ctx.liveness,
      routeLedger,
      receiptCapsules: ctx.receiptCapsules,
      refusedWrites,
      provesRun: ctx.provesRun,
      counter,
      anchoredDirs: () => sourceRoutes.anchoredDirs(),
      liveSourceDirs: () => liveSourceDirs,
      wireIndexFile: () => wireIndexFile,
      spillRouteCoverage: () => orchestrator.flushRouteCoverage(),
    })
    routeLedger.bindIntrospection(
      createGraphqlIntrospectionProbe({
        binding: srt.hostPassiveIntrospect,
        fold: answer => {
          const recorded = routeLedger.foldHostIntrospection(answer)
          if (recorded > 0) orchestrator.spillRouteCoverage() // the round that opened it has already written its own
          return recorded
        },
        counter,
      }),
    )
    settleIntrospection = () => rounds.settleIntrospection()
    const art = rounds.runtimeFor(ROOT_ID)
    const toolOutputMaxBytes = resolveToolOutputMaxBytes(contextWindow)
    const failRun = (err: unknown): void => {
      ctx.failures.push(err)
      gate.stop('worker_failed')
    }
    // One outage account for the Root and every sub-worker; each session waits on its own stop signal.
    const outage: RunOutageAccount = {
      withinBudget: () => gate.withinBudget(),
      beginStall: () => orchestrator.beginStall(),
    }
    const p = new SwarmWorkerPool({
      rt: art,
      llm,
      board: ctx.board,
      refusedWrites,
      ledger: ctx.ledger,
      target: cfg.target,
      sessionPrefix: srt.runId,
      signal: gate.signal,
      admitTurn,
      budgetUsd: cfg.budgetUsd,
      deadlineMs,
      outage,
      contextWindow,
      toolOutputMaxBytes,
      scratchRoot,
      counter,
      failRun,
    })
    pool = p
    const orchestrator = new RootOrchestrator({
      cfg,
      board: ctx.board,
      rootId: ROOT_ID,
      hostMemory: () => srt.hostMemory(),
      leadPacket: leadPacketReader(sourceRoutes, toolOutputMaxBytes, counter),
      now: ctx.now,
      host: {
        launch: spec => p.launch(spec),
        isRunning: id => p.isRunning(id),
        stopWorker: (id, reason) => p.stop(id, reason),
        activeChildren: () => p.busy,
        workerLeases: () => p.workerLeases(),
        labCopy: () => srt.labCopy(),
        uncollectedReports: () => p.uncollected,
        provesRun: () => ({ authz: ctx.provesRun.authz, nonAuthz: ctx.provesRun.nonAuthz }),
        // The ledger's per-oracle tally equals the board's receipts (`reconcile` fails the run otherwise).
        confirmed: () => oracleClassSplit(ctx.ledger.confirmedByOracle),
        unresolvedTransportErrorProves: () => rounds.transportErrors.unresolved(),
        repeatedRejectClasses: () => rounds.rejects.repeated(),
        proveRejects: () => rounds.rejects.facts(),
        forbiddenShare: () => ({ forbidden: ctx.ledger.sends403, sends: ctx.ledger.sends }),
        authenticatedPersonaSends: () =>
          authenticatedPersonaSends(ctx.ledger.sendsByPersona, srt.personas),
        personaExchanges: () => personaExchangeCounts(ctx.ledger.sendsByPersona, srt.personas),
        refusedWrites: () => refusedWrites.rows(),
        anchoredDirs: () => sourceRoutes.anchoredDirs(),
        liveSourceDirs: () => liveSourceDirs,
        surfaceTally: () => routeLedger.tally(),
        servedLeads: open =>
          servedLeadRowsOf(
            open,
            seq => sourceRoutes.isAnchoredLead(seq),
            () => srt.surfaceLedger.snapshot(),
          ),
        routeCoverage: () => rounds.routeCoverage(),
        spendUsd: () => srt.telemetry.spendUsd(),
        mainPartMoney: () => srt.telemetry.mainPartMoney(),
        elapsedSec: () => srt.telemetry.elapsedSec(),
        counter,
      },
    })
    orchestrator.bindWorkerEvents(p.events)
    disposeRoot = () => orchestrator.dispose()
    srt.forkWaits.bind(() => orchestrator.beginStall())
    const { maxChildren, source } = orchestrator.topology
    counter(`root.topology.${source}`)
    counter('root.max_children', maxChildren)
    try {
      workspace = await openSwarmWorkspace(srt.workspaces, ROOT_ID, gate.signal)
    } catch (err) {
      // A run stopped mid-provisioning (upstream abort / budget / deadline) is a clean stop, not an engine failure.
      if (!gate.signal.aborted) throw err
      counter('agentic.skipped_stopped')
      return { accepted: null, rootExit: null }
    }
    const scratchDir = workspace?.scratchDir ?? join(scratchRoot, ROOT_ID)
    const makeScratchDir = () => mkdir(scratchDir, { recursive: true })
    // A provisioned workspace came with the Root's folder (`seam-workspace.ts` recorded it).
    if (workspace) await makeScratchDir()
    else
      await timeline.workspace.trace({
        ...PLAIN_STEP,
        atom: { kind: 'root_folder_created' },
        run: makeScratchDir,
        succeeded: () => ({ kind: 'root_folder_created' }),
      })
    const scratch = new WorkerScratch(scratchDir, workspace, hostPlane)
    wireIndexFile = sharedWireIndexFile(scratch.shared)
    const spillRouteCoverage = () => orchestrator.spillRouteCoverage()
    timeline.workspace.trace({
      ...PLAIN_STEP,
      atom: { kind: 'root_bound_to_shared' },
      run: () => {
        ctx.factMirror.bindPlane(scratch.shared)
        ctx.receiptCapsules.bindPlane(scratch.shared)
        sourceRoutes.bind({ repoRoot, plane: scratch.shared, routeLedger, spillRouteCoverage })
        orchestrator.bindSharedPlane(scratch.shared) // `finish_scan` spills `/kovo-shared/finish-facts.json`
      },
      succeeded: () => ({ kind: 'root_bound_to_shared' }),
    })
    closeCoverage = () => orchestrator.closeRouteCoverage()
    timeline.surface.trace({
      ...PLAIN_STEP,
      atom: { kind: 'coverage_ledger_loaded' },
      run: () => {
        const declared = planeOpenapiRoutesOf(scratch.shared.hostDir)
        routeLedger.seedDeclaredRoutes(declared) // raw coverage only
        routeLedger.seedDeclaredGraphql(planeDeclaredGraphqlOf(scratch.shared.hostDir))
        routeLedger.seedServedSpecDocuments(srt.phase0SpecDocuments)
        return declared.length
      },
      succeeded: routeCount => ({ kind: 'coverage_ledger_loaded', routeCount }),
    })
    // `route-coverage.json` carries the declared-spec operations from turn 0.
    await timeline.surface.trace({
      ...PLAIN_STEP,
      atom: { kind: 'route_coverage_written' },
      run: () => orchestrator.flushRouteCoverage(),
      succeeded: () => ({
        kind: 'route_coverage_written',
        files: timeline.files(scratch.shared.hostDir, [ROUTE_COVERAGE_FILE]),
      }),
    })
    const brief = renderRootBriefFor({ ctx, scratch, maxChildren })
    let rootExit: MinimalWorkerStopReason | null = null
    // ONE continuous Root session on the Root's workspace: it ends on its accepted `finish_scan` or the run's stop.
    const runRootWave = async (
      workerId: string,
      waveBrief: string,
      ws: SwarmWorkspace | undefined,
      dir: string,
    ) => {
      const refused = refusedWriteLeadSink(ctx.board, refusedWrites, workerId, counter)
      const root = await runMinimalCodingWorker({
        rt: withRootIdentity(art, workerId, refused),
        // A soft provider outage is slept through within the run horizon; anything else still throws (`root_failed`).
        llm: absorbProviderOutages(llm, {
          ...outage,
          owner: 'root',
          signal: gate.signal,
          deadlineMs,
          runtime: srt.hostRuntime,
          counter,
        }),
        board: ctx.board,
        ledger: ctx.ledger,
        workerId,
        area: ROOT_AREA,
        target: cfg.target,
        role: { kind: 'root', orchestrator, brief: waveBrief },
        sessionId: `${srt.runId}:${workerId}`,
        scratchDir: dir,
        executionPlane: ws
          ? { kind: 'workspace', workspace: ws }
          : { kind: 'host_only', hostPlane },
        signal: gate.signal,
        admitTurn,
        runway: { kind: 'bounded', budgetUsd: cfg.budgetUsd, deadlineMs },
        contextWindow,
        toolOutputMaxBytes,
      })
      counter(`root.stop.${root.stopReason}`)
      return root.stopReason
    }
    try {
      rootExit = await runRootWave(ROOT_ID, brief, workspace, scratchDir)
      ctx.loopOver()
    } catch (err) {
      ctx.loopOver()
      // A Root throw (non-provider, hard / unabsorbable outage) fails the run closed. A soft provider outage first drains
      // the children still proving on healthy profiles while the gate stays open (horizon-bounded: the deadline trips it).
      ctx.failures.push(err)
      if (isolatableOutageStatus(err) !== null) {
        counter('root.provider_outage.drain_children', p.busy)
        await p.drain()
      }
      gate.stop('root_failed')
    }
    await p.drain()
    // The Root's next call no longer fitted the USD budget (its children, with smaller ones, went on until here).
    if (rootExit === 'budget' && gate.open()) gate.stop('usd_budget')
    return { accepted: orchestrator.disposition, rootExit }
  } catch (err) {
    gate.stop('engine_error') // never leave sub-workers running behind a propagating failure
    throw err
  } finally {
    // Bounded once stopped: a wedged child is abandoned after the registered flush grace (`SwarmWorkerPool.drain`).
    try {
      await pool?.drain()
      pool?.dispose()
      disposeRoot()
      // A round an abandoned child left behind still settles on the ledgers, the board and the scratch below.
      await settleOpenRounds(ctx)
      await settleIntrospection()
      // The run's last coverage totals: the drained proves are in.
      await closeCoverage().catch(() => counter('prove.projection_failed.route_coverage'))
      // The run-shared wire index after every scout round (read before the scratch / workspace is released).
      if (wireIndexFile !== null)
        ctx.settlement.wireIndexFrames = await countWireIndexFrames([wireIndexFile])
    } finally {
      await workspace?.release()
      await engineScratch.release()
    }
  }
}

/**
 * Refuse new kernel rounds and join the ones still in flight, before anything they settle on is read or released. A
 * failed drain fails the run closed, but never costs the teardown behind it.
 */
async function settleOpenRounds({ srt, failures, counter }: AgenticContext): Promise<void> {
  try {
    await srt.kernel.drainProofs()
  } catch (err) {
    counter('kernel.drain_failed')
    failures.push(err)
  }
}

/** The engine's terminal facts for the host summary (a ledger read failure propagates to the summary's guard). */
function terminalFacts(
  provesRun: { readonly authz: number; readonly nonAuthz: number },
  routeLedger: RunSurfaceAdapter,
  refused: RefusedWriteFrontier,
  authNotes: PersonaAuthNotesBinding,
  settlement: { readonly wireIndexFrames: number },
): HostRunTerminalFacts {
  return {
    provesAuthz: provesRun.authz,
    provesNonAuthz: provesRun.nonAuthz,
    refusedWritesOpen: refused.rows().length,
    unsentOperations: routeLedger.tally().unsent,
    personaAuthDegradedActive: authNotes.degradedActive(),
    wireIndexFrames: settlement.wireIndexFrames,
  }
}

/**
 * Bind the board's REQUIRED fact plane: the exact-value vault scrubber (in memory) + the redacting durable mirror, both
 * over the run's live vault values (`SwarmHostFacts.vaultSecrets`; `board.vault_scrubber_exact_values` counts them at
 * bind). The disk mirror additionally applies full `redact()`.
 */
function bindBoardFactPlane(
  board: SwarmBoard,
  secrets: SwarmHostFacts['vaultSecrets'],
  counter: Counter,
): SharedFactMirror {
  const mirror = new SharedFactMirror(secrets)
  const scrubber = buildBoardVaultScrubber(secrets)
  board.bindFactPlane({ scrubber, count: counter, mirror: fact => mirror.append(fact) })
  return mirror
}

/** Bind the board's receipt plane over the same vault values (the seam publishes host proofs by run id). */
function bindBoardReceiptPlane(
  board: SwarmBoard,
  runId: string,
  secrets: SwarmHostFacts['vaultSecrets'],
  counter: Counter,
) {
  const capsules = new SharedReceiptCapsules({ runId, secrets, count: counter })
  board.bindReceiptPlane(capsules)
  return capsules
}

async function runCodingSwarmCoordinator(
  hostRt: KovoScanRuntime,
  cfg: KovoEngineConfig,
): Promise<CoordinatorEngineResult> {
  const now = hostRt.hostRuntime.wallNow
  const facts = new PassiveRunFactsLedger()
  const observed = facts.observeRuntime(hostRt) as MinimalSwarmRuntime
  // The seam entry's port is already metered by the meter it threads; a standalone run meters its own.
  const roleMeter = observed.roleMeter ?? createSwarmRoleMeter()
  const served = observed.llm ?? null
  const llm = served === null || observed.roleMeter ? served : roleMeter.wrap(served)
  const counter: Counter = (name, delta = 1) =>
    hostRt.telemetry.recordCounter(`coding_swarm.${name}`, delta)
  const board = new SwarmBoard()
  const vaultSecrets = () => observed.vaultSecrets()
  const factMirror = bindBoardFactPlane(board, vaultSecrets, counter)
  const receiptCapsules = bindBoardReceiptPlane(board, observed.runId, vaultSecrets, counter)
  // Every explore round feeds the `target_surface_collapsed` raw fact (Root footer + board fact).
  const collapse = bindTargetCollapseWatchdog(cfg.target, board, HOST_ID, counter)
  const gate = new RunStopGate(hostRt, cfg)
  const srt: MinimalSwarmRuntime = gate.observe(collapse.observe({ ...observed, llm }))
  const { end: loopEnd } = srt.loopTimeline
  const loopOver = () =>
    loopEnd.began({
      scrub: text => redact(text, vaultSecrets()),
      openProofs: () => gate.proofs.now(),
    })
  gate.onFirstTrip(loopOver)
  facts.observeBoard(board)
  const authNotes = bindPersonaAuthNotes(srt, board, counter)
  const unbindDropped = bindDroppedCases(srt.runId, board, HOST_ID, text =>
    redact(text, vaultSecrets()),
  )
  const ledger = createSwarmRunLedger()
  // C98 M1a + Flash W1: every hop and explore round of the run lands in the run's ONE surface ledger; each bound,
  // unretired anomaly is counted once by kind and bars a source-only acquittal on its route. None is posted to the board.
  const sources = ledger.sourceRoutes
  const routeLedger = new RunSurfaceAdapter({
    target: cfg.target,
    ledger: srt.surfaceLedger,
    counter,
    personas: srt.personas ?? [],
    onAnomaly: a => {
      counter(`wire_anomaly.${a.kind}`)
      board.leads.observeAnomaly(a)
    },
  })
  routeLedger.bindAllowedOrigins(srt.allowedOrigins, srt.uncoveredOrigins)
  board.leads.bindDeclaredVariants(srt.surfaceLedger)
  const untapHops = srt.hopTap.subscribe((hop, sent) => {
    routeLedger.recordHop(hop)
    routeLedger.recordSentParams(hop, sent)
  })
  const failures: unknown[] = []
  const liveness = bindOriginLiveness({
    runId: srt.runId,
    target: cfg.target,
    board,
    hostId: HOST_ID,
    stop: () => gate.stop('origin_liveness_lost'), // the only stop the monitor issues (all origins lost)
    fail: err => failures.push(err),
    counter,
  })
  const upstreamAbort = () => gate.stop('upstream_aborted')
  if (cfg.signal?.aborted) upstreamAbort()
  else cfg.signal?.addEventListener('abort', upstreamAbort, { once: true })
  const provesRun: RunProveTally = { authz: 0, nonAuthz: 0, refusedUnsent: 0 }
  const refusedWrites = new RefusedWriteFrontier()
  const settlement = { wireIndexFrames: 0 }
  let bodyCompleted = false
  let summaryError: unknown = null
  let agentic: AgenticOutcome | null = null
  let failure: { readonly error: unknown } | null = null
  try {
    if (llm === null) {
      counter('no_llm_retired')
      failures.push(new Error(NO_LLM_RETIRED))
      gate.stop('engine_error')
    } else if (!gate.open()) {
      // Stopped before the Root (pre-aborted upstream, exhausted budget / deadline).
      counter('agentic.skipped_stopped')
    } else {
      const shared = { srt, cfg, llm, board, ledger, gate, failures, counter, now }
      const live = {
        routeLedger,
        liveness: liveness.monitor,
        factMirror,
        receiptCapsules,
        refusedWrites,
      }
      agentic = await runAgentic({ ...shared, ...live, provesRun, settlement, loopOver })
    }
    counter('contracts.checked')
    try {
      reconcileBoardLedger(board, ledger)
    } catch (err) {
      failures.push(err) // reported with every other failure of the run
    }
    // `INFRA-GUARD: a`: zero / near-zero worker shell success fails the run closed (`infra_dead_shell`).
    const deadShell = deadShellAtRunEnd(ledger.shell)
    if (deadShell !== null) failures.push(deadShell)
    bodyCompleted = true
    if (failures.length > 0) {
      const progress = {
        provesRun: provesRun.authz + provesRun.nonAuthz + provesRun.refusedUnsent,
        confirmed: board.confirmedCount,
      }
      const settlement = classifySwarmRunFailure(failures, progress)
      counter(`run_failure.${settlement.kind}`)
      throw new SwarmRunFailedError(failures, settlement, CODING_SWARM_COORDINATOR_ID)
    }
  } catch (error) {
    failure = { error }
    throw error
  } finally {
    cfg.signal?.removeEventListener('abort', upstreamAbort)
    // ONE stop reason on every exit path: the gate's first trip, else how the body ended.
    const failed = !bodyCompleted || failures.length > 0
    const stopReason = runStopReason(gate.first, failed, agentic)
    hostRt.telemetry.recordCounter(`${STOP_REASON_COUNTER_PREFIX}${stopReason}`)
    const disposition = terminalDisposition(agentic?.accepted ?? null, gate.first)
    hostRt.telemetry.recordCounter(`${TERMINAL_DISPOSITION_COUNTER_PREFIX}${disposition}`, 1)
    loopOver()
    loopEnd.stopReason({
      reason: loopStopReasonOf(stopReason),
      failure,
      unsettled: () =>
        board.leads.unsettledRows().map(({ lead: { seq, route } }) => ({ seq, route })),
    })
    gate.dispose() // teardown, never a trip (no `stop_gate.run_end`)
    // The host summary runs BEFORE the transcript flush, so a flush error never skips it (or the cleanup below).
    try {
      const terminal = terminalFacts(provesRun, routeLedger, refusedWrites, authNotes, settlement)
      facts.emitHostSummary(hostRt.telemetry, {
        distinct2xxOps: ledger.ok2xxOps.size,
        stopReason,
        terminal,
      })
      recordFrontierConvergence(srt, (name, n) => hostRt.telemetry.recordCounter(name, n))
    } catch (err) {
      counter('host_summary.emit_failed')
      summaryError = err
    }
    try {
      await hostRt.transcript.flush()
    } finally {
      untapHops()
      unbindDropped()
      liveness.unbind()
      authNotes.unbind()
      collapse.dispose()
      factMirror.dispose()
      receiptCapsules.dispose()
      sources.dispose()
      board.dispose()
    }
  }
  // A summary failure on an otherwise clean exit fails the run closed (a body failure already propagated above).
  if (summaryError !== null) throw summaryError
  const role = roleMeter.snapshot()
  const b = role.roleBreakdown
  counter('role.coordinator_calls', b.coordinatorCalls)
  counter('role.worker_calls', b.workerCalls)
  counter('role.coordinator_spend_micro_usd', Math.round(b.coordinatorUsd * 1e6))
  counter('role.worker_spend_micro_usd', Math.round(b.workerUsd * 1e6))
  const split = oracleClassSplit(ledger.confirmedByOracle)
  return {
    engineId: CODING_SWARM_COORDINATOR_ID,
    target: cfg.target,
    confirmedCount: split.authz + split.nonAuthz,
    nonAuthzConfirmedCount: split.nonAuthz,
    confirmedByOracle: { ...ledger.confirmedByOracle },
    distinct2xxOps: ledger.ok2xxOps.size,
    twoXxRate: ledger.sends > 0 ? ledger.sends2xx / ledger.sends : 0,
    turnsUsed: ledger.turns,
    spendUsd: hostRt.telemetry.spendUsd(),
    elapsedSec: hostRt.telemetry.elapsedSec(),
    coordinatorSpendUsd: role.coordinatorSpendUsd,
    workerSpendUsd: role.workerSpendUsd,
    coordinatorCachedInputShare: role.coordinatorCachedInputShare,
    workerCachedInputShare: role.workerCachedInputShare,
  }
}

/** The production coding-swarm engine: the Universal Root Agent + sub-workers (arena alias `coordinator`). */
export const codingSwarmEngine: KovoEngine = Object.freeze<KovoEngine>({
  id: CODING_SWARM_COORDINATOR_ID,
  run: runCodingSwarmCoordinator,
})
