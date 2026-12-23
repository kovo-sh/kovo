/**
 * The production coding-swarm engine (`coding-swarm-coordinator`, Council #43 W1 `COUNCIL-43-PERMANENT-ARCH: a`;
 * C47-MWPI W1-S4 fused Universal Root Agent cutover, `FUSE-SOLO-AND-COORDINATOR: a`).
 *
 * Mode parity: the shared deterministic floor (`runSwarmDeterministicFloor`) runs FIRST in both `--no-llm` and agentic
 * mode into the same run ledger (its kernel confirmations land on the board, cited, never re-proved). The `$0`
 * seeded-session preflight (`personaAuthPreflight`) then fails the run `PERSONA_AUTH_UNHEALTHY_PREFLIGHT` before any
 * LLM turn when broker custody reports every authenticated persona `degraded` (or, Residual Heuristic (Debt), every
 * one was answered 401 on every floor send). Once it passes, the depth-0 landing browser / bundle seed
 * (`runDepthZeroBrowserBootstrap`) starts: concurrently with Root Turn 0 in agentic mode, awaited in `--no-llm` mode,
 * and settled before any shared-plane / board teardown on every exit path. `--focus-report` (`cfg.focusReport`) swaps
 * the floor crawl for one GET per persona and skips the seed (`focus-report-boot.ts`). A bound model then runs on top:
 *   - ONE continuous Universal Root Agent from Turn 0 (`worker-loop.ts` role `root`, `root-session.ts`) owns the full
 *     read / explore / prove loop (`bash` / `kovo-run` / `kovo-board`), spawning only on its own judgment
 *     (`root-orchestration.ts`: `spawn_worker` up to the live burn-bound `max_children`, `wait_for_workers`,
 *     `message_worker`, `finish_scan`). A tool-less Root turn is never terminal; checkpoint resets (`coordinator.r<n>`);
 *     an accepted `finish_scan` ends the Root session.
 *   - H2: `PassiveRunFactsLedger` emits the host fairness summary at stop (only the operator's `cfg.maxTurns` caps).
 *   - ONE `SwarmBoard`; the Root's brief inlines the byte-bounded Turn-0 orientation card (raw host facts: personas +
 *     planted counts, observed routes, white-box structure / kovo-graph); every unconfirmed kernel prove appends one
 *     `outcome: 'rejected'` fact line to `/kovo-shared/confirmed-findings.jsonl` (`recordReject`) for every peer.
 *   - ONE run clock: `RunStopGate` (`run-stop-gate.ts`) arms a reactive timer at the live (stall-credited) deadline;
 *     the post-stop drain is bounded by the registered flush grace, so the stop reason and host summary always commit.
 * LLM turns are metered per role (`coding_swarm.role.*`); a soft Root provider outage is slept through within the run
 * horizon (`root-provider-outage.ts`); failures fail the run closed as ONE typed `SwarmRunFailedError`.
 */
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import { originBootFactsOf } from '../../boundary/transport/origin-recovery-probe.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  resolveToolOutputMaxBytes,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import { createTurnGate, createTurnProgress } from '../../core/budgets/turn-gate.ts'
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
import { ensureRunScratchRoot } from '../../core/scratch/run-scratch-root.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import type { NamedSecret } from '../../redact.ts'
import { renderRootBrief } from './coordinator-prompts.ts'
import { boardFloorConfirmations, reconcileBoardLedger } from './host-confirmation-boarding.ts'
import { runFocusReportAuthPreflight } from './focus-report-boot.ts'
import { absorbRootProviderOutages } from './root-provider-outage.ts'
import {
  ProveRejectTally,
  ProveTransportErrorLedger,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import { RoundProjections } from './round-projections.ts'
import { ProveThrashTally } from './root-route-probe-coverage.ts'
import { foldExploreRound } from './kovo-run-diff.ts'
import { SwarmRouteLedger } from './swarm-route-ledger.ts'
import { mountSpecProbePortOf } from './served-openapi-ops.ts'
import { bootMountEvidenceOf } from './boot-mount-evidence.ts'
import { exploreExchangesHostDir } from '../../verify/coding-prove/prove-explore.ts'
import { postWireFactLead } from './source-leads.ts'
import { proveDispositionOf, settledOracleOf } from './prove-rejection-disposition.ts'
import {
  coverageFactsOf,
  UNTRACKED_COVERAGE_FACTS,
  untrackedCoverageFacts,
  withRefusedWriteFrontier,
  type CoverageFacts,
} from './root-coverage-frontier.ts'
import { RefusedWriteFrontier, refusedWriteLeadSink } from './refused-write-lead.ts'
import { callerWorkerIdOf, roundCancelOf, withRootIdentity } from './seam-worker-identity.ts'
import { planeOpenapiRoutesOf } from './seam-surface.ts'
import {
  RootOrchestrator,
  type OracleClassSplit,
  type RootOrchestrationHost,
} from './root-orchestration.ts'
import { bindOriginLiveness, type OriginLivenessMonitor } from './origin-liveness.ts'
import { authenticatedPersonaSends } from './persona-auth-401-rate.ts'
import { personaExchangeCounts } from './persona-exchange-coverage.ts'
import { bindPersonaAuthNotes, type PersonaAuthNotesBinding } from './persona-auth-notes.ts'
import { sharedWireIndexFile, WorkerScratch, type SwarmWorkspace } from './run-artifacts.ts'
import { classifySwarmRunFailure, SwarmRunFailedError } from './run-failure-settlement.ts'
import { deadShellAtRunEnd } from './shell-health.ts'
import {
  engineHorizonKind,
  personaAuthPreflight,
  personaAuthPreflightError,
  RunStopGate,
  runStopReason,
  terminalDisposition,
} from './run-stop-gate.ts'
import { assertNever, type TargetMode } from './seam-contracts.ts'
import {
  buildRootOrientationCard,
  countWireIndexFrames,
  observedSurfaceLines,
  planePath,
  publishRepoTree,
  SharedFactMirror,
} from './shared-plane-surface.ts'
import { rejectedProveOf, SharedReceiptCapsules } from './shared-plane-receipts.ts'
import { buildBoardVaultScrubber, SwarmBoard, WHOLE_TARGET_LEASE_AREA } from './swarm-board.ts'
import {
  floorSummaryFact,
  isSwarmNonAuthzOracle,
  runDepthZeroBrowserBootstrap,
  runSwarmDeterministicFloor,
  swarmFloorPersonasOf,
} from './swarm-floor.ts'
import {
  COORDINATOR_BOARD_ID,
  isolatableOutageStatus,
  SwarmWorkerPool,
} from './swarm-worker-loop.ts'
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
const FLOOR_ID = 'floor'
const HOST_ID = 'host'
/** The Root's worker / board / conversation id (its role-meter family: `coordinator`, `coordinator.r<n>`). */
const ROOT_ID = COORDINATOR_BOARD_ID
/** The Root's area label: the whole authorized target (it holds no lease; sub-workers lease sub-areas). */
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

function targetModeOf(rt: MinimalSwarmRuntime, target: string): TargetMode {
  return rt.repo
    ? { kind: 'whitebox', repoRoot: rt.repo.rootDir, liveBaseUrl: target }
    : { kind: 'blackbox', liveBaseUrl: target }
}

interface AgenticContext {
  readonly srt: MinimalSwarmRuntime
  readonly cfg: KovoEngineConfig
  readonly llm: SwarmLlmPort
  /** The run's one board (floor, Root, sub-workers). */
  readonly board: SwarmBoard
  readonly ledger: SwarmRunLedger
  /** The run's one route ledger, fed by the hop tap since before the floor's first GET. */
  readonly routeLedger: SwarmRouteLedger
  readonly gate: RunStopGate
  readonly failures: unknown[]
  readonly floorSummary: string
  /** The target origin's broker-fed liveness: relabels unconfirmed proves `infra_unavailable` once lost. */
  readonly liveness: OriginLivenessMonitor
  readonly counter: Counter
  readonly now: () => number
  /** Every non-dry-run kernel prove of the Root or a sub-worker, split by oracle class (the floor's ran before). */
  readonly provesRun: { authz: number; nonAuthz: number }
  /** The host coverage ledger's frontier facts; `null` when the runtime tracks none. */
  readonly coverageFacts: CoverageFacts | null
  /** Refused shared-explore writes still owed an isolated round (Tier-0 rows appended to the coverage frontier). */
  readonly refusedWrites: RefusedWriteFrontier
  /** Settlement facts the agentic phase measures before its scratch is released (read by the host summary). */
  readonly settlement: { wireIndexFrames: number }
  /** The board's durable `shared-facts.jsonl` mirror, bound to the run plane once the Root's scratch exists. */
  readonly factMirror: SharedFactMirror
  /** The board's scrubbed `receipts/<id>.json` + `confirmed-findings.jsonl` writer, bound with the fact mirror. */
  readonly receiptCapsules: SharedReceiptCapsules
  /** The depth-0 browser / bundle seed running beside Root Turn 0 (never rejects; settled before plane release). */
  readonly seed: Promise<void>
}

/** What the Root's brief needs beyond the run context. */
interface RootBriefInput {
  readonly ctx: AgenticContext
  readonly scratch: WorkerScratch
  readonly maxChildren: number
  readonly contextWindow: number
  readonly bootEvidence: ReturnType<typeof bootMountEvidenceOf>
}

/**
 * The Root's brief (BB + WB parity): target mode, the Turn-0 orientation card, topology and the run-shared wire-index
 * path. The card (floor result, live prefixes, observed + declared routes, white-box on-disk topology pointers) renders
 * ONCE here within the registered opening ceiling, so every checkpoint reset re-delivers it verbatim; its bytes are
 * real `opening.*` counters and dropped lines are counted. F3: a white-box run whose advisory `/surface/` projection
 * holds zero templates is a degraded advisory stage (`session.advisory_stage.degraded`).
 */
function renderRootBriefFor(i: RootBriefInput): string {
  const { srt, cfg, counter } = i.ctx
  const plane = i.scratch.shared
  const observed = observedSurfaceLines(srt)
  if (srt.repo && !observed.some(l => l.record.source === 'surface'))
    srt.telemetry.recordCounter('session.advisory_stage.degraded', 1)
  const repoTree = srt.surface.read()?.repoTree ?? null
  if (repoTree !== null) publishRepoTree(plane, repoTree)
  const card = buildRootOrientationCard({
    whitebox: repoTree !== null,
    planeHostDir: plane.hostDir,
    observed,
    bootEvidence: i.bootEvidence,
    authPaths: srt.authPaths ?? [],
    floorSummary: i.ctx.floorSummary,
    personas: srt.personas ?? [],
    maxBytes: resolveSwarmSessionBriefMaxBytes(i.contextWindow),
  })
  counter('opening.orientation_card_bytes', card.bytes)
  if (card.repoTopologyBytes > 0) counter('opening.repo_topology_bytes', card.repoTopologyBytes)
  if (card.omittedLines > 0) counter('opening.orientation_card_omitted_lines', card.omittedLines)
  return renderRootBrief({
    target: cfg.target,
    targetMode: targetModeOf(srt, cfg.target),
    orientationCard: card.text,
    maxChildren: i.maxChildren,
    wireIndex: { path: planePath(plane, WIRE_INDEX_FILE) },
    ...(cfg.focusReport ? { focusReport: cfg.focusReport } : {}),
    ...(cfg.focusEndpoints ? { focusEndpoints: cfg.focusEndpoints } : {}),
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

/**
 * Agentic phase: ONE Universal Root Agent from Turn 0 (the shared worker loop, role `root`) over the run's
 * `RootOrchestrator` + sub-worker pool, inside a run-scoped scratch root. Returns the Root's disposition + exit.
 */
async function runAgentic(ctx: AgenticContext): Promise<AgenticOutcome> {
  const { srt, cfg, llm, gate, counter } = ctx
  const contextWindow = resolveProfileContextWindow({
    model: llm.model,
    ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
  })
  counter(`seam.horizon.${engineHorizonKind(cfg)}`)
  // Live read: on the live seam `cfg.deadlineMs` moves with every credited provider stall (one run clock).
  const deadlineMs = (): number | null => cfg.deadlineMs ?? null
  const runRoot = srt.runScratchDir ? ensureRunScratchRoot(srt.runScratchDir) : null
  const scratchRoot = await mkdtemp(join(runRoot ?? tmpdir(), `${CODING_SWARM_COORDINATOR_ID}-`))
  let pool: SwarmWorkerPool | null = null
  let workspace: SwarmWorkspace | undefined
  let wireIndexFile: string | null = null
  try {
    const admitTurn = createTurnGate({
      ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
      withinBudget: () => gate.open(),
      onTurnBudget: () => gate.stop('turn_budget'),
    })
    // Every kernel prove of the Root or a sub-worker is a `proves_run` fact (the floor's `$0` proofs ran before),
    // split by the same non-AuthZ classifier as the result's `nonAuthzConfirmedCount`.
    const { provesRun } = ctx
    const transportErrors = new ProveTransportErrorLedger()
    const rejectClasses = new ProveRejectTally()
    const thrash = new ProveThrashTally()
    const personas = srt.personas ?? []
    const { routeLedger } = ctx
    const kernel: MinimalSwarmRuntime['kernel'] = {
      ...srt.kernel,
      runProofScript: async input => {
        // a static dry run proves nothing
        if (input.dryRun === true) return srt.kernel.runProofScript(input)
        const outcome = ctx.liveness.classifyProve(await srt.kernel.runProofScript(input))
        // A universal (flagless `kovo.prove`) proof tallies under the oracle it settled through (unsettled: AuthZ).
        if (isSwarmNonAuthzOracle(settledOracleOf(input.oracle, outcome))) provesRun.nonAuthz += 1
        else provesRun.authz += 1
        transportErrors.settle(input, outcome)
        const disposition = proveDispositionOf(input, outcome)
        const workerId = callerWorkerIdOf(input.caller, ROOT_ID)
        // The kernel settled this round: failed host bookkeeping is counted, never a lost (retried) verdict.
        const projections = new RoundProjections('prove', counter)
        const hops = outcome.timeline ?? []
        projections.run('reject_fact', undefined, () => {
          const rejected = rejectedProveOf(input, outcome, disposition, workerId)
          if (rejected !== null) ctx.receiptCapsules.recordReject(rejected)
        })
        // Run-wide `settledOps`; the round's hops were sighted off the wire by the hop tap.
        projections.run('route_ledger', undefined, () => routeLedger.settleProve(disposition))
        projections.run('refused_writes', undefined, () => ctx.refusedWrites.settleProveHops(hops))
        projections.run('reject_tally', undefined, () => {
          thrash.settle(disposition)
          rejectClasses.settle(outcome, { input, workerId })
        })
        return outcome
      },
      runExploreScript: async input => {
        const outcome = await srt.kernel.runExploreScript(input)
        // The round ran: its outcome is always delivered; each failed projection below is a host note on it.
        const projections = new RoundProjections('explore', counter)
        const sessionWorkerId = ROOT_ID
        const folded = projections.run('route_ledger', outcome, () =>
          foldExploreRound({
            ledger: routeLedger,
            input,
            outcome,
            personas,
            sessionWorkerId,
            counter,
          }),
        )
        const workerId = callerWorkerIdOf(input.caller, ROOT_ID)
        const autoMatrix = outcome.autoMatrix ?? []
        // An unbound round (no archive: counted `route_ledger.round_unbound`) has no `r<N>` replay handle to cite.
        if (input.archive !== undefined) {
          const { runTag: roundId, scratchDir, shared } = input.archive
          projections.run('wire_anomalies', undefined, () =>
            routeLedger.foldRound({ workerId, roundId, autoMatrix, wireIndexFile }),
          )
          projections.run('served_specs', undefined, () => {
            const { exchanges } = outcome
            const exchangesDir = exploreExchangesHostDir(scratchDir)
            routeLedger.foldServedSpecs({ exchanges, exchangesDir, plane: shared.dir })
          })
          // Live traffic revealed a mount prefix no spec probe covered yet: probe its spec locations once. A worker's
          // own stop (`stop_worker`) cancels the walk like the run's, so a stopped round never sends trailing GETs.
          const probeSignal = roundCancelOf(gate.signal, input.caller) ?? gate.signal
          await projections.settle('mount_specs', () =>
            routeLedger.probeMountSpecs(mountSpecProbePortOf(srt, probeSignal), shared.dir),
          )
        }
        // `/kovo-shared/route-coverage.json` after every round fold
        projections.run('route_coverage', undefined, () => orchestrator.spillRouteCoverage())
        return projections.annotate(folded)
      },
    }
    const art: MinimalSwarmRuntime = { ...srt, kernel }
    const toolOutputMaxBytes = resolveToolOutputMaxBytes(contextWindow)
    const p = new SwarmWorkerPool({
      rt: art,
      llm,
      board: ctx.board,
      refusedWrites: ctx.refusedWrites,
      ledger: ctx.ledger,
      target: cfg.target,
      sessionPrefix: srt.runId ?? CODING_SWARM_COORDINATOR_ID,
      signal: gate.signal,
      admitTurn,
      budgetUsd: cfg.budgetUsd,
      deadlineMs,
      contextWindow,
      toolOutputMaxBytes,
      scratchRoot,
      counter,
      failRun: err => {
        ctx.failures.push(err)
        gate.stop('worker_failed')
      },
      now: ctx.now,
    })
    pool = p
    const tracked = ctx.coverageFacts ?? untrackedCoverageFacts(counter)
    const coverage = withRefusedWriteFrontier(tracked, ctx.refusedWrites)
    const orchestrator = new RootOrchestrator({
      cfg,
      board: ctx.board,
      rootId: ROOT_ID,
      now: ctx.now,
      host: {
        launch: spec => p.launch(spec),
        isRunning: id => p.isRunning(id),
        stopWorker: (id, reason) => p.stop(id, reason),
        activeChildren: () => p.busy,
        uncollectedReports: () => p.uncollected,
        waitForWorkers: (waitSec, idleSurface) => p.waitForWorkers(waitSec, idleSurface),
        provesRun: () => ({ ...provesRun }),
        // The ledger's per-oracle tally equals the board's receipts (`reconcile` fails the run otherwise).
        confirmed: () => oracleClassSplit(ctx.ledger.confirmedByOracle),
        unresolvedTransportErrorProves: () => transportErrors.unresolved(),
        repeatedRejectClasses: () => rejectClasses.repeated(),
        proveRejects: () => rejectClasses.facts(),
        forbiddenShare: () => ({ forbidden: ctx.ledger.sends403, sends: ctx.ledger.sends }),
        authenticatedPersonaSends: () =>
          authenticatedPersonaSends(ctx.ledger.sendsByPersona, srt.personas),
        personaExchanges: () => personaExchangeCounts(ctx.ledger.sendsByPersona, srt.personas),
        ...coverage,
        unprobedRouteFamilies: () => routeLedger.unprobedRouteFamilies(),
        routeCoverage: (): RouteCoverageFacts => ({
          ...routeLedger.coverage(),
          untouchedDirs: coverage.untouchedDirs(),
          thrashRoutes: thrash.routes(),
        }),
        spendUsd: () => srt.telemetry.spendUsd(),
        elapsedSec: () => srt.telemetry.elapsedSec(),
        counter,
      },
    })
    const { maxChildren, source } = orchestrator.topology
    counter(`root.topology.${source}`)
    counter('root.max_children', maxChildren)
    try {
      workspace = srt.openWorkspace ? await srt.openWorkspace(ROOT_ID, gate.signal) : undefined
    } catch (err) {
      // A run stopped mid-provisioning (upstream abort / budget / deadline) is a clean stop, not an engine failure.
      if (!gate.signal.aborted) throw err
      counter('agentic.skipped_stopped')
      return { accepted: null, rootExit: null }
    }
    const scratchDir = workspace?.scratchDir ?? join(scratchRoot, ROOT_ID)
    await mkdir(scratchDir, { recursive: true })
    const scratch = new WorkerScratch(scratchDir, workspace)
    wireIndexFile = sharedWireIndexFile(scratch.shared)
    ctx.factMirror.bindPlane(scratch.shared)
    ctx.receiptCapsules.bindPlane(scratch.shared)
    orchestrator.bindSharedPlane(scratch.shared) // `finish_scan` spills `/kovo-shared/finish-facts.json`
    routeLedger.seedDeclaredRoutes(planeOpenapiRoutesOf(scratch.shared.hostDir)) // raw coverage only
    // Turn 0 sees context-mounted served specs: probe the floor's + Phase-0 vault's live mount prefixes and the target
    // pathname before the brief renders (the run's stop signal cancels the walk; `route-coverage.json` then carries
    // `untouchedDirs` and served-spec ops from turn 0).
    const bootEvidence = bootMountEvidenceOf({
      target: cfg.target,
      vault: srt.vault,
      ok2xxOps: ctx.ledger.ok2xxOps,
      healthPath: originBootFactsOf(cfg.target)?.healthPath ?? null,
    })
    const bootProbe = mountSpecProbePortOf(srt, gate.signal)
    await routeLedger.probeMountSpecs(bootProbe, scratch.shared.hostDir, bootEvidence)
    orchestrator.spillRouteCoverage()
    const brief = renderRootBriefFor({ ctx, scratch, maxChildren, contextWindow, bootEvidence })
    let rootExit: MinimalWorkerStopReason | null = null
    // ONE continuous Root session on the Root's workspace: it ends on its accepted `finish_scan` or the run's stop.
    const runRootWave = async (
      workerId: string,
      waveBrief: string,
      ws: SwarmWorkspace | undefined,
      dir: string,
    ) => {
      const rootDeadline = deadlineMs() // the Root session's progress line (the stop gate enforces the live one)
      const refused = refusedWriteLeadSink(ctx.board, ctx.refusedWrites, workerId, counter)
      const root = await runMinimalCodingWorker({
        rt: withRootIdentity(art, workerId, refused),
        // A soft provider outage is slept through within the run horizon; anything else still throws (`root_failed`).
        llm: absorbRootProviderOutages(llm, {
          signal: gate.signal,
          deadlineMs,
          withinBudget: () => gate.withinBudget(),
          now: ctx.now,
          counter,
        }),
        board: ctx.board,
        ledger: ctx.ledger,
        workerId,
        area: ROOT_AREA,
        target: cfg.target,
        role: { kind: 'root', orchestrator, brief: waveBrief },
        sessionId: `${srt.runId ?? CODING_SWARM_COORDINATOR_ID}:${workerId}`,
        scratchDir: dir,
        ...(ws ? { workspace: ws } : {}),
        signal: gate.signal,
        admitTurn,
        budgetUsd: cfg.budgetUsd,
        ...(rootDeadline !== null ? { deadlineMs: rootDeadline } : {}),
        contextWindow,
        toolOutputMaxBytes,
        nowMs: ctx.now,
      })
      counter(`root.stop.${root.stopReason}`)
      return root.stopReason
    }
    try {
      rootExit = await runRootWave(ROOT_ID, brief, workspace, scratchDir)
    } catch (err) {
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
    return { accepted: orchestrator.disposition, rootExit }
  } catch (err) {
    gate.stop('engine_error') // never leave sub-workers running behind a propagating failure
    throw err
  } finally {
    // Bounded once stopped: a wedged child is abandoned after the registered flush grace (`SwarmWorkerPool.drain`).
    await pool?.drain()
    pool?.dispose()
    await ctx.seed // its browser rounds append to the wire index counted below
    try {
      // The run-shared wire index after every scout round (read before the scratch / workspace is released).
      if (wireIndexFile !== null)
        ctx.settlement.wireIndexFrames = await countWireIndexFrames([wireIndexFile])
    } finally {
      await workspace?.release()
      if (runRoot === null) await rm(scratchRoot, { recursive: true, force: true })
    }
  }
}

/** The engine's terminal facts for the host summary (a frontier read failure propagates to the summary's guard). */
function terminalFacts(
  provesRun: { readonly authz: number; readonly nonAuthz: number },
  coverage: CoverageFacts | null,
  refused: RefusedWriteFrontier,
  authNotes: PersonaAuthNotesBinding,
  settlement: { readonly wireIndexFrames: number },
): HostRunTerminalFacts {
  const facts = withRefusedWriteFrontier(coverage ?? UNTRACKED_COVERAGE_FACTS, refused)
  return {
    provesAuthz: provesRun.authz,
    provesNonAuthz: provesRun.nonAuthz,
    unprobedSinkLeads: facts.unprobedSinkLeadCount(),
    tier0Open: facts.openFrontier().tier0Open.length,
    personaAuthDegradedActive: authNotes.degradedActive(),
    wireIndexFrames: settlement.wireIndexFrames,
  }
}

/**
 * Bind the board's REQUIRED fact plane: the exact-value vault scrubber (in memory) + the redacting durable mirror. The
 * engine runtime is handed no Kovo vault / persona / operator values (the seam keeps custody and exact-scrubs injected
 * persona secrets out of every response first), so both bind over the values it exposes — counted as
 * `board.vault_scrubber_exact_values` — and the disk mirror additionally applies full `redact()`.
 */
function bindBoardFactPlane(board: SwarmBoard, counter: Counter): SharedFactMirror {
  const runtimeVaultValues: readonly NamedSecret[] = []
  const mirror = new SharedFactMirror(runtimeVaultValues)
  const scrubber = buildBoardVaultScrubber(runtimeVaultValues)
  board.bindFactPlane({ scrubber, count: counter, mirror: fact => mirror.append(fact) })
  return mirror
}

/** Bind the board's receipt plane over the same runtime values (the seam publishes host proofs by run id). */
function bindBoardReceiptPlane(board: SwarmBoard, runId: string | undefined, counter: Counter) {
  const capsules = new SharedReceiptCapsules({ runId: runId ?? null, secrets: [], count: counter })
  board.bindReceiptPlane(capsules)
  return capsules
}

/** What the depth-0 seed needs from the run (the engine's runtime, board, ledger and stop gate). */
interface DepthZeroSeedRun {
  readonly srt: MinimalSwarmRuntime
  readonly target: string
  readonly board: SwarmBoard
  readonly ledger: SwarmRunLedger
  readonly gate: RunStopGate
  readonly failures: unknown[]
  readonly counter: Counter
}

/**
 * Start the depth-0 landing browser / bundle seed (c90 M5-B) once the custody preflight passed. The returned promise
 * never rejects: kernel-settled confirmations land on the board; an unrecognized throw fails the run closed.
 */
function launchDepthZeroSeed(r: DepthZeroSeedRun): Promise<void> {
  return runDepthZeroBrowserBootstrap({
    rt: r.srt,
    personas: swarmFloorPersonasOf(r.srt.personas),
    target: r.target,
    gate: r.gate,
    counterPrefix: 'coding_swarm',
  })
    .then(seed =>
      boardFloorConfirmations(r.board, r.ledger, FLOOR_ID, seed.confirmations, r.counter),
    )
    .catch((err: unknown) => {
      r.failures.push(err)
      r.gate.stop('engine_error')
    })
}

async function runCodingSwarmCoordinator(
  hostRt: KovoScanRuntime,
  cfg: KovoEngineConfig,
  browserFloor: 'visit' | 'skip',
): Promise<CoordinatorEngineResult> {
  const now = Date.now
  const facts = new PassiveRunFactsLedger()
  const roleMeter = createSwarmRoleMeter()
  const observed = facts.observeRuntime(hostRt) as MinimalSwarmRuntime
  const llm = observed.llm ? roleMeter.wrap(observed.llm) : null
  const counter: Counter = (name, delta = 1) =>
    hostRt.telemetry.recordCounter(`coding_swarm.${name}`, delta)
  const board = new SwarmBoard(bytes => counter('board.text_truncated_bytes', bytes))
  const factMirror = bindBoardFactPlane(board, counter)
  const receiptCapsules = bindBoardReceiptPlane(board, observed.runId, counter)
  // Every floor send and explore round feeds the `target_surface_collapsed` raw fact (Root footer + board fact).
  const collapse = bindTargetCollapseWatchdog(cfg.target, board, HOST_ID, counter)
  const srt: MinimalSwarmRuntime = collapse.observe({ ...observed, llm })
  facts.observeBoard(board)
  const authNotes = bindPersonaAuthNotes(srt, board, counter)
  const ledger = createSwarmRunLedger()
  // C98 M1a + Flash W1: every hop and explore round of the run lands in ONE route ledger / anomaly index; each bound,
  // unretired anomaly is posted once as a host `wire_fact` lead the Root reads on its board.
  const wireLeads = { rt: srt, board, workerId: HOST_ID, area: ROOT_AREA }
  const routeLedger = new SwarmRouteLedger({
    target: cfg.target,
    counter,
    personas: srt.personas ?? [],
    onAnomaly: a => postWireFactLead(wireLeads, a),
  })
  const untapHops = srt.hopTap.subscribe(hop => routeLedger.recordHop(hop))
  const gate = new RunStopGate(hostRt, cfg, now)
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
  const provesRun = { authz: 0, nonAuthz: 0 }
  const coverageFacts = coverageFactsOf(srt)
  const refusedWrites = new RefusedWriteFrontier()
  const settlement = { wireIndexFrames: 0 }
  let bodyCompleted = false
  let summaryError: unknown = null
  let agentic: AgenticOutcome | null = null
  let seed: Promise<void> = Promise.resolve()
  try {
    const boot = {
      rt: srt,
      personas: swarmFloorPersonasOf(srt.personas),
      target: cfg.target,
      ledger,
    }
    const shouldStop = () => !gate.open()
    let floorSummary: string
    if (cfg.focusReport === undefined) {
      const floor = await runSwarmDeterministicFloor({
        ...boot,
        shouldStop,
        counterPrefix: 'coding_swarm',
      })
      boardFloorConfirmations(board, ledger, FLOOR_ID, floor.confirmations, counter)
      floorSummary = floorSummaryFact(floor)
    } else {
      // `--focus-report`: 1 GET per persona instead of the floor crawl (the preflight below reads its sends).
      const { sharedDoc } = cfg.focusReport
      floorSummary = await runFocusReportAuthPreflight({ ...boot, shouldStop, counter, sharedDoc })
    }
    board.postNote(FLOOR_ID, floorSummary)
    const authenticated = (srt.personas ?? []).filter(p => p.authenticated).map(p => p.id)
    const seeded = authenticatedPersonaSends(ledger.sendsByPersona, srt.personas)
    const preflight = personaAuthPreflight({ authenticated, health: authNotes.health(), seeded })
    const preflightError = personaAuthPreflightError(preflight)
    if (preflightError !== null) {
      counter(`preflight.persona_auth.${preflight.kind}`)
      failures.push(preflightError)
      gate.stop('persona_auth_unhealthy_preflight')
    } else if (browserFloor === 'skip') {
      counter('floor.browser_bootstrap_skipped')
    } else if (cfg.focusReport !== undefined) {
      counter('focus_report.browser_seed_skipped')
    } else if (gate.open()) {
      // Dead sessions failed fast above; the seed's own rounds are admitted by the gate (deadline + USD).
      seed = launchDepthZeroSeed({
        srt,
        target: cfg.target,
        board,
        ledger,
        gate,
        failures,
        counter,
      })
    }
    if (llm === null) {
      counter('no_llm_floor_only')
      await seed // `--no-llm` subset parity: the seed is part of the floor-only run
    }
    // Stopped before the Root (pre-aborted upstream, floor-exhausted budget / deadline): skip it cleanly.
    else if (!gate.open()) counter('agentic.skipped_stopped')
    else {
      const shared = { srt, cfg, llm, board, ledger, gate, failures, floorSummary, counter, now }
      const live = {
        routeLedger,
        liveness: liveness.monitor,
        factMirror,
        receiptCapsules,
        seed,
        refusedWrites,
      }
      agentic = await runAgentic({ ...shared, ...live, provesRun, coverageFacts, settlement })
    }
    await seed
    failures.push(...reconcileBoardLedger(board, ledger))
    // `INFRA-GUARD: a`: zero / near-zero worker shell success fails the run closed (`infra_dead_shell`).
    const deadShell = deadShellAtRunEnd(ledger.shell)
    if (deadShell !== null) failures.push(deadShell)
    bodyCompleted = true
    if (failures.length > 0) {
      const progress = {
        provesRun: provesRun.authz + provesRun.nonAuthz,
        confirmed: board.confirmedCount,
      }
      const settlement = classifySwarmRunFailure(failures, progress)
      counter(`run_failure.${settlement.kind}`)
      throw new SwarmRunFailedError(failures, settlement, CODING_SWARM_COORDINATOR_ID)
    }
  } finally {
    await seed // settled before any shared-plane / board teardown on every exit path (it never rejects)
    cfg.signal?.removeEventListener('abort', upstreamAbort)
    // ONE stop reason on every exit path: the gate's first trip, else how the body ended.
    const failed = !bodyCompleted || failures.length > 0
    const stopReason = runStopReason(gate.first, failed, agentic)
    hostRt.telemetry.recordCounter(`${STOP_REASON_COUNTER_PREFIX}${stopReason}`)
    const disposition = terminalDisposition(agentic?.accepted ?? null, gate.first)
    hostRt.telemetry.recordCounter(`${TERMINAL_DISPOSITION_COUNTER_PREFIX}${disposition}`, 1)
    gate.dispose() // teardown, never a trip (no `stop_gate.run_end`)
    // The host summary runs BEFORE the transcript flush, so a flush error never skips it (or the cleanup below).
    try {
      const terminal = terminalFacts(provesRun, coverageFacts, refusedWrites, authNotes, settlement)
      facts.emitHostSummary(hostRt.telemetry, {
        distinct2xxOps: ledger.ok2xxOps.size,
        stopReason,
        terminal,
      })
    } catch (err) {
      counter('host_summary.emit_failed')
      summaryError = err
    }
    try {
      await hostRt.transcript.flush()
    } finally {
      untapHops()
      liveness.unbind()
      authNotes.unbind()
      collapse.dispose()
      factMirror.dispose()
      receiptCapsules.dispose()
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

/** Compose the same engine with or without the depth-zero browser landing visits. */
export function createCodingSwarmEngine(browserFloor: 'visit' | 'skip'): KovoEngine {
  return Object.freeze<KovoEngine>({
    id: CODING_SWARM_COORDINATOR_ID,
    run: (rt, cfg) => runCodingSwarmCoordinator(rt, cfg, browserFloor),
  })
}

/** The production coding-swarm engine: the Universal Root Agent + sub-workers (arena alias `coordinator`). */
export const codingSwarmEngine = createCodingSwarmEngine('visit')
