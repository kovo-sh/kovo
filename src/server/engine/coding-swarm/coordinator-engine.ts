/**
 * The production coding-swarm engine (`coding-swarm-coordinator`, Council #43 W1 `COUNCIL-43-PERMANENT-ARCH: a`;
 * C47-MWPI W1-S4 fused Universal Root Agent cutover, `FUSE-SOLO-AND-COORDINATOR: a`).
 *
 * Mode parity: the shared deterministic floor (`runSwarmDeterministicFloor`) runs FIRST in both `--no-llm` and agentic
 * mode into the same run ledger; its kernel confirmations land on the board (cited, never re-proved). With a model
 * bound, the agentic phase then runs on top (strictly additive):
 *
 *   - ONE Universal Root Agent boots at Turn 0: the shared worker loop (`worker-loop.ts`, role `root`,
 *     `root-session.ts`) with direct `bash` / `kovo-run` / `kovo-board` AND the run-constant Root control tools over the
 *     run's `RootOrchestrator` (`root-orchestration.ts`): `spawn_worker({ mode: audit | verify })` launches sub-workers
 *     into the host-owned `SwarmWorkerPool` (`swarm-worker-loop.ts`) up to the budget/window-resolved
 *     `max_children` (refused with raw host facts when full or 0; the schema stays offered), `wait_for_workers`,
 *     `message_worker` (targeted board notes, delivered via each child's scoped board view) and `finish_scan`
 *     (explicit `TerminalDisposition`; the first call on `proves_run === 0` gets ONE raw-fact reflection). A tool-less
 *     Root turn is never terminal. Checkpoint resets (`coordinator.r<n>`) replace the old Coordinator handoff.
 *   - H2: `PassiveRunFactsLedger` observes every kernel request (floor, Root, sub-workers) and every board lifecycle /
 *     confirmation event and emits the verified host fairness summary at stop; no coverage ledger, completion gate,
 *     route bucketing or invented turn caps (only the operator's own `cfg.maxTurns`, when set, is honored).
 *   - ONE `SwarmBoard` (leases, notes, lifecycle, confirmations) for floor, Root and sub-workers; every session opens
 *     with `buildWorkerSystemPrompt()` (Root / child head); the Root's brief points at the run-shared `/kovo-shared`
 *     wire index and the `$0` repo topology digest on disk (0 bytes inline: `coding_swarm.opening.repo_topology_bytes`);
 *     the wire-index frame count is a settlement fact (`host_summary.wire_index_frames`).
 *   - ONE run clock: `RunStopGate` arms a reactive timer at the config's live (stall-credited) deadline; once the run
 *     stops, the sub-worker drain is bounded by the registered flush grace, so the stop reason and host summary always
 *     commit.
 *
 * Every LLM turn is metered per role (`createSwarmRoleMeter`: the Root's conversation family vs sub-workers), reported
 * on the engine result and as `coding_swarm.role.*` counters; the run's ONE terminal disposition is the
 * `coding_swarm.root.disposition.<d>` counter. A soft Root provider outage is slept through within the run horizon
 * (`root-provider-outage.ts`, `coding_swarm.root.provider_outage.*`). Failures fail the run closed as ONE `SwarmRunFailedError` whose typed
 * settlement (`run-failure-settlement.ts`) marks a provider outage before any verdict (the run settles `failed`).
 */
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import {
  personaAuthHealthFeed,
  type PersonaAuthHealthEvent,
} from '../../boundary/transport/persona-auth-custody.ts'
import { resolveToolOutputMaxBytes } from '../../core/budgets/run-safety-budgets-llm.ts'
import { createTurnGate, createTurnProgress } from '../../core/budgets/turn-gate.ts'
import {
  PassiveRunFactsLedger,
  type HostRunTerminalFacts,
} from '../../core/coverage/host-run-telemetry.ts'
import type {
  CoverageObligation,
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
  RuntimeCoverageSummary,
  TerminalDisposition,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { CoverageSummary, LedgerObligation } from '../../core/coverage/coverage-summary.ts'
import { ensureRunScratchRoot } from '../../core/scratch/run-scratch-root.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import type { NamedSecret } from '../../redact.ts'
import { renderRootBrief } from './coordinator-prompts.ts'
import { absorbRootProviderOutages } from './root-provider-outage.ts'
import { ProveRejectTally, ProveTransportErrorLedger } from './root-finish-runway.ts'
import {
  RootOrchestrator,
  type OracleClassSplit,
  type RootOrchestrationHost,
} from './root-orchestration.ts'
import { bindOriginLiveness, type OriginLivenessMonitor } from './origin-liveness.ts'
import { authenticatedPersonaSends } from './persona-auth-401-rate.ts'
import { personaExchangeCounts } from './persona-exchange-coverage.ts'
import { sharedWireIndexFile, WorkerScratch, type SwarmWorkspace } from './run-artifacts.ts'
import { classifySwarmRunFailure, SwarmRunFailedError } from './run-failure-settlement.ts'
import { assertNever, type RunTimeHorizon, type TargetMode } from './seam-contracts.ts'
import {
  countWireIndexFrames,
  observedSurfaceLines,
  planePath,
  publishRepoTree,
  SharedFactMirror,
} from './shared-plane-surface.ts'
import { buildBoardVaultScrubber, SwarmBoard } from './swarm-board.ts'
import {
  floorSummaryFact,
  isSwarmNonAuthzOracle,
  runSwarmDeterministicFloor,
} from './swarm-floor.ts'
import { COORDINATOR_BOARD_ID, observeWorkerRuntime, SwarmWorkerPool } from './swarm-worker-loop.ts'
import { bindTargetCollapseWatchdog } from './target-collapse-watchdog.ts'
import {
  createSwarmRoleMeter,
  STOP_GATE_TRIPPED_COUNTER_PREFIX,
  STOP_REASON_COUNTER_PREFIX,
  TERMINAL_DISPOSITION_COUNTER_PREFIX,
  type SwarmRoleCost,
} from './types.ts'
import { WorkerActivity } from './worker-activity.ts'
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
const ROOT_AREA = 'whole-target'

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

/** Node's `setTimeout` delay is a signed 32-bit int (a larger delay fires at once): longer waits re-arm in steps. */
const NODE_TIMER_MAX_DELAY_MS = 2 ** 31 - 1

/**
 * Run stop gate: one abort controller, the first stop reason, the USD + deadline admission check, and a REACTIVE
 * deadline timer. The timer is armed at the config's live deadline (`cfg.deadlineMs` is a stall-credited read on the
 * live seam): a fire before the — meanwhile credited — deadline re-arms at the moved deadline, a fire at / after it
 * trips `stop('deadline')`, aborting every child at once instead of at its next polled boundary. Cleared on stop.
 */
export class RunStopGate {
  readonly controller = new AbortController()
  first: string | null = null
  private readonly rt: KovoScanRuntime
  private readonly cfg: KovoEngineConfig
  private readonly now: () => number
  private timer: ReturnType<typeof setTimeout> | null = null

  constructor(rt: KovoScanRuntime, cfg: KovoEngineConfig, now: () => number) {
    this.rt = rt
    this.cfg = cfg
    this.now = now
    this.armDeadline()
  }

  get signal(): AbortSignal {
    return this.controller.signal
  }

  stop(reason: string): false {
    this.clearDeadline()
    if (this.first === null) {
      this.first = reason
      this.rt.telemetry.recordCounter(`${STOP_GATE_TRIPPED_COUNTER_PREFIX}${reason}`)
    }
    if (!this.signal.aborted)
      this.controller.abort(new Error(`${CODING_SWARM_COORDINATOR_ID} stopped: ${reason}`))
    return false
  }

  /** The run's USD budget remains (a pure read; `open()` trips `usd_budget` when it does not). */
  withinBudget(): boolean {
    return this.rt.telemetry.spendUsd() < this.cfg.budgetUsd
  }

  open(): boolean {
    if (this.signal.aborted) return false
    if (!this.withinBudget()) return this.stop('usd_budget')
    const deadline = this.cfg.deadlineMs
    return deadline !== undefined && this.now() >= deadline ? this.stop('deadline') : true
  }

  /** (Re-)arm the deadline timer at the live deadline; a passed deadline stops the run now. */
  private armDeadline(): void {
    this.timer = null
    const deadline = this.cfg.deadlineMs
    if (deadline === undefined || this.signal.aborted) return
    const waitMs = deadline - this.now()
    if (waitMs <= 0) {
      this.stop('deadline')
      return
    }
    this.timer = setTimeout(() => this.armDeadline(), Math.min(waitMs, NODE_TIMER_MAX_DELAY_MS))
  }

  private clearDeadline(): void {
    if (this.timer !== null) clearTimeout(this.timer)
    this.timer = null
  }
}

/** The engine-config horizon kind (deadline + signal together, or why not); the deadline itself is read live. */
function engineHorizonKind(cfg: KovoEngineConfig): RunTimeHorizon['kind'] {
  return cfg.deadlineMs !== undefined && cfg.signal !== undefined ? 'bounded' : 'unbounded_test'
}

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
  /** Settlement facts the agentic phase measures before its scratch is released (read by the host summary). */
  readonly settlement: { wireIndexFrames: number }
  /** The board's durable `shared-facts.jsonl` mirror, bound to the run plane once the Root's scratch exists. */
  readonly factMirror: SharedFactMirror
}

/** What the Root's brief needs beyond the run context. */
interface RootBriefInput {
  readonly ctx: AgenticContext
  readonly scratch: WorkerScratch
  readonly maxChildren: number
}

/**
 * The Root's brief (BB + WB parity): target mode, floor result, topology, the run-shared wire-index path and
 * (white-box) the `$0` repo topology as a disk POINTER only: the digest is published into the shared plane and the
 * Turn-0 prefix inlines none of it (`opening.repo_topology_bytes === 0`; its frame count is a settlement fact, never a
 * Turn-0 one). F3: a white-box run whose advisory `/surface/` projection holds zero templates is a degraded advisory
 * stage (`session.advisory_stage.degraded`).
 */
function renderRootBriefFor(i: RootBriefInput): string {
  const { srt, cfg, counter } = i.ctx
  const plane = i.scratch.shared
  if (srt.repo && !observedSurfaceLines(srt).some(l => l.record.source === 'surface'))
    srt.telemetry.recordCounter('session.advisory_stage.degraded', 1)
  const tree = srt.surface.read()?.repoTree ?? null
  const repoTopology = tree === null ? null : { path: publishRepoTree(plane, tree) }
  if (repoTopology !== null) counter('opening.repo_topology_bytes', 0)
  counter('live_wire_scout.started')
  return renderRootBrief({
    target: cfg.target,
    targetMode: targetModeOf(srt, cfg.target),
    floorSummary: i.ctx.floorSummary,
    maxChildren: i.maxChildren,
    wireIndex: { path: planePath(plane, WIRE_INDEX_FILE) },
    repoTopology,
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

function untrackedCoverageFacts(counter: Counter): CoverageFacts {
  counter('root.coverage_facts_untracked')
  return UNTRACKED_COVERAGE_FACTS
}

/** The host ledger's frontier rows are `LedgerObligation`s (their seed `kind` and `handlerRef` ride the port row). */
function isLedgerObligation(o: CoverageObligation): o is LedgerObligation {
  return 'kind' in o && 'handlerRef' in o
}

type CoverageFacts = Pick<RootOrchestrationHost, 'openFrontier' | 'sourceModulesProgress'> & {
  /** Unattempted `$0` sink-hypothesis obligations: a host-summary terminal fact only (never a Root fact). */
  unprobedSinkLeadCount(): number
}

/** A runtime without a coverage ledger: an empty frontier and `0/0` (the Root counts `root.coverage_facts_untracked`). */
const UNTRACKED_COVERAGE_FACTS: CoverageFacts = {
  openFrontier: () => ({ tier0Open: [] }),
  sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
  unprobedSinkLeadCount: () => 0,
}

/**
 * The run's coverage facts from the host's earned-completion ledger (`getCoverageSummary`): the open tier-0 frontier
 * (frontier order) and inspected / seeded source modules — read per turn by the Root and once at stop for the host
 * summary (with the unattempted `$0` sink-hypothesis count). `null` when the summary carries no source-module progress.
 */
function coverageFactsOf(srt: MinimalSwarmRuntime): CoverageFacts | null {
  const read = srt.getCoverageSummary.bind(srt)
  if (!hasSourceModuleProgress(read())) return null
  const full = (): CoverageSummary => {
    const summary = read()
    if (!hasSourceModuleProgress(summary))
      throw new Error('coverage summary lost sourceModules mid-run')
    return summary
  }
  const pending = (): LedgerObligation[] =>
    full().frontier.pending.map(o => {
      if (!isLedgerObligation(o)) throw new Error('coverage frontier row lost its ledger kind')
      return o
    })
  return {
    openFrontier: () => ({ tier0Open: pending().filter(o => o.tier === 0) }),
    unprobedSinkLeadCount: () =>
      pending().filter(o => o.kind === 'sink_hypothesis' && o.attempts === 0).length,
    sourceModulesProgress: () => {
      const { inspected, total } = full().sourceModules
      return { inspected, total }
    },
  }
}

/** The host ledger's full `CoverageSummary` (both production runtimes) extends the port summary with module progress. */
function hasSourceModuleProgress(s: RuntimeCoverageSummary): s is CoverageSummary {
  return 'sourceModules' in s
}

/** The engine's ONE terminal disposition: the Root's accepted `finish_scan`, else the measured stop reason. */
function terminalDisposition(
  accepted: TerminalDisposition | null,
  stopReason: string | null,
): TerminalDisposition {
  if (accepted !== null) return accepted
  if (stopReason === 'usd_budget' || stopReason === 'turn_budget') return 'budget'
  return stopReason === 'deadline' ? 'deadline' : 'inconclusive'
}

/** How the agentic phase ended: the Root's accepted disposition and its loop exit (`null` = the Root never ran). */
interface AgenticOutcome {
  readonly accepted: TerminalDisposition | null
  readonly rootExit: MinimalWorkerStopReason | null
}

/** The body's stop reason when no stop gate tripped: a Root that exhausted its empty-turn retries is not `finished`. */
function unGatedStopReason(failed: boolean, agentic: AgenticOutcome | null): string {
  if (failed) return 'engine_error'
  if (agentic === null) return 'floor_complete'
  return agentic.rootExit === 'empty_response' ? 'root_empty_response' : 'finished'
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
    const kernel: MinimalSwarmRuntime['kernel'] = {
      ...srt.kernel,
      runProofScript: async input => {
        // a static dry run proves nothing
        if (input.dryRun === true) return srt.kernel.runProofScript(input)
        if (isSwarmNonAuthzOracle(input.oracle)) provesRun.nonAuthz += 1
        else provesRun.authz += 1
        const outcome = ctx.liveness.classifyProve(await srt.kernel.runProofScript(input))
        transportErrors.settle(input, outcome)
        rejectClasses.settle(outcome)
        return outcome
      },
    }
    const art: MinimalSwarmRuntime = { ...srt, kernel }
    const toolOutputMaxBytes = resolveToolOutputMaxBytes(contextWindow)
    const p = new SwarmWorkerPool({
      rt: art,
      llm,
      board: ctx.board,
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
    const orchestrator = new RootOrchestrator({
      cfg,
      board: ctx.board,
      rootId: ROOT_ID,
      now: ctx.now,
      host: {
        launch: spec => p.launch(spec),
        isRunning: id => p.isRunning(id),
        activeChildren: () => p.busy,
        uncollectedReports: () => p.uncollected,
        waitForWorkers: waitSec => p.waitForWorkers(waitSec),
        provesRun: () => ({ ...provesRun }),
        // The ledger's per-oracle tally equals the board's receipts (`reconcile` fails the run otherwise).
        confirmed: () => oracleClassSplit(ctx.ledger.confirmedByOracle),
        unresolvedTransportErrorProves: () => transportErrors.unresolved(),
        repeatedRejectClasses: () => rejectClasses.repeated(),
        forbiddenShare: () => ({ forbidden: ctx.ledger.sends403, sends: ctx.ledger.sends }),
        authenticatedPersonaSends: () =>
          authenticatedPersonaSends(ctx.ledger.sendsByPersona, srt.personas),
        personaExchanges: () => personaExchangeCounts(ctx.ledger.sendsByPersona, srt.personas),
        ...(ctx.coverageFacts ?? untrackedCoverageFacts(counter)),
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
    const brief = renderRootBriefFor({ ctx, scratch, maxChildren })
    const activity = new WorkerActivity()
    const rootDeadline = deadlineMs() // the Root session's progress line (the stop gate enforces the live one)
    let rootExit: MinimalWorkerStopReason | null = null
    try {
      const root = await runMinimalCodingWorker({
        rt: observeWorkerRuntime(art, activity, counter),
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
        workerId: ROOT_ID,
        area: ROOT_AREA,
        target: cfg.target,
        role: { kind: 'root', orchestrator, brief },
        activity,
        sessionId: `${srt.runId ?? CODING_SWARM_COORDINATOR_ID}:${ROOT_ID}`,
        scratchDir,
        ...(workspace ? { workspace } : {}),
        signal: gate.signal,
        admitTurn,
        budgetUsd: cfg.budgetUsd,
        ...(rootDeadline !== null ? { deadlineMs: rootDeadline } : {}),
        contextWindow,
        toolOutputMaxBytes,
        nowMs: ctx.now,
      })
      counter(`root.stop.${root.stopReason}`)
      rootExit = root.stopReason
    } catch (err) {
      // A Root throw (non-provider, hard / unabsorbable outage) fails the run closed; sub-workers are drained below.
      ctx.failures.push(err)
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

/** Every worker confirmation is on the board, and the ledger total equals the board's confirmations. */
function renderPersonaAuthNote(e: PersonaAuthHealthEvent): string {
  switch (e.kind) {
    case 'degraded':
      return (
        `[auth_degraded] persona=${e.persona} generation=${e.generation} reason=${e.reason}: its session is confirmed ` +
        'dead (its known-good liveness endpoint answers 401/419/440, or its re-login failed) and could not be healed; ' +
        'its sends are refused pre-wire (`persona_degraded`, retried once per refresh interval) and any 401 it got is ' +
        'NOT authorization evidence.'
      )
    case 'healed':
      return `[auth_healed] persona=${e.persona} generation=${e.generation} via=${e.via}: its session is live again.`
    default:
      return assertNever(e, 'PersonaAuthHealthEvent')
  }
}

export interface PersonaAuthNotesBinding {
  /** Unsubscribe from the run's persona auth health feed (idempotent). */
  unbind(): void
  /** Personas whose latest health event (highest generation) is `degraded`. */
  degradedActive(): number
}

/**
 * Post ONE host system alert (delivered to every worker's scoped view) per persona health TRANSITION from the broker's
 * run-keyed persona auth health feed (`broker.persona_auth.degraded` / `.healed`) and track each persona's latest
 * health state. A transition is a newer generation or a kind flip at the same generation (an isolated heal keeps the
 * generation, so degrade -> heal -> degrade repeats one generation); a re-published duplicate or an older generation
 * never posts. A runtime without a run id has no feed.
 */
export function bindPersonaAuthNotes(
  srt: MinimalSwarmRuntime,
  board: SwarmBoard,
  counter: Counter,
): PersonaAuthNotesBinding {
  if (srt.runId === undefined) {
    counter('persona_auth.feed_unbound')
    return { unbind: () => undefined, degradedActive: () => 0 }
  }
  const latest = new Map<string, { generation: number; kind: PersonaAuthHealthEvent['kind'] }>()
  const unbind = personaAuthHealthFeed.subscribe(srt.runId, event => {
    const prior = latest.get(event.persona)
    if (prior !== undefined && !personaHealthTransition(prior, event)) return
    latest.set(event.persona, { generation: event.generation, kind: event.kind })
    counter(`persona_auth.${event.kind}`)
    board.postSystemAlert(HOST_ID, renderPersonaAuthNote(event))
  })
  return {
    unbind,
    degradedActive: () => [...latest.values()].filter(s => s.kind === 'degraded').length,
  }
}

function personaHealthTransition(
  prior: { readonly generation: number; readonly kind: PersonaAuthHealthEvent['kind'] },
  event: PersonaAuthHealthEvent,
): boolean {
  if (event.generation !== prior.generation) return event.generation > prior.generation
  return event.kind !== prior.kind
}

/** The engine's terminal facts for the host summary (a frontier read failure propagates to the summary's guard). */
function terminalFacts(
  provesRun: { readonly authz: number; readonly nonAuthz: number },
  coverage: CoverageFacts | null,
  authNotes: PersonaAuthNotesBinding,
  settlement: { readonly wireIndexFrames: number },
): HostRunTerminalFacts {
  const facts = coverage ?? UNTRACKED_COVERAGE_FACTS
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

function reconcile(board: SwarmBoard, ledger: SwarmRunLedger): Error[] {
  const onBoard = board.confirmedCount
  const inLedger = Object.values(ledger.confirmedByOracle).reduce((a, n) => a + n, 0)
  return inLedger === onBoard
    ? []
    : [new Error(`ledger confirmations (${inLedger}) != board (${onBoard})`)]
}

async function runCodingSwarmCoordinator(
  hostRt: KovoScanRuntime,
  cfg: KovoEngineConfig,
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
  // Every floor send and explore round feeds the `target_surface_collapsed` raw fact (Root footer + board fact).
  const collapse = bindTargetCollapseWatchdog(cfg.target, board, HOST_ID, counter)
  const srt: MinimalSwarmRuntime = collapse.observe({ ...observed, llm })
  facts.observeBoard(board)
  const authNotes = bindPersonaAuthNotes(srt, board, counter)
  const ledger = createSwarmRunLedger()
  const gate = new RunStopGate(hostRt, cfg, now)
  const failures: unknown[] = []
  const liveness = bindOriginLiveness({
    runId: srt.runId,
    target: cfg.target,
    board,
    hostId: HOST_ID,
    stop: reason => gate.stop(reason),
    fail: err => failures.push(err),
    counter,
  })
  const upstreamAbort = () => gate.stop('upstream_aborted')
  if (cfg.signal?.aborted) upstreamAbort()
  else cfg.signal?.addEventListener('abort', upstreamAbort, { once: true })
  const provesRun = { authz: 0, nonAuthz: 0 }
  const coverageFacts = coverageFactsOf(srt)
  const settlement = { wireIndexFrames: 0 }
  let bodyCompleted = false
  let summaryError: unknown = null
  let agentic: AgenticOutcome | null = null
  try {
    const floor = await runSwarmDeterministicFloor({
      rt: srt,
      personas: srt.personas,
      target: cfg.target,
      ledger,
      shouldStop: () => !gate.open(),
      counterPrefix: 'coding_swarm',
    })
    for (const c of floor.confirmations) {
      const confirmation = { oracle: c.oracle, receiptId: c.receiptId, operationKey: c.opId }
      if (board.markConfirmed({ workerId: FLOOR_ID, ...confirmation }) !== null) continue
      // Same receipt / oracle + op confirmed twice by the floor: the ledger stays equal to the board.
      ledger.confirmedByOracle[c.oracle] = (ledger.confirmedByOracle[c.oracle] ?? 1) - 1
      counter('floor.confirmed_duplicate')
    }
    const floorSummary = floorSummaryFact(floor)
    board.postNote(FLOOR_ID, floorSummary)
    if (llm === null) counter('no_llm_floor_only')
    // Stopped before the Root (pre-aborted upstream, floor-exhausted budget / deadline): skip it cleanly.
    else if (!gate.open()) counter('agentic.skipped_stopped')
    else {
      const shared = { srt, cfg, llm, board, ledger, gate, failures, floorSummary, counter, now }
      const live = { liveness: liveness.monitor, factMirror }
      agentic = await runAgentic({ ...shared, ...live, provesRun, coverageFacts, settlement })
    }
    failures.push(...reconcile(board, ledger))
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
    cfg.signal?.removeEventListener('abort', upstreamAbort)
    // ONE stop reason on every exit path: the gate's first trip, else how the body ended.
    const failed = !bodyCompleted || failures.length > 0
    const stopReason = gate.first ?? unGatedStopReason(failed, agentic)
    hostRt.telemetry.recordCounter(`${STOP_REASON_COUNTER_PREFIX}${stopReason}`)
    const disposition = terminalDisposition(agentic?.accepted ?? null, gate.first)
    hostRt.telemetry.recordCounter(`${TERMINAL_DISPOSITION_COUNTER_PREFIX}${disposition}`, 1)
    gate.stop('run_end')
    // The host summary runs BEFORE the transcript flush, so a flush error never skips it (or the cleanup below).
    try {
      const terminal = terminalFacts(provesRun, coverageFacts, authNotes, settlement)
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
      liveness.unbind()
      authNotes.unbind()
      collapse.dispose()
      factMirror.dispose()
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
export const codingSwarmEngine: KovoEngine = Object.freeze({
  id: CODING_SWARM_COORDINATOR_ID,
  run: runCodingSwarmCoordinator,
})
