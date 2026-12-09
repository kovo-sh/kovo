/**
 * The permanent Bitter-Lesson Coordinator + Dynamic Workers engine (`coding-swarm-coordinator`, Council #43 W1,
 * `COUNCIL-43-PERMANENT-ARCH: a`, H1 + H2 + H3): the single production coding-swarm engine (C43 cutover).
 *
 * Mode parity: the shared deterministic floor (`runSwarmDeterministicFloor`) runs FIRST in both `--no-llm` and agentic
 * mode into the same run ledger; its kernel confirmations land on the board (cited, never re-proved). With a model
 * bound, the agentic swarm then runs on top (strictly additive):
 *
 *   - H1: a 1-slot `AdaptiveWorkerConcurrency` start runs ONE warm Solo-Lead (`solo-lead.ts`, 0% coordinator tax) that
 *     transitions online to Coordinator + N workers the moment `tryRamp()` unlocks slot 2+; a wider start (F1) boots
 *     the same warm whole-target lead on slot 1 at t=0 AND the event-driven Coordinator (`coordinator-loop.ts`) over
 *     the host-owned `SwarmWorkerPool` (`swarm-worker-loop.ts`: FIFO spawn queue, untruncated briefs, warm-prefix
 *     steering, isolated outage recovery); the Coordinator's opening lists the lead as an active worker handle.
 *   - H2: `PassiveRunFactsLedger` observes every kernel request (floor + workers) and every board lifecycle /
 *     confirmation event and emits the verified host fairness summary at stop; no coverage ledger, completion gate,
 *     route bucketing or invented turn caps (only the operator's own `cfg.maxTurns`, when set, is honored).
 *   - H3: Coordinator sessions are append-only; at >= 85% of the physical context window (or on a provider
 *     `context_overflow` 400) a fresh Coordinator session is booted from the handoff note + `SwarmBoard` summary +
 *     active worker handles while workers keep running.
 *   - C44 cutover: ONE `SwarmBoard` (leases, notes, lifecycle, confirmations) for floor, pool, workers and
 *     Coordinator; every worker opens with `buildWorkerSystemPrompt()`; the Coordinator's Turn-1 opening carries the
 *     run-shared `/kovo-shared` plane (observed surface, live wire-index frame count — black-box and white-box alike)
 *     and the compact `$0` repo topology digest (`coding_swarm.opening.repo_topology_bytes`).
 *
 * Every LLM turn is metered per role (`createSwarmRoleMeter`, every Coordinator conversation id registered as it
 * boots), reported on the engine result and as `coding_swarm.role.*` counters. Failures fail the run closed.
 */
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import {
  personaAuthHealthFeed,
  type PersonaAuthHealthEvent,
} from '../../boundary/transport/persona-auth-custody.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  resolveToolOutputMaxBytes,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import { createTurnGate, createTurnProgress } from '../../core/budgets/turn-gate.ts'
import { PassiveRunFactsLedger } from '../../core/coverage/host-run-telemetry.ts'
import type {
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { ensureRunScratchRoot } from '../../core/scratch/run-scratch-root.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import { createAdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import {
  HANDOFF_FILE,
  runCoordinatorSession,
  type CoordinatorRunState,
  type CoordinatorSessionEnd,
} from './coordinator-loop.ts'
import {
  buildCoordinatorSystemPrompt,
  renderCoordinatorOpening,
  renderHandoffSeed,
  summarizeObservedSurface,
  type CoordinatorOpeningFacts,
  type ObservedSurfaceSummary,
} from './coordinator-prompts.ts'
import { sharedWireIndexFile, WorkerScratch, type SwarmWorkspace } from './run-artifacts.ts'
import { assertNever, type RunTimeHorizon, type TargetMode } from './seam-contracts.ts'
import { resolveSwarmStartMode, runSoloLead, spawnWarmLead } from './solo-lead.ts'
import {
  countWireIndexFrames,
  observedSurfaceLines,
  planePath,
  publishObservedSurface,
  publishRepoTree,
  renderHeadWithinBytes,
  renderSharedPlaneFacts,
} from './shared-plane-surface.ts'
import { renderSwarmBoardEvent, SwarmBoard } from './swarm-board.ts'
import {
  floorSummaryFact,
  isSwarmNonAuthzOracle,
  renderNewestWithinBytes,
  runSwarmDeterministicFloor,
} from './swarm-floor.ts'
import { SwarmWorkerPool } from './swarm-worker-loop.ts'
import {
  createSwarmRoleMeter,
  SWARM_COORDINATOR_CONVERSATION_ID,
  type SwarmRoleCost,
} from './types.ts'
import { createSwarmRunLedger } from './worker-loop.ts'
import type { MinimalSwarmRuntime, SwarmLlmPort, SwarmRunLedger } from './worker-loop.ts'

export const CODING_SWARM_COORDINATOR_ID = 'coding-swarm-coordinator'
const FLOOR_ID = 'floor'
const HOST_ID = 'host'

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

/** Run stop gate: one abort controller, the first stop reason, and the USD + deadline admission check. */
class RunStopGate {
  readonly controller = new AbortController()
  first: string | null = null
  private readonly rt: KovoScanRuntime
  private readonly cfg: KovoEngineConfig
  private readonly now: () => number

  constructor(rt: KovoScanRuntime, cfg: KovoEngineConfig, now: () => number) {
    this.rt = rt
    this.cfg = cfg
    this.now = now
  }

  get signal(): AbortSignal {
    return this.controller.signal
  }

  stop(reason: string): false {
    if (this.first === null) this.first = reason
    if (!this.signal.aborted)
      this.controller.abort(new Error(`${CODING_SWARM_COORDINATOR_ID} stopped: ${reason}`))
    return false
  }

  open(): boolean {
    if (this.signal.aborted) return false
    if (this.rt.telemetry.spendUsd() >= this.cfg.budgetUsd) return this.stop('usd_budget')
    const deadline = this.cfg.deadlineMs
    return deadline !== undefined && this.now() >= deadline ? this.stop('deadline') : true
  }
}

/** The engine-config horizon as the required seam ADT (deadline + signal together, or why not). */
function engineHorizon(cfg: KovoEngineConfig): RunTimeHorizon {
  if (cfg.deadlineMs !== undefined && cfg.signal !== undefined)
    return { kind: 'bounded', deadlineMs: cfg.deadlineMs, signal: cfg.signal }
  return { kind: 'unbounded_test', reason: 'engine config declares no deadline + signal pair' }
}

function horizonDeadline(h: RunTimeHorizon, cfg: KovoEngineConfig): number | null {
  switch (h.kind) {
    case 'bounded':
      return h.deadlineMs
    case 'unbounded_test':
      return cfg.deadlineMs ?? null
    default:
      return assertNever(h, 'RunTimeHorizon')
  }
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
  /** The run's one board (floor, pool, workers and Coordinator). */
  readonly board: SwarmBoard
  readonly ledger: SwarmRunLedger
  readonly gate: RunStopGate
  readonly coordinatorIds: Set<string>
  readonly failures: unknown[]
  readonly floorSummary: string
  readonly counter: Counter
  readonly now: () => number
}

interface CoordinatorRunInput extends AgenticContext {
  readonly pool: SwarmWorkerPool
  readonly scratchRoot: string
  readonly admitTurn: () => boolean
  readonly contextWindow: number
  readonly toolOutputMaxBytes: number
  readonly deadlineMs: number | null
}

/**
 * Publish the observed surface into the run-shared plane and summarize it for the opening turn. F3: a white-box run
 * whose advisory `/surface/` projection holds zero templates is a degraded advisory stage
 * (`session.advisory_stage.degraded`); the live vault wire templates are already included, and the shared wire index
 * is cited beside it in every mode ({@link openingPlaneFacts}).
 */
function writeObservedSurface(
  i: CoordinatorRunInput,
  scratch: WorkerScratch,
): { readonly lines: number; readonly summary: ObservedSurfaceSummary | null } {
  const lines = observedSurfaceLines(i.srt)
  if (i.srt.repo && !lines.some(l => l.record.source === 'surface'))
    i.srt.telemetry.recordCounter('session.advisory_stage.degraded', 1)
  if (lines.length === 0) return { lines: 0, summary: null }
  const shown = publishObservedSurface(scratch.shared, lines)
  i.counter('coordinator.observed_surface_lines', lines.length)
  const share = Math.floor(resolveSwarmSessionBriefMaxBytes(i.contextWindow) / 2)
  const summary = summarizeObservedSurface(lines, shown, share)
  if (summary.omittedSamples > 0)
    i.counter('coordinator.observed_surface_samples_omitted', summary.omittedSamples)
  return { lines: lines.length, summary }
}

/**
 * The run-shared plane facts of one Coordinator opening (BB + WB parity): the plane's entries, the live wire-index
 * frames every worker appended so far, and (white-box) the `$0` repo topology digest bounded to a quarter of the
 * opening brief (`opening.repo_topology_bytes` = inline bytes; omitted rows point at the full plane doc).
 */
async function openingPlaneFacts(
  i: CoordinatorRunInput,
  scratch: WorkerScratch,
): Promise<Pick<CoordinatorOpeningFacts, 'sharedPlane' | 'wireIndex' | 'repoTopology'>> {
  const plane = scratch.shared
  const files = new Set([sharedWireIndexFile(plane), ...i.pool.workerWireIndexFiles()])
  const frames = await countWireIndexFrames([...files])
  i.counter('opening.wire_index_frames', frames)
  const wireIndex = { path: planePath(plane, WIRE_INDEX_FILE), frames }
  const tree = i.srt.surface.read()?.repoTree ?? null
  let repoTopology: CoordinatorOpeningFacts['repoTopology'] = null
  if (tree !== null) {
    const path = publishRepoTree(plane, tree)
    const share = Math.floor(resolveSwarmSessionBriefMaxBytes(i.contextWindow) / 4)
    const r = renderHeadWithinBytes(tree, share, `full digest: sed -n 'A,Bp' ${path}`)
    if (r.omitted > 0) i.counter('opening.repo_topology_lines_omitted', r.omitted)
    i.counter('opening.repo_topology_bytes', Buffer.byteLength(r.text, 'utf8'))
    repoTopology = { text: r.text, path }
  }
  return { sharedPlane: renderSharedPlaneFacts(plane), wireIndex, repoTopology }
}

/** H3 seed of a fresh Coordinator session: handoff note + bounded `SwarmBoard` summary + active worker handles. */
async function handoffSeed(
  i: CoordinatorRunInput,
  scratch: WorkerScratch,
  end: Extract<CoordinatorSessionEnd, { kind: 'handoff' }>,
  generation: number,
): Promise<string> {
  const notePath = join(scratch.root, HANDOFF_FILE)
  let note = end.note
  if (note === null) {
    try {
      note = (await readFile(notePath, 'utf8')).trim() || null
    } catch {
      i.counter('coordinator.handoff.seed_without_note') // reactive boot before any note: board + handles only
    }
  }
  const budget = resolveSwarmSessionBriefMaxBytes(i.contextWindow)
  const hint = (p: string) => `full text: sed -n 'A,Bp' ${scratch.shown(p)}`
  const noteR =
    note === null ? null : renderNewestWithinBytes(note.split('\n'), budget / 2, hint(notePath))
  if (noteR !== null && noteR.omitted > 0)
    i.counter('coordinator.handoff.note_lines_omitted', noteR.omitted)
  const events = i.board.readDeltaSince(0).events.map(renderSwarmBoardEvent)
  const boardPath = join(scratch.root, 'board.md')
  const boardR = renderNewestWithinBytes(events, budget / 2, hint(boardPath))
  if (boardR.omitted > 0) {
    await writeFile(boardPath, `${events.join('\n')}\n`)
    scratch.shareWithWorker(boardPath)
    i.counter('coordinator.handoff.board_events_omitted', boardR.omitted)
  }
  return renderHandoffSeed({
    generation,
    cause: end.cause,
    note: noteR?.text ?? null,
    notePath: scratch.shown(notePath),
    board: `SwarmBoard (#1..#${i.board.head}):\n${boardR.text}`,
    activeWorkers: i.pool
      .activeFacts()
      .map(f => `${f.workerId}@${f.area} (${f.status}, ${f.turns} turns)`),
  })
}

/** Coordinator sessions until finish / refusal / abort; each handoff boots a fresh session (workers keep running). */
async function runCoordinatorSessions(i: CoordinatorRunInput): Promise<CoordinatorSessionEnd> {
  const { srt, gate, counter } = i
  let workspace: SwarmWorkspace | undefined
  try {
    workspace = srt.openWorkspace
      ? await srt.openWorkspace(SWARM_COORDINATOR_CONVERSATION_ID, gate.signal)
      : undefined
    const hostDir = workspace?.scratchDir ?? join(i.scratchRoot, SWARM_COORDINATOR_CONVERSATION_ID)
    await mkdir(hostDir, { recursive: true })
    const scratch = new WorkerScratch(hostDir, workspace)
    const surface = writeObservedSurface(i, scratch)
    const systemPrompt = buildCoordinatorSystemPrompt()
    const progress = createTurnProgress({
      spendUsd: () => srt.telemetry.spendUsd(),
      elapsedSec: () => srt.telemetry.elapsedSec(),
      budgetUsd: i.cfg.budgetUsd,
      ...(i.deadlineMs !== null ? { deadlineMs: i.deadlineMs } : {}),
      now: i.now,
      counter: (name, delta) => counter(`coordinator.${name}`, delta),
    })
    const state: CoordinatorRunState = { boardCursor: i.board.head, reflections: 0, turns: 0 }
    const origins = srt.allowedOrigins ?? [new URL(i.cfg.target).origin]
    let seed: string | null = null
    for (let generation = 0; ; generation += 1) {
      const conversationId =
        generation === 0
          ? SWARM_COORDINATOR_CONVERSATION_ID
          : `${SWARM_COORDINATOR_CONVERSATION_ID}.h${generation}`
      i.coordinatorIds.add(conversationId)
      const opening = renderCoordinatorOpening({
        target: i.cfg.target,
        origins,
        personas: srt.personas ?? [],
        targetMode: targetModeOf(srt, i.cfg.target),
        scratchRoot: scratch.shownRoot,
        observedSurface: surface.summary,
        floorSummary: i.floorSummary,
        initialSlots: i.pool.target,
        maxSlots: i.pool.maxSlots,
        activeWorkers:
          seed === null ? i.pool.activeFacts().map(f => `${f.workerId}@${f.area}`) : [],
        ...(await openingPlaneFacts(i, scratch)),
      })
      const turnsBefore = state.turns
      i.pool.rearmSlotWake() // this session has seen no free slot yet: its first wait_for_workers reports them
      const end = await runCoordinatorSession({
        rt: srt,
        llm: i.llm,
        pool: i.pool,
        board: i.board,
        ledger: i.ledger,
        state,
        conversationId,
        sessionId: `${srt.runId ?? CODING_SWARM_COORDINATOR_ID}:${conversationId}`,
        signal: gate.signal,
        admitTurn: i.admitTurn,
        budgetUsd: i.cfg.budgetUsd,
        deadlineMs: i.deadlineMs,
        contextWindow: i.contextWindow,
        toolOutputMaxBytes: i.toolOutputMaxBytes,
        scratch,
        sandbox: workspace?.sandbox ?? srt.sandbox,
        mounted: workspace !== undefined,
        systemPrompt,
        opening: seed === null ? opening : `${opening}\n\n${seed}`,
        observedLines: surface.lines,
        progress,
        counter,
        now: i.now,
      })
      counter(`coordinator.session_end.${end.kind}`)
      if (end.kind !== 'handoff') return end
      if (state.turns === turnsBefore) {
        // A fresh session the provider rejects before serving any turn would re-boot forever: fail closed instead.
        throw new Error(`${conversationId}: context-length rejection before any served turn`)
      }
      counter(`coordinator.handoff.${end.cause}`)
      seed = await handoffSeed(i, scratch, end, generation + 1)
      state.boardCursor = i.board.head
    }
  } finally {
    await workspace?.release()
  }
}

/** Agentic phase: Solo-Lead or Coordinator over the dynamic worker pool, inside a run-scoped scratch root. */
async function runAgentic(ctx: AgenticContext): Promise<void> {
  const { srt, cfg, llm, gate, counter } = ctx
  const contextWindow = resolveProfileContextWindow({
    model: llm.model,
    ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
  })
  const horizon = engineHorizon(cfg)
  counter(`seam.horizon.${horizon.kind}`)
  const deadlineMs = horizonDeadline(horizon, cfg)
  const runRoot = srt.runScratchDir ? ensureRunScratchRoot(srt.runScratchDir) : null
  const scratchRoot = await mkdtemp(join(runRoot ?? tmpdir(), `${CODING_SWARM_COORDINATOR_ID}-`))
  let pool: SwarmWorkerPool | null = null
  try {
    const admitTurn = createTurnGate({
      ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
      withinBudget: () => gate.open(),
      onTurnBudget: () => gate.stop('turn_budget'),
    })
    // Budget + window sized initial slots; the measured burn window starts now (after the `$0` floor).
    const concurrency = createAdaptiveWorkerConcurrency({
      budgetUsd: cfg.budgetUsd,
      ...(deadlineMs !== null ? { deadlineMs } : {}),
      approvedHosts: (srt.allowedOrigins ?? [new URL(cfg.target).origin]).length,
      mountedRepos: srt.repo ? 1 : 0,
      spendUsd: () => srt.telemetry.spendUsd(),
      counter,
    })
    const toolOutputMaxBytes = resolveToolOutputMaxBytes(contextWindow)
    const p = new SwarmWorkerPool({
      rt: srt,
      llm,
      board: ctx.board,
      ledger: ctx.ledger,
      target: cfg.target,
      sessionPrefix: srt.runId ?? CODING_SWARM_COORDINATOR_ID,
      signal: gate.signal,
      admitTurn,
      concurrency,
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
    const mode = resolveSwarmStartMode(concurrency)
    counter(`start_mode.${mode.kind}`)
    const input = {
      ...ctx,
      pool: p,
      scratchRoot,
      admitTurn,
      contextWindow,
      toolOutputMaxBytes,
      deadlineMs,
    }
    switch (mode.kind) {
      case 'solo_lead': {
        const solo = await runSoloLead({
          pool: p,
          target: cfg.target,
          signal: gate.signal,
          counter,
        })
        counter(`solo_lead.outcome.${solo.kind}`)
        if (solo.kind === 'ramped') await runCoordinatorPhase(input)
        break
      }
      case 'coordinator':
        // F1: slot 1 probes from t=0 while the Coordinator triages (visible in its first turn's opening).
        spawnWarmLead({ pool: p, target: cfg.target, counter })
        await runCoordinatorPhase(input)
        break
      default:
        assertNever(mode, 'SwarmStartMode')
    }
    await p.drain()
    if (p.isolatedFailures > 0 && p.startedCount === p.isolatedFailures) {
      // Total outage: every worker retired on a provider failure, so there is no degraded result to score.
      ctx.failures.push(
        new Error(`all ${p.isolatedFailures} worker(s) failed on isolated provider outages`),
      )
      gate.stop('worker_failed')
    }
  } catch (err) {
    gate.stop('engine_error') // never leave workers running behind a propagating failure
    throw err
  } finally {
    await pool?.drain()
    pool?.dispose()
    if (runRoot === null) await rm(scratchRoot, { recursive: true, force: true })
  }
}

/** Run the Coordinator sessions; a Coordinator throw aborts the run (workers end at their next boundary). */
async function runCoordinatorPhase(i: CoordinatorRunInput): Promise<void> {
  try {
    const end = await runCoordinatorSessions(i)
    if (end.kind === 'refused') i.gate.stop('coordinator_refused')
  } catch (err) {
    i.failures.push(err)
    i.gate.stop('coordinator_failed')
  }
}

/** Every worker confirmation is on the board, and the ledger total equals the board's confirmations. */
function renderPersonaAuthNote(e: PersonaAuthHealthEvent): string {
  switch (e.kind) {
    case 'degraded':
      return (
        `[auth_degraded] persona=${e.persona} generation=${e.generation} reason=${e.reason}: its session is confirmed ` +
        'dead (its known-good liveness endpoint now answers 401/419/440) and could not be healed; its requests now ' +
        'fail authentication, so their denials are NOT authorization evidence.'
      )
    case 'healed':
      return `[auth_healed] persona=${e.persona} generation=${e.generation} via=${e.via}: its session is live again.`
    default:
      return assertNever(e, 'PersonaAuthHealthEvent')
  }
}

/**
 * Post ONE host note per (persona, generation) from the broker's run-keyed persona auth health feed
 * (`broker.persona_auth.degraded` / `.healed`); returns the unsubscribe. A runtime without a run id has no feed.
 */
export function bindPersonaAuthNotes(
  srt: MinimalSwarmRuntime,
  board: SwarmBoard,
  counter: Counter,
): () => void {
  if (srt.runId === undefined) {
    counter('persona_auth.feed_unbound')
    return () => undefined
  }
  const posted = new Set<string>()
  return personaAuthHealthFeed.subscribe(srt.runId, event => {
    const key = `${event.kind}\0${event.persona}\0${event.generation}`
    if (posted.has(key)) return
    posted.add(key)
    counter(`persona_auth.${event.kind}`)
    board.postNote(HOST_ID, renderPersonaAuthNote(event))
  })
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
  const coordinatorIds = new Set<string>()
  const roleMeter = createSwarmRoleMeter(coordinatorIds)
  const observed = facts.observeRuntime(hostRt) as MinimalSwarmRuntime
  const llm = observed.llm ? roleMeter.wrap(observed.llm) : null
  const srt: MinimalSwarmRuntime = { ...observed, llm }
  const counter: Counter = (name, delta = 1) =>
    hostRt.telemetry.recordCounter(`coding_swarm.${name}`, delta)
  const board = new SwarmBoard(bytes => counter('board.text_truncated_bytes', bytes))
  facts.observeBoard(board)
  const unbindAuthNotes = bindPersonaAuthNotes(srt, board, counter)
  const ledger = createSwarmRunLedger()
  const gate = new RunStopGate(hostRt, cfg, now)
  const failures: unknown[] = []
  const upstreamAbort = () => gate.stop('upstream_aborted')
  if (cfg.signal?.aborted) upstreamAbort()
  else cfg.signal?.addEventListener('abort', upstreamAbort, { once: true })
  let stopReason = 'engine_error'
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
    else {
      const ctx = {
        srt,
        cfg,
        llm,
        board,
        ledger,
        gate,
        coordinatorIds,
        failures,
        floorSummary,
        counter,
        now,
      }
      await runAgentic(ctx)
    }
    failures.push(...reconcile(board, ledger))
    stopReason = gate.first ?? (llm === null ? 'floor_complete' : 'finished')
    if (failures.length > 0) {
      const reasons = failures.map(f => (f instanceof Error ? f.message : String(f))).join('; ')
      throw new AggregateError(
        failures,
        `${CODING_SWARM_COORDINATOR_ID}: ${failures.length} failure(s): ${reasons}`,
      )
    }
  } finally {
    cfg.signal?.removeEventListener('abort', upstreamAbort)
    if (failures.length > 0) stopReason = gate.first ?? 'engine_error'
    counter(`stop.${stopReason}`)
    gate.stop('run_end')
    await hostRt.transcript?.flush()
    facts.emitHostSummary(hostRt.telemetry, { distinct2xxOps: ledger.ok2xxOps.size, stopReason })
    unbindAuthNotes()
    board.dispose()
  }
  const role = roleMeter.snapshot()
  const b = role.roleBreakdown
  counter('role.coordinator_calls', b.coordinatorCalls)
  counter('role.worker_calls', b.workerCalls)
  counter('role.coordinator_spend_micro_usd', Math.round(b.coordinatorUsd * 1e6))
  counter('role.worker_spend_micro_usd', Math.round(b.workerUsd * 1e6))
  const byOracle = Object.entries(ledger.confirmedByOracle)
  return {
    engineId: CODING_SWARM_COORDINATOR_ID,
    target: cfg.target,
    confirmedCount: byOracle.reduce((n, [, k]) => n + k, 0),
    nonAuthzConfirmedCount: byOracle.reduce(
      (n, [o, k]) => (isSwarmNonAuthzOracle(o) ? n + k : n),
      0,
    ),
    confirmedByOracle: Object.fromEntries(byOracle),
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

/** The production coding-swarm engine: Coordinator + Dynamic Workers (arena alias `coordinator`). */
export const codingSwarmEngine: KovoEngine = Object.freeze({
  id: CODING_SWARM_COORDINATOR_ID,
  run: runCodingSwarmCoordinator,
})
