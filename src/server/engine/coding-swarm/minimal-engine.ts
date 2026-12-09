/**
 * The production coding swarm (`coding-swarm-minimal`: C38 Wave 1 Challenger #1, promoted out of the experiment
 * quarantine in C38 W3). Production runs it over the live execution seam (`runCodingSwarmOnSeam`, `index.ts`);
 * `scripts/arena-race.ts` keeps racing it in-process under the same slug.
 *
 * Mode parity: the shared deterministic floor (`runSwarmDeterministicFloor`) runs FIRST in both `--no-llm` and agentic
 * mode, writing into the same run ledger; its kernel confirmations are posted (receipt ids included) onto the board
 * so workers cite instead of re-proving. With a model bound, the agentic swarm then runs on top (strictly additive).
 *
 * Earned completion (C39): when the host binds `rt.coverage` with claimable work, a dynamic lane pool (shared adaptive
 * `createAdaptiveWorkerConcurrency`: budget + window sized initial lanes, live burn-rate ramp to the workload ceiling)
 * spawns workers on host-claimed work items (Tier 0 -> 1 -> 2
 * obligations, gating source modules, the unsaturated discovery frontier); a worker's text-only reply yields to the
 * barrier, which appends its next item, parks it at `$0`, or settles the run (`host.stop.coverage_converged` /
 * `host.stop.blocked_fixed_point`). Before any lane claims, one tool-less model call (`applyLlmRouteTriage`, shared with
 * every swarm engine) ranks the open route families; the host gate then serves ranked families first, still behind its
 * anti-pileup lease / attempt tallies (fail-soft: a failed triage keeps structural ordering). Without seeded coverage,
 * areas come straight from the repo directory structure
 * (white-box), the broker-observed wire templates, or the in-scope seed origins, one area-leased worker per area, and
 * cross-area board leads enqueue new areas. Spend and wall-clock are bounded only by the operator budget
 * (`cfg.budgetUsd` vs `telemetry.spendUsd()`, optional `cfg.maxTurns`) through one shared turn gate + `AbortSignal`.
 * Every confirmation is a `rt.kernel` verdict.
 *
 * Worker failures are classified structurally: in area-lane mode, a typed provider failure the priority pool could not
 * route around (`ProviderFailureError` from the seam turn driver after every profile failed, or the legacy host
 * `LlmUpstreamHttpError`) with a pool-failover status (or, status-less, a transport-retryable kind) retires that
 * worker alone (`llm.failure.isolated`, `worker.failed_isolated.http_<status>`, engine stop `worker_degraded`) while
 * sibling lanes keep draining areas. Any other throw, every failure in coverage mode (the host barrier cannot retire a
 * claimed worker, so parked siblings would wait on it forever), or a total outage (no worker finished) fails the run
 * closed. Upstream run cancellation (`cfg.signal`, the seam's run signal) aborts every lane at once.
 */
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ensureRunScratchRoot } from '../../core/scratch/run-scratch-root.ts'
import { resolveToolOutputMaxBytes } from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  isProfileFailoverStatus,
  LlmUpstreamHttpError,
} from '../../core/ports/kovo-scan-runtime.ts'
import type {
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import { failureKindPolicy } from '../../runtime/llm/failure-policy.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import { createAdaptiveLaneSet, createAdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import type { AdaptiveLaneSet } from '../../run-safety-budgets.ts'
import {
  floorSummaryFact,
  isSwarmNonAuthzOracle,
  runSwarmDeterministicFloor,
} from './swarm-floor.ts'
import { MinimalSwarmBoard } from './board.ts'
import { SwarmBoard } from './swarm-board.ts'
import { PassiveRunFactsLedger } from '../../core/coverage/host-run-telemetry.ts'
import {
  assignStartingFocusFamilies,
  buildAdvisorySurfaceMap,
  httpAreaOf,
  takeAreaFocusFamily,
} from './advisory-surface-map.ts'
import {
  awaitCoverageAssignment,
  coverageWorkLabel,
  resolveSwarmCoverage,
  type CoverageStopReason,
  type SwarmCoveragePort,
} from './coverage-yield.ts'
import type { CoverageWorkItem } from '../../core/coverage/host-coverage-ledger.ts'
import {
  extractRouteFamily,
  type FamilyPriorityRanks,
} from '../../core/coverage/obligation-priority.ts'
import { applyLlmRouteTriage, describeRouteTriage } from '../../core/coverage/llm-route-triage.ts'
import { createSwarmRunLedger, runMinimalCodingWorker } from './worker-loop.ts'
import { createTurnGate } from '../../core/budgets/turn-gate.ts'
import type { SwarmWorkspace } from './run-artifacts.ts'
import type {
  MinimalSwarmRuntime,
  MinimalWorkerResult,
  MinimalWorkerStopReason,
  SwarmLlmPort,
  SwarmRunLedger,
} from './worker-loop.ts'

const CODING_SWARM_MINIMAL_ID = 'coding-swarm-minimal'
/** Board identity of the deterministic floor's kernel confirmations. */
const FLOOR_WORKER_ID = 'floor'
const FLOOR_AREA = 'deterministic-floor'
/** Board identity of the host's 1-call model route-family triage diagnostic. */
const ROUTE_TRIAGE_AREA = 'route-triage'

/**
 * Upstream status of an LLM provider outage the priority pool could not route around (`0` = transport / status-less
 * transport-retryable kind), else `null` (fatal). Classified from typed fields only, never from messages.
 */
function upstreamOutageStatus(error: unknown): number | null {
  if (error instanceof ProviderFailureError) {
    if (error.status !== undefined)
      return isProfileFailoverStatus(error.status) ? error.status : null
    return failureKindPolicy(error.kind).retryable ? 0 : null
  }
  return error instanceof LlmUpstreamHttpError && isProfileFailoverStatus(error.status)
    ? error.status
    : null
}

/**
 * Areas from the repo's own directory structure: strip the single-child directory chain shared by every file
 * (structural, no name matching), then one area per remaining top-level entry.
 */
function repoAreas(files: readonly string[]): string[] {
  const parts = files.map(f => f.split('/').filter(Boolean)).filter(p => p.length > 0)
  if (parts.length === 0) return []
  let depth = 0
  for (;;) {
    const first = parts[0]![depth]
    const shared =
      first !== undefined && parts.every(p => p.length > depth + 1 && p[depth] === first)
    if (!shared) break
    depth += 1
  }
  const areas = new Set<string>()
  for (const p of parts) {
    const prefix = p.slice(0, depth).join('/')
    const entry = p.length > depth + 1 ? p[depth] : undefined
    areas.add(`repo:${[prefix, entry].filter(Boolean).join('/') || '.'}`)
  }
  return [...areas].sort()
}

/** Areas from broker-observed wire templates: the opId-aware namespace of each template's family (`httpAreaOf`). */
function templateAreas(
  templates: readonly { readonly pathTemplate: string; readonly opId?: string }[],
): string[] {
  return [...new Set(templates.map(httpAreaOf))].sort()
}

async function discoverAreas(rt: MinimalSwarmRuntime, target: string): Promise<string[]> {
  const files = rt.repo?.listFiles ? await rt.repo.listFiles() : []
  const areas = [...repoAreas(files), ...templateAreas(rt.vault.listTemplates())]
  if (areas.length > 0) return areas
  const origins = rt.allowedOrigins ?? [new URL(target).origin]
  return origins.map(o => `origin:${o}`)
}

/** Canonical receipt ids identify one evidence set run-wide: the receipt alone keys a confirmation (alias-proof). */
const confirmationKey = (c: { readonly receiptId?: string }) => c.receiptId

/**
 * Consume every worker's kernel confirmations: each must be on the board with the same receipt (the board is what
 * siblings cite), and the ledger total must equal the board's confirmation count. Any mismatch fails the run closed.
 */
function reconcileConfirmations(
  board: MinimalSwarmBoard,
  ledger: SwarmRunLedger,
  results: readonly MinimalWorkerResult[],
  counter: (name: string, delta?: number) => void,
): Error[] {
  const onBoard = board.confirmations()
  const boardKeys = new Set(onBoard.map(e => confirmationKey(e)))
  const errors: Error[] = []
  for (const r of results) {
    for (const c of r.confirmed) {
      if (boardKeys.has(confirmationKey(c))) {
        counter(`confirmations.worker.${c.oracle}`)
        continue
      }
      counter('confirmations.unrecorded')
      errors.push(
        new Error(`${r.workerId}: kernel receipt ${c.receiptId} (${c.oracle}) absent from board`),
      )
    }
  }
  const ledgerTotal = Object.values(ledger.confirmedByOracle).reduce((a, n) => a + n, 0)
  if (ledgerTotal !== onBoard.length) {
    counter('confirmations.ledger_mismatch')
    errors.push(new Error(`ledger confirmations (${ledgerTotal}) != board (${onBoard.length})`))
  }
  return errors
}

interface MinimalLanesContext {
  readonly srt: MinimalSwarmRuntime
  readonly cfg: KovoEngineConfig
  readonly llm: SwarmLlmPort
  readonly coverage: SwarmCoveragePort | null
  readonly board: MinimalSwarmBoard
  /** Raw run facts board (worker lifecycle + kernel confirmations), drained by the passive run-facts ledger. */
  readonly factsBoard: SwarmBoard
  readonly ledger: SwarmRunLedger
  readonly controller: AbortController
  readonly results: MinimalWorkerResult[]
  readonly failures: unknown[]
  readonly counter: (name: string, delta?: number) => void
  readonly stop: (reason: string, scope?: string) => false
  readonly withinBudget: () => boolean
  readonly admitTurn: () => boolean
}

/** Run the agentic worker lanes (coverage-barrier lanes or structural area lanes) inside a run-scoped scratch dir. */
async function runMinimalSwarmLanes(ctx: MinimalLanesContext): Promise<CoverageStopReason | null> {
  const { srt, cfg, llm, coverage, board, factsBoard, ledger, controller, results, failures } = ctx
  const { counter, stop, withinBudget, admitTurn } = ctx
  const contextWindow = resolveProfileContextWindow({
    model: llm.model,
    ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
  })
  const toolOutputMaxBytes = resolveToolOutputMaxBytes(contextWindow)
  // Host scratch (spills + checkpoints) for workers without a workspace: under the run's persistent scratch root when
  // bound (kept for the run-file viewer; the orphan sweep owns retention), else a temp dir removed once lanes settle.
  const runRoot = srt.runScratchDir ? ensureRunScratchRoot(srt.runScratchDir) : null
  const root = await mkdtemp(join(runRoot ?? tmpdir(), `${CODING_SWARM_MINIMAL_ID}-`))
  let coverageStop: CoverageStopReason | null = null
  try {
    let active = 0
    let spawned = 0
    /** Workers retired by an isolatable upstream LLM outage (area-lane mode only). */
    const isolated: unknown[] = []
    let wake: () => void = () => {}
    let woken = new Promise<void>(r => (wake = r))
    const signalFinish = () => {
      wake()
      woken = new Promise<void>(r => (wake = r))
    }
    const nextWorkerId = (): string => `w${++spawned}`

    /** Adaptive lane set (launched after triage); every admitted turn is a live burn-rate ramp check. */
    let laneSet: AdaptiveLaneSet<void> | null = null
    const laneAdmitTurn = (): boolean => {
      const ok = admitTurn()
      if (ok) laneSet?.ramp(active)
      return ok
    }

    const noteStop = (workerId: string, reason: MinimalWorkerStopReason): void => {
      if (reason === 'coverage_converged' || reason === 'blocked_fixed_point') coverageStop = reason
      // A refused turn is a run-level refusal: stop every lane (and every `$0`-parked sibling) with it.
      else if (reason === 'budget') stop('worker_budget')
      else if (reason === 'finished' && coverage !== null) {
        // Fail closed: a worker that bypassed the barrier would leave parked siblings waiting on it forever.
        failures.push(new Error(`${workerId}: stopped without yielding to rt.coverage`))
        stop('coverage_yield_bypassed')
      }
    }

    /** LLM-ranked route families from the 1-call startup triage (advisory map + non-idle backstop). */
    let familyPriorityRanks: FamilyPriorityRanks | undefined

    const runWorker = async (
      workerId: string,
      area: string,
      opts: {
        readonly assignment?: CoverageWorkItem
        readonly suggestedFocusFamily?: string
        readonly release?: () => void
      } = {},
    ): Promise<void> => {
      active += 1
      let workspace: SwarmWorkspace | undefined
      let stopReason = 'failed'
      factsBoard.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
      try {
        // One dedicated workspace container per worker (scratch mounted at /kovo-scratch), released in `finally`.
        workspace = await srt.openWorkspace?.(workerId, controller.signal)
        const result = await runMinimalCodingWorker({
          rt: srt,
          llm,
          board,
          ledger,
          workerId,
          area,
          target: cfg.target,
          sessionId: `${srt.runId ?? CODING_SWARM_MINIMAL_ID}:${workerId}`,
          scratchDir: workspace?.scratchDir ?? join(root, workerId),
          ...(workspace ? { workspace } : {}),
          signal: controller.signal,
          admitTurn: laneAdmitTurn,
          budgetUsd: cfg.budgetUsd,
          ...(cfg.deadlineMs !== undefined ? { deadlineMs: cfg.deadlineMs } : {}),
          contextWindow,
          toolOutputMaxBytes,
          ...(coverage !== null ? { coverage } : {}),
          ...(opts.assignment !== undefined ? { assignment: opts.assignment } : {}),
          ...(familyPriorityRanks ? { familyPriorityRanks } : {}),
          ...(opts.suggestedFocusFamily !== undefined
            ? { suggestedFocusFamily: opts.suggestedFocusFamily }
            : {}),
        })
        results.push(result)
        stopReason = result.stopReason
        noteStop(workerId, result.stopReason)
      } catch (err) {
        counter('worker.failed')
        const outage = coverage === null ? upstreamOutageStatus(err) : null
        if (outage !== null) {
          // Retire this worker alone; settled after the lanes (a total outage still fails closed).
          isolated.push(err)
          counter('llm.failure.isolated')
          counter(`worker.failed_isolated.http_${outage}`)
          return
        }
        // Fail closed: a worker error stops the whole run and is rethrown below (never a partial scored result).
        failures.push(err)
        stop('worker_failed')
      } finally {
        factsBoard.recordWorkerLifecycle(workerId, { phase: 'stopped', reason: stopReason })
        await workspace?.release()
        opts.release?.()
        active -= 1
        signalFinish()
      }
    }

    /** Distinct route families the lanes' first claims landed on (diversity telemetry; run-scoped). */
    const laneFamilies = new Set<string>()
    const coverageLane = async (port: SwarmCoveragePort): Promise<void> => {
      const workerId = nextWorkerId()
      const claimed = port.claimNextObligation(workerId)
      const first =
        claimed !== null
          ? ({ kind: 'work', work: claimed } as const)
          : await awaitCoverageAssignment(port, workerId, controller.signal, counter)
      if (first.kind === 'stop') {
        if (first.reason !== 'aborted') noteStop(workerId, first.reason)
        return
      }
      counter(`coverage.claimed.${first.work.kind}`)
      let suggestedFocusFamily: string | undefined
      if (first.work.kind === 'obligation') {
        suggestedFocusFamily = extractRouteFamily(first.work.obligation.pathTemplate, undefined)
        board.touchFamily(workerId, suggestedFocusFamily)
        if (!laneFamilies.has(suggestedFocusFamily)) counter('coverage.lane_route_families')
        laneFamilies.add(suggestedFocusFamily)
      }
      await runWorker(workerId, coverageWorkLabel(first.work), {
        assignment: first.work,
        ...(suggestedFocusFamily !== undefined ? { suggestedFocusFamily } : {}),
      })
    }

    /** Structural areas (no seeded coverage): one area-leased worker per area; board leads enqueue new areas. */
    const areas =
      coverage?.yieldDecision() === 'continue' ? null : await discoverAreas(srt, cfg.target)
    const queue = [...(areas ?? [])]
    const queued = new Set(queue)
    // Full priority order of the opId-aware advisory families: HTTP areas take their focus from it by namespace.
    const advisoryFamilies =
      areas !== null
        ? buildAdvisorySurfaceMap({
            wireTemplates: srt.vault.listTemplates(),
            surfaceTemplates: srt.surface.read()?.templates ?? [],
            board,
          }).families
        : []
    const areaFocusQueue = assignStartingFocusFamilies(
      advisoryFamilies,
      advisoryFamilies.length,
    ).filter((f): f is string => f !== null)
    let leadSeq = 0
    const pullLeads = () => {
      const delta = board.snapshotDelta(leadSeq)
      leadSeq = delta.seq
      for (const e of delta.entries) {
        if (e.kind !== 'lead' || e.targetArea === undefined || queued.has(e.targetArea)) continue
        queued.add(e.targetArea)
        queue.push(e.targetArea)
        counter('areas.from_lead')
      }
    }
    const areaLane = async (): Promise<void> => {
      for (;;) {
        if (controller.signal.aborted) return
        pullLeads()
        const area = queue.shift()
        if (area === undefined) {
          if (active === 0) return
          await woken
          continue
        }
        const workerId = nextWorkerId()
        if (!board.claimArea(workerId, area)) {
          counter('lease.collision')
          continue
        }
        const suggestedFocusFamily = takeAreaFocusFamily(areaFocusQueue, area)
        if (suggestedFocusFamily !== undefined) board.touchFamily(workerId, suggestedFocusFamily)
        await runWorker(workerId, area, {
          ...(suggestedFocusFamily !== undefined ? { suggestedFocusFamily } : {}),
          release: () => board.releaseArea(workerId, area),
        })
      }
    }

    if (coverage !== null) {
      const { pending, blocked } = coverage.frontier()
      counter('coverage.obligations_seeded', pending.length + blocked.length)
      if (areas !== null) counter('coverage.unseeded_area_fallback')
    }
    if (areas !== null) counter('areas.discovered', areas.length)
    if (areas === null && coverage !== null && withinBudget()) {
      // One tool-less model call ranks the open route families BEFORE any lane claims (advisory map + claim order).
      const triage = await applyLlmRouteTriage({ coverage, llm, counter })
      if (triage !== null) {
        if (triage.ok && triage.familyPriorityRanks.size > 0) {
          familyPriorityRanks = triage.familyPriorityRanks
        }
        board.postFact(FLOOR_WORKER_ID, ROUTE_TRIAGE_AREA, describeRouteTriage(triage))
      }
    }
    const lane = areas === null && coverage !== null ? () => coverageLane(coverage) : areaLane
    // Budget + window sized initial lanes; the measured burn window starts here (after the floor and triage).
    const pool = createAdaptiveWorkerConcurrency({
      budgetUsd: cfg.budgetUsd,
      ...(cfg.deadlineMs !== undefined ? { deadlineMs: cfg.deadlineMs } : {}),
      approvedHosts: (srt.allowedOrigins ?? [new URL(cfg.target).origin]).length,
      mountedRepos: srt.repo ? 1 : 0,
      spendUsd: () => srt.telemetry.spendUsd(),
      counter,
    })
    laneSet = createAdaptiveLaneSet(pool, lane)
    laneSet.start(pool.initialConcurrency)
    const lanes = await laneSet.drain()
    for (const l of lanes) if (l.status === 'rejected') failures.push(l.reason)
    if (isolated.length > 0 && results.length === 0) {
      // Total outage: no worker finished, so there is no degraded result to score.
      failures.push(...isolated)
      stop('worker_failed')
    } else if (isolated.length > 0) {
      counter('worker.failed_isolated', isolated.length)
      stop('worker_degraded')
    }
    for (const r of results) {
      counter(`worker.stop.${r.stopReason}`)
      counter('worker.tool_calls', r.toolCalls)
      counter('worker.spills', r.spills)
      counter('worker.checkpoint_resets', r.checkpointResets)
    }
  } finally {
    if (runRoot === null) await rm(root, { recursive: true, force: true })
  }
  return coverageStop
}

async function runCodingSwarmMinimal(
  hostRt: KovoScanRuntime,
  cfg: KovoEngineConfig,
): Promise<KovoEngineResult> {
  // Passive raw-fact observer (C43-E8): counts kernel requests + board lifecycle / confirmation events, never steers.
  const facts = new PassiveRunFactsLedger()
  const rt = facts.observeRuntime(hostRt)
  const srt = rt as MinimalSwarmRuntime
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`coding_swarm_minimal.${name}`, delta)
  const llm = srt.llm ?? null
  const coverage = resolveSwarmCoverage(rt.coverage)
  /** Latest terminal decision the host barrier handed a worker (`null` until earned). */
  let coverageStop: CoverageStopReason | null = null
  const board = new MinimalSwarmBoard(omittedBytes => {
    counter('board.text_truncated')
    counter('board.text_truncated_bytes', omittedBytes)
  })
  const factsBoard = new SwarmBoard(omittedBytes =>
    counter('facts_board.text_truncated_bytes', omittedBytes),
  )
  facts.observeBoard(factsBoard)
  const ledger = createSwarmRunLedger()
  const controller = new AbortController()
  const results: MinimalWorkerResult[] = []
  const failures: unknown[] = []
  let stopReason = 'unreported'

  const stop = (reason: string, scope = 'stop'): false => {
    if (!controller.signal.aborted) {
      stopReason = reason
      counter(`${scope}.${reason}`)
      controller.abort(new Error(`coding-swarm-minimal stopped: ${reason}`))
    }
    return false
  }
  // One operator gate for both phases: abort + USD budget always; the turn budget only meters LLM turns.
  const withinBudget = (): boolean => {
    if (controller.signal.aborted) return false
    return rt.telemetry.spendUsd() >= cfg.budgetUsd ? stop('usd_budget') : true
  }
  // Shared atomic reservation (before `complete()`): concurrent lanes never overshoot `maxTurns`.
  const admitTurn = createTurnGate({
    ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
    withinBudget,
    onTurnBudget: () => stop('turn_budget'),
  })
  // Upstream run cancellation (the seam's run signal) aborts every lane immediately; detached in `finally`.
  const upstreamAbort = () => stop('upstream_aborted')
  if (cfg.signal?.aborted) upstreamAbort()
  else cfg.signal?.addEventListener('abort', upstreamAbort, { once: true })

  try {
    const floor = await runSwarmDeterministicFloor({
      rt,
      personas: srt.personas,
      target: cfg.target,
      ledger,
      shouldStop: () => !withinBudget(),
      counterPrefix: 'coding_swarm_minimal',
    })
    for (const c of floor.confirmations) {
      const posted = board.markConfirmed(FLOOR_WORKER_ID, FLOOR_AREA, {
        oracle: c.oracle,
        subject: c.opId,
        receiptId: c.receiptId,
      })
      if (posted) {
        // The board's confirmed entry is keyed by oracle + op; the persona pair rides beside it as a fact.
        board.postFact(
          FLOOR_WORKER_ID,
          FLOOR_AREA,
          `${c.oracle} ${c.opId} differential personas: ${c.personas.join(' vs ')}`,
        )
        continue
      }
      // Same receipt or oracle + op confirmed twice by the floor: keep the ledger equal to the board (never double-score).
      ledger.confirmedByOracle[c.oracle] = (ledger.confirmedByOracle[c.oracle] ?? 1) - 1
      counter('floor.confirmed_duplicate')
    }
    board.postFact(FLOOR_WORKER_ID, FLOOR_AREA, floorSummaryFact(floor))
    if (llm) {
      coverageStop = await runMinimalSwarmLanes({
        srt,
        cfg,
        llm,
        coverage,
        board,
        factsBoard,
        ledger,
        controller,
        results,
        failures,
        counter,
        stop,
        withinBudget,
        admitTurn,
      })
    }
    failures.push(...reconcileConfirmations(board, ledger, results, counter))
    if (failures.length > 0) {
      // The run-level message carries each failure's own reason: an aggregate count alone is blind evidence.
      const reasons = failures.map(f => (f instanceof Error ? f.message : String(f))).join('; ')
      throw new AggregateError(
        failures,
        `coding-swarm-minimal: ${failures.length} failure(s) (${results.length} worker(s) finished); aborted: ${reasons}`,
      )
    }
  } finally {
    cfg.signal?.removeEventListener('abort', upstreamAbort)
    if (coverageStop !== null && failures.length === 0) stop(coverageStop, 'host.stop')
    stop('run_end')
    await rt.transcript?.flush()
    // Mirror the kernel-receipt confirmations (floor + workers) onto the facts board, then emit the host summary.
    for (const e of board.confirmations()) {
      if (e.oracle && e.receiptId)
        factsBoard.markConfirmed({ workerId: e.workerId, oracle: e.oracle, receiptId: e.receiptId })
    }
    facts.emitHostSummary(rt.telemetry, { distinct2xxOps: ledger.ok2xxOps.size, stopReason })
    board.dispose()
    factsBoard.dispose()
  }

  let confirmedCount = 0
  let nonAuthzConfirmedCount = 0
  for (const [oracle, n] of Object.entries(ledger.confirmedByOracle)) {
    confirmedCount += n
    if (isSwarmNonAuthzOracle(oracle)) nonAuthzConfirmedCount += n
  }
  return {
    engineId: CODING_SWARM_MINIMAL_ID,
    target: cfg.target,
    confirmedCount,
    nonAuthzConfirmedCount,
    confirmedByOracle: { ...ledger.confirmedByOracle },
    distinct2xxOps: ledger.ok2xxOps.size,
    twoXxRate: ledger.sends > 0 ? ledger.sends2xx / ledger.sends : 0,
    turnsUsed: ledger.turns,
    spendUsd: rt.telemetry.spendUsd(),
    elapsedSec: rt.telemetry.elapsedSec(),
  }
}

/** The production coding-swarm engine (no longer `experimental`). */
export const codingSwarmEngine: KovoEngine = Object.freeze({
  id: CODING_SWARM_MINIMAL_ID,
  run: runCodingSwarmMinimal,
})
