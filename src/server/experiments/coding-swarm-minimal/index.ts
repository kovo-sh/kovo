/**
 * Experiment `coding-swarm-minimal` (C38 Wave 1 Challenger #1) — minimal bare coding swarm.
 *
 * Zero pre-surface ceremony: areas come straight from the repo directory structure (white-box), the broker-observed
 * wire templates, or — when neither exists — the in-scope seed origins. A dynamic lane pool (width from the
 * registered workload-scaled `resolveRunWorkerConcurrency`) runs one area-leased `runMinimalCodingWorker` per area;
 * cross-area leads posted on the shared board enqueue new areas. Spend and wall-clock are bounded only by the
 * operator budget (`cfg.budgetUsd` vs `telemetry.spendUsd()`, optional `cfg.maxTurns`) through one shared turn
 * gate + `AbortSignal`. Every confirmation is a `rt.kernel` verdict.
 * Exports `codingSwarmMinimalEngine` only; registration (with `EXPERIMENT.json`) happens in the experiment registry
 * wiring, so this module never imports `registry.ts` (no registry <-> engine import cycle).
 */
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { resolveToolOutputMaxBytes } from '../../core/budgets/run-safety-budgets-llm.ts'
import type {
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isAuthzVerifyFindingOracle } from '../../engine/tools/verify-finding.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import { resolveRunWorkerConcurrency } from '../../run-safety-budgets.ts'
import { MinimalSwarmBoard } from './board.ts'
import { createSwarmRunLedger, runMinimalCodingWorker } from './worker-loop.ts'
import type { MinimalSwarmRuntime, MinimalWorkerResult } from './worker-loop.ts'

const CODING_SWARM_MINIMAL_ID = 'coding-swarm-minimal'

const isParamSegment = (seg: string): boolean =>
  seg.startsWith(':') || (seg.startsWith('{') && seg.endsWith('}'))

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

/** Areas from broker-observed wire templates: first static path segment per template. */
function templateAreas(templates: readonly { readonly pathTemplate: string }[]): string[] {
  const areas = new Set<string>()
  for (const t of templates) {
    const seg = t.pathTemplate.split('/').find(s => s.length > 0 && !isParamSegment(s))
    areas.add(`http:/${seg ?? ''}`)
  }
  return [...areas].sort()
}

async function discoverAreas(rt: MinimalSwarmRuntime, target: string): Promise<string[]> {
  const files = rt.repo?.listFiles ? await rt.repo.listFiles() : []
  const areas = [...repoAreas(files), ...templateAreas(rt.vault.listTemplates())]
  if (areas.length > 0) return areas
  const origins = rt.allowedOrigins ?? [new URL(target).origin]
  return origins.map(o => `origin:${o}`)
}

function emptyResult(rt: KovoScanRuntime, cfg: KovoEngineConfig): KovoEngineResult {
  return {
    engineId: CODING_SWARM_MINIMAL_ID,
    target: cfg.target,
    confirmedCount: 0,
    nonAuthzConfirmedCount: 0,
    confirmedByOracle: {},
    distinct2xxOps: 0,
    twoXxRate: 0,
    turnsUsed: 0,
    spendUsd: rt.telemetry.spendUsd(),
    elapsedSec: rt.telemetry.elapsedSec(),
  }
}

async function runCodingSwarmMinimal(
  rt: KovoScanRuntime,
  cfg: KovoEngineConfig,
): Promise<KovoEngineResult> {
  const srt = rt as MinimalSwarmRuntime
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`coding_swarm_minimal.${name}`, delta)
  const llm = srt.llm
  if (!llm) {
    // `--no-llm` arm: this engine is model-driven end to end; report the explicit zero floor.
    counter('skipped.no_llm')
    return emptyResult(rt, cfg)
  }

  const board = new MinimalSwarmBoard(omittedBytes => {
    counter('board.text_truncated')
    counter('board.text_truncated_bytes', omittedBytes)
  })
  const contextWindow = resolveProfileContextWindow({ model: llm.model })
  const toolOutputMaxBytes = resolveToolOutputMaxBytes(contextWindow)
  const ledger = createSwarmRunLedger()
  const controller = new AbortController()
  // Run-scoped scratch (spills + checkpoints), removed deterministically at run end.
  const scratchRoot = await mkdtemp(join(tmpdir(), `${CODING_SWARM_MINIMAL_ID}-`))
  const results: MinimalWorkerResult[] = []
  const failures: unknown[] = []
  let admitted = 0

  const stop = (reason: string): false => {
    if (!controller.signal.aborted) {
      counter(`stop.${reason}`)
      controller.abort(new Error(`coding-swarm-minimal stopped: ${reason}`))
    }
    return false
  }
  const admitTurn = (): boolean => {
    if (controller.signal.aborted) return false
    if (rt.telemetry.spendUsd() >= cfg.budgetUsd) return stop('usd_budget')
    if (cfg.maxTurns !== undefined && admitted >= cfg.maxTurns) return stop('turn_budget')
    admitted += 1
    return true
  }

  try {
    const areas = await discoverAreas(srt, cfg.target)
    counter('areas.discovered', areas.length)
    const queue = [...areas]
    const queued = new Set(areas)
    let leadSeq = 0
    let active = 0
    let spawned = 0
    let wake: () => void = () => {}
    let woken = new Promise<void>(r => (wake = r))
    const signalFinish = () => {
      wake()
      woken = new Promise<void>(r => (wake = r))
    }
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

    const { concurrency } = resolveRunWorkerConcurrency({
      budgetUsd: cfg.budgetUsd,
      approvedHosts: (rt.allowedOrigins ?? [new URL(cfg.target).origin]).length,
      mountedRepos: rt.repo ? 1 : 0,
    })
    counter('concurrency', concurrency)

    const lane = async (): Promise<void> => {
      for (;;) {
        if (controller.signal.aborted) return
        pullLeads()
        const area = queue.shift()
        if (area === undefined) {
          if (active === 0) return
          await woken
          continue
        }
        spawned += 1
        const workerId = `w${spawned}`
        if (!board.claimArea(workerId, area)) {
          counter('lease.collision')
          continue
        }
        active += 1
        try {
          results.push(
            await runMinimalCodingWorker({
              rt: srt,
              llm,
              board,
              ledger,
              workerId,
              area,
              target: cfg.target,
              sessionId: `${srt.runId ?? CODING_SWARM_MINIMAL_ID}:${workerId}`,
              scratchDir: join(scratchRoot, workerId),
              signal: controller.signal,
              admitTurn,
              contextWindow,
              toolOutputMaxBytes,
            }),
          )
        } catch (err) {
          // Fail closed: a worker error stops the whole run and is rethrown below (never a partial scored result).
          failures.push(err)
          counter('worker.failed')
          stop('worker_failed')
        } finally {
          board.releaseArea(workerId, area)
          active -= 1
          signalFinish()
        }
      }
    }

    const lanes = await Promise.allSettled(Array.from({ length: concurrency }, () => lane()))
    for (const l of lanes) if (l.status === 'rejected') failures.push(l.reason)
    for (const r of results) {
      counter(`worker.stop.${r.stopReason}`)
      counter('worker.tool_calls', r.toolCalls)
      counter('worker.spills', r.spills)
      counter('worker.checkpoint_resets', r.checkpointResets)
    }
    if (failures.length > 0) {
      throw new AggregateError(
        failures,
        `coding-swarm-minimal: ${failures.length} worker(s) failed (${results.length} finished); run aborted`,
      )
    }
  } finally {
    stop('run_end')
    await rt.transcript?.flush()
    board.dispose()
    await rm(scratchRoot, { recursive: true, force: true })
  }

  let confirmedCount = 0
  let nonAuthzConfirmedCount = 0
  for (const [oracle, n] of Object.entries(ledger.confirmedByOracle)) {
    confirmedCount += n
    if (!isAuthzVerifyFindingOracle(oracle)) nonAuthzConfirmedCount += n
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

export const codingSwarmMinimalEngine: KovoEngine = Object.freeze({
  id: CODING_SWARM_MINIMAL_ID,
  experimental: true,
  run: runCodingSwarmMinimal,
})
