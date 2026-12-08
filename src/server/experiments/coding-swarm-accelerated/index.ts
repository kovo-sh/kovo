/**
 * Council #38 Challenger #2 (`coding-swarm-accelerated`) engine entry:
 *
 *   1. $0 Surface Seeding (`seedSurface`): folds every host-harvested advisory surface source (`rt.surface.read()`,
 *      `rt.surfaceDir` JSON maps, vault wire templates, seeded personas, and white-box `buildGitPrioritySurface`
 *      hints) into four disjoint area-and-oracle work packets (`authz_tenancy`, `query_and_expr`, `file_and_oob`,
 *      `session_and_state`) without single-family starvation, supporting both white-box and black-box (`repo: null`).
 *   2. Concurrent Area-Specialist Coding Workers (`runAreaWorkers`): drives append-only KV-cache-preserving
 *      coding sessions with write-time disk spill (`outputs/turn-<N>.txt`), 80% `profile.contextWindow` physical
 *      overflow checkpointing, automatic transient retry, durable transcript persistence, dynamic oracle catalog
 *      discovery, and exact kernel rejection feedback (`reasonCode`/`failedStage`/`hint`).
 *   3. Strictly Kernel-Settled Results: every `confirmedCount` and `confirmedByOracle` entry originates solely from
 *      `rt.kernel.runProofScript` or `rt.kernel.prove` returning `confirmed: true`.
 *
 * Registers itself in the quarantined experiment registry on import; only `scripts/arena-race.ts` and tests
 * import this module (1-way fence).
 */
import { readFileSync } from 'node:fs'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { registerExperimentEngine } from '../registry.ts'
import { runAreaWorkers } from './area-workers.ts'
import type { AcceleratedWorkerRuntime } from './area-workers.ts'
import { seedSurface } from './surface-seeder.ts'

export const CODING_SWARM_ACCELERATED_ID = 'coding-swarm-accelerated'

export const codingSwarmAcceleratedManifest: ExperimentManifest = Object.freeze(
  JSON.parse(
    readFileSync(new URL('./EXPERIMENT.json', import.meta.url), 'utf8'),
  ) as ExperimentManifest,
)

export interface CodingSwarmAcceleratedConfig extends KovoEngineConfig {
  readonly signal?: AbortSignal
  readonly spillDir?: string
  readonly spillInlineBytes?: number
  readonly contextWindow?: number
}

async function runCodingSwarmAccelerated(
  rt: KovoScanRuntime,
  cfg: KovoEngineConfig,
): Promise<KovoEngineResult> {
  const extRt = rt as AcceleratedWorkerRuntime
  const extCfg = cfg as CodingSwarmAcceleratedConfig
  const signal = extCfg.signal ?? extRt.signal

  if (signal?.aborted) {
    return {
      engineId: CODING_SWARM_ACCELERATED_ID,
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

  const seeded = await seedSurface(extRt, signal ? { signal } : {})
  const agg = await runAreaWorkers(extRt, seeded, {
    target: cfg.target,
    budgetUsd: cfg.budgetUsd,
    ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
    ...(signal ? { signal } : {}),
    ...(extCfg.spillDir !== undefined ? { spillDir: extCfg.spillDir } : {}),
    ...(extCfg.spillInlineBytes !== undefined ? { spillInlineBytes: extCfg.spillInlineBytes } : {}),
    ...(extCfg.contextWindow !== undefined ? { contextWindow: extCfg.contextWindow } : {}),
  })

  return {
    engineId: CODING_SWARM_ACCELERATED_ID,
    target: cfg.target,
    confirmedCount: agg.confirmedCount,
    nonAuthzConfirmedCount: agg.nonAuthzConfirmedCount,
    confirmedByOracle: agg.confirmedByOracle,
    distinct2xxOps: agg.distinct2xxOps,
    twoXxRate: agg.twoXxRate,
    turnsUsed: agg.turnsUsed,
    spendUsd: rt.telemetry.spendUsd(),
    elapsedSec: rt.telemetry.elapsedSec(),
  }
}

export const codingSwarmAcceleratedEngine: KovoEngine = {
  id: CODING_SWARM_ACCELERATED_ID,
  experimental: true,
  run: runCodingSwarmAccelerated,
}

registerExperimentEngine(codingSwarmAcceleratedManifest, codingSwarmAcceleratedEngine)

export {
  AREA_FAMILIES,
  areaAffinity,
  areaOfOracle,
  partitionSurface,
  seedSurface,
} from './surface-seeder.ts'
export type {
  AreaFamily,
  AreaPacket,
  GitFocusHint,
  RoleDenialObservation,
  SeededSurface,
  SeederRuntime,
  SurfaceOp,
  SurfacePersona,
  SurfaceProtocol,
  SurfaceSource,
} from './surface-seeder.ts'
export {
  AREA_WORKER_TOOLS,
  estimateMessagesTokens,
  isTransientLlmError,
  resolveContextWindow,
  runAreaWorkers,
} from './area-workers.ts'
export type {
  AcceleratedLlmMessage,
  AcceleratedLlmPort,
  AcceleratedLlmRequest,
  AcceleratedLlmResponse,
  AcceleratedLlmToolCall,
  AcceleratedLlmToolDef,
  AcceleratedLlmUsage,
  AcceleratedProfileMeta,
  AcceleratedReasoningEffort,
  AcceleratedRepoPort,
  AcceleratedWorkerRuntime,
  AreaWorkerResult,
  ConfirmedVerdictRecord,
  RejectedAttemptSummary,
  RunAreaWorkersOptions,
  SwarmRunAggregate,
} from './area-workers.ts'
