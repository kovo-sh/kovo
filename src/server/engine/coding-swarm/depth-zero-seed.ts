/**
 * The depth-0 landing browser / bundle seed of one run (c90 M5-B), bound to a scratch: every landing visit is archived
 * like an agent's explore round (`exchanges/seed<N>-e<M>.*`, HAR, wire index and page bundles on the run-shared plane).
 * Agentic mode starts it on the Root's scratch beside Turn 0; `--no-llm` awaits it on its own (`runFloorOnlySeed`).
 * Both modes run its rounds through the run's ledgers (`LedgeredSwarmRuntime`), like any agent round.
 */
import { join } from 'node:path'
import { openEngineScratch } from './engine-scratch.ts'
import { boardFloorConfirmations } from './host-confirmation-boarding.ts'
import { RoundProjections } from './round-projections.ts'
import { sharedWireIndexFile, WorkerScratch, type RunSharedPlane } from './run-artifacts.ts'
import type { RunStopGate } from './run-stop-gate.ts'
import { countWireIndexFrames } from './shared-plane-surface.ts'
import type { SwarmBoard } from './swarm-board.ts'
import {
  runDepthZeroBrowserBootstrap,
  swarmFloorPersonasOf,
  type SeedVisitArchive,
} from './swarm-floor.ts'
import type { LedgeredSwarmRuntime } from './run-round-ledger.ts'
import type { SwarmRunLedger } from './worker-loop.ts'

/** What the depth-0 seed needs from the run (the engine's board, ledger and stop gate). */
export interface DepthZeroSeedRun {
  readonly target: string
  readonly board: SwarmBoard
  readonly ledger: SwarmRunLedger
  readonly gate: RunStopGate
  readonly failures: unknown[]
  readonly counter: (name: string, delta?: number) => void
  /** The board / scratch id the seed confirms and archives under. */
  readonly floorId: string
}

/** Visit archives on `scratch`; a failed share is counted (the visit already ran), never a seed failure. */
export function seedVisitArchiveOf(
  scratch: WorkerScratch,
  counter: (name: string) => void,
): SeedVisitArchive {
  return {
    bind: visit => scratch.exploreArchive(`seed${visit}`),
    share: exchanges =>
      new RoundProjections('explore', counter).run('archive_share', undefined, () =>
        scratch.shareExploreArchive(exchanges),
      ),
  }
}

/**
 * Start the seed once the custody preflight passed. The returned promise never rejects: kernel-settled confirmations
 * land on the board; an unrecognized throw fails the run closed.
 */
export function launchDepthZeroSeed(
  r: DepthZeroSeedRun,
  rt: LedgeredSwarmRuntime,
  scratch: WorkerScratch,
): Promise<void> {
  return runDepthZeroBrowserBootstrap({
    rt,
    personas: swarmFloorPersonasOf(rt.personas),
    target: r.target,
    gate: r.gate,
    archive: seedVisitArchiveOf(scratch, r.counter),
    counterPrefix: 'coding_swarm',
  })
    .then(seed =>
      boardFloorConfirmations(r.board, r.ledger, r.floorId, seed.confirmations, r.counter),
    )
    .catch((err: unknown) => {
      r.failures.push(err)
      r.gate.stop('engine_error')
    })
}

/** `--no-llm`: the awaited seed on its own engine scratch; returns the wire-index frames its visits appended. */
export async function runFloorOnlySeed(
  r: DepthZeroSeedRun,
  at: { readonly engineId: string; readonly runScratchDir: string | null },
  runtimeOn: (plane: RunSharedPlane) => LedgeredSwarmRuntime,
): Promise<number> {
  const scratch = await openEngineScratch(at.engineId, at.runScratchDir)
  try {
    const dir = join(scratch.root, r.floorId)
    const rt = runtimeOn(scratch.hostPlane)
    await launchDepthZeroSeed(r, rt, new WorkerScratch(dir, undefined, scratch.hostPlane))
    return await countWireIndexFrames([sharedWireIndexFile(scratch.hostPlane)])
  } finally {
    await scratch.release()
  }
}
