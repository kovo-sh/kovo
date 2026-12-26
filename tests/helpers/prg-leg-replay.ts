/**
 * OB-W2A prep 8 worker entry (`ModuleWorkerPool`, never imported on the main thread): one bounded slice of the parity
 * corpus replayed through the live canary with its PRG shadows recorded. The resolve hook registers first, then the
 * spy and the parity harness (and so the canary) load through it.
 */
import './prg-leg-spy-hooks.ts'
import type { PrgShadow } from './prg-leg-spy.ts'

const [spy, parity] = await Promise.all([
  import('./prg-leg-spy.ts'),
  import('../kernel-parity-pin.test.ts'),
])

export interface TpRow {
  readonly id: string
  readonly confirmed: boolean
  readonly shadows: readonly PrgShadow[]
}
export interface ChunkReplay {
  /** Corpus cases the chunk replayed (0: past the end of the corpus). */
  readonly cases: number
  readonly shadows: readonly PrgShadow[]
}

/** Every pinned real tenancy TP, replayed case by case. */
export function replayPrgTps(): readonly TpRow[] {
  return parity.tenancyTpReplays().map(({ id, replay }) => {
    spy.takePrgShadows()
    const confirmed = replay()
    return { id, confirmed, shadows: spy.takePrgShadows() }
  })
}

/** Parity corpus chunk `chunk` (TP and FP first pass, FP second pass). */
export function replayPrgChunk(chunk: number): ChunkReplay {
  spy.takePrgShadows()
  const cases = parity.replayParityChunk(chunk).length
  return { cases, shadows: spy.takePrgShadows() }
}
