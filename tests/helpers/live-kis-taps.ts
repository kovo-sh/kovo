/**
 * The production live KIS taps (`liveKernelKisTaps`) over an in-memory capsule store, saving on a real save thread. One
 * thread serves a whole test file, and every store is a run of its own, as `kis_exchanges` keys its bodies.
 */
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import {
  liveKernelKisTaps,
  type LiveKernelKisTaps,
} from '../../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import type { KisStoreLike } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  createKisSaveThread,
  type KisSaveThread,
} from '../../src/server/verify/replay/kis-save-thread.ts'
import { liveKisSink } from '../../src/server/verify/replay/live-kis-sink.ts'
import { withKisReadBack } from './kis-read-back.ts'

let thread: KisSaveThread | null = null
let runs = 0

export function liveKisTapsOver(
  store: KisStoreLike,
  personas: ReadonlyMap<string, ResolvedPersona> = new Map(),
): { readonly taps: LiveKernelKisTaps; readonly settled: () => Promise<void> } {
  const saves = (thread ??= createKisSaveThread(liveHostRuntime))
  const sink = liveKisSink(withKisReadBack(store), `run-${++runs}`)
  const taps = liveKernelKisTaps({ saves, kisSink: () => sink, personas, operation: 'captured' })
  return { taps, settled: saves.drain }
}
