/**
 * Inert required `KovoScanRuntime` ports for hand-built `MinimalSwarmRuntime` test doubles: an empty surface ledger, a
 * hop tap no send feeds and a no-op transcript sink. Production hosts always supply the real ledger + transcript
 * (`seam-runtime-bridge.ts`); doubles spread this first and override.
 */
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'

export function inertScanRuntimePorts(): Pick<
  MinimalSwarmRuntime,
  | 'hostRuntime'
  | 'surfaceLedger'
  | 'hopTap'
  | 'transcript'
  | 'vaultSecrets'
  | 'hostMemory'
  | 'phase0SpecDocuments'
> {
  return {
    hostRuntime: liveHostRuntime,
    surfaceLedger: new RunSurfaceLedger(),
    hopTap: { subscribe: () => () => {} },
    vaultSecrets: () => [],
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    phase0SpecDocuments: [],
    transcript: { recordTurn: () => {}, flush: async () => {} },
  }
}
