/**
 * Inert required `KovoScanRuntime` ports for hand-built `MinimalSwarmRuntime` test doubles: an empty coverage ledger
 * (no obligations, `coverage_converged`, no source-module progress), a hop tap no send feeds and a no-op transcript sink. Production hosts
 * always supply the real ledger + transcript (`seam-runtime-bridge.ts`); doubles spread this first and override.
 */
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type {
  ObligationOutcome,
  OpenFrontierSnapshot,
  RuntimeCoverageSummary,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'

const EMPTY_FRONTIER: OpenFrontierSnapshot = { pending: [], blocked: [] }

const zeroOutcomes = (): Record<ObligationOutcome, number> => ({
  confirmed: 0,
  enforced_control: 0,
  not_applicable: 0,
  blocked_missing_prereq: 0,
  transient_error: 0,
  open: 0,
})

const EMPTY_SUMMARY: RuntimeCoverageSummary = {
  obligations: 0,
  byOutcome: zeroOutcomes(),
  byTier: { 0: zeroOutcomes(), 1: zeroOutcomes(), 2: zeroOutcomes() },
  yieldDecision: 'coverage_converged',
  frontier: EMPTY_FRONTIER,
}

export function inertScanRuntimePorts(): Pick<
  MinimalSwarmRuntime,
  | 'hostRuntime'
  | 'coverage'
  | 'getCoverageSummary'
  | 'hopTap'
  | 'transcript'
  | 'vaultSecrets'
  | 'hostMemory'
  | 'phase0SpecDigests'
> {
  const unused = (op: string): never => {
    throw new Error(`inert test coverage ledger: ${op} is not supported`)
  }
  return {
    hostRuntime: liveHostRuntime,
    coverage: {
      register: () => unused('register'),
      settle: () => unused('settle'),
      frontier: () => EMPTY_FRONTIER,
      yieldDecision: () => 'coverage_converged',
    },
    getCoverageSummary: () => EMPTY_SUMMARY,
    hopTap: { subscribe: () => () => {} },
    vaultSecrets: () => [],
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    phase0SpecDigests: [],
    transcript: { recordTurn: () => {}, flush: async () => {} },
  }
}
