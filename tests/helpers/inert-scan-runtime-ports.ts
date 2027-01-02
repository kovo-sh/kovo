/**
 * Inert required `KovoScanRuntime` ports for hand-built `MinimalSwarmRuntime` test doubles: an empty surface ledger, a
 * hop tap no send feeds, a no-op transcript sink, a fresh run id and host-only worker scratch. Production hosts always supply the real ledger + transcript
 * (`seam-runtime-bridge.ts`); doubles spread this first and override.
 */
import { randomUUID } from 'node:crypto'
import {
  UNRECORDED_AGENT,
  type LoopTimeline,
} from '../../src/server/observability/loop-timeline.ts'
import { UNRECORDED_TURN0 } from '../../src/server/observability/turn0-timeline.ts'
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { SwarmWorkspace } from '../../src/server/engine/coding-swarm/run-artifacts.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'

/** Every worker of the double runs on host-only scratch (no container is provisioned). */
export const HOST_ONLY_TEST_WORKSPACES: MinimalSwarmRuntime['workspaces'] = {
  kind: 'host_only',
  reason: 'unit_test',
}

/** A loop timeline that records nothing. */
export const UNRECORDED_LOOP: LoopTimeline = {
  startAgent: () => ({ workspace: open => open(), stopped: () => {} }),
  openAgent: () => UNRECORDED_AGENT,
  hostMessage: () => {},
  end: { began: () => {}, stopReason: () => {}, results: save => void save() },
}

export function inertScanRuntimePorts(): Pick<
  MinimalSwarmRuntime,
  | 'runId'
  | 'workspaces'
  | 'hostRuntime'
  | 'surfaceLedger'
  | 'hopTap'
  | 'forkWaits'
  | 'relabelVerdicts'
  | 'recordProofAttempt'
  | 'transcript'
  | 'vaultSecrets'
  | 'hostMemory'
  | 'labCopy'
  | 'phase0SpecDocuments'
  | 'labDataStores'
  | 'labGateway'
  | 'labNotes'
  | 'exploreCustody'
  | 'sinkLandings'
  | 'hostPassiveIntrospect'
  | 'timeline'
  | 'loopTimeline'
> {
  return {
    runId: `inert-run-${randomUUID()}`,
    workspaces: HOST_ONLY_TEST_WORKSPACES,
    hostRuntime: liveHostRuntime,
    surfaceLedger: new RunSurfaceLedger(),
    hopTap: { subscribe: () => () => {} },
    forkWaits: { bind: () => {} },
    relabelVerdicts: () => {},
    recordProofAttempt: () => {},
    vaultSecrets: () => [],
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    labCopy: () => ({ kind: 'idle' }),
    phase0SpecDocuments: [],
    labDataStores: [],
    labGateway: { kind: 'none' },
    labNotes: [],
    exploreCustody: 'shared_recon_readonly',
    sinkLandings: () => [],
    hostPassiveIntrospect: { kind: 'unavailable' },
    timeline: UNRECORDED_TURN0,
    loopTimeline: UNRECORDED_LOOP,
    transcript: { recordTurn: () => {}, flush: async () => {} },
  }
}

/** Open `workerId`'s workspace on a runtime the test wired to a worker shell pool (host-only fails the test). */
export async function openProvisioned(
  rt: Pick<MinimalSwarmRuntime, 'workspaces'>,
  workerId: string,
  signal: AbortSignal,
): Promise<SwarmWorkspace> {
  const { workspaces } = rt
  if (workspaces.kind !== 'provisioned')
    throw new Error(`expected provisioned workspaces, got host_only (${workspaces.reason})`)
  return await workspaces.open(workerId, signal)
}
