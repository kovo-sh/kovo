/**
 * C3 W2: the host-held facts the swarm engine cannot derive from its scan ports, bound once per run by the seam
 * bridge: the exact secret values the shared planes must scrub, the memory the swarm may still take,
 * the served specs Phase-0 already read and where the lab keeps its data.
 */
import { buildPersonaSecretNeedles } from '../../boundary/custody/vault.ts'
import type { HostMemoryHeadroom } from '../../core/budgets/run-safety-budgets-workload.ts'
import type { LabCopyPort, LabCopyState } from '../../core/ports/lab-copy-state.ts'
import type { NamedSecret } from '../../redact.ts'
import { LAB_PRIMARY_DEFAULT_MEMORY_BYTES } from '../../run-safety-budgets.ts'
import { isAttachableOrigin } from '../../runtime/lab/target-log-reader.ts'
import { readHostAvailMemBytes } from '../../runtime/sandbox/worker-backend-docker.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { Phase0ServedDocument } from './phase0-served-spec-rows.ts'

declare module '../index.ts' {
  interface V9Option7ExecutionSeam {
    /** The run's first lab copy (live sessions: the fork prewarm; a seam without one is always `idle`). */
    readonly v9LabCopy: LabCopyPort
  }
}

export interface SwarmHostFacts {
  /**
   * The run's exact secret values (persona credentials, sessions, custody), read live so a session refreshed mid-run is
   * covered. For host-side scrubbing only: never rendered into a prompt, a board entry or a plane file.
   */
  vaultSecrets(): readonly NamedSecret[]
  /** The host's `MemAvailable` right now and what the run's warm lab standbys are about to take of it. */
  hostMemory(): HostMemoryHeadroom
  /** Whether the run's first lab copy is being prepared right now, and for how long. */
  labCopy(): LabCopyState
  /** The target's served specs (body digest, mount) Phase-0 already published (`phase0ServedSpecsOf`; `[]`: none). */
  readonly phase0SpecDocuments: readonly Phase0ServedDocument[]
  /** Where the lab keeps its data (`db (postgres:16)`), as its last boot before the run said; `[]`: not known. */
  readonly labDataStores: readonly string[]
}

/** The seam members the host facts read. */
type HostFactsSeam = Pick<V9Option7ExecutionSeam, 'transcript' | 'v9ForkUniverse' | 'v9LabCopy'> & {
  readonly swarmRuntime?: Pick<
    NonNullable<V9Option7ExecutionSeam['swarmRuntime']>,
    'personas' | 'phase0SpecDocuments' | 'labDataStores'
  >
}

/**
 * Memory the run's fork prewarm is about to take: the one standby an armed run keeps before any demand, at the
 * default limit of a lab's primary container. `0` when nothing prewarms: no fork universe is bound, or the target is remote (its
 * bound port refuses every prewarm). A standby already warm is counted twice, which only narrows the swarm.
 */
export function labStandbyReserveBytes(
  universe: V9Option7ExecutionSeam['v9ForkUniverse'] | undefined,
  target: string,
): number {
  if (universe?.kind !== 'bound' || !isAttachableOrigin(target)) return 0
  return LAB_PRIMARY_DEFAULT_MEMORY_BYTES
}

export function seamHostFactsOf(seam: HostFactsSeam, target: string): SwarmHostFacts {
  const standbyReserveBytes = labStandbyReserveBytes(seam.v9ForkUniverse, target)
  return {
    // The session's keyring (custody included) plus the persona records as they are now; no disk read per scrub.
    vaultSecrets: () => [
      ...(seam.transcript?.secrets ?? []),
      ...buildPersonaSecretNeedles(seam.swarmRuntime?.personas ?? new Map(), {
        refreshFromDisk: false,
      }),
    ],
    hostMemory: () => ({ memAvailableBytes: readHostAvailMemBytes(), standbyReserveBytes }),
    labCopy: () => seam.v9LabCopy.state(),
    phase0SpecDocuments: seam.swarmRuntime?.phase0SpecDocuments ?? [],
    labDataStores: seam.swarmRuntime?.labDataStores ?? [],
  }
}
