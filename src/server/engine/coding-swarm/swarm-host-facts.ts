/**
 * C3 W2: the host-held facts the swarm engine cannot derive from its scan ports, bound once per run by the seam
 * bridge: the exact secret values the shared planes must scrub, the memory the swarm may still take,
 * the served specs Phase-0 already read and where the lab keeps its data.
 */
import { availableParallelism } from 'node:os'
import type { LabGateway } from '../../../domain.ts'
import { buildPersonaSecretNeedles } from '../../boundary/custody/vault.ts'
import {
  resolveLiveSandboxReplCapacity,
  type HostMemoryHeadroom,
  type ProverHostCapacity,
} from '../../core/budgets/run-safety-budgets-workload.ts'
import type { LabCopyPort, LabCopyState } from '../../core/ports/lab-copy-state.ts'
import type { NamedSecret } from '../../redact.ts'
import { LAB_PRIMARY_DEFAULT_MEMORY_BYTES } from '../../run-safety-budgets.ts'
import { isAttachableOrigin } from '../../runtime/lab/target-log-reader.ts'
import { readHostAvailMemBytes } from '../../runtime/sandbox/worker-backend-docker.ts'
import {
  runExploreCustodyOf,
  type ExploreRoundCustody,
} from '../../verify/coding-prove/prove-fork-universe.ts'
import { markupTraceOf, type SinkLanding } from '../../verify/coding-prove/prove-markup-trace.ts'
import type { HostPassiveIntrospectBinding, V9Option7ExecutionSeam } from '../index.ts'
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
  /** The host's `MemAvailable` right now, what the warm lab standbys are about to take of it, and what provers run on. */
  hostMemory(): HostMemoryHeadroom
  /** Whether the run's first lab copy is being prepared right now, and for how long. */
  labCopy(): LabCopyState
  /** The target's served specs (body digest, mount) Phase-0 already published (`phase0ServedSpecsOf`; `[]`: none). */
  readonly phase0SpecDocuments: readonly Phase0ServedDocument[]
  /** Where the lab keeps its data (`db (postgres:16)`), as its last boot before the run said; `[]`: not known. */
  readonly labDataStores: readonly string[]
  /** The lab's gateway, one more address of the app, as its last boot before the run said. */
  readonly labGateway: LabGateway
  /** Sentences about the services Kovo runs in the lab, as its last boot before the run said; `[]`: none. */
  readonly labNotes: readonly string[]
  /** The project's own addresses that nobody approved for this run (`uncoveredOriginsOf`): a refusal there says so; none: not known. */
  readonly uncoveredOrigins?: readonly string[]
  /** The custody of the run's explore rounds, read once at run start (the KV-shared prompt never follows a mid-run change). */
  readonly exploreCustody: ExploreRoundCustody['custody']
  /** Every page a marker of an accepted write showed up on so far (`markupTraceOf` the run's fact log; append-only). */
  sinkLandings(): readonly SinkLanding[]
  /** The host's introspection send to a path that answered as GraphQL. */
  readonly hostPassiveIntrospect: HostPassiveIntrospectBinding
}

/** The seam members the host facts read. */
type HostFactsSeam = Pick<
  V9Option7ExecutionSeam,
  'transcript' | 'v9ForkUniverse' | 'v9LabCopy' | 'hostPassiveIntrospect'
> & {
  readonly swarmRuntime?: Pick<
    NonNullable<V9Option7ExecutionSeam['swarmRuntime']>,
    | 'personas'
    | 'phase0SpecDocuments'
    | 'labDataStores'
    | 'labGateway'
    | 'labNotes'
    | 'uncoveredOrigins'
    | 'factLog'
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
  return isForkBacked(universe, target) ? LAB_PRIMARY_DEFAULT_MEMORY_BYTES : 0
}

const isForkBacked = (
  universe: V9Option7ExecutionSeam['v9ForkUniverse'] | undefined,
  target: string,
): boolean => universe?.kind === 'bound' && isAttachableOrigin(target)

/** What bounds the run's provers, read live. The fork port reports no measured size, so a fork counts at its default limit. */
const proverCapacityOf = (
  universe: V9Option7ExecutionSeam['v9ForkUniverse'] | undefined,
  target: string,
): ProverHostCapacity =>
  isForkBacked(universe, target)
    ? {
        kind: 'lab_forks',
        hostCpus: availableParallelism(),
        forkMemoryBytes: LAB_PRIMARY_DEFAULT_MEMORY_BYTES,
      }
    : { kind: 'shared_target', sandboxReplCapacity: resolveLiveSandboxReplCapacity() }

/**
 * Where the run's explore rounds send: each on its own lab fork, or the shared target. A remote target's fork universe
 * may be bound yet refuses every checkout, so only a target on this host counts as forkable ({@link isAttachableOrigin}).
 */
export const seamExploreCustodyOf = (
  universe: V9Option7ExecutionSeam['v9ForkUniverse'] | undefined,
  target: string,
): ExploreRoundCustody['custody'] =>
  universe !== undefined && isAttachableOrigin(target)
    ? runExploreCustodyOf({ forkUniverse: universe }).custody
    : 'shared_recon_readonly'

export function seamHostFactsOf(seam: HostFactsSeam, target: string): SwarmHostFacts {
  const standbyReserveBytes = labStandbyReserveBytes(seam.v9ForkUniverse, target)
  const factLog = seam.swarmRuntime?.factLog ?? null
  // The session's keyring (custody included) plus the persona records as they are now; no disk read per scrub.
  const vaultSecrets = (): readonly NamedSecret[] => [
    ...(seam.transcript?.secrets ?? []),
    ...buildPersonaSecretNeedles(seam.swarmRuntime?.personas ?? new Map(), {
      refreshFromDisk: false,
    }),
  ]
  return {
    vaultSecrets,
    hostMemory: () => ({
      memAvailableBytes: readHostAvailMemBytes(),
      standbyReserveBytes,
      proverCapacity: proverCapacityOf(seam.v9ForkUniverse, target),
    }),
    labCopy: () => seam.v9LabCopy.state(),
    phase0SpecDocuments: seam.swarmRuntime?.phase0SpecDocuments ?? [],
    labDataStores: seam.swarmRuntime?.labDataStores ?? [],
    labGateway: seam.swarmRuntime?.labGateway ?? { kind: 'none' },
    labNotes: seam.swarmRuntime?.labNotes ?? [],
    uncoveredOrigins: seam.swarmRuntime?.uncoveredOrigins ?? [],
    exploreCustody: seamExploreCustodyOf(seam.v9ForkUniverse, target),
    sinkLandings: () => (factLog === null ? [] : markupTraceOf(factLog).landings(vaultSecrets())),
    hostPassiveIntrospect: seam.hostPassiveIntrospect,
  }
}
