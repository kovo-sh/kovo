/**
 * Frozen `S_0` forkability of a run's target (`layer: core`, pure types: no engine I/O, no runtime exports).
 *
 * A target is attested ONCE, at the initial snapshot, as `forkable` or `permanently_unforkable`. Only the second lets a
 * proof round run on the live target, so it can never be read out of a passing engine fault: every standing reason
 * carries the topology that proves it, and anything the engine could not settle is an `unsettled` reading instead.
 */
declare const S0_ATTESTED: unique symbol

/** Why the target can never be forked: a fact of its own topology, the same at every checkout. */
export type StandingUnforkableReason =
  /** ONLY the static run-open binding of a remote / non-lab run (never a runtime `template_retargeting`). */
  | 'run_has_no_lab'
  /** ONLY a healthy engine attesting no container (host-native loopback) or several compose projects at `S_0`. */
  | 'attach_target_unresolvable'
  | 'engine_unforkable'
  | 'no_lab_db'
  | 'db_connections_ambiguous'
  /** ONLY a static DSN / env no fork can rewrite. */
  | 'db_env_unrewritable'
  /** ONLY an attested shared writable mount or socket dir. */
  | 'live_mount_shared'
  | 'sqlite_tmpfs_unshareable'
  | 'sqlite_root_owned'
  | 'attach_network_ambiguous'
  /** ONLY attested live peers the fork bridge can never carry. */
  | 'fork_peers_unreachable'

/** Why forkability (or one checkout) could not be settled now. Proves nothing standing: callers fail closed. */
export type TransientForkFaultReason =
  | 'fork_engine_locality_unattested'
  /** A mount could not be read or inspected, or no service of the target's own compose project shares it. */
  | 'fork_mounts_unattested'
  /** The primary container or its mounts were replaced after `S_0`. */
  | 'fork_primary_drifted'
  /** No template for a moment: startup or a patch swap. */
  | 'template_retargeting'
  /** A peer could not be inspected, or no uncarriable peer is a service of the target's own compose project. */
  | 'fork_peers_unattested'
  | 'fork_volume_clone_failed'
  | 'fork_dials_live_target'
  | 'pool_exhausted'
  | 'db_discovery_incomplete'
  | 'db_sibling_discovery_gap'
  | 'not_started'
  | 'run_disposed'
  | 'disposed'

/**
 * The target's own primary. It is the target, so its own facts need no membership proof (a booted lab's primary and a
 * plain `docker run` one belong to no compose project); only a `compose run` container is never a primary.
 */
interface AttestedPrimaryContainer {
  /** The engine's full container id. */
  readonly containerId: string
  readonly composeOneOff: false
}

/**
 * A container the engine attested as a service of a compose project: it names exactly one project and a service, and
 * Compose stamped it `com.docker.compose.oneoff=False`. Beside a primary it is standing topology only in the primary's
 * own project. An unlabelled container, a `compose run` one or one of Kovo's own has no representation here.
 */
export interface AttestedStandingContainer extends AttestedPrimaryContainer {
  /** Never empty. */
  readonly composeProject: string
  /** Never empty. */
  readonly composeService: string
}

type PrimaryTopology = {
  readonly kind: 'primary'
  readonly primary: AttestedPrimaryContainer
}

/** Every peer is a service of `primary`'s own compose project. */
type PrimaryWithPeersTopology = {
  readonly kind: 'primary_with_peers'
  readonly primary: AttestedStandingContainer
  readonly peers: readonly [AttestedStandingContainer, ...AttestedStandingContainer[]]
}

/** A compose project that publishes the target origin, with a standing container that proves the project is live. */
type StandingComposeProject = {
  readonly project: string
  readonly container: AttestedStandingContainer
}

/** The topology that proves each standing reason (a reason without an entry fails `tsc`). */
export interface StandingTopologyByReason {
  readonly run_has_no_lab: { readonly kind: 'no_lab_bound' }
  readonly attach_target_unresolvable:
    | { readonly kind: 'host_native_loopback'; readonly publishingContainers: 0 }
    | {
        readonly kind: 'several_compose_projects'
        readonly projects: readonly [
          StandingComposeProject,
          StandingComposeProject,
          ...StandingComposeProject[],
        ]
      }
  /** `primary` when its own mount or DB engine proves it, else the peers whose mounts no host path names. */
  readonly engine_unforkable: PrimaryTopology | PrimaryWithPeersTopology
  readonly no_lab_db: PrimaryTopology
  readonly db_connections_ambiguous: PrimaryTopology
  readonly db_env_unrewritable: PrimaryTopology
  /** `primary` when its own mounts prove the share (a socket dir, or one source held both read-only and writable). */
  readonly live_mount_shared: PrimaryTopology | PrimaryWithPeersTopology
  readonly sqlite_tmpfs_unshareable: PrimaryTopology
  readonly sqlite_root_owned: PrimaryTopology
  readonly attach_network_ambiguous: PrimaryTopology
  readonly fork_peers_unreachable: PrimaryWithPeersTopology
}

/** The immutable (deep-frozen) `S_0` fact: only the `S_0` attestation mints one. */
export type TargetForkability =
  | { readonly kind: 'forkable'; readonly s0Epoch: string; readonly [S0_ATTESTED]: true }
  | {
      readonly [R in StandingUnforkableReason]: {
        readonly kind: 'permanently_unforkable'
        readonly standingReason: R
        readonly topology: StandingTopologyByReason[R]
        readonly [S0_ATTESTED]: true
      }
    }[StandingUnforkableReason]

export type ForkableWitness = Extract<TargetForkability, { readonly kind: 'forkable' }>

/** Required by every path that runs a proof round's twins on the live target. */
export type PermanentlyUnforkableWitness = Extract<
  TargetForkability,
  { readonly kind: 'permanently_unforkable' }
>

export type ForkabilityReading =
  | { readonly kind: 'attested'; readonly value: TargetForkability }
  | {
      readonly kind: 'unsettled'
      readonly fault: TransientForkFaultReason
      readonly detail?: string
    }

export type ForkabilityResolver = (signal: AbortSignal) => Promise<ForkabilityReading>
