/**
 * Frozen `S_0` forkability of a run's target (`layer: core`, pure types: no engine I/O, no runtime exports).
 *
 * A target is attested ONCE, at the initial snapshot, as `forkable` or `permanently_unforkable`. Only the second lets
 * a proof round run on the live target, so it can never be read out of a passing engine fault: every standing reason
 * carries the topology that proves it, and anything the engine could not settle is an `unsettled` reading instead.
 */
declare const S0_ATTESTED: unique symbol

/** Why the target can never be forked: a fact of its own topology, the same at every checkout. */
export type StandingUnforkableReason =
  /**
   * ONLY the static run-open binding of a remote / declared host-process run (never a runtime `template_retargeting`), or
   * an installed lab whose gate gave the run no copy at its start, or gives it none any more: the run goes on as it would
   * without a gate. No other target that served a fork is ever attested so.
   */
  | 'run_has_no_lab'
  | 'engine_unforkable'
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

/** Why forkability (or one checkout) could not be attested now. Proves nothing standing: callers fail closed. */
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
  /** The image Kovo's own copy helpers run is not on the engine, and pulling it failed. */
  | 'fork_helper_image_missing'
  /**
   * A live sibling was not frozen into `S_0` (`FreezeRefusalReason` leads the detail: it runs as root, binds a host path,
   * or this host cannot pause it). It is about Kovo's reach, not the target's, so the live target stays closed.
   */
  | 's0_freeze_refused'
  /** A live container was restarted, stopped, unpaused or started while `S_0` was frozen: the next freeze may hold. */
  | 's0_quiesce_broken'
  /** The first clone of `S_0` answers safe reads as another app than the live target: no proof on a fork of it counts. */
  | 'fork_state_diverged'
  | 'db_discovery_incomplete'
  | 'db_sibling_discovery_gap'
  | 'not_started'
  | 'run_disposed'
  /** The lab never restarts a copy's app (an installed lab's gate owns it): every other checkout may still be served. */
  | 'cold_restart_unsupported'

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

/** The topology that proves each standing reason (a reason without an entry fails `tsc`). */
export interface StandingTopologyByReason {
  readonly run_has_no_lab: { readonly kind: 'no_lab_bound' }
  /** `primary` when its own mount or DB engine proves it, else the peers whose mounts no host path names. */
  readonly engine_unforkable: PrimaryTopology | PrimaryWithPeersTopology
  readonly db_connections_ambiguous: PrimaryTopology
  readonly db_env_unrewritable: PrimaryTopology
  /** `primary` when its own mounts prove the share (a socket dir, or one source held both read-only and writable). */
  readonly live_mount_shared: PrimaryTopology | PrimaryWithPeersTopology
  readonly sqlite_tmpfs_unshareable: PrimaryTopology
  readonly sqlite_root_owned: PrimaryTopology
  readonly attach_network_ambiguous: PrimaryTopology
  readonly fork_peers_unreachable: PrimaryWithPeersTopology
}

/**
 * A live sibling some or all of whose state is not in `S_0`, so its clone starts without it. Sessions kept there are gone in
 * every fork, which then answers `401` where the live target does not.
 */
export interface VolatileSibling {
  readonly name: string
  /** Where it has a tmpfs: what is there is never copied. */
  readonly tmpfs: readonly string[]
  /** `empty`: it had written nothing to its rootfs or its volumes, so all it holds is in memory. */
  readonly disk: 'holds_state' | 'empty'
}

/** The immutable (deep-frozen) `S_0` fact: only the `S_0` attestation mints one. */
export type TargetForkability =
  | {
      readonly kind: 'forkable'
      readonly s0Epoch: string
      readonly volatileSiblings: readonly VolatileSibling[]
      readonly [S0_ATTESTED]: true
    }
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

/**
 * What a checkout's fork came from: a standby that had booted when the checkout asked, one still booting then, or a
 * launch started after it asked, or a VM clone resumed from the run's template snapshot.
 */
export type ForkServedFrom = 'ready_standby' | 'booting_standby' | 'cold_launch' | 'snapshot_clone'

export type ForkabilityResolver = (signal: AbortSignal) => Promise<ForkabilityReading>
