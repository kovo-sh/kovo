/**
 * Host-isolation M2 state-plane contract: which target state plane one `HostFactLog`'s exchanges mutate, and what
 * the host has attested about that plane's isolation.
 *
 * Owner module of the `StatePlaneId` / `IdentityLaneId` / `ForkId` / `S0EpochId` brands (`src/shared/brands.ts`, registry
 * `scripts/brand-registry.json`).
 *   - `unattested_shared_plane`: every identity lane of the run may mutate the same backing store, and a reader must
 *     treat any foreign lane's write as able to interleave. A whole `HostFactLog` always binds this one.
 *   - `fork_isolated_plane`: the hop dials one host-checked-out lab fork (its own app container on its own clone of the
 *     frozen `S_0`), so no write on the live target or on another fork reaches it. Minted only from the host's own fork
 *     dial (`forkIsolatedPlaneOf`); a dial that attests no separate universe stays `unattested_shared_plane`.
 *
 * The kernel-side `HostFactLog.statePlane()` holds the frozen binding value.
 *
 * Independent of `ExchangeOriginKind` (`evidence-provenance.ts`): origin kind is per-exchange telemetry of which
 * host surface sent a hop; the state-plane binding is per-log custody of where every hop landed.
 */

import type { ForkId, S0EpochId } from '../../../shared/brands.ts'

/** The state plane a host fact log is bound to (discriminated by `kind`; exhaustive switches use `assertNever`). */
export type HostStatePlaneBinding =
  | {
      readonly kind: 'unattested_shared_plane'
      readonly reason: 'no_state_plane_attested'
    }
  | ForkIsolatedPlane

/** One lab fork's own state plane, keyed by its host-minted `forkId`. */
export interface ForkIsolatedPlane {
  readonly kind: 'fork_isolated_plane'
  readonly forkId: string
  /** The target origin the fork answers as (every script URL and recorded exchange keeps it). */
  readonly canonicalOrigin: string
  /** The fork's own loopback forwarder: the quiesce lane its hops enter, which no hop off this fork ever does. */
  readonly laneOrigin: string
}

/** The two ids of the lab fork an attested proof round ran on, as the AuthZ kernel's universe names them. */
export const attestedForkIds = (fork: {
  readonly forkId: string
  readonly s0Epoch: string
}): { readonly forkId: ForkId; readonly s0Epoch: S0EpochId } => ({
  forkId: fork.forkId as ForkId,
  s0Epoch: fork.s0Epoch as S0EpochId,
})

/**
 * The frozen `S_0` a lab fork was cloned from, which its sibling forks share. `unread`: the host could not read the
 * attestation, so the fork is known to share its start with no other.
 */
export type S0Epoch =
  | { readonly kind: 'attested'; readonly id: S0EpochId }
  | { readonly kind: 'unread' }

/** The {@link S0Epoch} a fork dial (or a row saved from one) names. */
export const s0EpochOf = (id: string | null | undefined): S0Epoch =>
  typeof id === 'string' ? { kind: 'attested', id: id as S0EpochId } : { kind: 'unread' }

/** The ids of the two lab forks a race's burst and serial twins ran on, as the conservation kernel's custody names them. */
export const attestedTwinForkIds = (
  burst: { readonly forkId: string },
  serial: { readonly forkId: string },
): { readonly burstForkId: ForkId; readonly serialForkId: ForkId } => ({
  burstForkId: burst.forkId as ForkId,
  serialForkId: serial.forkId as ForkId,
})
