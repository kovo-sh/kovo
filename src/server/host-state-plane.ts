/**
 * Host-isolation M2 state-plane contract: which target state plane one `HostFactLog`'s exchanges mutate, and what
 * the host has attested about that plane's isolation.
 *
 * Owner module of the `StatePlaneId` / `IdentityLaneId` brands (`src/shared/brands.ts`, registry
 * `scripts/brand-registry.json`). Today no host primitive attests a per-lane plane, so the only representable state
 * is `unattested_shared_plane`: every identity lane of the run may mutate the same backing store, and a reader must
 * treat any foreign lane's write as able to interleave with this log's exchanges. Attested pool / sealed-plane
 * variants (and the brand minters they need) join this union only together with the host primitive that proves
 * them, so an attested plane can never be claimed before the host can back it.
 *
 * Type-only (the kernel-side `HostFactLog.statePlane()` holds the frozen binding value).
 *
 * Independent of `ExchangeOriginKind` (`evidence-provenance.ts`): origin kind is per-exchange telemetry of which
 * host surface sent a hop; the state-plane binding is per-log custody of where every hop landed.
 */

/** The state plane a host fact log is bound to (discriminated by `kind`; exhaustive switches use `assertNever`). */
export type HostStatePlaneBinding = {
  readonly kind: 'unattested_shared_plane'
  readonly reason: 'no_state_plane_attested'
}

