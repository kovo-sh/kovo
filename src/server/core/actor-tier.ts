/**
 * Host-attested probe actor tier (`layer: core`, pure). The declared privilege of the persona that sent a probe, as a
 * discriminated union: only a `privileged` actor carries a lower-tier replay outcome, and that outcome is required
 * (reading `lowerReplay` off `anon` / `low` / `undeclared` and building `privileged` without one are compile errors).
 * Generic over the replay wire body so core stays free of kernel types; `actorTierBoundary` adapts a tier to the
 * kernel's `{ actorPrivilege, lowerReplay }` actor-boundary shape.
 */
import { assertNever } from '../run-status.ts'

/** Outcome of the host's verbatim lower-tier replay of a privileged actor's probe. */
export type LowerTierReplay<R> =
  | { readonly kind: 'replayed'; readonly replay: R }
  | { readonly kind: 'no_lower_persona' }
  | { readonly kind: 'replay_failed'; readonly cause: 'transport' | 'error' }

/** Declared privilege tier of the probe actor (the core declared-role ladder over configured personas). */
export type ActorTier<R> =
  | { readonly kind: 'anon' }
  | { readonly kind: 'low' }
  | { readonly kind: 'undeclared' }
  | { readonly kind: 'privileged'; readonly lowerReplay: LowerTierReplay<R> }

/** Kernel actor-boundary view: `lowerReplay` is non-null only for a privileged actor whose replay reached the wire. */
export interface ActorBoundaryView<R> {
  readonly actorPrivilege: ActorTier<R>['kind']
  readonly lowerReplay: R | null
}

/** Adapt an attested actor tier to the kernel's actor-boundary shape (pure, total). */
export function actorTierBoundary<R>(tier: ActorTier<R>): ActorBoundaryView<R> {
  switch (tier.kind) {
    case 'anon':
    case 'low':
    case 'undeclared':
      return { actorPrivilege: tier.kind, lowerReplay: null }
    case 'privileged':
      return { actorPrivilege: tier.kind, lowerReplay: replayedOrNull(tier.lowerReplay) }
    default:
      return assertNever(tier, 'ActorTier')
  }
}

function replayedOrNull<R>(outcome: LowerTierReplay<R>): R | null {
  switch (outcome.kind) {
    case 'replayed':
      return outcome.replay
    case 'no_lower_persona':
    case 'replay_failed':
      return null
    default:
      return assertNever(outcome, 'LowerTierReplay')
  }
}
