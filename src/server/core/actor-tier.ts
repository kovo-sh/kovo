/**
 * Host-attested probe actor tier (`layer: core`, pure). The declared privilege of the persona that sent a probe, as a
 * discriminated union: only a `privileged` actor carries a lower-tier replay outcome, and that outcome is required
 * (reading `lowerReplay` off `anon` / `low` / `undeclared` and building `privileged` without one are compile errors).
 * Generic over the replay wire body so core stays free of kernel types; `actorTierBoundary` adapts a tier to the
 * `{ actorPrivilege, lowerReplay }` actor-boundary view without folding a failed replay into an absent persona.
 */
import { assertNever } from '../run-status.ts'

/** Outcome of the host's verbatim lower-tier replay of a privileged actor's probe. */
export type LowerTierReplay<R> =
  | { readonly kind: 'replayed'; readonly replay: R }
  | { readonly kind: 'no_lower_persona' }
  | { readonly kind: 'replay_failed'; readonly cause: 'transport' | 'body_not_built' | 'error' }

/** Declared privilege tier of the probe actor (the core declared-role ladder over configured personas). */
export type ActorTier<R> =
  | { readonly kind: 'anon' }
  | { readonly kind: 'low' }
  | { readonly kind: 'undeclared' }
  | { readonly kind: 'privileged'; readonly lowerReplay: LowerTierReplay<R> }

/** Actor-boundary view: a privileged actor always carries its replay outcome, every other actor carries none. */
export type ActorBoundaryView<R> =
  | {
      readonly actorPrivilege: Exclude<ActorTier<R>['kind'], 'privileged'>
      readonly lowerReplay: null
    }
  | { readonly actorPrivilege: 'privileged'; readonly lowerReplay: LowerTierReplay<R> }

/** Adapt an attested actor tier to its actor-boundary view (pure, total, lossless). */
export function actorTierBoundary<R>(tier: ActorTier<R>): ActorBoundaryView<R> {
  switch (tier.kind) {
    case 'anon':
    case 'low':
    case 'undeclared':
      return { actorPrivilege: tier.kind, lowerReplay: null }
    case 'privileged':
      return { actorPrivilege: tier.kind, lowerReplay: tier.lowerReplay }
    default:
      return assertNever(tier, 'ActorTier')
  }
}
