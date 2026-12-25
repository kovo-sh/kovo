/**
 * The state universe one recorded exchange ran against, as `broker_exchanges.fork_id` stores it: the live target
 * ({@link CANONICAL_UNIVERSE}) or the lab fork named by its host-minted id. `null` is no universe at all: the recording
 * hop attested none (legacy rows, replay transcripts), so a reader must assume it may have touched any of them.
 */
/**
 * Which universe a hop's wire reached: the live canonical target, or a host-checked-out lab fork of it. Every
 * canonical-universe custody store (disposable objects, the live role-denial ledger) switches on it exhaustively.
 */
export type EgressUniverse =
  | { readonly kind: 'canonical' }
  | { readonly kind: 'fork'; readonly forkId: string }

/** The live target's id; a host-minted fork id always carries a random or counted suffix, so it never equals it. */
export const CANONICAL_UNIVERSE = 'canonical'

export const exchangeUniverseIdOf = (universe: EgressUniverse): string =>
  universe.kind === 'fork' ? universe.forkId : CANONICAL_UNIVERSE
