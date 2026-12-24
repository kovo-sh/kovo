/**
 * Shared types and closed vocabularies of the `kovo.*` SDK surface spec (`layer: verify`): the leaf module under
 * `sdk-surface-spec.ts` and the per-member `sdk-*-spec.ts` files.
 */
import type { TypedMintMethod } from './prove-mint-namespace.ts'
import type { ProveMintKind } from './prove-round-state.ts'
import type { ProveWitnessKind } from './prove-sealed-round-facts.ts'
import type { SdkTypedMintSpec } from './sdk-typed-mints-spec.ts'

/** One `kovo.mint(kind)`: TypeScript of its `opts` / return value (rendered verbatim) and its doc line. */
export interface SdkMintSpec {
  readonly opts: string
  /** The host rejects the mint without `opts` (e.g. `fsSentinel` needs `webRoot`). */
  readonly optsRequired: boolean
  readonly returns: string
  readonly doc: string
}

/** One `kovo.<name>` member: its TypeScript member type (rendered verbatim) and doc lines. */
export interface SdkMemberSpec {
  readonly type: string
  readonly doc: readonly string[]
  /** Absent on some rounds (`kovo.state` without an explore scratch dir). */
  readonly optional: boolean
}

export interface KovoSdkSurfaceSpec {
  readonly mints: Readonly<Record<ProveMintKind, SdkMintSpec>>
  /** Typed `kovo.mint.<method>` spellings of the keyed mints (`prove-mint-namespace.ts`). */
  readonly typedMints: Readonly<Record<TypedMintMethod, SdkTypedMintSpec>>
  readonly members: Readonly<Record<string, SdkMemberSpec>>
  readonly exchangeRoles: Readonly<Record<string, string>>
  /** The universal `kovo.prove` marker's typed witness kinds (`KovoProveWitness`, the swarm preamble's witness list). */
  readonly prove: { readonly witnessKinds: readonly ProveWitnessKind[] }
  /** Supporting `Kovo*` request / response / browser / ws types the members reference. */
  readonly supportDeclarations: string
}

/** `"a" | "b"` string-literal union of `values` (deduplicated, in order); `never` when empty. */
export const unionOf = (values: Iterable<string>): string =>
  [...new Set(values)].map(v => JSON.stringify(v)).join(' | ') || 'never'

/** The closed `code`s a `user.loginAs` sign-in rejects with (no session registered; see `prove-auth-handshake.ts`). */
export const AUTH_HANDSHAKE_FAILURE_REASONS = [
  'login_rejected',
  'no_session_established',
  'step_off_scope',
  'redirect_left_scope',
  'redirect_loop',
  'secret_in_url',
  'secret_foreign_origin',
  'secret_retired',
  'factor_step_spent',
  'capture_missing',
  'id_token_unattested',
  'principal_alias_rejected',
] as const
export type AuthHandshakeFailureReason = (typeof AUTH_HANDSHAKE_FAILURE_REASONS)[number]
