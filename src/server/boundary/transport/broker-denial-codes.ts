/** The closed vocabulary of broker-local refusal codes (split from `broker-http.ts`, which re-exports it). */
import type { CustodyDenialCode } from './persona-principal-vetoes.ts'

/**
 * Closed `reasonCode` on every broker-local `BrokerDenied` (the seam refusal / prove telemetry surface it, never null):
 * the admission class where the refusal is one, else the broker-local check that fired.
 */
export type BrokerLocalDenialCode =
  | CustodyDenialCode
  | 'request_body_refused'
  | 'cache_buster_missing'
  | 'cache_buster_reused'
  | 'persona_not_approved'
  | 'persona_origin_not_allowed'
  | 'persona_session_inactive'
  | 'persona_unresolved'
  | 'isolated_session_mint_failed'
  | 'auth_mutation_refused'
  | 'exchange_hop_refused'
  | 'redirect_limit'
  | 'malformed_location'
  | 'fork_scope_unsupported'
  | 'fork_unavailable'
