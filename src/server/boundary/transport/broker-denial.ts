/**
 * The ONE classifier of a value thrown by the request broker. Every reader asks it (never its own `instanceof
 * BrokerDenied`; guard: `scripts/static-invariants/closed-union-exhaustiveness.mts`), so a refusal, an open circuit and
 * any other failure stay separate arms and a new arm fails to compile at each exhaustive reader.
 */
import { BrokerCircuitOpen, BrokerDenied } from './broker-types.ts'

export type BrokerFailure =
  /** The broker refused the request (tier, scope, denylist, egress, budget or request shape). */
  | { readonly kind: 'denied'; readonly denial: BrokerDenied }
  /** The origin's or route's circuit is cooling down. */
  | { readonly kind: 'circuit_open'; readonly circuit: BrokerCircuitOpen }
  /** Neither: a transport error, an abort, or a non-broker throw. */
  | { readonly kind: 'other'; readonly error: unknown }

/** Whether `err` is a broker refusal (its typed subclasses included). */
export const isBrokerDenied = (err: unknown): err is BrokerDenied => err instanceof BrokerDenied

export function classifyBrokerFailure(err: unknown): BrokerFailure {
  if (isBrokerDenied(err)) return { kind: 'denied', denial: err }
  if (err instanceof BrokerCircuitOpen) return { kind: 'circuit_open', circuit: err }
  return { kind: 'other', error: err }
}
