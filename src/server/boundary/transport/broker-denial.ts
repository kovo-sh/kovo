/**
 * The ONE classifier of a value thrown by the request broker. Every reader asks it (never its own `instanceof
 * BrokerDenied`; guard: `scripts/static-invariants/closed-union-exhaustiveness.mts`), so a refusal, an open circuit, a
 * rate-limit deferral and any other failure stay separate arms and a new arm fails to compile at each exhaustive reader.
 */
import { BrokerCircuitOpen, BrokerDenied, BrokerThrottled } from './broker-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { errorCodeOf } from '../../core/coverage/prove-outcome-classifier.ts'

export type BrokerFailure =
  /** The broker refused the request (tier, scope, denylist, egress, budget or request shape). */
  | { readonly kind: 'denied'; readonly denial: BrokerDenied }
  /** The origin's or route's circuit is cooling down. */
  | { readonly kind: 'circuit_open'; readonly circuit: BrokerCircuitOpen }
  /** Admission deferred the send past its budget to respect a rate limit: the origin is up, never an outage. */
  | { readonly kind: 'throttled'; readonly throttle: BrokerThrottled }
  /** None of these: a transport error, an abort, or a non-broker throw. */
  | { readonly kind: 'other'; readonly error: unknown }

/** Whether `err` is a broker refusal (its typed subclasses included). */
export const isBrokerDenied = (err: unknown): err is BrokerDenied => err instanceof BrokerDenied

export function classifyBrokerFailure(err: unknown): BrokerFailure {
  if (isBrokerDenied(err)) return { kind: 'denied', denial: err }
  if (err instanceof BrokerCircuitOpen) return { kind: 'circuit_open', circuit: err }
  if (err instanceof BrokerThrottled) return { kind: 'throttled', throttle: err }
  return { kind: 'other', error: err }
}

/** What an open circuit covers: the whole origin, or the one route that tripped it. */
export const circuitScopeText = ({
  scope,
  routeTemplate,
}: Pick<BrokerCircuitOpen, 'scope' | 'routeTemplate'>): string =>
  routeTemplate === undefined ? `scope=${scope}` : `scope=${scope} route=${routeTemplate}`

/** The innermost error of a `cause` chain (cycle-safe): `fetch failed` says nothing, its socket error does. */
function rootCauseOf(err: Error): Error {
  const seen = new Set<Error>()
  let root = err
  while (root.cause instanceof Error && !seen.has(root)) {
    seen.add(root)
    root = root.cause
  }
  return root
}

/** `Name CODE: message` of a thrown value, for a diagnostic: the first line of its innermost cause's message. */
function errorText(err: unknown): string {
  if (!(err instanceof Error)) return String(err)
  const root = rootCauseOf(err)
  const code = errorCodeOf(err)
  const [message = ''] = root.message.split('\n')
  return `${root.name}${code === null ? '' : ` ${code}`}: ${message}`
}

/**
 * The concrete cause of a failed broker send, for a diagnostic (never a classifier input). It may quote target text:
 * redact it before it leaves the host.
 */
export function brokerFailureDetailOf(err: unknown): string {
  const failure = classifyBrokerFailure(err)
  switch (failure.kind) {
    case 'denied': {
      const { reasonCode, message } = failure.denial
      return `BrokerDenied${reasonCode === undefined ? '' : ` ${reasonCode}`}: ${message}`
    }
    case 'circuit_open': {
      const { circuit } = failure
      const cause = circuit.cause === undefined ? '' : ` (${errorText(circuit.cause)})`
      return `${circuit.name} ${circuitScopeText(circuit)} wire=${circuit.wire}: ${circuit.reason}${cause}`
    }
    case 'throttled': {
      const { name, retryAfterMs, wire, reason } = failure.throttle
      return `${name} retryAfterMs=${retryAfterMs} wire=${wire}: ${reason}`
    }
    case 'other':
      return errorText(failure.error)
    default:
      return assertNever(failure, 'BrokerFailure')
  }
}
